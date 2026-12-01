#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Staleness checker: the rules S1-S14 (rules in scripts/stale_rules.toml).

Usage:
  check_stale.py [--report] [--rule ID ...] [--root DIR] [--config FILE]
  check_stale.py --comment-only-since REV [--root DIR]

Default run: prints the hits of every failing rule and exits 1 if any rule
fails. A rule fails when `enforce = true` and it has a hit, or when a hit lies
in one of its `scope_enforced` globs. `--report` prints `ID  hits  enforce` per
rule, then every hit as `path:line: ID text`, and exits 0.

`--comment-only-since REV` checks that every changed .c/.h/Kconfig*/
CMakeLists.txt differs from REV only in comments (and Kconfig help text): the
token stream with comments removed and whitespace collapsed must be equal.

Text is read from `git ls-files` (a directory walk when --root is no git repo).
Lines between `<!-- history:begin -->` and `<!-- history:end -->` and the files
in `[history] files` (minus `[history] current`) are exempt from every rule except S6.
Exit status: 0 clean, 1 failing rule or code change, 2 usage error.
"""

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_CONFIG = HERE / "stale_rules.toml"
# The checker's own files name every stale form on purpose.
SELF_FILES = frozenset(
    {
        "scripts/check_stale.py",
        "scripts/stale_rules.toml",
        "scripts/tests/test_check_stale.py",
    }
)
FENCE_BEGIN = "<!-- history:begin -->"
FENCE_END = "<!-- history:end -->"
BANNER = "> **History.**"

C_TOKENS = re.compile(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*', re.S
)
HASH_TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"|#[^\n]*')
PY_TOKENS = re.compile(
    r'"""(?:\\.|[^\\])*?"""|\'\'\'(?:\\.|[^\\])*?\'\'\'|'
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|#[^\n]*',
    re.S,
)
C_SUFFIXES = {".c", ".h", ".cpp", ".hpp", ".dts", ".dtsi", ".overlay"}


# ---------------------------------------------------------------- globs ----


def glob_re(pat):
    """Glob to regex: `*` and `?` stay in a path part, `**/` is any directory
    depth (also none), `**` is anything, `{a,b}` is an alternation."""
    out, i, depth = [], 0, 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pat.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            out.append("(?:")
            depth += 1
        elif c == "}" and depth:
            out.append(")")
            depth -= 1
        elif c == "," and depth:
            out.append("|")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


def matcher(globs):
    regs = [glob_re(g) for g in globs]
    return lambda path: any(r.match(path) for r in regs)


# ---------------------------------------------------------- comment views ----


def lang(path):
    name = Path(path).name
    if name.startswith("Kconfig"):
        return "kconfig"
    suffix = Path(path).suffix
    if suffix in C_SUFFIXES:
        return "c"
    if suffix == ".md":
        return "md"
    if suffix == ".py":
        return "py"
    return "hash"


def help_spans(text):
    """Kconfig `help` bodies as (start, end) offsets."""
    spans, pos, in_help, indent = [], 0, False, 0
    start = 0
    for line in text.splitlines(keepends=True):
        body = line.strip()
        lead = len(line) - len(line.lstrip())
        if in_help:
            if body and lead <= indent:
                spans.append((start, pos))
                in_help = False
            else:
                pos += len(line)
                continue
        if body in ("help", "---help---"):
            in_help, indent, start = True, lead, pos + len(line)
        pos += len(line)
    if in_help:
        spans.append((start, pos))
    return spans


def comment_spans(text, kind):
    """(start, end) of every comment (and Kconfig help body) in text."""
    if kind == "md":
        return [(0, len(text))]
    rx = {"c": C_TOKENS, "py": PY_TOKENS}.get(kind, HASH_TOKENS)
    spans = []
    for m in rx.finditer(text):
        tok = m.group(0)
        if kind == "c":
            is_comment = tok.startswith(("/*", "//"))
        elif kind == "py":
            is_comment = tok.startswith(("#", '"""', "'''"))
        else:
            is_comment = tok.startswith("#")
        if is_comment:
            spans.append(m.span())
    if kind == "kconfig":
        spans += help_spans(text)
    return spans


def mask(text, spans, keep_inside, fill=" "):
    """Keep (or drop) the spans; everything else becomes blanks; newlines stay,
    so line numbers of the result match the original."""
    keep = bytearray(len(text))
    for s, e in spans:
        keep[s:e] = b"\x01" * (e - s)
    out = []
    for i, ch in enumerate(text):
        if ch == "\n" or bool(keep[i]) == keep_inside:
            out.append(ch)
        else:
            out.append(fill)
    return "".join(out)


def comment_view(path, text):
    return mask(text, comment_spans(text, lang(path)), True)


def code_stream(path, text):
    """Text without comments and Kconfig help, whitespace collapsed."""
    spans = comment_spans(text, lang(path))
    pieces, last = [], 0
    for s, e in sorted(spans):
        if s < last:  # nested (a `#` inside a Kconfig help body)
            last = max(last, e)
            continue
        pieces.append(text[last:s])
        pieces.append(" ")
        last = e
    pieces.append(text[last:])
    return re.sub(r"\s+", " ", "".join(pieces)).strip()


def blank_fences(text):
    out, inside = [], False
    for line in text.split("\n"):
        if FENCE_BEGIN in line:
            inside = True
        out.append("" if inside else line)
        if FENCE_END in line:
            inside = False
    return "\n".join(out)


# ------------------------------------------------------------------ files ----


class Tree:
    def __init__(self, root):
        self.root = root
        self.paths = self._list()
        self._text = {}

    def _list(self):
        if (self.root / ".git").exists():
            res = subprocess.run(
                ["git", "-C", str(self.root), "ls-files", "-z"],
                capture_output=True,
                check=True,
            )
            names = [n for n in res.stdout.decode().split("\0") if n]
        else:
            names = [
                p.relative_to(self.root).as_posix()
                for p in self.root.rglob("*")
                if p.is_file() and ".git" not in p.relative_to(self.root).parts
            ]
        return sorted(n for n in names if (self.root / n).is_file())

    def text(self, rel):
        """File text, or None for a binary file."""
        if rel not in self._text:
            data = (self.root / rel).read_bytes()
            self._text[rel] = (
                None if b"\0" in data else data.decode("utf-8", errors="replace")
            )
        return self._text[rel]

    def exists(self, rel):
        return (self.root / rel).exists()


def line_hits(rule_id, rel, text, view, rx):
    """One hit per line of `view` that matches rx; shows the original line."""
    lines = text.split("\n")
    out = []
    for n, vline in enumerate(view.split("\n"), 1):
        if rx.search(vline):
            out.append((rel, n, lines[n - 1].strip()[:120]))
    return out


# ------------------------------------------------------------------ rules ----


def rule_files(tree, rule, history, with_history=False):
    scope = matcher(rule.get("scope", ["**"]))
    excl = matcher(rule.get("exclude", []))
    for rel in tree.paths:
        if rel in history and not with_history:
            continue
        if scope(rel) and not excl(rel):
            yield rel


def kind_regex(tree, rule, history, rx):
    only_comments = rule.get("comments_only", False)
    stop_re = re.compile(rule["stop_at"]) if "stop_at" in rule else None
    stop_scope = matcher(rule.get("stop_at_scope", []))
    out = []
    for rel in rule_files(tree, rule, history):
        if rel in SELF_FILES:
            continue
        text = tree.text(rel)
        if text is None:
            continue
        text = blank_fences(text)
        view = comment_view(rel, text) if only_comments else text
        if stop_re and stop_scope(rel):
            lines = view.split("\n")
            for n, line in enumerate(lines):
                if stop_re.search(line):
                    view = "\n".join(lines[:n] + [""] * (len(lines) - n))
                    break
        out += line_hits(rule["id"], rel, text, view, rx)
    return out


def check_regex(tree, rule, history, cfg):
    return kind_regex(tree, rule, history, re.compile(rule["pattern"]))


def check_paths(tree, rule, history, cfg):
    """A tracked file or directory name (one path part) that matches the pattern; a
    directory is one hit, not one per file under it."""
    rx = re.compile(rule["pattern"])
    seen, out = set(), []
    for rel in rule_files(tree, rule, history):
        parts = rel.split("/")
        for i, part in enumerate(parts):
            sub = "/".join(parts[: i + 1])
            if rx.search(part) and sub not in seen:
                seen.add(sub)
                out.append((sub, 0, f"name {part}"))
    return out


def check_kconfig_removed(tree, rule, history, cfg):
    syms = cfg.get("kconfig_removed", {}).get("symbols", [])
    if not syms:
        return []
    alt = "|".join(re.escape(s) for s in sorted(syms, key=len, reverse=True))
    rx = re.compile(r"(?<![A-Za-z0-9_])(?:CONFIG_)?(?:" + alt + r")(?![A-Za-z0-9_])")
    return kind_regex(tree, rule, history, rx)


def current_revisions(tree):
    if not tree.exists("west.yml"):
        return []
    return re.findall(r"revision:\s*([0-9a-f]{7,40})\b", tree.text("west.yml") or "")


def check_pins(tree, rule, history, cfg):
    ever = [e.lower() for e in cfg.get("pins", {}).get("ever", [])]
    current = current_revisions(tree)
    rx = re.compile(r"\b[0-9a-f]{7,40}\b")
    out = []
    for rel in rule_files(tree, rule, history):
        if rel in SELF_FILES:
            continue
        text = tree.text(rel)
        if text is None:
            continue
        for n, line in enumerate(blank_fences(text).split("\n"), 1):
            for m in rx.finditer(line):
                tok = m.group(0)
                if any(c.startswith(tok) or tok.startswith(c) for c in current):
                    continue
                if any(e.startswith(tok) or tok.startswith(e) for e in ever):
                    out.append((rel, n, f"old pin {tok}"))
                    break
    return out


def check_banner(tree, rule, history, cfg):
    out = []
    for rel in tree.paths:
        if rel not in history:
            continue
        text = tree.text(rel) or ""
        if not any(BANNER in ln for ln in text.split("\n")[:5]):
            out.append(
                (
                    rel,
                    1,
                    "history file without a `> **History.**` banner "
                    "in its first 5 lines",
                )
            )
    return out


def list_entries(text):
    """Entries of a suite list (one directory per line, `#` comments): (line, value)."""
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        out += [(n, tok) for tok in line.split("#", 1)[0].split()]
    return out


def check_ci_lists(tree, rule, history, cfg):
    out = []
    device_only = set(rule.get("device_only", []))
    files = list(rule_files(tree, rule, history))
    listed = set()
    for rel in files:
        text = tree.text(rel)
        if text is None:
            continue
        for n, entry in list_entries(text):
            d = entry.rstrip("/")
            listed.add(d)
            if (
                f"{d}/testcase.yaml" not in tree.paths
                and f"{d}/sample.yaml" not in tree.paths
            ):
                out.append(
                    (rel, n, f"entry {entry} has no testcase.yaml or sample.yaml")
                )
    if not files:
        return out
    suites = matcher(["mimc/tests/*/testcase.yaml", "apps/*/tests/testcase.yaml"])
    for p in tree.paths:
        if suites(p):
            d = p.rsplit("/", 1)[0]
            if d not in listed and d not in device_only:
                out.append(
                    (
                        files[0],
                        1,
                        f"suite {d} is in no suite list ({', '.join(files)}) "
                        "nor device_only",
                    )
                )
    return out


def corpus(tree, globs, skip):
    m = matcher(globs)
    parts = []
    for rel in tree.paths:
        if rel in SELF_FILES or rel in skip or not m(rel):
            continue
        t = tree.text(rel)
        if t:
            parts.append(t)
    return "\n".join(parts)


def check_orphans(tree, rule, history, cfg):
    files = [r for r in rule_files(tree, rule, history) if Path(r).name != "README.md"]
    scope_files = set(files)
    refs = corpus(tree, rule.get("referenced_by", []), scope_files)
    root_dir = rule.get("root_dir")
    out = []
    for rel in files:
        name = Path(rel).name
        if re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", refs):
            continue
        found = False
        if root_dir and rel.startswith(root_dir + "/"):
            parts = rel[len(root_dir) + 1 :].split("/")[:-1]
            for k in range(1, len(parts) + 1):
                if f"fixtures/{'/'.join(parts[:k])}" in refs:
                    found = True
        if not found:
            out.append((rel, 1, f"{name} is not referenced"))
    return out


LINK_RE = re.compile(r"(?<!\!)\[[^\]\n]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
PATH_RE = re.compile(r"`((?:mimc|apps|scripts|docs|boards)/[^`\s]*)`")


def check_links(tree, rule, history, cfg):
    out = []
    for rel in rule_files(tree, rule, history):
        if rel in SELF_FILES:
            continue
        text = tree.text(rel)
        if text is None:
            continue
        base = Path(rel).parent
        in_code = False
        for n, line in enumerate(blank_fences(text).split("\n"), 1):
            if line.lstrip().startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            for m in LINK_RE.finditer(line):
                tgt = m.group(1)
                if re.match(r"[a-z][a-z0-9+.-]*:|#|/", tgt):
                    continue
                tgt = re.split(r"[#?]", tgt)[0]
                if tgt and not tree.exists((base / tgt).as_posix()):
                    out.append((rel, n, f"dead link {m.group(1)}"))
            for m in PATH_RE.finditer(line):
                tgt = m.group(1).rstrip(".,;)")
                if re.search(r"[*{}<>$|]|\.\.\.|\\", tgt):
                    continue
                tgt = re.sub(r"(?::\d+(?:-\d+)?)?(?:#.*)?$", "", tgt)
                if tgt and not tree.exists(tgt):
                    out.append((rel, n, f"dead path {m.group(1)}"))
    return out


CHECKS = {
    "regex": check_regex,
    "paths": check_paths,
    "kconfig_removed": check_kconfig_removed,
    "pins": check_pins,
    "banner": check_banner,
    "ci_lists": check_ci_lists,
    "orphans": check_orphans,
    "links": check_links,
}


def run_rules(tree, cfg, only):
    hm = matcher(cfg.get("history", {}).get("files", []))
    current = matcher(cfg.get("history", {}).get("current", []))
    active_globs = cfg.get("active_plans", {}).get("files", [])
    active = matcher(active_globs)
    history = {p for p in tree.paths if hm(p) and not current(p) and not active(p)}
    results = []
    for rule in cfg.get("rule", []):
        if only and rule["id"] not in only:
            continue
        if rule.get("active_exempt"):
            rule = dict(rule, exclude=list(rule.get("exclude", [])) + active_globs)
        found = CHECKS[rule["kind"]](tree, rule, history, cfg)
        enforced = matcher(rule.get("scope_enforced", []))
        failing = (
            found
            if rule.get("enforce", False)
            else [h for h in found if enforced(h[0])]
        )
        results.append((rule, found, failing))
    return results


# ------------------------------------------------------- comment-only mode ----


def comment_only_check(root, rev):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
        )

    res = git("diff", "--name-only", "--no-renames", rev, "--")
    if res.returncode != 0:
        print(
            f"check_stale: git diff {rev} failed: {res.stderr.strip()}", file=sys.stderr
        )
        return 2
    new = git("ls-files", "--others", "--exclude-standard")
    changed = sorted(set(res.stdout.split()) | set(new.stdout.split()))
    bad = []
    for rel in changed:
        name = Path(rel).name
        if name.endswith((".conf", ".overlay")):
            bad.append(rel)  # no comment view: any edit is a code change
            continue
        if not (
            name.endswith((".c", ".h"))
            or name.startswith("Kconfig")
            or name == "CMakeLists.txt"
        ):
            continue
        old = git("show", f"{rev}:{rel}")
        old_text = old.stdout if old.returncode == 0 else ""
        new_path = root / rel
        new_text = new_path.read_text(errors="replace") if new_path.is_file() else ""
        if code_stream(rel, old_text) != code_stream(rel, new_text):
            bad.append(rel)
    for rel in bad:
        print(f"{rel}:1: code changed since {rev} (comment-only edit expected)")
    return 1 if bad else 0


# -------------------------------------------------------------------- main ----


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)
    ap.add_argument(
        "--report", action="store_true", help="print every rule and hit, exit 0"
    )
    ap.add_argument(
        "--rule",
        action="append",
        default=[],
        metavar="ID",
        help="run only this rule (repeatable)",
    )
    ap.add_argument(
        "--comment-only-since",
        metavar="REV",
        help="fail if a C/Kconfig/CMake file changed beyond comments",
    )
    ap.add_argument("--root", default=str(HERE.parent), help="repo root")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="rules TOML")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()

    if args.comment_only_since:
        return comment_only_check(root, args.comment_only_since)

    try:
        with open(args.config, "rb") as f:
            cfg = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print(f"check_stale: cannot read {args.config}: {exc}", file=sys.stderr)
        return 2
    ids = {r["id"] for r in cfg.get("rule", [])}
    unknown = [i for i in args.rule if i not in ids]
    if unknown:
        print(f"check_stale: unknown rule {', '.join(unknown)}", file=sys.stderr)
        return 2

    results = run_rules(Tree(root), cfg, set(args.rule))
    if args.report:
        for rule, found, _ in results:
            print(
                f"{rule['id']}  {len(found)}  "
                f"{'true' if rule.get('enforce', False) else 'false'}"
            )
        for rule, found, _ in results:
            for rel, n, text in found:
                print(f"{rel}:{n}: {rule['id']} {text}")
        return 0

    failed = False
    for rule, found, failing in results:
        for rel, n, text in failing:
            print(f"{rel}:{n}: {rule['id']} {text}")
        if failing:
            failed = True
            print(f"{rule['id']}: {rule['why']}")
    if not failed:
        quiet = sum(len(f) for _, f, _ in results)
        print(f"check_stale: ok ({len(results)} rules, {quiet} report-only hits)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
