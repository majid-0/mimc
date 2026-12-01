# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the cards directory: pairs, strip, hash, key file, release list (CD1..CD5).

CD1 `cards/` holds only `<label>.nfc` + `<label>.card.toml` pairs, `README.md` and
`keys.local.toml`, and each card file has the schema of plan 4.2; CD2 no key byte in a dump;
CD3 `sha256` matches; CD4 `keys.local.toml` is git-ignored and untracked; CD5 every personal
card is listed in the generated block of `docs/CARD_PRIVACY.md`. Output: `<path>:<line>: CD<n>
<message>`; no message carries a byte of a dump.
"""

import argparse
import datetime
import hashlib
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from nfchw.cards import LABEL, SHIPPED_RULES, is_stripped, strip  # noqa: E402
from nfchw.rules import Rules, load_toml  # noqa: E402

CARD_SUFFIX = ".card.toml"
KEY_FILE = "keys.local.toml"
BEGIN = "<!-- cards:begin -->"
END = "<!-- cards:end -->"
RELEASE = "docs/CARD_PRIVACY.md"
NONEMPTY = "nonempty"
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_RESULTS = ("PASS", "FAIL", "SKIP")
_TABLE = re.compile(r"\[\[\s*([A-Za-z0-9_-]+)\s*\]\]\s*(#.*)?")
_SINGLE = re.compile(r"\[\s*([^\[\]]+?)\s*\]\s*(#.*)?")
_KEY = re.compile(r"([A-Za-z0-9_-]+)\s*=")

# key -> kind; a kind is NONEMPTY, a tuple of allowed strings, or a type name.
ROOT_KEYS = {
    "schema": "schema",
    "label": "label",
    "type": NONEMPTY,
    "protocol": NONEMPTY,
    "provenance": NONEMPTY,
    "sensitivity": ("personal", "public"),
    "sha256": "sha256",
    "keys": ("stripped", "none"),
    "commit": NONEMPTY,
    "date": "date",
}
# Optional root key of a Classic card file: which key type opened each sector.
CLASSIC_KEYS = "classic_keys"
_CLASSIC_KEYS = re.compile(r"(|\d{1,2}:(A|B|AB)(,\d{1,2}:(A|B|AB))*)")
SECTORS_MAX = 40  # a 4K card; the dump's own type bounds it when known
TABLES = {
    "read": (
        {"radio": NONEMPTY, "result": _RESULTS, "case_id": NONEMPTY},
        {"agrees_with": "strlist", "reason": NONEMPTY},
    ),
    "replay": (
        {
            "card_radio": NONEMPTY,
            "reader_radio": NONEMPTY,
            "result": _RESULTS,
            "device_verify": NONEMPTY,
            "card_changed": "bool",
            "case_id": NONEMPTY,
            "date": "date",
            "commit": NONEMPTY,
        },
        {"rules": "strlist", "reason": NONEMPTY},
    ),
}


def _scan_lines(text: str):
    """({(table, key): line}, {table: header line}); table is '' (root), 'read#0', ..."""
    keys, heads, cur, seen = {}, {}, "", {}
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        m = _TABLE.fullmatch(s)
        if m:
            i = seen.get(m[1], 0)
            seen[m[1]] = i + 1
            cur = f"{m[1]}#{i}"
            heads[cur] = n
            continue
        m = _SINGLE.fullmatch(s)
        if m:
            cur = m[1]
            heads[cur] = n
            continue
        m = _KEY.match(s)
        if m:
            keys.setdefault((cur, m[1]), n)
    return keys, heads


def _ok(value, kind) -> bool:
    if kind == NONEMPTY:
        return isinstance(value, str) and value != ""
    if isinstance(kind, tuple):
        return isinstance(value, str) and value in kind
    if kind == "schema":
        return isinstance(value, int) and not isinstance(value, bool) and value == 1
    if kind == "label":
        return isinstance(value, str) and LABEL.fullmatch(value) is not None
    if kind == "sha256":
        return (
            isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
        )
    if kind == "bool":
        return isinstance(value, bool)
    if kind == "strlist":
        return isinstance(value, list) and all(isinstance(x, str) for x in value)
    if kind == "date":
        if not (isinstance(value, str) and _DATE.fullmatch(value)):
            return False
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            return False
        return True
    return False


def _check_table(data: dict, tag: str, required: dict, optional: dict, at, out):
    """`bad value` / `missing key` / `unknown key` for one table of a card file."""
    for k, kind in {**required, **optional}.items():
        if k in data and not _ok(data[k], kind):
            out(at(tag, k), f"bad value for '{k}'")
    for k in required:
        if k not in data:
            out(1, f"missing key '{k}'")
    for k in data:
        if k not in required and k not in optional:
            out(at(tag, k), f"unknown key '{k}'")
    skip = data.get("result") == "SKIP"
    if skip and "reason" not in data:
        out(1, "missing key 'reason'")
    if not skip and "reason" in data:
        out(at(tag, "reason"), "bad value for 'reason'")


def _classic_keys_ok(value, sectors: int) -> bool:
    """`<sector>:<A|B|AB>` items, sectors strictly ascending and below `sectors`."""
    if not (isinstance(value, str) and _CLASSIC_KEYS.fullmatch(value)):
        return False
    nums = [int(x.split(":")[0]) for x in value.split(",")] if value else []
    return all(a < b for a, b in zip(nums, nums[1:])) and all(n < sectors for n in nums)


def classic_sectors(dump: str, rules: Rules) -> int | None:
    """The sector count of a Classic dump's `Mifare Classic type`, None when unknown."""
    m = re.search(r"(?m)^Mifare Classic type:[ \t]*(.*?)[ \t]*$", dump)
    if not m:
        return None
    table = rules.layout("classic", "sectors")
    return next((int(n) for t, n in table.items() if t.lower() == m[1].lower()), None)


def check_card_file(text: str, stem: str, sectors: int | None = None):
    """[(line, message)] CD1 findings of one `<stem>.card.toml`, and the parsed data.
    `sectors`: the dump's sector count, which bounds `classic_keys` (else a 4K's)."""
    found = []

    def out(line, msg):
        found.append((line, msg))

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        data = None
    if data is None:  # outside the except: no parser text in the message
        return [(1, "not valid TOML")], None
    keys, heads = _scan_lines(text)

    def at(tag, k):
        return keys.get((tag, k), heads.get(tag, 1))

    for k, kind in ROOT_KEYS.items():
        if k in data and not _ok(data[k], kind):
            out(at("", k), f"bad value for '{k}'")
        elif k not in data:
            out(1, f"missing key '{k}'")
    label = data.get("label")
    if _ok(label, "label") and label != stem:
        out(at("", "label"), f"label '{label}' does not match file name")
    if CLASSIC_KEYS in data:
        kind = data.get("type")
        if not (isinstance(kind, str) and kind.startswith("Mifare Classic")):
            out(at("", CLASSIC_KEYS), f"unknown key '{CLASSIC_KEYS}'")
        elif not _classic_keys_ok(data[CLASSIC_KEYS], sectors or SECTORS_MAX):
            out(at("", CLASSIC_KEYS), f"bad value for '{CLASSIC_KEYS}'")
    for k in data:
        if k not in ROOT_KEYS and k not in TABLES and k != CLASSIC_KEYS:
            out(at("", k), f"unknown key '{k}'")
    for name, (req, opt) in TABLES.items():
        items = data.get(name, [])
        if not (isinstance(items, list) and all(isinstance(x, dict) for x in items)):
            out(heads.get(name, 1), f"bad value for '{name}'")
            continue
        for i, item in enumerate(items):
            _check_table(item, f"{name}#{i}", req, opt, at, out)
    return found, data


def _first_key_row(text: str, rules: Rules):
    """(line, row name) of the first row `strip` changes, or None. Names the row only."""
    try:
        public = strip(text, rules)[0]
    except ValueError:
        return None
    pub = {}
    for ln in public.splitlines():
        k, _, v = ln.partition(":")
        pub[k.strip()] = v.strip()
    for n, ln in enumerate(text.splitlines(), 1):
        k, _, v = ln.partition(":")
        k = k.strip()
        if (
            re.fullmatch(r"(Block|Page) [0-9]+", k)
            and pub.get(k, v.strip()) != v.strip()
        ):
            return n, k
    return None


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(
        ["git", "-C", str(root), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _release_block(text: str):
    """The lines between the markers, with the line of the begin marker; None if absent."""
    if (
        text.count(BEGIN) != 1
        or text.count(END) != 1
        or text.index(BEGIN) > text.index(END)
    ):
        return None
    a = text.index(BEGIN) + len(BEGIN)
    return text[a : text.index(END)].splitlines(), text.count("\n", 0, a) + 1


def personal_labels(cards: Path, parsed: dict | None = None) -> list[str]:
    """Labels of the cards that are not `sensitivity = "public"`, sorted (README: personal is
    the default; a card file that cannot be read counts as personal)."""
    out = []
    for f in sorted(cards.glob("*" + CARD_SUFFIX)):
        stem = f.name[: -len(CARD_SUFFIX)]
        data = parsed.get(stem) if parsed is not None else None
        if parsed is None or stem not in parsed:
            try:
                data = tomllib.loads(f.read_text(encoding="utf-8"))
            except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError):
                data = None
        if not (isinstance(data, dict) and data.get("sensitivity") == "public"):
            out.append(stem)
    return out


def check(root: Path, root_arg: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    cards = root / "cards"
    rules = Rules(load_toml(SHIPPED_RULES))
    parsed: dict = {}
    toml_lines: dict = {}
    names = sorted(p.name for p in cards.iterdir()) if cards.is_dir() else []
    stems = {n[: -len(CARD_SUFFIX)] for n in names if n.endswith(CARD_SUFFIX)}
    dumps = {n[:-4] for n in names if n.endswith(".nfc")}
    for n in names:
        p = cards / n
        if p.is_symlink() or not p.is_file():
            found.append((f"cards/{n}", 1, "CD1 unexpected file"))
        elif n.endswith(".nfc"):
            if n[:-4] not in stems:
                found.append((f"cards/{n}", 1, f"CD1 no {n[:-4]}{CARD_SUFFIX}"))
        elif n.endswith(CARD_SUFFIX):
            if n[: -len(CARD_SUFFIX)] not in dumps:
                found.append((f"cards/{n}", 1, f"CD1 no {n[: -len(CARD_SUFFIX)]}.nfc"))
        elif n not in ("README.md", KEY_FILE):
            found.append((f"cards/{n}", 1, "CD1 unexpected file"))
    for stem in sorted(stems):
        path = f"cards/{stem}{CARD_SUFFIX}"
        f = cards / (stem + CARD_SUFFIX)
        if f.is_symlink() or not f.is_file():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        toml_lines[stem] = _scan_lines(text)[0]
        d = cards / (stem + ".nfc")
        sectors = None
        if not d.is_symlink() and d.is_file():
            sectors = classic_sectors(
                d.read_text(encoding="utf-8", errors="replace"), rules
            )
        problems, data = check_card_file(text, stem, sectors)
        parsed[stem] = data
        found += [(path, ln, f"CD1 {msg}") for ln, msg in problems]
        if d.is_symlink() or not d.is_file():
            continue
        dump = d.read_text(encoding="utf-8", errors="replace")
        if not is_stripped(dump, rules):
            hit = _first_key_row(dump, rules)
            if hit:
                found.append(
                    (
                        f"cards/{stem}.nfc",
                        hit[0],
                        f"CD2 key bytes present in cards/{stem}.nfc ({hit[1]})",
                    )
                )
            else:
                found.append(
                    (
                        f"cards/{stem}.nfc",
                        1,
                        f"CD2 cards/{stem}.nfc is not a stripped dump",
                    )
                )
        want = data.get("sha256") if data else None
        if _ok(want, "sha256") and hashlib.sha256(d.read_bytes()).hexdigest() != want:
            line = toml_lines[stem].get(("", "sha256"), 1)
            found.append((path, line, f"CD3 sha256 mismatch for {stem}"))
    if stems or dumps or KEY_FILE in names:
        rel = f"cards/{KEY_FILE}"
        top = _git(root, "rev-parse", "--is-inside-work-tree")
        if top.returncode != 0 or top.stdout.strip() != "true":
            found.append(("cards", 1, f"CD4 {root_arg} is not a git work tree"))
        elif _git(root, "ls-files", "--error-unmatch", "--", rel).returncode == 0:
            found.append((rel, 1, f"CD4 {rel} is tracked"))
        elif _git(root, "check-ignore", "-q", "--", rel).returncode != 0:
            found.append((rel, 1, f"CD4 {rel} is not ignored"))
    found += check_release(root, cards, parsed, toml_lines)
    return found


def check_release(root, cards, parsed, toml_lines) -> list[tuple[str, int, str]]:
    found = []
    personal = personal_labels(cards, parsed) if cards.is_dir() else []

    def sens_line(x):
        return toml_lines.get(x, {}).get(("", "sensitivity"), 1)

    md = root / RELEASE
    if not md.is_file():
        return [
            (
                f"cards/{x}{CARD_SUFFIX}",
                sens_line(x),
                f"CD5 {RELEASE} is missing but {x} is personal",
            )
            for x in personal
        ]
    text = md.read_text(encoding="utf-8", errors="replace")
    block = _release_block(text)
    if block is None:
        return [(RELEASE, 1, f"CD5 {RELEASE} has no cards:begin / cards:end block")]
    lines, first = block
    listed = {}
    for i, raw in enumerate(lines):
        s = raw.strip()
        if s and s != "none":
            listed.setdefault(s[2:].strip() if s.startswith("- ") else s, first + i)
    want = {f"cards/{x}.nfc" for x in personal}
    for path, n in sorted(listed.items(), key=lambda kv: kv[1]):
        if path not in want:
            found.append(
                (RELEASE, n, f"CD5 {RELEASE} lists {path} which is not a personal card")
            )
    for x in personal:
        if f"cards/{x}.nfc" not in listed:
            found.append(
                (
                    f"cards/{x}{CARD_SUFFIX}",
                    sens_line(x),
                    f"CD5 personal card {x} is not listed in {RELEASE}",
                )
            )
    return found


def write_release(root: Path) -> int:
    """Rewrite only the text between the markers of docs/CARD_PRIVACY.md."""
    md = root / RELEASE
    text = md.read_bytes().decode("utf-8") if md.is_file() else ""
    if _release_block(text) is None:
        print(f"check_cards: {RELEASE} has no cards block", file=sys.stderr)
        return 2
    cards = root / "cards"
    names = personal_labels(cards) if cards.is_dir() else []
    body = "".join(f"- cards/{x}.nfc\n" for x in names) or "none\n"
    a = text.index(BEGIN) + len(BEGIN)
    md.write_bytes((text[:a] + "\n" + body + text[text.index(END) :]).encode("utf-8"))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False
    )
    ap.add_argument("--root", default=".", help="git work tree (default: .)")
    ap.add_argument(
        "--public-release", action="store_true", help="print the personal cards"
    )
    ap.add_argument(
        "--write", action="store_true", help="with --public-release: fill the list"
    )
    args = ap.parse_args(argv)
    if args.write and not args.public_release:
        print("check_cards: --write needs --public-release", file=sys.stderr)
        return 2
    root = Path(args.root)
    if not root.is_dir():
        print(f"check_cards: '{args.root}' is not a directory", file=sys.stderr)
        return 2
    if args.write:
        return write_release(root)
    if args.public_release:
        for x in personal_labels(root / "cards") if (root / "cards").is_dir() else []:
            print(f"cards/{x}.nfc")
        return 0
    found = sorted(check(root, args.root))
    for path, line, msg in found:
        print(f"{path}:{line}: {msg}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
