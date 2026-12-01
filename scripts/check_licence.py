#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that the tree is ready for GPL: licence text, headers, provenance, credits (L1..L8).

L1 `LICENSE` is the unmodified GPL-3.0 text and the README's `## Licence` section holds the
licence sentence; L2 every source, build and config file has exactly one SPDX line in its
first 10 lines, with the id its provenance row allows, and every other file is covered by a
`.reuse/dep5` stanza or a `<file>.license` sidecar (an SPDX line in such a file must be a GPL
id); L3 `docs/PROVENANCE.md` has a row per
source file, and every copied or derived file holds its upstream copyright lines and a
modification notice; L4 the crapto1 row names a compatible licence, its URL and commit;
L5 `CREDITS.md` and the fixtures README give credit; L6 `license_config.yml` accepts the GPL
ids and the copyright line; L7 every copyright line is ours or an upstream line of the
file's row; L8 `docs/THIRD_PARTY_LICENCES.md` has a zephyr-nfc-stack row naming Apache-2.0, no
longer says the tree may not be made public and names no path in a home directory. Files come from `git ls-files` in a work tree, from a directory walk
otherwise. The paths under `## Not covered` in the provenance file are skipped and shown by
`--list`. Output: `<path>:<line>: L<n> <message>`, sorted; exit 0 clean, 1 violations,
2 bad usage. The script never writes a file.
"""

import argparse
import fnmatch
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

GPL3_SHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
README_SENTENCE = (
    "GPL-3.0-or-later; files derived from GPL-3.0-only upstreams are GPL-3.0-only"
)
OURS = "Copyright 2026 Majid Ahmed"
MODIFIED = "Modified by Majid Ahmed, 2026"
OR_LATER = "GPL-3.0-or-later"
ONLY = "GPL-3.0-only"
# Licences a GPL-3.0 work may include (a fixed list).
COMPATIBLE = (
    "GPL-2.0-or-later",
    "LGPL-2.1-or-later",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "MIT",
    "Apache-2.0",
    "ISC",
    "Zlib",
    "CC0-1.0",
)
INLINE_EXT = (
    ".c .h .py .sh .cmake .yaml .yml .toml .conf .overlay .dts .dtsi .ld .dox".split()
)
INLINE_NAMES = ("CMakeLists.txt", ".clang-format", ".checkpatch.conf")
VERDICTS = ("copied", "derived", "names-only", "independent", "third-party")
CREDIT_PROJECTS = ("Flipper Zero", "Proxmark3", "Chameleon Ultra", "crapto1")
CREDIT_FIELDS = ("Licence", "URL", "Used")
STACK = ("zephyr-nfc-stack", "Apache-2.0")
OLD_GATE = "may not be made public"
HOME_PATH = re.compile(r"(?<![\w/])~/|/Users/|/home/")
SENTINEL = "no copyright line in upstream ("
FIXTURES_README = "mimc/tests/fixtures/README.md"
REPORT = "docs/THIRD_PARTY_LICENCES.md"
CONFIG = "license_config.yml"
DEP5 = ".reuse/dep5"
HEAD_LINES = 10
COPYRIGHT_LINES = 30
SPDX = re.compile(
    r"SPDX-License-" r"Identifier:\s*(\S+(?:\s+(?:AND|OR|WITH)\s+[^\s*]+)*)"
)
COPYRIGHT = re.compile(r"^\W*(Copyright\b.*?)\s*(\*/|-->)?\s*$")


def read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def tree_files(root):
    """The files to judge: tracked files in a git work tree, else every file under root."""
    if (root / ".git").exists():
        r = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=False
        )
        if r.returncode == 0:
            names = [x for x in r.stdout.decode().split("\0") if x]
            return sorted(x for x in names if (root / x).is_file())
    out = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        out += [(Path(base) / n).relative_to(root).as_posix() for n in names]
    return sorted(out)


def kind(rel, not_covered):
    """`not-covered`, `licence-text`, `inline` (needs its own SPDX line) or `data`."""
    name = rel.rsplit("/", 1)[-1]
    if any(rel.startswith(p) for p in not_covered):
        return "not-covered"
    if (
        re.match(r"LICEN[CS]E([-.].*)?$", name)
        or rel.startswith("LICENSES/")
        or rel == DEP5
        or name.endswith(".license")
    ):
        return "licence-text"
    if "/tests/data/" in "/" + rel:
        return "data"
    if (
        name in INLINE_NAMES
        or name.startswith("Kconfig")
        or name.endswith(tuple(INLINE_EXT))
    ):
        return "inline"
    return "data"


def sections(text):
    """Markdown `## ` sections: name -> list of (line number, line)."""
    out, name = {}, None
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("## "):
            name = line[3:].strip()
            out[name] = []
        elif name is not None:
            out[name].append((n, line))
    return out


def rows(lines):
    """The data rows of a pipe table: (line number, cells), header and rule skipped."""
    out = []
    for n, line in lines:
        if not line.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
            continue
        out.append((n, cells))
    return out[1:]


class Provenance:
    """The tables of docs/PROVENANCE.md."""

    def __init__(self, text):
        sec = sections(text or "")
        self.present = text is not None
        self.upstreams = {
            c[0]: (n, c) for n, c in rows(sec.get("Upstreams", [])) if len(c) >= 4
        }
        self.files = {
            c[0]: (n, c) for n, c in rows(sec.get("Files", [])) if len(c) >= 6
        }
        self.not_covered = [c[0] for _, c in rows(sec.get("Not covered", [])) if c[0]]

    def row(self, rel):
        return self.files.get(rel, (0, None))[1]


def split(cell, sep):
    return [x.strip() for x in cell.split(sep) if x.strip() and x.strip() != "-"]


def upstream_lines(cells):
    """The verbatim upstream copyright lines of a row (the sentinel is not a line)."""
    return [x for x in split(cells[5], "<br>") if not x.startswith(SENTINEL)]


def allowed_ids(cells):
    """The SPDX ids a file with this provenance row may carry."""
    if cells is None or cells[1] in ("names-only", "independent"):
        return (OR_LATER,)
    licences = split(cells[4], ";")
    if cells[1] == "third-party":
        return tuple(x for x in licences if x in COMPATIBLE + (OR_LATER,))
    if ONLY in licences:
        return (ONLY,)
    # A file that follows a permissive upstream keeps that licence next to ours.
    kept = [x for x in licences if x in COMPATIBLE]
    return (" AND ".join(kept + [OR_LATER]),)


def dep5_stanzas(text):
    """(patterns, has copyright, licence id, licence line number) per `Files:` stanza."""
    out = []
    pat, copy, lic, at, field = [], False, "", 0, ""
    for n, line in enumerate((text or "").splitlines() + [""], 1):
        if not line.strip():
            if pat:
                out.append((pat, copy, lic, at))
            pat, copy, lic, at, field = [], False, "", 0, ""
            continue
        m = re.match(r"([A-Za-z-]+):\s*(.*)$", line)
        field, value = (m.group(1), m.group(2)) if m else (field, line.strip())
        if field == "Files":
            pat += value.split()
        elif field == "Copyright" and value:
            copy = True
        elif field == "License" and m:
            lic, at = value.strip(), n
    return out


def check_l1(root, found):
    lic = root / "LICENSE"
    if not lic.is_file():
        found.append(("LICENSE", 1, "L1 LICENSE missing"))
    elif hashlib.sha256(lic.read_bytes()).hexdigest() != GPL3_SHA256:
        found.append(("LICENSE", 1, "L1 LICENSE is not the unmodified GPL-3.0 text"))
    body = "\n".join(
        x for _, x in sections(read(root / "README.md") or "").get("Licence", [])
    )
    if README_SENTENCE not in body:
        found.append(
            (
                "README.md",
                1,
                "L1 README has no licence sentence in a '## Licence' section",
            )
        )


def check_inline(root, rel, prov, found):
    """L2, L3 and L7 for one source, build or config file."""
    lines = (read(root / rel) or "").splitlines()
    cells = prov.row(rel)
    if cells is None:
        found.append((rel, 1, "L3 file not in the provenance table"))
    ids = [
        (n, m.group(1))
        for n, x in enumerate(lines[:HEAD_LINES], 1)
        if (m := SPDX.search(x))
    ]
    if not ids:
        found.append((rel, 1, "L2 no SPDX line"))
    elif len(ids) > 1:
        found.append((rel, ids[1][0], "L2 two SPDX lines"))
    elif ids[0][1] not in allowed_ids(cells):
        found.append((rel, ids[0][0], f"L2 id '{ids[0][1]}' not allowed here"))
    theirs = upstream_lines(cells) if cells else []
    third_party = bool(cells) and cells[1] == "third-party"
    ours = False
    for n, x in enumerate(lines[:COPYRIGHT_LINES], 1):
        m = COPYRIGHT.match(x)
        if not m:
            continue
        ours = True
        if not (m.group(1) == OURS and not third_party) and m.group(1) not in theirs:
            found.append((rel, n, f"L7 copyright line '{m.group(1)}'"))
    if not ours and not third_party:
        found.append((rel, 1, "L7 no copyright line"))
    if cells and cells[1] in ("copied", "derived"):
        text = "\n".join(lines)
        if any(x not in text for x in theirs):
            found.append((rel, 1, "L3 upstream copyright line missing"))
        if MODIFIED not in text:
            found.append((rel, 1, "L3 no modification notice"))


def check_data(root, files, stanzas, found):
    """L2 for data files: the last matching dep5 stanza, or a sidecar; `--list` notes."""
    notes = {}
    for _, _, lic, line in stanzas:
        if lic not in (OR_LATER, ONLY) + COMPATIBLE:
            found.append((DEP5, line, f"L2 id '{lic}' not allowed here"))
    for rel in files:
        head = (read(root / rel) or "").splitlines()[:HEAD_LINES]
        for n, x in enumerate(head, 1):
            m = SPDX.search(x)
            if m and m.group(1) not in (OR_LATER, ONLY):
                found.append((rel, n, f"L2 id '{m.group(1)}' not allowed here"))
        if (root / (rel + ".license")).is_file():
            notes[rel] = "sidecar"
            continue
        hit = [s for s in stanzas if any(fnmatch.fnmatchcase(rel, p) for p in s[0])]
        if hit and hit[-1][1] and hit[-1][2]:
            notes[rel] = "dep5:" + hit[-1][2]
        else:
            notes[rel] = "uncovered"
            found.append((rel, 1, "L2 data file not covered by dep5 or a sidecar"))
    return notes


def check_l3_l4(root, prov, rel_prov, found):
    if not prov.present:
        found.append((rel_prov, 1, "L3 provenance table missing"))
        return
    for rel, (n, c) in prov.files.items():
        if c[1] not in VERDICTS:
            found.append((rel_prov, n, f"L3 verdict '{c[1]}' unknown"))
        elif c[1] in ("copied", "derived", "third-party") and (
            not split(c[4], ";") or not split(c[5], "<br>")
        ):
            found.append((rel_prov, n, "L3 incomplete row"))
        if not (root / rel).is_file():
            found.append((rel_prov, n, "L3 row for a missing file"))
    n, up = prov.upstreams.get("crapto1", (1, None))
    used = any("crapto1" in split(c[2], ";") for _, c in prov.files.values())
    if up is None or not used:
        found.append((rel_prov, 1, "L4 crapto1 row missing"))
    elif up[1] not in (OR_LATER, ONLY) + COMPATIBLE:
        found.append(
            (rel_prov, n, f"L4 crapto1 licence '{up[1]}' is not GPL-3.0-compatible")
        )
    elif not up[2].startswith("http") or not re.fullmatch(r"[0-9a-f]{7,40}", up[3]):
        found.append((rel_prov, n, "L4 crapto1 row has no URL or commit"))


def check_l5(root, found):
    credit = read(root / "CREDITS.md")
    if credit is None:
        credit = read(root / "NOTICE") or ""
    lines = credit.splitlines()
    heads = [n for n, x in enumerate(lines) if x.startswith("## ")] + [len(lines)]
    for name in CREDIT_PROJECTS:
        at = next((n for n in heads[:-1] if lines[n][3:].startswith(name)), None)
        if at is None:
            found.append(("CREDITS.md", 1, f"L5 {name} missing from CREDITS"))
            continue
        body = lines[at : heads[heads.index(at) + 1]]
        for field in CREDIT_FIELDS:
            if not any(re.match(rf"\W*{field}:\s*\S", x) for x in body):
                found.append(
                    (
                        "CREDITS.md",
                        at + 1,
                        f"L5 {name} has no '{field}:' line in CREDITS",
                    )
                )
    if "Flipper Zero" not in "\n".join(
        x for _, x in sections(read(root / FIXTURES_README) or "").get("Credits", [])
    ):
        found.append((FIXTURES_README, 1, "L5 fixtures README has no credit"))


def check_l6(root, found):
    text = read(root / CONFIG) or ""
    low = text.lower()
    for lic in (OR_LATER, ONLY):
        if not re.search(rf"(?m)^\s*(main:|-)\s*{re.escape(lic.lower())}\s*$", low):
            found.append((CONFIG, 1, f"L6 {CONFIG} does not allow '{lic}'"))
    if not re.search(rf'(?m)^\s*line:\s*"{re.escape(OURS)}"\s*$', text):
        found.append((CONFIG, 1, f"L6 {CONFIG} does not name the copyright line"))


def check_l8(root, found):
    text = read(root / REPORT)
    if text is None:
        found.append((REPORT, 1, "L8 report missing"))
        return
    lines = text.splitlines()
    for n, x in enumerate(lines, 1):
        if OLD_GATE in x:
            found.append((REPORT, n, "L8 says the tree may not be made public"))
        if HOME_PATH.search(x):
            found.append((REPORT, n, "L8 names a path in a home directory"))
    mod, lic = STACK
    hit = [
        (n, x)
        for n, x in enumerate(lines, 1)
        if x.startswith("|") and x.strip("| ").split("|")[0].strip(" `").startswith(mod)
    ]
    if not hit:
        found.append((REPORT, 1, f"L8 no row for {mod}"))
    elif lic not in hit[0][1]:
        found.append((REPORT, hit[0][0], f"L8 {mod} row lacks '{lic}'"))


def check(root, rel_prov):
    """Every violation as (path, line, message), and the `--list` note of every file."""
    found, notes = [], {}
    prov = Provenance(read(root / rel_prov))
    data = []
    for rel in tree_files(root):
        k = kind(rel, prov.not_covered)
        if k == "inline":
            check_inline(root, rel, prov, found)
            ids = SPDX.findall(
                "\n".join((read(root / rel) or "").splitlines()[:HEAD_LINES])
            )
            notes[rel] = ids[0] if ids else "none"
        elif k == "data":
            data.append(rel)
        else:
            notes[rel] = k
    notes.update(check_data(root, data, dep5_stanzas(read(root / DEP5)), found))
    check_l1(root, found)
    check_l3_l4(root, prov, rel_prov, found)
    check_l5(root, found)
    check_l6(root, found)
    check_l8(root, found)
    return found, notes


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False
    )
    ap.add_argument("--root", default=".", help="the tree to check (default: .)")
    ap.add_argument(
        "--provenance",
        default="docs/PROVENANCE.md",
        help="the provenance file, under the root",
    )
    ap.add_argument(
        "--list", action="store_true", help="print every file with the id found"
    )
    args = ap.parse_args(argv)
    root = Path(args.root)
    if not root.is_dir():
        print(f"check_licence: '{args.root}' is not a directory", file=sys.stderr)
        return 2
    found, notes = check(root, args.provenance)
    if args.list:
        for rel in sorted(notes):
            print(f"{rel} {notes[rel]}")
        return 1 if found else 0
    for path, line, msg in sorted(found):
        print(f"{path}:{line}: {msg}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
