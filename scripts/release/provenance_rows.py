#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bring the Files table of docs/PROVENANCE.md in line with the tree.

Adds an `independent` row for every source, build and config file that has none, and drops
the rows of files that are gone. Existing rows are never changed or moved. Review each added row: a
new file that follows an upstream needs its verdict, upstream and copyright lines by hand
(`scripts/check_licence.py`, rules L2 and L3). Then run `relicense.py` for the headers.
Exit 0; prints the paths added and removed.
"""

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_licence as cl  # noqa: E402

COUNTS = re.compile(
    r"\(\d+ files: copied \d+, derived \d+, names-only \d+,(\s+)independent \d+\)"
)


def update(root, rel_prov):
    """Rewrite the provenance file; return (added, removed) path lists."""
    path = root / rel_prov
    lines = path.read_text().split("\n")
    prov = cl.Provenance("\n".join(lines))
    start = lines.index("## Files")
    table = [n for n in range(start, len(lines)) if lines[n].startswith("|")]
    end = next(
        (n for n in range(start + 1, len(lines)) if lines[n].startswith("## ")),
        len(lines),
    )
    table = [n for n in table if n < end]
    first, last = table[2], table[-1]
    want = [f for f in cl.tree_files(root) if cl.kind(f, prov.not_covered) == "inline"]
    block = lines[first : last + 1]
    name = [x.strip("| ").split("|")[0].strip(" `") for x in block]
    added = [f for f in want if f not in name]
    removed = [f for f in name if f not in want]
    block = [x for x, f in zip(block, name) if f in want]
    name = [f for f in name if f in want]
    # Each new row goes before the first row that sorts after it: a sorted table stays sorted.
    for f in added:
        at = next((n for n, g in enumerate(name) if g > f), len(name))
        name.insert(at, f)
        block.insert(at, f"| `{f}` | independent | - | - | - | - |")
    lines[first : last + 1] = block
    text = "\n".join(lines)
    kinds = [c[1] for _, c in cl.Provenance(text).files.values()]
    text = COUNTS.sub(
        lambda m: (
            f"({len(kinds)} files: copied {kinds.count('copied')}, "
            f"derived {kinds.count('derived')}, names-only {kinds.count('names-only')},"
            f"{m.group(1)}independent {kinds.count('independent')})"
        ),
        text,
    )
    if added or removed or text != path.read_text():
        path.write_text(text)
    return added, removed


def cli(tool, doc, action, argv):
    """The command line both release tools share: `action(root, provenance)` -> lines."""
    ap = argparse.ArgumentParser(description=doc.splitlines()[0], allow_abbrev=False)
    ap.add_argument("--root", default=".", help="the tree (default: .)")
    ap.add_argument("--provenance", default="docs/PROVENANCE.md", help="under the root")
    args = ap.parse_args(argv)
    if not (Path(args.root) / args.provenance).is_file():
        print(f"{tool}: no '{args.provenance}' under '{args.root}'", file=sys.stderr)
        return 2
    for line in action(Path(args.root), args.provenance):
        print(line)
    return 0


def rows_action(root, rel_prov):
    added, removed = update(root, rel_prov)
    return [f"added {f}" for f in added] + [f"removed {f}" for f in removed]


def main(argv=None):
    return cli("provenance_rows", __doc__, rows_action, argv)


if __name__ == "__main__":
    sys.exit(main())
