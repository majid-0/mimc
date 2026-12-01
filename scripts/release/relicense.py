#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Give every source, build and config file its SPDX line and our copyright line.

The id of a file comes from its row in docs/PROVENANCE.md (run `provenance_rows.py` first).
A file with an SPDX line gets the id corrected and a holder-less copyright line completed
with the holder; a file with an SPDX line and no copyright line gets ours above it; a file
with no header gets both lines in its comment syntax. Header lines only: upstream copyright
lines and modification notices are never touched. Running it twice changes nothing.
Exit 0; prints the paths changed.
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_licence as cl  # noqa: E402
from provenance_rows import cli  # noqa: E402

TAG = "SPDX-License-" + "Identifier:"
C_STYLE = (".c", ".h", ".overlay", ".dts", ".dtsi", ".ld", ".dox")
HOLDERLESS = "Copyright (c) 2026"


def new_header(rel, lines, want):
    """Insert a two-line header in the file's comment syntax, below a shebang."""
    c_style = rel.endswith(C_STYLE)
    if c_style:
        new = ["/*", f" * {cl.OURS}", f" * {TAG} {want}", " */"]
    else:
        new = [f"# {cl.OURS}", f"# {TAG} {want}"]
    pos = 1 if lines and lines[0].startswith("#!") else 0
    if pos < len(lines) and lines[pos].strip():
        new.append("#" if lines[pos].startswith("#") and not c_style else "")
    lines[pos:pos] = new


def fix(rel, text, want):
    """The text of one file with its header corrected."""
    lines = text.split("\n")
    at = next((n for n, x in enumerate(lines[: cl.HEAD_LINES]) if TAG in x), None)
    if at is None:
        new_header(rel, lines, want)
        return "\n".join(lines)
    found = cl.SPDX.search(lines[at]).group(1)
    lines[at] = lines[at].replace(found, want, 1)
    marks = [
        n for n, x in enumerate(lines[: cl.COPYRIGHT_LINES]) if cl.COPYRIGHT.match(x)
    ]
    ours = [
        n
        for n in marks
        if cl.COPYRIGHT.match(lines[n]).group(1) in (HOLDERLESS, cl.OURS)
    ]
    for n in ours:
        lines[n] = lines[n].replace(HOLDERLESS, cl.OURS)
    if not ours:
        lines.insert(at, re.sub(re.escape(TAG) + r"\s*\S+", cl.OURS, lines[at]))
    return "\n".join(lines)


def run(root, rel_prov):
    """Rewrite the files that need it; return their paths."""
    prov = cl.Provenance(cl.read(root / rel_prov))
    changed = []
    for rel in cl.tree_files(root):
        cells = prov.row(rel)
        if cl.kind(rel, prov.not_covered) != "inline" or (
            cells and cells[1] == "third-party"
        ):
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        new = fix(rel, text, cl.allowed_ids(cells)[0])
        if new != text:
            (root / rel).write_text(new)
            changed.append(rel)
    return changed


def main(argv=None):
    return cli(
        "relicense", __doc__, lambda r, p: [f"changed {f}" for f in run(r, p)], argv
    )


if __name__ == "__main__":
    sys.exit(main())
