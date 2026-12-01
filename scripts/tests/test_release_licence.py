# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/release/provenance_rows.py and relicense.py: a new file gets its
provenance row and its header, and the tree then passes scripts/check_licence.py.

The trees come from `tree()` of test_check_licence.py (a minimal passing tree).
"""

import hashlib
import inspect
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_licence  # noqa: E402
import check_release_tree  # noqa: E402
import provenance_rows  # noqa: E402
import relicense  # noqa: E402
from test_check_licence import (  # noqa: E402
    BLA,
    CRYPTO_C,
    DES_C,
    DES_ROW,
    FILES,
    MOD,
    OURS,
    OWN_C,
    PROV,
    TAG,
    prov,
    tree,
)

REPO = Path(__file__).resolve().parents[2]
ROW = "| `{}` | independent | - | - | - | - |"
COUNT = "(4 files: copied 0, derived 2, names-only 0,\nindependent 2)\n\n"


def check(tmp, capsys):
    rc = check_licence.main(["--root", str(tmp)])
    return rc, capsys.readouterr().out.splitlines()


def test_new_files_get_rows_and_headers(tmp_path, capsys):
    new = {
        "mimc/src/new.c": "int n;\n",
        "samples/a/prj.conf": "CONFIG_X=y\n",
        "samples/a/build.sh": "#!/bin/sh\n# runs it\necho x\n",
    }
    tree(tmp_path, new)
    assert provenance_rows.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines() == [f"added {f}" for f in sorted(new)]
    rows = (tmp_path / PROV).read_text().splitlines()
    at = rows.index(ROW.format("mimc/src/new.c"))
    assert rows[at + 1].startswith(
        "| mimc/src/own.c |"
    )  # before the first row sorting after it
    assert (
        ROW.format("samples/a/prj.conf") in rows
        and ROW.format("samples/a/build.sh") in rows
    )
    assert relicense.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines() == [f"changed {f}" for f in sorted(new)]
    assert (tmp_path / "mimc/src/new.c").read_text() == (
        f"/*\n * {OURS}\n * {TAG} GPL-3.0-or-later\n */\n\nint n;\n"
    )
    assert (tmp_path / "samples/a/prj.conf").read_text() == (
        f"# {OURS}\n# {TAG} GPL-3.0-or-later\n\nCONFIG_X=y\n"
    )
    assert (tmp_path / "samples/a/build.sh").read_text() == (
        f"#!/bin/sh\n# {OURS}\n# {TAG} GPL-3.0-or-later\n#\n# runs it\necho x\n"
    )
    assert check(tmp_path, capsys) == (0, [])


def test_both_tools_change_nothing_on_a_passing_tree(tmp_path, capsys):
    tree(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert provenance_rows.main(["--root", str(tmp_path)]) == 0
    assert relicense.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out == ""
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_row_of_a_removed_file_is_dropped_and_others_kept(tmp_path, capsys):
    tree(tmp_path)
    kept = [
        x
        for x in (tmp_path / PROV).read_text().splitlines()
        if "mimc/src/own.c" not in x
    ]
    (tmp_path / "mimc/src/own.c").unlink()
    assert provenance_rows.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines() == ["removed mimc/src/own.c"]
    assert (tmp_path / PROV).read_text().splitlines() == kept
    assert check(tmp_path, capsys) == (0, [])


def test_count_sentence_is_refreshed(tmp_path, capsys):
    tree(tmp_path, {"mimc/src/new.c": OWN_C})
    p = tmp_path / PROV
    stale = "(9 files: copied 9, derived 9, names-only 9,\nindependent 9)\n\n"
    p.write_text(p.read_text().replace("## Files\n\n", "## Files\n\n" + stale))
    assert provenance_rows.main(["--root", str(tmp_path)]) == 0
    capsys.readouterr()
    assert (
        "## Files\n\n"
        + COUNT.replace("(4", "(5").replace("independent 2", "independent 3")
        in p.read_text()
    )


def test_old_headers_are_corrected_by_the_row(tmp_path, capsys):
    apache = OWN_C.replace("GPL-3.0-or-later", "Apache-2.0").replace(
        OURS, "Copyright (c) 2026"
    )
    bare = f"# {TAG} Apache-2.0\nimport os\n"
    derived = CRYPTO_C.replace("GPL-3.0-only", "Apache-2.0").replace(
        OURS, "Copyright (c) 2026"
    )
    tree(
        tmp_path,
        {
            "mimc/src/own.c": apache,
            "mimc/src/util/mimc_crypto1.c": derived,
            "scripts/x.py": bare,
        },
    )
    assert provenance_rows.main(["--root", str(tmp_path)]) == 0
    assert relicense.main(["--root", str(tmp_path)]) == 0
    capsys.readouterr()
    assert (tmp_path / "mimc/src/own.c").read_text() == OWN_C
    assert (tmp_path / "mimc/src/util/mimc_crypto1.c").read_text() == CRYPTO_C
    assert (
        BLA in CRYPTO_C and MOD in CRYPTO_C
    )  # the upstream line and the notice are untouched
    assert (
        tmp_path / "scripts/x.py"
    ).read_text() == f"# {OURS}\n# {TAG} GPL-3.0-or-later\nimport os\n"
    assert check(tmp_path, capsys) == (0, [])


def test_apache_derived_header_is_kept_and_completed(tmp_path, capsys):
    """relicense.py keeps the two-id line of an Apache-derived file and fixes a GPL-only one."""
    one = DES_C.replace("Apache-2.0 AND GPL-3.0-or-later", "GPL-3.0-or-later")
    tree(tmp_path, {PROV: prov(FILES + [DES_ROW]), "mimc/src/util/mimc_des.c": one})
    assert relicense.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines() == ["changed mimc/src/util/mimc_des.c"]
    assert (tmp_path / "mimc/src/util/mimc_des.c").read_text() == DES_C
    assert relicense.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out == ""
    assert check(tmp_path, capsys) == (0, [])


def test_third_party_file_is_left_alone(tmp_path, capsys):
    text = f"/*\n * Copyright (c) Vendor\n * {TAG} BSD-3-Clause\n */\nint v;\n"
    tree(tmp_path, {"mimc/src/vendor.c": text})
    p = tmp_path / PROV
    row = "| `mimc/src/vendor.c` | third-party | Vendor | `v.c` | BSD-3-Clause | Copyright (c) Vendor |"
    own = "| mimc/src/own.c | independent | - | - | - | - |"
    assert own in p.read_text()
    p.write_text(p.read_text().replace(own, own + "\n" + row))
    assert provenance_rows.main(["--root", str(tmp_path)]) == 0
    assert relicense.main(["--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out == ""
    assert (tmp_path / "mimc/src/vendor.c").read_text() == text


def test_missing_provenance_is_bad_usage(tmp_path, capsys):
    assert provenance_rows.main(["--root", str(tmp_path)]) == 2
    assert relicense.main(["--root", str(tmp_path)]) == 2
    assert capsys.readouterr().out == ""


def _shipped_copy(dest):
    """Copy the tracked files the release ships (scripts/release/manifest.toml) to dest."""
    manifest = check_release_tree.load_manifest(check_release_tree.DEFAULT_MANIFEST)
    for rel in check_release_tree.tracked(REPO):
        src = REPO / rel
        if (
            not src.is_file()
            or rel.split("/", 1)[0] not in manifest["ship"]
            or check_release_tree.excluded_by(rel, manifest)
        ):
            continue
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest / rel)
    return dest


def test_script_entries_on_the_repository_change_nothing(tmp_path):
    """The shipped tree is in step: both tools, run as scripts on a copy of it, print nothing
    and change no file. They never run on the repository itself."""
    root = _shipped_copy(tmp_path / "tree")
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    for name in ("provenance_rows.py", "relicense.py"):
        r = subprocess.run(
            [
                sys.executable,
                str(REPO / "scripts" / "release" / name),
                "--root",
                str(root),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert (r.returncode, r.stdout) == (0, ""), name
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before

def _tracked_digest():
    """sha256 of every tracked file of the repository, by path."""
    names = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode().split("\0")
    return {
        n: hashlib.sha256((REPO / n).read_bytes()).hexdigest()
        for n in names
        if n and (REPO / n).is_file()
    }


def test_the_script_entry_test_leaves_the_repository_unchanged(tmp_path):
    """The check above never writes to the repository: docs/PROVENANCE.md and every other
    tracked file are byte for byte the same after it, pass or fail."""
    before = _tracked_digest()
    entry = test_script_entries_on_the_repository_change_nothing
    try:
        if inspect.signature(entry).parameters:
            entry(tmp_path)
        else:
            entry()
    except AssertionError:
        pass
    after = _tracked_digest()
    assert after["docs/PROVENANCE.md"] == before["docs/PROVENANCE.md"]
    assert [n for n in before if after.get(n) != before[n]] == []
