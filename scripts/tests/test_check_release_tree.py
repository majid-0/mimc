# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_release_tree.py (R1..R4, `--list-excluded`, usage errors)."""

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_release_tree.py"
MANIFEST = REPO / "scripts" / "release" / "manifest.toml"
EXCLUDES = tomllib.loads(MANIFEST.read_text())["exclude"]


def tree(tmp, files):
    for rel, body in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            p.write_bytes(body)
        else:
            p.write_text(body)
    return tmp


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
    )


def git(cwd, *args):
    subprocess.run(
        ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
    )


def sample_path(pattern):
    """A concrete file path under a manifest pattern."""
    p = pattern
    if p.startswith("**/"):
        p = "scripts/" + p[3:]
    if p.endswith("/**"):
        p = p[:-3] + "/f.txt"
    return p.replace("*", "x")


def test_clean_tree_exit_0(tmp_path):
    tree(
        tmp_path,
        {
            "README.md": "# mimc\n",
            "LICENSE": "text\n",
            "mimc/a.c": "int a;\n",
            "docs/ARCHITECTURE.md": "# Architecture\n",
        },
    )
    r = run("--root", tmp_path)
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")


@pytest.mark.parametrize("exclude", EXCLUDES, ids=[e["path"] for e in EXCLUDES])
def test_r1_each_excluded_pattern(tmp_path, exclude):
    rel = sample_path(exclude["path"])
    tree(tmp_path, {"README.md": "# mimc\n", rel: "x\n"})
    if "__pycache__" in rel:  # the walk skips caches: only a tracked one is reported
        git(tmp_path, "init", "-q")
        git(tmp_path, "add", "-f", "-A")
    r = run("--root", tmp_path)
    assert r.returncode == 1
    assert r.stdout == f"{rel}: R1 excluded by '{exclude['path']}' ({exclude['why']})\n"


def test_r2_unknown_top_level(tmp_path):
    tree(tmp_path, {"README.md": "# mimc\n", "notes/x.md": "n\n", "TODO.txt": "t\n"})
    r = run("--root", tmp_path)
    assert r.returncode == 1
    assert r.stdout == (
        "TODO.txt: R2 top-level entry not in the manifest\n"
        "notes: R2 top-level entry not in the manifest\n"
    )


def test_r3_large_file(tmp_path):
    tree(
        tmp_path,
        {
            "mimc/big.bin": b"\1" * (1025 * 1024),
            "mimc/limit.bin": b"\1" * (1024 * 1024),
        },
    )
    r = run("--root", tmp_path)
    assert r.returncode == 1
    assert r.stdout == "mimc/big.bin: R3 1025 KiB over the limit\n"


def test_r4_dead_reference(tmp_path):
    tree(
        tmp_path,
        {
            "README.md": "# mimc\nSee docs/refactor/plan.md.\nAnd `docs/specs/x.md`.\n"
            "Not a hit: mydocs/refactor/y, docs/refactored.\n"
        },
    )
    r = run("--root", tmp_path)
    assert r.returncode == 1
    assert r.stdout == (
        "README.md:2: R4 mentions an excluded path 'docs/refactor'\n"
        "README.md:3: R4 mentions an excluded path 'docs/specs'\n"
    )


def test_list_excluded_matches_git(tmp_path):
    tree(
        tmp_path,
        {
            "README.md": "# mimc\n",
            "mimc/a.c": "int a;\n",
            "docs/refactor/plan.md": "p\n",
            ".github/workflows/ci.yml": "on: push\n",
            "docs/specs/s.md": "s\n",
        },
    )
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    tree(
        tmp_path, {"docs/refactor/untracked.md": "u\n", "cards/keys.local.toml": "k\n"}
    )
    r = run("--root", tmp_path, "--list-excluded")
    assert (r.returncode, r.stderr) == (0, "")
    assert (
        r.stdout == ".github/workflows/ci.yml\ndocs/refactor/plan.md\ndocs/specs/s.md\n"
    )


def test_git_tree_ignores_untracked_output(tmp_path):
    tree(tmp_path, {"README.md": "# mimc\n"})
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    tree(tmp_path, {"scripts/__pycache__/x.pyc": b"\0", "build-x/y": "b\n"})
    r = run("--root", tmp_path)
    assert (r.returncode, r.stdout) == (0, "")


def test_main_is_clean():
    r = run("--root", REPO)
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")


REMOVED_DIRS = (
    "docs/refactor",
    "docs/specs",
    "docs/datasheets",
    "docs/_build",
    ".github",
)


def test_removed_paths_are_gone():
    assert [d for d in REMOVED_DIRS if (REPO / d).exists()] == []
    if not (REPO / ".git").exists():
        pytest.skip("no git history: the tracked-path half needs git ls-files")
    r = subprocess.run(
        ["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True, check=True
    )
    prefixes = tuple(d + "/" for d in REMOVED_DIRS)
    assert [p for p in r.stdout.splitlines() if p.startswith(prefixes)] == []


MANIFEST_DATA = tomllib.loads(MANIFEST.read_text())
ALLOW = {a["path"] for a in MANIFEST_DATA["r4_allow"]}
LINK_DIRS = [e["path"][:-3] for e in MANIFEST_DATA["exclude"] if e.get("link")]
S14 = next(
    r["pattern"]
    for r in tomllib.loads((REPO / "scripts" / "stale_rules.toml").read_text())["rule"]
    if r["id"] == "S14"
)


def shipped_text_files():
    """The tracked files in a git work tree, else every file of the (exported) tree."""
    if (REPO / ".git").exists():
        r = subprocess.run(
            ["git", "-C", str(REPO), "ls-files"],
            capture_output=True,
            text=True,
            check=True,
        )
        files = r.stdout.splitlines()
    else:
        files = [
            p.relative_to(REPO).as_posix()
            for p in REPO.rglob("*")
            if p.is_file() and not {"__pycache__", ".pytest_cache"} & set(p.parts)
        ]
    for rel in sorted(files):
        if rel in ALLOW:
            continue
        data = (REPO / rel).read_bytes() if (REPO / rel).is_file() else b""
        if b"\0" not in data:
            yield rel, data.decode(errors="ignore")


def test_no_reference_to_removed_paths():
    """No shipped file names an excluded document directory (the manifest's `link` paths)
    or a dropped document by name (the S14 pattern); works with or without history."""
    assert LINK_DIRS == ["docs/refactor", "docs/specs", "docs/datasheets", ".github"]
    r = run("--root", REPO)
    assert [line for line in r.stdout.splitlines() if ": R4 " in line] == []
    dirs = re.compile(
        "|".join(r"(?<![\w.-])" + re.escape(d) + r"(?![\w-])" for d in LINK_DIRS)
    )
    dropped = re.compile(S14)
    hits = [
        f"{rel}:{n}"
        for rel, text in shipped_text_files()
        for n, line in enumerate(text.splitlines(), 1)
        if dirs.search(line) or dropped.search(line)
    ]
    assert hits == []


def test_bad_usage_exit_2(tmp_path):
    r = run("--root", "/nonexistent")
    assert r.returncode == 2
    assert r.stdout == ""
    assert r.stderr == "check_release_tree: '/nonexistent' is not a directory\n"
    bad = tmp_path / "m.toml"
    bad.write_text("max_file_kb = 1\nship = []\nbogus = 1\n")
    r = run("--root", tmp_path, "--manifest", bad)
    assert r.returncode == 2
    assert r.stdout == ""
    assert r.stderr == "check_release_tree: manifest: unknown key 'bogus'\n"
    assert "Traceback" not in r.stderr


def test_walk_ignores_python_caches(tmp_path):
    tree(
        tmp_path,
        {
            "README.md": "# mimc\n",
            "scripts/__pycache__/x.pyc": b"\0",
            ".pytest_cache/v/cache": "x\n",
            "scripts/tests/.pytest_cache/README.md": "x\n",
        },
    )
    r = run("--root", tmp_path)
    assert (r.returncode, r.stdout) == (0, "")
