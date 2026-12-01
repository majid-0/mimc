# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/release/archive.sh (bundle, zip, checksums, the built-in restore test)."""

import hashlib
import subprocess
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "release" / "archive.sh"
EXCLUDED = ["docs/refactor/a.md", "docs/refactor/sub/b.md", "cards/tag9.nfc"]


def git(cwd, *args):
    return subprocess.run(
        ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def write(root, rel, body):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)


def make_repo(tmp):
    """Two commits on main, a side branch, a tag, an excluded dir, untracked files."""
    r = tmp / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    write(r, ".gitignore", "cards/keys.local.toml\n")
    write(r, "README.md", "# r\n")
    write(r, "docs/refactor/a.md", "old a\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "one")
    git(r, "tag", "v0")
    git(r, "branch", "side")
    write(r, "docs/refactor/sub/b.md", "old b\n")
    write(r, "cards/tag9.nfc", "Filetype: fake\n")
    write(r, "mimc/a.c", "int a;\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "two")
    write(r, "cards/keys.local.toml", "fake = 1\n")
    write(r, "docs/refactor/untracked-note.md", "note\n")
    paths = tmp / "paths.txt"
    paths.write_text("\n".join(EXCLUDED) + "\n")
    return r, paths


def run(cwd, *args):
    return subprocess.run(
        ["bash", str(SCRIPT), *map(str, args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def archive(tmp, *extra):
    r, paths = make_repo(tmp)
    out = tmp / "out"
    res = run(r, out, "--name", "t", "--paths-from", paths, *extra)
    assert res.returncode == 0, res.stderr
    return r, out, res


def test_bundle_restores_every_ref(tmp_path):
    r, out, _ = archive(tmp_path)
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--mirror", str(out / "t-history.bundle"), str(clone)],
        check=True,
    )
    assert git(clone, "rev-parse", "refs/heads/main") == git(r, "rev-parse", "HEAD")
    assert git(clone, "rev-list", "--all", "--count") == git(
        r, "rev-list", "--all", "--count"
    )
    assert git(clone, "rev-parse", "refs/heads/side") == git(r, "rev-parse", "side")
    assert git(clone, "rev-parse", "refs/tags/v0") == git(r, "rev-parse", "v0")
    info = (out / "t-archive.txt").read_text().splitlines()
    assert info[0] == f"commit {git(r, 'rev-parse', 'HEAD')}"
    assert info[1] == "refs 3"
    assert info[2] == "commits 2"
    assert info[3] == "repo_files 3"


def test_zip_holds_exactly_the_excluded_tracked_files(tmp_path):
    r, out, res = archive(tmp_path)
    with zipfile.ZipFile(out / "t-excluded.zip") as z:
        names = sorted(n for n in z.namelist() if not n.endswith("/"))
        assert names == sorted(EXCLUDED)
        for n in names:
            assert (
                z.read(n)
                == subprocess.run(
                    ["git", "-C", str(r), "show", f"HEAD:{n}"],
                    capture_output=True,
                    check=True,
                ).stdout
            )
    assert (out / "t-excluded.paths").read_text() == "".join(
        f"{p}\n" for p in sorted(EXCLUDED)
    )
    assert res.stdout.splitlines()[-1] == f"archive: restore test ok ({out.resolve()})"


def test_tickets_dir_is_added_under_tickets(tmp_path):
    tick = tmp_path / "tick"
    write(tick, "README.md", "rules\n")
    write(tick, "tickets/T-1.md", "ticket\n")
    write(tick, ".git/config", "not archived\n")
    _, out, _ = archive(tmp_path, "--tickets", tick)
    with zipfile.ZipFile(out / "t-excluded.zip") as z:
        names = sorted(
            n for n in z.namelist() if n.startswith("tickets/") and not n.endswith("/")
        )
        assert names == ["tickets/README.md", "tickets/tickets/T-1.md"]
        assert z.read("tickets/tickets/T-1.md") == b"ticket\n"
    assert (out / "t-archive.txt").read_text().splitlines()[4] == "tickets_files 2"


def test_untracked_and_key_files_never_archived(tmp_path):
    _, out, _ = archive(tmp_path)
    with zipfile.ZipFile(out / "t-excluded.zip") as z:
        names = z.namelist()
    assert "cards/keys.local.toml" not in names
    assert "docs/refactor/untracked-note.md" not in names
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--mirror", str(out / "t-history.bundle"), str(clone)],
        check=True,
    )
    every = subprocess.run(
        ["git", "-C", str(clone), "log", "--all", "--name-only", "--format="],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert "cards/keys.local.toml" not in every
    assert "docs/refactor/untracked-note.md" not in every


def test_key_file_in_the_list_is_refused(tmp_path):
    r, paths = make_repo(tmp_path)
    paths.write_text("cards/keys.local.toml\n")
    res = run(r, tmp_path / "out", "--paths-from", paths)
    assert res.returncode == 2
    assert not (tmp_path / "out").exists()


def test_refuses_outdir_in_tree_or_not_empty(tmp_path):
    r, paths = make_repo(tmp_path)
    inside = r / "archive-out"
    res = run(r, inside, "--paths-from", paths)
    assert res.returncode == 2
    assert res.stderr.startswith("archive: ") and "inside the work tree" in res.stderr
    assert not inside.exists()
    full = tmp_path / "full"
    full.mkdir()
    (full / "x").write_text("keep\n")
    res = run(r, full, "--paths-from", paths)
    assert res.returncode == 2
    assert res.stderr == f"archive: {full} is not empty\n"
    assert sorted(p.name for p in full.iterdir()) == ["x"]


def test_sha256sums_match(tmp_path):
    r, out, _ = archive(tmp_path)
    ok = subprocess.run(
        ["shasum", "-a", "256", "-c", "SHA256SUMS"],
        cwd=out,
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0
    listed = sorted(
        line.split("  ", 1)[1] for line in (out / "SHA256SUMS").read_text().splitlines()
    )
    assert listed == [
        "t-archive.txt",
        "t-excluded.paths",
        "t-excluded.zip",
        "t-history.bundle",
    ]
    res = run(r, "--verify", out, "--name", "t")
    assert res.returncode == 0, res.stderr
    z = out / "t-excluded.zip"
    data = bytearray(z.read_bytes())
    data[len(data) // 2] ^= 0xFF
    z.write_bytes(bytes(data))
    res = run(r, "--verify", out, "--name", "t")
    assert res.returncode == 1
    assert res.stderr == "archive: FAIL SHA256SUMS\n"


def test_verify_catches_a_zip_member_that_differs_from_git(tmp_path):
    r, out, _ = archive(tmp_path)
    z = out / "t-excluded.zip"
    with zipfile.ZipFile(z, "a") as zz:
        zz.writestr("docs/refactor/extra.md", "not in git\n")
    sums = out / "SHA256SUMS"
    lines = []
    for line in sums.read_text().splitlines():
        h, name = line.split("  ", 1)
        if name == "t-excluded.zip":
            h = hashlib.sha256(z.read_bytes()).hexdigest()
        lines.append(f"{h}  {name}")
    sums.write_text("\n".join(lines) + "\n")
    res = run(r, "--verify", out, "--name", "t")
    assert res.returncode == 1
    assert "archive: FAIL zip members differ from t-excluded.paths\n" in res.stderr


def test_linked_worktree_head_is_kept(tmp_path):
    """A linked work tree's detached HEAD is a bundle head outside refs/: kept as a commit."""
    r, paths = make_repo(tmp_path)
    wt = tmp_path / "wt"
    git(r, "worktree", "add", "-q", "--detach", str(wt))
    write(wt, "only-here.md", "x\n")
    git(wt, "add", "-A")
    git(wt, "commit", "-q", "-m", "detached")
    detached = git(wt, "rev-parse", "HEAD")
    out = tmp_path / "out"
    res = run(r, out, "--name", "t", "--paths-from", paths)
    assert res.returncode == 0, res.stderr
    assert (out / "t-archive.txt").read_text().splitlines()[1:3] == [
        "refs 3",
        "commits 3",
    ]
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "-q", "--mirror", str(out / "t-history.bundle"), str(clone)],
        check=True,
    )
    assert git(clone, "cat-file", "-t", detached) == "commit"
