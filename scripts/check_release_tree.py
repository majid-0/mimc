#!/usr/bin/env python3
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a tree against the release manifest (R1..R4).

R1 a file matches an `[[exclude]]` path of `scripts/release/manifest.toml`; R2 a top-level entry
the manifest's `ship` list does not name; R3 a file larger than `max_file_kb`; R4 a text file
names an excluded document directory (an `[[exclude]]` with `link = true`): a dead link in the
release. In a git work tree only the tracked files count (ignored build output does not); any
other directory, such as an exported tree, is walked, skipping `__pycache__` and `.pytest_cache`.
Output: sorted lines `<path>: R1 excluded by '<pattern>' (<why>)`,
`<path>: R2 top-level entry not in the manifest`, `<path>: R3 <n> KiB over the limit`,
`<path>:<line>: R4 mentions an excluded path '<p>'`.
`--list-excluded` prints the tracked files the manifest excludes, one per line (the archive
and removal list). Exit 0 clean, 1 violations, 2 bad usage.
"""

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parent
DEFAULT_MANIFEST = HERE / "release" / "manifest.toml"
TOP_KEYS = {"max_file_kb", "ship", "exclude", "r4_allow"}
EXCLUDE_KEYS = {"path", "why", "link"}
ALLOW_KEYS = {"path", "why"}
# Walk mode (no git): never part of a tree, so never reported.
WALK_SKIP = {".git", "__pycache__", ".pytest_cache"}


class UsageError(Exception):
    pass


def glob_re(pattern: str):
    """`**/` any directories, `/**` everything below, `*` within one name."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == len(pattern):
            out += "/.*"
            i += 3
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + r"\Z")


def _table_list(data, key, allowed, required):
    items = data.get(key, [])
    if not isinstance(items, list):
        raise UsageError(f"'{key}' must be a list of tables")
    for n, item in enumerate(items):
        if not isinstance(item, dict):
            raise UsageError(f"{key}[{n}] is not a table")
        extra = sorted(set(item) - allowed)
        if extra:
            raise UsageError(f"{key}[{n}]: unknown key '{extra[0]}'")
        for r in required:
            if not isinstance(item.get(r), str) or not item[r]:
                raise UsageError(f"{key}[{n}]: '{r}' missing or empty")
    return items


def load_manifest(path: Path):
    try:
        data = tomllib.loads(path.read_text())
    except (OSError, UnicodeDecodeError) as e:
        raise UsageError(f"cannot read manifest {path}: {e}") from None
    except tomllib.TOMLDecodeError as e:
        raise UsageError(f"bad manifest {path}: {e}") from None
    extra = sorted(set(data) - TOP_KEYS)
    if extra:
        raise UsageError(f"manifest: unknown key '{extra[0]}'")
    ship = data.get("ship")
    if not isinstance(ship, list) or not all(isinstance(s, str) for s in ship):
        raise UsageError("manifest: 'ship' must be a list of strings")
    limit = data.get("max_file_kb")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise UsageError("manifest: 'max_file_kb' must be a positive integer")
    excludes = _table_list(data, "exclude", EXCLUDE_KEYS, ("path", "why"))
    for n, e in enumerate(excludes):
        if not isinstance(e.get("link", False), bool):
            raise UsageError(f"exclude[{n}]: 'link' must be true or false")
        if e.get("link") and ("*" in e["path"][:-3] or not e["path"].endswith("/**")):
            raise UsageError(f"exclude[{n}]: 'link' needs a plain 'dir/**' path")
    allow = _table_list(data, "r4_allow", ALLOW_KEYS, ("path", "why"))
    return {
        "ship": set(ship),
        "limit": limit * 1024,
        "exclude": [(e["path"], e["why"], glob_re(e["path"])) for e in excludes],
        "links": [e["path"][:-3] for e in excludes if e.get("link")],
        "allow": {a["path"] for a in allow},
    }


def is_git_tree(root: Path) -> bool:
    return (root / ".git").exists()


def tracked(root: Path):
    r = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=False
    )
    if r.returncode != 0:
        raise UsageError(f"git ls-files failed in {root}")
    return sorted(p for p in r.stdout.decode().split("\0") if p)


def walked(root: Path):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in WALK_SKIP]
        for f in files:
            out.append(Path(d, f).relative_to(root).as_posix())
    return sorted(out)


def excluded_by(rel, manifest):
    for pattern, why, rx in manifest["exclude"]:
        if rx.match(rel):
            return pattern, why
    return None


def read_text(path: Path):
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data:
        return None
    try:
        return data.decode()
    except UnicodeDecodeError:
        return None


def check(root: Path, manifest):
    files = tracked(root) if is_git_tree(root) else walked(root)
    out, tops = [], set()
    links = [
        (p, re.compile(r"(?<![\w.-])" + re.escape(p) + r"(?![\w-])"))
        for p in manifest["links"]
    ]
    for rel in files:
        path = root / rel
        if not path.is_file():
            continue
        hit = excluded_by(rel, manifest)
        if hit:
            out.append(f"{rel}: R1 excluded by '{hit[0]}' ({hit[1]})")
            continue
        tops.add(rel.split("/", 1)[0])
        size = path.stat().st_size
        if size > manifest["limit"]:
            out.append(f"{rel}: R3 {-(-size // 1024)} KiB over the limit")
        if rel in manifest["allow"]:
            continue
        text = read_text(path)
        if text is None:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for p, rx in links:
                if rx.search(line):
                    out.append(f"{rel}:{n}: R4 mentions an excluded path '{p}'")
    out += [
        f"{t}: R2 top-level entry not in the manifest" for t in tops - manifest["ship"]
    ]
    return sorted(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False
    )
    ap.add_argument("--root", default=str(DEFAULT_ROOT), help="tree to check")
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST), help="manifest TOML")
    ap.add_argument(
        "--list-excluded", action="store_true", help="print the excluded tracked files"
    )
    args = ap.parse_args(argv)
    root = Path(args.root)
    try:
        if not root.is_dir():
            raise UsageError(f"'{args.root}' is not a directory")
        manifest = load_manifest(Path(args.manifest))
        if args.list_excluded:
            if not is_git_tree(root):
                raise UsageError("--list-excluded needs a git work tree")
            for rel in tracked(root):
                if excluded_by(rel, manifest):
                    print(rel)
            return 0
        found = check(root, manifest)
    except UsageError as e:
        print(f"check_release_tree: {e}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
