#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# archive.sh - archive the full history and every file the release removes, and prove both restore.
#
# Usage (from the repository):
#   scripts/release/archive.sh OUTDIR [--name NAME] [--tickets DIR] [--paths-from FILE]
#   scripts/release/archive.sh --verify OUTDIR [--name NAME]
#
# Writes into OUTDIR (outside the work tree, absent or empty; otherwise exit 2, nothing written):
#   NAME-history.bundle   git bundle of every ref (git bundle create --all), verified
#   NAME-excluded.zip     every tracked file the release removes, at HEAD (git archive, so no
#                         untracked file gets in): `check_release_tree.py --list-excluded` plus the
#                         personal card pairs of `check_cards.py --public-release`, or the paths
#                         of --paths-from FILE; --tickets DIR adds a copy of DIR under tickets/
#   NAME-excluded.paths   the archived repository paths, one per line (the removal list)
#   NAME-tickets.sha256   sha256 of every tickets/ member (only with --tickets)
#   NAME-archive.txt      the commit, the ref count and the file counts and sizes
#   SHA256SUMS            sha256 of the files above (shasum -a 256 -c SHA256SUMS)
# Then runs the restore test (also alone with --verify): SHA256SUMS; a mirror clone of the bundle
# has every refs/ head of `git bundle list-heads` at the same commit, the same commit count,
# the same tree for main and HEAD, and passes `git fsck`; every zip member matches
# `git show <commit>:<path>` (or NAME-tickets.sha256), and the members are exactly the paths file
# (plus tickets/). No member is a key file (keys.local.toml). Exit 0 ok, 1 a restore check
# failed, 2 bad usage.

set -u

usage() { echo "archive: $*" >&2; exit 2; }
fail() { echo "archive: FAIL $*" >&2; }

NAME=mimc TICKETS="" PATHS_FROM="" OUT="" VERIFY=0
while [ $# -gt 0 ]; do
	case "$1" in
	--name) NAME="${2:-}"; shift 2 ;;
	--tickets) TICKETS="${2:-}"; shift 2 ;;
	--paths-from) PATHS_FROM="${2:-}"; shift 2 ;;
	--verify) VERIFY=1; shift ;;
	-*) usage "unknown option $1" ;;
	*) [ -z "$OUT" ] || usage "one OUTDIR only"; OUT="$1"; shift ;;
	esac
done
[ -n "$OUT" ] || usage "OUTDIR missing"
[ -n "$NAME" ] || usage "--name is empty"
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || usage "not inside a git work tree"

B="$NAME-history.bundle" Z="$NAME-excluded.zip" P="$NAME-excluded.paths"
T="$NAME-tickets.sha256" I="$NAME-archive.txt"

verify() { # verify <outdir>: the restore test; exit 1 on any difference
	local d="$1" tmp rc=0 c
	cd "$d" || usage "cannot cd to $d"
	shasum -a 256 -c SHA256SUMS >/dev/null 2>&1 || { fail SHA256SUMS; return 1; }
	c="$(sed -n 's/^commit //p' "$I")"
	tmp="$(mktemp -d)"
	git clone -q --mirror "$d/$B" "$tmp/r.git" 2>/dev/null ||
		{ fail clone; rm -rf "$tmp"; return 1; }
	git -C "$tmp/r.git" fsck --full --no-progress >/dev/null 2>&1 || { fail git fsck; rc=1; }
	# Every refs/ head is a ref of the clone; the other heads (`worktrees/<w>/HEAD` of linked
	# work trees) are commits the clone must hold.
	git bundle list-heads "$d/$B" | grep -v ' HEAD$' | sort > "$tmp/all"
	grep ' refs/' "$tmp/all" > "$tmp/heads"
	git -C "$tmp/r.git" for-each-ref --format='%(objectname) %(refname)' | sort > "$tmp/refs"
	cmp -s "$tmp/heads" "$tmp/refs" || { fail refs differ from the bundle heads; rc=1; }
	local src cl sha
	for sha in $(grep -v ' refs/' "$tmp/all" | awk '{print $1}'); do
		git -C "$tmp/r.git" cat-file -e "$sha^{commit}" 2>/dev/null ||
			{ echo "archive: FAIL commit $sha missing from the clone" >&2; rc=1; }
	done
	# shellcheck disable=SC2046
	src="$(git -C "$ROOT" rev-list --count $(awk '{print $1}' "$tmp/all"))"
	# shellcheck disable=SC2046
	cl="$(git -C "$tmp/r.git" rev-list --count $(awk '{print $1}' "$tmp/all"))"
	[ "$src" = "$cl" ] || { echo "archive: FAIL rev-list count $cl != $src" >&2; rc=1; }
	for ref in refs/heads/main "$c"; do
		if git -C "$ROOT" rev-parse -q --verify "$ref^{tree}" >/dev/null; then
			src="$(git -C "$ROOT" rev-parse "$ref^{tree}")"
			cl="$(git -C "$tmp/r.git" rev-parse "$ref^{tree}" 2>/dev/null)"
			[ "$src" = "$cl" ] || { fail "tree of $ref differs"; rc=1; }
		fi
	done
	rm -rf "$tmp"
	python3 - "$ROOT" "$c" "$Z" "$P" "$T" <<'PY' || rc=1
import hashlib, subprocess, sys, zipfile
from pathlib import Path
root, commit, zpath, ppath, tpath = sys.argv[1:]
want = [l for l in Path(ppath).read_text().splitlines() if l]
tickets = {}
if Path(tpath).exists():
    for line in Path(tpath).read_text().splitlines():
        h, name = line.split("  ", 1)
        tickets[name] = h
bad = []
with zipfile.ZipFile(zpath) as z:
    names = [n for n in z.namelist() if not n.endswith("/")]
    for n in names:
        if Path(n).name in ("keys.local.toml", ".keys.local.toml.tmp"):
            bad.append(f"key file in the zip: {n}")
    repo = sorted(n for n in names if not n.startswith("tickets/"))
    tick = sorted(n for n in names if n.startswith("tickets/"))
    if repo != sorted(want):
        bad.append(f"zip members differ from {ppath}")
    if tick != sorted(tickets):
        bad.append("tickets members differ from the tickets checksums")
    for n in repo:
        blob = subprocess.run(["git", "-C", root, "show", f"{commit}:{n}"],
                              capture_output=True, check=False)
        if blob.returncode or blob.stdout != z.read(n):
            bad.append(f"differs from git: {n}")
    for n in tick:
        if hashlib.sha256(z.read(n)).hexdigest() != tickets[n]:
            bad.append(f"differs from the tickets checksum: {n}")
for b in bad:
    print(f"archive: FAIL {b}", file=sys.stderr)
sys.exit(1 if bad else 0)
PY
	[ $rc -eq 0 ] && echo "archive: restore test ok ($d)"
	return $rc
}

if [ $VERIFY -eq 1 ]; then
	[ -d "$OUT" ] || usage "no such directory $OUT"
	verify "$(cd "$OUT" && pwd -P)"; exit $?
fi

# --- refuse a bad OUTDIR before writing anything -------------------------------------------
if [ -e "$OUT" ]; then
	[ -d "$OUT" ] || usage "$OUT is not a directory"
	[ -z "$(ls -A "$OUT")" ] || usage "$OUT is not empty"
	ABS="$(cd "$OUT" && pwd -P)"
else
	PARENT="$(dirname "$OUT")"
	[ -d "$PARENT" ] || usage "parent of $OUT does not exist"
	ABS="$(cd "$PARENT" && pwd -P)/$(basename "$OUT")"
fi
RROOT="$(cd "$ROOT" && pwd -P)"
case "$ABS/" in "$RROOT"/*) usage "$OUT is inside the work tree $ROOT" ;; esac
[ -z "$TICKETS" ] || [ -d "$TICKETS" ] || usage "no such tickets directory $TICKETS"
[ -z "$PATHS_FROM" ] || [ -f "$PATHS_FROM" ] || usage "no such file $PATHS_FROM"

cd "$ROOT" || exit 2
C="$(git rev-parse HEAD)"
LIST="$(mktemp)"
if [ -n "$PATHS_FROM" ]; then
	grep -v '^$' "$PATHS_FROM" > "$LIST"
else
	{
		python3 scripts/check_release_tree.py --root "$ROOT" --list-excluded || exit 2
		python3 scripts/check_cards.py --root "$ROOT" --public-release |
			sed 's/\.nfc$//' | while read -r c; do
				echo "$c.nfc"
				echo "$c.card.toml"
			done
	} > "$LIST" || usage "the path list failed"
fi
sort -u "$LIST" -o "$LIST"
while read -r p; do
	git cat-file -e "$C:$p" 2>/dev/null || usage "not tracked at $C: $p"
	case "$(basename "$p")" in
	keys.local.toml | .keys.local.toml.tmp) usage "key file in the list: $p" ;;
	esac
done < "$LIST"

mkdir -p "$ABS" || exit 2
cp "$LIST" "$ABS/$P"; rm -f "$LIST"
git bundle create -q "$ABS/$B" --all 2>/dev/null || { fail git bundle create; exit 1; }
git bundle verify -q "$ABS/$B" >/dev/null 2>&1 || { fail git bundle verify; exit 1; }
# shellcheck disable=SC2046
GIT_LITERAL_PATHSPECS=1 git archive --format=zip -o "$ABS/$Z" "$C" -- $(cat "$ABS/$P") ||
	{ echo "archive: git archive failed" >&2; exit 1; }
if [ -n "$TICKETS" ]; then
	STAGE="$(mktemp -d)"
	rsync -a --exclude .git --exclude keys.local.toml --exclude .keys.local.toml.tmp \
		"$TICKETS/" "$STAGE/tickets/"
	(cd "$STAGE" && find tickets -type f | LC_ALL=C sort | while read -r f; do
		echo "$(shasum -a 256 "$f" | cut -d' ' -f1)  $f"; done > "$ABS/$T" &&
		zip -qry "$ABS/$Z" tickets) || { echo "archive: tickets zip failed" >&2; exit 1; }
	rm -rf "$STAGE"
fi
{
	echo "commit $C"
	echo "refs $(git bundle list-heads "$ABS/$B" | grep -c ' refs/')"
	echo "commits $(git rev-list --all --count)"
	echo "repo_files $(wc -l < "$ABS/$P" | tr -d ' ')"
	echo "tickets_files $( [ -f "$ABS/$T" ] && wc -l < "$ABS/$T" | tr -d ' ' || echo 0)"
	echo "bundle_bytes $(stat -f %z "$ABS/$B" 2>/dev/null || stat -c %s "$ABS/$B")"
	echo "zip_bytes $(stat -f %z "$ABS/$Z" 2>/dev/null || stat -c %s "$ABS/$Z")"
} > "$ABS/$I"
(cd "$ABS" && shasum -a 256 $(ls | grep -v '^SHA256SUMS$') > SHA256SUMS)
cat "$ABS/$I"
verify "$ABS"
