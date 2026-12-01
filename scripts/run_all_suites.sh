#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# run_all_suites.sh - run every Twister suite CI runs, locally, and say PASS/FAIL once.
#
# What it does
#   Reads the two suite lists, one suite directory per line:
#     scripts/suites/unit.txt  -> run on qemu_cortex_m3
#     scripts/suites/mps2.txt  -> run on mps2/an385 (suites over 88 % of qemu's 64 KB RAM)
#   Then runs scripts/check_nfc_layers.py (the layer rules R1..R18),
#   scripts/check_cards.py (the cards directory rules), scripts/check_release_tree.py (the release
#   manifest rules R1..R4), scripts/check_host_layers.py (the host layer rules HL1, HL2) and
#   scripts/check_licence.py (the licence rules L1..L8); a non-zero exit of any of them fails the run.
#   Prints one line per suite, then "<checker> exit <n>" per checker and "FAIL=<0|1>". FAIL=0
#   means green.
#
# Usage
#   scripts/run_all_suites.sh [checkout-dir] [run-name]
#     checkout-dir  repo root to test (default: the repo this script lives in)
#     run-name      names the output dir, so parallel runs never collide (default: run)
#   Example:  scripts/run_all_suites.sh . p6fix
#   Several terminals at once? Wrap it in scripts/suite_lock.sh (one full run at a time;
#   two full runs at once caused false QEMU timeouts on 2026-11-11).
#
# Parallel suites
#   NFC_SUITE_JOBS=<n> runs n suites at once (default 1), each Twister build with -j 2. On the
#   14-core dev Mac, NFC_SUITE_JOBS=5 ran all 55 suites in 8 min instead of about 75 (2026-11-18,
#   3867 of 3867 cases). A suite that fails in parallel is worth one rerun alone before it counts.
#
# Stack module (zephyr-nfc-stack, the radios of the suites)
#   Uses $NFC_STACK_MODULE if set. Otherwise a git worktree of the west.yml pin is made in
#   $NFC_HW_BENCH_CACHE (default ~/.cache/nfc-hw-bench) from the pin's url on the first run (shared
#   with scripts/run_suites.sh and scripts/hw_bench.sh). Never the working copies in ~ or
#   ~/Desktop. The module's commit is printed, with a WARNING when it is not the pin or has
#   uncommitted changes.
#   Trees that still carry the old in-repo seam (mimc/tests/common/st25r_seam) need no module.
#
# Output
#   Twister output goes to $NFC_SUITE_OUT/<run-name> (default: build-suites/<run-name> under the
#   checkout). It is deleted at the end of the run; a failing suite prints its ERROR lines first.
#   Never delete a build-suites/<name> dir while a run of that name is going.
#
# History
#   Replaces scratchpad scripts p4-full.sh / p6-full.sh, which macOS /tmp cleanup deleted on
#   2026-11-17 (a run then printed nothing). Keep this file in the repo.

set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${1:-$(cd "$HERE/.." && pwd)}"
NAME="${2:-run}"

cd "$ROOT" || { echo "run_all_suites: cannot cd to $ROOT" >&2; exit 2; }
# shellcheck disable=SC1091
source scripts/ncs-env.sh >/dev/null 2>&1 || { echo "run_all_suites: scripts/ncs-env.sh failed" >&2; exit 2; }

# --- Stack module (zephyr-nfc-stack, west.yml pin) ---
mods=""
if [ -d mimc/tests/common/st25r_seam ]; then
	unset ZEPHYR_EXTRA_MODULES          # old tree: the seam stands in for the driver
else
	# The pin is the project's `revision:`, which must be a full SHA; a clone in
	# ~/.cache/nfc-hw-bench is made from its `url:` when NFC_STACK_MODULE is not set.
	block="$(grep -n -m1 -E '^[[:space:]]*- name: zephyr-nfc-stack[[:space:]]*$' west.yml | cut -d: -f1)"
	[ -n "$block" ] || { echo "run_all_suites: west.yml: no zephyr-nfc-stack project" >&2; exit 2; }
	stack="$(tail -n +"$block" west.yml | awk 'NR > 1 && /^[[:space:]]*- name:/ { exit } { print }')"
	rev_at="$(printf '%s\n' "$stack" | grep -n -m1 -E '^[[:space:]]*revision:' | cut -d: -f1)"
	rev_line=$((block + ${rev_at:-1} - 1))
	rev="$(printf '%s\n' "$stack" | sed -n 's/^[[:space:]]*revision:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')"
	printf '%s\n' "$rev" | grep -qE '^[0-9a-fA-F]{40}$' || {
		echo "run_all_suites: west.yml line $rev_line: zephyr-nfc-stack revision is missing or not a full SHA:" \
			"'$rev'" >&2
		exit 2
	}
	url_at="$(printf '%s\n' "$stack" | grep -n -m1 -E '^[[:space:]]*url:' | cut -d: -f1)"
	url_line=$((block + ${url_at:-1} - 1))
	url="$(printf '%s\n' "$stack" | sed -n 's/^[[:space:]]*url:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')"

	CACHE="${NFC_HW_BENCH_CACHE:-$HOME/.cache/nfc-hw-bench}"
	if [ -z "${NFC_STACK_MODULE:-}" ]; then
		NFC_STACK_MODULE="$CACHE/zephyr-nfc-stack-$rev"
		if [ ! -d "$NFC_STACK_MODULE" ]; then
			[ -n "$url" ] || {
				echo "run_all_suites: west.yml line $url_line: zephyr-nfc-stack url is missing" >&2
				exit 2
			}
			src="${url#file://}"
			if [ "$src" = "$url" ]; then
				# Not a file:// path: one bare clone of the URL in the cache, fetched when the pin is not in it.
				src="$CACHE/zephyr-nfc-stack.git"
				if [ ! -d "$src" ]; then
					echo "run_all_suites: cloning $url into $src" >&2
					mkdir -p "$CACHE"
					git clone --quiet --bare "$url" "$src" || /usr/bin/git clone --quiet --bare "$url" "$src" \
			|| { echo "run_all_suites: cannot clone $url" >&2; exit 2; }
				fi
				git -C "$src" cat-file -e "$rev^{commit}" 2>/dev/null || git -C "$src" fetch --quiet "$url" "+refs/heads/*:refs/heads/*" \
		|| /usr/bin/git -C "$src" fetch --quiet "$url" "+refs/heads/*:refs/heads/*" \
					|| { echo "run_all_suites: cannot fetch $url" >&2; exit 2; }
			fi
			echo "run_all_suites: making $NFC_STACK_MODULE (git worktree add --detach at $rev, from $src)" >&2
			mkdir -p "$CACHE"
			if ! git -C "$src" worktree add --quiet --detach "$NFC_STACK_MODULE" "$rev"; then
				echo "run_all_suites: cannot make $NFC_STACK_MODULE: git worktree add --detach at the pin $rev from $src failed" >&2
				exit 2
			fi
		fi
	fi
	[ -d "$NFC_STACK_MODULE" ] || {
		echo "run_all_suites: zephyr-nfc-stack module not found: $NFC_STACK_MODULE" >&2
		exit 2
	}
	# The tree the suites build against: its commit, and a warning when it is not the pin or has changes.
	head="$(git -C "$NFC_STACK_MODULE" rev-parse --verify --quiet HEAD 2>/dev/null || true)"
	echo "run_all_suites: stack module $NFC_STACK_MODULE at ${head:-unknown commit}" >&2
	if [ "$(printf '%s' "$head" | tr 'A-F' 'a-f')" != "$(printf '%s' "$rev" | tr 'A-F' 'a-f')" ]; then
		echo "run_all_suites: WARNING: the stack module is not at the west.yml pin $rev" >&2
	fi
	if [ -n "$(git -C "$NFC_STACK_MODULE" status --porcelain 2>/dev/null)" ]; then
		echo "run_all_suites: WARNING: the stack module has uncommitted changes" >&2
	fi

	export ZEPHYR_EXTRA_MODULES="$NFC_STACK_MODULE"
	# The NCS workspace still lists nfc-st25r3916 and zephyr-pn7160: they define the same devicetree
	# compatibles as zephyr-nfc-stack and must not be in the build (docs/BUILD_AND_TEST.md, 5.2).
	mods="$(cd "$NCS_ROOT" && west list -f '{name} {abspath}' |
		awk '$1 != "zephyr" && $1 != "nfc-st25r3916" && $1 != "zephyr-pn7160" { print $2 }' |
		paste -sd';' -)"
	[ -n "$mods" ] || { echo "run_all_suites: west list in $NCS_ROOT gave no modules" >&2; exit 2; }
fi
export mods

# --- Suite lists: scripts/suites/{unit,mps2}.txt ------------------------------------------
list() { # list <unit|mps2>: the suite dirs of scripts/suites/<name>.txt
	sed -e 's/#.*//' "scripts/suites/$1.txt" | tr -s ' \t\n' ' ' | sed 's/^ //; s/ $//'
}

OUT="${NFC_SUITE_OUT:-$ROOT/build-suites}/$NAME"
rm -rf "$OUT"; mkdir -p "$OUT/res"
JOBS="${NFC_SUITE_JOBS:-1}"

run() { # run <platform> <suite dir>; result line also kept in $OUT/res for the summary
	local out tag line
	tag="$(echo "$2" | tr / _)-$(echo "$1" | tr / _)"
	out=$(west twister -p "$1" -T "$2" ${NFC_SUITE_TWISTER_J:+-j "$NFC_SUITE_TWISTER_J"} \
		-O "$OUT/$tag" ${mods:+"-x=ZEPHYR_MODULES=$mods"} 2>&1)
	line="$(echo "$out" | grep -E 'executed test cases' | sed 's/.*INFO *- //')"
	line="$(echo "$line" | cut -d' ' -f1-3)"
	line="$2 [$1] | $line"
	if echo "$out" | grep -qE ' [1-9][0-9]* failed| [1-9][0-9]* errored' ||
		! echo "$out" | grep -q 'executed test cases'; then
		{
			echo "FAIL $line"
			echo "$out" | grep -E 'FAILED|ERROR' | head -5
		} > "$OUT/res/$tag"
	else
		echo "$line" > "$OUT/res/$tag"
	fi
	cat "$OUT/res/$tag"
}

units="$(list unit)"; mps2="$(list mps2)"
if [ -z "$units" ] && [ -z "$mps2" ]; then
	echo "run_all_suites: no suites found in scripts/suites/" >&2; exit 2
fi
if [ "$JOBS" -gt 1 ]; then
	export -f run; export OUT NFC_SUITE_TWISTER_J=2
	{ for d in $units; do echo "qemu_cortex_m3 $d"; done
	  for d in $mps2;  do echo "mps2/an385 $d"; done; } |
		xargs -P "$JOBS" -n 2 bash -c 'run "$0" "$1"'
else
	for d in $units; do run qemu_cortex_m3 "$d"; done
	for d in $mps2;  do run mps2/an385 "$d"; done
fi
fail=0
grep -lq '^FAIL' "$OUT"/res/* 2>/dev/null && fail=1

# Every checker fails the run.
check() { # check <label> <script>: run it, print its exit code, a non-zero one sets fail
	python3 "scripts/$2"; local rc=$?
	echo "$1 exit $rc"
	[ "$rc" -eq 0 ] || fail=1
}
check layers check_nfc_layers.py
check cards check_cards.py
check "release tree" check_release_tree.py
check "host layers" check_host_layers.py
check licence check_licence.py
echo "FAIL=$fail"
rm -rf "$OUT"
[ "$fail" -eq 0 ]
