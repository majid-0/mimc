#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# run_suites.sh - run a few Twister suites (a targeted run), on the platforms CI uses for each.
#
# Usage
#   scripts/run_suites.sh <run-name> <suite dir>...
#   Example:  scripts/suite_lock.sh scripts/run_suites.sh t2size mimc/tests/nfcs_ultralight mimc/tests/svc
#
# What it does
#   Same environment as scripts/run_all_suites.sh (scripts/ncs-env.sh, ZEPHYR_EXTRA_MODULES =
#   the zephyr-nfc-stack module at the west.yml pin, $NFC_STACK_MODULE else a git worktree of the
#   pin made in $NFC_HW_BENCH_CACHE (default ~/.cache/nfc-hw-bench) from the west.yml url; no
#   driver modules; the module's commit is printed, with a WARNING when it is not the pin or has
#   uncommitted changes). Each dir runs on
#   qemu_cortex_m3 if it is in scripts/suites/unit.txt and on mps2/an385 if it is in
#   scripts/suites/mps2.txt (both when both lists name it; qemu_cortex_m3 when neither). Then
#   scripts/check_nfc_layers.py (a violation fails the run).
#   Prints one line per suite and platform, and "FAIL=<0|1>".
#   Output: $NFC_SUITE_OUT/<run-name> (default build-suites/<run-name>), kept on failure.

set -u
[ $# -ge 2 ] || { echo "usage: $0 <run-name> <suite dir>..." >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="$1"; shift
cd "$ROOT" || exit 2
# shellcheck disable=SC1091
source scripts/ncs-env.sh >/dev/null 2>&1 || { echo "run_suites: scripts/ncs-env.sh failed" >&2; exit 2; }

# --- zephyr-nfc-stack module at the west.yml pin --------------------------------------------
# The pin is the project's `revision:`, which must be a full SHA; a clone in
# ~/.cache/nfc-hw-bench is made from its `url:` when NFC_STACK_MODULE is not set.
block="$(grep -n -m1 -E '^[[:space:]]*- name: zephyr-nfc-stack[[:space:]]*$' west.yml | cut -d: -f1)"
[ -n "$block" ] || { echo "run_suites: west.yml: no zephyr-nfc-stack project" >&2; exit 2; }
stack="$(tail -n +"$block" west.yml | awk 'NR > 1 && /^[[:space:]]*- name:/ { exit } { print }')"
rev_at="$(printf '%s\n' "$stack" | grep -n -m1 -E '^[[:space:]]*revision:' | cut -d: -f1)"
rev_line=$((block + ${rev_at:-1} - 1))
rev="$(printf '%s\n' "$stack" | sed -n 's/^[[:space:]]*revision:[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//')"
printf '%s\n' "$rev" | grep -qE '^[0-9a-fA-F]{40}$' || {
	echo "run_suites: west.yml line $rev_line: zephyr-nfc-stack revision is missing or not a full SHA:" \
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
			echo "run_suites: west.yml line $url_line: zephyr-nfc-stack url is missing" >&2
			exit 2
		}
		src="${url#file://}"
		if [ "$src" = "$url" ]; then
			# Not a file:// path: one bare clone of the URL in the cache, fetched when the pin is not in it.
			src="$CACHE/zephyr-nfc-stack.git"
			if [ ! -d "$src" ]; then
				echo "run_suites: cloning $url into $src" >&2
				mkdir -p "$CACHE"
				git clone --quiet --bare "$url" "$src" || /usr/bin/git clone --quiet --bare "$url" "$src" \
			|| { echo "run_suites: cannot clone $url" >&2; exit 2; }
			fi
			git -C "$src" cat-file -e "$rev^{commit}" 2>/dev/null || git -C "$src" fetch --quiet "$url" "+refs/heads/*:refs/heads/*" \
		|| /usr/bin/git -C "$src" fetch --quiet "$url" "+refs/heads/*:refs/heads/*" \
				|| { echo "run_suites: cannot fetch $url" >&2; exit 2; }
		fi
		echo "run_suites: making $NFC_STACK_MODULE (git worktree add --detach at $rev, from $src)" >&2
		mkdir -p "$CACHE"
		if ! git -C "$src" worktree add --quiet --detach "$NFC_STACK_MODULE" "$rev"; then
			echo "run_suites: cannot make $NFC_STACK_MODULE: git worktree add --detach at the pin $rev from $src failed" >&2
			exit 2
		fi
	fi
fi
[ -d "$NFC_STACK_MODULE" ] || {
	echo "run_suites: zephyr-nfc-stack module not found: $NFC_STACK_MODULE" >&2
	exit 2
}
# The tree the suites build against: its commit, and a warning when it is not the pin or has changes.
head="$(git -C "$NFC_STACK_MODULE" rev-parse --verify --quiet HEAD 2>/dev/null || true)"
echo "run_suites: stack module $NFC_STACK_MODULE at ${head:-unknown commit}" >&2
if [ "$(printf '%s' "$head" | tr 'A-F' 'a-f')" != "$(printf '%s' "$rev" | tr 'A-F' 'a-f')" ]; then
	echo "run_suites: WARNING: the stack module is not at the west.yml pin $rev" >&2
fi
if [ -n "$(git -C "$NFC_STACK_MODULE" status --porcelain 2>/dev/null)" ]; then
	echo "run_suites: WARNING: the stack module has uncommitted changes" >&2
fi

export ZEPHYR_EXTRA_MODULES="$NFC_STACK_MODULE"
# The NCS workspace still lists nfc-st25r3916 and zephyr-pn7160: they define the same devicetree
# compatibles as zephyr-nfc-stack and must not be in the build (docs/BUILD_AND_TEST.md, 5.2).
mods="$(cd "$NCS_ROOT" && west list -f '{name} {abspath}' |
	awk '$1 != "zephyr" && $1 != "nfc-st25r3916" && $1 != "zephyr-pn7160" { print $2 }' |
	paste -sd';' -)"
[ -n "$mods" ] || { echo "run_suites: west list in $NCS_ROOT gave no modules" >&2; exit 2; }

unit="$(sed -e 's/#.*//' scripts/suites/unit.txt | tr -s ' \t\n' ' ')"
mps2="$(sed -e 's/#.*//' scripts/suites/mps2.txt | tr -s ' \t\n' ' ')"

OUT="${NFC_SUITE_OUT:-$ROOT/build-suites}/$NAME"
rm -rf "$OUT"; mkdir -p "$OUT"
fail=0
for d in "$@"; do
	# Every platform whose list names the dir; a dir in neither list runs on qemu_cortex_m3.
	plats=""
	case " $unit " in *" $d "*) plats="qemu_cortex_m3" ;; esac
	case " $mps2 " in *" $d "*) plats="$plats mps2/an385" ;; esac
	for plat in ${plats:-qemu_cortex_m3}; do
		out=$(west twister -p "$plat" -T "$d" -O "$OUT/$(echo "$d" | tr / _)-$(echo "$plat" | tr / _)" \
			-x="ZEPHYR_MODULES=$mods" 2>&1)
		echo "$d [$plat] | $(echo "$out" | grep -E 'executed test cases' | sed 's/.*INFO *- //' | cut -d' ' -f1-3)"
		if echo "$out" | grep -qE ' [1-9][0-9]* failed| [1-9][0-9]* errored' ||
		   ! echo "$out" | grep -qE 'executed test cases'; then
			fail=1
			echo "$out" | grep -E 'FAILED|ERROR|FAIL -' | head -20
		fi
	done
done
# The layer rules fail the run.
python3 scripts/check_nfc_layers.py; rc=$?; echo "layers exit $rc"
[ "$rc" -eq 0 ] || fail=1
echo "FAIL=$fail"
[ "$fail" -eq 0 ] && rm -rf "$OUT"
[ "$fail" -eq 0 ]
