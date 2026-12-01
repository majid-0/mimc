#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# suite_lock.sh - run a command only when no other locked command is running.
#
# Why
#   Two full Twister runs at once overload the CPU, and QEMU tests then time out for no code
#   reason (a suite "hung" under load and passed in full when idle).
#   Every terminal that runs the whole suite goes through this lock.
#
# Usage
#   scripts/suite_lock.sh <command> [args...]
#   Example:  scripts/suite_lock.sh scripts/run_all_suites.sh . p6fix
#
# How
#   The lock is a directory (mkdir is atomic): $NFC_SUITE_LOCK, default ~/.cache/nfc-suite.lock.
#   It holds the owner's pid. A lock whose pid is dead is taken over, so a killed run never
#   blocks the next one. The lock is released when the command ends, however it ends.
#   Waiting prints one line, then checks every 20 s.

set -u
[ $# -ge 1 ] || { echo "usage: $0 <command> [args...]" >&2; exit 2; }

LOCK="${NFC_SUITE_LOCK:-$HOME/.cache/nfc-suite.lock}"
mkdir -p "$(dirname "$LOCK")"

said=0
until mkdir "$LOCK" 2>/dev/null; do
	holder="$(cat "$LOCK/pid" 2>/dev/null || true)"
	if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
		rm -rf "$LOCK"          # stale: its owner is gone
		continue
	fi
	[ "$said" -eq 1 ] || { echo "suite_lock: waiting for pid ${holder:-?}" >&2; said=1; }
	sleep 20
done
echo $$ > "$LOCK/pid"
trap 'rm -rf "$LOCK"' EXIT

"$@"
