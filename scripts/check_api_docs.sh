#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# check_api_docs.sh [DOXYFILE]: undocumented public API fails the gate.
#
# Runs doxygen on mimc/Doxyfile (or DOXYFILE) with warnings as errors, output in a temp
# directory outside the repo, and prints every warning. Exit 0: no warnings. Exit 1: at
# least one warning (or doxygen failed). Exit 2: doxygen is not installed.
set -eu

if ! command -v doxygen >/dev/null 2>&1; then
    echo "check_api_docs: doxygen not found;" \
        "install it (brew install doxygen, or apt install doxygen)" >&2
    exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
doxyfile=${1:-mimc/Doxyfile}
out=$(mktemp -d "${TMPDIR:-/tmp}/check_api_docs.XXXXXX")
trap 'rm -rf "$out"' EXIT

cd "$root"
rc=0
NFC_DOXYGEN_OUT=$out doxygen "$doxyfile" >"$out/stdout.txt" 2>"$out/warnings.txt" || rc=$?
cat "$out/warnings.txt"
if [ "$rc" -ne 0 ] || [ -s "$out/warnings.txt" ]; then
    echo "check_api_docs: FAIL"
    exit 1
fi
echo "check_api_docs: ok"
