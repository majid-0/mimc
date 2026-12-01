#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# cppcheck MISRA C:2012 run on the nfc stack (mimc/src, mimc/include), the
# nfc_shell app (apps/nfc_shell/src) and the shared test code of mimc/tests/common
# (tests follow the same rules), with real include paths and the generated autoconf.h of
# builds on zephyr-nfc-stack at the west.yml pin: every Kconfig of the shell's emulated-chip
# tests on, the opt-in Ultralight 2K model, the Plus SL3 emulation, LittleFS storage, the
# large-ceiling ISO-DEP configuration, and the nRF54LM20 DK image of the app (ST25R + NFCT +
# LittleFS).
# Method, classes and deviation records: docs/MISRA.md.
# Rule 13.5 for calls: cppcheck 2.22's misra addon never counts a function
# call as a side effect in the right operand of && / || (misra.py
# countSideEffectsRecursive, "Todo: Check function calls"), so
# scripts/cppcheck_misra_13_5_calls.py reports those, under the same id.
#
# Usage: [NFC_MISRA_REUSE=1] [NFC_MISRA_JOBS=n] scripts/misra-check.sh [out_dir]
#   out_dir  default: a new mktemp directory (never inside the repo)
#   NFC_MISRA_REUSE=1  reuse the builds in out_dir (a re-run after a fix)
#   NFC_MISRA_JOBS=n   run up to n configuration builds, then up to n cppcheck runs, at once
#                      (default 1: one after another). Each writes its own files in out_dir.
# Needs: cppcheck 2.22 (misra addon), NCS (scripts/ncs-env.sh), python3, and the
# zephyr-nfc-stack module at the west.yml pin ($NFC_STACK_MODULE, else the clone
# run_suites.sh makes in ~/.cache/nfc-hw-bench). Its sources are not analysed; only its
# public headers are on the include path.
# Output: <out>/{nfc,nfc2k,nfclarge,nfcfs,mfplus,commonfs,commonnfcs,applm20}.xml, <out>/rows.tsv (rule,
# class, file:line, category, source line) and a summary on stdout. Exit 1 if a Mandatory
# finding or an unclassified Required finding ("a?") is left.
set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$(mktemp -d "${TMPDIR:-/tmp}/nfc-misra.XXXXXX")}"
case "$OUT" in
"$REPO"/*) echo "misra-check: out_dir must be outside the repo" >&2; exit 2 ;;
esac
mkdir -p "$OUT"
cd "$REPO"

# shellcheck source=/dev/null
source scripts/ncs-env.sh

# The zephyr-nfc-stack module at the west.yml pin, as scripts/run_suites.sh finds it.
if [ -z "${NFC_STACK_MODULE:-}" ]; then
	_pin="$(sed -n '/name: zephyr-nfc-stack/,/revision:/p' west.yml | sed -n 's/.*revision: *//p' | head -1)"
	NFC_STACK_MODULE="$HOME/.cache/nfc-hw-bench/zephyr-nfc-stack-$_pin"
fi
if [ ! -d "$NFC_STACK_MODULE/include/nfc_stack" ]; then
	echo "misra-check: zephyr-nfc-stack module not found: $NFC_STACK_MODULE" \
		"(scripts/run_suites.sh makes it)" >&2
	exit 2
fi
export ZEPHYR_EXTRA_MODULES="$NFC_STACK_MODULE"
# The NCS workspace still lists nfc-st25r3916 and zephyr-pn7160: they define the same devicetree
# compatibles as zephyr-nfc-stack and must not be in the build (docs/BUILD_AND_TEST.md).
MODS="$(cd "$NCS_ROOT" && west list -f '{name} {abspath}' |
	awk '$1 != "zephyr" && $1 != "nfc-st25r3916" && $1 != "zephyr-pn7160" { print $2 }' |
	paste -sd';' -)"

# Configurations whose autoconf.h is used: the shell's tests (every nfc Kconfig on, RAM
# storage, three emulated chips), the opt-in 2K and Plus emulation models, storage_fs
# (LittleFS for mimc_storage_fs.c), the large-ceiling ISO-DEP build, the app image.
# BOARD overrides the default board; a board argument overrides both.
build() { # builddir app [board] [-- cmake args...]; board default ${BOARD:-qemu_cortex_m3}
	local b=$1 app=$2 board=${BOARD:-qemu_cortex_m3}
	shift 2
	# NFC_MISRA_REUSE=1: keep the builds already in out_dir (a re-run after a
	# fix), only if they were built from this exact tree, app and board; never
	# under CI.
	local stamp
	stamp="$(git rev-parse HEAD) $(git status --porcelain | cksum) $app ${BOARD:-qemu_cortex_m3} $*"
	if [ -n "${NFC_MISRA_REUSE:-}" ] && [ -z "${CI:-}" ] &&
		[ -f "$OUT/$b/zephyr/include/generated/zephyr/autoconf.h" ] &&
		[ "$(cat "$OUT/$b.stamp" 2>/dev/null)" = "$stamp" ]; then
		echo "misra-check: REUSING build $b (same tree)" >&2
		return 0
	fi
	rm -f "$OUT/$b.stamp"
	if [ $# -gt 0 ] && [ "$1" != "--" ]; then
		board=$1
		shift
	fi
	if [ $# -gt 0 ] && [ "$1" = "--" ]; then
		shift
	fi
	west build -p always --no-sysbuild -b "$board" -d "$OUT/$b" "$app" \
		-- "-DZEPHYR_MODULES=$MODS" "$@" \
		>"$OUT/$b.log" 2>&1 ||
		{ echo "misra-check: $board build of $app failed, see $OUT/$b.log" >&2; exit 2; }
	echo "$stamp" >"$OUT/$b.stamp"
}
LM20=nrf54lm20dk/nrf54lm20b/cpuapp
# Parallel steps (NFC_MISRA_JOBS): par starts a step in the background once fewer than the
# limit are running; join waits for all of them and stops the script if any failed.
JOBS="${NFC_MISRA_JOBS:-1}"
PIDS=()
par() {
	if [ "$JOBS" -le 1 ]; then
		"$@"
		return
	fi
	while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do
		sleep 1
	done
	("$@") &
	PIDS+=("$!")
}
join() {
	local pid fail=0
	for pid in ${PIDS[@]+"${PIDS[@]}"}; do
		wait "$pid" || fail=1
	done
	PIDS=()
	[ "$fail" -eq 0 ] || { echo "misra-check: a parallel step failed" >&2; exit 2; }
}
with_board() { # board command...: run the command with BOARD set for it alone
	local BOARD=$1
	shift
	"$@"
}
# The shell's tests: three emulated chips of the stack and every default-on family, the same
# overlay and configuration as its twister scenario (apps/nfc_shell/tests/testcase.yaml).
SHELL_TESTS=(-DDTC_OVERLAY_FILE=../../../boards/overlays/nfcs_bench.overlay
	"-DCONF_FILE=prj.conf;../../../boards/overlays/nfcs_bench.conf")
par with_board mps2/an385 build build-nfc apps/nfc_shell/tests -- "${SHELL_TESTS[@]}"
# The opt-in 2K model (default off): its type rows, 2K page maps and C2
# sector-1 handling are compiled only here, so analyse them under that
# autoconf as well as under the default one. The page array must then be 492 to 510 pages
# (the range of MIMC_MF_ULTRALIGHT_MAX_PAGES with the 2K option): the 136 of the test project's
# prj.conf is outside it and Kconfig aborts, so the command line (merged last) gives 492. The RAM
# slot must then hold Plus 2K's text (about 11.5 KB: the build assert of mf_ultralight_file.h):
# the 6144 of prj.conf is too small, 12288 is the slot default the 2K option itself gives.
par with_board mps2/an385 build build-nfc2k apps/nfc_shell/tests -- "${SHELL_TESTS[@]}" \
	-DCONFIG_MIMC_MF_ULTRALIGHT_I2C_2K=y -DCONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES=492 \
	-DCONFIG_MIMC_STORAGE_RAM_SLOT_SIZE=12288
# The opt-in Plus SL3 emulation (default off): the block-store branches, the
# listener and its file round-trip are compiled only here.
par with_board mps2/an385 build build-mfplus mimc/tests/nfcs_mf_plus -- \
	-DCONFIG_MIMC_MF_PLUS_EMULATION=y -DCONFIG_NFC_STACK_CE=y -DCONFIG_NFC_STACK_CE_APDU=y
par with_board mps2/an385 build build-fs mimc/tests/storage_fs
# The large-ceiling ISO-DEP configuration: FSD 4096, big APDU
# and NDEF ceilings; the ISO-DEP code is analysed under it as well as under the first one.
par with_board mps2/an385 build build-large mimc/tests/nfcs_families -- \
	-DEXTRA_CONF_FILE=boards/large.conf
# The DK image: ST25R on spi21 + NFCT + LittleFS on slot1.
par build build-applm20 apps/nfc_shell "$LM20"

# picolibc's errno.h stops cppcheck (#error Endianess not declared); use
# Zephyr's minimal libc copy so the E* values are known.
join
mkdir -p "$OUT/shim"
cp "$ZEPHYR_BASE/lib/libc/minimal/include/errno.h" "$OUT/shim/errno.h"

# Defines: GCC built-ins and inline asm that cppcheck cannot parse. Without
# them files are silently dropped (asm in arm-m-switch.h) and
# ARRAY_SIZE / __ASSERT report a bogus Mandatory 17.3 (implicit function).
DEFS=(
	-D__GNUC__=12 -D__ZEPHYR__ "-D__asm__(...)=" "-D__asm(...)="
	"-D__builtin_types_compatible_p(a,b)=0" "-D__builtin_unreachable()="
	"-D__builtin_constant_p(x)=0" -D__ARMEL__ -D__ORDER_LITTLE_ENDIAN__=1234
	-D__ORDER_BIG_ENDIAN__=4321 -D__BYTE_ORDER__=1234 -D__CHAR_BIT__=8
	"-DUINT32_C(c)=c##U" "-DUINT64_C(c)=c##ULL" --platform=unix32
	-D__SIZEOF_INT__=4 -D__SIZEOF_LONG__=4 -D__SIZEOF_LONG_LONG__=8 -D__SIZEOF_POINTER__=4
)
# The stack's public headers (<nfc_stack/...>) and Zephyr's include directories of its module.
INCS=(-I mimc/include -I mimc/src -I "$NFC_STACK_MODULE/include")
for d in device keys l3 protocols storage svc util protocols/iso14443_3a \
	protocols/mf_ultralight protocols/iso14443_4a protocols/type4 protocols/mf_desfire \
	protocols/emv protocols/aliro; do
	INCS+=(-I "mimc/src/$d/")
done

# cppcheck cannot see through the Zephyr log macros (a bogus Mandatory 1.3, 17.3, 17.7,
# 15.7, 14.4 and about a dozen Required from the expansion; DEV-ZEP-008 covers them), so every
# run replaces <zephyr/logging/log.h>
# by a stub: the code's own statements are analysed, its format arguments still are, the log
# internals are not. (Every module that logs uses the stub: run() includes it.)
cat >"$OUT/shim/nfc_log_stub.h" <<'STUB'
#define ZEPHYR_INCLUDE_LOGGING_LOG_H_
void nfc_log_stub(const void *first, ...);
#define LOG_MODULE_REGISTER(...) _Static_assert(1, "log")
#define LOG_MODULE_DECLARE(...) _Static_assert(1, "log")
#define LOG_INF(...) nfc_log_stub(__VA_ARGS__)
#define LOG_WRN(...) nfc_log_stub(__VA_ARGS__)
#define LOG_ERR(...) nfc_log_stub(__VA_ARGS__)
#define LOG_DBG(...) nfc_log_stub(__VA_ARGS__)
#define LOG_HEXDUMP_INF(...) nfc_log_stub(__VA_ARGS__)
#define LOG_HEXDUMP_DBG(...) nfc_log_stub(__VA_ARGS__)
STUB
run() { # name builddir files...
	local name=$1 b=$2 a
	shift 2
	# Health (scripts/misra_health.py): the sources of this run, and where the
	# 13.5 addon leaves one marker per analysed source.
	: >"$OUT/$name.files"
	for a in "$@"; do
		case "$a" in *.c) echo "$a" >>"$OUT/$name.files" ;; esac
	done
	rm -rf "$OUT/ran-$name"
	NFC_MISRA_RAN_DIR="$OUT/ran-$name" cppcheck --addon=misra --addon=scripts/cppcheck_misra_13_5_calls.py --std=c11 --language=c --enable=style --inline-suppr -j4 \
		"${DEFS[@]}" "${INCS[@]}" -I apps/nfc_shell/src -I "$NCS_ROOT/zephyr/include" \
		-I "$OUT/shim" -I "$b/zephyr/include/generated" \
		-I "$b/zephyr/include/generated/zephyr" \
		--include="$b/zephyr/include/generated/zephyr/autoconf.h" \
		--include="$OUT/shim/nfc_log_stub.h" \
		"--suppress=misra*:*/zephyr/include/*" "--suppress=misra*:*/ncs/*" \
		"--suppress=misra*:$OUT/*" "--suppress=*:*/toolchains/*" \
		"--suppress=misra*:$NFC_STACK_MODULE/*" \
		--xml --xml-version=2 "$@" 2>"$OUT/$name.xml" >"$OUT/$name.out"
}

# All of mimc/src but the file backend (it runs below with its own build).
NFC_FILES=$(find mimc/src -name '*.c' ! -name mimc_storage_fs.c | sort)
# shellcheck disable=SC2086
par run nfc "$OUT/build-nfc" -D__CPPCHECK__ $NFC_FILES
# The Ultralight sources once more with the 2K model enabled: those branches
# are compiled out of the default build.
par run nfc2k "$OUT/build-nfc2k" -D__CPPCHECK__ \
	mimc/src/protocols/mf_ultralight/mf_ultralight.c \
	mimc/src/protocols/mf_ultralight/mf_ultralight_file.c \
	mimc/src/protocols/mf_ultralight/mf_ultralight_listener.c
# The whole stack once more with the large-ceiling configuration.
# shellcheck disable=SC2086
par run nfclarge "$OUT/build-large" -D__CPPCHECK__ $NFC_FILES
par run nfcfs "$OUT/build-fs" mimc/src/storage/mimc_storage_fs.c
# The opt-in Plus SL3 emulation: its listener and block store are compiled only
# in build-mfplus, where the 4210 B model also sizes the device union, so the
# two device serializers are analysed under that autoconf too.
# shellcheck disable=SC2046
par run mfplus "$OUT/build-mfplus" -D__CPPCHECK__ \
	$(find mimc/src/protocols/mf_plus -name '*.c' | sort) \
	mimc/src/device/mimc_device.c mimc/src/device/mimc_device_text.c
# Shared test infrastructure: one run per autoconf that links it. The storage suite and the
# Ultralight fixtures on the fs build; the ISO-DEP and protocol fixtures on the large build.
# The ztest headers are outside zephyr/include; the suites' own flags have them.
CI=(-I "$NCS_ROOT/zephyr/subsys/testsuite/ztest/include" -I "$NCS_ROOT/zephyr/subsys/testsuite/include" -I mimc/tests/common/storage_api
	-I mimc/tests/common/ul_fixtures
	-I mimc/tests/common/isodep_fixtures -I mimc/tests/common/proto_fixtures)
par run commonfs "$OUT/build-fs" -D__CPPCHECK__ \
	"${CI[@]}" mimc/tests/common/storage_api/storage_api.c \
	mimc/tests/common/ul_fixtures/fixtures.c
par run commonnfcs "$OUT/build-large" -D__CPPCHECK__ "${CI[@]}" \
	mimc/tests/common/isodep_fixtures/isodep_fixtures.c \
	mimc/tests/common/proto_fixtures/proto_fixtures.c
# The DK image's product configuration: the app and the fs storage backend with the LM20
# build's autoconf.h and devicetree.
par run applm20 "$OUT/build-applm20" -D__CPPCHECK__ apps/nfc_shell/src/main.c \
	apps/nfc_shell/src/shell_nfc.c mimc/src/storage/mimc_storage_fs.c

join
python3 - "$REPO" "$OUT" <<'PY'
import collections, re, sys, xml.etree.ElementTree as ET

repo, out = sys.argv[1] + "/", sys.argv[2]
MAND = {"9.1", "12.5", "13.6", "17.3", "17.4", "17.6", "19.1", "21.13", "21.17",
        "21.18", "21.19", "21.20", "22.2", "22.4", "22.5", "22.6"}
ADV = {"2.3", "2.4", "2.5", "2.6", "2.7", "4.2", "5.9", "8.7", "8.9", "8.11", "8.13",
       "10.5", "11.4", "11.5", "12.1", "12.3", "12.4", "13.3", "13.4", "15.1", "15.4",
       "15.5", "17.5", "17.8", "18.4", "18.5", "19.2", "20.1", "20.5", "20.10", "21.12"}
# Whole identifiers only, never substrings: "cl" must not match "cls", and
# the FWT macros are named in full (ISO14443_3A_FWT_*, MF_UL_FWT: both expand
# to K_USEC/K_MSEC), so another identifier containing "FWT" is not a (d).
TIME = re.compile(r"\b(K_MSEC|K_USEC|K_SECONDS|ISO14443_3A_FWT_[A-Z0-9_]+|MF_UL_FWT)\b")
# `cl`, `afl`, `full` and `all`: cppcheck 2.22 reads an identifier ending in a lowercase l that is
# otherwise a literal suffix as a 7.3 literal (the EMV field was renamed afl_data).
CL = re.compile(r"\b(cl|afl|full|all)\b")
# The definition macros of the stack and Zephyr that make an object with external linkage and the
# `extern` declarations of the link-time check (DEV-NFC-003).
DEFMAC = re.compile(r"\b(NFCS_STACK_DT_DEFINE|NFCS_CE_[A-Z0-9_]+_DEFINE)\(")
# ztest framework macros: their expansions carry
# the declarations and calls the rules below object to.
ZTM = re.compile(r"\b(ZTEST|ZTEST_SUITE)\(")
CONST = ("MIMC_BUF_DEFINE(", "K_THREAD_STACK_DEFINE(", "<= CONFIG_MIMC_MAX_FRAME", "LINE_MAX + 40U",
         "ARRAY_SIZE", "DIV_ROUND_UP", "BUILD_ASSERT", "PARITY", "parity", "txp[", "rxp[",
         "FAST_READ_MAX", "uint8_t tx_parity", "uint8_t rx_parity", "EMUL_BUF_MAX")


def category(rule):
    return "mandatory" if rule in MAND else ("advisory" if rule in ADV else "required")


TMCVT = re.compile(r"k_(cyc|ticks)_to_(us|ms|ns)_\w+\(")


def classify(rule, src, path="", raw="", cols=()):
    """Required findings: (b) tool limitation, (d) recorded deviation,
    a? unclassified (a real finding unless shown otherwise)."""
    if rule == "10.4" and TIME.search(src):
        return "d"  # DEV-ZEP-013 extended to 10.4 (k_timeout_t macros)
    if rule == "9.2" and ("K_MUTEX_DEFINE" in src or "K_SEM_DEFINE" in src):
        return "d"  # DEV-NFC-001 (K_MUTEX_DEFINE, extended to K_SEM_DEFINE in test code)
    if rule in ("8.4", "8.5", "9.2") and DEFMAC.search(src):
        return "d"  # DEV-NFC-003 (NFCS_STACK_DT_DEFINE, NFCS_CE_*_DEFINE)
    if rule == "11.1" and ("ARG_UNUSED(" in src or "rnd_a_fill = " in src):
        return "b"  # (void) of a function-pointer parameter; a function assigned to a pointer of its own type
    if path.startswith("mimc/tests/common/") and (
            (rule in ("8.4", "5.1", "5.2") and ZTM.search(src))
            or (rule in ("21.14", "21.16") and "zassert_mem_equal(" in src)
            or (rule in ("8.4", "10.4") and "K_THREAD_DEFINE(" in src)):
        return "b"  # ztest framework: ZTEST/ZTEST_SUITE generated declarations and names,
        #             zassert_mem_equal's memcmp, K_THREAD_DEFINE
    if rule == "10.4" and any(t in src for t in CONST):
        return "b"  # constant-expression exception not applied
    if rule == "10.8" and ("MIMC_BUF_DEFINE(" in src or "MF_ULTRALIGHT_MAX_PAGES + 1" in src):
        return "b"  # cast of a composite constant expression (build-asserted range)
    if rule == "10.8" and ("BITS(" in src or "MIMC_CRC_A_SIZE) * 8U" in src or "~STATIC_L_OTP" in src):
        return "b"  # narrowing within the unsigned category
    if rule == "7.3" and CL.search(src):
        return "b"  # identifier `cl`/`afl`/`full` matched as a literal suffix
    if rule == "10.8" and "(eq - tok)" in src:
        return "d"  # MISRA 10.8: ptrdiff_t to size_t, bounded by the line length
    if rule == "9.3" and ("{0U}" in src or "{0}" in src):
        return "b"  # the {0} exception with a U suffix
    if rule == "9.2" and "protocol_table" in src:
        return "b"  # fully braced designated initialisers
    if rule == "9.3" and re.search(r"^const struct (iso14443_[34]a)_data \w+ = \w+->\1;$", src):
        return "b"  # a struct copied from a member of its own type: no initializer list
    if rule == "5.7" and "struct mimc_buf" in src:
        return "b"  # one tag, forward declarations in other headers
    if rule == "20.7" and "MIMC_BUF_DEFINE" in src:
        return "b"  # token-pasted identifier parameter
    if rule == "21.6" and "snprintk" in src:
        return "b"  # Zephyr printk family, not <stdio.h>
    if rule == "10.4" and cols and all(TMCVT.match(raw[c - 1:]) for c in cols):
        # Zephyr time_units.h z_tmcvt macro body. cppcheck reports a finding
        # inside a macro expansion at the macro name's column, so only a
        # finding located exactly at k_cyc_to_* / k_ticks_to_* is classified,
        # never another 10.4 on the same line.
        return "b"
    return "a?"


RUNS = (
    "nfc", "nfc2k", "nfclarge", "nfcfs", "mfplus", "commonfs", "commonnfcs", "applm20",
)
sys.path.insert(0, repo + "scripts")
import misra_health  # noqa: E402

health = []
for name in RUNS:
    srcs = [l.strip() for l in open(f"{out}/{name}.files") if l.strip()]
    health += misra_health.check_run(f"{out}/{name}.xml", srcs, f"{out}/ran-{name}")
if health:
    print("misra-check: the analysis is incomplete, results are not trustworthy:")
    for h in health:
        print(f"  {h}")
    sys.exit(3)

rows = set()
cols = collections.defaultdict(set)  # (file, line, rule) -> reported columns
for name in RUNS:
    for e in ET.parse(f"{out}/{name}.xml").getroot().iter("error"):
        i = e.get("id")
        if not i.startswith("misra-c2012-"):
            continue
        loc = list(e.iter("location"))[-1]
        f = loc.get("file")
        f = f[len(repo):] if f.startswith(repo) else f
        if f.startswith(("mimc/src", "mimc/include", "apps/nfc_shell/src",
                         "mimc/tests/common/")):
            key = (f, int(loc.get("line")), i[len("misra-c2012-"):])
            rows.add(key)
            cols[key].add(int(loc.get("column", "0")))

count = collections.Counter()
req = collections.Counter()
with open(f"{out}/rows.tsv", "w") as tsv:
    for f, line, rule in sorted(rows):
        raw = open(repo + f).read().split("\n")[line - 1]
        src = raw.strip()
        cat = category(rule)
        cls = classify(rule, src, f, raw, cols[(f, line, rule)]) if cat == "required" else "-"
        count[cat] += 1
        if cat == "required":
            req[cls] += 1
        tsv.write(f"{rule}\t{cls}\t{f}:{line}\t{cat}\t{src[:110]}\n")
        if cat == "mandatory" or cls == "a?":
            print(f"  {cat} {rule} {cls} {f}:{line}: {src[:90]}")

print(f"misra findings: {sum(count.values())} = mandatory {count['mandatory']}, "
      f"required {count['required']}, advisory {count['advisory']}")
print(f"required: (b) tool limitation {req['b']}, (d) deviation {req['d']}, "
      f"unclassified (a?) {req['a?']}")
print(f"rows: {out}/rows.tsv")
sys.exit(1 if (count["mandatory"] or req["a?"]) else 0)
PY
