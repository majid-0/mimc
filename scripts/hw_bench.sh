#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
#
# One way to build and flash the bench images for the nRF54LM20 DK
# (nrf54lm20dk/nrf54lm20b/cpuapp). Steps for each test: docs/hardware/HOWTO.md.
#
#   scripts/hw_bench.sh list
#   scripts/hw_bench.sh --radio st25r  build
#   scripts/hw_bench.sh --radio st25r  flash [--image shell]
#   scripts/hw_bench.sh --radio pn7160 build      # the driver's own sample, NOT our HW tests
#   scripts/hw_bench.sh --radio pn7160-stack build  # apps/nfc_shell on the PN7160 over I2C (HW-22)
#   scripts/hw_bench.sh --radio three-radio build   # apps/nfc_shell, ST25R + NFCT + PN7160
#
# Options: --driver <path>  --pristine  --image <name>  --build-root <dir>  --dry-run
# Run with --help for the full text. Needs no hardware except for `flash`.

set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOARD="nrf54lm20dk/nrf54lm20b/cpuapp"
PN7160_OVERLAY="$REPO/boards/overlays/pn7160_i2c.overlay"
PN7160_STACK_OVERLAY="$REPO/apps/nfc_shell/boards/pn7160_lm20.overlay"
PN7160_STACK_CONF="prj.conf;boards/pn7160_lm20.conf"
THREE_OVERLAY="$REPO/apps/nfc_shell/boards/three_radio_lm20.overlay"
THREE_CONF="prj.conf;boards/three_radio_lm20.conf"
CACHE="${NFC_HW_BENCH_CACHE:-$HOME/.cache/nfc-hw-bench}"

RADIO=""
CMD=""
DRIVER=""
PRISTINE=1
FORCE=0
IMAGE=""
DRYRUN=0
LOGCONF=""
BUILD_ROOT="${NFC_HW_BUILD_ROOT:-$REPO/build-hw}"

die() { echo "hw_bench: $*" >&2; exit 2; }
say() { echo "hw_bench: $*"; }

usage() {
    cat <<'EOF'
usage: scripts/hw_bench.sh [--radio st25r|pn7160|pn7160-stack|three-radio] [options] build|flash|list

Commands
  list     Print which HW-x tests each --radio option serves (no --radio: all).
  build    Build every image of the chosen radio for the nRF54LM20 DK.
  flash    `west flash` one existing build (--image picks it; default is the
           first image). Refuses if that build does not exist. Run `build` first.

Radios
  st25r    ST25R3916B on SPI21 + NFCT. Image: shell (apps/nfc_shell).
  pn7160   The PN7160 driver's own sample (pn7160_shell) over I2C, NOT our HW tests;
           needs --driver.
  pn7160-stack
           Our shell on the stack's PN7160 (apps/nfc_shell, image pn7160-stack): PN7160 on
           i2c21 (SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11) + NFCT as the listen
           radio, no ST25R. Serves HW-22. Build only here; `flash` is run by hand at the bench.
  three-radio
           Our shell on all three radios of zephyr-nfc-stack (apps/nfc_shell, image
           three-radio): nfc-radio0 ST25R3916B on spi21, nfc-radio1 NFCT, nfc-radio2
           PN7160 on i2c22 (SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11). The pin of west.yml.
           Serves what st25r/shell and pn7160-stack serve, plus the PN7160 pairs.

Options
  --driver <path>     Use this stack checkout instead of the pin clone
                      (st25r, pn7160-stack; for pn7160: the PN7160 driver
                      checkout, required; not for three-radio).
  --incremental       Reuse the build directory (west -p auto). Default is a pristine build
                      (west -p always): a second build in the same directory fails on the
                      generated Kconfig fragments (mbedtls lines), so every build starts clean.
  --pristine          Accepted; it is the default now.
  --force             flash: flash even if the build is of other sources than the tree.
  --image <name>      Build or flash only this image.
  --build-root <dir>  Where build directories go (default: build-hw/ in the repo).
  --log               build: add apps/nfc_shell/diag_log.conf (console diagnostics,
                      docs/hardware/HOWTO.md); off by default.
  --dry-run           Print the west commands and do nothing (no clone, no build).
  -h, --help          This text.

Before a build the script prints the stack module path and commit and warns if
the commit is not the one pinned in west.yml.
EOF
}

# ---------------------------------------------------------------- arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --radio)       [ $# -ge 2 ] || die "--radio needs a value"; RADIO="$2"; shift 2 ;;
        --radio=*)     RADIO="${1#*=}"; shift ;;
        --driver)      [ $# -ge 2 ] || die "--driver needs a path"; DRIVER="$2"; shift 2 ;;
        --driver=*)    DRIVER="${1#*=}"; shift ;;
        --image)       [ $# -ge 2 ] || die "--image needs a name"; IMAGE="$2"; shift 2 ;;
        --image=*)     IMAGE="${1#*=}"; shift ;;
        --build-root)  [ $# -ge 2 ] || die "--build-root needs a directory"; BUILD_ROOT="$2"; shift 2 ;;
        --build-root=*) BUILD_ROOT="${1#*=}"; shift ;;
        --pristine)    PRISTINE=1; shift ;;
        --incremental) PRISTINE=0; shift ;;
        --force)       FORCE=1; shift ;;
        --log)         LOGCONF="$REPO/apps/nfc_shell/diag_log.conf"; shift ;;
        --dry-run)     DRYRUN=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        build|flash|list|identity)
            [ -z "$CMD" ] || die "more than one command ($CMD, $1)"
            CMD="$1"; shift ;;
        *)             die "unknown argument '$1' (try --help)" ;;
    esac
done

[ -n "$CMD" ] || { usage >&2; die "no command given (build, flash, list or identity)"; }
case "$RADIO" in
    ""|st25r|pn7160|pn7160-stack|three-radio) ;;
    *) die "unknown --radio '$RADIO' (expected st25r, pn7160, pn7160-stack or three-radio)" ;;
esac
if [ "$CMD" != "list" ] && [ "$CMD" != "identity" ] && [ -z "$RADIO" ]; then
    die "'$CMD' needs --radio st25r|pn7160|pn7160-stack|three-radio"
fi
if [ -n "$DRIVER" ] && [ "$RADIO" = "three-radio" ]; then
    die "--driver does not apply to --radio three-radio (it builds the west.yml zephyr-nfc-stack pin)"
fi

# ---------------------------------------------------------------- source identity
# A build is only as good as the sources it was made from. The identity is a hash over the
# CONTENT of every file the image is built from (committed, modified or untracked; not docs,
# *.md or tests, which are not in an image): the same tree under another commit id (a docs-only
# commit) has the same identity, an edit after the build has not.
# The list is sorted with LC_ALL=C: a locale-collated sort gave one tree two identities.
src_identity() {
    local list hashes
    list="$(cd "$REPO" && git ls-files -c -o --exclude-standard -- nfc apps src boards confs zephyr \
        CMakeLists.txt Kconfig prj.conf 'overlay-*.conf' sysbuild.cmake west.yml 2>/dev/null \
        | grep -vE '\.md$|(^|/)tests/' | LC_ALL=C sort -u | while IFS= read -r f; do
            [ -f "$REPO/$f" ] && printf '%s\n' "$f"
        done)"
    [ -n "$list" ] || { echo unknown; return 0; }
    hashes="$(cd "$REPO" && printf '%s\n' "$list" | git hash-object --stdin-paths)"
    paste -d' ' <(printf '%s\n' "$hashes") <(printf '%s\n' "$list") | shasum -a 256 | cut -d' ' -f1
}
if [ "$CMD" = "identity" ]; then
    src_identity
    exit 0
fi

# ---------------------------------------------------------------- images
images_for() {
    case "$1" in
        st25r)  echo "shell" ;;
        pn7160) echo "pn7160_shell" ;;
        pn7160-stack) echo "pn7160-stack" ;;
        three-radio) echo "three-radio" ;;
    esac
}

# ---------------------------------------------------------------- list
list_radio() {
    case "$1" in
        st25r) cat <<'EOF'
--radio st25r   ST25R3916B (SPI21) + NFCT. Our stack, module zephyr-nfc-stack.
  Images:  shell              apps/nfc_shell                    HW-1, HW-4, HW-5, HW-6b, HW-7..HW-17, HW-21 (shell commands)
  Serves:  HW-0..HW-5, HW-7..HW-17 and HW-21 (HW-6b needs a phone; HW-13/14/16 need cards).
EOF
        ;;
        pn7160) cat <<'EOF'
--radio pn7160  The PN7160 driver's own sample (module nfc_pn7160). NOT our HW tests.
  Needs:   --driver <checkout of the PN7160 driver> (no pin in west.yml).
  Image:   pn7160_shell       <driver>/samples/pn7160_shell     driver shell, no HW-x
  Serves:  none of HW-0..HW-22. What it can settle: the driver's open bench questions (NCI
           listen/field parameter IDs, TA1, the ISO-DEP status byte, the identity presented).
  Wiring:  I2C on i2c21 @ 0x28: SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11 (boards/overlays/pn7160_i2c.overlay,
           the driver's own overlay). P1.08/P1.09 are DK buttons 2 and 1.
EOF
        ;;
        pn7160-stack) cat <<'EOF'
--radio pn7160-stack  Our shell on zephyr-nfc-stack's PN7160 (NCI backend) + NFCT as the listen radio.
  Image:   pn7160-stack       apps/nfc_shell (boards/pn7160_lm20.{overlay,conf})   HW-22
  Serves:  HW-22 (read a Type A card, then Classic with saved keys). The PN7160 emulates a Type 4 tag
           and an APDU type A card only (the stack's ce.h); a frame-level card (Classic, Ultralight,
           bare 3A) is NFCT's. Everything it shows is UNVERIFIED until the run.
  Wiring:  as --radio pn7160 (i2c21, SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11).
EOF
        ;;
        three-radio) cat <<'EOF'
--radio three-radio  Our shell on all three DK radios of zephyr-nfc-stack (P6-3RADIO), the module at the west.yml pin.
  Image:   three-radio        apps/nfc_shell (boards/three_radio_lm20.{overlay,conf})
           nfc-radio0 = ST25R3916B (spi21: SCK P1.03, MOSI P1.04, MISO P1.05, CS P1.14, IRQ P1.12)
           nfc-radio1 = NFCT (listen A)
           nfc-radio2 = PN7160 (i2c22 @ 0x28: SDA P1.08, SCL P1.09, IRQ P1.10, VEN P1.11), NCI backend
  Serves:  the shell tests of --radio st25r (radios 0/1 unchanged), HW-22 (PN7160 = radio 2), HW-R
           with the PN7160 pairs. The three antennas are stacked: one pair at a time, the rest idle.
           P1.08/P1.09 are DK buttons 2 and 1 (disabled).
EOF
        ;;
    esac
}

if [ "$CMD" = "list" ]; then
    if [ -n "$RADIO" ]; then
        list_radio "$RADIO"
    else
        for r in st25r pn7160 pn7160-stack three-radio; do list_radio "$r"; echo; done
    fi
    exit 0
fi

# ---------------------------------------------------------------- image selection
ALL_IMAGES="$(images_for "$RADIO")"
if [ -n "$IMAGE" ]; then
    case " $ALL_IMAGES " in
        *" $IMAGE "*) ;;
        *) die "radio '$RADIO' has no image '$IMAGE' (images: $ALL_IMAGES)" ;;
    esac
fi

# ---------------------------------------------------------------- flash
if [ "$CMD" = "flash" ]; then
    img="${IMAGE:-${ALL_IMAGES%% *}}"
    bdir="$BUILD_ROOT/$img"
    if [ ! -f "$bdir/build.ninja" ] && [ ! -f "$bdir/zephyr/zephyr.elf" ]; then
        echo "hw_bench: no build for image '$img' at $bdir" >&2
        echo "hw_bench: run:  scripts/hw_bench.sh --radio $RADIO build" >&2
        exit 3
    fi
    # The build leaves a stamp (the identity of the sources it was made from, plus HEAD for the
    # record) only when it succeeded; a failed or missing build has none, and a build of other
    # sources than the tree has now (an edit after the build, another checkout) is refused. A commit
    # that only changes docs or tests leaves the identity alone.
    stamp="$bdir/.hw_bench_build"
    hexf="$bdir/zephyr/zephyr.hex"
    if [ ! -f "$stamp" ]; then
        echo "hw_bench: image '$img' has no successful-build stamp (the last build failed or was not made by hw_bench)" >&2
        echo "hw_bench: run:  scripts/hw_bench.sh --radio $RADIO build" >&2
        [ "$FORCE" -eq 1 ] || exit 3
    else
        built="$(sed -n 's/^src=//p' "$stamp")"
        now="$(src_identity)"
        if [ "$built" != "$now" ] && [ "$FORCE" -eq 0 ]; then
            echo "hw_bench: image '$img' was built from other sources than the tree has now (built ${built:0:12}, tree ${now:0:12}): build again (or --force)" >&2
            exit 3
        fi
    fi
    if [ -f "$hexf" ]; then
        say "hex: $hexf  built $(date -r "$hexf" '+%Y-%m-%d %H:%M:%S')  $(tr '\n' ' ' < "$stamp" 2>/dev/null)"
    fi
    say "flashing image '$img' from $bdir"
    if [ "$RADIO" = "pn7160" ]; then
        say "this is the PN7160 driver sample, not one of our HW-x tests"
    fi
    if [ "$RADIO" = "pn7160-stack" ]; then
        say "PN7160 stack image (HW-22): the PN7160 on i2c21 wired as in docs/hardware/HOWTO.md"
    fi
    if [ "$RADIO" = "three-radio" ]; then
        say "three-radio image: ST25R on spi21, NFCT, PN7160 on i2c22 (docs/hardware/HOWTO.md)"
    fi
    if [ "$DRYRUN" -eq 1 ]; then
        echo "DRY-RUN: west flash -d $bdir"
        exit 0
    fi
    # shellcheck disable=SC1091
    [ -n "${ZEPHYR_BASE:-}" ] || . "$REPO/scripts/ncs-env.sh" || exit 1
    exec west flash -d "$bdir"
fi

# ---------------------------------------------------------------- build helpers
PIN_REV=""
PIN_URL=""
PIN_PROJECT="zephyr-nfc-stack"
MODS=""   # ZEPHYR_MODULES of a stack build, set by stack_modules
read_pin() {
    # Revision and url of project $PIN_PROJECT in west.yml.
    local out rest line
    out="$(awk -v proj="$PIN_PROJECT" '
        /^[[:space:]]*- name:/ { cur = $3 }
        cur == proj && $1 == "url:"      { url = $2 }
        cur == proj && $1 == "revision:" { rev = $2; line = NR }
        END { print rev, url, line }' "$REPO/west.yml")"
    rest="${out#* }"
    PIN_REV="${out%% *}"
    PIN_URL="${rest%% *}"
    line="${rest#* }"
    [ -n "$PIN_REV" ] && [ -n "$PIN_URL" ] || die "cannot read the $PIN_PROJECT pin from west.yml"
    [[ "$PIN_REV" =~ ^[0-9a-fA-F]{40}$ ]] \
        || die "west.yml line $line: $PIN_PROJECT revision is missing or not a full SHA: '$PIN_REV'"
}

resolve_pin_driver() {
    # resolve_pin_driver <west.yml project name>: DRIVER = --driver, or a private worktree of the pin.
    PIN_PROJECT="$1"
    read_pin
    if [ -n "$DRIVER" ]; then
        [ -d "$DRIVER" ] || die "--driver '$DRIVER' is not a directory"
        DRIVER="$(cd "$DRIVER" && pwd)"
        return 0
    fi
    # Default: a git worktree of the west.yml pin in the cache, never the
    # shared SDK copy (which tracks main) and never a driver tree we do not own.
    local dir="$CACHE/$PIN_PROJECT-$PIN_REV"
    DRIVER="$dir"
    if [ "$DRYRUN" -eq 1 ]; then
        say "dry run: stack module would be the west.yml pin $PIN_REV of $PIN_PROJECT, a git worktree made from $PIN_URL in $dir"
        return 0
    fi
    if [ ! -e "$dir/.git" ]; then
        local src="${PIN_URL#file://}"
        if [ "$src" = "$PIN_URL" ]; then
            # Not a file:// path: one bare clone of the URL in the cache, fetched when the pin is not in it.
            src="$CACHE/$PIN_PROJECT.git"
            if [ ! -d "$src" ]; then
                say "cloning $PIN_URL into $src"
                mkdir -p "$CACHE" || die "cannot create $CACHE"
                git clone --quiet --bare "$PIN_URL" "$src" || /usr/bin/git clone --quiet --bare "$PIN_URL" "$src" \
                    || die "cannot clone $PIN_URL; pass --driver <path>"
            fi
            git -C "$src" cat-file -e "$PIN_REV^{commit}" 2>/dev/null \
                || git -C "$src" fetch --quiet "$PIN_URL" "+refs/heads/*:refs/heads/*" \
                || /usr/bin/git -C "$src" fetch --quiet "$PIN_URL" "+refs/heads/*:refs/heads/*" \
                || die "cannot fetch $PIN_URL; pass --driver <path>"
        fi
        say "making $dir (git worktree add --detach at $PIN_REV, from $src)"
        mkdir -p "$CACHE" || die "cannot create $CACHE"
        git -C "$src" worktree add --quiet --detach "$dir" "$PIN_REV" \
            || die "cannot make $dir: git worktree add --detach at $PIN_REV from $src failed; pass --driver <path> to use a checkout"
    fi
}

report_pin_driver() {
    # Always print path and commit; shout when it is not the west.yml pin.
    local head pin dirty desc LABEL="STACK"
    head="$(git -C "$DRIVER" rev-parse HEAD 2>/dev/null || echo unknown)"
    desc="$(git -C "$DRIVER" describe --tags --always 2>/dev/null || echo '-')"
    pin="$(git -C "$DRIVER" rev-parse --verify --quiet "$PIN_REV^{commit}" 2>/dev/null || true)"
    dirty=""
    if [ -n "$(git -C "$DRIVER" status --porcelain 2>/dev/null)" ]; then dirty=" (UNCOMMITTED CHANGES)"; fi
    echo "=============================================================="
    echo "$LABEL module path   : $DRIVER"
    echo "$LABEL module commit : $head ($desc)$dirty"
    echo "west.yml pin        : $PIN_REV${pin:+ = $pin}"
    if [ "$DRYRUN" -eq 1 ] && [ ! -e "$DRIVER/.git" ] \
        && [ "$DRIVER" = "$CACHE/$PIN_PROJECT-$PIN_REV" ]; then
        echo "(dry run: not made yet)"
    elif [ -z "$pin" ]; then
        echo "!!!! WARNING: this stack module checkout does not contain the pinned revision $PIN_REV."
        echo "!!!! It is NOT the tested stack. Results not comparable to docs/hardware/HOWTO.md."
    elif [ "$head" != "$pin" ] || [ -n "$dirty" ]; then
        echo "!!!! WARNING: stack module commit $head differs from the west.yml pin $pin"
        echo "!!!! (or has uncommitted changes). This is an UNTESTED stack revision."
    else
        echo "matches the west.yml pin."
    fi
    echo "=============================================================="
}

stack_modules() {
    # MODS: the NCS workspace's modules without nfc-st25r3916 and zephyr-pn7160, which define the
    # same devicetree compatibles as zephyr-nfc-stack (docs/BUILD_AND_TEST.md, 5.2).
    # A dry run does not call west.
    if [ "$DRYRUN" -eq 1 ]; then
        MODS="<west list without nfc-st25r3916 and zephyr-pn7160>"
        return 0
    fi
    local root="${NCS_ROOT:-$(dirname "$ZEPHYR_BASE")}"
    MODS="$(cd "$root" && west list -f '{name} {abspath}' |
        awk '$1 != "zephyr" && $1 != "nfc-st25r3916" && $1 != "zephyr-pn7160" { print $2 }' |
        paste -sd';' -)"
    [ -n "$MODS" ] || die "west list in $root gave no modules"
}

run() {
    echo "+ $*"
    if [ "$DRYRUN" -eq 1 ]; then return 0; fi
    "$@"
}

PSTR=(-p auto)
if [ "$PRISTINE" -eq 1 ]; then PSTR=(-p always); fi
stamp_build() {
    # stamp_build <bdir> <identity>: the identity taken BEFORE the build, written only after a good build.
    local dirty=no
    [ -z "$(git -C "$REPO" status --porcelain 2>/dev/null)" ] || dirty=yes
    printf 'src=%s\ncommit=%s\ndirty=%s\n' "$2" "$(git -C "$REPO" rev-parse HEAD 2>/dev/null)" "$dirty" > "$1/.hw_bench_build"
}

west_build() {
    # west_build <image> <app-dir> [cmake args...]
    local img="$1" app="$2"; shift 2
    local bdir="$BUILD_ROOT/$img"
    if [ -n "$LOGCONF" ]; then
        set -- "$@" "-DEXTRA_CONF_FILE=$LOGCONF"
    fi
    if [ -n "$MODS" ]; then
        set -- "$@" "-DZEPHYR_MODULES=$MODS"
    fi
    say "building image '$img' -> $bdir"
    if [ "$DRYRUN" -eq 1 ]; then
        echo "DRY-RUN: west build --no-sysbuild ${PSTR[*]} -b $BOARD $app -d $bdir -- $*"
        return 0
    fi
    local ident
    ident="$(src_identity)"
    rm -f "$bdir/.hw_bench_build" # a failed build leaves no stamp
    # the build id of `nfc version`: the first 12 hex digits of the identity stamped below
    case "$app" in
        */apps/nfc_shell) set -- "$@" "-DNFC_STACK_ID=${ident:0:12}" ;;
    esac
    if west build --no-sysbuild "${PSTR[@]}" -b "$BOARD" "$app" -d "$bdir" -- "$@"; then
        stamp_build "$bdir" "$ident"
    else
        return 1
    fi
}

# ---------------------------------------------------------------- build
if [ "$DRYRUN" -eq 0 ]; then
    # shellcheck disable=SC1091
    [ -n "${ZEPHYR_BASE:-}" ] || . "$REPO/scripts/ncs-env.sh" || exit 1
    command -v west >/dev/null || die "west not on PATH (source scripts/ncs-env.sh)"
fi

want() { [ -z "$IMAGE" ] || [ "$IMAGE" = "$1" ]; }
rc=0
mkdir -p "$BUILD_ROOT" 2>/dev/null || true

case "$RADIO" in
    st25r)
        resolve_pin_driver zephyr-nfc-stack
        report_pin_driver
        stack_modules
        EXTRA="-DZEPHYR_EXTRA_MODULES=$DRIVER"
        if want shell; then
            west_build shell "$REPO/apps/nfc_shell" "$EXTRA" || rc=1
        fi
        ;;
    three-radio)
        resolve_pin_driver zephyr-nfc-stack
        report_pin_driver
        stack_modules
        echo "=============================================================="
        echo "Three-radio image (P6-3RADIO): apps/nfc_shell, ST25R (0) + NFCT (1) + PN7160 (2)."
        echo "Devicetree: $THREE_OVERLAY   Config: boards/three_radio_lm20.conf"
        echo "PN7160 on i2c22 (i2c21 is spi21's peripheral). P1.08/P1.09 = DK buttons 2/1."
        echo "=============================================================="
        west_build three-radio "$REPO/apps/nfc_shell" \
            "-DDTC_OVERLAY_FILE=$THREE_OVERLAY" "-DCONF_FILE=$THREE_CONF" \
            "-DZEPHYR_EXTRA_MODULES=$DRIVER" || rc=1
        ;;
    pn7160-stack)
        resolve_pin_driver zephyr-nfc-stack
        report_pin_driver
        stack_modules
        # A private clone (or --driver) is an extra module: it wins over the NCS workspace copy,
        # which tracks main. Nothing is ever built inside the driver tree.
        PN_EXTRA=("-DZEPHYR_EXTRA_MODULES=$DRIVER")
        echo "=============================================================="
        echo "PN7160 stack image (HW-22): apps/nfc_shell, the stack's PN7160 over I2C + NFCT."
        echo "Devicetree: $PN7160_STACK_OVERLAY   Config: boards/pn7160_lm20.conf"
        echo "BUILD ONLY here. P1.08 and P1.09 (DK buttons 2 and 1) carry the I2C bus."
        echo "=============================================================="
        west_build pn7160-stack "$REPO/apps/nfc_shell" \
            "-DDTC_OVERLAY_FILE=$PN7160_STACK_OVERLAY" "-DCONF_FILE=$PN7160_STACK_CONF" \
            "${PN_EXTRA[@]}" || rc=1
        ;;
    pn7160)
        [ -n "$DRIVER" ] || die "--radio pn7160 needs --driver <checkout of the PN7160 driver>: west.yml has no pin for it"
        [ -d "$DRIVER" ] || die "--driver '$DRIVER' is not a directory"
        DRIVER="$(cd "$DRIVER" && pwd)"
        [ "$DRYRUN" -eq 1 ] || [ -d "$DRIVER/samples/pn7160_shell" ] || die "$DRIVER has no samples/pn7160_shell"
        say "PN7160 driver: $DRIVER (commit $(git -C "$DRIVER" rev-parse HEAD 2>/dev/null || echo unknown))"
        PN_EXTRA=("-DZEPHYR_EXTRA_MODULES=$DRIVER")
        echo "=============================================================="
        echo "PN7160: this builds the DRIVER'S OWN sample, not our HW-x tests."
        echo "Devicetree: $PN7160_OVERLAY (i2c21 @ 0x28: SDA P1.08, SCL P1.09,"
        echo "  IRQ P1.10, VEN P1.11; P1.08/P1.09 are DK buttons 2 and 1)."
        echo "=============================================================="
        west_build pn7160_shell "$DRIVER/samples/pn7160_shell" \
            "-DDTC_OVERLAY_FILE=$PN7160_OVERLAY" "${PN_EXTRA[@]}" || rc=1
        ;;
esac

if [ "$rc" -ne 0 ]; then
    echo "hw_bench: BUILD FAILED" >&2
    exit 1
fi
if [ "$DRYRUN" -eq 0 ]; then
    say "done. Flash with: scripts/hw_bench.sh --radio $RADIO flash [--image <name>]  (images: $ALL_IMAGES)"
fi
exit 0
