<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Build and test

How to build the product app (`apps/nfc_shell`), run the suites, and run the whole set of merge
checks on your machine. Every check below runs locally. The commands were verified on macOS.

## 1. Toolchain (NCS v3.4.1)

You need nRF Connect SDK v3.4.1 (Zephyr 4.4.2) and its toolchain bundle (for example from
`nrfutil toolchain-manager`), and `qemu-system-arm` on `PATH` for the qemu suites. A fresh
workspace from this repository's manifest is in the README ("Build from a fresh clone").
`scripts/ncs-env.sh` sets up a shell for an installed NCS; give it the two paths of your install:

```bash
export NCS_ROOT=<your NCS v3.4.1 directory>           # holds zephyr/, nrf/, modules/
export NCS_TOOLCHAIN=<your NCS v3.4.1 toolchain bundle>   # holds bin/ and opt/zephyr-sdk/
source scripts/ncs-env.sh     # sets PATH, ZEPHYR_TOOLCHAIN_VARIANT, ZEPHYR_SDK_INSTALL_DIR, ZEPHYR_BASE
west --version
```

Without the two variables the script tries the default paths of an NCS install on macOS.

## 2. One NCS version

NCS **v3.4.1** everywhere. The version lives in one place: the `nrf`
`revision` in `west.yml`; the Zephyr SDK version is the one NCS declares (`zephyr/SDK_VERSION`).

## 3. Suites (Twister, `qemu_cortex_m3` and `mps2/an385`)

Every suite lives in `mimc/tests/<suite>` (the app's own in `apps/nfc_shell/tests`). Cards the
suites load are `.nfc` files in `mimc/tests/fixtures/<protocol>/`, named only through `nfc_fixture()`
(a missing file is a configure error).
Run from the NCS workspace root (`$NCS_ROOT`, exported by `ncs-env.sh`) with an
absolute `-T` path and `--no-sysbuild`. Use your own `-O` output directory. One suite:

```bash
REPO=$PWD                       # this repository
source "$REPO/scripts/ncs-env.sh"
cd "$NCS_ROOT"
west twister -T "$REPO/mimc/tests/util_buf" -p qemu_cortex_m3 -t ci_unit \
  --no-sysbuild -O "$REPO/twister-out/util_buf"
```

Expected: `... executed test configurations passed (100.00%)`. Suites that need the stack
module (the `nfcs_*` suites, `svc`, the storage suites) need section 5;
`scripts/run_suites.sh <name> <dir>...` sets that up and picks each suite's CI platform.
The full list is `scripts/suites/unit.txt` (qemu_cortex_m3) and `scripts/suites/mps2.txt` (mps2/an385),
one suite directory per line (`scripts/run_all_suites.sh` runs them all).

## 4. The product app (`apps/nfc_shell`): DK images and the bench

`apps/nfc_shell` is the product app; the repo root is only the `mimc` module and the west
manifest. Its scenarios are in `apps/nfc_shell/sample.yaml`:

| Scenario | Image |
|---|---|
| `apps.nfc_shell.lm20dk` | nRF54LM20 DK: ST25R3916B (`spi21`, radio 0) + NFCT (radio 1), LittleFS |
| `apps.nfc_shell.lm20dk.three_radio` | the same plus the PN7160 on `i2c22` (radio 2) and the NTAG I2C 2K model (`MIMC_MF_ULTRALIGHT_I2C_2K`) |
| `apps.nfc_shell.lm20dk.pn7160` | PN7160 + NFCT, no ST25R |
| `apps.nfc_shell.l15dk` | nRF54L15 DK: NFCT only |

The stack module must be visible to the build (section 5). One scenario with Twister:

```bash
west twister -T apps/nfc_shell -s apps.nfc_shell.lm20dk \
  -p nrf54lm20dk/nrf54lm20b/cpuapp --build-only --no-sysbuild -O twister-out/nfc_shell_lm20dk
```

The app has no qemu image of its own. Without hardware the shell runs in its
tests, `apps/nfc_shell/tests` on `mps2/an385` (section 6), in the scenario `apps.nfc_shell.nfcs`: the
bench, three emulated chips of zephyr-nfc-stack as radios 0 to 2 (`boards/overlays/nfcs_bench.overlay`
and `nfcs_bench.conf`: the ST25R3916B, the NFCT and the PN7160), with a card of the stack's test
support on the antenna of radio 0:

```bash
scripts/run_suites.sh bench apps/nfc_shell/tests   # the last line is FAIL=<n>
```

The tests have a second scenario, `apps.nfc_shell.nfcs_i2c_2k`: the same suite with
`MIMC_MF_ULTRALIGHT_I2C_2K` (the 492-page MIFARE Ultralight model, as the three-radio DK image sets it).

The samples have no qemu board file either: to try them without hardware, build them
for `mps2/an385` with an emulated chip of zephyr-nfc-stack as `nfc-radio0`
(`-DEXTRA_DTC_OVERLAY_FILE=../../boards/overlays/nfcs_emul_st25r.overlay
-DEXTRA_CONF_FILE=../../boards/overlays/nfcs_emul_st25r.conf`, or the `nfcs_emul_pn7160` pair). Their
tests (`samples/*/tests`) run there, with a card model of the stack's test support on the antenna.

The bench images (and flashing) go through `scripts/hw_bench.sh` (section 5, `docs/hardware/HOWTO.md`).
The app's README is `apps/nfc_shell/README.md`.

## 5. Where the radios' module comes from

The radios are driven by zephyr-nfc-stack (module `nfc_stack`), pinned in `west.yml` to a full
SHA. In a workspace made from this repository's manifest (`west init -m`, `west update`), west
fetches it and the build finds it. `scripts/run_suites.sh`, `scripts/run_all_suites.sh`,
`scripts/misra-check.sh` and `scripts/hw_bench.sh` also work in an existing NCS install: they make a
clone of the pin once, in a cache directory of your home (`$NFC_STACK_MODULE` names another clone),
and never build inside it. A build by hand in such an install gives the stack and this repository
as extra modules:

```bash
source scripts/ncs-env.sh
cd "$NCS_ROOT"
west build --no-sysbuild -p always -b nrf54lm20dk/nrf54lm20b/cpuapp -d <build> <app> -- \
  "-DZEPHYR_EXTRA_MODULES=<nfc-stack>;<this repository>"
```

Twister takes the same value with `-x=ZEPHYR_EXTRA_MODULES=...`. If your NCS install lists other
modules that define the same devicetree compatibles as the stack (an older NFC chip driver), leave
them out of the build with a `-DZEPHYR_MODULES=...` list that does not name them.

## 6. The library (mimc/)

The layered stack is a Zephyr module (`zephyr/module.yml`, sources in `mimc/`). It is off unless
`CONFIG_MIMC=y`. Add the repo as an extra module and enable it:

```bash
west build -b qemu_cortex_m3 <app> -- -DZEPHYR_EXTRA_MODULES="$REPO" -DCONFIG_MIMC=y
```

A suite past 88 % of `qemu_cortex_m3`'s 64 KB RAM runs on `mps2/an385` (4 MB RAM) instead, with
`-p mps2/an385` and an `mps2_an385.overlay` in the suite's `boards/` directory; these suites are listed in
`scripts/suites/mps2.txt`. Today: `mimc/tests/svc` and `apps/nfc_shell/tests` (and the nfcs_* suites).

The large configuration is the `mimc.nfcs_families.large` variant of `mimc/tests/nfcs_families`
(`mimc/tests/nfcs_families/boards/large.conf`) and runs only on `mps2/an385`: `MIMC_MAX_FRAME=4096` with 4096-byte blocks,
an 8191-byte APDU bound, a 32 KB Type 4 NDEF file, an 8 KB MIFARE DESFire file and RAM storage slots of
128 KB, which only the board's 4 MB hold. Run it alone with
`west twister -T mimc/tests/nfcs_families -s mimc.nfcs_families.large -p mps2/an385 --no-sysbuild -O <out>`.

The suites that put a card model of zephyr-nfc-stack on a chip run on the emulated ST25R3916B, and
a scenario of them runs the same cases on the emulated PN7160 (the NCI backend), which presents
cards of NFC-A, NFC-B, NFC-F and NFC-V: `mimc.nfcs_mf_plus.pn7160`, `mimc.nfcs_nfcbf.pn7160` (the 3B and 4B cards and the FeliCa Lite and
Standard cards) and `mimc.nfcs_nfcv.pn7160` (the ISO 15693-3 and SLIX cards), each built with
`-DTEST_READER=PN7160` (`extra_args` of its `testcase.yaml`). `mimc.nfcs_families.supported_nci` is the PN7160
as `nfc-radio0` of the session runner: it states the radio's caps and reads a card of each technology
in a detect session and a poller session (`src/test_poll_cards.c`); the same file runs its NFC-F
cases on the ST25R3916B in `mimc.nfcs_families.runner`. What no suite reads is a card that a chip
emulates (a reader of a listening chip is not in the stack's test support).

Layer rules (include direction, `API.md`/`DEFAULTS.md` per module dir, Kconfig
symbols documented, no shell code below the app) are checked by a stdlib-only
script, with its own tests (pytest):

```bash
python3 scripts/check_nfc_layers.py          # exit 0 = clean; one line per violation
python3 scripts/check_host_layers.py         # host layers HL1, HL2 (bench scripts); same exit codes
python3 -m pytest scripts/tests -q
```

The checker also covers `apps/` (rule R7): an app includes only `<mimc/...>`,
`<zephyr/...>`, libc and its own files.

## 7. The CI set, run locally

These are the merge checks. Run them before a pull request, in this order (pytest is the one
Python package they need beyond the standard library: `python3 -m pip install pytest`):

```bash
source scripts/ncs-env.sh
python3 scripts/check_stale.py                    # staleness rules, every rule enforced
python3 scripts/check_nfc_layers.py               # layer rules R1..R18
python3 scripts/check_cards.py                    # cards/ directory rules CD1..CD5
python3 scripts/check_release_tree.py             # release manifest rules R1..R4 (no excluded path)
python3 scripts/check_host_layers.py              # host layer rules HL1, HL2
python3 scripts/check_licence.py                  # licence rules L1..L8 (GPL readiness)
scripts/check_api_docs.sh                         # doxygen on mimc/Doxyfile, warnings fail (needs doxygen)
python3 -m pytest scripts/tests -q
scripts/suite_lock.sh scripts/run_all_suites.sh . full   # every suite: FAIL=0, layers exit 0
scripts/misra-check.sh                            # MISRA C:2012, exit 0
west twister -T apps -T samples -t ci_build --build-only --no-sysbuild   # the DK images
```

The last line needs the stack module (section 5) and takes a while. The Zephyr compliance check
runs with these excludes:

```bash
python3 "$ZEPHYR_BASE/scripts/ci/check_compliance.py" \
  -e KconfigBasic -e KconfigBasicNoModules -e Kconfig -e SysbuildKconfig \
  -e SysbuildKconfigBasic -e SysbuildKconfigBasicNoModules -e Gitlint -e Identity -e ClangFormat \
  -c origin/main..
```

While a full run holds `.suite.lock`, run only targeted suites (`scripts/run_suites.sh <name> <dir>...`).

## 8. Hardware (nRF54LM20 DK)

The hardware method (the bench profiles on the three-radio image, the manual cases HW-*, commands and
pass lines) is `docs/hardware/HOWTO.md`; what the hardware proved is `docs/hardware/SUPPORT.md`.

## 9. The documentation site

The site (Sphinx with Breathe over the Doxygen XML of `mimc/Doxyfile`, the narrative pages through
MyST) is `docs/conf.py`, `docs/index.rst` and `docs/api/`. Read the Docs builds it from
`.readthedocs.yaml`. To build it locally, make a venv once (nothing is installed by the script) and
run it:

```bash
python3 -m venv <venv> && <venv>/bin/pip install -r docs/requirements.txt
NFC_DOCS_PYTHON=<venv>/bin/python scripts/build_docs.sh <site-dir>
```

Needs `doxygen` 1.9 or newer on `PATH`. Warnings are errors; open `<site-dir>/index.html`.

## Known issues

- `scripts/run_suites.sh <name> samples/clone_replay/tests`: `test_empty_antenna_is_no_tag` fails
  (`Assertion failed at .../src/test_nfcs.c:111: assert_last_line`). Add entries here as `command`
  and the failing error line.
