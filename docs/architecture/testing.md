<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Testing and quality tooling

## Levels

```text
level 4  bench            real radios, black box over the shell      docs/architecture/bench-tools.md
level 3  session suites   whole sessions on the stack's emulated chips (QEMU)
level 2  family suites    reader against mimc's own listener, or a scripted exchange
level 1  unit suites      util, card model, file, keys, storage
level 0  checkers         layer rules, licence, stale words, MISRA
```

What each level proves, and what it cannot:

| Level | Proves | Cannot prove |
|---|---|---|
| unit | codecs, crypto against known answers, parsers, storage atomicity | anything on the air |
| family | command order, state machines, error handling, both directions against each other | that a real card agrees: both ends are mimc's |
| session | claims, start/stop order, budget, runner behaviour, capability decisions on emulated chips | RF timing, real silicon |
| bench | a radio reads what another radio emulates; real cards | exhaustive error paths |

## Platforms

All automated suites are Zephyr twister suites on QEMU. No hardware is involved.

| Platform | Used for | List |
|---|---|---|
| qemu_cortex_m3 (64 KB RAM) | util suites, card model, file, keys | scripts/suites/unit.txt |
| mps2/an385 (4 MB RAM) | everything on the stack path, storage, svc, shell, samples | scripts/suites/mps2.txt |

A suite whose RAM use passes about 88 % of the small platform runs on the large one.

## Emulated radios

The emulated chips are the **stack's** test drivers, not mimc code: an emulated ST25R3916B on
an emulated SPI bus, an emulated PN7160 on an emulated I2C bus, and a model of the NFCT
peripheral. They are wired by devicetree overlays (boards/overlays/nfcs_emul_*.overlay,
nfcs_bench.overlay) with the same compatibles as the real chips. So the code under test, from
`mimc_run_start()` down to the chip driver, is the product code.

Cards in the emulated field come from the stack's card model (`<nfc_stack/test/card_model.h>`).
mimc's test glue plugs its own listeners in as the card logic (mimc/tests/common):

| Helper | Role |
|---|---|
| nfcs_card_host.c | host a mimc listener as a card model (ISO-DEP at APDU level; type A frame cards) |
| nfcs_card_dev.c, bench_card.c | turn any `struct mimc_card` into a card model |
| nfcs_card.c | place a card, run one stack session, run a family call on the target, clean up |
| nfcs_listen_air.c | a scripted wire between a reader and a card-emulation handler, with no radio |
| classic_card, st_card | a Classic card in the emulated ST25R's field through the emulator's test interface (the card model cannot do the parity bits) |
| mf_plus_card | a scripted Plus SL3 card with its own codec |
| storage_api | a backend-neutral storage suite shared by the RAM and LittleFS suites |

A limit that shapes the whole test set: the stack's test support has **no reader model for a
listening chip**. A listen session can be started and stopped on an emulated radio, but nothing
reads it over the emulated air, except on the NFCT model whose reader side a test can play.

## Suites

| Suite | What it covers |
|---|---|
| mimc/tests/util_* | one per util module; known-answer vectors for the ciphers |
| mimc/tests/device_model | `struct mimc_card`, the protocol table, per-family reset/copy/compare |
| mimc/tests/device_file | `.nfc` load, save and streaming per family, on embedded fixtures |
| mimc/tests/keys | keys file parse, lookup order, atomic rewrite, the storage lock, `auth_for` |
| mimc/tests/storage_ram, storage_fs | the shared storage suite plus backend specifics (slots; rename, remount, full disk) |
| mimc/tests/svc | read, clone, verify, replay; a second caller is refused |
| mimc/tests/nfcs_families | the largest: 3A, 4A, Type 4, NTAG 424; the runner (choose, stop, end, budget); claims and start/stop order with four radios; capability decisions per radio; listen sessions on the NFCT model |
| mimc/tests/nfcs_classic | reader and card with no radio; RF link on ST25R; chip link on PN7160; emulation on NFCT; the public API |
| mimc/tests/nfcs_ultralight | read, password, counters, write, sector select, AES; the listener command matrix |
| mimc/tests/nfcs_desfire | read and write against the listener; EV1 and EV2; the admin session |
| mimc/tests/nfcs_mf_plus | scripted SL3 card; known-answer tests; the listener |
| mimc/tests/nfcs_nfcbf | 3B, 4B, FeliCa reads; listeners frame by frame |
| mimc/tests/nfcs_nfcv | ISO 15693 and SLIX reads; listeners at handler level |
| mimc/tests/nfcs_apps | EMV and Aliro: reader, hostile cards, file, listener; a link-time "no crypto" check |
| apps/nfc_shell/tests | the real shell commands on a three-chip image; output text compared |
| samples/*/tests | the samples' logic |
| scripts/tests (pytest) | the checkers, the bench tools with a fake shell, the shell contract |

Fixtures are `.nfc` files under mimc/tests/fixtures, embedded at build time.

## Not covered by automation

- A reader reading what a radio **emulates**, over the air, for Type 4, MIFARE DESFire, NTAG 424, EMV,
  Aliro, MIFARE Ultralight, FeliCa, NFC-B, NFC-V. Emulation is proven at handler level; the air is the
  bench's job.
- Real silicon behaviour, RF timing, phone interoperability.
- Any real DESFire EV2/EV3, NTAG 424, MIFARE Plus, EMV or Aliro card: for these families both
  ends of every test are mimc's own.
- Classic through svc, and the svc replay read-back (the tests call skip).
- A runner start/stop loop and the stack fault restart (the test rules document lists them as
  not written).
- The DK images: build only.

## Running the suites

| Script | What it runs |
|---|---|
| scripts/run_suites.sh `<name>` `<suite dir>...` | the named suites, each on every platform whose list names it, then the layer checker |
| scripts/run_all_suites.sh | both lists, then five checkers |
| scripts/suite_lock.sh `<cmd>` | a lock so that two full runs never overlap (they made QEMU time out) |

Both runners call `west twister` per suite with the stack as an extra module and the old driver
modules removed from the module list (see [on-the-stack](on-the-stack.md)). A suite fails on a
failed or errored case, or when no case ran.

run_all_suites.sh prints `FAIL=0` or `FAIL=1`. The suites and every checker feed that
value. See [code review](code-review.md) F-04.

GitHub CI is disabled; every gate runs locally (docs/BUILD_AND_TEST.md:5).

## Checkers

| Checker | Rules | Purpose |
|---|---|---|
| scripts/check_nfc_layers.py | R1..R18 | layering, crypto confinement, public surface, stack boundary; see [modules](modules.md) |
| scripts/check_host_layers.py | HL1, HL2 | import and command-string rules of the bench scripts |
| scripts/check_stale.py + stale_rules.toml | S1..S14 (16 ids with S1F and S13P) | old names and paths, process words in product code, suite lists in step with the suites, orphan fixtures, dead links |
| scripts/check_licence.py | L1..L8 | SPDX line per file, a provenance row per source file, credits |
| scripts/check_release_tree.py | R1..R4 | what may ship |
| scripts/check_cards.py | CD1..CD5 | committed real-card dumps carry no secret |
| scripts/check_api_docs.sh | - | Doxygen on the public headers, warnings are errors |

docs/PROVENANCE.md is maintained with two helpers under scripts/release (one adds rows for new
files, one aligns SPDX lines); check_licence.py only verifies.

## MISRA tooling

scripts/misra-check.sh:

1. builds six real configurations with west, so that a real generated configuration header
   exists (shell tests on the three-chip image, the NTAG I2C 2K variant, Plus emulation, the
   LittleFS backend, a large-limits build, the DK app);
2. runs cppcheck with its MISRA addon and a project addon over mimc/src, mimc/include, the
   shell app and part of the test helpers;
3. classifies each finding: unclassified, tool limitation, or deviation;
4. exits 0 when there is no Mandatory finding and no unclassified Required finding.

- scripts/cppcheck_misra_13_5_calls.py adds Rule 13.5 for function calls on the right of `&&`
  and `||`, which the stock addon does not report. A call is allowed when its body is local and
  writes only its own locals, or is on a reviewed list of pure functions.
- scripts/misra_health.py checks that the run itself is trustworthy: no fatal analysis error,
  and the project addon really ran on every file.
- Deviation records are in docs/MISRA.md and in each module's `API.md`.
- Only built configurations are analysed; other `#if` branches are not.

A 192-byte stack frame limit is a build error in five places: the l3 writer and admin files and
the DESFire, Plus, Ultralight and NTAG 424 modules (their CMakeLists.txt). The library uses no
heap.

## Test rules

docs/contracts/TEST_RULES.md states the project's test rules. They name the storage-write wrap and
the larger stacks of some suites, and no longer ask for the thread analyzer; see
[code review](code-review.md) F-31.
