<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# mimc verification on zephyr-nfc-stack

mimc's half of the one full verification after the final switch: every suite of both suite lists
once, then the hardware profiles `stress` and `soak` on the three-radio image, each row beside its
row of the baseline record. Verdict column: `equal` (passes as the baseline's run did), `better`,
`removed` (the baseline row's suite or stage is gone), `new` (no baseline row), or `worse` where a
run falls below its baseline row.

Stack pin of this branch: the first runs (suites, `stress`, `soak` of 2026-11-26) are at `d26652aaf8e12368ac22932b0672b88e2365bdf2`
(`grep -c -E "revision: d26652a[0-9a-f]{33}$" west.yml` gave `1`). The closing run is at
`19311d83b4bba698fa68930fdabc38b9b8302a7b` (`grep -c -E "revision: 19311d8[0-9a-f]{33}$" west.yml` gives `1`, and
`git grep -n -e d26652a -- west.yml scripts docs` prints nothing). No bench image is built at an older pin. The closing proof of the switch
(the profile `functional`, "The closing proof of the switch" below) is at `ccecfb33d9fa189cd3522615fd67af80f9aeb12e` (the stack with the caller's FSCI,
a stack that polls can emulate, the NFC-F listen of the ST25R3916).

## Suites

`scripts/run_suites.sh` with the directories of `scripts/suites/unit.txt` and `scripts/suites/mps2.txt`,
2026-11-26. First run at commit `75abc0dfc348fa7df7f7849603b807f8d054d4d9` (the old radio layer and core
removed, pin d26652a): 31 suite directories, 2756 of 2756 cases, `FAIL=0`. **Closing run** at
`553f6a8d83d518b563c683bbf81e6d3fe47aa48a` (pin 19311d8, the listener's ATS handed to the stack): 31 suite
directories, **2765 of 2765 cases, `FAIL=0`**; the table is the closing run (three suites gained cases from the
merge: `nfcs_families` 325 to 330, `nfcs_desfire` 152 to 153, `nfcs_apps` 340 to 343). The baseline has one
number for the whole set (888/888) and none per suite, so the per-suite baseline cells say
`not measured`.

| suite | platform | baseline row | this run (cases) | verdict |
|---|---|---|---|---|
| `mimc/tests/util_buf` | qemu_cortex_m3 | not measured | 14 of 14 | equal |
| `mimc/tests/util_crc` | qemu_cortex_m3 | not measured | 17 of 17 | equal |
| `mimc/tests/util_des` | qemu_cortex_m3 | not measured | 17 of 17 | equal |
| `mimc/tests/util_aes` | qemu_cortex_m3 | not measured | 13 of 13 | equal |
| `mimc/tests/util_ev2` | qemu_cortex_m3 | not measured | 22 of 22 | equal |
| `mimc/tests/util_kv` | qemu_cortex_m3 | not measured | 17 of 17 | equal |
| `mimc/tests/util_ndef_build` | qemu_cortex_m3 | not measured | 15 of 15 | equal |
| `mimc/tests/util_apdu` | qemu_cortex_m3 | not measured | 27 of 27 | equal |
| `mimc/tests/util_isodep` | qemu_cortex_m3 | not measured | 25 of 25 | equal |
| `mimc/tests/util_crypto1` | qemu_cortex_m3 | not measured | 12 of 12 | equal |
| `mimc/tests/util_isodep_link` | qemu_cortex_m3 | not measured | 22 of 22 | equal |
| `mimc/tests/device_model` | qemu_cortex_m3 | not measured | 103 of 103 | equal |
| `mimc/tests/device_file` | mps2/an385 | not measured | 114 of 114 | equal |
| `mimc/tests/keys` | mps2/an385 | not measured | 142 of 142 | equal |
| `mimc/tests/svc` | mps2/an385 | not measured | 33 of 33 | equal |
| `mimc/tests/storage_ram` | mps2/an385 | not measured | 114 of 114 | equal |
| `apps/nfc_shell/tests` | mps2/an385 | not measured | 134 of 134 | equal |
| `mimc/tests/storage_fs` | mps2/an385 | not measured | 42 of 42 | equal |
| `mimc/tests/nfcs_families` | mps2/an385 | not measured | 330 of 330 | equal |
| `mimc/tests/nfcs_classic` | mps2/an385 | not measured | 227 of 227 | equal |
| `mimc/tests/nfcs_desfire` | mps2/an385 | not measured | 153 of 153 | equal |
| `mimc/tests/nfcs_mf_plus` | mps2/an385 | not measured | 169 of 169 | equal |
| `mimc/tests/nfcs_ultralight` | mps2/an385 | not measured | 295 of 295 | equal |
| `samples/read_tag` | mps2/an385 | not measured | 18 of 18 | equal |
| `samples/emulate_tag` | mps2/an385 | not measured | 3 of 3 | equal |
| `samples/clone_replay/tests` | mps2/an385 | not measured | 11 of 11 | equal |
| `samples/write_ndef/tests` | mps2/an385 | not measured | 20 of 20 | equal |
| `samples/loyalty_card/tests` | mps2/an385 | not measured | 26 of 26 | equal |
| `mimc/tests/nfcs_nfcv` | mps2/an385 | none | 93 of 93 | new |
| `mimc/tests/nfcs_nfcbf` | mps2/an385 | none | 194 of 194 | new |
| `mimc/tests/nfcs_apps` | mps2/an385 | none | 343 of 343 | new |
| all suites of both lists | qemu_cortex_m3 + mps2/an385 | 888/888 (35 run + 3 build-only configurations) | 2765 of 2765, `FAIL=0` | equal |

Baseline rows whose suite is gone:

| baseline row (suites under `mimc/tests/`) | verdict |
|---|---|
| `hal_mock`, `hal_conformance_mock`, `hal_nfct`, `st25r_contract`, `hal_st25r`, `hal_pn7160`, `core`, `core_two_sessions` | removed (the old radio layer and core) |
| `iso14443_3a`, `pair_classic` | removed |
| `emv`, `aliro` | removed (their cases are in `nfcs_apps`) |
| `mf_desfire`, `pair_desfire` | removed |
| `mf_plus`, `pair_mf_plus`, `ntag424`, `pair_ntag424` | removed |
| `felica`, `pair_felica`, `iso14443_3b`, `iso14443_4b`, `pair_iso14443_b` | removed |
| `iso15693_3`, `pair_iso15693`, `slix`, `pair_st25r_bfv` | removed |
| `hal_pn7160_read`, `hal_st25r_l3` | removed |
| `l3`, `e2e` | removed |
| `apps/nfc_shell` and `samples/clone_replay` (the qemu_cortex_m3 images) | removed (no mock radio, so no qemu image; the DK images are the ci_build matrix) |

## Hardware: stress and soak on the stack

The profiles are the two long ones of `docs/hardware/HOWTO.md`; their baseline rows are the
2026-11-22 runs on the old radio layer (the baseline record, "Hardware profiles"). The bench image is
`three-radio`, built at the pin `d26652a` (above).

| profile | baseline row (old radio layer) | this run (stack, pin d26652a) | verdict |
|---|---|---|---|
| `stress` | PASS, 2026-11-22, commit bd3efd9c (270 min budget) | FAIL, 2026-11-26 14:26-14:48, commit a756b5ac, `<results>/stress-1`: crashed at stage `writes-emulated` (exit 69, `radio reference 'dk0/2' matches 0 radios`); stages `reads-x5` and `reads-x30` ran to the end, five stages never ran; see "The stress run" below | worse |
| `soak` | PASS, 2026-11-22, commit bd3efd9c, 41 loops (95 min budget) | FAIL, 2026-11-26 15:05-16:35, commits a756b5ac and ef590cb2, `<results>/soak-1`: completed, 110 loops, uptime rising, read mean +1.7 % (criterion 5 PASS), 4 new failures (criterion 3 FAIL): the same ATS-only diffs on Type 4, 4A and MIFARE DESFire (0/110 each) and Classic 97/110; NTAG215 read 110/110 and write 110/110; no PN7160 pair (radio 2 disabled in boards.toml) | worse |

First lines of the bench run: `nfc radios` listing three radios ready, then on the NFCT by hand
`nfc emulate <a stored NTAG> 1`, `nfc stop`, and the two once more.

| row | result |
|---|---|
| the NFCT's listen stop (stack fix, pin d26652a) | **proved**, 2026-11-26, image 7392dd3a, by hand: `nfc emulate cmp 1` -> `Emulating cmp (NTAG213)`, `nfc stop` -> `Stopped`, again `Emulating cmp (NTAG213)` and `Stopped` |

The rows an earlier bench smoke run left open, closed by this run:

| row | result |
|---|---|
| PN7160 reads of NFC-B cards (pending the repin) | not proved: no NFC-B case is planned, no radio of the DK emulates B (see "The closing run on the bench") |
| PN7160 reads of NFC-F cards (pending the repin) | not proved, for the same reason |
| PN7160 reads of NFC-V cards (pending the repin) | not proved, for the same reason |
| the PN7160 pairs the smoke run listed as "not planned" (`nfc radios` could not list the radio ready) | planned and run in the closing run (radio 2 enabled): the PN7160 as the card and as the reader; results in "The closing run on the bench": ATS fields on its cards, flaky Classic reads with it as the reader, `-5 (EIO)` on two DESFire fixtures |
| the rows with the NFCT as the card (the failure of the smoke run on the NFCT's stop) | run in the stress run: the NFCT's stop and every restart of an emulation passed (no `Stop failed`), the NTAG/Ultralight rows pass 85/85; the ISO-DEP rows and Classic fail for other reasons, see "The stress run" |

## The stress run (2026-11-26, `<results>/stress-1`, commit a756b5ac, image 7392dd3a)

Run with `python3 scripts/hw_run.py --results <dir> -- --profile stress`. Verdict FAIL:
last wrapper invocation crashed, 5 stages not complete, 20 new failures. Radios discovered: `dk0/0`
(ST25R3916B) and `dk0/1` (NFCT); the PN7160 `dk0/2` is `enabled = false` in `scripts/hw_replay/boards.toml`
(a workaround of the smoke run), so **no PN7160 pair was planned and the rows the smoke run
left open (PN7160 reads of NFC-B, NFC-F, NFC-V; the PN7160 pairs) did not run.** Every case that ran has the
NFCT as the card (`dk0/1`: `put`, `emulate`, then `read` on the ST25R `dk0/0`).

The crash: stage `writes-emulated` names `dk0/2` in its pairs and `resolve_ref` raises `ValueError` (`scripts/nfchw/cases/common.py:219`). Stages
`writes-emulated`, `writes-type4`, `pingpong`, `generations` and `conformance` did not run (the `conformance` stage names
the suite `hal_conformance_dk`, removed with the old radio layer: it would be `removed`).

Read stages (`reads-x5`: 75 cases planned, 35 case ids; `reads-x30`: 13), by family (report.md, radio x protocol):

| family (NFCT as the card, ST25R reads) | result | what failed |
|---|---|---|
| NTAG / MIFARE Ultralight | 85/85 pass | none (NTAG I2C Plus 2K: the known failure K-I2C2K, image built without I2C 2K) |
| ISO 14443-4A (`Iso14443_4a_sample`, `_legacy_ats`) | 0/40 | the ATS only: `TA(1): 77 -> 00`, `TB(1): 81 -> 80`, `T1...Tk missing` (legacy ATS: `T0 78 -> 75`, `TA(1) 80 -> 00`, `TB(1) 70 -> 80`) |
| Type 4 (`Type4_1200`, `_empty`, `_uri`) | 0/45 | the same three ATS fields |
| MIFARE DESFire (`_2app`, `_EV1_legacy_ats`, EV1 sample) | 0/45 | the same ATS fields |
| EMV (`Emv_visa`), Aliro (`Aliro_sample`) | 0/5 each | the same ATS fields |
| MIFARE Classic | 71/95 (74.7 %) | 19 reads `Read failed: -116 (ETIMEDOUT)` spread over nine fixtures (e.g. `flipper_ours/MfClassic_1K_4b` 29/35, `_2K_7b` 2/5), and `MfClassic_1K_partial` 0/5: `read-back: Block 7 differs` (a sector trailer) |

Reading of the ISO-DEP rows: every diff is an ATS field. The tag's data is read back whole. This is the difference
recorded as owed earlier (until the stack lets the caller set the ATS, the ATS
a reader sees from an emulated 4A card is the stack's, not the saved card's TA(1) 80h and historical bytes). The harness
has no rule for it, so each row is "unexplained". On the old radio layer these rows passed. The Classic timeouts and the partial card's block 7 have no explanation in the
files. A read that times out is not the "no card found" that the NFCT's sense mode would give, but the files do not rule it
out either; a stack-side log of one failing Classic read is needed (a debug image with the stack's logs on shows how).

Verdict against the baseline (PASS on the old layer): `worse` for `stress`. The stress row below the baseline and the
bench row with the NFCT as the card failing at the pin are findings for mimc and the stack project.

## The closing run on the bench (pin 19311d8)

The runs above stay as the runs they were, with their causes. The closing run is at the final code of that day (the pin moved to
`19311d83b4bba698fa68930fdabc38b9b8302a7b`, the listener's ATS handed to the stack), `CONFIG_NFC_STACK_CE_FRAME_MAX=256` in the five DK confs
(the old layer's listen frames were 128 to 256 bytes), radio 2 enabled in `scripts/hw_replay/boards.toml`, the `conformance` stage out of `stress`
and `functional`, and the printed radio names (`st25r@0`, `pn7160@28`) beside the old ones in the `card_names` and `reader_names` of
`scripts/hw_replay/rules.toml`. Image: built from commit `c870d9f1` (identity `553f6a8d`), the pin lines `west.yml pin : 19311d83b4bba698fa68930fdabc38b9b8302a7b = 19311d83b4bba698fa68930fdabc38b9b8302a7b` and `matches the west.yml pin.`, no `!!!! WARNING`
in the build log, flashed.

| row | result at pin 19311d8 |
|---|---|
| `nfc radios`: three radios ready | ready: `st25r@0`, `nfct@d6000`, `pn7160@28` (image c870d9f1, identity 553f6a8d, FLASH 304720 B, RAM 98000 B; the image at 7392dd3a had 302320 B and 96688 B: +2400 B flash, +1312 B RAM from the 256-byte card frame bound and the merge) |
| the NFCT's listen stop, emulate / stop / emulate / stop (proved at d26652a, above) | proved at 19311d8 too: `Emulating cmp (NTAG213)`, `Stopped`, `Emulating cmp (NTAG213)`, `Stopped` |
| `stress` (every read x5, the sample sets x30, writes, ping-pong 100, generations 20), PN7160 on | **stopped by hand** after 77 min (2026-11-26 19:02-20:15, commit 0e0134e2, `<results>/closing-stress`, wall 4656 s): `reads-x5` complete (150 case ids, 4377 s), `reads-x30` cut at its start, `writes-emulated`, `writes-type4`, `pingpong` and `generations` never ran; report verdict FAIL (75 new failures); a fix of the ISO-DEP T0 FSCI and a short rerun follow. Verdict against the baseline: `worse` (stopped, not finished) |
| `soak` (90 min loop) | not run: the closing run was stopped before it; it follows the fix, in the short rerun |
| ISO-DEP rows with the NFCT as the card: the ATS fields (the ATS table of the listener change) | one diff left per row, **`T0` FSCI** (`75 -> 78`; `TA(1)` and `TB(1)` are explained by `isodep-ta1-106` and `isodep-tb1-stack-fwi`): 4A, DESFire, Aliro `1 unexplained of 3 diffs`, Type 4 `1 unexplained of 2`; `Emv_visa` passes (10/10). Cause: the stack presents FSCI 8 (`CONFIG_NFC_STACK_CE_FRAME_MAX=256`) above the stored FSCI 5 of those fixtures; the ATS table: a stored FSCI below the stack's does not close, the stack never goes lower: **owed**, field T0 FSCI, radio NFCT |
| ISO-DEP rows with the ST25R3916B and the PN7160 as the card: TB(1) measured per radio | PN7160 as the card: `3 unexplained of 5 diffs` (4A, DESFire, Aliro; Type 4 `3 of 4`; EMV `2 of 3`): `ATQA`, `TB(1)` (no rule: measured `40`, "rule to add"), `TC(1)` (`02 -> 00`: the ATS table says equal, so `worse`: PN7160, TC(1)); `T0` and `TA(1)` are explained by rule. DESFire with the PN7160 as the card: `Read failed: -5 (EIO)` (two fixtures). ST25R3916B as the card: **`Emulate failed: -134 (ENOTSUP)` in every planned case with it as the card** (the type A families, 5 of 5 runs each): no TB(1) measurable |
| PN7160 reads of NFC-B, NFC-F, NFC-V (the smoke run's rows pending the repin) | **not planned, so not proved**: no fixture of NFC-B, NFC-F or NFC-V is in the plan, because no radio of the DK emulates B, F or V as the card (the stress report's radio by protocol table has only the type A families). Neither passed nor failed: a proof on this bench cannot be had on this board without a real NFC-B, NFC-F or NFC-V card (the attended checks) |
| Classic rows (19 timeouts and `MfClassic_1K_partial` in the first run) | NFCT as the card, ST25R reading: **0/65, `No card found (10 s)` on every fixture** (it was 71/95 passing in the first run at d26652a); NFCT as the card, PN7160 reading: 42/65, flaky (`No card found`, `-116 ETIMEDOUT`, `-5 EIO`). A new failure mode against the first run (same NFCT card side, new pin, 256-byte frame bound): a finding for mimc and the stack project; nothing changed here |

## The closing proof of the switch (the first functional run, pin ccecfb33)

This is the closing proof of the switch (the closing runs above stopped). Its definition: **every fixture card on every capable pair of the three radios,
once, unattended, no manual reader and no phone**: the profile `functional` (`scripts/hw_replay/profiles.toml`: every read and write case once, its chains once; no conformance stage). `stress`, `soak` and
the replay of stored real cards are not part of it; the rows of them above stand as written.

| item | value |
|---|---|
| run | `python3 scripts/hw_run.py --results <results>/functional-1 -- --profile functional`, 2026-11-27 from 04:19:54 (the last stage started 04:54:12; wall 2223 s), commit `1aa4ea17` (code of `ca4ba289`), exit 1 |
| image | built and flashed at `bd093551`, the two pin lines `west.yml pin : ccecfb33d9fa189cd3522615fd67af80f9aeb12e = ccecfb33d9fa189cd3522615fd67af80f9aeb12e` and `matches the west.yml pin.`, no `!!!! WARNING`; `CONFIG_NFC_STACK_CE_FRAME_MAX=256`, `CONFIG_NFC_STACK_ST25R3916_LISTEN_F=y`; FLASH 306020 B, RAM 98576 B (the closing image above: 304720 B and 98000 B) |
| radios | `nfc radios`: `st25r@0` (listen A, F), `nfct@d6000` (listen A), `pn7160@28` (listen A and B at APDU level), three ready; the NFCT's `emulate` / `stop` twice by hand before the run: held |
| planned and executed | 226 cases planned (the dry run); executed: reads 107 (PASS 12, PASS-EXPECTED 12, FAIL 21, FAIL-READ 22, ERROR 40), writes 98 (PASS 6, FAIL-WRITE 12, ERROR 80), generations 20 (PASS 3, PASS-EXPECTED 3, FAIL 2, ERROR 12), ping-pong 1 (ERROR 1); SKIP: the phone pairs and the real-card rows (`needs operator`), the fixtures without a capable pair, and in the writes stage the fixtures that are not writable (7 `type not writable`, 1 `no NDEF message`) |
| verdict of the tool | FAIL: criterion 1 (wrapper completed) PASS, 2 (no planned case left unrun) PASS, **3 (no new failure) FAIL: 179 new failures**, 4 and 5 not applicable |
| the baseline | the baseline record holds the old radio layer's profile `stress` as PASS (2026-11-22, commit `bd3efd9c`, data kept with the bench records). Its report's radio-by-protocol table has **every pair this run has**: the ST25R3916B as the card (`E`) for Aliro, EMV, FeliCa (51 of 51), ISO-DEP, DESFire, NTAG/Ultralight (86 of 86) and Type 4 (100 % each), the PN7160 as the card for the ISO-DEP kinds (100 %), the NFCT as the card for the type A kinds and Classic (100 %), the Type 4 writes (120 of 120), the ping-pong and the generations; the known failures on these pairs were `K-I2C2K` (the NTAG I2C Plus 2K, 0 of 5 on three pairs: the image has no I2C 2K) and `K-4B` (the PN7160 4B card read by the ST25R3916B, 0 of 5: parked for the phone round). Each row is judged against that 100 % and against the closing run above where it ran; the one place the baseline has no row is named: the write cases of the five Ultralight/NTAG fixtures with the ST25R3916B as the card (its write cases with the ST25R3916B as the card are Type 4 only) |

How a row is judged: against the ATS table of the listener change per radio and the rules of `scripts/hw_replay/rules.toml` (`isodep-ta1-106`, `isodep-tb1-stack-fwi`, `pn7160-listen-fsci-8`, `pn7160-listen-rid-random`,
`felica-listen-mrt-widened`, `felica-key-version-not-read`, the card counters). `equal`: passes as the baseline did; `better`: passes where the closing run above failed; `owed (<field>, <request>)`: a difference the stack
has not delivered the means for; `TB(1) measured <value>, rule to add`: the field differs and no rule names that radio; `worse`: below the baseline. `new`: a case without a baseline row, judged on its own (the failing cases named); only the ten write cases of the five Ultralight/NTAG fixtures with the ST25R3916B as the card are `new`, the baseline row above has every other pair of this run.

### The three pairs named for this proof

| pair | planned | passed | what the tool reported |
|---|---|---|---|
| a FeliCa card emulated on a radio and read by another: the ST25R3916B (`dk0/0`) as the card, the PN7160 (`dk0/2`) reading | reads 4 (`Felica_lite_v4`, `Felica_standard`, `Felica_standard_tree`, `flipper_ours/Felica`), generation 1 | **4 of 4 reads** (`PASS-EXPECTED`) **and the generation chain** (`PASS`, 3 generations identical) | the only differences are the two rules: `felica-listen-mrt-widened` (the Manufacture Parameter the radio presents) and `felica-key-version-not-read` (the key versions of a Standard card). `equal` (baseline: FeliCa as the card 51 of 51, read 51 of 51). The stack says its NFC-F listen has not run on hardware before; it ran here |
| an ISO 14443-4B card emulated on the PN7160 and read by the ST25R3916B (`dk0/2` to `dk0/0`) | read 1 (`Iso14443_4b_sample`) | **0 of 1**: the card was found and read; the read-back differs in one field: `Protocol info differs` (1 unexplained of 1 diffs) | stored `80 71 85`; mimc states `80 71 84` (the CID bit of FO cleared: the 4B listener takes no CID) and the controller builds byte 1, FSCI, the NAD bit and ADC b4 itself (ce.h "Controller"). The tool prints no bytes for this field, so the value the reader got is not recorded: a rule for it is to add, with the value measured by a rerun. still a fail, as the baseline's known failure `K-4B` was (0 of 5): `equal` in outcome, the symptom changed: the card is found and read now and one difference is named. `K-4B` no longer matches (the rule needs `FAIL-READ` with the symptom "No card found", `rules.toml:471`): it is to be retired |
| an ISO-DEP card emulated on the ST25R3916B and read by the PN7160 (`dk0/0` to `dk0/2`) | reads 10 (Aliro 1, DESFire 3, EMV 1, ISO-DEP 2, Type 4 3), writes 4 (both Type 4 fixtures, `write` and `write-refusal`), ping-pong 1, generations 2 (`Type4_1200` replay and chain) | reads **0 of 10**; in every read the card was found and read; **the single unexplained difference of every read is `TB(1)`** (`81 -> 80`, `70 -> 80`): `TB(1) measured 80, rule to add` (the ST25R3916B; the rule `isodep-tb1-stack-fwi` names the NFCT only). `TA(1)` (`isodep-ta1-106`) and `T0` (FSCI: no diff) are equal; writes: `Type4_uri` 2 of 2, `Type4_1200` 0 of 2 (`write failed: No card found`); ping-pong `ERROR hop 3 emulate failed: -22 (EINVAL)` | the reads: `TB(1) measured 80, rule to add` (the baseline passed them all: the field is the stack's value, as the ATS table says); the `Type4_1200` writes and the ping-pong: **`worse`**, named in the tables below |

### Reads: one row per pair and family (card radio to reader radio)

| pair (card to reader) | family | planned | passed | differences and the rule that explains each | last column |
|---|---|---|---|---|---|
| ST25R3916B to PN7160 | FeliCa | 4 | 4 | `felica-listen-mrt-widened`, `felica-key-version-not-read` | `equal` (baseline 51 of 51) |
| ST25R3916B to PN7160 | ISO-DEP (4A 2, DESFire 3, EMV 1, Aliro 1, Type 4 3) | 10 | 0 | TB(1) only: `TB(1) measured 80, rule to add`; TA(1) by `isodep-ta1-106`; T0 equal; TC(1) equal | TB(1) measured 80, rule to add (ST25R3916B); the baseline passed them all |
| ST25R3916B to PN7160 | NTAG / Ultralight | 12 | 3 (`MfUltralight_AES`, `_NTAG210`, `_NTAG212`: identical) | `MfUltralight_NTAG_I2C_1K`: `Pages read: 231 -> 229` (unexplained); `NTAG_I2C_Plus_2K`: `put failed: Bad line 9: -ENOTSUP`, the known failure K-I2C2K (the image has no I2C 2K); seven `read failed: No card found (10 s)`: `MfUltralight_Nano`, `Ntag213_locked`, `Ntag215`, `Ntag216`, `Ultralight_11`, `Ultralight_21`, `Ultralight_C`. In the run's order the four fixtures before the `put failed` of `NTAG_I2C_Plus_2K` were found (three identical, `NTAG_I2C_1K` with the page difference) and **every one after it was not found**, while the ISO-DEP kinds on the same radio kept working; in the writes stage 0 of 10 NTAG cases passed (9 `No card found`, 1 `ETIMEDOUT`); in the later generations stage `Ntag215` was found again (3 generations identical, the counter rules) | **`worse`** (baseline: NTAG/Ultralight as the card on the ST25R3916B 86 of 86): the nine failing cases named |
| PN7160 to ST25R3916B | ISO-DEP (4A 2, DESFire 3, EMV 1, Type 4 3) | 9 | 0 | `ATQA` (UID-size bits `44 -> 04`, `03 44 -> 03 04`, `00 44 -> 00 04`: no rule), `TB(1)` (`81 -> 40`, `70 -> 40`: `TB(1) measured 40, rule to add`), `TC(1)` (`02 -> 00`: the ATS table says equal), `T0` FSCI by `pn7160-listen-fsci-8` (the controller's FSCI 8: owed, the stack states the controller's and NCI 2.0 Table 42 has no parameter), `TA(1)` by `isodep-ta1-106`, EMV UID by `pn7160-listen-rid-random` | same fields as the closing run: **worse** (`TC(1)`, `ATQA`), TB(1) measured 40, rule to add, T0 owed |
| PN7160 to ST25R3916B | Aliro | 1 | 0 | `Read failed: -5 (EIO)` | **worse** (closing run: `3 unexplained of 5`; now a read error) |
| PN7160 to ST25R3916B | ISO 14443-4B | 1 | 0 | `Protocol info differs` (above) | `equal` in outcome to the baseline's `K-4B` (0 of 5; its table has no 4B row), the card is found now; the failing case named |
| NFCT to ST25R3916B | ISO-DEP (Aliro, DESFire 2 of 3, EMV) | 4 ran | 4 | `PASS-EXPECTED`: `isodep-ta1-106`, `isodep-tb1-stack-fwi`; **`T0` FSCI no longer differs** (closing run: owed, `75 -> 78`) | `equal`; `better` than the closing run |
| NFCT to ST25R3916B | ISO-DEP (the rest: DESFire EV1 sample, ISO-DEP 2, Type 4 3) | 6 | 0 | `ERROR emulate failed: -5 (EIO)`: the NFCT's emulate fails from case 44 on (below) | **worse** (the NFCT's emulate) |
| NFCT to ST25R3916B | NTAG / Ultralight | 12 | 0 | 11 `ERROR emulate failed: -5 (EIO)`, 1 `put failed: -ENOTSUP` (K-I2C2K) | **worse** (closing run: 106 of 110 passed) |
| NFCT to ST25R3916B | MIFARE Classic | 13 | 0 | 12 `read failed: No card found (10 s)` (before the NFCT's EIO: from the first case), 1 `ERROR emulate failed: -5 (EIO)` | **worse** (closing run: 0 of 65, `No card found`; the first run: 71 of 95); open, recorded as it runs |
| NFCT to PN7160 | ISO-DEP (Aliro, DESFire 2 of 3, EMV) | 4 ran | 4 | `PASS-EXPECTED`, the same two rules; T0 equal | `equal`; `better` than the closing run |
| NFCT to PN7160 | ISO-DEP (the rest) | 6 | 0 | `ERROR emulate failed: -5 (EIO)` | **worse** (the NFCT's emulate) |
| NFCT to PN7160 | NTAG / Ultralight | 12 | 0 | 11 `ERROR emulate failed: -5 (EIO)`, 1 `put failed: -ENOTSUP` (K-I2C2K) | **worse** |
| NFCT to PN7160 | MIFARE Classic | 13 | 9 (`MfClassic_1K_4b`, `_1K_7b`, `_Mini_4b`, and the six `flipper_ours` 1K, 2K, 4K cards: identical) | `1K_partial`: `Read failed: -5 (EIO)`; `4K_4b`: `Read failed: -116 (ETIMEDOUT)`; `flipper_ours` `Mini_4b`, `Mini_7b`: `ERROR emulate failed: -5 (EIO)` | **worse** (below the first run's pass; about the closing run's 42 of 65) |

Not planned (the tool's reason): `iso14443_3b/*` (2) `no capable coupled pair for ISO14443-3B`; `iso15693_3/*` (2) `no capable coupled pair for ISO15693-3`; `slix/*` and `flipper_ours/Slix_*` (5) `no capable coupled pair for SLIX`; the six `ultralight/` duplicates
`same content as flipper_ours/...`. The PN7160 emulates 4B and not 3B: no 3B row exists. None of these is `lost`: no baseline row had a radio as a 3B, 15693 or SLIX card on this board.

### Writes, generations and ping-pong

| stage | pair | planned | passed | what failed | last column |
|---|---|---|---|---|---|
| writes | PN7160 to ST25R3916B (Type 4 2 fixtures, `write` and `write-refusal`) | 4 | **4** | none | `equal` (baseline: Type 4 as the card on the PN7160, written, 100 %) |
| writes | ST25R3916B to PN7160 (Ultralight/NTAG 5 fixtures, Type 4 2) | 14 | 2 (`Type4_uri` `write` and `write-refusal`) | 12 `FAIL-WRITE`: 11 `No card found (10 s)` (nine of the Ultralight/NTAG cases and both `Type4_1200` cases) and 1 `write:Ntag213_locked` is the known failure K-F1 (`Write failed part way: -116 (ETIMEDOUT): no pages written`) | the two `Type4_1200` cases: **`worse`** (baseline: Type 4 written on this pair, 100 %); the ten Ultralight/NTAG cases: `new` (no baseline write case with the ST25R3916B as the card), 10 failing, all named above; `write:Ntag213_locked` is the known failure K-F1 (tracking: "measured in the baseline only") |
| writes | NFCT to ST25R3916B and to PN7160 | 40 and 40 | 0 and 0 | 80 `ERROR emulate failed: -5 (EIO)` | **worse** (the NFCT's emulate) |
| generations | ST25R3916B to PN7160 (`Felica_standard`, `Ntag215`, `Type4_1200`: a replay half and a chain each) | 6 | 5: the three chains (3 generations identical; the `Ntag215` chain by the counter rules) and the FeliCa and `Ntag215` replay halves (`PASS-EXPECTED`) | the `Type4_1200` replay half: `TB(1) 70 -> 80` | the chains `equal`; the replay half: TB(1) measured 80, rule to add |
| generations | PN7160 to ST25R3916B (`Type4_1200`) | 2 | 1: the chain (3 generations identical) | the replay half `3 unexplained of 4`: ATQA, `TB(1) 40`, `TC(1)` | the chain `equal`; the replay half: **`worse`** (`TC(1)`, ATQA), TB(1) measured 40, rule to add |
| generations | NFCT to both (`MfClassic_1K_4b`, `Ntag215`, `Type4_1200`: a replay half and a chain each, two readers) | 12 | 0 | 12 `ERROR emulate failed: -5 (EIO)` | **worse** |
| ping-pong | ST25R3916B and PN7160, `Type4_1200` | 1 | 0 | `ERROR hop 3 emulate failed: -22 (EINVAL)`: the card emulated at hop 3 is the copy read from the PN7160's card, whose ATQA is `00 04` with a 7-byte UID (the PN7160's own UID-size bits, above); mimc passes a stored ATQA as it is and the stack answers `-EINVAL` when the ATQA and the UID length disagree (an open question: the ATQA of a card file). A reading of the evidence, not proved: the hop's ATQA was not printed | **`worse`** (baseline: the ping-pong passed) |

### What the run shows

- **The three named pairs are capable and were run.** FeliCa on the ST25R3916B read by the PN7160 passes (4 of 4); the ISO-DEP kinds on the ST25R3916B are found and read by the PN7160 with `TB(1)` the only difference of every read (the rule to add);
  the 4B card on the PN7160 is found and read by the ST25R3916B with its protocol info differing.
- **The FSCI of T0 is closed on the NFCT and the ST25R3916B**: no `T0` difference remains on a read of either radio's card (closing run: `75 -> 78` on the NFCT). On the PN7160 it stays the controller's, covered by `pn7160-listen-fsci-8` (owed).
- **The NFCT's emulate fails from case 44 on** (reads `[44/159]`, 04:27:48: `flipper_ours/MfClassic_Mini_4b.nfc` NFCT to PN7160, `Emulate failed: -5 (EIO)`) and never recovers in the 29 minutes that follow (reads, writes, generations; the earlier `-5 (EIO)` of reads at `[4]` and `[10]` are read errors of the PN7160 and of the Classic read, not emulate errors; 37 EIO errors in reads, 80 in writes, 12 in generations). The case before it
  (`[43]`, Classic `flipper_ours/MfClassic_Mini_4b.nfc` NFCT to ST25R3916B) ended `read failed: No card found (10 s)` like the eleven no-card Classic cases before it, which left the NFCT working, but it is the only case of the run with the note
  `LEFT ON DEVICE: cards`: the harness's cleanup left the card file on the device. What the stop or the cleanup returned is not in the files. This reads as the NFCT stop bug (the stack's CHANGELOG: with collision resolution off,
  caller parity, the way back from a listen that saw no field "ends in the sense mode, reported as a field loss"); that is a reading from the order of events, not proved. Every NFCT row after case 43 is `worse` for it; the rows before it are as listed.
- **Classic, NFCT to ST25R3916B: 12 of 13 `No card found (10 s)`** from the first case (before the EIO; the thirteenth is `Mini_7b`, `ERROR emulate failed: -5 (EIO)`): the same mode the closing run measured (0 of 65). Open, recorded as it runs.
- **PN7160 as the card**: `ATQA`, `TB(1) 40` and `TC(1) 02 -> 00` as in the closing run, now with the FSCI of T0 by rule. They are the controller's own (ce.h "Controller"): `TB(1) measured 40, rule to add`; `TC(1)` and the ATQA UID-size bits are
  `worse` than the ATS table. Writes with it as the card pass (4 of 4).
- **ST25R3916B as the card** for the frame kind (NTAG/Ultralight): in the reads the four fixtures up to `NTAG_I2C_1K` were found by the PN7160, the `put` of `NTAG_I2C_Plus_2K` failed (`-ENOTSUP`, K-I2C2K), and every fixture after it was `No card found (10 s)`
  (seven), while the ISO-DEP kinds on the same radio went on working; 0 of 10 passed in the writes stage; `Ntag215` was found again in the generations stage. The order points at a state the failed `put` or the NFCT's failure left on the ST25R3916B's
  frame card path; not explained, not proved. The baseline passed 86 of 86: `worse`.
- **`K-4B`** (`scripts/hw_replay/rules.toml`: `FAIL-READ` with "No card found" for the 4B card of the PN7160 read by the ST25R3916B) does not match any more: the card is found and the read fails on a difference. The rule is to be retired and one added for the protocol info.

## The closing proof of the switch, second run (the second functional run, pin b3df102e)

The same proof again, at a later stack pin, with two mimc fixes merged (the ping-pong ATQA and the TB(1) rule for `st25r@0`). This section records the run as it ran: the code, the image and the bench rules of that commit. What was changed after it (a fix, a rule) is not in these rows.

| item | value |
|---|---|
| run | `python3 scripts/hw_run.py --results <results>/functional-2 -- --profile functional`, 2026-11-27 from 15:55:48 (wall 2242 s), commit `e27258b6` (code of `62fe0df7`), exit 1 |
| image | built and flashed at `e09c3905`, the two pin lines `west.yml pin : b3df102e51f5130d6efd1e4d37ce2e6523448b0b = b3df102e51f5130d6efd1e4d37ce2e6523448b0b` and `matches the west.yml pin.`, no `!!!! WARNING`; `CONFIG_NFC_STACK_CE_FRAME_MAX=256`, `CONFIG_NFC_STACK_ST25R3916_LISTEN_F=y`; FLASH 306276 B, RAM 98576 B (the first functional run's image: 306020 B and 98576 B) |
| radios | `nfc radios`: `st25r@0` (listen A, F), `nfct@d6000` (listen A), `pn7160@28` (listen A and B at APDU level), three ready; the NFCT's `emulate` / `stop` by hand before the run: an NTAG twice, then a 4A card and the NTAG, all held. No Classic card is stored on the board, so no Classic card was emulated by hand |
| planned and executed | 226 cases planned (the first functional run's plan: reads 107, writes 98, ping-pong 1, generations 20), all executed, under 216 case IDs: reads 107 (PASS 52, PASS-EXPECTED 38, FAIL 9, FAIL-READ 5, ERROR 3), writes 98 (PASS 73, PASS-EXPECTED 5, FAIL-WRITE 20), generations 20 (PASS 8, PASS-EXPECTED 9, FAIL 1, FAIL-READ 2), ping-pong 1 (FAIL 1). 185 passed; first functional run: 36 passed |
| verdict of the tool | FAIL: criterion 1 (wrapper completed) PASS, 2 (no planned case left unrun) PASS, **3 (no new failure) FAIL: 31 new failures** (first functional run: 179), 4 and 5 not applicable |
| the rows that did not pass | 41: `K-I2C2K` 3, `K-F1` 6, and 32 others under the tool's 31 case IDs (`read:type4/Type4_1200.nfc@dk0/2,dk0/0` failed twice, in the reads and in the generations stage) |

Columns as in the first functional run's section above (`equal`, `better`, `worse`, `new` against the baseline); the last column is against the first functional run: `as in the first run`, `fixed since` (with what fixed it, where the evidence says) or `new failure`. `new failure (first measured)` is a row the first functional run could not measure because the NFCT's `emulate` had failed or no card was found. `fixed since (the pin)` says the row failed in the first functional run and passes with the image of the new pin: the records show the outcome, not which change made it (the stack's commits, or the mimc changes merged between the runs).

### Reads: one row per pair and family (card radio to reader radio)

| pair (card to reader) | family | planned | passed | differences and the rule or known tag that explains each | baseline | against the first functional run |
|---|---|---|---|---|---|---|
| ST25R3916B to PN7160 | FeliCa | 4 | 4 | `felica-listen-mrt-widened`, `felica-key-version-not-read` | equal | as in the first run |
| ST25R3916B to PN7160 | ISO-DEP (4A 2, DESFire 3, EMV 1, Aliro 1, Type 4 3) | 10 | 10 | `isodep-ta1-106`, `isodep-tb1-stack-fwi` | equal | fixed since (the TB(1) rule names `st25r@0`) |
| ST25R3916B to PN7160 | NTAG / Ultralight | 12 | 9 (8 identical, `Ntag215` by the counter rules) | `MfUltralight_NTAG_I2C_1K`: `-116 (ETIMEDOUT), pages 229/231`; `Ultralight_C`: `-116 (ETIMEDOUT), pages 44/48`; `NTAG_I2C_Plus_2K`: `K-I2C2K` | **worse** (the two reads) | six of the seven not found then: fixed since (the pin); `NTAG_I2C_1K`: as in the first run (the same two pages missing, now an error, not a difference); `Ultralight_C`: **new failure** (first measured) |
| PN7160 to ST25R3916B | ISO-DEP (4A 2, DESFire 3, EMV 1, Type 4 3) | 9 | 1 (`Emv_visa`) | six: the ATQA only (`pn7160-listen-fsci-8`, `isodep-ta1-106`, `pn7160-listen-tb1-own`, `pn7160-listen-tc1-own` explain the rest); `MfDesfire_2app` and `Type4_1200`: `Read failed: -5 (EIO)` | **worse** | the ATQA rows: as in the first run; TB(1), TC(1) and `Emv_visa`: fixed since (the TB(1) and TC(1) rules); the two `-5 (EIO)`: **new failure** |
| PN7160 to ST25R3916B | Aliro | 1 | 0 | the ATQA only | **worse** | the read: ran in this run (first functional run: `-5 (EIO)`, and again in the rerun below: intermittent, nothing is shown fixed); the ATQA: first measured on this fixture |
| PN7160 to ST25R3916B | ISO 14443-4B | 1 | 0 | `Protocol info: 80 71 85 -> 80 81 84` | equal in outcome to `K-4B` | as in the first run (the bytes printed now) |
| NFCT to ST25R3916B | ISO-DEP | 10 | 10 | `isodep-ta1-106`, `isodep-tb1-stack-fwi` | equal | 4 as in the first run; 6 fixed since (the pin; no `emulate -5` in this run) |
| NFCT to ST25R3916B | NTAG / Ultralight | 12 | 11 | `NTAG_I2C_Plus_2K`: `K-I2C2K` | equal | fixed since (the pin) |
| NFCT to ST25R3916B | MIFARE Classic | 13 | 12 (identical) | `MfClassic_1K_partial`: `Block 7 differs` (a sector trailer) | **worse** (the partial card; 0 of 13 found in the first functional run) | 12 fixed since (the pin); `1K_partial`: **new failure** (first measured) |
| NFCT to PN7160 | ISO-DEP | 10 | 10 | `isodep-ta1-106`, `isodep-tb1-stack-fwi` | equal | 4 as in the first run; 6 fixed since (the pin) |
| NFCT to PN7160 | NTAG / Ultralight | 12 | 11 | `NTAG_I2C_Plus_2K`: `K-I2C2K` | equal | fixed since (the pin) |
| NFCT to PN7160 | MIFARE Classic | 13 | 12 (identical) | `MfClassic_1K_partial`: `Read failed: -5 (EIO)` | **worse** (the partial card) | `1K_partial`: as in the first run; `4K_4b`, `Mini_4b`, `Mini_7b`: fixed since (the pin) |

Not planned: as in the first run (3B, ISO 15693-3, SLIX: no capable pair; the `ultralight/` duplicates).

### Writes, generations and ping-pong

| stage | pair | planned | passed | what failed | baseline | against the first functional run |
|---|---|---|---|---|---|---|
| writes | PN7160 to ST25R3916B (Type 4) | 4 | 4 | none | equal | as in the first run |
| writes | ST25R3916B to PN7160 (Type 4) | 4 | 4 | none | equal | `Type4_uri` as in the first run; `Type4_1200` fixed since (the pin) |
| writes | ST25R3916B to PN7160 (Ultralight / NTAG) | 10 | 4 (the refusals of `Ntag215`, `Ntag216`, `Ultralight_11`, `Ultralight_21`) | 6, all counted by the tool as `K-F1`: `write:` of `Ntag213_locked`, `Ntag215`, `Ntag216`, `Ultralight_11`, `Ultralight_21` and `write-refusal:Ntag213_locked`: `-116 (ETIMEDOUT)`, **no pages written** | new (no baseline row) | the 4: fixed since (the pin); `write:Ntag213_locked` as in the first run; five: **new failure** (first measured: no card was found then) |
| writes | NFCT to ST25R3916B | 40 | 40 | none | equal | fixed since (the pin) |
| writes | NFCT to PN7160 (Ultralight / NTAG 10, Type 4 4) | 14 | 13 | `write-refusal:Ntag213_locked`: `No card found (10 s)` | **worse** | **new failure** (first measured) |
| writes | NFCT to PN7160 (MIFARE Classic) | 26 | 13 (the refusals, which send no WRITE) | the 13 `write:` cases, 0 blocks written: 12 `Write aborted`, `classic/MfClassic_1K_7b` `-116 (ETIMEDOUT)` | **worse** (the baseline wrote the pair 30 of 30, with `flipper_ours/MfClassic_1K_4b` only) | **new failure** (first measured) |
| generations | ST25R3916B to PN7160 (`Felica_standard`, `Ntag215`, `Type4_1200`: a replay and a chain each) | 6 | 4 | `read:Ntag215` (the replay half): `No card found (10 s)`; `generation:Type4_1200`: `gen 3 read failed: No card found (10 s)` | **worse** | the `Type4_1200` replay: fixed since (the TB(1) and TC(1) rules); the two failures: **new failure** |
| generations | PN7160 to ST25R3916B (`Type4_1200`) | 2 | 1 (the chain) | the replay: the ATQA only | **worse** | as in the first run (TB(1) and TC(1) by rule since then) |
| generations | NFCT to both | 12 | 12 | none | equal | fixed since (the pin) |
| ping-pong | ST25R3916B and PN7160, `Type4_1200` | 1 | 0 | all 10 hops ran; 28 unexplained of 32 differences: ATQA 10, TB(1) 9 (`80` / `40`), TC(1) 9 (`02` / `00`); explained: `pp-pn7160-listen-fsci-8` once and, from the source to hop 10, T0, TB(1), TC(1) | **worse** | the stop at hop 3 `-22 (EINVAL)`: fixed since (the ping-pong ATQA fix); the differences: **new failure** (first measured) |

### The groups of the 32 rows that are neither passed nor known

| group | rows | cases |
|---|---|---|
| (a) the NFCT's `emulate` `-5 (EIO)` | **none** (first functional run: 129) | no `emulate` of the run answered an error, and no `LEFT ON DEVICE` note. This shows the symptom gone in this run. It does not show the sixth request delivered: its case, a Classic listen that no reader activated, is not known to have happened (the Classic cards were found), and the hand sequence had no Classic card |
| (b) Classic with the NFCT as the card | 15 | `read:classic/MfClassic_1K_partial` to both readers; the 13 Classic `write:` cases to the PN7160. Reads otherwise pass (first functional run: 0 of 13 and 9 of 13) |
| (c) the ST25R3916B as a frame card | 3, and the 6 `K-F1` rows beside them | `read:MfUltralight_NTAG_I2C_1K`, `read:Ultralight_C`, `read:Ntag215` of the generations stage. Every NTAG / Ultralight card is found again in the reads stage (first functional run: seven not found); the `Type4_1200` write passes |
| (d) the PN7160 as an ISO-DEP card | 10 | the ATQA only, 8 rows: `Aliro_sample`, `Iso14443_4a_sample`, `_legacy_ats`, `MfDesfire_EV1_legacy_ats`, `MfDesfire_EV1_sample`, `Type4_empty`, `Type4_uri`, and the replay of `Type4_1200` in the generations stage (`03 44 -> 03 04`, `00 44 -> 00 04`); `-5 (EIO)`, 2 rows: `MfDesfire_2app`, `Type4_1200` |
| (e) the 4B card of the PN7160 | 1 | stored `80 71 85`, read `80 81 84` (`Protocol info`): the controller's FSCI in byte 2; byte 3 is what mimc states (`80 71 84`, the CID bit of FO clear) |
| (f) the ping-pong | 1 | hop 3 no longer answers `-22 (EINVAL)`. At each of the 9 transitions the ATQA, TB(1) and TC(1) differ with no rule, each radio presenting its own value over the other's copy; the tenth ATQA difference is from the source to hop 10; no difference in the data |
| (g) anything else | 2 | `write-refusal:Ntag213_locked` NFCT to PN7160: `No card found (10 s)`; `generation:Type4_1200` ST25R3916B to PN7160: generation 3 `No card found (10 s)` |

### What each row is: a rule to update, or an open defect

Judged from the run's records and the sources at the pin; where the records do not hold a cause, the row says undecided.

| kind | rows | which, and what the evidence says |
|---|---|---|
| rule to update: values the PN7160 owns as the card | 10 | the 8 ATQA rows of (d), the 4B row, the ping-pong. **The ATQA is the weakest of these:** the controller presents the UID-size bits of a 4-byte UID for a 7-byte one, a pair the stack refuses on its own radios; the request to the stack project (the seventh) stays |
| rule to update: the ST25R3916B as a Type 2 card is read-only | 6 (the `K-F1` rows) | the stack sends no 4-bit frame as a card on that chip (its design), so a WRITE gets no ACK. The two `Ntag213_locked` rows send no WRITE: read from the code (no frame trace), the writer's READ of the protected card's configuration page gets a NAK, which is not sent either. `K-F1`'s reason ("after about 100 WRITEs") does not fit: no page was written. In the image of this run mimc's listener still kept such a page (changed after the run, below) |
| open defect: the stack, the PN7160's Classic interface | 13 (12 `Write aborted` and the `ETIMEDOUT` row) | read from the code, not measured: the card's 4-bit ACK of a WRITE comes with a status the stack's TAG-CMD parser does not take (`pn7160_tagcmd.c`, `status_code()`: `-EIO`, the stack in FAULT), where its Frame RF path takes `11h`..`17h` as a bit count; the old radio layer took them too. The `ETIMEDOUT` row is not attributed. A stack fix is ordered before the rerun |
| fallout of the missing 4-bit ACK, read from the code | 2 | `NTAG_I2C_1K`: pages 229 and 230 are in sector 3, and SECTOR_SELECT's ACK is not sent. `Ultralight_C`: the NAK of the first key page, 44, is not sent. Why mimc's reader did not end `Ultralight_C` as a partial read on its second try (its silent-page rule) is not known |
| open defect, cause unknown | 3 | `read:MfDesfire_2app` `-5 (EIO)` (PN7160 card; by its time, about the 10 s of the read's deadline); `read:MfClassic_1K_partial` to the ST25R3916B (`Block 7 differs`; the old stack runs showed it too) and to the PN7160 (`-5 (EIO)`, as in every stack run) |
| undecided | 4 | `read:Type4_1200` PN7160 card, `-5 (EIO)` (the generations stage read it); the three `No card found` rows, all with the PN7160 as the reader: `read:Ntag215` and `generation:Type4_1200` from the ST25R3916B (the pair passed before each; after `read:Ntag215` it passed again, after `generation:Type4_1200` no later case of the run used the pair), `write-refusal:Ntag213_locked` from the NFCT |
| known, the image | 3 (`K-I2C2K`) | the bench image has no NTAG I2C 2K support |

### After this run: what changed before the one rerun

Decided 2026-11-27: fix the Classic write and the I2C 2K card, add the rules, one rerun of the failing rows only, no second one. None of this changes a row above.

| change | what it does | what the rerun can show |
|---|---|---|
| mimc's Ultralight listener keeps no write it cannot acknowledge (`6cf4d5e7`) | on the ST25R3916 family it refuses WRITE, COMPATIBILITY_WRITE, INCR_CNT and SECTOR_SELECT before the card changes. Before, it kept the page of a WRITE whose ACK was never sent, as in the image of the run above | **nothing**: a reader sees the same silence. The proof is the suites (`mimc.nfcs_ultralight`, and a session on the emulated ST25R3916B in `mimc.nfcs_families`), both red before the change |
| the three-radio image holds the NTAG I2C 2K cards (`d5f9c9e6`) | `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K=y`: `put` takes the type line | the three `K-I2C2K` rows. With the ST25R3916B as the card the whole read is not expected: the card's pages lie behind SECTOR_SELECT, whose ACK that chip does not send |
| bench rules (`534e2d22`) | known blocks `K-ST25R-ACK` and `K-ST25R-NAK` for the six writes counted as `K-F1` above (`K-F1` no longer takes a write that wrote no page); `pn7160-listen-atqa-0304`, `-0004`, `pn7160-listen-4b-protocol-info`; six `pp-` rules for ATQA, TB(1), TC(1) of the ping-pong. **Loose in two ways:** a `pp-` rule cannot be tied to the hops of one radio, so either radio's value passes on any hop; the ATQA rules do not check the stored value or the UID length. The ATQA rules record the controller's value, not a right one | applied without the board to the records of the run: 9 of the 31 case IDs become expected (the ping-pong and eight reads with the PN7160 as the card); `read:Type4_1200` from the PN7160's card would still fail for its `-5 (EIO)`; 22 stay new |
| the Classic write (pin `68e0bf3432d7cb32c047e6570d6e6198432ce951`) | a TAG-CMD answer with status `11h`..`17h` is a short answer, an ACK or a NAK, not `-EIO`; two cases of `mimc.nfcs_classic.pn7160` hold mimc's side with `14h`. **The status octet has not been read on a chip** (the stack says so): that it is `14h` is read from the documents and the old radio layer | the 13 `write:` rows; the rerun is the first proof on hardware. The `-116 (ETIMEDOUT)` row is not explained by it |

The full run above is the only one of every case: it is at pin `b3df102e`. At the last pin, `68e0bf34`, ran the rerun below, which is 40 of the 216 case IDs, and 5 of the 31 suite directories (for speed: `nfcs_classic` 231 of 231, `nfcs_families` 566 of 566 and `apps/nfc_shell/tests` 264 of 264 by hand, `nfcs_ultralight` and `svc` by the gate; `GATE=PASS`). The other 26 ran at `b3df102e`. A row that was intermittent above and passes below is passed in the rerun, not explained. Four things changed between the two runs at once (the stack pin, mimc, the 2K option, the rules); what the rules alone change is the re-judging above.

### The one rerun (pin 68e0bf34), and the 16 rows that did not pass

| item | value |
|---|---|
| run | `python3 scripts/hw_run.py --results <results>/rerun -- --profile rerun --profiles <the one-rerun profile file>`, 2026-11-27 from 18:00:12 (wall 571 s), commit `1ed61503` (code of `dfb2c174`), exit 1 |
| image | built and flashed at `11f3d30c`, `west.yml pin : 68e0bf3432d7cb32c047e6570d6e6198432ce951 = 68e0bf3432d7cb32c047e6570d6e6198432ce951`, `matches the west.yml pin.`, no `!!!! WARNING`; `CE_FRAME_MAX=256`, `ST25R3916_LISTEN_F=y`, `MIMC_MF_ULTRALIGHT_I2C_2K=y`, `MAX_PAGES=492`; FLASH 306656 B, RAM 98600 B |
| radios | by hand before the run: three ready; the NFCT's `emulate` / `stop` of an NTAG twice held |
| planned and executed | the 40 case IDs of the rows that had failed: reads 18, writes 20, generation chain 1, ping-pong 1; all executed: **24 passed, 16 did not** |
| verdict of the tool | FAIL: criteria 1 and 2 PASS, **3 FAIL: 10 new failures**; the other 6 of the 16 are known failures |

The 24 that passed:

| rows | which | what the record shows |
|---|---|---|
| 10 | Classic `write:`, NFCT to PN7160 (1K, 2K and Mini cards) | the writes are made and verified (the full run: none of 13). This is what the stack's TAG-CMD fix was for; the records do not show the status octet, and more than the pin changed between the runs |
| 2 | `NTAG_I2C_Plus_2K` read, NFCT to both readers, identical | the 2K option in the image |
| 9 | eight reads with the PN7160 as the card, and the ping-pong (`PASS-EXPECTED`, 10 hops, 32 differences) | the new rules |
| 3 | `read:Ntag215` and `generation:Type4_1200` from the ST25R3916B, `write-refusal:Ntag213_locked` NFCT to PN7160 | **passed in the rerun, not explained** (each `No card found` before) |

`read:Type4_1200` with the PN7160 as the card, one of the eight above, ended `-5 (EIO)` once in the full run and read this time: passed in the rerun, not explained.

The 16, each by name (`rule to update`: expected behaviour the bench's rules or settings do not yet state; `open defect`: something does not work):

| # | case (card to reader) | what the tool printed | kind | what the evidence says |
|---|---|---|---|---|
| 1 | `write:classic/MfClassic_4K_4b` (NFCT to PN7160) | `Write aborted: 204 blocks written` | open: probably the bench's time limit | 204 of the card's 215 data blocks, the same count on all three 4K cards; `boards.toml` gives a write 10 s, and, read from the code, the shell stops the writer at that deadline, which prints this message. The record holds a case's whole time, not the write's, so the limit as the cause is not measured; but the three cases took 32.01, 31.52 and 31.52 s here against 21.72, 20.04 and 20.01 s in the full run, where the write failed at once: 10.3 to 11.5 s more. The baseline wrote Classic on this pair with one card only, `flipper_ours/MfClassic_1K_4b`: no 4K card was written there, so for a 4K card the limit had not been tried. That the fault of the full run (the first ACK) is not what stops them is inferred from the 204 blocks, each written after its ACKs |
| 2 | `write:flipper_ours/MfClassic_4K_4b` | the same | the same | the same |
| 3 | `write:flipper_ours/MfClassic_4K_7b` | the same | the same | the same |
| 4 | `write:Ntag213_locked` (ST25R3916B to PN7160) | `-116 (ETIMEDOUT): no pages written` | expected, known `K-ST25R-NAK` | no 4-bit frame from that chip |
| 5 | `write-refusal:Ntag213_locked` (ST25R3916B to PN7160; the same case from the NFCT passed) | the same | known `K-ST25R-NAK` | the same |
| 6 | `write:Ntag215` | `no pages written, page 4 not confirmed (may be torn)` | expected, known `K-ST25R-ACK` | the same; the card is read-only to a reader by the stack's design |
| 7 | `write:Ntag216` | the same, `page 4 cleared` | known `K-ST25R-ACK` | the same |
| 8 | `write:Ultralight_11` | as 6 | known `K-ST25R-ACK` | the same |
| 9 | `write:Ultralight_21` | as 6 | known `K-ST25R-ACK` | the same |
| 10 | `read:MfUltralight_NTAG_I2C_1K` (ST25R3916B to PN7160) | `-116 (ETIMEDOUT), pages 229/231` | open: the missing 4-bit ACK | pages 229 and 230 are in sector 3; SECTOR_SELECT's ACK is not sent (read from the code) |
| 11 | `read:MfUltralight_NTAG_I2C_Plus_2K` (ST25R3916B to PN7160) | `-116 (ETIMEDOUT), pages 236/492` | open: the same | page 236 is the first of sector 1 (read from the code) |
| 12 | `read:Ultralight_C` (ST25R3916B to PN7160) | `-116 (ETIMEDOUT), pages 44/48` | open: the missing 4-bit NAK | the NAK of the first key page is not sent (read from the code); why mimc's reader does not end this as a partial read on its second try is not known |
| 13 | `read:classic/MfClassic_1K_partial` (NFCT to ST25R3916B) | `Block 7 differs` | open defect, cause unknown | a sector trailer; the earlier stack runs showed it |
| 14 | `read:classic/MfClassic_1K_partial` (NFCT to PN7160) | `Block 7 differs` | open defect, cause unknown | the full run and the first functional run read `-5 (EIO)` here; at this pin the read ends and prints the same words as row 13 (whether the same bytes differ is not recorded). That the `-EIO` was a NAK in a 4-bit status is a reading, not measured |
| 15 | `read:desfire/MfDesfire_2app` (PN7160 to ST25R3916B) | `Read failed: -5 (EIO)` | open defect, cause unknown | failed in both runs |
| 16 | `read:aliro/Aliro_sample` (PN7160 to ST25R3916B) | `Read failed: -5 (EIO)` | open defect, intermittent | read in the full run (the ATQA only), `-5 (EIO)` in the first functional run and here |

By kind: **6 expected** and counted as known (4 to 9), **3** probably the bench's time limit (1 to 3), **3** reads lost, as read from the code and not measured, to the ST25R3916B's missing 4-bit frame (10 to 12), **4** open defects with an unknown cause (13 to 16). The tool's verdict at the last pin is FAIL: **the switch still has no run that ends PASS.**

What a PASS would need: for 1 to 3 a longer write limit for a 4K card in `scripts/hw_replay` (then a run shows whether the rest of the blocks are written); for 10 to 12 either a stack that answers with 4 bits on that radio or rules for these reads, and for 12 a look at mimc's reader; for 13 and 14 the bytes of block 7 that differ, by position; for 15 and 16 a log of the PN7160's side of the failing exchange.

## Overnight 2026-11-28: the fixes, and the three-round run (pin a99f669)

Unattended. Commit `867d8886`, image built and flashed from it at the west.yml pin
`a99f669d609329bb1159759b93e4cf5c03812642`; profile `functional` three times, `<results>/night-final-{1,2,3}`.

What changed for the 16 rows of the rerun:

| rows | cause | fix | bench proof |
|---|---|---|---|
| 1-3 Classic 4K write | the write case's 10 s limit (`boards.toml` `[write] timeout_s`) | 30 s | the three 4K writes `1/1` (`night-4k`), then all Classic writes 26/26 in each round |
| 13-14 `MfClassic_1K_partial` block 7 | mimc's Classic reader read the trailer last; a refused key-B-only data block ended the session first, so the access bits stayed unknown | a key A session reads the trailer first (`mf_classic_nfcs.c`, `test_partial_sector_reads_its_trailer`) | both pairs `1/1`; the other Classic reads and the partial write unchanged (`night-classic`) |
| 15-16 DESFire 2app, Aliro (PN7160 card, ST25R reader); also `MfDesfire_EV1_legacy_ats` | the stack's PN7160 listen put NFC-A and NFC-B in RF_DISCOVER for an NFC-A card; after a reset the ST25R found the card on NFC-B first, then every NFC-A activation ended in RF link loss with no data (5 of 6 cold reads `-5`) | the stack listens and routes on NFC-A alone for an NFC-A card (stack `a99f669`, this pin) | 4 of 4 cold reads; DESFire and Aliro 100 % in each round |
| stored card `tag4` | NTAG21x has no CHECK_TEARING_EVENT: the reader saves the tearing flags as 00, the dump (another reader) holds `BD` | rule `ntag21x-tearing-not-read` | `tag4` 3/3 pairs |

The three rounds give the same table: every pair and family 100 % except the ST25R3916B as an NTAG card: the six known write rows
(`K-ST25R-ACK`, `K-ST25R-NAK`) and three new-failure reads (rows 10-12: `NTAG_I2C_1K`, `NTAG_I2C_Plus_2K`, `Ultralight_C`, ST25R to PN7160,
`-116`). No suspect row. The tool's verdict stays FAIL on those three reads.

The ST25R 4-bit frame (rows 4-12), a bench probe (stack branch `bench/st25r-ack-probe`, not merged): the "chip sends no 4-bit frame"
reading is not what the probe shows. With mimc's `RUN_NO_ACK` off for the ST25R and the stack sending the 4-bit frame (parity on, or
`no_tx_par` for that frame), the card takes the PN7160's WRITE, stores the page (`updated by reader; saved`) and sends `0A`; the PN7160
still reports no answer (`ETIMEDOUT`). Open: whether the PN7160 or the ST25R's frame on air is at fault; one phone write to the ST25R
card decides it (attended).

The cause, found later the same day: the stack's ST25R card left the chip's NFC-A automaton on after the selection, so its 4-bit ACK
was a damaged frame to the reader; the stack now switches it off once selected and sends the ACK and NAK (stack `4cd7e91`, `b930d92`).
Bench proof, 2026-11-28: the PN7160 wrote an NTAG215 to the ST25R card, pages 4..129 verified, and a phone wrote an NDEF Text record.
mimc pins `b930d92`, sets `RUN_NO_ACK` for no radio and drops the known blocks `K-ST25R-ACK` and `K-ST25R-NAK`; rows 4-12 are to be rerun.

The ATS and ATQA of an emulated ISO-DEP card (regressions against the old library, found 2026-11-28): stack `3424fc7` takes the caller's TB(1)
(the ST25R3916B and the NFCT raise its FWI to 8, keep its SFGI), and `974fd4a`, `0c165ec`, `08bf97a` make the PN7160 card present the
UID-size bits, TC(1) `02` and the stated TB(1). mimc pins `08bf97a` and states the stored TB(1), each nibble capped at 8
(`ats_take()`). Rules removed: `pn7160-listen-atqa-0304`, `-0004`, `pn7160-listen-tb1-own`, `pn7160-listen-tc1-own`,
`pp-pn7160-listen-atqa-0004`, `pp-rf-listen-atqa-0044`, `pp-pn7160-listen-tb1-own`, `pp-pn7160-listen-tc1-own`. Narrowed:
`isodep-tb1-stack-fwi` and `pp-rf-listen-tb1-stack-fwi` (new expect `tb1_fwi_floor`: a stored FWI below 8 raised to 8, the SFGI
kept, so a stored `81` must read `81`); `pp-rf-listen-tc1-stack` is kept for a stored TC(1) other than `02` only, its text corrected.
To be confirmed by the next bench run; a rule still needed comes back with its evidence.

Stored cards (`night-cards`, factory keys in the git-ignored `keys.local.toml`): `desfire1`, `classic1`, `tag1`,
`tag2` pass on every pair, `tag4` after the rule above.

## Regression fixes and the first PASS (2026-11-28, pins 08bf97a and 5e7f6ef)

Fixes for the regressions against the old library (a list of 2026-11-28 kept with the bench records), written fresh: the
ST25R3916B card sends its 4-bit ACK/NAK (automaton off once selected; stack 4cd7e91, b930d92), ISO-DEP TB(1) from the card file
(3424fc7, mimc facb7c50), the PN7160 card's UID size bits, TC(1) and TB(1) (974fd4a, 08bf97a), the ST25R card's reply guards
(late, stale, lost field; 1f0d119, 5e7f6ef), and the ST25R SPI at 4 MHz (`718245c2`; at 8 MHz the chip read IC 0x00 after most
flashes). Eight PN7160 ATQA/TB(1)/TC(1) rules removed, the TB(1) rules narrowed to the FWI floor (2be7febc).

| run | commit | verdict |
|---|---|---|
| `regress-1`, `regress-2` (profile `functional`) | `2be7febc`, pin 08bf97a | **PASS**: every pair and family 100 %, no known, no suspect row |
| `regress-3` | the same | FAIL: one new failure, `read:emv/Emv_visa` NFCT to PN7160 `No card found (10 s)` (passed in rounds 1 and 2): intermittent, open |
| `guards-1` | `1f488c3a`, pin 5e7f6ef | **PASS**: every pair 100 %; the ST25R's ISO-DEP cards at FWI 4 read in full |

Phone (attended, 2026-11-28): an NDEF text record written by a phone to the ST25R NTAG215 card lands (pages 4-7), as with the old library.
The full suite set at `2be7febc`: green except `samples/loyalty_card` `nfcs_st25r` (timeout; the same on `7dba4849`).

## The published versions on the bench (2026-11-29): stress and soak PASS

Built from fresh clones of the published repositories: mimc `e865994`, its `west.yml` pin of zephyr-nfc-stack
`25d78b0a96a8b1c9c55772918160bd592fb6711e` fetched from GitHub; `scripts/hw_bench.sh --radio three-radio build`, flashed, the
three radios ready. The fixes since the first functional PASS: the ST25R3916B card ends every session with no transmission
left on (after a 4-bit NAK the chip kept `tx_on` and every later card session was silent), the PN7160 stays out of Standby
(`nxp,standby-disable`; after Standby its crystal restart could fail and be retried, E9h, and the reader found no card for a
whole discovery), the ST25R3916B IRQ pin that stays high is read on, and the poll period is short for 300 ms after discovery
starts.

| run | profile | verdict |
|---|---|---|
| `<results>/stress-online` | `stress` (every read x5, samples x30, writes x30, generations x20, ping-pong x100) | **PASS**: every radio, role and family 100 %; no new failure, no unexpected SKIP, no suspect row |
| `<results>/soak-online` | `soak` (90 min mixed loop) | **PASS**: 39 loops, the board's uptime rising (no reset), read mean +0.1 % |

This is the first stress and soak PASS of the stack line; the old radio layer's baseline (2026-11-22) passed the same two
profiles. Still not run on the new line: the attended phone matrix and the real-card reads.

## The published versions on the bench (2026-11-30): functional and stress PASS

The published commit `1a9fdd1c`, its `west.yml` pin of zephyr-nfc-stack
`8da6ef16c5c1e95a7688e744098267f7080f2b8a` fetched from GitHub; `scripts/hw_bench.sh --radio three-radio build`, flashed, the three radios
ready. Report in `docs/hardware/RESULTS.md`; evidence records `docs/hardware/evidence/2026-11-30-functional-1a9fdd1.json`
and `2026-11-30-stress-1a9fdd1.json`.

| run | profile | verdict |
|---|---|---|
| `<results>/functional` | `functional` (every read and write case once, ping-pong 10, generations 3) | **PASS**: every radio, role and family 100 %; no new or known failure, no unexpected SKIP, no suspect row |
| `<results>/stress` | `stress` (every read x5, samples x30, writes x30, generations x20, ping-pong x100) | **PASS**: every radio, role and family 100 %; no new or known failure, no unexpected SKIP, no suspect row (the first invocation reached its wall-time cap and `--resume` completed it) |
| `<results>/soak` | `soak` (90 min mixed loop) | stopped by hand after 20 loops, so criteria 1 and 2 are FAIL; the 20 loops are clean: no failure, the board's uptime rising (no reset), read mean -0.1 % |

The 4B card of the PN7160 read by the ST25R3916B passes (its Protocol info difference covered by the rule
`pn7160-listen-4b-protocol-info`), and the NTAG I2C Plus 2K card reads identical on all three pairs; the known blocks
`K-4B` and `K-I2C2K` are dropped. The support matrix (`docs/hardware/SUPPORT.md`) is re-rendered from these records.

## The released versions, soak (2026-11-30): PASS

mimc v0.1.0 (`f7b56b10`, a fresh clone of the release) with zephyr-nfc-stack v1.1.0 (`c75d1713`), nRF54LM20 DK
(nrf54lm20b), NCS v3.4.1, the three radios ready. Report in `docs/hardware/RESULTS.md`; evidence record
`docs/hardware/evidence/2026-11-30-soak-f7b56b1.json`.

| run | profile | verdict |
|---|---|---|
| `<results>/soak` | `soak` (mixed loop, 19 cases per loop) | **PASS**: 40 loops, 760 of 760 runs passed, every radio and protocol 100 %, the board's uptime rising (no reset), read mean +2.4 %; no new failure, no unexpected SKIP, no suspect row |

This completes the soak the section above left stopped by hand after 20 loops.

## Stored real cards, replayed unattended

First attempt, 2026-11-26 (image 7392dd3a): all 18 rows `ERROR` before any card was read, because `scripts/nfchw/cases/cards.py` refuses a
cards folder whose `keys.local.toml` is not git-ignored (the local cards folder had none). That is an environment refusal, not a result for a card. A local
exclude was added and the replay ran again in the closing run (below).

Closing run, 2026-11-26 (`<results>/closing-cards`, commit 0e0134e2, image c870d9f1, pin 19311d8; report verdict FAIL, 5 new failures): 36 cases
planned, **9 produced a result and 27 are SKIP** (22 "keys not available", 5 "not byte-faithful"); the two ISO 15693 tags add 2 SKIP lines of their own. The replay passed for
one card (`st25tn01k`, with the NFCT as the card) and failed on the ATS fields for the other that ran (`desfire1`); a skipped card is not a pass.

Replay half of the cards profile, no cloning; the eight dumps of
a local cards folder (`<cards>/`) are read from there and not copied into the repository;
no payload byte is printed. One row per card. Planned with the three radios of the board
(`--dry-run` with the capabilities of `<results>/caps`): 36 cases, a replay and a verify for each pair of each of six cards.

| card (label) | planned | result |
|---|---|---|
| `classic1` | `card-replay`, `card-verify` on `dk0/1` -> `dk0/0` and `dk0/1` -> `dk0/2` | **SKIP, 4 of 4: "keys not available"**: a keyed card, and the local cards folder holds no `keys.local.toml` (the keys stay local, never in the repository); no result for the card |
| `desfire1` | 4 pairs, replay and verify (`dk0/0` -> `dk0/2`, `dk0/1` -> `dk0/0`, `dk0/1` -> `dk0/2`, `dk0/2` -> `dk0/0`) | **FAIL** on the three pairs that ran: NFCT as the card (reader ST25R or PN7160) `1 unexplained of 3 diffs`: `T0` FSCI `75 -> 78` (owed: the stack's FSCI 8), `TA(1)` and `TB(1)` explained by rule; PN7160 as the card `3 unexplained of 5`: `ATQA` (UID-size bits), `TB(1)` `81 -> 40` (no rule), `TC(1)` `02 -> 00` (the ATS table says equal); ST25R as the card: `ERROR Emulate failed: -134 (ENOTSUP)`; the four verify cases SKIP "not byte-faithful" |
| `st25tn01k` | 3 pairs, replay and verify | **PASS identical and verify PASS** with the NFCT as the card (reader ST25R and reader PN7160); ST25R as the card: `ERROR Emulate failed: -134 (ENOTSUP)` |
| `tag1` | 3 pairs, replay and verify | **SKIP, 6 of 6: "keys not available"**; no result for the card |
| `tag2` | the same | **SKIP, 6 of 6: "keys not available"** |
| `tag4` | the same | **SKIP, 6 of 6: "keys not available"** |
| `st25tv512c` | not planned as a pair: it is an ISO 15693 tag and no radio of the DK emulates NFC-V | **SKIP** "no capable coupled pair for ISO15693-3" (1 case) |
| `nxp15693` | the same | **SKIP**, the same reason (1 case) |

## Attended checks (manual phone and real-card reads)

Pending, for a later attended sitting: an Android phone
and an iPhone reading the tags the three radios emulate (`--manual-reader phone`), and the readers
reading real cards and an ISO 15693 tag (`[[manual_card]]`; HW-6b, HW-10, HW-22 step 7).
One row each; the sitting covers the card families only.

| check | result |
|---|---|
| Android phone reads the tags the three radios emulate | pending (attended sitting) |
| iPhone reads the tags the three radios emulate | pending (attended sitting) |
| the readers read real cards (manual cards) | pending (attended sitting) |
| the reader reads a real ISO 15693 tag (manual card) | pending (attended sitting) |
