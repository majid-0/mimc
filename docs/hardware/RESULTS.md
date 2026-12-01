# Hardware test results

> Snapshots, not a live record: each dated entry is a hand-pasted report of the runs on its date and commit, newest first. No script generates them and they are not updated when the code changes. The conformance criterion of the 2026-11-22 entry refers to suites that are no longer in the repository.

## 2026-11-30: soak of the released versions

Date: 2026-11-30
Commit: f7b56b10 (mimc v0.1.0, a fresh clone of the release; its west.yml pin is zephyr-nfc-stack v1.1.0, c75d1713)
Board: nRF54LM20 DK (nrf54lm20b), NCS v3.4.1, three radios
Profile: soak
Data: <results>/soak (`<results>`: the results directory of the bench run, outside the repository)

soak PASS: 40 loops, 760 of 760 runs passed (19 cases per loop), every radio and protocol 100 %,
the board's uptime rising, read mean +2.4 %. This completes the soak that the entry below stopped
by hand after 20 loops. The evidence record is `docs/hardware/evidence/2026-11-30-soak-f7b56b1.json`.

### Profile `soak`

#### Verdict
Commits: f7b56b1
Profile: soak
First run: 2026-11-30 13:07:54
Last run: 2026-11-30 14:36:22
Verdict: PASS
- Criterion 1 (last wrapper invocation completed): PASS (last: <results>/soak/run.1.json completed; earlier: none)
- Criterion 2 (no planned case left unrun): PASS (0 not run)
- Criterion 3 (no new failure, unexpected SKIP or suspect row): PASS (new 0, unexpected SKIP 0, suspect 0)
- Criterion 4 (conformance runs all pass): N/A (no conformance rows)
- Criterion 5 (soak uptime rises, read time steady): PASS (40 loops, uptime rising, read mean +2.4%)
Expected SKIP: needs operator 720
Known blocks not matched: K-F1
Known blocks expired: none


#### Radio x protocol
| protocol | dk0/0 (st25r@0) | dk0/1 (nfct@d6000) | dk0/2 (pn7160@28) |
|---|---|---|---|
| FeliCa | E 40/40 (100.0%) | - | R 40/40 (100.0%) |
| ISO14443-4A | R 80/80 (100.0%); E 40/40 (100.0%) | E 80/80 (100.0%) | R 80/80 (100.0%); E 40/40 (100.0%) |
| Mifare Classic | R 40/40 (100.0%) | E 80/80 (100.0%) | R 40/40 (100.0%) |
| Mifare DESFire | R 80/80 (100.0%); E 40/40 (100.0%) | E 80/80 (100.0%) | R 80/80 (100.0%); E 40/40 (100.0%) |
| NTAG/Ultralight | R 40/40 (100.0%); E 40/40 (100.0%); W 40/40 (100.0%) | E 80/80 (100.0%) | R 80/80 (100.0%) |
| Type 4 Tag | R 80/80 (100.0%); E 40/40 (100.0%) | E 80/80 (100.0%) | R 80/80 (100.0%); E 40/40 (100.0%) |

R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.

## 2026-11-30: functional, stress and soak on the published commit

Date: 2026-11-30
Commit: 1a9fdd1c (the published repository; its west.yml pin of zephyr-nfc-stack 8da6ef16c5c1e95a7688e744098267f7080f2b8a, fetched from GitHub)
Profiles: functional, stress, soak
Data: <results>/functional <results>/stress <results>/soak (`<results>`: the results directory of the bench run, outside the repository)

functional and stress PASS: every radio, role and family 100 %, no new failure, no known failure,
no suspect row. The soak run was stopped by hand after 20 loops: its last invocation did not
complete, so criteria 1 and 2 are FAIL; the 20 loops are clean (no failure, the board's uptime
rising, read mean -0.1 %). The evidence records of functional and stress are in
`docs/hardware/evidence/`; the soak run has none. The known blocks K-4B and K-I2C2K, listed as not
matched below, were dropped after this run: the 4B read passes with its Protocol info difference
covered by a rule, and the NTAG I2C Plus 2K card reads on every pair.

### Profile `functional`

#### Verdict
Commits: 1a9fdd1
Profile: functional
First run: 2026-11-30 00:27:53
Last run: 2026-11-30 01:03:18
Verdict: PASS
- Criterion 1 (last wrapper invocation completed): PASS (last: <results>/functional/run.1.json completed; earlier: none)
- Criterion 2 (no planned case left unrun): PASS (0 not run)
- Criterion 3 (no new failure, unexpected SKIP or suspect row): PASS (new 0, unexpected SKIP 0, suspect 0)
- Criterion 4 (conformance runs all pass): N/A (no conformance rows)
- Criterion 5 (soak uptime rises, read time steady): N/A (no soak loops)
Expected SKIP: needs operator 134; no capable coupled pair 18 (read:flipper_ours/Slix_cap_accept_all_pass.nfc@-, read:flipper_ours/Slix_cap_accept_all_pass.nfc@-, read:flipper_ours/Slix_cap_default.nfc@-, read:flipper_ours/Slix_cap_default.nfc@-, read:flipper_ours/Slix_cap_missed.nfc@-, read:flipper_ours/Slix_cap_missed.nfc@-, read:iso14443_3b/Iso14443_3b_nodep.nfc@-, read:iso14443_3b/Iso14443_3b_nodep.nfc@-, read:iso14443_3b/Iso14443_3b_sample.nfc@-, read:iso14443_3b/Iso14443_3b_sample.nfc@-, read:iso15693_3/Iso15693_64x8.nfc@-, read:iso15693_3/Iso15693_64x8.nfc@-, read:iso15693_3/Iso15693_sample.nfc@-, read:iso15693_3/Iso15693_sample.nfc@-, read:slix/Slix2_privacy.nfc@-, read:slix/Slix2_privacy.nfc@-, read:slix/Slix_protected.nfc@-, read:slix/Slix_protected.nfc@-); same content as 12; type not writable 7; no NDEF message 1
Known blocks not matched: K-4B, K-F1, K-I2C2K
Known blocks expired: none

#### Radio x protocol
| protocol | dk0/0 (st25r@0) | dk0/1 (nfct@d6000) | dk0/2 (pn7160@28) |
|---|---|---|---|
| Aliro | R 2/2 (100.0%); E 1/1 (100.0%) | E 2/2 (100.0%) | R 2/2 (100.0%); E 1/1 (100.0%) |
| EMV | R 2/2 (100.0%); E 1/1 (100.0%) | E 2/2 (100.0%) | R 2/2 (100.0%); E 1/1 (100.0%) |
| FeliCa | E 5/5 (100.0%) | - | R 5/5 (100.0%) |
| ISO14443-4A | R 4/4 (100.0%); E 2/2 (100.0%) | E 4/4 (100.0%) | R 4/4 (100.0%); E 2/2 (100.0%) |
| ISO14443-4B | R 1/1 (100.0%) | - | E 1/1 (100.0%) |
| Mifare Classic | R 14/14 (100.0%); W 26/26 (100.0%) | E 28/28 (100.0%) | R 14/14 (100.0%); W 26/26 (100.0%) |
| Mifare DESFire | R 6/6 (100.0%); E 3/3 (100.0%) | E 6/6 (100.0%) | R 6/6 (100.0%); E 3/3 (100.0%) |
| NTAG/Ultralight | R 13/13 (100.0%); E 13/13 (100.0%); W 10/10 (100.0%) | E 26/26 (100.0%) | R 26/26 (100.0%); W 20/20 (100.0%) |
| Type 4 Tag | R 8/8 (100.0%); E 4/4 (100.0%); W 8/8 (100.0%) | E 8/8 (100.0%) | R 8/8 (100.0%); E 4/4 (100.0%); W 8/8 (100.0%) |

R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.

#### New failures
none

#### Known failures
none

#### Suspect rows
none

### Profile `stress`

#### Verdict
Commits: 1a9fdd1
Profile: stress
First run: 2026-11-30 01:07:50
Last run: 2026-11-30 05:13:30
Verdict: PASS
- Criterion 1 (last wrapper invocation completed): PASS (last: <results>/stress/run.2.json completed; earlier: <results>/stress/run.1.json capped-wall)
- Criterion 2 (no planned case left unrun): PASS (0 not run)
- Criterion 3 (no new failure, unexpected SKIP or suspect row): PASS (new 0, unexpected SKIP 0, suspect 0)
- Criterion 4 (conformance runs all pass): N/A (no conformance rows)
- Criterion 5 (soak uptime rises, read time steady): N/A (no soak loops)
Expected SKIP: needs operator 158; no capable coupled pair 18 (read:flipper_ours/Slix_cap_accept_all_pass.nfc@-, read:flipper_ours/Slix_cap_accept_all_pass.nfc@-, read:flipper_ours/Slix_cap_default.nfc@-, read:flipper_ours/Slix_cap_default.nfc@-, read:flipper_ours/Slix_cap_missed.nfc@-, read:flipper_ours/Slix_cap_missed.nfc@-, read:iso14443_3b/Iso14443_3b_nodep.nfc@-, read:iso14443_3b/Iso14443_3b_nodep.nfc@-, read:iso14443_3b/Iso14443_3b_sample.nfc@-, read:iso14443_3b/Iso14443_3b_sample.nfc@-, read:iso15693_3/Iso15693_64x8.nfc@-, read:iso15693_3/Iso15693_64x8.nfc@-, read:iso15693_3/Iso15693_sample.nfc@-, read:iso15693_3/Iso15693_sample.nfc@-, read:slix/Slix2_privacy.nfc@-, read:slix/Slix2_privacy.nfc@-, read:slix/Slix_protected.nfc@-, read:slix/Slix_protected.nfc@-); same content as 12
Known blocks not matched: K-4B, K-F1, K-I2C2K
Known blocks expired: none

#### Radio x protocol
| protocol | dk0/0 (st25r@0) | dk0/1 (nfct@d6000) | dk0/2 (pn7160@28) |
|---|---|---|---|
| Aliro | R 10/10 (100.0%); E 5/5 (100.0%) | E 10/10 (100.0%) | R 10/10 (100.0%); E 5/5 (100.0%) |
| EMV | R 10/10 (100.0%); E 5/5 (100.0%) | E 10/10 (100.0%) | R 10/10 (100.0%); E 5/5 (100.0%) |
| FeliCa | E 51/51 (100.0%) | - | R 51/51 (100.0%) |
| ISO14443-4A | R 80/80 (100.0%); E 40/40 (100.0%) | E 80/80 (100.0%) | R 80/80 (100.0%); E 40/40 (100.0%) |
| ISO14443-4B | R 5/5 (100.0%) | - | E 5/5 (100.0%) |
| Mifare Classic | R 96/96 (100.0%); W 60/60 (100.0%) | E 192/192 (100.0%) | R 96/96 (100.0%); W 60/60 (100.0%) |
| Mifare DESFire | R 90/90 (100.0%); E 45/45 (100.0%) | E 90/90 (100.0%) | R 90/90 (100.0%); E 45/45 (100.0%) |
| NTAG/Ultralight | R 91/91 (100.0%); E 91/91 (100.0%); W 60/60 (100.0%) | E 182/182 (100.0%) | R 182/182 (100.0%); W 60/60 (100.0%) |
| Type 4 Tag | R 92/92 (100.0%); E 46/46 (100.0%); W 120/120 (100.0%) | E 92/92 (100.0%) | R 92/92 (100.0%); E 46/46 (100.0%); W 120/120 (100.0%) |

R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.

#### New failures
none

#### Known failures
none

#### Suspect rows
none

### Profile `soak`

#### Verdict
Commits: 1a9fdd1
Profile: soak
First run: 2026-11-30 05:43:47
Last run: 2026-11-30 06:30:23
Verdict: FAIL
- Criterion 1 (last wrapper invocation completed): FAIL (last: <results>/soak/run.2.json crashed; earlier: <results>/soak/run.1.json refused)
- Criterion 2 (no planned case left unrun): FAIL (0 not run, 1 stage not complete)
- Criterion 3 (no new failure, unexpected SKIP or suspect row): PASS (new 0, unexpected SKIP 0, suspect 0)
- Criterion 4 (conformance runs all pass): N/A (no conformance rows)
- Criterion 5 (soak uptime rises, read time steady): PASS (20 loops, uptime rising, read mean -0.1%)
Expected SKIP: needs operator 378
Known blocks not matched: K-4B, K-F1, K-I2C2K
Known blocks expired: none

#### Radio x protocol
| protocol | dk0/0 (st25r@0) | dk0/1 (nfct@d6000) | dk0/2 (pn7160@28) |
|---|---|---|---|
| FeliCa | E 21/21 (100.0%) | - | R 21/21 (100.0%) |
| ISO14443-4A | R 42/42 (100.0%); E 21/21 (100.0%) | E 42/42 (100.0%) | R 42/42 (100.0%); E 21/21 (100.0%) |
| Mifare Classic | R 21/21 (100.0%) | E 42/42 (100.0%) | R 21/21 (100.0%) |
| Mifare DESFire | R 42/42 (100.0%); E 21/21 (100.0%) | E 42/42 (100.0%) | R 42/42 (100.0%); E 21/21 (100.0%) |
| NTAG/Ultralight | R 21/21 (100.0%); E 21/21 (100.0%); W 20/20 (100.0%) | E 42/42 (100.0%) | R 42/42 (100.0%) |
| Type 4 Tag | R 42/42 (100.0%); E 21/21 (100.0%) | E 42/42 (100.0%) | R 42/42 (100.0%); E 21/21 (100.0%) |

R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.

#### New failures
none

#### Known failures
none

#### Suspect rows
none

## 2026-11-22: stress and soak on the old radio layer

Date: 2026-11-22
Commit: bd3efd9cb1df01db5fb8b5c2750132f7948d72ad
Profiles: stress, soak
Data: <results>/stress <results>/soak (`<results>`: the results directory of the bench run, outside the repository)

# Hardware test report

## Verdict
Commits: bd3efd9c
Profile: soak, stress
First run: 2026-11-21 21:00:08
Last run: 2026-11-22 03:09:39
Verdict: PASS
- Criterion 1 (last wrapper invocation completed): PASS (last: <results>/stress/run.1.json completed; earlier: none | last: <results>/soak/run.1.json completed; earlier: none)
- Criterion 2 (no planned case left unrun): PASS (0 not run)
- Criterion 3 (no new failure, unexpected SKIP or suspect row): PASS (new 0, unexpected SKIP 0, suspect 0)
- Criterion 4 (conformance runs all pass): PASS (20 suite runs)
- Criterion 5 (soak uptime rises, read time steady): PASS (41 loops, uptime rising, read mean +0.8%)

## Radio x protocol
| protocol | dk0/0 (nfc-st25r) | dk0/1 (nfc-ce) | dk0/2 (nfc-pn7160) |
|---|---|---|---|
| Aliro | R 10/10 (100.0%); E 5/5 (100.0%) | E 10/10 (100.0%) | R 10/10 (100.0%); E 5/5 (100.0%) |
| EMV | R 10/10 (100.0%); E 5/5 (100.0%) | E 10/10 (100.0%) | R 10/10 (100.0%); E 5/5 (100.0%) |
| FeliCa | E 92/92 (100.0%) | - | R 92/92 (100.0%) |
| ISO14443-4A | R 162/162 (100.0%); E 81/81 (100.0%) | E 162/162 (100.0%) | R 162/162 (100.0%); E 81/81 (100.0%) |
| Mifare Classic | R 137/137 (100.0%); W 60/60 (100.0%) | E 274/274 (100.0%) | R 137/137 (100.0%); W 60/60 (100.0%) |
| Mifare DESFire | R 172/172 (100.0%); E 86/86 (100.0%) | E 172/172 (100.0%) | R 172/172 (100.0%); E 86/86 (100.0%) |
| NTAG/Ultralight | R 127/127 (100.0%); E 127/127 (100.0%); W 101/101 (100.0%) | E 254/254 (100.0%) | R 254/254 (100.0%); W 60/60 (100.0%) |
| Type 4 Tag | R 174/174 (100.0%); E 87/87 (100.0%); W 120/120 (100.0%) | E 174/174 (100.0%) | R 174/174 (100.0%); E 87/87 (100.0%); W 120/120 (100.0%) |

R = read (radio was the reader), E = emulate (radio was the card), W = write (radio wrote); known failures, suspect rows and chain rows (pingpong, generation) excluded.

## New failures
none

## Known failures
| tag | case ID | pass/runs | reason | tracking |
|---|---|---|---|---|
| K-I2C2K | read:flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc@dk0/0,dk0/2 | 0/5 | The bench image is built without CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K (default n), so the emulating radio's load_type refuses the NTAG I2C Plus 2K type by design. | follow-up: enable I2C 2K on the bench image and verify it |
| K-I2C2K | read:flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc@dk0/1,dk0/0 | 0/5 | The bench image is built without CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K (default n), so the emulating radio's load_type refuses the NTAG I2C Plus 2K type by design. | follow-up: enable I2C 2K on the bench image and verify it |
| K-I2C2K | read:flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc@dk0/1,dk0/2 | 0/5 | The bench image is built without CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K (default n), so the emulating radio's load_type refuses the NTAG I2C Plus 2K type by design. | follow-up: enable I2C 2K on the bench image and verify it |
| K-4B | read:iso14443_4b/Iso14443_4b_sample.nfc@dk0/2,dk0/0 | 0/5 | PN7160 4B emulation and the ST25R poll B are parked for the phone round (HW-34). | stress pilot; parked, baseline only |

## Suspect rows
none

## Rows
Case IDs: 137
| case ID | pass/runs |
|---|---|
| generation:felica/Felica_standard.nfc@dk0/0,dk0/2 | 1/1 |
| generation:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 1/1 |
| generation:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/2 | 1/1 |
| generation:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | 1/1 |
| generation:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 | 1/1 |
| generation:flipper_ours/Ntag215.nfc@dk0/1,dk0/2 | 1/1 |
| generation:type4/Type4_1200.nfc@dk0/0,dk0/2 | 1/1 |
| generation:type4/Type4_1200.nfc@dk0/1,dk0/0 | 1/1 |
| generation:type4/Type4_1200.nfc@dk0/1,dk0/2 | 1/1 |
| generation:type4/Type4_1200.nfc@dk0/2,dk0/0 | 1/1 |
| pingpong:desfire/MfDesfire_2app.nfc@dk0/0,dk0/2 | 1/1 |
| pingpong:isodep/Iso14443_4a_sample.nfc@dk0/0,dk0/2 | 1/1 |
| pingpong:type4/Type4_1200.nfc@dk0/0,dk0/2 | 1/1 |
| pingpong:type4/Type4_1200.nfc@dk0/2,dk0/0 | 1/1 |
| read:aliro/Aliro_sample.nfc@dk0/0,dk0/2 | 5/5 |
| read:aliro/Aliro_sample.nfc@dk0/1,dk0/0 | 5/5 |
| read:aliro/Aliro_sample.nfc@dk0/1,dk0/2 | 5/5 |
| read:aliro/Aliro_sample.nfc@dk0/2,dk0/0 | 5/5 |
| read:classic/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 5/5 |
| read:classic/MfClassic_1K_4b.nfc@dk0/1,dk0/2 | 5/5 |
| read:classic/MfClassic_1K_7b.nfc@dk0/1,dk0/0 | 5/5 |
| read:classic/MfClassic_1K_7b.nfc@dk0/1,dk0/2 | 5/5 |
| read:classic/MfClassic_1K_partial.nfc@dk0/1,dk0/0 | 5/5 |
| read:classic/MfClassic_1K_partial.nfc@dk0/1,dk0/2 | 5/5 |
| read:classic/MfClassic_4K_4b.nfc@dk0/1,dk0/0 | 5/5 |
| read:classic/MfClassic_4K_4b.nfc@dk0/1,dk0/2 | 5/5 |
| read:classic/MfClassic_Mini_4b.nfc@dk0/1,dk0/0 | 5/5 |
| read:classic/MfClassic_Mini_4b.nfc@dk0/1,dk0/2 | 5/5 |
| read:desfire/MfDesfire_2app.nfc@dk0/0,dk0/2 | 76/76 |
| read:desfire/MfDesfire_2app.nfc@dk0/1,dk0/0 | 76/76 |
| read:desfire/MfDesfire_2app.nfc@dk0/1,dk0/2 | 76/76 |
| read:desfire/MfDesfire_2app.nfc@dk0/2,dk0/0 | 76/76 |
| read:desfire/MfDesfire_EV1_legacy_ats.nfc@dk0/0,dk0/2 | 5/5 |
| read:desfire/MfDesfire_EV1_legacy_ats.nfc@dk0/1,dk0/0 | 5/5 |
| read:desfire/MfDesfire_EV1_legacy_ats.nfc@dk0/1,dk0/2 | 5/5 |
| read:desfire/MfDesfire_EV1_legacy_ats.nfc@dk0/2,dk0/0 | 5/5 |
| read:emv/Emv_visa.nfc@dk0/0,dk0/2 | 5/5 |
| read:emv/Emv_visa.nfc@dk0/1,dk0/0 | 5/5 |
| read:emv/Emv_visa.nfc@dk0/1,dk0/2 | 5/5 |
| read:emv/Emv_visa.nfc@dk0/2,dk0/0 | 5/5 |
| read:felica/Felica_lite_v4.nfc@dk0/0,dk0/2 | 5/5 |
| read:felica/Felica_standard.nfc@dk0/0,dk0/2 | 77/77 |
| read:felica/Felica_standard_tree.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/Felica.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 77/77 |
| read:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/2 | 77/77 |
| read:flipper_ours/MfClassic_1K_7b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_1K_7b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_2K_4b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_2K_4b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_2K_7b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_2K_7b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_4K_4b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_4K_4b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_4K_7b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_4K_7b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_Mini_4b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_Mini_4b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfClassic_Mini_7b.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfClassic_Mini_7b.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfDesfire_EV1_sample.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfDesfire_EV1_sample.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfDesfire_EV1_sample.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfDesfire_EV1_sample.nfc@dk0/2,dk0/0 | 5/5 |
| read:flipper_ours/MfUltralight_AES.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_AES.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfUltralight_AES.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG210.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG210.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG210.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG212.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG212.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG212.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG_I2C_1K.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG_I2C_1K.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG_I2C_1K.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc@dk0/0,dk0/2 | 0/5 |
| read:flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc@dk0/1,dk0/0 | 0/5 |
| read:flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc@dk0/1,dk0/2 | 0/5 |
| read:flipper_ours/MfUltralight_Nano.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/MfUltralight_Nano.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/MfUltralight_Nano.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/Ntag213_locked.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/Ntag213_locked.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/Ntag213_locked.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | 77/77 |
| read:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 | 77/77 |
| read:flipper_ours/Ntag215.nfc@dk0/1,dk0/2 | 77/77 |
| read:flipper_ours/Ntag216.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/Ntag216.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/Ntag216.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/Ultralight_11.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/Ultralight_11.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/Ultralight_11.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/Ultralight_21.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/Ultralight_21.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/Ultralight_21.nfc@dk0/1,dk0/2 | 5/5 |
| read:flipper_ours/Ultralight_C.nfc@dk0/0,dk0/2 | 5/5 |
| read:flipper_ours/Ultralight_C.nfc@dk0/1,dk0/0 | 5/5 |
| read:flipper_ours/Ultralight_C.nfc@dk0/1,dk0/2 | 5/5 |
| read:iso14443_4b/Iso14443_4b_sample.nfc@dk0/2,dk0/0 | 0/5 |
| read:isodep/Iso14443_4a_legacy_ats.nfc@dk0/0,dk0/2 | 5/5 |
| read:isodep/Iso14443_4a_legacy_ats.nfc@dk0/1,dk0/0 | 5/5 |
| read:isodep/Iso14443_4a_legacy_ats.nfc@dk0/1,dk0/2 | 5/5 |
| read:isodep/Iso14443_4a_legacy_ats.nfc@dk0/2,dk0/0 | 5/5 |
| read:isodep/Iso14443_4a_sample.nfc@dk0/0,dk0/2 | 76/76 |
| read:isodep/Iso14443_4a_sample.nfc@dk0/1,dk0/0 | 76/76 |
| read:isodep/Iso14443_4a_sample.nfc@dk0/1,dk0/2 | 76/76 |
| read:isodep/Iso14443_4a_sample.nfc@dk0/2,dk0/0 | 76/76 |
| read:type4/Type4_1200.nfc@dk0/0,dk0/2 | 77/77 |
| read:type4/Type4_1200.nfc@dk0/1,dk0/0 | 77/77 |
| read:type4/Type4_1200.nfc@dk0/1,dk0/2 | 77/77 |
| read:type4/Type4_1200.nfc@dk0/2,dk0/0 | 77/77 |
| read:type4/Type4_empty.nfc@dk0/0,dk0/2 | 5/5 |
| read:type4/Type4_empty.nfc@dk0/1,dk0/0 | 5/5 |
| read:type4/Type4_empty.nfc@dk0/1,dk0/2 | 5/5 |
| read:type4/Type4_empty.nfc@dk0/2,dk0/0 | 5/5 |
| read:type4/Type4_uri.nfc@dk0/0,dk0/2 | 5/5 |
| read:type4/Type4_uri.nfc@dk0/1,dk0/0 | 5/5 |
| read:type4/Type4_uri.nfc@dk0/1,dk0/2 | 5/5 |
| read:type4/Type4_uri.nfc@dk0/2,dk0/0 | 5/5 |
| write-refusal:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 30/30 |
| write-refusal:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/2 | 30/30 |
| write-refusal:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 | 30/30 |
| write-refusal:flipper_ours/Ntag215.nfc@dk0/1,dk0/2 | 30/30 |
| write-refusal:type4/Type4_1200.nfc@dk0/0,dk0/2 | 30/30 |
| write-refusal:type4/Type4_1200.nfc@dk0/1,dk0/0 | 30/30 |
| write-refusal:type4/Type4_1200.nfc@dk0/1,dk0/2 | 30/30 |
| write-refusal:type4/Type4_1200.nfc@dk0/2,dk0/0 | 30/30 |
| write:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 30/30 |
| write:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/2 | 30/30 |
| write:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 | 71/71 |
| write:flipper_ours/Ntag215.nfc@dk0/1,dk0/2 | 30/30 |
| write:type4/Type4_1200.nfc@dk0/0,dk0/2 | 30/30 |
| write:type4/Type4_1200.nfc@dk0/1,dk0/0 | 30/30 |
| write:type4/Type4_1200.nfc@dk0/1,dk0/2 | 30/30 |
| write:type4/Type4_1200.nfc@dk0/2,dk0/0 | 30/30 |
Malformed: none

## Chains
| case ID | length | verdict | summary | dir |
|---|---|---|---|---|
| generation:felica/Felica_standard.nfc@dk0/0,dk0/2 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| generation:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/0 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| generation:flipper_ours/MfClassic_1K_4b.nfc@dk0/1,dk0/2 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| generation:flipper_ours/Ntag215.nfc@dk0/0,dk0/2 | 20 | PASS-EXPECTED | 20 generations, 19 diffs, all covered: gen-nfc-counter-rises | <results>/stress/generations |
| generation:flipper_ours/Ntag215.nfc@dk0/1,dk0/0 | 20 | PASS-EXPECTED | 20 generations, 19 diffs, all covered: gen-nfc-counter-rises | <results>/stress/generations |
| generation:flipper_ours/Ntag215.nfc@dk0/1,dk0/2 | 20 | PASS-EXPECTED | 20 generations, 19 diffs, all covered: gen-nfc-counter-rises | <results>/stress/generations |
| generation:type4/Type4_1200.nfc@dk0/0,dk0/2 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| generation:type4/Type4_1200.nfc@dk0/1,dk0/0 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| generation:type4/Type4_1200.nfc@dk0/1,dk0/2 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| generation:type4/Type4_1200.nfc@dk0/2,dk0/0 | 20 | PASS | 20 generations identical | <results>/stress/generations |
| pingpong:desfire/MfDesfire_2app.nfc@dk0/0,dk0/2 | 100 | PASS-EXPECTED | 100 hops, 3 diffs, all covered: isodep-ta1-106, pn7160-listen-fsci-8, pp-pn7160-listen-fsci-8 | <results>/stress/pingpong |
| pingpong:isodep/Iso14443_4a_sample.nfc@dk0/0,dk0/2 | 100 | PASS-EXPECTED | 100 hops, 3 diffs, all covered: isodep-ta1-106, pn7160-listen-fsci-8, pp-pn7160-listen-fsci-8 | <results>/stress/pingpong |
| pingpong:type4/Type4_1200.nfc@dk0/0,dk0/2 | 100 | PASS-EXPECTED | 100 hops, 2 diffs, all covered: pn7160-listen-fsci-8, pp-pn7160-listen-fsci-8 | <results>/stress/pingpong |
| pingpong:type4/Type4_1200.nfc@dk0/2,dk0/0 | 100 | PASS-EXPECTED | 100 hops, 1 diffs, all covered: pn7160-listen-fsci-8 | <results>/stress/pingpong |

## Conformance
| dir | run | suite | verdict | tag | summary | HW-3 latency | findings |
|---|---|---|---|---|---|---|---|
| <results>/stress/conformance | 1 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 1 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 198 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 2 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 2 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 199 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 3 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 3 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 199 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 4 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 4 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 198 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 5 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 5 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 198 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 6 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 6 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 199 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 7 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 7 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 198 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 8 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 8 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 199 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 9 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 9 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 199 max 201 us, late 0, timeouts 0, bad 0 | - |
| <results>/stress/conformance | 10 | st25r_poll_dut | PASS | - | 20 pass, 0 fail, 52 expected skip, 0 unexpected skip | - | - |
| <results>/stress/conformance | 10 | nfct_dut | PASS | - | 19 pass, 0 fail, 55 expected skip, 0 unexpected skip | min 199 max 201 us, late 0, timeouts 0, bad 0 | - |
Findings: none

## Soak
| loop | dir | uptime dk0 ms | read mean s | reads |
|---|---|---|---|---|
| 1 | <results>/soak/loop/loop-001 | 879365 | 6.54 | 18 |
| 2 | <results>/soak/loop/loop-002 | 1012097 | 6.54 | 18 |
| 3 | <results>/soak/loop/loop-003 | 1144760 | 6.54 | 18 |
| 4 | <results>/soak/loop/loop-004 | 1277471 | 6.52 | 18 |
| 5 | <results>/soak/loop/loop-005 | 1410448 | 6.55 | 18 |
| 6 | <results>/soak/loop/loop-006 | 1543122 | 6.52 | 18 |
| 7 | <results>/soak/loop/loop-007 | 1675563 | 6.53 | 18 |
| 8 | <results>/soak/loop/loop-008 | 1808262 | 6.52 | 18 |
| 9 | <results>/soak/loop/loop-009 | 1940901 | 6.53 | 18 |
| 10 | <results>/soak/loop/loop-010 | 2074112 | 6.57 | 18 |
| 11 | <results>/soak/loop/loop-011 | 2206758 | 6.52 | 18 |
| 12 | <results>/soak/loop/loop-012 | 2339773 | 6.56 | 18 |
| 13 | <results>/soak/loop/loop-013 | 2468703 | 6.38 | 18 |
| 14 | <results>/soak/loop/loop-014 | 2593610 | 6.16 | 18 |
| 15 | <results>/soak/loop/loop-015 | 2719134 | 6.20 | 18 |
| 16 | <results>/soak/loop/loop-016 | 2844081 | 6.16 | 18 |
| 17 | <results>/soak/loop/loop-017 | 2969278 | 6.18 | 18 |
| 18 | <results>/soak/loop/loop-018 | 3094387 | 6.16 | 18 |
| 19 | <results>/soak/loop/loop-019 | 3225822 | 6.46 | 18 |
| 20 | <results>/soak/loop/loop-020 | 3361677 | 6.62 | 18 |
| 21 | <results>/soak/loop/loop-021 | 3497296 | 6.60 | 18 |
| 22 | <results>/soak/loop/loop-022 | 3632474 | 6.62 | 18 |
| 23 | <results>/soak/loop/loop-023 | 3765633 | 6.55 | 18 |
| 24 | <results>/soak/loop/loop-024 | 3898485 | 6.54 | 18 |
| 25 | <results>/soak/loop/loop-025 | 4032004 | 6.56 | 18 |
| 26 | <results>/soak/loop/loop-026 | 4166253 | 6.54 | 18 |
| 27 | <results>/soak/loop/loop-027 | 4299243 | 6.55 | 18 |
| 28 | <results>/soak/loop/loop-028 | 4432313 | 6.55 | 18 |
| 29 | <results>/soak/loop/loop-029 | 4567310 | 6.60 | 18 |
| 30 | <results>/soak/loop/loop-030 | 4702722 | 6.61 | 18 |
| 31 | <results>/soak/loop/loop-031 | 4835837 | 6.56 | 18 |
| 32 | <results>/soak/loop/loop-032 | 4973917 | 6.67 | 18 |
| 33 | <results>/soak/loop/loop-033 | 5110862 | 6.69 | 18 |
| 34 | <results>/soak/loop/loop-034 | 5246885 | 6.67 | 18 |
| 35 | <results>/soak/loop/loop-035 | 5383199 | 6.65 | 18 |
| 36 | <results>/soak/loop/loop-036 | 5516737 | 6.54 | 18 |
| 37 | <results>/soak/loop/loop-037 | 5652728 | 6.64 | 18 |
| 38 | <results>/soak/loop/loop-038 | 5787406 | 6.58 | 18 |
| 39 | <results>/soak/loop/loop-039 | 5924534 | 6.68 | 18 |
| 40 | <results>/soak/loop/loop-040 | 6057145 | 6.53 | 18 |
| 41 | <results>/soak/loop/loop-041 | 6189693 | 6.54 | 18 |

## Time
| source | invocation | verdict | wall s | awake s | slept s |
|---|---|---|---|---|---|
| <results>/soak/run.1.json | 1 | completed | 5447 | 5447 | 0 |
| <results>/stress/run.1.json | 1 | completed | 16123 | 16123 | 0 |
| stage loop | - | complete | - | - | - |
| stage reads-x5 | - | complete | 3992 | 3992 | 0 |
| stage reads-x30 | - | complete | 3486 | 3486 | 0 |
| stage writes-emulated | - | complete | 3899 | 3899 | 0 |
| stage writes-type4 | - | complete | 1039 | 1039 | 0 |
| stage pingpong | - | complete | 1467 | 1467 | 0 |
| stage generations | - | complete | 1145 | 1145 | 0 |
| stage conformance | - | complete | 1085 | 1085 | 0 |
Total: wall 21570 s, awake 21570 s, slept 0 s
Not completed: none
Malformed: none

## Not run
Planned, no executed row: none
Unexpected SKIP: none
## Manual cases
| HW id | date | result | note |
|---|---|---|---|
