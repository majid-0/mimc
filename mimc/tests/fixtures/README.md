# Test fixtures

Card files (Flipper `.nfc` text) and the few other data files the `mimc/tests` suites, `apps/nfc_shell/tests`
and `scripts/hw_replay.py` read. A suite names a fixture only through `nfc_fixture()`
(`fixtures.cmake`), which stops the configure when a file is missing:

```cmake
include(${ZEPHYR_MIMC_MODULE_DIR}/mimc/tests/fixtures/fixtures.cmake)
nfc_fixture(fx_path type4/Type4_uri.nfc)
```

`scripts/check_stale.py` rule S8 fails on a file here that nothing names. Rule S1F fails on the old
top-level fixtures directory (before this move).

Flipper upstream files were copied as **data** from Flipper Zero firmware at commit
`a8a24de3ff39` (the commit pinned in `docs/PROVENANCE.md`); the generated files have no upstream
code.

| File | What it is | Where it came from |
|------|------------|--------------------|
| `flipper_ours/MfClassic_{1K,2K,4K,Mini}_{4b,7b}.nfc` (8) | Classic cards, Flipper format version 3 (load tests); 2K has SAK `19` and 128 blocks | `scripts/nfc/mf_classic_generate_nfc.py`, which mirrors Flipper's `nfc_data_generator.c` with fixed UIDs |
| `flipper_ours/MfUltralight_{AES,Nano,NTAG210,NTAG212,NTAG_I2C_1K}.nfc` | generated Ultralight types with their version/pages/config | synthetic, same generator pattern; version 4 keys |
| `flipper_ours/MfUltralight_NTAG_I2C_Plus_2K.nfc` | 492-page NTAG I2C Plus 2K (tags 00..FF per sector, config 227/228, default PWD/PACK), the 2K read/emulation fixture | synthetic: every page `n, n>>8, n^5A, 3C`, so a wrong C2 tag or sector shows at once; version 4 keys |
| `flipper_ours/{Ultralight_11,Ultralight_21,Ultralight_C,Ntag213_locked,Ntag215,Ntag216}.nfc` (6) | Ultralight / NTAG cards; the same bytes as `ultralight/` | Flipper unit-test resources (`applications/debug/unit_tests/resources/unit_tests/nfc/`) |
| `flipper_ours/Felica.nfc` | FeliCa Lite card, version 1 keys | same Flipper resources |
| `flipper_ours/Slix_cap_{default,missed,accept_all_pass}.nfc` (3) | ISO 15693 SLIX cards, one per CAP outcome | same Flipper resources |
| `flipper_ours/MfDesfire_EV1_sample.nfc` | DESFire EV1 card, ISO-DEP keys `T0`/`TA(1)`/`TB(1)`/`TC(1)`/`T1...Tk`, 28-byte `PICC Version`, access rights `EE EE` | hand-made; the `PICC Version` bytes are not a real EV1 (major `00`) |
| `ultralight/{Ultralight_11,Ultralight_21,Ultralight_C,Ntag213_locked,Ntag215,Ntag216}.nfc` (6) | the six Ultralight / NTAG cards the model and file suites load | copies of the Flipper files above |
| `ultralight/Ntag215_model.bin` | the NTAG215 card of `Ntag215.nfc` as a flat blob (format, variant, `pages_total` LE16, pages, version, signature, counters, tearing flags) | derived from `Ntag215.nfc`, kept as data |
| `classic/MfClassic_{1K_4b,1K_7b,Mini_4b,4K_4b}.nfc` (4) | Classic cards in the current file format; round-trip copies of the `flipper_ours` ones | converted from the files above |
| `classic/MfClassic_1K_partial.nfc` | Classic 1K with sector 1 readable only with key B and blocks 5 and 6 unread (`??`) | synthetic |
| `classic/crypto1_kat.md` | the Crypto1 known answers and where they come from (read by `util_crypto1` and `test_crypto1_ref.py`) | written for this project |
| `desfire/MfDesfire_2app.nfc` | DESFire with two applications (standard, value and record files) | synthetic |
| `desfire/MfDesfire_EV1_legacy_ats.nfc` | the EV1 sample with the old one-line `ATS:` key | the previous text of the EV1 sample |
| `isodep/Iso14443_4a_sample.nfc`, `isodep/Iso14443_4a_legacy_ats.nfc` | ISO 14443-4A cards (current keys; the legacy `ATS:` line) | synthetic |
| `type4/Type4_{uri,empty,1200}.nfc` | Type 4 Tags: a 16-byte URI message, no NDEF, a 1200-byte Text message | synthetic (`nfc_ndef_build_*` output committed as text) |
| `emv/Emv_visa.nfc` | EMV card, Visa test AID `A0 00 00 00 03 10 10`, one record | synthetic |
| `aliro/Aliro_sample.nfc` | Aliro credential card | synthetic, in the spec shape |
| `iso14443_3b/Iso14443_3b_{sample,nodep}.nfc` | ISO 14443-3B cards: ISO-DEP capable; protocol type 0 | synthetic |
| `iso14443_4b/Iso14443_4b_sample.nfc` | ISO 14443-4B card (the 3B sample with `Device type: ISO14443-4B`) | synthetic |
| `felica/Felica_lite_v4.nfc` | the FeliCa Lite card in version 4 keys | converted from `flipper_ours/Felica.nfc` |
| `felica/Felica_standard.nfc`, `felica/Felica_standard_tree.nfc` | FeliCa Standard cards: one system, areas and services; the tree form | synthetic |
| `iso15693_3/Iso15693_sample.nfc` | ISO 15693 card, 80 blocks of 4 bytes | the 15693 part of `Slix_cap_default.nfc` |
| `iso15693_3/Iso15693_64x8.nfc` | ISO 15693 card, 64 blocks of 8 bytes (over the test build's data ceiling) | synthetic |
| `slix/Slix2_privacy.nfc`, `slix/Slix_protected.nfc` | SLIX2 with privacy on; SLIX with a protection pointer | edited copies of `flipper_ours/Slix_cap_default.nfc` (see Credits) |

Flipper Zero firmware is GPL-3.0; its card files are kept as data and as behaviour references (see
`README.md`, Licence). To regenerate the six Classic version-3 files:
`python3 scripts/nfc/mf_classic_generate_nfc.py --variant all`.

## Credits

These files are copies of card files from the unit tests of Flipper Zero firmware
(`applications/debug/unit_tests/resources/unit_tests/nfc/`, GPL-3.0-only, read at commit
`a8a24de3ff39`; the upstream files carry no copyright line). They are licensed GPL-3.0-only in
`.reuse/dep5` and listed in `docs/PROVENANCE.md`:

- Unchanged (16): in `flipper_ours/`, `Felica.nfc`, `Ntag213_locked.nfc`, `Ntag215.nfc`,
  `Ntag216.nfc`, `Slix_cap_accept_all_pass.nfc`, `Slix_cap_default.nfc`, `Slix_cap_missed.nfc`,
  `Ultralight_11.nfc`, `Ultralight_21.nfc`, `Ultralight_C.nfc`; in `ultralight/`,
  `Ntag213_locked.nfc`, `Ntag215.nfc`, `Ntag216.nfc`, `Ultralight_11.nfc`, `Ultralight_21.nfc`,
  `Ultralight_C.nfc`.
- Edited copies (4), modified by Majid Ahmed, 2026: `felica/Felica_lite_v4.nfc` (from
  `Felica.nfc`), `iso15693_3/Iso15693_sample.nfc`, `slix/Slix2_privacy.nfc` and
  `slix/Slix_protected.nfc` (from `Slix_cap_default.nfc`).
- `ultralight/Ntag215_model.bin`: the card bytes of the copied `Ntag215.nfc`.

Every other file here was made for this project.
