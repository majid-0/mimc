# Credits

MIMC stands on the work of four projects. `docs/PROVENANCE.md` lists, file by file, what
came from where; the licence of each file follows from it (`LICENSE`, and the `## Licence`
section of `README.md`).

## Flipper Zero firmware

- Licence: GPL-3.0-only (the project ships the GPL version 3 text and grants no later version).
- URL: https://github.com/flipperdevices/flipperzero-firmware (read at commit `a8a24de3ff39`).
- Used: the NFC library `lib/nfc` is the model for the readers and card emulators of ISO 14443-3A,
  MIFARE Ultralight and MIFARE Classic cards, the device object and the Crypto1 helper (ported to
  Zephyr; 21 derived files), and the source of six files' tables (Ultralight and NTAG types and
  commands, MIFARE DESFire field names, MIFARE Plus ATS values, SLIX2 flags, FeliCa IC names). The
  `.nfc` card file format is the Flipper Zero firmware's, and `scripts/nfc/mf_classic_generate_nfc.py` follows its
  `lib/nfc/helpers/nfc_data_generator.c`. 16 card files of its unit tests are kept unchanged as
  test fixtures, 4 more in edited form, and one card model is built from them
  (`mimc/tests/fixtures/README.md`). Names in the public API follow its scheme.

## Proxmark3

- Licence: GPL-3.0-or-later.
- URL: https://github.com/RfidResearchGroup/proxmark3 (read at commit `0bf02faa4964`).
- Used: its copy of crapto1 (below); the FeliCa IC name list, which it and Flipper Zero both
  carry; a reference for command sets and card behaviour, and a test oracle on the bench.

## Chameleon Ultra

- Licence: GPL-3.0-only (the project ships the GPL version 3 text and grants no later version).
- URL: https://github.com/RfidResearchGroup/ChameleonUltra (read at commit `6009a5fb8adb`).
- Used: read as a reference for card emulation behaviour and as an optional test oracle. No
  file of this tree is copied or derived from it.

## crapto1

- Licence: GPL-2.0-or-later in the original (bla, 2008); GPL-3.0-or-later in the Proxmark3 copy
  that was read. Both allow GPL version 3.
- URL: https://github.com/RfidResearchGroup/proxmark3, `common/crapto1/` (commit `0bf02faa4964`).
- Used: the Crypto1 cipher as crapto1 implements it (feedback taps, filter, PRNG) is the origin
  of `mimc/src/util/mimc_crypto1.c` and `.h`, reached through Flipper Zero's
  `lib/nfc/helpers/crypto1.c`. The files keep crapto1's copyright lines.

## Other sources

- Mbed TLS (Apache-2.0, https://github.com/Mbed-TLS/mbedtls): the single-DES code and tables of
  `mimc/src/util/mimc_des.c` are derived from its `library/des.c`. The file keeps the Mbed TLS
  copyright line and is licensed `Apache-2.0 AND GPL-3.0-or-later`: the Apache-2.0 terms of the
  derived code stay with it (text in `LICENSES/Apache-2.0.txt`), and our changes are
  GPL-3.0-or-later.
- NXP application notes, read as published documents (facts and test vectors only, no code):
  - AN12196 (NTAG 424 DNA features and hints): the AuthenticateEV2First exchange, the session
    keys, the secure-messaging MAC and IV; its worked examples are the known answers of the EV2
    and NTAG 424 tests (`mimc/tests/util_ev2`, `mimc/tests/nfcs_desfire`).
  - AN12343 (MIFARE DESFire Light): further EV2 session-key, IV and MAC
    examples used as known answers in the same tests.
  - AN12706 (MIFARE Plus): the SL3 secure-messaging rules of the reader and the
    card emulator for MIFARE Plus cards (`mimc/src/protocols/mf_plus/`).
  - AN10787 (MIFARE Application Directory): the public MAD key A, one of the three published factory keys mimc tries by default
    (`mimc/src/keys/`).
  - AN1304 (NFC Type MIFARE Classic Tag Operation): the public NFC Forum NDEF key in the same
    list.
- Proxmark3 `tools/mfc/card_reader/mfkey_examples.md` (commit `0bf02faa4964`, GPL-3.0-or-later):
  the authentication trace of its mfkey64 example is the external known answer of the Crypto1
  tests (`mimc/tests/fixtures/classic/crypto1_kat.md`, item 4), used as data.
