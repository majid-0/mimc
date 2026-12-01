# Changelog

All notable changes to this project are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-01

The first public release. The history starts here: 0.1.0 and the commits before it were not
published, and commit ids named in the docs refer to that development history.

### Changed

- Names: the tagline is "mimc: an NFC card library for Zephyr"; card names are written as their
  owners write them (MIFARE Classic, MIFARE DESFire, ...). The device-type names the shell
  prints and the `.nfc` files store (`Mifare Classic`, ...) are Flipper Zero file-format tokens
  and do not change.
- `nfc cat [-r] <name>`: in an EMV file the card number keeps its first 6 and last 4 digits, the
  track data their first 6, and the cardholder name, expiry and discretionary data are shown as
  `**`. `-r` prints the file as stored. The bench tools use `-r`.
- The card-privacy checklist is now `docs/CARD_PRIVACY.md`, and the review of 0.1.0 is
  `docs/architecture/code-review.md`.

- `west.yml` pins zephyr-nfc-stack v1.1.1 (`70858127`).

### Removed

- `MIMC_EMV_LISTENER_RAW_TRACK2`: the EMV listener always zeroes the track discretionary data it
  replays.

### Added

- README: a Trademarks section, a payment-card paragraph and a radio paragraph under
  "Responsible use".

## [0.1.0] - 2026-11-30

Not published.

### Added

- The `mimc` Zephyr module: a card library on top of zephyr-nfc-stack with Flipper Zero's NFC
  model. It reads, saves, loads and emulates cards, in the Flipper Zero firmware's `.nfc` file format.
- Protocols: ISO 14443-3A and -4A, NTAG/Ultralight, Type 4 Tag, MIFARE DESFire, MIFARE Plus,
  MIFARE Classic, EMV, Aliro, ISO 14443-3B and -4B, FeliCa, ISO 15693-3 and SLIX. What each
  radio reads, emulates and writes is in the README.
- The `apps/nfc_shell` product app: an `nfc` shell (`radios`, `info`, `scan`, `select`, `read`,
  `clone`, `verify`, `write`, `admin`, `emulate`, `replay`, `stop`, `version`, `ls`, `cat`, `rm`,
  `put`, `ndef`, `keys`) for the nRF54LM20 DK with the ST25R3916B, the
  nRF54L NFCT and the PN7160, and an NFCT-only image for the nRF54L15 DK.
- Samples, Twister suites on emulated chips of zephyr-nfc-stack (`qemu_cortex_m3`,
  `mps2/an385`), and bench scripts for real cards on the DK (`scripts/hw_run.py`,
  `scripts/hw_replay.py`, `scripts/hw_report.py`).
- Licence and release checks: `scripts/check_licence.py`, `scripts/check_release_tree.py`,
  `docs/PROVENANCE.md` and `docs/THIRD_PARTY_LICENCES.md`.
- `CONTRIBUTING.md` and `SECURITY.md`.

### Licence

- GPL-3.0-or-later for our files; GPL-3.0-only for the credited Crypto1 port and the files
  derived from Flipper Zero firmware, so the combined library and images are GPL-3.0-only.
  `mimc/src/util/mimc_des.c` (derived from Mbed TLS) is `Apache-2.0 AND GPL-3.0-or-later`.
