# mimc: an NFC card library for Zephyr

A Zephyr/NCS NFC card library (module `mimc`, sources in `mimc/`) with Flipper Zero's NFC model:
read, save, load and emulate cards, in the Flipper Zero firmware's `.nfc` file format. The product app is
`apps/nfc_shell`: an `nfc` shell (`radios`, `info`, `scan`, `select`, `read`, `clone`, `verify`,
`write`, `admin`, `emulate`, `replay`, `stop`, `version`, `ls`, `cat`, `rm`, `put`, `ndef`, `keys`). The radios are driven by
[zephyr-nfc-stack](https://github.com/majid-0/zephyr-nfc-stack), a separate project that mimc
builds on; mimc is the card layer above it.

Status: release 0.1.1, the first public release. The public API is in
[mimc/include/mimc/API.md](mimc/include/mimc/API.md); what changed is in
[CHANGELOG.md](CHANGELOG.md).

## Build from a fresh clone

You need the nRF Connect SDK v3.4.1 toolchain (Zephyr SDK and `west`, for example from
`nrfutil toolchain-manager`). The manifest of this repository pulls NCS v3.4.1 and
zephyr-nfc-stack at their pins:

```bash
west init -m https://github.com/majid-0/mimc mimc-workspace
cd mimc-workspace
west update
west build --no-sysbuild -b nrf54lm20dk/nrf54lm20b/cpuapp -d build/nfc_shell mimc/apps/nfc_shell
west flash -d build/nfc_shell
```

This builds the default DK image (ST25R3916B + NFCT, scenario `apps.nfc_shell.lm20dk`). Other
images, the suites and building inside an existing NCS install are in
[docs/BUILD_AND_TEST.md](docs/BUILD_AND_TEST.md).

## Radios on the nRF54LM20 DK

| Radio | Bus | Role in the app |
|---|---|---|
| ST25R3916B (zephyr-nfc-stack) | SPI | poll A, B, F, V; listen A, F |
| nRF54L NFCT (on the SoC) | none | listen A |
| PN7160 (zephyr-nfc-stack, NCI) | I2C | poll A, B, F, V; listen A and B (ISO-DEP) |

The DK images are the scenarios of `apps/nfc_shell/sample.yaml` (ST25R + NFCT is
`apps.nfc_shell.lm20dk`; the nRF54L15 DK builds NFCT only). There is no qemu image: without
hardware the shell runs in its tests on `mps2/an385`, on three emulated chips of zephyr-nfc-stack
(ST25R3916B, NFCT, PN7160) with a card model on the antenna, and the samples run there with one
emulated chip and a card model (docs/BUILD_AND_TEST.md, section 4).

## What each radio reads and emulates

These are the protocol rows `nfc info <radio>` prints in the DK images. A shell test
(`test_info_matches_readme_card_table`) compares each block with the real output, so they cannot
drift. The NFCT emulates a Classic card; the ST25R3916B does not. The ST25R3916B rows are those of
the DK images, which set `CONFIG_NFC_STACK_ST25R3916_LISTEN_F` (the stack's NFC-F listen of that chip, off by default and run on the emulated chip only): that is the one radio that emulates a FeliCa card, and with the option off its FeliCa row says `emulate:no`. A UID of 10 bytes is emulated by the NFCT and refused by the ST25R3916B (`Emulate failed: this radio cannot emulate a 10-byte UID`: the chip presents 7 bytes at most). What each radio has done on silicon is in [docs/hardware/SUPPORT.md](docs/hardware/SUPPORT.md).

ST25R3916B:

<!-- nfc-info:st25r -->
```
ISO14443-3A  read:yes  emulate:yes  write:no
NTAG/Ultralight  read:yes  emulate:yes  write:yes
ISO14443-4A  read:yes  emulate:yes  write:no
Type 4 Tag  read:yes  emulate:yes  write:yes
Mifare DESFire  read:yes  emulate:yes  write:yes
EMV  read:yes  emulate:yes  write:no
Aliro  read:yes  emulate:yes  write:no  (CSA Aliro 1.0 (26-42802-001))
Mifare Classic  read:yes  emulate:no  write:yes
ISO14443-3B  read:yes  emulate:no  write:no
ISO14443-4B  read:yes  emulate:no  write:no
FeliCa  read:yes  emulate:yes  write:no
ISO15693-3  read:yes  emulate:no  write:no
SLIX  read:yes  emulate:no  write:no
```

NFCT:

<!-- nfc-info:nfct -->
```
ISO14443-3A  read:no  emulate:yes  write:no
NTAG/Ultralight  read:no  emulate:yes  write:no
ISO14443-4A  read:no  emulate:yes  write:no
Type 4 Tag  read:no  emulate:yes  write:no
Mifare DESFire  read:no  emulate:yes  write:no
EMV  read:no  emulate:yes  write:no
Aliro  read:no  emulate:yes  write:no  (CSA Aliro 1.0 (26-42802-001))
Mifare Classic  read:no  emulate:yes  write:no
ISO14443-3B  read:no  emulate:no  write:no
ISO14443-4B  read:no  emulate:no  write:no
FeliCa  read:no  emulate:no  write:no
ISO15693-3  read:no  emulate:no  write:no
SLIX  read:no  emulate:no  write:no
```

PN7160 (the controller serves an ISO-DEP card on NFC-A and on NFC-B, so ISO14443-4B is emulated and ISO14443-3B is not):

<!-- nfc-info:pn7160 -->
```
ISO14443-3A  read:yes  emulate:no  write:no
NTAG/Ultralight  read:yes  emulate:no  write:yes
ISO14443-4A  read:yes  emulate:yes  write:no
Type 4 Tag  read:yes  emulate:yes  write:yes
Mifare DESFire  read:yes  emulate:yes  write:yes
EMV  read:yes  emulate:yes  write:no
Aliro  read:yes  emulate:yes  write:no  (CSA Aliro 1.0 (26-42802-001))
Mifare Classic  read:yes  emulate:no  write:yes
ISO14443-3B  read:yes  emulate:no  write:no
ISO14443-4B  read:yes  emulate:yes  write:no
FeliCa  read:yes  emulate:no  write:no
ISO15693-3  read:yes  emulate:no  write:no
SLIX  read:yes  emulate:no  write:no
```

## What is verified

<!-- support-matrix -->

| Protocol | nfc-st25r | nfc-ce | nfc-pn7160 |
|---|---|---|---|
| ISO14443-3A | - | - | - |
| NTAG/Ultralight | R E W | E | R W |
| ISO14443-4A | R E | E | R E |
| Type 4 Tag | R E W | E | R E W |
| Mifare DESFire | R E | E | R E |
| EMV | R E | E | R E |
| Aliro | R E | E | R E |
| Mifare Classic | R W | E | R W |
| ISO14443-3B | - | - | - |
| ISO14443-4B | R | - | E |
| FeliCa | E | - | R |
| ISO15693-3 | - | - | - |
| SLIX | - | - | - |

R = read, E = emulate, W = write. Only operations proved on silicon are listed; the full table with the evidence is in [docs/hardware/SUPPORT.md](docs/hardware/SUPPORT.md).
<!-- /support-matrix -->

## Documents

- [docs/BUILD_AND_TEST.md](docs/BUILD_AND_TEST.md): toolchain, drivers, suites, the CI set run locally.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): layers, threading, memory; public API in [mimc/include/mimc/API.md](mimc/include/mimc/API.md).
- [docs/hardware/HOWTO.md](docs/hardware/HOWTO.md): the hardware checklist on the DK.
- [docs/contracts/](docs/contracts): API, test and module-doc rules.
- [docs/NFC_STACK_MAPPING.md](docs/NFC_STACK_MAPPING.md): what mimc calls on zephyr-nfc-stack.
- [apps/nfc_shell/README.md](apps/nfc_shell/README.md): the shell and its output contract.

## Licence

GPL-3.0-or-later; files derived from GPL-3.0-only upstreams are GPL-3.0-only. The text is in
[LICENSE](LICENSE). Each file names its licence in an SPDX line, or in `.reuse/dep5` when it
cannot carry one; [docs/PROVENANCE.md](docs/PROVENANCE.md) says which files follow an upstream.

- Most files are GPL-3.0-or-later. Some are GPL-3.0-only: the credited port of the Crypto1
  cipher (`mimc/src/util/mimc_crypto1.c` and `.h`) and the files derived from Flipper Zero
  firmware. One file, `mimc/src/util/mimc_des.c`, follows Mbed TLS and is
  `Apache-2.0 AND GPL-3.0-or-later`.
- Because of the GPL-3.0-only files, the combined library and every firmware image built from it
  are GPL-3.0-only.
- A built DK image also links Nordic's `nrf_security` (with the CRACEN driver) and the NCS boot
  banners, which are under the Nordic 5-Clause licence. The source here is GPL and may be shared
  under the GPL; before you redistribute a built image, check that licence for your case.
  [docs/THIRD_PARTY_LICENCES.md](docs/THIRD_PARTY_LICENCES.md) lists everything an image links.

`scripts/check_licence.py` checks the headers and the provenance table.

## Responsible use

mimc can read, copy and emulate access cards, payment-card applications and other credentials.
Use it only on cards you own or have written permission to test. Copying or emulating someone
else's card, or using an emulated card to get access you are not allowed, may be illegal where
you live.

Payment cards: mimc reads only the data a card gives any reader (SELECT, GET PROCESSING OPTIONS,
READ RECORD). It does not generate cryptograms and does not know or send a PIN, so it cannot make
a payment, and it is not meant for one. A saved payment card holds the card number, expiry date
and cardholder name in clear: treat such a file like the card itself. `nfc cat` masks those
fields; `nfc cat -r` prints the file as stored.

Radio: emulating a card makes your board transmit at 13.56 MHz. Follow the radio rules where you
live, and use a development board as it is sold.

## Credits

MIMC builds on Flipper Zero firmware, Proxmark3, Chameleon Ultra and crapto1. What was used
from each, with its licence, is in [CREDITS.md](CREDITS.md); the origin of every file is in
[docs/PROVENANCE.md](docs/PROVENANCE.md).

## Trademarks

MIFARE, MIFARE Classic, MIFARE DESFire, MIFARE Plus and MIFARE Ultralight are registered
trademarks of NXP B.V. NTAG and ICODE are trademarks of NXP B.V. FeliCa is a registered trademark
or a trademark of Sony Group Corporation or its affiliates. EMV is a registered trademark of
EMVCo, LLC. Flipper Zero is a trademark of Flipper Devices Inc. Aliro is a trademark of the
Connectivity Standards Alliance. Zephyr is a trademark of The Linux Foundation. Other names are
the trademarks of their owners.

mimc is an independent project. It is not affiliated with, sponsored or endorsed by any of these
companies. Card and protocol names are used only to say which cards mimc works with. The names
mimc prints and stores (`Mifare Classic`, `Mifare DESFire` and so on) are the device-type tokens
of the Flipper Zero `.nfc` file format, kept as they are so that files stay compatible.
