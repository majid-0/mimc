# protocols

## Purpose
The card families: per protocol, a card model, the `.nfc` file text, the reader and writer that run on a
zephyr-nfc-stack target (`<p>_nfcs.c`) and a card-emulation listener. One directory per protocol; this
directory holds the layer's Kconfig and CMake and the protocol table (`mimc_protocols.c`, the protocol
registry), the stack target as the families reach it (`mimc_nfcs_io.h`) and the rows the session layer
calls (`mimc_protocol_nfcs.h`).

Public data models: `<mimc/protocols/<p>.h>` holds a protocol's structs, constants,
`reset`/`copy`/`is_equal` and accessors, and includes only `<mimc/...>`, Zephyr and libc (checker
R5). Its `.nfc` text I/O stays private in `protocols/<p>/<p>_file.h`, which includes the public
header.

| Protocol | Directory | Parent |
|---|---|---|
| ISO/IEC 14443-3 type A | `iso14443_3a/` | none |
| MIFARE Ultralight / NTAG | `mf_ultralight/` | `iso14443_3a` |
| ISO/IEC 14443-4 type A (ISO-DEP) | `iso14443_4a/` | `iso14443_3a` |
| NFC Forum Type 4 Tag | `type4/` | `iso14443_4a` |
| MIFARE DESFire (keyless) | `mf_desfire/` | `iso14443_4a` |
| EMV contactless (read and replay) | `emv/` | `iso14443_4a` |
| Aliro (read model and replay) | `aliro/` | `iso14443_4a` |
| MIFARE Plus SL3 (model, `.nfc`, reader; emulation opt-in: `CONFIG_MIMC_MF_PLUS_EMULATION`, default n) | `mf_plus/` | `iso14443_4a` |
| NTAG 424 DNA (model, `.nfc`, native read and write, listener) | `ntag424/` | `iso14443_4a` |
| MIFARE Classic | `mf_classic/` | `iso14443_3a` |
| ISO/IEC 14443-3 type B | `iso14443_3b/` | none |
| ISO/IEC 14443-4 type B (ISO-DEP) | `iso14443_4b/` | `iso14443_3b` |
| FeliCa | `felica/` | none |
| ISO/IEC 15693-3 | `iso15693_3/` | none |
| SLIX | `slix/` | `iso15693_3` |

## The protocol table
The protocols of a build are listed once, in the public `<mimc/mimc_protocol_list.h>`
(`MIMC_PROTOCOL_MEMBERS` and the other aggregates); the union `mimc_protocol_data`, the entry table and the size checks
are built from it. Each protocol defines one `struct mimc_protocol_entry` in its own directory
(`<p>_entry` in `<p>/<p>.c`): the UID, the equality and the reset of its model, behind small adapters from
the union to the protocol's own type. `mimc_protocol_entry` returns the entry of a built protocol,
`NULL` for any other id. The `.nfc` file hooks of a protocol (`<p>_file_ops` in `<p>/<p>_file.c`: load line, hex begin
and end, check, save, and the legacy-name, skip-line and own-Version-key options) are a table of their own,
`mimc_protocol_file_ops_of`, so an image that does not read or write `.nfc` files does not link the file code of the
protocols. The name, parent and radio levels stay in the info rows
(`mimc_protocol_row`), which exist for every id. Adding a protocol adds its directory and one block
to the list.

## Test support
`protocols/mimc_protocols_test_support.h` declares what only the tests call: the model copies of seven protocols,
the Ultralight ACCESS.PROT reader and the SLIX listener's random-number hook. They are compiled under
`MIMC_PROTOCOLS_TEST_SUPPORT` (depends on `ZTEST`), so a product image has none of them.

## Lookups
`mimc_protocol_name`, `mimc_protocol_info` and `mimc_protocol_row` are declared in the public header
`<mimc/mimc_protocol.h>` and the private `protocols/mimc_protocols.h` (L3 reads it); their contracts
are in those headers. Names are the Flipper Zero firmware's `protocol_name` strings (`"ISO14443-3A"`,
`"NTAG/Ultralight"`). A protocol whose Kconfig is off has no name and no `mimc_protocol_info` row
(`NULL`); `mimc_protocol_row` still returns its row, for tests and the integration code.

Protocol ids are typed defines (`MIMC_PROTOCOL_ISO14443_3A` = 0, `MIMC_PROTOCOL_MF_ULTRALIGHT` = 1,
`MIMC_PROTOCOL_ISO14443_4A` = 2, `MIMC_PROTOCOL_TYPE4` = 3, `MIMC_PROTOCOL_MF_DESFIRE` = 4,
`MIMC_PROTOCOL_EMV` = 5, `MIMC_PROTOCOL_ALIRO` = 6, `MIMC_PROTOCOL_MF_CLASSIC` = 7,
`MIMC_PROTOCOL_ISO14443_3B` = 8, `MIMC_PROTOCOL_ISO14443_4B` = 9, `MIMC_PROTOCOL_FELICA` = 10,
`MIMC_PROTOCOL_ISO15693_3` = 11, `MIMC_PROTOCOL_SLIX` = 12, `MIMC_PROTOCOL_MF_PLUS` = 13,
`MIMC_PROTOCOL_NTAG424` = 14, `MIMC_PROTOCOL_COUNT` = 15,
`MIMC_PROTOCOL_INVALID` = 0xFF), Flipper `NfcProtocol` order where they overlap; the Plus
and 424 slots are appended.

| Protocol | `parent` | `poll_levels[A]` | `listen_levels[A]` | `listen_features` |
|---|---|---|---|---|
| ISO14443-3A | `INVALID` (root) | RAW, FRAME, APDU | RAW, FRAME | `MIMC_RADIO_F_LISTEN_HW_ANTICOLL` |
| NTAG/Ultralight | ISO14443-3A | RAW, FRAME | RAW, FRAME | `MIMC_RADIO_F_LISTEN_HW_ANTICOLL` |
| ISO14443-4A | ISO14443-3A | RAW, FRAME, APDU | RAW, FRAME, APDU | `MIMC_RADIO_F_LISTEN_HW_ANTICOLL` |
| Type 4 Tag, MIFARE DESFire, EMV, Aliro, MIFARE Plus, NTAG 424 DNA | ISO14443-4A | RAW, FRAME, APDU | RAW, FRAME, APDU | `MIMC_RADIO_F_LISTEN_HW_ANTICOLL` |
| MIFARE Classic | ISO14443-3A | RAW, CLASSIC_CMD | RAW | `MIMC_RADIO_F_LISTEN_HW_ANTICOLL`, `MIMC_RADIO_F_LISTEN_SET_UID`, `MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY`; `poll_raw_features` = `MIMC_RADIO_F_RAW_CUSTOM_PARITY` |
| ISO14443-3B | `INVALID` (root) | B: RAW, FRAME, APDU (a chip radio activates B) | B: RAW | none |
| ISO14443-4B | ISO14443-3B | B: RAW, FRAME, APDU | B: RAW, APDU (a chip presents the ATQB and runs ISO-DEP) | none |
| FeliCa | `INVALID` (root) | F: RAW, FRAME | F: RAW | none (the listener answers SENSF itself without HW anticollision) |
| ISO15693-3 | `INVALID` (root) | V: RAW, FRAME | V: RAW | none |
| SLIX | ISO15693-3 | V: RAW, FRAME | V: RAW | none |

`struct mimc_protocol_info` has a `poll_raw_features` field: the
`MIMC_RADIO_F_*` bits a read needs when its session runs at RAW; L3 drops RAW from the
common poll levels without them (as it drops APDU without `SET_ATS`; `stack_caps_support()` in
`l3/mimc_radio.c`).
Only Classic sets it. The six rows of ids 7..12 are built when their Kconfig is on
(`built()`): `mimc_protocol_name` gives `"Mifare Classic"`, `"ISO14443-3B"`,
`"ISO14443-4B"`, `"FeliCa"`, `"ISO15693-3"`, `"SLIX"` and `mimc_protocol_info` the row, the same
as the ungated `mimc_protocol_row`, which stays as a test hook. The text bounds count their names
in the `# Device type can be` comment (`MIMC_PROTOCOL_TYPES_LEN`).

The seven ISO-DEP rows (ids 2..6 and the appended 13 and 14) are built when their Kconfig
is on (`built()`: `MIMC_ISO14443_4A`, `MIMC_TYPE4`, `MIMC_MF_DESFIRE`, `MIMC_EMV`,
`MIMC_ALIRO`, `MIMC_MF_PLUS`, `MIMC_NTAG424`); `mimc_protocol_name` gives
`"ISO14443-4A"`, `"Type 4 Tag"`, `"Mifare DESFire"`, `"EMV"`, `"Aliro"`, `"Mifare Plus"`,
`"NTAG 424 DNA"` (the `.nfc` `Device type` names). An APDU-level listener also needs
`MIMC_RADIO_F_LISTEN_SET_ATS`: without it L3 drops APDU from the common listen levels
(`l3/API.md` "Levels"), so such a radio emulates them at RAW or FRAME only. The Plus and
424 modules: the Plus listener is opt-in with `CONFIG_MIMC_MF_PLUS_EMULATION`
(default n; without it a listen profile is `-ENOTSUP`) and takes the key rows a caller lends
(below), the 424 listener is built with `MIMC_NTAG424`, and their `.nfc` hooks follow the
protocol's Kconfig.

On the stack the SENS_RES of every type A listen identity (`mimc_nfcs_emul.c`, the Classic and the NTAG 424 card) is
`mimc_nfcs_sens_res()` (`mimc_nfcs_io.h`): the UID-size bits follow the UID's length, every other bit is the stored
ATQA's, and the card model is not written.

On the stack the five hosted ISO-DEP type A families (4A, Type 4, DESFire, EMV, Aliro) are one
APDU card (`mimc_nfcs_emul.c`), given the TA(1) and the historical bytes of the ATS the listener
presents (`struct mimc_emul_params` `ats`, taken where the identity is, for the whole session; TA(1)
is `80`, or `00` for a card without one; more than 15 historical bytes: the stack's `-EINVAL` at the
start). T0 (its FSCI is the largest frame the stack's card receives, which `mimc_radio_caps()`
states as `max_frame`), TB(1) and TC(1) are the stack's; NTAG 424 has a profile of its own whose ATS
is still the stack's whole.

On the stack a 3B card is the frame kind of NFC-B on every radio, and a 4B card is the stack's
ISO-DEP card on NFC-B (`NFCS_CE_APDU_B_DEFINE`, its listener at the APDU level) on a radio that
serves it, an NCI controller (`struct mimc_nfcs_listen_opts` `iso_dep_b`, set by the listen session
from `mimc_radio_caps()`), and the frame kind with its own blocks on any other (`mimc_nfcs_emul.c`).
A 3B card has no profile a controller serves, so no radio of the board emulates it. The frame
kinds of NFC-B and NFC-V are built only with `CONFIG_MIMC_ISO14443_3B_EMULATION` and
`CONFIG_MIMC_ISO15693_3_EMULATION` (default n: no radio of the pinned stack takes them); without
the first a 4B card has a profile on a controller only. The identity
is the model's PUPI, application data and protocol info (`struct nfcs_listen_b`, three bytes,
`protocol_info_take()`, taken where the PUPI is, for the whole session). The protocol info is the
ATQB's three bytes but for what the stack's card cannot keep: byte 1 (bit rates) keeps only b8, so
106 kbit/s only; the FSCI of byte 2 is at most the frame the stack's frame kind takes
(`CONFIG_NFC_STACK_CE_FRAME_MAX` plus the CRC_B; a smaller stored FSCI is as stored); the NAD and CID
bits (b2, b1) of FO in byte 3 are clear; Protocol_Type (a 4B card says ISO-DEP, a 3B card as its model
says), FWI and ADC are as stored. See `iso14443_3b/API.md` and `iso14443_4b/API.md`.

MIFARE Plus SL3 is one more card of that APDU profile in a build with
`CONFIG_MIMC_MF_PLUS_EMULATION` (and `CONFIG_NFC_STACK_CE_APDU`): its listener is begun at the APDU
level with the key rows a caller lends, and the stack hands it each Plus command as it is. The
profile of a card that needs more than the model is `mimc_nfcs_listen_profile_opts(dev, opts,
out)` (`mimc_protocol_nfcs.h`), where `struct mimc_nfcs_listen_opts` holds what a session knows
and the card model does not; its members are `mfp_keys` and `mfp_key_count`, borrowed until
`mimc_nfcs_listen_stopped()`, and the protocol layer keeps no copy of a key byte outside the
listener's context, which is zero after the stop and after a refused begin.
`mimc_nfcs_listen_profile(dev, out)` is the same call with no options and answers what it
answered before for every card (a Plus card has no rows there: `-ENOTSUP`). A row is used when
its key block is `0x4000`..`0x404F` and its UID scope is empty or the model's own; of two usable
rows for one key block the first is used. No usable row, SL1, SL2 or a build without the symbol:
`-ENOTSUP`; `blocks_total` 0 or above 256, or a SAK without the ISO-DEP bit: `-EINVAL`.
`mimc_nfcs_listens(MIMC_PROTOCOL_MF_PLUS)` says "a row exists" and is true in such a build, so
`mimc_protocol_supported()` answers true for Plus in the listen role while `mimc_listener_start()`,
which has no keys, answers `-ENOTSUP`; `mimc_listener_start_auth()` takes them.

Ultralight polls at RAW or FRAME only, never APDU: its commands
are plain CRC_A frames (READ, WRITE, PWD_AUTH), and an APDU-level chip activation runs ISO-DEP
(RATS), which an Ultralight does not answer. `mimc/tests/device_model` `test_info_mf_ultralight`
checks the poll levels of its row.

Other techs are 0 (unsupported). Adding a protocol: one id, one info row, one entry in its directory and one block in the list.

See each protocol's `API.md` for its own functions.

Rules for every protocol:
- Reaches the radio only through `mimc_nfcs_io.h` (the stack's `<nfc_stack/...>` headers) and
  never sleeps outside it.
- Card models are caller-owned structs. No heap, no file statics holding card data.
- A protocol includes only its own headers and its parent's (`scripts/check_nfc_layers.py`
  R6, parents declared in its `PROTOCOL_PARENT` table).

## Does not do
- Radio access, sessions, threads: the stack and `l3/`.
- Device files and storage (`device/`, `storage/`).
- Pick a protocol for a card: the scan of `mimc_protocol_nfcs.c` lists the protocols a target speaks.

## MISRA deviations
None at the layer root.

## Design notes

- A protocol's card model is a caller-owned struct; no heap, no file statics holding card data.
- A protocol's data model is public in `<mimc/protocols/<p>.h>`; its `.nfc` text I/O stays private in `protocols/<p>/<p>_file.h`.
- An APDU-level listener needs `MIMC_RADIO_F_LISTEN_SET_ATS`; without it L3 drops APDU from the common listen levels.
- `struct mimc_protocol_info` has `poll_raw_features`, the `MIMC_RADIO_F_*` bits a read needs when its session runs at RAW; only Classic sets it.
- `mimc_protocol_write_supported()` (`mimc_protocol_write.c`) says which protocols have a write mode in a build (Ultralight, Type 4, Classic, DESFire); `mimc_protocol_writable()` of `l3/mimc_radio.c` answers from it.
- Ids 7..12 and their names: MIFARE Classic, ISO14443-3B, ISO14443-4B, FeliCa, ISO15693-3, SLIX.
- `mimc_protocol_info` is gated by `built()`; `mimc_protocol_row` reads the rows of ids 7..12 whether or not they are built.
- The text bounds count the six names of ids 7..12 apart from the ISO-DEP names (`MIMC_PROTOCOL_TYPES_LEN`).
- A chip radio activates B at FRAME or APDU and F at FRAME, and a chip can listen at B APDU, presenting the ATQB and running ISO-DEP.
