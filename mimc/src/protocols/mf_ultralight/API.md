# protocols/mf_ultralight

## Purpose
L2. MIFARE Ultralight / NTAG21x: the card model, the `.nfc` line loader, the reader (read and
page write) and card emulation. Child of `iso14443_3a`. Logic derived from Flipper
`lib/nfc/protocols/mf_ultralight/` (R2a §D.1–D.3); I/O through the stack's Type 2 target
(`mf_ultralight_nfcs.c`) and the 3A listener, no heap.

Headers: public `<mimc/protocols/mf_ultralight.h>` (model); private
`mf_ultralight_file.h` (`.nfc` loader), `mf_ultralight_aes.h` (UL AES
authentication codec), `mf_ultralight_nfcs_auth.h` (the key handshakes on the
stack), `mf_ultralight_listener.h`.

Ultralight AES: a 3-pass `1A`/`AF` AES-128 CBC handshake with IV 0, started
only from an explicit `struct mf_ultralight_auth.aes_key` (DataProtKey, key
number 0). One attempt; a wrong key or a bad `ek(RndA')` is `-EACCES` and no
retry (AUTH_LIM). After it, ordinary `READ` reaches the pages at and above
AUTH0; counter 2 follows `CNT_RD_EN` and counters 0/1 stay readable (the
`CNT_INC_EN` bit affects increment only, which this module does not do).
Writes are plain unprotected user pages only: there is no AUTH0-protected
write path and no CMAC secure messaging (`SEC_MSG_ACT` is not supported).
The pure codec is pinned by MF0AES(H)20 Rev. 3.3 §8.6.2/Table 17 in
`mimc/tests/nfcs_ultralight/src/test_aes.c`.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/mf_ultralight.h>` and the private `mf_ultralight_*.h`).

## Types
`mf_ultralight_pages_total` and `mf_ultralight_config_page` follow this table (the Flipper Zero firmware's); a type
without a config page answers `-ENOTSUP` there. `mf_ultralight_type_by_version` reads product type,
subtype, major, minor and storage code from GET_VERSION; the 2K pair is mapped only with
`CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K`, and a reply that matches nothing is `MF_UL_TYPE_ORIGIN`.

| Type | Pages | CFG0 page |
|---|---|---|
| Ultralight (Origin) | 16 | none |
| NTAG203 | 42 | none |
| Ultralight C | 48 | none |
| Ultralight 11 | 20 | 16 |
| Ultralight 21 | 41 | 37 |
| NTAG213 / 213F | 45 | 41 |
| NTAG215 / 215F | 135 | 131 |
| NTAG216 / 216F | 231 | 227 |
| Ultralight Nano | 14 | none |
| Ultralight AES | 60 | 41 |
| NTAG210 | 20 | 16 |
| NTAG212 | 41 | 37 |
| NTAG I2C 1K | 231 | none |
| NTAG I2C Plus 1K | 236 | 227 |
| NTAG I2C 2K (2K option) | 485 | none |
| NTAG I2C Plus 2K (2K option) | 492 | 227 |

### Model
- `page[CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES][4]`; a larger card is a partial model
  (`pages_read < pages_total`). Counters are plain 24-bit values; on air they are 3 bytes,
  little-endian, converted explicitly (no union, MISRA 19.2). With
  `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K` the option raises the array to 492 pages and
  `MF_UL_PAGES_LARGEST` to 492; a build assert refuses a smaller value.
- Config bytes are read by accessor (`MF_UL_CFG0_*`, `MF_UL_CFG1_ACCESS`, `MF_UL_ACCESS_*`), never
  through the Flipper Zero firmware's packed bitfield overlay (MISRA 11.3 / 6.1).

### `.nfc` keys (`mf_ultralight_load_line`)
3A keys first (`UID`, `ATQA` with the version byte order, `SAK`), then: `Device type` (legacy type
names such as `NTAG215`; the v4 value `NTAG/Ultralight` is accepted and leaves the type),
`NTAG/Ultralight type`, `Data format version` (checked, not kept), `Mifare version` (8 B),
`Signature` (32 B), `Counter 0..2` (decimal ≤ 0xFFFFFF), `Tearing 0..2` (1 B), `Pages total`
(≤ 510; also sets `pages_read`, as format version 1 has no `Pages read`), `Pages read` (≤ 510),
`Page 0..509` (4 B), `Failed authentication attempts`. Indexed keys are spelled as the Flipper Zero firmware's
`"%s %d"`: a leading zero (`Page 07`, `Counter 00`) is `-EBADMSG`. Unknown keys (`Filetype`, `Version`) give
`-ENOENT`: the caller skips them. All six `mimc/tests/fixtures/ultralight/*.nfc` load, ATQA `{44 00}`.

### `.nfc` save (`mf_ultralight_save`)
The 3A section (`iso14443_3a_save`), then `# NTAG/Ultralight specific data`, `Data format version: 2`,
`NTAG/Ultralight type: <Flipper device name>`, `Signature` (32 B), `Mifare version` (8 B),
`Counter i: <decimal>` / `Tearing i: XX` interleaved for i = 0..2, `Pages total`, `Pages read`,
`Page 0` .. `Page pages_total-1` (every page below `pages_total`, not only `pages_read`, as Flipper),
`Failed authentication attempts`. The protocol name in the comment, the Version 4 `Device type`
the loader accepts and the `NTAG/Ultralight type` key (Flipper `MF_ULTRALIGHT_PROTOCOL_NAME " type"`)
all come from `MIMC_PROTOCOL_NAME_MF_ULTRALIGHT` (`protocols/mimc_protocols.h`), which the protocol
table uses too: one string (`device_model` `test_names`). The type value is
`mf_ultralight_type_name()`.

Text size: `MF_UL_FILE_TEXT_MAX(p)` (`mf_ultralight_file.h`) is the exact size of the whole `.nfc`
file of the longest Ultralight card with `p` pages (659 B + 20 B + the digits of n per `Page n`,
plus `MIMC_PROTOCOL_TYPES_ISODEP_LEN`, the ISO-DEP names in the `# Device type can be` comment:
121 B with the default protocol set (53 B ISO-DEP names + 68 B for the other protocols)), 5862 B for Plus 1K's 236 pages (11494 B for Plus 2K's 492 with `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K`); `MF_UL_FILE_TEXT_PAGES` is `MIN(MAX_PAGES, MF_UL_PAGES_LARGEST)` (236, or 492 with the 2K option). device/ build-asserts
the RAM slot size against it.

### Reader and writer on zephyr-nfc-stack
`mf_ultralight_nfcs.c` runs the read and the write straight through on one Type 2 target, one call
per target. The stack does the activation and the framing, so this module keeps no step state and
does no field cycle, re-activation or retry count. An error that ends the session (the stack
stopped, failed or refuses calls) is returned as it is. `pages_read` is one past the last page read:
pages `first_page..pages_read-1` are valid (`0..pages_read-1` for a whole-card read). Reply rule: a
4-bit ACK is the only success for WRITE; any other short reply is a NAK (`-EACCES`); a byte reply of
the wrong size is `-EBADMSG`. The stack path's details are in the Design notes below.

**Read** (`mf_ultralight_nfcs_read()`), in this order:
1. GET_VERSION gives the type; a card that does not answer it is probed with `1A 00` (Ultralight C)
   and, failing that, sized by its capability container (below).
2. The credentials the caller supplied come **before** the pages: PWD_AUTH with the saved password,
   the Ultralight C 3DES handshake with the saved key, the Ultralight AES handshake with the saved
   DataProtKey. One attempt each; a refused one leaves the read at the first protected page.
3. The pages, four per READ (one per READ in its sector for the NTAG I2C types). A NAK ends the
   pages (Flipper `read_pages`): a protected page (AUTH0) or the UL-C key pages. A page READ that
   gets no answer (`-ETIMEDOUT`: an RF error such as a bad-CRC reply the chip dropped, or the card
   left) is a lost answer the first time and the session tries the card again at its next
   activation; silent again at the same page of the same card, that page is the end of the readable
   pages (a partial model).
4. READ_SIG for a type that has it, the counters (`39 n`; NTAG21x has only counter 2) and the
   tearing flags (`3E n`); a counter or tearing flag the card refuses stays 0.
5. For a whole card only: the default password `FFFFFFFF`, once, and the model's conventions
   (AUTH0 and PROT of a partial read, `pages_read` two less without PWD and PACK).

A read sends at most one PWD_AUTH with a password the card has not accepted yet. The default
password is tried only **after** the page reads, the counters and the tearing flags, because AUTHLIM
is known only once the config pages have been read, and only when no password was supplied, the
config pages were read (`pages_read > cfg + 1`; an unread AUTHLIM reads as 0) and AUTHLIM is 0. A
supplied password that fails, or a read that stopped before the config pages, gets no guess (Flipper
guesses in both cases, which spends a real AUTHLIM attempt).

**Sizing a card with no GET_VERSION and no 3DES (departs from Flipper on purpose).**
Flipper calls every such card that answers READ 41 an NTAG203 with a fixed 42 pages, so a larger
NFC Forum Type 2 tag (ST25TN01K: CC `E1 10 14 00`, 160-byte data area, 44 pages) loses its last
pages. The reader reads the capability container (page 3) and takes `4 + 2 * CC[2]` pages as the
expected end, then READs from the expected last page on until the card ends: a NAK, silence
or a reply equal to pages 0..3 (a chip whose READ past the end rolls
over to page 0). The end is bounded by `CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES` and 256 (one-byte
page address): at the bound `pages_total` is the bound. Only READ is sent; nothing is written. A
card of exactly 42 pages is `NTAG203`; any other size is `MF_UL_TYPE_ORIGIN` (the Flipper Zero firmware's generic
`Mifare Ultralight` name, so the `.nfc` file stays loadable by Flipper and by us) with its real
`pages_total`, which the file saves and the listener serves (it answers pages
`0..pages_total-1`, NAKs past them). `mf_ultralight_pages_total(type)` stays the table value
(Origin 16): the card's size is `data->pages_total`. A WRITE to such a card is still limited to
the type's table (Origin: pages 4..15). A missing or invalid CC, or a CC whose expected last page
does not answer, falls back to the Flipper Zero firmware's READ 41 probe (NTAG203 / Origin).

**Write** (`mf_ultralight_nfcs_write()` for the whole range, `mf_ultralight_nfcs_write_range()` for a
page range) puts the model `src` (borrowed `const`) onto the card. Neither writes pages 0-3, a lock
page, CFG0, CFG1, PWD or PACK. `src->type` is the type being written. A page range is refused with
`-EINVAL` and **no exchange**:

| Refusal | Result |
|---|---|
| type not writable (UL-C, NTAG203, the types newer than NTAG21x) | `-EINVAL` |
| `first_page < 4` (pages 0-3: serial number, static lock, OTP) | `-EINVAL` |
| `first_page > last_page`, `last_page` >= `MAX_PAGES` | `-EINVAL` |
| `last_page` past the last user page: UL11 15 (up to the config page), UL21 35, NTAG213 39, NTAG215 129, NTAG216 225 (up to the dynamic lock page, never the page itself: its lock bits are OR-only; the Flipper Zero firmware's UL21 end page includes it), UL AES 39, Origin 15 | `-EINVAL` |

A PWD_AUTH type needs the password only when the card is protected over the range (a card that is
not protected is written without one). UL AES with a `DataProtKey` uses the AES handshake; a saved UL
password is not its key and is never sent.

The whole-file write is the range 4..the last user page of the type (UL11 15, UL21 35, NTAG213 39,
NTAG215 129, NTAG216 225, UL AES 39, Origin 15) onto a card with the file's UID or a blank card. It
refuses, no exchange, with `reason` set in the write report:

| Refusal | Result, reason |
|---|---|
| type without a range (UL-C, NTAG203, Nano, NTAG210/212, the F variants, NTAG I2C) | `-ENOTSUP`, `UNSUPPORTED` |
| `src->pages_read` at or below the last page of the range | `-ENODATA`, `PARTIAL_FILE` (`detail` = `pages_read`) |

Then, in this order:
```
TYPE    60 -> 8 B: type_by_version must equal src->type (Origin: must NAK)  | TYPE_MISMATCH -ENODEV,
        (the UID decision follows, no exchange: card UID == src UID?)         card_type = the type found
PROT    PWD_AUTH types and UL AES: 30 cfg -> AUTH0 = byte 3;               | protected
        AUTH0 <= last page, or a NAK, is protected
AUTH    protected: PWD type with auth.pwd: 1B pwd -> PACK; UL AES with    | PASSWORD_NEEDED: detail =
        auth.aes_key: one 1A/AF handshake; else PASSWORD_NEEDED -EACCES     AUTH0 (0: CFG0 NAKed), no frame
        NAK / bad handshake -> PASSWORD_REJECTED -EACCES (never resent)     | PASSWORD_REJECTED
        not protected: no auth frame, even with a key or password
BLANK   other UID only: 30 p, p = 4, 8, ..: each page of the range is       | UID_MISMATCH -EPERM,
        00000000, or (page 4) 03 00 FE 00, or equals src's page              detail = the page; a NAK
        (stops at the first page with data)                                   counts as data
HDR     src page 4 byte 0 == 03: A2 04 03 00 FE 00 (empty NDEF);           | header_cleared = true
        else no HDR (pages 4..end in PAGES)
PAGES   A2 p src[p] for p = (HDR ? 5 : 4) .. end; 4-bit ACK                 | done++; NAK: LOCKED -EACCES,
                                                                              at = p
HDR     A2 04 src[4]                                                         | header_cleared = false
(last)
VERIFY  30 p for p = 4, 8, .. end (the last group from end-3: never past    | VERIFY -EIO, at = the page
        the range): pages equal src
-> result 0, verified = true
```
**Order (tearing).** The NDEF TLV header (tag 03 and its length) lives in page 4. A write torn
after that page was written would leave a header that claims a long message over half-old data.
With the header cleared first, a torn card reads as an empty NDEF until the very last WRITE (the
NFC Forum Type 2 write procedure). A file whose page 4 does not start with 03 is written in
order, 4..end.

**Report (`struct mimc_protocol_write_view`).** `reason`, `detail`, `card_type` as above; `done` counts the ACKed pages of the
PAGES state (with a cleared header the pages are 5..5+`done`-1, page 4 not counted); `at` is the
page whose WRITE was sent and not answered (-1 when every sent WRITE was ACKed); `header_cleared`
is true from the send of the clearing WRITE (it may be torn) until the ACK of the final page 4;
`verified` is true only after the whole range was read back equal.

**Errors in flight.** A transport error ends the call with that error and `at` set; WRITE is
idempotent, so the session may write the file again at the next activation. A WRITE the card NAKs is
`LOCKED` (`-EACCES`, `at` that page); a NAK on the clearing WRITE leaves `header_cleared` false
(nothing was written). A refused page or read-back is tried again once after a new authentication
(see the Design notes). The password and blank steps come before the pages: a protected card answers
`30` of its dynamic lock page (and any page from AUTH0 up) only to an authenticated reader.

### Listener
Caller-owned context; `mf_ultralight_listener_step(&l, ev)` is the whole LISTEN session
callback: it runs the event through `iso14443_3a_listener_rx`, answers from `l.card`, sends with
`iso14443_3a_listener_send` (replies are built in `l.iso.tx`, no other buffer) and returns the
session command. The card must be listening with `MIMC_RADIO_F_LISTEN_HW_ANTICOLL` (the chip answers
REQA/WUPA/anticollision/SELECT).

Fail closed: `begin` returns `-ENOTSUP` and sets `MF_UL_LISTENER_OFF` (and `pages` 0) when a page that decides access
lies outside the answered pages (`min(pages_total, CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)`): CFG0..PACK
(`cfg..cfg+3`) for the PWD types, pages 42..47 for UL-C. An OFF card answers no frame and
`ACTIVATED` does not wake it (the chip may still answer anticollision). This is stricter than
the model accessors' `cfg + 1 < MAX_PAGES` rule, so every card served has AUTH0, ACCESS, PWD and
PACK in the model and both rules agree. Builds with `MAX_PAGES` < 48 compile the UL-C page
accesses out (and never serve UL-C).

State: `IDLE` until `ACTIVATED`; `ACTIVE` answers frames. A NAK, AUTH_NAK or an unanswered
command (Flipper post-processing), HLTA, field off and a bad frame (bad CRC_A at RAW, oversize)
forget the authentication and a half-done two-part command and go `IDLE`; the card ignores
frames until the reader selects it again. Going `IDLE`, the end of the session (`ABORTED`) and
the end of a UL-C step 2 (passed or not) also wipe RndB and ek(RndB). The listen command follows ISO 14443-3 / NTAG:
- NAK, AUTH_NAK, an unanswered command, a bad frame → `RESET`: a real tag is back in IDLE, so
  listening restarts and the card answers REQA (and WUPA).
- HLTA, field off → `SLEEP`: the card is halted; the session keeps waiting and only WUPA (or a
  field cycle) wakes it.

Flipper returns `Sleep` in all of these cases; the Flipper Zero firmware's `Sleep` is ST25R `GOTO_SENSE`, i.e. IDLE,
which is our `RESET`.

Commands (exact frame length, as Flipper; any other frame: silent, `RESET`):

| Command | Frame | Answer |
|---|---|---|
| READ `30 p` | 2 B | 16 B: pages p..p+3; past the last page rolls over to 0; PWD/PACK read as zeros; a protected page after an accessible `p` reads pages 0, 1, ... instead. `p` ≥ pages, or `p` protected: NAK |
| FAST_READ `3A s e` | 3 B | (e−s+1) × 4 B, as READ. NAK if `e` ≥ pages, `e < s`, `s` or `e` protected, or more than `MF_UL_FAST_READ_MAX_PAGES` = (`CONFIG_MIMC_ISO14443_3A_BUF_SIZE` − 2) / 4 pages (15 at 64, 63 at 256: the reply and its CRC_A fit the 3A tx buffer; the Flipper Zero firmware's 64-page limit overflows a 256 B buffer, Review Focus 1). Silent without FAST_READ |
| WRITE `A2 p d0..d3` | 6 B | ACK. NAK: `p` < 2, `p` ≥ pages, write-protected (AUTH0, CFGLCK), static lock bit (pages 3..15) or dynamic lock bit (pages 16..lock page − 1) set. Page 2 ORs the lock bytes (block-lock bits respected), page 3 (CC/OTP) ORs, the dynamic lock page ORs bytes 0..2 |
| COMP_WRITE `A0 p`, then 16 B | 2 B, then 16 B | ACK, then ACK; the first 4 bytes go to page `p` as WRITE. The next frame is always part 2 (wrong size: NAK); HLTA/field off cancel it. Silent without COMPAT_WRITE |
| GET_VERSION `60` | 1 B | 8 B; silent without READ_VERSION (UL-C, NTAG203, Origin) |
| READ_SIG `3C 00` | 2 B | 32 B; silent without READ_SIGNATURE |
| READ_CNT `39 n` | 2 B | 3 B, little-endian. NTAG21x: only `n` = 2, only with NFC_CNT_EN, and authenticated if NFC_CNT_PWD_PROT; else NAK |
| INCR_CNT `A5 n v0 v1 v2 x` | 6 B | ACK, counter `n` += v (24-bit LE); v = 0 is ACKed without a change (not dirty). Overflow past `FFFFFF` or `n` > 2: NAK. Silent without INC_COUNTER |
| CHECK_TEARING `3E n` | 2 B | 1 B. NTAG21x: only `n` = 2. Else NAK |
| PWD_AUTH `1B pwd` | 5 B | PACK (2 B), authenticated. Wrong: NAK. AUTHLIM ≠ 0: a wrong password counts an attempt, a right one clears the count; at AUTHLIM attempts the card answers AUTH_NAK (4-bit `0x4`) to every PWD_AUTH, right or wrong. Password unknown (the model's `pages_read` does not cover PWD and PACK, as `nfc read` saves a card read without its password): every PWD_AUTH is NAKed, AUTHLIM untouched, never authenticated (fail closed, audit M1). This includes the correct password: a copy whose read stopped early (`pages_read` short of PACK) never authenticates, because `pwd_known` needs PWD and PACK read |
| AUTH `1A 00`, then `AF` + 16 B (UL-C) | 2 B, then 17 B | `AF` + ek(RndB) (RndB from `sys_csrand_get`; a CSPRNG error is a NAK), then `00` + ek(RndA') with IV = the last block received; authenticated. RndB' wrong (wrong key): NAK. NAK without AUTHENTICATE, with an argument ≠ 0, or when the key pages are not in the model (`pages_read` = `pages_total` − 4) |

Access (Flipper `check_access`): PWD types: pages from AUTH0 are write-protected, and
read-protected if PROT, until PWD_AUTH; CFGLCK write-protects the two config pages. UL-C: pages
44..47 (the key) never; AUTH0 in `03h..2Fh` protects pages from AUTH0 for writes, and for reads
unless AUTH1 bit 0 is set (MF0ICU2; Flipper protects reads either way), until 3DES auth.
Ultralight AES: the PWD types' check on its own CFG0/CFG1 (AUTH0 in page 29h byte 3, PROT and
CFGLCK in page 2Ah byte 0, MF0AES(H)20), never authenticated: the emulated card has no AES
handshake (the AES `1A` is NAKed), so pages from AUTH0 are refused for writes, and for reads too
when PROT is set, as a real card that is not authenticated refuses them.

NTAG21x NFC counter: with NFC_CNT_EN, the first READ or FAST_READ of each field adds 1 to
counter 2 (up to `FFFFFF`); field off re-arms it.

`l->dirty` is set when the model changes: WRITE, COMP_WRITE, INCR_CNT with v ≠ 0, the AUTHLIM
attempt count, the NFC counter. The caller saves the model when it is set.

`l->no_ack`: the host sets it after begin on a radio that sends no 4-bit frame as a card (none
of the pinned stack; the ST25R3916 family sends them since stack 4cd7e91). WRITE, COMP_WRITE, INCR_CNT and SECTOR_SELECT, whose answer to an accepted
command is an ACK, are then refused (NAK, which that radio does not send either) before they
change anything: the card keeps nothing a reader was never told of. The AUTHLIM attempt count and
the NFC counter, which no ACK reports, are counted as on any radio.

Changes from Flipper: no heap, no FuriString, no mbedtls, no stack `pages[64]` (replies built in
the 3A tx buffer); FAST_READ cap; READ/WRITE of page `pages_total` NAKed (the Flipper Zero firmware's off-by-one
accepts it); UL-C AUTH1 and wrong-RndB' NAK (above); INCR_CNT at `FFFFFF` with a zero increment
ACKed (Flipper stays silent); the IDLE gate after NAK; `RESET` (IDLE) after NAK/silence and `SLEEP`
(halted) after HLTA/field off, where Flipper sleeps in both cases. Pages answered: `min(pages_total,
CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)`.

## Does not do
- Listener: FAST_WRITE, VCSL, the ASCII mirror (no fixtures; deferred).
  These frames get no answer (`RESET`: the card goes back to IDLE). NTAG I2C SECTOR_SELECT is
  answered (C2 FF -> ACK, the 4-byte sector frame -> silence, card stays ACTIVE; sectors 0 and 3,
  plus sector 1 on the 2K pair). A sector is 256 tags (NT3H1101/NT3H2111/NT3H2211): sector 0 holds
  the memory and configuration pages at their own tag, the 1K configuration registers at E8/E9
  (pages 227/228), the Plus 1K session registers at EC/ED (234/235); sector 3 F8/F9 are the session
  registers (pages 229/230 on a 1K, where Flipper answers the configuration registers). With
  `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K`: 2K sector 0 holds pages 0..255, sector 1 pages 256..480 at
  tags 00..E0 and the configuration registers at E8/E9 (481/482), session F8/F9 in sector 3
  (483/484); Plus 2K sector 0 holds pages 0..233 and EC/ED (234/235), sector 1 pages 236..491.
  A tag that is no page reads zeros.
  Writes reach sector 0 memory only, never the registers or sector 1.
- Listener: writing the UL-C key pages 44–47. They are write-refused (NAK) as in Flipper; a real
  MF0ICU2 accepts key writes (only reads are always refused).
- Reader: FAST_READ, COMP_WRITE, INCR_CNT, VCSL, dictionary attacks.
- Reader: NTAG I2C 1K/Plus 1K are read in the Flipper Zero firmware's page order (sector 0 tags, then C2 FF and
  sector 3 for the 1K session registers). With `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K`, 2K (485
  pages) and Plus 2K (492) are read whole through sectors 0/1 (plus the 2K configuration registers
  at E8/E9 of sector 1 and the session registers in sector 3). Without it both map to
  `MF_UL_TYPE_ORIGIN` (generic, first 16 pages), as before the option existed. Plus 512 has no
  page map and stays `ORIGIN` in every build.
- Reader: writing pages 0–3, lock or config pages, UL-C or NTAG203 (refused, see WRITE).
- The `.nfc` header and file I/O: `device/` (`mimc_card_serialize`, the push parser) and `storage/`.

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `mf_ultralight_file.c` (`key_indexed`, `load_line`) | Early return on state/argument checks keeps each handler flat. | pending project-level approval |
| 19.10 / 2.7 | `mf_ultralight_listener.c` (`h_get_version`, `h_read_sig`: `ARG_UNUSED(f)`; the handler table fixes the signature) | Covered by DEV-ZEP-016. | pending project-level approval |
| 19.10 / 19.3 | `mf_ultralight_listener.c` (`BUILD_ASSERT` on the 3A buffer size) | Covered by DEV-ZEP-015. | pending project-level approval |

## Design notes

- The Ultralight model is public in `<mimc/protocols/mf_ultralight.h>`; file parsing stays private.
- A model with `pages_total > CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES` is not saved (`-EFBIG`), because a Flipper file needs every page.
- A transport error that ends the session is returned as it is; any other failed exchange is the card's verdict (a NAK, a short reply) and the read goes on or ends partial.
- A page READ that gets no answer (`-ETIMEDOUT`) is a lost answer the first time; silent again at the same page of the same card on the next activation, that page is the end of the readable pages.
- A refused page or read-back of a write is tried again after one new authentication, because the stack's own repeat of a lost command runs without it.
- Ultralight has no long key, so the long-line hook answers `-EMSGSIZE` for an Ultralight or 3A key.
- A long `.nfc` line is delivered to the long-line hooks in parts.
- The Zephyr-macro MISRA deviation records this module relies on are signed (DEV-ZEP-013, extended to Rule 10.4).
- A Type 2 tag with no GET_VERSION and no 3DES is sized from its capability container instead of being given NTAG203's 42 pages (departs from Flipper on purpose).
- The writable Ultralight types are Origin, UL11, UL21 and NTAG213/215/216 (the ranges of `write_last_page`); UL-C, NTAG203 and the types without a range stay unwritable (`UNSUPPORTED`).
- The card's UID equals the file's, or the card is blank: every page of the write range (4 to the last user page) is `00 00 00 00`, or page 4 is the empty NDEF TLV `03 00 FE 00`, or the page already equals the file's (a rerun after a torn write).
- Pages 0-3, the dynamic lock page, CFG0, CFG1, PWD and PACK are never written by default; lock bits and OTP have no option.
- A PWD_AUTH type is checked through CFG0 (`30 cfg`): a NAK or AUTH0 at or below the last page to write means protected (PWD_AUTH with the saved password, else `PASSWORD_NEEDED` with AUTH0); AUTH0 past the range sends no PWD_AUTH even with a key.
- When the file's page 4 starts with `03`, page 4 is written first as `03 00 FE 00`, then pages 5 to the end, then the file's page 4 last; otherwise 4 to the end in order.
- The range is read back with READ (`30 p`, 4 pages each, no FAST_READ) and compared; a mismatch is `-EIO`, `VERIFY`, the first mismatching page.
- A WRITE NAK is `-EACCES` (`LOCKED`, `at` that page); a type that is not the file's is `-ENODEV`.
- A file with `pages_read` at or below the last page of the range is refused with `-ENODATA` before any scan.
- On a zephyr-nfc-stack target the read is `mf_ultralight_nfcs.c`, the two key handshakes `mf_ultralight_nfcs_auth.c`, both on `struct mimc_nfcs_io` and the public stack headers only. Before the pages: PWD_AUTH with the saved password, the Ultralight C 3DES handshake with the saved key, or the Ultralight AES handshake with the saved DataProtKey; a refused one leaves the read at the first protected page.
- A card that does not answer GET_VERSION is probed with `1A 00` after a READ of page 0 has answered (the stack activates a card again for a READ only): an answer of `AF` and a block is an Ultralight C, which is then 48 pages (`MF_UL_TYPE_ULC`), and the handshake is finished with the saved key. Without a key, or when the nonce fails, the open handshake is closed with one READ of page 0, whose NAK the card ends it with; its answer is not used.
- A proven Ultralight C key is kept in the model (pages 44..47, `pages_read` = 48), as the model's convention; an unproven read stops before the key pages.
- One attempt per authentication. A refused Ultralight AES key is dropped from the session's credentials copy (the card counts failed attempts, AUTH_LIM); a refused Ultralight C key stays (the card has no counter). A nonce failure is `-ENODATA` inside the handshake, never `-EIO`, which would end the session: the read goes on unauthenticated.
- On the stack path the default password `FFFFFFFF` is tried once, after the counters, when the caller supplied no password (a refused saved password is never followed by a guess), the type has PWD_AUTH, the config pages were read and AUTHLIM is 0; the card is first woken with a READ of page 0, as a refused page or counter left it idle and the stack activates a card again for a READ only. The accepted password and PACK are kept in the model. The two conventions of the read model are kept (`ul_conventions()`), for a card whose configuration pages fit the model: a read that stopped short is partial and the model records AUTH0 as the page it stopped at and PROT as set, unless an authentication was accepted (a READ the stack repeated after a new activation runs without it, so that end is not the card's AUTH0); a read of every page of a PWD_AUTH type whose password is not known (none accepted, the default one refused or not tried) has `pages_read` two less, because PWD and PACK read as zeros.
- On the stack path the NTAG I2C types are read one page per READ in the sector the page is in (`ul_i2c_tag`): `C2 FF` (4-bit ACK), then the sector frame, whose silence the stack reports as `-ETIMEDOUT` (`rw.h`), which is the card's acknowledgement. Sector 0 is selected again at the end. A refused selection or a NAKed page after the first is a partial model with `0`; the pages past 255 exist only with `CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K`.
- On the stack path a write reads CFG0 of the PWD_AUTH types and of Ultralight AES: a NAK or AUTH0 at or below the last page to write is protected, and then the saved password (PWD_AUTH) or DataProtKey (AES handshake) is sent once before the first WRITE; none saved is `PASSWORD_NEEDED` (`detail` = AUTH0, 0 after a NAK), a refusal `PASSWORD_REJECTED`, both `-EACCES` with no page written. A card that is not protected is sent nothing. Ultralight AES is writable up to page 39. After a refused page or read-back the write authenticates once more and tries again, because the stack's own repeat of a lost command runs without the authentication. Lock and configuration page writes are not provided: `MIMC_WRITE_F_CONFIG` is refused with `-ENOTSUP`.
- The Ultralight AES key schedule (176 B) is one function-local `static` of `mf_ultralight_nfcs_auth.c`, wiped after each handshake: a frame of this module may not hold it (`-Wframe-larger-than=192`), and the session runner calls one family at a time.
- On the stack path a card that answers neither GET_VERSION nor `1A 00` is sized by `ul_size_probe()` (bench finding F-T2-1): READ 0 gives the capability container (page 3); a valid one (`E1`, major version 1, a size) puts the expected end at `4 + 2n` pages, READs from the page before it find the real end (the first page that is NAKed, silent, or that rolls over to pages 0..3, bounded by the model and the one-byte page address), 42 pages is `NTAG203` and any other size is `ORIGIN` with that many pages; no container, an invalid one or one that claims more than answers takes the READ 41 probe (`NTAG203`, else `ORIGIN` with 16 pages). Nothing is written. A write does not probe: its type check is GET_VERSION only.
- A reply of the wrong size to READ or READ_SIG is `-EBADMSG` (`mf_ul_nfcs_xchg_data()`): the read ends, and a short READ stores nothing; after the first page it is a partial card, like a NAK. A NAK is `-EPROTO`, a short GET_VERSION a failed probe.
- A page range is private to `mimc/src`: `mf_ultralight_nfcs_read_range(first, last)` and `mf_ultralight_nfcs_write_range(first, last)`, declared in `mimc_protocol_nfcs.h`; `mf_ultralight_nfcs_read()` and `mf_ultralight_nfcs_write()` are the whole card and the whole file, and no public function or session has a range. A range read stores the pages at their own index (the pages below `first` stay zero), sets `pages_read` to the page after the last one read, tries no default password and keeps no key or model convention (those are for the whole card), and is `-EINVAL` when `first` is past the card. A range write is `-EINVAL`, with no frame sent, for the refusals of the table above (`first < 4`, `first > last`, `last` past the last user page of the type or the model, a type without a range); inside it the rules of the whole-file write hold over the range (type, protection, UID, header order when page 4 is in it, read-back).
- The card of another UID is written when it is blank: after the type check and the authentication, every page of the range is read (`ul_blank_scan()`), and each must be zero, the empty NDEF TLV `03 00 FE 00` (page 4), or already the file's page (a rerun after a torn write); the first that is not, or a READ the card NAKs, is `UID_MISMATCH` with `-EPERM` and `detail` the page. No WRITE is sent before the scan is through.
- The read-back reads the last group from the last page minus 3, never past the range, and names the first page that differs in `at`.
