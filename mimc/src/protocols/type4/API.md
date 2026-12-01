# protocols/type4

## Purpose
L2. NFC Forum Type 4 Tag (T4T): the card model (the 4A identity, the Capability Container values
and the NDEF message), its `.nfc` keys, the reader (NDEF detect and read) and card emulation
(NDEF Tag Application, CC and NDEF file, READ and UPDATE BINARY). Child of `iso14443_4a`; it sees
only whole APDUs, through `mimc_nfcs_apdu()` on the stack's ISO-DEP target and through the 4A listener,
never a block. No heap, no
globals: contexts and models are caller-owned.

Written from the NFC Forum Type 4 Tag Technical Specification v2.0 (v3.0 keeps the same NDEF
detection procedure; its extended file control TLV is not supported, see below) and ISO/IEC 7816-4
(SELECT, READ BINARY, UPDATE BINARY and their status words): the CC file layout (CCLEN, mapping
version, MLe, MLc, NDEF File Control TLV T 04 / L 06), NDEF Tag Application Select (AID
`D2760000850101` mapping v2 with Le 00, `D2760000850100` v1), CC Select (file id E103h), NDEF
Select (the id of the NDEF File Control TLV), ReadBinary, UpdateBinary. Clause numbers are not
quoted: the chapter names above are from memory of the specification, not from a copy of it.
Behavioural reference only (cited, not copied): Flipper
`lib/nfc/protocols/type_4_tag/type_4_tag_i.c:7-8,23-110,121-160` (keys, CC, file layout),
the Flipper Zero firmware's Type 4 poller internals, lines 121-169 (chunk loop), `type_4_tag_listener_i.c:28-120`
(SELECT); written on the 4A APIs with no statics, vtable or `k_work`.

Headers: public `<mimc/protocols/type4.h>` (model, CC functions); private
`type4_file.h`, `type4_listener.h`, `type4_priv.h`; the reader and writer on zephyr-nfc-stack are
`type4_nfcs.c` (declared in `protocols/mimc_protocol_nfcs.h`). Includes only its own directory, its parent
`iso14443_4a` (and through it nothing else) and `util/` and the public `<mimc/...>` headers for types.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/type4.h>` and the private `type4_*.h`).

## Constants
`type4.h` also defines `TYPE4_MLE_DEFAULT` (`APDU_MAX - 2`) and `TYPE4_MLC_DEFAULT`
(`min(255, APDU_MAX - 5)`), and `type4_file.h` `TYPE4_FILE_TEXT_MAX(n)`: the bytes of the whole
`.nfc` file for an `n`-byte message at its longest (10-byte UID, full ATS, 5-digit sizes, a
partial card's `NDEF Length`; exact for that case, `test_file_text_max_is_exact`), for the RAM
storage slot check.

## `.nfc` keys
After the 3A and 4A sections (`# Type 4 Tag specific data`):
```
NDEF Data Size: 16
NDEF Data: D1 01 0C 55 04 65 78 61 6D 70 6C 65 2E 63 6F 6D
NDEF Data: ...            <- 16 bytes a line, the key repeated, in order (the last line shorter)
NDEF Length: 2000         <- only a partial card (ours; Flipper never reaches it)
```
`NDEF Data Size` is the bytes that follow (`ndef_read`), `NDEF Length` the card's NLEN. Load
fills the emulation defaults at `NDEF Data Size`: version 2.0, `mle` `TYPE4_MLE_DEFAULT`, `mlc`
`TYPE4_MLC_DEFAULT`, file id E104h, maximum size `NDEF_MAX + 2` (`TYPE4_NDEF_FILE_MAX`: NLEN and a full message), open access; the listener's
`begin` clamps them to its level (below). A message over `NDEF_MAX` is `-ENOTSUP` at the size
line, as an MIFARE Ultralight with too many pages (a card read from a real tag is a partial model
instead, below). Fixtures: `mimc/tests/fixtures/type4/{Type4_uri,Type4_empty,Type4_1200}.nfc`.

## Read
`type4_nfcs_read()` runs on an activated ISO-DEP target, one APDU at a time:
```
SELECT_APP: v2 (00 A4 04 00 07 D2760000850101 00), on any other
  status word v1 (00 A4 04 00 07 D2760000850100) -> SELECT_CC (00 A4 00 0C 02 E1 03)
  -> READ_CC_LEN (00 B0 00 00 02, CCLEN >= 15) -> READ_CC (READ 15, then while no NDEF File Control
     TLV is inside what was read the next min(CCLEN - got, MLe) bytes; at most 64 bytes of CC in all,
     `CC_MAX`; a file that ends early or no TLV within the cap is -EBADMSG;
     read access byte != 00 is -EACCES)
  -> SELECT_NDEF (the CC's file id)
  -> READ_NLEN (NLEN > maximum size - 2 is -EBADMSG, before NDEF_MAX caps the read)
  -> READ_CHUNK* (Le = min(card MLe, the target's room - 2, remaining,
                          32767 - file offset); no FSD term: ISO-DEP chains the reply;
                          short Le up to 256, extended (00 hi lo) above, which needs MLe > 256;
                          each reply copied into ndef[offset])
```
- A status word other than 9000 is `-EPROTO`; a reply of another size than the Le asked within the
  file is `-EPROTO`; a CC with no usable NDEF File Control TLV, or CCLEN < 15, is `-EBADMSG`.
- **Partial cards.** `ndef_len` is NLEN; the read stops at `min(ndef_len, NDEF_MAX)`
  (`ndef_read` set, result 0, `READ_SUCCESS` for the caller). `file offset` counts the 2 NLEN
  bytes: P1 P2 hold 15 bits, so a message is read up to file offset 32767 and a longer one is
  partial there too (ODO, INS B1, is not used).
- **Errors.** There is no field cycle and no resume: a stack session ends when the card leaves, so
  a silent card is `-ETIMEDOUT`. On this path `-EIO` is the chip in FAULT and ends the session
  (`mimc_nfcs_ends()`).
- The stack does the ISO-DEP chaining, S(WTX) and R(NAK) recovery; the APDU-level exchange timeout
  is the stack's.

## Listener
Decision table (CLA 00 only; `selected` is NONE, CC or NDEF; a model `write_lock` / `read_lock`
other than 00 locks the NDEF file):

| C-APDU | Answer |
|---|---|
| bytes that are no C-APDU (`mimc_apdu_parse` fails) | `67 00` |
| CLA other than 00 | `6E 00` |
| INS other than A4, B0, D6, B1, D7 | `6D 00` |
| SELECT P1 04 (name), P2 00 or 0C, name = either AID | `90 00`, nothing selected |
| SELECT P1 04, another name or length | `6A 82`; P2 other than 00/0C: `6A 86` |
| SELECT P1 00 or 02 (file id), P2 00 or 0C, Lc 2, id E103 / the model's file id | `90 00`, CC / NDEF selected; another id `6A 82`; Lc other than 2 `67 00` |
| SELECT other P1, or P2 other than 00/0C | `6A 86` (a failed SELECT keeps the current file) |
| READ BINARY (B0), nothing selected | `69 86` |
| READ BINARY, P1 bit 8 (short EF id) or INS B1 (ODO) | `6A 81` (no ODO) |
| READ BINARY without Le | `67 00` |
| READ BINARY of NDEF with `read_lock` != 00 | `69 82` |
| READ BINARY, offset >= file length (15 for the CC, `ndef_max_len` for NDEF) | `6B 00` |
| READ BINARY | data `min(Le, file length - offset, MLe, apdu_max - 2)` + `90 00`; Le 00 short is 256, extended 0000 is 65536 |
| UPDATE BINARY (D6), nothing selected | `69 86` |
| UPDATE BINARY of the CC, or of NDEF with `write_lock` != 00 | `69 85` |
| UPDATE BINARY, P1 bit 8, or INS D7 | `6A 81` |
| UPDATE BINARY, Lc 0, Lc > MLc, or offset + Lc > `ndef_max_len` | `67 00` |
| UPDATE BINARY, a write of the NLEN bytes that gives NLEN > `ndef_max_len - 2` (`NDEF_MAX`) | `67 00`, nothing written |
| UPDATE BINARY | bytes at file offset >= 2 land in `ndef[]`; a write touching file bytes 0..1 sets `ndef_len` and `ndef_read` to the new NLEN (so the phone's order, NLEN 0, data, NLEN n, works); `dirty` set; `90 00` |

The NDEF file the reader sees is NLEN (the bytes the model holds, `ndef_read`), then `ndef[]`,
file length `ndef_max_len` (zero bytes past the message). A **partial** card (`ndef_read <
ndef_len`) therefore presents NLEN = `ndef_read`: a truncated message, not the card's real length
(it cannot present bytes it never read); a phone reading it sees a shorter, possibly invalid
message. `selected` is cleared on `ACTIVATED`, `FIELD_ON` and `SLEEP`/`RESET`.

`type4_listener_begin` normalises the model for emulation: a zero or major-0 version becomes 2.0;
`mle`, `mlc` zero become the defaults and are clamped to `iso14443_4a_listener_apdu_max()` of
the level (`mle <= max - 2`, `mlc <= min(255, max - 5)`); a reserved file id becomes E104h;
`ndef_max_len` < 5 or over `NDEF_MAX + 2` becomes `NDEF_MAX + 2` (the file cannot outgrow `ndef[]`). The
model is changed (a card read from a phone with MLe FFFFh is emulated with ours). `begin` often runs before the session, where the radio's `max_frame` is unknown (the bound falls back to `MIMC_MAX_FRAME`), so the **CC read by the reader is built with MLe and MLc clamped again to the live `iso14443_4a_listener_apdu_max()`**; a chip with a smaller `max_frame` never advertises an MLe it cannot carry. `BUILD_ASSERT`:
`MIMC_ISO14443_4A_APDU_MAX` >= 17 (a CC read).

MLe and Le (isodep-fsd, 2026-11-17): at RAW/FRAME the bound is `APDU_MAX` (261, chained), so the
CC carries **MLe 0103h (259) and MLc 00FFh (255)** — the t12 tap's CC `00 0F 20 01 03 00 FF …`
(the 00FFh there is MLc, not MLe). The phone then reads with extended Le `00 01 03` (259) and gets
259 bytes + `90 00`, chained by the 4A listener in 256-byte frames. A short Le `00` (256) is
answered with `MIN(256, MLe, …)` bytes, never more than MLe: the READ BINARY row above already
clamps to MLe. No Type 4 change was needed for the bench failure (cause: the ST25R `send` TXE
wait).

## Known limits
- **T4T v3.0 extended NDEF File Control TLV** (T 06, 4-byte size, 4-byte NLEN) is not supported:
  a card with only that TLV is `-EBADMSG` ("no NDEF File Control TLV").
- No ODO, no NAD, no ISO 7816-4 file creation, no proprietary file control TLV use.

## Writer
`type4_nfcs_write()` puts the message of a saved card onto the target, one APDU at a time (the
card's CC values are kept in a 11-byte `struct type4_cc_fields`, no model of the card is built):
```
SELECT_APP (v2, v1; 6A 82 on both: NOT_FORMATTED) -> SELECT_CC -> READ_CC_LEN -> READ_CC
  (as the read path) -> checks on the CC values: write access 00 else READ_ONLY (detail = the byte);
     read access 00 else LOCKED; NLEN + message <= min(maximum file size, 32768) else TOO_LARGE
     (detail = the card's maximum NDEF file size from the CC, NLEN included)
  -> SELECT_NDEF -> READ_NLEN
  -> (UID differs from the file's and NLEN != 0) BLANK: NLEN != message length is UID_MISMATCH
     (detail 0); equal: READ BINARY chunks (MLe, apdu_max - 2) compared with the message, the first
     byte that differs is UID_MISMATCH (detail = its offset); all equal: go on
  -> ZERO   UPDATE BINARY 00 D6 00 00 02 00 00
  -> DATA*  UPDATE BINARY 00 D6 hi lo Lc data at file offset 2 + done,
            Lc = min(card MLc, the target's room - 5, TYPE4_MLC_DEFAULT, bytes left)
  -> FINAL  UPDATE BINARY of NLEN at offset 0
  -> VERIFY_NLEN  READ BINARY 2 at 0, = NLEN
  -> VERIFY_DATA* READ BINARY of the message, chunks of min(MLe, apdu_max - 2), exactly the
                  bytes written, compared
```
**Why NLEN is zeroed first.** NLEN is the first two bytes of the NDEF file and says how many of
the bytes after it are the message. Until the last APDU the card presents an empty, valid NDEF, so
a write that is torn (card out of the field, an RF error that ends the run) never leaves an NLEN
that claims bytes that were not written; writing the new NLEN first would leave a truncated or
mixed message. It is the NFC Forum Type 4 NDEF update procedure. The cost is two extra short
UPDATEs.
- Only `90 00` is success. `69 82` or `69 85` on an UPDATE is `LOCKED`, `-EACCES`; any other
  status word on an UPDATE ends `-EPROTO` with no reason (the card did not name a lock). A status
  word other than `90 00` or a wrong-size reply on a verify READ is `VERIFY`, `-EIO`.
- The write report (message byte units, `MIMC_WRITE_UNIT_BYTE`): `done` message bytes ACKed; `at` the offset
  of the DATA UPDATE sent and not yet ACKed (`-1` while an NLEN UPDATE is in flight and when none
  is; a verify mismatch: the first byte that differs, or `-1` when the final NLEN was read back
  wrong); `header_cleared` from the send of NLEN 0 until the ACK of the final NLEN (a refused NLEN
  0 clears it again); `verified` after both read-backs matched. The report of a message of 0 bytes
  has no DATA step.
- **Errors in flight.** There is no field cycle and no resume (a stack session ends when the card
  leaves): a silent card is `-ETIMEDOUT`, with `done` and `at` of the write as far as it got, and
  there is no `CARD_LOST` or `ANOTHER_CARD`; a card that is not ISO-DEP is `TYPE_MISMATCH`
  `-ENODEV`; an unusable CC (`-EBADMSG` on the read path) is `NOT_FORMATTED`.
- The CC file is never written. No file is created. The write offset stops at 32767 (P1 P2), so a
  message of more than 32766 bytes is `TOO_LARGE` (detail 32768).
- The command buffer is `5 + TYPE4_MLC_DEFAULT` (260 at the default `APDU_MAX`): an UPDATE
  BINARY header and one chunk.

## On nfc-stack
`type4_nfcs.c` sends the commands of the read and the writer above itself through
`mimc_nfcs_apdu()` (`protocols/mimc_nfcs_io.h`), in the same order: `type4_nfcs_detect()` (the
application, the CC, a CC that `type4_cc_check()` accepts: the scan lists a tag as Type 4 whatever
its message, an empty one included), `type4_nfcs_read()` (the CC fields of the model, the message
in chunks of at most MLe and the target's limit, `-EACCES` for a read access that is not open,
`-EBADMSG` for a CC or an NLEN that breaks the specification) and `type4_nfcs_write()` (the
Writer sequence above, the same reasons and `detail`, an empty message writes NLEN only). The
stack's Type 4 tag layer and its Type 4 profile are not used. A stack session ends when the card
leaves (no field cycle and no resume): a silent card is `-ETIMEDOUT`, with `done` and `at` of the
write as far as it got; a status word that is not `90 00` where a step needs it is `-EPROTO`
(on nfc-stack `-EIO` is the chip in FAULT and ends the session).

Emulation is this listener, hosted behind the stack's APDU card (`mimc_nfcs_emul.c`, as the 4A,
MIFARE DESFire, EMV and Aliro listeners): the stack answers RATS and ISO-DEP, this decision table answers
the command, so the model's file id, MLe, MLc and locks, an extended Le and a partial card
(NLEN = `ndef_read`) are what a reader sees. What a reader wrote goes back to the card model when
it lets go and when the session stops. The model's MLe and MLc are clamped to the stack's buffers
(`CONFIG_NFC_STACK_CE_APDU_MAX`, `mimc_nfcs_emul.c`), so the CC never advertises an answer or a
command the handler cannot carry.

## Does not do
Create or format an NDEF application or file, write the CC, write a card whose CC write access is
not 00, NDEF parsing (`util/nfc_ndef_build` builds; the shell
prints), several NDEF files.

## MISRA deviations
None inline. `scripts/misra-check.sh` on an image that builds this module: 0 Mandatory, 0
unclassified Required in `mimc/src/protocols/type4` and `mimc/include/mimc/protocols/type4.h`.
Zephyr macros (`MIN`, `MAX`, `ARG_UNUSED`, `__ASSERT_NO_MSG`, `BUILD_ASSERT`) follow the
project-level DEV-ZEP records.

## Design notes

- The listener context and the model are caller-owned structs.
- The Type 4 model and the CC functions are public in `<mimc/protocols/type4.h>`; file parsing stays private.
- Type 4 scope: T4T v2.0 SELECT by name (v2 and v1) and by id, READ and UPDATE BINARY, the CC rebuilt from the model, and no ODO (`6A 81`).
- A long `.nfc` line is assembled nowhere: it reaches the loader in parts.
- A test-only stream seam exists in the device layer; Type 4 never streams (16 bytes a line).
- At APDU level the host timeout bounds the whole exchange, as for 4A.
- The reader's chunk Le is bounded by the target's room minus 2; ISO-DEP chains the reply, so there is no FSD term.
- The stack (and, for the listener, 4A) does the chaining, S(WTX) and R(NAK) recovery for this module.
- A long `.nfc` line is delivered to the long-line hooks in parts.
- `type4_nfcs_detect()` needs a CC that `type4_cc_check` accepts, because a DESFire EV2 answers any SELECT by name with `90 00`.
- A Type 4 card may be written when its UID equals the file's or its NDEF file is blank: NLEN 0, or the file already holds exactly the file's message (a random-UID card is writable only when blank).
- The CC file is never written in any mode.
- After the final NLEN the writer reads NLEN and the message back with READ BINARY and compares; a mismatch is `-EIO`, `VERIFY`, the first mismatching byte.
- A file with `ndef_read < ndef_len` is refused with `-ENODATA` before any scan.
- Write sequence: SELECT the NDEF application (v2, then v1), SELECT and READ the CC, write access `00` else `-EROFS` (`READ_ONLY`), maximum NDEF size at least message + 2 else `-EFBIG` (`TOO_LARGE`, detail the card maximum), SELECT NDEF, READ NLEN (blank or same content), UPDATE BINARY NLEN `00 00`, the message at offset 2 in chunks bounded by the card's MLc and the 4A APDU limit, then the final NLEN at offset 0 last. No NDEF application is `-ENOTSUP` (`NOT_FORMATTED`); no file is created. Offsets stop at 32767, as the read path.
