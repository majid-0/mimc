# protocols/iso15693_3

## Purpose
L2. ISO/IEC 15693-3 (vicinity cards, NFC Forum Type 5, tech V; the reader on zephyr-nfc-stack; the listener at RAW): the card model, the
`.nfc` file I/O, the reader and the card-emulation filter. Root protocol (parent of `slix`).
Re-derived from the standard (§7 frames, §10 commands); Flipper `lib/nfc/protocols/iso15693_3/`
(the Flipper Zero firmware's poller, `iso15693_3_listener_i.c`, `iso15693_3.c:13-250`) is the
behaviour reference only.

Headers: public `<mimc/protocols/iso15693_3.h>` (model, frame helpers, constants); private
`iso15693_3_file.h`, `iso15693_3_listener.h`, `iso15693_3_nfcs.h`.

The UID is kept E0 first (as the `.nfc` file); on the air it is least significant byte first.
Every V frame handled here is decoded bytes with CRC_B (CRC-16/X-25, low byte first); the
backend does the PHY. No V command is sent over 127 decoded bytes and no
READ MULTIPLE BLOCKS asks for more than 128 data bytes.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/iso15693_3.h>` and the private `iso15693_3_*.h`).

## Reader flow on zephyr-nfc-stack
```
INVENTORY 1 slot   (the stack's)                    -> UID
GET SYSTEM INFO    22 2B UID                        -> DSFID/AFI/IC ref/block count+size (error or silence: finish 0, UID only)
READ MULTIPLE      22 23 UID first n-1              chunk = MIN(64 / block_size, remaining, ceiling)
  error 01/02, silence or a wrong length -> READ SINGLE BLOCK 22 20 UID blk for the rest
  any other error (e.g. 10) or silence on a single read -> stop: partial card (blocks_read)
GET MULTIPLE BLOCK SECURITY STATUS 22 2C UID first n-1   chunks of up to 64 blocks, over blocks_read
```
Ceiling = `MIN(block_count, MIMC_ISO15693_3_MAX_BLOCKS, MIMC_ISO15693_3_DATA_MAX / block_size)`.
A card larger than the build, or one that stops answering, is recorded partial
(`blocks_read < block_count`), never an error. The lock bits
(`lock_dsfid`, `lock_afi`) cannot be read: they stay false.

`iso15693_3_nfcs.c` reads a target the stack found (tech V, protocol T5T) over `struct mimc_nfcs_io` and the public stack headers only: the stack's INVENTORY gives the UID (`iso15693_3_nfcs_uid` turns the target's LSB-first identifier into the model's E0-first order), the file sends GET SYSTEM INFO, READ MULTIPLE BLOCKS (READ SINGLE BLOCK once the card refuses it or stays silent), and GET MULTIPLE BLOCK SECURITY STATUS, every request addressed and without CRC (the stack's backend adds and checks it). No memory information is the UID alone, a larger or silent card is partial. A read asks for at most `ISO15693_3_NFCS_READ_MAX` (64) data bytes, the window of the stack's own Type 5 layer: the emulated ST25R3916 holds 127 bytes of NFC-V frame with its CRC, so 128 data bytes would not always fit. No field cycle or re-inventory here: an error the stack passes on (`mimc_nfcs_ends`) ends the call as it is. `iso15693_3_nfcs_request` is the one request builder, shared with the SLIX file.

## Listener
Built only with `CONFIG_MIMC_ISO15693_3_EMULATION` (default n: no radio of the pinned stack listens
on NFC-V); without it an NFC-V card has no emulation profile.

States READY / QUIET / SELECTED (ISO/IEC 15693-3 §10.3). Inventory is answered in READY and SELECTED
(AFI honoured: AFI 0 matches all, else the card must have that AFI; the mask compares its first
`mask_len` bits with the UID as sent); ignored in QUIET. A non-inventory request is addressed or
selected, never both (else ignored): READY ignores selected requests, QUIET answers addressed
requests only, SELECTED answers all. An addressed request for another UID is ignored (a SELECT for
another UID returns a SELECTED card to READY). Commands: STAY QUIET (no reply), READ/WRITE/LOCK
BLOCK, READ/WRITE MULTIPLE BLOCKS, SELECT, RESET TO READY, WRITE/LOCK AFI and DSFID, GET SYSTEM
INFO, GET MULTIPLE BLOCK SECURITY STATUS; others get error 01. Errors: 10 block unavailable
(`>= blocks_read`), 11 already locked, 12 block locked, 02 wrong length, 0F gate refused. Writes
set `l->dirty`. A READ MULTIPLE over 128 reply bytes is not answered (as a SLIX2); the option
flag adds the status byte per block on reads and is otherwise ignored (no EOF wait at the decoded
frame level); 16-slot inventory rounds are answered at once.

Custom commands (`>= A0`) whose manufacturer byte is the card's (`uid[1]`) and that are addressed
to this card (or not addressed) return 1 with the request; the child (SLIX) answers via
`listener_send`; with no child the caller answers `listener_send_error(l, 01)`.

Child gates, plain data in the listener context, set by SLIX (defaults: no gate):
| Field | Meaning |
|---|---|
| `privacy` | standard commands, inventory included, are not answered; custom ones still reach the child |
| `protect_from`, `protect_cond` (`ISO15693_3_PROT_RL/WL/RH/WH`) | blocks below `protect_from` are read/write protected by `RL`/`WL`, blocks from it by `RH`/`WH`; a protected block is refused with error 0F unless unlocked. A read-protected block is not written either |
| `read_unlocked`, `write_unlocked` | the password was accepted |

## Does not do
- 16-slot inventory with slot EOFs, extended flags (protocol extension), the legacy `ISO15693`
  `.nfc` header and its security-status variant.
- Password commands, privacy, EAS, signature: `slix`. No crypto (checker R8).
- A card selection: every request is addressed (one card in the field).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `iso15693_3.c` (`req_build`, `rsp_parse`), `iso15693_3_listener.c` (`dispatch`, handlers) | Early return on argument and state checks keeps each function flat. | pending project-level approval |
| 20.7 / 20.4 / 10.4 | `iso15693_3_nfcs.c` (`K_MSEC(ISO15693_3_FRAME_REPLY_MS)`) | Zephyr timeout macro. Covered by DEV-ZEP-013 (extended to 10.4). | approved 2026-11-09 |

## Large and partial cards
A save writes `block_count x block_size` bytes of `Data Content` even for a partial card (unread
blocks as 00), because the Flipper Zero firmware's loader needs that many; a Flipper that loads such a file shows the
unread blocks as zeros. The text is `ISO15693_3_FILE_TEXT_MAX` for a card within the build's
ceilings and up to `ISO15693_3_FILE_TEXT_PARTIAL_MAX` (about 25.6 KB) for a partial 256 x 32 B card:
the default 6144 B RAM slot gives `-ENOSPC` (old file kept), so large partial cards need the FS
backend or a larger `MIMC_STORAGE_RAM_SLOT_SIZE`. `Blocks Read` is accepted only before
`Data Content` (else `-EBADMSG`) and is clamped to the card and the ceiling. `DSFID`, `AFI` and
`IC Reference` are optional keys (as Flipper): absent means the has_* flag is false.

## Design notes

- `Data Content` and `Security Status` stream into the model up to the ceiling; a longer value is kept up to it and counted (a partial card).
- `Data Content` and `Security Status` are written and read as line parts of at most 255 bytes, cut before a blank.
- No V command is longer than 127 decoded bytes (CRC included) and READ MULTIPLE BLOCKS asks for at most 128 data bytes.
- At RAW a V frame is the decoded flags .. data and the backend does the PHY.
- The ISO15693-3 scope: INVENTORY with one slot, GET SYSTEM INFO and READ MULTIPLE BLOCKS, with a card model and a card-emulation filter.
- The Zephyr-macro MISRA deviation records this module relies on are signed (DEV-ZEP-013, extended to Rule 10.4).
