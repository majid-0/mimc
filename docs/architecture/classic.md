<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MIFARE Classic

Directory: mimc/src/protocols/mf_classic. Public model: mimc/include/mimc/protocols/mf_classic.h.
Cipher: mimc/src/util/mimc_crypto1.c. Parent: ISO 14443-3A.

Classic is the one family that does not fit the stack's normal paths. Its cipher covers the
parity bits, so a normal activated target cannot carry it. mimc therefore has three separate
links for it:

| Use | Link | Who runs Crypto1 |
|---|---|---|
| read / write on ST25R | raw RF link on the claimed radio | mimc |
| read / write on PN7160 | the chip's TAG-CMD interface | the chip |
| emulate on NFCT | raw card profile with caller parity | mimc |

Classic is the only "run" family: one read or write spans many activations
(mimc/src/protocols/mimc_protocol_nfcs.c:1018).

## Data model

`struct mf_classic_data` (mimc/include/mimc/protocols/mf_classic.h:73):

- the 3A identity (UID, ATQA, SAK);
- `type`: MINI (20 blocks), 1K (64), 2K (128), 4K (256) (:63);
- `block[CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS][16]`;
- `block_read`: one bit per block;
- `key_a_found`, `key_b_found`: one bit per sector.

Validity rules (:77): a data block is valid when its read bit is set. In a trailer, the key A
bytes are valid when `key_a_found` is set, the key B bytes when `key_b_found` is set, the access
bytes when the read bit is set. Unknown bytes are zero in memory.

Geometry: sectors 0..31 have 4 blocks, sectors 32..39 have 16
(mimc/src/protocols/mf_classic/mf_classic.c:130-157). The access-bits table is
`mf_classic_access_allows()` (:226); inconsistent access bits allow nothing.

If the build's block ceiling is below the card's size, the card is read up to the ceiling and
recorded as partial.

### File

Keys (mimc/src/protocols/mf_classic/mf_classic_file.c:26-28, :331): the 3A keys, `Mifare Classic
type`, `Data format version` (2 on save), and one `Block n` line per block. Each value is 16
tokens; an unknown byte is written `??`. The loader needs every block of the type, in order.

## READ on an RF radio (ST25R)

The radio qualifies by capability, not by name: NFC-A poll at the RF tier, caller parity on
poll, direct claim, and a caller-parity frame of at least 18 bytes
(mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c:60).

The session is a **radio job**: no stack is started; the runner claims the radio and calls the
family once (mimc/src/l3/mimc_nfcs.c:568-581, mimc/src/l3/mimc_run.c:421).

```text
mf_classic_nfcs_run_rf (mf_classic_nfcs_session.c:186)      runner thread
  mfc_rf_open: NFC-A poll mode, 106 kbit/s                  (mf_classic_nfcs_rf.c:344)
  loop:
    mfc_rf_activate                                          (:137)
      field off 6 ms, field on, 6 ms guard
      ALL_REQ (0x52, 7 bits)
      per cascade level: anticollision 0x93/0x95/0x97, BCC check, SELECT
    no card: count a miss; on the 4th miss in a row ask the session budget;
             sleep 100 ms; again
    card:    first card fixes type (from SAK) and UID; another UID -> -ENODEV
             mfc_nfcs_step: ONE authentication and what it opens      (mf_classic_nfcs.c:414)
               -EAGAIN -> next activation
```

One step is one authentication:

1. **Authenticate** (mimc/src/protocols/mf_classic/mf_classic_nfcs_rf.c:211): send AUTH A (0x60)
   or AUTH B (0x61) plus the block in clear. The card answers a 4-byte nonce. mimc draws its own
   nonce, builds the encrypted answer with parity bits taken from the cipher, and sends it with
   caller parity. The card's 4-byte reply is checked. Nonces and frames are wiped.
2. **Read the sector** (mimc/src/protocols/mf_classic/mf_classic_nfcs.c:220):
   - record the opening key as found;
   - with key A and an unknown trailer: read the trailer first, to learn the access bits (a
     refused data block ends the encrypted session);
   - read each data block the access bits allow this key;
   - where key A may read key B, the bytes are stored and key B counts as found.
3. A NAK ends that sector's session; the data so far is kept. Silence ends the whole read; the
   part read so far is kept.

Order: per sector, key A with each key until one opens, then key B with each key. The key B
pass is skipped when key B is already known (:131, :458).

Key list: the session's Classic keys, at most `CONFIG_MIMC_MF_CLASSIC_KEYS_MAX` (8). They come
from the keys file, UID-scoped first, plus the factory keys on a read. See [keys](keys.md).
There is no key recovery and no dictionary attack; rule R10 forbids even the names.

The card is fully re-activated, with a field cycle, for every key attempt. A full bound exists:
at most `sectors * 2 * keys` authentications, then `-EIO` (:88, :432).

A sector no key opens leaves nothing: unknown blocks, no found bit. The read still ends with
success, and the saved file is partial.

Not done: nested authentication by the reader; a check of the card's parity bits in replies;
value-block commands (value blocks are read as plain blocks).

Timeouts: 2 ms for activation frames, 5 ms for Classic commands
(mimc/include/mimc/protocols/mf_classic.h:36).

## READ on an NCI radio (PN7160)

The stack reports a target with the vendor protocol and the TAG-CMD interface
(mimc/src/protocols/mf_classic/mf_classic_nfcs_vendor.c:25). Each activation is one stack
target and one step of the same engine (mimc/src/protocols/mf_classic/mf_classic_nfcs_session.c:231).

- Authenticate: `nfcs_rw_vendor()` with sector, key selector and the 6 key bytes; wait 200 ms.
  The chip runs the cipher. The request is wiped (:40).
- Commands: `nfcs_rw_exchange()`; the chip adds CRC and cipher; 20 ms timeout. A one-byte
  answer is taken as a 4-bit ACK or NAK (:68).

Differences from the RF link: mimc sees no nonce and no parity; it has no field control; the
re-activation between steps is the stack's; a vendor target with a non-Classic SAK is taken as
a 1K.

## Detection

Nothing is ever sent to detect Classic (mimc/src/protocols/mimc_protocol_nfcs.c:296-327):

- PN7160: the chip reported its Classic interface and the SAK has bit 0x08.
- RF radio: SAK bit 0x08, not ISO-DEP.
- A card with SAK 0x28 (ISO-DEP and Classic) gets Classic appended after the ISO-DEP matches.

Magic cards (gen1a, gen2, gen4) are not handled: no backdoor command, no block 0 write.

## WRITE

Gate: `CONFIG_MIMC_MF_CLASSIC_NFCS_WRITE` (default y). Same run engine, same two links.

What is written: **data blocks only**. Never block 0, never a trailer, no keys, no access bits,
no value commands (mimc/src/protocols/mf_classic/mf_classic_nfcs.c:275).

```text
first card: its UID must equal the file's UID, else UID_MISMATCH (before any AUTH)
per sector with data in the file, key A pass then key B pass:
  authenticate
  READ the card's own trailer -> access bits (wiped after use)
  per wanted block the access bits let this key write:
     WRITE 0xA0 block -> ACK;  16 data bytes -> ACK
     READ the block back and compare
end: done > 0 -> success, verified;  done == 0 -> NO_KEY
```

Citations: mimc/src/protocols/mf_classic/mf_classic_nfcs_session.c:120;
mimc/src/protocols/mf_classic/mf_classic_nfcs.c:290, :174, :400.

Report: unit BLOCK; `done` = blocks written and verified; `skipped` = data blocks not written;
`at` = the failing block.

| Situation | Reason |
|---|---|
| WRITE refused | LOCKED |
| read-back differs | VERIFY |
| card silent | CARD_LOST |
| nothing could be written | NO_KEY |
| a later card has another UID | ANOTHER_CARD |

A block the file lacks is skipped and counted, not refused. There is no rollback and no retry;
after a torn write `at` names the block that may be half written.

## EMULATE

Only on a radio with **caller parity on listen**. At the reference stack revision that is the
NFCT. The ST25R does not state the feature, so it reads Classic and cannot emulate it; the
PN7160 has no raw listen.

The profile is a raw type A card (mimc/src/protocols/mf_classic/mf_classic_nfcs_listen.c:30).
The radio answers the collision resolution with the model's UID; every later frame goes bit for
bit to `mfc_card_frame()` (mimc/src/protocols/mf_classic/mf_classic_nfcs_card.c:440).

Start refuses a UID that is not 4 or 7 bytes and a model with no known key.

State machine (mimc/src/protocols/mf_classic/mf_classic_nfcs_card.c:36):

| State | Event | Action |
|---|---|---|
| any | plain AUTH A/B, good parity and CRC | send a nonce in clear -> NT_SENT. Unknown key or sector: silence |
| NT_SENT | 8 bytes that verify | send the encrypted reply -> AUTHED |
| NT_SENT | anything else | silent, idle |
| AUTHED | READ | allowed block of the session's sector: encrypted data. A trailer returns key A as zeros, key B as zeros unless readable |
| AUTHED | WRITE | ACK -> WRITE_DATA; never block 0, never a trailer |
| WRITE_DATA | 16 bytes + CRC | store, dirty, ACK -> AUTHED |
| AUTHED | INC / DEC / RESTORE | valid value block: ACK -> VALUE_DATA |
| VALUE_DATA | operand | register updated, no answer -> AUTHED |
| AUTHED | TRANSFER | register written as a value block, dirty, ACK |
| AUTHED | AUTH A/B | nested authentication: nonce encrypted under the new key |
| AUTHED | HALT | sleep |
| AUTHED | one wrong parity bit | ignored, session stays open |
| AUTHED | bad CRC | NAK |
| any | a NAK was sent | DEAD: cipher wiped; next frame goes idle |

ACK and NAK are 4-bit frames, encrypted inside a session.

Timing: the handler runs inside `nfcs_process()` on the runner. Its run time counts against the
radio's reply window. The stack and the radio place the answer on the reply grid; the card code
only has to be fast.

Write-back: the engine works on a copy. On deactivation, field off and stop, the blocks and the
read bits are copied back and the card is marked dirty when a reader wrote something
(mimc/src/protocols/mf_classic/mf_classic_nfcs_listen.c:45). Keys are never changed by a reader
because trailers cannot be written.

A second Classic card implementation exists in mf_classic_listener.c. It is compiled and
registered but no product path reaches it. See [code review](code-review.md) F-16.

## Crypto1

mimc/src/util/mimc_crypto1.h. The state is 8 bytes and owned by the caller: the RF link holds
one, the card engine holds one. Functions: cipher steps; frame encrypt and decrypt with parity;
the 4-bit helper; reader side (`reader_auth`, `reader_check_at`); card side (`card_start`,
`card_check_ar`, `card_at`). The cipher runs forwards only. Only mf_classic may include the
header (rule R9).

## Per-radio summary

| | ST25R | PN7160 | NFCT |
|---|---|---|---|
| read | yes, RF link, radio job | yes, chip link, per target | no (not a reader) |
| write | yes | yes | no |
| emulate | no | no | yes |
| detect | SAK | chip interface + SAK | - |

## Kconfig

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_MF_CLASSIC` | y | the family |
| `MIMC_MF_CLASSIC_MAX_BLOCKS` | 64 (range 20..256) | model size; the DK images set 256 |
| `MIMC_MF_CLASSIC_KEYS_MAX` | 8 | keys per session |
| `MIMC_MF_CLASSIC_NFCS_WRITE` | y | the writer |
| `MIMC_KEYS_CLASSIC_FACTORY` | y | factory keys on read (keys module) |

Model size: 1072 B at 64 blocks. For 256 blocks the two module docs disagree: 4264 B in
mimc/src/protocols/mf_classic/DEFAULTS.md, 4168 B in mimc/src/device/DEFAULTS.md. The struct
layout (mimc/include/mimc/protocols/mf_classic.h:73-90) adds up to 4168 B (not measured).

## Tests

mimc/tests/nfcs_classic: reader against card with no radio ("pair"); the RF link on the emulated
ST25R; the chip link on the emulated PN7160; emulation on the NFCT model; the public session API
on each. samples/classic_bench is a three-step hardware check that prints no key or block
bytes.
