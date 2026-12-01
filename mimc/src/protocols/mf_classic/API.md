# protocols/mf_classic

## What this module never does
MIFARE Classic is read here with the keys the user saved and, with `MIMC_KEYS_CLASSIC_FACTORY`
(default y), the three published factory keys; with no others.

- **No key list of its own.** This module holds no key and no dictionary. A key is tried only if it
  arrives in the run's key list (`struct mimc_auth`, filled by `mimc_keys_auth_for`): the saved keys
  from `mimc_keys_lookup_classic`, UID-scoped first, then, for a read with
  `MIMC_KEYS_CLASSIC_FACTORY`, each of the NXP transport key, the MAD key A and the NFC Forum NDEF key
  that is not already saved, while a row is free; at most `MIMC_MF_CLASSIC_KEYS_MAX` in all (the
  factory keys use rows the saved keys leave free). The factory keys live in the keys module
  (`mimc/src/keys/API.md`); a write never gets them. Off: the saved keys only.
- **No key recovery of any kind**: no sweep, no brute force, no nonce analysis. The only crypto is
  `util/mimc_crypto1`, run forwards for one ordinary authentication (checker R9, R10).
- **No authentication inside an encrypted session.** Every authentication the reader makes is a first,
  plain AUTH right after a fresh activation: one authentication per activation (`mfc_nfcs_step`), and what
  it opens. After a wrong key or a finished sector the session is closed (`mfc_link_ops.end`) and the card
  is activated anew for the next key or sector. (The listener accepts an AUTH inside a session, because
  real readers send one.)
- **No nonce is stored, logged or counted.** The reader nonce `nr` and the card nonce `nt` live on the
  worker's stack for the one authentication they belong to; the keyed frame and the cipher state are
  wiped when the session ends (`mfc_link_ops.end`).
- **No key reaches a log or the shell.** The module logs nothing. A saved key is copied into the model only
  after the card accepted it; the keyed frame is wiped from the link's buffers after each authentication.
- **No key, trailer or block 0 written; no value command.** The writer (`mfc_nfcs_write_begin`,
  `MIMC_MF_CLASSIC_NFCS_WRITE`) writes data blocks only: never block 0, never a sector trailer (so
  never a key or access bits, not even the file's own), and it sends no INCREMENT, DECREMENT, RESTORE or
  TRANSFER. A read leaves unknown blocks and keys unknown (`??` in the file).

Authentication bound: at most `sectors x 2 x key_count` keyed authentications per read (key A with each
key until one works, then key B). `mfc_run.auths` counts the keyed ones; at the bound `mfc_nfcs_step`
returns `-EIO`.

## Purpose
L2. MIFARE Classic Mini, 1K, 2K and 4K: the card model, the `.nfc` loader and writer (the Flipper Zero firmware's keys), the
known-key reader and data-block writer on zephyr-nfc-stack radios (`mf_classic_nfcs*.c`), and card
emulation. Child of `iso14443_3a`. Frame order
from the MF1S50 / MF1S70 data sheets (the Flipper Zero firmware's poller and
`mf_classic_listener.c:55-650` as reference for frame order only). No heap.

Headers: public `<mimc/protocols/mf_classic.h>` (model, access table); private `mf_classic_file.h`,
`mf_classic_listener.h`, `mf_classic_nfcs.h` (reader, writer and card emulation on the stack).

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/mf_classic.h>` and the private `mf_classic_*.h`). The access table behind
`mf_classic_access_allows` is under "Access conditions".

## Model
`struct mf_classic_data` (1072 B at the default 64 blocks): 3A data, `type`, `blocks_total` (the type's
block count, which may exceed the model), `block[MAX_BLOCKS][16]`, a read bit per block,
`key_a_found`/`key_b_found` (a bit per sector). A data block is valid iff its read bit is set. A trailer's
bytes 6..9 are valid iff its read bit is set; bytes 0..5 iff the sector's key A bit; bytes 10..15 iff its
key B bit. Unknown bytes are zero. There is no nonce or cipher field (`test_model_has_no_nonce_field`).
A 4K card at the default ceiling is read up to block 63 (sectors 0..15) and recorded partial; a 2K is
read as 64/128 at the default and 128/128 at `MAX_BLOCKS>=128`.

## `.nfc` keys
3A keys, then `Device type` (`Mifare Classic`), `Mifare Classic type` (`MINI`/`1K`/`2K`/`4K`),
`Data format version` (2 saved; a file below 2 or without it is old format: every key and block loads as
unknown, as Flipper), `Block n` (16 tokens `XX` or `??`, single blanks). A trailer's key A is known iff
bytes 0..5 are, its access bits iff 6..9, key B iff 10..15 (F `mf_classic.c:101-149`); a data block iff
all 16. A partly known data block is unknown. A block past `MAX_BLOCKS` is checked and dropped. The strict
loader needs every `Block n` of the type, in order after the type. Save writes `??` for every unknown byte
and every block past the ceiling, so a partial card reloads `is_equal`. Indexed keys follow
the Flipper Zero firmware's `"%s %d"` (`Block 07` is `-EBADMSG`).

## Access conditions
`mf_classic_access_allows(trailer, group, key_type, op)`; `group` is the data block's access group 0..2
(`mf_classic_access_group`), ignored for trailer ops. Data blocks by C1C2C3:

| C1C2C3 | read | write | increment | dec / transfer / restore |
|---|---|---|---|---|
| 000 | A B | A B | A B | A B |
| 001 | A B | - | - | A B |
| 010 | A B | - | - | - |
| 011 | B | B | - | - |
| 100 | A B | B | - | - |
| 101 | B | - | - | - |
| 110 | A B | B | B | A B |
| 111 | - | - | - | - |

Sector trailer: key A is never readable; write key A / read access bits / write access bits / read key B /
write key B: 000 `A / A / - / A / A`; 001 `A / A / A / A / A`; 010 `- / A / - / A / -`; 011 `B / AB / B / - / B`;
100 `B / AB / - / - / B`; 101 `- / AB / B / - / -`; 110 and 111 `- / AB / - / - / -`.

## Reader state machine (`mfc_nfcs_step`)
One step per activation: one first authentication, then what it opens, then the card is activated anew
for the next one (`-EAGAIN`). Per sector, key A with each saved key until one is taken, then key B with
each key (key B is skipped when key A could read it from the trailer). With no keys the run ends at once
(type from the SAK and UID only). In a session, with the key that opened it:

- **Read.** The data blocks the access bits let this key read (all of them while the bits are unknown),
  one READ each, then the trailer (access bits; key B kept from the read only when key A may read it).
  A NAK ends the session (the card leaves it): what was read stays and the read goes on with the next
  sector. A card that stops answering ends the read with `-ETIMEDOUT`; what was read stays in the model.
- **Authentication.** A refused key (`-EACCES`) is the next key after a fresh activation. `-ECANCELED`,
  `-EIO`, `-EBUSY` end the session (`mimc_nfcs_ends()`). At `sectors x 2 x key_count` the run ends `-EIO`.

The type comes from the SAK, with no nonce probe, so a run with no saved key sends nothing to the card:
`08` and `88` 1K, `09` Mini, `18` and `38` (a phone's 4K emulation) 4K, `19` and `39` (an emulated 2K) 2K.

## Write mode
`mfc_nfcs_write_begin(r, src, keys, key_count)`: the session's Classic write. Same stepping contract as
the read. Geometry from `src->type`, capped by `MAX_BLOCKS` as the read (Mini, 1K, 2K, 4K); no type probe.

1. **UID.** The first activation's UID (length and bytes) must equal `src`'s, else `UID_MISMATCH -EPERM`
   before any AUTH. Classic has no blank-card rule. A later activation with another UID is
   `ANOTHER_CARD -ENODEV`.
2. **Per sector, key A pass then key B pass.** A sector with no data block `src` holds is skipped without
   an AUTH. A pass: each saved key as that type until one authenticates (plain AUTH after a fresh
   activation, as the read; a wrong key: next key after a fresh activation); READ the card's trailer for
   its access bits (wiped after the sector: it may hold key B); then each data block that
   `src` holds, not yet written, never block 0, whose `mf_classic_access_allows(trailer, group, key,
   MF_CLASSIC_OP_WRITE)` holds for the key that authenticated: WRITE (`A0 b` ACK, 16 B ACK), READ it back,
   compare with `src`. The key B pass runs only when a block is still
   pending that the card's access bits let key B write (or the bits are not known: key A opened nothing,
   or could not read them). A trailer READ refused to the key ends that pass with nothing written.
3. **Counts.** `r->w.done`: blocks written and read back equal. `r->w.skipped`: the other data blocks of
   the covered sectors (unknown in `src`, no saved key opened the sector, or denied by the access bits),
   known when the run is done.
4. **Ends.** All sectors done with at least one block written: result 0 and `r->w.verified`.
   No block written (no saved key opened a sector, or the keys that did may write nothing the file
   holds: access bits, unreadable trailers): `NO_KEY -EACCES`, `verified` false. A WRITE NAKed:
   `LOCKED -EACCES`, `r->w.at` the block. A read-back that differs or is NAKed: `VERIFY -EIO`,
   `r->w.at`. `r->w.at` names a block from the WRITE until its second ACK, so after a tear it is the
   block that may be half written. Silence in the session is `CARD_LOST -ETIMEDOUT`. There is no retry
   by a field cycle here: the error ends the run.

The auth count stays `<= sectors x 2 x key_count`. Nothing is
logged; the run keeps no key, nonce or frame after the session.

## Listener
Card emulation on a zephyr-nfc-stack radio is `mfc_card_frame()` (`mf_classic_nfcs_card.c`), the raw
NFC-A handler the listen profile installs (`mf_classic_nfcs_listen_profile`); the radio answers the
collision resolution from the model's identity. A plain AUTH A/B starts over from any state: for a key
the model knows, `nt` (a random state moved 32 steps along the card nonce generator,
`mimc_crypto1_prng_successor`) with odd parity; a key that is `??` in the model, or a sector it does not
hold, gets no answer. `{nr}{ar}` -> `{at}` (AUTHED), or silence and back to idle on a wrong `{ar}`.
AUTHED: READ (trailer: key A as zeros, key B as zeros unless the access bits let the key read it), WRITE
of a data block the bits let the key write (two parts; never block 0 or a trailer) with the model changed
and `dirty`, INCREMENT/DECREMENT/RESTORE of a value block (two parts, no answer to the operand) and
TRANSFER, HALT, and an AUTH inside the session (a new key is initialised and nt goes out as nt ^
keystream while uid ^ nt is fed in plain mode, parity bit = odd(nt) ^ filter bit; that cipher state is the
new session; the old one ends. Known-answer test `test_inner_auth_known_answer`, vector from
`scripts/tests/crypto1_ref.py`). ACK `0A` as a 4-bit frame, encrypted; NAK `00` (invalid or not
allowed) and `01` (bad CRC), encrypted, after which the card answers nothing until a new activation. A
frame whose parity bits are not the encrypted ones is ignored without advancing the cipher, and the
session stays open.

`mf_classic_listener.c` is an older listener of the same card, still in the listen table
(`mimc_protocol_listen_ops_of`); the stack's listen path does not use it for Classic.

## Deviations
None recorded here (the MISRA method and records are in `docs/MISRA.md`).

## Known gaps (documented, not fixed)
- **Key B readable.** When the access bits make key B readable (e.g. transport configuration `000`), key
  B is data, not a key (MF1S50 data sheet footnote): it cannot serve for authentication. The reader still
  records it and the file keeps it as the key it read; it does not try to authenticate with it as key B.
- **Encrypted HLTA gives RESET, not SLEEP.** After an HLTA inside the session the listener returns `RESET`
  (card back to IDLE), so a later REQA can wake it, unlike a real card, which answers only WUPA when
  halted (hardware status: `docs/hardware/SUPPORT.md`).
- `mf_classic_access_allows` takes the access **group** 0..2 (`mf_classic_access_group(block)`), not the
  block number within the sector.

## Design notes

- Classic is read with the saved keys (`mimc_keys` kind `classic`) and, with `MIMC_KEYS_CLASSIC_FACTORY`, the factory keys after them, at most `MIMC_MF_CLASSIC_KEYS_MAX` per read, and keyed authentications are bounded by `sectors x 2 x key_count` retries included.
- The Classic model is the 3A data plus type, `blocks_total`, `block[MAX_BLOCKS][16]`, a read bitmap and `key_a_found`/`key_b_found`; the `.nfc` keys follow the Flipper Zero firmware's.
- The reader picks its link from what the radio advertises: the RF link runs Crypto1 in the host (`util/mimc_crypto1`), the vendor link has the chip run it.
- On the vendor link the key goes to the chip and is never copied, logged or kept, and there is no nonce probe.
- A partial card (past `MAX_BLOCKS`, or blocks not read) saves with `??` and reloads `is_equal`.
- The Classic listener serves the model: plain AUTH A/B, `{ar}` verified, `{at}` answered, reads, writes and value commands by access conditions.
- Access conditions live in `mf_classic.c` (`mf_classic_access_allows`) and serve the reader and writer (which key may read or write a block) and the listener.
- Classic write: the card's UID equals the file's (no blank card); saved keys for that UID only, per sector key A then key B as the read path; the card's trailer access bits decide, per block and per authenticated key, whether a data block is written, else it is skipped and counted; block 0, trailers and value commands never; each written block read back; both links.
- The write mode logs nothing and its report holds no key.
- The write reasons and errno map: `UID_MISMATCH -EPERM`, `NO_KEY -EACCES`, `LOCKED -EACCES`, `VERIFY -EIO`, `CARD_LOST -ETIMEDOUT`, `ANOTHER_CARD -ENODEV`, `UNSUPPORTED -ENOTSUP`.

## On zephyr-nfc-stack radios (`mf_classic_nfcs*.c`)
Holds to the stack's public API (layer rule R18). One engine (`mf_classic_nfcs.c`, `mfc_nfcs_step()`: one first
authentication per activation, then what it opens), the same rules as above (no key list, no recovery, no
nonce kept, no key logged, data blocks only, never block 0 or a trailer, no value command). The link is
chosen from what the radio advertises, never its name:
- **RF link** (`mf_classic_nfcs_rf.c`): a radio with `NFCS_TIER_RF` in poll NFC-A,
  `NFCS_RF_FEAT_POLL_CALLER_PARITY` and `NFCS_RF_FEAT_DIRECT_CLAIM` (today the ST25R3916 family) is claimed
  whole (`mimc_run` radio job); mimc runs the NFC-A activation (field cycle, ALL_REQ, SDD, SEL per cascade
  level) and Crypto1 (`util/mimc_crypto1`) over caller-parity frames: the stack gives an activated
  target no exchange with the caller's parity.
- **Vendor link** (`mf_classic_nfcs_vendor.c`): a target the stack reports with `NFCS_PROTO_VENDOR` and
  `nfcs_target_vendor()` = 80h/80h (the chip-run Classic interface, UM11495 5.4.1/5.4.4); the chip runs
  Crypto1; authenticate = `nfcs_rw_vendor()` op 40h {sector, key selector 10h|80h for B, key} (Table 56),
  commands via `nfcs_rw_exchange()`; a one-byte answer is the 4-bit ACK/NAK. Each activation is a new target.
- **Card emulation** (`mf_classic_nfcs_card.c`, `_listen.c`): an `NFCS_CE_RAW_A` profile; the stack refuses it
  (-ENOTSUP) unless the radio listens with caller parity at the RF tier. The NFCT presents SEL_RES 08h only
  with nfc-stack's `CONFIG_NFC_STACK_NFCT_SELRES_RFU` (a bench-verified departure from the nRF54LM20 datasheet
  8.13.14.73). The UID-size bits of its SENS_RES follow the UID, not the stored ATQA (`mimc_nfcs_sens_res()`).
  The card checks the reader's encrypted parity: a frame in a session with a wrong parity bit
  is ignored (no answer, no NAK, the cipher does not move, the session stays open). It answers an
  authentication inside a session (the nt in the new key's cipher, as the Classic listener does, and a new
  session) and the value commands INCREMENT, DECREMENT, RESTORE (the 4-byte operand gets no answer) and
  TRANSFER of the value register, under the access bits, as the listener does; an authentication clears
  the register. Its refusals are a NAK nibble `0` (`MF_CLASSIC_NAK_INVALID`), the listener's is `4`. The card
  refuses a WRITE of a sector trailer (the listener gates its parts one by one) and answers a frame of bad
  CRC_A with a NAK (`MF_CLASSIC_NAK_PARITY`).
  Written blocks go back to the card model when the reader lets go.
- **Reader results.** A card that stops answering inside a sector ends the read
  with `-ETIMEDOUT` (the read event is `READ_FAILED`), and what was read stays in the model; a NAK is the
  card's refusal and the read goes on with the next sector. There is no retry by a field cycle. The type
  comes from the SAK: `08` and `88` 1K, `09` Mini, `18` and `38` 4K, `19` and `39` 2K. A
  target the chip itself reports on its Classic interface (vendor link) with any other SAK is a 1K; on mimc's
  own activation another SAK is no Classic card (`-ENODEV`). On a controller with no RF link the session
  takes a card only when the chip reports it on its Classic interface (`mfc_vendor_target()`); a card with
  SAK `38` or `39` that the chip reports as ISO-DEP or Type 2 is not taken and the session waits for a
  Classic one. On a radio with the RF link mimc activates the card itself and reads it by its SAK.
- **The scan lists a Classic card on the vendor link.** `mimc_nfcs_scan()` lists `{Mifare Classic}` (the
  child supersedes 3A) for a target the chip reports on its Classic interface when its SAK has bit `08`
  (`mf_classic_nfcs_scan_vendor()`): nothing is sent. A vendor
  target whose SAK has no bit `08` is listed `{3A}`. On the RF link the scan lists Classic from
  the SAK alone (`mimc_nfcs_scan_classic()`): the stack gives an activated target no exchange with the
  caller's parity and the radio cannot be had for a nonce probe inside the poll without stopping the stack
  (a chosen limit). So a SAK `08`
  card that would be silent to a probe, and a MIFARE Plus at SL1, are `{Classic}` there. On the vendor link a SAK
  `28` target is `{Classic}` alone (one interface per target; a documented limit).
- Session layer: `mimc_nfcs_runs()` / `mimc_nfcs_run_*()` of `mimc_protocol_nfcs.h`.
Tests: `mimc/tests/nfcs_classic` (pair with no radio; RF link on the emulated ST25R3916B with mimc's card as
a listener; vendor link on the emulated PN7160; emulation on the NFCT model; the public API on both readers).
