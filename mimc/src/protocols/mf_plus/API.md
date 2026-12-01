# protocols/mf_plus

## Purpose
L2. MIFARE Plus (child of `iso14443_4a`): the card model, the `.nfc` text
I/O, the SL3 reader and writer, and (with `CONFIG_MIMC_MF_PLUS_EMULATION`)
the SL3 listener. The reader takes the target the stack activated (3A, then
RATS for SL3), reads GET_VERSION, authenticates one saved AES key block at a time
(`0x70`/`0x72`) and verifies encrypted READ `0x31` replies with the MFP MAC
and IV. It records one bit per block in `read_bitmap` and stores no key. The
default build keeps no block byte (a read is a presence and access map only);
with `CONFIG_MIMC_MF_PLUS_EMULATION` the decrypted bytes of each verified block
are kept in the block store as well. The
write mode writes caller-supplied 16-byte blocks with encrypted `0xA1` and
verifies each with `0x31`; it never writes block 0 or a sector trailer and
never resends after a transport error.

Card emulation is opt-in. Without `MIMC_MF_PLUS_EMULATION` the listener is a
stub, a listen profile is `-ENOTSUP` and the model has no block bytes. With the
gate, the model carries 256 × 16 B, filled by a read (the blocks it verified;
the others stay zero) or from a saved `.nfc` file, and the listener serves, at SL3, GET_VERSION,
first (`0x70`) and following (`0x76`) authentication with part 2 (`0x72`),
encrypted READ `0x31` and WRITE `0xA1`, one block per command, with the sector
keys `0x4000`..`0x404F`. The only key source is the rows a caller lends (the
caller's `struct mimc_mfp_key` array); the session's copy and the user's saved
keys are not part of this model. On zephyr-nfc-stack the keyed card is the stack's APDU card of
type A: the stack runs ISO-DEP and hands the listener each Plus command as it
is (`mimc_nfcs_listen_profile_opts()`, "On zephyr-nfc-stack" below). Not
emulated: SL1 and SL2, the card's master and configuration keys, the proximity
check, the value commands, more than one block per command. No heap, no mutable
static in the listener: its context and the model are caller-owned.

SL1 is label-only: a SAK `08`/`18` card is labelled when GET_VERSION answers
the Plus family; its data is read by the Classic module. The label is not always
given: in a build with Classic, a scan on a radio that reads Classic with the RF
link lists such a card as Classic from the SAK and sends no GET_VERSION, so the
Plus SL1 probe never runs there. The listener refuses
an SL1 or SL2 saved card with `-ENOTSUP`: it has no plain 3A/Classic path and
no Crypto1 path, so it never claims SL3-level security for SL1. SL2 is not
detected: no code tells an SL2 card (the AES→Crypto1 KDF is not public); a
saved SL2 model is refused as above.

Headers: public `<mimc/protocols/mf_plus.h>`; private `mf_plus_cmd.h`,
`mf_plus_file.h`, `mf_plus_listener.h`, `mf_plus_rules.h` (the card rules)
and `mf_plus_nfcs.h` (the reader and writer on zephyr-nfc-stack).

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/mf_plus.h>` and the private `mf_plus_*.h`).

## Command codec
The command codec (`mf_plus_cmd.h`) is private: `0x60`, `0x70`, `0x72`,
`0x76`, `0x31`, `0xA1`; MFP KDF, CMAC-8, 16-bit read/write counters, the read
response IV and the write command IV (`TI || [Rctr || Wctr] x3`). Its KATs are
in `mimc/tests/nfcs_mf_plus/src/test_cmd.c`.

## Listener (gated build)
`mf_plus_listener_begin_auth` takes `MIMC_LEVEL_RAW`, `FRAME` or `APDU` and an
SL3 model with 1..256 blocks, and keeps the key-array pointer (rows of
`struct mimc_mfp_key`; no key bytes are copied or logged). At `MIMC_LEVEL_APDU`
the 4A filter passes each message on as it is and the host takes the reply from
its capture. A row is used when its `block` is in `0x4000`..`0x404F` and its UID
scope is empty or the model's own UID; of two usable rows for one key block the
first is used (the order of `mimc_keys_lookup_mfp()`: the card's own rows
first). The key block in a `0x70`/`0x76` frame must equal a usable row's
`block`; there are no defaults. No usable row, an SL1 or SL2 model: `-ENOTSUP`
(the unkeyed `mf_plus_listener_begin` too); `blocks_total` 0 or above 256:
`-EINVAL`.

- `0x60`/`0xAF`: four 7-byte GET_VERSION frames from `card->version`.
- `0x70` first authentication (key block, PCDCap2 length 0): `90 || E(Kx,
  RndB)`. `0x72` checks `RndB'`, derives Kenc/Kmac, draws TI and answers `90
  || E(Kx, TI || RndA' || 0^12)`.
- `0x76` following authentication (3 B): `90 || E(Kx, RndB)` under the read
  IV, keeping TI and counters. `0x72` uses the write IV for the command and
  the read IV for the 16-byte `90 || E(Kx, RndA')` reply.
- `0x31` encrypted READ: one block, header 0 and count 1; command MAC over
  `0x31 || Rctr || TI || block || 0 || 1`, reply `90 || ciphertext || MAC`
  with Rctr+1.
- `0xA1` encrypted WRITE: one block, header 0; command MAC over `0xA1 ||
  Wctr || TI || block || 0 || ciphertext`, reply `90 || MAC` at Wctr+1. The
  decrypted block is stored and sets `dirty`; block 0 and sector trailers are
  refused (`0F`), a block past `blocks_total` is `09`.
- Statuses: `90` OK, `AF` more, `06` access/authentication, `08` MAC, `09`
  block, `0B` command, `0C` length, `0F` manipulation. A bad key proof, MAC,
  length or block wipes the session; so do an activation, HLTA, a field loss
  and the stop (`mimc_nfcs_listen_stopped()`). The stack answers S(DESELECT)
  itself, so the listener does not see it: its session ends at the next
  activation.
- Only one block per READ/WRITE is served (our reader sends that); other
  counts are `0C`. Encrypted variants other than `0x31`/`0xA1` are `0B`.

## Write mode
`mf_plus_nfcs_write()` takes a saved `struct mf_plus_data` (for its
`blocks_total`/size and UID) and a borrowed `count * 16 B` block buffer. The
range must start at block 1 or later and fit the source card; every sector it
spans must have a saved key row (`0x4000 + sector * 2` or `+ 1`). Block 0 and
sector trailers are never written or counted. After GET_VERSION the card's own
`blocks_total` must hold the range, else `-EFBIG` before the first `0xA1`.
Each data block: AES-CBC the 16 bytes with Kenc and the write IV, MAC
`0xA1 || Wctr || TI || block || 0 || ciphertext`, send, verify the card's
reply MAC at Wctr+1, increment Wctr, read the block back with `0x31`, verify
its MAC, decrypt with the read IV and compare; a mismatch is `VERIFY`, a bad
MAC `INTEGRITY`, and a transport error ends the run (a write is never resent).
`n->w` carries reason, total/done blocks, the block being written (`at`, -1
when none) and `verified`. The write mode is not wired to the L3 `nfc_writer`
in any build: `mimc_protocol_writable(MIMC_PROTOCOL_MF_PLUS)` is false and
`mimc_nfcs_writable()` refuses a Plus card, so `mimc_writer_check()` and
`mimc_writer_start()` answer `-ENOTSUP`; an app that has the blocks supplies
them to this function. The emulation build's listener is the other side of
this mode.

## On zephyr-nfc-stack
`mf_plus_nfcs.c` (built with `CONFIG_MIMC_NFCS`) runs the reader and
writer on a stack target through `struct mimc_nfcs_io`
(`protocols/mimc_nfcs_io.h`): the commands, statuses, MACs and IVs above, and
the card rules of `mf_plus_rules.c` (type and size from GET_VERSION or the
ATS, sectors, key rows, the write pre-flight and the write status reasons).
A Plus command goes out as the whole ISO-DEP message (`nfcs_rw_exchange()` on
the session's target), so every backend's ISO-DEP target takes it.

- one call per target, straight through: a transport error (`xfer.h`) ends
  the call with that error and the session tries the next target; no field
  cycle and no re-activation;
- the scan lists `MIMC_PROTOCOL_MF_PLUS` for an ISO-DEP target whose raw
  GET_VERSION is a Plus version, probed after the MIFARE DESFire probe and before
  Type 4, and only when DESFire did not answer (`skip_after_desfire`); the
  scan has no ATS fallback (only a read has one), so a Plus card that refuses
  GET_VERSION is listed as Type 4 or ISO 14443-4A;
- a Type 2 target with SAK `08`/`18` gets one GET_VERSION frame: a Plus
  version labels it SL1, otherwise the MIFARE Ultralight probe runs;
- a key row whose proof the card rejected (it took the key block, then
  refused the key) is dropped from the session's copy of the keys, so it is
  sent to one target per session; a card without that key block leaves the
  row for the next card;
- no write row: `mimc_nfcs_writable()` and `mimc_nfcs_write()` refuse a Plus
  card (`-ENOTSUP`, `UNSUPPORTED`) before any command, in every build.

`mimc/tests/nfcs_mf_plus` runs it against `tests/common/mf_plus_card` as a card
model on zephyr-nfc-stack's emulated ST25R3916B or PN7160 (`tests/common/nfcs_card`).

The card (a build with `CONFIG_MIMC_MF_PLUS_EMULATION` and
`CONFIG_NFC_STACK_CE_APDU`): `mimc_nfcs_listen_profile_opts()`
(`protocols/mimc_protocol_nfcs.h`) hosts an SL3 model as the stack's APDU card of
type A (`mimc_nfcs_emul.c`), its listener begun with the rows of
`struct mimc_nfcs_listen_opts` at `MIMC_LEVEL_APDU`, so the stack hands the
listener each Plus command as it is. The identity (UID, ATQA, SAK with the
ISO-DEP bit) is the model's; the TA(1) and the historical bytes of the model's
ATS are handed to the stack, so a reader that tells a Plus card by its ATS
historical bytes sees the model's; T0 (the FSCI), TB(1) and TC(1) are the stack's
(on a controller the controller's), and GET_VERSION answers the
model's. The rows are borrowed until `mimc_nfcs_listen_stopped()`, which puts a
reader's verified write back into the card model (`dirty`) and wipes the
listener's context, as it is also after a refused begin. A card with no usable
row, SL1, SL2 or a build without the symbol has no profile (`-ENOTSUP`); the
call without options (`mimc_nfcs_listen_profile()`) is that refusal for a Plus
card. `mimc_nfcs_listens()` says "a row exists": true for Plus in such a build,
so `mimc_protocol_supported()` answers true for Plus in the listen role while
`mimc_listener_start()`, which has no keys, answers `-ENOTSUP`;
`mimc_listener_start_auth()` takes them.

## `.nfc` keys
After the 3A and 4A sections: the Flipper Zero firmware's `Version` (28 bytes), `Card Type`,
`Security Level`, `Memory Size`, then the read state as `Blocks read` and
`Read bitmap` (32 bytes). No key material is written. A build with
`MIMC_MF_PLUS_EMULATION` also writes `Blocks data`: one streamed hex value of
`blocks_total × 16` B, omitted when `blocks_total` is 0. The default build
skips that key, so a default file loads in the gated build with a zero block
store; a gated file is readable by the default build (the extra key is
skipped). A file missing one of the four Flipper keys is `-EBADMSG` at its
line; the two read-state keys are optional (zero when absent) but must agree
with each other and stay inside `blocks_total`. `Security Level` accepts
`SL0`..`SL3` and `Unknown`; the load and save strings are identical. The
protocol key `Version` is not the file-header key; the device parser passes it
to this loader for a Plus card.

## Design notes
- The SL3 codec does not reuse `mimc_ev2`: MFP derives its own Kenc/Kmac and
  its MAC/IV layouts, and no published AN10922 SV applies.
- Block data is gated, not default: a 4K array (4096 B) does not fit the
  1104 B `union mimc_protocol_data` member, so only a build that emulates pays
  for it and the default model stays bitmap-only.
- At the APDU level the Plus commands are whole messages that the stack hands
  over as they are, whatever their bytes; the 4A filter passes them on and
  does not read them as ISO 7816 commands.
- SL1/SL2 are not emulated. The listener refuses them `-ENOTSUP` rather than
  serving a plain or Crypto1 path it does not implement.
