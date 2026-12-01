<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MIFARE Plus

Directory: mimc/src/protocols/mf_plus. Public model: mimc/include/mimc/protocols/mf_plus.h.
Parent: ISO 14443-4A. Default: **off** (`CONFIG_MIMC_MF_PLUS=n`). Emulation and the write row
need a second option, `CONFIG_MIMC_MF_PLUS_EMULATION`.

Scope in one line: security level 3 (SL3) with AES sector keys the user saved. An SL1 card is
only labelled; its data is a Classic card's.

## Data model

`struct mf_plus_data` (mimc/include/mimc/protocols/mf_plus.h:89): the 4A identity,
`version[28]`, `type` (PLUS, EV1, EV2, S, SE, X, unknown), `size` (1K, 2K, 4K, unknown), `sl`,
`blocks_total` (64, 128 or 256), `blocks_read`, and `read_bitmap[32]`. With the emulation option
it also holds `blocks[256][16]`, which grows the card struct to about 4.2 KB.

The code only ever produces SL3 or SL1. SL0 and SL2 can appear only by loading a file.

File keys (mimc/src/protocols/mf_plus/mf_plus_file.c:163, :321): the 3A and 4A keys, then
`Version`, `Card Type`, `Security Level`, `Memory Size`, optional `Blocks read` and `Read
bitmap`, and with the emulation option `Blocks data` (one long streamed line). No key material
is ever written to the file.

## Detection

- **Scan:** the Plus probe is second on an ISO-DEP target, after MIFARE DESFire and skipped when
  DESFire answered. It runs the GET_VERSION chain (0x60, then 0xAF) and accepts a Plus-family
  version (mimc/src/protocols/mf_plus/mf_plus_nfcs.c:180, mimc/src/protocols/mf_plus/mf_plus.c:92).
  A Plus verdict skips the EMV and Aliro probes.
- **Inside a read or write** (`identify`, mimc/src/protocols/mf_plus/mf_plus_nfcs.c:162): the
  version gives EV1, EV2 or plain Plus and the size. If GET_VERSION is refused, the ATS
  historical bytes are compared with two known patterns to tell S, X and SE
  (mimc/src/protocols/mf_plus/mf_plus_rules.c:85).
- **SL1 label:** a Type 2 target with SAK 0x08 or 0x18 is sent one raw GET_VERSION frame; a
  Plus-family answer labels the card "Plus at SL1"
  (mimc/src/protocols/mimc_protocol_nfcs.c:359-371). With Classic built this branch is reached
  only when the Classic-by-SAK rule did not already claim the card. See
  [code review](code-review.md) F-25.

## READ (SL3)

`mf_plus_nfcs_read()` (mimc/src/protocols/mf_plus/mf_plus_nfcs.c:350), on the runner, one call
per target, no re-activation. Commands are whole raw Plus frames sent as ISO-DEP messages
through the stack; they are not 0x90-wrapped. The first reply byte is the Plus status.

```text
identify
for each saved key row (block 0x4000 + 2*sector + key type):
   authenticate                                                  (:240, :203)
      0x70 + key block          -> card: E(key, RndB)
      0x72 + E(key, RndA||RndB') -> card: E(TI || RndA' || caps)
      check RndA'; derive Kenc and Kmac; counters = 0; wipe the key
      a rejected proof marks the row "refused": not sent again this session
   read the sector's blocks                                      (:286, :334)
      0x31 block + CMAC-8 over (command, read counter, TI, header)
      reply: status + ciphertext(16) + MAC(8); MAC verified, constant-time
      decrypt; mark the block in the bitmap; advance the read counter
```

Random numbers come from the cryptographic source (`sys_csrand_get`, :126). The scheme is the
Plus "EV0" secure messaging with its own key derivation; `mimc_ev2` is not used.

**What is stored:** type, size, SL3, version, the bitmap and `blocks_read`. The decrypted block
bytes are verified; in the emulation build they are kept in the block store (and so in the file),
so a card read in the field can be emulated; in other builds they are discarded
(mimc/src/protocols/mf_plus/mf_plus_nfcs.c:334-347). See [code review](code-review.md) F-05.

A sector with no saved key is not read. An error status on a block ends that sector only. A bad
MAC is `-EBADMSG`. A transport error ends the call.

## WRITE

`mf_plus_nfcs_write()` (mimc/src/protocols/mf_plus/mf_plus_nfcs.c:629) and
`mf_plus_nfcs_write_card()` (:688, emulation build).

- Pre-flight (:559): the range is inside the card, starts at block 1 or later, and every sector
  with a data block in it has a saved key row (either key type); the source UID equals the
  card's.
- Per key row: authenticate, then per data block: encrypt with the write IV, send 0xA1 with a
  MAC, verify the reply MAC, read the block back encrypted and compare (:431, :472).
- Block 0 and sector trailers are never written.
- Status mapping in mimc/src/protocols/mf_plus/mf_plus_rules.c:280.

**Reachability:** Plus is not writable. `mimc_protocol_writable()` and `mimc_writer_check()` say
so (mimc/src/protocols/mimc_protocol_write.c:17, mimc/src/l3/mimc_writer.c:41), and
`mimc_writer_start()` refuses Plus in every build. See [code review](code-review.md) F-25.

## EMULATE

Needs `CONFIG_MIMC_MF_PLUS_EMULATION` and the stack's APDU card. Unlike DESFire, the Plus
listener **does** get keys in the product: `mimc_listener_start_auth()` takes key rows, the
listen session copies them (mimc/src/l3/mimc_nfcs_listen.c:191), and the host starts the
listener with them (mimc/src/protocols/mimc_nfcs_emul.c:636). The replay service looks the rows
up for the caller (mimc/src/svc/mimc_svc_replay.c:60).

Begin refuses (mimc/src/protocols/mf_plus/mf_plus_listener.c:460): no usable key row; a model
that is not SL3; an unknown size.

| Command | Behaviour |
|---|---|
| 0x60 / 0xAF GET_VERSION | from the model |
| 0x70 first authentication | needs a row for that key block |
| 0x72 second part | verifies, derives session keys, draws TI |
| 0x76 following authentication | needs an open session; keeps TI and counters |
| 0x31 READ | one block; command MAC verified; data enciphered and MACed |
| 0xA1 WRITE | one block; never block 0 or a trailer; MAC verified; decrypted into the model; dirty |
| other | "command not supported" |

State: IDLE -> first authentication -> AUTHED; from AUTHED a following authentication returns
to AUTHED. Any error status, activation, halt or field-off wipes the session and returns to
IDLE.

The ATS is handed over as for every type A ISO-DEP card: TA(1), historical bytes, FSCI and
TB(1) from the presented ATS, the rest the stack's (see [isodep-type4](isodep-type4.md)).

Not emulated: SL1, SL2, master and configuration keys, proximity check, value commands,
multi-block commands.

The block data of an emulated card can only come from a `Blocks data` line of a file, because a
live read stores none.

## Per-radio

Radio-neutral code. Read on ST25R and PN7160; emulation on any radio with the APDU card of type
A.

## Kconfig

| Symbol | Default | Meaning |
|---|---|---|
| `MIMC_MF_PLUS` | n | the family; needs an entropy source |
| `MIMC_MF_PLUS_KEYS_MAX` | 32 | key rows per session |
| `MIMC_MF_PLUS_EMULATION` | n | block store, listener, `Blocks data`, the write row |

## Tests

mimc/tests/nfcs_mf_plus: a scripted SL3 card with its own codec; known-answer tests for the
command layer; the listener as the stack's APDU card.
