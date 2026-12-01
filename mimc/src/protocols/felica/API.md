# protocols/felica

## Purpose
L2. FeliCa (JIS X 6319-4, NFC Forum Type 3), tech F at RAW: the card model, the `.nfc` line
loader and saver (Flipper data format version 4; versions 1..4 load), the reader and card
emulation. A root protocol (no parent): the listener adds and checks the CRC_F itself (the chip
does not at RAW); the reader runs on the stack, which does. No heap.

**Read and replay only: no authentication, no MAC, no 3DES, no key** (checker R8: the
directory may not include any crypto). The reader sends only the command codes `00` (POLL),
`0C` (Request System Code), `0A` (Search Service Code) and `06` (Read Without Encryption).
A service that needs a key is recorded as not read (Lite: the block's status flags;
Standard: the service is listed, its blocks are absent).

Behavioural reference (cited, not copied): Flipper `lib/nfc/protocols/felica/felica.c`
(workflow rule, IC table, file format), the Flipper Zero firmware's FeliCa poller sources (its internal-helper file,
lines 69-370, and its main file, lines 98-520), and the Flipper Zero firmware's FeliCa listener
(`felica_listener.c:96-716`); the command formats are JIS X 6319-4.

Headers: public `<mimc/protocols/felica.h>` (model, constants, `felica_mrt_us`);
private `felica_frame.h`, `felica_file.h`, `felica_nfcs.h`, `felica_listener.h`.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/felica.h>` and the private `felica_*.h`).

## Model
`struct felica_data` is the card model (fields as in `felica.h`): a Lite dump
(`lite[]`, 18 B per block: SF1, SF2, 16 data bytes) or, for a Standard card, systems with their
areas and services and the public blocks read (`pub[]`, system-major: each system owns a
run of `system[i].public_count` entries). A read past a ceiling (`MIMC_FELICA_MAX_*`) is a
partial card, never an error: the number of dropped items is in `truncated` (saturating),
which is bookkeeping and neither saved nor compared. Key versions the card was not asked for
are `FELICA_KEY_VERSION_UNKNOWN` (`FFFF`); file versions 2 and 3 load with `FFFF` where the
older format did not carry them.

### Read flow
- `POLL` (`06 00 FF FF 01 00`, wait `MAX(2416 + (TSN+1)·1208 µs, 5 ms)`): IDm, PMm. IC type
  from `pmm[1]`. Every later wait is `MAX(felica_mrt_us(PMm byte, n), FELICA_FWT_FRAME_MS)`.
- **Lite / Lite-S** (`F0..F2`): `READ` of service `000B`, the 28 blocks in groups of at most
  `FELICA_READ_BLOCKS_MAX` (4). A group the card refuses is read again one block at a time; a
  refused block is recorded with its status flags and counts in `blocks_total` only.
- **Standard**: `Request System Code` (`0C`); per system a `POLL` with its code (a silent
  system is left empty), `Search Service Code` (`0A`, cursor 0.. until `FFFF`, a ceiling, or 1024
  nodes), then one `READ` per block of each service whose attribute bit 0 is 1 (public), until
  the card answers status flags other than `00 00` or the block ceiling hits. Services that need
  a key are never read.
- **Errors**: an exchange error ends the read with that error as it is, what was read stays: a
  silence is `-ETIMEDOUT` (a system that does not answer its POLL is left empty, and a card that
  does not answer Search Service Code has no services), an answer of another command or card or
  with a wrong length is `-EBADMSG`; a first POLL answered by another IDm than the caller's is
  `-ENODEV`. There is no field cycle and no retry here. Unreadable-card kinds (IC
  `E0`, `E1`, `FF`…) finish with IDm and PMm only and workflow `UNKNOWN`.
- No HALT: the card has none.

### Reader on zephyr-nfc-stack
`felica_nfcs.c` reads an NFC-F Type 3 target the stack found, over `struct mimc_nfcs_io` and the public stack headers only. The stack polls the card and gives its IDm as the target's identifier (`felica_nfcs_idm`). The stack's exchange to an NFC-F target carries a command without its LEN byte and CRC_F and gives the answer the same way (the stack's backends do so, and `stack.h` and `xfer.h` document it), so a command is the code, the IDm (but for POLL) and the parameters, and an answer is the response code, the IDm and the payload; a response code other than the command's plus one, another IDm or a partial last byte is `-EBADMSG`. The flow is the one above: POLL (`00 FF FF 01 00`, answered by the PMm, which sets the workflow; an IDm other than the one the caller set is `-ENODEV`), then the Lite blocks or the Standard systems (Request System Code, a POLL per system, Search Service Code, Read of the public services), the same waits (`MAX(felica_mrt_us(PMm byte, n), FELICA_FWT_FRAME_MS)`), ceilings and partial results. There is no field cycle, no run again after a transport error and no retry after the first silence here; the error returns (`-ETIMEDOUT` for a card that stops answering after it answered the POLL, with what was read kept) and the session takes the next target. Only the codes `00`, `0C`, `0A` and `06` are sent (R8).

### Listener
`begin` fills the listen parameters (tech F, RAW, idm, **pmm_presented**, system code = the
first system or `88B4` for Lite, `uid_len` 0). The presented PMm keeps bytes 0..1 (IC code) and
widens every MRT byte (2..7) whose T(n=1) is under `FELICA_LISTEN_MRT_MIN_US` (2400 µs) to `0x48`
(3625 µs); the model is never changed by it (so a reader sees the presented PMm, not the
model's). When the radio has `MIMC_RADIO_F_LISTEN_HW_ANTICOLL` the chip answers `POLL` from those
parameters (and `ACTIVATED` is raised); otherwise, or for a `POLL` the chip passes up, the
listener answers: system code `FF FF` or one of the card's, any TSN (slot 0), RC `01` adds RD
(LEN `14`), RC `00` does not (LEN `12`). Then:

| Command | Answer |
|---|---|
| `06` Read | Lite: service `0009`/`000B`, blocks by number (a recorded not-read block replays its status flags). Standard: public services only (`A6` for others), a block that was read or `A8`. Up to 4 blocks |
| `08` Write | Lite only: service `0009`, up to 2 blocks, numbers `00..0E`; sets `dirty`. Standard: `A6` |
| `02` Request Service | key versions from the model (`FFFF` unknown; Lite `0000` for `0009`/`000B`) |
| `04` Request Response | mode `00` |
| `0A` Search Service Code | Standard: node `cursor` (area `code end`, service `code`), `FFFF` past the end; Lite: not answered |
| `0C` Request System Code | the systems' codes (Lite: `88B4`) |

A frame with a bad CRC_F or LEN, another IDm, an unknown command or a malformed list is not
answered. Status flags (JIS X 6319-4): SF2 `A1` service count, `A2` block count, `A3` list
order, `A6` service code, `A7` access mode, `A8` block number; SF1 is `FF` for the first three
and the bit of the failing block-list element for the others. Every frame sent obeys the LEN
rule.

### `.nfc` file
Written (data format version 4): `# FeliCa specific data`, `Data format version: 4`, `Manufacture
id`, `Manufacture parameter`, `IC Type`, then Lite (`Blocks total`, `Blocks read`, `Block n`: SF1
SF2 + 16 bytes) or Standard (`System found`; per system `System nn: <code> | Key version <kv> |`,
`Area found`, `Area nnn`, `Service found`, `Service nnn` with the Flipper Zero firmware's attribute text, `Public
blocks read`, `Block nnnn`). **`Directory Tree` is not written**; on load its continuation lines
(no `:`) are skipped by `felica_load_skip_line` until the next key. Load accepts versions 1..4
(version 1 is all Lite regardless of the PMm). A Lite model whose PMm is not a Lite IC code
(possible only through a v1 file) is saved as v4 and reloads by the PMm: a known limit.
`FELICA_FILE_TEXT_MAX` bounds the protocol part (not exact; the device header and types
comment come on top).

**Known limit (replay).** Key versions are not read by the reader (no Request Service), so a card
read by this reader replays Request Service with `FFFF` for every node ("node does not exist").
A reader that probes with Request Service before reading may refuse such a card. The `Services
#xxx-#yyy` line layout was compared with the Flipper Zero firmware's save format and matches.

## Does not do
- Authentication, MAC, 3DES, key handling of any kind; Request Service in the reader; writes in
  the reader; NFC-DEP; FeliCa Link / Plug.
- A multi-slot POLL (TSN > 0 is answered in slot 0).
- Per-system listener IDm (one IDm for every system).

## MISRA deviations
None. `K_USEC`/`K_MSEC` come from Zephyr (DEV-ZEP-013).

## Design notes

- A body line without `:` inside a `Directory Tree` value is skipped by `felica_load_skip_line`, not an error.
- The FeliCa model is public in `<mimc/protocols/felica.h>`; file parsing stays private.
- A transport error is not the card's verdict: the read returns it and the session takes the next target (no field cycle or retry in `felica_nfcs.c`).
- At RAW the listener adds and checks CRC_F; a frame's LEN counts every byte but the CRC_F.
- A FeliCa frame is at most 255 bytes (`FELICA_FRAME_MAX`).
- A build that listens on NFC-F (`CONFIG_NFC_STACK_ST25R3916_LISTEN_F`) must set
  `CONFIG_NFC_STACK_CE_FRAME_MAX` to 256 (build-asserted in `mimc_nfcs_emul.c`): the stack drops an
  answer longer than its frame buffer unsent, and a four-block READ answer is 77 bytes.
- FeliCa scope: Read Without Encryption only, no authentication, no MAC, no key.
- A reply wait is `MAX(felica_mrt_us(PMm byte, n), FELICA_FWT_FRAME_MS)`.
- On the stack, the POLL step is the first exchange after the stack found the target; the IDm the stack gave must be the one the POLL answers with.
