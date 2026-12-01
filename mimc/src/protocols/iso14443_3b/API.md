# protocols/iso14443_3b

## Purpose
L2. ISO/IEC 14443-3 type B: the card model (PUPI, application data, protocol info = the ATQB), the
way the model of a card the reader found is taken (from the stack's SENSB_RES, below) and the
card-emulation filter. Root protocol: no parent; `iso14443_4b` is its child. Re-derived from
ISO/IEC 14443-3 §7; the upstream 3B code is a behaviour reference only. The reader side (WUPB,
ATTRIB, the frame exchange, HLTB, the CRC_B) is the zephyr-nfc-stack's and has no code here. At RAW
there is no hardware anticollision on listen and the listener's CRC_B is this layer's; a chip radio
answers type B itself at APDU (see Levels).

Headers: public `<mimc/protocols/iso14443_3b.h>` (model); private `iso14443_3b_file.h`,
`iso14443_3b_nfcs.h`, `iso14443_3b_listener.h`.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/iso14443_3b.h>` and the private `iso14443_3b_*.h`).

## Constants and contexts
Constants: `ISO14443_3B_FWT_FRAME_MS` 5 (public header; the floor of every host wait of a B
reader). The wait after ATTRIB is `mimc_isodep_fwt_us(FWI of the ATQB)`, floored at it.

`struct iso14443_3b_listener` is declared by the caller (a child embeds it by value).
`listener_begin` initialises it and wires its buffers on every call. Sizes: `DEFAULTS.md`.

## State machines
### Listener (ISO/IEC 14443-3 PICC states)
```
IDLE --REQB/WUPB (AFI ok)--> READY --ATTRIB (our PUPI)--> ACTIVE
HALT <--HLTB (our PUPI, READY only)--  READY      HALT --WUPB (AFI ok)--> READY
REQB/WUPB: 05 AFI PARAM + CRC_B; PARAM bit 3 set = WUPB. AFI 00 matches; else each non-zero
           nibble of the AFI must equal the card's (app_data[0]). REQB in HALT and any
           frame in ACTIVE: no answer. Every slot is answered at once (one card in the field).
           Answer: ATQB 50 PUPI App Proto + CRC_B.
           A non-matching AFI leaves the card in its state (a READY card stays READY; the
           standard may return it to IDLE). Harmless with one card in the field. The state
           changes to READY only when the ATQB was sent (a failed send leaves it as it was).
ATTRIB:    1D PUPI4 param1..4 (>= 9 bytes) for our PUPI in READY: answer 00 + CRC_B; FSDI
           (param2 low nibble) kept in l->fsdi; ACTIVE.
HLTB:      50 PUPI4, READY only: answer 00 + CRC_B; HALT; *cmd = SLEEP.
ACTIVE:    every frame with a valid CRC_B goes to the child (return 1, CRC_B stripped).
FIELD_OFF: IDLE, CONTINUE.   ACTIVATED, FIELD_ON, ABORTED: CONTINUE.
Bad or missing CRC_B (any state): -EBADMSG, not answered, not delivered.
```
`ev->rx` is `const`, so the payload is a copy in `l->rx` (no const cast, MISRA 11.8).

## Model on zephyr-nfc-stack
`iso14443_3b_nfcs.c` takes the model of an NFC-B target the stack found from its SENSB_RES (`nfcs_target_nfcb()`, the ATQB without its first byte), over the public stack headers only: `iso14443_3b_nfcs_model` is the pure part (PUPI, application data and protocol info; the extended byte the stack keeps after them is no part of the model; a SENSB_RES of other than 11 or 12 bytes is `-EBADMSG`, the strict load), `iso14443_3b_nfcs_read` adds the target (`-ENODEV` for another technology). No frame is sent: the stack polls, resolves slots, activates and halts the card, adds and checks the CRC_B.

## Listener on zephyr-nfc-stack
Only in a build with `CONFIG_MIMC_ISO14443_3B_EMULATION` (default n: no radio of the pinned stack
listens at the frame kind of NFC-B); without it a 3B card has no emulation profile. A 3B card is emulated behind the stack's frame kind of NFC-B (`NFCS_CE_FRAME_B_DEFINE`,
`mimc_nfcs_emul.c`): the radio answers REQB/WUPB from the identity the host gives (the model's PUPI,
application data and protocol info, `struct nfcs_listen_b`), and every frame after it reaches the
listener with its CRC_B put back. What a reader of the emulated card sees of the protocol info
differs from the stored card in these bytes (the same three bytes as the listener's ATQB otherwise):
byte 1 (bit rates) keeps only b8, so 106 kbit/s only; the FSCI of byte 2 is at most the frame the
stack's frame kind takes (`CONFIG_NFC_STACK_CE_FRAME_MAX` plus the CRC_B; a smaller stored FSCI is as
stored); the NAD and CID bits (b2, b1) of FO in byte 3 are clear; the Protocol_Type (ISO-DEP or not,
as the model says), FWI and ADC are as stored. No radio of the stack listens on NFC-B today, so
`mimc_listener_start()` passes the stack's `-ENOTSUP` and no reader reads these bytes yet.

## Does not do
- Higher bit rates (ATTRIB bit rate bits are 0), CID/NAD, extended ATQB, multiple slots or slot
  markers (APn), anticollision among several B cards: one card at a time.
- ISO-DEP blocks: `iso14443_4b`.

## Levels
- Listener at `APDU`: see `iso14443_3b_listener_begin`; the chip answers REQB/WUPB from
  `params->atqb`, then ATTRIB, and the filter delivers whole C-APDUs (no CRC_B either way).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `iso14443_3b_listener.c` (`begin`, `on_rx`, `rx`) | Early return on argument/state errors keeps each function flat. | pending project-level approval |

## Design notes

- The listener context is a caller-owned struct.
- Strict load: `UID`, `app data` and `protocol info` must each be seen once, else `-EBADMSG`.
- A listener drops a frame with a bad or missing CRC_B and keeps waiting.
- Type B is RAW only on a RAW radio: the listener adds and checks CRC_B itself and there is no hardware anticollision on listen.
- The 3B model is the ATQB (PUPI, application data, protocol info); the listener answers REQB/WUPB (a single slot), ATTRIB (106 kbit/s both ways, CID 0) and HLTB.
- `ISO14443_3B_FWT_FRAME_MS` is the floor of every host wait of a B reader.
