# protocols/iso14443_4b

## Purpose
L2. ISO/IEC 14443-4 type B (ISO-DEP): the card model (the 3B identity, nothing more), its `.nfc`
keys and the card-emulation filter (PICC). Child of `iso14443_3b`. The
only B-side module that knows ISO-DEP blocks (the card side; on the reader side the stack runs
them); the block and S(DESELECT) coding is `util/nfc_isodep`
and the block rules (numbering, chaining, S(WTX), R(NAK) recovery, rules 1-13, the 67 00 answer)
are `util/nfc_isodep_link`, the engine type A shares. The CRC_B is the 3B layer's
(`iso14443_3b_listener_rx/_send` strip and append it), so blocks here never carry it.

Listener levels (`listen_levels[B]` RAW | APDU): at RAW the listener runs the block engine here
(the link bound is `max_frame + 2` above RAW, as 4A). At APDU the chip does ATTRIB and runs
ISO-DEP: `begin` gives the chip the ATQB
(`params->atqb`), ACTIVATED opens the session, every RX is one whole C-APDU and `send` one bare
R-APDU; no block engine, no WTX of ours (the chip's).

Written from ISO/IEC 14443-4:2018 (§5.1 activation, §7.1 block format, §7.5 block protocol, §8
DESELECT) and ISO/IEC 14443-3 §7.10 (ATTRIB, in 3B). Behavioural reference only (cited, not
copied): Flipper `lib/nfc/protocols/iso14443_4b/iso14443_4b.c:60-70` (a 4B file is the 3B file),
`lib/nfc/helpers/iso14443_4_layer.c:183-269` (listener block decode).

Headers: public `<mimc/protocols/iso14443_4b.h>` (model); private `iso14443_4b_file.h`,
`iso14443_4b_listener.h` (the stack reader's header is described under "Reader on zephyr-nfc-stack"). The model and the listener include only their own directory, `iso14443_3b`
(its parent, layer rule R6), `util/` and the public type headers (the listener: only
`protocols/mimc_emul.h`). **Radio caps:** the listener reads `caps.max_frame` from the listen
identity it was given (`struct mimc_emul_params`, once `caps_set`, else `CONFIG_MIMC_MAX_FRAME`),
as 4A does. On zephyr-nfc-stack the host
(`mimc_nfcs_emul.c`) sets it to the stack's frame buffer, `CONFIG_NFC_STACK_CE_FRAME_MAX`, plus
the CRC_B.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/iso14443_4b.h>` and the private `iso14443_4b_*.h`).

## Contexts
A listener with no child ("alone") answers every C-APDU `6D 00`: that is the device layer's
job through `iso14443_4b_listener_send`; this module has no such default.

`struct iso14443_4b_listener` embeds its 3B context by value and
is declared by the caller; `listener_begin`
initialises it. Buffers are wired on every call. Sizes: `DEFAULTS.md`.

## State machines
### Listener
```
States: IDLE, ACTIVE. Driven by the 3B listener: ATTRIB answered (3B state ACTIVE) -> ACTIVE,
fsd = fsx(FSDI from ATTRIB, at most 8), radio_frame = session caps.max_frame, block_num (PICC)
= 1 (rule B), CONTINUE. 3B FIELD_OFF / HLTB -> IDLE.
ACTIVE, a CRC_B-checked block: the engine (iso14443_4a_listener API.md "RAW/FRAME, ACTIVE"):
  I(n) chained -> R(ACK); last -> return 1 (capdu); over APDU_MAX -> ACKed to its end, then 67 00
  R(ACK)/R(NAK) -> next / last block (rules 11-13); invalid blocks ignored
  S(DESELECT) -> answered; IDLE and the 3B listener goes to HALT (writes l->iso.state): REQB and
      ATTRIB are silent, only WUPB wakes the card (then ATTRIB again). CONTINUE
send: rapdu copied; I-blocks of MIN(fsd, radio_frame, BLOCK_SIZE) - 3 INF bytes, chained
```
No CID is used (ATTRIB answers `MBLI|CID` = `00`; `cid_supported` stays false), no NAD (a block with
the NAD bit is invalid and ignored). S(WTX) from the PICC is not offered (no `listener_wtx`).

## Reader on zephyr-nfc-stack
`iso14443_4b_nfcs.c` reads an ISO-DEP target the stack activated with NFC-B, over `struct mimc_nfcs_io` and the public stack headers only. ATTRIB (with the stack's frame size), the block protocol, S(WTX), R(NAK) recovery and S(DESELECT) are the stack's. `iso14443_4b_nfcs_model` gives the 3B model of the SENSB_RES (`iso14443_3b_nfcs_model`) and applies two checks: a protocol info without ISO-DEP is `-ENODEV`, an ATTRIB Response (when the target has one) with a CID other than 0 is `-EBADMSG`. `iso14443_4b_nfcs_apdu` sends one command APDU through the stack's exchange and returns the response of any length, empty included; a command over the target's `max_xfer` is `-EMSGSIZE` before anything is sent, the exchange's errors are returned as they are. No frame or response buffer of this module: the caller's.

## Listener on zephyr-nfc-stack
A 4B card is two profiles of the stack, and the radio decides (`mimc_nfcs_emul.c`;
`struct mimc_nfcs_listen_opts` `iso_dep_b`, which the listen session sets from `mimc_radio_caps()`).
**On a controller** (an NCI controller, the PN7160: caps state listen on NFC-B at APDU) it is the
stack's ISO-DEP card on NFC-B, `NFCS_CE_APDU_B_DEFINE`, with the listener begun at `MIMC_LEVEL_APDU`:
the controller answers ALLB_REQ, SENSB_REQ and ATTRIB and runs ISO-DEP (the blocks, chaining,
S(WTX) and S(DESELECT) are the controller's), each whole C-APDU reaches the listener as one RX event
after the ACTIVATED the controller's ATTRIB gives, and its R-APDU goes back whole (no PCB, no CRC_B).
Of the SENSB_RES the NFCID0 and the application data are the model's PUPI and application data (the
profile's, ce.h "Controller"), and the protocol info is stated as below; the controller takes of it
the bit rate byte, Protocol_Type b1, FWI, b3 of ADC and the DID bit of FO, and builds FSCI, the
minimum TR2B, the NAD bit and b4 of ADC itself, so a reader sees the controller's FSCI, not the
model's. **On every other radio**, in a build with `CONFIG_MIMC_ISO14443_3B_EMULATION` (without it
the card has no profile there, `-ENOTSUP`), it is the stack's frame kind of NFC-B (`NFCS_CE_FRAME_B_DEFINE`,
as 3B), begun at RAW: the radio answers the detection from the model's PUPI and
application data, every frame after it reaches the listener with its CRC_B put back, and the
listener runs the block protocol itself (chaining, R(ACK), R(NAK), S(DESELECT)); its reply goes out
without the CRC_B. On a radio of rf.h the stack answers `-ENOTSUP` for the ISO-DEP kind, and no radio
of rf.h takes the frame kind of NFC-B today. A C-APDU the 3B filter's buffer
(`CONFIG_MIMC_ISO14443_3B_BUF_SIZE`) cannot hold is dropped (no answer) at the APDU level. A 3B card
is the frame kind only and has no profile a controller serves. A model whose protocol info offers no
ISO-DEP has no profile on either kind (`-EINVAL`). The protocol info of the SENSB_RES is the model's,
given to the stack
with the PUPI and the application data (`struct nfcs_listen_b`, three bytes, before the start), so
a reader sees ISO-DEP. It is the three bytes of the listener's ATQB but for what the stack's card
cannot keep, with these differences: byte 1 keeps only b8, so 106 kbit/s only; the FSCI of byte 2
is at most the frame the stack's frame kind takes (the smaller stored code is as stored); the NAD and
CID bits (b2, b1) of FO in byte 3 are clear, as the listener takes neither; FWI, ADC and the
Protocol_Type are as stored. The frame size the listener builds its blocks for is the host's: the
stack's frame buffer, `CONFIG_NFC_STACK_CE_FRAME_MAX`, plus the CRC_B, put in the listen identity, and
the FSCI is clamped to the same bound (at the APDU level the bound is the controller's). On a radio
of rf.h `mimc_listener_start()` passes the stack's `-ENOTSUP` for a 4B card.

## Known deviations from ISO/IEC 14443-4
- **Bit rates.** ATTRIB never negotiates above 106 kbit/s (3B).
- **DESELECT means HALT.** After S(DESELECT) the card is in HALT (ISO/IEC 14443-4 §8), so
  the listener needs a WUPB before a new ATTRIB. This follows ISO/IEC
  14443-4 §8 (the standard's text was not consulted; hardware status: `docs/hardware/SUPPORT.md`).
- **FSC codes 9..15.** Read as 256 (RFU in ISO/IEC 14443-3 §7.9), not as the type A table.
- No CID, no NAD, no S(PARAMETERS).

## Does not do
- Higher bit rates, CID/NAD, extended ATQB, multiple cards, S(WTX) from the listener.
- Long `.nfc` keys (the 3B hooks accept none).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `iso14443_4b_listener.c` (`listener_begin`, `listener_rx`, `listener_send`) | Early return on argument/state checks keeps each function flat (as 4A). | pending project-level approval |

## Design notes

- The listener context is a caller-owned struct.
- At APDU level the chip enforces FWT and WTX per block.
- The block rules are the I/O-free engine `util/nfc_isodep_link`, shared with 4A.
- The 4B scope: ISO-DEP over type B, ATTRIB never above 106 kbit/s, and a listener with no child answers `6D 00`.
- The Zephyr-macro MISRA deviation records this module relies on are signed (DEV-ZEP-013, extended to Rule 10.4).
- A chip radio runs ISO-DEP itself at APDU, so the listener receives whole C-APDUs.
- At APDU the chip does ATTRIB and the ISO-DEP blocks.
