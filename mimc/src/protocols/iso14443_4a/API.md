# protocols/iso14443_4a

## Purpose
L2. ISO/IEC 14443-4 type A (ISO-DEP): the card model (the 3A identity plus the ATS), its `.nfc`
keys and the card-emulation filter (PICC). Child of `iso14443_3a`; parent of
Type 4, MIFARE DESFire, EMV and Aliro, which see only whole APDUs, never a block. The only
module that knows ISO-DEP blocks; the block and ATS/RATS coding is `util/nfc_isodep`.
On the reader side the zephyr-nfc-stack activates the target and runs RATS, the blocks,
chaining both ways, S(WTX) and R(NAK) recovery; the model is filled from the target's ATS by
`protocols/mimc_protocol_nfcs.c`. On the card side, at APDU level the chip does RATS and the
blocks and the listener is a pass-through; at RAW/FRAME the listener runs RATS/ATS, PPS, I/R/S
blocks, chaining both ways, S(WTX) and R(NAK) recovery itself.

Built on `util/nfc_isodep_link`: the block rules (numbering, chaining, S(WTX), R(NAK)
recovery, rules 1-13, the 67 00 answer) live in that I/O-free engine; this module keeps the
RATS/ATS/PPS handling, the model, and the listener's loops around the engine
(`iso14443_4a_listener_rx/_send/_wtx` pass the received block in and transmit what comes back).
The listener context holds a `struct mimc_isodep_picc`.

Written from ISO/IEC 14443-4:2018 (§5.1 RATS, §5.2 ATS, §5.3 PPS, §7.1 block format, §7.5 block
protocol, §8 DESELECT). Behavioural reference only (cited, not copied): Flipper
`lib/nfc/protocols/iso14443_4a/iso14443_4a.c:7-11,91-188` (file keys),
the Flipper Zero firmware's poller (the WTX loop), `lib/nfc/helpers/iso14443_4_layer.c:183-269`
(listener block decode).

Headers: public `<mimc/protocols/iso14443_4a.h>` (model); private `iso14443_4a_file.h`,
`iso14443_4a_listener.h`. Protocol includes only
from `iso14443_3a`, its parent (layer rule R6), plus `util/` and the public type headers
(as MIFARE Ultralight); the listener includes only `protocols/mimc_emul.h` (the listen seam). The
listener reads the radio's caps from the listen identity it was given (`struct mimc_emul_params`,
`caps` once `caps_set`: the host fills it; before that the build's `CONFIG_MIMC_MAX_FRAME`).

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/iso14443_4a.h>` and the private `iso14443_4a_*.h`).

## Contexts
`struct iso14443_4a_listener` is caller-owned (a child embeds it by value); it embeds the 3A
listener context. `listener_begin` initialises a listener. Buffers are wired on every call.

## Frame sizes
FSD/FSC count PCB, CID, NAD, INF **and the two CRC_A bytes**; an I-block carries at most
frame − 3 INF bytes (− 4 with a CID).

| | RAW | FRAME | APDU |
|---|---|---|---|
| link (largest frame the radio moves, CRC included) | `caps.max_frame` | `caps.max_frame + 2` (the chip strips the CRC) | — (the chip chains) |
| FSCI in the ATS we present | `MIN(card FSCI, fsxi_for(MIN(BLOCK_SIZE, link)))` | same | same, with link = `MAX_FRAME + 2` (begin runs before the session) |
| blocks we send | `MIN(peer FSx, link, BLOCK_SIZE)` | same | — |

**Worked example from the isodep-fsd bench case (ISO/IEC 14443-4:2018 §5.2.2 / §7.1; the
"frame = prologue + INF + EDC" reading is the one this table uses; hardware status:
`docs/hardware/SUPPORT.md`):** a phone with FSDI 8 (FSD 256) reading 259 bytes from
the ST25R card (`max_frame` 256, RAW) gets I-blocks of `MIN(256, 256, 256) − 3` = 253 INF bytes,
i.e. **256 bytes on the air with PCB and CRC_A** (the t12 tap's 2048 bits), exactly FSD and the
radio's limit: no frame-size bug. A 256-byte frame lasts ≈ 21.9 ms at 106 kbit/s (128/fc a bit,
9 bits a byte); the backend must wait that long for TXE, which it did not (10 ms), so long
frames were cut on the air.

At RAW/FRAME the listener's FSCI clamp is computed in `begin` with link = `MAX_FRAME` (+ 2 above
RAW) and again at RATS with the session radio's caps. The model's ATS is never changed.

`MIMC_ISO14443_3A_BUF_SIZE` must be ≥ `BLOCK_SIZE + 2` (nothing asserts it at build time).
Every 4A frame is bounded by the FSD/FSC clamp, so raising `MIMC_MAX_FRAME` alone never
makes a 4A frame `-EMSGSIZE` in the 3A buffers.

## Levels
| level | listener |
|---|---|
| RAW | 3A filter strips CRC_A; RATS, PPS, blocks here |
| FRAME | chip strips CRC_A; RATS, PPS, blocks here |
| APDU | the chip answers RATS with `out->ats` (needs `MIMC_RADIO_F_LISTEN_SET_ATS`); RX = one whole C-APDU; `send` = 3A send; `wtx` `-ENOTSUP` |

## State machines
### Listener
```
States: IDLE (3A selected, no RATS), ACTIVE (ATS sent). block_num (PICC) = 1 at RATS (rule B).
3A events: ACTIVATED -> CONTINUE (APDU level: ACTIVE); FIELD_OFF / HLTA -> IDLE, SLEEP;
           FIELD_ON / ABORTED -> CONTINUE.
RAW/FRAME, IDLE:
  RATS -> ATS presented (FSCI clamp with the session caps, TA(1) 80h, TC(1) NAD bit
          cleared), fsd from FSDI (13..15 -> 4096); cid = RATS CID when TC(1) allows
          a CID (else 0); ACTIVE, CONTINUE
          CID (§7.1.2.2): with CID support a block for us carries our CID, or no CID when
          cid is 0; we answer with the CID field iff the block had one
  other -> RESET (a frame before RATS: the reader treats us as a 3A card)
RAW/FRAME, ACTIVE (blocks for another CID, invalid blocks: ignored, CONTINUE):
  PPS before the first block: answered (PPSS) only for 106 kbit/s (no PPS1, or DSI = DRI = 0)
      and PPSS = D0 | cid
  I(n): block_num = n (rule C); a new C-APDU unless a chain is open; INF appended
        (over APDU_MAX: dropped, overflow)
        chaining -> R(ACK, n), CONTINUE
        last, overflow -> R-APDU 67 00 sent, CONTINUE
        last -> return 1, capdu = l->capdu (the child calls send / wtx)
  R(ACK, n): n == block_num -> last block again (rule 11)
             n != block_num and we chain -> block_num ^= 1, next I-block (rule 13)
  R(NAK, n): n == block_num -> last block again (rule 11); else R(ACK) (rule 12)
  S(WTX) after our S(WTX) -> return 1 with the same capdu
  S(DESELECT) -> S(DESELECT) answered, IDLE, SLEEP
send (RAW/FRAME): rapdu copied; I-blocks of MIN(fsd, link, BLOCK) - 3 (- 4 with a CID),
      chained; R(ACK)s fetch the rest
APDU: every RX is a whole C-APDU (return 1); send = 3A send
```

Block numbering as seen in the t12 bench capture (isodep-fsd, 2026-11-17; clause numbers of
ISO/IEC 14443-4:2018 §7.5.3, §7.5.4.3 as this file uses them):
after `02 90 60 00 00 00` / `02 6E 00` the PICC number is 0 and the phone's is 1; the phone then
sends `B3` (R(NAK), 1) every ~130 ms and we answer `A2` (R(ACK), 0). That is rule 12 (number not
ours → R(ACK) with ours), and it is the NFC controller's R(NAK) presence check (Android polls
presence about every 125 ms), not a stuck chain: the phone keeps the tag and simply stopped
reading after the long frame never reached it. Rule 11 (equal number → the last block again,
also inside a chain the reader never ACKed) is pinned on the engine by
`util_isodep_link.test_picc_rnak_retransmits_last_block`.

## Known deviations from ISO/IEC 14443-4
- **Listener reply deadline vs FWI.** The listener answers within the backend's reply
  deadline (ST25R ≈ 4 ms, NFCT 2.5 ms) whatever FWI its ATS advertises (TB(1) of the stored card);
  Automatic listener WTX is not implemented; `iso14443_4a_listener_wtx` is manual (hardware status:
  `docs/hardware/SUPPORT.md`).
- **Bit rates.** The ATS we present carries TA(1) = 80h (106 kbit/s only, both ways)
  when the stored ATS has a TA(1); a stored ATS without TA(1) already means 106 kbit/s only. PPS
  is answered only for 106 kbit/s. The stored model keeps its TA(1).
- **NAD.** The presented TC(1) has its NAD bit cleared (`tc1 & ~0x01`): the listener
  drops NAD blocks, so it must not invite them. The stored model keeps its TC(1).
- No NAD, no S(PARAMETERS).

## Does not do
- Type B (ISO14443-4B), NFC-DEP, multi-card CID management.
- Long `.nfc` keys (no streamed hex).

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `iso14443_4a_listener.c` (`listener_begin`, `on_rats`, `on_block`, `listener_rx`, `listener_send`) | Early return on argument/state checks keeps each function flat (as 3A). | pending project-level approval |

## Design notes

- The listener context is a caller-owned struct.
- The listener can ask the reader for time with `iso14443_4a_listener_wtx` at RAW/FRAME; at APDU it is `-ENOTSUP` because the chip would need an op.
- The block and ATS/RATS codec is the pure `util/nfc_isodep`.
- The listener answers within the backend's reply deadline whatever FWI its ATS advertises.
- The emulated ATS carries TA(1) = 80h (106 kbit/s only) and PPS is answered only for 106 kbit/s.
- FSCI/FSDI 13..15 read as 4096 on receive and are clamped when presented.
- No 4A key is long, so the long-line hook answers `-EMSGSIZE` for a 4A key.
- At APDU level the chip enforces FWT and WTX per block.
- The presented TC(1) has its NAD bit cleared, because the listener drops NAD blocks.
- `MIMC_ISO14443_4A_BLOCK_SIZE` sets FSDI/FSCI; FSD/FSC count PCB, CID, NAD, INF and the two CRC bytes.
- Chaining both ways; `MIMC_ISO14443_4A_WTX_MAX_MS` caps the FWT the model reports (`iso14443_4a_fwt_us`).
- A long `.nfc` line streams through the long-line hooks; 4A has no long key.
- The block rules live in the I/O-free engine `util/nfc_isodep_link`; this module keeps RATS/ATS/PPS and the listener's loops.
- The Zephyr-macro MISRA deviation records this module relies on are signed (DEV-ZEP-013, extended to Rule 10.4).
