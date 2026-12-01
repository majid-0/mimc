# protocols/iso14443_3a

## Purpose
L2. ISO/IEC 14443-3 type A: the card model (UID, ATQA, SAK), its `.nfc` loader and the
card-emulation filter. Root protocol: no parent. Logic derived from Flipper
`lib/nfc/protocols/iso14443_3a/` (R2a §B.1–B.5); I/O on `mimc_buf`. The reader side (activation,
anticollision, the frame exchange, HLTA) is the zephyr-nfc-stack's and has no code here.

Headers: public `<mimc/protocols/iso14443_3a.h>` (model); private
`iso14443_3a_file.h` (`.nfc` loader), `iso14443_3a_listener.h`.

Per-function contracts (parameters, ownership, errors, thread) are in the headers
(`<mimc/protocols/iso14443_3a.h>` and the private `iso14443_3a_*.h`).

## Context
`struct iso14443_3a_listener` is declared by the caller (a child embeds it by value). It holds two
`mimc_buf`s of `CONFIG_MIMC_ISO14443_3A_BUF_SIZE` bytes, wired on every call. `listener_begin`
initialises it.

## State machines
### Listener
Needs `MIMC_RADIO_F_LISTEN_HW_ANTICOLL`: the chip answers REQA/WUPA/SDD/SELECT, and `ACTIVATED` means
"SELECT done". Software anticollision in listen mode is out of scope.
```
ACTIVATED          -> ACTIVE, CONTINUE (0)
FIELD_ON, ABORTED  -> CONTINUE (0)
FIELD_OFF          -> IDLE, SLEEP (0)
RX HLTA            -> IDLE, SLEEP (0)     RAW: 50 00 57 CD (CRC checked); FRAME: 50 00
RX other, RAW      -> copy to l->rx; byte-aligned: CRC_A checked and stripped (bad -> -EBADMSG,
                      not delivered); short frame: as received -> 1, payload = &l->rx
RX other, FRAME    -> 1, payload = ev->rx (the chip already checked/stripped CRC_A)
POLLER_READY       -> -EINVAL
send: RAW: byte-aligned tx gets CRC_A appended; short frames as-is. FRAME: as-is. Then
      mimc_emul_send.
```
`ev->rx` is `const` and is never trimmed in place, so the RAW payload is a copy (no const cast,
MISRA 11.8). The child answers with `listener_send`, usually building its reply in `l->tx`.

### Levels vs. listen calls
| level | listener calls |
|---|---|
| RAW | `mimc_emul_send` (CRC_A appended by the listener) |
| FRAME / APDU | `mimc_emul_send` |

## Does not do
- Listen-side software anticollision (needs `LISTEN_HW_ANTICOLL`).
- Bit-oriented anticollision (collisions, NVB other than `20`/`70`): one card in the field.
- ATS/RATS and ISO-DEP blocks: `iso14443_4a`.
- Custom parity (the backend does parity at RAW).
- The `.nfc` header and file I/O: `device/` (`mimc_card_serialize`, the push parser) and `storage/`.

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 15.5 | `iso14443_3a_listener.c` (`on_rx`, `listener_rx`) | Early return on argument/state checks keeps each function flat. | pending project-level approval |

## Design notes

- At RAW the backend generates standard odd parity on transmit and checks it on receive; custom parity is an explicit opt-in.
- The listener context is a caller-owned struct.
- The 3A model is public in `<mimc/protocols/iso14443_3a.h>`; file parsing stays private.
- Strict load: the loader tracks which keys were seen and answers `-EBADMSG` when `UID`, `ATQA` or `SAK` is missing or repeated.
- The long-line hooks: 3A has no long key, so `begin` is `-EMSGSIZE` for its own keys and `-ENOENT` for others.
- The 3A listener buffer holds a full ISO-DEP block plus CRC_A (the 4A listener takes the caps from its listen identity).
- A long `.nfc` line is delivered to the long-line hooks in parts.
