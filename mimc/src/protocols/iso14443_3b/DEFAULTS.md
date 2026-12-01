# protocols/iso14443_3b defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_ISO14443_3B` | y | 0 B in the library (contexts and model are caller-owned) | ISO14443-3B activation. |
| `MIMC_ISO14443_3B_EMULATION` | n | 0 B off; on: the NFC-B frame profile (and the 3B listener without 4B) | No radio of the pinned stack listens at the frame kind of NFC-B: a 3B card, and a 4B card outside a controller, have no profile without it. |
| `MIMC_ISO14443_3B_BUF_SIZE` | 258 with `MIMC_ISO14443_4B`, else 32 (range 16..4098) | one `BUF_SIZE` frame buffer with CRC_B (`rx`) in the listener, plus `BUF_SIZE/8` parity bytes | Holds the ISO-DEP block size plus the two CRC_B bytes when the child is built (`BUF_SIZE >= MIMC_ISO14443_4B_BLOCK_SIZE + 2`, as for 3A). 32 holds the control frames (WUPB 5, ATQB 14, ATTRIB 11, HLTB 7 bytes) and a small exchange. The 16 minimum is the ATQB (14) with nothing to spare. |

## Fixed values

| Constant | Value | Why |
|---|---|---|
| `ISO14443_3B_FWT_FRAME_MS` | 5 | Floor of every host wait of a B reader; the wait after ATTRIB is `mimc_isodep_fwt_us(FWI)` of the ATQB, never less. |
| `ISO14443_3B_LISTENER_TX_LEN` | 16 | The listener's own reply buffer: ATQB 12 + CRC_B 2 = 14 (build-asserted). A child builds longer replies in its own buffer. |

## Context sizes

Measured with `sizeof` on qemu_cortex_m3 at the defaults
(`BUF_SIZE` 258, with 4B on):

| Struct | Size | Made of |
|---|---|---|
| `struct iso14443_3b_listener` | 348 B | 2 x 12 B `struct mimc_buf` + 16 + 2 B reply storage + (258 + 33) B rx copy + state, card pointer, FSDI, padding |
| `struct iso14443_3b_data` | 11 B | PUPI 4, application data 4, protocol info 3 |

At `BUF_SIZE` 32 the same layout is about 92 B (listener), computed, not measured. `.bss` of the library: 0 B (callers declare the
contexts).

## Design notes

- With the 4B child built, `MIMC_ISO14443_3B_BUF_SIZE` holds the ISO-DEP block size plus the two CRC_B bytes.
- `ISO14443_3B_FWT_FRAME_MS` is the floor of every host wait; ATTRIB waits `mimc_isodep_fwt_us(FWI)` of the ATQB, never less.
- The host timeout adds the tech's air time to the RF wait.
