# protocols/iso14443_4a defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_ISO14443_4A` | y (depends on `MIMC_ISO14443_3A`) | 0 B in the library (contexts and model are caller-owned) | Parent of Type 4, MIFARE DESFire, EMV and Aliro. |
| `MIMC_ISO14443_4A_BLOCK_SIZE` | 256 (range 19..4096) | BLOCK_SIZE + BLOCK_SIZE/8 per listener (tx) | PCB, CID, NAD, INF and EDC count; 256 is FSDI/FSCI code 8 of ISO/IEC 14443-4 §5.1, what the ST25R and NFCT take at `max_frame` 256. `MIMC_ISO14443_3A_BUF_SIZE` must be ≥ BLOCK_SIZE + 2 (nothing asserts it at build time). |
| `MIMC_ISO14443_4A_APDU_MAX` | 261 (range 7..8191) | 2 × (APDU_MAX + APDU_MAX/8) per listener (C-APDU, R-APDU) | Short C-APDU (4 + Lc byte + 255 + Le) and short R-APDU (256 + SW). |
| `MIMC_ISO14443_4A_WTX_MAX_MS` | 5000 (range 100..60000) | 0 B | Caps the FWT the model reports (`iso14443_4a_fwt_us`) so a card's FWI cannot make a caller wait without bound. |

Context sizes at the defaults (BLOCK_SIZE 256, APDU_MAX 261, 3A BUF_SIZE 258), measured with
`sizeof` on qemu_cortex_m3:

| Struct | Size | Made of |
|---|---|---|
| `struct iso14443_4a_listener` | 1608 B | 3A listener 612 B + 2 × (261 + 33) APDU buffers + (256 + 32) block buffer + presented ATS 32 + 3 × 12 B `mimc_buf` + the block engine `mimc_isodep_picc` 36 B (was 1588 B: +20 B) + state |
| `struct iso14443_4a_data` | 47 B | 3A data 14 B + ATS 32 + `ats_len` |

`.bss` budget at default config: 0 B (the caller declares the contexts and the model).

Moving the block engine to `util/nfc_isodep_link` changed `arm-zephyr-eabi-size` text of the 4A objects:
`iso14443_4a_listener.c.obj`
2505 B -> 2053 B; the engine object is 1674 B (shared with 4B).

Stack: the listener keeps a `struct mimc_isodep_block` (≈ 16 B), a `struct
mimc_isodep_ats` (≈ 16 B) and, in `listener_begin`/RATS, a 4-byte parity array on the worker
stack; no recursion. Measured with a 1000 B echo: card worker 372 B high-water of 4096 B.

Sizing notes:
- **3A buffers vs. `MIMC_MAX_FRAME`.** Every 4A frame is bounded by the FSD/FSC
  clamp `MIN(BLOCK_SIZE, link)`, so raising `MIMC_MAX_FRAME` alone never makes a 4A frame
  `-EMSGSIZE` in the 3A buffers; raising `BLOCK_SIZE` needs `MIMC_ISO14443_3A_BUF_SIZE` ≥
  `BLOCK_SIZE + 2` (nothing asserts it at build time). A 3A-only build that pins a smaller
  `BUF_SIZE` must turn `MIMC_ISO14443_4A` off.
- **APDU level.** `caps.max_frame` bounds the whole APDU. A suite that echoes 1000 B sets
  `MIMC_MAX_FRAME` and `APDU_MAX` to 1024 so the echo fits at every level.

**Context sizes.** The listener (1608 B, 1588 B before the block engine moved out) grew by the
engine state; accepted. Public fields (`fsc`, `fsd`,
`fwt_us`, `cid`, `cid_present`) stay because the tests read them; the listener copies them into the
engine's `cfg` in one function (`sync_cfg`), the 4A fields being authoritative.

## Design notes

- A suite that goes over the 88 % qemu_cortex_m3 RAM limit (`.fsc4096`) runs on mps2/an385.
- `MIMC_ISO14443_4A_BLOCK_SIZE` counts PCB, CID, NAD, INF and EDC; 256 is FSDI/FSCI code 8 of ISO/IEC 14443-4 §5.1.
- `WTX_MAX_MS` caps the FWT the model reports; `RETRIES` is read by no mimc code now.
- The block engine is `util/nfc_isodep_link`; the listener context holds its state, so it grew (listener 1608 B).
