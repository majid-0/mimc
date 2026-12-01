# protocols/iso14443_4b defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_ISO14443_4B` | y (depends on `MIMC_ISO14443_3B`) | 0 B in the library (contexts and model are caller-owned) | ISO-DEP over type B. |
| `MIMC_ISO14443_4B_BLOCK_SIZE` | 256 (range 19..4096) | BLOCK_SIZE + BLOCK_SIZE/8 per listener (tx) | As the type A value (FSDI/FSCI code 8, the largest type B frame: ATTRIB takes FSDI 0..8, so a larger value only enlarges buffers). Build-asserted (`iso14443_4b_listener.c`): `MIMC_ISO14443_3B_BUF_SIZE` >= BLOCK_SIZE + 2 (as for A). |
| `MIMC_ISO14443_4B_APDU_MAX` | 261 (range 7..8191) | 2 x (APDU_MAX + APDU_MAX/8) - APDU_MAX/8 per listener (C-APDU with parity, R-APDU copy) | Short C-APDU and short R-APDU, as 4A. |
| `MIMC_ISO14443_4B_WTX_MAX_MS` | 5000 (range 100..60000) | 0 B | Caps the FWT the model reports (`iso14443_4b_fwt_us`). |

Fixed values: `ISO14443_4B_FSCI_MAX` 8 (type B frame size codes above it are RFU and read as 256);
ATTRIB FSDI is clamped to the same 8; every wait is floored at `ISO14443_3B_FWT_FRAME_MS` (5 ms);
S(DESELECT) waits 65536/fc (4834 us, floored).

## Context sizes
Measured with `sizeof` on qemu_cortex_m3 at the
defaults (BLOCK_SIZE 256, APDU_MAX 261, 3B `BUF_SIZE` 258):

| Struct | Size | Made of |
|---|---|---|
| `struct iso14443_4b_listener` | 1264 B | 3B listener 348 B + (261 + 33) C-APDU + 261 R-APDU copy + (256 + 32) block buffer + 2 x 12 B `mimc_buf` + the block engine `mimc_isodep_picc` 36 B + state |
| `struct iso14443_4b_data` | 11 B | the 3B data |

`.bss` of the library: 0 B (callers declare the contexts and the model). The shared engine object is
the one 4A uses. Stack: the listener keeps a `struct mimc_isodep_block` on the worker stack
as 4A does; no recursion.

Sizing notes:
- **3B `BUF_SIZE` vs. BLOCK_SIZE.** `MIMC_ISO14443_3B_BUF_SIZE` defaults to 258 when 4B is on;
  raising BLOCK_SIZE needs `BUF_SIZE` >= BLOCK_SIZE + 2, build-asserted. A 3B-only build keeps 32 and
  must turn 4B off.
- **The 1000 B echo.** A suite that echoes 1000 B sets `MIMC_MAX_FRAME` and `MIMC_ISO14443_4B_APDU_MAX` to 1024 so the
  echo (a 1002 B reply) fits; the frames themselves stay <= 256 B (FSD), so 4B chains it.

## Design notes

- The 3B buffers hold a full ISO-DEP block plus CRC_B (`MIMC_ISO14443_3B_BUF_SIZE` >= BLOCK_SIZE + 2).
- `MIMC_ISO14443_4B_WTX_MAX_MS` caps the FWT the model reports, so a card's FWI cannot make a caller wait without bound.
