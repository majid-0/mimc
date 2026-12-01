# protocols/iso15693_3 defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_ISO15693_3` | y | 0 B in the library (model and contexts are caller-owned) | ISO15693-3 inventory and block reads. |
| `MIMC_ISO15693_3_DATA_MAX` | 512 (range 32..8192) | DATA_MAX B in the model | A larger tag is partial (`blocks_read < block_count`). 512 B holds an 80 x 4 SLIX2 (320 B) and keeps the model under the union size (1104 B, "Union rule"). The DK sets 8192 (8 KB of card data). |
| `MIMC_ISO15693_3_EMULATION` | n | 0 B off; on: the ISO 15693-3 and SLIX listeners and one NFC-V profile | No radio of the pinned stack listens on NFC-V: the listeners are built for the tests that run them and for a radio that will. |
| `MIMC_ISO15693_3_MAX_BLOCKS` | 128 (range 8..256) | one security-status byte per block | The DK sets 256. |

## Fixed values
| Name | Value | Why |
|---|---|---|
| `ISO15693_3_REQ_MAX` | 127 B | No V command over 127 decoded bytes (CRC included); the listener's `rx_data` is exactly this size |
| `ISO15693_3_READ_CHUNK_MAX` | 128 B | READ MULTIPLE BLOCKS asks for at most 128 data bytes |
| `ISO15693_3_FWT_FRAME_MS` | 5 | t1 = 4320/fc (about 319 us) plus the air time, which the backend adds |
| `ISO15693_3_FRAME_REPLY_MS` | 50 | At FRAME the chip hands the frame over complete, so the wait covers the whole reply: 131 B (flags, 128 data, CRC16) = 1048 bit at 26.48 kbit/s = 39.6 ms, plus SOF/EOF and t1, plus the 5 ms floor, rounded up. The backend adds its 20 ms margin: 70 ms in all. Hardware status: `docs/hardware/SUPPORT.md` |
| `ISO15693_3_BLOCK_SIZE_MAX` | 32 | the 5-bit block size field of GET SYSTEM INFO |
| `ISO15693_3_NFCS_READ_MAX` | 64 B | most data bytes one read asks for on zephyr-nfc-stack: the window of the stack's own Type 5 layer, inside the 127 bytes of NFC-V frame (CRC included) the emulated ST25R3916 holds. Sets the chunk of READ MULTIPLE (64 / block size blocks) and of the security status (64 blocks) there |

`.bss` of `iso15693_3_nfcs.c` (builds with `CONFIG_MIMC_NFCS`): one function-local `static` answer buffer of 64 B (the session runner calls one family at a time); a request is built on the stack (13 B command, 65 B answer).

Sizes (`sizeof`, qemu_cortex_m3, default config, `test_context_sizes` in `mimc/tests/nfcs_nfcv`):

| Struct | Size | Made of |
|---|---|---|
| `struct iso15693_3_data` | 662 B | UID 8, DSFID/AFI/IC ref and flags, block count/size/read, `data[512]`, `security[128]` |
| `struct iso15693_3_listener` | 340 B | 136 B tx and 127 B rx frame buffers (plus parity bits), gates, card pointer |

RAM formula: model = 22 + DATA_MAX + MAX_BLOCKS (approximately); the 8 KB DK card
(DATA_MAX 8192, MAX_BLOCKS 256) is about 8.5 KB, over the 1104 B union size, which is why only the DK conf
sets those (the union rule is a default-config rule).

The family's cases run in `mimc/tests/nfcs_nfcv` on mps2/an385.

The listener has no statics: the caller declares the model, the context and the
session. Stack: the longest local is the 255 B line buffer of `iso15693_3_save`.

## File text size
`ISO15693_3_FILE_TEXT_MAX` (about 700 B + 3 B per data and status byte, for the build's
ceilings: 1.2 KB at defaults) and `ISO15693_3_FILE_TEXT_PARTIAL_MAX` (25.6 KB: a partial
256 x 32 B card is saved whole). A large partial card does not fit the default 6144 B RAM slot
(`-ENOSPC`, old file kept): use the FS backend or a larger `MIMC_STORAGE_RAM_SLOT_SIZE`.
The per-board slot size is set by the product config; nothing here asserts against it.

## Design notes

- `ISO15693_3_REQ_MAX` (127 B) and `ISO15693_3_READ_CHUNK_MAX` (128 B) bound every V command and read.
- `MIMC_ISO15693_3_DATA_MAX` bounds the model; a larger tag is partial (`blocks_read < block_count`).
- `ISO15693_3_FWT_FRAME_MS` is t1 plus the air time, which the backend adds.
- The DK conf raises the data and block ceilings (`DATA_MAX` 8192, `MAX_BLOCKS` 256) for 8 KB cards.
