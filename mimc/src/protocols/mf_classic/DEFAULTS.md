# protocols/mf_classic defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_MF_CLASSIC` | y (depends on `MIMC_ISO14443_3A`) | 0 B in the library (contexts and model are caller-owned) | Known-key read of Classic cards. |
| `MIMC_MF_CLASSIC_MAX_BLOCKS` | 64 (range 20..256) | 16 B per block in the model, plus a bit per block | A whole 1K card at the default; a 2K saves 64/128 (partial) at 64 and 128/128 at >=128. The model stays inside the protocol-data union bound. The nRF54LM20 DK sets 256. |
| `MIMC_MF_CLASSIC_KEYS_MAX` | 8 (range 1..32) | 6 B per key in the Classic session's key storage (`mf_classic_nfcs_session.c`) | At most sectors x 2 x keys authentications per read. |
| `MIMC_MF_CLASSIC_NFCS_WRITE` | y (depends on `NFC_STACK`) | 0 B (code only) | The data-block writer on zephyr-nfc-stack radios; off for a read-only image (`samples/classic_bench`), which then holds no write command. |
| `MIMC_MF_CLASSIC_TEST_FIXED_NONCE` | n (depends on `ZTEST`) | 0 B | Test hook: a fixed tag nonce `nt` in the listener (`mf_classic_listener.c`). |

## Sizes (measured with `sizeof`, qemu_cortex_m3, `mimc/tests/nfcs_classic` `test_model_has_no_nonce_field`)

| Struct | Size | Made of |
|---|---|---|
| `struct mf_classic_data` | 1072 B at 64 blocks | 14 B 3A data + type + `blocks_total` (3 B, padded to 4) + `block[64][16]` 1024 B + read bitmap 8 B + `key_a_found`/`key_b_found` 16 B (alignment padding included). Under the 1104 B of the protocol-data union (`test_union_at_defaults_is_ultralight_sized`). 4264 B at 256 blocks. |
| `struct mf_classic_listener` | 680 B | the 3A listener (its tx/rx buffers, unused by the Classic path except the select state) + card pointer, state, blocks, `nt`, value register, cipher state 8 B, `tx_data[18]` + parity |

Stack: no frame buffer larger than 18 B (`MFC_NFCS_FRAME_MAX`) on the worker stack; the listener's
`decrypt_checked` holds two 18 B scratch frames and two 8 B cipher copies. No recursion, no heap.
Fixed values: `MF_CLASSIC_FWT_MS` 5 (every exchange; Classic needs no more); `MF_CLASSIC_SECTORS_MAX` 40.

## Design notes

- `MIMC_MF_CLASSIC_KEYS_MAX` bounds the keys tried per read, so at most sectors x 2 x keys authentications are sent.
- The model holds 16 bytes per block plus a read bitmap and the keys found.
- The nRF54LM20 DK conf raises `MIMC_MF_CLASSIC_MAX_BLOCKS` to 256 (and the ISO15693 ceilings) for larger cards.
