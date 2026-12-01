# protocols/emv defaults

Every buffer is static or caller-owned (no heap). Sizes at the defaults on
`qemu_cortex_m3`, measured by `mimc/tests/nfcs_apps` `test_model_fits_union_at_defaults`.

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_EMV` | y (depends on `MIMC_ISO14443_4A`) | 0 B in the library (no statics); the contexts below are caller-owned | Read model and replay only, child of ISO14443-4A. |
| `MIMC_EMV_MAX_RECORDS` | 4 (range 1..16) | MAX_RECORDS x (RECORD_MAX + 4) in each `struct emv_data` | A typical card has 1-4 records. More records on the card are not read: the read stops at the ceiling with result 0 (a partial card); a file with more is `-ENOTSUP`. |
| `MIMC_EMV_RECORD_MAX` | 128 (range 32..256) | RECORD_MAX B per record slot | A short-form R-APDU holds at most 256 data bytes. A longer record is skipped by the reader; a file with one is `-ENOTSUP`. |

## Caller-owned sizes (defaults)

| Object | Size | Formula |
|---|---|---|
| `struct emv_data` | 1064 B | 4A model + 2 x `EMV_FCI_MAX` (128) + `EMV_AID_MAX` (16) + `EMV_PDOL_MAX` + 2 (66) + `EMV_GPO_MAX` (64) + AIP/AFL (18) + records + view (~60). At the defaults it stays below `struct mf_ultralight_data` (1104 B), so `union mimc_protocol_data` does not grow (tested). |
| `struct emv_listener` | 1924 B | 4A listener + `MIMC_ISO14443_4A_APDU_MAX` (rsp), with parity |
| ".nfc" text | `EMV_FILE_TEXT_MAX` = 3584 B | 512 head + 1332 + MAX_RECORDS x (51 + 3 x RECORD_MAX); a maximal card measures 3546 B (`test_round_trip_long_lines_stream`). Fits `MIMC_STORAGE_RAM_SLOT_SIZE` 6144; `MIMC_DEVICE_FILE_TEXT_MAX` includes it. |

On zephyr-nfc-stack the read's buffers are the caller's `struct emv_nfcs` (`emv_nfcs.h`): 72 B
(`EMV_NFCS_TX_MAX`, the GPO command) + `MIMC_ISO14443_4A_APDU_MAX` (261) = 333 B at the defaults. The
scan's probe keeps one of them as a function-local static, so the module's `.bss` is 333 B when
`MIMC_NFCS` is on; with it off the library holds none.

Fixed sizes in `<mimc/protocols/emv.h>` (not Kconfig): `EMV_FCI_MAX` 128, `EMV_AID_MAX` 16
(ISO/IEC 7816-5), `EMV_GPO_MAX` 64, `EMV_PDOL_MAX` 64, `EMV_AFL_MAX` 16 (four entries),
`EMV_TLV_DEPTH_MAX` 8.

## Design notes

- The library holds the EMV read model and replays it; no cryptography is built here.
- The listener always zeroes the discretionary data of the track tags it replays (tags 57, 9F6B and 56, and all of 9F1F and 9F20); the stored model keeps the original bytes. There is no option to replay them verbatim.
- `MIMC_EMV_MAX_RECORDS` and `MIMC_EMV_RECORD_MAX` bound the model, which stays within the MIFARE Ultralight union size; a card over them is read partially.
