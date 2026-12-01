# protocols/aliro defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_ALIRO` | y (depends on `MIMC_ISO14443_4A`) | 0 B in the library (contexts and model are caller-owned) | Read model and replay only, child of ISO14443-4A. |
| `MIMC_ALIRO_TRANSCRIPT_MAX` | 512 (range 128..2048; **usable ≤ 604 for the union, ≤ 1237 for the RAM slot**, below) | TRANSCRIPT_MAX B in each `struct aliro_data` | Holds SELECT R-APDU ‖ AUTH0 C-APDU (135 B) ‖ AUTH0 R-APDU; the fixture's is 229 B. Longer exchanges keep the first TRANSCRIPT_MAX bytes (partial, not an error): tested at the qemu defaults (200 + 135 + 257 = 592 B, `test_aliro_transcript_is_cut_at_its_cap`) and with a 600 B AUTH0 response in `mimc.nfcs_apps.apdu_1024`. |

Fixed sizes (`<mimc/protocols/aliro.h>`, not Kconfig):
- `ALIRO_FCI_MAX` is 128 B, for the stored SELECT response. Aliro 1.0 Table 10-2 allows up to
  256 B. A longer response keeps its first 126 B and its status word.
- `ALIRO_AUTH0_MAX` is 160 B, for the stored AUTH0 command (135 B) and response (69 B plus any
  `B2`/unknown TLVs). A longer response keeps its first 158 B and its SW.

**TRANSCRIPT_MAX limits, both measured at the defaults:**
- **Union.** `struct aliro_data` is 500 + TRANSCRIPT_MAX bytes (1012 at 512). It stays within
  `struct mf_ultralight_data` (1104 B), so `union mimc_protocol_data` does not grow, only
  while TRANSCRIPT_MAX ≤ 604. Above that the union grows. That is allowed, but no longer free;
  `test_model_fits_union_at_defaults` pins the default case, and the union assert decides.
- **RAM storage slot.** `ALIRO_FILE_TEXT_MAX` = 2432 + 3 × TRANSCRIPT_MAX fits
  `MIMC_STORAGE_RAM_SLOT_SIZE` 6144 only while TRANSCRIPT_MAX ≤ 1237. This is build-asserted in
  `aliro_file.c` (when the RAM backend is on), so a raised value fails the build instead of a save.

Sizes at the defaults (TRANSCRIPT_MAX 512, 4A APDU_MAX 261, BLOCK_SIZE 256), measured with
`sizeof` on qemu_cortex_m3 (`mimc/tests/nfcs_apps`, `test_model_fits_union_at_defaults`):

| Struct | Size | Made of |
|---|---|---|
| `struct aliro_data` | 1012 B | 4A data 47 B + 128 + 160 + 160 + 512 + lengths. Under `struct mf_ultralight_data` (1104 B), so `union mimc_protocol_data` does not grow. |
| `struct aliro_listener` | 1924 B | 4A listener 1608 B + reply APDU_MAX 261 B (+ 33 B parity) + `mimc_buf` + state; the card model is borrowed |

`.bss` budget at default config: 0 B (the caller declares the contexts and the model). With
`MIMC_NFCS` on, the scan's probe keeps one `struct aliro_nfcs` (`aliro_nfcs.h`) as a function-local
static: 135 B (`ALIRO_NFCS_TX_MAX`, the AUTH0 command) + `MIMC_ISO14443_4A_APDU_MAX` (261) = 396 B.
The read takes its own from the caller.

Stack:
- The AUTH0 builder keeps a 129 B body.
- `aliro_load_line_req` keeps a 128 B decode buffer, so a refused line leaves the model unchanged.
- No recursion: the TLV walk is iterative.

`ALIRO_FILE_TEXT_MAX` (`aliro_file.h`) = 1024 + 3 × (128 + 160 + 160 + TRANSCRIPT_MAX) + 64:
- It is 3968 B at the defaults.
- The largest card (10-byte UID, 32-byte ATS, every value full) saves to 3440 B
  (`test_file_text_max_bounds_largest_card`).
- It is build-asserted ≤ `MIMC_STORAGE_RAM_SLOT_SIZE` (6144) in `aliro_file.c`. The device model's
  text bound (`mimc_device_text_max.h`) includes it.

## Design notes

- The library holds the Aliro read model and replays it; no cryptography is built here, so there is nothing to size beyond the model and the contexts.
- `MIMC_ALIRO_TRANSCRIPT_MAX` bounds the model; a longer exchange keeps its first bytes (partial, not an error) and the model stays within the MIFARE Ultralight union size.
