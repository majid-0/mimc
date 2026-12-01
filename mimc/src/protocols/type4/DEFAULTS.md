# protocols/type4 defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_TYPE4` | y (depends on `MIMC_ISO14443_4A`) | 0 B in the library (contexts and model are caller-owned) | NFC Forum Type 4 Tag, child of ISO14443-4A. |
| `MIMC_TYPE4_NDEF_MAX` | 1024 (range 16..32768) | NDEF_MAX B in each `struct type4_data` (the `ndef[]` buffer) | Keeps `union mimc_protocol_data` at the MIFARE Ultralight size (1104 B): `struct type4_data` is 1086 B at the default (asserted by `mimc/tests/nfcs_families` `test_model_fits_the_ultralight_union_size`), so no existing qemu image grows. A longer message is read up to the ceiling (a partial card, `ndef_read < ndef_len`, `READ_SUCCESS`). The DK product conf sets 8192. The file's maximum size advertised in the emulated CC is `NDEF_MAX + 2` (NLEN included), so a phone can write a message of `NDEF_MAX` bytes and the reader reads one back whole. The range top, 32768, is the 15-bit READ BINARY offset (P1 P2): a message is read up to file offset 32767. |

Also in force (other modules): `MIMC_ISO14443_4A_APDU_MAX` (default 261) bounds the emulated MLe
(`APDU_MAX - 2` = 259, extended Le above 256) and MLc (`min(255, APDU_MAX - 5)`), the reader's
answer buffer and chunk Le and the listener's response buffer; it must be >= 17 (a CC read, build-asserted).

Sizes at the defaults (NDEF_MAX 1024, APDU_MAX 261, BLOCK_SIZE 256), measured with `sizeof` on
qemu_cortex_m3 (`mimc/tests/nfcs_families`
`test_model_fits_the_ultralight_union_size`, which prints the model's size only):

| Struct | Size | Made of |
|---|---|---|
| `struct type4_data` | 1086 B | 4A data 47 B + CC values, NLEN, read count (15 B) + `ndef[1024]` |
| `struct type4_listener` | 1924 B | 4A listener 1608 B + response buffer (261 + 33) + 12 B `mimc_buf` + card pointer, state |

`.bss` budget at default config: the three static `struct t4` of `type4_nfcs.c` (detect, read and
write, each a 260 B command buffer, a 261 B answer buffer, 64 B of CC and the decoded CC; the runner
thread's, one call at a time); the caller declares the listener context and the model.

`TX_MAX` (`type4_nfcs.c`) is `5 + TYPE4_MLC_DEFAULT`: an UPDATE BINARY header and one chunk;
`struct type4_data` and the union of the models do not grow with it.

Stack: the reader and writer keep their command and answer buffers in the static `struct t4`, off
the stack; a call otherwise holds a few scalars. No recursion.

`.nfc` text (RAM-storage slot): `TYPE4_FILE_TEXT_MAX(n)` = 505 B + 3 B per message byte + 11 B
per 16-byte line, e.g. 4281 B for a 1024-byte message (a 10-byte UID, a full ATS and a partial
card's `NDEF Length` included).

## Design notes

- The DK product conf raises `MIMC_TYPE4_NDEF_MAX` to 8192.
- `MIMC_TYPE4_NDEF_MAX` keeps `union mimc_protocol_data` at the Ultralight size; a longer message is read up to the ceiling (a partial card).
