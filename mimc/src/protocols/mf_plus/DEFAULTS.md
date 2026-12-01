# protocols/mf_plus defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_MF_PLUS` | n (depends on `MIMC_ISO14443_4A`) | 0 B in the library (the model and the contexts are caller-owned) | MIFARE Plus card model, `.nfc` I/O, the SL3 reader and the SL3 block writer. Emulation is the opt-in below; without it a listen start returns `-ENOTSUP`. |
| `MIMC_MF_PLUS_KEYS_MAX` | 32 | 32 × 30 B in `mimc_l3_poll_creds` when a Plus session is prepared (one row is copied per read) | One row is one sector key block (0x4000 + sector × 2 + key type). 32 covers a 2K card's 32 sectors and the first 128 blocks of a 4K card; the reader sends at most one authentication per row, on its own sector. |
| `MIMC_MF_PLUS_EMULATION` | n (depends on `MIMC_MF_PLUS`) | +4096 B in every `struct mf_plus_data` (the 256 × 16 B block store) and +644 B in `struct mf_plus_listener`; the RAM storage slot default rises from 6144 to 16384 B | Adds the SL3 listener (GET_VERSION, first/following authentication, encrypted READ 0x31 and WRITE 0xA1) and stores the block bytes. Only a build that serves the card pays for them. |

Sizes at the defaults: `struct mf_plus_data` 114 B (the 4A identity, 28-byte
GET_VERSION, type/size/SL, `blocks_total`, `blocks_read`, a 32-byte bitmap),
`struct mf_plus_listener` 1608 B (the 4A listener and the card pointer; it refuses every
session). `.bss` budget: 0 B (the caller declares the model and the contexts).
The model fits `union mimc_protocol_data` at the MIFARE Ultralight size.

With `MIMC_MF_PLUS_EMULATION=y`: `struct mf_plus_data` 4210 B (the 114 B
model plus 4096 B of blocks), `union mimc_protocol_data` 4216 B, `struct
mimc_card` 4224 B, `struct mf_plus_listener` 2252 B (the 4A listener, three AES
schedules, randoms/TI, counters, the key array pointer and the 33-byte status
buffer). `mimc_device.c` asserts the block store is present and fits the union;
`mimc/tests/storage_ram` `test_mf_plus_emulation_sizes_and_roundtrip` pins these
numbers. The L3 listener union grows to the Plus member; `l3/DEFAULTS.md`
records it.

Stack: the deepest frame is under 192 B; the AES schedules and session state
live in the caller-owned `struct mf_plus_nfcs` or listener context. The listener answers one
block per command, so no 4 KB frame or buffer is on its stack.

The default read stores no block data: it verifies each authenticated READ and
sets one bit in `read_bitmap`. The `.nfc` writer saves that state as `Blocks
read` and `Read bitmap`, so a saved read reloads `mf_plus_is_equal`. A 4K card is
read on the sectors whose saved keys the file holds; a read with 32 keys
covers 128 of its 256 blocks. That is the "partial at 128" row of the support
matrix.

The emulation build saves the block bytes as one optional `Blocks data` value
(hex, `blocks_total × 16` B). The default build skips that key, so its files
have no block data and still load; a gated build reads both forms (a missing
value leaves the store zero). Keys are never saved. The listener zeroes its
session keys, randoms, TI and counters on an activation, HLTA, a field loss, every
error status and the stop (`mimc_nfcs_listen_stopped()`, which zeroes the whole
context; the stack answers S(DESELECT) itself, so the session ends at the next
activation); the caller's key array is borrowed and never written.

Hosting the card on the stack changed no structure of the model or the
listener (the key rows are borrowed through `struct mimc_nfcs_listen_opts`, two
members of the caller's and no key byte), so the sizes above stand, and
`mimc/tests/storage_ram` still pins the model, union and device sizes; the host's
static session (`mimc_nfcs_emul.c`) already held the union of listeners.
