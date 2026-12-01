# protocols/felica defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_FELICA` | y | 0 B in the library (models and contexts are caller-owned) | FeliCa read without encryption. |
| `MIMC_FELICA_MAX_BLOCKS` | 28 (range 1..64; a Lite card has 28) | 18 B per block (SF1, SF2, 16 data bytes) in each `struct felica_data`: 504 B at 28 | A Lite-S dump (`00..0E`, `80..88`, `90..92`, `A0`). Above 28 buys nothing: the read stops at 28. Below 28 reads a partial Lite card (`truncated`). |
| `MIMC_FELICA_MAX_SYSTEMS` | 2 (range 1..8) | one `struct felica_system` each: 96 B at the defaults (8 B header + areas + services) | Typical cards carry one or two systems. A third system is not read (`truncated`). |
| `MIMC_FELICA_MAX_AREAS` | 4 (range 1..32) | 10 B per area, per system | Per system; more are dropped and counted. |
| `MIMC_FELICA_MAX_SERVICES` | 8 (range 1..64) | 6 B per service, per system | Per system; more are dropped and counted. |
| `MIMC_FELICA_MAX_PUBLIC_BLOCKS` | 16 (range 1..256) | 22 B per block (service code, index, 18 B block) in the model, shared by all systems | Public (attribute bit 0) blocks only; the model is one array, system-major. |

## Fixed values
| Constant | Value | Meaning |
|---|---|---|
| `FELICA_READ_BLOCKS_MAX` | 4 | blocks in one Read Without Encryption |
| `FELICA_FRAME_MAX` | 255 | largest LEN byte; a frame is LEN + 2 (CRC_F) bytes |
| `FELICA_FWT_FRAME_MS` | 5 | floor of every reply wait; the POLL wait is `MAX(2416 + (TSN + 1) × 1208 µs, 5 ms)`; commands wait `MAX(felica_mrt_us(PMm byte, n), 5 ms)` |
| `FELICA_LISTEN_MRT_MIN_US` | 2400 | an MRT byte whose T(n=1) is below it is presented as `0x48` (3625 µs) |

## Sizes
Measured with `sizeof` on qemu_cortex_m3 (`mimc/tests/nfcs_nfcbf`, `test_model_size_at_defaults`):

| Struct | Size | Made of |
|---|---|---|
| `struct felica_data` | 1072 B | IDm 8, PMm 8, workflow, blocks_total/read, `lite[28]` 504, system count, `system[2]` 192, `public_count`, `pub[16]` 352, `truncated`, padding |
| `struct felica_system` | 96 B | 8 B header, `area[4]` 40, `service[8]` 48 |
| `struct felica_listener` | 320 B | model pointer, state, presented PMm, `tx_data[257]` + parity, one `struct mimc_buf` |

**Union bound.** At the defaults `sizeof(struct felica_data)` is 1072 B, under the
1104 B of `struct mf_ultralight_data` (`test_model_size_at_defaults` asserts it for the default
Kconfig): the union grows nothing for FeliCa. The model is
`24 + 18·MAX_BLOCKS + MAX_SYSTEMS·(8 + 10·MAX_AREAS + 6·MAX_SERVICES) + 22·MAX_PUBLIC_BLOCKS` bytes
(rounded up to even); a build that raises a ceiling past the bound grows the union, so the
defaults are what is held to it.

## Stack and flash
No recursion. The largest locals are the listener's `on_read` (64 B of block data + 67 B reply)
and `xchg` in `felica_nfcs.c` (a command of at most 21 B); each step runs one exchange. Not measured
separately: the suites' ztest stack rule (25 % free of 2048 B) passes with the whole chain on
the worker.

Test image RAM (qemu_cortex_m3): 50272 B of 64 KB, 76.71 % (under the 88 % rule).

`.bss` budget at default config: 0 B in the model, loader and listener (the caller declares the model
and the contexts). With `MIMC_NFCS` on, `felica_nfcs.c` keeps one static read state (`struct run`: two
pointers, IDm, PMm and a 255 B answer buffer, about 280 B on a 32-bit target, computed, not measured).

## Design notes

- The model stays within the MIFARE Ultralight union size at the defaults; raising a ceiling past it grows the union.
- FeliCa is read without encryption only.
- The fixed timeout values (`FELICA_FWT_FRAME_MS` and the SENSF wait) are constants, not Kconfig.
