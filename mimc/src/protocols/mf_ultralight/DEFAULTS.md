# protocols/mf_ultralight defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_MF_ULTRALIGHT` | y (depends on `MIMC_ISO14443_3A` and on a random source: `ENTROPY_HAS_DRIVER` or `TEST_RANDOM_GENERATOR`) | 0 B in the library (model and context are caller-owned) | MIFARE Ultralight C authentication draws RndA (reader) and RndB (listener) from `sys_csrand_get()` (a nonce must be unpredictable). Either dependency guarantees a CSPRNG: with an entropy driver Zephyr's `CSPRNG_GENERATOR_CHOICE` picks the hardware (or PSA) CSPRNG; with only `TEST_RANDOM_GENERATOR` it picks `TEST_CSPRNG_GENERATOR` (sys_rand_get inside, not secure: tests only). Without either, the protocol is not offered rather than failing to link. Test apps set `CONFIG_TEST_RANDOM_GENERATOR=y` and `CONFIG_TEST_CSPRNG_GENERATOR=y` (qemu_cortex_m3 has no entropy driver). A `sys_csrand_get` error fails the UL-C authentication (reader: `-ENODATA` inside the handshake, the read goes on unauthenticated; listener NAK). |
| `MIMC_MF_ULTRALIGHT_I2C_2K` | n | +944 B per `struct mf_ultralight_data` and per `struct mimc_card` (the union is Ultralight-sized), +24 KB of RAM-storage `.bss` at the raised slot default | Opt-in whole-card NTAG I2C 2K (485 pages) and Plus 2K (492). It raises `MAX_PAGES` to 492, `MF_UL_PAGES_LARGEST`/the largest `.nfc` text from 236/5862 B to 492/11494 B, and the RAM slot default from 6144 to 12288 (4 slots incl. staging: 48 KB). Off: a 2K GET_VERSION maps to Origin (first 16 pages), exactly as before; the two type rows do not exist, so a 2K `.nfc` type line is `-ENOTSUP`. Plus 512 is unsupported in both builds (no datasheet page map in this model). |
| `MIMC_MF_ULTRALIGHT_MAX_PAGES` | 256 (range 16..510); 492 and range 492..510 with `MIMC_MF_ULTRALIGHT_I2C_2K` | 4 B per page in each `struct mf_ultralight_data`: 1104 B at 256, 2048 B at 492 | R2a §D.1: 256 holds every type except the 2K pair (NTAG216: 231 pages); the Flipper Zero firmware's 510 would cost ~2.1 KB per model. A larger card is read partially (`pages_read < pages_total`). The 2K option build-asserts 492 pages: a partial 2K read is what it exists to avoid. |

Sizes, measured with `sizeof` on qemu_cortex_m3 (the values are the last measured, default config,
`ISO14443_3A_BUF_SIZE` 64):

| Struct | Size | Made of |
|---|---|---|
| `struct mf_ultralight_data` | 1104 B | 14 B 3A data + type, version 8, signature 32, counters 3 × 4, tearing 3, pages_read/total, auth_attempts, padding (~80 B) + `page[256][4]` (1024 B) |
| `struct mf_ultralight_data` (`MIMC_MF_ULTRALIGHT_I2C_2K`) | 2048 B (mps2/an385, MAX_PAGES 492) | the same ~80 B of fields + `page[492][4]` (1968 B). +944 B per model; the device union grows from 1104 to 2048 B, so every static `struct mimc_card` grows +944 B. |
| `struct mf_ultralight_listener` | 208 B (640 B at `ISO14443_3A_BUF_SIZE` 256) | 172 B `struct iso14443_3a_listener` (its tx and rx buffers: every reply is built in its tx) + card pointer, state, dirty, authenticated, features, pages, composite command and page, NFC-counter flag, RndB and ek(RndB) (8 B each) |

`MIMC_MF_ULTRALIGHT_I2C_2K` (measured on the mps2/an385 test build, -Os): the page
array goes 256 → 492 pages, so `struct mf_ultralight_data` is 2048 B (+944 B) and the
device union (previously Ultralight-sized) is 2048 B. Its `.nfc` text bound is
`MF_UL_FILE_TEXT_MAX(492)` = 11494 B (the fixture is 11186 B), so
`MIMC_STORAGE_RAM_SLOT_SIZE` defaults to 12288 (4 slots incl. staging: 49152 B
of `.bss`, +24576 B). Flash is +159 B of `.text` in the model and the listener (model 1372 →
1439 B, listener 3580 → 3672 B); the loader is unchanged (2599 B).
Off, none of this exists: the two type rows are compiled out and a 2K card is
Origin with 16 pages, as before. Plus 512 stays Origin in both builds.

Listener sizes (both scenarios; the last values measured). The FAST_READ cap follows the 3A buffer: `MF_UL_FAST_READ_MAX_PAGES` =
(`ISO14443_3A_BUF_SIZE` − 2) / 4 = 15 pages at the default 64, 63 at 256. `BUILD_ASSERT`: the
buffer must hold a READ_SIG reply and its CRC_A (34 B), so `ISO14443_3A_BUF_SIZE` 32..33 does
not build with the Ultralight listener.

Listener stack: the UL-C step 2 keeps the key (16 B), ek/dk blocks (24 B) on the stack plus the
`nfc_3des_cbc_*` key schedule; nothing else is larger than a few locals. Measured worker
high-water (`CONFIG_INIT_STACKS`, 4096 B stack, qemu_cortex_m3; the last values): card worker
340 B for a full NTAG216 read, 428 B with UL-C 3DES.

Listener flash (`size`, test build, qemu_cortex_m3): 2895 B text (handler table included), 0 B
data, 0 B bss.

The reader (`mf_ultralight_nfcs.c`) has no frame buffers of its own; the UL AES key schedule (176 B)
is a function-local `static` of `mf_ultralight_nfcs_auth.c`, wiped after each handshake.

Stack (`CONFIG_STACK_USAGE`, qemu_cortex_m3, -Os): `mimc_3des_cbc_decrypt` 192 B (key schedule on
the stack) on the Ultralight C path. The module builds with `-Werror=frame-larger-than=192`. No
recursion.

Flash (`size`, -Os): model 819 B, `.nfc` loader 1300 B; read-only tables 64 B
(type table) + 32 B (type names) + 19 B (command constants).

`.bss` budget at default config: the two statics of the stack path (the 176 B UL AES key schedule
of `mf_ultralight_nfcs_auth.c` and the silent-page record of `mf_ultralight_nfcs.c`); the caller
declares the model.

**Log level.** `MIMC_MF_ULTRALIGHT_LOG_LEVEL` (Zephyr's `Kconfig.template.log_config`, default `LOG_DEFAULT_LEVEL`): the level module `mimc_protocols_mf_ul` (registered in `mf_ultralight_listener.c`) is built at; no RAM of its own (the log buffer is the app's). Only with `CONFIG_LOG` (the DK shell images: `scripts/hw_bench.sh --log`); what each level prints: docs/hardware/HOWTO.md.
