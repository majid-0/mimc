# device defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_DEVICE` | y (depends on `MIMC_PROTOCOLS` and `MIMC_ISO14443_3A`) | 0 B in the library (the app declares the device) | Every L3 session reads into or emulates from a device; every protocol in this build sits on 3A, which the union always holds. |
| `MIMC_DEVICE_TEST_STREAM` | n (depends on `ZTEST`) | 20 B (`test_stream`, tests only) | Test seam: the reserved key `Test stream` streams into a buffer the test registers (`"device/mimc_device_test.h"`, private) and the serializer appends it, so the long-line streaming path runs before any protocol has a streamable key. Set by `device_file`, `storage_ram`, `storage_fs` and the shell tests; never in a product build. |

`struct mimc_card` size, measured with `sizeof` on qemu_cortex_m3 (`mimc/tests/device_model`,
printed by `test_sizes`):

| Build | `sizeof(struct mimc_card)` | `union mimc_protocol_data` |
|---|---|---|
| default (`MIMC_MF_ULTRALIGHT_MAX_PAGES` 256, the five ISO-DEP protocols on) | 1112 B | 1104 B (`struct mf_ultralight_data`; every ISO-DEP model fits inside, build-asserted) |
| `MIMC_MF_PLUS_EMULATION=y` | 4224 B | 4216 B (`struct mf_plus_data` 4210 B rounded to the union's 8-byte alignment; `mimc/tests/storage_ram` pins it) |
| `MIMC_MF_ULTRALIGHT=n` (ISO-DEP on, `mimc.device_model.no_ul`) | 1092 B | 1088 B (`struct type4_data`, 1086 B, the largest: `MIMC_TYPE4_NDEF_MAX` 1024) |
| 3A only (every other protocol off) | 16 B | 14 B (`struct iso14443_3a_data`) |

ISO-DEP models at the defaults (`sizeof`): Type 4 1086 B, EMV 1064 B, Aliro 1012 B, MIFARE DESFire
1000 B, 4A 47 B. The other models (`device_model` `test_union_at_defaults_is_ultralight_sized`): Classic 1072 B (64 blocks; 4168 B at 256), FeliCa 1072 B, SLIX 722 B, 15693 662 B, 3B 11 B, 4B 11 B, all inside the 1104 B union (Classic, FeliCa and SLIX build-asserted); the ".nfc" text bound of the build (`mimc_device_text_max.h`) at the defaults is MIFARE Ultralight's 5.6 KB, Classic 4.6 KB, FeliCa 5.1 KB, SLIX 3.8 KB, 15693 2.7 KB. The device grows by 4 B per `MIMC_MF_ULTRALIGHT_MAX_PAGES` page; a protocol
whose Kconfig makes its model pass Ultralight's fails the build (`mimc_device.c` asserts). With
`MIMC_MF_PLUS_EMULATION=y` the Plus block store (4210 B model) is the largest member instead:
the union is 4216 B, the device 4224 B, and the `.nfc` text bound and the RAM storage slot default
rise to 13824 B and 16384 B. Declare the device `static` (or in the app's own `.bss`), not on a
thread stack.

`.bss` budget at default config: 0 B for the model and text; with `MIMC_STORAGE` (default y) the
file API (`mimc_device_file.c`) adds 358 B on the `ram` backend: `line_buf` 258 B
(`MIMC_STORAGE_LINE_MAX`, the chunk buffer), `parser` 84 B, `file` 16 B (56 B on the `fs` backend: the
handle holds a `struct fs_file_t` and the name, so 398 B there; the lock moved to `storage/`: 24 B there), all linked
only if a file function is called. Its
Kconfig and the backend's RAM are in `storage/DEFAULTS.md`.

`.nfc` text: no static buffer. `struct mimc_card_parser` is caller-owned: 84 B on
qemu_cortex_m3 (`arm-zephyr-eabi-nm -S` of the static `parser`). It holds no line
buffer: a short line is parsed in place from the caller's part; for a long line it keeps a copy of
the key (`MIMC_DEVICE_KEY_MAX` 32 B and its length) and the streamer's `dst`/`cap`/`n` (12 B); its
three state bytes sit in padding. On the shell app image (qemu_cortex_m3) the parts path costs
+96 B of RAM (53104 → 53200 B): +48 B for the storage parser, +2 B for the 258 B chunk buffer, +44 B for
`nfc put` (its parser; it keeps its own 256 B line). `mimc_card_serialize` builds each line in a
255 B buffer (`MIMC_KV_LINE_MAX`) on the stack of the `mimc_kv_write_*` call, so a save needs
about 255 B plus a few call frames of the caller's stack (the `device_file` test runs it on the
default ztest stack with `CONFIG_STACK_SENTINEL`).

File API: save + load + cat of NTAG216 used 556 B of a 2048 B thread stack on the RAM backend
(`mimc/tests/storage_ram` `test_stack_save_load`). Load streams through the static chunk buffer, so it
puts no line on the stack.
