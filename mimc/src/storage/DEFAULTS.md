# storage defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_STORAGE` | y | the backend below, plus 358 B in device/ (file API) and the 24 B lock | Cards are saved, listed and loaded by the shell and the app. |
| `MIMC_STORAGE_RAM` / `MIMC_STORAGE_FS` (choice `MIMC_STORAGE_BACKEND`) | `RAM` | RAM: see slots; FS: 1 B + LittleFS (below) | RAM needs no flash and no init, so every test suite and a board without a file system work. `FS` depends on `FILE_SYSTEM_LITTLEFS`; the app mounts LittleFS with an fstab node. |
| `MIMC_STORAGE_NAME_MAX` | 24 | `NAME_MAX + 1` B per RAM slot (rounded into the slot header) | Long enough for a descriptive name; short enough for a LittleFS name with `.nfc`/`.tmp` under `FILE_SYSTEM_MAX_FILE_NAME=32` (R2b §C.2). |
| `MIMC_STORAGE_LINE_MAX` | 258 | 258 B (`line_buf`, device/) | The chunk buffer a file is read and written through. A short `.nfc` line (at most 255 B, `MIMC_DEVICE_LINE_MAX`) and its `\r\n` fit whole, so it reaches the parser as one part (build-asserted ≥ 257) and is saved with its `\n` in one write; a longer line passes in parts of at most 255 B, its first part its first 255 B, a `\r` at a part's end held back until the next byte. Range 258..1024. |
| `MIMC_STORAGE_FS_MOUNT` | `"/nfc"` | none (a string literal; paths are built on the stack, 34 B each) | One directory for cards (`<name>.nfc`) and the keys file (`keys.txt`), the fstab node's `mount-point`. The keys file is `/nfc/keys.txt`. A directory inside a mount also works (created on first use). |
| `MIMC_STORAGE_FS_TEST_HOOKS` | n | 4 B (`fail_after`) when on | Test-only failure injection and first-use reset; `depends on ZTEST`, so a product build cannot have it (the symbols are not compiled). |
| (`MIMC_STORAGE_OPEN_MAX`, a `#define`) | 4 handles | 128 B (`table`, `mimc_storage_track.c`, both backends) | keys/ holds two handles (read + staging write), device/ one; 4 leaves room. Enforces one writer per file and no commit under a reader (API.md). |
| `MIMC_STORAGE_RAM_SLOTS` | 3 | `(RAM_SLOTS + 1) × (RAM_SLOT_SIZE + 32)` B | Files, not cards: the keys file takes a slot too. Three hold what the shell keeps: two cards (one read, one to emulate) and the keys file. The `+ 1` is the staging slot that makes every save atomic. |
| `MIMC_STORAGE_RAM_SLOT_SIZE` | 6144 (12288 with `MIMC_MF_ULTRALIGHT_I2C_2K`, 16384 with `MIMC_MF_PLUS_EMULATION`) | see above | NTAG I2C Plus 1K, the largest default card type, saves to at most 5862 B with the ISO-DEP protocols on (`MF_UL_FILE_TEXT_MAX(236)`; 5809 B with the ISO-DEP names off (5741 B with the whole types comment absent): 10-byte UID, longest type name, maximal counters); 6 KB holds it. `mimc_device_file.c` build-asserts `SLOT_SIZE >= MIMC_DEVICE_FILE_TEXT_MAX`, an upper bound on this build's `.nfc` text (`device/mimc_device_text_max.h`): `MAX()` of a 1024 B 3A/4A allowance and every enabled protocol's `<P>_FILE_TEXT_MAX`, at the defaults MIFARE DESFire's 6014 B (MIFARE Ultralight's exact `MF_UL_FILE_TEXT_MAX(MIN(MAX_PAGES, 236))` 5862 B, `test_largest_ul_text_fits_slot`; Type 4 4281 B, EMV 3584 B, Aliro 3968 B; `device/API.md` "RAM slot size"). The opt-in 2K model (`MIMC_MF_ULTRALIGHT_I2C_2K`) makes Ultralight's exact bound `MF_UL_FILE_TEXT_MAX(492)` = 11494 B (the fixture is 11186 B, `test_largest_ul_text_fits_slot`), beyond the 6 KB slot, so the default rises to 12288 B. The opt-in Plus SL3 emulation adds 4096 B of block data as streamed hex: its bound is 13824 B (a 2K card saves 6839 B) and the default rises to 16384 B. Range 512 to 131072 (the top is that high so `mimc/tests/nfcs_families` `mimc.nfcs_families.large` can hold a 32 KB Type 4 message, whose text is about 121 KB). Only with the RAM backend; the FS backend streams. A hand-edited file claiming more than 236 pages (up to `MAX_PAGES`, 256 at the default) may not fit the 6 KB default slot: its save is `-ENOSPC` and the old file stays. |

Measured on qemu_cortex_m3 (`mimc/tests/storage_ram`, `arm-zephyr-eabi-nm -S`):

| Symbol | Where | Size |
|---|---|---|
| `slots` | `mimc_storage_ram.c` | 24704 B = 4 × 6176 (6144 data + 32 header; 3 files + staging) |
| `slots`, `MIMC_MF_PLUS_EMULATION=y` | `mimc_storage_ram.c` | 65664 B = 4 × 16416 (16384 data + 32 header); this is why an emulation image on 64 KB qemu turns the store off (`mimc.nfcs_mf_plus.emulation`) |
| `line_buf` | `mimc_device_file.c` | 258 B |
| `parser` | `mimc_device_file.c` | 84 B (36 B base, + the 32 B key copy and its length, + the streamer's `dst`/`cap`/`n`) |
| `storage_lock` | `mimc_storage_lock.c` (`.data`) | 20 B |
| `file` | `mimc_device_file.c` | 16 B |
| `storage_owner` | `mimc_storage_lock.c` (re-entry check) | 4 B |

`.bss` budget at default config: 24704 B (slots) + 24 B (lock) + 128 B (open-handle table) + 358 B (device/ file API) = 25214 B. Nothing is
linked (and no RAM is used) in a build that never calls an `nfc_card_*` file function.

Stack: `mimc_card_save` + `mimc_card_load` + `mimc_card_cat` of NTAG216 used **556 B** of a
2048 B thread stack, entry frame included (`test_stack_save_load`, `CONFIG_INIT_STACKS`,
`k_thread_stack_space_get`). The deepest frame is the serializer's 255 B `mimc_kv` line on save; load
has no line buffer on the stack. The fs backend adds the LittleFS call depth.

## fs backend

Measured on qemu_cortex_m3 (`mimc/tests/storage_fs`: 16 KB `zephyr,sim-flash`, 1 KB erase blocks,
fstab LittleFS at `/nfc` with read/prog 16, cache 64, lookahead 32; `FS_LITTLEFS_NUM_FILES=2`,
`FS_LITTLEFS_NUM_DIRS=1`; `arm-zephyr-eabi-nm -S`).

| Symbol | Owner | Size |
|---|---|---|
| `ready` | `mimc_storage_fs.c` | 1 B (first use done) |
| `table` (open-handle table, `MIMC_STORAGE_OPEN_MAX` = 4) | `mimc_storage_track.c` | 128 B (both backends) |
| `file` (handle, grows with `fs_file_t` + name) | `mimc_device_file.c` | 56 B (16 B on RAM) |
| `fs_data_0` (`struct fs_littlefs`) | Zephyr fstab | 276 B |
| `read_buffer_0` + `prog_buffer_0` + `lookahead_buffer_0` | Zephyr fstab (static) | 64 + 64 + 32 B |
| `kheap_file_cache_heap` (+ 24 B `k_heap`) | Zephyr `littlefs_fs.c` | 192 B = `NUM_FILES × (CACHE_SIZE + 32)` |
| `file_data_pool` slab (+ 32 B) | Zephyr `littlefs_fs.c` | 200 B = 2 × 100 |
| `lfs_dir_pool` slab (+ 32 B) | Zephyr `littlefs_fs.c` | 52 B |
| `z_fsmp_…lfs_nfc` (`struct fs_mount_t`) | Zephyr fstab | 36 B |

- **No heap of ours.** Every buffer above is static. Zephyr's LittleFS does use a `k_heap`
  (`K_HEAP_DEFINE(file_cache_heap)`, static storage, sized from `FS_LITTLEFS_NUM_FILES` ×
  (`FS_LITTLEFS_CACHE_SIZE` + `FS_LITTLEFS_HEAP_PER_ALLOC_OVERHEAD_SIZE`)) for the per-file cache:
  `fs_open` allocates, `fs_close` frees. It is private to LittleFS, fixed-size and cannot fragment
  with at most `NUM_FILES` equal blocks; nothing in `mimc/` allocates. The read/prog/lookahead caches
  come from the fstab node and are static. (Setting `FS_LITTLEFS_NUM_FILES=1` made every open fail
  `-ENOMEM` with the default 32 B overhead: one block does not fit its own heap. 2 works.)
- **`FS_LITTLEFS_NUM_FILES` is system-wide** (all LittleFS mounts, all users). A product with
  other LittleFS users must raise it by their open files, or a save, load or keys rewrite fails
  `fs_open` with `-ENOMEM`, which this backend reports as `-EIO`.
- **`FS_LITTLEFS_NUM_FILES >= 2`** (build-asserted): the keys rewrite reads a file while its staging
  `.tmp` is open (`test_read_and_staging_write_same_file`). `NUM_DIRS = 1` is enough (`list` and the
  first-use sweep open one directory, never two).
- LittleFS total ≈ 1.0 KB RAM at these settings, plus the partition (on qemu: 16 KB of `.bss` for
  `mock_flash_0`, the sim flash).
- **Flash:** the backend is 2048 B of text (`nfc_storage_*` + helpers, the open-handle table, name
  check and test hooks included). LittleFS + Zephyr fs + flash map + sim flash driver ≈ 22 KB text/rodata on this build.
- **Capacity:** 16 KB at 1 KB blocks = 16 blocks, 2 for the superblock/root pair. One Ultralight C
  card and **2** NTAG216 cards fit (`test_full_disk_enospc_no_partial`); an NTAG216 overwrite needs
  room for both copies until the rename. 1 KB blocks work on the sim flash (its erase unit is set to
  1 KB in the overlay), so the 4 KB fallback was not needed.

**Stack (LittleFS is deep):**
- Thread doing NTAG216 `save` + `load` + `cat` on fs: **1092 B** of a 3072 B stack
  (`test_stack_save_load`; RAM backend: 556 B of 2048 B). The test threads get 3 KB
  (`STORAGE_API_THREAD_STACK`) so half stays free.
- ztest thread (`CONFIG_ZTEST_STACK_SIZE=3072`) after NTAG216 save + load: **1852 B of 3072 B
  unused** (1220 B high-water, every earlier test on that thread included;
  `test_ztest_stack_headroom` fails below 768 B, a quarter). 3 KB is bounded and leaves > 50 %
  headroom; 2 KB would leave ~800 B, too little margin for a deeper LittleFS path (a metadata
  compaction or relocation during a save). A shell or app thread that saves on the fs backend
  should budget about 1.5 KB for the call.
