# keys defaults

| Kconfig symbol | Default | RAM cost | Why this value |
|---|---|---|---|
| `MIMC_KEYS` | y | 150 B (below), linked only if a keys function is called | The app needs keys for protected MIFARE Ultralight/NTAG cards. Depends on `MIMC_STORAGE`. |
| `MIMC_KEYS_LINE_MAX` | 128 | `LINE_MAX + 2` B (`line_buf`) | The longest entry is 111 characters (`desfire ` + 48 key digits + ` app=FFFFFF key=13 type=3k3des uid=` + 20 UID digits); 128 leaves room for a trailing `# comment`. A line must be at most `LINE_MAX - 1` characters, with LF or CRLF (the buffer holds the CR and a NUL: `LINE_MAX + 2`). Range 64..256. |
| `MIMC_KEYS_CLASSIC_FACTORY` | y (depends on `MIMC_MF_CLASSIC`) | 0 B RAM; 18 B ROM (the list in `mimc_keys.c`, 3 x 6 B) | A Classic card that still has its factory key reads with no `nfc keys add`. A read tries the three published factory keys after the saved ones, never a write. Off: the saved keys only, as before. |
| `MIMC_KEYS_TEST_RAW` | n (depends on `ZTEST`) | 0 B off; no static on (it reuses `wfile`) | Test seam: `mimc_keys_test_put_raw` writes the keys file without validation (`"keys/mimc_keys_test.h"`, private), so a test can make a malformed file. Set by the shell tests; never in a product build. |

Measured on qemu_cortex_m3 (`mimc/tests/keys`, `arm-zephyr-eabi-nm -S`):

| Symbol | Where | Size |
|---|---|---|
| `line_buf` | `mimc_keys.c` | 130 B (`LINE_MAX + 2`) |
| `rfile` | `mimc_keys.c` | 16 B (read handle) |
| `wfile` | `mimc_keys.c` | 16 B (staging write handle) |
| `rd` | `mimc_keys.c` | 16 B (reader state) |
| `err_line` | `mimc_keys.c` | 4 B |

`.bss` budget at default config: 182 B. `mimc_keys_lookup_classic` adds no static state (it reuses
`line_buf`, `rfile` and `rd`) and one `struct entry` (72 B) of stack. The caller's `keys` array
is `MIMC_MF_CLASSIC_KEYS_MAX x 6` B (48 B at the default 8). `mimc_keys_lookup_desfire` adds one
`struct mimc_desfire_key` row per key on the caller's side.
`struct mimc_keys_auth_buf` is the caller's: 4 + 16 + 16 + 8 x 6 + 1 + 8 x 41 = 413 B at the defaults, no
static state added (`mimc_keys_auth_for`, `mimc_keys_auth_for_write`, `mimc_keys_auth_wipe`).
L3 keeps its copy of the Classic ones for a read: `MIMC_MF_CLASSIC_KEYS_MAX x 6` B plus 1 B for
the count in `mimc_poller.c` (48 B + 1 B at default, 0 when `MIMC_MF_CLASSIC` is off), and of the
MIFARE DESFire ones: `MIMC_MF_DESFIRE_KEYS_MAX x sizeof(struct mimc_desfire_key)` = 8 x 41 B plus 1 B
(0 when `MIMC_MF_DESFIRE` is off). The lock is shared with device/ and counted in
`storage/DEFAULTS.md` (24 B).

Stack: add + lookup + remove + list of a one-entry file used **308 B** of a 2048 B thread stack,
entry frame included (`test_stack_use`, `CONFIG_INIT_STACKS`, `k_thread_stack_space_get`). The
deepest frames are `add` (96 B entry line), `mimc_keys_add_desfire` (96 B probe + a `struct entry`)
and the storage backend call depth. The fs backend adds the LittleFS call depth.
