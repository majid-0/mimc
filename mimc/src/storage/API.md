# storage

## Purpose
L3b (rank 5, a peer of `device/`). Byte-stream storage for `.nfc` card files and
the keys file. It knows nothing of NFC. One backend per build (Kconfig choice): `ram` (static
slots: tests, boards without a file system) or `fs` (LittleFS, `CONFIG_MIMC_STORAGE_FS_MOUNT`, default `/nfc`).

Header: private `storage/mimc_storage.h`. Apps use the file API in `<mimc/mimc_device.h>`
(`device/API.md`), which wraps this one with one lock.

## Layers and threading
The per-function contract (parameters, ownership, errors) is in `mimc_storage.h`. No call locks:
the caller holds the storage lock from `open` to `close`.

`enum mimc_storage_kind { MIMC_STORAGE_CARD, MIMC_STORAGE_KEYS }`. `struct mimc_storage_file` is
caller-declared and must start zero-initialised (static, or `= {0}`): all zero means closed. Its
fields belong to the backend. `open` on a handle that is already open returns `-EBUSY` and leaves
the open file alone. `read`/`write`/`close` on a closed handle return `-EINVAL` and touch nothing.

- **Atomic replace.** A write opens an empty new file. `close(f, true)` replaces the old file of that
  name in one step; `close(f, false)`, or any write error, discards the new data and leaves the old
  file as it was. A reader never sees a partial or mixed file.
- **Not thread-safe.** The caller holds the storage lock (below) from `open` to `close`.
- **The lock.** `int mimc_storage_lock(void)` / `void mimc_storage_unlock(void)` (`mimc_storage_lock.c`):
  one `k_mutex` plus an owner pointer, shared by device/ (card files) and keys/ (keys file), so a
  keys write never races a card save. `lock` blocks until free and returns `0`; it returns `-EDEADLK`
  and takes nothing on a session runner thread (`mimc_run_is_runner()`) and on the thread that already holds it
  (a `list`/`cat`/`mimc_keys_list` callback calling back in). Not for ISRs.
- **Two handles.** A read and a staging write of the same file may be open at once (keys/ rewrites
  its file that way: copy, append, commit). The reader sees the old file. Both backends enforce,
  through one open-handle table (`mimc_storage_track.c`, `MIMC_STORAGE_OPEN_MAX` = 4 handles):
  - one writer per file: a second write `open` of a file with an open writer is `-EBUSY`;
  - no commit under a reader: `close(f, true)` while a read handle of that file is open is `-EBUSY`
    and does nothing (`f` stays open). Close the reader, then commit again, or discard
    (`close(f, false)` is always allowed). On fs the rename would replace the reader's file; on RAM
    the swap would free the reader's slot;
  - a fifth open handle is `-EBUSY`.
- **RAM backend.** `RAM_SLOTS` file slots (cards and the keys file; default 3) plus one spare, all static `.bss` (no init call; the store
  survives a session's start/stop, lost at reset). A write fills a free slot marked staging; commit
  names it and frees the old slot of that name (a swap). A new file needs one of the `RAM_SLOTS`
  slots, so the spare is always free and an overwrite always works. The keys file is one more file
  in the same pool: it counts against `RAM_SLOTS`, `list` skips it, and committing it empty removes
  it (an empty keys file and no keys file mean the same: no keys).
- **fs backend.** Cards are `MOUNT/<name>.nfc`, the keys file `MOUNT/keys.txt`
  (`MOUNT` = `CONFIG_MIMC_STORAGE_FS_MOUNT`, default `/nfc`). Atomic save:
  - A write opens `MOUNT/<name>.tmp` (keys: `keys.tmp`). `close(f, true)` closes it (the flush can
    report `-ENOSPC`) and `fs_rename`s it over `<name>.nfc`; LittleFS replaces the target in one
    metadata commit. Discard, or any error, `fs_unlink`s the `.tmp`; the old file is untouched.
  - A full disk mid-write gives `-ENOSPC` (sticky); close returns it and leaves no `.tmp`.
  - `list` shows only `<valid name>.nfc` regular files: never a `.tmp`, `keys.txt`, a foreign file or
    a directory.
  - Crash recovery: the first call after boot deletes every `MOUNT/*.tmp` (a save cut off before
    its rename) and creates `MOUNT` if it is missing (a directory inside a mount).
  - **LittleFS only** (`depends on FILE_SYSTEM_LITTLEFS`, and `#error` otherwise): its rename
    replaces the target in one commit; FATFS unlinks the target first, which breaks atomicity.
  - The first-use sweep runs inside `open`/`list`/`remove`, so under the caller's
    `mimc_storage_lock()`: no user can see the store before it.
  - **Mounting is the app's job**: a devicetree `zephyr,fstab,littlefs` node with `automount` and
    `mount-point` = `MOUNT` (Zephyr mounts it at boot). Not mounted → every call `-EIO`.
  - Needs `CONFIG_FILE_SYSTEM_MAX_FILE_NAME >= NAME_MAX + 4` (build-asserted; 32 recommended, which
    keeps `struct fs_dirent` at 40 B) and `CONFIG_FS_LITTLEFS_NUM_FILES >= 2` (build-asserted).
  - The handle holds the `struct fs_file_t`; the backend's own state is one `bool` (first use done).
    `len` in the handle is the RAM backend's; fs leaves it 0.
  - Test hooks (`CONFIG_MIMC_STORAGE_FS_TEST_HOOKS`, depends on `ZTEST`):
    `mimc_storage_fs_test_fail_write_after(n)` fails a later write with `-EIO` (one shot);
    `mimc_storage_fs_test_forget()` makes the next call redo first use, as after a reboot.

## Does not do
- No locking (device/ does), no heap, no NFC format: the `.nfc` text is `device/mimc_device_text.c`.
- No directories, extensions or paths in names; no rename; no partial update of a file.
- No persistence with the `ram` backend.
- fs: no mount, no format (the fstab node does both), no wear or capacity management beyond
  LittleFS's own.

## MISRA deviations
| Rule | Where | Why | Approved |
|---|---|---|---|
| 9.2 | `mimc_storage_lock.c` `K_MUTEX_DEFINE(storage_lock)` | `K_MUTEX_DEFINE` expands to `Z_MUTEX_INITIALIZER` with unbraced nested initialisers. **DEV-NFC-001** (`docs/MISRA.md`): Zephyr static-object macro, zero-initialised and fully defined by the kernel; no runtime risk. | approved 2026-11-09 |

No other deviation. (Every `memcpy` is bounded by the open slot: `RAM_SLOT_SIZE - len` on write, `len - pos` on
read; fs: `split_name` copies at most `NAME_MAX` bytes, checked first. Paths are built with
`snprintk` into `PATH_LEN` buffers and a truncation is `-EINVAL`.)

## Design notes
- Storage is L3b, a peer of `device/`, at the same layer rank as `keys/`.
- The `ram` backend serves tests and boards without a file system; the `fs` backend (LittleFS at `/nfc`) saves atomically: write a `.tmp`, then rename it over the card.
- The MISRA deviation records the table above lists (DEV-NFC-001 for `K_MUTEX_DEFINE`, DEV-ZEP-013 extended to Rule 10.4) are approved; see `docs/MISRA.md`.
