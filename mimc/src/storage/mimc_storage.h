/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_storage.h
 *  Byte-stream storage for ".nfc" card files and the keys file (L3b, private).
 *
 *  Private to the module: device/ (and keys/) use it, the app uses
 *  <mimc/mimc_device.h>. One backend per build (Kconfig choice). No NFC
 *  knowledge here. Not thread-safe: the caller serialises every call from
 *  open to close (mimc_storage_lock()). A read and a staging write of the
 *  same file may be open at once (two handles). See API.md.
 */

#ifndef MIMC_STORAGE_NFC_STORAGE_H_
#define MIMC_STORAGE_NFC_STORAGE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>
#include <sys/types.h>

#if defined(CONFIG_MIMC_STORAGE_FS)
#include <zephyr/fs/fs.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Name reserved for the keys file; never a card name. */
#define MIMC_STORAGE_KEYS_NAME "keys"

/** Handles open at once, all backends (open-handle table). keys/ uses two
 *  (a read and a staging write), device/ one. */
#define MIMC_STORAGE_OPEN_MAX 4U

/** Which file a handle names. */
enum mimc_storage_kind {
	MIMC_STORAGE_CARD, /**< a card: the file "name.nfc" */
	MIMC_STORAGE_KEYS  /**< the keys file; the name is ignored */
};

/** One file handle. Caller-declared and zero-initialised (static, or
 *  `= {0}`): all zero means closed. Fields are the backend's. */
struct mimc_storage_file {
	size_t pos;     /**< read/write offset */
	size_t len;     /**< RAM read: file length (fs: unused, 0) */
	int err;        /**< write: sticky error (-ENOSPC) */
	int8_t slot;    /**< RAM: slot index; valid only while @c open */
	bool open;      /**< false (zero-init) = closed */
	bool write;     /**< true: open for writing */
#if defined(CONFIG_MIMC_STORAGE_FS)
	bool keys;      /**< fs: the keys file (else a card) */
	char name[CONFIG_MIMC_STORAGE_NAME_MAX + 1]; /**< fs: card name, for the rename */
	struct fs_file_t fp; /**< fs: the open file (write: the .tmp) */
#endif
};

/** Check a card name.
 *  @param name  borrowed; NULL is invalid
 *  @return true if @p name is [A-Za-z0-9_-]{1,MIMC_STORAGE_NAME_MAX} and not "keys"
 *  @note Thread: any.
 */
bool mimc_storage_name_valid(const char *name);

/** Open a file. A write starts an empty file that replaces the old one only
 *  on mimc_storage_close(f, true).
 *
 *  @param f      caller-owned, filled; zero-initialised before the first open
 *  @param k      MIMC_STORAGE_CARD or MIMC_STORAGE_KEYS
 *  @param name   borrowed for the call; ignored for MIMC_STORAGE_KEYS
 *  @param write  true to write a new file, false to read
 *  @return 0; -EINVAL bad name (CARD) or kind; -ENOENT read of a missing
 *          file; -ENOSPC write with no room for another file (RAM:
 *          RAM_SLOTS files, keys included, stored and @p name is new, or no
 *          free staging slot; fs: the file system is full);
 *          -EBUSY @p f is already open, or @p write and a writer of this
 *          file is open, or MIMC_STORAGE_OPEN_MAX handles are open;
 *          -EIO backend error (fs: not mounted)
 *  @note Thread: caller serialises (storage lock).
 */
int mimc_storage_open(struct mimc_storage_file *f, enum mimc_storage_kind k, const char *name,
		     bool write);

/** Read from an open file.
 *  @param f    caller-owned, open for reading
 *  @param buf  caller-owned, filled
 *  @param len  room in @p buf, bytes
 *  @return bytes read (0 = end of file); -EINVAL not open for reading; -EIO backend error
 *  @note Thread: caller serialises (storage lock).
 */
ssize_t mimc_storage_read(struct mimc_storage_file *f, uint8_t *buf, size_t len);

/** Append @p len bytes. All or nothing.
 *  @param f    caller-owned, open for writing
 *  @param buf  borrowed
 *  @param len  bytes to append
 *  @return @p len; -EINVAL not open for writing; -ENOSPC the file would
 *          exceed what the backend holds, or the disk is full (sticky:
 *          close(commit) fails too);
 *          -EIO backend error
 *  @note Thread: caller serialises (storage lock).
 */
ssize_t mimc_storage_write(struct mimc_storage_file *f, const uint8_t *buf, size_t len);

/** Close. A write with @p commit replaces the old file atomically; without
 *  it (or after a write error) the new data is discarded and the old file
 *  stays as it was. @p commit is ignored for a read. Committing an empty
 *  keys file removes it (no keys file = no keys).
 *  @param f       caller-owned, open
 *  @param commit  true to replace the old file with the new data
 *  @return 0; -EINVAL not open; -EBUSY @p commit while a read handle of
 *          the same file is open (nothing done: @p f stays open, so close the
 *          reader and commit again, or discard); the write's sticky error
 *          (data discarded); -ENOSPC no slot left for a new name; -EIO
 *          backend error
 *  @note Thread: caller serialises (storage lock).
 */
int mimc_storage_close(struct mimc_storage_file *f, bool commit);

/** Take the storage lock. Hold it from mimc_storage_open() to mimc_storage_close()
 *  of one operation (the backend is not thread-safe); card files (device/)
 *  and the keys file (keys/) share it, so they never interleave. Blocks until
 *  free. Thread: not ISR.
 *  @return 0 (lock held; call mimc_storage_unlock()); -EDEADLK on a worker
 *          or on the thread that already holds it (nothing taken) */
int mimc_storage_lock(void);

/** Release the lock taken by a successful mimc_storage_lock().
 *  @note Thread: the thread that holds it.
 */
void mimc_storage_unlock(void);

/** Call @p cb for each card (not the keys file), in no particular order.
 *  @p cb returns 0 to continue; a non-zero value stops the walk.
 *  @param cb   called with the card's name (valid during the call), its size in bytes and @p ctx
 *  @param ctx  passed to @p cb
 *  @return 0, or @p cb's non-zero value; -EIO backend error
 *  @note Thread: caller serialises (storage lock).
 */
int mimc_storage_list(int (*cb)(const char *name, size_t size, void *ctx), void *ctx);

/** Remove a card file.
 *  @param name  borrowed
 *  @return 0; -EINVAL bad name; -ENOENT no such card; -EIO backend error
 *  @note Thread: caller serialises (storage lock).
 */
int mimc_storage_remove(const char *name);

/* ---- backend helpers (mimc_storage_track.c), not for device/ or keys/ ---- */

/** Record @p f as open on (@p k, @p name) for reading or writing.
 *  @param f      borrowed
 *  @param k      the file kind
 *  @param name   borrowed
 *  @param write  true for a writer
 *  @return 0; -EBUSY a writer of that file is already open (@p write), or
 *          MIMC_STORAGE_OPEN_MAX handles are open */
int mimc_storage_track_open(const struct mimc_storage_file *f, enum mimc_storage_kind k,
			   const char *name, bool write);

/** Tell whether another handle is reading @p f's file.
 *  @param f  borrowed
 *  @return true if a read handle other than @p f is open on @p f's file
 */
bool mimc_storage_track_has_reader(const struct mimc_storage_file *f);

/** Forget @p f (no-op if it is not recorded).
 *  @param f  borrowed
 */
void mimc_storage_track_close(const struct mimc_storage_file *f);

#if defined(CONFIG_MIMC_STORAGE_RAM) && defined(CONFIG_ZTEST)
/** Test only. True when every free slot of the RAM backend holds only zero bytes: a freed
 *  file leaves no text behind. */
bool mimc_storage_ram_test_free_zero(void);
#endif

#if defined(CONFIG_MIMC_STORAGE_FS_TEST_HOOKS)
/** Test only (depends on ZTEST). After @p n more successful
 *  mimc_storage_write() calls, the next one fails with -EIO (one shot);
 *  @p n < 0 disarms. Simulates a flash error in the middle of a save. */
void mimc_storage_fs_test_fail_write_after(int32_t n);

/** Test only. Forget first-use state: the next call sweeps stale .tmp files
 *  again, as after a reboot. */
void mimc_storage_fs_test_forget(void);

/** Test only. How many times the backend has called fs_open() since boot. */
uint32_t mimc_storage_fs_test_open_calls(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* MIMC_STORAGE_NFC_STORAGE_H_ */
