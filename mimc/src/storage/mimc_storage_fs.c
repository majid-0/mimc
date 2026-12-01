/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* fs storage backend (R2b §C.2): cards are MOUNT/<name>.nfc and the
 * keys file is MOUNT/keys.txt on a mounted file system (LittleFS), MOUNT =
 * CONFIG_MIMC_STORAGE_FS_MOUNT. The app mounts it (fstab automount).
 *
 * Atomic save: a write goes to MOUNT/<name>.tmp; commit closes it and
 * fs_rename()s it over <name>.nfc (LittleFS replaces the target in one
 * metadata commit); discard, or any error, unlinks the .tmp. A reader thus
 * sees the old file or the new one, never a mix, and list never shows a .tmp.
 * A crash between open and rename leaves a .tmp: the first call after boot
 * deletes every MOUNT/x.tmp (and creates MOUNT if it is missing).
 *
 * No heap of our own; the handle (caller-owned) holds the struct fs_file_t.
 * Not thread-safe: the caller (device/) holds one lock from open to close. */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/fs/fs.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include "storage/mimc_storage.h"

#define MOUNT    CONFIG_MIMC_STORAGE_FS_MOUNT
#define NAME_MAX ((size_t)CONFIG_MIMC_STORAGE_NAME_MAX)
#define EXT_LEN  4U /* ".nfc", ".tmp", ".txt" */
#define KEYS_FILE MIMC_STORAGE_KEYS_NAME /* keys.txt, keys.tmp */

/* MOUNT + '/' + name + extension + NUL (sizeof(MOUNT) counts the NUL). */
#define PATH_LEN (sizeof(MOUNT) + 1U + MAX(NAME_MAX, sizeof(KEYS_FILE) - 1U) + EXT_LEN)

BUILD_ASSERT((NAME_MAX + EXT_LEN) <= (size_t)MAX_FILE_NAME,
	     "<name>.nfc must fit CONFIG_FILE_SYSTEM_MAX_FILE_NAME");
BUILD_ASSERT(sizeof(MOUNT) > 1U, "MIMC_STORAGE_FS_MOUNT is a directory such as /nfc");
#if !defined(CONFIG_FILE_SYSTEM_LITTLEFS)
/* Atomic save relies on LittleFS's rename replacing the target in one
 * metadata commit; FATFS (for one) unlinks the target first. */
#error "mimc_storage_fs.c needs CONFIG_FILE_SYSTEM_LITTLEFS"
#endif
/* The keys rewrite reads a file while its staging .tmp is open for writing. */
BUILD_ASSERT(CONFIG_FS_LITTLEFS_NUM_FILES >= 2, "a read and a staging write open at once");

/* First use done since boot: MOUNT exists and stale .tmp files are gone. */
static bool ready;

#if defined(CONFIG_MIMC_STORAGE_FS_TEST_HOOKS)
static int32_t fail_after = -1;

void mimc_storage_fs_test_fail_write_after(int32_t n)
{
	fail_after = n;
}

void mimc_storage_fs_test_forget(void)
{
	ready = false;
}

static uint32_t open_calls;

uint32_t mimc_storage_fs_test_open_calls(void)
{
	return open_calls;
}

static void count_open(void)
{
	open_calls++;
}

/* true if the hook makes this write fail (one shot). */
static bool injected_failure(void)
{
	bool fail = false;

	if (fail_after == 0) {
		fail_after = -1;
		fail = true;
	} else if (fail_after > 0) {
		fail_after--;
	} else {
		/* disarmed */
	}
	return fail;
}
#else
static bool injected_failure(void)
{
	return false;
}

static void count_open(void)
{
}
#endif

/* The backend's errors: -ENOENT and -ENOSPC are kept, the rest is -EIO. */
static int map_err(int rc)
{
	int ret = 0;

	if (rc >= 0) {
		ret = 0;
	} else if ((rc == -ENOENT) || (rc == -ENOSPC)) {
		ret = rc;
	} else {
		ret = -EIO;
	}
	return ret;
}

/* MOUNT/<base><ext> into @p path (PATH_LEN). 0, or -EINVAL if it does not fit. */
static int make_path(char *path, const char *base, const char *ext)
{
	const int n = snprintk(path, PATH_LEN, "%s/%s%s", MOUNT, base, ext);

	return ((n > 0) && ((size_t)n < PATH_LEN)) ? 0 : -EINVAL;
}

/* The file's base name: "keys" or the card name. */
static const char *base_of(const struct mimc_storage_file *f)
{
	return f->keys ? KEYS_FILE : f->name;
}

static const char *final_ext(const struct mimc_storage_file *f)
{
	return f->keys ? ".txt" : ".nfc";
}

/* If @p ent is a regular file "<base>.<ext>" (ext without the dot) with
 * 1..NAME_MAX base characters, copy the base to @p base (NAME_MAX + 1 B)
 * and return true. */
static bool split_name(const struct fs_dirent *ent, const char *ext, char *base)
{
	const size_t n = strlen(ent->name);
	bool ok = (ent->type == FS_DIR_ENTRY_FILE) && (n > EXT_LEN) &&
		  ((n - EXT_LEN) <= NAME_MAX);

	if (ok) {
		ok = (ent->name[n - EXT_LEN] == '.') &&
		     (strcmp(&ent->name[n - EXT_LEN + 1U], ext) == 0);
	}
	if (ok) {
		(void)memcpy(base, ent->name, n - EXT_LEN);
		base[n - EXT_LEN] = '\0';
	}
	return ok;
}

/* Find one "<base>.tmp" in MOUNT. 1 found (in @p base), 0 none, < 0 error. */
static int find_tmp(char *base)
{
	struct fs_dir_t dir;
	struct fs_dirent ent;
	int found = 0;
	int rc;

	fs_dir_t_init(&dir);
	rc = fs_opendir(&dir, MOUNT);
	while ((rc == 0) && (found == 0)) {
		rc = fs_readdir(&dir, &ent);
		if ((rc == 0) && (ent.name[0] == '\0')) {
			break; /* end of directory */
		}
		/* split_name writes base: not the right operand of && (MISRA 13.5) */
		if (rc == 0) {
			if (split_name(&ent, "tmp", base)) {
				found = 1;
			}
		}
	}
	if (rc == 0) {
		rc = fs_closedir(&dir);
	} else {
		(void)fs_closedir(&dir);
	}
	return (rc == 0) ? found : rc;
}

/* First use since boot: create MOUNT if it is missing, then delete every
 * stale MOUNT/x.tmp (a save cut off by a reset before its rename). The
 * directory is read again after each unlink, so it is never modified while
 * open. Bounded: each pass removes one file or stops. */
static int ensure_ready(void)
{
	char base[NAME_MAX + 1U];
	char path[PATH_LEN];
	int rc = 0;

	if (!ready) {
		rc = find_tmp(base);
		if (rc == -ENOENT) {
			/* a directory inside a mount; a missing mount fails here too */
			rc = fs_mkdir(MOUNT);
			if (rc == 0) {
				rc = find_tmp(base);
			}
		}
		while (rc > 0) {
			rc = make_path(path, base, ".tmp");
			if (rc == 0) {
				rc = fs_unlink(path);
			}
			if (rc == 0) {
				rc = find_tmp(base);
			}
		}
		ready = (rc == 0);
	}
	return (rc == 0) ? 0 : -EIO;
}

/* A zero-initialised handle is closed (open == false). */
static bool is_open(const struct mimc_storage_file *f)
{
	return f->open;
}

int mimc_storage_open(struct mimc_storage_file *f, enum mimc_storage_kind k, const char *name,
		     bool write)
{
	char path[PATH_LEN];
	bool tracked = false;
	int ret = 0;

	__ASSERT_NO_MSG(f != NULL);
	if (f->open) {
		ret = -EBUSY; /* the open file is left as it is */
	} else if ((k == MIMC_STORAGE_KEYS) ||
		   ((k == MIMC_STORAGE_CARD) && mimc_storage_name_valid(name))) {
		ret = ensure_ready();
	} else {
		ret = -EINVAL; /* bad kind or name */
	}
	if (ret == 0) {
		ret = mimc_storage_track_open(f, k, name, write); /* -EBUSY: writer open */
		tracked = (ret == 0);
	}
	if (ret == 0) {
		f->keys = (k == MIMC_STORAGE_KEYS);
		f->name[0] = '\0';
		if (!f->keys) {
			(void)strncpy(f->name, name, sizeof(f->name) - 1U);
			f->name[sizeof(f->name) - 1U] = '\0';
		}
		ret = make_path(path, base_of(f), write ? ".tmp" : final_ext(f));
	}
	if (ret == 0) {
		const fs_mode_t mode = write ? (FS_O_CREATE | FS_O_WRITE | FS_O_TRUNC) : FS_O_READ;

		fs_file_t_init(&f->fp);
		if (!write) {
			/* fs_stat() is quiet about a missing file, fs_open() logs it as an error:
			 * a read of a file that is not there (the keys file on a board without
			 * saved keys, at every Type A read) is a normal -ENOENT, not a log line.
			 * The entry is on the caller's stack: its name is FILE_SYSTEM_MAX_FILE_NAME
			 * + 1 bytes, and two handles may be opened from two threads. */
			struct fs_dirent ent;

			ret = map_err(fs_stat(path, &ent));
		}
		if (ret == 0) {
			count_open();
			ret = map_err(fs_open(&f->fp, path, mode));
		}
		if ((ret == -ENOSPC) && write) {
			(void)fs_unlink(path); /* in case the .tmp entry was created */
		} else if ((ret == -ENOENT) && write) {
			ret = -EIO; /* creating a file: the directory or mount is gone */
		} else {
			/* opened, or a read of a missing file (-ENOENT) */
		}
	}
	if ((ret != 0) && tracked) {
		mimc_storage_track_close(f);
	}
	if (!f->open) {
		f->open = (ret == 0);
		f->slot = (int8_t)-1;
		f->pos = 0U;
		f->len = 0U;
		f->err = 0;
		f->write = write;
	}
	return ret;
}

ssize_t mimc_storage_read(struct mimc_storage_file *f, uint8_t *buf, size_t len)
{
	ssize_t ret = -EINVAL;

	__ASSERT_NO_MSG((f != NULL) && ((buf != NULL) || (len == 0U)));
	if (is_open(f) && !f->write) {
		ret = fs_read(&f->fp, buf, len);
		if (ret >= 0) {
			f->pos += (size_t)ret;
		} else {
			ret = -EIO;
		}
	}
	return ret;
}

ssize_t mimc_storage_write(struct mimc_storage_file *f, const uint8_t *buf, size_t len)
{
	ssize_t ret = -EINVAL;

	__ASSERT_NO_MSG((f != NULL) && ((buf != NULL) || (len == 0U)));
	if (is_open(f) && f->write) {
		if (f->err != 0) {
			ret = f->err;
		} else if (injected_failure()) {
			f->err = -EIO;
			ret = f->err;
		} else {
			const ssize_t n = fs_write(&f->fp, buf, len);

			if ((n >= 0) && ((size_t)n == len)) {
				f->pos += len;
				ret = n;
			} else {
				/* a short write is a full disk */
				f->err = (n >= 0) ? -ENOSPC : map_err((int)n);
				f->err = (f->err == -ENOENT) ? -EIO : f->err;
				ret = f->err;
			}
		}
	}
	return ret;
}

/* Close a write: commit renames the .tmp over the file, otherwise (or on any
 * error) the .tmp is unlinked and the old file stays. */
static int close_write(struct mimc_storage_file *f, bool commit)
{
	char tmp[PATH_LEN];
	char final[PATH_LEN];
	int ret = map_err(fs_close(&f->fp)); /* flushes: may be -ENOSPC */

	if (f->err != 0) {
		ret = f->err;
	}
	if (ret == 0) {
		ret = make_path(tmp, base_of(f), ".tmp");
	}
	if (ret == 0) {
		ret = make_path(final, base_of(f), final_ext(f));
	}
	if ((ret == 0) && commit) {
		if (f->keys && (f->pos == 0U)) {
			/* an empty keys file is no keys file */
			const int rc = fs_unlink(final);

			ret = ((rc == 0) || (rc == -ENOENT)) ? 0 : -EIO;
		} else {
			ret = map_err(fs_rename(tmp, final));
			ret = (ret == -ENOENT) ? -EIO : ret;
		}
	}
	if ((ret != 0) || !commit || (f->keys && (f->pos == 0U))) {
		/* discard: the .tmp goes (absent after a rename) */
		if (make_path(tmp, base_of(f), ".tmp") == 0) {
			(void)fs_unlink(tmp);
		}
	}
	return ret;
}

int mimc_storage_close(struct mimc_storage_file *f, bool commit)
{
	int ret = -EINVAL;

	__ASSERT_NO_MSG(f != NULL);
	if (is_open(f) && f->write && commit && (f->err == 0) && mimc_storage_track_has_reader(f)) {
		ret = -EBUSY; /* the rename would replace a file a reader has open */
	} else if (is_open(f)) {
		if (f->write) {
			ret = close_write(f, commit);
		} else {
			ret = (fs_close(&f->fp) == 0) ? 0 : -EIO;
		}
		f->open = false;
		mimc_storage_track_close(f);
	} else {
		/* not open: ret stays -EINVAL */
	}
	return ret;
}

int mimc_storage_list(int (*cb)(const char *name, size_t size, void *ctx), void *ctx)
{
	char base[NAME_MAX + 1U];
	struct fs_dir_t dir;
	struct fs_dirent ent;
	int ret = 0;
	int rc;

	__ASSERT_NO_MSG(cb != NULL);
	ret = ensure_ready();
	if (ret == 0) {
		fs_dir_t_init(&dir);
		rc = fs_opendir(&dir, MOUNT);
		ret = (rc == 0) ? 0 : -EIO;
		while (rc == 0) {
			rc = fs_readdir(&dir, &ent);
			if (rc != 0) {
				ret = -EIO;
			} else if (ent.name[0] == '\0') {
				rc = 1; /* end of directory */
			} else if (split_name(&ent, "nfc", base) && mimc_storage_name_valid(base)) {
				ret = cb(base, ent.size, ctx);
				rc = (ret == 0) ? 0 : 1;
			} else {
				/* not a card: .tmp, keys.txt, foreign file or directory */
			}
		}
		if ((fs_closedir(&dir) != 0) && (ret == 0)) {
			ret = -EIO;
		}
	}
	return ret;
}

int mimc_storage_remove(const char *name)
{
	char path[PATH_LEN];
	int ret = -EINVAL;

	if (mimc_storage_name_valid(name)) {
		ret = ensure_ready();
		if (ret == 0) {
			ret = make_path(path, name, ".nfc");
		}
		if (ret == 0) {
			ret = map_err(fs_unlink(path));
			ret = (ret == -ENOSPC) ? -EIO : ret;
		}
	}
	return ret;
}
