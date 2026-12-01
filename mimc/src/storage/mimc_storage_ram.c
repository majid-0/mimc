/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* RAM storage backend (R2b §C.3): MIMC_STORAGE_RAM_SLOTS card files plus
 * one spare slot, all static (.bss, no init call, so the store survives
 * a session's start/stop). A write goes to a free slot marked STAGING; commit
 * names it and frees the old slot of that name (a swap), discard frees it.
 * A reader therefore sees the old file or the new one, never a mix. The
 * keys file is one more named file ("keys") in the same pool: it counts
 * against RAM_SLOTS, list skips it, and committing it empty removes it.
 * Not thread-safe: the caller (device/, keys/) holds mimc_storage_lock() from open to close. */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "storage/mimc_storage.h"
#include "util/mimc_buf.h"

#define CARDS_MAX ((size_t)CONFIG_MIMC_STORAGE_RAM_SLOTS)
#define POOL      (CARDS_MAX + 1U) /* + one spare for staging */
#define SLOT_SIZE ((size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE)
#define NAME_MAX  ((size_t)CONFIG_MIMC_STORAGE_NAME_MAX)

BUILD_ASSERT(POOL <= (size_t)INT8_MAX, "slot index fits int8_t");

enum {
	SLOT_FREE = 0,
	SLOT_STAGING,
	SLOT_USED
};

struct slot {
	uint8_t state;                 /* SLOT_FREE, SLOT_STAGING or SLOT_USED */
	char name[MAX(NAME_MAX, sizeof(MIMC_STORAGE_KEYS_NAME) - 1U) + 1U]; /* card or "keys" */
	size_t len;
	uint8_t data[SLOT_SIZE];
};

static struct slot slots[POOL];

static const char *file_name(enum mimc_storage_kind k, const char *name)
{
	const char *n = NULL;

	if (k == MIMC_STORAGE_KEYS) {
		n = MIMC_STORAGE_KEYS_NAME;
	} else if ((k == MIMC_STORAGE_CARD) && mimc_storage_name_valid(name)) {
		n = name;
	} else {
		/* bad kind or name: NULL */
	}
	return n;
}

static int find_used(const char *name)
{
	int found = -1;

	for (size_t i = 0U; (found < 0) && (i < POOL); i++) {
		if ((slots[i].state == (uint8_t)SLOT_USED) && (strcmp(slots[i].name, name) == 0)) {
			found = (int)i;
		}
	}
	return found;
}

/* Mark @p sl free; its old text (a card file or the keys file) does not stay in RAM. */
static void slot_free(struct slot *sl)
{
	mimc_wipe(sl->data, sizeof(sl->data));
	sl->state = (uint8_t)SLOT_FREE;
	sl->len = 0U;
}

static int find_free(void)
{
	int found = -1;

	for (size_t i = 0U; (found < 0) && (i < POOL); i++) {
		if (slots[i].state == (uint8_t)SLOT_FREE) {
			found = (int)i;
		}
	}
	return found;
}

/* Files stored, the keys file included. */
static size_t files_used(void)
{
	size_t n = 0U;

	for (size_t i = 0U; i < POOL; i++) {
		if (slots[i].state == (uint8_t)SLOT_USED) {
			n++;
		}
	}
	return n;
}

static bool is_keys(const struct slot *sl)
{
	return strcmp(sl->name, MIMC_STORAGE_KEYS_NAME) == 0;
}

/* A zero-initialised handle is closed (open == false). */
static bool is_open(const struct mimc_storage_file *f)
{
	return f->open && (f->slot >= 0) && ((size_t)f->slot < POOL);
}

int mimc_storage_open(struct mimc_storage_file *f, enum mimc_storage_kind k, const char *name,
		     bool write)
{
	const char *n = file_name(k, name);
	int ret = 0;
	int s = -1;

	__ASSERT_NO_MSG(f != NULL);
	if (f->open) {
		ret = -EBUSY; /* the open file is left as it is */
	} else if (n == NULL) {
		ret = -EINVAL;
	} else if (mimc_storage_track_open(f, k, n, write) != 0) {
		ret = -EBUSY; /* a writer of this file is open, or the table is full */
	} else if (!write) {
		s = find_used(n);
		ret = (s >= 0) ? 0 : -ENOENT;
	} else {
		/* A new file (card or keys) needs one of the CARDS_MAX slots, so
		 * the spare always stays free for staging an overwrite. */
		if ((find_used(n) < 0) && (files_used() >= CARDS_MAX)) {
			ret = -ENOSPC;
		} else {
			s = find_free();
			ret = (s >= 0) ? 0 : -ENOSPC;
		}
		if (ret == 0) {
			slots[s].state = (uint8_t)SLOT_STAGING;
			(void)strncpy(slots[s].name, n, sizeof(slots[s].name) - 1U);
			slots[s].name[sizeof(slots[s].name) - 1U] = '\0';
			slots[s].len = 0U;
		}
	}
	if ((ret != 0) && (ret != -EBUSY) && (n != NULL)) {
		mimc_storage_track_close(f); /* recorded above, then the open failed */
	}
	if (ret != -EBUSY) {
		f->open = (ret == 0);
		f->slot = (ret == 0) ? (int8_t)s : (int8_t)-1;
		f->pos = 0U;
		f->len = (ret == 0) ? slots[s].len : 0U;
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
		const struct slot *sl = &slots[f->slot];
		const size_t n = MIN(len, sl->len - f->pos);

		(void)memcpy(buf, &sl->data[f->pos], n);
		f->pos += n;
		ret = (ssize_t)n;
	}
	return ret;
}

ssize_t mimc_storage_write(struct mimc_storage_file *f, const uint8_t *buf, size_t len)
{
	ssize_t ret = -EINVAL;

	__ASSERT_NO_MSG((f != NULL) && ((buf != NULL) || (len == 0U)));
	if (is_open(f) && f->write) {
		struct slot *sl = &slots[f->slot];

		if (f->err != 0) {
			ret = f->err;
		} else if (len > (SLOT_SIZE - sl->len)) {
			f->err = -ENOSPC;
			ret = f->err;
		} else {
			(void)memcpy(&sl->data[sl->len], buf, len);
			sl->len += len;
			f->pos = sl->len;
			ret = (ssize_t)len;
		}
	}
	return ret;
}

int mimc_storage_close(struct mimc_storage_file *f, bool commit)
{
	int ret = -EINVAL;

	__ASSERT_NO_MSG(f != NULL);
	if (is_open(f) && f->write && commit && (f->err == 0) && mimc_storage_track_has_reader(f)) {
		ret = -EBUSY; /* a reader of this file is open: nothing done */
	} else if (is_open(f)) {
		struct slot *sl = &slots[f->slot];

		ret = 0;
		if (f->write) {
			if (commit && (f->err == 0)) {
				const int old = find_used(sl->name);

				/* the swap: the new slot takes the name, the old one is
				 * freed. An empty keys file is no keys file. */
				const bool gone = is_keys(sl) && (sl->len == 0U);

				if (gone) {
					slot_free(sl);
				} else {
					sl->state = (uint8_t)SLOT_USED;
				}
				if (old >= 0) {
					slot_free(&slots[old]);
				}
			} else {
				ret = f->err;
				slot_free(sl);
			}
		}
		f->open = false;
		f->slot = (int8_t)-1;
		mimc_storage_track_close(f);
	} else {
		/* not open: ret stays -EINVAL */
	}
	return ret;
}

int mimc_storage_list(int (*cb)(const char *name, size_t size, void *ctx), void *ctx)
{
	int ret = 0;

	__ASSERT_NO_MSG(cb != NULL);
	for (size_t i = 0U; (ret == 0) && (i < POOL); i++) {
		if ((slots[i].state == (uint8_t)SLOT_USED) && !is_keys(&slots[i])) {
			ret = cb(slots[i].name, slots[i].len, ctx);
		}
	}
	return ret;
}

int mimc_storage_remove(const char *name)
{
	int ret = -EINVAL;

	if (mimc_storage_name_valid(name)) {
		const int s = find_used(name);

		if (s >= 0) {
			slot_free(&slots[s]);
			ret = 0;
		} else {
			ret = -ENOENT;
		}
	}
	return ret;
}

#if defined(CONFIG_ZTEST)
bool mimc_storage_ram_test_free_zero(void)
{
	bool zero = true;

	for (size_t i = 0U; i < POOL; i++) {
		if (slots[i].state == (uint8_t)SLOT_FREE) {
			for (size_t j = 0U; j < SLOT_SIZE; j++) {
				zero = zero && (slots[i].data[j] == 0U);
			}
		}
	}
	return zero;
}
#endif
