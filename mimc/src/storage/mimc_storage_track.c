/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Open-handle table, shared by every backend (review M1/M3): at most one
 * writer per file, and no commit while a reader of that file is open (on fs
 * the rename would replace the file under the reader). A file is named by
 * its card name, or by "keys" (reserved, so never a card). Bounded at
 * MIMC_STORAGE_OPEN_MAX handles. Not thread-safe: used only from the backend,
 * under mimc_storage_lock(). */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "storage/mimc_storage.h"

#define NAME_LEN (MAX((size_t)CONFIG_MIMC_STORAGE_NAME_MAX, sizeof(MIMC_STORAGE_KEYS_NAME) - 1U) + 1U)

struct open_entry {
	const struct mimc_storage_file *f; /* NULL: free */
	bool write;
	char name[NAME_LEN];
};

static struct open_entry table[MIMC_STORAGE_OPEN_MAX];

static const char *file_of(enum mimc_storage_kind k, const char *name)
{
	return (k == MIMC_STORAGE_KEYS) ? MIMC_STORAGE_KEYS_NAME : name;
}

static struct open_entry *find(const struct mimc_storage_file *f)
{
	struct open_entry *e = NULL;

	for (size_t i = 0U; (e == NULL) && (i < ARRAY_SIZE(table)); i++) {
		if (table[i].f == f) {
			e = &table[i];
		}
	}
	return e;
}

int mimc_storage_track_open(const struct mimc_storage_file *f, enum mimc_storage_kind k,
			   const char *name, bool write)
{
	const char *n = file_of(k, name);
	struct open_entry *slot = NULL;
	int ret = 0;

	__ASSERT_NO_MSG((f != NULL) && (n != NULL));
	for (size_t i = 0U; (ret == 0) && (i < ARRAY_SIZE(table)); i++) {
		if (table[i].f == NULL) {
			slot = (slot == NULL) ? &table[i] : slot;
		} else if (write && table[i].write && (strcmp(table[i].name, n) == 0)) {
			ret = -EBUSY; /* one writer per file */
		} else {
			/* another file, or a reader */
		}
	}
	if ((ret == 0) && (slot == NULL)) {
		ret = -EBUSY; /* MIMC_STORAGE_OPEN_MAX handles open */
	}
	if (ret == 0) {
		slot->f = f;
		slot->write = write;
		(void)strncpy(slot->name, n, sizeof(slot->name) - 1U);
		slot->name[sizeof(slot->name) - 1U] = '\0';
	}
	return ret;
}

bool mimc_storage_track_has_reader(const struct mimc_storage_file *f)
{
	const struct open_entry *self = find(f);
	bool found = false;

	for (size_t i = 0U; (self != NULL) && !found && (i < ARRAY_SIZE(table)); i++) {
		found = (table[i].f != NULL) && (&table[i] != self) && !table[i].write &&
			(strcmp(table[i].name, self->name) == 0);
	}
	return found;
}

void mimc_storage_track_close(const struct mimc_storage_file *f)
{
	struct open_entry *e = find(f);

	if (e != NULL) {
		e->f = NULL;
	}
}
