/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Card name rule, shared by every backend (R2b §C.1): a name is one path
 * component with no extension, so it never escapes the card directory. */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "storage/mimc_storage.h"

static bool name_char_ok(char c)
{
	return ((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) ||
	       ((c >= '0') && (c <= '9')) || (c == '_') || (c == '-');
}

bool mimc_storage_name_valid(const char *name)
{
	bool ok = (name != NULL);
	size_t n = 0U;

	while (ok && (name[n] != '\0')) {
		ok = (n < (size_t)CONFIG_MIMC_STORAGE_NAME_MAX) && name_char_ok(name[n]);
		n++;
	}
	if (ok) {
		ok = (n > 0U) && (strcmp(name, MIMC_STORAGE_KEYS_NAME) != 0);
	}
	return ok;
}
