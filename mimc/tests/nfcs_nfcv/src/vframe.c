/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdbool.h>
#include <string.h>

#include "vframe.h"

size_t vframe_build(uint8_t *out, uint8_t flags, uint8_t cmd, const uint8_t *uid, const uint8_t *p,
		    size_t n)
{
	const bool custom = (cmd >= ISO15693_3_CMD_CUSTOM_START);
	size_t len = 0U;

	out[len++] = flags;
	out[len++] = cmd;
	if (custom && (n > 0U)) {
		out[len++] = p[0];
		p++;
		n--;
	}
	if (uid != NULL) {
		for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
			out[len++] = uid[ISO15693_3_UID_LEN - 1U - i];
		}
	}
	if (n > 0U) {
		(void)memcpy(&out[len], p, n);
		len += n;
	}
	return len;
}
