/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/iso14443_3a/iso14443_3a.c
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* 3A card model. Derived from Flipper lib/nfc/protocols/iso14443_3a/
 * iso14443_3a.c (reset, copy, is_equal); alloc/free dropped (caller-owned). */

#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/protocols/iso14443_3a.h>
#include "protocols/mimc_protocols.h"

void iso14443_3a_reset(struct iso14443_3a_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

void iso14443_3a_copy(struct iso14443_3a_data *dst, const struct iso14443_3a_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));

	*dst = *src;
}

bool iso14443_3a_is_equal(const struct iso14443_3a_data *a, const struct iso14443_3a_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return (a->uid_len == b->uid_len) && (a->uid_len <= ISO14443_3A_UID_MAX) &&
	       (memcmp(a->uid, b->uid, a->uid_len) == 0) && (a->atqa[0] == b->atqa[0]) &&
	       (a->atqa[1] == b->atqa[1]) && (a->sak == b->sak);
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *iso14443_3a_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool iso14443_3a_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return iso14443_3a_is_equal(&a->iso14443_3a, &b->iso14443_3a);
}

static void iso14443_3a_entry_reset(union mimc_protocol_data *d)
{
	iso14443_3a_reset(&d->iso14443_3a);
}

const struct mimc_protocol_entry iso14443_3a_entry = {
	.id = MIMC_PROTOCOL_ISO14443_3A,
	.uid = iso14443_3a_uid,
	.is_equal = iso14443_3a_equal,
	.reset = iso14443_3a_entry_reset,
};
