/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NTAG 424 DNA card model. */

#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/ntag424.h>
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

void ntag424_reset(struct ntag424_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void ntag424_copy(struct ntag424_data *dst, const struct ntag424_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));

	*dst = *src;
}
#endif

bool ntag424_is_equal(const struct ntag424_data *a, const struct ntag424_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a) &&
	       (a->has_version == b->has_version) &&
	       (memcmp(a->version, b->version, NTAG424_VERSION_SIZE) == 0) &&
	       (a->uid_len == b->uid_len) && (a->uid_len <= NTAG424_UID_SIZE) &&
	       (memcmp(a->uid, b->uid, a->uid_len) == 0) &&
	       (a->file_comm == b->file_comm) && (a->file_size == b->file_size) &&
	       (memcmp(a->file, b->file, MIN(a->file_size, NTAG424_FILE_MAX)) == 0);
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *ntag424_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->ntag424.iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool ntag424_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return ntag424_is_equal(&a->ntag424, &b->ntag424);
}

static void ntag424_entry_reset(union mimc_protocol_data *d)
{
	ntag424_reset(&d->ntag424);
}

const struct mimc_protocol_entry ntag424_entry = {
	.id = MIMC_PROTOCOL_NTAG424,
	.uid = ntag424_uid,
	.is_equal = ntag424_equal,
	.reset = ntag424_entry_reset,
};
