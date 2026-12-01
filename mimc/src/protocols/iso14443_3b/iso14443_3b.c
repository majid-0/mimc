/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 3B card model, re-derived from ISO/IEC 14443-3 §7.9 (ATQB). Behaviour
 * reference: the upstream 3B model (reset, copy, is_equal, protocol type).
 * Caller-owned: no alloc/free. */

#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/protocols/iso14443_3b.h>
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

#define PROTO_TYPE_ISO_DEP 0x01U
#define NIBBLE_SHIFT       4U

void iso14443_3b_reset(struct iso14443_3b_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void iso14443_3b_copy(struct iso14443_3b_data *dst, const struct iso14443_3b_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));

	*dst = *src;
}
#endif

bool iso14443_3b_is_equal(const struct iso14443_3b_data *a, const struct iso14443_3b_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return (memcmp(a->pupi, b->pupi, sizeof(a->pupi)) == 0) &&
	       (memcmp(a->app_data, b->app_data, sizeof(a->app_data)) == 0) &&
	       (memcmp(a->proto_info, b->proto_info, sizeof(a->proto_info)) == 0);
}

bool iso14443_3b_supports_iso_dep(const struct iso14443_3b_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	return (d->proto_info[1] & PROTO_TYPE_ISO_DEP) != 0U;
}

uint8_t iso14443_3b_fsci(const struct iso14443_3b_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	return (uint8_t)(d->proto_info[1] >> NIBBLE_SHIFT);
}

uint8_t iso14443_3b_fwi(const struct iso14443_3b_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	return (uint8_t)(d->proto_info[2] >> NIBBLE_SHIFT);
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *iso14443_3b_uid(const union mimc_protocol_data *d, size_t *len)
{
	*len = ISO14443_3B_PUPI_LEN;
	return d->iso14443_3b.pupi;
}

static bool iso14443_3b_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return iso14443_3b_is_equal(&a->iso14443_3b, &b->iso14443_3b);
}

static void iso14443_3b_entry_reset(union mimc_protocol_data *d)
{
	iso14443_3b_reset(&d->iso14443_3b);
}

const struct mimc_protocol_entry iso14443_3b_entry = {
	.id = MIMC_PROTOCOL_ISO14443_3B,
	.uid = iso14443_3b_uid,
	.is_equal = iso14443_3b_equal,
	.reset = iso14443_3b_entry_reset,
};
