/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4A card model. Behavioural reference: Flipper lib/nfc/protocols/
 * iso14443_4a/iso14443_4a.c (reset, copy, is_equal) and :222-255 (FSCI,
 * FWT). Differences: the ATS is kept as its TL..Tk bytes (no SimpleArray, no
 * heap), is_equal also compares the ATS (Flipper compares the 3A part only,
 * iso14443_4a.c:190-195), FSCI 13..15 read as 4096 and FWT is in
 * microseconds, capped at the WTX budget. */

#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/protocols/iso14443_4a.h>

#include "util/mimc_isodep.h"
#include "protocols/mimc_protocols.h"

#define FSC_DEFAULT 32U /* FSCI 2 (§5.2.3) */

void iso14443_4a_reset(struct iso14443_4a_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

void iso14443_4a_copy(struct iso14443_4a_data *dst, const struct iso14443_4a_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));

	*dst = *src;
}

bool iso14443_4a_is_equal(const struct iso14443_4a_data *a, const struct iso14443_4a_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return iso14443_3a_is_equal(&a->iso14443_3a, &b->iso14443_3a) &&
	       (a->ats_len == b->ats_len) && (a->ats_len <= ISO14443_4A_ATS_MAX) &&
	       (memcmp(a->ats, b->ats, a->ats_len) == 0);
}

/* Parse the stored ATS; false when there is none or it is malformed. */
static bool ats_of(const struct iso14443_4a_data *d, struct mimc_isodep_ats *a)
{
	bool ok = false;

	if ((d->ats_len > 0U) && (d->ats_len <= ISO14443_4A_ATS_MAX)) {
		ok = (mimc_isodep_ats_parse(d->ats, d->ats_len, a) == 0);
	}
	return ok;
}

uint16_t iso14443_4a_fsc(const struct iso14443_4a_data *d)
{
	struct mimc_isodep_ats a;
	uint16_t fsc = FSC_DEFAULT;

	__ASSERT_NO_MSG(d != NULL);

	if (ats_of(d, &a)) {
		fsc = mimc_isodep_fsx(mimc_isodep_ats_fsci(&a));
	}
	return fsc;
}

uint32_t iso14443_4a_fwt_us(const struct iso14443_4a_data *d)
{
	const uint32_t cap = (uint32_t)CONFIG_MIMC_ISO14443_4A_WTX_MAX_MS * 1000U;
	struct mimc_isodep_ats a;
	uint32_t fwt = ISO14443_4A_FWT_DEFAULT_US;

	__ASSERT_NO_MSG(d != NULL);

	if (ats_of(d, &a)) {
		fwt = mimc_isodep_fwt_us(mimc_isodep_ats_fwi(&a));
	}
	return (fwt > cap) ? cap : fwt;
}

bool iso14443_4a_supports_iso_dep(const struct iso14443_3a_data *a)
{
	__ASSERT_NO_MSG(a != NULL);

	return (a->sak & ISO14443_4A_SAK_ISO_DEP) != 0U;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *iso14443_4a_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool iso14443_4a_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a);
}

static void iso14443_4a_entry_reset(union mimc_protocol_data *d)
{
	iso14443_4a_reset(&d->iso14443_4a);
}

const struct mimc_protocol_entry iso14443_4a_entry = {
	.id = MIMC_PROTOCOL_ISO14443_4A,
	.uid = iso14443_4a_uid,
	.is_equal = iso14443_4a_equal,
	.reset = iso14443_4a_entry_reset,
};
