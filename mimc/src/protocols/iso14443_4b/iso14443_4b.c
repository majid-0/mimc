/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4B card model. Behavioural reference: Flipper lib/nfc/protocols/
 * iso14443_4b/iso14443_4b.c:60-70 (the model is the 3B model). FSC and FWT
 * come from the ATQB (ISO/IEC 14443-3 §7.9.1: max frame size code, FWI),
 * FWT in microseconds and capped at the WTX budget. */

#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/iso14443_4b.h>

#include "util/mimc_isodep.h"
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

void iso14443_4b_reset(struct iso14443_4b_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void iso14443_4b_copy(struct iso14443_4b_data *dst, const struct iso14443_4b_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));

	*dst = *src;
}
#endif

bool iso14443_4b_is_equal(const struct iso14443_4b_data *a, const struct iso14443_4b_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return iso14443_3b_is_equal(&a->iso14443_3b, &b->iso14443_3b);
}

uint16_t iso14443_4b_fsc(const struct iso14443_4b_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	return mimc_isodep_fsx(MIN(iso14443_3b_fsci(&d->iso14443_3b), (uint8_t)ISO14443_4B_FSCI_MAX));
}

uint32_t iso14443_4b_fwt_us(const struct iso14443_4b_data *d)
{
	const uint32_t cap = (uint32_t)CONFIG_MIMC_ISO14443_4B_WTX_MAX_MS * 1000U;
	uint32_t fwt;

	__ASSERT_NO_MSG(d != NULL);

	fwt = mimc_isodep_fwt_us(iso14443_3b_fwi(&d->iso14443_3b));
	return (fwt > cap) ? cap : fwt;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *iso14443_4b_uid(const union mimc_protocol_data *d, size_t *len)
{
	*len = ISO14443_3B_PUPI_LEN;
	return d->iso14443_4b.iso14443_3b.pupi;
}

static bool iso14443_4b_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return iso14443_4b_is_equal(&a->iso14443_4b, &b->iso14443_4b);
}

static void iso14443_4b_entry_reset(union mimc_protocol_data *d)
{
	iso14443_4b_reset(&d->iso14443_4b);
}

const struct mimc_protocol_entry iso14443_4b_entry = {
	.id = MIMC_PROTOCOL_ISO14443_4B,
	.uid = iso14443_4b_uid,
	.is_equal = iso14443_4b_equal,
	.reset = iso14443_4b_entry_reset,
};
