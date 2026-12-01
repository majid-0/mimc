/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* 4A model: reset/copy/is_equal, FSC and FWT from the ATS, the SAK test. */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/iso14443_4a.h>

static const uint8_t ats_sample[] = {0x06, 0x75, 0x77, 0x81, 0x02, 0x80};

static void make(struct iso14443_4a_data *d, const uint8_t *ats, uint8_t n)
{
	iso14443_4a_reset(d);
	d->iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x48, 0x6A, 0x32, 0x33, 0x58, 0x80},
		.uid_len = 7U,
		.atqa = {0x44, 0x03},
		.sak = 0x20U,
	};
	(void)memcpy(d->ats, ats, n);
	d->ats_len = n;
}

/* Fails if reset leaves a byte, copy drops the ATS, or is_equal ignores the
 * ATS length, an ATS byte or the 3A part. */
ZTEST(nfcs_isodep_model, test_reset_copy_equal)
{
	struct iso14443_4a_data a;
	struct iso14443_4a_data b;
	static const uint8_t zero[sizeof(a)];

	(void)memset(&a, 0x5A, sizeof(a));
	iso14443_4a_reset(&a);
	zassert_mem_equal(&a, zero, sizeof(a));

	make(&a, ats_sample, sizeof(ats_sample));
	iso14443_4a_copy(&b, &a);
	zassert_true(iso14443_4a_is_equal(&a, &b));

	b.ats[5] ^= 1U;
	zassert_false(iso14443_4a_is_equal(&a, &b), "ATS byte ignored");
	b.ats[5] ^= 1U;
	b.ats_len = 5U;
	zassert_false(iso14443_4a_is_equal(&a, &b), "ATS length ignored");
	b.ats_len = 6U;
	b.iso14443_3a.sak = 0x28U;
	zassert_false(iso14443_4a_is_equal(&a, &b), "3A ignored");
	/* bytes past ats_len do not count */
	make(&b, ats_sample, sizeof(ats_sample));
	b.ats[20] = 0xEEU;
	zassert_true(iso14443_4a_is_equal(&a, &b));
}

/* Fails if FSC is not read from T0's FSCI (5 → 64), the TL 1 default (32),
 * or an RFU FSCI does not read as 4096.
 */
ZTEST(nfcs_isodep_model, test_fsc_from_fsci)
{
	struct iso14443_4a_data d;
	static const uint8_t tl1[] = {0x01};
	static const uint8_t fsci8[] = {0x02, 0x08};
	static const uint8_t fsci14[] = {0x02, 0x0E};

	make(&d, ats_sample, sizeof(ats_sample));
	zassert_equal(iso14443_4a_fsc(&d), 64U);
	make(&d, tl1, sizeof(tl1));
	zassert_equal(iso14443_4a_fsc(&d), 32U);
	make(&d, tl1, 0U);
	zassert_equal(iso14443_4a_fsc(&d), 32U);
	make(&d, fsci8, sizeof(fsci8));
	zassert_equal(iso14443_4a_fsc(&d), 256U);
	make(&d, fsci14, sizeof(fsci14));
	zassert_equal(iso14443_4a_fsc(&d), 4096U);
}

/* Fails if FWT is not from TB(1)'s FWI (8 → 77.4 ms), the default without
 * TB(1) is not 4834 us, or FWI 14 is not capped at WTX_MAX_MS. */
ZTEST(nfcs_isodep_model, test_fwt_from_fwi)
{
	struct iso14443_4a_data d;
	static const uint8_t fwi8[] = {0x03, 0x20, 0x80};
	static const uint8_t fwi14[] = {0x03, 0x20, 0xE0};

	make(&d, ats_sample, sizeof(ats_sample)); /* TB(1) 81: FWI 8 */
	zassert_equal(iso14443_4a_fwt_us(&d), 77329U, "%u", iso14443_4a_fwt_us(&d));
	make(&d, fwi8, sizeof(fwi8));
	zassert_equal(iso14443_4a_fwt_us(&d), 77329U);
	make(&d, ats_sample, 2U);
	d.ats[0] = 2U;
	zassert_equal(iso14443_4a_fwt_us(&d), ISO14443_4A_FWT_DEFAULT_US);
	make(&d, fwi14, sizeof(fwi14));
	zassert_true(iso14443_4a_fwt_us(&d) <= (CONFIG_MIMC_ISO14443_4A_WTX_MAX_MS * 1000U));
}

/* Fails if a SAK without bit 0x20 claims ISO-DEP or one with it does not. */
ZTEST(nfcs_isodep_model, test_supports_iso_dep)
{
	struct iso14443_3a_data a = {.sak = 0x20U};

	zassert_true(iso14443_4a_supports_iso_dep(&a));
	a.sak = 0x28U;
	zassert_true(iso14443_4a_supports_iso_dep(&a));
	a.sak = 0x00U;
	zassert_false(iso14443_4a_supports_iso_dep(&a));
	a.sak = 0x08U;
	zassert_false(iso14443_4a_supports_iso_dep(&a));
}

ZTEST_SUITE(nfcs_isodep_model, NULL, NULL, NULL, NULL, NULL);
