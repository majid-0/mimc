/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Aliro model: reset, is_equal, the constant tables (AIDs, the reader key is
 * the P-256 generator) and the model's size.
 */

#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/aliro.h>

static struct aliro_data a;
static struct aliro_data b;

/* SEC 2 v2 §2.4.2 / FIPS 186-4 D.1.2.3: the P-256 base point G. */
static const uint8_t p256_g[ALIRO_PUB_KEY_LEN] = {
	0x04,
	0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
	0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
	0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
	0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
};

static void fill(struct aliro_data *d)
{
	aliro_reset(d);
	d->iso14443_4a.iso14443_3a.uid_len = 7U;
	d->iso14443_4a.iso14443_3a.uid[0] = 0x04U;
	d->select_len = 4U;
	(void)memset(d->select_rsp, 0x11, d->select_len);
	d->auth0_req_len = 87U;
	(void)memset(d->auth0_req, 0x22, d->auth0_req_len);
	d->auth0_rsp_len = 90U;
	(void)memset(d->auth0_rsp, 0x33, d->auth0_rsp_len);
	d->transcript_len = 181U;
	(void)memset(d->transcript, 0x44, d->transcript_len);
}

/* Fails if reset leaves any byte non-zero. */
ZTEST(aliro_model, test_reset_zeroes)
{
	static const struct aliro_data zero;

	(void)memset(&a, 0xA5, sizeof(a));
	aliro_reset(&a);
	zassert_mem_equal(&a, &zero, sizeof(a));
}

/* Fails if is_equal misses a change in any stored field, or compares bytes
 * past a length. */
ZTEST(aliro_model, test_is_equal_each_field)
{
	fill(&a);
	fill(&b);
	zassert_true(aliro_is_equal(&a, &b));
	b.transcript[200] = 0x99U; /* past transcript_len: not compared */
	b.auth0_rsp[150] = 0x99U;
	zassert_true(aliro_is_equal(&a, &b));

	b.iso14443_4a.iso14443_3a.uid[0] ^= 1U;
	zassert_false(aliro_is_equal(&a, &b), "4A");
	fill(&b);
	b.select_rsp[3] ^= 1U;
	zassert_false(aliro_is_equal(&a, &b), "select");
	fill(&b);
	b.select_len--;
	zassert_false(aliro_is_equal(&a, &b), "select_len");
	fill(&b);
	b.auth0_req[86] ^= 1U;
	zassert_false(aliro_is_equal(&a, &b), "auth0_req");
	fill(&b);
	b.auth0_rsp_len--;
	zassert_false(aliro_is_equal(&a, &b), "auth0_rsp_len");
	fill(&b);
	b.auth0_rsp[0] ^= 1U;
	zassert_false(aliro_is_equal(&a, &b), "auth0_rsp");
	fill(&b);
	b.transcript[180] ^= 1U;
	zassert_false(aliro_is_equal(&a, &b), "transcript");
	fill(&b);
	b.transcript_len++;
	zassert_false(aliro_is_equal(&a, &b), "transcript_len");
}

/* Fails if is_equal reads past an array for a corrupt length (a model
 * from outside): such a model is never equal. */
ZTEST(aliro_model, test_is_equal_corrupt_lengths_false)
{
	fill(&a);
	fill(&b);
	a.select_len = 0xFFU;
	b.select_len = 0xFFU;
	zassert_false(aliro_is_equal(&a, &b));
	fill(&a);
	fill(&b);
	a.transcript_len = UINT16_MAX;
	b.transcript_len = UINT16_MAX;
	zassert_false(aliro_is_equal(&a, &b));
}

/* Fails if the AIDs differ from CSA Aliro 1.0 Table 10-3 (doc
 * 26-42802-001), the reader key from 04 || G (a constant, not a
 * generated key), or the framing source string from the spec it follows. */
ZTEST(aliro_model, test_constants)
{
	static const uint8_t exp_aid[] = {0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x01};
	static const uint8_t step_aid[] = {0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x02};

	zassert_mem_equal(aliro_expedited_aid, exp_aid, ALIRO_AID_LEN);
	zassert_mem_equal(aliro_stepup_aid, step_aid, ALIRO_AID_LEN);
	zassert_mem_equal(aliro_reader_ephemeral_pub, p256_g, ALIRO_PUB_KEY_LEN);
	zassert_str_equal(ALIRO_FRAMING_SOURCE, "CSA Aliro 1.0 (26-42802-001)");
	zassert_equal(ALIRO_FCI_MAX, 128U);
}

/* Fails if struct aliro_data outgrows the Ultralight model (1104 B),
 * which would grow union mimc_protocol_data at the defaults. */
ZTEST(aliro_model, test_model_fits_union_at_defaults)
{
	TC_PRINT("sizeof(struct aliro_data) = %u\n", (unsigned int)sizeof(struct aliro_data));
	if (CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX == 512) {
		zassert_true(sizeof(struct aliro_data) <= 1104U);
	}
}

ZTEST_SUITE(aliro_model, NULL, NULL, NULL, NULL, NULL);
