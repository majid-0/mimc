/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_apdu.h"
#include "util/mimc_buf.h"

MIMC_BUF_DEFINE(tx, 320U);
MIMC_BUF_DEFINE(small, 6U);

static uint8_t big[7U + 300U];

static void expect_hdr(const struct mimc_apdu *a, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2)
{
	zassert_equal(a->cla, cla);
	zassert_equal(a->ins, ins);
	zassert_equal(a->p1, p1);
	zassert_equal(a->p2, p2);
}

/* Parse @p in, build it back, and require the identical bytes. */
static void roundtrip(const uint8_t *in, size_t len)
{
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, len, &a), 0);
	zassert_equal(mimc_apdu_build(&tx, &a), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), len);
	zassert_mem_equal(mimc_buf_cdata(&tx), in, len);
}

ZTEST(util_apdu, test_case1)
{
	static const uint8_t in[] = { 0x00, 0xA4, 0x00, 0x0C };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	expect_hdr(&a, 0x00, 0xA4, 0x00, 0x0C);
	zassert_equal(a.lc, 0U);
	zassert_false(a.has_le);
	zassert_false(a.extended);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case2s)
{
	static const uint8_t in[] = { 0x00, 0xB0, 0x00, 0x00, 0x0F };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.lc, 0U);
	zassert_true(a.has_le);
	zassert_equal(a.le, 15U);
	zassert_false(a.extended);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_five_bytes_is_always_2s)
{
	static const uint8_t in[] = { 0x00, 0xA4, 0x04, 0x00, 0x00 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.lc, 0U);
	zassert_true(a.has_le);
	zassert_equal(a.le, 256U);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case3s)
{
	static const uint8_t in[] = { 0x00, 0xD6, 0x00, 0x00, 0x02, 0xAA, 0xBB };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.lc, 2U);
	zassert_false(a.has_le);
	zassert_equal_ptr(a.data, &in[5]);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case4s_select)
{
	static const uint8_t in[] = { 0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00,
				      0x00, 0x85, 0x01, 0x01, 0x00 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	expect_hdr(&a, 0x00, 0xA4, 0x04, 0x00);
	zassert_equal(a.lc, 7U);
	zassert_equal_ptr(a.data, &in[5]);
	zassert_true(a.has_le);
	zassert_equal(a.le, 256U);
	zassert_false(a.extended);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case3s_max_lc)
{
	struct mimc_apdu a = { 0 };

	memset(big, 0x5A, 5U + 255U);
	big[0] = 0x00;
	big[1] = 0xD6;
	big[2] = 0x00;
	big[3] = 0x00;
	big[4] = 0xFF;
	zassert_equal(mimc_apdu_parse(big, 5U + 255U, &a), 0);
	zassert_equal(a.lc, 255U);
	zassert_false(a.extended);
	roundtrip(big, 5U + 255U);
}

ZTEST(util_apdu, test_case2e)
{
	static const uint8_t in[] = { 0x00, 0xB0, 0x00, 0x00, 0x00, 0x01, 0x00 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.lc, 0U);
	zassert_true(a.has_le);
	zassert_equal(a.le, 256U);
	zassert_true(a.extended);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case2e_le_zero_is_65536)
{
	static const uint8_t in[] = { 0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.le, 65536U);
	zassert_true(a.extended);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case3e_lc256)
{
	struct mimc_apdu a = { 0 };

	memset(big, 0x11, 7U + 256U);
	big[0] = 0x00;
	big[1] = 0xD6;
	big[2] = 0x00;
	big[3] = 0x00;
	big[4] = 0x00;
	big[5] = 0x01;
	big[6] = 0x00;
	zassert_equal(mimc_apdu_parse(big, 7U + 256U, &a), 0);
	zassert_equal(a.lc, 256U);
	zassert_false(a.has_le);
	zassert_true(a.extended);
	zassert_equal_ptr(a.data, &big[7]);
	roundtrip(big, 7U + 256U);
}

ZTEST(util_apdu, test_case4e)
{
	static const uint8_t in[] = { 0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x02,
				      0xAA, 0xBB, 0x01, 0x02 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.lc, 2U);
	zassert_true(a.has_le);
	zassert_equal(a.le, 0x0102U);
	zassert_true(a.extended);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_case4e_le_zero_is_65536)
{
	static const uint8_t in[] = { 0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x01,
				      0xAA, 0x00, 0x00 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(in, sizeof(in), &a), 0);
	zassert_equal(a.le, 65536U);
	roundtrip(in, sizeof(in));
}

ZTEST(util_apdu, test_parse_rejects_malformed)
{
	static const uint8_t two[] = { 0x00, 0xA4 };
	static const uint8_t six_lc0[] = { 0x00, 0xA4, 0x04, 0x00, 0x00, 0x00 };
	static const uint8_t short_by_one[] = { 0x00, 0xA4, 0x04, 0x00, 0x02, 0xAA };
	static const uint8_t long_by_one[] = { 0x00, 0xA4, 0x04, 0x00, 0x01, 0xAA, 0x00, 0x00 };
	static const uint8_t ext_lc0[] = { 0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01 };
	static const uint8_t ext_short[] = { 0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x03, 0xAA };
	static const uint8_t ok[] = { 0x00, 0xA4, 0x04, 0x00 };
	struct mimc_apdu a = { 0 };

	zassert_equal(mimc_apdu_parse(two, sizeof(two), &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(six_lc0, sizeof(six_lc0), &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(short_by_one, sizeof(short_by_one), &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(long_by_one, sizeof(long_by_one), &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(ext_lc0, sizeof(ext_lc0), &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(ext_short, sizeof(ext_short), &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(ok, 0U, &a), -EBADMSG);
	zassert_equal(mimc_apdu_parse(NULL, 4U, &a), -EINVAL);
	zassert_equal(mimc_apdu_parse(ok, sizeof(ok), NULL), -EINVAL);
}

ZTEST(util_apdu, test_build_lc300_is_extended)
{
	static uint8_t d[300];
	struct mimc_apdu a = { .cla = 0x00, .ins = 0xD6, .data = d, .lc = 300U };
	const uint8_t *p;

	memset(d, 0x77, sizeof(d));
	zassert_equal(mimc_apdu_build(&tx, &a), 0);
	p = mimc_buf_cdata(&tx);
	zassert_equal(mimc_buf_size_bytes(&tx), 7U + 300U);
	zassert_equal(p[4], 0x00);
	zassert_equal(p[5], 0x01);
	zassert_equal(p[6], 0x2C);
	zassert_mem_equal(&p[7], d, 300U);
}

ZTEST(util_apdu, test_build_le_over_256_forces_extended_for_both)
{
	static const uint8_t d[] = { 0xAA };
	struct mimc_apdu a = { .ins = 0xA4, .data = d, .lc = 1U, .le = 257U, .has_le = true };
	const uint8_t *p;

	zassert_equal(mimc_apdu_build(&tx, &a), 0);
	p = mimc_buf_cdata(&tx);
	zassert_equal(mimc_buf_size_bytes(&tx), 10U);
	zassert_equal(p[4], 0x00);
	zassert_equal(p[5], 0x00);
	zassert_equal(p[6], 0x01);
	zassert_equal(p[8], 0x01);
	zassert_equal(p[9], 0x01);
}

ZTEST(util_apdu, test_build_le_65536_and_256)
{
	struct mimc_apdu a = { .ins = 0xB0, .le = 65536U, .has_le = true };
	const uint8_t *p;

	zassert_equal(mimc_apdu_build(&tx, &a), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), 7U);
	p = mimc_buf_cdata(&tx);
	zassert_equal(p[5], 0x00);
	zassert_equal(p[6], 0x00);

	a.le = 256U;
	zassert_equal(mimc_apdu_build(&tx, &a), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), 5U);
	zassert_equal(mimc_buf_cdata(&tx)[4], 0x00);
}

ZTEST(util_apdu, test_build_errors)
{
	static const uint8_t d[4] = { 1, 2, 3, 4 };
	struct mimc_apdu a = { .ins = 0xD6, .data = d, .lc = 4U };

	/* 5 + 4 = 9 > 6 */
	zassert_equal(mimc_apdu_build(&small, &a), -EMSGSIZE);
	a.data = NULL;
	zassert_equal(mimc_apdu_build(&tx, &a), -EINVAL);
	a.data = d;
	a.has_le = true;
	a.le = 65537U;
	zassert_equal(mimc_apdu_build(&tx, &a), -EINVAL);
	a.le = 0U;
	zassert_equal(mimc_apdu_build(&tx, &a), -EINVAL);
	zassert_equal(mimc_apdu_build(NULL, &a), -EINVAL);

	/* lc 65535 against the small buffer: size check before any copy */
	a.has_le = false;
	a.lc = 65535U;
	zassert_equal(mimc_apdu_build(&small, &a), -EMSGSIZE);
}

ZTEST(util_apdu, test_failures_leave_output_untouched)
{
	static const uint8_t keep[] = { 1, 2, 3 };
	static const uint8_t d[4] = { 1, 2, 3, 4 };
	static const uint8_t bad[] = { 0x00, 0xA4, 0x04, 0x00, 0x02, 0xAA };
	struct mimc_apdu a = { .ins = 0xD6, .data = d, .lc = 4U };
	struct mimc_apdu out = { .cla = 0x11, .lc = 7U };
	uint16_t sw = 0x1234U;
	size_t n = 77U;

	zassert_equal(mimc_buf_set(&small, keep, sizeof(keep)), 0);
	zassert_equal(mimc_apdu_build(&small, &a), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bytes(&small), sizeof(keep));
	zassert_mem_equal(mimc_buf_cdata(&small), keep, sizeof(keep));
	zassert_equal(mimc_apdu_rsp(&small, d, 5U, MIMC_SW_OK), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bytes(&small), sizeof(keep));
	zassert_mem_equal(mimc_buf_cdata(&small), keep, sizeof(keep));
	zassert_equal(mimc_apdu_rsp(&small, d, SIZE_MAX, MIMC_SW_OK), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bytes(&small), sizeof(keep));
	a.data = NULL;
	zassert_equal(mimc_apdu_build(&small, &a), -EINVAL);
	zassert_equal(mimc_buf_size_bytes(&small), sizeof(keep));

	zassert_equal(mimc_apdu_parse(bad, sizeof(bad), &out), -EBADMSG);
	zassert_equal(out.cla, 0x11);
	zassert_equal(out.lc, 7U);

	zassert_equal(mimc_buf_set(&tx, keep, 1U), 0);
	zassert_equal(mimc_apdu_sw(&tx, &sw, &n), -EBADMSG);
	zassert_equal(sw, 0x1234U);
	zassert_equal(n, 77U);
}

ZTEST(util_apdu, test_rsp_and_sw)
{
	static const uint8_t d[] = { 0xCA, 0xFE };
	uint16_t sw = 0U;
	size_t n = 99U;
	const uint8_t *p;

	zassert_equal(mimc_apdu_rsp(&tx, d, sizeof(d), MIMC_SW_OK), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), 4U);
	p = mimc_buf_cdata(&tx);
	zassert_equal(p[0], 0xCA);
	zassert_equal(p[2], 0x90);
	zassert_equal(p[3], 0x00);
	zassert_equal(mimc_apdu_sw(&tx, &sw, &n), 0);
	zassert_equal(sw, MIMC_SW_OK);
	zassert_equal(n, 2U);

	zassert_equal(mimc_apdu_rsp(&tx, NULL, 0U, MIMC_SW_INS_NOT_SUPPORTED), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), 2U);
	zassert_equal(mimc_apdu_sw(&tx, &sw, &n), 0);
	zassert_equal(sw, 0x6D00U);
	zassert_equal(n, 0U);

	zassert_equal(mimc_apdu_rsp(&small, d, 5U, MIMC_SW_OK), -EMSGSIZE);
	zassert_equal(mimc_apdu_rsp(&tx, NULL, 2U, MIMC_SW_OK), -EINVAL);
}

ZTEST(util_apdu, test_sw_short)
{
	static const uint8_t one[] = { 0x90 };
	static const uint8_t ok[] = { 0x90, 0x00 };
	uint16_t sw = 0U;
	size_t n = 0U;

	zassert_equal(mimc_buf_set(&tx, one, sizeof(one)), 0);
	zassert_equal(mimc_apdu_sw(&tx, &sw, &n), -EBADMSG);
	zassert_equal(mimc_buf_set(&tx, ok, sizeof(ok)), 0);
	zassert_equal(mimc_apdu_sw(&tx, &sw, &n), 0);
	zassert_equal(sw, 0x9000U);
	zassert_equal(n, 0U);
	zassert_equal(mimc_apdu_sw(&tx, NULL, &n), -EINVAL);
}

ZTEST(util_apdu, test_sw_constants)
{
	zassert_equal(MIMC_SW_WRONG_LENGTH, 0x6700U);
	zassert_equal(MIMC_SW_SECURITY_STATUS, 0x6982U);
	zassert_equal(MIMC_SW_CONDITIONS_NOT_SAT, 0x6985U);
	zassert_equal(MIMC_SW_NO_EF, 0x6986U);
	zassert_equal(MIMC_SW_FUNC_NOT_SUPPORTED, 0x6A81U);
	zassert_equal(MIMC_SW_FILE_NOT_FOUND, 0x6A82U);
	zassert_equal(MIMC_SW_RECORD_NOT_FOUND, 0x6A83U);
	zassert_equal(MIMC_SW_WRONG_P1P2, 0x6A86U);
	zassert_equal(MIMC_SW_WRONG_OFFSET, 0x6B00U);
	zassert_equal(MIMC_SW_CLA_NOT_SUPPORTED, 0x6E00U);
}

ZTEST_SUITE(util_apdu, NULL, NULL, NULL, NULL, NULL);
