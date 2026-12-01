/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The ISO-wrapped native command helpers shared by the DESFire and NTAG 424 pollers:
 * "90 cmd 00 00 [Lc data] 00" out, "data 91 xx" back.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_apdu.h"
#include "util/mimc_buf.h"

MIMC_BUF_DEFINE(nat_tx, 32U);
MIMC_BUF_DEFINE(nat_rx, 32U);
MIMC_BUF_DEFINE(nat_big, 270U);
static uint8_t nat_args[256];

ZTEST(util_apdu_native, test_native_wrap_no_args)
{
	static const uint8_t want[5] = {0x90U, 0x60U, 0x00U, 0x00U, 0x00U};

	zassert_equal(mimc_apdu_native_wrap(&nat_tx, 0x60U, NULL, 0U), 0);
	zassert_equal(mimc_buf_size_bytes(&nat_tx), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&nat_tx), want, sizeof(want));
}

ZTEST(util_apdu_native, test_native_wrap_with_args)
{
	static const uint8_t args[3] = {0x01U, 0x02U, 0x03U};
	static const uint8_t want[9] = {0x90U, 0xBDU, 0x00U, 0x00U, 0x03U,
					0x01U, 0x02U, 0x03U, 0x00U};

	zassert_equal(mimc_apdu_native_wrap(&nat_tx, 0xBDU, args, sizeof(args)), 0);
	zassert_equal(mimc_buf_size_bytes(&nat_tx), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&nat_tx), want, sizeof(want));
}

ZTEST(util_apdu_native, test_native_wrap_255_args_fit_lc)
{
	zassert_equal(mimc_apdu_native_wrap(&nat_big, 0xADU, nat_args, 255U), 0);
	zassert_equal(mimc_buf_size_bytes(&nat_big), 261U);
	zassert_equal(mimc_buf_cdata(&nat_big)[4], 0xFFU);
	zassert_equal(mimc_buf_cdata(&nat_big)[260], 0x00U);
}

ZTEST(util_apdu_native, test_native_wrap_256_args_refused_nothing_written)
{
	static const uint8_t before[2] = {0x5AU, 0xA5U};

	zassert_equal(mimc_buf_set(&nat_big, before, sizeof(before)), 0);
	zassert_equal(mimc_apdu_native_wrap(&nat_big, 0xADU, nat_args, 256U), -EINVAL);
	zassert_equal(mimc_buf_size_bytes(&nat_big), sizeof(before));
	zassert_mem_equal(mimc_buf_cdata(&nat_big), before, sizeof(before));
}

ZTEST(util_apdu_native, test_native_reply_ok)
{
	static const uint8_t rsp[4] = {0xAAU, 0xBBU, 0x91U, 0x00U};
	uint8_t status = 0xFFU;
	uint16_t data_len = 0xFFFFU;

	zassert_equal(mimc_buf_set(&nat_rx, rsp, sizeof(rsp)), 0);
	zassert_equal(mimc_apdu_native_reply(&nat_rx, &status, &data_len), 0);
	zassert_equal(status, 0x00U);
	zassert_equal(data_len, 2U);
}

ZTEST(util_apdu_native, test_native_reply_short)
{
	static const uint8_t rsp[1] = {0x91U};
	uint8_t status = 0xFFU;
	uint16_t data_len = 0xFFFFU;

	zassert_equal(mimc_buf_set(&nat_rx, rsp, sizeof(rsp)), 0);
	zassert_equal(mimc_apdu_native_reply(&nat_rx, &status, &data_len), -EBADMSG);
}

ZTEST(util_apdu_native, test_native_reply_not_91)
{
	static const uint8_t rsp[3] = {0xAAU, 0x90U, 0x00U};
	uint8_t status = 0xFFU;
	uint16_t data_len = 0xFFFFU;

	zassert_equal(mimc_buf_set(&nat_rx, rsp, sizeof(rsp)), 0);
	zassert_equal(mimc_apdu_native_reply(&nat_rx, &status, &data_len), -EBADMSG);
}

ZTEST_SUITE(util_apdu_native, NULL, NULL, NULL, NULL, NULL);
