/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* mimc_isodep_pcd_run and mimc_isodep_link_rx_soft: the PCD block loop driven through a caller
 * transport callback, and the lower-layer error mapping the 4A and 4B pollers share.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"
#include "util/mimc_isodep.h"
#include "util/mimc_isodep_link.h"

MIMC_BUF_DEFINE(run_tx, 64);
MIMC_BUF_DEFINE(run_rx, 64);
MIMC_BUF_DEFINE(run_capdu, 16);
MIMC_BUF_DEFINE(run_rapdu, 64);

static struct mimc_isodep_pcd run_pcd;
static int fake_calls;
static int fake_soft_code;
static bool fake_answer;

static int fake_xchg(void *ctx, uint32_t wait_us, const struct mimc_buf **rx, int *soft)
{
	static const uint8_t sw[2] = {0x90U, 0x00U};
	const struct mimc_isodep_block b = {.kind = MIMC_ISODEP_I,
					   .block_num = 0U,
					   .inf = sw,
					   .inf_len = sizeof(sw)};

	zassert_equal_ptr(ctx, &fake_calls);
	zassert_equal(wait_us, 1000000U);
	fake_calls++;
	*rx = NULL;
	*soft = 0;
	if (fake_answer) {
		zassert_equal(mimc_isodep_encode(&run_rx, &b), 0);
		*rx = &run_rx;
	} else {
		*soft = fake_soft_code;
	}
	return 0;
}

static void run_start(uint8_t retries)
{
	const struct mimc_isodep_link_cfg cfg = {.fsx = 64U,
						.retries = retries,
						.wtx_max_ms = 5000U,
						.fwt_us = 1000000U,
						.apdu_max = 64U};
	static const uint8_t apdu[4] = {0x00U, 0xA4U, 0x04U, 0x00U};

	mimc_isodep_pcd_init(&run_pcd, &cfg);
	zassert_equal(mimc_buf_set(&run_capdu, apdu, sizeof(apdu)), 0);
	mimc_buf_reset(&run_rapdu);
	fake_calls = 0;
}

ZTEST(util_isodep_pcd_run, test_rx_soft_maps_errors)
{
	static const int in[6] = {0, -EMSGSIZE, -ETIMEDOUT, -EBADMSG, -EIO, -ECANCELED};
	static const int want_ret[6] = {0, 0, 0, 0, 0, -ECANCELED};
	static const int want_soft[6] = {0, -EBADMSG, -ETIMEDOUT, -EBADMSG, -EIO, 0};
	struct mimc_buf buf;
	const struct mimc_buf *rx;
	int soft;

	for (size_t i = 0U; i < ARRAY_SIZE(in); i++) {
		rx = (const struct mimc_buf *)0x1;
		soft = 99;
		zassert_equal(mimc_isodep_link_rx_soft(in[i], &buf, &rx, &soft), want_ret[i],
			      "i=%u", (unsigned int)i);
		zassert_equal_ptr(rx, (i == 0U) ? &buf : NULL, "i=%u", (unsigned int)i);
		zassert_equal(soft, want_soft[i], "i=%u", (unsigned int)i);
	}
}

ZTEST(util_isodep_pcd_run, test_pcd_run_retries_then_soft_error)
{
	run_start(2U);
	fake_answer = false;
	fake_soft_code = -EIO;
	zassert_equal(mimc_isodep_pcd_run(&run_pcd, &run_capdu, &run_rapdu, &run_tx, fake_xchg,
					 &fake_calls),
		      -EIO);
	zassert_equal(fake_calls, 3, "1 send + 2 R(NAK) repeats");
}

ZTEST(util_isodep_pcd_run, test_pcd_run_one_block)
{
	static const uint8_t want[2] = {0x90U, 0x00U};

	run_start(2U);
	fake_answer = true;
	zassert_equal(mimc_isodep_pcd_run(&run_pcd, &run_capdu, &run_rapdu, &run_tx, fake_xchg,
					 &fake_calls),
		      0);
	zassert_equal(fake_calls, 1);
	zassert_equal(mimc_buf_size_bytes(&run_rapdu), 2U);
	zassert_mem_equal(mimc_buf_cdata(&run_rapdu), want, sizeof(want));
}

ZTEST_SUITE(util_isodep_pcd_run, NULL, NULL, NULL, NULL, NULL);
