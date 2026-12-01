/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The wire between a reader of mimc and the APDU handler of a profile (nfcs_listen_air.h). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "nfcs_listen_air.h"

size_t nfcs_listen_air_cmd(struct nfcs_listen_air *a, const uint8_t *cmd, size_t cmd_len,
			   uint8_t *rsp, size_t rsp_cap)
{
	uint8_t buf[CONFIG_NFC_STACK_CE_APDU_MAX];
	size_t len = 0U;
	const size_t cap = MIN(MIN(rsp_cap, sizeof(buf)),
			       (a->rsp_cap != 0U) ? a->rsp_cap : sizeof(buf));

	zassert_not_null(a->profile);
	zassert_not_null(a->profile->apdu_fn);
	a->commands++;
	a->last = a->profile->apdu_fn(a->profile->user, cmd, cmd_len, buf, cap, &len);
	zassert_equal(a->last, NFCS_CE_SEND, "the handler gave no answer to command %u",
		      (unsigned int)a->commands);
	zassert_true(len <= cap);
	(void)memcpy(rsp, buf, len);
	return len;
}

enum nfcs_ce_action nfcs_listen_air_frame(struct nfcs_listen_air *a, const uint8_t *cmd,
					  size_t cmd_len, uint8_t *rsp, size_t rsp_cap,
					  size_t *rsp_bits)
{
	uint8_t buf[CONFIG_NFC_STACK_CE_FRAME_MAX];
	const size_t cap = MIN(rsp_cap, sizeof(buf));
	size_t bits = 0U;

	zassert_not_null(a->profile);
	zassert_equal(nfcs_ce_profile_kind(a->profile), NFCS_CE_FRAME);
	zassert_not_null(a->profile->fn);
	a->commands++;
	a->last = a->profile->fn(a->profile->user, cmd, cmd_len, buf, sizeof(buf), &bits);
	*rsp_bits = (a->last == NFCS_CE_SEND) ? bits : 0U;
	if (a->last == NFCS_CE_SEND) {
		zassert_true(DIV_ROUND_UP(bits, 8U) <= cap, "%zu bits", bits);
		(void)memcpy(rsp, buf, DIV_ROUND_UP(bits, 8U));
	}
	return a->last;
}

int nfcs_listen_air_xchg(void *ctx, struct nfcs_xfer *x)
{
	struct nfcs_listen_air *a = ctx;

	zassert_true(x->tx_len <= CONFIG_NFC_STACK_CE_APDU_MAX);
	x->rx_len = nfcs_listen_air_cmd(a, x->tx, x->tx_len, x->rx, x->rx_cap);
	x->rx_last_bits = 0U;
	return 0;
}
