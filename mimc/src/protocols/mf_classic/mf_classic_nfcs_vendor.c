/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The vendor link (mf_classic_nfcs.h): a target the stack activated on the controller's
 * chip-run Classic interface. The controller runs Crypto1, adds and checks CRC_A and
 * gives plain bytes: the authenticate request through nfcs_rw_vendor() (sector number,
 * key selector, key), every later command through nfcs_rw_exchange(). A 4-bit answer
 * comes as one byte with the upper nibble 0 (UM11495 Table 51 gives no bit count), so a
 * one-byte answer is taken as a 4-bit one: no Classic command answers one data byte.
 * The key is passed on and never copied or kept. */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "util/mimc_buf.h"

/* Wait for the controller's answer to an authenticate request. */
#define AUTH_WAIT_MS 200

bool mfc_vendor_target(const struct nfcs_target *target)
{
	const struct nfcs_vendor_params *v = nfcs_target_vendor(target);

	return (v != NULL) && (v->protocol == MFC_NFCS_VENDOR_PROTOCOL) &&
	       (v->intf == MFC_NFCS_VENDOR_INTF);
}

/* Sector number of a block (the request names the sector: 4 blocks per sector below block 128,
 * 16 above). */
static uint8_t sector_of(uint16_t block)
{
	return mf_classic_sector_of(block);
}

static int link_auth(void *ctx, uint16_t block, uint8_t key_type, const uint8_t key[6])
{
	struct mfc_vendor_link *l = ctx;
	uint8_t req[2U + MF_CLASSIC_KEY_LEN];
	size_t out_len = 0U;
	int ret;

	l->authed = false;
	if (block > 255U) {
		return -EACCES;
	}
	req[0] = sector_of(block);
	req[1] = (uint8_t)(MFC_NFCS_VENDOR_KEY_IN_CMD |
			   ((key_type == MF_CLASSIC_KEY_B) ? MFC_NFCS_VENDOR_KEY_B : 0U));
	(void)memcpy(&req[2], key, MF_CLASSIC_KEY_LEN);
	ret = nfcs_rw_vendor(l->stack, MFC_NFCS_VENDOR_OP_AUTH, req, sizeof(req), NULL, 0U,
			     &out_len, K_MSEC(AUTH_WAIT_MS));
	mimc_wipe(req, sizeof(req));
	if (ret == 0) {
		l->authed = true;
	} else if (mimc_nfcs_ends(ret)) {
		/* -ECANCELED, -EIO, -EBUSY: passes through */
	} else {
		ret = -EACCES; /* refused, or the card did not answer */
	}
	return ret;
}

static int link_cmd(void *ctx, const uint8_t *cmd, size_t n, uint8_t *rsp, size_t cap,
		    size_t *len, int *nibble)
{
	struct mfc_vendor_link *l = ctx;
	uint8_t rx[MFC_NFCS_FRAME_MAX];
	struct nfcs_xfer x = {
		.tx = cmd,
		.tx_len = n,
		.rx = rx,
		.rx_cap = sizeof(rx),
		.timeout = K_MSEC(MF_CLASSIC_FWT_MS * 4),
	};
	int ret;

	*len = 0U;
	*nibble = -1;
	if (!l->authed || (n == 0U)) {
		return -EINVAL;
	}
	ret = nfcs_rw_exchange(l->stack, &x);
	if (ret == -EPROTO) {
		ret = -EIO;
	} else if (ret == -EBADMSG) {
		ret = -EIO;
	} else {
		/* 0, -ETIMEDOUT, -ENOTCONN; -ECANCELED, -EIO, -EBUSY pass through; -EMSGSIZE */
	}
	if (ret == -ENOTCONN) {
		ret = -ETIMEDOUT;
	}
	if (ret == 0) {
		if (x.rx_len == 1U) {
			const uint32_t low = (uint32_t)rx[0] & 0x0FU;

			*nibble = (int)low;
		} else if (x.rx_len > cap) {
			ret = -EMSGSIZE;
		} else {
			(void)memcpy(rsp, rx, x.rx_len);
			*len = x.rx_len;
		}
	}
	mimc_wipe(rx, sizeof(rx));
	return ret;
}

static void link_end(void *ctx)
{
	struct mfc_vendor_link *l = ctx;

	l->authed = false;
}

static const struct mfc_link_ops vendor_ops = {
	.auth = link_auth,
	.cmd = link_cmd,
	.end = link_end,
};

void mfc_vendor_open(struct mfc_vendor_link *l, struct nfcs_stack *stack, struct mfc_link *out)
{
	l->stack = stack;
	l->authed = false;
	out->ops = &vendor_ops;
	out->ctx = l;
}
