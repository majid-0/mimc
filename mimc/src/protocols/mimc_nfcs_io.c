/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The target as a card family on zephyr-nfc-stack reaches it (mimc_nfcs_io.h): the binding
 * to a stack's active target, one ISO-DEP message, and the DESFire family's native command
 * with its continuation frames.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/rw.h>
#include <nfc_stack/stack.h>
#include <nfc_stack/xfer.h>

#include "protocols/mimc_nfcs_io.h"

#define NATIVE_CLA      0x90U /* ISO 7816-4 wrapping of a native command */
#define NATIVE_SW1      0x91U
#define NATIVE_HEAD     5U    /* CLA INS P1 P2 Lc */
#define NATIVE_ARGS_MAX 255U
#define NATIVE_FRAMES   64U
#if defined(CONFIG_MIMC_ISO14443_4A_APDU_MAX)
#define NATIVE_RX_MAX ((uint32_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX + 2U)
#else
#define NATIVE_RX_MAX 258U
#endif

static int stack_xchg(void *ctx, struct nfcs_xfer *xfer)
{
	return nfcs_rw_exchange((struct nfcs_stack *)ctx, xfer);
}

static int stack_recover(void *ctx)
{
	return nfcs_rw_reactivate((struct nfcs_stack *)ctx);
}

void mimc_nfcs_io_of_stack(struct mimc_nfcs_io *io, struct nfcs_stack *stack,
			   const struct nfcs_target *target)
{
	io->xchg = stack_xchg;
	io->ctx = stack;
	io->max_xfer = target->max_xfer;
	io->recover = stack_recover;
}

int mimc_nfcs_apdu(const struct mimc_nfcs_io *io, const uint8_t *capdu, size_t n, uint8_t *rapdu,
		   size_t cap, size_t *len)
{
	struct nfcs_xfer x = {
		.tx = capdu,
		.tx_len = n,
		.rx = rapdu,
		.rx_cap = cap,
		.timeout = K_MSEC(MIMC_NFCS_APDU_TIMEOUT_MS),
	};
	int ret = io->xchg(io->ctx, &x);

	*len = 0U;
	if (ret == 0) {
		if ((x.rx_len < 2U) || (x.rx_last_bits != 0U)) {
			ret = -EBADMSG;
		} else {
			*len = x.rx_len;
		}
	}
	return ret;
}

uint16_t mimc_nfcs_sw(const uint8_t *rapdu, size_t len)
{
	return (uint16_t)(((uint16_t)rapdu[len - 2U] << 8) | rapdu[len - 1U]);
}

int mimc_nfcs_native(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args, size_t n,
		     uint8_t *dst, size_t cap, size_t *total, uint8_t *status, bool once)
{
	/* The runner thread's, one family call at a time; off its stack. */
	static uint8_t rx[NATIVE_RX_MAX];
	static uint8_t tx[NATIVE_HEAD + NATIVE_ARGS_MAX + 1U];
	size_t tx_len = 0U;
	uint32_t frames = 0U;
	int ret = 0;

	*total = 0U;
	*status = MIMC_NFCS_NATIVE_MORE;
	if (n > NATIVE_ARGS_MAX) {
		return -EINVAL;
	}
	tx[0] = NATIVE_CLA;
	tx[1] = cmd;
	tx[2] = 0x00U;
	tx[3] = 0x00U;
	tx_len = 4U;
	if (n > 0U) {
		tx[4] = (uint8_t)n;
		(void)memcpy(&tx[5], args, n);
		tx_len = NATIVE_HEAD + n;
	}
	tx[tx_len] = 0x00U; /* Le: short 00 */
	tx_len++;
	while ((ret == 0) && (*status == MIMC_NFCS_NATIVE_MORE)) {
		size_t len = 0U;

		if (frames >= NATIVE_FRAMES) {
			ret = -EBADMSG;
			break;
		}
		frames++;
		ret = mimc_nfcs_apdu(io, tx, tx_len, rx, sizeof(rx), &len);
		if (ret == -EMSGSIZE) {
			ret = -EBADMSG; /* a frame over the APDU buffer */
		}
		if (ret != 0) {
			break;
		}
		if (rx[len - 2U] != NATIVE_SW1) {
			ret = -ENOMSG; /* an ISO 7816 status: not a native command's answer */
			break;
		}
		*status = rx[len - 1U];
		len -= 2U;
		if ((dst != NULL) && (*total < cap)) {
			(void)memcpy(&dst[*total], rx, MIN(len, cap - *total));
		}
		*total += len;
		if (once) {
			break;
		}
		/* the next frame: 90 AF 00 00 00 */
		tx[1] = MIMC_NFCS_NATIVE_MORE;
		tx[4] = 0x00U;
		tx_len = NATIVE_HEAD;
	}
	return ret;
}
