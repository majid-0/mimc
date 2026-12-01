/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO/IEC 15693-3 on a zephyr-nfc-stack NFC-V target (iso15693_3_nfcs.h). The flow: GET SYSTEM
 * INFORMATION, READ MULTIPLE BLOCKS with the single-block fallback, GET MULTIPLE BLOCK SECURITY
 * STATUS, over one exchange function; INVENTORY, field cycles and re-inventory are the stack's.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>
#include <nfc_stack/xfer.h>

#include <mimc/protocols/iso15693_3.h>

#include "protocols/iso15693_3/iso15693_3_nfcs.h"
#include "protocols/mimc_nfcs_io.h"

#define SYSINFO_MIN_LEN (1U + ISO15693_3_UID_LEN) /* info flags, UID */
#define BLOCK_SIZE_MASK 0x1FU
#define UID_LAST        0xE0U /* the last byte of the UID on the air, the first of the model's */

/* flags, command, manufacturer code of a custom command, UID, two parameters */
#define TX_MAX (3U + ISO15693_3_UID_LEN + 2U)
/* the answer's flags and its data */
#define RX_MAX (1U + ISO15693_3_NFCS_READ_MAX)

int iso15693_3_nfcs_uid(const struct nfcs_target *target, uint8_t uid[ISO15693_3_UID_LEN])
{
	if ((target->tech != NFCS_TECH_V) || (target->id_len != ISO15693_3_UID_LEN) ||
	    (target->id[ISO15693_3_UID_LEN - 1U] != UID_LAST)) {
		return -ENODEV;
	}
	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		uid[i] = target->id[ISO15693_3_UID_LEN - 1U - i];
	}
	return 0;
}

int iso15693_3_nfcs_request(const struct mimc_nfcs_io *io, const struct iso15693_3_data *d,
			    uint8_t cmd, uint8_t mfg, const uint8_t *params, size_t params_len,
			    uint8_t *rsp, size_t cap, size_t *n, uint8_t *err)
{
	const bool custom = (cmd >= ISO15693_3_CMD_CUSTOM_START);
	uint8_t tx[TX_MAX];
	uint8_t rx[RX_MAX];
	size_t tx_len = 0U;
	struct nfcs_xfer x = {0};
	int ret;

	*n = 0U;
	*err = 0U;
	if (params_len > 2U) {
		return -EINVAL;
	}
	tx[tx_len++] = ISO15693_3_FLAGS_ADDRESSED;
	tx[tx_len++] = cmd;
	if (custom) {
		tx[tx_len++] = mfg;
	}
	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		tx[tx_len++] = d->uid[ISO15693_3_UID_LEN - 1U - i]; /* on the air: LSB first */
	}
	if (params_len > 0U) {
		(void)memcpy(&tx[tx_len], params, params_len);
		tx_len += params_len;
	}
	x.tx = tx;
	x.tx_len = tx_len;
	x.rx = rx;
	x.rx_cap = sizeof(rx);
	x.timeout = K_MSEC(ISO15693_3_FRAME_REPLY_MS);
	ret = io->xchg(io->ctx, &x);
	if (ret != 0) {
		return ret;
	}
	if ((x.rx_len < 1U) || (x.rx_last_bits != 0U)) {
		return -EBADMSG;
	}
	if ((rx[0] & ISO15693_3_RESP_FLAG_ERROR) != 0U) {
		*err = ((x.rx_len >= 2U) && (rx[1] != 0U)) ? rx[1] : (uint8_t)ISO15693_3_ERR_UNKNOWN;
		return 0;
	}
	if ((x.rx_len - 1U) > cap) {
		return -EMSGSIZE;
	}
	(void)memcpy(rsp, &rx[1], x.rx_len - 1U);
	*n = x.rx_len - 1U;
	return 0;
}

/* GET SYSTEM INFO payload -> the model. false: malformed (model untouched). */
static bool sysinfo_apply(struct iso15693_3_data *d, const uint8_t *pay, size_t n)
{
	const uint8_t info = pay[0];
	const uint8_t *x = &pay[SYSINFO_MIN_LEN];
	size_t extra = 0U;
	uint8_t dsfid = 0U;
	uint8_t afi = 0U;
	uint8_t ic = 0U;
	uint16_t count = 0U;
	uint8_t size = 0U;

	extra += ((info & ISO15693_3_SYSINFO_DSFID) != 0U) ? 1U : 0U;
	extra += ((info & ISO15693_3_SYSINFO_AFI) != 0U) ? 1U : 0U;
	extra += ((info & ISO15693_3_SYSINFO_MEMORY) != 0U) ? 2U : 0U;
	extra += ((info & ISO15693_3_SYSINFO_IC_REF) != 0U) ? 1U : 0U;
	if (n != (SYSINFO_MIN_LEN + extra)) {
		return false;
	}
	if ((info & ISO15693_3_SYSINFO_DSFID) != 0U) {
		dsfid = *x;
		x++;
	}
	if ((info & ISO15693_3_SYSINFO_AFI) != 0U) {
		afi = *x;
		x++;
	}
	if ((info & ISO15693_3_SYSINFO_MEMORY) != 0U) {
		count = (uint16_t)((uint16_t)x[0] + 1U);
		size = (uint8_t)((x[1] & BLOCK_SIZE_MASK) + 1U);
		x += 2;
	}
	if ((info & ISO15693_3_SYSINFO_IC_REF) != 0U) {
		ic = *x;
	}
	d->has_dsfid = ((info & ISO15693_3_SYSINFO_DSFID) != 0U);
	d->has_afi = ((info & ISO15693_3_SYSINFO_AFI) != 0U);
	d->has_ic_ref = ((info & ISO15693_3_SYSINFO_IC_REF) != 0U);
	d->dsfid = dsfid;
	d->afi = afi;
	d->ic_ref = ic;
	d->block_count = count;
	d->block_size = size;
	return true;
}

/* GET SYSTEM INFORMATION, an optional command: silence, an error or a malformed answer is the
 * UID alone. @p want: blocks to read (0 when there is no memory information to read by).
 * @return 0, or an error that ends the session (mimc_nfcs_ends())
 */
static int system_info(const struct mimc_nfcs_io *io, struct iso15693_3_data *d, uint8_t *rsp,
		       uint16_t *want)
{
	size_t n = 0U;
	uint8_t err = 0U;
	int ret = iso15693_3_nfcs_request(io, d, ISO15693_3_CMD_GET_SYSTEM_INFO, 0U, NULL, 0U, rsp,
					  ISO15693_3_NFCS_READ_MAX, &n, &err);

	*want = 0U;
	if (mimc_nfcs_ends(ret)) {
		return ret;
	}
	if ((ret == 0) && (err == 0U) && (n >= SYSINFO_MIN_LEN)) {
		if (sysinfo_apply(d, rsp, n) && (d->block_count != 0U)) {
			*want = (uint16_t)MIN(MIN((size_t)d->block_count,
						  (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS),
					      sizeof(d->data) / (size_t)d->block_size);
		}
	}
	return 0;
}

/* READ MULTIPLE BLOCKS in chunks, READ SINGLE BLOCK once the card refuses or stays silent;
 * any other end (a block it will not give, a silent single read) leaves the card partial.
 */
static int read_blocks(const struct mimc_nfcs_io *io, struct iso15693_3_data *d, uint8_t *rsp,
		       uint16_t want)
{
	const size_t per = MAX(1U, ISO15693_3_NFCS_READ_MAX / (size_t)d->block_size);
	bool single = false;
	uint16_t blk = 0U;

	while (blk < want) {
		/* blk < want (the loop): the difference of the widened values does not wrap */
		const uint16_t chunk =
			single ? 1U : (uint16_t)MIN(per, (size_t)want - (size_t)blk);
		const size_t len = (size_t)chunk * d->block_size;
		const uint8_t params[2] = {(uint8_t)blk, (uint8_t)(chunk - 1U)};
		size_t n = 0U;
		uint8_t err = 0U;
		const int ret = iso15693_3_nfcs_request(
			io, d, single ? ISO15693_3_CMD_READ_BLOCK : ISO15693_3_CMD_READ_MULTI, 0U,
			params, single ? 1U : 2U, rsp, ISO15693_3_NFCS_READ_MAX, &n, &err);

		if (mimc_nfcs_ends(ret)) {
			return ret;
		}
		if ((ret == 0) && (err == 0U) && (n == len)) {
			(void)memcpy(&d->data[(size_t)blk * d->block_size], rsp, len);
			blk = (uint16_t)(blk + chunk);
			d->blocks_read = blk;
		} else if (!single && ((ret != 0) || (err == 0U) ||
				       (err == ISO15693_3_ERR_NOT_SUPPORTED) ||
				       (err == ISO15693_3_ERR_FORMAT))) {
			single = true; /* refused, silent or a wrong length: block by block */
		} else {
			break; /* a partial card */
		}
	}
	return 0;
}

/* GET MULTIPLE BLOCK SECURITY STATUS over the blocks read: an optional command, no answer
 * leaves the status zero from there on.
 */
static int security_status(const struct mimc_nfcs_io *io, struct iso15693_3_data *d, uint8_t *rsp)
{
	uint16_t blk = 0U;

	while (blk < d->blocks_read) {
		const uint16_t chunk = (uint16_t)MIN((size_t)ISO15693_3_NFCS_READ_MAX,
						     (size_t)(d->blocks_read - blk));
		const uint8_t params[2] = {(uint8_t)blk, (uint8_t)(chunk - 1U)};
		size_t n = 0U;
		uint8_t err = 0U;
		const int ret = iso15693_3_nfcs_request(io, d, ISO15693_3_CMD_GET_BLOCKS_SECURITY,
							0U, params, sizeof(params), rsp,
							ISO15693_3_NFCS_READ_MAX, &n, &err);

		if (mimc_nfcs_ends(ret)) {
			return ret;
		}
		if ((ret != 0) || (err != 0U) || (n != chunk)) {
			break;
		}
		(void)memcpy(&d->security[blk], rsp, chunk);
		blk = (uint16_t)(blk + chunk);
	}
	return 0;
}

int iso15693_3_nfcs_read(const struct mimc_nfcs_io *io, struct iso15693_3_data *d)
{
	/* The runner thread's, one read at a time; off its stack. */
	static uint8_t rsp[ISO15693_3_NFCS_READ_MAX];
	uint8_t uid[ISO15693_3_UID_LEN];
	uint16_t want = 0U;
	int ret;

	(void)memcpy(uid, d->uid, sizeof(uid));
	iso15693_3_reset(d);
	(void)memcpy(d->uid, uid, sizeof(uid));
	ret = system_info(io, d, rsp, &want);
	if ((ret == 0) && (want != 0U)) {
		ret = read_blocks(io, d, rsp, want);
	}
	if ((ret == 0) && (d->blocks_read != 0U)) {
		ret = security_status(io, d, rsp);
	}
	return ret;
}
