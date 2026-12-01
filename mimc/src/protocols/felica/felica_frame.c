/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdbool.h>
#include <string.h>

#include "util/mimc_crc.h"
#include "protocols/felica/felica_frame.h"

#define HEAD 2U /* LEN, code */

/* [LEN][cmd][IDm][params], plus the CRC_F when @p crc. */
static int build(struct mimc_buf *tx, uint8_t cmd, const uint8_t *idm, const uint8_t *params,
		 size_t n, bool crc)
{
	const size_t len = HEAD + ((idm != NULL) ? (size_t)FELICA_IDM_LEN : 0U) + n;
	uint8_t head[HEAD];
	int ret;

	if ((tx == NULL) || ((params == NULL) && (n > 0U))) {
		return -EINVAL;
	}
	if (len > (size_t)FELICA_FRAME_MAX) {
		return -EMSGSIZE;
	}
	head[0] = (uint8_t)len;
	head[1] = cmd;
	ret = mimc_buf_set(tx, head, sizeof(head));
	if ((ret == 0) && (idm != NULL)) {
		ret = mimc_buf_append(tx, idm, FELICA_IDM_LEN);
	}
	if ((ret == 0) && (n > 0U)) {
		ret = mimc_buf_append(tx, params, n);
	}
	if ((ret == 0) && crc) {
		ret = mimc_crc_f_append(tx);
	}
	return (ret == 0) ? 0 : -EMSGSIZE;
}

int felica_frame_build(struct mimc_buf *tx, uint8_t cmd, const uint8_t *idm,
		       const uint8_t *params, size_t n)
{
	return build(tx, cmd, idm, params, n, true);
}

/* Whole bytes, LEN == bytes - (CRC_F when @p crc), a valid CRC_F when @p crc. */
static int parse(const struct mimc_buf *rx, bool crc, uint8_t *rsp_code, const uint8_t **payload,
		 size_t *n)
{
	const uint16_t bits = (rx != NULL) ? mimc_buf_size_bits(rx) : 0U;
	const size_t bytes = (size_t)bits / 8U;
	const size_t tail = crc ? (size_t)MIMC_CRC_F_SIZE : 0U;
	const uint8_t *d = (rx != NULL) ? mimc_buf_cdata(rx) : NULL;
	int ret = -EIO;
	bool shape = (d != NULL) && ((bits % 8U) == 0U) && (bytes >= (HEAD + tail));

	if (shape) {
		shape = ((size_t)d[0] == (bytes - tail));
	}
	if (shape && crc) {
		shape = mimc_crc_f_check(rx);
	}
	if (shape) {
		*rsp_code = d[1];
		*payload = &d[HEAD];
		*n = bytes - HEAD - tail;
		ret = 0;
	}
	return ret;
}

int felica_frame_parse(const struct mimc_buf *rx, uint8_t *rsp_code, const uint8_t **payload,
		       size_t *n)
{
	return parse(rx, true, rsp_code, payload, n);
}
