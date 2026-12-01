/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_apdu.h"

#define HDR_LEN        4U
#define SHORT_LC_MAX   255U
#define SHORT_LE_MAX   256U
#define EXT_MARK_LEN   3U /* 00 + two length bytes */

static uint32_t be16(const uint8_t *p)
{
	return ((uint32_t)p[0] << 8) | (uint32_t)p[1];
}

static uint32_t short_le(uint8_t v)
{
	return (v == 0U) ? 256UL : (uint32_t)v;
}

static uint32_t ext_le(const uint8_t *p)
{
	uint32_t v = be16(p);

	return (v == 0U) ? MIMC_APDU_LE_MAX : v;
}

static void parse_hdr(const uint8_t *buf, struct mimc_apdu *a)
{
	a->cla = buf[0];
	a->ins = buf[1];
	a->p1 = buf[2];
	a->p2 = buf[3];
	a->data = NULL;
	a->lc = 0U;
	a->le = 0U;
	a->has_le = false;
	a->extended = false;
}

/* Extended cases: buf[4] == 0 and len >= 7. */
static int parse_ext(const uint8_t *buf, size_t len, struct mimc_apdu *a)
{
	const size_t body = len - (HDR_LEN + EXT_MARK_LEN);
	const uint32_t f = be16(&buf[5]);

	a->extended = true;
	if (len == (HDR_LEN + EXT_MARK_LEN)) {
		a->has_le = true; /* 2E */
		a->le = ext_le(&buf[5]);
		return 0;
	}
	if (f == 0U) {
		return -EBADMSG; /* extended Lc 0 with a body */
	}
	if (body == f) { /* 3E */
		a->lc = (uint16_t)f;
		a->data = &buf[HDR_LEN + EXT_MARK_LEN];
		return 0;
	}
	if (body == (f + 2U)) { /* 4E */
		a->lc = (uint16_t)f;
		a->data = &buf[HDR_LEN + EXT_MARK_LEN];
		a->has_le = true;
		a->le = ext_le(&buf[len - 2U]);
		return 0;
	}
	return -EBADMSG;
}

/* Short cases with buf[4] != 0 and len >= 6. */
static int parse_short(const uint8_t *buf, size_t len, struct mimc_apdu *a)
{
	const size_t lc = buf[4];

	if (len == (HDR_LEN + 1U + lc)) { /* 3S */
		a->lc = (uint16_t)lc;
		a->data = &buf[5];
		return 0;
	}
	if (len == (HDR_LEN + 2U + lc)) { /* 4S */
		a->lc = (uint16_t)lc;
		a->data = &buf[5];
		a->has_le = true;
		a->le = short_le(buf[len - 1U]);
		return 0;
	}
	return -EBADMSG;
}

int mimc_apdu_parse(const uint8_t *buf, size_t len, struct mimc_apdu *out)
{
	struct mimc_apdu a;
	int ret;

	if ((buf == NULL) || (out == NULL)) {
		return -EINVAL;
	}
	if (len < HDR_LEN) {
		return -EBADMSG;
	}
	parse_hdr(buf, &a);
	if (len == HDR_LEN) { /* case 1 */
		ret = 0;
	} else if (len == (HDR_LEN + 1U)) { /* 2S, also for 00 */
		a.has_le = true;
		a.le = short_le(buf[4]);
		ret = 0;
	} else if (buf[4] != 0U) {
		ret = parse_short(buf, len, &a);
	} else if (len >= (HDR_LEN + EXT_MARK_LEN)) {
		ret = parse_ext(buf, len, &a);
	} else {
		ret = -EBADMSG; /* short Lc 00 is invalid */
	}
	if (ret == 0) {
		*out = a;
	}
	return ret;
}

int mimc_apdu_build(struct mimc_buf *tx, const struct mimc_apdu *c)
{
	uint8_t hdr[HDR_LEN + EXT_MARK_LEN + 2U];
	size_t total;
	size_t hl = HDR_LEN;
	bool ext;
	int ret;

	if ((tx == NULL) || (c == NULL) || ((c->lc > 0U) && (c->data == NULL))) {
		return -EINVAL;
	}
	if (c->has_le && ((c->le == 0U) || (c->le > MIMC_APDU_LE_MAX))) {
		return -EINVAL;
	}
	ext = c->extended || (c->lc > SHORT_LC_MAX) || (c->has_le && (c->le > SHORT_LE_MAX));

	hdr[0] = c->cla;
	hdr[1] = c->ins;
	hdr[2] = c->p1;
	hdr[3] = c->p2;
	if (ext) {
		if (c->lc > 0U) {
			hdr[hl++] = 0U;
			hdr[hl++] = (uint8_t)(c->lc >> 8);
			hdr[hl++] = (uint8_t)(c->lc & 0xFFU);
		} else if (c->has_le) {
			hdr[hl++] = 0U;
		} else {
			/* nothing: case 1 */
		}
	} else if (c->lc > 0U) {
		hdr[hl++] = (uint8_t)c->lc;
	} else {
		/* case 1 or 2S: Le follows below */
	}

	total = hl + c->lc;
	if (c->has_le) {
		total += ext ? 2U : 1U;
	}
	if (total > tx->capacity) {
		return -EMSGSIZE;
	}

	mimc_buf_reset(tx);
	ret = mimc_buf_append(tx, hdr, hl);
	if ((ret == 0) && (c->lc > 0U)) {
		ret = mimc_buf_append(tx, c->data, c->lc);
	}
	if ((ret == 0) && c->has_le) {
		if (ext) {
			const uint32_t le16 = c->le & 0xFFFFU; /* 65536 -> 0000 */

			ret = mimc_buf_append_byte(tx, (uint8_t)(le16 >> 8));
			if (ret == 0) {
				ret = mimc_buf_append_byte(tx, (uint8_t)(le16 & 0xFFU));
			}
		} else {
			ret = mimc_buf_append_byte(tx, (uint8_t)(c->le & 0xFFU)); /* 256 -> 00 */
		}
	}
	return ret;
}

int mimc_apdu_rsp(struct mimc_buf *tx, const uint8_t *data, size_t n, uint16_t sw)
{
	int ret;

	if ((tx == NULL) || ((n > 0U) && (data == NULL))) {
		return -EINVAL;
	}
	if ((tx->capacity < 2U) || (n > ((size_t)tx->capacity - 2U))) {
		return -EMSGSIZE;
	}
	mimc_buf_reset(tx);
	ret = 0;
	if (n > 0U) {
		ret = mimc_buf_append(tx, data, n);
	}
	if (ret == 0) {
		ret = mimc_buf_append_byte(tx, (uint8_t)(sw >> 8));
	}
	if (ret == 0) {
		ret = mimc_buf_append_byte(tx, (uint8_t)(sw & 0xFFU));
	}
	return ret;
}

int mimc_apdu_sw(const struct mimc_buf *rx, uint16_t *sw, size_t *data_len)
{
	const uint8_t *p;
	size_t n;

	if ((rx == NULL) || (sw == NULL) || (data_len == NULL)) {
		return -EINVAL;
	}
	n = mimc_buf_size_bytes(rx);
	if (n < 2U) {
		return -EBADMSG;
	}
	p = mimc_buf_cdata(rx);
	*sw = (uint16_t)((uint16_t)((uint16_t)p[n - 2U] << 8) | (uint16_t)p[n - 1U]);
	*data_len = n - 2U;
	return 0;
}

int mimc_apdu_native_wrap(struct mimc_buf *tx, uint8_t cmd, const uint8_t *args, size_t n)
{
	const uint8_t head[4] = {MIMC_APDU_NATIVE_CLA, cmd, 0x00U, 0x00U};
	int ret;

	if (n > MIMC_APDU_NATIVE_ARGS_MAX) {
		return -EINVAL;
	}
	ret = mimc_buf_set(tx, head, sizeof(head));
	if ((ret == 0) && (n > 0U)) {
		ret = mimc_buf_append_byte(tx, (uint8_t)n);
		if (ret == 0) {
			ret = mimc_buf_append(tx, args, n);
		}
	}
	if (ret == 0) {
		ret = mimc_buf_append_byte(tx, 0x00U); /* Le: short 00 */
	}
	return ret;
}

int mimc_apdu_native_reply(const struct mimc_buf *rx, uint8_t *status, uint16_t *data_len)
{
	const size_t len = mimc_buf_size_bytes(rx);
	const uint8_t *d = mimc_buf_cdata(rx);

	if ((len < 2U) || (d[len - 2U] != MIMC_APDU_NATIVE_SW1)) {
		return -EBADMSG;
	}
	*status = d[len - 1U];
	*data_len = (uint16_t)(len - 2U);
	return 0;
}
