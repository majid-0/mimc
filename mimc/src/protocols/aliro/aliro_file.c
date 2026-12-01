/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Aliro ".nfc" keys (ours: Flipper has no Aliro format). Four hex keys after
 * the 4A section, in order, each once; each may be a long line and stream
 * (a 128 B SELECT response is a 400 B line).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/mimc_protocols.h" /* MIMC_PROTOCOL_NAME_ALIRO */
#include "protocols/aliro/aliro_file.h"
#include "protocols/aliro/aliro_rsp.h"

#define KEY_SELECT     "Select Response"
#define KEY_AUTH0_REQ  "AUTH0 Request"
#define KEY_AUTH0_RSP  "AUTH0 Response"
#define KEY_TRANSCRIPT "Transcript"

#define KEY_NONE 0xFFU
#define KEY_COUNT 4U

/* The largest Aliro file must fit a RAM storage slot. At
 * TRANSCRIPT_MAX 512 it is 3968 B of 6144; the bound breaks above
 * TRANSCRIPT_MAX 1237 (DEFAULTS.md). */
#if defined(CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE)
BUILD_ASSERT(ALIRO_FILE_TEXT_MAX <= (size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE,
	     "an Aliro file at MIMC_ALIRO_TRANSCRIPT_MAX does not fit a RAM storage slot");
#endif

/* A short line holds at most 127 bytes of hex (255 B, no blanks). */
#define SHORT_VALUE_MAX 128U

static const char *const key_names[KEY_COUNT] = {
	KEY_SELECT, KEY_AUTH0_REQ, KEY_AUTH0_RSP, KEY_TRANSCRIPT,
};

static const uint32_t key_bits[KEY_COUNT] = {
	ALIRO_REQ_SELECT, ALIRO_REQ_AUTH0_REQ, ALIRO_REQ_AUTH0_RSP, ALIRO_REQ_TRANSCRIPT,
};

/* Index of an Aliro key, or KEY_NONE. */
static uint8_t key_index(const struct mimc_kv_line *l)
{
	uint8_t k = KEY_NONE;

	for (uint8_t i = 0U; (i < KEY_COUNT) && (k == KEY_NONE); i++) {
		if (mimc_kv_key_is(l, key_names[i])) {
			k = i;
		}
	}
	return k;
}

/* Key @p k may come now: every earlier Aliro key seen, @p k not yet. */
static bool in_order(uint8_t k, const struct mimc_file_req *req)
{
	const uint32_t earlier = key_bits[k] - 1U; /* the bits below k's */

	return ((req->seen & key_bits[k]) == 0U) &&
	       ((req->seen & earlier & ALIRO_REQ_ALL) == (earlier & ALIRO_REQ_ALL));
}

/* The model array of key @p k and its capacity. */
static uint8_t *key_dst(struct aliro_data *d, uint8_t k, size_t *cap)
{
	uint8_t *dst;

	switch (k) {
	case 0U:
		dst = d->select_rsp;
		*cap = ALIRO_FCI_MAX;
		break;
	case 1U:
		dst = d->auth0_req;
		*cap = ALIRO_AUTH0_MAX;
		break;
	case 2U:
		dst = d->auth0_rsp;
		*cap = ALIRO_AUTH0_MAX;
		break;
	default:
		dst = d->transcript;
		*cap = CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX;
		break;
	}
	return dst;
}

/* Record that @p n bytes of key @p k are in the model (n <= its cap). */
static void key_set_len(struct aliro_data *d, uint8_t k, size_t n)
{
	switch (k) {
	case 0U:
		d->select_len = (uint8_t)n;
		break;
	case 1U:
		d->auth0_req_len = (uint8_t)n;
		break;
	case 2U:
		d->auth0_rsp_len = (uint8_t)n;
		break;
	default:
		d->transcript_len = (uint16_t)n;
		break;
	}
}

/* A loaded AUTH0 Response obeys the model contract the reader
 * enforces (86 41 04 .., never 9D, 90 00); empty stays legal. A response
 * stored cut to ALIRO_AUTH0_MAX may end in a cut TLV.
 * @return 0; -EPROTO a 9D field; -EBADMSG any other shape */
static int auth0_rsp_valid(const uint8_t *r, size_t n)
{
	int ret = 0;

	if (n > 0U) {
		ret = aliro_auth0_rsp_check(r, n, n == (size_t)ALIRO_AUTH0_MAX);
		if ((ret != 0) && (ret != -EPROTO)) {
			ret = -EBADMSG;
		}
	}
	return ret;
}

int aliro_load_line_req(struct aliro_data *d, const struct mimc_kv_line *l, uint32_t version,
			struct mimc_file_req *req)
{
	uint8_t tmp[SHORT_VALUE_MAX];
	uint8_t *dst;
	size_t cap = 0U;
	size_t n = 0U;
	uint8_t k;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	ret = iso14443_4a_load_line_req(&d->iso14443_4a, l, version, req);
	if (ret != -ENOENT) {
		return ret;
	}
	k = key_index(l);
	if (k == KEY_NONE) {
		return -ENOENT;
	}
	if (!in_order(k, req)) {
		return -EBADMSG; /* repeated or out of order */
	}
	ret = mimc_kv_hex(l, tmp, sizeof(tmp), &n);
	if (ret != 0) {
		return -EBADMSG;
	}
	dst = key_dst(d, k, &cap);
	if (n > cap) {
		return -ENOTSUP; /* a card larger than this build */
	}
	if (k == 2U) {
		ret = auth0_rsp_valid(tmp, n);
		if (ret != 0) {
			return ret;
		}
	}
	(void)memcpy(dst, tmp, n);
	key_set_len(d, k, n);
	req->seen |= key_bits[k];
	return 0;
}

int aliro_load_check(const struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(req != NULL);

	if (iso14443_4a_load_check(req) != 0) {
		return -EBADMSG;
	}
	return ((req->seen & ALIRO_REQ_ALL) == ALIRO_REQ_ALL) ? 0 : -EBADMSG;
}

int aliro_load_hex_begin(struct aliro_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			 size_t *cap, struct mimc_file_req *req)
{
	const uint8_t k = key_index(key);
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (dst != NULL) && (cap != NULL) &&
			(req != NULL));

	if (k == KEY_NONE) {
		ret = iso14443_4a_load_hex_begin(&d->iso14443_4a, key, dst, cap, req);
	} else if (!in_order(k, req)) {
		ret = -EBADMSG;
	} else {
		*dst = key_dst(d, k, cap);
		ret = 0;
	}
	return ret;
}

int aliro_load_hex_end(struct aliro_data *d, const struct mimc_kv_line *key, size_t n,
		       struct mimc_file_req *req)
{
	const uint8_t k = key_index(key);
	size_t cap = 0U;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (req != NULL));

	if (k == KEY_NONE) {
		ret = -EBADMSG; /* begin never streams it */
	} else {
		(void)key_dst(d, k, &cap);
		if (n > cap) {
			ret = -ENOTSUP;
		} else if (k == 2U) {
			ret = auth0_rsp_valid(d->auth0_rsp, n);
		} else {
			ret = 0;
		}
		if (ret == 0) {
			key_set_len(d, k, n);
			req->seen |= key_bits[k];
			ret = 0;
		}
	}
	return ret;
}

int aliro_save(const struct aliro_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if ((d->select_len > ALIRO_FCI_MAX) || (d->auth0_req_len > ALIRO_AUTH0_MAX) ||
	    (d->auth0_rsp_len > ALIRO_AUTH0_MAX) ||
	    (d->transcript_len > (uint16_t)CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX)) {
		return -EINVAL;
	}
	ret = iso14443_4a_save(&d->iso14443_4a, sink, ctx);
	if (ret == 0) {
		comment[0] = MIMC_PROTOCOL_NAME_ALIRO;
		comment[1] = " specific data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		comment[0] = "Aliro framing: ";
		/* the framing source: the CSA Aliro 1.0 document */
		comment[1] = ALIRO_FRAMING_SOURCE;
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, KEY_SELECT, d->select_rsp,
					     d->select_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, KEY_AUTH0_REQ, d->auth0_req,
					     d->auth0_req_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, KEY_AUTH0_RSP, d->auth0_rsp,
					     d->auth0_rsp_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, KEY_TRANSCRIPT, d->transcript,
					     d->transcript_len);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int aliro_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req)
{
	return aliro_load_line_req(&d->aliro, l, version, req);
}

static int aliro_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return aliro_load_hex_begin(&d->aliro, key, dst, cap, req);
}

static int aliro_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req)
{
	return aliro_load_hex_end(&d->aliro, key, n, req);
}

static int aliro_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	ARG_UNUSED(d);

	return aliro_load_check(req);
}

static int aliro_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return aliro_save(&d->aliro, sink, ctx);
}

const struct mimc_protocol_file_ops aliro_file_ops = {
	.load_line = aliro_ops_load_line,
	.load_hex_begin = aliro_ops_hex_begin,
	.load_hex_end = aliro_ops_hex_end,
	.load_check = aliro_ops_check,
	.save = aliro_ops_save,
};
