/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/iso14443_3a/iso14443_3a.c
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* ".nfc" line loader for the 3A model. Port of Flipper
 * iso14443_3a_load(): ATQA is byte-swapped for format versions after
 * NFC_LSB_ATQA_FORMAT_VERSION (2). The UID line lives in the Flipper Zero firmware's device
 * header; here it is a 3A key so every 3A child gets it. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_protocol.h>

#include "protocols/iso14443_3a/iso14443_3a_file.h"
#include "protocols/mimc_protocols.h"

static bool uid_len_valid(size_t n)
{
	return (n == 4U) || (n == 7U) || (n == 10U);
}

/* Decode exactly @p want bytes (or a valid UID length when @p want is 0). */
static int read_hex(const struct mimc_kv_line *l, uint8_t *out, size_t limit, size_t want,
		    size_t *n)
{
	int ret = mimc_kv_hex(l, out, limit, n);

	if (ret == 0) {
		const bool ok = (want == 0U) ? uid_len_valid(*n) : (*n == want);

		ret = ok ? 0 : -EBADMSG;
	}
	return ret;
}

int iso14443_3a_load_line(struct iso14443_3a_data *d, const struct mimc_kv_line *l,
			  uint32_t version)
{
	uint8_t tmp[ISO14443_3A_UID_MAX];
	size_t n = 0U;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL));

	if (mimc_kv_key_is(l, "UID")) {
		ret = read_hex(l, tmp, sizeof(tmp), 0U, &n);
		if (ret == 0) {
			(void)memset(d->uid, 0, sizeof(d->uid));
			(void)memcpy(d->uid, tmp, n);
			d->uid_len = (uint8_t)n;
		}
	} else if (mimc_kv_key_is(l, "ATQA")) {
		ret = read_hex(l, tmp, sizeof(tmp), 2U, &n);
		if (ret == 0) {
			const bool swap = (version > ISO14443_3A_ATQA_ONAIR_FORMAT_VERSION);

			d->atqa[0] = swap ? tmp[1] : tmp[0];
			d->atqa[1] = swap ? tmp[0] : tmp[1];
		}
	} else if (mimc_kv_key_is(l, "SAK")) {
		ret = read_hex(l, tmp, sizeof(tmp), 1U, &n);
		if (ret == 0) {
			d->sak = tmp[0];
		}
	} else {
		ret = -ENOENT;
	}
	return ret;
}

int iso14443_3a_load_line_req(struct iso14443_3a_data *d, const struct mimc_kv_line *l,
			      uint32_t version, struct mimc_file_req *req)
{
	uint32_t bit = 0U;
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (req != NULL));
	if (mimc_kv_key_is(l, "UID")) {
		bit = ISO14443_3A_REQ_UID;
	} else if (mimc_kv_key_is(l, "ATQA")) {
		bit = ISO14443_3A_REQ_ATQA;
	} else if (mimc_kv_key_is(l, "SAK")) {
		bit = ISO14443_3A_REQ_SAK;
	} else {
		/* not a 3A key: load_line returns -ENOENT */
	}
	if ((req->seen & bit) != 0U) {
		ret = -EBADMSG; /* a repeated key: no last-wins (d unchanged) */
	} else {
		ret = iso14443_3a_load_line(d, l, version);
	}
	if (ret == 0) {
		req->seen |= bit;
	}
	return ret;
}

int iso14443_3a_load_check(const struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(req != NULL);
	return ((req->seen & ISO14443_3A_REQ_ALL) == ISO14443_3A_REQ_ALL) ? 0 : -EBADMSG;
}

/* No 3A key streams: UID, ATQA and SAK are never long, so a
 * long line of one is refused; any other key is not 3A's (skipped). */
int iso14443_3a_load_hex_begin(struct iso14443_3a_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(dst);
	ARG_UNUSED(cap);
	ARG_UNUSED(req);
	__ASSERT_NO_MSG(key != NULL);
	return (mimc_kv_key_is(key, "UID") || mimc_kv_key_is(key, "ATQA") ||
		mimc_kv_key_is(key, "SAK"))
		       ? -EMSGSIZE
		       : -ENOENT;
}

int iso14443_3a_load_hex_end(struct iso14443_3a_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);
	return -EBADMSG; /* begin never accepts a key */
}

/* Flipper iso14443_3a_save(). The section comment is the protocol name, as
 * the Flipper Zero firmware's ISO14443_3A_PROTOCOL_NAME " specific data". */
int iso14443_3a_save(const struct iso14443_3a_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	uint8_t atqa[2];
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));
	comment[0] = mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3A);
	comment[1] = " specific data";
	/* "MSB order for correct companion apps display" (Flipper). */
	atqa[0] = d->atqa[1];
	atqa[1] = d->atqa[0];
	ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, "ATQA", MIMC_KV_NO_INDEX, atqa, sizeof(atqa));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, "SAK", MIMC_KV_NO_INDEX, &d->sak, 1U);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int iso14443_3a_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				   uint32_t version, struct mimc_file_req *req)
{
	return iso14443_3a_load_line_req(&d->iso14443_3a, l, version, req);
}

static int iso14443_3a_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				     uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return iso14443_3a_load_hex_begin(&d->iso14443_3a, key, dst, cap, req);
}

static int iso14443_3a_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				   size_t n, struct mimc_file_req *req)
{
	return iso14443_3a_load_hex_end(&d->iso14443_3a, key, n, req);
}

static int iso14443_3a_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	ARG_UNUSED(d);

	return iso14443_3a_load_check(req);
}

static int iso14443_3a_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return iso14443_3a_save(&d->iso14443_3a, sink, ctx);
}

const struct mimc_protocol_file_ops iso14443_3a_file_ops = {
	.load_line = iso14443_3a_ops_load_line,
	.load_hex_begin = iso14443_3a_ops_hex_begin,
	.load_hex_end = iso14443_3a_ops_hex_end,
	.load_check = iso14443_3a_ops_check,
	.save = iso14443_3a_ops_save,
	.legacy_name = "UID",
};
