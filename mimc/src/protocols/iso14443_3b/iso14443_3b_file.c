/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" line loader and writer for the 3B model. Keys as the
 * upstream 3B format: "UID" (the PUPI), "Application data", "Protocol info".
 * The UID line is a 3B key here, as it is for 3A, so a 3B child gets it. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/iso14443_3b/iso14443_3b_file.h"
#include "protocols/mimc_protocols.h"

#define KEY_UID        "UID"
#define KEY_APP_DATA   "Application data"
#define KEY_PROTO_INFO "Protocol info"
#define PROTOCOL_NAME MIMC_PROTOCOL_NAME_ISO14443_3B /* mimc_protocol_name()'s source */

/* Decode exactly @p want bytes into @p out. */
static int read_exact(const struct mimc_kv_line *l, uint8_t *out, size_t want)
{
	uint8_t tmp[ISO14443_3B_PUPI_LEN + ISO14443_3B_APP_DATA_LEN];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, tmp, sizeof(tmp), &n);

	if (ret == 0) {
		if (n == want) {
			(void)memcpy(out, tmp, want);
		} else {
			ret = -EBADMSG;
		}
	}
	return ret;
}

int iso14443_3b_load_line(struct iso14443_3b_data *d, const struct mimc_kv_line *l)
{
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL));

	if (mimc_kv_key_is(l, KEY_UID)) {
		ret = read_exact(l, d->pupi, sizeof(d->pupi));
	} else if (mimc_kv_key_is(l, KEY_APP_DATA)) {
		ret = read_exact(l, d->app_data, sizeof(d->app_data));
	} else if (mimc_kv_key_is(l, KEY_PROTO_INFO)) {
		ret = read_exact(l, d->proto_info, sizeof(d->proto_info));
	} else {
		ret = -ENOENT;
	}
	return ret;
}

int iso14443_3b_load_line_req(struct iso14443_3b_data *d, const struct mimc_kv_line *l,
			      struct mimc_file_req *req)
{
	uint32_t bit = 0U;
	int ret;

	__ASSERT_NO_MSG((l != NULL) && (req != NULL));

	if (mimc_kv_key_is(l, KEY_UID)) {
		bit = ISO14443_3B_REQ_UID;
	} else if (mimc_kv_key_is(l, KEY_APP_DATA)) {
		bit = ISO14443_3B_REQ_APP_DATA;
	} else if (mimc_kv_key_is(l, KEY_PROTO_INFO)) {
		bit = ISO14443_3B_REQ_PROTO_INFO;
	} else {
		/* not a 3B key: load_line returns -ENOENT */
	}
	if ((req->seen & bit) != 0U) {
		ret = -EBADMSG;
	} else {
		ret = iso14443_3b_load_line(d, l);
	}
	if (ret == 0) {
		req->seen |= bit;
	}
	return ret;
}

int iso14443_3b_load_check(const struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(req != NULL);

	return ((req->seen & ISO14443_3B_REQ_ALL) == ISO14443_3B_REQ_ALL) ? 0 : -EBADMSG;
}

int iso14443_3b_load_hex_begin(struct iso14443_3b_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(dst);
	ARG_UNUSED(cap);
	ARG_UNUSED(req);
	__ASSERT_NO_MSG(key != NULL);

	return -ENOENT;
}

int iso14443_3b_load_hex_end(struct iso14443_3b_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);

	return -EBADMSG; /* begin never accepts a key */
}

int iso14443_3b_save(const struct iso14443_3b_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2] = {PROTOCOL_NAME, " specific data"};
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_APP_DATA, MIMC_KV_NO_INDEX, d->app_data,
				       sizeof(d->app_data));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_PROTO_INFO, MIMC_KV_NO_INDEX, d->proto_info,
				       sizeof(d->proto_info));
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int iso14443_3b_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				   uint32_t version, struct mimc_file_req *req)
{
	ARG_UNUSED(version);

	return iso14443_3b_load_line_req(&d->iso14443_3b, l, req);
}

static int iso14443_3b_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				     uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return iso14443_3b_load_hex_begin(&d->iso14443_3b, key, dst, cap, req);
}

static int iso14443_3b_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				   size_t n, struct mimc_file_req *req)
{
	return iso14443_3b_load_hex_end(&d->iso14443_3b, key, n, req);
}

static int iso14443_3b_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	ARG_UNUSED(d);

	return iso14443_3b_load_check(req);
}

static int iso14443_3b_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return iso14443_3b_save(&d->iso14443_3b, sink, ctx);
}

const struct mimc_protocol_file_ops iso14443_3b_file_ops = {
	.load_line = iso14443_3b_ops_load_line,
	.load_hex_begin = iso14443_3b_ops_hex_begin,
	.load_hex_end = iso14443_3b_ops_hex_end,
	.load_check = iso14443_3b_ops_check,
	.save = iso14443_3b_ops_save,
};
