/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" keys of the Type 4 model. Behavioural reference: Flipper
 * lib/nfc/protocols/type_4_tag/type_4_tag_i.c:7-8 (key names), :121-160
 * (load and save: the size, then the message 16 bytes a line, the key
 * repeated). Differences: the lines are taken one at a time in write order
 * (a repeated or misplaced key is -EBADMSG, no seek), a size over NDEF_MAX is
 * refused (-ENOTSUP) instead of allocated, and a partial card (a message
 * longer than NDEF_MAX, read up to the ceiling) keeps its length in our
 * "NDEF Length", written after the data lines (Flipper reads forward by key
 * and never reaches it). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/mimc_protocols.h" /* MIMC_PROTOCOL_NAME_TYPE4 */

#include "protocols/type4/type4_file.h"

#define KEY_SIZE "NDEF Data Size"
#define KEY_DATA "NDEF Data"
#define KEY_LEN  "NDEF Length"

#define NDEF_MAX ((uint32_t)CONFIG_MIMC_TYPE4_NDEF_MAX)

static int load_size(struct type4_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req)
{
	uint32_t size = 0U;
	int ret = -EBADMSG;

	if ((req->seen & TYPE4_REQ_SIZE) == 0U) {
		ret = mimc_kv_u32(l, &size);
	}
	if ((ret == 0) && (size > NDEF_MAX)) {
		ret = -ENOTSUP;
	}
	if (ret == 0) {
		d->t4t_version = TYPE4_VERSION_DEFAULT;
		d->mle = TYPE4_MLE_DEFAULT;
		d->mlc = TYPE4_MLC_DEFAULT;
		d->ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
		d->ndef_max_len = TYPE4_NDEF_FILE_MAX;
		d->read_lock = TYPE4_ACCESS_OPEN;
		d->write_lock = TYPE4_ACCESS_OPEN;
		d->ndef_len = (uint16_t)size;
		d->ndef_read = 0U;
		req->next_index = size;
		req->seen |= TYPE4_REQ_SIZE;
	}
	return ret;
}

static int load_data(struct type4_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req)
{
	uint8_t line[TYPE4_FILE_LINE_BYTES];
	size_t n = 0U;
	int ret = -EBADMSG;

	if (((req->seen & TYPE4_REQ_SIZE) != 0U) && ((req->seen & TYPE4_REQ_LEN) == 0U)) {
		ret = mimc_kv_hex(l, line, sizeof(line), &n); /* more than 16 B: -EBADMSG */
	}
	if ((ret == 0) && ((n == 0U) || (n > (req->next_index - d->ndef_read)))) {
		ret = -EBADMSG; /* an empty line, or more than the declared size */
	}
	if (ret == 0) {
		(void)memcpy(&d->ndef[d->ndef_read], line, n);
		d->ndef_read = (uint16_t)(d->ndef_read + n);
	}
	return ret;
}

static int load_len(struct type4_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req)
{
	uint32_t len = 0U;
	int ret = -EBADMSG;

	if (((req->seen & TYPE4_REQ_SIZE) != 0U) && ((req->seen & TYPE4_REQ_LEN) == 0U) &&
	    (d->ndef_read == req->next_index)) {
		ret = mimc_kv_u32(l, &len);
	}
	if ((ret == 0) && ((len < req->next_index) || (len > UINT16_MAX))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		d->ndef_len = (uint16_t)len;
		req->seen |= TYPE4_REQ_LEN;
	}
	return ret;
}

int type4_load_line_req(struct type4_data *d, const struct mimc_kv_line *l, uint32_t version,
			struct mimc_file_req *req)
{
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	ret = iso14443_4a_load_line_req(&d->iso14443_4a, l, version, req);
	if (ret == -ENOENT) {
		if (mimc_kv_key_is(l, KEY_SIZE)) {
			ret = load_size(d, l, req);
		} else if (mimc_kv_key_is(l, KEY_DATA)) {
			ret = load_data(d, l, req);
		} else if (mimc_kv_key_is(l, KEY_LEN)) {
			ret = load_len(d, l, req);
		} else {
			/* not ours: -ENOENT */
		}
	}
	return ret;
}

int type4_load_check(const struct mimc_file_req *req, const struct type4_data *d)
{
	int ret;

	__ASSERT_NO_MSG((req != NULL) && (d != NULL));

	ret = iso14443_4a_load_check(req);
	if ((ret == 0) && (((req->seen & TYPE4_REQ_SIZE) == 0U) ||
			   ((uint32_t)d->ndef_read != req->next_index))) {
		ret = -EBADMSG; /* no size, or fewer lines than it declares */
	}
	return ret;
}

/* No Type 4 key is ever long (16 bytes a line). Other keys go to the
 * parent (4A, then 3A: -EMSGSIZE for their own, -ENOENT for the rest). */
int type4_load_hex_begin(struct type4_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			 size_t *cap, struct mimc_file_req *req)
{
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL));

	if (mimc_kv_key_is(key, KEY_SIZE) || mimc_kv_key_is(key, KEY_DATA) ||
	    mimc_kv_key_is(key, KEY_LEN)) {
		ret = -EMSGSIZE;
	} else {
		ret = iso14443_4a_load_hex_begin(&d->iso14443_4a, key, dst, cap, req);
	}
	return ret;
}

int type4_load_hex_end(struct type4_data *d, const struct mimc_kv_line *key, size_t n,
		       struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);
	return -EBADMSG; /* begin never accepts a key */
}

static int save_data(const struct type4_data *d, mimc_line_sink sink, void *ctx)
{
	int ret = 0;
	uint16_t off = 0U;

	while ((ret == 0) && (off < d->ndef_read)) {
		const uint16_t n = (uint16_t)MIN((uint32_t)(d->ndef_read - off),
						 (uint32_t)TYPE4_FILE_LINE_BYTES);

		ret = mimc_kv_write_hex(sink, ctx, KEY_DATA, MIMC_KV_NO_INDEX, &d->ndef[off], n);
		off = (uint16_t)(off + n);
	}
	return ret;
}

int type4_save(const struct type4_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	int ret = -EINVAL;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if ((d->ndef_read <= d->ndef_len) && ((uint32_t)d->ndef_read <= NDEF_MAX)) {
		ret = iso14443_4a_save(&d->iso14443_4a, sink, ctx);
	}
	if (ret == 0) {
		comment[0] = MIMC_PROTOCOL_NAME_TYPE4;
		comment[1] = " specific data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_SIZE, MIMC_KV_NO_INDEX, d->ndef_read);
	}
	if (ret == 0) {
		ret = save_data(d, sink, ctx);
	}
	if ((ret == 0) && (d->ndef_read < d->ndef_len)) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_LEN, MIMC_KV_NO_INDEX, d->ndef_len);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int type4_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req)
{
	return type4_load_line_req(&d->type4, l, version, req);
}

static int type4_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return type4_load_hex_begin(&d->type4, key, dst, cap, req);
}

static int type4_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req)
{
	return type4_load_hex_end(&d->type4, key, n, req);
}

static int type4_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return type4_load_check(req, &d->type4);
}

static int type4_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return type4_save(&d->type4, sink, ctx);
}

const struct mimc_protocol_file_ops type4_file_ops = {
	.load_line = type4_ops_load_line,
	.load_hex_begin = type4_ops_hex_begin,
	.load_hex_end = type4_ops_hex_end,
	.load_check = type4_ops_check,
	.save = type4_ops_save,
};
