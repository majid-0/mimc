/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" line loader and writer for the ISO15693-3 model. Keys and comments
 * as Flipper iso15693_3_load/_save (iso15693_3.c:13-21, 140-250), one line at a
 * time. The long "Data Content" and "Security Status" values stream through
 * load_hex_begin/_end; a value over the build's ceiling is kept up to the
 * ceiling and the card is partial. The legacy "ISO15693" header and
 * its security-status variant are not read. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/iso15693_3/iso15693_3_file.h"
#include "protocols/mimc_protocols.h"

#define KEY_UID       "UID"
#define KEY_DSFID     "DSFID"
#define KEY_AFI       "AFI"
#define KEY_IC_REF    "IC Reference"
#define KEY_LOCK_DS   "Lock DSFID"
#define KEY_LOCK_AFI  "Lock AFI"
#define KEY_COUNT     "Block Count"
#define KEY_SIZE      "Block Size"
#define KEY_BREAD     "Blocks Read"
#define KEY_DATA      "Data Content"
#define KEY_SEC       "Security Status"

#define BLOCKS_FILE_MAX 256U
#define SHORT_HEX_MAX   88U /* bytes of a value that fits a short line (<= 255 chars) */

/* Blocks this build holds of the card in @p d. */
static uint16_t ceiling_blocks(const struct iso15693_3_data *d)
{
	size_t n = MIN((size_t)d->block_count, (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS);

	if (d->block_size != 0U) {
		n = MIN(n, sizeof(d->data) / (size_t)d->block_size);
	}
	return (uint16_t)n;
}

static int hex_exact(const struct mimc_kv_line *l, uint8_t *out, size_t want)
{
	uint8_t tmp[ISO15693_3_UID_LEN];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, tmp, sizeof(tmp), &n);

	if ((ret == 0) && (n != want)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		(void)memcpy(out, tmp, want);
	}
	return ret;
}

static int load_bool(const struct mimc_kv_line *l, bool *out)
{
	int ret = 0;

	if (mimc_kv_value_is(l, "true")) {
		*out = true;
	} else if (mimc_kv_value_is(l, "false")) {
		*out = false;
	} else {
		ret = -EBADMSG;
	}
	return ret;
}

static int load_u32_range(const struct mimc_kv_line *l, uint32_t lo, uint32_t hi, uint32_t *out)
{
	uint32_t v = 0U;
	int ret = mimc_kv_u32(l, &v);

	if ((ret == 0) && ((v < lo) || (v > hi))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		*out = v;
	}
	return ret;
}

/* The streamed value of @p key is in: @p n bytes (cap + 1 at most). */
static int data_end(struct iso15693_3_data *d, struct mimc_file_req *req, size_t n)
{
	const size_t total = (size_t)d->block_count * (size_t)d->block_size;
	const bool fits = (total <= sizeof(d->data));
	const bool ok = fits ? (n == total) : (n == (sizeof(d->data) + 1U));
	const uint16_t ceil = ceiling_blocks(d);

	if (!ok) {
		return -EBADMSG;
	}
	d->blocks_read = (((req->seen & ISO15693_3_REQ_BREAD) != 0U) && (d->blocks_read < ceil))
				 ? d->blocks_read
				 : ceil;
	(void)memset(&d->data[(size_t)d->blocks_read * d->block_size], 0,
		     sizeof(d->data) - ((size_t)d->blocks_read * d->block_size));
	req->seen |= ISO15693_3_REQ_DATA;
	return 0;
}

static int sec_end(struct iso15693_3_data *d, struct mimc_file_req *req, size_t n)
{
	const bool fits = (d->block_count <= (uint16_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS);
	const bool ok = fits ? (n == (size_t)d->block_count)
			     : (n == ((size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS + 1U));

	if (!ok) {
		return -EBADMSG;
	}
	(void)memset(&d->security[d->blocks_read], 0, sizeof(d->security) - d->blocks_read);
	req->seen |= ISO15693_3_REQ_SEC;
	return 0;
}

static bool have_memory_keys(const struct mimc_file_req *req)
{
	return ((req->seen & ISO15693_3_REQ_COUNT) != 0U) &&
	       ((req->seen & ISO15693_3_REQ_SIZE) != 0U);
}

/* Where a streamed key goes; -EMSGSIZE a key of ours that is never long (or
 * out of order), -ENOENT not ours. */
static int stream_target(struct iso15693_3_data *d, const struct mimc_kv_line *key,
			 const struct mimc_file_req *req, uint8_t **dst, size_t *cap)
{
	int ret = -ENOENT;

	if (mimc_kv_key_is(key, KEY_DATA)) {
		ret = -EMSGSIZE;
		if (have_memory_keys(req) && ((req->seen & ISO15693_3_REQ_DATA) == 0U)) {
			*dst = d->data;
			*cap = MIN((size_t)d->block_count * (size_t)d->block_size, sizeof(d->data));
			ret = 0;
		}
	} else if (mimc_kv_key_is(key, KEY_SEC)) {
		ret = -EMSGSIZE;
		if (((req->seen & ISO15693_3_REQ_DATA) != 0U) &&
		    ((req->seen & ISO15693_3_REQ_SEC) == 0U)) {
			*dst = d->security;
			*cap = MIN((size_t)d->block_count,
				   (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS);
			ret = 0;
		}
	} else if (mimc_kv_key_is(key, KEY_UID) || mimc_kv_key_is(key, KEY_DSFID) ||
		   mimc_kv_key_is(key, KEY_AFI) || mimc_kv_key_is(key, KEY_IC_REF) ||
		   mimc_kv_key_is(key, KEY_LOCK_DS) || mimc_kv_key_is(key, KEY_LOCK_AFI) ||
		   mimc_kv_key_is(key, KEY_COUNT) || mimc_kv_key_is(key, KEY_SIZE) ||
		   mimc_kv_key_is(key, KEY_BREAD)) {
		ret = -EMSGSIZE;
	} else {
		/* not ours */
	}
	return ret;
}

/* A short Data Content / Security Status line goes through the streaming path. */
static int load_short_stream(struct iso15693_3_data *d, const struct mimc_kv_line *l,
			     struct mimc_file_req *req)
{
	uint8_t tmp[SHORT_HEX_MAX];
	uint8_t *dst = NULL;
	size_t cap = 0U;
	size_t n = 0U;
	int ret = stream_target(d, l, req, &dst, &cap);

	if (ret == -EMSGSIZE) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		ret = mimc_kv_hex(l, tmp, sizeof(tmp), &n);
	}
	if (ret == 0) {
		(void)memcpy(dst, tmp, MIN(n, cap));
		n = MIN(n, cap + 1U);
		ret = mimc_kv_key_is(l, KEY_DATA) ? data_end(d, req, n) : sec_end(d, req, n);
	}
	return ret;
}

static int consume(struct iso15693_3_data *d, const struct mimc_kv_line *l,
		   struct mimc_file_req *req)
{
	uint32_t v = 0U;
	int ret = -ENOENT;

	if (mimc_kv_key_is(l, KEY_UID)) {
		ret = hex_exact(l, d->uid, ISO15693_3_UID_LEN);
		if (ret == 0) {
			req->seen |= ISO15693_3_REQ_UID;
		}
	} else if (mimc_kv_key_is(l, KEY_DSFID)) {
		ret = hex_exact(l, &d->dsfid, 1U);
		d->has_dsfid = d->has_dsfid || (ret == 0);
	} else if (mimc_kv_key_is(l, KEY_AFI)) {
		ret = hex_exact(l, &d->afi, 1U);
		d->has_afi = d->has_afi || (ret == 0);
	} else if (mimc_kv_key_is(l, KEY_IC_REF)) {
		ret = hex_exact(l, &d->ic_ref, 1U);
		d->has_ic_ref = d->has_ic_ref || (ret == 0);
	} else if (mimc_kv_key_is(l, KEY_LOCK_DS)) {
		ret = load_bool(l, &d->lock_dsfid);
	} else if (mimc_kv_key_is(l, KEY_LOCK_AFI)) {
		ret = load_bool(l, &d->lock_afi);
	} else if (mimc_kv_key_is(l, KEY_COUNT)) {
		ret = load_u32_range(l, 1U, BLOCKS_FILE_MAX, &v);
		if (ret == 0) {
			d->block_count = (uint16_t)v;
			req->seen |= ISO15693_3_REQ_COUNT;
		}
	} else if (mimc_kv_key_is(l, KEY_SIZE)) {
		uint8_t b = 0U;

		ret = hex_exact(l, &b, 1U);
		if ((ret == 0) && ((b == 0U) || (b > ISO15693_3_BLOCK_SIZE_MAX))) {
			ret = -EBADMSG;
		}
		if (ret == 0) {
			d->block_size = b;
			req->seen |= ISO15693_3_REQ_SIZE;
		}
	} else if (mimc_kv_key_is(l, KEY_BREAD)) {
		/* only before Data Content, which clamps it to the card and the ceiling */
		ret = ((req->seen & ISO15693_3_REQ_DATA) != 0U)
			      ? -EBADMSG
			      : load_u32_range(l, 0U, BLOCKS_FILE_MAX, &v);
		if (ret == 0) {
			d->blocks_read = (uint16_t)v;
			req->seen |= ISO15693_3_REQ_BREAD;
		}
	} else if (mimc_kv_key_is(l, KEY_DATA) || mimc_kv_key_is(l, KEY_SEC)) {
		ret = load_short_stream(d, l, req);
	} else {
		/* -ENOENT */
	}
	return ret;
}

static uint32_t bit_of(const struct mimc_kv_line *l)
{
	uint32_t bit = 0U;

	if (mimc_kv_key_is(l, KEY_UID)) {
		bit = ISO15693_3_REQ_UID;
	} else if (mimc_kv_key_is(l, KEY_COUNT)) {
		bit = ISO15693_3_REQ_COUNT;
	} else if (mimc_kv_key_is(l, KEY_SIZE)) {
		bit = ISO15693_3_REQ_SIZE;
	} else if (mimc_kv_key_is(l, KEY_BREAD)) {
		bit = ISO15693_3_REQ_BREAD;
	} else if (mimc_kv_key_is(l, KEY_DATA)) {
		bit = ISO15693_3_REQ_DATA;
	} else if (mimc_kv_key_is(l, KEY_SEC)) {
		bit = ISO15693_3_REQ_SEC;
	} else {
		/* keys without a required bit are not tracked */
	}
	return bit;
}

int iso15693_3_load_line_req(struct iso15693_3_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req)
{
	ARG_UNUSED(version);
	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	return ((req->seen & bit_of(l)) != 0U) ? -EBADMSG : consume(d, l, req);
}

int iso15693_3_load_check(const struct mimc_file_req *req)
{
	const bool has_count = ((req->seen & ISO15693_3_REQ_COUNT) != 0U);
	const bool has_size = ((req->seen & ISO15693_3_REQ_SIZE) != 0U);
	const bool has_data = ((req->seen & ISO15693_3_REQ_DATA) != 0U);
	bool ok;

	__ASSERT_NO_MSG(req != NULL);
	ok = ((req->seen & ISO15693_3_REQ_UID) != 0U) && (has_count == has_size) &&
	     (has_count == has_data);
	return ok ? 0 : -EBADMSG;
}

int iso15693_3_load_hex_begin(struct iso15693_3_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (dst != NULL) && (cap != NULL) &&
			(req != NULL));
	return stream_target(d, key, req, dst, cap);
}

int iso15693_3_load_hex_end(struct iso15693_3_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req)
{
	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (req != NULL));

	if (mimc_kv_key_is(key, KEY_DATA)) {
		return data_end(d, req, n);
	}
	if (mimc_kv_key_is(key, KEY_SEC)) {
		return sec_end(d, req, n);
	}
	return -EBADMSG;
}

/* ---- saving ---- */

struct hexw {
	mimc_line_sink sink;
	void *ctx;
	char buf[MIMC_KV_LINE_MAX];
	size_t len;
};

static int hexw_flush(struct hexw *w, bool eol)
{
	const int ret = w->sink(w->ctx, w->buf, w->len, eol);

	w->len = 0U;
	return ret;
}

/* "<key>: XX XX ..." of @p total bytes: the first @p have from @p src, then 00.
 * Parts of at most MIMC_KV_LINE_MAX bytes, each cut before a blank.
 */
static int write_stream(mimc_line_sink sink, void *ctx, const char *key, const uint8_t *src,
			size_t have, size_t total)
{
	static const char hexd[] = "0123456789ABCDEF";
	struct hexw w = {.sink = sink, .ctx = ctx, .len = 0U};
	const size_t klen = strlen(key);
	int ret = 0;

	__ASSERT_NO_MSG((klen + 1U) < sizeof(w.buf));
	(void)memcpy(w.buf, key, klen);
	w.len = klen;
	w.buf[w.len++] = ':';
	for (size_t i = 0U; (ret == 0) && (i < total); i++) {
		const uint8_t b = (i < have) ? src[i] : 0U;

		if ((w.len + 3U) > sizeof(w.buf)) {
			ret = hexw_flush(&w, false);
		}
		w.buf[w.len++] = ' ';
		w.buf[w.len++] = hexd[b >> 4U];
		w.buf[w.len++] = hexd[b & 0x0FU];
	}
	return (ret == 0) ? hexw_flush(&w, true) : ret;
}

static int comment(mimc_line_sink sink, void *ctx, const char *text)
{
	return mimc_kv_write_comment(sink, ctx, &text, 1U);
}

static int save_scalars(const struct iso15693_3_data *d, mimc_line_sink sink, void *ctx)
{
	int ret = 0;

	if (d->has_dsfid) {
		ret = comment(sink, ctx, "Data Storage Format Identifier");
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_DSFID, MIMC_KV_NO_INDEX, &d->dsfid, 1U);
		}
	}
	if ((ret == 0) && d->has_afi) {
		ret = comment(sink, ctx, "Application Family Identifier");
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_AFI, MIMC_KV_NO_INDEX, &d->afi, 1U);
		}
	}
	if ((ret == 0) && d->has_ic_ref) {
		ret = comment(sink, ctx, "IC Reference - Vendor specific meaning");
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_IC_REF, MIMC_KV_NO_INDEX, &d->ic_ref,
					       1U);
		}
	}
	if (ret == 0) {
		ret = comment(sink, ctx, "Lock Bits");
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_LOCK_DS, d->lock_dsfid ? "true" : "false");
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_LOCK_AFI, d->lock_afi ? "true" : "false");
	}
	return ret;
}

static int save_memory(const struct iso15693_3_data *d, mimc_line_sink sink, void *ctx)
{
	const size_t total = (size_t)d->block_count * (size_t)d->block_size;
	const size_t have = MIN((size_t)d->blocks_read * (size_t)d->block_size, sizeof(d->data));
	const size_t sec_have = MIN((size_t)d->blocks_read,
				    (size_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS);
	int ret = comment(sink, ctx, "Number of memory blocks, valid range = 1..256");

	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_COUNT, MIMC_KV_NO_INDEX, d->block_count);
	}
	if (ret == 0) {
		ret = comment(sink, ctx, "Size of a single memory block, valid range = 01...20 (hex)");
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_SIZE, MIMC_KV_NO_INDEX, &d->block_size, 1U);
	}
	if ((ret == 0) && (d->blocks_read < d->block_count)) {
		ret = comment(sink, ctx, "Partial card: blocks not read are stored as 00");
		if (ret == 0) {
			ret = mimc_kv_write_u32(sink, ctx, KEY_BREAD, MIMC_KV_NO_INDEX,
					       d->blocks_read);
		}
	}
	if (ret == 0) {
		ret = write_stream(sink, ctx, KEY_DATA, d->data, have, total);
	}
	if (ret == 0) {
		ret = comment(sink, ctx, "Block Security Status: 01 = locked, 00 = not locked");
	}
	if (ret == 0) {
		ret = write_stream(sink, ctx, KEY_SEC, d->security, sec_have,
				   d->block_count);
	}
	return ret;
}

int iso15693_3_save(const struct iso15693_3_data *d, mimc_line_sink sink, void *ctx)
{
	const char *title[2];
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if ((d->block_count != 0U) && ((d->block_size == 0U) || (d->blocks_read > d->block_count) ||
				       (d->block_count > BLOCKS_FILE_MAX))) {
		return -EINVAL;
	}
	title[0] = MIMC_PROTOCOL_NAME_ISO15693_3;
	title[1] = " specific data";
	ret = mimc_kv_write_comment(sink, ctx, title, ARRAY_SIZE(title));
	if (ret == 0) {
		ret = save_scalars(d, sink, ctx);
	}
	if ((ret == 0) && (d->block_count != 0U)) {
		ret = save_memory(d, sink, ctx);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int iso15693_3_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				  uint32_t version, struct mimc_file_req *req)
{
	return iso15693_3_load_line_req(&d->iso15693_3, l, version, req);
}

static int iso15693_3_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				    uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return iso15693_3_load_hex_begin(&d->iso15693_3, key, dst, cap, req);
}

static int iso15693_3_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				  size_t n, struct mimc_file_req *req)
{
	return iso15693_3_load_hex_end(&d->iso15693_3, key, n, req);
}

static int iso15693_3_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	ARG_UNUSED(d);

	return iso15693_3_load_check(req);
}

static int iso15693_3_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return iso15693_3_save(&d->iso15693_3, sink, ctx);
}

const struct mimc_protocol_file_ops iso15693_3_file_ops = {
	.load_line = iso15693_3_ops_load_line,
	.load_hex_begin = iso15693_3_ops_hex_begin,
	.load_hex_end = iso15693_3_ops_hex_end,
	.load_check = iso15693_3_ops_check,
	.save = iso15693_3_ops_save,
	.legacy_name = "ISO15693",
};
