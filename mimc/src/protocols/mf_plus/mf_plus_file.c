/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ".nfc" keys of the MIFARE Plus model. Behavioural reference (names and
 * order, no code copied): Flipper lib/nfc/protocols/mf_plus/mf_plus_i.c:1-13,
 * :240-410 (the four keys and their strings) and mf_plus.c:96-127 (load and
 * save order). At the default build no key material and no block data are
 * stored; the emulation build adds one optional "Blocks data" value.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/mimc_protocols.h" /* MIMC_PROTOCOL_NAME_MF_PLUS */

#include "protocols/mf_plus/mf_plus_file.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"
#include "util/mimc_buf.h"

#define MF_PLUS_REQ_VERSION ((uint32_t)1U << 12)
#define MF_PLUS_REQ_TYPE    ((uint32_t)1U << 13)
#define MF_PLUS_REQ_SL      ((uint32_t)1U << 14)
#define MF_PLUS_REQ_SIZE    ((uint32_t)1U << 15)
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#define MF_PLUS_REQ_BLOCKS ((uint32_t)1U << 16)
#endif
#define MF_PLUS_REQ_ALL \
	(MF_PLUS_REQ_VERSION | MF_PLUS_REQ_TYPE | MF_PLUS_REQ_SL | MF_PLUS_REQ_SIZE)

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* "Blocks data" holds blocks_total * 16 B. A saved model must name a card
 * this build can hold, or the value would run past the array.
 */
static size_t blocks_bytes(const struct mf_plus_data *d)
{
	return (d->blocks_total <= MF_PLUS_BLOCKS_4K)
		       ? ((size_t)d->blocks_total * MF_PLUS_BLOCK_BYTES)
		       : 0U;
}
#endif

/* ---- text tables (the Flipper Zero firmware's exact strings) ---- */

static const char *const type_names[MF_PLUS_TYPE_COUNT] = {
	[MF_PLUS_TYPE_PLUS] = "Mifare Plus",
	[MF_PLUS_TYPE_EV1] = "Mifare Plus EV1",
	[MF_PLUS_TYPE_EV2] = "Mifare Plus EV2",
	[MF_PLUS_TYPE_S] = "Mifare Plus S",
	[MF_PLUS_TYPE_SE] = "Mifare Plus SE",
	[MF_PLUS_TYPE_X] = "Mifare Plus X",
	[MF_PLUS_TYPE_UNKNOWN] = "Unknown",
};

static const char *const size_names[MF_PLUS_SIZE_COUNT] = {
	[MF_PLUS_SIZE_1K] = "1K",
	[MF_PLUS_SIZE_2K] = "2K",
	[MF_PLUS_SIZE_4K] = "4K",
	[MF_PLUS_SIZE_UNKNOWN] = "Unknown",
};

static const char *sl_name(uint8_t sl)
{
	const char *name;

	switch (sl) {
	case MF_PLUS_SL0:
		name = "SL0";
		break;
	case MF_PLUS_SL1:
		name = "SL1";
		break;
	case MF_PLUS_SL2:
		name = "SL2";
		break;
	case MF_PLUS_SL3:
		name = "SL3";
		break;
	default:
		name = "Unknown";
		break;
	}
	return name;
}

static bool value_eq(const struct mimc_kv_line *l, const char *s)
{
	return (strlen(s) == l->value_len) && (strncmp(l->value, s, l->value_len) == 0);
}

static int load_type(struct mf_plus_data *d, const struct mimc_kv_line *l)
{
	int ret = -EBADMSG;

	for (uint8_t i = 0U; i < (uint8_t)MF_PLUS_TYPE_COUNT; i++) {
		if (value_eq(l, type_names[i])) {
			d->type = i;
			ret = 0;
		}
	}
	return ret;
}

static int load_sl(struct mf_plus_data *d, const struct mimc_kv_line *l)
{
	int ret = 0;

	if (value_eq(l, "SL0")) {
		d->sl = MF_PLUS_SL0;
	} else if (value_eq(l, "SL1")) {
		d->sl = MF_PLUS_SL1;
	} else if (value_eq(l, "SL2")) {
		d->sl = MF_PLUS_SL2;
	} else if (value_eq(l, "SL3")) {
		d->sl = MF_PLUS_SL3;
	} else if (value_eq(l, "Unknown")) {
		d->sl = MF_PLUS_SL_UNKNOWN;
	} else {
		ret = -EBADMSG;
	}
	return ret;
}

/* The read bitmap names blocks of this card and blocks_read is its
 * population. Both the loader and the writer use this rule, so a saved model
 * cannot describe a card it is not. */
static int bitmap_ok(const struct mf_plus_data *d)
{
	uint16_t set = 0U;

	if (d->blocks_total > MF_PLUS_BLOCKS_4K) {
		return -EBADMSG;
	}
	for (uint16_t block = 0U; block < (uint16_t)(MF_PLUS_BITMAP_LEN * 8U); block++) {
		if ((d->read_bitmap[block / 8U] & (uint8_t)(1U << (block % 8U))) != 0U) {
			if (block >= d->blocks_total) {
				return -EBADMSG;
			}
			set++;
		}
	}
	return (set == d->blocks_read) ? 0 : -EBADMSG;
}

static int load_size(struct mf_plus_data *d, const struct mimc_kv_line *l)
{
	int ret = 0;

	if (value_eq(l, "1K")) {
		d->size = (uint8_t)MF_PLUS_SIZE_1K;
	} else if (value_eq(l, "2K")) {
		d->size = (uint8_t)MF_PLUS_SIZE_2K;
	} else if (value_eq(l, "4K")) {
		d->size = (uint8_t)MF_PLUS_SIZE_4K;
	} else if (value_eq(l, "Unknown")) {
		d->size = (uint8_t)MF_PLUS_SIZE_UNKNOWN;
	} else {
		ret = -EBADMSG;
	}
	d->blocks_total = mf_plus_blocks_total(d->size);
	return ret;
}

int mf_plus_load_line_req(struct mf_plus_data *d, const struct mimc_kv_line *l, uint32_t version,
			  struct mimc_file_req *req)
{
	size_t n = 0U;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	if (mimc_kv_key_is(l, "Version")) {
		ret = mimc_kv_hex(l, d->version, sizeof(d->version), &n);
		if ((ret == 0) && (n != sizeof(d->version))) {
			ret = -EBADMSG;
		}
		if (ret == 0) {
			req->seen |= MF_PLUS_REQ_VERSION;
		}
	} else if (mimc_kv_key_is(l, "Card Type")) {
		ret = load_type(d, l);
		if (ret == 0) {
			req->seen |= MF_PLUS_REQ_TYPE;
		}
	} else if (mimc_kv_key_is(l, "Security Level")) {
		ret = load_sl(d, l);
		if (ret == 0) {
			req->seen |= MF_PLUS_REQ_SL;
		}
	} else if (mimc_kv_key_is(l, "Memory Size")) {
		ret = load_size(d, l);
		if (ret == 0) {
			req->seen |= MF_PLUS_REQ_SIZE;
		}
	} else if (mimc_kv_key_is(l, "Blocks read")) {
		uint32_t v = 0U;

		ret = mimc_kv_u32(l, &v);
		if ((ret == 0) && (v > UINT16_MAX)) {
			ret = -EBADMSG;
		}
		if (ret == 0) {
			d->blocks_read = (uint16_t)v;
		}
	} else if (mimc_kv_key_is(l, "Read bitmap")) {
		ret = mimc_kv_hex(l, d->read_bitmap, sizeof(d->read_bitmap), &n);
		if ((ret == 0) && (n != sizeof(d->read_bitmap))) {
			ret = -EBADMSG;
		}
	} else if (mimc_kv_key_is(l, "Blocks data")) {
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
		const size_t cap = blocks_bytes(d);

		if (((req->seen & MF_PLUS_REQ_BLOCKS) != 0U) ||
		    ((cap == 0U) && (d->blocks_total != 0U))) {
			ret = -EBADMSG;
		} else {
			ret = mimc_kv_hex(l, d->blocks[0], cap, &n);
			if ((ret == 0) && (n != cap)) {
				ret = -EBADMSG;
			}
		}
		if (ret == 0) {
			req->seen |= MF_PLUS_REQ_BLOCKS;
		}
#else
		ret = -ENOENT; /* the default model has no block store */
#endif
	} else {
		ret = iso14443_4a_load_line_req(&d->iso14443_4a, l, version, req);
	}
	return ret;
}

int mf_plus_load_check(const struct mimc_file_req *req, const struct mf_plus_data *d)
{
	int ret;

	__ASSERT_NO_MSG((req != NULL) && (d != NULL));

	ret = iso14443_4a_load_check(req);
	if ((ret == 0) && ((req->seen & MF_PLUS_REQ_ALL) != MF_PLUS_REQ_ALL)) {
		ret = -EBADMSG;
	}
	if ((ret == 0) && (d->type >= (uint8_t)MF_PLUS_TYPE_COUNT)) {
		ret = -EBADMSG;
	}
	if ((ret == 0) && (d->size >= (uint8_t)MF_PLUS_SIZE_COUNT)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		ret = bitmap_ok(d);
	}
	return ret;
}

int mf_plus_load_hex_begin(struct mf_plus_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			   size_t *cap, struct mimc_file_req *req)
{
	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (dst != NULL) && (cap != NULL) &&
			(req != NULL));

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	if (mimc_kv_key_is(key, "Blocks data")) {
		const size_t n = blocks_bytes(d);

		if ((n == 0U) && (d->blocks_total != 0U)) {
			return -EBADMSG;
		}
		if ((req->seen & MF_PLUS_REQ_BLOCKS) != 0U) {
			return -EBADMSG; /* one value per card */
		}
		req->seen |= MF_PLUS_REQ_BLOCKS;
		*dst = d->blocks[0];
		*cap = n;
		return 0;
	}
#endif
	return iso14443_4a_load_hex_begin(&d->iso14443_4a, key, dst, cap, req);
}

int mf_plus_load_hex_end(struct mf_plus_data *d, const struct mimc_kv_line *key, size_t n,
			 struct mimc_file_req *req)
{
	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (req != NULL));

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	if (mimc_kv_key_is(key, "Blocks data")) {
		return (n == blocks_bytes(d)) ? 0 : -EBADMSG;
	}
#endif
	return iso14443_4a_load_hex_end(&d->iso14443_4a, key, n, req);
}

int mf_plus_save(const struct mf_plus_data *d, mimc_line_sink sink, void *ctx)
{
	static const char *const comment[2] = {MIMC_PROTOCOL_NAME_MF_PLUS, " specific data"};
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if ((d->type >= (uint8_t)MF_PLUS_TYPE_COUNT) ||
	    (d->size >= (uint8_t)MF_PLUS_SIZE_COUNT)) {
		return -EINVAL;
	}
	if (bitmap_ok(d) != 0) {
		return -EINVAL;
	}
	ret = iso14443_4a_save(&d->iso14443_4a, sink, ctx);
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, "Version", d->version, sizeof(d->version));
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, "Card Type", type_names[d->type]);
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, "Security Level", sl_name(d->sl));
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, "Memory Size", size_names[d->size]);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Blocks read", MIMC_KV_NO_INDEX, d->blocks_read);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, "Read bitmap", MIMC_KV_NO_INDEX, d->read_bitmap,
				       sizeof(d->read_bitmap));
	}
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	if ((ret == 0) && (d->blocks_total != 0U)) {
		ret = mimc_kv_write_hex_parts(sink, ctx, "Blocks data", d->blocks[0],
					     blocks_bytes(d));
	}
#endif
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int mf_plus_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			       uint32_t version, struct mimc_file_req *req)
{
	return mf_plus_load_line_req(&d->mf_plus, l, version, req);
}

static int mf_plus_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				 uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return mf_plus_load_hex_begin(&d->mf_plus, key, dst, cap, req);
}

static int mf_plus_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			       size_t n, struct mimc_file_req *req)
{
	return mf_plus_load_hex_end(&d->mf_plus, key, n, req);
}

static int mf_plus_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return mf_plus_load_check(req, &d->mf_plus);
}

static int mf_plus_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return mf_plus_save(&d->mf_plus, sink, ctx);
}

const struct mimc_protocol_file_ops mf_plus_file_ops = {
	.load_line = mf_plus_ops_load_line,
	.load_hex_begin = mf_plus_ops_hex_begin,
	.load_hex_end = mf_plus_ops_hex_end,
	.load_check = mf_plus_ops_check,
	.save = mf_plus_ops_save,
	.own_version_key = true,
};
