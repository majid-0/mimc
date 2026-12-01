/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" line loader and writer for the Classic model. Keys and trailer rules
 * follow the Flipper Zero firmware's file format (behaviour reference: mf_classic.c:101-300): a
 * block's bytes are "XX" or "??"; a trailer's key A is known iff bytes 0..5
 * are known, its access bits iff bytes 6..9, key B iff 10..15; a data block
 * is known iff all 16 bytes are. Unknown bytes stay zero in the model. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_protocol.h>

#include "protocols/iso14443_3a/iso14443_3a_file.h"
#include "protocols/mf_classic/mf_classic_file.h"
#include "protocols/mimc_protocols.h"

#define PROTOCOL_NAME MIMC_PROTOCOL_NAME_MF_CLASSIC
#define KEY_TYPE      MIMC_PROTOCOL_NAME_MF_CLASSIC " type"
#define KEY_DFV       "Data format version"
#define KEY_BLOCK     "Block "

#define DATA_FORMAT_VERSION 2U

#define REQ_TYPE ((uint32_t)1U << 3)
#define REQ_DFV  ((uint32_t)1U << 4)

#define MASK_KEY_A 0x003FU
#define MASK_AC    0x03C0U
#define MASK_KEY_B 0xFC00U
#define MASK_ALL   0xFFFFU

/* One block line: 16 tokens "XX" or "??" separated by single blanks. Bytes of
 * unknown tokens are 0; bit i of *unknown is set for each. */
static int parse_block(const struct mimc_kv_line *l, uint8_t out[16], uint16_t *unknown)
{
	int ret = 0;
	uint16_t mask = 0U;

	if (l->value_len != ((MF_CLASSIC_BLOCK_LEN * 3U) - 1U)) {
		return -EBADMSG;
	}
	(void)memset(out, 0, MF_CLASSIC_BLOCK_LEN);
	for (size_t i = 0U; (ret == 0) && (i < MF_CLASSIC_BLOCK_LEN); i++) {
		const char hi = l->value[3U * i];
		const char lo = l->value[(3U * i) + 1U];

		if ((i > 0U) && (l->value[(3U * i) - 1U] != ' ')) {
			ret = -EBADMSG;
		} else if ((hi == '?') && (lo == '?')) {
			mask |= (uint16_t)(1U << i);
		} else {
			const int h = mimc_kv_hex_digit(hi);
			const int g = mimc_kv_hex_digit(lo);

			if ((h < 0) || (g < 0)) {
				ret = -EBADMSG;
			} else {
				const uint8_t hn = (uint8_t)h;
				const uint8_t gn = (uint8_t)g;

				out[i] = (uint8_t)((uint8_t)(hn << 4U) | gn);
			}
		}
	}
	*unknown = mask;
	return ret;
}

/* The key starts with KEY_BLOCK: *idx is the decimal after it (no leading zero,
 * at most 255). false if not a Block key. */
static bool block_key(const struct mimc_kv_line *l, uint32_t *idx, int *ret)
{
	const size_t n = strlen(KEY_BLOCK);
	uint32_t v = 0U;
	bool match = (l->key_len >= n);

	for (size_t i = 0U; match && (i < n); i++) {
		match = (l->key[i] == KEY_BLOCK[i]);
	}
	if (!match) {
		return false;
	}
	*ret = (l->key_len > n) ? 0 : -EBADMSG;
	if ((*ret == 0) && (l->key_len > (n + 1U)) && (l->key[n] == '0')) {
		*ret = -EBADMSG;
	}
	for (size_t i = n; (*ret == 0) && (i < l->key_len); i++) {
		const char c = l->key[i];

		if ((c < '0') || (c > '9')) {
			*ret = -EBADMSG;
		} else {
			v = (v * 10U) + ((uint32_t)c - (uint32_t)'0');
			if (v >= MF_CLASSIC_BLOCKS_4K) {
				*ret = -EBADMSG;
			}
		}
	}
	*idx = v;
	return true;
}

static void set_key_bits(struct mf_classic_data *d, uint16_t blk, const uint8_t b[16],
			 uint16_t unknown)
{
	const uint8_t s = mf_classic_sector_of(blk);
	const uint64_t bit = (uint64_t)1U << s;

	if ((unknown & MASK_KEY_A) == 0U) {
		(void)memcpy(&d->block[blk][0], &b[0], MF_CLASSIC_KEY_LEN);
		d->key_a_found |= bit;
	}
	if ((unknown & MASK_KEY_B) == 0U) {
		(void)memcpy(&d->block[blk][10], &b[10], MF_CLASSIC_KEY_LEN);
		d->key_b_found |= bit;
	}
}

static int load_block(struct mf_classic_data *d, const struct mimc_kv_line *l, uint32_t n)
{
	uint8_t b[MF_CLASSIC_BLOCK_LEN];
	uint16_t unknown = 0U;
	const int ret = parse_block(l, b, &unknown);

	if ((ret != 0) || (n >= (uint32_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS) ||
	    (unknown == MASK_ALL)) {
		return ret; /* past the ceiling or wholly unknown: dropped */
	}
	if (mf_classic_is_trailer((uint16_t)n)) {
		set_key_bits(d, (uint16_t)n, b, unknown);
		if ((unknown & MASK_AC) == 0U) {
			(void)memcpy(&d->block[n][6], &b[6], 4U);
			d->block_read[n / 8U] |= (uint8_t)(1U << (n % 8U));
		}
	} else if (unknown == 0U) {
		mf_classic_block_set(d, (uint16_t)n, b);
	} else {
		/* a partly known data block is unknown */
	}
	return 0;
}

static int load_type(struct mf_classic_data *d, const struct mimc_kv_line *l)
{
	uint8_t t = 0U;
	int ret = 0;

	bool found = false;

	while ((t <= (uint8_t)MF_CLASSIC_2K) && !found) {
		found = mimc_kv_value_is(l, mf_classic_type_key(t)); /* MISRA 13.5 */
		if (!found) {
			t++;
		}
	}
	if (found) {
		d->type = t;
		d->blocks_total = mf_classic_blocks(t);
	} else if (l->value_len == 0U) {
		ret = -EBADMSG;
	} else {
		ret = -ENOTSUP;
	}
	return ret;
}

int mf_classic_load_line(struct mf_classic_data *d, const struct mimc_kv_line *l, uint32_t version)
{
	uint32_t v = 0U;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL));

	ret = iso14443_3a_load_line(&d->iso14443_3a, l, version);
	if (ret != -ENOENT) {
		return ret;
	}
	if (mimc_kv_key_is(l, "Device type")) {
		ret = mimc_kv_value_is(l, PROTOCOL_NAME) ? 0 : ((l->value_len == 0U) ? -EBADMSG
										     : -ENOTSUP);
	} else if (mimc_kv_key_is(l, KEY_TYPE)) {
		ret = load_type(d, l);
	} else if (mimc_kv_key_is(l, KEY_DFV)) {
		ret = mimc_kv_u32(l, &v);
	} else {
		ret = -ENOENT;
		if (block_key(l, &v, &ret) && (ret == 0)) {
			ret = load_block(d, l, v);
		}
	}
	return ret;
}

int mf_classic_load_line_req(struct mf_classic_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req)
{
	uint32_t bit = 0U;
	uint32_t idx = 0U;
	int bret = 0;
	const bool blk = block_key(l, &idx, &bret) && (bret == 0);
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	if (mimc_kv_key_is(l, KEY_TYPE)) {
		bit = REQ_TYPE;
	} else if (mimc_kv_key_is(l, KEY_DFV)) {
		bit = REQ_DFV;
	} else {
		/* 3A keys, blocks, others */
	}
	if (blk && ((req->seen & REQ_TYPE) == 0U)) {
		ret = -EBADMSG; /* blocks come after the type */
	} else if (blk && ((idx != req->next_index) || (idx >= d->blocks_total))) {
		ret = -EBADMSG; /* in order from 0, no repeat, none past the type's */
	} else if ((bit != 0U) && ((req->seen & bit) != 0U)) {
		ret = -EBADMSG;
	} else {
		ret = iso14443_3a_load_line_req(&d->iso14443_3a, l, version, req);
		if (ret == -ENOENT) {
			ret = mf_classic_load_line(d, l, version);
		}
	}
	if ((ret == 0) && (bit != 0U)) {
		uint32_t v = 0U;

		req->seen |= bit;
		if (bit == REQ_DFV) {
			if (mimc_kv_u32(l, &v) == 0) {
				req->format = v;
			}
		}
	}
	if ((ret == 0) && blk) {
		req->next_index = idx + 1U;
	}
	return ret;
}

int mf_classic_load_check(const struct mimc_file_req *req, struct mf_classic_data *d)
{
	int ret = iso14443_3a_load_check(req);

	__ASSERT_NO_MSG((req != NULL) && (d != NULL));
	if ((ret == 0) && (((req->seen & REQ_TYPE) == 0U) || (req->next_index < d->blocks_total))) {
		ret = -EBADMSG;
	}
	if ((ret == 0) && (req->format < DATA_FORMAT_VERSION)) {
		/* Old format (Flipper): keys and blocks are not trusted. */
		d->key_a_found = 0U;
		d->key_b_found = 0U;
		(void)memset(d->block_read, 0, sizeof(d->block_read));
		(void)memset(d->block, 0, sizeof(d->block));
	}
	return ret;
}

int mf_classic_load_hex_begin(struct mf_classic_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	uint32_t idx = 0U;
	int bret = 0;
	const bool ours = block_key(key, &idx, &bret) || mimc_kv_key_is(key, KEY_TYPE) ||
			  mimc_kv_key_is(key, KEY_DFV);

	__ASSERT_NO_MSG((d != NULL) && (key != NULL));
	return ours ? -EMSGSIZE : iso14443_3a_load_hex_begin(&d->iso14443_3a, key, dst, cap, req);
}

int mf_classic_load_hex_end(struct mf_classic_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);
	return -EBADMSG;
}

/* ---- save ---- */

static const char hexd[] = "0123456789ABCDEF";

/* "Block n" value: 47 chars, bytes in [from, to) known iff @p known. */
static void put_bytes(char *out, const uint8_t *b, uint8_t from, uint8_t to, bool known)
{
	for (uint8_t i = from; i < to; i++) {
		char *p = &out[3U * i];

		if (known) {
			p[0] = hexd[b[i] >> 4U];
			p[1] = hexd[b[i] & 0x0FU];
		} else {
			p[0] = '?';
			p[1] = '?';
		}
		p[2] = ' ';
	}
}

static void block_text(const struct mf_classic_data *d, uint16_t n, char out[48])
{
	const uint8_t zero[MF_CLASSIC_BLOCK_LEN] = {0};
	const bool in_model = (n < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);
	const uint8_t *b = in_model ? d->block[n] : zero;
	const bool rd = mf_classic_block_is_read(d, n);

	if (mf_classic_is_trailer(n)) {
		const uint64_t bit = (uint64_t)1U << mf_classic_sector_of(n);

		put_bytes(out, b, 0U, 6U, in_model && ((d->key_a_found & bit) != 0U));
		put_bytes(out, b, 6U, 10U, rd);
		put_bytes(out, b, 10U, 16U, in_model && ((d->key_b_found & bit) != 0U));
	} else {
		put_bytes(out, b, 0U, 16U, rd);
	}
	out[47] = '\0'; /* replaces the blank after the last byte */
}

int mf_classic_save(const struct mf_classic_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	char key[16];
	char val[48];
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));
	if (mf_classic_type_key(d->type) == NULL) {
		return -EINVAL;
	}
	ret = iso14443_3a_save(&d->iso14443_3a, sink, ctx);
	if (ret == 0) {
		comment[0] = PROTOCOL_NAME;
		comment[1] = " specific data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_TYPE, mf_classic_type_key(d->type));
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_DFV, MIMC_KV_NO_INDEX, DATA_FORMAT_VERSION);
	}
	if (ret == 0) {
		comment[0] = PROTOCOL_NAME;
		comment[1] = " blocks, '?" "?' means unknown data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	const uint16_t blocks_n = mf_classic_blocks(d->type);

	for (uint16_t n = 0U; (ret == 0) && (n < blocks_n); n++) {
		(void)snprintk(key, sizeof(key), KEY_BLOCK "%u", (unsigned int)n);
		block_text(d, n, val);
		ret = mimc_kv_write_str(sink, ctx, key, val);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int mf_classic_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				  uint32_t version, struct mimc_file_req *req)
{
	return mf_classic_load_line_req(&d->mf_classic, l, version, req);
}

static int mf_classic_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				    uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return mf_classic_load_hex_begin(&d->mf_classic, key, dst, cap, req);
}

static int mf_classic_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				  size_t n, struct mimc_file_req *req)
{
	return mf_classic_load_hex_end(&d->mf_classic, key, n, req);
}

static int mf_classic_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return mf_classic_load_check(req, &d->mf_classic);
}

static int mf_classic_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return mf_classic_save(&d->mf_classic, sink, ctx);
}

const struct mimc_protocol_file_ops mf_classic_file_ops = {
	.load_line = mf_classic_ops_load_line,
	.load_hex_begin = mf_classic_ops_hex_begin,
	.load_hex_end = mf_classic_ops_hex_end,
	.load_check = mf_classic_ops_check,
	.save = mf_classic_ops_save,
	.legacy_name = MIMC_PROTOCOL_NAME_MF_CLASSIC,
};
