/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_ultralight/mf_ultralight.c
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* ".nfc" line loader for the Ultralight model. Port of the
 * key set of Flipper mf_ultralight_load(), one line at a time: the 3A keys
 * first (iso14443_3a_load_line), then the Ultralight keys. Flipper reads the
 * file in key order with FuriString; here every line is independent, so
 * "Pages total" also sets pages_read (format version 1 has no "Pages read",
 * which, when present, follows and overrides it). Legacy files name the type
 * in the device header ("Device type: NTAG215"). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_protocol.h>

#include "protocols/iso14443_3a/iso14443_3a_file.h"
#include "protocols/mf_ultralight/mf_ultralight_file.h"
#include "protocols/mimc_protocols.h"

/* Device-header value of format version 4 files: the protocol, not a type.
 * One source for the protocol table, this loader and the type key (Flipper
 * MF_ULTRALIGHT_TYPE_KEY = MF_ULTRALIGHT_PROTOCOL_NAME " type"). */
#define PROTOCOL_NAME MIMC_PROTOCOL_NAME_MF_ULTRALIGHT
#define KEY_TYPE      MIMC_PROTOCOL_NAME_MF_ULTRALIGHT " type"

/* Indexed keys: "<prefix><decimal>". */
#define KEY_COUNTER "Counter "
#define KEY_TEARING "Tearing "
#define KEY_PAGE    "Page "

/* Type whose Flipper name is the line's value; MF_UL_TYPE_COUNT if none. */
static uint8_t type_from_value(const struct mimc_kv_line *l)
{
	uint8_t t = 0U;

	while ((t < (uint8_t)MF_UL_TYPE_COUNT) &&
	       !mimc_kv_value_is(l, mf_ultralight_type_name(t))) {
		t++;
	}
	return t;
}

/* The key starts with @p prefix. Then *idx is the decimal after it:
 * 0 ok, -EBADMSG empty, non-digit or above @p limit. */
static bool key_indexed(const struct mimc_kv_line *l, const char *prefix, uint32_t limit,
			uint32_t *idx, int *ret)
{
	const size_t n = strlen(prefix);
	uint32_t v = 0U;
	bool match = (l->key_len >= n);

	/* Byte loop, not memcmp: MISRA 21.14/21.16 (no memcmp on char strings). */
	for (size_t i = 0U; match && (i < n); i++) {
		match = (l->key[i] == prefix[i]);
	}
	if (!match) {
		return false;
	}
	/* Flipper builds the key with "%s %d": no empty index, no leading zero. */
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
			if (v > limit) {
				*ret = -EBADMSG; /* also stops the overflow */
			}
		}
	}
	*idx = v;
	return true;
}

/* Exactly @p want hex bytes into @p out (untouched on error). */
static int hex_exact(const struct mimc_kv_line *l, uint8_t *out, size_t want)
{
	uint8_t tmp[MF_UL_SIGNATURE_SIZE];
	size_t n = 0U;
	int ret;

	__ASSERT_NO_MSG(want <= sizeof(tmp));
	ret = mimc_kv_hex(l, tmp, sizeof(tmp), &n);
	if ((ret == 0) && (n != want)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		(void)memcpy(out, tmp, want);
	}
	return ret;
}

/* Decimal value at most @p limit into *out (untouched on error). */
static int u32_max(const struct mimc_kv_line *l, uint32_t limit, uint32_t *out)
{
	uint32_t v = 0U;
	int ret = mimc_kv_u32(l, &v);

	if ((ret == 0) && (v > limit)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		*out = v;
	}
	return ret;
}

static int load_type(struct mf_ultralight_data *d, const struct mimc_kv_line *l, bool legacy)
{
	const uint8_t t = type_from_value(l);
	int ret = 0;

	if (t < (uint8_t)MF_UL_TYPE_COUNT) {
		d->type = t;
	} else if (legacy && mimc_kv_value_is(l, PROTOCOL_NAME)) {
		/* v4 header: the type comes from "NTAG/Ultralight type" */
	} else if (l->value_len == 0U) {
		ret = -EBADMSG; /* malformed: no value */
	} else {
		ret = -ENOTSUP; /* a type this build does not know, as "Device type" */
	}
	return ret;
}

static int load_count(struct mf_ultralight_data *d, const struct mimc_kv_line *l, bool total)
{
	uint32_t v = 0U;
	const int ret = u32_max(l, MF_UL_MAX_PAGES_FILE, &v);

	if ((ret == 0) && total) {
		d->pages_total = (uint16_t)v;
		d->pages_read = (uint16_t)v; /* format version 1 default */
	} else if (ret == 0) {
		d->pages_read = (uint16_t)v;
	} else {
		/* -EBADMSG */
	}
	return ret;
}

/* The indexed keys: "Counter n", "Tearing n", "Page n". -ENOENT if none. */
static int load_indexed(struct mf_ultralight_data *d, const struct mimc_kv_line *l)
{
	uint32_t i = 0U;
	uint32_t v = 0U;
	int ret = -ENOENT;

	if (key_indexed(l, KEY_COUNTER, MF_UL_COUNTER_NUM - 1U, &i, &ret)) {
		if (ret == 0) {
			ret = u32_max(l, MF_UL_COUNTER_MAX, &v);
		}
		if (ret == 0) {
			d->counter[i] = v;
		}
	} else if (key_indexed(l, KEY_TEARING, MF_UL_TEARING_NUM - 1U, &i, &ret)) {
		if (ret == 0) {
			ret = hex_exact(l, &d->tearing[i], 1U);
		}
	} else if (key_indexed(l, KEY_PAGE, MF_UL_MAX_PAGES_FILE - 1U, &i, &ret)) {
		uint8_t pg[MF_UL_PAGE_SIZE];

		if (ret == 0) {
			ret = hex_exact(l, pg, sizeof(pg));
		}
		if ((ret == 0) && (i >= (uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) {
			ret = -ENOSPC;
		}
		if (ret == 0) {
			(void)memcpy(d->page[i], pg, sizeof(pg));
		}
	} else {
		/* not an indexed key */
	}
	return ret;
}

int mf_ultralight_load_line(struct mf_ultralight_data *d, const struct mimc_kv_line *l,
			    uint32_t version)
{
	uint32_t v = 0U;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL));

	ret = iso14443_3a_load_line(&d->iso14443_3a, l, version);
	if (ret != -ENOENT) {
		return ret;
	}
	if (mimc_kv_key_is(l, "Device type")) {
		ret = load_type(d, l, true);
	} else if (mimc_kv_key_is(l, KEY_TYPE)) {
		ret = load_type(d, l, false);
	} else if (mimc_kv_key_is(l, "Data format version")) {
		ret = mimc_kv_u32(l, &v); /* checked, not kept: each line stands alone */
	} else if (mimc_kv_key_is(l, "Mifare version")) {
		ret = hex_exact(l, d->version, MF_UL_VERSION_SIZE);
	} else if (mimc_kv_key_is(l, "Signature")) {
		ret = hex_exact(l, d->signature, MF_UL_SIGNATURE_SIZE);
	} else if (mimc_kv_key_is(l, "Pages total")) {
		ret = load_count(d, l, true);
	} else if (mimc_kv_key_is(l, "Pages read")) {
		ret = load_count(d, l, false);
	} else if (mimc_kv_key_is(l, "Failed authentication attempts")) {
		ret = u32_max(l, UINT32_MAX, &d->auth_attempts);
	} else {
		ret = load_indexed(d, l);
	}
	return ret;
}

/* ---- Strict load: required keys of Flipper mf_ultralight_load() ---- */

/* Bits of struct mimc_file_req.seen above the 3A bits: one per scalar key,
 * for the required-key check and to refuse a repeated key. */
#define REQ_TYPE    ((uint32_t)1U << 3)
#define REQ_SIG     ((uint32_t)1U << 4)
#define REQ_VER     ((uint32_t)1U << 5)
#define REQ_CNT0    ((uint32_t)1U << 6)  /* Counter n: REQ_CNT0 << n */
#define REQ_TEAR0   ((uint32_t)1U << 9)  /* Tearing n: REQ_TEAR0 << n */
#define REQ_TOTAL   ((uint32_t)1U << 12)
#define REQ_READ    ((uint32_t)1U << 13)
#define REQ_DFV     ((uint32_t)1U << 14) /* "Data format version" (optional) */
#define REQ_AUTH    ((uint32_t)1U << 15) /* "Failed authentication attempts" (optional) */
#define REQ_CNT_ALL (REQ_CNT0 | (REQ_CNT0 << 1U) | (REQ_CNT0 << 2U))
#define REQ_TEAR_ALL (REQ_TEAR0 | (REQ_TEAR0 << 1U) | (REQ_TEAR0 << 2U))

/* First data format version with "NTAG/Ultralight type" and "Pages read"
 * (Flipper mf_ultralight_data_format_version); also the version we save. */
#define DATA_FORMAT_VERSION 2U

/* The bit of a scalar Ultralight key ("Counter n" and "Tearing n" with a
 * valid n count as scalar keys); 0 for "Page n", 3A keys and others. */
static uint32_t key_bit(const struct mimc_kv_line *l)
{
	uint32_t i = 0U;
	uint32_t bit = 0U;
	int ret = 0;

	if (mimc_kv_key_is(l, KEY_TYPE)) {
		bit = REQ_TYPE;
	} else if (mimc_kv_key_is(l, "Data format version")) {
		bit = REQ_DFV;
	} else if (mimc_kv_key_is(l, "Signature")) {
		bit = REQ_SIG;
	} else if (mimc_kv_key_is(l, "Mifare version")) {
		bit = REQ_VER;
	} else if (mimc_kv_key_is(l, "Pages total")) {
		bit = REQ_TOTAL;
	} else if (mimc_kv_key_is(l, "Pages read")) {
		bit = REQ_READ;
	} else if (mimc_kv_key_is(l, "Failed authentication attempts")) {
		bit = REQ_AUTH;
	} else if (key_indexed(l, KEY_COUNTER, MF_UL_COUNTER_NUM - 1U, &i, &ret)) {
		bit = (ret == 0) ? (REQ_CNT0 << i) : 0U;
	} else if (key_indexed(l, KEY_TEARING, MF_UL_TEARING_NUM - 1U, &i, &ret)) {
		bit = (ret == 0) ? (REQ_TEAR0 << i) : 0U;
	} else {
		/* "Page n", "Device type", unknown keys */
	}
	return bit;
}

int mf_ultralight_load_line_req(struct mf_ultralight_data *d, const struct mimc_kv_line *l,
				uint32_t version, struct mimc_file_req *req)
{
	const uint32_t bit = key_bit(l);
	uint32_t i = 0U;
	uint32_t v = 0U;
	int ret = 0;
	const bool page = key_indexed(l, KEY_PAGE, MF_UL_MAX_PAGES_FILE - 1U, &i, &ret) &&
			  (ret == 0);

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	/* All checks before anything is stored (d unchanged on error). */
	if (page && (i != req->next_index)) {
		ret = -EBADMSG; /* "Page n" in order from 0: no gap, no repeat */
	} else if ((bit != 0U) && ((req->seen & bit) != 0U)) {
		ret = -EBADMSG; /* a repeated key: no last-wins */
	} else if ((bit == REQ_READ) && ((req->seen & REQ_TOTAL) == 0U)) {
		/* "Pages read" before "Pages total": refused, as Flipper (it reads
		 * Pages total first and seeks forward). Accepting it would let
		 * "Pages total" overwrite it with the format-1 default. */
		ret = -EBADMSG;
	} else {
		ret = iso14443_3a_load_line_req(&d->iso14443_3a, l, version, req);
		if (ret == -ENOENT) {
			ret = mf_ultralight_load_line(d, l, version);
		}
	}
	if ((ret == 0) && (bit != 0U)) {
		req->seen |= bit;
		/* mimc_kv_u32 writes v: not the right operand of && (MISRA 13.5) */
		if (bit == REQ_DFV) {
			if (mimc_kv_u32(l, &v) == 0) {
				req->format = v;
			}
		}
	}
	if ((ret == 0) && page) {
		req->next_index = i + 1U;
	}
	return ret;
}

/* The key starts with @p prefix (an indexed key, whatever its index). */
static bool key_has_prefix(const struct mimc_kv_line *l, const char *prefix)
{
	const size_t n = strlen(prefix);
	bool match = (l->key_len >= n);

	/* Byte loop, not memcmp: MISRA 21.14/21.16. */
	for (size_t i = 0U; match && (i < n); i++) {
		match = (l->key[i] == prefix[i]);
	}
	return match;
}

/* No Ultralight key streams: "Page n" is 4 bytes a line and
 * every other value is short, so a long line of an Ultralight or 3A key is
 * refused; any other key is not ours (skipped, as a short unknown key). */
int mf_ultralight_load_hex_begin(struct mf_ultralight_data *d, const struct mimc_kv_line *key,
				 uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	static const char *const keys[] = {
		KEY_TYPE,      "Data format version", "Mifare version", "Signature",
		"Pages total", "Pages read",          "Failed authentication attempts",
	};
	bool ours;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL));
	ours = key_has_prefix(key, KEY_COUNTER) || key_has_prefix(key, KEY_TEARING) ||
	       key_has_prefix(key, KEY_PAGE);
	for (size_t i = 0U; !ours && (i < ARRAY_SIZE(keys)); i++) {
		ours = mimc_kv_key_is(key, keys[i]);
	}
	return ours ? -EMSGSIZE
		    : iso14443_3a_load_hex_begin(&d->iso14443_3a, key, dst, cap, req);
}

int mf_ultralight_load_hex_end(struct mf_ultralight_data *d, const struct mimc_kv_line *key,
			       size_t n, struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);
	return -EBADMSG; /* begin never accepts a key */
}

int mf_ultralight_load_check(const struct mimc_file_req *req, const struct mf_ultralight_data *d)
{
	uint32_t need = REQ_SIG | REQ_VER | REQ_CNT_ALL | REQ_TEAR_ALL | REQ_TOTAL;
	int ret = iso14443_3a_load_check(req);

	__ASSERT_NO_MSG((req != NULL) && (d != NULL));
	if (req->format >= DATA_FORMAT_VERSION) {
		need |= REQ_TYPE | REQ_READ;
	}
	if ((ret == 0) && (((req->seen & need) != need) || (req->next_index < d->pages_total))) {
		ret = -EBADMSG;
	}
	/* Pages 0..pages_read-1 are valid: never more than the card has. */
	if ((ret == 0) && (d->pages_read > d->pages_total)) {
		ret = -EBADMSG;
	}
	return ret;
}

/* ---- Save: Flipper mf_ultralight_save() ---- */

static int save_counters(const struct mf_ultralight_data *d, mimc_line_sink sink, void *ctx)
{
	int ret = 0;

	for (uint32_t i = 0U; (ret == 0) && (i < MF_UL_COUNTER_NUM); i++) {
		ret = mimc_kv_write_u32(sink, ctx, "Counter", i, d->counter[i]);
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, "Tearing", i, &d->tearing[i], 1U);
		}
	}
	return ret;
}

static int save_pages(const struct mf_ultralight_data *d, mimc_line_sink sink, void *ctx)
{
	int ret = mimc_kv_write_u32(sink, ctx, "Pages total", MIMC_KV_NO_INDEX, d->pages_total);

	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Pages read", MIMC_KV_NO_INDEX, d->pages_read);
	}
	/* Every page below pages_total, as Flipper (not only pages_read). */
	for (uint32_t i = 0U; (ret == 0) && (i < d->pages_total); i++) {
		ret = mimc_kv_write_hex(sink, ctx, "Page", i, d->page[i], MF_UL_PAGE_SIZE);
	}
	return ret;
}

int mf_ultralight_save(const struct mf_ultralight_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));
	if (d->pages_total > (uint16_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES) {
		ret = -EFBIG; /* a Flipper file needs every page */
	} else if (d->type >= (uint8_t)MF_UL_TYPE_COUNT) {
		ret = -EINVAL;
	} else {
		ret = iso14443_3a_save(&d->iso14443_3a, sink, ctx);
	}
	if (ret == 0) {
		comment[0] = PROTOCOL_NAME;
		comment[1] = " specific data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Data format version", MIMC_KV_NO_INDEX,
				       DATA_FORMAT_VERSION);
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_TYPE, mf_ultralight_type_name(d->type));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, "Signature", MIMC_KV_NO_INDEX, d->signature,
				       MF_UL_SIGNATURE_SIZE);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, "Mifare version", MIMC_KV_NO_INDEX, d->version,
				       MF_UL_VERSION_SIZE);
	}
	if (ret == 0) {
		ret = save_counters(d, sink, ctx);
	}
	if (ret == 0) {
		ret = save_pages(d, sink, ctx);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Failed authentication attempts",
				       MIMC_KV_NO_INDEX, d->auth_attempts);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int mf_ultralight_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				     uint32_t version, struct mimc_file_req *req)
{
	return mf_ultralight_load_line_req(&d->mf_ultralight, l, version, req);
}

static int mf_ultralight_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return mf_ultralight_load_hex_begin(&d->mf_ultralight, key, dst, cap, req);
}

static int mf_ultralight_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				     size_t n, struct mimc_file_req *req)
{
	return mf_ultralight_load_hex_end(&d->mf_ultralight, key, n, req);
}

static int mf_ultralight_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return mf_ultralight_load_check(req, &d->mf_ultralight);
}

static int mf_ultralight_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return mf_ultralight_save(&d->mf_ultralight, sink, ctx);
}

const struct mimc_protocol_file_ops mf_ultralight_file_ops = {
	.load_line = mf_ultralight_ops_load_line,
	.load_hex_begin = mf_ultralight_ops_hex_begin,
	.load_hex_end = mf_ultralight_ops_hex_end,
	.load_check = mf_ultralight_ops_check,
	.save = mf_ultralight_ops_save,
	.legacy_fallback = true,
};
