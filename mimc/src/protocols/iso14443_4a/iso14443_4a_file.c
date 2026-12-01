/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" keys of the 4A model. Behavioural reference: Flipper
 * lib/nfc/protocols/iso14443_4a/iso14443_4a.c:7-11 (key names), :91-146
 * (load: TL counted from the keys present, an interface byte T0 announces
 * must be there) and :148-188 (save: keys only when TL > 1). Differences: the
 * keys are taken one line at a time in the Flipper Zero firmware's write order (a key out of
 * order or repeated is -EBADMSG, no seek), and the legacy one-line "ATS" of
 * our older fixtures is accepted. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/mimc_protocols.h" /* MIMC_PROTOCOL_NAME_ISO14443_4A */

#include "util/mimc_isodep.h"
#include "protocols/iso14443_4a/iso14443_4a_file.h"

#define KEY_T0   "T0"
#define KEY_TA1  "TA(1)"
#define KEY_TB1  "TB(1)"
#define KEY_TC1  "TC(1)"
#define KEY_HIST "T1...Tk"
#define KEY_ATS  "ATS"

#define T0_TA1 0x10U
#define T0_TB1 0x20U
#define T0_TC1 0x40U

/* Keys at or after each Flipper key in write order: seeing one of them means
 * the key comes too late. */
#define AFTER_T0  (ISO14443_4A_REQ_T0 | ISO14443_4A_REQ_TA1 | ISO14443_4A_REQ_TB1 | \
		   ISO14443_4A_REQ_TC1 | ISO14443_4A_REQ_HIST | ISO14443_4A_REQ_ATS)
#define AFTER_TA1 (ISO14443_4A_REQ_TA1 | ISO14443_4A_REQ_TB1 | ISO14443_4A_REQ_TC1 | \
		   ISO14443_4A_REQ_HIST | ISO14443_4A_REQ_ATS)
#define AFTER_TB1 (ISO14443_4A_REQ_TB1 | ISO14443_4A_REQ_TC1 | ISO14443_4A_REQ_HIST | \
		   ISO14443_4A_REQ_ATS)
#define AFTER_TC1 (ISO14443_4A_REQ_TC1 | ISO14443_4A_REQ_HIST | ISO14443_4A_REQ_ATS)
#define AFTER_HIST (ISO14443_4A_REQ_HIST | ISO14443_4A_REQ_ATS)

/* Interface bytes announced but not loaded yet. */
static bool missing_ifb(uint32_t seen)
{
	return (((seen & ISO14443_4A_REQ_WANT_TA1) != 0U) && ((seen & ISO14443_4A_REQ_TA1) == 0U)) ||
	       (((seen & ISO14443_4A_REQ_WANT_TB1) != 0U) && ((seen & ISO14443_4A_REQ_TB1) == 0U)) ||
	       (((seen & ISO14443_4A_REQ_WANT_TC1) != 0U) && ((seen & ISO14443_4A_REQ_TC1) == 0U));
}

/* Append @p n bytes to the ATS and keep TL in step. */
static int ats_append(struct iso14443_4a_data *d, const uint8_t *b, size_t n)
{
	int ret = -EBADMSG;

	if ((d->ats_len + n) <= ISO14443_4A_ATS_MAX) {
		(void)memcpy(&d->ats[d->ats_len], b, n);
		d->ats_len = (uint8_t)(d->ats_len + n);
		d->ats[0] = d->ats_len;
		ret = 0;
	}
	return ret;
}

/* One interface byte TA(1)/TB(1)/TC(1): announced by T0, in order. */
static int load_ifb(struct iso14443_4a_data *d, const struct mimc_kv_line *l, uint32_t seen,
		    uint32_t want, uint32_t too_late, uint32_t *bit_out)
{
	uint8_t v[ISO14443_4A_ATS_MAX];
	size_t n = 0U;
	int ret = -EBADMSG;

	if (((seen & ISO14443_4A_REQ_T0) != 0U) && ((seen & want) != 0U) &&
	    ((seen & too_late) == 0U)) {
		ret = mimc_kv_hex(l, v, sizeof(v), &n);
		if ((ret == 0) && (n != 1U)) {
			ret = -EBADMSG;
		}
		if (ret == 0) {
			ret = ats_append(d, v, 1U);
		}
	}
	*bit_out = (uint32_t)((want == ISO14443_4A_REQ_WANT_TA1) ? ISO14443_4A_REQ_TA1
			      : (want == ISO14443_4A_REQ_WANT_TB1) ? ISO14443_4A_REQ_TB1
								    : ISO14443_4A_REQ_TC1);
	return ret;
}

static int load_t0(struct iso14443_4a_data *d, const struct mimc_kv_line *l, uint32_t *seen)
{
	uint8_t v[ISO14443_4A_ATS_MAX];
	size_t n = 0U;
	int ret = -EBADMSG;

	if ((*seen & AFTER_T0) == 0U) {
		ret = mimc_kv_hex(l, v, sizeof(v), &n);
		if ((ret == 0) && (n != 1U)) {
			ret = -EBADMSG;
		}
	}
	if (ret == 0) {
		d->ats[0] = 2U;
		d->ats[1] = v[0];
		d->ats_len = 2U;
		*seen |= ISO14443_4A_REQ_T0;
		*seen |= ((v[0] & T0_TA1) != 0U) ? ISO14443_4A_REQ_WANT_TA1 : 0U;
		*seen |= ((v[0] & T0_TB1) != 0U) ? ISO14443_4A_REQ_WANT_TB1 : 0U;
		*seen |= ((v[0] & T0_TC1) != 0U) ? ISO14443_4A_REQ_WANT_TC1 : 0U;
	}
	return ret;
}

static int load_hist(struct iso14443_4a_data *d, const struct mimc_kv_line *l, uint32_t *seen)
{
	uint8_t v[ISO14443_4A_ATS_MAX];
	size_t n = 0U;
	int ret = -EBADMSG;

	if (((*seen & ISO14443_4A_REQ_T0) != 0U) && ((*seen & AFTER_HIST) == 0U) &&
	    !missing_ifb(*seen)) {
		ret = mimc_kv_hex(l, v, sizeof(v), &n);
		if ((ret == 0) && (n == 0U)) {
			ret = -EBADMSG;
		}
		if (ret == 0) {
			ret = ats_append(d, v, n);
		}
	}
	if (ret == 0) {
		*seen |= ISO14443_4A_REQ_HIST;
	}
	return ret;
}

static int load_ats(struct iso14443_4a_data *d, const struct mimc_kv_line *l, uint32_t *seen)
{
	struct mimc_isodep_ats a;
	uint8_t v[ISO14443_4A_ATS_MAX];
	size_t n = 0U;
	int ret = -EBADMSG;

	if ((*seen & AFTER_T0) == 0U) {
		ret = mimc_kv_hex(l, v, sizeof(v), &n);
		if (ret == 0) {
			ret = (mimc_isodep_ats_parse(v, n, &a) == 0) ? 0 : -EBADMSG;
		}
	}
	if (ret == 0) {
		(void)memcpy(d->ats, v, n);
		d->ats_len = (uint8_t)n;
		*seen |= ISO14443_4A_REQ_ATS;
	}
	return ret;
}

static int load_4a(struct iso14443_4a_data *d, const struct mimc_kv_line *l, uint32_t *seen)
{
	uint32_t bit = 0U;
	int ret;

	if (mimc_kv_key_is(l, KEY_T0)) {
		ret = load_t0(d, l, seen);
	} else if (mimc_kv_key_is(l, KEY_TA1)) {
		ret = load_ifb(d, l, *seen, ISO14443_4A_REQ_WANT_TA1, AFTER_TA1, &bit);
	} else if (mimc_kv_key_is(l, KEY_TB1)) {
		ret = load_ifb(d, l, *seen, ISO14443_4A_REQ_WANT_TB1, AFTER_TB1, &bit);
		if ((ret == 0) && ((*seen & ISO14443_4A_REQ_WANT_TA1) != 0U) &&
		    ((*seen & ISO14443_4A_REQ_TA1) == 0U)) {
			ret = -EBADMSG; /* TA(1) announced and skipped */
		}
	} else if (mimc_kv_key_is(l, KEY_TC1)) {
		ret = load_ifb(d, l, *seen, ISO14443_4A_REQ_WANT_TC1, AFTER_TC1, &bit);
		if ((ret == 0) && missing_ifb(*seen & ~ISO14443_4A_REQ_WANT_TC1)) {
			ret = -EBADMSG; /* TA(1) or TB(1) announced and skipped */
		}
	} else if (mimc_kv_key_is(l, KEY_HIST)) {
		ret = load_hist(d, l, seen);
	} else if (mimc_kv_key_is(l, KEY_ATS)) {
		ret = load_ats(d, l, seen);
	} else {
		ret = -ENOENT;
	}
	if (ret == 0) {
		*seen |= bit;
	}
	return ret;
}

int iso14443_4a_load_line_req(struct iso14443_4a_data *d, const struct mimc_kv_line *l,
			      uint32_t version, struct mimc_file_req *req)
{
	struct iso14443_4a_data tmp;
	uint32_t seen;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	ret = iso14443_3a_load_line_req(&d->iso14443_3a, l, version, req);
	if (ret == -ENOENT) {
		/* On error d is unchanged: work on a copy. */
		tmp = *d;
		seen = req->seen;
		if (tmp.ats_len == 0U) {
			tmp.ats[0] = 1U;
			tmp.ats_len = 1U;
		}
		ret = load_4a(&tmp, l, &seen);
		if (ret == 0) {
			*d = tmp;
			req->seen = seen;
		}
	}
	if ((ret == 0) && (d->ats_len == 0U)) {
		d->ats[0] = 1U; /* a loaded 4A card has at least TL (a TL 1 card has no keys) */
		d->ats_len = 1U;
	}
	return ret;
}

int iso14443_4a_load_check(const struct mimc_file_req *req)
{
	int ret;

	__ASSERT_NO_MSG(req != NULL);

	ret = iso14443_3a_load_check(req);
	if ((ret == 0) && missing_ifb(req->seen)) {
		ret = -EBADMSG;
	}
	return ret;
}

int iso14443_4a_save(const struct iso14443_4a_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	struct mimc_isodep_ats a;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	ret = iso14443_3a_save(&d->iso14443_3a, sink, ctx);
	if (ret == 0) {
		/* the table names built protocols only */
		comment[0] = MIMC_PROTOCOL_NAME_ISO14443_4A;
		comment[1] = " specific data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if ((ret == 0) && (d->ats_len > 1U)) {
		ret = (mimc_isodep_ats_parse(d->ats, d->ats_len, &a) == 0) ? 0 : -EINVAL;
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_T0, MIMC_KV_NO_INDEX, &a.t0, 1U);
		}
		if ((ret == 0) && a.has_ta1) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_TA1, MIMC_KV_NO_INDEX, &a.ta1, 1U);
		}
		if ((ret == 0) && a.has_tb1) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_TB1, MIMC_KV_NO_INDEX, &a.tb1, 1U);
		}
		if ((ret == 0) && a.has_tc1) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_TC1, MIMC_KV_NO_INDEX, &a.tc1, 1U);
		}
		if ((ret == 0) && (a.hist_len > 0U)) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_HIST, MIMC_KV_NO_INDEX, a.hist,
					       a.hist_len);
		}
	}
	return ret;
}

/* No 4A key is ever long; a long line with one is -EMSGSIZE. Other
 * keys go to the parent (3A answers -EMSGSIZE for its own, -ENOENT else). */
int iso14443_4a_load_hex_begin(struct iso14443_4a_data *d, const struct mimc_kv_line *key,
			       uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL));

	if (mimc_kv_key_is(key, KEY_T0) || mimc_kv_key_is(key, KEY_TA1) ||
	    mimc_kv_key_is(key, KEY_TB1) || mimc_kv_key_is(key, KEY_TC1) ||
	    mimc_kv_key_is(key, KEY_HIST) || mimc_kv_key_is(key, KEY_ATS)) {
		ret = -EMSGSIZE;
	} else {
		ret = iso14443_3a_load_hex_begin(&d->iso14443_3a, key, dst, cap, req);
	}
	return ret;
}

int iso14443_4a_load_hex_end(struct iso14443_4a_data *d, const struct mimc_kv_line *key, size_t n,
			     struct mimc_file_req *req)
{
	ARG_UNUSED(d);
	ARG_UNUSED(key);
	ARG_UNUSED(n);
	ARG_UNUSED(req);
	return -EBADMSG; /* begin never accepts a key */
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int iso14443_4a_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				   uint32_t version, struct mimc_file_req *req)
{
	return iso14443_4a_load_line_req(&d->iso14443_4a, l, version, req);
}

static int iso14443_4a_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				     uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return iso14443_4a_load_hex_begin(&d->iso14443_4a, key, dst, cap, req);
}

static int iso14443_4a_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				   size_t n, struct mimc_file_req *req)
{
	return iso14443_4a_load_hex_end(&d->iso14443_4a, key, n, req);
}

static int iso14443_4a_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	ARG_UNUSED(d);

	return iso14443_4a_load_check(req);
}

static int iso14443_4a_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return iso14443_4a_save(&d->iso14443_4a, sink, ctx);
}

const struct mimc_protocol_file_ops iso14443_4a_file_ops = {
	.load_line = iso14443_4a_ops_load_line,
	.load_hex_begin = iso14443_4a_ops_hex_begin,
	.load_hex_end = iso14443_4a_ops_hex_end,
	.load_check = iso14443_4a_ops_check,
	.save = iso14443_4a_ops_save,
};
