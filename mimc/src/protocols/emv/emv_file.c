/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV ".nfc" keys (ours: Flipper has no EMV protocol). Order: PPSE FCI,
 * Application AID, Application FCI, GPO Data, GPO Response, Record Count,
 * then per record n "Record n SFI", "Record n Number", "Record n", and
 * "Records cut short: 1" only for a read stopped at the record ceiling. The FCIs
 * and records stream when longer than a line.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "emv_file.h"
#include "emv_priv.h"
#include "protocols/mimc_protocols.h"

#define KEY_PPSE      "PPSE FCI"
#define KEY_AID       "Application AID"
#define KEY_APP_FCI   "Application FCI"
#define KEY_GPO_DATA  "GPO Data"
#define KEY_GPO_RSP   "GPO Response"
#define KEY_COUNT     "Record Count"
#define KEY_RECORD    "Record "
#define KEY_CUT       "Records cut short"
#define SUFFIX_SFI    " SFI"
#define SUFFIX_NUMBER " Number"

#define AID_MIN    5U   /* ISO/IEC 7816-5: an AID is 5..16 bytes */
#define SFI_MAX    30U  /* EMV Book 3 §10.2: SFI 1..30 */
#define NUMBER_MAX 255U
#define DEC_MAX    3U   /* digits of a record index (< 16) or value (<= 255) */
/* A short "GPO Response" line may hold more than EMV_GPO_MAX bytes before the
 * cryptogram tags are stripped: (255 - "GPO Response: ") / 3, rounded up. */
#define GPO_LINE_MAX 81U

/* Record key kinds, in their order in the file (req->next_index = 3n + kind). */
#define REC_SFI    0U
#define REC_NUMBER 1U
#define REC_DATA   2U
#define REC_KINDS  3U
#define REC_NONE   0xFFU

/* "Record nn Number" */
#define RECORD_KEY_MAX (sizeof(KEY_RECORD) + DEC_MAX + sizeof(SUFFIX_NUMBER))

static const uint32_t key_order[] = {EMV_REQ_PPSE,     EMV_REQ_AID,     EMV_REQ_APP_FCI,
				     EMV_REQ_GPO_DATA, EMV_REQ_GPO_RSP, EMV_REQ_COUNT};

/* The bit may come now: every earlier EMV key seen, itself not. */
static bool in_order(const struct mimc_file_req *req, uint32_t bit)
{
	uint32_t before = 0U;
	bool found = false;

	for (size_t i = 0U; (!found) && (i < ARRAY_SIZE(key_order)); i++) {
		if (key_order[i] == bit) {
			found = true;
		} else {
			before |= key_order[i];
		}
	}
	return found && ((req->seen & EMV_REQ_ALL) == before);
}

/* Compare @p n characters (key views are not NUL-terminated). */
static bool chars_equal(const char *a, const char *b, size_t n)
{
	bool eq = true;

	for (size_t i = 0U; eq && (i < n); i++) {
		eq = (a[i] == b[i]);
	}
	return eq;
}

static bool key_has_prefix(const struct mimc_kv_line *l, const char *p, size_t n)
{
	bool eq = (l->key_len >= n);

	if (eq) {
		eq = chars_equal(l->key, p, n);
	}
	return eq;
}

/* Is the key from @p i on exactly @p suffix (NUL-terminated, @p n chars)? */
static bool key_rest_is(const struct mimc_kv_line *l, size_t i, const char *suffix, size_t n)
{
	bool eq = ((l->key_len - i) == n);

	if (eq) {
		eq = chars_equal(&l->key[i], suffix, n);
	}
	return eq;
}

/* "Record <n>", "Record <n> SFI", "Record <n> Number": @return REC_* or
 * REC_NONE (not a record key). */
static uint8_t record_key(const struct mimc_kv_line *l, uint32_t *idx)
{
	const size_t pre = sizeof(KEY_RECORD) - 1U;
	size_t i = pre;
	uint32_t v = 0U;
	uint8_t kind = REC_NONE;

	if (!key_has_prefix(l, KEY_RECORD, pre)) {
		return REC_NONE;
	}
	while ((i < l->key_len) && (i < (pre + DEC_MAX)) && (l->key[i] >= '0') &&
	       (l->key[i] <= '9')) {
		v = (v * 10U) + (uint32_t)((uint32_t)l->key[i] - (uint32_t)'0');
		i++;
	}
	if (i > pre) {
		const size_t rest = l->key_len - i;

		if (rest == 0U) {
			kind = REC_DATA;
		} else if (key_rest_is(l, i, SUFFIX_SFI, sizeof(SUFFIX_SFI) - 1U)) {
			kind = REC_SFI;
		} else if (key_rest_is(l, i, SUFFIX_NUMBER, sizeof(SUFFIX_NUMBER) - 1U)) {
			kind = REC_NUMBER;
		} else {
			/* "Record 0 Foo": not ours */
		}
	}
	*idx = v;
	return kind;
}

/* Is "Record idx <kind>" the next record key? */
static bool record_next(const struct emv_data *d, const struct mimc_file_req *req, uint32_t idx,
			uint8_t kind)
{
	return ((req->seen & EMV_REQ_COUNT) != 0U) && (idx < d->record_count) &&
	       (req->next_index == ((idx * REC_KINDS) + kind));
}

static int load_u8(const struct mimc_kv_line *l, uint32_t lo, uint32_t hi, uint8_t *out)
{
	uint32_t v = 0U;
	int ret = mimc_kv_u32(l, &v);

	if ((ret == 0) && ((v < lo) || (v > hi))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		*out = (uint8_t)v;
	}
	return ret;
}

static int load_hex8(const struct mimc_kv_line *l, uint8_t *dst, size_t cap, uint8_t *len)
{
	size_t n = 0U;
	int ret = mimc_kv_hex(l, dst, cap, &n);

	if (ret == 0) {
		*len = (uint8_t)n;
	}
	return ret;
}

/* An FCI line: a cryptogram tag at any depth (or one that does not walk) is
 * -EBADMSG, the length left 0.
 */
static int load_fci(const struct mimc_kv_line *l, uint8_t *dst, uint8_t *len)
{
	int ret = load_hex8(l, dst, EMV_FCI_MAX, len);

	if (ret == 0) {
		if (emv_tlv_has_cryptogram(dst, *len)) {
			(void)memset(dst, 0, EMV_FCI_MAX); /* not a byte of it kept */
			*len = 0U;
			ret = -EBADMSG;
		}
	}
	return ret;
}

static int load_record(struct emv_data *d, const struct mimc_kv_line *l, uint32_t idx, uint8_t kind,
		       struct mimc_file_req *req)
{
	struct emv_record *r;
	size_t n = 0U;
	int ret;

	if (!record_next(d, req, idx, kind)) {
		return -EBADMSG; /* also bounds idx: < record_count <= MAX_RECORDS */
	}
	r = &d->record[idx];
	if (kind == REC_SFI) {
		ret = load_u8(l, 1U, SFI_MAX, &r->sfi);
	} else if (kind == REC_NUMBER) {
		ret = load_u8(l, 1U, NUMBER_MAX, &r->number);
	} else {
		ret = mimc_kv_hex(l, r->data, CONFIG_MIMC_EMV_RECORD_MAX, &n);
		if (ret == 0) {
			if (emv_tlv_has_cryptogram(r->data, n)) {
				/* not a byte of it kept */
				(void)memset(r->data, 0, sizeof(r->data));
				ret = -EBADMSG; /* a cryptogram tag: never loaded */
			}
		}
		if (ret == 0) {
			r->len = (uint16_t)n;
			emv_view_update(d, r->data, r->len);
		}
	}
	if (ret == 0) {
		req->next_index++;
	}
	return ret;
}

static int load_gpo_rsp(struct emv_data *d, const struct mimc_kv_line *l)
{
	uint8_t raw[GPO_LINE_MAX];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, raw, sizeof(raw), &n);

	if (ret == 0) {
		ret = emv_gpo_store(d, raw, n); /* never stores the cryptogram tags */
	}
	return ret;
}

static int load_count(struct emv_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req)
{
	uint32_t v = 0U;
	int ret = mimc_kv_u32(l, &v);

	if ((ret == 0) && (v > (uint32_t)CONFIG_MIMC_EMV_MAX_RECORDS)) {
		ret = -ENOTSUP; /* a card larger than this build */
	}
	if (ret == 0) {
		d->record_count = (uint8_t)v;
		req->next_index = 0U;
	}
	return ret;
}

/* "Records cut short: 1", once, after the last record. */
static int load_cut(struct emv_data *d, const struct mimc_kv_line *l,
		    const struct mimc_file_req *req)
{
	uint32_t v = 0U;
	int ret = -EBADMSG;

	if (((req->seen & EMV_REQ_COUNT) != 0U) &&
	    (req->next_index == ((uint32_t)d->record_count * REC_KINDS)) && !d->records_cut) {
		const int kv = mimc_kv_u32(l, &v);

		if ((kv == 0) && (v == 1U)) {
			d->records_cut = true;
			ret = 0;
		}
	}
	return ret;
}

/* One EMV key in order. @return 0, -ENOENT not an EMV key, or an error. */
static int load_emv_key(struct emv_data *d, const struct mimc_kv_line *l, struct mimc_file_req *req)
{
	uint32_t bit = 0U;
	uint32_t idx = 0U;
	uint8_t kind;
	int ret;

	if (mimc_kv_key_is(l, KEY_PPSE)) {
		bit = EMV_REQ_PPSE;
	} else if (mimc_kv_key_is(l, KEY_AID)) {
		bit = EMV_REQ_AID;
	} else if (mimc_kv_key_is(l, KEY_APP_FCI)) {
		bit = EMV_REQ_APP_FCI;
	} else if (mimc_kv_key_is(l, KEY_GPO_DATA)) {
		bit = EMV_REQ_GPO_DATA;
	} else if (mimc_kv_key_is(l, KEY_GPO_RSP)) {
		bit = EMV_REQ_GPO_RSP;
	} else if (mimc_kv_key_is(l, KEY_COUNT)) {
		bit = EMV_REQ_COUNT;
	} else if (mimc_kv_key_is(l, KEY_CUT)) {
		return load_cut(d, l, req);
	} else {
		kind = record_key(l, &idx);
		return (kind == REC_NONE) ? -ENOENT : load_record(d, l, idx, kind, req);
	}
	if (!in_order(req, bit)) {
		return -EBADMSG; /* repeated or out of order */
	}
	switch (bit) {
	case EMV_REQ_PPSE:
		ret = load_fci(l, d->ppse_fci, &d->ppse_len);
		break;
	case EMV_REQ_AID:
		ret = load_hex8(l, d->aid, EMV_AID_MAX, &d->aid_len);
		if ((ret == 0) && (d->aid_len < AID_MIN)) {
			ret = -EBADMSG;
		}
		break;
	case EMV_REQ_APP_FCI:
		ret = load_fci(l, d->app_fci, &d->app_fci_len);
		break;
	case EMV_REQ_GPO_DATA:
		ret = load_hex8(l, d->gpo_data, EMV_PDOL_MAX + 2U, &d->gpo_data_len);
		break;
	case EMV_REQ_GPO_RSP:
		ret = load_gpo_rsp(d, l);
		break;
	default:
		ret = load_count(d, l, req);
		break;
	}
	if (ret == 0) {
		req->seen |= bit;
	}
	return ret;
}

int emv_load_line_req(struct emv_data *d, const struct mimc_kv_line *l, uint32_t version,
		      struct mimc_file_req *req)
{
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	ret = iso14443_4a_load_line_req(&d->iso14443_4a, l, version, req);
	if (ret == -ENOENT) {
		ret = load_emv_key(d, l, req);
	}
	return ret;
}

int emv_load_check(const struct mimc_file_req *req, const struct emv_data *d)
{
	__ASSERT_NO_MSG((req != NULL) && (d != NULL));

	if ((iso14443_4a_load_check(req) != 0) || ((req->seen & EMV_REQ_ALL) != EMV_REQ_ALL) ||
	    (req->next_index != ((uint32_t)d->record_count * REC_KINDS))) {
		return -EBADMSG;
	}
	return 0;
}

int emv_load_hex_begin(struct emv_data *d, const struct mimc_kv_line *key, uint8_t **dst,
		       size_t *cap, struct mimc_file_req *req)
{
	uint32_t idx = 0U;
	uint8_t kind;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (dst != NULL) && (cap != NULL) &&
			(req != NULL));

	kind = record_key(key, &idx);
	if (mimc_kv_key_is(key, KEY_PPSE) || mimc_kv_key_is(key, KEY_APP_FCI)) {
		const bool ppse = mimc_kv_key_is(key, KEY_PPSE);

		ret = in_order(req, ppse ? EMV_REQ_PPSE : EMV_REQ_APP_FCI) ? 0 : -EBADMSG;
		if (ret == 0) {
			*dst = ppse ? d->ppse_fci : d->app_fci;
			*cap = EMV_FCI_MAX;
		}
	} else if (kind == REC_DATA) {
		ret = record_next(d, req, idx, REC_DATA) ? 0 : -EBADMSG;
		if (ret == 0) {
			*dst = d->record[idx].data;
			*cap = CONFIG_MIMC_EMV_RECORD_MAX;
		}
	} else if ((kind != REC_NONE) || mimc_kv_key_is(key, KEY_AID) ||
		   mimc_kv_key_is(key, KEY_GPO_DATA) || mimc_kv_key_is(key, KEY_GPO_RSP) ||
		   mimc_kv_key_is(key, KEY_COUNT) || mimc_kv_key_is(key, KEY_CUT)) {
		ret = -EMSGSIZE; /* an EMV key that is never long */
	} else {
		ret = iso14443_4a_load_hex_begin(&d->iso14443_4a, key, dst, cap, req);
	}
	return ret;
}

int emv_load_hex_end(struct emv_data *d, const struct mimc_kv_line *key, size_t n,
		     struct mimc_file_req *req)
{
	uint32_t idx = 0U;
	const uint8_t kind = record_key(key, &idx);
	int ret = 0;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (req != NULL));

	if (mimc_kv_key_is(key, KEY_PPSE) || mimc_kv_key_is(key, KEY_APP_FCI)) {
		const bool ppse = mimc_kv_key_is(key, KEY_PPSE);

		uint8_t *const dst = ppse ? d->ppse_fci : d->app_fci;

		if (n > EMV_FCI_MAX) {
			ret = -ENOTSUP; /* a card larger than this build */
		} else if (emv_tlv_has_cryptogram(dst, n)) {
			ret = -EBADMSG; /* a cryptogram tag: never loaded */
		} else {
			/* kept */
		}
		if (ret != 0) {
			(void)memset(dst, 0, EMV_FCI_MAX); /* no byte of it kept */
		} else if (ppse) {
			d->ppse_len = (uint8_t)n;
			req->seen |= EMV_REQ_PPSE;
		} else {
			d->app_fci_len = (uint8_t)n;
			req->seen |= EMV_REQ_APP_FCI;
		}
	} else if ((kind == REC_DATA) && record_next(d, req, idx, REC_DATA)) {
		if (n > (size_t)CONFIG_MIMC_EMV_RECORD_MAX) {
			ret = -ENOTSUP;
		} else if (emv_tlv_has_cryptogram(d->record[idx].data, n)) {
			ret = -EBADMSG; /* a cryptogram tag: never loaded */
		} else {
			d->record[idx].len = (uint16_t)n;
			emv_view_update(d, d->record[idx].data, d->record[idx].len);
			req->next_index++;
		}
		if (ret != 0) {
			/* the refused record's own slot keeps no byte of it */
			(void)memset(d->record[idx].data, 0, sizeof(d->record[idx].data));
		}
	} else {
		ret = -EBADMSG; /* begin streams no other key */
	}
	return ret;
}

/* "Record <idx><suffix>" into @p out (RECORD_KEY_MAX). */
static void record_key_text(char *out, uint32_t idx, const char *suffix)
{
	const size_t pre = sizeof(KEY_RECORD) - 1U;
	size_t o = pre;
	const size_t slen = strlen(suffix);

	(void)memcpy(out, KEY_RECORD, pre);
	static const char digits[] = "0123456789";

	if (idx >= 10U) {
		out[o] = digits[(idx / 10U) % 10U];
		o++;
	}
	out[o] = digits[idx % 10U];
	o++;
	(void)memcpy(&out[o], suffix, slen);
	out[o + slen] = '\0';
}

static bool lengths_ok(const struct emv_data *d)
{
	bool ok = (d->ppse_len <= EMV_FCI_MAX) && (d->aid_len <= EMV_AID_MAX) &&
		  (d->app_fci_len <= EMV_FCI_MAX) && (d->gpo_data_len <= (EMV_PDOL_MAX + 2U)) &&
		  (d->gpo_rsp_len <= EMV_GPO_MAX) &&
		  (d->record_count <= (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS);

	for (uint8_t i = 0U; ok && (i < d->record_count); i++) {
		ok = (d->record[i].len <= (uint16_t)CONFIG_MIMC_EMV_RECORD_MAX);
	}
	return ok;
}

static int save_records(const struct emv_data *d, mimc_line_sink sink, void *ctx)
{
	char key[RECORD_KEY_MAX];
	int ret = 0;

	for (uint8_t i = 0U; (ret == 0) && (i < d->record_count); i++) {
		const struct emv_record *r = &d->record[i];

		record_key_text(key, i, SUFFIX_SFI);
		ret = mimc_kv_write_u32(sink, ctx, key, MIMC_KV_NO_INDEX, r->sfi);
		if (ret == 0) {
			record_key_text(key, i, SUFFIX_NUMBER);
			ret = mimc_kv_write_u32(sink, ctx, key, MIMC_KV_NO_INDEX, r->number);
		}
		if (ret == 0) {
			record_key_text(key, i, "");
			ret = mimc_kv_write_hex_parts(sink, ctx, key, r->data, r->len);
		}
	}
	return ret;
}

int emv_save(const struct emv_data *d, mimc_line_sink sink, void *ctx)
{
	const char *comment[2];
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if (!lengths_ok(d)) {
		return -EINVAL;
	}
	ret = iso14443_4a_save(&d->iso14443_4a, sink, ctx);
	if (ret == 0) {
		comment[0] = MIMC_PROTOCOL_NAME_EMV;
		comment[1] = " specific data";
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, KEY_PPSE, d->ppse_fci, d->ppse_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_AID, MIMC_KV_NO_INDEX, d->aid, d->aid_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex_parts(sink, ctx, KEY_APP_FCI, d->app_fci, d->app_fci_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_GPO_DATA, MIMC_KV_NO_INDEX, d->gpo_data,
				       d->gpo_data_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_GPO_RSP, MIMC_KV_NO_INDEX, d->gpo_rsp,
				       d->gpo_rsp_len);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_COUNT, MIMC_KV_NO_INDEX, d->record_count);
	}
	if (ret == 0) {
		ret = save_records(d, sink, ctx);
	}
	if ((ret == 0) && d->records_cut) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_CUT, MIMC_KV_NO_INDEX, 1U);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int emv_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			   uint32_t version, struct mimc_file_req *req)
{
	return emv_load_line_req(&d->emv, l, version, req);
}

static int emv_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			     uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return emv_load_hex_begin(&d->emv, key, dst, cap, req);
}

static int emv_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key, size_t n,
			   struct mimc_file_req *req)
{
	return emv_load_hex_end(&d->emv, key, n, req);
}

static int emv_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return emv_load_check(req, &d->emv);
}

static int emv_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return emv_save(&d->emv, sink, ctx);
}

const struct mimc_protocol_file_ops emv_file_ops = {
	.load_line = emv_ops_load_line,
	.load_hex_begin = emv_ops_hex_begin,
	.load_hex_end = emv_ops_hex_end,
	.load_check = emv_ops_check,
	.save = emv_ops_save,
};
