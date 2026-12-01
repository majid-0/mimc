/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV read model: reset, equality, the BER-TLV finder (EMV Book 3 Annex B),
 * the display view, and the GPO response store without cryptogram tags.
 * Written from EMV Book 3 v4.4 §5.4 (FCI), §6.5.8 (GPO), §10.2 (AFL)
 * and Annex A (data elements); Flipper has no EMV protocol to cite. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/emv.h>

#include "emv_priv.h"
#include "protocols/mimc_protocols.h"

#define TAG_MULTI_BYTE  0x1FU /* b5..b1 of the first tag byte: more bytes follow */
#define TAG_MORE        0x80U /* b8 of a subsequent tag byte: yet another byte */
#define TAG_CONSTRUCTED 0x20U
#define LEN_ONE_BYTE    0x81U
#define LEN_SHORT_MAX   0x7FU
#define PAD_00          0x00U
#define PAD_FF          0xFFU

#define TAG_PAN    0x5AU
#define TAG_TRACK2 0x57U
#define TAG_EXPIRY 0x5F24U
#define TAG_NAME   0x5F20U
#define TAG_AIP    0x82U
#define TAG_AFL    0x94U

#define AIP_LEN       2U
#define AFL_ENTRY_LEN 4U
#define EXPIRY_LEN    3U
/* Tag 77 and a one-byte length: the kept content (<= EMV_GPO_MAX - 2 = 62)
 * is always under 80h, so the 81 xx form is never needed. */
#define HEAD_SHORT    2U

BUILD_ASSERT((EMV_GPO_MAX - HEAD_SHORT) <= LEN_SHORT_MAX,
	     "a re-encoded format-2 GPO response needs only the short length form");

void emv_reset(struct emv_data *d)
{
	(void)memset(d, 0, sizeof(*d));
}

static bool bytes_equal(const uint8_t *a, uint32_t alen, const uint8_t *b, uint32_t blen,
			uint32_t cap)
{
	return (alen == blen) && (alen <= cap) && (memcmp(a, b, alen) == 0);
}

static bool records_equal(const struct emv_data *a, const struct emv_data *b)
{
	bool eq = (a->record_count == b->record_count) &&
		  (a->record_count <= (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS);

	for (uint8_t i = 0U; eq && (i < a->record_count); i++) {
		const struct emv_record *ra = &a->record[i];
		const struct emv_record *rb = &b->record[i];

		eq = (ra->sfi == rb->sfi) && (ra->number == rb->number) &&
		     bytes_equal(ra->data, ra->len, rb->data, rb->len,
				 (uint32_t)CONFIG_MIMC_EMV_RECORD_MAX);
	}
	return eq;
}

bool emv_is_equal(const struct emv_data *a, const struct emv_data *b)
{
	return iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a) &&
	       bytes_equal(a->ppse_fci, a->ppse_len, b->ppse_fci, b->ppse_len, EMV_FCI_MAX) &&
	       bytes_equal(a->aid, a->aid_len, b->aid, b->aid_len, EMV_AID_MAX) &&
	       bytes_equal(a->app_fci, a->app_fci_len, b->app_fci, b->app_fci_len,
			   EMV_FCI_MAX) &&
	       bytes_equal(a->gpo_data, a->gpo_data_len, b->gpo_data, b->gpo_data_len,
			   EMV_PDOL_MAX + 2U) &&
	       bytes_equal(a->gpo_rsp, a->gpo_rsp_len, b->gpo_rsp, b->gpo_rsp_len,
			   EMV_GPO_MAX) &&
	       (memcmp(a->aip, b->aip, sizeof(a->aip)) == 0) &&
	       bytes_equal(a->afl_data, a->afl_len, b->afl_data, b->afl_len, EMV_AFL_MAX) &&
	       records_equal(a, b);
}

int emv_tlv_head(const uint8_t *b, size_t end, size_t pos, struct emv_tlv *out)
{
	size_t i = pos;
	uint16_t tag;
	size_t len = 0U;
	int ret = 0;

	if (i >= end) {
		return -EBADMSG;
	}
	tag = b[i];
	out->constructed = ((b[i] & TAG_CONSTRUCTED) != 0U);
	i++;
	if ((tag & TAG_MULTI_BYTE) == TAG_MULTI_BYTE) {
		if ((i >= end) || ((b[i] & TAG_MORE) != 0U)) {
			ret = -EBADMSG; /* cut, or a tag of 3 bytes or more */
		} else {
			tag = (uint16_t)((uint16_t)(tag << 8U) | b[i]);
			i++;
		}
	}
	if ((ret == 0) && (i >= end)) {
		ret = -EBADMSG; /* no length byte */
	}
	if (ret == 0) {
		if (b[i] <= LEN_SHORT_MAX) {
			len = b[i];
			i++;
		} else if ((b[i] == LEN_ONE_BYTE) && ((i + 1U) < end)) {
			len = b[i + 1U];
			i += 2U;
		} else {
			ret = -EBADMSG; /* 80 (indefinite), 82.., or 81 cut */
		}
	}
	if ((ret == 0) && (len > (end - i))) {
		ret = -EBADMSG; /* the value passes its parent or the buffer */
	}
	if (ret == 0) {
		out->tag = tag;
		out->val = i;
		out->len = len;
		out->next = i + len;
	}
	return ret;
}

void emv_tlv_iter_init(struct emv_tlv_iter *it, const uint8_t *buf, size_t n)
{
	(void)memset(it, 0, sizeof(*it));
	it->buf = buf;
	it->ends[0] = n;
}

int emv_tlv_iter_next(struct emv_tlv_iter *it, struct emv_tlv *out)
{
	int ret = -EAGAIN; /* internal: keep walking */

	if (it->descend) {
		/* the constructed object returned last: walk its value now */
		it->descend = false;
		if (it->depth >= EMV_TLV_DEPTH_MAX) {
			ret = -EBADMSG; /* nested deeper than we walk */
		} else {
			it->depth++;
			it->ends[it->depth] = it->sub_end;
			it->pos = it->sub_val;
		}
	}
	while (ret == -EAGAIN) {
		if (it->pos >= it->ends[it->depth]) {
			if (it->depth == 0U) {
				ret = -ENOENT; /* end of the buffer */
			} else {
				it->depth--; /* end of a constructed value: back to its parent */
			}
		} else if ((it->buf[it->pos] == PAD_00) || (it->buf[it->pos] == PAD_FF)) {
			it->pos++; /* padding between objects (7816-4 §5.2.2.1) */
		} else if (emv_tlv_head(it->buf, it->ends[it->depth], it->pos, out) != 0) {
			ret = -EBADMSG;
		} else {
			it->descend = out->constructed;
			it->sub_val = out->val;
			it->sub_end = out->next;
			it->pos = out->next;
			ret = 0;
		}
	}
	return ret;
}

int emv_tlv_find(const uint8_t *buf, size_t n, uint16_t tag, const uint8_t **val, size_t *len)
{
	struct emv_tlv_iter it;
	struct emv_tlv t = {0};
	int ret;

	if ((buf == NULL) || (val == NULL) || (len == NULL)) {
		return -EINVAL;
	}
	emv_tlv_iter_init(&it, buf, n);
	do {
		ret = emv_tlv_iter_next(&it, &t);
	} while ((ret == 0) && (t.tag != tag));
	if (ret == 0) {
		*val = &buf[t.val];
		*len = t.len;
	}
	return ret;
}

bool emv_tlv_has_cryptogram(const uint8_t *buf, size_t n)
{
	struct emv_tlv_iter it;
	struct emv_tlv t = {0};
	int ret;

	emv_tlv_iter_init(&it, buf, n);
	do {
		ret = emv_tlv_iter_next(&it, &t);
	} while ((ret == 0) && !emv_tag_is_cryptogram(t.tag));
	return ret != -ENOENT; /* found one, or malformed: fail closed */
}

int emv_record_store(struct emv_data *d, uint8_t sfi, uint8_t number, const uint8_t *data,
		     size_t n)
{
	struct emv_record *r;

	if (d->record_count >= (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS) {
		return -ENOSPC;
	}
	if (n > (size_t)CONFIG_MIMC_EMV_RECORD_MAX) {
		return -EMSGSIZE;
	}
	if (emv_tlv_has_cryptogram(data, n)) {
		return -EBADMSG; /* a cryptogram tag: never stored */
	}
	r = &d->record[d->record_count];
	r->sfi = sfi;
	r->number = number;
	r->len = (uint16_t)n;
	(void)memcpy(r->data, data, n);
	d->record_count++;
	emv_view_update(d, r->data, r->len);
	return 0;
}

void emv_view_update(struct emv_data *d, const uint8_t *buf, size_t n)
{
	const uint8_t *v = NULL;
	size_t l = 0U;

	if ((emv_tlv_find(buf, n, TAG_PAN, &v, &l) == 0) && (l > 0U) && (l <= EMV_PAN_MAX)) {
		(void)memcpy(d->pan, v, l);
		d->pan_len = (uint8_t)l;
	}
	if ((emv_tlv_find(buf, n, TAG_TRACK2, &v, &l) == 0) && (l > 0U) &&
	    (l <= EMV_TRACK2_MAX)) {
		(void)memcpy(d->track2, v, l);
		d->track2_len = (uint8_t)l;
	}
	if ((emv_tlv_find(buf, n, TAG_EXPIRY, &v, &l) == 0) && (l == EXPIRY_LEN)) {
		(void)memcpy(d->expiry, v, EXPIRY_LEN);
	}
	if ((emv_tlv_find(buf, n, TAG_NAME, &v, &l) == 0) && (l > 0U) && (l <= EMV_NAME_MAX)) {
		(void)memcpy(d->name, v, l);
		d->name[l] = '\0';
	}
}

bool emv_tag_is_cryptogram(uint16_t tag)
{
	/* Book 3 Annex A: 9F26 Application Cryptogram, 9F4B Signed Dynamic
	 * Application Data, 9F10 Issuer Application Data, 9F36 ATC, 9F27
	 * Cryptogram Information Data. */
	return (tag == 0x9F26U) || (tag == 0x9F4BU) || (tag == 0x9F10U) || (tag == 0x9F36U) ||
	       (tag == 0x9F27U);
}

/* Format 2: copy the children of 77 but the cryptogram tags into @p out
 * (content only, no 77 header), never past @p cap (a hostile
 * card once drove this copy off the end of the caller's stack buffer).
 * @return content length (<= cap); -E2BIG the kept children do not fit
 *         (the caller stores format 1); -EBADMSG malformed */
static int strip_fmt2(const uint8_t *rsp, const struct emv_tlv *tmpl, uint8_t *out, size_t cap)
{
	size_t pos = tmpl->val;
	size_t o = 0U;
	int ret = 0;

	while ((ret == 0) && (pos < tmpl->next)) {
		struct emv_tlv t;

		if ((rsp[pos] == PAD_00) || (rsp[pos] == PAD_FF)) {
			pos++; /* padding, as emv_tlv_find */
		} else if (emv_tlv_head(rsp, tmpl->next, pos, &t) != 0) {
			ret = -EBADMSG;
		} else {
			const size_t whole = t.next - pos;

			if (emv_tag_is_cryptogram(t.tag)) {
				/* a cryptogram tag: dropped */
			} else if (whole <= (cap - o)) {
				(void)memcpy(&out[o], &rsp[pos], whole);
				o += whole; /* o <= cap always */
			} else {
				ret = -E2BIG; /* nothing copied past cap */
			}
			pos = t.next;
		}
	}
	return (ret == 0) ? (int)o : ret;
}

static void store_fmt1(struct emv_data *d, const uint8_t *aip, const uint8_t *afl_data, size_t afl_len)
{
	d->gpo_rsp[0] = EMV_TAG_RSP_FMT1;
	d->gpo_rsp[1] = (uint8_t)(AIP_LEN + afl_len);
	(void)memcpy(&d->gpo_rsp[2], aip, AIP_LEN);
	(void)memcpy(&d->gpo_rsp[2U + AIP_LEN], afl_data, afl_len);
	d->gpo_rsp_len = (uint8_t)(2U + AIP_LEN + afl_len);
}

int emv_gpo_store(struct emv_data *d, const uint8_t *rsp, size_t n)
{
	static const size_t content_max = EMV_GPO_MAX - HEAD_SHORT;
	uint8_t content[EMV_GPO_MAX];
	const uint8_t *aip = NULL;
	const uint8_t *afl_data = NULL;
	size_t afl_len = 0U;
	size_t aip_len = 0U;
	struct emv_tlv t;
	int clen = 0;
	bool fmt1_only = false; /* store 80 L AIP AFL rebuilt from the model */
	int ret = emv_tlv_head(rsp, n, 0U, &t);

	if ((ret == 0) && (t.tag == EMV_TAG_RSP_FMT1)) {
		if ((t.len < AIP_LEN) || (((t.len - AIP_LEN) % AFL_ENTRY_LEN) != 0U)) {
			ret = -EBADMSG;
		} else {
			aip = &rsp[t.val];
			afl_data = &rsp[t.val + AIP_LEN];
			afl_len = t.len - AIP_LEN;
			/* more AFL than the model keeps, or too long: rebuild */
			fmt1_only = (afl_len > EMV_AFL_MAX) || (t.next > EMV_GPO_MAX);
		}
	} else if ((ret == 0) && (t.tag == EMV_TAG_RSP_FMT2)) {
		clen = strip_fmt2(rsp, &t, content, content_max);
		if (clen == -E2BIG) {
			fmt1_only = true; /* the kept children pass EMV_GPO_MAX */
		} else if (clen < 0) {
			ret = clen;
		} else {
			/* a cryptogram tag at any depth, malformed included: fail closed */
			fmt1_only = emv_tlv_has_cryptogram(content, (size_t)clen);
		}
		if (ret == 0) {
			ret = emv_tlv_find(&rsp[t.val], t.len, TAG_AIP, &aip, &aip_len);
		}
		if (ret == 0) {
			ret = emv_tlv_find(&rsp[t.val], t.len, TAG_AFL, &afl_data, &afl_len);
		}
		if ((ret != 0) || (aip_len != AIP_LEN) || ((afl_len % AFL_ENTRY_LEN) != 0U)) {
			ret = -EBADMSG; /* malformed, or no AIP (2 B) / AFL (whole entries) */
		}
	} else if (ret == 0) {
		ret = -EBADMSG; /* neither format 1 nor format 2 */
	} else {
		/* malformed */
	}
	if (ret != 0) {
		return ret;
	}

	(void)memcpy(d->aip, aip, AIP_LEN);
	d->afl_len = (uint8_t)MIN(afl_len, (size_t)EMV_AFL_MAX);
	(void)memcpy(d->afl_data, afl_data, d->afl_len);
	if (fmt1_only) {
		store_fmt1(d, d->aip, d->afl_data, d->afl_len); /* AIP + the kept AFL only */
	} else if (t.tag == EMV_TAG_RSP_FMT1) {
		(void)memcpy(d->gpo_rsp, rsp, t.next); /* t.next <= EMV_GPO_MAX */
		d->gpo_rsp_len = (uint8_t)t.next;
	} else {
		d->gpo_rsp[0] = EMV_TAG_RSP_FMT2;
		d->gpo_rsp[1] = (uint8_t)clen; /* clen <= 62: the short form */
		(void)memcpy(&d->gpo_rsp[HEAD_SHORT], content, (size_t)clen);
		d->gpo_rsp_len = (uint8_t)(HEAD_SHORT + (size_t)clen);
	}
	emv_view_update(d, d->gpo_rsp, d->gpo_rsp_len);
	return 0;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *emv_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->emv.iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool emv_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return emv_is_equal(&a->emv, &b->emv);
}

static void emv_entry_reset(union mimc_protocol_data *d)
{
	emv_reset(&d->emv);
}

const struct mimc_protocol_entry emv_entry = {
	.id = MIMC_PROTOCOL_EMV,
	.uid = emv_uid,
	.is_equal = emv_equal,
	.reset = emv_entry_reset,
};
