/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Aliro reply shapes (CSA Aliro 1.0, 26-42802-001): the bounds-checked DER
 * walk shared by the reader (what it accepts) and the loader (what a model
 * may hold). Pure, no I/O.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "util/mimc_apdu.h"
#include "protocols/aliro/aliro_rsp.h"

/* Table 10-2 / Table 8-5 tags. */
#define TAG_FCI          0x6FU
#define TAG_AID          0x84U
#define TAG_CRED_EPUBK   0x86U
#define TAG_FAST_9D      0x9DU /* expedited-fast only, Table 8-5 */
#define EC_UNCOMPRESSED  0x04U



/* Decode the TLV at @p off of @p b[0..n). @return 0, or -EBADMSG for a
 * truncated or non-minimal encoding or a value past @p n. */
int aliro_tlv_at(const uint8_t *b, size_t n, size_t off, struct aliro_tlv *t)
{
	size_t p = off;
	size_t len;
	int ret = 0;

	if (p >= n) {
		ret = -EBADMSG;
	} else {
		t->tag = b[p];
		p++;
		if ((t->tag & 0x1FU) == 0x1FU) {
			if ((p >= n) || ((b[p] & 0x80U) != 0U)) {
				ret = -EBADMSG; /* missing, or a third tag byte */
			} else {
				t->tag = (uint16_t)((uint16_t)(t->tag << 8) | b[p]);
				p++;
			}
		}
	}
	if ((ret == 0) && (p >= n)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		len = b[p];
		p++;
		if (len == 0x81U) {
			if ((p >= n) || (b[p] < 0x80U)) {
				ret = -EBADMSG;
			} else {
				len = b[p];
				p++;
			}
		} else if (len == 0x82U) {
			if (((p + 1U) >= n) || (b[p] == 0U)) {
				ret = -EBADMSG;
			} else {
				len = ((size_t)b[p] << 8) | b[p + 1U];
				p += 2U;
			}
		} else if (len > 0x7FU) {
			ret = -EBADMSG; /* indefinite or over 64 KB */
		} else {
			/* short form */
		}
		if ((ret == 0) && (len > (n - p))) {
			ret = -EBADMSG;
		}
		if (ret == 0) {
			t->len = len;
			t->val = p;
			t->end = p + len;
		}
	}
	return ret;
}

static uint16_t sw_of(const uint8_t *r, size_t n)
{
	return (uint16_t)(((uint16_t)r[n - 2U] << 8) | r[n - 1U]);
}

/* Table 10-2: 6F{.. 84 09 <expedited AID> ..} 90 00, the 6F filling the body. */
bool aliro_select_rsp_ok(const uint8_t *r, size_t n)
{
	struct aliro_tlv fci;
	struct aliro_tlv c;
	size_t body;
	size_t off;
	bool found = false;
	bool ok;

	ok = (n > ALIRO_SW_LEN) && (sw_of(r, n) == MIMC_SW_OK);
	body = ok ? (n - ALIRO_SW_LEN) : 0U;
	if (ok) {
		const int dec = aliro_tlv_at(r, body, 0U, &fci);

		ok = (dec == 0) && (fci.tag == TAG_FCI) && (fci.end == body);
	}
	off = ok ? fci.val : 0U;
	while (ok && (off < fci.end)) {
		ok = (aliro_tlv_at(r, fci.end, off, &c) == 0);
		if (ok && (c.tag == TAG_AID) && (c.len == ALIRO_AID_LEN) &&
		    (memcmp(&r[c.val], aliro_expedited_aid, ALIRO_AID_LEN) == 0)) {
			found = true;
		}
		off = ok ? c.end : off;
	}
	return ok && found;
}

/* Table 8-5: 86 41 04 <x||y>, then well-formed TLVs (B2, unknown: §1.4.3),
 * never 9D (§8.3.3.2.8, standard mode), then 90 00. With @p truncated (a
 * stored response cut to ALIRO_AUTH0_MAX - 2 bytes + SW) a TLV cut
 * by the truncation ends the walk; a 9D tag byte is still refused. */
int aliro_auth0_rsp_check(const uint8_t *r, size_t n, bool truncated)
{
	struct aliro_tlv t;
	size_t body = 0U;
	size_t off;
	int ret = 0;

	if (n < ALIRO_SW_LEN) {
		ret = -EBADMSG;
	} else if (sw_of(r, n) != MIMC_SW_OK) {
		ret = -EACCES;
	} else {
		body = n - ALIRO_SW_LEN;
		ret = aliro_tlv_at(r, body, 0U, &t);
		if ((ret == 0) && ((t.tag != TAG_CRED_EPUBK) || (t.len != ALIRO_PUB_KEY_LEN) ||
				   (t.val != 2U) || (r[t.val] != EC_UNCOMPRESSED))) {
			ret = -EBADMSG;
		}
	}
	off = (ret == 0) ? t.end : body;
	while ((ret == 0) && (off < body)) {
		if (r[off] == TAG_FAST_9D) {
			ret = -EPROTO;
		} else {
			ret = aliro_tlv_at(r, body, off, &t);
			if ((ret != 0) && truncated) {
				ret = 0; /* the rest was cut when stored */
				off = body;
			} else if (ret == 0) {
				off = t.end;
			} else {
				/* malformed: ret stays -EBADMSG */
			}
		}
	}
	return ret;
}
