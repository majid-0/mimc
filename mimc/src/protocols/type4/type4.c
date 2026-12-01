/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Type 4 Tag model and Capability Container. Written from the NFC Forum Type 4
 * Tag Technical Specification v2.0 (and the v3.0 additions it keeps): the CC
 * file is CCLEN (2 B, 000Fh minimum), the mapping version (1 B, major nibble in
 * the high four bits), MLe (2 B, 000Fh minimum), MLc (2 B, 0001h minimum) and
 * the control TLVs; the NDEF File Control TLV is T 04, L 06 with the file id
 * (2 B), the maximum NDEF file size (2 B, NLEN included, 0005h minimum), the
 * read and the write access byte (00h open, FFh none). Reserved file ids:
 * 0000h, E102h, E103h (the CC), 3F00h, 3FFFh, FFFFh. v3.0's extended NDEF File
 * Control TLV (T 06, 4-byte size) is not supported: its card has no NDEF TLV
 * 04 and is -EBADMSG. Behavioural reference only (cited, not copied): Flipper
 * lib/nfc/protocols/type_4_tag/type_4_tag_i.c:23-110 (CC dump and parse). */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/type4.h>

#include "protocols/type4/type4_priv.h"
#include "protocols/mimc_protocols.h"

#define CC_LEN_OFF     0U
#define CC_VERSION_OFF 2U
#define CC_MLE_OFF     3U
#define CC_MLC_OFF     5U
#define CC_TLV_OFF     7U
#define CC_TLV_NDEF    0x04U
#define CC_TLV_NDEF_L  6U
#define CC_MLE_MIN     0x000FU
#define CC_MAX_MIN     0x0005U
#define CC_VERSION_MAJOR_MAX 3U

static uint16_t be16(const uint8_t *b)
{
	return (uint16_t)(((uint16_t)b[0] << 8) | (uint16_t)b[1]);
}

static void put16(uint8_t *b, uint16_t v)
{
	b[0] = (uint8_t)(v >> 8);
	b[1] = (uint8_t)(v & 0xFFU);
}

static bool values_ok(uint8_t version, uint16_t mle, uint16_t mlc, uint16_t id, uint16_t max_len)
{
	const uint8_t major = (uint8_t)(version >> 4);

	return (major >= 1U) && (major <= CC_VERSION_MAJOR_MAX) && (mle >= CC_MLE_MIN) &&
	       (mlc >= 1U) && type4_file_id_ok(id) && (max_len >= CC_MAX_MIN);
}

void type4_reset(struct type4_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
}

bool type4_is_equal(const struct type4_data *a, const struct type4_data *b)
{
	bool eq;

	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	eq = iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a) && (a->ndef_len == b->ndef_len) &&
	     (a->ndef_read == b->ndef_read) && ((uint32_t)a->ndef_read <= (uint32_t)CONFIG_MIMC_TYPE4_NDEF_MAX);
	if (eq && (a->ndef_read > 0U)) {
		eq = (memcmp(a->ndef, b->ndef, a->ndef_read) == 0);
	}
	return eq;
}

int type4_cc_build(const struct type4_data *d, uint8_t cc[TYPE4_CC_SIZE])
{
	int ret = -EINVAL;

	__ASSERT_NO_MSG((d != NULL) && (cc != NULL));

	if (values_ok(d->t4t_version, d->mle, d->mlc, d->ndef_file_id, d->ndef_max_len)) {
		put16(&cc[CC_LEN_OFF], TYPE4_CC_SIZE);
		cc[CC_VERSION_OFF] = d->t4t_version;
		put16(&cc[CC_MLE_OFF], d->mle);
		put16(&cc[CC_MLC_OFF], d->mlc);
		cc[CC_TLV_OFF] = CC_TLV_NDEF;
		cc[CC_TLV_OFF + 1U] = CC_TLV_NDEF_L;
		put16(&cc[CC_TLV_OFF + 2U], d->ndef_file_id);
		put16(&cc[CC_TLV_OFF + 4U], d->ndef_max_len);
		cc[CC_TLV_OFF + 6U] = d->read_lock;
		cc[CC_TLV_OFF + 7U] = d->write_lock;
		ret = 0;
	}
	return ret;
}

/* Offset of the NDEF File Control TLV's value inside the first @p limit bytes
 * of @p cc, or -EBADMSG. Other TLVs are skipped (L 255 = a 2-byte length). */
static int find_ndef_tlv(const uint8_t *cc, size_t limit)
{
	uint32_t off = CC_TLV_OFF;
	int ret = -EBADMSG;
	bool done = false;

	while (!done && ((off + 2U) <= limit)) {
		const uint8_t t = cc[off];
		uint32_t l = cc[off + 1U];
		uint32_t hdr = 2U;

		if (t == CC_TLV_NDEF) {
			const uint32_t v = off + hdr;

			if ((l == CC_TLV_NDEF_L) && ((v + l) <= limit)) {
				ret = (int)v;
			}
			done = true; /* the first NDEF File Control TLV decides */
		} else if (l == 0xFFU) {
			if ((off + 4U) > limit) {
				done = true;
			} else {
				l = be16(&cc[off + 2U]);
				hdr = 4U;
				off += hdr + l;
			}
		} else {
			off += hdr + l;
		}
	}
	return ret;
}

int type4_cc_decode(const uint8_t *cc, size_t n, struct type4_cc_fields *f)
{
	int ret = -EBADMSG;

	if (n >= TYPE4_CC_SIZE) {
		const uint16_t cclen = be16(&cc[CC_LEN_OFF]);

		if (cclen >= TYPE4_CC_SIZE) {
			const int v = find_ndef_tlv(cc, MIN((size_t)cclen, n));

			if (v >= 0) {
				const uint8_t *t = &cc[v];
				const uint16_t mle = be16(&cc[CC_MLE_OFF]);
				const uint16_t mlc = be16(&cc[CC_MLC_OFF]);

				if (values_ok(cc[CC_VERSION_OFF], mle, mlc, be16(&t[0]),
					      be16(&t[2]))) {
					f->version = cc[CC_VERSION_OFF];
					f->mle = mle;
					f->mlc = mlc;
					f->file_id = be16(&t[0]);
					f->max_len = be16(&t[2]);
					f->read_lock = t[4];
					f->write_lock = t[5];
					ret = 0;
				}
			}
		}
	}
	return ret;
}

int type4_cc_check(const uint8_t *cc, size_t n)
{
	struct type4_cc_fields f;

	__ASSERT_NO_MSG(cc != NULL);

	return type4_cc_decode(cc, n, &f);
}

int type4_cc_parse(struct type4_data *d, const uint8_t *cc, size_t n)
{
	struct type4_cc_fields f;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (cc != NULL));

	ret = type4_cc_decode(cc, n, &f);
	if (ret == 0) {
		d->t4t_version = f.version;
		d->mle = f.mle;
		d->mlc = f.mlc;
		d->ndef_file_id = f.file_id;
		d->ndef_max_len = f.max_len;
		d->read_lock = f.read_lock;
		d->write_lock = f.write_lock;
	}
	return ret;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *type4_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->type4.iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool type4_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return type4_is_equal(&a->type4, &b->type4);
}

static void type4_entry_reset(union mimc_protocol_data *d)
{
	type4_reset(&d->type4);
}

const struct mimc_protocol_entry type4_entry = {
	.id = MIMC_PROTOCOL_TYPE4,
	.uid = type4_uid,
	.is_equal = type4_equal,
	.reset = type4_entry_reset,
};
