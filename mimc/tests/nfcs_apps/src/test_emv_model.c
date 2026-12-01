/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV model: reset / is_equal, the BER-TLV finder (EMV Book 3 Annex B) with
 * known answers and hostile inputs, the display view, and the size
 * bound (union mimc_protocol_data does not grow). */

#include <errno.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/ztest.h>

#include <mimc/protocols/emv.h>

#include "protocols/emv/emv_listener.h"

/* The PPSE FCI of Emv_visa.nfc: 6F > 84, A5 > BF0C > 61 > 4F, 87. */
static const uint8_t ppse_fci[] = {
	0x6F, 0x23, 0x84, 0x0E, 0x32, 0x50, 0x41, 0x59, 0x2E, 0x53, 0x59, 0x53, 0x2E,
	0x44, 0x44, 0x46, 0x30, 0x31, 0xA5, 0x11, 0xBF, 0x0C, 0x0E, 0x61, 0x0C, 0x4F,
	0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0x87, 0x01, 0x01};
static const uint8_t visa_aid[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10};

/* An application FCI with a PDOL (9F38: 9F66 04, 9F02 06, 9F37 04). */
static const uint8_t app_fci_pdol[] = {
	0x6F, 0x20, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0xA5,
	0x15, 0x50, 0x04, 0x56, 0x49, 0x53, 0x41, 0x9F, 0x38, 0x09, 0x9F, 0x66,
	0x04, 0x9F, 0x02, 0x06, 0x9F, 0x37, 0x04, 0x87, 0x01, 0x01};

static int find(const uint8_t *b, size_t n, uint16_t tag, const uint8_t **v, size_t *l)
{
	return emv_tlv_find(b, n, tag, v, l);
}

/* Fails if the nested walk 6F > A5 > BF0C > 61 > 4F does not reach the AID,
 * or a 1- or 2-byte tag at any level is not found with its exact value. */
ZTEST(emv_model, test_tlv_find_inner_ppse_kat)
{
	const uint8_t *v = NULL;
	size_t l = 0U;

	zassert_ok(find(ppse_fci, sizeof(ppse_fci), 0x4FU, &v, &l));
	zassert_equal(l, sizeof(visa_aid));
	zassert_mem_equal(v, visa_aid, sizeof(visa_aid));
	zassert_equal_ptr(v, &ppse_fci[27]);

	zassert_ok(find(ppse_fci, sizeof(ppse_fci), 0x84U, &v, &l));
	zassert_equal(l, 14U);
	zassert_mem_equal(v, "2PAY.SYS.DDF01", 14U);

	zassert_ok(find(ppse_fci, sizeof(ppse_fci), 0xBF0CU, &v, &l));
	zassert_equal(l, 14U);
	zassert_equal_ptr(v, &ppse_fci[23]);

	zassert_ok(find(ppse_fci, sizeof(ppse_fci), 0x61U, &v, &l));
	zassert_equal(l, 12U);
	zassert_ok(find(ppse_fci, sizeof(ppse_fci), 0x87U, &v, &l));
	zassert_equal(l, 1U);
	zassert_equal(v[0], 0x01U);
	zassert_ok(find(ppse_fci, sizeof(ppse_fci), 0x6FU, &v, &l));
	zassert_equal(l, sizeof(ppse_fci) - 2U);

	zassert_equal(find(ppse_fci, sizeof(ppse_fci), 0x9F38U, &v, &l), -ENOENT);
	/* 0x0C is BF0C's second byte, never a tag of its own */
	zassert_equal(find(ppse_fci, sizeof(ppse_fci), 0x0CU, &v, &l), -ENOENT);
}

/* Fails if the 2-byte tag 9F38 (PDOL) is not found inside A5, or a 2-byte
 * tag inside a DOL value is mistaken for an object. */
ZTEST(emv_model, test_tlv_find_two_byte_tag_9f38)
{
	const uint8_t *v = NULL;
	size_t l = 0U;
	static const uint8_t dol[] = {0x9F, 0x66, 0x04, 0x9F, 0x02, 0x06, 0x9F, 0x37, 0x04};

	zassert_ok(find(app_fci_pdol, sizeof(app_fci_pdol), 0x9F38U, &v, &l));
	zassert_equal(l, sizeof(dol));
	zassert_mem_equal(v, dol, sizeof(dol));
	zassert_ok(find(app_fci_pdol, sizeof(app_fci_pdol), 0x50U, &v, &l));
	zassert_mem_equal(v, "VISA", 4U);
	/* 9F66 is only inside the PDOL value (primitive): not an object */
	zassert_equal(find(app_fci_pdol, sizeof(app_fci_pdol), 0x9F66U, &v, &l), -ENOENT);
}

/* Fails if the long length form 81 xx (a 145-byte record template) is not
 * decoded, or the tag after a 136-byte value is missed. */
ZTEST(emv_model, test_tlv_find_length_81)
{
	static uint8_t rec[3U + 4U + 136U + 5U];
	const uint8_t *v = NULL;
	size_t l = 0U;
	size_t i = 0U;

	rec[i++] = 0x70;
	rec[i++] = 0x81;
	rec[i++] = 0x91; /* 145 */
	rec[i++] = 0x9F;
	rec[i++] = 0x1F;
	rec[i++] = 0x81;
	rec[i++] = 0x88; /* 136 */
	(void)memset(&rec[i], 0x5A, 136U); /* 5A bytes inside a value: not a tag */
	i += 136U;
	rec[i++] = 0x5A;
	rec[i++] = 0x03;
	rec[i++] = 0x11;
	rec[i++] = 0x22;
	rec[i++] = 0x33;
	zassert_equal(i, sizeof(rec));

	zassert_ok(find(rec, sizeof(rec), 0x70U, &v, &l));
	zassert_equal(l, 145U);
	zassert_ok(find(rec, sizeof(rec), 0x9F1FU, &v, &l));
	zassert_equal(l, 136U);
	zassert_ok(find(rec, sizeof(rec), 0x5AU, &v, &l));
	zassert_equal(l, 3U);
	zassert_equal_ptr(v, &rec[sizeof(rec) - 3U]);
}

/* Fails if padding 00 / FF between objects is not skipped (Book 3 Annex B). */
ZTEST(emv_model, test_tlv_find_skips_padding)
{
	static const uint8_t b[] = {0x00, 0x00, 0x70, 0x05, 0x00, 0x5A, 0x01, 0x42, 0xFF, 0xFF};
	const uint8_t *v = NULL;
	size_t l = 0U;

	zassert_ok(find(b, sizeof(b), 0x5AU, &v, &l));
	zassert_equal(l, 1U);
	zassert_equal(v[0], 0x42U);
	zassert_equal(find(b, sizeof(b), 0x57U, &v, &l), -ENOENT);
}

/* Hostile card data. Fails if any malformed buffer is accepted or read past:
 * a length past its parent or the buffer, a 3-byte tag, length forms 80 and
 * 82, a cut tag or length, nesting over EMV_TLV_DEPTH_MAX. */
ZTEST(emv_model, test_tlv_find_hostile_rejected)
{
	static const uint8_t past_parent[] = {0x6F, 0x05, 0x84, 0x07, 0x01, 0x02, 0x03,
					      0x04, 0x05, 0x06, 0x07, 0x4F, 0x01, 0x00};
	static const uint8_t past_buf[] = {0x5A, 0x08, 0x11, 0x22};
	static const uint8_t tag3[] = {0x9F, 0x81, 0x01, 0x01, 0x00};
	static const uint8_t len82[] = {0x70, 0x82, 0x00, 0x03, 0x5A, 0x01, 0x00};
	static const uint8_t len80[] = {0x70, 0x80, 0x5A, 0x01, 0x00, 0x00, 0x00};
	static const uint8_t cut_tag[] = {0x70, 0x01, 0x9F};
	static const uint8_t cut_tag_end[] = {0x9F};
	static const uint8_t cut_len[] = {0x5A};
	static const uint8_t cut_len81[] = {0x5A, 0x81};
	static const uint8_t len81_past[] = {0x5A, 0x81, 0xFF, 0x00};
	static const uint8_t inner_past[] = {0x70, 0x04, 0x61, 0x05, 0x4F, 0x01};
	const uint8_t *v = NULL;
	size_t l = 0U;

	zassert_equal(find(past_parent, sizeof(past_parent), 0x4FU, &v, &l), -EBADMSG);
	zassert_equal(find(past_buf, sizeof(past_buf), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(tag3, sizeof(tag3), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(len82, sizeof(len82), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(len80, sizeof(len80), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(cut_tag, sizeof(cut_tag), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(cut_tag_end, sizeof(cut_tag_end), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(cut_len, sizeof(cut_len), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(cut_len81, sizeof(cut_len81), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(len81_past, sizeof(len81_past), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(inner_past, sizeof(inner_past), 0x4FU, &v, &l), -EBADMSG);
	/* a hand-written PPSE answer:
	 * BF0C claims 12 bytes past the end of A5 */
	{
		static const uint8_t old_mock[] = {
			0x6F, 0x20, 0x84, 0x0E, 0x32, 0x50, 0x41, 0x59, 0x2E, 0x53, 0x59,
			0x53, 0x2E, 0x44, 0x44, 0x46, 0x30, 0x31, 0xA5, 0x0E, 0xBF, 0x0C,
			0x0C, 0x61, 0x0A, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10,
			0x10, 0x87, 0x01, 0x01};

		zassert_equal(find(old_mock, sizeof(old_mock), 0x4FU, &v, &l), -EBADMSG);
	}
	zassert_is_null(v, "nothing returned on error");
	zassert_equal(find(NULL, 4U, 0x5AU, &v, &l), -EINVAL);
	zassert_equal(find(past_buf, sizeof(past_buf), 0x5AU, NULL, &l), -EINVAL);
	zassert_equal(find(past_buf, sizeof(past_buf), 0x5AU, &v, NULL), -EINVAL);
	zassert_equal(find(past_buf, 0U, 0x5AU, &v, &l), -ENOENT);
}

/* Fails if the length forms 83 and 84 are accepted, a zero-length
 * constructed object does not end cleanly (an empty 70; an empty E1 before a
 * sibling), or a 2-byte tag cut at the end of its parent is read past it. */
ZTEST(emv_model, test_tlv_find_more_hostile_forms)
{
	static const uint8_t len83[] = {0x70, 0x83, 0x00, 0x00, 0x03, 0x5A, 0x01, 0x00};
	static const uint8_t len84[] = {0x70, 0x84, 0x00, 0x00, 0x00, 0x03, 0x5A, 0x01, 0x00};
	static const uint8_t empty70[] = {0x70, 0x00};
	static const uint8_t emptye1[] = {0xE1, 0x00, 0x5A, 0x01, 0x42};
	/* 70 01 holds only 9F: its second tag byte lies outside the parent */
	static const uint8_t cut2[] = {0x70, 0x01, 0x9F, 0x5A, 0x01, 0x00};
	const uint8_t *v = NULL;
	size_t l = 0U;

	zassert_equal(find(len83, sizeof(len83), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(len84, sizeof(len84), 0x5AU, &v, &l), -EBADMSG);
	zassert_equal(find(empty70, sizeof(empty70), 0x5AU, &v, &l), -ENOENT);
	zassert_ok(find(empty70, sizeof(empty70), 0x70U, &v, &l));
	zassert_equal(l, 0U);
	zassert_ok(find(emptye1, sizeof(emptye1), 0x5AU, &v, &l));
	zassert_equal(v[0], 0x42U);
	zassert_equal(find(cut2, sizeof(cut2), 0x5AU, &v, &l), -EBADMSG);
}

/* Fails if nesting exactly EMV_TLV_DEPTH_MAX deep is refused, or one level
 * deeper is walked (a card cannot grow the walk's state). */
ZTEST(emv_model, test_tlv_find_depth_limit)
{
	static uint8_t b[2U * (EMV_TLV_DEPTH_MAX + 1U) + 3U];
	const uint8_t *v = NULL;
	size_t l = 0U;
	size_t n;

	for (uint32_t depth = EMV_TLV_DEPTH_MAX; depth <= (EMV_TLV_DEPTH_MAX + 1U); depth++) {
		n = 0U;
		for (uint32_t i = 0U; i < depth; i++) {
			b[n++] = 0xE1; /* constructed, private class */
			b[n++] = (uint8_t)((2U * (depth - 1U - i)) + 3U);
		}
		b[n++] = 0x5A;
		b[n++] = 0x01;
		b[n++] = 0x42;
		if (depth == EMV_TLV_DEPTH_MAX) {
			zassert_ok(find(b, n, 0x5AU, &v, &l), "depth %u", depth);
			zassert_equal(v[0], 0x42U);
		} else {
			zassert_equal(find(b, n, 0x5AU, &v, &l), -EBADMSG, "depth %u", depth);
		}
	}
}

/* Fails if, on 4000 pseudo-random buffers (raw and with valid-looking heads),
 * any found value lies outside the buffer or a result is not 0, -ENOENT or
 * -EBADMSG. */
ZTEST(emv_model, test_tlv_find_fuzz_stays_in_bounds)
{
	static uint8_t b[64];
	static const uint16_t tags[] = {0x4FU, 0x5AU, 0x57U, 0x9F38U, 0xBF0CU, 0x70U};
	uint32_t seed = 0x1234567U;

	for (uint32_t round = 0U; round < 4000U; round++) {
		const size_t n = (size_t)(round % sizeof(b)) + 1U;

		for (size_t i = 0U; i < n; i++) {
			seed = (seed * 1103515245U) + 12345U;
			b[i] = (uint8_t)(seed >> 16);
			if ((round & 1U) && ((i % 3U) == 1U)) {
				b[i] &= 0x0FU; /* small lengths: deeper walks */
			}
		}
		for (size_t t = 0U; t < ARRAY_SIZE(tags); t++) {
			const uint8_t *v = NULL;
			size_t l = 0U;
			const int r = find(b, n, tags[t], &v, &l);

			zassert_true((r == 0) || (r == -ENOENT) || (r == -EBADMSG), "r %d", r);
			if (r == 0) {
				zassert_true((v >= b) && ((v + l) <= (b + n)), "round %u", round);
			}
		}
	}
}

static void make(struct emv_data *d)
{
	static const uint8_t rec[] = {0x70, 0x05, 0x5A, 0x03, 0x12, 0x34, 0x56};

	emv_reset(d);
	d->iso14443_4a.iso14443_3a.uid_len = 4U;
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	d->iso14443_4a.ats[0] = 0x01U;
	d->iso14443_4a.ats_len = 1U;
	(void)memcpy(d->ppse_fci, ppse_fci, sizeof(ppse_fci));
	d->ppse_len = sizeof(ppse_fci);
	(void)memcpy(d->aid, visa_aid, sizeof(visa_aid));
	d->aid_len = sizeof(visa_aid);
	d->app_fci[0] = 0x6F;
	d->app_fci_len = 1U;
	d->gpo_data[0] = 0x83;
	d->gpo_data_len = 2U;
	d->gpo_rsp[0] = 0x80;
	d->gpo_rsp_len = 8U;
	d->afl_data[0] = 0x08;
	d->afl_len = 4U;
	d->record_count = 1U;
	d->record[0].sfi = 1U;
	d->record[0].number = 1U;
	d->record[0].len = sizeof(rec);
	(void)memcpy(d->record[0].data, rec, sizeof(rec));
}

/* Fails if reset leaves a byte, or is_equal ignores any stored field (4A,
 * each array, length, record SFI/number/data), or compares the view or
 * bytes past a stored length. */
ZTEST(emv_model, test_reset_and_is_equal)
{
	static struct emv_data a;
	static struct emv_data b;
	static const uint8_t zero[sizeof(a)];

	(void)memset(&a, 0x5A, sizeof(a));
	emv_reset(&a);
	zassert_mem_equal(&a, zero, sizeof(a));

	make(&a);
	make(&b);
	zassert_true(emv_is_equal(&a, &b));
	b.pan_len = 5U; /* the view */
	b.name[0] = 'X';
	b.ppse_fci[EMV_FCI_MAX - 1U] = 0xEE; /* past ppse_len */
	b.record[0].data[100] = 0xEE;        /* past len */
	b.record[1].sfi = 9U;                /* past record_count */
	zassert_true(emv_is_equal(&a, &b));

#define CHANGED(stmt)                                                                     \
	do {                                                                              \
		make(&b);                                                                 \
		stmt;                                                                     \
		zassert_false(emv_is_equal(&a, &b), #stmt);                               \
	} while (0)
	CHANGED(b.iso14443_4a.iso14443_3a.sak = 0x28U);
	CHANGED(b.iso14443_4a.ats_len = 0U);
	CHANGED(b.ppse_fci[3] ^= 1U);
	CHANGED(b.ppse_len--);
	CHANGED(b.aid[6] ^= 1U);
	CHANGED(b.aid_len--);
	CHANGED(b.app_fci[0] ^= 1U);
	CHANGED(b.app_fci_len++);
	CHANGED(b.gpo_data[0] ^= 1U);
	CHANGED(b.gpo_data_len++);
	CHANGED(b.gpo_rsp[0] ^= 1U);
	CHANGED(b.gpo_rsp_len--);
	CHANGED(b.aip[1] ^= 1U);
	CHANGED(b.afl_data[0] ^= 1U);
	CHANGED(b.afl_len = 8U);
	CHANGED(b.record_count = 0U);
	CHANGED(b.record[0].sfi = 2U);
	CHANGED(b.record[0].number = 2U);
	CHANGED(b.record[0].len--);
	CHANGED(b.record[0].data[4] ^= 1U);
#undef CHANGED
}

/* Fails if 5A, 57, 5F24 and 5F20 inside a record template do not fill the
 * view, or an oversized value (PAN of 11 B, name of 27) is copied. */
ZTEST(emv_model, test_view_update_from_record)
{
	static struct emv_data d;
	static const uint8_t rec[] = {
		0x70, 0x2A, 0x5A, 0x08, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
		0x57, 0x0B, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xD2, 0x81,
		0x2F, 0x5F, 0x24, 0x03, 0x28, 0x12, 0x31, 0x5F, 0x20, 0x0A, 'D',  'O',
		'E',  '/',  'J',  'A',  'N',  'E',  ' ',  ' '};
	static uint8_t bad[2U + 13U + 30U];

	emv_reset(&d);
	emv_view_update(&d, rec, sizeof(rec));
	zassert_equal(d.pan_len, 8U);
	zassert_equal(d.pan[0], 0x41U);
	zassert_equal(d.track2_len, 11U);
	zassert_equal(d.track2[8], 0xD2U);
	zassert_mem_equal(d.expiry, ((uint8_t[]){0x28, 0x12, 0x31}), 3U);
	zassert_str_equal(d.name, "DOE/JANE  ");

	/* 70 L { 5A 0B <11 B>, 5F20 1B <27 B> }: both too long, view kept */
	bad[0] = 0x70;
	bad[1] = (uint8_t)(sizeof(bad) - 2U);
	bad[2] = 0x5A;
	bad[3] = 11U;
	bad[15] = 0x5F;
	bad[16] = 0x20;
	bad[17] = 27U;
	(void)memset(&bad[18], 'A', 27U);
	emv_view_update(&d, bad, sizeof(bad));
	zassert_equal(d.pan_len, 8U);
	zassert_str_equal(d.name, "DOE/JANE  ");
}

/* fails if struct emv_data at the default ceilings is larger than
 * struct mf_ultralight_data at its defaults, 1104 B: union
 * mimc_protocol_data must not grow. Ultralight is not built in this suite,
 * so the size is the recorded one.
 */
#define UL_DATA_SIZE_DEFAULT 1104U

ZTEST(emv_model, test_model_fits_union_at_defaults)
{
	TC_PRINT("sizeof(struct emv_data) = %u (limit %u), emv_listener %u\n",
		 (unsigned int)sizeof(struct emv_data), UL_DATA_SIZE_DEFAULT,
		 (unsigned int)sizeof(struct emv_listener));
	if ((CONFIG_MIMC_EMV_MAX_RECORDS == 4) && (CONFIG_MIMC_EMV_RECORD_MAX == 128)) {
		zassert_true(sizeof(struct emv_data) <= UL_DATA_SIZE_DEFAULT);
	}
}

ZTEST_SUITE(emv_model, NULL, NULL, NULL, NULL, NULL);
