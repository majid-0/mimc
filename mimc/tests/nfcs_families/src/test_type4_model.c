/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Type 4 model: reset, is_equal and the CC file (NFC Forum T4T v2.0 / v3.0,
 * Capability Container: CCLEN, mapping version, MLe, MLc, NDEF File Control
 * TLV T=04 L=06 {file id, maximum NDEF file size, read, write access}). */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_ultralight.h>
#include <mimc/protocols/type4.h>

static struct type4_data a;
static struct type4_data b;

static void sample(struct type4_data *d)
{
	type4_reset(d);
	d->iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6}, .uid_len = 7U,
		.atqa = {0x00, 0x44}, .sak = 0x20U};
	d->iso14443_4a.ats[0] = 5U;
	d->iso14443_4a.ats[1] = 0x77U;
	d->iso14443_4a.ats_len = 2U;
	d->t4t_version = 0x20U;
	d->mle = 0x003BU;
	d->mlc = 0x0034U;
	d->ndef_file_id = 0xE104U;
	d->ndef_max_len = 0x0400U;
	d->ndef_len = 4U;
	d->ndef_read = 4U;
	d->ndef[0] = 0xD1U;
	d->ndef[1] = 0x01U;
}

/* Fails if reset leaves a byte of the model (including the message) set. */
ZTEST(nfcs_type4_model,test_reset_zeroes_everything)
{
	sample(&a);
	memset(&b, 0, sizeof(b));
	type4_reset(&a);
	zassert_mem_equal(&a, &b, sizeof(a));
}

/* Fails if is_equal looks at anything but 4A, ndef_len, ndef_read and the
 * first ndef_read bytes, or misses one of those.
 */
ZTEST(nfcs_type4_model,test_is_equal_compares_4a_len_read_and_bytes)
{
	sample(&a);
	sample(&b);
	zassert_true(type4_is_equal(&a, &b));

	b.ndef[10] = 0x55U; /* past ndef_read */
	b.mle = 7U;
	b.mlc = 9U;
	b.read_lock = 1U;
	b.write_lock = 0xFFU;
	b.ndef_file_id = 0x1234U;
	zassert_true(type4_is_equal(&a, &b), "CC values and bytes past ndef_read are ignored");

	b.ndef[3] ^= 1U;
	zassert_false(type4_is_equal(&a, &b), "a read byte differs");
	sample(&b);
	b.ndef_len = 5U;
	zassert_false(type4_is_equal(&a, &b), "ndef_len differs");
	sample(&b);
	b.ndef_read = 3U;
	zassert_false(type4_is_equal(&a, &b), "ndef_read differs");
	sample(&b);
	b.iso14443_4a.iso14443_3a.uid[6] ^= 1U;
	zassert_false(type4_is_equal(&a, &b), "4A part differs");
}

/* Fails if the CC is not 00 0F, version, MLe, MLc, 04 06, file id, max file
 * size, read, write (T4T v2.0 CC file layout). */
ZTEST(nfcs_type4_model,test_cc_build_layout)
{
	static const uint8_t want[TYPE4_CC_SIZE] = {0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x04,
						     0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0xFF};
	uint8_t cc[TYPE4_CC_SIZE];

	sample(&a);
	a.write_lock = TYPE4_ACCESS_NONE;
	zassert_ok(type4_cc_build(&a, cc));
	zassert_mem_equal(cc, want, sizeof(want));
}

/* Fails if build -> parse does not give the CC values back, or parse touches
 * what the CC does not carry. */
ZTEST(nfcs_type4_model,test_cc_build_parse_roundtrip)
{
	uint8_t cc[TYPE4_CC_SIZE];

	sample(&a);
	a.read_lock = 0U;
	a.write_lock = 0xFFU;
	zassert_ok(type4_cc_build(&a, cc));
	type4_reset(&b);
	b.ndef_len = 77U;
	zassert_ok(type4_cc_parse(&b, cc, sizeof(cc)));
	zassert_equal(b.t4t_version, 0x20U);
	zassert_equal(b.mle, a.mle);
	zassert_equal(b.mlc, a.mlc);
	zassert_equal(b.ndef_file_id, a.ndef_file_id);
	zassert_equal(b.ndef_max_len, a.ndef_max_len);
	zassert_equal(b.read_lock, 0U);
	zassert_equal(b.write_lock, 0xFFU);
	zassert_equal(b.ndef_len, 77U, "NLEN is not in the CC");
}

/* Fails if a CC the NDEF mapping cannot use is built. */
ZTEST(nfcs_type4_model,test_cc_build_rejects_values_the_cc_cannot_carry)
{
	uint8_t cc[TYPE4_CC_SIZE];

	sample(&a);
	a.t4t_version = 0x40U;
	zassert_equal(type4_cc_build(&a, cc), -EINVAL, "major 4");
	sample(&a);
	a.t4t_version = 0x00U;
	zassert_equal(type4_cc_build(&a, cc), -EINVAL, "major 0");
	sample(&a);
	a.mle = 14U;
	zassert_equal(type4_cc_build(&a, cc), -EINVAL, "MLe < 15");
	sample(&a);
	a.mlc = 0U;
	zassert_equal(type4_cc_build(&a, cc), -EINVAL, "MLc 0");
	sample(&a);
	a.ndef_max_len = 4U;
	zassert_equal(type4_cc_build(&a, cc), -EINVAL, "max size < 5");
	sample(&a);
	a.ndef_file_id = 0xE103U;
	zassert_equal(type4_cc_build(&a, cc), -EINVAL, "the CC id is reserved");
}

/* Fails if parse accepts a short CC, CCLEN < 15, a bad version nibble, no NDEF
 * File Control TLV, a reserved file id, MLe < 15 or MLc 0; or changes @p d. */
ZTEST(nfcs_type4_model,test_cc_parse_rejects_bad_ccs)
{
	static const uint8_t good[TYPE4_CC_SIZE] = {0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x04,
						     0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00};
	uint8_t cc[TYPE4_CC_SIZE];

	sample(&a);
	b = a;
	zassert_ok(type4_cc_parse(&b, good, sizeof(good)));

	zassert_equal(type4_cc_parse(&a, good, 14U), -EBADMSG, "short");
	(void)memcpy(cc, good, sizeof(cc));
	cc[1] = 0x0EU;
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "CCLEN 14");
	(void)memcpy(cc, good, sizeof(cc));
	cc[2] = 0x40U;
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "version 4.0");
	(void)memcpy(cc, good, sizeof(cc));
	cc[2] = 0x00U;
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "version 0.0");
	(void)memcpy(cc, good, sizeof(cc));
	cc[7] = 0x05U; /* proprietary file control TLV, not NDEF */
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "no NDEF TLV");
	(void)memcpy(cc, good, sizeof(cc));
	cc[8] = 0x05U; /* NDEF TLV of the wrong length */
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "NDEF TLV L 5");
	(void)memcpy(cc, good, sizeof(cc));
	cc[9] = 0xE1U;
	cc[10] = 0x03U;
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "file id E103");
	(void)memcpy(cc, good, sizeof(cc));
	cc[3] = 0x00U;
	cc[4] = 0x0EU;
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "MLe 14");
	(void)memcpy(cc, good, sizeof(cc));
	cc[5] = 0x00U;
	cc[6] = 0x00U;
	zassert_equal(type4_cc_parse(&a, cc, sizeof(cc)), -EBADMSG, "MLc 0");
	zassert_mem_equal(&a, &b, sizeof(a), "an error leaves the model alone");
}

/* Fails if a CC with another TLV before the NDEF File Control TLV (and CCLEN
 * covering both) is refused, or the TLV after CCLEN is used. */
ZTEST(nfcs_type4_model,test_cc_parse_skips_other_tlvs_within_cclen)
{
	static const uint8_t cc[] = {0x00, 0x13, 0x20, 0x00, 0x3B, 0x00, 0x34,
				     0x05, 0x02, 0xAA, 0xBB,            /* proprietary */
				     0x04, 0x06, 0xE1, 0x05, 0x02, 0x00, 0x00, 0xFF};
	static const uint8_t outside[] = {0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x05,
					  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
					  0x06, 0xE1, 0x05, 0x02, 0x00, 0x00, 0xFF};

	type4_reset(&a);
	zassert_ok(type4_cc_parse(&a, cc, sizeof(cc)));
	zassert_equal(a.ndef_file_id, 0xE105U);
	zassert_equal(a.ndef_max_len, 0x0200U);
	zassert_equal(a.write_lock, 0xFFU);
	type4_reset(&b);
	zassert_equal(type4_cc_parse(&b, outside, sizeof(outside)), -EBADMSG,
		      "a TLV past CCLEN is not part of the CC");
}

/* F4. Fails if an extended-length (FFh) TLV before the NDEF TLV is not skipped
 * by its 2-byte length, or one that starts too close to the end of the CC for
 * its length field, or whose length runs past it, is anything but -EBADMSG. */
ZTEST(nfcs_type4_model,test_cc_parse_extended_length_tlvs)
{
	static const uint8_t ok[] = {0x00, 0x15, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x05, 0xFF, 0x00,
				     0x02, 0xAA, 0xBB, 0x04, 0x06, 0xE1, 0x05, 0x02, 0x00, 0x00,
				     0x00};
	static const uint8_t no_room[] = {0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x05,
					  0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0x05, 0xFF};
	static const uint8_t overrun[] = {0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x05,
					  0xFF, 0xFF, 0xFF, 0xAA, 0xBB, 0xCC, 0xDD};

	type4_reset(&a);
	zassert_ok(type4_cc_parse(&a, ok, sizeof(ok)));
	zassert_equal(a.ndef_file_id, 0xE105U);
	type4_reset(&b);
	zassert_equal(type4_cc_parse(&b, no_room, sizeof(no_room)), -EBADMSG);
	zassert_equal(type4_cc_parse(&b, overrun, sizeof(overrun)), -EBADMSG);
}

#if (CONFIG_MIMC_TYPE4_NDEF_MAX == 1024)
/* Fails if the Type 4 model outgrows the Ultralight model at the default
 * NDEF_MAX: `union mimc_protocol_data` would then grow.
 */
ZTEST(nfcs_type4_model,test_model_fits_the_ultralight_union_size)
{
	TC_PRINT("sizeof(struct type4_data) = %u, mf_ultralight_data = %u\n",
		 (unsigned int)sizeof(struct type4_data),
		 (unsigned int)sizeof(struct mf_ultralight_data));
	zassert_true(sizeof(struct type4_data) <= sizeof(struct mf_ultralight_data));
}
#endif

ZTEST_SUITE(nfcs_type4_model, NULL, NULL, NULL, NULL, NULL);
