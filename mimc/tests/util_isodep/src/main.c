/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Known-answer tests for util/nfc_isodep. Clause numbers are ISO/IEC 14443-4:2018. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"
#include "util/mimc_isodep.h"

MIMC_BUF_DEFINE(tx, 16);
MIMC_BUF_DEFINE(tx2, 2);
MIMC_BUF_DEFINE(tx1, 1);
MIMC_BUF_DEFINE(big, 40);

/* ---- §5.1 FSDI/FSCI to FSD/FSC (the FSDI coding with RATS; T0 refers back to it) --- */

ZTEST(util_isodep, test_fsx_table5)
{
	static const uint16_t want[16] = { 16U,  24U,   32U,   40U,   48U,   64U,
					   96U,  128U,  256U,  512U,  1024U, 2048U,
					   4096U, 4096U, 4096U, 4096U };

	for (uint8_t i = 0U; i < 16U; i++) {
		zassert_equal(mimc_isodep_fsx(i), want[i], "fsxi %u", i);
	}
	/* Spot values. */
	zassert_equal(mimc_isodep_fsx(0U), 16U);
	zassert_equal(mimc_isodep_fsx(5U), 64U);
	zassert_equal(mimc_isodep_fsx(8U), 256U);
	zassert_equal(mimc_isodep_fsx(9U), 512U);
	zassert_equal(mimc_isodep_fsx(12U), 4096U);
	zassert_equal(mimc_isodep_fsx(15U), 4096U, "13..15 RFU read as 4096");
	zassert_equal(mimc_isodep_fsx(0xFFU), 4096U, "out of range clamps");
}

ZTEST(util_isodep, test_fsxi_for_largest_fitting_code)
{
	zassert_equal(mimc_isodep_fsxi_for(255U), 7U);
	zassert_equal(mimc_isodep_fsxi_for(256U), 8U);
	zassert_equal(mimc_isodep_fsxi_for(4096U), 12U);
	zassert_equal(mimc_isodep_fsxi_for(5000U), 12U);
	zassert_equal(mimc_isodep_fsxi_for(10U), 0U, "below 16 gives the smallest code");
	zassert_equal(mimc_isodep_fsxi_for(16U), 0U);
	zassert_equal(mimc_isodep_fsxi_for(258U), 8U, "P4-4: ST25R RAW max_frame 258");
	zassert_equal(mimc_isodep_fsxi_for(MIMC_ISODEP_FSXI_MAX), 0U);
	for (uint8_t i = 0U; i <= MIMC_ISODEP_FSXI_MAX; i++) {
		zassert_equal(mimc_isodep_fsxi_for(mimc_isodep_fsx(i)), i, "round trip %u", i);
	}
}

/* ---- §7.2 FWT = (256 x 16 / fc) x 2^FWI, fc = 13.56 MHz, rounded up ------------- */

ZTEST(util_isodep, test_fwt_us)
{
	zassert_equal(mimc_isodep_fwt_us(0U), 303U);         /* 302.06 us */
	zassert_equal(mimc_isodep_fwt_us(4U), 4834U);        /* 4833.04 us */
	zassert_equal(mimc_isodep_fwt_us(8U), 77329U);       /* 77328.6 us */
	zassert_equal(mimc_isodep_fwt_us(14U), 4949032U);    /* 4949031.3 us */
	zassert_equal(mimc_isodep_fwt_us(15U), 4834U, "FWI 15 RFU reads as the default 4");
	zassert_equal(mimc_isodep_fwt_us(0xFFU), 4834U);
	for (uint8_t i = 1U; i <= 14U; i++) {
		zassert_true(mimc_isodep_fwt_us(i) > mimc_isodep_fwt_us(i - 1U), "monotonic %u", i);
	}
}

/* ---- §5.2 ATS -------------------------------------------------------------------- */

ZTEST(util_isodep, test_ats_parse_full)
{
	static const uint8_t ats[] = { 0x06, 0x75, 0x77, 0x81, 0x02, 0x80 };
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(ats, sizeof(ats), &a), 0);
	zassert_equal(a.tl, 6U);
	zassert_equal(a.t0, 0x75U);
	zassert_true(a.has_ta1 && a.has_tb1 && a.has_tc1);
	zassert_equal(a.ta1, 0x77U);
	zassert_equal(a.tb1, 0x81U);
	zassert_equal(a.tc1, 0x02U);
	zassert_equal(mimc_isodep_ats_fsci(&a), 5U);
	zassert_equal(mimc_isodep_ats_fwi(&a), 8U);
	zassert_true(mimc_isodep_ats_cid(&a));
	zassert_equal(a.hist_len, 1U);
	zassert_not_null(a.hist);
	zassert_equal(a.hist[0], 0x80U);
}

ZTEST(util_isodep, test_ats_parse_no_hist)
{
	static const uint8_t ats[] = { 0x05, 0x78, 0x80, 0x70, 0x02 };
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(ats, sizeof(ats), &a), 0);
	zassert_equal(mimc_isodep_ats_fsci(&a), 8U);
	zassert_equal(mimc_isodep_ats_fwi(&a), 7U);
	zassert_true(mimc_isodep_ats_cid(&a));
	zassert_equal(a.hist_len, 0U);
	zassert_is_null(a.hist);
}

/* §5.2.5: TB(1) only; FWI from its high nibble, TA(1) absent */
ZTEST(util_isodep, test_ats_tb_only)
{
	static const uint8_t ats[] = { 0x03, 0x20, 0x81 };
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(ats, sizeof(ats), &a), 0);
	zassert_false(a.has_ta1);
	zassert_true(a.has_tb1);
	zassert_false(a.has_tc1);
	zassert_equal(mimc_isodep_ats_fwi(&a), 8U);
	zassert_equal(mimc_isodep_ats_fsci(&a), 0U);
	zassert_equal(a.hist_len, 0U);
}

/* §5.2.7: historical bytes straight after T0 when no interface byte is present */
ZTEST(util_isodep, test_ats_hist_without_interface_bytes)
{
	static const uint8_t ats[] = { 0x04, 0x02, 0x80, 0x01 };
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(ats, sizeof(ats), &a), 0);
	zassert_false(a.has_ta1 || a.has_tb1 || a.has_tc1);
	zassert_equal(mimc_isodep_ats_fsci(&a), 2U);
	zassert_equal(a.hist_len, 2U);
	zassert_equal_ptr(a.hist, &ats[2]);
}

/* NULL ATS: the accessors return the standard's defaults */
ZTEST(util_isodep, test_ats_accessors_null)
{
	zassert_equal(mimc_isodep_ats_fsci(NULL), 2U);
	zassert_equal(mimc_isodep_ats_fwi(NULL), 4U);
	zassert_true(mimc_isodep_ats_cid(NULL));
}

/* §5.2.3-§5.2.6: absent T0 / TB(1) / TC(1) take their defaults (FSCI 2, FWI 4, TC(1) 02) */
ZTEST(util_isodep, test_ats_defaults)
{
	static const uint8_t tl_only[] = { 0x01 };
	static const uint8_t t0_only[] = { 0x02, 0x08 };
	static const uint8_t tc_no_cid[] = { 0x03, 0x45, 0x00 };
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(tl_only, sizeof(tl_only), &a), 0);
	zassert_equal(mimc_isodep_ats_fsci(&a), 2U);
	zassert_equal(mimc_isodep_ats_fwi(&a), 4U);
	zassert_true(mimc_isodep_ats_cid(&a));
	zassert_false(a.has_ta1 || a.has_tb1 || a.has_tc1);
	zassert_equal(a.hist_len, 0U);

	zassert_equal(mimc_isodep_ats_parse(t0_only, sizeof(t0_only), &a), 0);
	zassert_equal(mimc_isodep_ats_fsci(&a), 8U);
	zassert_equal(mimc_isodep_ats_fwi(&a), 4U);
	zassert_true(mimc_isodep_ats_cid(&a));
	zassert_equal(a.hist_len, 0U);
	zassert_is_null(a.hist);

	zassert_equal(mimc_isodep_ats_parse(tc_no_cid, sizeof(tc_no_cid), &a), 0);
	zassert_true(a.has_tc1);
	zassert_false(a.has_ta1 || a.has_tb1);
	zassert_false(mimc_isodep_ats_cid(&a));
}

ZTEST(util_isodep, test_ats_parse_rejects)
{
	static const uint8_t tl_mismatch[] = { 0x05, 0x75, 0x77, 0x81, 0x02, 0x80 };
	static const uint8_t tl_zero[] = { 0x00 };
	static const uint8_t short_ifb[] = { 0x03, 0x70, 0x77 }; /* T0 says 3 interface bytes */
	static uint8_t tl33[33];
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(tl_mismatch, sizeof(tl_mismatch), &a), -EBADMSG);
	zassert_equal(mimc_isodep_ats_parse(tl_zero, sizeof(tl_zero), &a), -EBADMSG);
	zassert_equal(mimc_isodep_ats_parse(short_ifb, sizeof(short_ifb), &a), -EBADMSG);
	zassert_equal(mimc_isodep_ats_parse(tl_zero, 0U, &a), -EBADMSG);
	tl33[0] = 33U;
	zassert_equal(mimc_isodep_ats_parse(tl33, sizeof(tl33), &a), -EBADMSG);
	zassert_equal(mimc_isodep_ats_parse(NULL, 1U, &a), -EINVAL);
	zassert_equal(mimc_isodep_ats_parse(tl_zero, 1U, NULL), -EINVAL);
}

/* ---- §5.1 RATS ------------------------------------------------------------------- */

ZTEST(util_isodep, test_rats_build)
{
	zassert_equal(mimc_isodep_rats_build(&tx, 8U, 0U), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), 2U);
	zassert_equal(mimc_buf_cdata(&tx)[0], MIMC_ISODEP_RATS);
	zassert_equal(mimc_buf_cdata(&tx)[1], 0x80U);

	zassert_equal(mimc_isodep_rats_build(&tx, 12U, 14U), 0);
	zassert_equal(mimc_buf_cdata(&tx)[1], 0xCEU);

	zassert_equal(mimc_isodep_rats_build(&tx, 13U, 0U), -EINVAL, "FSDI 13..15 RFU: never sent");
	zassert_equal(mimc_isodep_rats_build(&tx, 15U, 0U), -EINVAL);
	zassert_equal(mimc_isodep_rats_build(&tx, 16U, 0U), -EINVAL);
	zassert_equal(mimc_isodep_rats_build(&tx, 8U, 15U), -EINVAL);
	zassert_equal(mimc_isodep_rats_build(&tx1, 8U, 0U), -EMSGSIZE);
}

/* §5.1: RATS parameter byte, FSDI in b8..b5, CID in b4..b1 */
ZTEST(util_isodep, test_rats_parse)
{
	static const uint8_t r80[] = { 0xE0, 0x80 };
	static const uint8_t r5e[] = { 0xE0, 0x5E };
	static const uint8_t r8f[] = { 0xE0, 0x8F };
	static const uint8_t rf0[] = { 0xE0, 0xF0 };
	static const uint8_t not_rats[] = { 0xE1, 0x80 };
	static const uint8_t too_long[] = { 0xE0, 0x80, 0x00 };
	uint8_t fsdi = 0xAAU;
	uint8_t cid = 0xAAU;

	zassert_equal(mimc_isodep_rats_parse(r80, sizeof(r80), &fsdi, &cid), 0);
	zassert_equal(fsdi, 8U);
	zassert_equal(cid, 0U);

	zassert_equal(mimc_isodep_rats_parse(r5e, sizeof(r5e), &fsdi, &cid), 0);
	zassert_equal(fsdi, 5U);
	zassert_equal(cid, 14U);

	/* FSDI comes back raw; an RFU code reads as 4096 through fsx() (receive-side clamp) */
	zassert_equal(mimc_isodep_rats_parse(rf0, sizeof(rf0), &fsdi, &cid), 0);
	zassert_equal(fsdi, 15U);
	zassert_equal(mimc_isodep_fsx(fsdi), 4096U);

	fsdi = 0xAAU;
	cid = 0xAAU;
	zassert_equal(mimc_isodep_rats_parse(r8f, sizeof(r8f), &fsdi, &cid), -EBADMSG,
		      "CID 15 RFU");
	zassert_equal(mimc_isodep_rats_parse(not_rats, sizeof(not_rats), &fsdi, &cid), -EBADMSG);
	zassert_equal(mimc_isodep_rats_parse(too_long, sizeof(too_long), &fsdi, &cid), -EBADMSG);
	zassert_equal(mimc_isodep_rats_parse(r80, 1U, &fsdi, &cid), -EBADMSG);
	zassert_equal(fsdi, 0xAAU, "outputs untouched on error");
	zassert_equal(cid, 0xAAU);
	zassert_equal(mimc_isodep_rats_parse(NULL, 2U, &fsdi, &cid), -EINVAL);
	zassert_equal(mimc_isodep_rats_parse(r80, 2U, NULL, &cid), -EINVAL);
	zassert_equal(mimc_isodep_rats_parse(r80, 2U, &fsdi, NULL), -EINVAL);
}

ZTEST(util_isodep, test_rats_build_parse_round_trip)
{
	for (uint8_t fsdi = 0U; fsdi <= MIMC_ISODEP_FSXI_MAX; fsdi++) {
		for (uint8_t cid = 0U; cid <= 14U; cid++) {
			uint8_t f = 0xFFU;
			uint8_t c = 0xFFU;

			zassert_equal(mimc_isodep_rats_build(&tx, fsdi, cid), 0);
			zassert_equal(mimc_isodep_rats_parse(mimc_buf_cdata(&tx),
							     mimc_buf_size_bytes(&tx), &f, &c),
				      0);
			zassert_equal(f, fsdi);
			zassert_equal(c, cid);
		}
	}
}

/* ---- §5.2 ATS build ------------------------------------------------------ */

ZTEST(util_isodep, test_ats_build_round_trips)
{
	static const uint8_t a1[] = { 0x06, 0x75, 0x77, 0x81, 0x02, 0x80 };
	static const uint8_t a2[] = { 0x05, 0x78, 0x80, 0x70, 0x02 };
	static const uint8_t a3[] = { 0x01 };
	static const uint8_t a4[] = { 0x03, 0x20, 0x81 };
	static const uint8_t a5[] = { 0x04, 0x02, 0x80, 0x01 };
	static const uint8_t a6[] = { 0x02, 0x08 };
	static const struct {
		const uint8_t *f;
		size_t n;
	} v[] = {
		{ a1, sizeof(a1) }, { a2, sizeof(a2) }, { a3, sizeof(a3) },
		{ a4, sizeof(a4) }, { a5, sizeof(a5) }, { a6, sizeof(a6) },
	};

	for (size_t i = 0U; i < ARRAY_SIZE(v); i++) {
		struct mimc_isodep_ats a;

		zassert_equal(mimc_isodep_ats_parse(v[i].f, v[i].n, &a), 0, "ats %zu", i);
		zassert_ok(mimc_buf_set(&big, (const uint8_t[]){ 0x55 }, 1U));
		zassert_equal(mimc_isodep_ats_build(&big, &a), 0, "ats %zu", i);
		zassert_equal(mimc_buf_size_bytes(&big), v[i].n, "ats %zu len", i);
		zassert_mem_equal(mimc_buf_cdata(&big), v[i].f, v[i].n, "ats %zu bytes", i);
	}
}

/* TL 1 source plus TA(1): T0 appears with the default FSCI 2, TL recomputed */
ZTEST(util_isodep, test_ats_build_tl1_add_ta1)
{
	static const uint8_t src[] = { 0x01 };
	static const uint8_t want[] = { 0x03, 0x12, 0x80 };
	struct mimc_isodep_ats a;

	zassert_equal(mimc_isodep_ats_parse(src, sizeof(src), &a), 0);
	a.has_ta1 = true;
	a.ta1 = 0x80U;
	zassert_equal(mimc_isodep_ats_build(&big, &a), 0);
	zassert_equal(mimc_buf_size_bytes(&big), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&big), want, sizeof(want));
}

/* A caller-filled struct (the T7 peer's 5-byte ATS): TL and the T0 Y bits come from has_* */
ZTEST(util_isodep, test_ats_build_from_fields)
{
	static const uint8_t want[] = { 0x05, 0x78, 0x80, 0x70, 0x02 };
	struct mimc_isodep_ats a = {
		.tl = 0xFFU, /* recomputed; only "> 1" matters (t0 then holds the FSCI) */
		.t0 = 0x08U,
		.ta1 = 0x80U,
		.tb1 = 0x70U,
		.tc1 = 0x02U,
		.has_ta1 = true,
		.has_tb1 = true,
		.has_tc1 = true,
	};

	zassert_equal(mimc_isodep_ats_build(&big, &a), 0);
	zassert_equal(mimc_buf_size_bytes(&big), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&big), want, sizeof(want));
}

ZTEST(util_isodep, test_ats_build_rejects)
{
	static const uint8_t hist[31];
	struct mimc_isodep_ats a = { .tl = 2U, .t0 = 0x08U, .hist = hist, .hist_len = 30U };

	/* TL + T0 + 30 = 32: the limit */
	zassert_equal(mimc_isodep_ats_build(&big, &a), 0);
	zassert_equal(mimc_buf_size_bytes(&big), 32U);
	zassert_equal(mimc_buf_cdata(&big)[0], 32U);

	a.hist_len = 31U; /* TL 33 */
	zassert_equal(mimc_isodep_ats_build(&big, &a), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bytes(&big), 0U, "tx left empty");

	a.hist_len = 15U; /* TL 17 > tx capacity 16 */
	zassert_equal(mimc_isodep_ats_build(&tx, &a), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bytes(&tx), 0U);

	a.hist = NULL;
	a.hist_len = 1U;
	zassert_equal(mimc_isodep_ats_build(&big, &a), -EINVAL);
	zassert_equal(mimc_isodep_ats_build(NULL, &a), -EINVAL);
	zassert_equal(mimc_isodep_ats_build(&big, NULL), -EINVAL);
}

/* ---- §7.1.1 PCB coding (I, R, S block figures): decode ----------------------- */

struct dec_kat {
	const uint8_t *f;
	size_t n;
	enum mimc_isodep_kind kind;
	uint8_t num;
	bool chaining;
	bool cid_present;
	uint8_t cid;
	uint16_t inf_len;
};

#define DK(arr, k, num, ch, cp, cid, il) { (arr), sizeof(arr), (k), (num), (ch), (cp), (cid), (il) }

static const uint8_t f_i0[] = { 0x02, 0x00, 0xA4 };
static const uint8_t f_i1_chain[] = { 0x13, 0xAA };
static const uint8_t f_i_cid[] = { 0x0A, 0x03, 0xFF };
static const uint8_t f_rack0[] = { 0xA2 };
static const uint8_t f_rack1[] = { 0xA3 };
static const uint8_t f_rnak[] = { 0xB2 };
static const uint8_t f_wtx[] = { 0xF2, 0x01 };
static const uint8_t f_desel[] = { 0xC2 };
static const uint8_t f_i_empty[] = { 0x03 };
static const uint8_t f_rnak_cid[] = { 0xBB, 0x05 };
static const uint8_t f_desel_cid[] = { 0xCA, 0x0E };

static const struct dec_kat dec_kats[] = {
	DK(f_i0, MIMC_ISODEP_I, 0U, false, false, 0U, 2U),
	DK(f_i1_chain, MIMC_ISODEP_I, 1U, true, false, 0U, 1U),
	DK(f_i_cid, MIMC_ISODEP_I, 0U, false, true, 3U, 1U),
	DK(f_rack0, MIMC_ISODEP_R_ACK, 0U, false, false, 0U, 0U),
	DK(f_rack1, MIMC_ISODEP_R_ACK, 1U, false, false, 0U, 0U),
	DK(f_rnak, MIMC_ISODEP_R_NAK, 0U, false, false, 0U, 0U),
	DK(f_wtx, MIMC_ISODEP_S_WTX, 0U, false, false, 0U, 1U),
	DK(f_desel, MIMC_ISODEP_S_DESELECT, 0U, false, false, 0U, 0U),
	DK(f_i_empty, MIMC_ISODEP_I, 1U, false, false, 0U, 0U),
	DK(f_rnak_cid, MIMC_ISODEP_R_NAK, 1U, false, true, 5U, 0U),
	DK(f_desel_cid, MIMC_ISODEP_S_DESELECT, 0U, false, true, 14U, 0U),
};

ZTEST(util_isodep, test_decode_kats)
{
	for (size_t i = 0U; i < ARRAY_SIZE(dec_kats); i++) {
		const struct dec_kat *k = &dec_kats[i];
		struct mimc_isodep_block b;

		zassert_equal(mimc_isodep_decode(k->f, k->n, &b), 0, "kat %zu", i);
		zassert_equal(b.kind, k->kind, "kat %zu kind", i);
		zassert_equal(b.block_num, k->num, "kat %zu num", i);
		zassert_equal(b.chaining, k->chaining, "kat %zu chaining", i);
		zassert_equal(b.cid_present, k->cid_present, "kat %zu cid_present", i);
		if (k->cid_present) {
			zassert_equal(b.cid, k->cid, "kat %zu cid", i);
		}
		zassert_equal(b.inf_len, k->inf_len, "kat %zu inf_len", i);
		if (k->inf_len > 0U) {
			zassert_equal_ptr(b.inf, &k->f[k->n - k->inf_len], "kat %zu inf", i);
		}
	}
}

ZTEST(util_isodep, test_decode_wtxm)
{
	static const uint8_t f[] = { 0xF2, 0xC1 }; /* power-level bits b8b7 set, WTXM 1 */
	struct mimc_isodep_block b;

	zassert_equal(mimc_isodep_decode(f, sizeof(f), &b), 0);
	zassert_equal(b.kind, MIMC_ISODEP_S_WTX);
	zassert_equal(b.inf[0] & 0x3FU, 1U);
}

ZTEST(util_isodep, test_decode_invalid)
{
	static const uint8_t nad[] = { 0x06, 0x00 };      /* NAD bit: not supported */
	static const uint8_t wtx_short[] = { 0xF2 };      /* S(WTX) without WTXM */
	static const uint8_t wtx_long[] = { 0xF2, 0x01, 0x02 };
	static const uint8_t i_b6[] = { 0x22, 0x00 };     /* I-block b6 must be 0 */
	static const uint8_t i_b2[] = { 0x00, 0x00 };     /* b2 must be 1 */
	static const uint8_t b8b7_01[] = { 0x42 };        /* 01xxxxxx: not a block */
	static const uint8_t r_inf[] = { 0xA2, 0x00 };    /* R-block carries no INF */
	static const uint8_t r_b6[] = { 0x82 };           /* R-block b6 must be 1 */
	static const uint8_t r_b3[] = { 0xA6 };           /* R-block b3 must be 0 */
	static const uint8_t s_inf[] = { 0xC2, 0x00 };    /* S(DESELECT) carries no INF */
	static const uint8_t s_param[] = { 0xE2, 0x00 };  /* S(PARAMETERS): not supported */
	static const uint8_t s_rfu[] = { 0xD2 };          /* S b6b5 = 01: RFU */
	static const uint8_t s_b1[] = { 0xC3 };           /* S-block b1 must be 0 */
	static const uint8_t cid_missing[] = { 0x0A };    /* CID bit, no CID byte */
	static const uint8_t cid_15[] = { 0x0A, 0x0F, 0x00 };
	static const struct {
		const uint8_t *f;
		size_t n;
	} bad[] = {
		{ nad, sizeof(nad) },         { wtx_short, sizeof(wtx_short) },
		{ wtx_long, sizeof(wtx_long) }, { i_b6, sizeof(i_b6) },
		{ i_b2, sizeof(i_b2) },       { b8b7_01, sizeof(b8b7_01) },
		{ r_inf, sizeof(r_inf) },     { r_b6, sizeof(r_b6) },
		{ r_b3, sizeof(r_b3) },       { s_inf, sizeof(s_inf) },
		{ s_param, sizeof(s_param) }, { s_rfu, sizeof(s_rfu) },
		{ s_b1, sizeof(s_b1) },       { cid_missing, sizeof(cid_missing) },
		{ cid_15, sizeof(cid_15) },   { nad, 0U },
	};

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		struct mimc_isodep_block b;

		zassert_equal(mimc_isodep_decode(bad[i].f, bad[i].n, &b), 0, "bad %zu", i);
		zassert_equal(b.kind, MIMC_ISODEP_INVALID, "bad %zu", i);
	}
}

ZTEST(util_isodep, test_decode_null)
{
	struct mimc_isodep_block b;

	zassert_equal(mimc_isodep_decode(NULL, 1U, &b), -EINVAL);
	zassert_equal(mimc_isodep_decode(f_i0, sizeof(f_i0), NULL), -EINVAL);
}

/* ---- §7.1.1 PCB coding (I, R, S block figures): encode ----------------------- */

ZTEST(util_isodep, test_encode_round_trips_every_decode_kat)
{
	for (size_t i = 0U; i < ARRAY_SIZE(dec_kats); i++) {
		const struct dec_kat *k = &dec_kats[i];
		struct mimc_isodep_block b;

		zassert_equal(mimc_isodep_decode(k->f, k->n, &b), 0, "kat %zu", i);
		zassert_ok(mimc_buf_set(&tx, (const uint8_t[]){ 0x55, 0x55, 0x55 }, 3U));
		zassert_equal(mimc_isodep_encode(&tx, &b), 0, "kat %zu", i);
		zassert_equal(mimc_buf_size_bytes(&tx), k->n, "kat %zu len", i);
		zassert_mem_equal(mimc_buf_cdata(&tx), k->f, k->n, "kat %zu bytes", i);
	}
}

ZTEST(util_isodep, test_encode_too_big)
{
	struct mimc_isodep_block b;

	zassert_equal(mimc_isodep_decode(f_i0, sizeof(f_i0), &b), 0);
	zassert_equal(mimc_isodep_encode(&tx2, &b), -EMSGSIZE);
}

ZTEST(util_isodep, test_encode_rejects)
{
	static const uint8_t one = 0x01U;
	struct mimc_isodep_block b = { .kind = MIMC_ISODEP_INVALID };

	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "kind INVALID");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_I, .block_num = 2U };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "block_num > 1");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_I, .cid_present = true, .cid = 15U };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "CID 15 is RFU");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_S_WTX };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "S(WTX) needs one WTXM byte");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_R_ACK, .inf = &one, .inf_len = 1U };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "R-block carries no INF");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_S_DESELECT, .chaining = true };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "chaining is I-block only");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_S_DESELECT, .block_num = 1U };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "S-block b1 is 0");

	b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_I, .inf = NULL, .inf_len = 1U };
	zassert_equal(mimc_isodep_encode(&tx, &b), -EINVAL, "NULL INF");

	zassert_equal(mimc_isodep_encode(NULL, &b), -EINVAL);
	zassert_equal(mimc_isodep_encode(&tx, NULL), -EINVAL);
}

ZTEST(util_isodep, test_encode_s_wtx_and_cid)
{
	static const uint8_t wtxm = 59U;
	static const uint8_t want[] = { 0xFA, 0x07, 59U };
	struct mimc_isodep_block b = {
		.kind = MIMC_ISODEP_S_WTX, .cid_present = true, .cid = 7U, .inf = &wtxm,
		.inf_len = 1U,
	};

	zassert_equal(MIMC_ISODEP_WTXM_MAX, 59U);
	zassert_equal(mimc_isodep_encode(&tx, &b), 0);
	zassert_equal(mimc_buf_size_bytes(&tx), sizeof(want));
	zassert_mem_equal(mimc_buf_cdata(&tx), want, sizeof(want));
}

ZTEST_SUITE(util_isodep, NULL, NULL, NULL, NULL, NULL);
