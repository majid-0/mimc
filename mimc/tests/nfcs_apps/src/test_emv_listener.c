/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV listener (replay) on the stack's APDU card: mimc_nfcs_listen_profile() gives the profile
 * whose handler is the listener replaying Emv_visa.nfc, and a raw APDU script goes to that
 * handler as the stack's pump gives it (nfcs_listen_air_cmd). No radio. The matrix of the
 * listener, plus the requirement: GENERATE AC and every cryptographic command answer
 * 6D 00 with no data, before and after GPO, and the replayed GPO is format 1 only.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/emv.h>

#include "emv_text.h"
#include "nfcs_listen_air.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/emv/emv_listener.h"

#define APDUS_MAX 24U
#define RSP_MAX   80U

struct apdu {
	const uint8_t *c;
	uint16_t len;
};

static struct emv_data card;
/* begin-only cases: one listener and one corrupted copy, shared (RAM) */
static struct emv_listener l;
static struct mimc_emul_params params;
static struct emv_data bad;

static struct mimc_card dev;
static struct nfcs_listen_air air;
static uint8_t rsp[APDUS_MAX][RSP_MAX];
static size_t rsp_len[APDUS_MAX];

static const uint8_t sel_ppse[] = {0x00, 0xA4, 0x04, 0x00, 0x0E, '2', 'P', 'A', 'Y', '.',
				   'S',  'Y',  'S',  '.',  'D',  'D', 'F', '0', '1', 0x00};
static const uint8_t sel_aid[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00,
				  0x00, 0x00, 0x03, 0x10, 0x10, 0x00};
static const uint8_t sel_mc[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00,
				 0x00, 0x00, 0x04, 0x10, 0x10, 0x00};
static const uint8_t gpo[] = {0x80, 0xA8, 0x00, 0x00, 0x02, 0x83, 0x00, 0x00};
static const uint8_t gpo_pdol[] = {0x80, 0xA8, 0x00, 0x00, 0x05, 0x83, 0x03, 0x11, 0x22, 0x33,
				   0x00};
static const uint8_t read_1[] = {0x00, 0xB2, 0x01, 0x0C, 0x00};
static const uint8_t read_sfi2[] = {0x00, 0xB2, 0x01, 0x14, 0x00};
static const uint8_t read_2[] = {0x00, 0xB2, 0x02, 0x0C, 0x00};
static const uint8_t read_p2[] = {0x00, 0xB2, 0x01, 0x0D, 0x00};

#define A(x) {(x), sizeof(x)}

/* Put the card model of the test on the stack's APDU card and send @p cmds to its handler. */
static void run(const struct apdu *cmds, size_t n)
{
	const struct nfcs_ce_profile *p = NULL;

	zassert_true(n <= APDUS_MAX);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_EMV;
	dev.data.emv = card;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	(void)memset(&air, 0, sizeof(air));
	air.profile = p;
	for (size_t i = 0U; i < n; i++) {
		rsp_len[i] = nfcs_listen_air_cmd(&air, cmds[i].c, cmds[i].len, rsp[i], RSP_MAX);
	}
	zassert_equal(air.commands, n);
}

static uint16_t sw_of(size_t i)
{
	return (rsp_len[i] < 2U) ? 0U
				 : (uint16_t)(((uint16_t)rsp[i][rsp_len[i] - 2U] << 8) |
					      rsp[i][rsp_len[i] - 1U]);
}

static void expect(size_t i, const uint8_t *data, size_t n, uint16_t sw)
{
	zassert_equal(rsp_len[i], n + 2U, "APDU %u: %u B", (unsigned int)i,
		      (unsigned int)rsp_len[i]);
	if (n > 0U) {
		zassert_mem_equal(rsp[i], data, n, "APDU %u data", (unsigned int)i);
	}
	zassert_equal(sw_of(i), sw, "APDU %u: SW %04x", (unsigned int)i, sw_of(i));
}

/* Fails if SELECT PPSE is not answered with the stored PPSE FCI and 90 00. */
ZTEST(emv_listener, test_ppse_select)
{
	static const struct apdu s[] = {A(sel_ppse)};

	run(s, ARRAY_SIZE(s));
	expect(0, card.ppse_fci, card.ppse_len, 0x9000U);
}

/* Fails if GPO after SELECT AID is not the stored format-1 response, 90 00,
 * with any PDOL data accepted. */
ZTEST(emv_listener, test_gpo_after_app_select)
{
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(sel_aid), A(gpo_pdol)};

	run(s, ARRAY_SIZE(s));
	expect(0, card.app_fci, card.app_fci_len, 0x9000U);
	expect(1, card.gpo_rsp, card.gpo_rsp_len, 0x9000U);
	expect(3, card.gpo_rsp, card.gpo_rsp_len, 0x9000U);
}

/* Fails if READ RECORD 1 of SFI 1 after GPO is not the stored record. */
ZTEST(emv_listener, test_read_record)
{
	static const struct apdu s[] = {A(sel_ppse), A(sel_aid), A(gpo), A(read_1)};

	run(s, ARRAY_SIZE(s));
	expect(3, card.record[0].data, card.record[0].len, 0x9000U);
}

/* Fails if a record of another SFI is not 6A 83 with no data. */
ZTEST(emv_listener, test_read_record_wrong_sfi)
{
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(read_sfi2)};

	run(s, ARRAY_SIZE(s));
	expect(2, NULL, 0U, 0x6A83U);
}

/* Fails if a record number the model does not hold is not 6A 83, or P2
 * without the b3..b1 = 100 reference is not 6A 86. */
ZTEST(emv_listener, test_read_record_out_of_range)
{
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(read_2), A(read_p2)};

	run(s, ARRAY_SIZE(s));
	expect(2, NULL, 0U, 0x6A83U);
	expect(3, NULL, 0U, 0x6A86U);
}

/* Fails if GPO before the application is selected (nothing, or only PPSE),
 * a second GPO, or READ RECORD before GPO is not 69 85. */
ZTEST(emv_listener, test_gpo_before_app_select)
{
	static const struct apdu s[] = {A(gpo),    A(sel_ppse), A(gpo), A(sel_aid),
					A(read_1), A(gpo),      A(gpo)};

	run(s, ARRAY_SIZE(s));
	expect(0, NULL, 0U, 0x6985U);
	expect(2, NULL, 0U, 0x6985U);
	expect(4, NULL, 0U, 0x6985U);
	expect(5, card.gpo_rsp, card.gpo_rsp_len, 0x9000U);
	expect(6, NULL, 0U, 0x6985U);
}

/* Fails if another AID is not 6A 82, or it does not drop the selection
 * (GPO after it is 69 85). */
ZTEST(emv_listener, test_select_other_aid_6a82)
{
	static const struct apdu s[] = {A(sel_aid), A(sel_mc), A(gpo)};

	run(s, ARRAY_SIZE(s));
	expect(1, NULL, 0U, 0x6A82U);
	expect(2, NULL, 0U, 0x6985U);
}

/* Fails if GENERATE AC after GPO is not 6D 00 with no data. */
ZTEST(emv_listener, test_generate_ac_6d00)
{
	static const uint8_t genac[] = {0x80, 0xAE, 0x80, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(genac)};

	run(s, ARRAY_SIZE(s));
	expect(2, NULL, 0U, 0x6D00U);
}

/* requirement. Fails if any of GENERATE AC (P1 AAC 00, TC 40, ARQC 80,
 * each with the CDA bit 10 clear and set, with CDOL1-sized data), INTERNAL
 * AUTHENTICATE (00 88), COMPUTE CRYPTOGRAPHIC CHECKSUM (80 2A) or GET
 * CHALLENGE (00 84) is answered with anything but 6D 00 and no data, before
 * or after GPO, or if one of them disturbs the session (READ RECORD after
 * them still works). */
ZTEST(emv_listener, test_listener_never_computes_crypto)
{
	static uint8_t genac[6][5U + 29U + 1U];
	static const uint8_t p1s[6] = {0x00, 0x10, 0x40, 0x50, 0x80, 0x90};
	static const uint8_t intauth[] = {0x00, 0x88, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04,
					  0x00};
	static const uint8_t ccc[] = {0x80, 0x2A, 0x8E, 0x80, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00};
	static const uint8_t getchal[] = {0x00, 0x84, 0x00, 0x00, 0x00};
	static struct apdu s[APDUS_MAX];
	size_t n = 0U;
	size_t gpo_at;

	for (size_t i = 0U; i < ARRAY_SIZE(p1s); i++) {
		genac[i][0] = 0x80;
		genac[i][1] = 0xAE;
		genac[i][2] = p1s[i];
		genac[i][3] = 0x00;
		genac[i][4] = 29U;
		for (size_t j = 0U; j < 29U; j++) {
			genac[i][5U + j] = (uint8_t)(j * 7U);
		}
		genac[i][5U + 29U] = 0x00;
	}
	s[n++] = (struct apdu)A(sel_aid);
	for (size_t i = 0U; i < ARRAY_SIZE(p1s); i++) {
		s[n++] = (struct apdu){genac[i], sizeof(genac[i])};
	}
	s[n++] = (struct apdu)A(intauth);
	s[n++] = (struct apdu)A(ccc);
	s[n++] = (struct apdu)A(getchal);
	gpo_at = n;
	s[n++] = (struct apdu)A(gpo);
	for (size_t i = 0U; i < ARRAY_SIZE(p1s); i++) {
		s[n++] = (struct apdu){genac[i], sizeof(genac[i])};
	}
	s[n++] = (struct apdu)A(intauth);
	s[n++] = (struct apdu)A(ccc);
	s[n++] = (struct apdu)A(getchal);
	s[n++] = (struct apdu)A(read_1);

	run(s, n);
	for (size_t i = 1U; i < (n - 1U); i++) {
		if (i == gpo_at) {
			expect(i, card.gpo_rsp, card.gpo_rsp_len, 0x9000U);
		} else {
			expect(i, NULL, 0U, 0x6D00U);
		}
	}
	expect(n - 1U, card.record[0].data, card.record[0].len, 0x9000U);
}

/* Fails if a model holding a format-2 GPO response (77) is replayed
 * as anything but format 1: 80 L AIP AFL. */
ZTEST(emv_listener, test_gpo_format2_model_answers_format1)
{
	static const uint8_t fmt2[] = {0x77, 0x0E, 0x82, 0x02, 0x19, 0x80, 0x94, 0x04,
				       0x08, 0x01, 0x01, 0x00, 0x5F, 0x34, 0x01, 0x00};
	static const uint8_t want[] = {0x80, 0x06, 0x19, 0x80, 0x08, 0x01, 0x01, 0x00};
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(read_1)};

	(void)memcpy(card.gpo_rsp, fmt2, sizeof(fmt2));
	card.gpo_rsp_len = sizeof(fmt2);
	card.aip[0] = 0x19U;
	card.aip[1] = 0x80U;
	run(s, ARRAY_SIZE(s));
	expect(1, want, sizeof(want), 0x9000U);
	expect(2, card.record[0].data, card.record[0].len, 0x9000U);
}

/* Fails if begin accepts a model whose stored lengths pass their fields
 * (fail closed: a corrupt model is never replayed). */
ZTEST(emv_listener, test_begin_rejects_bad_lengths)
{
	bad = card;
	bad.ppse_len = EMV_FCI_MAX + 1U;
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	bad.aid_len = EMV_AID_MAX + 1U;
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	bad.record_count = CONFIG_MIMC_EMV_MAX_RECORDS + 1U;
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	bad.record[0].len = CONFIG_MIMC_EMV_RECORD_MAX + 1U;
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	bad.afl_len = EMV_AFL_MAX + 4U;
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	zassert_ok(emv_listener_begin(&l, &card, MIMC_LEVEL_APDU, &params));
}

/* Fails if a model without a captured GPO response (the read
 * ended at GPO) answers GPO with an invented 80 02 AIP instead of 69 85,
 * what the real card answered. */
ZTEST(emv_listener, test_gpo_without_captured_response_6985)
{
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(read_1)};

	card.gpo_rsp_len = 0U;
	card.afl_len = 0U;
	(void)memset(card.aip, 0, sizeof(card.aip));
	run(s, ARRAY_SIZE(s));
	expect(1, NULL, 0U, 0x6985U);
	expect(2, NULL, 0U, 0x6985U);
}

/* Fails if begin accepts a model holding a cryptogram tag at any
 * depth in a record, an FCI or the GPO response (never replayed,
 * even from a hand-built model). */
ZTEST(emv_listener, test_begin_rejects_cryptogram_model)
{
	static const uint8_t rec_sig[] = {0x70, 0x06, 0x9F, 0x4B, 0x03, 0xAA, 0xBB, 0xCC};
	static const uint8_t fci_iad[] = {0x6F, 0x0B, 0xA5, 0x09, 0xBF, 0x0C, 0x06,
					  0x61, 0x04, 0x9F, 0x10, 0x01, 0x00};
	static const uint8_t gpo_ac[] = {0x77, 0x17, 0x82, 0x02, 0x19, 0x80, 0x94, 0x04, 0x08,
					 0x01, 0x01, 0x00, 0xE1, 0x0B, 0x9F, 0x26, 0x08, 0x11,
					 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

	bad = card;
	(void)memcpy(bad.record[0].data, rec_sig, sizeof(rec_sig));
	bad.record[0].len = sizeof(rec_sig);
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	(void)memcpy(bad.ppse_fci, fci_iad, sizeof(fci_iad));
	bad.ppse_len = sizeof(fci_iad);
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	(void)memcpy(bad.app_fci, fci_iad, sizeof(fci_iad));
	bad.app_fci_len = sizeof(fci_iad);
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	bad = card;
	(void)memcpy(bad.gpo_rsp, gpo_ac, sizeof(gpo_ac));
	bad.gpo_rsp_len = sizeof(gpo_ac);
	zassert_equal(emv_listener_begin(&l, &bad, MIMC_LEVEL_APDU, &params), -EINVAL);
	zassert_ok(emv_listener_begin(&l, &card, MIMC_LEVEL_APDU, &params));
}

/* 70 { 57 <track 2>, E1 { 9F6B <track 2> } }: the discretionary data
 * (after D, YYMM and the service code) is nonzero in both. */
static const uint8_t rec_t2[] = {
	0x70, 0x28, 0x57, 0x11, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xD2, 0x81,
	0x22, 0x01, 0x12, 0x34, 0x56, 0x78, 0x9F, 0xE1, 0x13, 0x9F, 0x6B, 0x10, 0x52, 0x22,
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0xD3, 0x01, 0x12, 0x01, 0x98, 0x76, 0x54, 0x32};
/* The same with the discretionary nibbles zeroed (the F filler kept). */
static const uint8_t rec_t2_masked[] = {
	0x70, 0x28, 0x57, 0x11, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xD2, 0x81,
	0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x0F, 0xE1, 0x13, 0x9F, 0x6B, 0x10, 0x52, 0x22,
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0xD3, 0x01, 0x12, 0x01, 0x00, 0x00, 0x00, 0x00};

/* Fails if a replayed record carries the discretionary data of tag 57 or
 * 9F6B (it must be zeroed, PAN, separator, expiry and service code kept), or
 * if the stored model is changed. */
ZTEST(emv_listener, test_track2_discretionary_data_masked)
{
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(read_1)};

	(void)memcpy(card.record[0].data, rec_t2, sizeof(rec_t2));
	card.record[0].len = sizeof(rec_t2);
	run(s, ARRAY_SIZE(s));
	expect(2, rec_t2_masked, sizeof(rec_t2), 0x9000U);
	zassert_mem_equal(card.record[0].data, rec_t2, sizeof(rec_t2), "model changed");
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a reader cannot write an EMV card");
	zassert_mem_equal(dev.data.emv.record[0].data, rec_t2, sizeof(rec_t2), "model changed");
}

/* 70 { 56 <track 1>, 9F1F <track 1 discretionary>,
 * 9F20 <track 2 discretionary> }, each holding nonzero discretionary data. */
#define T1        "B4111111111111111^DOE/JANE^2812201123456789"
#define T1_MASKED "B4111111111111111^DOE/JANE^2812201000000000"

/* Fails if track 1 (56) discretionary data (after the second ^, YYMM and
 * the service code), 9F1F (all of it, ASCII '0') or 9F20 (all nibbles, an F
 * filler kept) is replayed, or if the stored model is changed. */
ZTEST(emv_listener, test_track1_and_discretionary_tags_masked)
{
	static const struct apdu s[] = {A(sel_aid), A(gpo), A(read_1)};
	static uint8_t rec[0x3EU];
	static uint8_t masked[0x3EU];
	static const uint8_t tail[] = {0x9F, 0x1F, 0x06, '1', '2', '3', '4', '5', '6',
				       0x9F, 0x20, 0x03, 0x12, 0x34, 0x5F};
	static const uint8_t tail_masked[] = {0x9F, 0x1F, 0x06, '0', '0', '0', '0', '0', '0',
					      0x9F, 0x20, 0x03, 0x00, 0x00, 0x0F};
	const size_t t1 = sizeof(T1) - 1U;

	zassert_equal(t1, 0x2BU);
	rec[0] = 0x70;
	rec[1] = (uint8_t)(2U + t1 + sizeof(tail));
	rec[2] = 0x56;
	rec[3] = (uint8_t)t1;
	(void)memcpy(&rec[4], T1, t1);
	(void)memcpy(&rec[4U + t1], tail, sizeof(tail));
	(void)memcpy(masked, rec, sizeof(rec));
	(void)memcpy(&masked[4], T1_MASKED, t1);
	(void)memcpy(&masked[4U + t1], tail_masked, sizeof(tail_masked));
	zassert_equal(rec[1] + 2U, sizeof(rec));

	(void)memcpy(card.record[0].data, rec, sizeof(rec));
	card.record[0].len = sizeof(rec);
	run(s, ARRAY_SIZE(s));
	expect(2, masked, sizeof(rec), 0x9000U);
	zassert_mem_equal(card.record[0].data, rec, sizeof(rec), "model changed");
	mimc_nfcs_listen_stopped(&dev);
	zassert_mem_equal(dev.data.emv.record[0].data, rec, sizeof(rec), "model changed");
}

static void before(void *f)
{
	ARG_UNUSED(f);
	zassert_ok(emv_test_load_fixture("emv_visa", &card));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	mimc_nfcs_listen_stopped(&dev);
}

ZTEST_SUITE(emv_listener, NULL, NULL, before, after, NULL);
