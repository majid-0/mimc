/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Aliro listener matrix, no HAL: the listener runs at APDU listen level on
 * the test thread (the chip has answered RATS), every RX is one whole
 * C-APDU, and every R-APDU is taken from the capture buffer of the 3A filter, as the
 * stack's APDU card takes it (mimc_nfcs_emul.c). The card is the fixture. The cases are the
 * listener's own behaviours at the stack boundary, plus the requirement tests.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include "aliro_text.h"
#include "util/mimc_buf.h"
#include "protocols/aliro/aliro_listener.h"

#define CAP_MAX  300U
#define NO_SEND  0xFFFFU

static struct aliro_listener ls;
static struct aliro_data card;
static struct mimc_emul_params params;
MIMC_BUF_DEFINE(frame, CONFIG_MIMC_ISO14443_4A_APDU_MAX);

/* ---- capture (the 3A filter copies its reply into a buffer of the host's, as
 * mimc_nfcs_emul.c does for the stack's APDU card) ---- */

static struct {
	bool on;
	uint32_t sends;
	uint16_t len; /* NO_SEND: nothing sent by the last feed */
	uint8_t data[CAP_MAX];
} cap;

static uint8_t cap_data[CAP_MAX];
static uint8_t cap_parity[DIV_ROUND_UP(CAP_MAX, 8U)];
static struct mimc_buf cap_buf = {.data = cap_data, .parity = cap_parity, .capacity = CAP_MAX};

/* Take what the listener put in the capture buffer as the reply of the last event. */
static void cap_take(void)
{
	if (cap.on && (mimc_buf_size_bits(&cap_buf) != 0U)) {
		cap.sends++;
		cap.len = mimc_buf_size_bytes(&cap_buf);
		zassert_true(cap.len <= CAP_MAX);
		(void)memcpy(cap.data, mimc_buf_cdata(&cap_buf), cap.len);
	}
}

/* ---- helpers ---- */

/* SELECT (Table 10-1) of the Table 10-3 AIDs; the old in-house AID is "other". */
static const uint8_t sel_exp[] = {0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x09,
				  0x09, 0xAC, 0xCE, 0x55, 0x01, 0x00};
static const uint8_t sel_step[] = {0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x09,
				   0x09, 0xAC, 0xCE, 0x55, 0x02, 0x00};
static const uint8_t sel_old[] = {0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x08,
				  0x58, 0x01, 0x01, 0x01, 0x00, 0x00};
static const uint8_t sel_other[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00,
				    0x00, 0x03, 0x10, 0x10, 0x00};

static enum mimc_step event(enum mimc_emul_event_type type)
{
	const struct mimc_emul_event ev = {.type = type, .rx = NULL};

	enum mimc_step step;

	cap.len = NO_SEND;
	mimc_buf_reset(&cap_buf);
	step = aliro_listener_step(&ls, &ev);
	cap_take();
	return step;
}

static enum mimc_step feed(const uint8_t *b, size_t n)
{
	const struct mimc_emul_event ev = {.type = MIMC_EMUL_EV_RX, .rx = &frame};

	enum mimc_step step;

	zassert_ok(mimc_buf_set(&frame, b, n));
	cap.len = NO_SEND;
	mimc_buf_reset(&cap_buf);
	step = aliro_listener_step(&ls, &ev);
	cap_take();
	return step;
}

/* Feed and expect exactly the R-APDU @p rsp (or just the SW when rsp NULL). */
static void expect(const uint8_t *capdu, size_t n, const uint8_t *rsp, size_t rsp_len, uint16_t sw)
{
	zassert_equal(feed(capdu, n), MIMC_STEP_CONTINUE);
	zassert_not_equal(cap.len, NO_SEND, "no answer");
	if (rsp != NULL) {
		zassert_equal(cap.len, rsp_len, "len %u want %u", cap.len, (unsigned int)rsp_len);
		zassert_mem_equal(cap.data, rsp, rsp_len);
	} else {
		zassert_equal(cap.len, 2U, "answer of %u B, want only SW %04x", cap.len, sw);
		zassert_equal(((uint16_t)cap.data[0] << 8) | cap.data[1], sw, "SW %02x%02x want %04x",
			      cap.data[0], cap.data[1], sw);
	}
}

static void expect_sw(const uint8_t *capdu, size_t n, uint16_t sw)
{
	expect(capdu, n, NULL, 0U, sw);
}

/* AUTH0 / AUTH1 / EXCHANGE with @p body_len bytes of @p fill, Le 00. */
static size_t cmd(uint8_t *out, uint8_t cla, uint8_t ins, size_t body_len, uint8_t fill)
{
	out[0] = cla;
	out[1] = ins;
	out[2] = 0x00U;
	out[3] = 0x00U;
	if (body_len == 0U) {
		out[4] = 0x00U; /* case 2S */
		return 5U;
	}
	out[4] = (uint8_t)body_len;
	(void)memset(&out[5], fill, body_len);
	out[5U + body_len] = 0x00U;
	return 6U + body_len;
}

static void select_expedited(void)
{
	expect(sel_exp, sizeof(sel_exp), card.select_rsp, card.select_len, 0U);
	zassert_equal(ls.state, ALIRO_LISTENER_SELECTED);
}

static void before(void *f)
{
	ARG_UNUSED(f);
	(void)memset(&cap, 0, sizeof(cap));
	zassert_ok(aliro_text_load_fixture("aliro_sample", &card));
	zassert_ok(aliro_listener_begin(&ls, &card, MIMC_LEVEL_APDU, &params));
	zassert_equal(params.level, MIMC_LEVEL_APDU);
	ls.iso.iso.capture = &cap_buf;
	cap.on = true;
	zassert_equal(event(MIMC_EMUL_EV_ACTIVATED), MIMC_STEP_CONTINUE);
	zassert_equal(ls.state, ALIRO_LISTENER_IDLE);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	cap.on = false;
}

/* Fails if SELECT of the expedited AID is not answered with the stored SELECT
 * response verbatim. */
ZTEST(aliro_listener, test_select_expedited)
{
	select_expedited();
}

/* Fails if the step-up AID is not 6A 81 (and leaves the card unselected),
 * or another AID is not 6A 82. */
ZTEST(aliro_listener, test_select_stepup_6a81)
{
	uint8_t c[100];
	const size_t n = cmd(c, 0x80U, 0x80U, 81U, 0x00U);

	expect_sw(sel_step, sizeof(sel_step), 0x6A81U);
	zassert_equal(ls.state, ALIRO_LISTENER_IDLE);
	expect_sw(c, n, 0x6985U); /* AUTH0 needs the expedited SELECT */
	select_expedited();
	expect_sw(sel_step, sizeof(sel_step), 0x6A81U);
	zassert_equal(ls.state, ALIRO_LISTENER_IDLE, "step-up deselects expedited");
	expect_sw(sel_other, sizeof(sel_other), 0x6A82U);
	expect_sw(sel_old, sizeof(sel_old), 0x6A82U); /* pre-spec AID: not ours */
}

/* Fails if AUTH0 after SELECT is not answered with the stored AUTH0 response
 * verbatim, whatever the request body (no computation from the reader key). */
ZTEST(aliro_listener, test_auth0_replays)
{
	uint8_t c[100];

	select_expedited();
	expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp, card.auth0_rsp_len, 0U);
	zassert_equal(ls.state, ALIRO_LISTENER_AUTH0_DONE);
	/* a second AUTH0 in the same selection: refused */
	expect_sw(card.auth0_req, card.auth0_req_len, 0x6985U);
	/* another reader key, after a new SELECT: the same stored bytes */
	select_expedited();
	expect(c, cmd(c, 0x80U, 0x80U, 81U, 0x5AU), card.auth0_rsp, card.auth0_rsp_len, 0U);
}

/* Fails if AUTH1 (INS 81) is answered other than 69 82. */
ZTEST(aliro_listener, test_auth1_6982)
{
	uint8_t c[100];

	select_expedited();
	expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp, card.auth0_rsp_len, 0U);
	expect_sw(c, cmd(c, 0x80U, 0x81U, 64U, 0x11U), 0x6982U);
}

/* Fails if EXCHANGE (INS C9, Table 8-14; also the pre-spec 82) is answered
 * other than 69 82. */
ZTEST(aliro_listener, test_exchange_6982)
{
	uint8_t c[100];

	select_expedited();
	expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp, card.auth0_rsp_len, 0U);
	expect_sw(c, cmd(c, 0x80U, 0xC9U, 32U, 0x22U), 0x6982U);
	expect_sw(c, cmd(c, 0x80U, 0x82U, 32U, 0x22U), 0x6982U);
}

/* Fails if LOAD CERT (INS D1, Table 8-8) is answered other than 69 82. */
ZTEST(aliro_listener, test_load_cert_6982)
{
	uint8_t c[100];

	select_expedited();
	expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp, card.auth0_rsp_len, 0U);
	expect_sw(c, cmd(c, 0x80U, 0xD1U, 64U, 0x33U), 0x6982U);
}

/* Fails if an unknown INS with CLA 80 after SELECT is not 6D 00. */
ZTEST(aliro_listener, test_unknown_ins_6d00)
{
	uint8_t c[16];

	select_expedited();
	expect_sw(c, cmd(c, 0x80U, 0x50U, 0U, 0U), 0x6D00U);
	expect_sw(c, cmd(c, 0x80U, 0xCAU, 2U, 0U), 0x6D00U);
}

/* Fails if a CLA other than 80 after SELECT (not a SELECT) is not 6E 00. */
ZTEST(aliro_listener, test_unknown_cla_6e00)
{
	uint8_t c[16];

	select_expedited();
	expect_sw(c, cmd(c, 0x84U, 0x80U, 2U, 0U), 0x6E00U);
	expect_sw(c, cmd(c, 0x00U, 0xB0U, 0U, 0U), 0x6E00U);
}

/* Fails if field off (or HLTA's SLEEP) does not bring the card back to
 * IDLE, so that AUTH0 needs a new SELECT. */
ZTEST(aliro_listener, test_field_off_resets)
{
	select_expedited();
	expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp, card.auth0_rsp_len, 0U);
	zassert_equal(event(MIMC_EMUL_EV_FIELD_OFF), MIMC_STEP_SLEEP);
	zassert_equal(ls.state, ALIRO_LISTENER_IDLE);
	zassert_equal(cap.len, NO_SEND);
	zassert_equal(event(MIMC_EMUL_EV_ACTIVATED), MIMC_STEP_CONTINUE);
	expect_sw(card.auth0_req, card.auth0_req_len, 0x6985U);
}

/* Fails if a C-APDU that does not parse is not 67 00, or crashes. */
ZTEST(aliro_listener, test_malformed_capdu_6700)
{
	static const uint8_t short4[] = {0x80, 0x80, 0x00};
	static const uint8_t bad_lc[] = {0x80, 0x80, 0x00, 0x00, 0x10, 0x01, 0x02};

	expect_sw(short4, sizeof(short4), 0x6700U);
	select_expedited();
	expect_sw(bad_lc, sizeof(bad_lc), 0x6700U);
}

/* requirement. Fails if AUTH1 (81), EXCHANGE (C9, and the pre-spec 82)
 * or LOAD CERT (D1), with any body (none, one
 * byte, a full AUTH1-sized body, 255 bytes) and in every state (before
 * SELECT, after SELECT, after AUTH0), is answered with anything but the two
 * bytes 69 82. */
ZTEST(aliro_listener, test_listener_auth1_exchange_never_answer_data)
{
	static const size_t bodies[] = {0U, 1U, 81U, 255U};
	static const uint8_t ins[] = {0x81U, 0xC9U, 0xD1U, 0x82U};
	static uint8_t c[300];

	for (uint8_t st = 0U; st < 3U; st++) {
		for (size_t i = 0U; i < ARRAY_SIZE(ins); i++) {
			for (size_t b = 0U; b < ARRAY_SIZE(bodies); b++) {
				before(NULL);
				if (st >= 1U) {
					select_expedited();
				}
				if (st >= 2U) {
					expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp,
					       card.auth0_rsp_len, 0U);
				}
				expect_sw(c, cmd(c, 0x80U, ins[i], bodies[b], (uint8_t)(b + 1U)),
					  0x6982U);
			}
		}
	}
}

/* requirement. Fails if any command that would need a key or a
 * signature produces data: AUTH1 81, EXCHANGE C9 (and 82), INTERNAL
 * AUTHENTICATE 00 88, GET CHALLENGE 00 84 and LOAD CERT 80 D1 (each a bare SW,
 * before and after AUTH0), or if two AUTH0s with different reader keys get
 * different answers (the reply is a replay, never computed from the request). */
ZTEST(aliro_listener, test_listener_never_computes_crypto)
{
	static const uint8_t cla_ins[][2] = {
		{0x80, 0x81}, {0x80, 0xC9}, {0x80, 0x82}, {0x00, 0x88}, {0x00, 0x84}, {0x80, 0xD1}};
	uint8_t c[100];
	uint8_t first[CAP_MAX];
	uint16_t first_len;

	for (size_t done = 0U; done < 2U; done++) {
		for (size_t i = 0U; i < ARRAY_SIZE(cla_ins); i++) {
			before(NULL);
			select_expedited();
			if (done == 1U) {
				expect(card.auth0_req, card.auth0_req_len, card.auth0_rsp,
				       card.auth0_rsp_len, 0U);
			}
			(void)feed(c, cmd(c, cla_ins[i][0], cla_ins[i][1], 16U, 0x77U));
			zassert_equal(cap.len, 2U, "%02x %02x answered %u B", cla_ins[i][0],
				      cla_ins[i][1], cap.len);
			zassert_not_equal(((uint16_t)cap.data[0] << 8) | cap.data[1], 0x9000U);
		}
	}

	before(NULL);
	select_expedited();
	(void)feed(c, cmd(c, 0x80U, 0x80U, 81U, 0x01U));
	first_len = cap.len;
	(void)memcpy(first, cap.data, first_len);
	before(NULL);
	select_expedited();
	(void)feed(c, cmd(c, 0x80U, 0x80U, 81U, 0xFEU));
	zassert_equal(cap.len, first_len);
	zassert_mem_equal(cap.data, first, first_len);
	zassert_equal(first_len, card.auth0_rsp_len);
	zassert_mem_equal(first, card.auth0_rsp, first_len);
}

/* Fails if begin accepts a model whose lengths exceed its arrays. */
ZTEST(aliro_listener, test_begin_rejects_corrupt_model)
{
	cap.on = false;
	card.auth0_rsp_len = ALIRO_AUTH0_MAX + 1U;
	zassert_equal(aliro_listener_begin(&ls, &card, MIMC_LEVEL_APDU, &params), -EINVAL);
	card.auth0_rsp_len = 1U;
	card.select_len = ALIRO_FCI_MAX + 1U;
	zassert_equal(aliro_listener_begin(&ls, &card, MIMC_LEVEL_APDU, &params), -EINVAL);
}

ZTEST_SUITE(aliro_listener, NULL, NULL, before, after, NULL);
