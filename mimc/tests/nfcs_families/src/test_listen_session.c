/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A whole listen session of an ISO-DEP type A card through the one mimc API:
 * mimc_listener_start() with a plain 4A model on nfc-radio0, zephyr-nfc-stack's NFCT radio over
 * its model. The session runner pumps the stack, whose APDU card (mimc_nfcs_emul.c) answers
 * the reader; the test plays the reader on the model's side (nfct_model.h, test equipment):
 * collision resolution, RATS, then one I-block carrying a command.
 */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/protocols/mf_ultralight.h>

#include "nfct_model.h"
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#include "l3/mimc_nfcs.h"
#include "plus_fixture.h"
#endif

static const struct device *const radio = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));
static struct mimc_card m;
static atomic_t activated;

static enum mimc_step on_listen(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	if (ev->type == MIMC_LISTENER_EV_ACTIVATED) {
		atomic_inc(&activated);
	}
	return MIMC_STEP_CONTINUE;
}

/* The reader sends @p n bytes with CRC_A and the card's next frame is in @p out. */
static void exchange(const uint8_t *tx, size_t n, struct nfct_model_frame *out)
{
	uint8_t resp[8];
	size_t resp_bits = 0U;
	const size_t before = nfct_model_sent_count();

	zassert_ok(nfct_model_reader_send(tx, n * 8U, NFCT_MODEL_CRC, resp, sizeof(resp),
					  &resp_bits));
	for (int i = 0; (i < 400) && (nfct_model_sent_count() == before); i++) {
		k_msleep(5);
	}
	zassert_true(nfct_model_sent_count() > before, "no answer");
	zassert_true(nfct_model_sent(nfct_model_sent_count() - 1U, out));
}

/* Fails without the row: mimc_listener_start() is -ENOTSUP; or without the host's handler,
 * activation and identity: the reader is not selected, gets no ATS, or no answer to its command.
 */
ZTEST(nfcs_isodep_session, test_plain_4a_card_answers_a_reader_through_the_one_api)
{
	static const struct iso14443_4a_data id = {
		.iso14443_3a = {.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
				.uid_len = 7U,
				.atqa = {0x44, 0x00},
				.sak = 0x20U},
		.ats = {0x05, 0x75, 0x77, 0x81, 0x02},
		.ats_len = 5U,
	};
	static const uint8_t rats[] = {0xE0, 0x80}; /* FSDI 8, CID 0 */
	static const uint8_t command[] = {0x02, 0x00, 0xB0, 0x00, 0x00, 0x00}; /* I-block 0 */
	uint8_t sel_res = 0U;
	struct nfct_model_frame sent;
	int ret = -1;

	mimc_card_reset(&m);
	m.protocol = MIMC_PROTOCOL_ISO14443_4A;
	m.data.iso14443_4a = id;
	zassert_ok(mimc_listener_start(radio, &m, on_listen, NULL));
	nfct_model_field(true);
	for (int i = 0; (i < 200) && (ret != 0); i++) {
		k_msleep(5);
		ret = nfct_model_reader_activate(&sel_res);
	}
	zassert_ok(ret, "not selected");
	zassert_equal(sel_res, 0x20U, "SEL_RES %02x", sel_res);

	exchange(rats, sizeof(rats), &sent);
	zassert_true(sent.crc, "the ATS has its CRC_A");
	zassert_equal(sent.data[0], sent.bits / 8U, "TL is the length of the ATS");

	exchange(command, sizeof(command), &sent);
	zassert_equal(sent.bits, 24U, "PCB and a status word");
	zassert_equal(sent.data[0] & 0xC0U, 0x00U, "an I-block");
	zassert_equal(sent.data[1], 0x6DU);
	zassert_equal(sent.data[2], 0x00U);

	nfct_model_field(false);
	zassert_ok(mimc_listener_stop(radio));
	zassert_true(atomic_get(&activated) > 0, "no ACTIVATED event");
	zassert_false(m.dirty);
}

/* Fails without the NULL-callback case of mimc_nfcs_listener_start(): mimc_listener_start() is
 * -EINVAL (what `nfc emulate` got on every nfc-stack radio of the DK, through
 * mimc_svc_replay_start()), or the session runs and the reader gets no ATS.
 */
ZTEST(nfcs_isodep_session, test_listen_without_a_callback_runs_the_session)
{
	static const struct iso14443_4a_data id = {
		.iso14443_3a = {.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
				.uid_len = 7U,
				.atqa = {0x44, 0x00},
				.sak = 0x20U},
		.ats = {0x05, 0x75, 0x77, 0x81, 0x02},
		.ats_len = 5U,
	};
	static const uint8_t rats[] = {0xE0, 0x80};
	uint8_t sel_res = 0U;
	struct nfct_model_frame sent;
	int ret = -1;

	mimc_card_reset(&m);
	m.protocol = MIMC_PROTOCOL_ISO14443_4A;
	m.data.iso14443_4a = id;
	zassert_ok(mimc_listener_start(radio, &m, NULL, NULL));
	nfct_model_field(true);
	for (int i = 0; (i < 200) && (ret != 0); i++) {
		k_msleep(5);
		ret = nfct_model_reader_activate(&sel_res);
	}
	zassert_ok(ret, "not selected");
	exchange(rats, sizeof(rats), &sent);
	zassert_equal(sent.data[0], sent.bits / 8U, "TL is the length of the ATS");

	nfct_model_field(false);
	zassert_ok(mimc_listener_stop(radio));
}

/* The TB(1) of the ATS a reader gets from the card stored with TB(1) @p stored (ATS 05 75 77
 * TB(1) 02): mimc_listener_start() must take the card.
 */
static uint8_t presented_tb1(uint8_t stored)
{
	static const uint8_t rats[] = {0xE0, 0x80};
	uint8_t sel_res = 0U;
	struct nfct_model_frame sent;
	int ret = -1;

	mimc_card_reset(&m);
	m.protocol = MIMC_PROTOCOL_ISO14443_4A;
	m.data.iso14443_4a = (struct iso14443_4a_data){
		.iso14443_3a = {.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
				.uid_len = 7U,
				.atqa = {0x44, 0x00},
				.sak = 0x20U},
		.ats = {0x05, 0x75, 0x77, stored, 0x02},
		.ats_len = 5U,
	};
	zassert_ok(mimc_listener_start(radio, &m, NULL, NULL), "stored TB(1) %02x", stored);
	nfct_model_field(true);
	for (int i = 0; (i < 200) && (ret != 0); i++) {
		k_msleep(5);
		ret = nfct_model_reader_activate(&sel_res);
	}
	zassert_ok(ret, "not selected");
	exchange(rats, sizeof(rats), &sent);
	zassert_equal(sent.data[0], 5U, "TL of an ATS with TA(1) TB(1) TC(1)");
	zassert_equal(sent.data[1] & 0x70U, 0x70U, "T0 states TA(1), TB(1) and TC(1)");
	nfct_model_field(false);
	zassert_ok(mimc_listener_stop(radio));
	return sent.data[3];
}

/* Fails without the stored TB(1) in the profile (R-4): the reader gets the stack's 80 for a card
 * stored with 81 or 82, its SFGI lost; or if a stored FWI 14 is handed to the stack as stored:
 * nfcs_start() refuses it (-EINVAL). The NFCT raises a lower FWI to 8, the stack's floor there.
 */
ZTEST(nfcs_isodep_session, test_a_reader_gets_the_stored_tb1_with_the_radios_fwi_floor)
{
	zassert_equal(presented_tb1(0x81U), 0x81U);
	zassert_equal(presented_tb1(0x82U), 0x82U, "the SFGI as stored");
	zassert_equal(presented_tb1(0x72U), 0x82U, "a lower FWI raised to the radio's");
	zassert_equal(presented_tb1(0xE1U), 0x81U, "FWI 14 capped at 8, the card starts");
	zassert_equal(presented_tb1(0x8BU), 0x88U, "SFGI 11 capped at 8");
}

/* A bare NTAG213 model: no lock bit, no password (AUTH0 past the last page). */
static void ntag213(struct mimc_card *c)
{
	struct mf_ultralight_data *d = &c->data.mf_ultralight;
	const int cfg = mf_ultralight_config_page(MF_UL_TYPE_NTAG213);

	mimc_card_reset(c);
	c->protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	d->type = MF_UL_TYPE_NTAG213;
	d->pages_total = mf_ultralight_pages_total(MF_UL_TYPE_NTAG213);
	d->pages_read = d->pages_total;
	d->iso14443_3a.uid_len = 7U;
	(void)memcpy(d->iso14443_3a.uid, (const uint8_t[]){0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}, 7U);
	d->iso14443_3a.atqa[0] = 0x44U;
	d->iso14443_3a.sak = 0x00U;
	zassert_true(cfg > 0);
	(void)memcpy(d->page[3], (const uint8_t[]){0xE1, 0x10, 0x12, 0x00}, MF_UL_PAGE_SIZE);
	(void)memcpy(d->page[4], (const uint8_t[]){0x03, 0x00, 0xFE, 0x00}, MF_UL_PAGE_SIZE);
	(void)memcpy(d->page[5], (const uint8_t[]){0x11, 0x22, 0x33, 0x44}, MF_UL_PAGE_SIZE);
	d->page[cfg][3] = 0xFFU;
}

/* No answer within the time a frame takes through the model. */
static void expect_silence(size_t before)
{
	k_msleep(100);
	zassert_equal(nfct_model_sent_count(), before, "the card answered");
}

/* Fails without the frame kind and its row: mimc_listener_start() is -ENOTSUP; or without the
 * handler, the 4-bit reply, the stack's SLP_REQ and the hand-back: the READ is not answered, the
 * ACK of the WRITE goes out as a byte (or with a CRC_A), the HLTA is answered, or the page the
 * reader wrote is not in the model after the stop.
 */
ZTEST(nfcs_isodep_session, test_ntag_answers_a_reader_with_four_bit_acks)
{
	static const uint8_t read[] = {MF_UL_CMD_READ, 0x04U};
	static const uint8_t write[] = {MF_UL_CMD_WRITE, 0x05U, 0xCA, 0xFE, 0xBA, 0xBE};
	static const uint8_t hlta[] = {0x50U, 0x00U};
	uint8_t sel_res = 0xFFU;
	uint8_t resp[8];
	size_t resp_bits = 0U;
	struct nfct_model_frame sent;
	size_t before;
	int ret = -1;

	ntag213(&m);
	atomic_set(&activated, 0);
	zassert_ok(mimc_listener_start(radio, &m, on_listen, NULL));
	nfct_model_field(true);
	for (int i = 0; (i < 200) && (ret != 0); i++) {
		k_msleep(5);
		ret = nfct_model_reader_activate(&sel_res);
	}
	zassert_ok(ret, "not selected");
	zassert_equal(sel_res, 0x00U, "SEL_RES %02x: a Type 2 tag", sel_res);

	exchange(read, sizeof(read), &sent);
	zassert_equal(sent.bits, 16U * 8U, "%zu", sent.bits);
	zassert_true(sent.crc, "the reply has its CRC_A");
	zassert_mem_equal(sent.data, m.data.mf_ultralight.page[4], 4U * MF_UL_PAGE_SIZE,
			  "pages 4 to 7");

	exchange(write, sizeof(write), &sent);
	zassert_equal(sent.bits, 4U, "an ACK is 4 bits, not %zu", sent.bits);
	zassert_false(sent.crc, "and has no CRC_A");
	zassert_equal(sent.data[0] & 0x0FU, MF_UL_ACK);

	before = nfct_model_sent_count();
	zassert_ok(nfct_model_reader_send(hlta, sizeof(hlta) * 8U, NFCT_MODEL_CRC, resp, sizeof(resp),
					  &resp_bits));
	expect_silence(before);

	nfct_model_field(false);
	zassert_ok(mimc_listener_stop(radio));
	zassert_true(m.dirty, "what the reader wrote is for the application");
	zassert_mem_equal(m.data.mf_ultralight.page[5], &write[2], MF_UL_PAGE_SIZE);
}

/* Fails if the NFCT states a frame larger than its ISO-DEP card receives: T0 78 -> 75 on the bench. */
ZTEST(nfcs_isodep_session, test_radio_states_the_frame_its_isodep_card_receives)
{
	struct mimc_radio_caps caps;

	zassert_ok(mimc_radio_caps(radio, &caps));
	zassert_true(caps.listen[MIMC_TECH_A] != 0U, "the NFCT listens on NFC-A");
	zassert_true(caps.max_frame > 0U);
	zassert_true(caps.max_frame <= CONFIG_NFC_STACK_CE_FRAME_MAX, "the stack's card receives no more");
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)

static K_SEM_DEFINE(field_off, 0, 1);

static enum mimc_step stop_at_field_off(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	if (ev->type == MIMC_LISTENER_EV_FIELD_OFF) {
		k_sem_give(&field_off);
		return MIMC_STEP_STOP;
	}
	return MIMC_STEP_CONTINUE;
}

/* Fails without the wipe of the copy when the callback ends the session: the rows of a Plus card
 * are still held (the hook is not zero) after the session ended and before anybody stopped it.
 */
ZTEST(nfcs_isodep_session, test_plus_rows_are_wiped_when_the_callback_ends_the_session)
{
	static struct mimc_mfp_key rows[1];
	static const uint8_t uid[7] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
	static const uint8_t key[16] = {0xC1U, 0x5BU, 0xE2U, 0x39U, 0x7AU, 0x84U, 0x1DU, 0xF6U,
					0x2EU, 0x93U, 0x60U, 0xB7U, 0x4CU, 0xA8U, 0x05U, 0xD3U};
	const struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = 1U};
	int i;

	plus_row(&rows[0], key, 0x4000U, NULL, 0U);
	plus_card(&m, uid, (uint8_t)sizeof(uid));
	zassert_ok(mimc_listener_start_auth(radio, &m, &auth, stop_at_field_off, NULL));
	zassert_false(mimc_l3_test_listener_creds_zero(), "the session holds no copy of the rows");
	nfct_model_field(true);
	k_msleep(50);
	nfct_model_field(false);
	zassert_ok(k_sem_take(&field_off, K_SECONDS(5)), "no FIELD_OFF event");
	for (i = 0; (i < 200) && !mimc_l3_test_listener_creds_zero(); i++) {
		k_msleep(5); /* the wipe follows the callback on the runner */
	}
	zassert_true(mimc_l3_test_listener_creds_zero(),
		     "the rows stay after the callback ended the session");
	zassert_ok(mimc_listener_stop(radio)); /* the stop is still owed */
	zassert_true(mimc_l3_test_listener_creds_zero(), "a copy is left after the stop");
}

#endif /* CONFIG_MIMC_MF_PLUS_EMULATION */

ZTEST_SUITE(nfcs_isodep_session, NULL, NULL, NULL, NULL, NULL);
