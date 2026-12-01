/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Classic card emulation on zephyr-nfc-stack's NFCT radio over its peripheral model: the
 * stack listens with the raw NFC-A handler (mfc_card_frame, mimc's Crypto1, caller
 * parity), and mimc's reader (the RF link's Crypto1 and frames) plays the reader through
 * the model's reader side (nfct_model.h, the model's test interface: test equipment
 * only). The model runs collision resolution; every frame after selection goes on air as
 * its exact bit stream, parity bits included, and the card's answer comes back the same
 * way. */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/rf.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_write_types.h>

#include "card_img.h"
#include "nfct_model.h"
#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "util/mimc_crc.h"

#define RADIO DT_ALIAS(nfc_radio0)

NFCS_STACK_DT_DEFINE(ce_stack, RADIO);

static struct mf_classic_data img;
static struct mf_classic_data got;
static struct mfc_card card;
static struct nfcs_listen_a id;
static uint8_t sel_res;

NFCS_CE_RAW_A_DEFINE(classic_card, &id, mfc_card_frame, &card);

static const struct nfcs_discovery_cfg listen_cfg = {.listen = &classic_card};

static uint8_t odd(uint8_t b)
{
	uint8_t p = 1U;

	for (uint8_t i = 0U; i < 8U; i++) {
		p ^= (uint8_t)((b >> i) & 1U);
	}
	return p;
}

static uint8_t bit_at(const uint8_t *d, size_t i)
{
	return (uint8_t)((d[i / 8U] >> (i % 8U)) & 1U);
}

static void bit_put(uint8_t *d, size_t i, uint8_t v)
{
	if (v != 0U) {
		d[i / 8U] |= (uint8_t)BIT(i % 8U);
	}
}

/* Run the stack @p rounds times. @return true when the card went idle or to sleep. */
static bool pump(int rounds)
{
	bool gone = false;

	for (int i = 0; (i < rounds) && !gone; i++) {
		struct nfcs_event ev;

		if ((nfcs_process(&ce_stack, &ev, K_MSEC(5)) == 0) &&
		    (ev.type == NFCS_EVT_CE_DEACTIVATED)) {
			mfc_card_reset(&card);
			gone = true;
		}
	}
	return gone;
}

/* The answer to a standard frame the reader got while selecting: parity checked here. */
static int fake_std(struct nfcs_rf_frame *f, const uint8_t *d, size_t n)
{
	(void)memcpy(f->rx, d, n);
	f->rx_bits = n * 8U;
	return 0;
}

static int xchg(void *ctx, struct nfcs_rf_frame *f)
{
	uint8_t air[DIV_ROUND_UP((MFC_NFCS_FRAME_MAX + 2U) * 9U, 8U)] = {0U};
	size_t air_bits = 0U;
	uint8_t data[MFC_NFCS_FRAME_MAX + 2U];
	size_t n = f->tx_bits / 8U;
	struct nfct_model_frame sent;
	size_t before;

	ARG_UNUSED(ctx);
	f->rx_bits = 0U;
	/* Selection: the model's reader runs it whole on the first frame (ALL_REQ); the
	 * SDD and SEL answers are the ones it saw, which the identity gives. */
	if ((f->flags & NFCS_RF_SHORT_FRAME) != 0U) {
		(void)pump(4);
		if (nfct_model_reader_activate(&sel_res) != 0) {
			return -ETIMEDOUT;
		}
		return fake_std(f, id.sens_res, 2U);
	}
	if ((f->flags & NFCS_RF_SDD_FRAME) != 0U) {
		const uint8_t r[5] = {id.nfcid1[0], id.nfcid1[1], id.nfcid1[2], id.nfcid1[3],
				      (uint8_t)(id.nfcid1[0] ^ id.nfcid1[1] ^ id.nfcid1[2] ^
						id.nfcid1[3])};

		return fake_std(f, r, 5U);
	}
	if ((f->tx[0] == 0x93U) && (f->tx[1] == 0x70U)) {
		return fake_std(f, &sel_res, 1U);
	}
	if (n > (sizeof(data) - 2U)) {
		return -EMSGSIZE;
	}
	(void)memcpy(data, f->tx, n);
	if ((f->flags & NFCS_RF_TX_CRC) != 0U) {
		const uint16_t c = mimc_crc_a(data, n);

		data[n] = (uint8_t)c;
		data[n + 1U] = (uint8_t)(c >> 8U);
		n += 2U;
	}
	for (size_t i = 0U; i < n; i++) {
		for (size_t k = 0U; k < 8U; k++) {
			bit_put(air, air_bits++, bit_at(data, (i * 8U) + k));
		}
		bit_put(air, air_bits++,
			((f->flags & NFCS_RF_CALLER_PARITY) != 0U) ? bit_at(f->tx_par, i)
								   : odd(data[i]));
	}
	before = nfct_model_sent_count();
	if (nfct_model_reader_send_air(air, air_bits) != 0) {
		return -ETIMEDOUT;
	}
	/* Until the card answers, or goes idle without an answer (a refused {ar}). */
	for (int i = 0; (i < 40) && (nfct_model_sent_count() == before); i++) {
		if (pump(1)) {
			break;
		}
	}
	if ((nfct_model_sent_count() == before) ||
	    !nfct_model_sent(nfct_model_sent_count() - 1U, &sent)) {
		return -ETIMEDOUT;
	}
	/* The answer's stream: 9 bits per byte (data, then parity), a short rest without. */
	{
		const size_t groups = sent.air_bits / 9U;
		const size_t rest = sent.air_bits % 9U;
		uint8_t rx[MFC_NFCS_FRAME_MAX + 2U] = {0U};
		uint8_t par[3] = {0U};

		if ((groups + 1U) > sizeof(rx)) {
			return -EMSGSIZE;
		}
		for (size_t g = 0U; g < groups; g++) {
			for (size_t k = 0U; k < 8U; k++) {
				bit_put(rx, (g * 8U) + k, bit_at(sent.air, (g * 9U) + k));
			}
			bit_put(par, g, bit_at(sent.air, (g * 9U) + 8U));
		}
		for (size_t k = 0U; k < rest; k++) {
			bit_put(rx, (groups * 8U) + k, bit_at(sent.air, (groups * 9U) + k));
		}
		if ((f->flags & NFCS_RF_CALLER_PARITY) != 0U) {
			(void)memcpy(f->rx, rx, MIN(f->rx_cap, sizeof(rx)));
			(void)memcpy(f->rx_par, par, sizeof(par));
			f->rx_bits = (groups * 8U) + rest;
			return 0;
		}
		for (size_t g = 0U; g < groups; g++) {
			if (bit_at(par, g) != odd(rx[g])) {
				return -EBADMSG;
			}
		}
		(void)memcpy(f->rx, rx, MIN(f->rx_cap, groups));
		f->rx_bits = groups * 8U;
		return 0;
	}
}

static int field(void *ctx, bool on)
{
	ARG_UNUSED(ctx);
	nfct_model_field(on);
	(void)pump(4);
	return 0;
}

static const struct mfc_rf_io model_io = {.xchg = xchg, .field = field};
static struct mfc_rf_link rl;
static struct mfc_link link;

static void before(void *f)
{
	ARG_UNUSED(f);
	nfct_model_reset();
	card_img_1k(&img);
	/* The NFCT presents only SEL_RES b7-b6 (nRF54LM20 datasheet 8.13.14.73: the other
	 * bits "shall be 0"), so not Classic's b4 (08h): the card is presented with SEL_RES
	 * 00h and the reader is told the type (test_classic_sel_res_is_refused). */
	if (!IS_ENABLED(CONFIG_NFC_STACK_NFCT_SELRES_RFU)) {
		img.iso14443_3a.sak = 0x00U;
	}
	zassert_ok(mfc_card_begin(&card, &img, &id));
	int ret = nfcs_start(&ce_stack, &listen_cfg);

	zassert_ok(ret, "nfcs_start: %d", ret);
	mfc_rf_open_io(&rl, &model_io, &link);
	(void)memset(&got, 0, sizeof(got));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	nfct_model_field(false);
	(void)nfcs_stop(&ce_stack);
}

static int run(struct mfc_run *r)
{
	int ret = -EAGAIN;

	for (int i = 0; (i < 200) && (ret == -EAGAIN); i++) {
		struct iso14443_3a_data a;

		ret = mfc_rf_activate(&rl, &a);
		if (ret == 0) {
			ret = mfc_nfcs_step(r, &link);
		}
	}
	return ret;
}

ZTEST(nfcs_classic_nfct, test_radio_listens_with_caller_parity_only)
{
	const struct nfcs_rf *rf = NFCS_RF_DT_GET(RADIO);

	zassert_true(nfcs_rf_has(rf, NFCS_RF_FEAT_LISTEN_CALLER_PARITY));
	zassert_false(mfc_rf_usable(rf), "the NFCT does not poll: no reader link");
}

ZTEST(nfcs_classic_nfct, test_selected_with_the_model_identity)
{
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	zassert_equal(sel_res, IS_ENABLED(CONFIG_NFC_STACK_NFCT_SELRES_RFU) ? 0x08U : 0x00U);
	zassert_mem_equal(a.uid, card_uid, 4U);
}

ZTEST(nfcs_classic_nfct, test_classic_sel_res_is_refused)
{
	/* SEL_RES 08h (a Classic 1K): without the departure option the radio cannot present
	 * it, and nfcs_start() says so. */
	Z_TEST_SKIP_IFDEF(CONFIG_NFC_STACK_NFCT_SELRES_RFU);
	(void)nfcs_stop(&ce_stack);
	card_img_1k(&img);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	zassert_equal(id.sel_res, 0x08U);
	zassert_equal(nfcs_start(&ce_stack, &listen_cfg), -ENOTSUP);
}

ZTEST(nfcs_classic_nfct, test_reader_reads_the_emulated_card)
{
	struct mfc_run r;
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	got.iso14443_3a = a;
	got.type = MF_CLASSIC_1K;
	mfc_nfcs_read_begin(&r, &got, card_keys_a, 1U);
	zassert_ok(run(&r));
	for (uint16_t b = 0U; b < 8U; b++) {
		zassert_true(mf_classic_block_is_read(&got, b), "block %u", b);
		zassert_mem_equal(got.block[b], img.block[b], 16U, "block %u", b);
	}
	zassert_equal(got.key_a_found, 0xFFFFU);
}

ZTEST(nfcs_classic_nfct, test_reader_writes_the_emulated_card)
{
	static const uint8_t nb[16] = {0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
				       0x87, 0x96, 0xA5, 0xB4, 0xC3, 0xD2, 0xE1, 0xF0};
	struct mf_classic_data src = img;
	struct mfc_run r;
	struct iso14443_3a_data a;

	(void)memcpy(src.block[2], nb, 16U);
	zassert_ok(mfc_rf_activate(&rl, &a));
	mfc_nfcs_write_begin(&r, &src, card_keys_a, 1U);
	zassert_ok(run(&r));
	zassert_true(r.w.verified);
	zassert_mem_equal(img.block[2], nb, 16U);
	zassert_true(card.dirty);
}

ZTEST(nfcs_classic_nfct, test_wrong_key_gets_nothing)
{
	static const uint8_t keys[1][6] = {{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}};
	struct mfc_run r;
	struct iso14443_3a_data a;

	zassert_ok(mfc_rf_activate(&rl, &a));
	got.iso14443_3a = a;
	got.type = MF_CLASSIC_1K;
	mfc_nfcs_read_begin(&r, &got, keys, 1U);
	zassert_ok(run(&r));
	zassert_false(mf_classic_block_is_read(&got, 1U));
}

ZTEST_SUITE(nfcs_classic_nfct, NULL, NULL, before, after, NULL);
