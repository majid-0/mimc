/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Classic card emulation through the one mimc API: mimc_listener_start() with a Classic
 * model on nfc-radio0, zephyr-nfc-stack's NFCT radio over its model, with the stack's
 * SEL_RES departure option. The session runner pumps the stack; the test plays the reader
 * on the model's reader side (nfct_model.h, test equipment): collision resolution, then
 * a plain first authentication, which the emulated card answers with its nonce. */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_protocol.h>

#include "card_img.h"
#include "nfct_model.h"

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

ZTEST(nfcs_classic_api_listen, test_emulated_through_the_one_api)
{
	/* Plain AUTH key A, block 4, with CRC_A added by the model's reader. */
	static const uint8_t auth[2] = {MF_CLASSIC_CMD_AUTH_A, 4U};
	uint8_t sel_res = 0U;
	uint8_t resp[8];
	size_t resp_bits = 0U;
	struct nfct_model_frame sent;
	size_t before;
	int ret = -1;

	mimc_card_reset(&m);
	m.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	card_img_1k(&m.data.mf_classic);
	zassert_ok(mimc_listener_start(radio, &m, on_listen, NULL));
	nfct_model_field(true);
	for (int i = 0; (i < 200) && (ret != 0); i++) {
		k_msleep(5);
		ret = nfct_model_reader_activate(&sel_res);
	}
	zassert_ok(ret, "not selected");
	zassert_equal(sel_res, 0x08U, "SEL_RES %02x", sel_res);
	before = nfct_model_sent_count();
	zassert_ok(nfct_model_reader_send(auth, 16U, NFCT_MODEL_CRC, resp, sizeof(resp),
					  &resp_bits));
	for (int i = 0; (i < 400) && (nfct_model_sent_count() == before); i++) {
		k_msleep(5);
	}
	zassert_true(nfct_model_sent(nfct_model_sent_count() - 1U, &sent), "no answer");
	zassert_true(nfct_model_sent_count() > before, "no answer to AUTH");
	/* The nonce: 4 bytes, each with its parity bit, no CRC_A. */
	zassert_equal(sent.air_bits, 36U, "%zu bits", sent.air_bits);
	nfct_model_field(false);
	zassert_ok(mimc_listener_stop(radio));
	zassert_true(atomic_get(&activated) > 0, "no ACTIVATED event");
}

ZTEST_SUITE(nfcs_classic_api_listen, NULL, NULL, NULL, NULL, NULL);
