/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The detect session on a radio that does not read Classic with the RF link, with the Classic family
 * built: the emulated PN7160 without its chip-run Classic interface has no rf.h handle, so the scan
 * lists no Classic from the SAK (Classic from the SAK is the RF link's rule). The
 * old scanner's row for such a radio: no Classic detect, the Ultralight detect or {3A}.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_protocol.h>

#define WAIT_MS 5000

static const struct device *const radio = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));

static const struct nfcs_card_model_a card_id = {
	.sens_res = {0x04, 0x00},
	.sel_res = 0x08,
	.nfcid1 = {0x04, 0x11, 0x22, 0x33},
	.nfcid1_len = 4U,
};
static uint8_t card_mem[64] = {[12] = 0xE1, 0x10, 0x06, 0x00, [16] = 0x03, 0x00, 0xFE};
static struct nfcs_card_model card;
static struct k_sem done;
static struct mimc_detect_event ev;

static enum mimc_step detect_cb(const struct mimc_detect_event *e, void *ctx)
{
	ARG_UNUSED(ctx);
	ev = *e;
	k_sem_give(&done);
	return MIMC_STEP_STOP;
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)mimc_detect_stop(radio);
	(void)nfcs_card_model_remove(radio);
}

ZTEST_SUITE(nfcs_scan_classic_nci, NULL, NULL, NULL, after, NULL);

/* Fails if the session decides `classic` without the radio's own state (no RF link, no Classic from the SAK). */
ZTEST(nfcs_scan_classic_nci, test_a_sak_08_card_is_not_classic_on_a_radio_without_the_rf_link)
{
	const uint8_t want = (mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT) != NULL)
				     ? MIMC_PROTOCOL_MF_ULTRALIGHT
				     : MIMC_PROTOCOL_ISO14443_3A;

	(void)memset(&ev, 0, sizeof(ev));
	ev.err = -EINPROGRESS;
	zassert_ok(k_sem_init(&done, 0U, K_SEM_MAX_LIMIT));
	zassert_ok(nfcs_card_model_init_t2t(&card, &card_id, card_mem, sizeof(card_mem), false));
	zassert_ok(nfcs_card_model_place(radio, &card));
	zassert_ok(mimc_detect_start(radio, detect_cb, NULL));
	zassert_ok(k_sem_take(&done, K_MSEC(WAIT_MS)), "the card was not found");
	zassert_ok(mimc_detect_stop(radio));
	zassert_equal(ev.err, 0);
	zassert_equal(ev.sak, 0x08U);
	zassert_equal(ev.n, 1U);
	zassert_not_equal(ev.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(ev.protocols[0], want);
}
