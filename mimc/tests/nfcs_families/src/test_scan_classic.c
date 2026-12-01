/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The detect session on a radio that reads Classic with the RF link (the emulated ST25R3916B):
 * a type A card whose SAK has bit 08 is listed Classic from the SAK alone, as the old scanner
 * listed it (the stack gives an activated target no exchange with the
 * caller's parity, so the old probe is not sent). The stack's own card models stand in for the
 * cards: a Type 2 model that is no Classic (the rows where the verdict differs from the old
 * scanner: it answers no authentication) and an ISO-DEP model (SAK 28).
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

static struct nfcs_card_model_a card_id = {
	.sens_res = {0x04, 0x00},
	.sel_res = 0x08,
	.nfcid1 = {0x04, 0x11, 0x22, 0x33},
	.nfcid1_len = 4U,
	.fsci = 5U,
};
static uint8_t card_mem[64] = {[12] = 0xE1, 0x10, 0x06, 0x00, [16] = 0x03, 0x00, 0xFE};
static struct nfcs_card_model card;

static struct {
	struct k_sem sem;
	struct mimc_detect_event ev;
} pub;

static enum mimc_step detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pub.ev = *ev;
	k_sem_give(&pub.sem);
	return MIMC_STEP_STOP;
}

/* An ISO-DEP card that answers every command "not supported": no child of 4A is found. */
static enum nfcs_card_model_action apdu_6d00(void *user, const uint8_t *cmd, size_t cmd_len,
					     uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	ARG_UNUSED(user);
	ARG_UNUSED(cmd);
	ARG_UNUSED(cmd_len);
	ARG_UNUSED(rsp_cap);
	rsp[0] = 0x6DU;
	rsp[1] = 0x00U;
	*rsp_len = 2U;
	return NFCS_CARD_MODEL_SEND;
}

/* A Type 2 card that answers the Plus SL1 label (GET_VERSION, 60h) with a Plus EV1 version frame, as
 * the one of nfcs_mf_plus does: @c plus_probes counts the GET_VERSION commands that reach it.
 */
static uint32_t plus_probes;

static enum nfcs_card_model_action plus_sl1_frame(void *user, const uint8_t *cmd, size_t cmd_len,
						  uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	static const uint8_t version[] = {0x04U, 0x02U, 0x02U, 0x11U, 0x00U, 0x16U, 0x05U};

	ARG_UNUSED(user);
	ARG_UNUSED(rsp_cap);
	if ((cmd_len != 1U) || (cmd[0] != 0x60U)) {
		return NFCS_CARD_MODEL_SILENT;
	}
	plus_probes++;
	(void)memcpy(rsp, version, sizeof(version));
	*rsp_bits = 8U * sizeof(version);
	return NFCS_CARD_MODEL_SEND;
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)mimc_detect_stop(radio);
	(void)nfcs_card_model_remove(radio);
}

ZTEST_SUITE(nfcs_scan_classic, NULL, NULL, NULL, after, NULL);

/* The card in @c card is on the antenna: one detect session, its first event in @c pub.ev. */
static void detect_once(void)
{
	(void)memset(&pub.ev, 0, sizeof(pub.ev));
	pub.ev.err = -EINPROGRESS;
	zassert_ok(k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT));
	zassert_ok(nfcs_card_model_place(radio, &card));
	zassert_ok(mimc_detect_start(radio, detect_cb, NULL));
	zassert_ok(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), "the card was not found");
	zassert_ok(mimc_detect_stop(radio));
	zassert_equal(pub.ev.err, 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_A);
	zassert_equal(pub.ev.uid_len, card_id.nfcid1_len);
	zassert_mem_equal(pub.ev.uid, card_id.nfcid1, card_id.nfcid1_len);
}

static void t2t_with_sak(uint8_t sak)
{
	card_id.sel_res = sak;
	zassert_ok(nfcs_card_model_init_t2t(&card, &card_id, card_mem, sizeof(card_mem), false));
}

/* Fails without the Classic branch of mimc_nfcs_scan_classic(): a SAK 08 card that is no Classic
 * (a Type 2 model that answers a READ, so an Ultralight probe would list it {UL}) is {Classic}.
 */
ZTEST(nfcs_scan_classic, test_a_sak_08_card_silent_to_classic_is_listed_classic)
{
	t2t_with_sak(0x08U);
	detect_once();
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(pub.ev.sak, 0x08U);
}

/* Fails if mimc_nfcs_scan_classic() sends the Plus SL1 GET_VERSION before it returns Classic. */
ZTEST(nfcs_scan_classic, test_a_plus_at_sl1_is_listed_classic_and_asked_nothing)
{
	plus_probes = 0U;
	card_id.sel_res = 0x08U;
	zassert_ok(nfcs_card_model_init_frame(&card, &card_id, plus_sl1_frame, NULL));
	detect_once();
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(plus_probes, 0U, "a GET_VERSION reached the card");
}

/* Fails if the Classic branch tests the SAK by value: the 4K's 18 and the mini's 09 are Classic too. */
ZTEST(nfcs_scan_classic, test_other_classic_saks_are_listed_classic)
{
	static const uint8_t saks[] = {0x09U, 0x18U, 0x19U, 0x88U};

	for (size_t i = 0U; i < ARRAY_SIZE(saks); i++) {
		t2t_with_sak(saks[i]);
		detect_once();
		zassert_equal(pub.ev.n, 1U, "SAK %02x", saks[i]);
		zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_MF_CLASSIC, "SAK %02x", saks[i]);
		zassert_equal(pub.ev.sak, saks[i]);
		(void)nfcs_card_model_remove(radio);
	}
}

/* Fails if a Type 2 card without bit 08 loses its Ultralight probe to the Classic branch. */
ZTEST(nfcs_scan_classic, test_a_sak_without_bit_08_is_not_classic)
{
	t2t_with_sak(0x00U);
	detect_once();
	zassert_equal(pub.ev.n, 1U);
	zassert_not_equal(pub.ev.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
}

/* Fails if Classic does not follow the ISO-DEP matches for a SAK 28 card, or supersedes 4A. */
ZTEST(nfcs_scan_classic, test_a_sak_28_card_is_listed_4a_then_classic)
{
	card_id.sel_res = 0x28U;
	zassert_ok(nfcs_card_model_init_apdu(&card, &card_id, apdu_6d00, NULL));
	detect_once();
	zassert_equal(pub.ev.n, 2U, "n %u", pub.ev.n);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO14443_4A);
	zassert_equal(pub.ev.protocols[1], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(pub.ev.sak, 0x28U);
}

/* Fails if a plain ISO-DEP card (SAK 20) gets a Classic entry. */
ZTEST(nfcs_scan_classic, test_a_sak_20_card_is_not_classic)
{
	card_id.sel_res = 0x20U;
	zassert_ok(nfcs_card_model_init_apdu(&card, &card_id, apdu_6d00, NULL));
	detect_once();
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO14443_4A);
}
