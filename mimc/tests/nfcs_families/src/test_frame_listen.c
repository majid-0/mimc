/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A bare ISO/IEC 14443-3A card on the nfc-stack path (mimc_nfcs_emul.c): the stack's frame card
 * handler hands each frame to mimc's 3A listener, which holds an identity and no application, so
 * it answers none. The frames reach the handler as the stack's pump gives them (a scripted
 * exchange: nfcs_listen_air.h). The whole session, on the NFCT model, is test_listen_session.c.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>

#include "nfcs_listen_air.h"
#include "protocols/mimc_protocol_nfcs.h"

static struct mimc_card dev;
static struct nfcs_listen_air air;

static void fill(void)
{
	static const struct iso14443_3a_data id = {
		.uid = {0x08, 0xAA, 0xBB, 0xCC},
		.uid_len = 4U,
		.atqa = {0x04, 0x00},
		.sak = 0x00U,
	};

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	dev.data.iso14443_3a = id;
	(void)memset(&air, 0, sizeof(air));
}

/* Fails without the 3A row: no profile (-ENOTSUP); or with the APDU kind or a SEL_RES of the
 * stack's: the reader would find a different card than the model.
 */
ZTEST(nfcs_frame_listen, test_profile_presents_the_model)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_not_null(p);
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, 4U);
	zassert_mem_equal(p->listen_a->nfcid1, dev.data.iso14443_3a.uid, 4U);
	zassert_equal(p->listen_a->sel_res, 0x00U);
	zassert_equal(p->listen_a->sens_res[0], 0x04U);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if mimc_nfcs_emul.c hands the stored UID-size bits (b8 and b7 of SENS_RES byte 1) over
 * instead of the ones of the UID's length, changes another bit of the ATQA, or writes the model.
 */
ZTEST(nfcs_frame_listen, test_the_uid_size_bits_follow_the_uid)
{
	static const struct {
		uint8_t uid_len;
		uint8_t stored[2];
		uint8_t presented;
	} rows[] = {
		{7U, {0x04U, 0x00U}, 0x44U},  /* the bits of a 4-byte card */
		{10U, {0x44U, 0x00U}, 0x84U}, /* the bits of a 7-byte card */
		{4U, {0x84U, 0x03U}, 0x04U},  /* the bits of a 10-byte card, a platform value */
		{4U, {0xC4U, 0x00U}, 0x04U},  /* the RFU size */
		{4U, {0x04U, 0x00U}, 0x04U},  /* these three agree: as stored */
		{7U, {0x44U, 0x03U}, 0x44U},
		{10U, {0x84U, 0x00U}, 0x84U},
	};

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		const struct nfcs_ce_profile *p = NULL;
		struct iso14443_3a_data *a = &dev.data.iso14443_3a;

		fill();
		a->uid_len = rows[i].uid_len;
		(void)memcpy(a->atqa, rows[i].stored, sizeof(a->atqa));
		zassert_ok(mimc_nfcs_listen_profile(&dev, &p), "row %zu", i);
		zassert_equal(p->listen_a->sens_res[0], rows[i].presented, "row %zu: %02x", i,
			      p->listen_a->sens_res[0]);
		zassert_equal(p->listen_a->sens_res[1], rows[i].stored[1], "row %zu", i);
		mimc_nfcs_listen_stopped(&dev);
		zassert_mem_equal(a->atqa, rows[i].stored, sizeof(a->atqa), "row %zu: the model", i);
	}
}

/* Fails if an identity the stack cannot present is taken (the refusal comes late, at the start),
 * or a card that names ISO-DEP is hosted as a frame card (its RATS would reach the 3A listener).
 */
ZTEST(nfcs_frame_listen, test_profile_refuses_a_malformed_identity)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	dev.data.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	fill();
	dev.data.iso14443_3a.sak = 0x20U; /* a Type 4A card: the APDU profile's, not this one */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
}

/* Fails if a bare card answers a command (it has no application) or stays selected after one:
 * a frame it does not know sends it back to idle, as a real tag.
 */
ZTEST(nfcs_frame_listen, test_a_command_is_left_unanswered_and_sends_the_card_to_idle)
{
	const struct nfcs_ce_profile *p = NULL;
	const uint8_t command[] = {0x30U, 0x00U};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0xFFU;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	air.profile = p;
	zassert_equal(nfcs_listen_air_frame(&air, command, sizeof(command), rsp, sizeof(rsp), &bits),
		      NFCS_CE_GO_IDLE);
	zassert_equal(bits, 0U);
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a bare card cannot be written");
}

/* Fails if an HLTA that reaches the handler is answered or ignored: the card sleeps. */
ZTEST(nfcs_frame_listen, test_halt_is_the_profiles_sleep)
{
	const struct nfcs_ce_profile *p = NULL;
	const uint8_t hlta[] = {0x50U, 0x00U};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0xFFU;
	struct nfcs_event ev = {.type = NFCS_EVT_CE_ACTIVATED};

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	air.profile = p;
	mimc_nfcs_listen_event(&dev, &ev);
	zassert_equal(nfcs_listen_air_frame(&air, hlta, sizeof(hlta), rsp, sizeof(rsp), &bits),
		      NFCS_CE_GO_SLEEP);
	zassert_equal(bits, 0U);
	mimc_nfcs_listen_stopped(&dev);
}

ZTEST_SUITE(nfcs_frame_listen, NULL, NULL, NULL, NULL, NULL);
