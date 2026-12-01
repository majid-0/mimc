/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A plain ISO/IEC 14443-4A card on the nfc-stack path (mimc_nfcs_emul.c): the stack's APDU card
 * handler hands each command to mimc's 4A listener, which has no application and answers a
 * status word only. The commands reach the handler as the stack's pump gives them (a scripted
 * exchange: nfcs_listen_air.h). Not run here: a session on a radio in listen mode (the case that
 * does is test_listen_session.c).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>

#include "nfcs_listen_air.h"
#include "protocols/mimc_emul.h"
#include "protocols/mimc_protocol_nfcs.h"

static struct mimc_card dev;
static struct nfcs_listen_air air;

static void fill(void)
{
	static const struct iso14443_4a_data id = {
		.iso14443_3a = {.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
				.uid_len = 7U,
				.atqa = {0x44, 0x00},
				.sak = 0x20U},
		.ats = {0x05, 0x75, 0x77, 0x81, 0x02},
		.ats_len = 5U,
	};

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_4A;
	dev.data.iso14443_4a = id;
	(void)memset(&air, 0, sizeof(air));
}

/* Without the 4A row a plain ISO-DEP card has no profile on the stack (-ENOTSUP). */
ZTEST(nfcs_isodep_listen, test_profile_presents_the_model)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_not_null(p);
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_APDU);
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, 7U);
	zassert_mem_equal(p->listen_a->nfcid1, dev.data.iso14443_4a.iso14443_3a.uid, 7U);
	zassert_equal(p->listen_a->sel_res, 0x20U);
	zassert_equal(p->listen_a->sens_res[0], 0x44U);
	zassert_not_null(p->apdu_fn);
}

/* Without the identity checks the stack takes a malformed identity and refuses the start late. */
ZTEST(nfcs_isodep_listen, test_profile_refuses_a_malformed_identity)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	dev.data.iso14443_4a.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.iso14443_4a.iso14443_3a.uid_len = 200U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	fill();
	dev.data.iso14443_4a.iso14443_3a.sak = 0x00U; /* not a Type 4A card */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	fill();
	dev.data.iso14443_4a.ats_len = (uint8_t)(MIMC_EMUL_ATS_MAX + 1U);
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
}

/* Fails without the listener's ATS in the profile: the stack presents TA(1) 00h, not 80h (77 -> 00). */
ZTEST(nfcs_isodep_listen, test_profile_gives_the_stack_the_listeners_ats)
{
	const struct nfcs_ce_profile *p = NULL;
	uint8_t ta1 = 0U;
	const uint8_t *hist = NULL;
	size_t hist_len = 1U;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a);
	zassert_ok(nfcs_ce_ats_of(p, &ta1, &hist, &hist_len));
	zassert_equal(ta1, 0x80U, "stored 77h, presented 80h (106 kbit/s both ways)");
	zassert_equal(hist_len, 0U);
}

/* Fails without the model's historical bytes in the profile ("T1...Tk missing"), or if 16 of them are not refused. */
ZTEST(nfcs_isodep_listen, test_profile_gives_the_historical_bytes)
{
	static const uint8_t ats3[] = {0x08, 0x75, 0x77, 0x81, 0x02, 0x80, 0x73, 0xC0};
	const struct nfcs_ce_profile *p = NULL;
	uint8_t ta1 = 0U;
	const uint8_t *hist = NULL;
	size_t hist_len = 0U;

	fill();
	(void)memcpy(dev.data.iso14443_4a.ats, ats3, sizeof(ats3));
	dev.data.iso14443_4a.ats_len = (uint8_t)sizeof(ats3);
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a);
	zassert_ok(nfcs_ce_ats_of(p, &ta1, &hist, &hist_len));
	zassert_equal(hist_len, 3U);
	zassert_mem_equal(hist, &ats3[5], 3U);

	/* 15 bytes: the most the stack takes; 16: the stack's refusal reaches the caller */
	fill();
	dev.data.iso14443_4a.ats[0] = 20U;
	dev.data.iso14443_4a.ats[1] = 0x75U;
	dev.data.iso14443_4a.ats[2] = 0x77U;
	dev.data.iso14443_4a.ats[3] = 0x81U;
	dev.data.iso14443_4a.ats[4] = 0x02U;
	dev.data.iso14443_4a.ats_len = 20U;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a);
	dev.data.iso14443_4a.ats[0] = 21U;
	dev.data.iso14443_4a.ats_len = 21U;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(nfcs_ce_ats_of(p, &ta1, &hist, &hist_len), -EINVAL,
		      "16 historical bytes: the stack refuses the profile at its start");
}

/* The FSCI the listener presents for a stored one (iso14443_4a_listener.c present_ats()): the stored
 * code, at most 12, and at most the frame the listener is built for.
 */
static uint8_t listener_fsci(uint8_t stored)
{
	const uint8_t ours = mimc_isodep_fsxi_for(
		MIN((uint16_t)CONFIG_MIMC_ISO14443_4A_BLOCK_SIZE, (uint16_t)(CONFIG_MIMC_MAX_FRAME + 2)));

	return MIN(MIN(stored, (uint8_t)MIMC_ISODEP_FSXI_MAX), ours);
}

/* The profile of the card with the stored FSCI @p fsci (T0 of its ATS: 7 in the Y bits). */
static const struct nfcs_ce_profile *profile_with_fsci(uint8_t fsci)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	dev.data.iso14443_4a.ats[1] = (uint8_t)(0x70U | fsci);
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	return p;
}

/* Fails without the FSCI in the profile: the member is 0 (not stated) and the stack announces its
 * own, which a reader of a card stored with FSCI 5 (64 bytes) finds larger (5 stored, 8 sent).
 */
ZTEST(nfcs_isodep_listen, test_profile_states_a_stored_fsci_of_5)
{
	const struct nfcs_ce_profile *p = profile_with_fsci(5U);

	zassert_equal(p->ats->fsci, 5U, "stored FSCI 5 is handed to the stack as 5");
	zassert_equal(nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a), 5U);
}

/* Fails without the FSCI in the profile, or if the host clamps it a second time (the stack announces
 * the smaller of the caller's and its own): 8 is what the listener presents in every build here.
 */
ZTEST(nfcs_isodep_listen, test_profile_states_what_the_listener_presents_for_8)
{
	const struct nfcs_ce_profile *p = profile_with_fsci(8U);

	zassert_equal(listener_fsci(8U), 8U, "the listener takes 256 bytes in every build of this suite");
	zassert_equal(p->ats->fsci, listener_fsci(8U));
	zassert_equal(nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a), 8U);
}

/* Fails if the stored FSCI above what the listener is built for goes to the stack as stored (the
 * listener's clamp is the one the host hands over), or if a code the stack refuses (RFU 13 to 15)
 * is handed over: 12 is the most the stack takes.
 */
ZTEST(nfcs_isodep_listen, test_profile_states_the_listeners_clamp_of_a_large_fsci)
{
	for (uint8_t stored = 9U; stored <= 15U; stored++) {
		const struct nfcs_ce_profile *p = profile_with_fsci(stored);

		zassert_equal(p->ats->fsci, listener_fsci(stored), "stored FSCI %u", stored);
		zassert_true(p->ats->fsci <= NFCS_CE_FSCI_MAX, "stored FSCI %u", stored);
		zassert_equal(nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a), p->ats->fsci);
	}
}

/* Fails if a stored FSCI the stack refuses (0 and 1 are under the 32 bytes of a listener, 2h to Ch
 * are taken) is handed over: 1 is -EINVAL at the start. Not stated is 0, and the stack's own FSCI.
 */
ZTEST(nfcs_isodep_listen, test_profile_states_none_for_an_fsci_a_listener_does_not_announce)
{
	zassert_equal(profile_with_fsci(0U)->ats->fsci, 0U);
	zassert_equal(profile_with_fsci(1U)->ats->fsci, 0U);
	zassert_equal(profile_with_fsci(NFCS_CE_FSCI_MIN)->ats->fsci, NFCS_CE_FSCI_MIN);
	zassert_equal(profile_with_fsci(0U)->ats->fsci, 0U, "after a card that stated one, none");
}

/* Fails if a card without an ATS states an FSCI (it has no T0), or keeps the one of the card before. */
ZTEST(nfcs_isodep_listen, test_profile_of_a_card_without_an_ats_states_no_fsci)
{
	const struct nfcs_ce_profile *p = profile_with_fsci(5U);

	zassert_equal(p->ats->fsci, 5U);
	fill();
	dev.data.iso14443_4a.ats_len = 0U;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(p->ats->fsci, 0U, "no ATS: nothing stated");
	zassert_equal(nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a), 0U);
	fill();
	dev.data.iso14443_4a.ats[0] = 1U; /* TL 1: an ATS of the length byte only */
	dev.data.iso14443_4a.ats_len = 1U;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(p->ats->fsci, 0U, "TL 1: no T0, nothing stated");
}

/* Fails if a card without an ATS no longer starts as before, or a large stored FSCI changes what is handed over beyond its FSCI (TA(1) is the listener's). */
ZTEST(nfcs_isodep_listen, test_profile_without_ats_and_with_a_large_fsci)
{
	const struct nfcs_ce_profile *p = NULL;
	uint8_t ta1 = 0xFFU;
	const uint8_t *hist = NULL;
	size_t hist_len = 1U;

	fill();
	dev.data.iso14443_4a.ats_len = 0U;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a);
	zassert_ok(nfcs_ce_ats_of(p, &ta1, &hist, &hist_len));
	zassert_equal(ta1, 0U);
	zassert_equal(hist_len, 0U);

	fill();
	dev.data.iso14443_4a.ats[1] = 0x78U; /* FSCI 8: 256 bytes, more than the stack's card takes */
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	nfcs_listen_air_expect_ats(p, &dev.data.iso14443_4a);
	zassert_ok(nfcs_ce_ats_of(p, &ta1, &hist, &hist_len));
	zassert_equal(ta1, 0x80U);
}

/* Without the handler the listener never sees the command: no answer (the stub is silent), or
 * not the status words of a card with no application.
 */
ZTEST(nfcs_isodep_listen, test_handler_answers_as_the_listener_does)
{
	const struct nfcs_ce_profile *p = NULL;
	const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00, 0x02, 0xAA, 0xBB, 0x00};
	const uint8_t other[] = {0x00, 0xB0, 0x00, 0x00, 0x00};
	uint8_t rsp[CONFIG_NFC_STACK_CE_APDU_MAX];

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	air.profile = p;
	zassert_equal(nfcs_listen_air_cmd(&air, select, sizeof(select), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[0], 0x6AU);
	zassert_equal(rsp[1], 0x82U);
	zassert_equal(nfcs_listen_air_cmd(&air, other, sizeof(other), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[0], 0x6DU);
	zassert_equal(rsp[1], 0x00U);
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a plain card cannot be written");
}

/* One command to the plain card's handler and the two bytes it answers. */
static void expect_sw(const struct nfcs_ce_profile *p, const uint8_t *cmd, size_t n, uint8_t sw1,
		      uint8_t sw2)
{
	uint8_t rsp[CONFIG_NFC_STACK_CE_APDU_MAX];

	air.profile = p;
	zassert_equal(nfcs_listen_air_cmd(&air, cmd, n, rsp, sizeof(rsp)), 2U, "command %02x", cmd[0]);
	zassert_equal(rsp[0], sw1, "command %02x %02x", cmd[0], (n > 1U) ? cmd[1] : 0U);
	zassert_equal(rsp[1], sw2);
}

/* Without the INS check at the second byte a SELECT is looked for elsewhere, and without the
 * SELECT rule a CLA, P1 or data other than the first one tried gets the wrong word.
 */
ZTEST(nfcs_isodep_listen, test_select_is_6a82_whatever_the_cla_and_data)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	expect_sw(p, ((const uint8_t[]){0x00, 0xA4, 0x04, 0x00}), 4U, 0x6A, 0x82);
	expect_sw(p, ((const uint8_t[]){0x00, 0xA4, 0x04, 0x00, 0x02, 0x3F, 0x00}), 7U, 0x6A, 0x82);
	expect_sw(p, ((const uint8_t[]){0x80, 0xA4, 0x00, 0x00}), 4U, 0x6A, 0x82);
	/* A4 at the first byte is not a SELECT */
	expect_sw(p, ((const uint8_t[]){0xA4, 0x00, 0x00, 0x00}), 4U, 0x6D, 0x00);
}

/* Without the rule for every other command, or for a command shorter than CLA INS, the card
 * answers nothing or the wrong word.
 */
ZTEST(nfcs_isodep_listen, test_other_commands_are_6d00_even_when_short)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	expect_sw(p, ((const uint8_t[]){0x00, 0xB0, 0x00, 0x00}), 4U, 0x6D, 0x00);
	expect_sw(p, ((const uint8_t[]){0x80, 0xAE, 0x00, 0x00}), 4U, 0x6D, 0x00);
	expect_sw(p, ((const uint8_t[]){0x00, 0xA3}), 2U, 0x6D, 0x00);
	expect_sw(p, ((const uint8_t[]){0x00}), 1U, 0x6D, 0x00);
}

/* Without the activation event the listener does not start afresh: a session the reader left (the
 * stack's deactivation, the field gone) leaves its state to the next reader. A plain card has
 * none, so the case is the events themselves: each one reaches the dispatch and none changes the
 * answer.
 */
ZTEST(nfcs_isodep_listen, test_events_reach_the_listener_and_keep_the_card)
{
	const struct nfcs_ce_profile *p = NULL;
	const uint8_t other[] = {0x00, 0xB0, 0x00, 0x00, 0x00};
	const enum nfcs_event_type seq[] = {NFCS_EVT_FIELD, NFCS_EVT_CE_ACTIVATED,
					    NFCS_EVT_CE_DEACTIVATED, NFCS_EVT_FIELD};
	uint8_t rsp[CONFIG_NFC_STACK_CE_APDU_MAX];

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	air.profile = p;
	for (size_t i = 0U; i < ARRAY_SIZE(seq); i++) {
		struct nfcs_event ev = {.type = seq[i], .field_present = (i == 0U)};

		mimc_nfcs_listen_event(&dev, &ev);
		zassert_equal(nfcs_listen_air_cmd(&air, other, sizeof(other), rsp, sizeof(rsp)), 2U,
			      "after event %u", (unsigned int)i);
		zassert_equal(rsp[0], 0x6DU);
	}
}

/* The profile of the card whose ATS states TB(1) @p tb1 (fill()'s ATS: 05 75 77 TB(1) 02). */
static const struct nfcs_ce_profile *profile_with_tb1(uint8_t tb1)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	dev.data.iso14443_4a.ats[3] = tb1;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	return p;
}

/* Fails without the TB(1) in the profile: the member is 0 (not stated) and the stack presents its
 * own, FWI 8 and SFGI 0, for a card stored with 81 (R-4: the SFGI lost). mimc states it as stored;
 * the raise of a low FWI to the radio's floor is the stack's, not mimc's.
 */
ZTEST(nfcs_isodep_listen, test_profile_states_the_stored_tb1)
{
	zassert_equal(profile_with_tb1(0x81U)->ats->tb1, 0x81U);
	zassert_equal(profile_with_tb1(0x70U)->ats->tb1, 0x70U, "mimc does not raise the FWI");
	zassert_equal(profile_with_tb1(0x08U)->ats->tb1, 0x08U);
	zassert_equal(nfcs_listen_air_expect_ats(profile_with_tb1(0x41U), &dev.data.iso14443_4a), 5U);
}

/* Fails if a nibble above 8 goes to the stack as stored: FWI or SFGI 9 to 15 is -EINVAL at
 * nfcs_start() (FWI_T4AT,MAX and SFGI_T4AT,MAX are 8; 15 is RFU), and card files with FWI 9 to 14
 * exist. Each such nibble is stated as 8, the other one as stored.
 */
ZTEST(nfcs_isodep_listen, test_profile_caps_each_tb1_nibble_at_8)
{
	zassert_equal(profile_with_tb1(0xE1U)->ats->tb1, 0x81U, "FWI 14");
	zassert_equal(profile_with_tb1(0x91U)->ats->tb1, 0x81U, "FWI 9");
	zassert_equal(profile_with_tb1(0xF0U)->ats->tb1, 0x80U, "FWI 15 (RFU)");
	zassert_equal(profile_with_tb1(0x5AU)->ats->tb1, 0x58U, "SFGI 10");
	zassert_equal(profile_with_tb1(0xFFU)->ats->tb1, 0x88U, "both 15");
	zassert_equal(profile_with_tb1(0x88U)->ats->tb1, 0x88U);
}

/* Fails if a card whose ATS has no TB(1), or no ATS, states one, or keeps the one of the card before. */
ZTEST(nfcs_isodep_listen, test_profile_of_a_card_without_tb1_states_none)
{
	static const uint8_t no_tb1[] = {0x04, 0x55, 0x77, 0x02}; /* TA(1) and TC(1) only */
	const struct nfcs_ce_profile *p = profile_with_tb1(0x81U);

	zassert_equal(p->ats->tb1, 0x81U);
	fill();
	(void)memcpy(dev.data.iso14443_4a.ats, no_tb1, sizeof(no_tb1));
	dev.data.iso14443_4a.ats_len = (uint8_t)sizeof(no_tb1);
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(p->ats->tb1, 0U, "no TB(1): nothing stated");
	(void)profile_with_tb1(0x81U);
	dev.data.iso14443_4a.ats_len = 0U;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(p->ats->tb1, 0U, "no ATS: nothing stated");
}

ZTEST_SUITE(nfcs_isodep_listen, NULL, NULL, NULL, NULL, NULL);
