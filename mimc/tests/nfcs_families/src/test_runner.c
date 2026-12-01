/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The session runner (l3/mimc_run.h) on zephyr-nfc-stack's emulated ST25R3916B with a Type 2
 * card model on its antenna (a second one beside it where a case says so): a job with on_choose
 * gets the targets of a poll before any is activated and picks one (or none, or ends the
 * session), a job without it gets the target the stack activated itself.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/test/card_model.h>
#include <nfc_stack/types.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/protocols/aliro.h>
#include <mimc/protocols/emv.h>
#include <mimc/protocols/iso14443_3b.h>
#include <mimc/protocols/iso15693_3.h>
#include <mimc/protocols/slix.h>

#include "l3/mimc_run.h"
#include "vcard.h"

#define WAIT_MS 5000

static const struct device *const radio = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));

static const struct nfcs_card_model_a card_id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x00,
	.nfcid1 = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
	.nfcid1_len = 7U,
};
static uint8_t card_mem[64] = {[12] = 0xE1, 0x10, 0x06, 0x00, [16] = 0x03, 0x00, 0xFE};
static struct nfcs_card_model card;

/* A second card, for the cases with two candidates in one field. */
static const struct nfcs_card_model_a card2_id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x00,
	.nfcid1 = {0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6},
	.nfcid1_len = 7U,
};
static uint8_t card2_mem[64] = {[12] = 0xE1, 0x10, 0x06, 0x00, [16] = 0x03, 0x00, 0xFE};
static struct nfcs_card_model card2;

enum pick {
	PICK_FIRST,  /* *index = 0 */
	PICK_SECOND, /* *index = 1, when the poll found two */
	PICK_NONE,   /* *index left at n */
	PICK_STOP,   /* MIMC_STEP_STOP */
};

static struct {
	enum pick pick;
	struct k_sem choose_sem;
	struct k_sem target_sem;
	atomic_t chooses;
	atomic_t targets;
	atomic_t ends;
	int end_err;
	size_t n;
	size_t total;
	uint8_t cand_id[NFCS_TARGET_ID_MAX];
	uint8_t cand_id_len;
	uint8_t cand1_id[NFCS_TARGET_ID_MAX]; /* the second candidate, when there is one */
	uint8_t cand1_id_len;
	uint8_t target_id[NFCS_TARGET_ID_MAX];
	uint8_t target_id_len;
} rec;

static enum mimc_step on_choose(const struct nfcs_candidate *cands, size_t n, size_t total,
				size_t *index, enum nfcs_protocol *protocol, void *ctx)
{
	ARG_UNUSED(protocol);
	ARG_UNUSED(ctx);
	rec.n = n;
	rec.total = total;
	if (n > 0U) {
		rec.cand_id_len = cands[0].id_len;
		(void)memcpy(rec.cand_id, cands[0].id, sizeof(rec.cand_id));
	}
	if (n > 1U) {
		rec.cand1_id_len = cands[1].id_len;
		(void)memcpy(rec.cand1_id, cands[1].id, sizeof(rec.cand1_id));
	}
	if (rec.pick == PICK_FIRST) {
		*index = 0U;
	} else if ((rec.pick == PICK_SECOND) && (n > 1U)) {
		*index = 1U;
	}
	(void)atomic_inc(&rec.chooses);
	k_sem_give(&rec.choose_sem);
	return (rec.pick == PICK_STOP) ? MIMC_STEP_STOP : MIMC_STEP_CONTINUE;
}

static enum mimc_step on_target(struct nfcs_stack *stack, const struct nfcs_target *target,
				void *ctx)
{
	ARG_UNUSED(stack);
	ARG_UNUSED(ctx);
	rec.target_id_len = target->id_len;
	(void)memcpy(rec.target_id, target->id, sizeof(rec.target_id));
	(void)atomic_inc(&rec.targets);
	k_sem_give(&rec.target_sem);
	return MIMC_STEP_STOP;
}

static void on_end(int err, void *ctx)
{
	ARG_UNUSED(ctx);
	rec.end_err = err;
	(void)atomic_inc(&rec.ends);
}

static const struct mimc_run_job choose_job = {
	.on_target = on_target,
	.on_choose = on_choose,
	.on_end = on_end,
};

static const struct mimc_run_job plain_job = {
	.on_target = on_target,
	.on_end = on_end,
};

/* A job that holds inside on_target until the test lets it go, so that mimc_run_stop() is
 * called while the job is still running and its STOP then races the stop.
 */
static struct k_sem hold_entered;
static struct k_sem hold_release;

static void hold_release_fn(struct k_timer *timer)
{
	ARG_UNUSED(timer);
	k_sem_give(&hold_release);
}

static K_TIMER_DEFINE(hold_timer, hold_release_fn, NULL);

static enum mimc_step on_target_hold(struct nfcs_stack *stack, const struct nfcs_target *target,
				     void *ctx)
{
	ARG_UNUSED(stack);
	ARG_UNUSED(target);
	ARG_UNUSED(ctx);
	k_sem_give(&hold_entered);
	(void)k_sem_take(&hold_release, K_MSEC(WAIT_MS));
	(void)atomic_inc(&rec.targets);
	return MIMC_STEP_STOP;
}

static const struct mimc_run_job hold_job = {
	.on_target = on_target_hold,
	.on_end = on_end,
};

static void *suite_setup(void)
{
	zassert_true(device_is_ready(radio));
	return NULL;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&rec, 0, sizeof(rec));
	(void)k_sem_init(&rec.choose_sem, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&rec.target_sem, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&hold_entered, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&hold_release, 0U, K_SEM_MAX_LIMIT);
	zassert_equal(nfcs_card_model_init_t2t(&card, &card_id, card_mem, sizeof(card_mem), false),
		      0);
	zassert_equal(nfcs_card_model_place(radio, &card), 0);
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	k_timer_stop(&hold_timer);
	(void)mimc_poller_stop(radio);
	(void)mimc_detect_stop(radio);
	(void)mimc_run_stop(radio);
	(void)nfcs_card_model_remove(radio);
}

ZTEST_SUITE(mimc_runner, NULL, suite_setup, before, after, NULL);

/* Fails if the runner polls with flags 0 (on_choose is never called), or hands the job a
 * candidate other than the one chosen.
 */
ZTEST(mimc_runner, test_choose_then_target)
{
	rec.pick = PICK_FIRST;
	zassert_equal(mimc_run_start(radio, &choose_job), 0);
	zassert_equal(k_sem_take(&rec.choose_sem, K_MSEC(WAIT_MS)), 0, "on_choose not called");
	zassert_equal(k_sem_take(&rec.target_sem, K_MSEC(WAIT_MS)), 0, "on_target not called");
	zassert_equal(rec.n, 1U);
	zassert_equal(rec.total, 1U);
	zassert_equal(rec.cand_id_len, card_id.nfcid1_len);
	zassert_mem_equal(rec.cand_id, card_id.nfcid1, card_id.nfcid1_len);
	zassert_equal(rec.target_id_len, card_id.nfcid1_len);
	zassert_mem_equal(rec.target_id, card_id.nfcid1, card_id.nfcid1_len);
	zassert_equal(mimc_run_stop(radio), 0);
	zassert_equal(atomic_get(&rec.ends), 0, "STOP from on_target must not call on_end");
}

/* Fails if an index left at n activates a candidate, or ends the session instead of
 * polling again.
 */
ZTEST(mimc_runner, test_no_choice_polls_again)
{
	rec.pick = PICK_NONE;
	zassert_equal(mimc_run_start(radio, &choose_job), 0);
	zassert_equal(k_sem_take(&rec.choose_sem, K_MSEC(WAIT_MS)), 0, "no first on_choose");
	zassert_equal(k_sem_take(&rec.choose_sem, K_MSEC(WAIT_MS)), 0, "no second on_choose");
	zassert_equal(mimc_run_stop(radio), 0);
	zassert_equal(atomic_get(&rec.targets), 0, "a target was activated");
	zassert_equal(atomic_get(&rec.ends), 1);
	zassert_equal(rec.end_err, -ECANCELED);
}

/* Fails if STOP from on_choose is not an end of the session without on_end, or activates. */
ZTEST(mimc_runner, test_choose_stop)
{
	rec.pick = PICK_STOP;
	zassert_equal(mimc_run_start(radio, &choose_job), 0);
	zassert_equal(k_sem_take(&rec.choose_sem, K_MSEC(WAIT_MS)), 0, "on_choose not called");
	zassert_equal(mimc_run_stop(radio), 0);
	zassert_equal(atomic_get(&rec.chooses), 1, "polled again after STOP");
	zassert_equal(atomic_get(&rec.targets), 0);
	zassert_equal(atomic_get(&rec.ends), 0);
}

/* Fails if a job's STOP that overlaps mimc_run_stop() is reported as -ECANCELED through
 * on_end: the job ended the session itself, so on_end is not called (mimc_run.h).
 */
ZTEST(mimc_runner, test_job_stop_racing_run_stop_gives_no_on_end)
{
	zassert_equal(mimc_run_start(radio, &hold_job), 0);
	zassert_equal(k_sem_take(&hold_entered, K_MSEC(WAIT_MS)), 0, "on_target not called");
	/* The job returns STOP 200 ms from now, after mimc_run_stop() has set its stop. */
	k_timer_start(&hold_timer, K_MSEC(200), K_NO_WAIT);
	zassert_equal(mimc_run_stop(radio), 0);
	zassert_equal(atomic_get(&rec.targets), 1, "the job did not return");
	zassert_equal(atomic_get(&rec.ends), 0, "on_end called after the job's own STOP");
}

/* Fails if a job without on_choose no longer gets the stack's own activation. */
ZTEST(mimc_runner, test_without_choose_gets_target)
{
	zassert_equal(mimc_run_start(radio, &plain_job), 0);
	zassert_equal(k_sem_take(&rec.target_sem, K_MSEC(WAIT_MS)), 0, "on_target not called");
	zassert_equal(atomic_get(&rec.chooses), 0);
	zassert_equal(rec.target_id_len, card_id.nfcid1_len);
	zassert_mem_equal(rec.target_id, card_id.nfcid1, card_id.nfcid1_len);
	zassert_equal(mimc_run_stop(radio), 0);
	zassert_equal(atomic_get(&rec.ends), 0);
}

/* ---- the radio's capabilities (mimc_radio.h) ---- */

/* Fails if mimc_radio_caps() is still -ENOTSUP on a radio of the stack, or fills the poll
 * levels, the caller-parity feature, a frame size or the listen techs other than what the
 * ST25R3916B states (poll at the frame-exchange tier on all four technologies, caller parity
 * in poll, listen on NFC-A at the RF tier and on NFC-F only with the stack's NFC-F listen option,
 * no caller parity in listen, no NFC-B or NFC-V listen).
 */
ZTEST(mimc_runner, test_radio_caps_from_the_stack)
{
	struct mimc_radio_caps caps;

	(void)memset(&caps, 0xA5, sizeof(caps));
	zassert_equal(mimc_radio_caps(radio, &caps), 0);
	for (uint8_t t = 0U; t < (uint8_t)MIMC_TECH_COUNT; t++) {
		zassert_equal(caps.poll[t], MIMC_LEVEL_RAW, "poll level of tech %u", t);
	}
	zassert_equal(caps.listen[MIMC_TECH_A], MIMC_LEVEL_RAW);
	zassert_equal(caps.listen[MIMC_TECH_B], 0U);
	zassert_equal(caps.listen[MIMC_TECH_F],
		      IS_ENABLED(CONFIG_NFC_STACK_ST25R3916_LISTEN_F) ? MIMC_LEVEL_RAW : 0U);
	zassert_equal(caps.listen[MIMC_TECH_V], 0U);
	zassert_true((caps.features & MIMC_RADIO_F_RAW_CUSTOM_PARITY) != 0U);
	zassert_true((caps.features & MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY) == 0U);
	zassert_true(caps.max_frame > 0U);
	zassert_equal(mimc_radio_caps(NULL, &caps), -EINVAL);
	zassert_equal(mimc_radio_caps(radio, NULL), -EINVAL);
}

/* ---- the public list and the choice by identifier (mimc_detect.h) ---- */

static struct {
	struct k_sem sem;
	atomic_t events;
	struct mimc_detect_list list;
	struct mimc_detect_event ev;
} pub;

static enum mimc_step list_cb(const struct mimc_detect_list *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pub.list = *ev;
	(void)atomic_inc(&pub.events);
	k_sem_give(&pub.sem);
	return MIMC_STEP_STOP;
}

static enum mimc_step detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pub.ev = *ev;
	(void)atomic_inc(&pub.events);
	k_sem_give(&pub.sem);
	return MIMC_STEP_STOP;
}

/* Fails if the list lacks the card's NFCID1, ATQA, SAK or tech, or its guess is not the Type 2
 * family (Ultralight when built).
 */
ZTEST(mimc_runner, test_list_start_lists_the_card)
{
	const uint8_t guess = (mimc_protocol_name(MIMC_PROTOCOL_MF_ULTRALIGHT) != NULL)
				      ? MIMC_PROTOCOL_MF_ULTRALIGHT
				      : MIMC_PROTOCOL_ISO14443_3A;

	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	zassert_equal(mimc_detect_list_start(radio, list_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "no list");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.list.err, 0);
	zassert_equal(pub.list.n, 1U);
	zassert_equal(pub.list.total, 1U);
	zassert_equal(pub.list.cards[0].uid_len, card_id.nfcid1_len);
	zassert_mem_equal(pub.list.cards[0].uid, card_id.nfcid1, card_id.nfcid1_len);
	zassert_equal(pub.list.cards[0].tech, MIMC_TECH_A);
	zassert_equal(pub.list.cards[0].atqa[0], card_id.sens_res[0]);
	zassert_equal(pub.list.cards[0].atqa[1], card_id.sens_res[1]);
	zassert_equal(pub.list.cards[0].sak, card_id.sel_res);
	zassert_equal(pub.list.cards[0].protocol, guess);
}

/* Fails if the scan reports a card whose identifier is not the one asked for. */
ZTEST(mimc_runner, test_start_uid_other_card_reports_nothing)
{
	uint8_t other[sizeof(card_id.nfcid1)];

	(void)memcpy(other, card_id.nfcid1, sizeof(other));
	other[6] ^= 0x01U;
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	zassert_equal(mimc_detect_start_uid(radio, other, card_id.nfcid1_len, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(1000)), -EAGAIN, "another card was reported");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(atomic_get(&pub.events), 0);
}

/* Fails if the card with the identifier asked for is not activated and scanned. */
ZTEST(mimc_runner, test_start_uid_the_card_is_reported)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	zassert_equal(mimc_detect_start_uid(radio, card_id.nfcid1, card_id.nfcid1_len, detect_cb,
					    NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the card was not reported");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.err, 0);
	zassert_true(pub.ev.n >= 1U);
	zassert_equal(pub.ev.uid_len, card_id.nfcid1_len);
	zassert_mem_equal(pub.ev.uid, card_id.nfcid1, card_id.nfcid1_len);
}

/* Fails if an identifier of no length, or too long, or none is accepted. */
ZTEST(mimc_runner, test_start_uid_arguments)
{
	zassert_equal(mimc_detect_start_uid(radio, NULL, 4U, detect_cb, NULL), -EINVAL);
	zassert_equal(mimc_detect_start_uid(radio, card_id.nfcid1, 0U, detect_cb, NULL), -EINVAL);
	zassert_equal(mimc_detect_start_uid(radio, card_id.nfcid1, 11U, detect_cb, NULL), -EINVAL);
}

/* ---- two candidates in one field (nfcs_card_model_add(): several cards on one antenna) ---- */

static void add_second_card(void)
{
	zassert_equal(nfcs_card_model_init_t2t(&card2, &card2_id, card2_mem, sizeof(card2_mem),
					       false), 0);
	zassert_equal(nfcs_card_model_add(radio, &card2), 0);
}

/* The two ids are the two cards' NFCID1, in either order. */
static bool is_the_two_cards(const uint8_t *id_a, const uint8_t *id_b)
{
	const size_t len = card_id.nfcid1_len;
	const bool a_is_1 = (memcmp(id_a, card_id.nfcid1, len) == 0);
	const bool a_is_2 = (memcmp(id_a, card2_id.nfcid1, len) == 0);
	const bool b_is_1 = (memcmp(id_b, card_id.nfcid1, len) == 0);
	const bool b_is_2 = (memcmp(id_b, card2_id.nfcid1, len) == 0);

	return (a_is_1 && b_is_2) || (a_is_2 && b_is_1);
}

/* Fails if the runner hands on_choose fewer than the two cards of the field (n, total), or
 * activates another candidate than the one the job named by index 1.
 */
ZTEST(mimc_runner, test_the_job_picks_the_second_of_two_candidates)
{
	add_second_card();
	rec.pick = PICK_SECOND;
	zassert_equal(mimc_run_start(radio, &choose_job), 0);
	zassert_equal(k_sem_take(&rec.choose_sem, K_MSEC(WAIT_MS)), 0, "on_choose not called");
	zassert_equal(k_sem_take(&rec.target_sem, K_MSEC(WAIT_MS)), 0, "on_target not called");
	zassert_equal(rec.n, 2U);
	zassert_equal(rec.total, 2U);
	zassert_equal(rec.cand_id_len, card_id.nfcid1_len);
	zassert_equal(rec.cand1_id_len, card_id.nfcid1_len);
	zassert_true(is_the_two_cards(rec.cand_id, rec.cand1_id), "candidates are not the two cards");
	zassert_equal(rec.target_id_len, rec.cand1_id_len);
	zassert_mem_equal(rec.target_id, rec.cand1_id, rec.cand1_id_len);
	zassert_true(memcmp(rec.target_id, rec.cand_id, rec.cand_id_len) != 0,
		     "the first candidate was activated");
	zassert_equal(mimc_run_stop(radio), 0);
	zassert_equal(atomic_get(&rec.ends), 0);
}

/* Fails if the public list of a field with two cards holds fewer than both, or a total other
 * than two.
 */
ZTEST(mimc_runner, test_list_start_lists_both_cards_of_the_field)
{
	add_second_card();
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	zassert_equal(mimc_detect_list_start(radio, list_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "no list");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.list.err, 0);
	zassert_equal(pub.list.n, 2U);
	zassert_equal(pub.list.total, 2U);
	zassert_equal(pub.list.cards[0].uid_len, card_id.nfcid1_len);
	zassert_equal(pub.list.cards[1].uid_len, card_id.nfcid1_len);
	zassert_true(is_the_two_cards(pub.list.cards[0].uid, pub.list.cards[1].uid),
		     "the list is not the two cards");
}

/* Fails if the scan of a field with two cards reports the first candidate when the identifier
 * names the other, in either order.
 */
ZTEST(mimc_runner, test_start_uid_picks_either_card_of_the_field)
{
	const uint8_t *const asked[] = {card2_id.nfcid1, card_id.nfcid1};

	add_second_card();
	for (size_t i = 0U; i < ARRAY_SIZE(asked); i++) {
		(void)memset(&pub, 0, sizeof(pub));
		(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
		zassert_equal(mimc_detect_start_uid(radio, asked[i], card_id.nfcid1_len, detect_cb,
						    NULL), 0);
		zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "card %u not reported",
			      (unsigned int)i);
		zassert_equal(mimc_detect_stop(radio), 0);
		zassert_equal(pub.ev.err, 0);
		zassert_equal(pub.ev.uid_len, card_id.nfcid1_len);
		zassert_mem_equal(pub.ev.uid, asked[i], card_id.nfcid1_len);
	}
}

/* ---- NFC-B cards through the runner (CONFIG_NFC_STACK_POLL_B: mimc_nfcs_poll_techs()) ---- */

static const struct nfcs_card_model_b b_id = {
	.nfcid0 = {0x11, 0x22, 0x33, 0x44},
	.app = {0xA1, 0xA2, 0xA3, 0xA4},
	.afi = 0x00,
	.slot = 1U,
	.fsci = 5U,
	.fwi = 7U,
};
static struct nfcs_card_model b_card;

/* A B card without ISO-DEP: it answers no frame. */
static enum nfcs_card_model_action b_silent(void *user, const uint8_t *cmd, size_t cmd_len,
					    uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	ARG_UNUSED(user);
	ARG_UNUSED(cmd);
	ARG_UNUSED(cmd_len);
	ARG_UNUSED(rsp);
	ARG_UNUSED(rsp_cap);
	ARG_UNUSED(rsp_bits);
	return NFCS_CARD_MODEL_SILENT;
}

/* An ISO-DEP B card: it answers every command with 90 00. */
static enum nfcs_card_model_action b_ok(void *user, const uint8_t *cmd, size_t cmd_len,
					uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	ARG_UNUSED(user);
	ARG_UNUSED(cmd);
	ARG_UNUSED(cmd_len);
	if (rsp_cap < 2U) {
		return NFCS_CARD_MODEL_SILENT;
	}
	rsp[0] = 0x90U;
	rsp[1] = 0x00U;
	*rsp_len = 2U;
	return NFCS_CARD_MODEL_SEND;
}

static struct {
	struct k_sem sem;
	atomic_t events;
	enum mimc_poller_event_type type;
	int err;
} pol;

static struct mimc_card pol_dev;

static enum mimc_step poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pol.type = ev->type;
	pol.err = ev->err;
	(void)atomic_inc(&pol.events);
	k_sem_give(&pol.sem);
	return MIMC_STEP_STOP;
}

static void place_b(bool iso_dep)
{
	if (iso_dep) {
		zassert_ok(nfcs_card_model_init_b_apdu(&b_card, &b_id, b_ok, NULL));
	} else {
		zassert_ok(nfcs_card_model_init_b_frame(&b_card, &b_id, b_silent, NULL));
	}
	zassert_ok(nfcs_card_model_place(radio, &b_card));
}

/* Fails if the runner polls NFC-A only (the B card is never found), or the detect event of a B
 * target says tech A or lists a 3A protocol.
 */
ZTEST(mimc_runner, test_detect_finds_an_nfc_b_card)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_b(false);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the B card was not found");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.err, 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_B);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO14443_3B);
	zassert_equal(pub.ev.uid_len, 4U);
	zassert_mem_equal(pub.ev.uid, b_id.nfcid0, 4U);
}

/* Fails if an ISO-DEP B card is not reported as ISO 14443-4B (the child supersedes 3B). */
ZTEST(mimc_runner, test_detect_lists_an_iso_dep_b_card_as_4b)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_b(true);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the B card was not found");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_B);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO14443_4B);
}

/* Fails if a poller session for 3B does not reach the 3B read on the runner's target. */
ZTEST(mimc_runner, test_poller_reads_an_nfc_b_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_b(false);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ISO14443_3B, &pol_dev, NULL, 0U,
					poller_cb, NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), 0, "no event");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_ISO14443_3B);
	zassert_mem_equal(pol_dev.data.iso14443_3b.pupi, b_id.nfcid0, 4U);
	zassert_mem_equal(pol_dev.data.iso14443_3b.app_data, b_id.app, 4U);
}

/* Fails if a 3A poller reads an NFC-B target (it would report an empty NFC-A identity). */
ZTEST(mimc_runner, test_a_poller_does_not_read_an_nfc_b_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_b(false);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ISO14443_3A, &pol_dev, NULL, 0U,
					poller_cb, NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(1500)), -EAGAIN, "a B card was read as 3A");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_ABORTED);
}

/* ---- NFC-V cards (CONFIG_NFC_STACK_POLL_V) ---- */

#define V_BLOCKS 80U
#define V_BS     4U

/* Model order, E0 first: a plain ISO 15693 card and a SLIX2. */
static const uint8_t uid_v[ISO15693_3_UID_LEN] = {0xE0, 0x07, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04};
static const uint8_t uid_slix2[ISO15693_3_UID_LEN] = {0xE0, 0x04, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44};

static struct vcard v_logic;
static struct nfcs_card_model v_card;
static uint8_t v_mem[V_BLOCKS * V_BS];
static uint8_t v_sec[V_BLOCKS];

static void place_v(const uint8_t *uid)
{
	struct nfcs_card_model_v id = {0};

	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		id.uid[i] = uid[ISO15693_3_UID_LEN - 1U - i]; /* on the air: LSB first */
	}
	for (size_t i = 0U; i < sizeof(v_mem); i++) {
		v_mem[i] = (uint8_t)((i * 7U) + 3U);
	}
	vcard_init(&v_logic, uid, v_mem, v_sec, V_BLOCKS, V_BS);
	zassert_ok(nfcs_card_model_init_v_frame(&v_card, &id, vcard_frame, &v_logic));
	zassert_ok(nfcs_card_model_place(radio, &v_card));
}

/* Fails if the runner does not poll NFC-V, or the detect event of a V target says tech A, lists
 * another protocol than ISO 15693-3, or carries the UID LSB first (it is E0 first, as on mimc HAL
 * radios).
 */
ZTEST(mimc_runner, test_detect_finds_an_iso15693_card)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_v(uid_v);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the V card was not found");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.err, 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_V);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO15693_3);
	zassert_equal(pub.ev.uid_len, ISO15693_3_UID_LEN);
	zassert_mem_equal(pub.ev.uid, uid_v, ISO15693_3_UID_LEN);
}

/* Fails if an NXP SLIX UID is not listed as SLIX (the child supersedes its parent). */
ZTEST(mimc_runner, test_detect_lists_a_slix_card_as_slix)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_v(uid_slix2);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the V card was not found");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_V);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_SLIX);
}

/* Fails if the identifier a detect event gave does not choose the V card again (the runner's
 * choice compares the UID in the event's order).
 */
ZTEST(mimc_runner, test_start_uid_chooses_the_v_card_by_the_events_uid)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_v(uid_v);
	zassert_equal(mimc_detect_start_uid(radio, uid_v, ISO15693_3_UID_LEN, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the V card was not chosen");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO15693_3);
}

/* Fails if a poller session for ISO 15693-3 does not reach the family's read (the blocks come
 * from it: the UID alone would leave blocks_read at 0).
 */
ZTEST(mimc_runner, test_poller_reads_an_iso15693_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_v(uid_v);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ISO15693_3, &pol_dev, NULL, 0U,
					poller_cb, NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), 0, "no event");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_ISO15693_3);
	zassert_mem_equal(pol_dev.data.iso15693_3.uid, uid_v, ISO15693_3_UID_LEN);
	zassert_equal(pol_dev.data.iso15693_3.block_count, V_BLOCKS);
	zassert_equal(pol_dev.data.iso15693_3.blocks_read, V_BLOCKS);
	zassert_mem_equal(pol_dev.data.iso15693_3.data, v_mem, sizeof(v_mem));
}

/* Fails if a poller session for SLIX does not reach the SLIX read: the type comes from the UID
 * and the blocks from the ISO 15693-3 read it starts with.
 */
ZTEST(mimc_runner, test_poller_reads_a_slix_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_v(uid_slix2);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_SLIX, &pol_dev, NULL, 0U, poller_cb,
					NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), 0, "no event");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_SLIX);
	zassert_equal(slix_data_type(&pol_dev.data.slix), SLIX_TYPE_SLIX2);
	zassert_equal(pol_dev.data.slix.iso15693_3.blocks_read, V_BLOCKS);
	zassert_mem_equal(pol_dev.data.slix.iso15693_3.data, v_mem, sizeof(v_mem));
}

/* Fails if a 3A poller reads an NFC-V target (it would report an empty NFC-A identity). */
ZTEST(mimc_runner, test_a_poller_does_not_read_an_nfc_v_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_v(uid_v);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ISO14443_3A, &pol_dev, NULL, 0U,
					poller_cb, NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(1500)), -EAGAIN, "a V card was read as 3A");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_ABORTED);
}

/* The starts that the NFCT radio refuses with -ENOTSUP (test_poll_refused.c) are accepted on a
 * radio that polls: the emulated ST25R3916B states what it polls. Fails if a start is refused here.
 */
ZTEST(mimc_runner, test_the_starts_are_accepted_on_a_radio_that_polls)
{
	static const uint8_t uid[] = {0x04, 0x11, 0x22, 0x33};

	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(mimc_detect_start_uid(radio, uid, sizeof(uid), detect_cb, NULL), 0);
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ISO14443_3A, &pol_dev, NULL, 0U,
					poller_cb, NULL), 0);
	zassert_equal(mimc_poller_stop(radio), 0);
}

/* ---- ISO-DEP type A payment and access cards: EMV and Aliro ---- */

/* The answers of an EMV card with one application and one record, and of an Aliro credential
 * (SELECT of the expedited AID, AUTH0): byte tables as in suite nfcs_apps, kept to what a
 * session needs. Every other command is answered 6A 82 (SELECT) or 6D 00.
 */
static const uint8_t emv_ppse[] = {
	0x6F, 0x26, 0x84, 0x0E, '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F', '0', '1',
	0xA5, 0x14, 0xBF, 0x0C, 0x11, 0x61, 0x0F, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10,
	0x10, 0x50, 0x04, 'V', 'I', 'S', 'A', 0x90, 0x00};
static const uint8_t emv_app[] = {
	0x6F, 0x17, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0xA5, 0x0C, 0x50, 0x04,
	'V', 'I', 'S', 'A', 0x9F, 0x38, 0x03, 0x9F, 0x66, 0x04, 0x90, 0x00};
static const uint8_t emv_gpo[] = {0x80, 0x06, 0x39, 0x00, 0x08, 0x01, 0x01, 0x00, 0x90, 0x00};
static const uint8_t emv_rec[] = {0x70, 0x10, 0x5A, 0x08, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11,
				  0x11, 0x11, 0x5F, 0x24, 0x03, 0x30, 0x12, 0x31, 0x90, 0x00};
static const uint8_t emv_aid[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10};
static const uint8_t aliro_aid[] = {0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x01};
static const uint8_t aliro_fci[] = {0x6F, 0x15, 0x84, 0x09, 0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC,
				    0xCE, 0x55, 0x01, 0xA5, 0x08, 0x80, 0x02, 0x00, 0x00, 0x5C,
				    0x02, 0x01, 0x00, 0x90, 0x00};
static const uint8_t sw_6a82[] = {0x6A, 0x82};
static const uint8_t sw_6d00[] = {0x6D, 0x00};
static uint8_t aliro_auth0[69]; /* 86 41 04 and 64 bytes, then 90 00 */

static const struct nfcs_card_model_a app_id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x20,
	.nfcid1 = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
	.nfcid1_len = 7U,
	.fsci = 5U,
};
static struct nfcs_card_model app_card;

static enum nfcs_card_model_action app_apdu(void *user, const uint8_t *cmd, size_t cmd_len,
					    uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	const bool aliro = *(const bool *)user;
	const uint8_t *r = sw_6d00;
	size_t n = sizeof(sw_6d00);

	ARG_UNUSED(rsp_cap);
	if (cmd_len < 5U) {
		return NFCS_CARD_MODEL_SILENT;
	}
	if (cmd[1] == 0xA4U) { /* SELECT by name: any other name is 6A 82 */
		r = sw_6a82;
		n = sizeof(sw_6a82);
		if (!aliro && (cmd[4] == 14U) && (memcmp(&cmd[5], "2PAY.SYS.DDF01", 14U) == 0)) {
			r = emv_ppse;
			n = sizeof(emv_ppse);
		} else if (!aliro && (cmd[4] == sizeof(emv_aid)) &&
			   (memcmp(&cmd[5], emv_aid, sizeof(emv_aid)) == 0)) {
			r = emv_app;
			n = sizeof(emv_app);
		} else if (aliro && (cmd[4] == sizeof(aliro_aid)) &&
			   (memcmp(&cmd[5], aliro_aid, sizeof(aliro_aid)) == 0)) {
			r = aliro_fci;
			n = sizeof(aliro_fci);
		}
	} else if (!aliro && (cmd[1] == 0xA8U)) {
		r = emv_gpo;
		n = sizeof(emv_gpo);
	} else if (!aliro && (cmd[1] == 0xB2U) && (cmd[2] == 1U) && (cmd[3] == 0x0CU)) {
		r = emv_rec;
		n = sizeof(emv_rec);
	} else if (aliro && (cmd[0] == 0x80U) && (cmd[1] == 0x80U)) {
		r = aliro_auth0;
		n = sizeof(aliro_auth0);
	}
	(void)memcpy(rsp, r, n);
	*rsp_len = n;
	return NFCS_CARD_MODEL_SEND;
}

static bool app_is_aliro;

static void place_app(bool aliro)
{
	app_is_aliro = aliro;
	aliro_auth0[0] = 0x86U;
	aliro_auth0[1] = 0x41U;
	aliro_auth0[2] = 0x04U;
	for (size_t i = 3U; i < 67U; i++) {
		aliro_auth0[i] = (uint8_t)(i * 3U);
	}
	aliro_auth0[67] = 0x90U;
	aliro_auth0[68] = 0x00U;
	zassert_ok(nfcs_card_model_init_apdu(&app_card, &app_id, app_apdu, &app_is_aliro));
	zassert_ok(nfcs_card_model_place(radio, &app_card));
}

/* Fails if the scan does not probe for EMV: the detect event of an ISO-DEP card with a PPSE
 * lists it as 4A's child EMV, tech A.
 */
ZTEST(mimc_runner, test_detect_lists_an_emv_card)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_app(false);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the card was not found");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.err, 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_A);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_EMV);
}

/* Fails if the scan does not probe for Aliro after the EMV probe: a credential answering the
 * expedited AID is listed as Aliro, not as EMV or plain 4A.
 */
ZTEST(mimc_runner, test_detect_lists_an_aliro_card)
{
	(void)memset(&pub, 0, sizeof(pub));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	place_app(true);
	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	zassert_equal(k_sem_take(&pub.sem, K_MSEC(WAIT_MS)), 0, "the card was not found");
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ALIRO);
}

/* Fails if a poller session for EMV does not reach the EMV read (the record only the read
 * gets).
 */
ZTEST(mimc_runner, test_poller_reads_an_emv_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_app(false);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_EMV, &pol_dev, NULL, 0U, poller_cb,
					NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), 0, "no event");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_EMV);
	zassert_equal(pol_dev.data.emv.aid_len, sizeof(emv_aid));
	zassert_equal(pol_dev.data.emv.record_count, 1U);
	zassert_equal(pol_dev.data.emv.iso14443_4a.iso14443_3a.uid_len, app_id.nfcid1_len);
	zassert_mem_equal(pol_dev.data.emv.iso14443_4a.iso14443_3a.uid, app_id.nfcid1,
			  app_id.nfcid1_len);
}

/* Fails if a poller session for Aliro does not reach the Aliro read (AUTH0 only it sends). */
ZTEST(mimc_runner, test_poller_reads_an_aliro_card)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_app(true);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ALIRO, &pol_dev, NULL, 0U, poller_cb,
					NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), 0, "no event");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_ALIRO);
	zassert_equal(pol_dev.data.aliro.select_len, sizeof(aliro_fci));
	zassert_equal(pol_dev.data.aliro.auth0_rsp_len, sizeof(aliro_auth0));
}

/* Fails if an EMV poller reads a card that is not EMV (no PPSE): the read's -ENODEV is the
 * session's answer, not a card.
 */
ZTEST(mimc_runner, test_emv_read_of_an_aliro_card_fails)
{
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
	place_app(true);
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_EMV, &pol_dev, NULL, 0U, poller_cb,
					NULL), 0);
	zassert_equal(k_sem_take(&pol.sem, K_MSEC(WAIT_MS)), 0, "no event");
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_FAILED);
	zassert_equal(pol.err, -ENODEV);
}
