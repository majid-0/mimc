/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Claims, start and stop of the public sessions on the stack's radios (the session runner,
 * l3/mimc_run.c, and the claims, l3/mimc_l3_claim.c): the cases that are about the session
 * itself and need no particular card. nfc-radio0 and nfc-radio1 are emulated
 * ST25R3916B, nfc-radio2 the NFCT model (boards/sessions.overlay).
 */

#include <errno.h>
#include <string.h>

#include "sess_common.h"

#define CYCLES 100U

static struct mimc_card dev;
static struct mimc_card dev_b;
static struct sess_prec pr;
static struct sess_lrec lr;
static struct sess_ul card;
static struct sess_ul listen_card;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_prec_init(&pr, SESS_RA);
	sess_lrec_init(&lr, SESS_RN);
	mimc_card_reset(&dev);
	mimc_card_reset(&dev_b);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_poller_stop(SESS_RA);
	(void)mimc_poller_stop(SESS_RB);
	(void)mimc_detect_stop(SESS_RA);
	(void)mimc_listener_stop(SESS_RN);
	(void)mimc_listener_stop(SESS_RA);
	sess_card_remove(SESS_RA);
	sess_card_remove(SESS_RB);
}

ZTEST_SUITE(nfcs_sess_claims, NULL, NULL, before, after, NULL);

/* The listener's card: the NTAG216 fixture as a model for mimc_listener_start(). */
static void listen_dev(struct mimc_card *d)
{
	sess_ul_load(&listen_card, FX_NTAG216);
	sess_ul_dev(d, &listen_card.tag);
}

/* ---- claims ---- */

#define STARTER_STACK 2048
K_THREAD_STACK_ARRAY_DEFINE(starter_stacks, 2, STARTER_STACK);
static struct k_thread starters[2];
static struct k_sem go;
static int start_ret[2];
static struct mimc_card race_dev[2];
static struct sess_prec race_pr[2];

static void starter(void *p1, void *p2, void *p3)
{
	const int i = (int)(intptr_t)p1;
	const struct device *radio = p2;

	ARG_UNUSED(p3);
	(void)k_sem_take(&go, K_FOREVER);
	start_ret[i] = mimc_poller_start(radio, MIMC_PROTOCOL_ISO14443_3A, &race_dev[i], NULL, 0U,
					 sess_poller_cb, &race_pr[i]);
}

/* Two threads start a poller at once on @p r0 and @p r1; exactly one wins. */
static void race_two_starts(const struct device *r0, const struct device *r1)
{
	const int prio = k_thread_priority_get(k_current_get());
	const struct device *radios[2] = {r0, r1};

	for (uint32_t n = 0U; n < 20U; n++) {
		(void)k_sem_init(&go, 0, 2);
		for (int i = 0; i < 2; i++) {
			sess_prec_init(&race_pr[i], radios[i]);
			start_ret[i] = 1;
			(void)k_thread_create(&starters[i], starter_stacks[i], STARTER_STACK,
					      starter, (void *)(intptr_t)i, (void *)radios[i], NULL,
					      prio, 0, K_NO_WAIT);
		}
		k_sem_give(&go);
		k_sem_give(&go);
		zassert_ok(k_thread_join(&starters[0], SESS_WAIT));
		zassert_ok(k_thread_join(&starters[1], SESS_WAIT));
		zassert_true(((start_ret[0] == 0) && (start_ret[1] == -EBUSY)) ||
				     ((start_ret[0] == -EBUSY) && (start_ret[1] == 0)),
			     "round %u: %d %d", n, start_ret[0], start_ret[1]);
		zassert_ok(mimc_poller_stop(r0));
		zassert_ok(mimc_poller_stop(r1));
	}
}

/* Fails unless two concurrent mimc_poller_start calls (two radios, one poll role) give exactly
 * one 0 and one -EBUSY, every time.
 */
ZTEST(nfcs_sess_claims, test_concurrent_poller_start_one_ebusy)
{
	race_two_starts(SESS_RA, SESS_RB);
}

/* The same on one radio. */
ZTEST(nfcs_sess_claims, test_concurrent_poller_start_same_radio_one_ebusy)
{
	race_two_starts(SESS_RA, SESS_RA);
}

/* Fails if a poller start and stop cycle leaks the claim or a runner slot: every cycle ends with
 * exactly one ABORTED event.
 */
ZTEST(nfcs_sess_claims, test_poller_start_stop_x100)
{
	for (uint32_t n = 0U; n < CYCLES; n++) {
		sess_prec_init(&pr, SESS_RA);
		zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, 0U,
					     sess_poller_cb, &pr),
			   "cycle %u", n);
		zassert_ok(mimc_poller_stop(SESS_RA), "cycle %u", n);
		zassert_equal(atomic_get(&pr.calls), 1, "cycle %u", n);
		zassert_equal(pr.type, (int)MIMC_POLLER_EV_ABORTED, "cycle %u", n);
	}
}

/* Fails if a listener start and stop cycle leaks the claim or a runner slot. */
ZTEST(nfcs_sess_claims, test_listener_start_stop_x100)
{
	listen_dev(&dev);
	for (uint32_t n = 0U; n < CYCLES; n++) {
		sess_lrec_init(&lr, SESS_RN);
		zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr), "cycle %u",
			   n);
		zassert_ok(mimc_listener_stop(SESS_RN), "cycle %u", n);
		zassert_equal(atomic_get(&lr.n_aborted), 1, "cycle %u", n);
	}
}

/* A poller that ended on its own (READ_SUCCESS of a card on the antenna) keeps the poll role until
 * mimc_poller_stop, then the role is free again: x100, no leak. Both radios are refused meanwhile.
 */
ZTEST(nfcs_sess_claims, test_poller_ended_on_its_own_ebusy_until_stop_x100)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	for (uint32_t n = 0U; n < CYCLES; n++) {
		sess_prec_init(&pr, SESS_RA);
		zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 1U,
					     sess_poller_cb, &pr),
			   "cycle %u", n);
		zassert_ok(k_sem_take(&pr.done, SESS_WAIT), "cycle %u", n);
		zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "cycle %u: %d %d", n,
			      pr.type, pr.err);
		zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev_b, NULL,
						1U, sess_poller_cb, &pr),
			      -EBUSY, "cycle %u", n);
		zassert_equal(mimc_poller_start(SESS_RB, MIMC_PROTOCOL_ISO14443_3A, &dev_b, NULL,
						1U, sess_poller_cb, &pr),
			      -EBUSY, "cycle %u", n);
		zassert_ok(mimc_poller_stop(SESS_RA), "cycle %u", n);
	}
	/* A poller and a listener are two roles: both start together. */
	listen_dev(&dev_b);
	zassert_ok(mimc_listener_start(SESS_RN, &dev_b, sess_listener_cb, &lr));
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 1U,
				     sess_poller_cb, &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT));
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_ok(mimc_listener_stop(SESS_RN));
}

/* A running listener holds the listen role: a second start on the same radio and on another is
 * -EBUSY, and the role is free after the stop.
 */
ZTEST(nfcs_sess_claims, test_listener_holds_the_listen_role_until_stop)
{
	listen_dev(&dev);
	listen_dev(&dev_b);
	zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr));
	zassert_equal(mimc_listener_start(SESS_RN, &dev_b, sess_listener_cb, &lr), -EBUSY);
	zassert_equal(mimc_listener_start(SESS_RA, &dev_b, sess_listener_cb, &lr), -EBUSY);
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr));
	zassert_ok(mimc_listener_stop(SESS_RN));
}

/* ---- calls from the callback ---- */

/* Fails unless mimc_poller_stop from the session callback gives -EDEADLK. */
ZTEST(nfcs_sess_claims, test_poller_stop_from_callback_edeadlk)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	pr.call_stop = true;
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 1U,
				     sess_poller_cb, &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT));
	zassert_equal(pr.stop_ret, -EDEADLK);
	zassert_ok(mimc_poller_stop(SESS_RA));
}

/* Fails unless mimc_listener_stop from the session callback (the ABORTED event of the stop that
 * is under way) gives -EDEADLK.
 */
ZTEST(nfcs_sess_claims, test_listener_stop_from_callback_edeadlk)
{
	listen_dev(&dev);
	lr.call_stop = true;
	zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr));
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_equal(atomic_get(&lr.n_aborted), 1);
	zassert_equal(lr.stop_ret, -EDEADLK);
}

/* Fails unless mimc_writer_check from a session callback is refused with -EBUSY: a listener's
 * callback, where the poll role is free and the same call from the test thread gives 0.
 */
ZTEST(nfcs_sess_claims, test_writer_check_from_callback_ebusy)
{
	listen_dev(&dev);
	listen_dev(&dev_b);
	zassert_ok(mimc_writer_check(&dev_b));
	lr.check_src = &dev_b;
	lr.check_ret = 1;
	zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr));
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_equal(atomic_get(&lr.n_aborted), 1);
	zassert_equal(lr.check_ret, -EBUSY);
}

/* Fails if a callback runs after *_stop returned, or if ABORTED is not the one last event of a
 * stopped session.
 */
ZTEST(nfcs_sess_claims, test_no_callback_after_stop)
{
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, 0U,
				     sess_poller_cb, &pr));
	k_msleep(300);
	zassert_equal(atomic_get(&pr.calls), 0, "no card: no event while running");
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(atomic_get(&pr.calls), 1);
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_ABORTED);

	listen_dev(&dev_b);
	zassert_ok(mimc_listener_start(SESS_RN, &dev_b, sess_listener_cb, &lr));
	k_msleep(50);
	zassert_ok(mimc_listener_stop(SESS_RN));
	const long seen = (long)atomic_get(&lr.calls);

	zassert_equal(atomic_get(&lr.n_aborted), 1);
	k_msleep(300);
	zassert_equal(atomic_get(&pr.calls), 1, "poller callback after stop");
	zassert_equal((long)atomic_get(&lr.calls), seen, "listener callback after stop");
}

/* ---- refusals ---- */

/* Fails if a start refused for its device leaves the caller's device changed: a detection runs on
 * the radio (the poll role is held), a poller start on the same radio gets -EBUSY and its device is
 * byte for byte what it was. And a poller start on the NFCT, which polls nothing, is refused with
 * -ENOTSUP at the start with the device untouched and the claim free.
 */
ZTEST(nfcs_sess_claims, test_poller_start_refused_leaves_dev_untouched)
{
	static struct mimc_card copy;
	static struct sess_drec held;

	listen_dev(&dev);
	copy = dev;
	zassert_equal(mimc_poller_start(SESS_RN, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, 1U,
					sess_poller_cb, &pr),
		      -ENOTSUP);
	zassert_mem_equal(&dev, &copy, sizeof(copy), "the refused start changed dev");

	sess_drec_init(&held, SESS_RA);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &held));
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, 1U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_mem_equal(&dev, &copy, sizeof(copy), "the failed start changed dev");
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_equal(atomic_get(&pr.calls), 0);
}

/* Fails if *_stop for another radio stops, or reports an error for, the session that runs on the
 * role's radio.
 */
ZTEST(nfcs_sess_claims, test_stop_other_radio_returns_0)
{
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
				     sess_poller_cb, &pr));
	zassert_ok(mimc_poller_stop(SESS_RB));
	zassert_ok(mimc_listener_stop(SESS_RA));
	k_msleep(300);
	zassert_equal(atomic_get(&pr.calls), 0, "the session was stopped");
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_ABORTED);
}

/* Fails unless invalid arguments are refused without taking a claim: a start after the refusals
 * works.
 */
ZTEST(nfcs_sess_claims, test_start_invalid_arguments)
{
	zassert_equal(mimc_poller_start(NULL, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EINVAL);
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, NULL, NULL, 0U,
					sess_poller_cb, &pr),
		      -EINVAL);
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U, NULL,
					&pr),
		      -EINVAL);
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_INVALID, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EINVAL);
	(void)memset(&dev, 0, sizeof(dev));
	dev.protocol = MIMC_PROTOCOL_INVALID;
	zassert_equal(mimc_listener_start(SESS_RN, &dev, NULL, NULL), -ENOTSUP);
	zassert_equal(mimc_listener_start(NULL, &dev, NULL, NULL), -EINVAL);
	zassert_equal(mimc_listener_start(SESS_RN, NULL, NULL, NULL), -EINVAL);
	/* Nothing was claimed. */
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
				     sess_poller_cb, &pr));
	zassert_ok(mimc_poller_stop(SESS_RA));
}
