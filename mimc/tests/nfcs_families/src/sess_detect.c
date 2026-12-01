/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The detect session (mimc_detect_start(), mimc_nfcs.c detect_target() and the runner) on the
 * emulated ST25R3916B nfc-radio0 with mimc's Ultralight cards hosted by a card model on its
 * antenna. The three outcomes of mf_ultralight_detect (true for every fixture, -ECANCELED passed
 * through, false for a 3A-only card) are asserted here through the public path: the session
 * reports Ultralight, no event for a stopped cycle, {3A} for a card that answers no READ.
 */

#include <errno.h>
#include <string.h>

#include "sess_common.h"

static struct sess_drec sr;
static struct sess_prec pr;
static struct sess_lrec lr;
static struct sess_ul card;
static struct sess_3a bare;
static struct mimc_card dev;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_drec_init(&sr, SESS_RA);
	sess_prec_init(&pr, SESS_RA);
	sess_lrec_init(&lr, SESS_RN);
	mimc_card_reset(&dev);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_detect_stop(SESS_RA);
	(void)mimc_detect_stop(SESS_RB);
	(void)mimc_poller_stop(SESS_RA);
	(void)mimc_listener_stop(SESS_RN);
	sess_card_remove(SESS_RA);
}

ZTEST_SUITE(nfcs_sess_detect, NULL, NULL, before, after, NULL);

/* One detection of the card on RA: waits for the first event, stops. */
static void scan_once(void)
{
	sess_drec_init(&sr, SESS_RA);
	sr.stop_after = 1;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT), "the detection never reported");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless every Ultralight/NTAG fixture is reported as exactly {Ultralight} with the card's
 * UID, tech A and its SAK and ATQA.
 */
ZTEST(nfcs_sess_detect, test_detect_reports_the_ul_fixtures)
{
	for (int id = 0; id < (int)FX_COUNT; id++) {
		sess_ul_load(&card, (enum fixture_id)id);
		sess_ul_place(&card, SESS_RA);
		scan_once();
		sess_card_remove(SESS_RA);
		zassert_equal(atomic_get(&sr.calls), 1, "%s", fixtures[id].name);
		zassert_equal(sr.last.n, 1U, "%s", fixtures[id].name);
		zassert_equal(sr.last.protocols[0], MIMC_PROTOCOL_MF_ULTRALIGHT, "%s",
			      fixtures[id].name);
		zassert_equal(sr.last.tech, MIMC_TECH_A);
		zassert_equal(sr.last.uid_len, card.tag.iso14443_3a.uid_len);
		zassert_mem_equal(sr.last.uid, card.tag.iso14443_3a.uid, sr.last.uid_len, "%s",
				  fixtures[id].name);
		zassert_equal(sr.last.sak, card.tag.iso14443_3a.sak);
		zassert_mem_equal(sr.last.atqa, card.tag.iso14443_3a.atqa, 2U);
	}
}

/* Fails if a type A card that answers no READ is reported as Ultralight (exactly {3A} + UID). */
ZTEST(nfcs_sess_detect, test_detect_3a_only_card)
{
	sess_ul_load(&card, FX_UL21);
	sess_3a_place(&bare, SESS_RA, &card.tag.iso14443_3a);
	scan_once();
	zassert_equal(sr.last.n, 1U);
	zassert_equal(sr.last.protocols[0], MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(sr.last.uid_len, card.tag.iso14443_3a.uid_len);
	zassert_mem_equal(sr.last.uid, card.tag.iso14443_3a.uid, sr.last.uid_len);
	zassert_equal(k_sem_take(&bare.seen, K_NO_WAIT), 0, "the card was never asked");
}

/* Fails unless CONTINUE detects again (one event per cycle that finds a card) and STOP ends the
 * session while the claim stays until mimc_detect_stop.
 */
ZTEST(nfcs_sess_detect, test_detect_continue_scans_again_stop_ends)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	sr.stop_after = 3;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	for (uint32_t i = 0U; i < 3U; i++) {
		zassert_ok(k_sem_take(&sr.done, SESS_WAIT), "event %u missing", i);
	}
	/* STOP on the third: no fourth */
	zassert_equal(k_sem_take(&sr.done, K_MSEC(1500)), -EAGAIN);
	zassert_equal(atomic_get(&sr.calls), 3);
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), -EBUSY,
		      "the claim is kept until stop");
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_equal(sr.last.protocols[0], MIMC_PROTOCOL_MF_ULTRALIGHT);
}

/* Fails if a detection that continues misses a card that replaces the first, or reports the second
 * with the first's UID (on NFC-A: the NFC-B and NFC-V cards are test_runner's; the count of one
 * report per card and its tech and protocol per event are not asserted here, see the Result's
 * items).
 */
ZTEST(nfcs_sess_detect, test_detect_reports_a_card_that_replaces_another_with_its_own_uid)
{
	static struct sess_ul second;

	sess_ul_load(&card, FX_NTAG216);
	sess_ul_load(&second, FX_NTAG215);
	zassert_true(memcmp(card.tag.iso14443_3a.uid, second.tag.iso14443_3a.uid,
			    card.tag.iso14443_3a.uid_len) != 0);
	sess_ul_place(&card, SESS_RA);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT), "the first card was never reported");
	zassert_mem_equal(sr.last.uid, card.tag.iso14443_3a.uid, sr.last.uid_len);
	sess_card_remove(SESS_RA);
	k_msleep(300); /* an event of the first card that was already on its way */
	k_sem_reset(&sr.done);
	sess_ul_place(&second, SESS_RA);
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT), "the second card was never reported");
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_mem_equal(sr.last.uid, second.tag.iso14443_3a.uid, sr.last.uid_len);
	zassert_equal(sr.last.protocols[0], MIMC_PROTOCOL_MF_ULTRALIGHT);
	sess_card_remove(SESS_RA);
}

/* Fails if an empty field produces an event or ends the detection. */
ZTEST(nfcs_sess_detect, test_detect_no_card_is_silent)
{
	sr.stop_after = 1;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_equal(k_sem_take(&sr.done, K_MSEC(1500)), -EAGAIN);
	zassert_equal(atomic_get(&sr.calls), 0);
	/* still running: the claim is held */
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), -EBUSY);
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_equal(atomic_get(&sr.calls), 0);
}

/* Stop mid-detection, then restart, x50 (alternating an empty antenna and a card). Fails on a
 * leaked runner slot or a stuck claim; afterwards the poll claim is free and no callback runs
 * after the stop.
 */
ZTEST(nfcs_sess_detect, test_detect_stop_mid_scan_restart_x50)
{
	sess_ul_load(&card, FX_NTAG216);
	for (uint32_t n = 0U; n < 50U; n++) {
		const bool with_card = ((n % 2U) == 0U);

		if (with_card) {
			sess_ul_place(&card, SESS_RA);
		}
		sess_drec_init(&sr, SESS_RA);
		zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), "cycle %u", n);
		k_sleep(K_MSEC(n % 7U));
		zassert_ok(mimc_detect_stop(SESS_RA), "cycle %u", n);
		if (with_card) {
			sess_card_remove(SESS_RA);
		}
		const atomic_val_t seen = atomic_get(&sr.calls);

		k_sleep(K_MSEC(200));
		zassert_equal(atomic_get(&sr.calls), seen, "callback after stop, cycle %u", n);
	}
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 1U,
				     sess_poller_cb, &pr),
		   "the claim is stuck after the loop");
	zassert_ok(mimc_poller_stop(SESS_RA));
	sess_drec_init(&sr, SESS_RA);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless the detection holds the poll claim: a poller start gets -EBUSY while it runs (also
 * on another radio) and, the reverse, a detection start gets -EBUSY while a poller holds it; a stop
 * of the other kind releases nothing.
 */
ZTEST(nfcs_sess_detect, test_detect_and_poller_share_the_poll_claim)
{
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_equal(mimc_poller_start(SESS_RB, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_equal(mimc_detect_start(SESS_RB, sess_detect_cb, &sr), -EBUSY);
	zassert_ok(mimc_poller_stop(SESS_RA), "the poller stop must not release the detection");
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_ok(mimc_detect_stop(SESS_RA));

	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
				     sess_poller_cb, &pr));
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), -EBUSY);
	zassert_ok(mimc_detect_stop(SESS_RA), "the detection stop must not release the poller");
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), -EBUSY);
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless a detection that ended on its own (callback STOP) keeps the claim until
 * mimc_detect_stop, and a stop on another radio does nothing.
 */
ZTEST(nfcs_sess_detect, test_detect_ended_on_its_own_ebusy_until_stop)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	sr.stop_after = 1;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT));
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), -EBUSY);
	zassert_ok(mimc_detect_stop(SESS_RB));
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), -EBUSY);
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless start from the callback is -EBUSY and stop from it -EDEADLK, and the detection
 * still stops cleanly.
 */
ZTEST(nfcs_sess_detect, test_detect_calls_from_callback)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	sr.stop_after = 1;
	sr.call_calls = true;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT));
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_equal(sr.stop_ret, -EDEADLK);
	zassert_equal(sr.start_ret, -EBUSY);
}

/* Fails on bad arguments. */
ZTEST(nfcs_sess_detect, test_detect_start_invalid_arguments)
{
	zassert_equal(mimc_detect_start(NULL, sess_detect_cb, &sr), -EINVAL);
	zassert_equal(mimc_detect_start(SESS_RA, NULL, &sr), -EINVAL);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr),
		   "a failed start must not keep the claim");
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_ok(mimc_detect_stop(NULL));
}

/* Fails if a stop that lands while the detection's READ is pending delivers an event for that
 * cycle (not even a bogus {3A}), or leaves the claim: the card is silent to the READ and the
 * stop comes as soon as the card has been asked, inside the wait for the reply.
 */
ZTEST(nfcs_sess_detect, test_detect_stop_mid_detect_no_event)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_3a_place(&bare, SESS_RA, &card.tag.iso14443_3a);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(k_sem_take(&bare.seen, SESS_WAIT), "the card was never asked");
	zassert_ok(mimc_detect_stop(SESS_RA));
	k_msleep(300);
	zassert_equal(atomic_get(&sr.calls), 0, "an event for a cancelled cycle");
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), "the claim is stuck");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails if a radio that polls no technology (the NFCT model) starts a detection: -ENOTSUP at the
 * start, no event, the claim not kept, the same for a poller start.
 */
ZTEST(nfcs_sess_detect, test_detect_start_on_a_radio_that_polls_nothing_is_enotsup)
{
	zassert_equal(mimc_detect_start(SESS_RN, sess_detect_cb, &sr), -ENOTSUP);
	zassert_equal(mimc_poller_start(SESS_RN, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 1U,
					sess_poller_cb, &pr),
		      -ENOTSUP);
	k_msleep(100);
	zassert_equal(atomic_get(&sr.calls), 0, "an event for a refused start");
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), "the claim was kept");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* A normal detection carries err 0; STOP and the stop give no extra event. */
ZTEST(nfcs_sess_detect, test_detect_err_zero_stop_no_event)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	scan_once();
	zassert_equal(sr.last.err, 0);
	zassert_equal(atomic_get(&sr.calls), 1);
}

/* Fails unless a radio that is not ready is -ENODEV from both starts, and neither keeps a claim. */
ZTEST(nfcs_sess_detect, test_start_enodev_radio_not_ready)
{
	const bool was = SESS_RB->state->initialized;

	SESS_RB->state->initialized = false;
	zassert_equal(mimc_detect_start(SESS_RB, sess_detect_cb, &sr), -ENODEV);
	zassert_equal(mimc_poller_start(SESS_RB, MIMC_PROTOCOL_ISO14443_3A, &dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -ENODEV);
	SESS_RB->state->initialized = was;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr),
		   "a failed start must not keep the claim");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* The detection's runner thread stays under 75 percent of its stack after an Ultralight detection. */
ZTEST(nfcs_sess_detect, test_detect_runner_stack_headroom)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	scan_once();

	const uint32_t used = sess_stack_used(sr.worker);

	TC_PRINT("detect runner stack high-water: %u of %u B (%u %%)\n", used,
		 (unsigned int)CONFIG_MIMC_NFCS_STACK_SIZE,
		 (unsigned int)((used * 100U) / CONFIG_MIMC_NFCS_STACK_SIZE));
	zassert_true((used * 100U) < (75U * CONFIG_MIMC_NFCS_STACK_SIZE), "runner used %u B", used);
}
