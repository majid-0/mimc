/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The poller session (mimc_poller_start(), mimc_nfcs.c poller_target() and the runner) reading
 * mimc's Ultralight cards hosted by a card model on the antenna of the emulated ST25R3916B
 * nfc-radio0. The card is the card model of the chip: mimc's listener logic answers on the
 * antenna (what nfcs_card_host.h does), so a read through the session is asserted against the
 * card without a reader of a listening chip.
 */

#include <errno.h>
#include <string.h>

#include "l3/mimc_nfcs.h"
#include "sess_common.h"

#define STACK_PCT_MAX 75U

static struct sess_prec pr;
static struct sess_ul card;
static struct sess_3a bare;
static struct mimc_card dev;
static struct mf_ultralight_data want;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_prec_init(&pr, SESS_RA);
	mimc_card_reset(&dev);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_poller_stop(SESS_RA);
	sess_card_remove(SESS_RA);
}

ZTEST_SUITE(nfcs_sess_poll, NULL, NULL, before, after, NULL);

/* The card a read gives back: the card, with pages_read two less when a password is stored that
 * reads as zeros (the reader cannot learn it: PWD and PACK pages come back as zeros).
 */
static void expect_card(void)
{
	static const uint8_t zero[MF_UL_PWD_SIZE];
	const int cfg = mf_ultralight_config_page(card.tag.type);

	want = card.tag;
	if (((mf_ultralight_features(want.type) & MF_UL_F_PWD_AUTH) != 0U) && (cfg > 0) &&
	    (memcmp(want.page[cfg + (int)MF_UL_CFG_PWD_OFFSET], zero, sizeof(zero)) == 0)) {
		want.pages_read -= 2U;
	}
}

/* One read of the card on the antenna into dev, with @p max_resets. */
static void read_once_with(uint8_t protocol, const struct mimc_auth *auth, uint32_t max_resets)
{
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, protocol, &dev, auth, max_resets, sess_poller_cb,
				     &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT), "the reader never finished");
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(atomic_get(&pr.calls), 1);
}

static void read_once(uint8_t protocol, const struct mimc_auth *auth)
{
	read_once_with(protocol, auth, 4U);
}

/* Fails if a read through the session of a hosted card differs from the card, for every Ultralight
 * fixture but the locked NTAG213 (partial by design; UL-C with the default zero key).
 */
ZTEST(nfcs_sess_poll, test_poller_reads_ul_fixtures_from_a_card_model)
{
	static const uint8_t ulc_key[MF_UL_ULC_KEY_SIZE] = {0};
	const struct mimc_auth auth = {.ul_pwd = NULL, .ulc_key = ulc_key};

	for (int id = 0; id < (int)FX_COUNT; id++) {
		if (id == (int)FX_NTAG213_LOCKED) {
			continue;
		}
		sess_ul_load(&card, (enum fixture_id)id);
		expect_card();
		sess_ul_place(&card, SESS_RA);
		read_once(MIMC_PROTOCOL_MF_ULTRALIGHT, (id == (int)FX_ULC) ? &auth : NULL);
		sess_card_remove(SESS_RA);
		zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "%s: err %d",
			      fixtures[id].name, pr.err);
		zassert_equal(dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
		zassert_true(mf_ultralight_is_equal(&dev.data.mf_ultralight, &want),
			     "%s: pages_read %u want %u", fixtures[id].name,
			     dev.data.mf_ultralight.pages_read, want.pages_read);
		zassert_false(dev.dirty);
	}
}

/* Fails if the session keeps a pointer to the caller's password instead of a copy: the buffer is
 * overwritten right after the start, and the read must still authenticate with the original (an
 * NTAG216, PWD 00000000), so the PWD and PACK pages are stored and pages_read is the whole card.
 */
ZTEST(nfcs_sess_poll, test_poller_auth_copied_at_start)
{
	uint8_t pwd[MF_UL_PWD_SIZE] = {0x00, 0x00, 0x00, 0x00};
	const struct mimc_auth auth = {.ul_pwd = pwd, .ulc_key = NULL};

	sess_ul_load(&card, FX_NTAG216);
	want = card.tag; /* authenticated: nothing hidden */
	sess_ul_place(&card, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, &auth, 4U,
				     sess_poller_cb, &pr));
	(void)memset(pwd, 0xA5, sizeof(pwd));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT));
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "err %d", pr.err);
	zassert_equal(dev.data.mf_ultralight.pages_read, want.pages_read);
	zassert_true(mf_ultralight_is_equal(&dev.data.mf_ultralight, &want));
}

/* Fails unless the session's copy of the password (the NTAG216 above has a zero one, which a wipe
 * would not show) is held while a session runs, and is zero in the event's callback (the runner's
 * thread, before anything else) and after the stop: for a read that ends on its own and for a stop
 * with no card (mimc_nfcs_test_creds_zero()).
 */
ZTEST(nfcs_sess_poll, test_poller_password_is_wiped_at_the_event_and_after_the_stop)
{
	static const uint8_t secret[MF_UL_PWD_SIZE] = {0x5AU, 0xA5U, 0x01U, 0xFEU};
	uint8_t pwd[MF_UL_PWD_SIZE];
	const struct mimc_auth auth = {.ul_pwd = pwd};
	int cfg;

	zassert_true(mimc_nfcs_test_creds_zero(), "the copy is not zero before any session");
	sess_ul_load(&card, FX_NTAG216);
	cfg = mf_ultralight_config_page(card.tag.type);
	zassert_true(cfg > 0);
	(void)memcpy(card.tag.page[cfg + (int)MF_UL_CFG_PWD_OFFSET], secret, sizeof(secret));
	card.tag.page[cfg][3] = 4U; /* protected from page 4 */
	sess_ul_place(&card, SESS_RA);
	(void)memcpy(pwd, secret, sizeof(pwd));
	read_once(MIMC_PROTOCOL_MF_ULTRALIGHT, &auth);
	sess_card_remove(SESS_RA);
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "err %d", pr.err);
	zassert_true(pr.creds_zero, "the password was left in RAM when the event was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "the password was left in RAM after the stop");

	/* No card: the copy is held until the stop, then wiped before the ABORTED event. */
	(void)memcpy(pwd, secret, sizeof(pwd));
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, &auth, 0U,
				     sess_poller_cb, &pr));
	zassert_false(mimc_nfcs_test_creds_zero(), "the password is not held while the session runs");
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_ABORTED);
	zassert_true(pr.creds_zero, "the password was left in RAM when ABORTED was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "the password was left in RAM after the stop");
}

/* Fails if a 3A read does not return the card's UID, ATQA and SAK. */
ZTEST(nfcs_sess_poll, test_poller_3a_reads_uid_atqa_sak)
{
	sess_ul_load(&card, FX_UL21);
	sess_3a_place(&bare, SESS_RA, &card.tag.iso14443_3a);
	read_once(MIMC_PROTOCOL_ISO14443_3A, NULL);
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "err %d", pr.err);
	zassert_equal(dev.protocol, MIMC_PROTOCOL_ISO14443_3A);
	zassert_false(dev.dirty);
	zassert_true(iso14443_3a_is_equal(&dev.data.iso14443_3a, &card.tag.iso14443_3a));
}

/* The runner's thread stays under 75 percent of its stack after a full NTAG216 read through
 * mimc_poller_start (the session's callback adds its frames).
 */
ZTEST(nfcs_sess_poll, test_runner_stack_headroom_ntag216)
{
	sess_ul_load(&card, FX_NTAG216);
	expect_card();
	sess_ul_place(&card, SESS_RA);
	read_once(MIMC_PROTOCOL_MF_ULTRALIGHT, NULL);
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS);
	zassert_true(mf_ultralight_is_equal(&dev.data.mf_ultralight, &want));

	const uint32_t used = sess_stack_used(pr.worker);

	TC_PRINT("poller runner stack high-water: %u of %u B (%u %%)\n", used,
		 (unsigned int)CONFIG_MIMC_NFCS_STACK_SIZE,
		 (unsigned int)((used * 100U) / CONFIG_MIMC_NFCS_STACK_SIZE));
	zassert_true((used * 100U) < (STACK_PCT_MAX * CONFIG_MIMC_NFCS_STACK_SIZE),
		     "runner used %u B", used);
}

/* With max_resets 1 and the card there as soon as the session runs (a card placed after the
 * first field cycle would meet the empty radio's budget), the whole NTAG216 is
 * read: the planned steps of the Ultralight read do not count against max_resets.
 */
ZTEST(nfcs_sess_poll, test_poller_max_resets_1_reads_all)
{
	sess_ul_load(&card, FX_NTAG216);
	expect_card();
	sess_ul_place(&card, SESS_RA);
	read_once_with(MIMC_PROTOCOL_MF_ULTRALIGHT, NULL, 1U);
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "type %d err %d", pr.type, pr.err);
	zassert_true(mf_ultralight_is_equal(&dev.data.mf_ultralight, &want));
}

/* Fails if a poller stopped in the middle of a read delivers more than one event, or anything but
 * ABORTED or READ_SUCCESS: a stop makes the exchange fail with -ECANCELED and the session ends with
 * ABORTED whatever the callback returned, so no READ_FAILED -ECANCELED follows. The stop lands at
 * several points of an NTAG216 read.
 */
ZTEST(nfcs_sess_poll, test_poller_stop_mid_read_one_aborted_event)
{
	uint32_t aborted = 0U;

	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	for (uint32_t n = 0U; n < 40U; n++) {
		sess_prec_init(&pr, SESS_RA);
		zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, 4U,
					     sess_poller_cb, &pr));
		k_msleep((int32_t)(10U * n));
		zassert_ok(mimc_poller_stop(SESS_RA));
		zassert_equal(atomic_get(&pr.calls), 1, "stop after %u ms: %ld events", 10U * n,
			      (long)atomic_get(&pr.calls));
		if (pr.type == (int)MIMC_POLLER_EV_ABORTED) {
			aborted++;
		} else {
			zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS,
				      "stop after %u ms: %d %d", 10U * n, pr.type, pr.err);
		}
	}
	TC_PRINT("stopped mid-read %u of 40 times\n", aborted);
	zassert_true(aborted > 10U, "the stops never landed mid-read (%u)", aborted);
}

/* A card that is selected and then silent to every command: the session gives up with
 * READ_FAILED -ETIMEDOUT once its budget of max_resets is spent (3 here). The count of field
 * cycles is not asserted (the stack reports none; the budget is nfcs_budget's, test_budget.c).
 */
ZTEST(nfcs_sess_poll, test_poller_persistent_silence_is_bounded_by_max_resets)
{
	sess_ul_load(&card, FX_NTAG216);
	sess_3a_place(&bare, SESS_RA, &card.tag.iso14443_3a);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, NULL, 3U,
				     sess_poller_cb, &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT), "the session never gave up");
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_FAILED, "type %d", pr.type);
	zassert_equal(pr.err, -ETIMEDOUT);
	zassert_equal(atomic_get(&pr.calls), 1);
}

#if defined(CONFIG_MIMC_MF_CLASSIC)
/* More Classic keys than MIMC_MF_CLASSIC_KEYS_MAX: -E2BIG, nothing started and the caller's
 * device untouched. A NULL array with a count is a bad argument. At the limit the start goes
 * through.
 */
ZTEST(nfcs_sess_poll, test_poller_start_classic_keys_over_max_e2big_dev_untouched)
{
	static uint8_t keys[CONFIG_MIMC_MF_CLASSIC_KEYS_MAX + 1][6];
	static struct mimc_card copy;
	struct mimc_auth auth = {.classic_keys = keys,
				 .classic_key_count = (uint8_t)(CONFIG_MIMC_MF_CLASSIC_KEYS_MAX + 1)};

	sess_ul_load(&card, FX_NTAG216);
	sess_ul_dev(&dev, &card.tag);
	copy = dev;
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, &auth, 1U,
					sess_poller_cb, &pr),
		      -E2BIG);
	zassert_mem_equal(&dev, &copy, sizeof(copy), "the failed start changed dev");
	auth.classic_keys = NULL;
	auth.classic_key_count = 1U;
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, &auth, 1U,
					sess_poller_cb, &pr),
		      -EINVAL);
	auth.classic_keys = keys;
	auth.classic_key_count = (uint8_t)CONFIG_MIMC_MF_CLASSIC_KEYS_MAX;
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &dev, &auth, 1U,
				     sess_poller_cb, &pr));
	zassert_ok(mimc_poller_stop(SESS_RA)); /* the earlier failures claimed nothing */
}
#endif
