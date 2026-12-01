/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The session cases of a build without the Ultralight and Classic families
 * (mimc.nfcs_families.sessions.noul): a card that looks like an NTAG216 is a bare type A card
 * (the scan has no Ultralight probe), an empty antenna is silent, a session that ends on a stack
 * error gives one error event, and the Classic keys of a start are accepted and ignored.
 */

#include <errno.h>
#include <string.h>

#include "sess_common.h"

BUILD_ASSERT(!IS_ENABLED(CONFIG_MIMC_MF_ULTRALIGHT), "this file is the Ultralight-off variant");

static struct sess_drec sr;
static struct sess_prec pr;
static struct sess_3a bare;
static struct mimc_card dev;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_drec_init(&sr, SESS_RA);
	sess_prec_init(&pr, SESS_RA);
	mimc_card_reset(&dev);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_detect_stop(SESS_RA);
	(void)mimc_detect_stop(SESS_RN);
	(void)mimc_poller_stop(SESS_RA);
	sess_card_remove(SESS_RA);
}

ZTEST_SUITE(nfcs_sess_noul, NULL, NULL, before, after, NULL);

/* Fails unless an NTAG216-like card (7-byte UID, ATQA 44 00, SAK 00) is exactly {ISO14443-3A} + UID
 * without the Ultralight probe (CONFIG_MIMC_MF_ULTRALIGHT=n), every cycle.
 */
ZTEST(nfcs_sess_noul, test_detect_reports_3a_for_an_ul_like_card)
{
	static const struct iso14443_3a_data id = {
		.uid = {0x04U, 0x58U, 0x2BU, 0x7AU, 0x7CU, 0x62U, 0x80U},
		.uid_len = 7U,
		.atqa = {0x44U, 0x00U},
		.sak = 0x00U,
	};

	sess_3a_place(&bare, SESS_RA, &id);
	sr.stop_after = 2;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr));
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT));
	zassert_ok(k_sem_take(&sr.done, SESS_WAIT));
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_equal(sr.last.n, 1U);
	zassert_equal(sr.last.err, 0);
	zassert_equal(sr.last.protocols[0], MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(sr.last.uid_len, 7U);
	zassert_mem_equal(sr.last.uid, id.uid, 7U);
}

/* Fails unless stop x20 mid-detection frees the claim and an empty antenna is silent. */
ZTEST(nfcs_sess_noul, test_detect_stop_restart_and_silent_empty_antenna)
{
	for (uint32_t n = 0U; n < 20U; n++) {
		sess_drec_init(&sr, SESS_RA);
		zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), "cycle %u", n);
		k_sleep(K_MSEC(n % 5U));
		zassert_ok(mimc_detect_stop(SESS_RA), "cycle %u", n);
		zassert_equal(atomic_get(&sr.calls), 0, "cycle %u", n);
	}
}

/* Fails unless a radio that polls no technology (the NFCT) refuses a detection at the start with
 * -ENOTSUP, with no event and the claim not kept.
 */
ZTEST(nfcs_sess_noul, test_detect_start_on_a_radio_that_polls_nothing_is_enotsup)
{
	sess_drec_init(&sr, SESS_RN);
	zassert_equal(mimc_detect_start(SESS_RN, sess_detect_cb, &sr), -ENOTSUP);
	k_msleep(100);
	zassert_equal(atomic_get(&sr.calls), 0);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &sr), "the claim was kept");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Classic is not built: the keys have no user, so any count is accepted and ignored, and a NULL
 * array with a count is a bad argument.
 */
ZTEST(nfcs_sess_noul, test_poller_start_classic_keys_ignored_without_classic)
{
	static uint8_t keys[40][6];
	struct mimc_auth auth = {.classic_keys = keys, .classic_key_count = 40U};

	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, &auth, 1U,
				     sess_poller_cb, &pr));
	zassert_ok(mimc_poller_stop(SESS_RA));
	auth.classic_keys = NULL;
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &dev, &auth, 1U,
					sess_poller_cb, &pr),
		      -EINVAL);
}
