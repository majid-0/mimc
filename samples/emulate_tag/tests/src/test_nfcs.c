/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* emulate_tag on the bench (boards/overlays/nfcs_bench.overlay): the card is the stack's NFCT
 * on its model of the peripheral, radio 1, which the sample's listener starts on. The stack's
 * test support has no reader for a listening emulated chip (<nfc_stack/test/card_model.h> puts
 * cards on the antenna of a reader chip only), so the cases in which a reader reads what the
 * sample emulates (test_emulated_uri_is_read_back, test_stop_reports_read) are pending and the cases here are those that need no reader.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_radio.h>

#include "sample.h"

#define CARD mimc_radio_get(1)
#define URI  "https://example.com"

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)sample_emulate_stop(CARD, NULL);
}

ZTEST_SUITE(emulate_tag_nfcs, NULL, NULL, NULL, after, NULL);

/* Fails if a URI of 1000 bytes is emulated, or if the refused start leaves the sample busy. */
ZTEST(emulate_tag_nfcs, test_uri_too_long_is_refused)
{
	static char big[1001];

	zassert_not_null(CARD, "radio 1 is not on the bench");
	(void)memset(big, 'a', sizeof(big) - 1U);
	big[sizeof(big) - 1U] = '\0';
	zassert_equal(sample_emulate_start(CARD, big), -EMSGSIZE);
	/* Nothing is emulated: the start that follows is not -EBUSY. */
	zassert_ok(sample_emulate_start(CARD, URI));
}

/* Fails if a second start while the first emulates is not refused with -EBUSY. */
ZTEST(emulate_tag_nfcs, test_start_twice_is_busy)
{
	zassert_not_null(CARD, "radio 1 is not on the bench");
	zassert_ok(sample_emulate_start(CARD, URI));
	zassert_equal(sample_emulate_start(CARD, "https://example.org"), -EBUSY);
}
