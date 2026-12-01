/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Scenario mimc.nfcs_ultralight.small_model (MAX_PAGES 40, this file only).
 * Fails closed: a type whose config pages (CFG0..PACK, or the
 * UL-C AUTH0/AUTH1 and key pages) do not fit the model must not be served,
 * because its protection would be unknown, and begin returns -ENOTSUP. UL11 (config 16..19) fits; UL21
 * (config 37..40) and UL-C (48 pages) do not.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"

BUILD_ASSERT(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES == 40, "small_model scenario");

static struct mf_ultralight_listener ul;
static struct mf_ultralight_data card;
static struct mimc_emul_params params;
MIMC_BUF_DEFINE(frame, 16);
/* The reply of the listener is taken from the capture buffer of its 3A filter (set after begin,
 * as test_card.c does), not from a wrap of the filter's send.
 */
MIMC_BUF_DEFINE(capbuf, CONFIG_MIMC_ISO14443_3A_BUF_SIZE);

static void make_card(uint8_t type, uint16_t total)
{
	mf_ultralight_reset(&card);
	card.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x00};
	card.type = type;
	card.pages_total = total;
	card.pages_read = total;
}

/* Begin (its result in *begin_ret), select, READ 0.
 * @return the number of replies sent. */
static uint32_t try_read(int *begin_ret)
{
	const struct mimc_emul_event act = {.type = MIMC_EMUL_EV_ACTIVATED, .rx = NULL};
	const struct mimc_emul_event rx = {.type = MIMC_EMUL_EV_RX, .rx = &frame};

	*begin_ret = mf_ultralight_listener_begin(&ul, &card, MIMC_LEVEL_FRAME, &params);
	ul.iso.capture = &capbuf;
	mimc_buf_reset(&capbuf);
	(void)mf_ultralight_listener_step(&ul, &act);
	zassert_ok(mimc_buf_set(&frame, (const uint8_t[]){MF_UL_CMD_READ, 0x00}, 2U));
	mimc_buf_reset(&capbuf);
	(void)mf_ultralight_listener_step(&ul, &rx);
	return (mimc_buf_size_bits(&capbuf) != 0U) ? 1U : 0U;
}

/* Fails if a type whose config fits the model is not served (control). */
ZTEST(mf_ultralight_small_model, test_ul11_served)
{
	int ret;

	make_card(MF_UL_TYPE_UL11, 20U);
	zassert_equal(try_read(&ret), 1U);
	zassert_ok(ret);
	zassert_not_equal(ul.state, MF_UL_LISTENER_OFF);
}

/* Fails if UL21, whose config pages 37..40 are cut by MAX_PAGES 40, is
 * served: begin must leave it OFF (no frame answered, ever).
 */
ZTEST(mf_ultralight_small_model, test_ul21_truncated_config_refused)
{
	int ret;

	make_card(MF_UL_TYPE_UL21, 41U);
	zassert_equal(try_read(&ret), 0U, "a truncated-config card answered");
	zassert_equal(ret, -ENOTSUP, "begin gave %d", ret);
	zassert_equal(ul.state, MF_UL_LISTENER_OFF);
}

/* Fails if UL-C (AUTH0/AUTH1 at 42/43, key at 44..47) is served from a
 * 40-page model.
 */
ZTEST(mf_ultralight_small_model, test_ulc_truncated_refused)
{
	int ret;

	make_card(MF_UL_TYPE_ULC, 48U);
	zassert_equal(try_read(&ret), 0U, "a truncated UL-C answered");
	zassert_equal(ret, -ENOTSUP, "begin gave %d", ret);
	zassert_equal(ul.state, MF_UL_LISTENER_OFF);
}

ZTEST_SUITE(mf_ultralight_small_model, NULL, NULL, NULL, NULL, NULL);
