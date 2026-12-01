/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <zephyr/ztest.h>

#include "session.h"

struct mf_desfire_listener test_listener;
struct mf_desfire_data model_a;
struct mf_desfire_data model_b;
struct mf_desfire_data model_c;
const struct mimc_desfire_key *test_card_keys;
uint8_t test_card_key_count;
void (*test_card_rnd_b_fill)(uint8_t out[MF_DESFIRE_EV1_RND_MAX]);
void (*test_card_ti_fill)(uint8_t out[MIMC_EV2_TI_LEN]);

static struct mimc_emul_params card_params;

static enum mimc_step desfire_card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return mf_desfire_listener_step(&test_listener, ev);
}

struct test_card desfire_card(struct mf_desfire_data *model, uint8_t level)
{
	int ret;

	if (test_card_keys != NULL) {
		ret = mf_desfire_listener_begin_auth(&test_listener, model, test_card_keys,
						     test_card_key_count, level, &card_params);
	} else {
		ret = mf_desfire_listener_begin(&test_listener, model, level, &card_params);
	}
	zassert_ok(ret);
	test_listener.rnd_b_fill = test_card_rnd_b_fill;
	test_listener.ti_fill = test_card_ti_fill;
	return (struct test_card){.cb = desfire_card_cb, .ctx = NULL, .params = &card_params};
}
