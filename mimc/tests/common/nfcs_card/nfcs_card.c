/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Card families against modelled cards on zephyr-nfc-stack's emulated chips (nfcs_card.h). */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <nfc_stack/rw.h>
#include <nfc_stack/stack.h>

#include "nfcs_card.h"
#include "protocols/mimc_protocol_nfcs.h"

#define FIND_TIMEOUT K_SECONDS(10)

NFCS_STACK_DT_DEFINE(card_st_stack, DT_NODELABEL(nfcs_emul_st25r));
NFCS_STACK_DT_DEFINE(card_nci_stack, DT_NODELABEL(nfcs_emul_pn7160));

static const struct {
	const char *name;
	struct nfcs_stack *stack;
	const struct device *dev;
} readers[NFCS_CARD_READERS] = {
	[NFCS_CARD_ST25R] = {"st25r3916b", &card_st_stack,
			     DEVICE_DT_GET(DT_NODELABEL(nfcs_emul_st25r))},
	[NFCS_CARD_PN7160] = {"pn7160", &card_nci_stack,
			      DEVICE_DT_GET(DT_NODELABEL(nfcs_emul_pn7160))},
};

const char *nfcs_card_reader_name(enum nfcs_card_reader rd)
{
	return readers[rd].name;
}

/* ---- a session on an emulated reader ---- */

void nfcs_card_run(enum nfcs_card_reader rd, struct nfcs_card_model *card, nfcs_card_fn fn,
		   void *arg, struct nfcs_card_result *out)
{
	const struct nfcs_discovery_cfg cfg = {.poll_techs = NFCS_TECH_BIT(NFCS_TECH_A)};
	struct nfcs_stack *stack = readers[rd].stack;
	struct nfcs_card_model_stats st;
	struct nfcs_event evt = {0};
	struct mimc_nfcs_io io;
	int ret;

	(void)memset(out, 0, sizeof(*out));
	out->found = -EINPROGRESS;
	nfcs_card_model_stats_clear(card);
	zassert_ok(nfcs_card_model_place(readers[rd].dev, card), "%s", readers[rd].name);
	zassert_ok(nfcs_start(stack, &cfg), "%s", readers[rd].name);
	ret = nfcs_process(stack, &evt, FIND_TIMEOUT);
	if ((ret == 0) && (evt.type == NFCS_EVT_TARGET_FOUND)) {
		const struct nfcs_iso_dep_params *ats = nfcs_target_iso_dep(evt.target);

		out->found = 0;
		mimc_nfcs_identity(evt.target, &out->act.iso14443_3a);
		if ((ats != NULL) && (ats->ats_len < sizeof(out->act.ats))) {
			out->act.ats[0] = (uint8_t)(ats->ats_len + 1U); /* TL */
			(void)memcpy(&out->act.ats[1], ats->ats, ats->ats_len);
			out->act.ats_len = out->act.ats[0];
		}
		mimc_nfcs_io_of_stack(&io, stack, evt.target);
		out->ret = fn(&io, arg);
	} else {
		out->found = (ret != 0) ? ret : -ENOENT;
	}
	zassert_ok(nfcs_stop(stack), "%s", readers[rd].name);
	zassert_ok(nfcs_card_model_remove(readers[rd].dev));
	nfcs_card_model_stats_get(card, &st);
	out->commands = st.commands;
}
