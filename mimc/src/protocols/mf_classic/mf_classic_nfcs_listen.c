/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Classic card emulation of a mimc card model on a zephyr-nfc-stack radio: a raw NFC-A
 * profile (ce.h NFCS_CE_RAW_A_DEFINE) whose handler is mfc_card_frame(). The stack checks
 * at nfcs_start() that the radio listens with caller parity at the RF tier and refuses
 * the profile otherwise (-ENOTSUP): the radio's capabilities decide, not its name. The
 * session works on a copy of the model; blocks a reader wrote go back to the card model
 * when the reader lets go or the field goes, on the runner thread. */

#include <errno.h>
#include <string.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/rf.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "protocols/mimc_protocol_nfcs.h"

static struct mf_classic_data mfc_model;
static struct mfc_card mfc_card;
static struct nfcs_listen_a mfc_id;

NFCS_CE_RAW_A_DEFINE(mf_classic_nfcs_profile, &mfc_id, mfc_card_frame, &mfc_card);

int mf_classic_nfcs_listen_profile(const struct mimc_card *dev, const struct nfcs_ce_profile **out)
{
	int ret;

	mfc_model = dev->data.mf_classic;
	ret = mfc_card_begin(&mfc_card, &mfc_model, &mfc_id);
	if (ret == 0) {
		*out = &mf_classic_nfcs_profile;
	}
	return ret;
}

/* Blocks a reader wrote go back to the card model (runner thread, or after the join). */
void mf_classic_nfcs_listen_flush(struct mimc_card *dev)
{
	if (mfc_card.dirty) {
		(void)memcpy(dev->data.mf_classic.block, mfc_model.block, sizeof(mfc_model.block));
		(void)memcpy(dev->data.mf_classic.block_read, mfc_model.block_read,
			     sizeof(mfc_model.block_read));
		dev->dirty = true;
		mfc_card.dirty = false;
	}
}

void mf_classic_nfcs_listen_event(struct mimc_card *dev, const struct nfcs_event *ev)
{
	const bool gone = (ev->type == NFCS_EVT_CE_DEACTIVATED) ||
			  ((ev->type == NFCS_EVT_FIELD) && !ev->field_present);

	if (gone) {
		mfc_card_reset(&mfc_card);
		mf_classic_nfcs_listen_flush(dev);
	}
}
