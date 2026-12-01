/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A MIFARE Classic read or write on a zephyr-nfc-stack radio, across activations
 * (mimc_protocol_nfcs.h, "Runs"). One engine (mf_classic_nfcs.h); the link is chosen from
 * what the radio advertises: a radio handle that carries the RF link (rf.h tiers and
 * features) runs the whole thing on the claimed radio, activating the card again itself;
 * otherwise the stack polls and each target found on the controller's chip-run Classic
 * interface is one activation of the vendor link. The user's saved keys are copied for
 * the run and wiped at its end. */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "util/mimc_buf.h"

/* Wait between two looks for a card on the RF link (chosen). */
#define POLL_MS  100
/* Activations in a row that found no card before the run counts one lost card against the
 * session's budget (chosen): a started run, or one that never saw a card (the stack path counts
 * a round without a target the same way, mimc_run_idle_fn). Four looks 100 ms apart are a round
 * here, as the stack's round is the time for one poll of every technology. */
#define LOST_MAX 3U

static struct {
	struct mfc_run run;
	struct mfc_rf_link rl;
	struct mfc_vendor_link vl;
	uint8_t keys[CONFIG_MIMC_MF_CLASSIC_KEYS_MAX][6];
	uint8_t n;
	bool begun;
	struct mimc_card *dev;          /* read: the model filled */
	const struct mimc_card *src;    /* write: the file */
	struct iso14443_3a_data id;     /* the card the run began on */
} C;

int mf_classic_nfcs_run_begin(struct mimc_card *dev, const struct mimc_card *src,
			      const struct mimc_auth *auth)
{
	if (!IS_ENABLED(CONFIG_MIMC_MF_CLASSIC_NFCS_WRITE) && (src != NULL)) {
		return -ENOTSUP; /* a read-only image */
	}
	mimc_wipe(&C, sizeof(C));
	C.dev = dev;
	C.src = src;
	if ((auth != NULL) && (auth->classic_keys != NULL)) {
		C.n = (uint8_t)MIN(auth->classic_key_count, (uint8_t)ARRAY_SIZE(C.keys));
		(void)memcpy(C.keys, auth->classic_keys, (size_t)C.n * 6U);
	}
	return 0;
}

void mf_classic_nfcs_run_end(void)
{
	mimc_wipe(&C, sizeof(C));
}

#if defined(CONFIG_ZTEST)
bool mf_classic_nfcs_test_keys_zero(void)
{
	bool zero = true;

	for (size_t i = 0U; i < sizeof(C.keys); i++) {
		zero = zero && (((const uint8_t *)C.keys)[i] == 0U);
	}
	return zero;
}
#endif

static bool same_card(const struct iso14443_3a_data *a)
{
	return (a->uid_len == C.id.uid_len) && (memcmp(a->uid, C.id.uid, a->uid_len) == 0);
}

/* Begin on the first card. @p vendor: the chip itself said the card is a Classic, so a SAK
 * that is no Classic value is a 1K; on mimc's own activation it is not a Classic card.
 * @return 0; -ENODEV not a Classic card (wait); a write refusal */
static int begin_on(const struct iso14443_3a_data *a, bool vendor,
		    struct mimc_protocol_write_view *rep)
{
	uint8_t type = 0U;

	if (mfc_nfcs_type_of(a->sak, &type) != 0) {
		if (!vendor) {
			return -ENODEV;
		}
		type = (uint8_t)MF_CLASSIC_1K;
	}
	C.id = *a;
	C.begun = true;
	if (C.src == NULL) {
		struct mf_classic_data *d = &C.dev->data.mf_classic;

		mimc_card_reset(C.dev);
		C.dev->protocol = MIMC_PROTOCOL_MF_CLASSIC;
		d->iso14443_3a = *a;
		d->type = type;
		mfc_nfcs_read_begin(&C.run, d, C.keys, C.n);
		return 0;
	}
#if !defined(CONFIG_MIMC_MF_CLASSIC_NFCS_WRITE)
	rep->reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
	return -ENOTSUP;
#else
	rep->card_type = type;
	rep->uid_len = a->uid_len;
	(void)memcpy(rep->uid, a->uid, MIN((size_t)a->uid_len, sizeof(rep->uid)));
	if ((a->uid_len != C.src->data.mf_classic.iso14443_3a.uid_len) ||
	    (memcmp(a->uid, C.src->data.mf_classic.iso14443_3a.uid, a->uid_len) != 0)) {
		rep->reason = (uint8_t)MIMC_WRITE_R_UID_MISMATCH;
		return -EPERM;
	}
	mfc_nfcs_write_begin(&C.run, &C.src->data.mf_classic, C.keys, C.n);
	return 0;
#endif
}

/* The unit and range of a write's report, whatever its outcome: data blocks,
 * the file's first to its last (the last block of the card is a trailer).
 */
static void write_range(struct mimc_protocol_write_view *rep)
{
	const uint16_t total = MIN(mf_classic_blocks(C.src->data.mf_classic.type),
				   (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);

	rep->unit = (uint8_t)MIMC_PROTOCOL_WRITE_BLOCK;
	rep->first = 1U;
	rep->last = (total > 1U) ? (uint16_t)(total - 2U) : 0U;
}

/* One activation: the engine's step; the write report filled when it ends. */
static int step(const struct iso14443_3a_data *a, const struct mfc_link *link, bool vendor,
		struct mimc_protocol_write_view *rep)
{
	int ret;

	if (!C.begun) {
		ret = begin_on(a, vendor, rep);
		if (ret != 0) {
			return ret;
		}
	} else if (!same_card(a)) {
		rep->reason = (C.src != NULL) ? (uint8_t)MIMC_WRITE_R_ANOTHER_CARD : 0U;
		return -ENODEV;
	} else {
		/* the same card again */
	}
	ret = mfc_nfcs_step(&C.run, link);
	if ((ret != -EAGAIN) && (C.src != NULL)) {
		rep->reason = (ret == 0) ? 0U : C.run.w.reason;
		rep->done = C.run.w.done;
		rep->skipped = C.run.w.skipped;
		rep->at = C.run.w.at;
		rep->verified = C.run.w.verified;
	}
	return ret;
}

/* SEL_RES bit 4: the card may be a Classic (bit 4 of the SAK, 08h). */
#define SAK_CLASSIC 0x08U

bool mf_classic_nfcs_scan_vendor(const struct nfcs_target *target)
{
	const struct nfcs_nfca_params *a = nfcs_target_nfca(target);

	return mfc_vendor_target(target) && (a != NULL) && ((a->sel_res & SAK_CLASSIC) != 0U);
}

bool mf_classic_nfcs_run_on_rf(const struct nfcs_rf *rf)
{
	return mfc_rf_usable(rf);
}

int mf_classic_nfcs_run_rf(const struct nfcs_rf *rf, struct mimc_protocol_write_view *rep,
			   bool (*lost)(void), void (*found)(void))
{
	struct mfc_link link;
	struct iso14443_3a_data a;
	uint32_t misses = 0U;
	int ret = mfc_rf_open(&C.rl, rf, &link);

	if (C.src != NULL) {
		write_range(rep);
	}
	while (ret == 0) {
		ret = mfc_rf_activate(&C.rl, &a);
		if ((ret == -ENODEV) || (ret == -EBADMSG)) {
			ret = 0;
			if (++misses > LOST_MAX) {
				misses = 0U;
				if (lost()) {
					rep->reason = (C.src != NULL) ? (uint8_t)MIMC_WRITE_R_CARD_LOST
								      : 0U;
					ret = -ETIMEDOUT;
					break;
				}
			}
			(void)k_msleep(POLL_MS);
			continue;
		}
		if (ret != 0) {
			break;
		}
		misses = 0U;
		found(); /* the card is back: the absences in a row start again */
		ret = step(&a, &link, false, rep);
		if (ret == -EAGAIN) {
			ret = 0;
		} else if ((ret == -ENODEV) && !C.begun) {
			ret = 0; /* another kind of card: wait for a Classic one */
			(void)k_msleep(POLL_MS);
		} else {
			break;
		}
	}
	mfc_rf_close(&C.rl);
	return ret;
}

int mf_classic_nfcs_run_target(struct nfcs_stack *stack, const struct nfcs_target *target,
			       struct mimc_protocol_write_view *rep)
{
	struct mfc_link link;
	struct iso14443_3a_data a;
	int ret;

	if (!mfc_vendor_target(target)) {
		return -EAGAIN; /* not a card on the chip-run interface: wait */
	}
	if (C.src != NULL) {
		write_range(rep);
	}
	mimc_nfcs_identity(target, &a);
	mfc_vendor_open(&C.vl, stack, &link);
	ret = step(&a, &link, true, rep);
	return ((ret == -ENODEV) && !C.begun) ? -EAGAIN : ret;
}
