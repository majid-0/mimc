/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The listen-role session on a zephyr-nfc-stack radio (mimc_nfcs.h): the card model's
 * card emulation profile (the protocol layer's, mimc_protocol_nfcs.h) run as a listen job
 * of the session runner (mimc_run.h), with the listen claim of mimc_l3.h, and the stack's
 * events mapped onto the listener's. The session's copy of the MIFARE Plus key rows the caller
 * hands over (mimc_listener_start_auth()) is held here and wiped on every way out.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/stack.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>

#include "l3/mimc_l3_claim.h"
#include "l3/mimc_nfcs.h"
#include "l3/mimc_run.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "util/mimc_buf.h"

/* The listen session's state (one listen claim). */
struct nfcs_listen {
	mimc_listener_cb cb;
	void *ctx;
	struct mimc_card *dev;
	bool done; /* the callback asked to stop, or ABORTED was delivered */
	struct mimc_run_job job;
};

static struct nfcs_listen LS;

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* The session's own copy of the caller's MIFARE Plus rows: the profile's listener borrows it
 * until the stop (mimc_nfcs_listen_opts), so the caller's buffer need not outlive the start. Kept
 * out of struct nfcs_listen so that it has one place to be wiped from: a refused start, the
 * session's end (the callback's STOP, ABORTED) and the stop. Holds no row of another family's
 * card, and none at all in a build without the emulation symbol.
 */
static struct {
	struct mimc_mfp_key rows[MIMC_L3_AUTH_MFP_MAX];
	uint8_t n;
} LK;
#endif

static void listen_keys_wipe(void)
{
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	mimc_wipe(LK.rows, sizeof(LK.rows));
	LK.n = 0U;
#endif
}

/* Copy the Plus rows of @p auth for a Plus card @p dev; every other call copies nothing. */
static void listen_keys_take(const struct mimc_card *dev, const struct mimc_auth *auth)
{
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	listen_keys_wipe();
	if ((dev->protocol == MIMC_PROTOCOL_MF_PLUS) && (auth != NULL) &&
	    (auth->mfp_keys != NULL) && (auth->mfp_key_count > 0U)) {
		/* mimc_protocol_creds_check() has checked count <= MIMC_L3_AUTH_MFP_MAX */
		(void)memcpy(LK.rows, auth->mfp_keys,
			     (size_t)auth->mfp_key_count * sizeof(LK.rows[0]));
		LK.n = auth->mfp_key_count;
	}
#else
	ARG_UNUSED(dev);
	ARG_UNUSED(auth);
#endif
}

#if defined(CONFIG_ZTEST)
bool mimc_l3_test_listener_creds_zero(void)
{
	bool zero = true;

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	const uint8_t *b = (const uint8_t *)LK.rows;

	zero = (LK.n == 0U);
	for (size_t i = 0U; i < sizeof(LK.rows); i++) {
		zero = zero && (b[i] == 0U);
	}
#endif
	return zero;
}
#endif

static enum mimc_step listen_deliver(enum mimc_listener_event_type type)
{
	const struct mimc_listener_event ev = {.type = type};
	enum mimc_step step = MIMC_STEP_STOP;

	if (!LS.done) {
		/* A NULL callback is allowed (mimc_listener.h): no events, the session runs on. */
		step = (LS.cb != NULL) ? LS.cb(&ev, LS.ctx) : MIMC_STEP_CONTINUE;
		LS.done = (step == MIMC_STEP_STOP);
	}
	return step;
}

static enum mimc_step listen_event(const struct nfcs_event *ev, void *ctx)
{
	enum mimc_step step = MIMC_STEP_CONTINUE;

	ARG_UNUSED(ctx);
	mimc_nfcs_listen_event(LS.dev, ev);
	if (ev->type == NFCS_EVT_CE_ACTIVATED) {
		step = listen_deliver(MIMC_LISTENER_EV_ACTIVATED);
	} else if ((ev->type == NFCS_EVT_FIELD) && !ev->field_present) {
		step = listen_deliver(MIMC_LISTENER_EV_FIELD_OFF);
	} else {
		/* field on, deactivation: no listener event */
	}
	if (step == MIMC_STEP_STOP) {
		/* The callback ended the session: the pump takes no more frames (the handler runs
		 * inside nfcs_process(), ce.h), the stop is still owed but the keys are not.
		 */
		listen_keys_wipe();
	}
	return step;
}

static void listen_end(int err, void *ctx)
{
	ARG_UNUSED(err);
	ARG_UNUSED(ctx);
	/* The stack is stopped before the runner calls this (mimc_run.c), so no handler reads the copy. */
	listen_keys_wipe();
	(void)listen_deliver(MIMC_LISTENER_EV_ABORTED);
	LS.done = true;
}

/* Whether the radio serves the stack's ISO-DEP card on NFC-B (NFCS_CE_APDU_B_DEFINE): an NCI
 * controller (no rf.h handle; a radio of rf.h answers -ENOTSUP for that kind whatever its tiers
 * say) whose caps state listen on NFC-B at APDU. Asked before the start, so a refusal is the
 * stack's alone and the session costs nothing for it.
 */
static bool radio_serves_isodep_b(const struct device *radio)
{
	struct mimc_radio_caps caps = {0};
	bool serves = false;

	if (mimc_run_rf(radio) == NULL) {
		if (mimc_run_caps(radio, &caps) == 0) {
			serves = (caps.listen[MIMC_TECH_B] & MIMC_LEVEL_APDU) != 0U;
		}
	}
	return serves;
}

int mimc_nfcs_listener_start(const struct device *radio, struct mimc_card *dev,
			     const struct mimc_auth *auth, mimc_listener_cb cb, void *ctx)
{
	const struct nfcs_ce_profile *profile = NULL;
	struct mimc_nfcs_listen_opts opts = {0};
	int ret;

	if ((radio == NULL) || (dev == NULL)) {
		return -EINVAL; /* cb may be NULL (mimc_listener.h) */
	}
	/* The counts of every kind of key, as a read checks them, before anything starts. */
	ret = mimc_protocol_creds_check(auth);
	if (ret != 0) {
		return ret;
	}
	if (mimc_run_is_runner()) {
		return -EBUSY; /* a session callback starts no session */
	}
	if (!mimc_run_is_radio(radio)) {
		/* a radio the stack does not serve: not ready, or nothing to emulate on */
		return device_is_ready(radio) ? -ENOTSUP : -ENODEV;
	}
	ret = mimc_l3_session_open(MIMC_ROLE_LISTEN);
	if (ret == 0) {
		listen_keys_take(dev, auth);
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
		opts.mfp_keys = (LK.n > 0U) ? LK.rows : NULL;
		opts.mfp_key_count = LK.n;
#endif
		opts.iso_dep_b = radio_serves_isodep_b(radio);
		opts.no_ack = mimc_run_no_ack(radio);
		ret = mimc_nfcs_listen_profile_opts(dev, &opts, &profile);
		if (ret == 0) {
			LS.cb = cb;
			LS.ctx = ctx;
			LS.dev = dev;
			LS.done = false;
			LS.job.on_target = NULL;
			LS.job.on_ce = listen_event;
			LS.job.listen = profile;
			LS.job.on_end = listen_end;
			LS.job.ctx = NULL;
			ret = mimc_run_start(radio, &LS.job);
		}
		if (ret != 0) {
			/* A start refused after the claim was taken, by whatever step, leaves no
			 * copy. A start refused for the claim (-EBUSY) never touches the copy: it is
			 * the running session's.
			 */
			listen_keys_wipe();
		}
	}
	return mimc_l3_session_close(MIMC_ROLE_LISTEN, MIMC_L3_OWNER_LISTENER, radio, ret);
}

int mimc_nfcs_listener_stop(const struct device *radio)
{
	int ret = 0;

	if (mimc_run_is_runner()) {
		return -EDEADLK;
	}
	mimc_l3_lock(MIMC_ROLE_LISTEN);
	if ((radio != NULL) && (mimc_l3_owner(MIMC_ROLE_LISTEN) == MIMC_L3_OWNER_LISTENER) &&
	    (mimc_l3_radio(MIMC_ROLE_LISTEN) == radio)) {
		ret = mimc_run_stop(radio);
		/* Past -EINVAL and -EDEADLK the runner is joined (mimc_run.h): the claim is
		 * released whatever the stack's stop returned.
		 */
		if ((ret != -EINVAL) && (ret != -EDEADLK)) {
			mimc_nfcs_listen_stopped(LS.dev);
			listen_keys_wipe(); /* the session's copy of the Plus rows */
			mimc_l3_set(MIMC_ROLE_LISTEN, MIMC_L3_OWNER_NONE, NULL);
		}
	}
	mimc_l3_unlock(MIMC_ROLE_LISTEN);
	return ret;
}
