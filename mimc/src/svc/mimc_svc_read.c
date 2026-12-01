/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The card read of the app services: scan, key lookup and read, as the shell's
 * scan_once and read_card do it, on the public <mimc/...> headers only. The
 * session callbacks run on the core worker and only copy, signal and stop.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_svc.h>
#include <mimc/mimc_types.h>

#include "mimc_svc_priv.h"
#include "mimc_svc_test.h"

/* Field cycles without the card before a read gives up (READ_FAILED -ETIMEDOUT): a card that
 * leaves mid-read fails fast instead of waiting for the timeout (the shell's READ_MAX_RESETS).
 */
#define SVC_READ_MAX_RESETS 3U

BUILD_ASSERT(SIZEOF_FIELD(struct mimc_svc_card, uid) == SIZEOF_FIELD(struct mimc_detect_event, uid),
	     "uid sizes differ");
BUILD_ASSERT(SIZEOF_FIELD(struct mimc_svc_card, protocols) ==
	     SIZEOF_FIELD(struct mimc_detect_event, protocols), "protocol list sizes differ");

struct svc_scan_wait {
	bool have; /* written on the worker before the give */
	struct mimc_detect_event ev;
};

struct svc_read_wait {
	bool have;
	struct mimc_poller_event ev;
};

/* One read at a time, a try-lock (never blocks): the waits and the key buffer below are shared
 * by every radio, and a second caller would touch them before it reaches the L3 poll claim
 * (one per role across all radios), which is also free for a moment between one call's scan and
 * read. A flag, not a K_SEM_DEFINE: zero-initialised, so no initializer macro (MISRA 9.2) and no
 * init hook; the two waits are initialised per call under it.
 */
static atomic_t svc_busy;
static struct k_sem scan_done;
static struct k_sem read_done;
static struct svc_scan_wait scan_wait;
static struct svc_read_wait read_wait;
/* The saved keys of the card being read; the poller copies them, wiped on every path. */
static struct mimc_keys_auth_buf key_buf;

static bool svc_lock_take(void)
{
	return atomic_cas(&svc_busy, 0, 1);
}

static void svc_lock_give(void)
{
	(void)atomic_clear(&svc_busy);
}

static enum mimc_step scan_cb(const struct mimc_detect_event *ev, void *ctx)
{
	struct svc_scan_wait *w = ctx;

	if (!w->have) {
		w->ev = *ev;
		w->have = true;
		k_sem_give(&scan_done);
	}
	return MIMC_STEP_STOP;
}

static enum mimc_step read_cb(const struct mimc_poller_event *ev, void *ctx)
{
	struct svc_read_wait *w = ctx;

	w->ev = *ev;
	w->have = true;
	k_sem_give(&read_done);
	return MIMC_STEP_STOP;
}

#if defined(CONFIG_ZTEST)
/* The test seam (mimc_svc_test.h): the stop after a session that succeeded, counted from the
 * seam's call, that is read as test_stop_err (0: none).
 */
static uint32_t test_stop_skip;
static int test_stop_err;

void mimc_svc_test_fail_stop(uint32_t skip, int err)
{
	test_stop_skip = skip;
	test_stop_err = err;
}
#endif

/* The answer of a session that succeeded, from its stop's result: -EIO when the stop failed a
 * clean-up step (the chip may not be idle), else 0.
 */
static int stop_eio(int stop)
{
	int s = stop;

#if defined(CONFIG_ZTEST)
	if (test_stop_err != 0) {
		if (test_stop_skip == 0U) {
			s = test_stop_err;
			test_stop_err = 0;
		} else {
			test_stop_skip--;
		}
	}
#endif
	return (s == -EIO) ? -EIO : 0;
}

/* Scan @p radio until a card or @p deadline; *card filled from the first event. @p uid of
 * @p uid_len bytes: only the card with that identifier (NULL: the first card).
 */
static int svc_scan(const struct device *radio, k_timepoint_t deadline, struct mimc_svc_card *card,
		    const uint8_t *uid, uint8_t uid_len)
{
	int stop;
	int ret;

	(void)k_sem_init(&scan_done, 0U, 1U);
	scan_wait.have = false;
	ret = (uid != NULL) ? mimc_detect_start_uid(radio, uid, uid_len, scan_cb, &scan_wait)
			    : mimc_detect_start(radio, scan_cb, &scan_wait);
	if (ret == 0) {
		(void)k_sem_take(&scan_done, sys_timepoint_timeout(deadline));
		stop = mimc_detect_stop(radio); /* joins the worker: scan_wait is stable */
		if (!scan_wait.have) {
			ret = -ETIMEDOUT;
		} else if (scan_wait.ev.err < 0) {
			ret = scan_wait.ev.err;
		} else {
			card->n = scan_wait.ev.n;
			(void)memcpy(card->protocols, scan_wait.ev.protocols,
				     sizeof(card->protocols));
			(void)memcpy(card->uid, scan_wait.ev.uid, sizeof(card->uid));
			card->uid_len = scan_wait.ev.uid_len;
			card->tech = scan_wait.ev.tech;
			ret = stop_eio(stop);
		}
	}
	return ret;
}

/* Read the scanned card into @p dev until @p deadline; @p uid of @p uid_len bytes: the card with
 * that identifier (NULL: any).
 */
static int svc_read(const struct device *radio, struct mimc_card *dev, k_timepoint_t deadline,
		    const struct mimc_auth *auth, uint8_t protocol, const uint8_t *uid,
		    uint8_t uid_len)
{
	int stop;
	int ret;

	(void)k_sem_init(&read_done, 0U, 1U);
	read_wait.have = false;
	/* A failed or empty read never shows the previous card (the poller's first step resets
	 * it too, but a session can end before that step runs).
	 */
	mimc_card_reset(dev);
	ret = (uid != NULL) ? mimc_poller_start_uid(radio, protocol, dev, auth, SVC_READ_MAX_RESETS,
						    uid, uid_len, read_cb, &read_wait)
			    : mimc_poller_start(radio, protocol, dev, auth, SVC_READ_MAX_RESETS,
						read_cb, &read_wait);
	mimc_keys_auth_wipe(&key_buf); /* copied by the poller */
	if (ret == 0) {
		(void)k_sem_take(&read_done, sys_timepoint_timeout(deadline));
		stop = mimc_poller_stop(radio); /* joins the worker: read_wait and dev are stable */
		if (!read_wait.have) {
			ret = -ETIMEDOUT;
		} else if (read_wait.ev.type == MIMC_POLLER_EV_READ_SUCCESS) {
			ret = stop_eio(stop); /* also a partial model; dev holds it either way */
		} else if (read_wait.ev.type == MIMC_POLLER_EV_READ_FAILED) {
			ret = read_wait.ev.err;
		} else {
			ret = -EIO; /* ABORTED: a radio error */
		}
	}
	return ret;
}

/* Scan, keys, read; *card->stage set to the step that failed. */
static int svc_read_locked(const struct device *radio, struct mimc_card *dev,
			   k_timepoint_t deadline, struct mimc_svc_card *card, const uint8_t *uid,
			   uint8_t uid_len)
{
	struct mimc_auth auth;
	int ret = svc_scan(radio, deadline, card, uid, uid_len);

	if (ret == 0) {
		card->stage = (uint8_t)MIMC_SVC_STAGE_KEYS;
		ret = mimc_keys_auth_for(card->uid, card->uid_len, card->protocols[0], &key_buf,
					&auth);
	}
	if (ret != 0) {
		mimc_card_reset(dev); /* the scan or the key lookup failed */
	} else {
		/* the saved keys only: the factory Classic keys are not counted */
		card->keys_tried = (uint8_t)(key_buf.classic_saved + auth.desfire_key_count);
		card->stage = (uint8_t)MIMC_SVC_STAGE_READ;
		ret = svc_read(radio, dev, deadline, &auth, card->protocols[0], uid, uid_len);
	}
	return ret;
}

int mimc_svc_read_card_uid(const struct device *radio, struct mimc_card *dev, k_timeout_t timeout,
			   struct mimc_svc_card *card, const uint8_t *uid, uint8_t uid_len)
{
	const k_timepoint_t deadline = sys_timepoint_calc(timeout);
	int ret = -EINVAL;

	if ((radio != NULL) && (dev != NULL) && (card != NULL) &&
	    ((uid == NULL) || ((uid_len != 0U) && (uid_len <= (uint8_t)sizeof(card->uid))))) {
		(void)memset(card, 0, sizeof(*card));
		card->stage = (uint8_t)MIMC_SVC_STAGE_SCAN;
		if (!svc_lock_take()) {
			ret = -EBUSY;
		} else {
			ret = svc_read_locked(radio, dev, deadline, card, uid, uid_len);
			mimc_keys_auth_wipe(&key_buf);
			svc_lock_give();
		}
	}
	return ret;
}

int mimc_svc_read_card(const struct device *radio, struct mimc_card *dev, k_timeout_t timeout,
		      struct mimc_svc_card *card)
{
	return mimc_svc_read_card_uid(radio, dev, timeout, card, NULL, 0U);
}

/* ---- the list of the cards in the field ---- */

struct svc_list_wait {
	bool have; /* written on the worker before the give */
	struct mimc_detect_list list;
};

static struct svc_list_wait list_wait;

static enum mimc_step list_cb(const struct mimc_detect_list *ev, void *ctx)
{
	struct svc_list_wait *w = ctx;

	if (!w->have) {
		w->list = *ev;
		w->have = true;
		k_sem_give(&scan_done);
	}
	return MIMC_STEP_STOP;
}

/* List the cards of the first poll that finds one, until @p timeout; the lock is held. */
static int svc_list_locked(const struct device *radio, k_timeout_t timeout,
			   struct mimc_detect_card *out, size_t cap, size_t *count)
{
	int stop;
	int ret;

	(void)k_sem_init(&scan_done, 0U, 1U);
	list_wait.have = false;
	ret = mimc_detect_list_start(radio, list_cb, &list_wait);
	if (ret == 0) {
		(void)k_sem_take(&scan_done, timeout);
		stop = mimc_detect_stop(radio); /* joins the worker: list_wait is stable */
		if (!list_wait.have) {
			ret = -ETIMEDOUT;
		} else if (list_wait.list.err < 0) {
			ret = list_wait.list.err;
		} else {
			const size_t n = MIN((size_t)list_wait.list.n, cap);

			(void)memcpy(out, list_wait.list.cards, n * sizeof(out[0]));
			*count = list_wait.list.total; /* the cards found, also those not listed */
			ret = stop_eio(stop);
		}
	}
	return ret;
}

int mimc_svc_list(const struct device *radio, k_timeout_t timeout, struct mimc_detect_card *out,
		  size_t cap, size_t *count)
{
	int ret = -EINVAL;

	if ((radio != NULL) && (out != NULL) && (cap != 0U) && (count != NULL)) {
		if (!svc_lock_take()) {
			ret = -EBUSY;
		} else {
			ret = svc_list_locked(radio, timeout, out, cap, count);
			svc_lock_give();
		}
	}
	return ret;
}

#if defined(CONFIG_ZTEST)
bool mimc_svc_test_lock_take(void)
{
	return svc_lock_take();
}

void mimc_svc_test_lock_give(void)
{
	svc_lock_give();
}

bool mimc_svc_test_keys_wiped(void)
{
	const uint8_t *b = (const uint8_t *)&key_buf;
	bool zero = true;

	for (size_t i = 0U; i < sizeof(key_buf); i++) {
		zero = zero && (b[i] == 0U);
	}
	return zero;
}
#endif
