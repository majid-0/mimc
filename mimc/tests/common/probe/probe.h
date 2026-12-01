/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file probe.h
 *  Test-only recorders for the session callbacks of the suites that run a
 *  detect, a poll and a listen session on an emulated chip.
 *  A suite keeps one struct of each kind and passes it as the callback's ctx:
 *    mimc_poller_start(..., probe_poller_cb, &pr);
 *  and reads the fields after the sessions end.
 */

#ifndef MIMC_TESTS_COMMON_PROBE_H_
#define MIMC_TESTS_COMMON_PROBE_H_

#include <stdint.h>

#include <zephyr/kernel.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>

/** What the last poller event was; the poller stops on its first event. */
struct probe_poll {
	struct k_sem done;
	atomic_t calls;
	enum mimc_poller_event_type type;
	int err;
	k_tid_t worker; /**< the thread the callback ran on */
};

/** The thread a listener callback ran on. */
struct probe_listen {
	k_tid_t worker;
};

/** The first scanner event; the scanner stops on it. */
struct probe_scan {
	struct k_sem done;
	atomic_t calls;
	struct mimc_detect_event last;
	k_tid_t worker;
};

/** mimc_poller_cb recording into @p ctx (a struct probe_poll); stops. */
enum mimc_step probe_poller_cb(const struct mimc_poller_event *ev, void *ctx);

/** mimc_listener_cb recording into @p ctx (a struct probe_listen); continues. */
enum mimc_step probe_listener_cb(const struct mimc_listener_event *ev, void *ctx);

/** mimc_detect_cb recording into @p ctx (a struct probe_scan); stops. */
enum mimc_step probe_scanner_cb(const struct mimc_detect_event *ev, void *ctx);

/** @return the stack bytes @p t has used */
uint32_t probe_stack_used(k_tid_t t);

/** Raise *@p hw to the stack bytes @p t has used. */
void probe_track(uint32_t *hw, k_tid_t t);

#endif /* MIMC_TESTS_COMMON_PROBE_H_ */
