/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "probe.h"

enum mimc_step probe_poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	struct probe_poll *pr = ctx;

	pr->type = ev->type;
	pr->err = ev->err;
	pr->worker = k_current_get();
	(void)atomic_inc(&pr->calls);
	k_sem_give(&pr->done);
	return MIMC_STEP_STOP;
}

enum mimc_step probe_listener_cb(const struct mimc_listener_event *ev, void *ctx)
{
	struct probe_listen *lr = ctx;

	ARG_UNUSED(ev);
	lr->worker = k_current_get();
	return MIMC_STEP_CONTINUE;
}

enum mimc_step probe_scanner_cb(const struct mimc_detect_event *ev, void *ctx)
{
	struct probe_scan *sr = ctx;

	sr->last = *ev;
	sr->worker = k_current_get();
	(void)atomic_inc(&sr->calls);
	k_sem_give(&sr->done);
	return MIMC_STEP_STOP;
}

uint32_t probe_stack_used(k_tid_t t)
{
	size_t unused = 0U;

	zassert_not_null(t);
	zassert_ok(k_thread_stack_space_get(t, &unused));
	return (uint32_t)(t->stack_info.size - unused);
}

void probe_track(uint32_t *hw, k_tid_t t)
{
	*hw = MAX(*hw, probe_stack_used(t));
}
