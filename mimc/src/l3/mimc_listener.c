/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3 listener: the public emulation functions of <mimc/mimc_listener.h>. One listen-role
 * claim and one session on a zephyr-nfc-stack radio (l3/mimc_nfcs_listen.c): the card is
 * emulated from the caller's struct mimc_card in place (reader writes change it), and
 * mimc_listener_stop() reports them in dev->dirty. mimc_listener_start() is the call with no
 * credentials (mimc_listener_start_auth()). The arguments are checked there. A build
 * without CONFIG_MIMC_NFCS has no radio to emulate on: -ENODEV.
 */

#include <errno.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_listener.h>

#include "l3/mimc_l3_claim.h"
#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_nfcs.h"
#include "l3/mimc_run.h"
#endif

/* Carry-in 8: the app sees the type of an event and nothing of the frame. The
 * Classic listener's LISTEN RX carries {nr}{ar} (and later encrypted frames):
 * nothing in struct mimc_listener_event can hold one. */
BUILD_ASSERT(sizeof(struct mimc_listener_event) == sizeof(enum mimc_listener_event_type),
	     "struct mimc_listener_event must carry the event type only (no raw frame, "
	     "Classic LISTEN rx stays inside L3)");

int mimc_listener_start_auth(const struct device *radio, struct mimc_card *dev,
			     const struct mimc_auth *auth, mimc_listener_cb cb, void *ctx)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_listener_start(radio, dev, auth, cb, ctx);
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(dev);
	ARG_UNUSED(auth);
	ARG_UNUSED(cb);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_listener_start(const struct device *radio, struct mimc_card *dev, mimc_listener_cb cb,
		       void *ctx)
{
	return mimc_listener_start_auth(radio, dev, NULL, cb, ctx);
}

int mimc_listener_stop(const struct device *radio)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_listener_stop(radio);
#else
	ARG_UNUSED(radio);
	return 0; /* nothing runs: no session can have been started */
#endif
}

int mimc_listener_check(void)
{
	int ret = 0;

#if defined(CONFIG_MIMC_NFCS)
	if (mimc_run_is_runner()) {
		ret = -EDEADLK; /* a stop that holds the claim lock may be joining this thread */
	} else {
		mimc_l3_lock(MIMC_ROLE_LISTEN);
		ret = (mimc_l3_owner(MIMC_ROLE_LISTEN) != MIMC_L3_OWNER_NONE) ? -EBUSY : 0;
		mimc_l3_unlock(MIMC_ROLE_LISTEN);
	}
#endif
	return ret;
}
