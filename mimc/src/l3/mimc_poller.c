/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3 poller: the public read functions of <mimc/mimc_poller.h>. The read runs on a
 * zephyr-nfc-stack radio (l3/mimc_nfcs.c): one poll-role claim, the credentials copied in at
 * start, and L3 owns the retry limit (max_resets). The arguments are checked there. A build
 * without CONFIG_MIMC_NFCS has no radio to read on: -ENODEV.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_poller.h>

#include "l3/mimc_l3_poll_ctx.h"
#include "protocols/mimc_protocol_creds.h"
#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_nfcs.h"
#endif

int mimc_l3_auth_check(const struct mimc_auth *auth)
{
	return mimc_protocol_creds_check(auth);
}

int mimc_poller_start(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
		      const struct mimc_auth *auth, uint32_t max_resets, mimc_poller_cb cb,
		      void *ctx)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_poller_start(radio, protocol, dev, auth, max_resets, cb, ctx);
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(protocol);
	ARG_UNUSED(dev);
	ARG_UNUSED(auth);
	ARG_UNUSED(max_resets);
	ARG_UNUSED(cb);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_poller_start_uid(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			  const struct mimc_auth *auth, uint32_t max_resets, const uint8_t *uid,
			  uint8_t uid_len, mimc_poller_cb cb, void *ctx)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_poller_start_uid(radio, protocol, dev, auth, max_resets, uid, uid_len, cb,
					  ctx);
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(protocol);
	ARG_UNUSED(dev);
	ARG_UNUSED(auth);
	ARG_UNUSED(max_resets);
	ARG_UNUSED(uid);
	ARG_UNUSED(uid_len);
	ARG_UNUSED(cb);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_poller_stop(const struct device *radio)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_poller_stop(radio);
#else
	ARG_UNUSED(radio);
	return 0; /* nothing runs: no session can have been started */
#endif
}
