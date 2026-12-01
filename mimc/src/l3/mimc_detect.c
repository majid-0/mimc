/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3 scanner: the public scan functions of <mimc/mimc_detect.h>. The scan runs on a
 * zephyr-nfc-stack radio (l3/mimc_nfcs.c), under the poll claim shared with the poller;
 * the arguments are checked there. A build without CONFIG_MIMC_NFCS has no radio to scan
 * on: -ENODEV.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_detect.h>

#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_nfcs.h"
#endif

int mimc_detect_start(const struct device *radio, mimc_detect_cb cb, void *ctx)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_detect_start(radio, cb, ctx);
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(cb);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_detect_list_start(const struct device *radio, mimc_detect_list_cb cb, void *ctx)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_detect_list_start(radio, cb, ctx);
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(cb);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_detect_start_uid(const struct device *radio, const uint8_t *uid, uint8_t uid_len,
			  mimc_detect_cb cb, void *ctx)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_detect_start_uid(radio, uid, uid_len, cb, ctx);
#else
	ARG_UNUSED(radio);
	ARG_UNUSED(uid);
	ARG_UNUSED(uid_len);
	ARG_UNUSED(cb);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_detect_stop(const struct device *radio)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_detect_stop(radio);
#else
	ARG_UNUSED(radio);
	return 0; /* nothing runs: no session can have been started */
#endif
}
