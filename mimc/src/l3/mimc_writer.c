/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* L3 writer: the public write functions of <mimc/mimc_writer.h>. The write runs on a
 * zephyr-nfc-stack radio (l3/mimc_nfcs.c) under the poll claim shared with the poller and the
 * scanner; the file is borrowed const for the session and the session ends with exactly one
 * event. A build without CONFIG_MIMC_NFCS has no radio to write on: -ENODEV.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_radio.h>
#include <mimc/mimc_writer.h>

#include "l3/mimc_l3.h"
#if defined(CONFIG_MIMC_NFCS)
#include "l3/mimc_nfcs.h"
#include "l3/mimc_run.h"
#include "protocols/mimc_protocol_nfcs.h"
#endif
#include "protocols/mimc_protocol_write.h"

/* The protocols' write units are the units of the report. */
BUILD_ASSERT((int)MIMC_PROTOCOL_WRITE_PAGE == (int)MIMC_WRITE_UNIT_PAGE, "write unit page");
BUILD_ASSERT((int)MIMC_PROTOCOL_WRITE_BYTE == (int)MIMC_WRITE_UNIT_BYTE, "write unit byte");
BUILD_ASSERT((int)MIMC_PROTOCOL_WRITE_BLOCK == (int)MIMC_WRITE_UNIT_BLOCK, "write unit block");
BUILD_ASSERT((int)MIMC_PROTOCOL_WRITE_FILE == (int)MIMC_WRITE_UNIT_FILE, "write unit file");

int mimc_writer_check(const struct mimc_card *src)
{
	int ret = 0;

	if (src == NULL) {
		return -EINVAL;
	}
	if (!mimc_protocol_writable(src->protocol)) {
		return -ENOTSUP;
	}
#if defined(CONFIG_MIMC_NFCS)
	if (mimc_run_is_runner()) {
		return -EBUSY; /* a session callback takes no poll lock, like the starts */
	}
#endif
	/* The header's -EBUSY: the poll claim is free. The check of the families needs no
	 * context.
	 */
	mimc_l3_lock(MIMC_ROLE_POLL);
	if (mimc_l3_owner(MIMC_ROLE_POLL) != MIMC_L3_OWNER_NONE) {
		ret = -EBUSY;
	} else {
#if defined(CONFIG_MIMC_NFCS)
		ret = mimc_nfcs_write_check(src, NULL, false); /* no credentials: no key check */
#else
		ret = -ENOTSUP; /* no radio of this build writes */
#endif
	}
	mimc_l3_unlock(MIMC_ROLE_POLL);
	return ret;
}

int mimc_writer_start(const struct device *radio, const struct mimc_card *src,
		     const struct mimc_auth *auth, uint32_t flags, uint32_t max_resets,
		     mimc_writer_cb cb, void *ctx)
{
	if ((radio == NULL) || (src == NULL) || (cb == NULL) ||
	    ((flags & ~MIMC_WRITE_F_CONFIG) != 0U)) {
		return -EINVAL;
	}
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_writer_start(radio, src, auth, flags, max_resets, cb, ctx);
#else
	ARG_UNUSED(auth);
	ARG_UNUSED(max_resets);
	ARG_UNUSED(ctx);
	return -ENODEV;
#endif
}

int mimc_writer_stop(const struct device *radio)
{
#if defined(CONFIG_MIMC_NFCS)
	return mimc_nfcs_writer_stop(radio);
#else
	ARG_UNUSED(radio);
	return 0; /* nothing runs: no session can have been started */
#endif
}
