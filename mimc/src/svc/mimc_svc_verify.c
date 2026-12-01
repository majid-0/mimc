/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Verify: the card read of the app services (mimc_svc_read_card) into a scratch device, then a
 * strict comparison with the reference (mimc_card_is_equal). Nothing is saved. On the public
 * <mimc/...> headers only.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_svc.h>

#include "mimc_svc_priv.h"

int mimc_svc_verify(const struct device *radio, const struct mimc_card *ref,
		   struct mimc_card *scratch, k_timeout_t timeout, struct mimc_svc_card *card,
		   bool *equal)
{
	int ret = -EINVAL;

	if (card != NULL) {
		(void)memset(card, 0, sizeof(*card)); /* n = 0 */
	}
	if ((radio != NULL) && (ref != NULL) && (scratch != NULL) && (card != NULL) &&
	    (equal != NULL) && (ref != scratch)) {
		/* The one lock and the one deadline of the read; *card as the read leaves it. */
		ret = mimc_svc_read_card(radio, scratch, timeout, card);
		if (ret == 0) {
			*equal = mimc_card_is_equal(ref, scratch);
		}
	}
	return ret;
}
