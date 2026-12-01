/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Clone: the card read of the app services (mimc_svc_read_card) plus the save, on the public
 * <mimc/...> headers only. The name is checked before any radio work.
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

/* The clone of mimc_svc_clone() and mimc_svc_clone_card(): @p uid of @p uid_len bytes limits the
 * read to the card with that identifier (NULL: the first card).
 */
static int clone_impl(const struct device *radio, struct mimc_card *dev, const char *name,
		      k_timeout_t timeout, struct mimc_svc_card *card, const uint8_t *uid,
		      uint8_t uid_len)
{
	int ret = -EINVAL;
	bool name_ok = true; /* NULL: no save */

	if (name != NULL) {
		name_ok = mimc_card_name_valid(name);
	}
	if ((radio != NULL) && (dev != NULL) && (card != NULL)) {
		if (!name_ok) {
			(void)memset(card, 0, sizeof(*card)); /* n = 0; dev untouched */
		} else {
			ret = mimc_svc_read_card_uid(radio, dev, timeout, card, uid, uid_len);
			if ((ret == 0) && (name != NULL)) {
				ret = mimc_card_save(dev, name); /* atomic: nothing on error */
				if (ret != 0) {
					/* dev kept: the card, to save under another name */
					card->stage = (uint8_t)MIMC_SVC_STAGE_SAVE;
				}
			}
		}
	}
	return ret;
}

int mimc_svc_clone(const struct device *radio, struct mimc_card *dev, const char *name,
		  k_timeout_t timeout, struct mimc_svc_card *card)
{
	return clone_impl(radio, dev, name, timeout, card, NULL, 0U);
}

int mimc_svc_clone_card(const struct device *radio, const struct mimc_detect_card *chosen,
			struct mimc_card *dev, const char *name, k_timeout_t timeout,
			struct mimc_svc_card *card)
{
	int ret = -EINVAL;

	if ((chosen != NULL) && (chosen->uid_len != 0U) &&
	    (chosen->uid_len <= (uint8_t)sizeof(chosen->uid))) {
		ret = clone_impl(radio, dev, name, timeout, card, chosen->uid, chosen->uid_len);
	}
	return ret;
}
