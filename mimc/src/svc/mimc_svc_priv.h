/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_svc_priv.h
 *  The app services' private seam (mimc/src/svc/API.md, "Private seam"): the
 *  card read that clone and verify share. Not public: the public flows call it.
 */

#ifndef MIMC_SVC_NFC_SVC_PRIV_H_
#define MIMC_SVC_NFC_SVC_PRIV_H_

#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_svc.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Find the first card on @p radio and read it into @p dev (no save). Thread: not worker.
 *  Steps, errors, stages and what @p dev and @p card hold after each: mimc/src/svc/API.md,
 *  "Private seam".
 */
int mimc_svc_read_card(const struct device *radio, struct mimc_card *dev, k_timeout_t timeout,
		      struct mimc_svc_card *card);

/** As mimc_svc_read_card(), for the card with the identifier @p uid of @p uid_len bytes (1..10)
 *  only; @p uid NULL: the first card (then @p uid_len is unused). -EINVAL also for a @p uid_len
 *  outside 1..10. Thread: not worker.
 */
int mimc_svc_read_card_uid(const struct device *radio, struct mimc_card *dev, k_timeout_t timeout,
			   struct mimc_svc_card *card, const uint8_t *uid, uint8_t uid_len);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SVC_NFC_SVC_PRIV_H_ */
