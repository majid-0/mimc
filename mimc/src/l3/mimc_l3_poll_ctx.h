/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_l3_poll_ctx.h
 *  The check of the credentials a poll-role session takes in (the poller, the writer and the
 *  DESFire administration). Defined in mimc_poller.c. Private to L3. See API.md.
 */

#ifndef MIMC_L3_NFC_L3_POLL_CTX_H_
#define MIMC_L3_NFC_L3_POLL_CTX_H_

#include <mimc/mimc_auth.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Check @p auth (may be NULL) before anything starts.
 *  @param auth  borrowed
 *  @return 0; -EINVAL a Classic, DESFire or Plus key count above 0 with a NULL array;
 *          -E2BIG more Classic, DESFire or Plus keys than the CONFIG_MIMC_MF_*_KEYS_MAX of
 *          that protocol (checked only when the protocol is built; otherwise its keys are
 *          ignored)
 *  @note Thread: any.
 */
int mimc_l3_auth_check(const struct mimc_auth *auth);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_L3_NFC_L3_POLL_CTX_H_ */
