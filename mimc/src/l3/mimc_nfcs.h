/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_nfcs.h
 *  The public poll-role sessions (scan, read, write) on a zephyr-nfc-stack radio. The
 *  public functions of mimc_detect.h, mimc_poller.h and mimc_writer.h call these when
 *  mimc_run_is_radio() is true for their radio; arguments and results are theirs.
 *
 *  Private to `mimc/src/l3`; not part of the application API.
 */

#ifndef MIMC_L3_MIMC_NFCS_H_
#define MIMC_L3_MIMC_NFCS_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_desfire_admin.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_writer.h>

#ifdef __cplusplus
extern "C" {
#endif

int mimc_nfcs_detect_start(const struct device *radio, mimc_detect_cb cb, void *ctx);
int mimc_nfcs_detect_stop(const struct device *radio);
/* The poll's candidates as a list, none activated (mimc_detect_list_start). */
int mimc_nfcs_detect_list_start(const struct device *radio, mimc_detect_list_cb cb, void *ctx);
/* The card with the identifier @p uid (1..10 bytes) only (mimc_detect_start_uid). */
int mimc_nfcs_detect_start_uid(const struct device *radio, const uint8_t *uid, uint8_t uid_len,
			       mimc_detect_cb cb, void *ctx);

int mimc_nfcs_poller_start(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			   const struct mimc_auth *auth, uint32_t max_resets, mimc_poller_cb cb,
			   void *ctx);
int mimc_nfcs_poller_start_uid(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			       const struct mimc_auth *auth, uint32_t max_resets,
			       const uint8_t *uid, uint8_t uid_len, mimc_poller_cb cb, void *ctx);
int mimc_nfcs_poller_stop(const struct device *radio);

int mimc_nfcs_writer_start(const struct device *radio, const struct mimc_card *src,
			   const struct mimc_auth *auth, uint32_t flags, uint32_t max_resets,
			   mimc_writer_cb cb, void *ctx);
int mimc_nfcs_writer_stop(const struct device *radio);

/* One destructive DESFire request (mimc_desfire_admin_start); its poll-role claim is
 * MIMC_L3_OWNER_ADMIN. The caller has checked @p confirm and @p auth (mimc_desfire_admin.c). */
int mimc_nfcs_desfire_admin_start(const struct device *radio, const struct mf_desfire_data *src,
				  const struct mimc_auth *auth,
				  const struct mimc_desfire_admin_request *req,
				  const struct mimc_desfire_admin_confirm *confirm,
				  uint32_t max_resets, mimc_desfire_admin_cb cb, void *ctx);
int mimc_nfcs_desfire_admin_stop(const struct device *radio);

/* Card emulation of a card model (mimc_nfcs_listen.c). @p auth (may be NULL): the listener uses its
 * MIFARE Plus rows only, copies them into the session's own storage and checks the counts of every
 * kind as a read does (mimc_listener_start_auth()). */
int mimc_nfcs_listener_start(const struct device *radio, struct mimc_card *dev,
			     const struct mimc_auth *auth, mimc_listener_cb cb, void *ctx);
int mimc_nfcs_listener_stop(const struct device *radio);

#if defined(CONFIG_ZTEST)
/** Test accessor: true when the listen session's copy of the caller's MIFARE Plus rows holds no
 *  byte but zero and no row (always true in a build without CONFIG_MIMC_MF_PLUS_EMULATION, which
 *  holds none). It reads and never writes, and prints and returns no key byte. Thread: the
 *  runner's, or the test's with no session running or after the stop has joined the runner. */
bool mimc_l3_test_listener_creds_zero(void);

/** Test accessor: true when the session's copy of the caller's credentials and the
 *  administration's request hold no byte but zero. It reads and never writes, and prints and
 *  returns no key byte. Thread: the runner's (asked from inside a session callback, where the
 *  session's step is the caller) or the test's after the stop has joined the runner; not while
 *  another thread runs a step. */
bool mimc_nfcs_test_creds_zero(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* MIMC_L3_MIMC_NFCS_H_ */
