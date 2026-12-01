/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_desfire_admin.h
 *  Destructive MIFARE DESFire management (L3, application API).
 *
 *  Change a key, delete a file or an application, format the card. A session takes the poll claim
 *  like a
 *  reader; it authenticates with the user's stored key (never a default
 *  key), then sends exactly one destructive command and reports what the
 *  card acknowledged. There is no dry run and no undo.
 *
 *  Every session needs a typed confirmation: the app sets
 *  `struct mimc_desfire_admin_confirm.accepted` only after the user typed
 *  `yes <UID> <operation>`; a zeroed confirmation is refused before any
 *  radio use. The UID is the card the user names, compared with the
 *  activated card before any command. The confirmation binds the operation,
 *  the UID and the target: the application (every operation but FORMAT),
 *  the file (DELETE_FILE) and the key number (CHANGE_KEY) of the request.
 *  A card in random-identifier mode cannot match a typed or saved
 *  UID. The first DESFire card presented that is not the confirmed one ends
 *  the session (it does not wait for the right card).
 *
 *  The operations are DESFire only. A saved card (`src`) is the reference
 *  state: the session refuses a partial read, an application or file the
 *  saved card does not hold, and a card whose version, key settings or key
 *  version differs. Keys are wiped on every exit; no key is logged or
 *  reported.
 *  See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_DESFIRE_ADMIN_H_
#define MIMC_NFC_DESFIRE_ADMIN_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_types.h>
#include <mimc/protocols/mf_desfire.h>
#include <mimc/protocols/mf_desfire_admin.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Check a request without a radio.
 *
 *  Runs the confirmation and the refusals that need no card.
 *
 *  @param src     borrowed saved card, must be a whole read
 *  @param auth    borrowed saved keys, may be NULL when there is none
 *  @param req     borrowed
 *  @param confirm borrowed; NULL is an unconfirmed request
 *  @return 0; -EINVAL NULL @p src/@p req, a DESFire key count with a NULL
 *          array, an unknown operation or key type, a bad AID, file or key
 *          number, or a 2K3DES/3K3DES version that does not match its key
 *          bits; -E2BIG more DESFire keys than CONFIG_MIMC_MF_DESFIRE_KEYS_MAX;
 *          -EPERM no typed confirmation, or an operation, application, file or
 *          key number that differs from the request; -ENODATA a partial saved
 *          card; -ENOENT the saved card holds no such application or file; -ENOTSUP the new key type does
 *          not fit the application or this build; -ENODEV the confirmed UID
 *          differs from the saved card; -EACCES no saved key for the operation
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_desfire_admin_check(const struct mf_desfire_data *src, const struct mimc_auth *auth,
			    const struct mimc_desfire_admin_request *req,
			    const struct mimc_desfire_admin_confirm *confirm);

/** Start one destructive DESFire session on @p radio.
 *
 *  Every refusal below starts nothing and delivers no event.
 *
 *  On a zephyr-nfc-stack radio the session is a job of the session runner: the same claim,
 *  events and errors. @p max_resets then counts, in a row, the cards whose session failed
 *  with a transient error before the destructive command went out (the card moved, a frame
 *  was damaged) and the rounds without a card (as mimc_poller_start(): the stack has had the
 *  time to poll every technology once and found none); the session ends FAILED -ETIMEDOUT
 *  with CARD_LOST instead of the (max_resets + 1)-th. Once the command went out the
 *  session ends with that outcome and never sends it again.
 *
 *  @param radio      borrowed; must outlive the session
 *  @param src        borrowed for the session, never written
 *  @param auth       borrowed, may be NULL; its bytes are copied
 *  @param req        borrowed; its new key is copied and the session's copy
 *                    is wiped on every exit
 *  @param confirm    borrowed typed confirmation
 *  @param max_resets field cycles without a card allowed, as mimc_poller_start
 *  @param cb         called on the worker
 *  @param ctx        passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p radio, @p src, @p req or @p cb is NULL, a DESFire key count with a
 *          NULL array, or a bad request (as mimc_desfire_admin_check()); -E2BIG more DESFire
 *          keys than CONFIG_MIMC_MF_DESFIRE_KEYS_MAX; -EPERM unconfirmed; -ENODATA
 *          partial saved card; -ENOENT target missing; -ENOTSUP unsupported key type or a
 *          radio that cannot poll DESFire; -ENODEV UID/source mismatch or radio not ready;
 *          -EACCES no stored key; -EBUSY the poll role is claimed (a poller, scanner,
 *          writer or admin, also one that ended but was not stopped), or called from a
 *          worker
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_desfire_admin_start(const struct device *radio, const struct mf_desfire_data *src,
			    const struct mimc_auth *auth,
			    const struct mimc_desfire_admin_request *req,
			    const struct mimc_desfire_admin_confirm *confirm, uint32_t max_resets,
			    mimc_desfire_admin_cb cb, void *ctx);

/** End the admin session on @p radio, join its worker and wipe the copied
 *  credentials, the new key and the protocol context.
 *
 *  After it returns no callback runs.
 *
 *  @param radio  borrowed
 *  @return 0, also when no admin runs on @p radio; -EDEADLK called from a worker
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_desfire_admin_stop(const struct device *radio);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_DESFIRE_ADMIN_H_ */
