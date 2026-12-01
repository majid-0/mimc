/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_poller.h
 *  Read one card of a known protocol into a struct mimc_card (L3, application API).
 *
 *  One poll-role session at a time (the poll claim is shared with the scanner); the
 *  runner's session limit applies on top. Credentials are passed in: no file I/O here.
 *
 *  Every session needs exactly one mimc_poller_stop(), also after it ended on
 *  its own (READ_SUCCESS, READ_FAILED, ABORTED): until then the poll role
 *  stays claimed and mimc_poller_start() returns -EBUSY.
 *  See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_POLLER_H_
#define MIMC_NFC_POLLER_H_

#include <stdint.h>

#include <zephyr/device.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a poller callback is told.
 *  @ingroup nfc_api_session
 */
enum mimc_poller_event_type {
	/** The read finished; the device holds the card (possibly a partial
	 *  model, e.g. the pages below AUTH0 of a locked NTAG). */
	MIMC_POLLER_EV_READ_SUCCESS,
	/** The read failed; err says why. -ETIMEDOUT: max_resets consecutive
	 *  field cycles without a card (none came, or the card left) or
	 *  transient-error retries. Others from the protocol, e.g.
	 *  -ENODEV another card replaced the first. */
	MIMC_POLLER_EV_READ_FAILED,
	/** The session ended otherwise: mimc_poller_stop() before the read
	 *  finished, or a radio error (no cause is given). */
	MIMC_POLLER_EV_ABORTED
};

/** One event of a poller session, passed to mimc_poller_cb.
 *  @ingroup nfc_api_session
 */
struct mimc_poller_event {
	enum mimc_poller_event_type type; /**< which event this is */
	int err; /**< READ_FAILED: negative errno; 0 otherwise */
};

/** Session callback of a poller.
 *
 *  A session delivers exactly one event, its last, and ends whatever the callback
 *  returns (return MIMC_STEP_STOP). It may read the device on READ_SUCCESS; it must not
 *  call mimc_poller_stop() (-EDEADLK).
 *
 *  @param ev   borrowed, valid during the call
 *  @param ctx  the ctx given to mimc_poller_start()
 *  @return MIMC_STEP_STOP
 *  @note Thread: worker only.
 *  @ingroup nfc_api_session
 */
typedef enum mimc_step (*mimc_poller_cb)(const struct mimc_poller_event *ev, void *ctx);

/** Start reading @p protocol on @p radio into @p dev.
 *
 *  On 0, @p dev belongs to the session until mimc_poller_stop() returns: the
 *  session's first step (on the worker) sets it to @p protocol with empty
 *  data and dirty false, before anything is read into it. A session stopped
 *  before its first step leaves it unchanged. On any error @p dev is
 *  untouched (it may be a device a listener is emulating).
 *
 *  @param radio       borrowed; must outlive the session
 *  @param protocol    MIMC_PROTOCOL_*
 *  @param dev         caller-owned, filled; must outlive the session
 *  @param auth        borrowed, may be NULL, either pointer in it may be
 *                     NULL; the password and key bytes are copied, so the
 *                     caller's buffers need not outlive this call
 *  @param max_resets  consecutive field cycles without a card allowed: a
 *                     cycle counts when the card's activation failed, or
 *                     when it retries a transient exchange error
 *                     (-EIO, an unanswered page READ's one retry), and the count goes
 *                     back to 0 whenever an activation succeeds in a step
 *                     that does not retry (a protocol's own planned field
 *                     cycles, such
 *                     as Ultralight's before the default password, never
 *                     count; neither does the cycle that re-activates a
 *                     card the protocol halted on a radio without
 *                     MIMC_RADIO_F_POLL_WAKES_HALTED). The
 *                     read gives up with READ_FAILED -ETIMEDOUT instead
 *                     of the (max_resets+1)-th such cycle in a row.
 *                     The ISO-DEP children (Type 4, DESFire, EMV, Aliro)
 *                     restart from their first command after a field
 *                     cycle, so for them the read also gives up once its
 *                     transient retries pass max_resets in all, even with
 *                     progress (a successful activation) between them;
 *                     0 = never give up.
 *                     On a zephyr-nfc-stack radio the stack reports no field
 *                     cycle: a round counts when it has had the time to poll
 *                     every technology of the session once and reported no
 *                     card (the digital backend's poll period plus 100 ms,
 *                     CONFIG_MIMC_NFCS_NCI_ROUND_MS on a PN7160), and a
 *                     target whose read failed with a transient error counts
 *                     the same; the read gives up instead of the
 *                     (max_resets+1)-th such round or failure in a row, so
 *                     never before the stack has looked max_resets+1 times
 *  @param cb          called on the worker
 *  @param ctx         passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p radio, @p dev or @p cb is NULL, @p protocol is not in this
 *          build, or @p auth has a key count > 0 with a NULL array; -E2BIG @p auth holds
 *          more Classic keys than CONFIG_MIMC_MF_CLASSIC_KEYS_MAX, more DESFire keys than
 *          CONFIG_MIMC_MF_DESFIRE_KEYS_MAX or more Plus keys than
 *          CONFIG_MIMC_MF_PLUS_KEYS_MAX (each only when that protocol is built; nothing
 *          started); -EBUSY the poll role is claimed (another poller or the scanner, also
 *          one that ended but was not stopped), or called from a worker; -ENODEV the radio
 *          is not ready; -ENOTSUP the radio cannot poll @p protocol
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_poller_start(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
		      const struct mimc_auth *auth, uint32_t max_resets, mimc_poller_cb cb,
		      void *ctx);

/** Start reading @p protocol on @p radio into @p dev, from the card with the identifier @p uid.
 *
 *  As mimc_poller_start(), but only the card whose identifier is @p uid (@p uid_len bytes,
 *  copied) is read. On an nfc-stack radio a card with another identifier is skipped and the
 *  poll goes on. Where the read cannot choose among the cards (a protocol whose link claims
 *  the radio), the card read is compared with @p uid afterwards
 *  (mimc_card_uid()): another card is READ_FAILED with -ENODEV.
 *
 *  @param radio       as mimc_poller_start()
 *  @param protocol    as mimc_poller_start()
 *  @param dev         as mimc_poller_start()
 *  @param auth        as mimc_poller_start()
 *  @param max_resets  as mimc_poller_start()
 *  @param uid         borrowed for the call
 *  @param uid_len     bytes at @p uid, 1..10
 *  @param cb          called on the worker
 *  @param ctx         passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p uid is NULL or @p uid_len is 0 or above 10 (@p dev untouched);
 *          else as mimc_poller_start()
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_poller_start_uid(const struct device *radio, uint8_t protocol, struct mimc_card *dev,
			  const struct mimc_auth *auth, uint32_t max_resets, const uint8_t *uid,
			  uint8_t uid_len, mimc_poller_cb cb, void *ctx);

/** End the poller session on @p radio and join its worker.
 *
 *  After it returns no callback runs and the device may be read, saved or reused. The
 *  copied credentials and the protocol's session keys are wiped.
 *
 *  @param radio  borrowed
 *  @return 0, also when no poller session runs on @p radio (NULL, another radio, or the
 *          scanner holds the poll role); -EDEADLK called from a worker (e.g. the session
 *          callback); -EIO (nfc-stack radio) the stack's nfcs_stop() failed a clean-up
 *          step: the session is stopped, joined and its claim released all the same, so
 *          nothing is left to retry, but the chip may not be idle (its field may still be on)
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_poller_stop(const struct device *radio);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_POLLER_H_ */
