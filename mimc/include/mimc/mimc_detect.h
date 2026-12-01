/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_detect.h
 *  Find out which protocol the card in the field speaks (L3, application API).
 *
 *  Flipper nfc_scanner. One scan session shares the poll claim with the poller, the writer and the
 *  DESFire admin session: while one runs, the others' start returns -EBUSY. Every session needs
 *  exactly one
 *  mimc_detect_stop(), also after it ended on its own (the callback returned STOP).
 *  See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_DETECT_H_
#define MIMC_NFC_DETECT_H_

#include <stdint.h>

#include <zephyr/device.h>

#include <mimc/mimc_protocol.h>
#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One detected card, or the final error event of a session.
 *  @ingroup nfc_api_session
 */
struct mimc_detect_event {
	/** Number of valid entries in protocols[]: 1..5 for a card, 0 for the final
	 *  error event. A child protocol supersedes its parent (NTAG/Ultralight
	 *  replaces ISO14443-3A, MIFARE Classic replaces it, the ISO-DEP children
	 *  replace ISO14443-4A, ISO14443-4B replaces -3B, SLIX replaces ISO15693-3), as
	 *  Flipper. An ISO-DEP card may match several children (a DESFire with a Type 4
	 *  application is {DESFire, Type 4}), reported in the order they are probed:
	 *  DESFire, MIFARE Plus (only if it is not a DESFire), Type 4, EMV, Aliro; a card
	 *  with SAK 0x28 that also answers the Classic probe adds MIFARE Classic last.
	 */
	uint8_t n;
	/** MIMC_PROTOCOL_* of the card, most specific first. */
	uint8_t protocols[MIMC_PROTOCOL_COUNT];
	/** UID: tech A the ISO 14443-3A UID, tech B the PUPI, tech F the IDm,
	 *  tech V the ISO 15693 UID (E0 first). Valid for uid_len bytes.
	 */
	uint8_t uid[10];
	uint8_t uid_len; /**< bytes in uid: A: 4, 7 or 10; B: 4; F: 8; V: 8 */
	/** The tech of the round that found the card (A for an error event). */
	enum mimc_tech tech;
	/** Tech A activation bytes as reported by the card (0 for other techs). */
	uint8_t sak;     /**< tech A: the SAK byte; 0 for other techs */
	uint8_t atqa[2]; /**< tech A: the ATQA bytes as reported; 0 for other techs */
	/** 0 for a detected card. Negative errno in the one final event of a
	 *  session that ended by itself (see mimc_detect_cb): then n = 0.
	 */
	int err;
};

/** Called for every card found, once per scan cycle.
 *
 *  The same card in the field again is reported again (err = 0, n = 1..5). Return
 *  MIMC_STEP_CONTINUE to scan again after the field cycle and its guard time,
 *  MIMC_STEP_STOP to end the session. Must not call mimc_detect_stop() (-EDEADLK).
 *
 *  If the session ends for any reason other than mimc_detect_stop() or the callback's
 *  own STOP (a radio error), the callback is called exactly once more with n = 0 and
 *  err = -EIO (no cause is reported); its return value is ignored. The poll claim
 *  stays held until mimc_detect_stop(), as for the poller. A stop or STOP gives no event.
 *
 *  @param ev   borrowed, valid during the call
 *  @param ctx  the ctx given to mimc_detect_start()
 *  @return MIMC_STEP_CONTINUE or MIMC_STEP_STOP
 *  @note Thread: worker only.
 *  @ingroup nfc_api_session
 */
typedef enum mimc_step (*mimc_detect_cb)(const struct mimc_detect_event *ev, void *ctx);

/** Start scanning @p radio.
 *
 *  Scans every tech that the radio can poll and a built protocol uses (A, B, F, V),
 *  one round per tech, the next tech after each field cycle. With no card in the
 *  field it scans silently: no event, no timeout; only mimc_detect_stop(), the callback
 *  returning STOP or a radio error (the final error event) ends it.
 *
 *  @param radio  borrowed; must outlive the session
 *  @param cb     called on the worker
 *  @param ctx    passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p radio or @p cb is NULL; -EBUSY the poll role is claimed (a
 *          poller or a scanner, also one that ended but was not stopped), or called
 *          from a worker; -ENODEV the radio is not ready; -ENOTSUP the radio can poll no
 *          tech of a built protocol
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_detect_start(const struct device *radio, mimc_detect_cb cb, void *ctx);

/** Most cards one mimc_detect_list holds.
 *  @ingroup nfc_api_session
 */
#define MIMC_DETECT_LIST_MAX 4U

/** One card of a poll's list: what the poll tells about it before any exchange with it.
 *  @ingroup nfc_api_session
 */
struct mimc_detect_card {
	/** The identifier, as mimc_detect_event.uid says. Valid for uid_len bytes. */
	uint8_t uid[10];
	uint8_t uid_len;          /**< bytes in uid */
	enum mimc_tech tech;      /**< the tech the card answered on */
	uint8_t atqa[2];          /**< tech A: the ATQA bytes as reported; 0 for other techs */
	uint8_t sak;              /**< tech A: the SAK byte; 0 for other techs */
	/** The family: a guess from the poll's answer only (ATQA, SAK and the protocols the
	 *  card offers; no frame is sent to it), not the verdict of mimc_detect_start(), which
	 *  probes the card.
	 */
	uint8_t protocol;
};

/** The cards one poll found, or the final error event of a list session.
 *  @ingroup nfc_api_session
 */
struct mimc_detect_list {
	/** Valid entries in cards[]: 1..MIMC_DETECT_LIST_MAX; 0 for the final error event. */
	uint8_t n;
	/** How many cards the poll found (above n when it found more than listed). */
	uint8_t total;
	/** The cards found, in the order of the poll; only the first n entries are valid. */
	struct mimc_detect_card cards[MIMC_DETECT_LIST_MAX];
	int err;        /**< 0, or the negative errno of the final error event (then n 0), as
			 *   mimc_detect_event.err */
};

/** Called for every poll that found cards, once per poll.
 *
 *  Return MIMC_STEP_CONTINUE to poll again, MIMC_STEP_STOP to end the session. The final
 *  error event and the rules of mimc_detect_cb apply. Must not call mimc_detect_stop().
 *
 *  @param ev   borrowed, valid during the call
 *  @param ctx  the ctx given to mimc_detect_list_start()
 *  @return MIMC_STEP_CONTINUE or MIMC_STEP_STOP
 *  @note Thread: worker only.
 *  @ingroup nfc_api_session
 */
typedef enum mimc_step (*mimc_detect_list_cb)(const struct mimc_detect_list *ev, void *ctx);

/** Start a scanner on @p radio that reports the cards of each poll as a list.
 *
 *  The same session as mimc_detect_start() (the poll claim, one mimc_detect_stop()). The
 *  list is the poll's candidates (up to MIMC_DETECT_LIST_MAX), none is activated or probed,
 *  and each family is guessed from the poll's answer.
 *
 *  @param radio  borrowed; must outlive the session
 *  @param cb     called on the worker
 *  @param ctx    passed to @p cb; must outlive the session
 *  @return 0; else as mimc_detect_start()
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_detect_list_start(const struct device *radio, mimc_detect_list_cb cb, void *ctx);

/** Start scanning @p radio for the one card with the identifier @p uid.
 *
 *  As mimc_detect_start(), but only the card whose identifier is @p uid (@p uid_len bytes,
 *  copied) is reported; others are skipped and the poll goes on. Only that card is
 *  activated and probed. A card that shows a new identifier on each
 *  activation (a random UID) is never found by an identifier seen earlier.
 *
 *  @param radio    borrowed; must outlive the session
 *  @param uid      borrowed for the call
 *  @param uid_len  bytes at @p uid, 1..10
 *  @param cb       called on the worker
 *  @param ctx      passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p uid is NULL or @p uid_len is 0 or above 10; else as
 *          mimc_detect_start()
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_detect_start_uid(const struct device *radio, const uint8_t *uid, uint8_t uid_len,
			  mimc_detect_cb cb, void *ctx);

/** End the scan session on @p radio and join its worker.
 *
 *  No callback runs after it returns. Releases the poll claim.
 *
 *  @param radio  borrowed
 *  @return 0, also when no scanner runs on @p radio (NULL, or the poll claim is
 *          held by a poller or on another radio); -EDEADLK called from a worker; -EIO
 *          (nfc-stack radio) the stack's nfcs_stop() failed a clean-up step: the scan is
 *          stopped, joined and the claim released all the same, so nothing is left to
 *          retry, but the chip may not be idle (its field may still be on)
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_detect_stop(const struct device *radio);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_DETECT_H_ */
