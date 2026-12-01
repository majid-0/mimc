/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_writer.h
 *  Write a saved card (a struct mimc_card) back onto a card in the field (L3, application API).
 *
 *  A writer session takes the poll claim: a writer, a poller, the scanner
 *  and a DESFire admin session exclude each other. Credentials are passed in: no file I/O here.
 *
 *  Every session that started needs exactly one mimc_writer_stop(), also after
 *  it ended on its own: until then the poll role stays claimed.
 *  The enums and the report are append-only.
 *  See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_WRITER_H_
#define MIMC_NFC_WRITER_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_types.h>
#include <mimc/mimc_write_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What one unit of struct mimc_write_report is.
 *  @ingroup nfc_api_session
 */
enum mimc_write_unit {
	MIMC_WRITE_UNIT_PAGE = 0,  /**< Ultralight page, 4 B */
	MIMC_WRITE_UNIT_BYTE = 1,  /**< Type 4 NDEF message byte */
	MIMC_WRITE_UNIT_BLOCK = 2, /**< Classic block, 16 B */
	MIMC_WRITE_UNIT_FILE = 3   /**< DESFire file (standard, backup, value or record) */
};

/** Reserved: write configuration pages too. Refused with -ENOTSUP until a
 *  configuration write exists, so adding it changes no signature.
 *  @ingroup nfc_api_session
 */
#define MIMC_WRITE_F_CONFIG BIT(0)

/** The outcome of one writer session: the only input the app prints from.
 *  Holds no key, password or PACK.
 *  @ingroup nfc_api_session
 */
struct mimc_write_report {
	uint8_t protocol;     /**< the file's MIMC_PROTOCOL_* */
	uint8_t reason;       /**< enum mimc_write_reason */
	uint8_t unit;         /**< enum mimc_write_unit */
	bool verified;        /**< the whole range was read back equal */
	/** Ultralight: page 4 holds 03 00 FE 00; Type 4: NLEN 0 on the card. */
	bool header_cleared;
	/** First unit of the range (page, message byte, block); DESFire: 0. */
	uint16_t first;
	/** Last unit of the range; DESFire: the number of writable source files
	 *  - 1 (an ordinal, `at` carries the file id).
	 */
	uint16_t last;
	/** Units ACKed, counted from first (Ultralight with the NDEF header
	 *  written first: from page 5, see mf_ultralight/API.md).
	 */
	uint16_t done;
	/** The unit sent without an answer, NAKed, or the first verify mismatch;
	 *  -1 none.
	 */
	int32_t at;
	/** Reason detail: lock page, AUTH0, card max size, page or byte with data. */
	uint16_t detail;
	uint16_t skipped;     /**< Classic: data blocks left unwritten */
	uint8_t card_type;    /**< Ultralight: the card's mf_ultralight_type */
	uint8_t uid[10];      /**< the target's UID as activated */
	uint8_t uid_len;      /**< bytes of uid in use: 4, 7 or 10 */
	/** DESFire: a pending transaction or a file this run created may still
	 *  be on the card (the session was gone when cleanup would have needed
	 *  it). False for the other protocols. Data written into a file that was
	 *  already on the card is never restored, whatever this flag says.
	 */
	bool cleanup_incomplete;
};

/** What a writer callback is told.
 *  @ingroup nfc_api_session
 */
enum mimc_writer_event_type {
	/** Written and read back equal. */
	MIMC_WRITER_EV_WRITE_SUCCESS,
	/** Refused on the card or failed; err and report.reason say why. */
	MIMC_WRITER_EV_WRITE_FAILED,
	/** mimc_writer_stop() before the end, or a radio error; the report says
	 *  what the card confirmed so far.
	 */
	MIMC_WRITER_EV_ABORTED
};

/** One event of a writer session, passed to mimc_writer_cb.
 *  @ingroup nfc_api_session
 */
struct mimc_writer_event {
	enum mimc_writer_event_type type; /**< which event this is */
	int err;                        /**< WRITE_FAILED: negative errno; 0 otherwise */
	struct mimc_write_report report; /**< every event carries it */
};

/** Session callback of a writer.
 *
 *  A session delivers exactly one event, its last, and ends whatever the callback
 *  returns (return MIMC_STEP_STOP). It must not call mimc_writer_stop() (-EDEADLK).
 *
 *  @param ev   borrowed, valid during the call
 *  @param ctx  the ctx given to mimc_writer_start()
 *  @return MIMC_STEP_STOP
 *  @note Thread: worker only.
 *  @ingroup nfc_api_session
 */
typedef enum mimc_step (*mimc_writer_cb)(const struct mimc_writer_event *ev, void *ctx);

/** Tell whether @p src can be written at all.
 *
 *  The refusals of mimc_writer_start() that need no radio, for an app that wants to say
 *  so before it scans. Borrows the poll claim's context for the call, so it needs the
 *  claim free.
 *
 *  @param src  borrowed, never written
 *  @return 0; -EINVAL @p src is NULL; -ENOTSUP a protocol mimc_protocol_writable()
 *          refuses, or an Ultralight type with no write range; -ENODATA the file was not
 *          read whole (or, for DESFire, the source's own refusal: -EFBIG too large);
 *          -EBUSY the poll role is claimed, or the caller is a session callback
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_writer_check(const struct mimc_card *src);

/** Start writing @p src onto the card on @p radio.
 *
 *  Every refusal below starts nothing and delivers no event; the copied credentials are
 *  wiped.
 *
 *  @param radio       borrowed; must outlive the session
 *  @param src         borrowed for the session, never written
 *  @param auth        borrowed, may be NULL; its bytes are copied
 *  @param flags       0 or MIMC_WRITE_F_CONFIG
 *  @param max_resets  field cycles without a card allowed, as mimc_poller_start
 *                     (on a zephyr-nfc-stack radio: rounds without a card and
 *                     transient failures, as there; the end is WRITE_FAILED
 *                     -ETIMEDOUT with CARD_LOST, and uid_len 0 when no card
 *                     was ever seen)
 *  @param cb          called on the worker
 *  @param ctx         passed to @p cb; must outlive the session
 *  @return 0; -EINVAL @p radio, @p src or @p cb is NULL, @p flags holds a flag other than
 *          MIMC_WRITE_F_CONFIG, or @p auth has a Classic, DESFire or Plus key count > 0
 *          with a NULL array; -E2BIG @p auth holds more Classic, DESFire or Plus keys than
 *          the CONFIG_MIMC_MF_*_KEYS_MAX of that protocol (each only when it is built);
 *          -ENOTSUP MIMC_WRITE_F_CONFIG, a protocol mimc_protocol_writable() refuses, an
 *          Ultralight type with no write range, or a radio that cannot poll it;
 *          -ENODATA the file was not read whole; -EFBIG a DESFire source too large; -EACCES
 *          a DESFire file no saved key can write; -EBUSY the poll role is claimed (a
 *          poller, the scanner, a writer or an admin session, also one that ended but was
 *          not stopped), or called from a worker; -ENODEV the radio is not ready
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_writer_start(const struct device *radio, const struct mimc_card *src,
		     const struct mimc_auth *auth, uint32_t flags, uint32_t max_resets,
		     mimc_writer_cb cb, void *ctx);

/** End the writer session on @p radio, join its worker and wipe the copied
 *  credentials.
 *
 *  After it returns no callback runs.
 *
 *  @param radio  borrowed
 *  @return 0, also when no writer runs on @p radio; -EDEADLK called from a worker;
 *          -EIO (nfc-stack radio) the stack's nfcs_stop() failed a clean-up step: the
 *          session is stopped, joined and its claim released all the same, so nothing is
 *          left to retry, but the chip may not be idle (its field may still be on)
 *  @note Thread: not worker.
 *  @ingroup nfc_api_session
 */
int mimc_writer_stop(const struct device *radio);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_WRITER_H_ */
