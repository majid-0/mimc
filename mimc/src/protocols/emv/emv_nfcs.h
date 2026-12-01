/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file emv_nfcs.h
 *  The EMV contactless read on a zephyr-nfc-stack ISO-DEP target, run straight
 *  through over struct mimc_nfcs_io: SELECT PPSE, SELECT of its first application, GET
 *  PROCESSING OPTIONS with the PDOL's data all zero, READ RECORD per AFL entry. The stores are
 *  emv_priv.h's; the activation, ISO-DEP and
 *  CRCs are the stack's. The read sends no other instruction: only A4, A8 and B2 (API.md,
 *  boundary), and no cryptogram tag reaches the model.
 *
 *  One call per target: an error of the exchange ends the call with that error (the stack takes
 *  an ISO-DEP target that failed an exchange out of step until it is released, xfer.h), and the
 *  session tries the next target; the card is never re-activated here.
 *
 *  Thread: the caller's (the session runner in a session), blocking for its exchanges.
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_EMV_EMV_NFCS_H_
#define MIMC_PROTOCOLS_EMV_EMV_NFCS_H_

#include <stdint.h>

#include <mimc/protocols/emv.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest command: GET PROCESSING OPTIONS with its data (83, length, the PDOL's zeros). */
#define EMV_NFCS_TX_MAX (5U + EMV_PDOL_MAX + 2U + 1U)

/** Buffers of one read, caller-owned (they do not fit a frame of this module). */
struct emv_nfcs {
	uint8_t tx[EMV_NFCS_TX_MAX];                   /**< the command */
	uint8_t rx[CONFIG_MIMC_ISO14443_4A_APDU_MAX]; /**< one response, status word included */
};

/** Read the active ISO-DEP target into @p d, whose 4A identity the caller has filled (from the
 *  target); every other field is reset here and set as it is read.
 *  @return 0, also a partial card (a record that is too long or holds a cryptogram tag ends
 *          its AFL entry; the model full); -ENODEV not a payment card (no PPSE, no
 *          application); -EACCES a card that wants a real terminal (a refused GPO, a PDOL over
 *          EMV_PDOL_MAX); -EBADMSG a malformed PDOL or a GPO response with no AIP or AFL; the
 *          exchange's errors (xfer.h) as they are (mimc_nfcs_ends() ends the session)
 */
int emv_nfcs_read(const struct mimc_nfcs_io *io, struct emv_nfcs *n, struct emv_data *d);

/** The scan's probe: the PPSE answers with a directory holding an application id the read
 *  accepts. One command; its buffers are the runner thread's own.
 *  @return 1 EMV; 0 not EMV (another answer, or the card fell silent); a negative errno that
 *          ends the session (-ECANCELED, -EIO, -EBUSY)
 */
int emv_nfcs_detect(const struct mimc_nfcs_io *io);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_EMV_EMV_NFCS_H_ */
