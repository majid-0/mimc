/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file aliro_nfcs.h
 *  The Aliro expedited read on a zephyr-nfc-stack ISO-DEP target, run straight
 *  through over struct mimc_nfcs_io: SELECT of the expedited AID, then AUTH0 with the fixed
 *  public values of API.md, then nothing. The reply checks are aliro_rsp.h's; the activation,
 *  ISO-DEP and CRCs are the stack's. The read never sends
 *  AUTH1, EXCHANGE, LOAD CERT or CONTROL FLOW.
 *
 *  One call per target: an error of the exchange ends the call with that error (the stack takes
 *  an ISO-DEP target that failed an exchange out of step until it is released, xfer.h), and the
 *  session tries the next target; the card is never re-activated here.
 *
 *  Thread: the caller's (the session runner in a session), blocking for its exchanges.
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_ALIRO_ALIRO_NFCS_H_
#define MIMC_PROTOCOLS_ALIRO_ALIRO_NFCS_H_

#include <stdint.h>

#include <mimc/protocols/aliro.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The AUTH0 command: 5 header bytes, the data (129), Le. */
#define ALIRO_NFCS_TX_MAX 135U

/** Buffers of one read, caller-owned (they do not fit a frame of this module). */
struct aliro_nfcs {
	uint8_t tx[ALIRO_NFCS_TX_MAX];                 /**< the command */
	uint8_t rx[CONFIG_MIMC_ISO14443_4A_APDU_MAX]; /**< one response, status word included */
};

/** Read the active ISO-DEP target into @p d, whose 4A identity the caller has filled (from the
 *  target); every other field is reset here and set as it is read.
 *  @return 0, also a response longer than its array (its first bytes and its status word are
 *          kept); -ENODEV not an Aliro credential (SELECT refused, or an FCI that is not the
 *          expedited AID's); -EACCES AUTH0 refused; -EBADMSG an AUTH0 answer that does not
 *          have the shape; -EPROTO an AUTH0 answer with a 9D field (fast mode; nothing of
 *          AUTH0 is stored); -EMSGSIZE the target takes no command of ALIRO_NFCS_TX_MAX bytes
 *          (nothing sent for it); the exchange's errors (xfer.h) as they are
 *          (mimc_nfcs_ends() ends the session)
 */
int aliro_nfcs_read(const struct mimc_nfcs_io *io, struct aliro_nfcs *n, struct aliro_data *d);

/** The scan's probe: SELECT of the expedited AID answers with its FCI. One command; its
 *  buffers are the runner thread's own.
 *  @return 1 Aliro; 0 not Aliro (another answer, or the card fell silent); a negative errno that
 *          ends the session (-ECANCELED, -EIO, -EBUSY)
 */
int aliro_nfcs_detect(const struct mimc_nfcs_io *io);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ALIRO_ALIRO_NFCS_H_ */
