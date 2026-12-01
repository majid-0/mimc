/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4b_nfcs.h
 *  ISO/IEC 14443-4 type B on a zephyr-nfc-stack ISO-DEP target found with NFC-B. The stack
 *  does ATTRIB, the I/R/S blocks, chaining, waiting-time extensions and DESELECT: this layer
 *  takes the card model from the activation data and passes one command APDU and its response
 *  through the stack's exchange.
 *
 *  Thread: the caller's (the session runner in a session). Private to `mimc/src`; not part
 *  of the application API.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_NFCS_H_
#define MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_NFCS_H_

#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/stack.h>

#include <mimc/protocols/iso14443_4b.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The card model from the activation data of an NFC-B target the stack activated with ISO-DEP:
 *  the 3B model of its SENSB_RES (iso14443_3b_nfcs_model()), checked for ISO-DEP in the
 *  protocol info and for CID 0 in the ATTRIB answer.
 *  @param p  borrowed; @c attrib_res_len may be 0 (a candidate), else its first byte (MBLI
 *            and CID) must have CID 0
 *  @param d  caller-owned, set; zeros on an error
 *  @return 0; -ENODEV @p p is NULL or the protocol info offers no ISO-DEP; -EBADMSG as
 *          iso14443_3b_nfcs_model(), or an ATTRIB Response with a CID other than 0
 */
int iso14443_4b_nfcs_model(const struct nfcs_nfcb_params *p, struct iso14443_4b_data *d);

/** The card model of an ISO-DEP target the stack found with NFC-B.
 *  @param target  the event's own pointer
 *  @param d       caller-owned, set; zeros on an error
 *  @return 0; -ENODEV @p target is not an ISO-DEP target of NFC-B; else as
 *          iso14443_4b_nfcs_model()
 */
int iso14443_4b_nfcs_read(const struct nfcs_target *target, struct iso14443_4b_data *d);

/** One command APDU to the active ISO-DEP target and its response APDU, as the stack's
 *  exchange gives it (chained both ways below this call). The response is of any length,
 *  empty included.
 *  @param io     the active target
 *  @param capdu  borrowed, @p n bytes (at least 1, at most @c io->max_xfer)
 *  @param rapdu  caller-owned, @p cap bytes; filled on 0
 *  @param len    out: bytes of the response, 0 on an error
 *  @return 0; -EINVAL @p n is 0; -EMSGSIZE @p n is over the target's largest command, or the
 *          response does not fit @p cap; -EBADMSG an answer that is not whole bytes; the
 *          exchange's other errors (xfer.h) as they are
 */
int iso14443_4b_nfcs_apdu(const struct mimc_nfcs_io *io, const uint8_t *capdu, size_t n,
			  uint8_t *rapdu, size_t cap, size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_NFCS_H_ */
