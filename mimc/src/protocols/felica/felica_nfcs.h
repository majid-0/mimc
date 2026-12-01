/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file felica_nfcs.h
 *  FeliCa (JIS X 6319-4, NFC Forum Type 3) on a zephyr-nfc-stack NFC-F target: the reader, run
 *  straight through on one target over struct
 *  mimc_nfcs_io. The stack polls NFC-F and gives the card's IDm as the target's identifier;
 *  this layer sends POLL (for the PMm), Request System Code, Search Service Code and Read
 *  Without Encryption (felica/API.md). The stack's exchange to an NFC-F
 *  target carries a command without its LEN byte and CRC_F and gives the answer the same way
 *  (stack.h, xfer.h): a command here is the code, the IDm (but for POLL) and the parameters.
 *
 *  One call per target; no field cycle or re-activation here: the stack ends the call with the
 *  transport error, and the session takes the next target. No authentication, no MAC, no key
 *  (R8).
 *
 *  Thread: the caller's (the session runner in a session), blocking for its exchanges.
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_FELICA_FELICA_NFCS_H_
#define MIMC_PROTOCOLS_FELICA_FELICA_NFCS_H_

#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/stack.h>

#include <mimc/protocols/felica.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The IDm of an NFC-F Type 3 target: its identifier (the stack gives the NFCID2 of the
 *  SENSF_RES, which is the IDm).
 *  @param target  borrowed
 *  @param idm     caller-owned, FELICA_IDM_LEN bytes; written on 0
 *  @return 0; -ENODEV @p target is not an NFC-F target of the Type 3 protocol or its
 *          identifier is not 8 bytes
 */
int felica_nfcs_idm(const struct nfcs_target *target, uint8_t idm[FELICA_IDM_LEN]);

/** Read the active NFC-F target into @p d, whose @c idm the caller has set
 *  (felica_nfcs_idm()); every other field is set here. A Lite or Lite-S card gives its 28 blocks
 *  (the refused ones recorded with their status flags), a Standard card its systems, their
 *  tree and the blocks of its public services; any other card (an IC the module does not read)
 *  is the IDm and PMm alone. A read past a Kconfig ceiling is partial (@c truncated).
 *  @return 0, also a partial card; -ENODEV the card answered the POLL with another IDm; -ETIMEDOUT
 *          a card that went silent after it answered (what was read stays); -EBADMSG an answer
 *          of another command or card, or malformed; the errors of the stack as they are
 *          (mimc_nfcs_ends() ends the session)
 */
int felica_nfcs_read(const struct mimc_nfcs_io *io, struct felica_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_FELICA_FELICA_NFCS_H_ */
