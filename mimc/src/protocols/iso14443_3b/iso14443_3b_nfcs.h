/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_3b_nfcs.h
 *  ISO/IEC 14443-3 type B on a zephyr-nfc-stack NFC-B target. The stack polls and activates
 *  the card (REQB/WUPB, slot handling, ATTRIB, HLTB, the frames' CRC_B): this layer takes
 *  the card model from what the stack kept of the activation, the SENSB_RES, which is the ATQB
 *  without its first byte (iso14443_3b/API.md). No frame is sent.
 *
 *  Thread: the caller's (the session runner in a session). Private to `mimc/src`; not part
 *  of the application API.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_NFCS_H_
#define MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_NFCS_H_

#include <nfc_stack/stack.h>

#include <mimc/protocols/iso14443_3b.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The card model from the SENSB_RES of an NFC-B target (the ATQB without its first byte): the
 *  PUPI, the application data and the protocol info. The extended byte, when the card sent
 *  one, is no part of the model.
 *  @param p  borrowed; its @c sensb_res_len must be 11 or 12
 *  @param d  caller-owned, set; zeros on an error
 *  @return 0; -EBADMSG a SENSB_RES of another length (none kept, or over 12 bytes);
 *          -ENODEV @p p is NULL
 */
int iso14443_3b_nfcs_model(const struct nfcs_nfcb_params *p, struct iso14443_3b_data *d);

/** The card model of an NFC-B target the stack found.
 *  @param target  the event's own pointer (nfcs_target_nfcb() finds the stack from it)
 *  @param d       caller-owned, set; zeros on an error
 *  @return 0; -ENODEV @p target is not an NFC-B target; -EBADMSG as iso14443_3b_nfcs_model()
 */
int iso14443_3b_nfcs_read(const struct nfcs_target *target, struct iso14443_3b_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_NFCS_H_ */
