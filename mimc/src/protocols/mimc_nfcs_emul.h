/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_nfcs_emul.h
 *  The listener of an ISO-DEP type A card model as the logic of a zephyr-nfc-stack card
 *  emulation profile: an APDU-kind profile (ce.h NFCS_CE_APDU_A_DEFINE) whose handler gives each
 *  command to the card model's listener (protocols/mimc_protocol_listen.h) as an RX event and
 *  sends the reply the listener gave, taken from the 3A filter's capture. The field, the
 *  activation and the deactivation reach the listener as its events; the identity is the
 *  model's; what a reader wrote goes back to the model, dirty set. A MIFARE Plus SL3 card is one
 *  of these (a build with CONFIG_MIMC_MF_PLUS_EMULATION): its listener is begun with the key rows
 *  a session lends (struct mimc_nfcs_listen_opts), and the stack hands it each Plus command as it
 *  is. The rows of
 *  mimc_nfcs_listen_profile() (mimc_protocol_nfcs.h) say which protocols it hosts. It names a
 *  family only to pick the kind: a bare 3A card and the Ultralight / NTAG family answer frames,
 *  and are a frame-kind profile (NFCS_CE_FRAME_A_DEFINE, the stack removes and adds the CRC_A, a
 *  4-bit ACK or NAK goes out as it is; a radio that sends none sets struct
 *  mimc_nfcs_listen_opts no_ack); every other family answers APDUs. The cards of NFC-B,
 *  NFC-F and NFC-V (3B, 4B, FeliCa, ISO 15693-3, SLIX) are the stack's frame kind of their
 *  technology, their listeners begun at RAW: a 4B card runs its block protocol on the 3B
 *  listener, and the host sets its frame bound in the listen identity. A 4B card is the one
 *  exception, on a radio that serves the stack's ISO-DEP card on NFC-B (an NCI controller:
 *  struct mimc_nfcs_listen_opts, iso_dep_b): there it is an APDU-kind profile
 *  (NFCS_CE_APDU_B_DEFINE), its listener begun at the APDU level, the controller running the
 *  blocks. A radio of rf.h answers -ENOTSUP for that kind, and a 3B card is the frame kind on
 *  every radio. The frame kinds of NFC-B and NFC-V, which no radio of the pinned stack takes,
 *  are built only with CONFIG_MIMC_ISO14443_3B_EMULATION and CONFIG_MIMC_ISO15693_3_EMULATION.
 *
 *  One session at a time (one listen claim). Thread: the runner thread, or the caller's before
 *  the session starts and after its join.
 *
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_MIMC_NFCS_EMUL_H_
#define MIMC_PROTOCOLS_MIMC_NFCS_EMUL_H_

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>

#ifdef __cplusplus
extern "C" {
#endif

struct mimc_nfcs_listen_opts;

/** The profile that presents @p dev, a card whose protocol has a listener at APDU level. The
 *  listener works on a copy of the model, begun here; the profile is borrowed by the stack until
 *  the session stops. @p opts (may be NULL) holds what the session lends: the key rows of a MIFARE
 *  Plus card, which are borrowed until mimc_nfcs_emul_stopped() and never copied, and whether the
 *  radio serves the stack's ISO-DEP card on NFC-B (a 4B card). After a refused
 *  begin the listener's context is zero.
 *  @return 0; -ENOTSUP the protocol has no listener or does not take its level (APDU, or FRAME
 *          for 3A and Ultralight: an Ultralight type whose protection pages do not fit); a
 *          MIFARE Plus card with no usable row, or at SL1 or SL2;
 *          -EINVAL the model is malformed (an identity the stack cannot present, an ATS or a
 *          model the listener refuses)
 */
int mimc_nfcs_emul_profile(const struct mimc_card *dev, const struct mimc_nfcs_listen_opts *opts,
			   const struct nfcs_ce_profile **out);

/** A card emulation event of the profile (runner thread, between two nfcs_process() calls): the
 *  listener gets the field, the activation; what a reader wrote goes back to @p dev when the
 *  reader lets go.
 */
void mimc_nfcs_emul_event(struct mimc_card *dev, const struct nfcs_event *ev);

/** The session has stopped (its runner joined): what a reader wrote is in @p dev, dirty set,
 *  and the listener's session material is wiped.
 */
void mimc_nfcs_emul_stopped(struct mimc_card *dev);

#if defined(CONFIG_ZTEST)
union mimc_l3_listen_ctx;

/** Test hook: the listener's context of the session, to read that it is zero after a stop and
 *  after a refused begin. Thread: test thread, with no session running. */
const union mimc_l3_listen_ctx *mimc_nfcs_emul_test_ctx(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MIMC_NFCS_EMUL_H_ */
