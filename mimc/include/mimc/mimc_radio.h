/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_radio.h
 *  The radios of this board and what they can do (L3, application API).
 *
 *  Radios come from the devicetree aliases nfc-radio0..nfc-radio3, in index
 *  order; number them without gaps. See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_radio
 */

#ifndef MIMC_NFC_RADIO_H_
#define MIMC_NFC_RADIO_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>

#include <mimc/mimc_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Most radios mimc_radio_get() can return (aliases nfc-radio0..3).
 *  @ingroup nfc_api_radio
 */
#define MIMC_RADIO_MAX 4

/** Get the radio behind devicetree alias nfc-radio0..3 (nfc-radio plus the index).
 *
 *  Iterate from 0 until NULL.
 *
 *  @param index  0..MIMC_RADIO_MAX-1
 *  @return the static device; NULL if @p index is outside 0..MIMC_RADIO_MAX-1 or the
 *          alias is not in the devicetree
 *  @note Thread: any.
 *  @ingroup nfc_api_radio
 */
const struct device *mimc_radio_get(int index);

/** Read what the radio can do.
 *
 *  @param radio  borrowed
 *  @param out    caller-owned, filled on 0
 *  @return 0; -EINVAL @p radio or @p out is NULL; -ENODEV the radio is not ready;
 *          the error of the radio layer's capability query (-ENOTSUP for an nfc-stack radio
 *          this build has no slot for). A controller the
 *          stack reaches through its NCI backend only is answered too: the stack states no
 *          capabilities for it, so they are what the backend does there (poll on NFC-A at
 *          the frame and APDU levels, on NFC-B at frame and APDU, on NFC-F and NFC-V at
 *          frame; listen on NFC-A at the APDU level only). A radio with an rf.h handle
 *          states what the stack's provider offers, and listen is what a start of a card of that
 *          kind does: the ST25R3916B listens on NFC-A (RAW, no caller parity, a UID of at most
 *          7 bytes: an ISO-DEP card and a frame card of type A start) and on NFC-F (RAW) only
 *          when the stack is built with CONFIG_NFC_STACK_ST25R3916_LISTEN_F (a FeliCa card then
 *          starts); the NFCT listens on NFC-A (RAW, caller parity, a UID of up to 10 bytes).
 *  @note Thread: any.
 *  @ingroup nfc_api_radio
 */
int mimc_radio_caps(const struct device *radio, struct mimc_radio_caps *out);

/** Tell whether @p radio can run @p protocol in @p role.
 *
 *  POLL: the radio has a poll level the protocol's poller runs at. A protocol that
 *  needs radio features at RAW (MIFARE Classic: custom parity) loses RAW without them.
 *  LISTEN: the radio has a listen level the protocol's listener runs at (an APDU level
 *  needs MIMC_RADIO_F_LISTEN_SET_ATS), and the features emulation needs: the protocol's
 *  listen features (MIMC_RADIO_F_LISTEN_HW_ANTICOLL for type A) plus
 *  MIMC_RADIO_F_LISTEN_SET_UID (the card is emulated with its own UID).
 *
 *  On a zephyr-nfc-stack radio the answer is the same, from mimc_radio_caps(), also for a
 *  controller the stack reaches through its NCI backend only. For that controller LISTEN also
 *  needs a card emulation profile of this build (it emulates a Type 4 tag and an ISO-DEP type A
 *  card only), so a frame-level type A card, MIFARE Plus and the cards of NFC-B, NFC-F and
 *  NFC-V are not supported there in LISTEN.
 *
 *  @param radio     borrowed
 *  @param protocol  MIMC_PROTOCOL_*
 *  @param role      MIMC_ROLE_POLL or MIMC_ROLE_LISTEN
 *  @return true if supported; false also for a NULL or not ready radio, or a protocol
 *          that is not in this build
 *  @note Thread: any.
 *  @ingroup nfc_api_radio
 */
bool mimc_protocol_supported(const struct device *radio, uint8_t protocol, enum mimc_role role);

/** Tell whether a card of @p protocol can be written (mimc_writer_start()).
 *
 *  True when the protocol is in this build, the writer is built and the protocol's
 *  poller has a write mode. Whether a radio can poll it is mimc_protocol_supported().
 *
 *  @param protocol  MIMC_PROTOCOL_*
 *  @return true if writable; false for a protocol that is out of range, not in this
 *          build or without a write mode, and always without CONFIG_MIMC_L3_WRITER
 *  @note Thread: any.
 *  @ingroup nfc_api_radio
 */
bool mimc_protocol_writable(uint8_t protocol);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_RADIO_H_ */
