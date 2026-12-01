/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/iso14443_3a/iso14443_3a_listener.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file iso14443_3a_listener.h
 *  ISO/IEC 14443-3 type A card emulation filter. Runs inside a LISTEN
 *  session's callback on a radio with MIMC_RADIO_F_LISTEN_HW_ANTICOLL: the chip
 *  answers REQA/WUPA/SDD/SELECT, this layer handles the CRC_A (RAW listen
 *  level), HLTA and field-off, and hands every other frame to a child. The
 *  context is caller-owned. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3A_ISO14443_3A_LISTENER_H_
#define MIMC_PROTOCOLS_ISO14443_3A_ISO14443_3A_LISTENER_H_

#include <stdint.h>

#include <mimc/protocols/iso14443_3a.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct iso14443_3a_listener.state). */
#define ISO14443_3A_LISTENER_IDLE   0U /**< field off, halted, or not yet selected */
#define ISO14443_3A_LISTENER_ACTIVE 1U /**< selected by the reader */

#define ISO14443_3A_LISTENER_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_3A_BUF_SIZE, 8U)

struct iso14443_3a_listener {
	uint8_t level; /**< listen level (one NFC_LEVEL_* bit) given to begin() */
	uint8_t state; /**< ISO14443_3A_LISTENER_* */
	/** Reply buffer a child may build its answer in (then pass it to send). */
	struct mimc_buf tx;
	/** RAW only: the received frame with its CRC_A stripped (a copy of ev->rx). */
	struct mimc_buf rx;
	uint8_t tx_data[CONFIG_MIMC_ISO14443_3A_BUF_SIZE];
	uint8_t tx_parity[ISO14443_3A_LISTENER_PARITY_LEN];
	uint8_t rx_data[CONFIG_MIMC_ISO14443_3A_BUF_SIZE];
	uint8_t rx_parity[ISO14443_3A_LISTENER_PARITY_LEN];
	/** When not NULL, send copies the reply here instead of handing it to the session: a
	 *  card whose frames come from another emulator's frame path (a card model of
	 *  zephyr-nfc-stack's test support) is stepped synchronously and its caller sends the
	 *  reply. Cleared by begin; set after it. Caller-owned. */
	struct mimc_buf *capture;
};

/** Prepare @p l and the listen parameters (tech A, the card's UID/ATQA/SAK,
 *  no ATS, @p level) for the session start. Thread: any.
 *  @param l           caller-owned, filled
 *  @param card        borrowed; copied into @p params_out
 *  @param level       one NFC_LEVEL_* bit: MIMC_LEVEL_RAW or MIMC_LEVEL_FRAME
 *  @param params_out  caller-owned, filled; must outlive the session */
void iso14443_3a_listener_begin(struct iso14443_3a_listener *l, const struct iso14443_3a_data *card,
				uint8_t level, struct mimc_emul_params *params_out);

/** Filter one event of the stack's listen session. Thread: worker only (the session callback).
 *  @return 1: *payload is the frame for the child (RAW: l->rx, the frame
 *          without its CRC_A, or a short frame as received; FRAME: ev->rx);
 *          *cmd is untouched. 0: handled here, *cmd set (ACTIVATED,
 *          FIELD_ON, ABORTED -> CONTINUE; FIELD_OFF -> SLEEP; HLTA -> SLEEP).
 *          -EBADMSG RAW frame with a bad or missing CRC_A (not delivered);
 *          -EMSGSIZE frame larger than CONFIG_MIMC_ISO14443_3A_BUF_SIZE (RAW);
 *          -EINVAL NULL argument, RX without a frame, or a poll event
 *  @param ev       borrowed
 *  @param payload  caller-owned, filled on 1 (NULL otherwise); points into
 *                  @p l or @p ev, valid during the callback
 *  @param cmd      caller-owned, filled on 0 */
int iso14443_3a_listener_rx(struct iso14443_3a_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **payload, enum mimc_step *cmd);

/** Send a reply. RAW: CRC_A is appended to @p tx in place, except to a short
 *  (non-byte-aligned) frame such as a 4-bit ACK/NAK. FRAME: sent as-is (the
 *  chip adds the CRC). Then mimc_emul_send, or a copy into l->capture when set.
 *  Thread: worker only, or the thread that steps the card with capture set.
 *  @return 0; -EMSGSIZE no room for the CRC_A or the capture; mimc_emul_send errors
 *  @param tx  caller-owned; modified at RAW (CRC appended) */
int iso14443_3a_listener_send(struct iso14443_3a_listener *l, struct mimc_buf *tx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3A_ISO14443_3A_LISTENER_H_ */
