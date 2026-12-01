/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_3b_listener.h
 *  ISO/IEC 14443-3 type B card emulation filter. Type B has no hardware
 *  anticollision: this layer, in a LISTEN session's callback at
 *  RAW, answers REQB/WUPB, ATTRIB and HLTB from the card model and hands every
 *  frame of an ACTIVE card (CRC_B checked and stripped) to a child. The context
 *  is caller-owned. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_LISTENER_H_
#define MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_LISTENER_H_

#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/iso14443_3b.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct iso14443_3b_listener.state). */
#define ISO14443_3B_LISTENER_IDLE   0U /**< field off or nothing answered yet */
#define ISO14443_3B_LISTENER_READY  1U /**< ATQB sent, waiting for ATTRIB */
#define ISO14443_3B_LISTENER_ACTIVE 2U /**< ATTRIB answered; frames go to the child */
#define ISO14443_3B_LISTENER_HALT   3U /**< HLTB answered; only WUPB wakes the card */

#define ISO14443_3B_LISTENER_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_3B_BUF_SIZE, 8U)
/** Reply buffer of the 3B layer's own answers (ATQB is 14 bytes). */
#define ISO14443_3B_LISTENER_TX_LEN 16U

struct iso14443_3b_listener {
	uint8_t state;                        /**< ISO14443_3B_LISTENER_* */
	const struct iso14443_3b_data *card;  /**< borrowed; must outlive the session */
	uint8_t fsdi;                         /**< the ATTRIB's FSDI (param2 low nibble) */
	/** MIMC_LEVEL_RAW (this filter answers REQB/ATTRIB/HLTB) or MIMC_LEVEL_APDU (a chip
	 *  answers them from the ATQB in the listen parameters and runs ISO-DEP; frames are
	 *  whole APDUs)
	 */
	uint8_t level;
	/** NULL: a reply is sent with mimc_emul_send(). Set by a host that takes the reply itself (the
	 *  stack's frame profile, mimc_nfcs_emul.c): the reply, with its CRC_B at RAW, is copied
	 *  there instead of sent. Cleared by begin.
	 */
	struct mimc_buf *capture;
	/** Reply buffer (ATQB, 00 answers). A child builds its own. */
	struct mimc_buf tx;
	/** The received frame with its CRC_B stripped (a copy of ev->rx). */
	struct mimc_buf rx;
	uint8_t tx_data[ISO14443_3B_LISTENER_TX_LEN];
	uint8_t tx_parity[DIV_ROUND_UP(ISO14443_3B_LISTENER_TX_LEN, 8U)];
	uint8_t rx_data[CONFIG_MIMC_ISO14443_3B_BUF_SIZE];
	uint8_t rx_parity[ISO14443_3B_LISTENER_PARITY_LEN];
};

/** Prepare @p l and the listen parameters (tech B, @p level) for the session start.
 *  Thread: any.
 *  At MIMC_LEVEL_APDU the card's ATQB (PUPI, application data,
 *  protocol info) goes into params_out->atqb for the chip; only an ISO-DEP card
 *  (ATQB protocol type bit 1) can be presented there.
 *  @return 0; -EINVAL NULL argument; -ENOTSUP @p level is neither RAW nor APDU, or
 *          APDU for a card without ISO-DEP
 *  @param l           caller-owned, filled
 *  @param card        borrowed; must outlive the session (its PUPI, AFI and
 *                     protocol info are the card's identity)
 *  @param level       MIMC_LEVEL_RAW or MIMC_LEVEL_APDU
 *  @param params_out  caller-owned, filled; must outlive the session */
int iso14443_3b_listener_begin(struct iso14443_3b_listener *l,
			       const struct iso14443_3b_data *card, uint8_t level,
			       struct mimc_emul_params *params_out);

/** Filter one event of the stack's listen session. Thread: worker only (the session callback).
 *  REQB/WUPB (AFI 00 or matching the card's, WUPB also wakes HALT) is answered
 *  with the ATQB (READY); ATTRIB for our PUPI with 00 + CRC_B (ACTIVE); HLTB for
 *  our PUPI in READY with 00 + CRC_B (HALT, *cmd SLEEP). Everything else, and
 *  every frame not for this card, is silence. At APDU: ACTIVATED (the chip
 *  answered ATTRIB) makes it ACTIVE (0, *cmd CONTINUE); each RX in ACTIVE is a
 *  whole C-APDU, delivered as it came (1, no CRC_B); FIELD_OFF makes it IDLE.
 *  @return 1: *frame is an ACTIVE-state frame with its CRC_B stripped (valid
 *          during the callback), *cmd untouched; 0: handled here, *cmd set
 *          (CONTINUE, or SLEEP after HLTB); -EBADMSG a frame with a bad or
 *          missing CRC_B (dropped, *cmd CONTINUE); -EMSGSIZE a frame
 *          over the buffer (dropped); -EINVAL NULL argument or a poll event;
 *          mimc_emul_send errors
 *  @param ev     borrowed
 *  @param frame  caller-owned, filled on 1 (NULL otherwise)
 *  @param cmd    caller-owned, filled on 0 and on -EBADMSG/-EMSGSIZE */
int iso14443_3b_listener_rx(struct iso14443_3b_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **frame, enum mimc_step *cmd);

/** Send a reply: CRC_B is appended to @p payload in place (RAW; at APDU the
 *  R-APDU goes as it is), then mimc_emul_send, or a copy into l->capture when set.
 *  Thread: worker only, or the thread that steps the card with capture set.
 *  @return 0; -EMSGSIZE no room for the CRC_B or the capture; mimc_emul_send errors
 *  @param payload  caller-owned; modified (CRC_B appended) */
int iso14443_3b_listener_send(struct iso14443_3b_listener *l, struct mimc_buf *payload);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_3B_ISO14443_3B_LISTENER_H_ */
