/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4a_listener.h
 *  ISO/IEC 14443-4 type A card emulation filter (PICC). Runs inside a LISTEN
 *  session's callback on top of the 3A listener. At RAW/FRAME it answers
 *  RATS, PPS (106 kbit/s only) and the block protocol (chaining both
 *  ways, R(ACK)/R(NAK), S(DESELECT), S(WTX) on request) and hands whole
 *  C-APDUs to a child; at APDU the chip does the blocks (needs
 *  MIMC_RADIO_F_LISTEN_SET_ATS) and C-APDUs pass through. The context is
 *  caller-owned. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4A_ISO14443_4A_LISTENER_H_
#define MIMC_PROTOCOLS_ISO14443_4A_ISO14443_4A_LISTENER_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/iso14443_4a.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "util/mimc_isodep_link.h"
#include "protocols/iso14443_3a/iso14443_3a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct iso14443_4a_listener.state). */
#define ISO14443_4A_LISTENER_IDLE   0U /**< 3A selected, no RATS yet (or after DESELECT/HLTA/field off) */
#define ISO14443_4A_LISTENER_ACTIVE 1U /**< ATS sent; blocks flow */

#define ISO14443_4A_APDU_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_APDU_MAX, 8U)
#define ISO14443_4A_LISTENER_BLOCK_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_BLOCK_SIZE, 8U)

struct iso14443_4a_listener {
	struct iso14443_3a_listener iso;
	uint8_t level;  /**< listen level given to begin() */
	uint8_t state;  /**< ISO14443_4A_LISTENER_* */
	uint8_t cid;         /**< from RATS; 0 when CID is not supported */
	bool cid_supported;  /**< the presented ATS allows a CID (TC(1) b2, default yes) */
	bool cid_present;    /**< answer with the CID field: as the last accepted block */
	uint8_t ats_len;
	uint16_t fsd;        /**< reader's frame size from RATS, CRC included */
	uint16_t link;       /**< largest frame our radio sends, CRC included */
	const struct iso14443_4a_data *card; /**< borrowed for the session */
	/** The listen identity given to begin() (borrowed for the session): its caps are the
	 *  radio's, as data, once the host has set them (caps_set). */
	const struct mimc_emul_params *params;
	/** The block engine: PICC block number (§7.5.3.2: 1 at activation), what was sent
	 *  last, the C-APDU being assembled, the R-APDU being sent (in rapdu_data). */
	struct mimc_isodep_picc picc;
	/** ATS we present (FSCI clamped to our buffers, TA(1) 80h). */
	uint8_t ats[MIMC_EMUL_ATS_MAX];
	struct mimc_buf capdu;   /**< the C-APDU assembled / delivered (data: capdu_data) */
	struct mimc_buf rapdu;   /**< the R-APDU being sent */
	struct mimc_buf tx;      /**< one block */
	uint8_t capdu_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t capdu_parity[ISO14443_4A_APDU_PARITY_LEN];
	uint8_t rapdu_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t rapdu_parity[ISO14443_4A_APDU_PARITY_LEN];
	uint8_t tx_data[CONFIG_MIMC_ISO14443_4A_BLOCK_SIZE];
	uint8_t tx_parity[ISO14443_4A_LISTENER_BLOCK_PARITY_LEN];
};

/** A plain 4A card, one with no application: the 4A listener and the buffer of its status
 *  word (it answers a C-APDU with that word and nothing else).
 */
#define ISO14443_4A_PLAIN_SW_LEN 2U
struct iso14443_4a_plain_listener {
	struct iso14443_4a_listener l;
	struct mimc_buf sw;
	uint8_t sw_data[ISO14443_4A_PLAIN_SW_LEN];
	uint8_t sw_parity[1];
};

/** Prepare @p l and the listen parameters: the 3A identity, @p level, and
 *  out->ats = the card's ATS as presented: FSCI = MIN(card FSCI,
 *  fsxi_for(MIN(BLOCK_SIZE, link))) with link = CONFIG_MIMC_MAX_FRAME (+ 2
 *  above RAW) here and the session radio's caps.max_frame at RATS
 *  (RAW/FRAME), and TA(1) = 80h when present. The model is not
 *  changed. A card with ats_len 0 presents the TL 1 ATS {01}. Thread: any.
 *  @return 0; -EINVAL ats_len > MIMC_EMUL_ATS_MAX, a UID over MIMC_EMUL_UID_MAX bytes (a
 *          malformed saved model), an ATS that does not parse,
 *          or @p level not exactly one of RAW, FRAME, APDU
 *  @param l      caller-owned, filled
 *  @param card   borrowed; must outlive the session
 *  @param out    caller-owned, filled; must outlive the session */
int iso14443_4a_listener_begin(struct iso14443_4a_listener *l, const struct iso14443_4a_data *card,
			       uint8_t level, struct mimc_emul_params *out);

/** Largest APDU a child may receive or answer: APDU_MAX at RAW/FRAME;
 *  MIN(APDU_MAX, caps.max_frame) at APDU (CONFIG_MIMC_MAX_FRAME off a
 *  worker). Type 4 MLe = this - 2. Thread: worker only.
 *  @param l borrowed */
uint16_t iso14443_4a_listener_apdu_max(const struct iso14443_4a_listener *l);

/** Filter one event. Thread: worker only (the session callback).
 *  @return 1: *capdu is a complete C-APDU for the child (APDU: the 3A
 *          payload; RAW/FRAME: &l->capdu); the child answers with
 *          iso14443_4a_listener_send (or _wtx) and returns CONTINUE.
 *          0: handled, *cmd set: RATS → ATS, ACTIVE, CONTINUE; PPS → answered
 *          at 106 kbit/s, CONTINUE; chained I → R(ACK), CONTINUE; a C-APDU
 *          over APDU_MAX → ACKed to its end, then "67 00", CONTINUE;
 *          R(ACK)/R(NAK) → next or last block, CONTINUE; S(DESELECT) →
 *          answered, IDLE, SLEEP; a frame before RATS → RESET; an invalid
 *          block, or one for another CID → ignored, CONTINUE; 3A events as
 *          the 3A listener (IDLE on FIELD_OFF/HLTA).
 *          <0: dropped, *cmd RESET (3A errors, a send error)
 *  @param ev     borrowed
 *  @param capdu  caller-owned, filled on 1 (NULL otherwise); valid during the callback
 *  @param cmd    caller-owned, filled on 0 and < 0 */
int iso14443_4a_listener_rx(struct iso14443_4a_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **capdu, enum mimc_step *cmd);

/** Answer the delivered C-APDU. APDU: the 3A send. RAW/FRAME: @p rapdu is
 *  copied into l->rapdu and the first I-block sent (chained when longer than
 *  MIN(fsd, link) - 3, - 4 with a CID); the reader's R(ACK)s fetch the rest
 *  (iso14443_4a_listener_rx). Thread: worker only.
 *  @return 0; -EMSGSIZE @p rapdu over APDU_MAX; -EINVAL not ACTIVE; 3A send errors
 *  @param rapdu  borrowed (the APDU level may append a CRC_A at RAW: never) */
int iso14443_4a_listener_send(struct iso14443_4a_listener *l, struct mimc_buf *rapdu);

/** Ask the reader for time: RAW/FRAME sends S(WTX) with @p wtxm; the
 *  reader's S(WTX) answer re-delivers the pending C-APDU. Thread: worker only.
 *  @return 0; -ENOTSUP at APDU; -EINVAL @p wtxm 0 or > 59, or not ACTIVE;
 *          3A send errors */
int iso14443_4a_listener_wtx(struct iso14443_4a_listener *l, uint8_t wtxm);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4A_ISO14443_4A_LISTENER_H_ */
