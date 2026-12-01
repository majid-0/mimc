/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso14443_4b_listener.h
 *  ISO/IEC 14443-4 type B card emulation filter (PICC). Over the 3B listener
 *  (REQB/WUPB, ATTRIB, HLTB, CRC_B) it runs the block protocol on the shared
 *  engine (util/nfc_isodep_link) and hands complete C-APDUs to a child.
 *  Type B is RAW only. The context is caller-owned.
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_LISTENER_H_
#define MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_LISTENER_H_

#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/iso14443_4b.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "util/mimc_isodep_link.h"
#include "protocols/iso14443_3b/iso14443_3b_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct iso14443_4b_listener.state). */
#define ISO14443_4B_LISTENER_IDLE   0U /**< 3B not ACTIVE (no ATTRIB yet, or after DESELECT/HLTB/field off) */
#define ISO14443_4B_LISTENER_ACTIVE 1U /**< ATTRIB answered; blocks flow */

#define ISO14443_4B_APDU_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4B_APDU_MAX, 8U)
#define ISO14443_4B_LISTENER_BLOCK_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4B_BLOCK_SIZE, 8U)

struct iso14443_4b_listener {
	struct iso14443_3b_listener iso;
	uint8_t state;        /**< ISO14443_4B_LISTENER_* */
	uint16_t fsd;         /**< reader's frame size from ATTRIB, CRC_B included */
	uint16_t radio_frame; /**< largest frame our radio sends, CRC_B included */
	const struct iso14443_4b_data *card; /**< borrowed for the session */
	/** The listen identity given to begin() (borrowed for the session): its caps are the
	 *  radio's, as data, once the host has set them (caps_set). */
	const struct mimc_emul_params *params;
	/** The block engine: PICC block number (§7.5.3.2: 1 at activation), what was sent
	 *  last, the C-APDU being assembled, the R-APDU being sent (in rapdu_data). */
	struct mimc_isodep_picc link;
	struct mimc_buf capdu; /**< the C-APDU assembled / delivered (data: capdu_data) */
	struct mimc_buf tx;    /**< one block, CRC_B appended in place before it is sent */
	uint8_t capdu_data[CONFIG_MIMC_ISO14443_4B_APDU_MAX];
	uint8_t capdu_parity[ISO14443_4B_APDU_PARITY_LEN];
	uint8_t rapdu_data[CONFIG_MIMC_ISO14443_4B_APDU_MAX];
	uint8_t tx_data[CONFIG_MIMC_ISO14443_4B_BLOCK_SIZE];
	uint8_t tx_parity[ISO14443_4B_LISTENER_BLOCK_PARITY_LEN];
};

/** A plain 4B card, one with no application: the 4B listener and the buffer of its status
 *  word (it answers a C-APDU with that word and nothing else).
 */
#define ISO14443_4B_PLAIN_SW_LEN 2U
struct iso14443_4b_plain_listener {
	struct iso14443_4b_listener l;
	struct mimc_buf sw;
	uint8_t sw_data[ISO14443_4B_PLAIN_SW_LEN];
	uint8_t sw_parity[1];
};

/** Prepare @p l and the listen parameters (tech B, RAW): the 3B listener's. The
 *  model is not changed. Thread: any.
 *  @return 0; -EINVAL NULL argument or a card whose ATQB protocol type lacks
 *          ISO-DEP; -ENOTSUP @p level is not MIMC_LEVEL_RAW
 *  @param l           caller-owned, filled
 *  @param card        borrowed; must outlive the session
 *  @param level       MIMC_LEVEL_RAW
 *  @param out        caller-owned, filled; must outlive the session */
int iso14443_4b_listener_begin(struct iso14443_4b_listener *l, const struct iso14443_4b_data *card,
			       uint8_t level, struct mimc_emul_params *out);

/** Filter one event. Thread: worker only (the session callback).
 *  @return 1: *capdu is a complete C-APDU for the child (valid during the
 *          callback); the child answers with iso14443_4b_listener_send and
 *          returns CONTINUE. 0: handled, *cmd set: ATTRIB → state ACTIVE
 *          (block number 1, FSD from ATTRIB); chained I → R(ACK); a C-APDU over
 *          APDU_MAX → ACKed to its end, then "67 00"; R(ACK)/R(NAK) → next or
 *          last block; S(DESELECT) → answered, IDLE, the 3B card is in HALT (only WUPB wakes it;
 *          REQB and ATTRIB are silent), CONTINUE; an invalid
 *          block is ignored; 3B events as the 3B listener (IDLE on FIELD_OFF
 *          and HLTB).
 *          <0: dropped, *cmd RESET after a send error, else as the 3B listener
 *  @param ev     borrowed
 *  @param capdu  caller-owned, filled on 1 (NULL otherwise)
 *  @param cmd    caller-owned, filled on 0 and < 0 */
int iso14443_4b_listener_rx(struct iso14443_4b_listener *l, const struct mimc_emul_event *ev,
			    const struct mimc_buf **capdu, enum mimc_step *cmd);

/** Answer the delivered C-APDU: @p rapdu is copied into the listener and the
 *  first I-block sent (chained when longer than MIN(fsd, radio_frame,
 *  BLOCK_SIZE) - 3); the reader's R(ACK)s fetch the rest
 *  (iso14443_4b_listener_rx). Thread: worker only.
 *  @return 0; -EMSGSIZE @p rapdu over APDU_MAX; -EINVAL not ACTIVE; send errors
 *  @param rapdu  borrowed */
int iso14443_4b_listener_send(struct iso14443_4b_listener *l, struct mimc_buf *rapdu);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO14443_4B_ISO14443_4B_LISTENER_H_ */
