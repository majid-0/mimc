/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file iso15693_3_listener.h
 *  ISO/IEC 15693-3 card emulation (tech V at RAW, mock only). The
 *  body of a LISTEN session callback calls iso15693_3_listener_rx() for
 *  every event: it checks CRC_B, applies the state (ready, quiet, selected)
 *  and addressing rules (ISO/IEC 15693-3 7.4, 10.3), answers the command set
 *  from the caller's card model and returns 1 for a custom command (>= 0xA0,
 *  for this manufacturer and this card) that its child (SLIX) answers. The
 *  child's gates are plain data in the context. Context and model are
 *  caller-owned; nothing sleeps. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_LISTENER_H_
#define MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_LISTENER_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso15693_3.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct iso15693_3_listener.state). */
#define ISO15693_3_LISTENER_READY    0U
#define ISO15693_3_LISTENER_QUIET    1U
#define ISO15693_3_LISTENER_SELECTED 2U

/** protect_cond bits (the SLIX2 protection pointer condition): read / write
 *  protect of the area below (L) and from (H) protect_from. */
#define ISO15693_3_PROT_RL 0x01U
#define ISO15693_3_PROT_WL 0x02U
#define ISO15693_3_PROT_RH 0x10U
#define ISO15693_3_PROT_WH 0x20U

#define ISO15693_3_LISTENER_TX_MAX (ISO15693_3_READ_CHUNK_MAX + 8U)

struct iso15693_3_listener {
	/* caller-owned; set by begin */
	struct iso15693_3_data *card; /**< borrowed: answered from, changed by writes */
	uint8_t state;                /**< ISO15693_3_LISTENER_* */
	bool dirty;                   /**< the model changed (write, lock) */
	/* Child gates: plain data, set by the child (SLIX), read here. Default: no
	 * gate. */
	bool privacy;        /**< standard commands are ignored (custom ones still reach the child) */
	uint16_t protect_from; /**< first block of the "high" area */
	uint8_t protect_cond;  /**< ISO15693_3_PROT_*: 0 = nothing protected */
	bool read_unlocked;    /**< the read password was accepted: reads pass */
	bool write_unlocked;   /**< the write password was accepted: writes pass */
	/** NULL: a reply is sent with mimc_emul_send(). Set by a host that takes the reply itself
	 *  (the stack's frame profile, mimc_nfcs_emul.c): the reply with its CRC_B is copied there
	 *  instead of sent. Cleared by begin.
	 */
	struct mimc_buf *capture;
	struct mimc_buf tx;     /**< a reply is built here, then iso15693_3_listener_send */
	uint8_t tx_data[ISO15693_3_LISTENER_TX_MAX];
	uint8_t tx_parity[DIV_ROUND_UP(ISO15693_3_LISTENER_TX_MAX, 8U)];
	struct mimc_buf rx;     /**< the request without CRC_B */
	uint8_t rx_data[ISO15693_3_REQ_MAX];
	uint8_t rx_parity[DIV_ROUND_UP(ISO15693_3_REQ_MAX, 8U)];
};

/** Prepare @p l and the listen parameters (tech V, @p level RAW, uid_len 0:
 *  the card answers whatever frame reaches the host). The gates are cleared.
 *  Thread: any.
 *  @return 0; -EINVAL @p level is not RAW, or the model is inconsistent
 *          (block_count without block_size, blocks_read over block_count or
 *          over the arrays)
 *  @param l          caller-owned, filled; must outlive the session
 *  @param card       borrowed; must outlive the session; changed by writes
 *  @param params_out caller-owned, filled; must outlive the session */
int iso15693_3_listener_begin(struct iso15693_3_listener *l, struct iso15693_3_data *card,
			      uint8_t level, struct mimc_emul_params *params_out);

/** One event of the stack's listen session. Thread: worker only.
 *  @return 1 a custom command for the child: *req is the request without
 *          CRC_B (flags, cmd, manufacturer, [UID], params; see
 *          iso15693_3_listener_req_params) and *cmd CONTINUE; 0 handled (a
 *          reply was sent, or none was due, or the frame was dropped: bad CRC,
 *          not for us); -EINVAL a bad argument. *cmd is CONTINUE; a field
 *          change returns the card to READY.
 *  @param ev borrowed  @param req caller-owned, filled  @param cmd caller-owned, filled */
int iso15693_3_listener_rx(struct iso15693_3_listener *l, const struct mimc_emul_event *ev,
			   const struct mimc_buf **req, enum mimc_step *cmd);

/** Send the reply in @p rsp (flags, payload): appends CRC_B and sends it.
 *  Or copy it into l->capture when set. Thread: worker only, or the thread that steps the card
 *  with capture set. @return 0; -EMSGSIZE; mimc_emul_send errors */
int iso15693_3_listener_send(struct iso15693_3_listener *l, struct mimc_buf *rsp);

/** Send an error reply (flags 01, @p code). Thread: worker only. */
int iso15693_3_listener_send_error(struct iso15693_3_listener *l, uint8_t code);

/** The parameters of a custom request handed up by rx (after the manufacturer
 *  code and the UID of an addressed request). Thread: any.
 *  @return 0; -EINVAL @p req is not a well-formed custom request
 *  @param req borrowed  @param params, n caller-owned, filled on 0 */
int iso15693_3_listener_req_params(const struct mimc_buf *req, const uint8_t **params, size_t *n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ISO15693_3_ISO15693_3_LISTENER_H_ */
