/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file felica_listener.h
 *  FeliCa card emulation (tech F, RAW). felica_listener_step() is the whole
 *  body of a LISTEN session callback: it answers the command set below
 *  from the caller's card model. The chip may answer POLL itself
 *  (MIMC_RADIO_F_LISTEN_HW_ANTICOLL, from the idm/pmm/system_code of the listen
 *  parameters); otherwise, or for a POLL the chip passed up, the listener
 *  answers it. No authentication, no MAC. The context and the model
 *  are caller-owned; the step never sleeps and blocks only in
 *  mimc_emul_send. See API.md.
 */

#ifndef MIMC_PROTOCOLS_FELICA_FELICA_LISTENER_H_
#define MIMC_PROTOCOLS_FELICA_FELICA_LISTENER_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/felica.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** felica_listener.state. */
#define FELICA_LISTENER_IDLE   0U /**< field off, or no POLL answered yet */
#define FELICA_LISTENER_ACTIVE 1U /**< the card was polled */
/** Refused by begin: the workflow cannot be emulated (UNKNOWN, or a Standard
 *  card without a system). No frame is answered. */
#define FELICA_LISTENER_OFF    2U

/** Status flag 2 values (JIS X 6319-4). */
#define FELICA_SF2_SERVICE_COUNT 0xA1U /**< number of services */
#define FELICA_SF2_BLOCK_COUNT   0xA2U /**< number of blocks */
#define FELICA_SF2_LIST_ORDER    0xA3U /**< service order in the block list */
#define FELICA_SF2_SERVICE_CODE  0xA6U /**< unknown, private or not writable service */
#define FELICA_SF2_ACCESS_MODE   0xA7U
#define FELICA_SF2_BLOCK_NUMBER  0xA8U /**< block not present or not writable */

struct felica_listener {
	/* caller-owned; set by begin */
	struct felica_data *card; /**< borrowed: answered from, changed by Lite writes */
	uint8_t state;            /**< FELICA_LISTENER_* */
	bool dirty;               /**< the model changed (a Write Without Encryption) */
	uint8_t pmm_presented[FELICA_PMM_LEN]; /**< PMm sent: MRT bytes widened to the floor */
	/** NULL: a reply is sent with mimc_emul_send(). Set by a host that takes the reply itself
	 *  (the stack's frame profile, mimc_nfcs_emul.c): the reply, LEN first and CRC_F last, is
	 *  copied there instead of sent. Cleared by begin.
	 */
	struct mimc_buf *capture;
	/* private run state (do not touch) */
	uint8_t sys;              /**< system the last POLL selected */
	struct mimc_buf tx;
	uint8_t tx_data[FELICA_FRAME_MAX + 2U];
	uint8_t tx_par[(FELICA_FRAME_MAX + 2U + 7U) / 8U];
};

/** Prepare @p l and the listen parameters (tech F, RAW, the card's IDm, the
 *  presented PMm, the first system's code or 88B4 for a Lite card, uid_len 0).
 *  dirty is cleared. The model is never changed by the widening. Thread: any.
 *  @return 0; -ENOTSUP the card cannot be emulated (l->state is
 *          FELICA_LISTENER_OFF; do not start the session) or @p level is not
 *          MIMC_LEVEL_RAW
 *  @param l          caller-owned, filled; must outlive the session, must not be copied
 *  @param card       borrowed; must outlive the session
 *  @param params_out caller-owned, filled; must outlive the session */
int felica_listener_begin(struct felica_listener *l, struct felica_data *card, uint8_t level,
			  struct mimc_emul_params *params_out);

/** Handle one event of the stack's listen session: the card's LISTEN session callback body. Thread:
 *  worker only. Answers POLL (system code FF FF or one of the card's, request
 *  code 01 adds RD), Read (06) and Write (08, Lite blocks 0x00..0x0E) Without
 *  Encryption, Request Service (02), Request Response (04), Search Service
 *  Code (0A, Standard) and Request System Code (0C). A frame with a bad CRC_F
 *  or LEN, another IDm or an unknown command is not answered.
 *  @return MIMC_STEP_CONTINUE always (a card never needs a restart)
 *  @param ev borrowed */
enum mimc_step felica_listener_step(struct felica_listener *l, const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_FELICA_FELICA_LISTENER_H_ */
