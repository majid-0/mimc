/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_classic_listener.h
 *  MIFARE Classic card emulation on top of the iso14443_3a listener
 *  parameters. Serves the caller's model at RAW with custom parity (needs
 *  MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY): plain AUTH, nt, {nr}{ar} -> {at}, then
 *  encrypted frames. A key unknown in the model never authenticates. The context
 *  and the model are caller-owned; the step never sleeps. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_LISTENER_H_
#define MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_LISTENER_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/mf_classic.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "util/mimc_crypto1.h"
#include "protocols/iso14443_3a/iso14443_3a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct mf_classic_listener.state). */
#define MF_CLASSIC_LISTENER_IDLE          0U /**< selected, no authentication */
#define MF_CLASSIC_LISTENER_AUTH_NT_SENT  1U /**< nt sent, {nr}{ar} expected */
#define MF_CLASSIC_LISTENER_AUTHED        2U /**< encrypted session */
#define MF_CLASSIC_LISTENER_WRITE_PENDING 3U /**< WRITE part 2 expected */
#define MF_CLASSIC_LISTENER_VALUE_PENDING 4U /**< value operand expected */

/** NAK nibbles the listener sends (encrypted once a session is open). */
#define MF_CLASSIC_LISTENER_NAK_DENIED 0x04U /**< access conditions, unknown block, bad state */
#define MF_CLASSIC_LISTENER_NAK_CRC    0x05U /**< bad CRC_A */

struct mf_classic_listener {
	struct iso14443_3a_listener iso; /**< only its begin parameters and select state are used */
	struct mf_classic_data *card;    /**< borrowed: answered from, changed by writes */
	uint8_t state;                   /**< MF_CLASSIC_LISTENER_* */
	uint16_t auth_block, pending_block;
	uint8_t auth_key_type;
	uint32_t nt;         /**< the nt of the authentication in progress, else the next one */
	uint32_t value_reg;  /**< the value register of INC/DEC/RESTORE, for TRANSFER */
	bool value_valid;    /**< value_reg holds a value (cleared on a new session) */
	bool dirty;          /**< the model changed (a write or a transfer) */
	struct mimc_crypto1 c;
	struct mimc_buf tx;
	uint8_t tx_data[18], tx_par[3];
	/* private */
	bool key_known;      /**< the key of the authentication in progress is in the model */
	uint8_t pending_cmd; /**< the value command awaiting its operand */
};

/** Prepare @p l and the listen parameters (tech A, RAW, custom_parity true, the card's
 *  uid/atqa/sak). Thread: any.
 *  @return 0; -EINVAL @p level is not MIMC_LEVEL_RAW or the UID is not 4 or 7 bytes
 *  @param card        borrowed; must outlive the session
 *  @param params_out  caller-owned, filled; must outlive the session */
int mf_classic_listener_begin(struct mf_classic_listener *l, struct mf_classic_data *card,
			      uint8_t level, struct mimc_emul_params *params_out);

/** One event of the stack's listen session (the LISTEN session callback body). Thread: worker only.
 *  @return CONTINUE; SLEEP (halted: a plain HLTA, a failed authentication, field off);
 *          RESET (back to IDLE: a NAK, an HLTA inside the session). */
enum mimc_step mf_classic_listener_step(struct mf_classic_listener *l,
					  const struct mimc_emul_event *ev);

#if defined(CONFIG_ZTEST)
/** Test hook: the nt of the next authentication. */
void mf_classic_listener_set_nt(struct mf_classic_listener *l, uint32_t nt);
#endif

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_LISTENER_H_ */
