/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file slix_listener.h
 *  SLIX card emulation (tech V at RAW), a child of the
 *  ISO15693-3 listener. The body of a LISTEN session callback calls
 *  slix_listener_step() for every event: the parent answers the standard
 *  commands from the model; this layer answers the NXP custom commands the
 *  replay knows (GET RANDOM NUMBER, SET PASSWORD, ENABLE PRIVACY, GET NXP
 *  SYSTEM INFORMATION, READ SIGNATURE) and answers error 01 to the rest. The
 *  privacy and protection gates are plain data in the parent's context. A
 *  password value never reaches a log or the shell. Context and model are
 *  caller-owned; nothing sleeps. See API.md.
 */

#ifndef MIMC_PROTOCOLS_SLIX_SLIX_LISTENER_H_
#define MIMC_PROTOCOLS_SLIX_SLIX_LISTENER_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/slix.h>

#include "protocols/mimc_emul.h"
#include "protocols/iso15693_3/iso15693_3_listener.h"
#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SLIX_LISTENER_TX_MAX 40U

struct slix_listener {
	struct iso15693_3_listener iso; /**< the parent's context; its card is card->iso15693_3 */
	struct slix_data *card;         /**< borrowed: answered from, changed by privacy */
	uint32_t random;                /**< the 16-bit number GET RANDOM NUMBER gave */
	bool random_valid;              /**< a GET RANDOM NUMBER was answered in this field */
	bool random_fixed;              /**< test hook: GET RANDOM NUMBER repeats @c random */
	uint8_t unlocked;               /**< bit k: password kind k was accepted in this field */
	struct mimc_buf tx;
	uint8_t tx_data[SLIX_LISTENER_TX_MAX];
	uint8_t tx_parity[DIV_ROUND_UP(SLIX_LISTENER_TX_MAX, 8U)];
};

/** Prepare @p l and the listen parameters (tech V, @p level RAW, uid_len 0).
 *  Sets the ISO15693-3 gates from the model: privacy mode, and on a SLIX2 the
 *  protection pointer and condition; nothing is unlocked. Thread: any.
 *  @return 0; -EINVAL @p level is not RAW, the UID is not a SLIX UID, or the
 *          ISO15693-3 model is inconsistent
 *  @param l          caller-owned, filled; must outlive the session
 *  @param card       borrowed; must outlive the session; changed by writes and
 *                    by the privacy commands
 *  @param params_out caller-owned, filled; must outlive the session */
int slix_listener_begin(struct slix_listener *l, struct slix_data *card, uint8_t level,
			struct mimc_emul_params *params_out);

/** One event. Thread: worker only.
 *  @return MIMC_STEP_CONTINUE always (a field change returns the card to READY
 *          and drops every unlock)
 *  @param ev borrowed */
enum mimc_step slix_listener_step(struct slix_listener *l, const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_SLIX_SLIX_LISTENER_H_ */
