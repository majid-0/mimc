/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file aliro_listener.h
 *  Aliro card emulation on top of the iso14443_4a listener: replays a read
 *  model verbatim. SELECT expedited -> the stored SELECT response;
 *  AUTH0 -> the stored AUTH0 response; AUTH1, EXCHANGE, LOAD CERT -> 69 82, never
 *  data; step-up AID -> 6A 81. No key agreement, signature or cipher. The
 *  context and the model are caller-owned; the step never
 *  sleeps and blocks only in the 4A send. See API.md.
 */

#ifndef MIMC_PROTOCOLS_ALIRO_ALIRO_LISTENER_H_
#define MIMC_PROTOCOLS_ALIRO_ALIRO_LISTENER_H_

#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/aliro.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Listener state (struct aliro_listener.state). */
#define ALIRO_LISTENER_IDLE       0U /**< no Aliro AID selected (also after DESELECT, HLTA, field off) */
#define ALIRO_LISTENER_SELECTED   1U /**< expedited AID selected */
#define ALIRO_LISTENER_AUTH0_DONE 2U /**< AUTH0 answered */

struct aliro_listener {
	struct iso14443_4a_listener iso;
	const struct aliro_data *card; /**< borrowed for the session */
	uint8_t state;                 /**< ALIRO_LISTENER_* */
	struct mimc_buf rsp;
	uint8_t rsp_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t rsp_parity[DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_APDU_MAX, 8U)];
};

/** Prepare @p l and the listen parameters (iso14443_4a_listener_begin with
 *  the card's 4A model). State IDLE. Thread: any.
 *  @return 0; -EINVAL as iso14443_4a_listener_begin, or a model whose
 *          lengths exceed its arrays
 *  @param l           caller-owned, filled; must outlive the session
 *  @param card        borrowed; must outlive the session; never changed
 *  @param level       MIMC_LEVEL_RAW, MIMC_LEVEL_FRAME or MIMC_LEVEL_APDU
 *  @param params_out  caller-owned, filled; must outlive the session */
int aliro_listener_begin(struct aliro_listener *l, const struct aliro_data *card, uint8_t level,
			 struct mimc_emul_params *params_out);

/** Handle one event: the card's LISTEN session callback body. Thread:
 *  worker only. A C-APDU is answered:
 *  - 00 A4 04 xx with the expedited AID: the stored SELECT response (90 00
 *    when none is stored), SELECTED; the step-up AID: 6A 81; another AID:
 *    6A 82; both leave IDLE;
 *  - CLA 80 INS 81 (AUTH1), C9 (EXCHANGE), D1 (LOAD CERT) or 82 (the
 *    pre-spec EXCHANGE), any body, any state: 69 82;
 *  - IDLE, anything else: 69 85 (CLA 80 INS 80) or 6D 00;
 *  - SELECTED/AUTH0_DONE: CLA 80 INS 80 (AUTH0) in SELECTED: the stored AUTH0
 *    response verbatim (69 85 when none is stored, or in AUTH0_DONE), AUTH0_DONE;
 *    CLA other than 80: 6E 00; any other INS: 6D 00;
 *  - a C-APDU that does not parse: 67 00.
 *  The 4A filter's DESELECT, HLTA and field off bring IDLE.
 *  @return MIMC_STEP_CONTINUE, or the 4A filter's command (SLEEP, RESET);
 *          MIMC_STEP_RESET when a reply cannot be sent
 *  @param ev borrowed */
enum mimc_step aliro_listener_step(struct aliro_listener *l, const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ALIRO_ALIRO_LISTENER_H_ */
