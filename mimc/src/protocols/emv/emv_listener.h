/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file emv_listener.h
 *  EMV card emulation that replays a stored read model verbatim on top of
 *  the iso14443_4a listener: SELECT PPSE / AID, GPO (format 1 only)
 *  and READ RECORD are answered from the model; GENERATE AC and every
 *  other command answer 6D 00 with no data. No cryptogram is computed. The
 *  context is caller-owned. See API.md.
 */

#ifndef MIMC_PROTOCOLS_EMV_EMV_LISTENER_H_
#define MIMC_PROTOCOLS_EMV_EMV_LISTENER_H_

#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/emv.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Session (struct emv_listener.session). */
#define EMV_SESSION_IDLE 0U /**< nothing selected (also after DESELECT, field off) */
#define EMV_SESSION_PPSE 1U /**< PPSE selected */
#define EMV_SESSION_APP  2U /**< the application selected */
#define EMV_SESSION_GPO  3U /**< GPO answered: records may be read */

struct emv_listener {
	struct iso14443_4a_listener iso;
	const struct emv_data *card; /**< borrowed for the session */
	uint8_t session;             /**< EMV_SESSION_* */
	struct mimc_buf rsp;
	uint8_t rsp_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t rsp_parity[DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_APDU_MAX, 8U)];
};

/** Prepare @p l and the listen parameters (iso14443_4a_listener_begin with
 *  card->iso14443_4a). Thread: any.
 *  @return 0; -EINVAL as iso14443_4a_listener_begin, or a stored length over
 *          its field, a cryptogram tag anywhere in an FCI, the GPO response
 *          or a record, or a value that does not walk (fail closed: the
 *          caller must not start the session)
 *  @param l caller-owned, filled; must outlive the session
 *  @param card borrowed, never changed; must outlive the session
 *  @param params_out caller-owned, filled; must outlive the session */
int emv_listener_begin(struct emv_listener *l, const struct emv_data *card, uint8_t level,
		       struct mimc_emul_params *params_out);

/** Handle one event: the whole LISTEN session callback body. Thread:
 *  worker only.
 *  SELECT (00 A4 04 00) 2PAY.SYS.DDF01 → ppse_fci 90 00; the stored AID →
 *  app_fci 90 00; another name, P1 other than 04 or an empty stored FCI →
 *  6A 82 (session IDLE). GPO (80 A8) after the AID → 90 00 with gpo_rsp
 *  when it is format 1 (80), else 80 L AIP AFL built from the model
 *  (format 1 only); any PDOL data accepted; 69 85 before the AID or
 *  after GPO. READ RECORD (00 B2) after GPO → the stored record with that
 *  SFI (P2 b8..b4) and number (P1), 90 00; else 6A 83; P2 b3..b1 not 100 →
 *  6A 86; 69 85 before GPO. A reply over the link's APDU bound → 67 00.
 *  GENERATE AC (80 AE) and every other command → 6D 00, no data, session
 *  unchanged. The 4A filter's commands are returned as is;
 *  its IDLE (DESELECT, HLTA, field off) resets the session.
 *  @return the command for the session
 *  @param ev borrowed */
enum mimc_step emv_listener_step(struct emv_listener *l, const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_EMV_EMV_LISTENER_H_ */
