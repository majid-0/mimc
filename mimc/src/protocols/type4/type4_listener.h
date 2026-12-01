/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file type4_listener.h
 *  NFC Forum Type 4 Tag card emulation on top of the iso14443_4a listener.
 *  type4_listener_step() is the whole body of a LISTEN session callback:
 *  it filters the event through the 4A listener, answers SELECT, READ BINARY
 *  and UPDATE BINARY from the caller's model and returns the command for the
 *  session. The context and the model are caller-owned. See API.md.
 */

#ifndef MIMC_PROTOCOLS_TYPE4_TYPE4_LISTENER_H_
#define MIMC_PROTOCOLS_TYPE4_TYPE4_LISTENER_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/type4.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Selected file (struct type4_listener.selected). */
#define TYPE4_SEL_NONE 0U
#define TYPE4_SEL_CC   1U
#define TYPE4_SEL_NDEF 2U

#define TYPE4_LISTENER_RSP_PARITY_LEN DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_APDU_MAX, 8U)

struct type4_listener {
	struct iso14443_4a_listener iso;
	struct type4_data *card; /**< borrowed: answered from, changed by UPDATE BINARY */
	uint8_t selected;        /**< TYPE4_SEL_* */
	bool dirty;              /**< the model changed (UPDATE BINARY) */
	struct mimc_buf rsp;
	uint8_t rsp_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t rsp_parity[TYPE4_LISTENER_RSP_PARITY_LEN];
};

/** Prepare @p l and the listen parameters (the card's 3A identity and ATS,
 *  @p level). The model is normalised for emulation: a zero version, MLe,
 *  MLc, file id or maximum size gets its default, MLe and MLc are clamped to
 *  the APDU bound of @p level (iso14443_4a_listener_apdu_max), the maximum
 *  size to NDEF_MAX. dirty is cleared, nothing is selected. Thread: any.
 *  @return 0; -EINVAL as iso14443_4a_listener_begin
 *  @param l caller-owned, filled; must outlive the session
 *  @param card borrowed, must outlive the session; changed by the reader's
 *         UPDATE BINARY and by this call
 *  @param params_out caller-owned, filled; must outlive the session */
int type4_listener_begin(struct type4_listener *l, struct type4_data *card, uint8_t level,
			 struct mimc_emul_params *params_out);

/** Handle one event: the LISTEN session callback body. Thread: worker only.
 *  @return as iso14443_4a_listener_rx's command: CONTINUE, RESET, SLEEP (on
 *          SLEEP and on a new activation nothing stays selected)
 *  @param ev borrowed */
enum mimc_step type4_listener_step(struct type4_listener *l, const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_TYPE4_TYPE4_LISTENER_H_ */
