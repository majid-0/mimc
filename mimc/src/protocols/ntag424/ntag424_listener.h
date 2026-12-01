/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file ntag424_listener.h
 *  NTAG 424 DNA card emulation on top of the iso14443_4a listener: GET_VERSION,
 *  GET_FILE_SETTINGS/GET_FILE_IDS, AuthenticateEV2First with AES key 0, the
 *  NDEF file (file 2) read and write, plain or MAC/Full. The context and the
 *  model are caller-owned; a reader write changes the model and sets dirty.
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_NTAG424_NTAG424_LISTENER_H_
#define MIMC_PROTOCOLS_NTAG424_NTAG424_LISTENER_H_

#include <stdbool.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/ntag424.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "util/mimc_ev2.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

struct ntag424_listener {
	struct iso14443_4a_listener iso;
	struct ntag424_data *card; /**< borrowed: emulated in place; 0x8D changes it */
	const struct mimc_desfire_key *keys; /**< borrowed EV2 key rows */
	uint8_t key_count;
	struct mimc_ev2_session session;
	/** The original-key schedule during authentication (kept out of the
	 *  worker's stack: the caller-owned context holds it). */
	struct mimc_aes_ctx auth_kx;
	uint8_t rnd_b[MIMC_EV2_RND_LEN];
	uint16_t cmd_ctr;
	uint8_t pending_frame; /**< GET_VERSION next frame (1, 2) */
	uint8_t auth_step;     /**< 1: challenge sent */
	uint8_t auth_key_no;
	/** Full-mode 0x8D scratch: one padded frame, decrypted in place. */
	uint8_t wr_buf[64];
	/** A reader write changed the model. */
	bool dirty;
	struct mimc_buf rsp;
	uint8_t rsp_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t rsp_parity[DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_APDU_MAX, 8U)];
	/** Test-only: fill RndB; set after begin. */
	void (*rnd_b_fill)(uint8_t out[MIMC_EV2_RND_LEN]);
};

/** Prepare a keyless emulation (no key rows: the file settings are served
 *  plain). A reader's native write (0x8D) changes @p card.
 *  Thread: any.
 *  @return 0; -EINVAL @p card->file_size above NTAG424_FILE_MAX, or the error
 *          of iso14443_4a_listener_begin
 *  @param l           caller-owned, filled
 *  @param card        borrowed for the session; changed by a reader write; must
 *                     outlive the session
 *  @param level       listen level (as iso14443_4a_listener_begin)
 *  @param params_out  caller-owned, filled; must outlive the session
 */
int ntag424_listener_begin(struct ntag424_listener *l, struct ntag424_data *card,
			   uint8_t level, struct mimc_emul_params *params_out);

/** Prepare an authenticated emulation with @p keys. Thread: any.
 *  @return as ntag424_listener_begin
 *  @param l           caller-owned, filled
 *  @param card        borrowed for the session; changed by a reader write
 *  @param keys        borrowed EV2 AES rows, @p key_count of them; must
 *                     outlive the session; NULL only with @p key_count 0
 *  @param key_count   number of rows
 *  @param level       listen level (as iso14443_4a_listener_begin)
 *  @param params_out  caller-owned, filled; must outlive the session
 */
int ntag424_listener_begin_auth(struct ntag424_listener *l, struct ntag424_data *card,
				const struct mimc_desfire_key *keys, uint8_t key_count,
				uint8_t level, struct mimc_emul_params *params_out);

/** Handle one event: the 4A filter first, then the 424 command in the
 *  C-APDU it hands up. Thread: worker only.
 *  @return the 4A filter's command (MIMC_STEP_SLEEP after S(DESELECT), HLTA or
 *          field off, which also ends the EV2 session); MIMC_STEP_CONTINUE
 *          after an answer was sent; MIMC_STEP_RESET if the answer could not
 *          be sent
 *  @param ev  borrowed
 */
enum mimc_step ntag424_listener_step(struct ntag424_listener *l,
				       const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NTAG424_NTAG424_LISTENER_H_ */
