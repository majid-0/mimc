/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_plus_listener.h
 *  MIFARE Plus card-emulation slot on top of the iso14443_4a listener. At the
 *  default build the emulation is not compiled: begin refuses the session
 *  with -ENOTSUP. With CONFIG_MIMC_MF_PLUS_EMULATION and caller-provided
 *  keys, begin_auth serves GET_VERSION, first/following SL3 authentication,
 *  encrypted READ 0x31 and WRITE 0xA1 from the model's block store; hosted
 *  on the stack's APDU card (mimc_nfcs_emul.c) at MIMC_LEVEL_APDU. The
 *  context and the model are caller-owned. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_LISTENER_H_
#define MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_LISTENER_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/mf_plus.h>

#include "protocols/mimc_emul.h"
#include "protocols/mf_plus/mf_plus_cmd.h"
#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

struct mf_plus_listener {
	struct iso14443_4a_listener iso;
	struct mf_plus_data *card; /**< borrowed: must outlive the session */
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	/** Borrowed user keys (rows from the saved card); NULL/0 serves none. */
	const struct mimc_mfp_key *keys;
	uint8_t key_count;
	/* SL3 session; wiped by SELECT/activation, a field cycle, an error
	 * status, DESELECT and mimc_listener_stop.
	 */
	struct mimc_aes_ctx kx;    /**< key of the authentication in progress */
	struct mimc_aes_ctx k_enc; /**< MFP Kenc */
	struct mimc_aes_ctx k_mac; /**< MFP Kmac */
	uint8_t rnd_a[MF_PLUS_RND_SIZE];
	uint8_t rnd_b[MF_PLUS_RND_SIZE];
	uint8_t ti[MF_PLUS_TI_SIZE];
	uint16_t r_ctr;
	uint16_t w_ctr;
	uint8_t auth_step;   /**< 0 idle, 1 first challenge, 2 following challenge */
	bool authed;
	uint8_t version_frame; /**< GET_VERSION: next frame (0..3) */
	/** A reader write changed the model (L3 reports dev->dirty). */
	bool dirty;
	/** Test-only: fill RndB/TI instead of sys_csrand_get(); set after begin. */
	void (*rnd_b_fill)(uint8_t out[MF_PLUS_RND_SIZE]);
	void (*ti_fill)(uint8_t out[MF_PLUS_TI_SIZE]);
	struct mimc_buf rsp;
	uint8_t rsp_data[1U + (2U * MIMC_AES_BLOCK)];
	uint8_t rsp_parity[DIV_ROUND_UP(1U + (2U * MIMC_AES_BLOCK), 8U)];
#endif
};

/** Prepare @p l. Thread: any.
 *  @return -ENOTSUP (the unkeyed card answers nothing; use begin_auth with a
 *          key source)
 *  @param l caller-owned  @param card borrowed  @param level the listen level
 *  @param params_out caller-owned */
int mf_plus_listener_begin(struct mf_plus_listener *l, struct mf_plus_data *card, uint8_t level,
			   struct mimc_emul_params *params_out);

/** As mf_plus_listener_begin with @p keys (@p key_count rows borrowed). Only
 *  an SL3 model with at least one usable row gets a session: a row is usable
 *  when its key block is 4000h..404Fh and its UID scope is empty or the
 *  model's own; of two usable rows for one key block the first is used.
 *  SL1/SL2 are refused (-ENOTSUP) because this listener serves no plain or
 *  Crypto1 path. At MIMC_LEVEL_APDU the stack hands over each Plus command as
 *  it is. Thread: any.
 *  @return 0; -ENOTSUP no usable row, SL1/SL2 or a build without the
 *          emulation; -EINVAL @p card has 0 or more than 256 blocks, or the
 *          4A part refuses the model
 *  @param l caller-owned  @param card borrowed  @param keys borrowed
 *  @param level MIMC_LEVEL_RAW, MIMC_LEVEL_FRAME or MIMC_LEVEL_APDU
 *  @param params_out caller-owned
 */
int mf_plus_listener_begin_auth(struct mf_plus_listener *l, struct mf_plus_data *card,
				const struct mimc_mfp_key *keys, uint8_t key_count,
				uint8_t level, struct mimc_emul_params *params_out);

/** Handle one event. Thread: worker only.
 *  @return as iso14443_4a_listener_rx's *cmd: MIMC_STEP_CONTINUE; MIMC_STEP_SLEEP
 *          after S(DESELECT), HLTA or field off; MIMC_STEP_RESET on a dropped
 *          frame or a send error (the default build always RESET)
 *  @param ev borrowed */
enum mimc_step mf_plus_listener_step(struct mf_plus_listener *l,
				       const struct mimc_emul_event *ev);

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/** Wipe the SL3 session keys, randoms, TI and counters. Thread: any.
 *  @param l caller-owned
 */
void mf_plus_listener_wipe(struct mf_plus_listener *l);
#endif

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_LISTENER_H_ */
