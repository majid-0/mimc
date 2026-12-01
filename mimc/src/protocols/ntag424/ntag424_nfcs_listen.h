/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file ntag424_nfcs_listen.h
 *  NTAG 424 DNA card emulation on a zephyr-nfc-stack radio: an ISO-DEP card of the stack's
 *  APDU kind (<nfc_stack/ce.h>, NFCS_CE_APDU_A_DEFINE()) whose handler answers the native
 *  commands of the 424 (the same ones as the listener, ntag424_listener.h):
 *  GET_VERSION, GET_FILE_IDS and GET_FILE_SETTINGS, AuthenticateEV2First with AES key 0, and
 *  READ_DATA and WRITE_DATA of the NDEF file (file 2), plain or EV2 MAC/Full. The stack
 *  answers RATS, ISO-DEP and the activation; the handler gets each whole command.
 *
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_LISTEN_H_
#define MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_LISTEN_H_

#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/ce.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/ntag424.h>

#include "util/mimc_aes.h"
#include "util/mimc_ev2.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The card a reader talks to. Caller-owned; the model and the key rows are borrowed. */
struct ntag424_nfcs_card {
	struct ntag424_data *model;          /**< emulated in place; a file 2 write changes it */
	const struct mimc_desfire_key *keys; /**< borrowed EV2 AES rows; NULL with @c key_count 0 */
	uint8_t key_count;
	struct mimc_ev2_session session;
	struct mimc_aes_ctx auth_kx; /**< the original-key schedule during authentication */
	uint8_t rnd_b[MIMC_EV2_RND_LEN];
	uint16_t cmd_ctr;
	uint8_t pending_frame; /**< GET_VERSION: the next frame (1, 2) */
	uint8_t auth_step;     /**< 1: the challenge was sent */
	uint8_t auth_key_no;
	uint8_t wr_buf[64]; /**< a Full write: one padded frame, deciphered in place */
	bool dirty;         /**< a reader's write changed the model */
	/** Test-only: fill RndB instead of sys_csrand_get(); NULL draws. */
	void (*rnd_b_fill)(uint8_t out[MIMC_EV2_RND_LEN]);
};

/** Set up @p c for @p model (at most NTAG424_FILE_MAX bytes of file) and @p keys: no
 *  session, nothing pending. A card with no key rows serves its file settings and a plain
 *  file; a keyed file is refused (9D).
 *  @return 0; -EINVAL @p model's file is larger than NTAG424_FILE_MAX
 */
int ntag424_nfcs_card_begin(struct ntag424_nfcs_card *c, struct ntag424_data *model,
			    const struct mimc_desfire_key *keys, uint8_t key_count);

/** End the session of @p c: the keys, the counter and anything pending are wiped. The reader
 *  has gone: an activation, a deactivation, the field. */
void ntag424_nfcs_card_reset(struct ntag424_nfcs_card *c);

/** The stack's APDU handler (nfcs_ce_apdu_fn): answer one command of the reader.
 *  @param user  the struct ntag424_nfcs_card
 *  @return NFCS_CE_SEND, always: a command the card does not know is answered with an
 *          error status, as the card does
 */
enum nfcs_ce_action ntag424_nfcs_card_apdu(void *user, const uint8_t *cmd, size_t cmd_len,
					   uint8_t *rsp, size_t rsp_cap, size_t *rsp_len);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_LISTEN_H_ */
