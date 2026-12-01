/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_listener.h
 *  MIFARE DESFire card emulation on top of the iso14443_4a listener:
 *  serves the PICC info, the applications and the files of a model. With
 *  user keys it runs the EV1 0x0A/0x1A or the EV2/EV3 0x71/0x77 handshake and
 *  serves a keyed file's MACed or Full read and write; without a matching key
 *  it stays keyless (91 AE to authentication, 91 9D to keyed access).
 *  mf_desfire_listener_step() is the whole body of a LISTEN session
 *  callback. The context and the model are caller-owned; a reader write
 *  changes the model and sets dirty. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_LISTENER_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_LISTENER_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/mf_desfire.h>

#include "protocols/mimc_emul.h"
#include "util/mimc_buf.h"
#include "util/mimc_ev2.h"
#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

#ifdef __cplusplus
extern "C" {
#endif

/** No application selected: the PICC level (struct mf_desfire_listener.selected_app). */
#define MF_DESFIRE_LISTENER_PICC (-1)

/** Bytes of the secured EV1 response scratch: the largest data chunk plus
 *  its 8-byte MAC (or ciphertext/padding). */
#define MF_DESFIRE_LISTENER_SEC_MAX (MF_DESFIRE_EV1_SEC_MAX + 8U)

struct mf_desfire_listener {
	/* caller-owned; set by begin */
	struct iso14443_4a_listener iso;
	struct mf_desfire_data *card; /**< borrowed: emulated in place; writes change it */
	/** Borrowed user keys for EV1/EV2 authentication (from the saved card's
	 *  key store); NULL/0 serves no authentication.
	 */
	const struct mimc_desfire_key *keys;
	uint8_t key_count;
	int8_t selected_app;  /**< index into card->app, or MF_DESFIRE_LISTENER_PICC */
	uint8_t pending_cmd;  /**< command whose 91 AF frames continue; 0 none */
	uint8_t pending_frame; /**< GET_VERSION: next frame (1, 2) */
	struct mimc_buf rsp;
	uint8_t rsp_data[CONFIG_MIMC_ISO14443_4A_APDU_MAX];
	uint8_t rsp_parity[DIV_ROUND_UP(CONFIG_MIMC_ISO14443_4A_APDU_MAX, 8U)];
	/** EV1 session of the authenticated reader; wiped by SELECT, a field
	 *  cycle, DESELECT or any error status. */
	struct mf_desfire_ev1 ev1;
	uint8_t sec_buf[MF_DESFIRE_LISTENER_SEC_MAX];
	/** EV1 authentication handshake: 0 idle, 1 challenge sent (0xAF due). */
	uint8_t auth_step;
	uint8_t auth_key_no;
	uint8_t auth_type;
	uint8_t auth_aid[MF_DESFIRE_APP_ID_SIZE];
	uint8_t auth_iv[8];
	uint8_t auth_rnd_a[MF_DESFIRE_EV1_RND_MAX];
	uint8_t auth_rnd_b[MF_DESFIRE_EV1_RND_MAX];
	/** EV2/EV3 session of the authenticated reader (same wipe rules). */
	struct mimc_ev2_session ev2;
	/** Original-key schedule during the EV2 challenge; wiped when the
	 *  handshake ends, succeeds or fails.
	 */
	struct mimc_aes_ctx ev2_auth;
	uint8_t ev2_rnd_b[MIMC_EV2_RND_LEN];
	uint8_t ev2_key_no;
	uint8_t ev2_aid[MF_DESFIRE_APP_ID_SIZE];
	uint8_t ev2_step; /**< 0 idle, 1 First challenge, 2 NonFirst challenge */
	bool ev2_no_count; /**< the next 00 answer must not advance the counter */
	uint16_t ev2_ctr;  /**< EV2 command counter, LE16 on the wire */
	/** A reader write changed the model (L3 reports dev->dirty). */
	bool dirty;
	/** Test-only: fill RndB instead of sys_csrand_get(); set after begin. */
	void (*rnd_b_fill)(uint8_t out[MF_DESFIRE_EV1_RND_MAX]);
	/** Test-only: fill the 4-byte EV2 TI; set after begin. */
	void (*ti_fill)(uint8_t out[MIMC_EV2_TI_LEN]);
	/* private session state (do not touch) */
	const uint8_t *pending_src; /**< rest of a data stream (into card) */
	uint16_t pending_left;      /**< its bytes */
};

/** Prepare @p l and the listen parameters (iso14443_4a_listener_begin: the
 *  card's 3A identity and ATS as presented). PICC level selected. Keyless
 *  (authentication is answered 91 AE). Thread: any.
 *  @return 0; -EINVAL as iso14443_4a_listener_begin (bad ATS, bad level)
 *  @param l           caller-owned, filled; must outlive the session
 *  @param card        borrowed; must outlive the session; a reader write
 *                     changes it
 *  @param level       MIMC_LEVEL_RAW, MIMC_LEVEL_FRAME or MIMC_LEVEL_APDU
 *  @param params_out  caller-owned, filled; must outlive the session */
int mf_desfire_listener_begin(struct mf_desfire_listener *l, struct mf_desfire_data *card,
			      uint8_t level, struct mimc_emul_params *params_out);

/** As mf_desfire_listener_begin with @p keys (@p key_count rows from the
 *  saved card's key store, borrowed). An EV2 AES row (key 0..13) enables the
 *  0x71/0x77 handshake; a 2K3DES/3K3DES row the 0x0A/0x1A one. A keyed file
 *  is then readable and writable under its communication setting.
 */
int mf_desfire_listener_begin_auth(struct mf_desfire_listener *l,
				   struct mf_desfire_data *card,
				   const struct mimc_desfire_key *keys, uint8_t key_count,
				   uint8_t level, struct mimc_emul_params *params_out);

/** Handle one event. A C-APDU is answered in its own form: ISO-wrapped
 *  ("90 cmd 00 00 [Lc data] [Le]") with "data 91 st", plain native ("cmd
 *  data") with "st data". GET_VERSION in three frames (7, 7, 14 bytes);
 *  GET_FREE_MEMORY (91 1C without one); GET_KEY_SETTINGS; GET_KEY_VERSION
 *  (91 40 past max_keys); GET_APPLICATION_IDS (PICC level; 91 AE without a
 *  free directory list); SELECT_APPLICATION (000000 the PICC, 91 A0
 *  unknown, both wipe every session); GET_FILE_IDS; GET_FILE_SETTINGS (91 F0
 *  unknown); READ_DATA, WRITE_DATA, GET_VALUE, READ_RECORDS (offset and
 *  length honoured; 91 BE past the end; 91 9E the wrong file type; the EV1
 *  or EV2 setting of a keyed file protects the data). Reads are framed in
 *  MIN(59, iso14443_4a_listener_apdu_max() - 2) bytes, 91 AF between, 91 00
 *  last, as an EV1; a MACed or Full reply is one frame. WRITE_DATA is a
 *  standard or backup file under its write right (free, or the EV2 key that
 *  is authenticated; EV1 writes stay 91 9D). COMMIT resets CmdCtr.
 *  AUTHENTICATE 0x0A/0x1A run the EV1 handshake with a matching
 *  2K3DES/3K3DES row; 0x71/0x77 the EV2/EV3 one with an AES row of the
 *  selected level's AID. Without such a key every authentication is 91 AE.
 *  A wrong key, challenge, MAC, padding, length or an unknown AID is refused
 *  with 91 AE / 91 1E / 91 7E and wipes the session; so do SELECT, DESELECT,
 *  HLTA, a field cycle and 0x90 AF with nothing pending (91 1C). Writes,
 *  create, delete, format, key and setting changes that are not emulated are
 *  91 9D; anything else 91 1C. An ISO command (CLA 00): any SELECT 6A 82
 *  (the model holds no ISO DF name, ISO/IEC 7816-4), another INS 6D 00.
 *  Thread: worker only.
 *  @return as iso14443_4a_listener_rx's *cmd: MIMC_STEP_CONTINUE; MIMC_STEP_SLEEP
 *          after S(DESELECT), HLTA or field off (PICC level again);
 *          MIMC_STEP_RESET on a dropped frame or a send error
 *  @param ev borrowed */
enum mimc_step mf_desfire_listener_step(struct mf_desfire_listener *l,
					  const struct mimc_emul_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_LISTENER_H_ */
