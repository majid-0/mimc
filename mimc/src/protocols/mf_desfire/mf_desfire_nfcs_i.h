/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_nfcs_i.h
 *  What the DESFire read (mf_desfire_nfcs.c) and write (mf_desfire_nfcs_write.c) on
 *  nfc-stack share: the exchange, the authentication and the secure messaging of one
 *  struct mf_desfire_nfcs.
 *
 *  Private to `mimc/src/protocols/mf_desfire`.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_NFCS_I_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_NFCS_I_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocols/mf_desfire/mf_desfire_nfcs.h"

#ifdef __cplusplus
extern "C" {
#endif

/** True when an EV2 or an EV1 session is open. */
bool df_session_valid(const struct mf_desfire_nfcs *n);

/** Wipe the session keys, randoms and counter. */
void df_session_wipe(struct mf_desfire_nfcs *n);

/** Largest APDU of the link in either direction. */
uint32_t df_apdu_max(const struct mimc_nfcs_io *io);

/** One native command with all its 91 AF frames into @p dst. An EV1 session chains the
 *  command into its IV and checks the CMAC of the plain reply; an EV2 session counts the
 *  command; a non-OK answer ends the session, as on the card.
 *  @return 0 (@p status and @p total set), -EBADMSG, or the exchange's error
 */
int df_native(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
	      const uint8_t *args, size_t len, uint8_t *dst, size_t cap, uint32_t *total,
	      uint8_t *status);

/** One frame, no continuation (an authentication step or a secure command). */
int df_once(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args, size_t len,
	    uint8_t *dst, size_t cap, uint32_t *total, uint8_t *status);

/** The saved row for key @p key_no of @p aid: an EV1 row for any key, an AES-128 row for key
 *  0, or for any key when @p aes_any. @p ev1 says which; @p row the row's index.
 *  @return the row, or NULL
 */
const struct mimc_desfire_key *df_key_for(const struct mf_desfire_nfcs *n,
					  const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no,
					  bool aes_any, bool *ev1, uint8_t *row);

/** df_key_for() over the rows @p keys (@p key_count of them) with no session: what a check that
 *  needs no card asks. */
const struct mimc_desfire_key *df_key_in(const struct mimc_desfire_key *keys, uint8_t key_count,
					 const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no,
					 bool aes_any, bool *ev1, uint8_t *row);

/** One attempt at @p key_no of the level @p aid with its saved row, when no session is open
 *  and @p tried is false (set when an attempt is made).
 *  @return 1 a session is open; 0 none (no row, refused, or 91 AD seen); the exchange's error
 */
int df_open(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
	    const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no, bool aes_any, bool *tried);

/** Largest plaintext one secure reply or request may carry (@p encrypted: Full mode). */
uint32_t df_secure_cap(const struct mimc_nfcs_io *io, const struct mf_desfire_nfcs *n,
		       bool encrypted);

/** One MACed or Full command of an EV2 session (an EV1 session: a read).
 *  @return 0 (@p status and @p got set); -ENOTSUP a reply in more frames; -EBADMSG a bad MAC,
 *          length or padding (the session is wiped); the exchange's error
 */
int df_secure(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
	      uint8_t comm, const uint8_t *hdr, size_t hdr_len, const uint8_t *data,
	      size_t data_len, uint8_t *dst, size_t cap, size_t *got, uint8_t *status);

/** @p v as three little-endian bytes. */
void df_put_le3(uint8_t *b, uint32_t v);

/** Keys a level holds: its settings' key count, at most MF_DESFIRE_MAX_KEYS. */
uint8_t df_keys_of(const struct mf_desfire_key_settings *ks);

/** One management or write command in a file's communication setting @p comm, in the open
 *  session: EV1 builds its own frame, EV2 MACs (or enciphers) it, no session sends it plain.
 *  The caller checks df_session_valid() first when a plain command would be a fault.
 *  @return 0 (@p status set; a non-OK status ends the session); -EBADMSG a bad MAC or CRC;
 *          the exchange's error
 */
int df_cmd(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd, uint8_t comm,
	   const uint8_t *hdr, size_t hdr_len, const uint8_t *data, size_t data_len,
	   uint8_t *status);

#define DETECT_VENDOR_NXP   0x04U /* GET_VERSION frame 1: hardware vendor */
#define DETECT_TYPE_DESFIRE 0x01U /* hardware type: DESFire */

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_NFCS_I_H_ */
