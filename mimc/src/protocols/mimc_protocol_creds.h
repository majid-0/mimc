/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_creds.h
 *  The credentials a poll session holds: copies of the caller's keys, so the
 *  caller's buffers need not outlive the start. The members of the protocols
 *  that are not built are not there. Private to the protocol layer and L3; the
 *  reader and the writer session own the one copy (l3/mimc_nfcs.c). See API.md.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_CREDS_H_
#define PROTOCOLS_NFC_PROTOCOL_CREDS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MIMC_L3_AUTH_PWD_SIZE         4U  /* mimc_auth.ul_pwd */
#define MIMC_L3_AUTH_KEY_SIZE         16U /* mimc_auth.ulc_key */
#define MIMC_L3_AUTH_CLASSIC_KEY_SIZE 6U  /* mimc_auth.classic_keys row */

/* Classic keys kept per session. Without the Classic reader the keys have no
 * user: the field is ignored and nothing is stored.
 */
#if defined(CONFIG_MIMC_MF_CLASSIC)
#define MIMC_L3_AUTH_CLASSIC_MAX ((size_t)CONFIG_MIMC_MF_CLASSIC_KEYS_MAX)
#else
#define MIMC_L3_AUTH_CLASSIC_MAX 0U
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#define MIMC_L3_AUTH_DESFIRE_MAX ((size_t)CONFIG_MIMC_MF_DESFIRE_KEYS_MAX)
#else
#define MIMC_L3_AUTH_DESFIRE_MAX 0U
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
#define MIMC_L3_AUTH_MFP_MAX ((size_t)CONFIG_MIMC_MF_PLUS_KEYS_MAX)
#else
#define MIMC_L3_AUTH_MFP_MAX 0U
#endif

/** Copies of the caller's credentials (tag safety: one password, one key). */
struct mimc_l3_poll_creds {
	uint8_t pwd[MIMC_L3_AUTH_PWD_SIZE];
	uint8_t key[MIMC_L3_AUTH_KEY_SIZE];
	uint8_t ul_aes[MIMC_UL_AES_KEY_LEN];
	bool have_pwd;
	bool have_key;
	bool have_ul_aes;
#if defined(CONFIG_MIMC_MF_CLASSIC)
	/* The user's saved Classic keys for this session (the Classic run reads them until
	 * stop); the first classic_n rows are valid. Zeroed at stop.
	 */
	uint8_t classic[MIMC_L3_AUTH_CLASSIC_MAX][MIMC_L3_AUTH_CLASSIC_KEY_SIZE];
	uint8_t classic_n;
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	/* The user's saved DESFire keys for this session; the first desfire_n rows are
	 * valid. Zeroed at stop, so the card's keys live no longer than the session.
	 */
	struct mimc_desfire_key desfire[MIMC_L3_AUTH_DESFIRE_MAX];
	uint8_t desfire_n;
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	/* The user's saved Plus SL3 keys for this session; the first mfp_n rows
	 * are valid. Zeroed at stop.
	 */
	struct mimc_mfp_key mfp[MIMC_L3_AUTH_MFP_MAX];
	uint8_t mfp_n;
#endif
};

/** Check @p auth (may be NULL) before anything starts.
 *  @param auth  borrowed
 *  @return 0; -EINVAL a Classic, DESFire or Plus key count above 0 with a NULL array;
 *          -E2BIG more Classic, DESFire or Plus keys than the CONFIG_MIMC_MF_*_KEYS_MAX of
 *          that protocol (checked only when the protocol is built; otherwise its keys are
 *          ignored)
 *  @note Thread: any.
 */
int mimc_protocol_creds_check(const struct mimc_auth *auth);

/** Wipe @p c first, then copy @p auth (may be NULL; checked by mimc_protocol_creds_check)
 *  into it, so the caller's buffers need not outlive the start.
 *  @param c     the block to fill
 *  @param auth  borrowed
 *  @note Thread: the claim holder, no session step running.
 */
void mimc_protocol_creds_copy(struct mimc_l3_poll_creds *c, const struct mimc_auth *auth);

/** Wipe the password, the Ultralight C key, the Ultralight AES key and the
 *  Classic, DESFire and Plus keys of @p c (mimc_wipe).
 *  @param c  the block to wipe
 *  @note Thread: the claim holder.
 */
void mimc_protocol_creds_wipe(struct mimc_l3_poll_creds *c);

/** @param c  the block to test
 *  @return true if every byte of the keys of @p c is zero
 */
bool mimc_protocol_creds_zero(const struct mimc_l3_poll_creds *c);

/** @param c  the block to read
 *  @param n  out: the number of valid rows (0 when DESFire is not built)
 *  @return the DESFire rows of @p c, or NULL when DESFire is not built
 */
const struct mimc_desfire_key *mimc_protocol_creds_desfire(const struct mimc_l3_poll_creds *c,
							 size_t *n);

#ifdef __cplusplus
}
#endif

#endif /* PROTOCOLS_NFC_PROTOCOL_CREDS_H_ */
