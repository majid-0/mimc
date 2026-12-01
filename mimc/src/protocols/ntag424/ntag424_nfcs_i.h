/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file ntag424_nfcs_i.h
 *  What the NTAG 424 read (ntag424_nfcs.c) and write (ntag424_nfcs_write.c) on nfc-stack share:
 *  the native commands and statuses, and the steps both run (the native exchange, the
 *  authentication, the file settings, one secure READ_DATA).
 *
 *  Private to the ntag424 module.
 */

#ifndef MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_I_H_
#define MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_I_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocols/ntag424/ntag424_nfcs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CMD_GET_VERSION       0x60U
#define CMD_AUTH_FIRST        0x71U
#define CMD_ADDITIONAL_FRAME  0xAFU
#define CMD_GET_FILE_SETTINGS 0xF5U
#define CMD_READ_DATA         0xADU
#define CMD_WRITE_DATA        0x8DU

#define RSP_OK   0x00U
#define RSP_MORE 0xAFU
#define RSP_AUTH 0xAEU
#define RSP_PERM 0x9DU

#define LE3          3U
#define MAC_LEN      MIMC_EV2_MAC_TRUNC_LEN
#define FRAME_MAX    59U
#define SEC_MAC_MAX  (FRAME_MAX - MAC_LEN) /* 51 B */
#define SEC_FULL_MAX 47U
#define SEC_HDR_MAX  (1U + (2U * LE3))
#define SEC_ARGS_MAX (SEC_HDR_MAX + MAC_LEN)
#define COMM_MASK    0x03U
#define COMM_FULL    0x03U

/** mimc_nfcs_native(), an answer that is not a native one being a protocol error here. */
int n424_nfcs_native(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args,
		     size_t len, uint8_t *dst, size_t cap, size_t *total, uint8_t *status,
		     bool one);

/** The session's keys, the random numbers and the counter wiped. */
void n424_wipe(struct ntag424_nfcs *n);

/** One native command and all its frames; with a session, the command counter follows the
 *  answer (a status other than OK ends the session's keys, as the card does).
 */
int n424_native(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, uint8_t cmd,
		const uint8_t *args, size_t len, uint8_t *dst, size_t cap, size_t *total,
		uint8_t *status);

/** The AES key 0 row of @p n, or NULL. */
const struct mimc_desfire_key *n424_auth_key(const struct ntag424_nfcs *n);

/** AuthenticateEV2First with @p k. A refusal or a failed proof leaves no session.
 *  @return 0, or the exchange's error
 */
int n424_authenticate(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		      const struct mimc_desfire_key *k);

/** GetFileSettings of file 2: its communication mode and size into @p d.
 *  @return 1 settings read; 0 refused (a partial card); -EBADMSG settings with a MAC; the
 *          exchange's error
 */
int n424_settings(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, struct ntag424_data *d);

/** One secure READ_DATA of @p want bytes at @p off (one reply frame). @p got 0: refused.
 *  @return 0; -ENOTSUP a reply in more than one frame; -EBADMSG a MAC or padding that does
 *          not verify; the exchange's error
 */
int n424_secure_read(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, bool encrypted,
		     uint32_t off, uint32_t want, uint8_t *dst, size_t *got);

/** @p v as three bytes, least significant first. */
void n424_put_le3(uint8_t *b, uint32_t v);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_I_H_ */
