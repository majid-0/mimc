/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file ntag424_nfcs.h
 *  NTAG 424 DNA read on a zephyr-nfc-stack ISO-DEP target: GET_VERSION, an optional
 *  AuthenticateEV2First with a saved AES key 0, the NDEF file (file 2) plain or with its
 *  EV2 MAC/Full secure messaging. The ISO-DEP link and the activation are the stack's. One call per
 *  target: a transport error ends the target (the stack takes an ISO-DEP target that failed
 *  an exchange out of step until it is released), and the session tries the next one.
 *
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_H_
#define MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/ntag424.h>

#include "util/mimc_ev2.h"
#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest response the read asks for: one secure frame plus its MAC, or the whole file. */
#define NTAG424_NFCS_RX_MAX (NTAG424_FILE_MAX + 16U)

/** One write command's bytes: 7 B header, 51 B data and 8 B MAC. */
#define NTAG424_NFCS_WR_ARGS_MAX (7U + 51U + 8U)
/** The method-2 padding of one Full write frame (47 B pad to 48). */
#define NTAG424_NFCS_WR_PAD_MAX  64U

/** State of one read or write. Caller-owned; set up by ntag424_nfcs_read() and
 *  ntag424_nfcs_write(), keys wiped at their end.
 */
struct ntag424_nfcs {
	const struct mimc_desfire_key *keys; /**< borrowed rows; NULL for a keyless run */
	uint8_t key_count;                   /**< rows in @c keys */
	/** Test-only: fill RndA instead of sys_csrand_get(); NULL draws. */
	void (*rnd_a_fill)(uint8_t out[MIMC_EV2_RND_LEN]);
	struct mimc_ev2_session session; /**< after a successful authentication */
	uint16_t cmd_ctr;                /**< EV2 command counter of @c session */
	uint8_t rnd_a[MIMC_EV2_RND_LEN];
	uint8_t rnd_b[MIMC_EV2_RND_LEN];
	uint8_t rx[NTAG424_NFCS_RX_MAX]; /**< one response's data */
	uint8_t wr_args[NTAG424_NFCS_WR_ARGS_MAX]; /**< write: one command's bytes */
	uint8_t wr_pad[NTAG424_NFCS_WR_PAD_MAX];   /**< write: Full padding */
};

/** How far a write got; read by the caller after ntag424_nfcs_write(). */
struct ntag424_nfcs_wr {
	uint8_t reason;  /**< enum mimc_write_reason value; 0 when none */
	uint16_t total;  /**< source file bytes */
	uint16_t done;   /**< bytes written (then read back) */
	int32_t at;      /**< byte offset being written or read back, or -1 */
	bool verified;   /**< every written byte was read back equal */
};

/** Read the active target into @p d, which the caller has reset (ntag424_reset()) and
 *  filled with the target's 4A identity. @p n's keys, key count and test hook are
 *  read, the rest is set up here; the session keys are wiped before the return.
 *  @return 0, also a partial card (no 424 version: version only; a refused file:
 *          file_size 0); -EBADMSG a reply that breaks the card's protocol or a MAC that
 *          does not verify; the exchange's errors (xfer.h) as they are
 */
int ntag424_nfcs_read(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		      struct ntag424_data *d);

/** Write the NDEF file (file 2) of @p src back to the active target, then read it back and
 *  compare. The target is the card @p src was read from: its UID (the version's, else the
 *  4A identity of @p src) must be the one the target answers. Plain, or EV2 MAC/Full with a
 *  key 0 AES row of @p n; chunks of 48 B plain, 51 B MAC, 47 B Full. A write is never
 *  resent after a transport error. The session keys are wiped before the return. Not
 *  reached from mimc_nfcs_write(): the native model is no saved .nfc format (API.md).
 *  @p n's keys, key count and test hook are read, the rest is set up here.
 *  @param card  caller-owned: reset (ntag424_reset()) and holding the target's 4A identity;
 *               filled with the version and the file settings of the target
 *  @param w     caller-owned, filled
 *  @return 0 written and verified (w->verified); -ENODATA @p src has no bytes; -EPERM another
 *          UID; -EFBIG the target's file is smaller than the source; -EACCES a keyed
 *          file and no key, or the card refused; -ENODEV not a 424 or no file 2; -EIO the
 *          read-back differs (w->reason VERIFY); -EBADMSG a MAC that does not verify; the
 *          exchange's errors (xfer.h) as they are
 */
int ntag424_nfcs_write(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		       const struct ntag424_data *src, struct ntag424_data *card,
		       struct ntag424_nfcs_wr *w);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NTAG424_NTAG424_NFCS_H_ */
