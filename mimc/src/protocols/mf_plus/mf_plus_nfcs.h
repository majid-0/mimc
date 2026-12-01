/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_plus_nfcs.h
 *  MIFARE Plus on a zephyr-nfc-stack target: the reader and the writer run straight
 *  through on one target over struct mimc_nfcs_io.
 *  On an ISO-DEP target: GET_VERSION (0x60 and its AF frames) or the ATS fallback, then
 *  per saved key row the SL3 first authentication 0x70/0x72 on its sector and the
 *  encrypted, MACed READ 0x31 of its blocks (the read bitmap; no block bytes kept); the
 *  block write 0xA1 with its encrypted read-back. On a Type 2 target with SAK 08h/18h the
 *  SL1 label from one GET_VERSION frame. The card rules are mf_plus_rules.h; the
 *  activation, ISO-DEP and CRCs are the stack's. A Plus
 *  command is a native message, not an ISO 7816 C-APDU: it goes out as the whole ISO-DEP
 *  message and its answer is a status byte and data.
 *
 *  One call per target: a transport error ends the call with that error (the stack takes
 *  an ISO-DEP target that failed an exchange out of step until it is released, xfer.h),
 *  and the session tries the next target; the card is never re-activated here.
 *
 *  Thread: the caller's (the session runner in a session), blocking for its exchanges.
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_NFCS_H_
#define MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_NFCS_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/mf_plus.h>

#include "util/mimc_aes.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mf_plus/mf_plus_cmd.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest answer taken: the status byte and the 32 B of the second authentication step. */
#define MF_PLUS_NFCS_RX_MAX (1U + (2U * MIMC_AES_BLOCK))

/** Outcome of a write. */
struct mf_plus_nfcs_write_result {
	uint8_t reason; /**< enum mimc_write_reason value; 0 when none */
	uint16_t total; /**< writable blocks in the requested range */
	uint16_t done;  /**< blocks written and read back */
	int32_t at;     /**< block being written, or -1 */
	bool verified;  /**< every writable block was read back equal */
};

/** State of one read or write. Caller-owned; set up by the calls below, the session
 *  material wiped before they return.
 */
struct mf_plus_nfcs {
	const struct mimc_mfp_key *keys; /**< borrowed rows; NULL for a label-only read */
	uint8_t key_count;               /**< rows in @c keys */
	/** Test-only: fill RndA instead of sys_csrand_get(); NULL draws. */
	void (*rnd_a_fill)(uint8_t out[MF_PLUS_RND_SIZE]);
	/** Out: bit i, row i was refused by the card (it took the key block and then
	 *  rejected the proof of the key; a card without that key block does not refuse it). The session's caller drops those rows, so a refused key is sent once
	 *  per session, not once per target.
	 */
	uint64_t refused;
	/** Out: the last authentication attempt's error (0 if none). */
	int auth_err;
	/** Out of a write. */
	struct mf_plus_nfcs_write_result w;
	/* private run state (do not touch) */
	struct mimc_aes_ctx kx;    /**< original key during one authentication */
	struct mimc_aes_ctx k_enc; /**< MFP Kenc of the current sector */
	struct mimc_aes_ctx k_mac; /**< MFP Kmac of the current sector */
	uint8_t rnd_a[MF_PLUS_RND_SIZE];
	uint8_t rnd_b[MF_PLUS_RND_SIZE];
	uint8_t ti[MF_PLUS_TI_SIZE];
	uint16_t r_ctr;
	uint16_t w_ctr;
	uint8_t wr_sector_done[5]; /**< one bit per sector, written */
	uint8_t status;            /**< status byte of the last answer */
	uint8_t rx[MF_PLUS_NFCS_RX_MAX]; /**< the data of one answer */
};

/* The scan probe mf_plus_nfcs_detect() and the session entry points are declared in
 * protocols/mimc_protocol_nfcs.h.
 */

/** Read the active ISO-DEP target into @p d, which the caller has reset (mf_plus_reset())
 *  and filled with the target's 4A identity and ATS. @p n's keys, key count and test
 *  hook are read, the rest is set up here.
 *  @return 0, also a partial card (a sector the card refused, a key it did not take);
 *          -ENODEV not a Plus (GET_VERSION refused and no Plus ATS); -EBADMSG a reply that
 *          breaks the card's protocol or a MAC that does not verify; the exchange's errors
 *          (xfer.h) as they are
 */
int mf_plus_nfcs_read(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		      struct mf_plus_data *d);

/** Write @p blocks (@p count * 16 B) at @p first to the active ISO-DEP target, each block
 *  read back. @p card is reset by the caller and holds the target's 4A identity and ATS
 *  (filled with its version here); @p src is the saved model whose UID, when set, the
 *  target must have. One authentication per saved row whose sector the range spans; a
 *  sector trailer and block 0 are never written. n->w says how far the write got.
 *  @return 0 written and verified; -EINVAL a bad range; -EACCES a sector without a key or
 *          whose key the card did not take; -ENOTSUP no data block in the range;
 *          -EPERM another card (UID); -EFBIG a card smaller than the range or a block it
 *          refused; -ENODEV not a Plus; -EBADMSG a reply or MAC that breaks the protocol;
 *          -EIO a block read back different; the exchange's errors (xfer.h) as they are
 */
int mf_plus_nfcs_write(const struct mimc_nfcs_io *io, struct mf_plus_nfcs *n,
		       const struct mf_plus_data *src, const uint8_t *blocks, uint16_t first,
		       uint16_t count, struct mf_plus_data *card);

/** Wipe the session material of @p n (keys, randoms, TI and counters) without I/O. */
void mf_plus_nfcs_wipe(struct mf_plus_nfcs *n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_NFCS_H_ */
