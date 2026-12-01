/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_ultralight_nfcs_auth.h
 *  The two Ultralight authentications on a zephyr-nfc-stack target: the Ultralight C 3DES
 *  handshake (MF0ICU2 section 7.5.5) and the Ultralight AES one (MF0AES(H)20 section 8.6),
 *  each command sent with mf_ul_nfcs_xchg(). Private to `mimc/src/protocols/mf_ultralight`.
 *
 *  Both are one attempt: a refused proof is the end of that authentication, never a resend
 *  (the Ultralight AES card counts failed attempts, AUTH_LIM). The nonce comes from
 *  sys_csrand_get(); its failure is -ENODATA, never -EIO (which ends a session).
 */

#ifndef MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_NFCS_AUTH_H_
#define MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_NFCS_AUTH_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/mf_ultralight.h>

#include "protocols/mimc_nfcs_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes of ek(RndB) of the Ultralight C handshake (one 3DES block). */
#define MF_UL_NFCS_ULC_BLOCK 8U

/** One command and one answer of exactly @p want bytes (0: the 4-bit ACK).
 *  @param io      the target
 *  @param tx      borrowed, @p tx_len bytes
 *  @param rx      caller-owned, @p want bytes; NULL when @p want is 0
 *  @return 0; -EPROTO an answer that is not the wanted one (a NAK, a 4-bit answer, another
 *          size); the exchange's errors (xfer.h) as they are
 */
int mf_ul_nfcs_xchg(const struct mimc_nfcs_io *io, const uint8_t *tx, size_t tx_len, uint8_t *rx,
		    size_t want);

/** As mf_ul_nfcs_xchg(), for a command whose answer is data (READ, READ_SIG): a whole-byte answer
 *  of another size than @p want is -EBADMSG, not -EPROTO. A NAK (a 4-bit answer) is -EPROTO still.
 *  @param want  at least 1
 */
int mf_ul_nfcs_xchg_data(const struct mimc_nfcs_io *io, const uint8_t *tx, size_t tx_len,
			 uint8_t *rx, size_t want);

/** Ask for the Ultralight C handshake ("1A 00"): a card that answers "AF" and a block is an
 *  Ultralight C, and the handshake is open until the next command.
 *  @param ek_rndb  out: ek(RndB), MF_UL_NFCS_ULC_BLOCK bytes, set only when 1 is returned
 *  @return 1 an Ultralight C; 0 not one (a NAK, silence, another answer); an error that ends the
 *          session (mimc_nfcs_ends())
 */
int mf_ul_nfcs_ulc_probe(const struct mimc_nfcs_io *io, uint8_t ek_rndb[MF_UL_NFCS_ULC_BLOCK]);

/** Finish the Ultralight C handshake the probe opened.
 *  @param key      borrowed, MF_UL_ULC_KEY_SIZE bytes
 *  @param ek_rndb  borrowed, from mf_ul_nfcs_ulc_probe()
 *  @return 0 the card proved the key; -EACCES it did not (a NAK, a wrong proof);
 *          -ENODATA no nonce; the exchange's errors
 */
int mf_ul_nfcs_ulc_auth(const struct mimc_nfcs_io *io, const uint8_t key[MF_UL_ULC_KEY_SIZE],
			const uint8_t ek_rndb[MF_UL_NFCS_ULC_BLOCK]);

/** The Ultralight AES handshake with the DataProtKey (key number 0).
 *  @param key  borrowed, MF_UL_AES_KEY_SIZE bytes
 *  @return 0 the card proved the key; -EACCES it did not (a NAK, a wrong proof);
 *          -ENODATA no nonce; the exchange's errors
 */
int mf_ul_nfcs_aes_auth(const struct mimc_nfcs_io *io, const uint8_t key[MF_UL_AES_KEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_NFCS_AUTH_H_ */
