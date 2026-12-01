/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_ultralight_aes.h
 *  MIFARE Ultralight AES 3-pass mutual authentication codec (MF0AES(H)20
 *  §8.6, Table 16): AES-128 CBC with a zero IV on the wire, RndB rotated
 *  left by 8 bits. Pure functions; the expanded key is caller-owned and
 *  there is no heap or mutable static. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_AES_H_
#define MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_AES_H_

#include <stdint.h>

#include "util/mimc_aes.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Rotate @p b left by one byte: RndB -> RndB'. Thread: any. */
void mf_ul_aes_rotl(uint8_t b[MIMC_AES_BLOCK]);

/** Part 2 token E(Kx, RndA || RndB'), CBC with IV 0.
 *  @return 0; mimc_aes errors
 *  @param ctx caller-owned, initialized with Kx
 *  @param rnd_a borrowed  @param rnd_b borrowed (the card's, unrotated)
 *  @param out caller-owned, 32 bytes */
int mf_ul_aes_token(const struct mimc_aes_ctx *ctx, const uint8_t rnd_a[MIMC_AES_BLOCK],
		    const uint8_t rnd_b[MIMC_AES_BLOCK], uint8_t out[2U * MIMC_AES_BLOCK]);

/** Verify E(Kx, RndA') from part 2 and check the card's key.
 *  @return 0; -EACCES the card did not prove Kx; mimc_aes errors
 *  @param ctx caller-owned, initialized with Kx
 *  @param rnd_a borrowed (the reader's, unrotated)
 *  @param ek_rnda borrowed, 16 bytes */
int mf_ul_aes_check_rnda(const struct mimc_aes_ctx *ctx, const uint8_t rnd_a[MIMC_AES_BLOCK],
			 const uint8_t ek_rnda[MIMC_AES_BLOCK]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_ULTRALIGHT_MF_ULTRALIGHT_AES_H_ */
