/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_aes.h
 *  AES-128 in ECB and CBC mode plus CMAC-16, used by the MIFARE secure
 *  messaging protocols. The expanded key lives in the caller's context;
 *  there is no heap and no mutable static. Every function is thread: any.
 */

#ifndef MIMC_SRC_UTIL_NFC_AES_H_
#define MIMC_SRC_UTIL_NFC_AES_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MIMC_AES_KEY_LEN 16U /**< AES-128 key size, bytes */
#define MIMC_AES_BLOCK   16U /**< AES block size, bytes */

/** Expanded AES-128 key schedule; opaque to callers. */
struct mimc_aes_ctx {
	uint8_t rk[176]; /**< round keys, 11 x 16 bytes */
};

/** Expand a 16-byte key into @p ctx. Thread: any.
 *  @param ctx  caller-owned, filled
 *  @param key  borrowed, 16 bytes */
void mimc_aes128_init(struct mimc_aes_ctx *ctx, const uint8_t key[MIMC_AES_KEY_LEN]);

/** Encrypt one block. Thread: any.
 *  @param ctx  borrowed
 *  @param in   borrowed, 16 bytes
 *  @param out  caller-owned, filled, 16 bytes; @p in may be the same buffer */
void mimc_aes128_ecb_encrypt(const struct mimc_aes_ctx *ctx, const uint8_t in[MIMC_AES_BLOCK],
			    uint8_t out[MIMC_AES_BLOCK]);

/** Decrypt one block; mirrors mimc_aes128_ecb_encrypt(). Thread: any.
 *  @param ctx  borrowed
 *  @param in   borrowed, 16 bytes
 *  @param out  caller-owned, filled, 16 bytes; @p in may be the same buffer
 */
void mimc_aes128_ecb_decrypt(const struct mimc_aes_ctx *ctx, const uint8_t in[MIMC_AES_BLOCK],
			    uint8_t out[MIMC_AES_BLOCK]);

/** AES-128-CBC encrypt. Thread: any.
 *  @p iv is read at the start and overwritten with the last ciphertext block,
 *  so a caller that needs the original IV copies it first.
 *  @return 0 (also for @p len 0, which reads no buffer, not even @p iv),
 *          -EINVAL if @p len is not a multiple of 16, @p ctx is NULL, or
 *          @p iv/@p in/@p out is NULL with @p len > 0
 *  @param ctx  borrowed
 *  @param iv   caller-owned, 16 bytes, updated
 *  @param in   borrowed, @p len bytes; @p in and @p out may be the same buffer
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes, a multiple of 16 */
int mimc_aes128_cbc_encrypt(const struct mimc_aes_ctx *ctx, uint8_t iv[MIMC_AES_BLOCK],
			   const uint8_t *in, uint8_t *out, size_t len);

/** AES-128-CBC decrypt; mirrors mimc_aes128_cbc_encrypt(). Thread: any.
 *  The ciphertext block is copied before decryption so in-place operation
 *  keeps the next IV correct. @p iv is overwritten with the last ciphertext block.
 *  @param ctx  borrowed
 *  @param iv   caller-owned, 16 bytes, updated
 *  @param in   borrowed, @p len bytes; @p in and @p out may be the same buffer
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes, a multiple of 16
 *  @return 0 (also for @p len 0); -EINVAL as mimc_aes128_cbc_encrypt()
 */
int mimc_aes128_cbc_decrypt(const struct mimc_aes_ctx *ctx, uint8_t iv[MIMC_AES_BLOCK],
			   const uint8_t *in, uint8_t *out, size_t len);

/** AES-128-CMAC (RFC 4493). Thread: any.
 *  @return 0; -EINVAL for a NULL @p ctx or @p tag, or @p msg NULL with
 *          @p len greater than 0
 *  @param ctx  borrowed
 *  @param msg  borrowed, @p len bytes (may be NULL only when @p len is 0)
 *  @param len  bytes, any length including 0
 *  @param tag  caller-owned, filled, 16 bytes */
int mimc_aes128_cmac(const struct mimc_aes_ctx *ctx, const uint8_t *msg, size_t len,
		    uint8_t tag[MIMC_AES_BLOCK]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_AES_H_ */
