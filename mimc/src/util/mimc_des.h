/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_des.h
 *  Single DES (ECB) and 2-key 3DES-EDE-CBC, used for Ultralight-C mutual
 *  authentication. No heap, no statics: the key schedule is built on the
 *  caller's stack (128 B) and wiped before return. Every function is
 *  thread: any.
 */

#ifndef MIMC_SRC_UTIL_NFC_DES_H_
#define MIMC_SRC_UTIL_NFC_DES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MIMC_DES_BLOCK 8U  /**< DES block size, bytes */
#define MIMC_DES_KEY   8U  /**< single-DES key size, bytes */
#define MIMC_3DES_KEY  16U /**< 2-key 3DES key size (K1 || K2), bytes */
#define MIMC_3K3DES_KEY 24U /**< 3-key 3DES key size (K1 || K2 || K3), bytes */
#define MIMC_3K3DES_CMAC 8U /**< 3K3DES CMAC tag size, bytes */

/** Encrypt one 8-byte block with single DES. @p in and @p out may alias.
 *  Thread: any.
 *  @param key  borrowed, 8 bytes (parity bits ignored)
 *  @param in   borrowed, 8 bytes
 *  @param out  caller-owned, filled, 8 bytes */
void mimc_des_ecb_encrypt(const uint8_t key[8], const uint8_t in[8], uint8_t out[8]);

/** 2-key 3DES-EDE CBC encrypt of @p len bytes. @p in and @p out may be the
 *  same buffer. Thread: any.
 *  @return 0 (also for @p len 0, which reads no buffer, not even @p iv),
 *          -EINVAL if @p len is not a multiple of 8 or a pointer is NULL
 *  @param key  borrowed, 16 bytes
 *  @param iv   borrowed, 8 bytes
 *  @param in   borrowed, @p len bytes
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes in @p in and @p out, a multiple of 8
 */
int mimc_3des_cbc_encrypt(const uint8_t key[16], const uint8_t iv[8], const uint8_t *in,
			 uint8_t *out, size_t len);

/** 2-key 3DES-EDE CBC decrypt; mirror of mimc_3des_cbc_encrypt(). Thread: any.
 *  @param key  borrowed, 16 bytes
 *  @param iv   borrowed, 8 bytes
 *  @param in   borrowed, @p len bytes
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes in @p in and @p out, a multiple of 8
 *  @return 0 (also for @p len 0); -EINVAL as mimc_3des_cbc_encrypt()
 */
int mimc_3des_cbc_decrypt(const uint8_t key[16], const uint8_t iv[8], const uint8_t *in,
			 uint8_t *out, size_t len);

/** Undo a legacy DESFire 0x0A "send" token: P(i) = E(K, C(i)) xor C(i-1),
 *  the inverse of mimc_3des_cbc_encrypt_legacy(). Thread: any.
 *  @return 0; -EINVAL as mimc_3des_cbc_decrypt()
 *  @param key  borrowed, 16 bytes
 *  @param iv   borrowed, 8 bytes
 *  @param in   borrowed, @p len bytes
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes in @p in and @p out, a multiple of 8
 */
int mimc_3des_cbc_decrypt_enc(const uint8_t key[16], const uint8_t iv[8], const uint8_t *in,
			     uint8_t *out, size_t len);

/** Legacy DESFire 0x0A "send" CBC: C(i) = D(K, P(i) xor C(i-1)) with the
 *  2-key EDE decryption primitive. The matching receive operation is
 *  mimc_3des_cbc_decrypt() (ISO/IEC 9797-1 style CBC). Thread: any.
 *  @return 0; -EINVAL as mimc_3des_cbc_encrypt()
 *  @param key  borrowed, 16 bytes
 *  @param iv   borrowed, 8 bytes
 *  @param in   borrowed, @p len bytes
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes in @p in and @p out, a multiple of 8
 */
int mimc_3des_cbc_encrypt_legacy(const uint8_t key[16], const uint8_t iv[8], const uint8_t *in,
				uint8_t *out, size_t len);

/** 2-key 3DES CBC-MAC, first four bytes of the last block, zero IV and zero
 *  padding (DESFire 0x0A MAC). An empty input MACs one zero block. Thread: any.
 *  @return 0; -EINVAL for a NULL pointer
 *  @param key  borrowed, 16 bytes
 *  @param in   borrowed, @p len bytes (may be NULL when 0)
 *  @param len  input bytes
 *  @param mac  caller-owned, filled, 4 bytes */
int mimc_3des_cbc_mac4(const uint8_t key[16], const uint8_t *in, size_t len, uint8_t mac[4]);

/** 3-key 3DES-EDE CBC encrypt of @p len bytes (in == out allowed). Thread: any.
 *  @return 0; -EINVAL if @p len is not a multiple of 8 or a pointer is NULL
 *  @param key  borrowed, 24 bytes
 *  @param iv   borrowed, 8 bytes
 *  @param in   borrowed, @p len bytes
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes in @p in and @p out, a multiple of 8
 */
int mimc_3k3des_cbc_encrypt(const uint8_t key[24], const uint8_t iv[8], const uint8_t *in,
			   uint8_t *out, size_t len);

/** 3-key 3DES-EDE CBC decrypt; mirror of mimc_3k3des_cbc_encrypt(). Thread: any.
 *  @param key  borrowed, 24 bytes
 *  @param iv   borrowed, 8 bytes
 *  @param in   borrowed, @p len bytes
 *  @param out  caller-owned, filled, @p len bytes
 *  @param len  bytes in @p in and @p out, a multiple of 8
 *  @return 0; -EINVAL as mimc_3k3des_cbc_encrypt()
 */
int mimc_3k3des_cbc_decrypt(const uint8_t key[24], const uint8_t iv[8], const uint8_t *in,
			   uint8_t *out, size_t len);

/** 3K3DES CMAC-8 (NIST SP 800-38B, Rb 0x1B) with a caller-supplied starting
 *  chain, the DESFire 0x1A MAC. @p iv is not changed; the caller updates it to
 *  @p mac when the protocol chains. Thread: any.
 *  @return 0; -EINVAL for a NULL key/mac, or @p in NULL with @p len > 0
 *  @param key  borrowed, 24 bytes
 *  @param iv   borrowed, 8 bytes (zero for a fresh CMAC)
 *  @param in   borrowed, @p len bytes
 *  @param len  input bytes
 *  @param mac  caller-owned, filled, 8 bytes */
int mimc_3k3des_cmac8(const uint8_t key[24], const uint8_t iv[8], const uint8_t *in, size_t len,
		     uint8_t mac[8]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_DES_H_ */
