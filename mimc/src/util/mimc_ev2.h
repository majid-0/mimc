/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_ev2.h
 *  DESFire EV2/EV3/Light secure messaging: session key derivation, command
 *  and response MACs, and Full-mode IVs. EV2 is AES-only; the EV1-style
 *  0xAA authentication and the 2K3DES/3K3DES keys never reach this module.
 *  The session is caller-owned, there is no heap and no mutable static, and
 *  every function is thread: any.
 */

#ifndef MIMC_SRC_UTIL_NFC_EV2_H_
#define MIMC_SRC_UTIL_NFC_EV2_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_aes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MIMC_EV2_KEY_LEN       16U /**< AES-128 session key size, bytes */
#define MIMC_EV2_RND_LEN       16U /**< RndA/RndB size, bytes */
#define MIMC_EV2_TI_LEN        4U  /**< transaction identifier size, bytes */
#define MIMC_EV2_CMAC_LEN      16U /**< CMAC buffer; the on-wire EV2 MAC is 8 B */
#define MIMC_EV2_MAC_TRUNC_LEN 8U  /**< truncated MAC size, bytes */
#define MIMC_EV2_IV_LEN        16U /**< AES-CBC IV size, bytes */

/** Secure-messaging session material. The poller keeps the command counter
 *  and the communication mode; this struct holds only keys and TI. */
struct mimc_ev2_session {
	struct mimc_aes_ctx k_enc; /**< encryption key schedule */
	struct mimc_aes_ctx k_mac; /**< MAC key schedule */
	uint8_t ti[MIMC_EV2_TI_LEN]; /**< transaction id, set by mimc_ev2_session_set_ti() */
	bool valid; /**< keys derived; cleared by mimc_ev2_session_wipe() */
};

/** Derive Kenc and Kmac from the original AES key and the two randoms.
 *  Two independent CMACs over the 32-byte SV1/SV2 are used, not the halves
 *  of one CMAC. The session TI is not changed; call
 *  mimc_ev2_session_set_ti() next. Thread: any.
 *  @return 0; -EINVAL for a NULL pointer
 *  @param s      caller-owned, filled; wiped if derivation fails
 *  @param key    borrowed, 16 bytes
 *  @param rnd_a  borrowed, 16 bytes
 *  @param rnd_b  borrowed, 16 bytes */
int mimc_ev2_keys_derive(struct mimc_ev2_session *s, const uint8_t key[MIMC_EV2_KEY_LEN],
			const uint8_t rnd_a[MIMC_EV2_RND_LEN],
			const uint8_t rnd_b[MIMC_EV2_RND_LEN]);

/** Store the card's transaction identifier. A NULL pointer is ignored.
 *  Thread: any.
 *  @param s   caller-owned, updated
 *  @param ti  borrowed, 4 bytes */
void mimc_ev2_session_set_ti(struct mimc_ev2_session *s, const uint8_t ti[MIMC_EV2_TI_LEN]);

/** Zero the keys, TI and valid flag. A NULL pointer is ignored. Thread: any.
 *  @param s  caller-owned, wiped */
void mimc_ev2_session_wipe(struct mimc_ev2_session *s);

/** Command MAC over @p cmd || @p ctr (LE16) || TI || @p hdr || @p data.
 *  In Full mode @p data is the ciphertext and @p hdr stays plaintext; this
 *  function does not encrypt. Thread: any.
 *  @return 0; -EINVAL for a NULL pointer or a NULL buffer with a non-zero
 *          length
 *  @param s        borrowed
 *  @param ctr      command counter, LE16 on the wire
 *  @param cmd      command byte
 *  @param hdr      borrowed, @p hdr_len bytes, may be NULL when 0
 *  @param hdr_len  bytes after the command byte
 *  @param data     borrowed, @p len bytes, may be NULL when 0
 *  @param len      data bytes
 *  @param mac      caller-owned, filled, 16 bytes */
int mimc_ev2_cmd_mac(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t cmd,
		    const uint8_t *hdr, size_t hdr_len, const uint8_t *data, size_t len,
		    uint8_t mac[MIMC_EV2_CMAC_LEN]);

/** Response MAC over @p rc (SW2) || (ctr+1) (LE16) || TI || @p data.
 *  @p ctr is the command's counter; the response uses the next one.
 *  Thread: any.
 *  @return 0; -EINVAL for a NULL pointer or a NULL @p data with @p len > 0
 *  @param s    borrowed
 *  @param ctr  command counter
 *  @param rc   status byte (SW2), not 0x9100
 *  @param data borrowed, @p len bytes, may be NULL when 0
 *  @param len  data bytes
 *  @param mac  caller-owned, filled, 16 bytes */
int mimc_ev2_rsp_mac(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t rc,
		    const uint8_t *data, size_t len, uint8_t mac[MIMC_EV2_CMAC_LEN]);

/** Command IV: AES-ECB(Kenc, A55A || TI || @p ctr (LE16) || 0^8). There is
 *  no chaining. Thread: any.
 *  @return 0; -EINVAL for a NULL pointer
 *  @param s    borrowed
 *  @param ctr  command counter
 *  @param iv   caller-owned, filled, 16 bytes */
int mimc_ev2_cmd_iv(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t iv[MIMC_EV2_IV_LEN]);

/** Response IV: AES-ECB(Kenc, 5AA5 || TI || (ctr+1) (LE16) || 0^8).
 *  @p ctr is the command's counter. Thread: any.
 *  @return 0; -EINVAL for a NULL pointer
 *  @param s    borrowed
 *  @param ctr  command counter
 *  @param iv   caller-owned, filled, 16 bytes */
int mimc_ev2_rsp_iv(const struct mimc_ev2_session *s, uint16_t ctr, uint8_t iv[MIMC_EV2_IV_LEN]);

/** Keep CMAC bytes 1, 3, ..., 15 (0-based), the 8-byte EV2 MAC.
 *  A NULL pointer is ignored. Thread: any.
 *  @param mac  borrowed, 16 bytes
 *  @param out  caller-owned, filled, 8 bytes */
void mimc_ev2_mac_truncate_odd8(const uint8_t mac[MIMC_EV2_CMAC_LEN],
			       uint8_t out[MIMC_EV2_MAC_TRUNC_LEN]);

/** ISO/IEC 9797-1 padding method 2: 0x80 then zeros to the next AES block.
 *  A complete input gains a whole block. Thread: any.
 *  @return 0; -EINVAL for a NULL pointer or @p in NULL with @p len > 0;
 *          -EMSGSIZE if @p cap is too small
 *  @param in       borrowed, @p len bytes
 *  @param len      input bytes
 *  @param out      caller-owned, filled; unchanged on error
 *  @param cap      bytes available at @p out
 *  @param out_len  caller-owned, filled on success */
int mimc_ev2_pad(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *out_len);

/** Remove ISO/IEC 9797-1 method-2 padding. The caller decrypts a non-empty
 *  Full response first; an empty Full response is MAC-only and is not
 *  unpadded. Thread: any.
 *  @return 0; -EINVAL for a NULL @p in or @p out_len, a NULL @p out with a
 *          non-empty result, an empty input or a length that is not a multiple
 *          of 16; -EBADMSG for bad padding; -EMSGSIZE if @p cap is too small
 *  @param in       borrowed, @p len bytes
 *  @param len      input bytes
 *  @param out      caller-owned, filled; unchanged on error
 *  @param cap      bytes available at @p out
 *  @param out_len  caller-owned, filled on success */
int mimc_ev2_unpad(const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *out_len);

/** Compare two MACs in constant time (the time depends on @p n only).
 *  Thread: any.
 *  @return 0 if equal; -EBADMSG if different; -EINVAL for a NULL pointer
 *          with @p n > 0
 *  @param got   borrowed, @p n bytes
 *  @param want  borrowed, @p n bytes
 *  @param n     bytes to compare */
int mimc_ev2_mac_verify(const uint8_t *got, const uint8_t *want, size_t n);

/** Session-vector label of Kenc (SV1), written MSB first: A5 5A. */
#define MIMC_EV2_SV1_LABEL 0xA55AU
/** Session-vector label of Kmac (SV2), written MSB first: 5A A5. */
#define MIMC_EV2_SV2_LABEL 0x5AA5U

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_EV2_H_ */
