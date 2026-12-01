/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_plus_cmd.h
 *  MIFARE Plus SL3 command bytes and the MFP secure-messaging codec:
 *  session-key derivation, the 3-pass authentication token, the read counter
 *  MAC and the read IV. Pure functions; every AES schedule and buffer is
 *  caller-owned, there is no heap and no mutable static.
 *
 *  Behavioural reference (facts only, no code copied): NXP AN12706 §2.4
 *  (0x70/0x72/0x76 first/following authentication), Proxmark3
 *  client/src/mifare/mifare4.c (MFP KDF, 16-bit read/write counters, MAC
 *  inputs and read IV) and its read of a real EV1 card. The cards' secure
 *  messaging is not the EV2 SV1/SV2 scheme. See API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_CMD_H_
#define MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_CMD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_aes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Command codes (MF1P(H)x2 §9.5, AN12706). */
#define MF_PLUS_CMD_GET_VERSION  0x60U
#define MF_PLUS_CMD_AUTH_FIRST   0x70U
#define MF_PLUS_CMD_AUTH_PART2   0x72U
#define MF_PLUS_CMD_AUTH_FOLLOW  0x76U
#define MF_PLUS_CMD_READ_ENC_MAC 0x31U
#define MF_PLUS_CMD_WRITE_ENC_MAC 0xA1U
#define MF_PLUS_CMD_ADDITIONAL   0xAFU

/* Status byte a Plus command answers with (not an ISO 7816 SW). */
#define MF_PLUS_ST_OK        0x90U
#define MF_PLUS_ST_ADDITIONAL 0xAFU
#define MF_PLUS_ST_AUTH      0x06U
#define MF_PLUS_ST_MAC       0x08U
#define MF_PLUS_ST_BLOCK     0x09U
#define MF_PLUS_ST_COMMAND   0x0BU
#define MF_PLUS_ST_LENGTH    0x0CU
#define MF_PLUS_ST_MANIP     0x0FU

#define MF_PLUS_BLOCK_SIZE 16U
#define MF_PLUS_KEY_SIZE   MIMC_AES_KEY_LEN
#define MF_PLUS_TI_SIZE    4U
#define MF_PLUS_MAC_SIZE   8U
#define MF_PLUS_RND_SIZE   MIMC_AES_BLOCK
#define MF_PLUS_AUTH_MAX   (1U + (2U * MIMC_AES_BLOCK)) /**< 0x72 + 32 B */

/** Build "0x70 key_lo key_hi 00" (first auth, PCDCap length 0: EV0 secure
 *  messaging) or the 3-byte "0x76 key_lo key_hi" following-auth frame, as
 *  Proxmark/AN12706 send it.
 *  @return length (4 for 0x70, 3 for 0x76); @p out caller-owned */
size_t mf_plus_cmd_auth_first(uint8_t cmd, uint16_t key_block, uint8_t out[4]);

/** Build "0x72" + E(Kx, RndA || RndB') (33 B).
 *  @return 0; mimc_aes errors
 *  @param kx borrowed, initialized with Kx
 *  @param out caller-owned, 33 B filled */
int mf_plus_cmd_auth_part2(const struct mimc_aes_ctx *kx, const uint8_t rnd_a[MF_PLUS_RND_SIZE],
			   const uint8_t rnd_b[MF_PLUS_RND_SIZE], uint8_t out[MF_PLUS_AUTH_MAX]);

/** Decrypt a first-authentication response (0x90 + 32 B) and verify
 *  RndA' = rol1(RndA). @p ti receives the card's transaction identifier only
 *  after the proof.
 *  @return 0; -EACCES the card did not prove Kx; -EBADMSG a bad status byte;
 *          mimc_aes errors
 *  @param kx borrowed  @param rnd_a borrowed, 16 B
 *  @param status the reply's first byte  @param rsp borrowed, 32 B
 *  @param ti caller-owned, 4 B */
int mf_plus_cmd_auth_check(const struct mimc_aes_ctx *kx,
			   const uint8_t rnd_a[MF_PLUS_RND_SIZE], uint8_t status,
			   const uint8_t rsp[2U * MIMC_AES_BLOCK], uint8_t ti[MF_PLUS_TI_SIZE]);

/** MFP KDF: Kenc = AES(Kx, RndA[11..15] || RndB[11..15] ||
 *  (RndA[4..8] xor RndB[4..8]) || 11h); Kmac with RndA/RndB [7..11], [0..5]
 *  and 22h. Not the EV2 A55A/5AA5 SV scheme.
 *  @param kx borrowed  @param rnd_a borrowed  @param rnd_b borrowed
 *  @param k_enc caller-owned, filled  @param k_mac caller-owned, filled */
void mf_plus_session_keys(const struct mimc_aes_ctx *kx, const uint8_t rnd_a[MF_PLUS_RND_SIZE],
			  const uint8_t rnd_b[MF_PLUS_RND_SIZE], struct mimc_aes_ctx *k_enc,
			  struct mimc_aes_ctx *k_mac);

/** CMAC-8: AES-CMAC (RFC 4493) over @p data, then the odd 0-based bytes
 *  (1,3,...,15), as MFP writes it.
 *  @return 0; mimc_aes errors
 *  @param k_mac borrowed  @param cmd first byte  @param ctr LE16 on the wire
 *  @param ti borrowed, 4 B  @param data borrowed, @p n B (may be NULL at 0)
 *  @param mac caller-owned, 8 B */
int mf_plus_mac(const struct mimc_aes_ctx *k_mac, uint8_t cmd, uint16_t ctr,
		const uint8_t ti[MF_PLUS_TI_SIZE], const uint8_t *data, size_t n,
		uint8_t mac[MF_PLUS_MAC_SIZE]);

/** Read response IV: [Rctr LE16 || Wctr LE16] three times, then TI.
 *  @param ti borrowed  @param iv caller-owned, 16 B */
void mf_plus_read_iv(const uint8_t ti[MF_PLUS_TI_SIZE], uint16_t r_ctr, uint16_t w_ctr,
		     uint8_t iv[MIMC_AES_BLOCK]);

/** Write command IV: TI, then [Rctr LE16 || Wctr LE16] three times (the
 *  MFP command layout, symmetric to the read response).
 *  @param ti borrowed  @param iv caller-owned, 16 B */
void mf_plus_write_iv(const uint8_t ti[MF_PLUS_TI_SIZE], uint16_t r_ctr, uint16_t w_ctr,
		      uint8_t iv[MIMC_AES_BLOCK]);

/** Constant-time MAC compare. @return true equal. */
bool mf_plus_mac_equal(const uint8_t got[MF_PLUS_MAC_SIZE],
		       const uint8_t want[MF_PLUS_MAC_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_CMD_H_ */
