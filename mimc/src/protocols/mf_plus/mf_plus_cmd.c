/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * MIFARE Plus SL3 secure-messaging codec. Facts from AN12706 §2.4 and
 * Proxmark3's mifare4.c (MFP KDF, MAC layouts, 16-bit counters and read IV);
 * the AES and CMAC primitives are the tree's RFC 4493 mimc_aes. No code
 * copied; the test vectors are independently computed with OpenSSL and the
 * RFC 4493 CMAC construction.
 *
 * shortcut: the KDF/MAC/IV layout has no captured real-card trace yet; the
 * tests pin the public Proxmark layout. Replace the vectors with a card trace
 * before a hardware claim.
 */

#include "protocols/mf_plus/mf_plus_cmd.h"

#include <errno.h>
#include <string.h>

#include "util/mimc_buf.h"

#define KDF_ENC_LABEL 0x11U
#define KDF_MAC_LABEL 0x22U
#define AES_BLOCKS    2U

/* Shift one block left by a byte (RndB -> RndB'). */
static void rotl(uint8_t b[MIMC_AES_BLOCK])
{
	const uint8_t first = b[0];

	(void)memmove(b, &b[1], MIMC_AES_BLOCK - 1U);
	b[MIMC_AES_BLOCK - 1U] = first;
}

/* Odd 0-based bytes of a full CMAC. */
static void mac8_from(const uint8_t full[MIMC_AES_BLOCK], uint8_t out[MF_PLUS_MAC_SIZE])
{
	for (size_t i = 0U; i < MF_PLUS_MAC_SIZE; i++) {
		out[i] = full[(i * 2U) + 1U];
	}
}

size_t mf_plus_cmd_auth_first(uint8_t cmd, uint16_t key_block, uint8_t out[4])
{
	out[0] = cmd;
	out[1] = (uint8_t)(key_block & 0xFFU);
	out[2] = (uint8_t)(key_block >> 8);
	if (cmd == MF_PLUS_CMD_AUTH_FOLLOW) {
		return 3U; /* no PCDCap byte in the following-authentication frame */
	}
	out[3] = 0x00U; /* first auth: PCDCap2 length 0, EV0 secure messaging */
	return 4U;
}

int mf_plus_cmd_auth_part2(const struct mimc_aes_ctx *kx, const uint8_t rnd_a[MF_PLUS_RND_SIZE],
			   const uint8_t rnd_b[MF_PLUS_RND_SIZE], uint8_t out[MF_PLUS_AUTH_MAX])
{
	uint8_t plain[AES_BLOCKS * MIMC_AES_BLOCK];
	uint8_t iv[MIMC_AES_BLOCK] = {0U};
	int ret;

	if ((kx == NULL) || (rnd_a == NULL) || (rnd_b == NULL) || (out == NULL)) {
		return -EINVAL;
	}
	(void)memcpy(plain, rnd_a, MIMC_AES_BLOCK);
	(void)memcpy(&plain[MIMC_AES_BLOCK], rnd_b, MIMC_AES_BLOCK);
	rotl(&plain[MIMC_AES_BLOCK]);
	out[0] = MF_PLUS_CMD_AUTH_PART2;
	ret = mimc_aes128_cbc_encrypt(kx, iv, plain, &out[1], sizeof(plain));
	mimc_wipe(plain, sizeof(plain));
	return ret;
}

int mf_plus_cmd_auth_check(const struct mimc_aes_ctx *kx,
			   const uint8_t rnd_a[MF_PLUS_RND_SIZE], uint8_t status,
			   const uint8_t rsp[2U * MIMC_AES_BLOCK], uint8_t ti[MF_PLUS_TI_SIZE])
{
	uint8_t plain[2U * MIMC_AES_BLOCK];
	uint8_t iv[MIMC_AES_BLOCK] = {0U};
	uint8_t want[MIMC_AES_BLOCK];
	int ret = 0;

	if ((kx == NULL) || (rnd_a == NULL) || (rsp == NULL) || (ti == NULL)) {
		return -EINVAL;
	}
	if (status != MF_PLUS_ST_OK) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		ret = mimc_aes128_cbc_decrypt(kx, iv, rsp, plain, sizeof(plain));
	}
	if (ret == 0) {
		/* The card answers TI || rol1(RndA) || PICCap2 || PCDCap2. */
		(void)memcpy(want, rnd_a, sizeof(want));
		rotl(want);
		if (!mimc_mem_equal_ct(&plain[MF_PLUS_TI_SIZE], want, sizeof(want))) {
			ret = -EACCES;
		}
	}
	if (ret == 0) {
		(void)memcpy(ti, plain, MF_PLUS_TI_SIZE);
	}
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(want, sizeof(want));
	return ret;
}

void mf_plus_session_keys(const struct mimc_aes_ctx *kx, const uint8_t rnd_a[MF_PLUS_RND_SIZE],
			  const uint8_t rnd_b[MF_PLUS_RND_SIZE], struct mimc_aes_ctx *k_enc,
			  struct mimc_aes_ctx *k_mac)
{
	uint8_t sv[MIMC_AES_BLOCK];
	uint8_t out[MIMC_AES_BLOCK];

	/* Kenc: RndA[11..15] || RndB[11..15] || (RndA[4..8] xor RndB[4..8]) || 11h */
	(void)memcpy(&sv[0], &rnd_a[11], 5U);
	(void)memcpy(&sv[5], &rnd_b[11], 5U);
	for (size_t i = 0U; i < 5U; i++) {
		sv[10U + i] = (uint8_t)(rnd_a[4U + i] ^ rnd_b[4U + i]);
	}
	sv[15] = KDF_ENC_LABEL;
	mimc_aes128_ecb_encrypt(kx, sv, out);
	mimc_aes128_init(k_enc, out);

	/* Kmac: RndA[7..11] || RndB[7..11] || (RndA[0..4] xor RndB[0..4]) || 22h */
	(void)memcpy(&sv[0], &rnd_a[7], 5U);
	(void)memcpy(&sv[5], &rnd_b[7], 5U);
	for (size_t i = 0U; i < 5U; i++) {
		sv[10U + i] = (uint8_t)(rnd_a[i] ^ rnd_b[i]);
	}
	sv[15] = KDF_MAC_LABEL;
	mimc_aes128_ecb_encrypt(kx, sv, out);
	mimc_aes128_init(k_mac, out);

	mimc_wipe(sv, sizeof(sv));
	mimc_wipe(out, sizeof(out));
}

int mf_plus_mac(const struct mimc_aes_ctx *k_mac, uint8_t cmd, uint16_t ctr,
		const uint8_t ti[MF_PLUS_TI_SIZE], const uint8_t *data, size_t n,
		uint8_t mac[MF_PLUS_MAC_SIZE])
{
	uint8_t buf[1U + 2U + MF_PLUS_TI_SIZE + 32U];
	uint8_t full[MIMC_AES_BLOCK];
	int ret;

	if ((k_mac == NULL) || (ti == NULL) || (mac == NULL) || (n > 32U) ||
	    ((data == NULL) && (n > 0U))) {
		return -EINVAL;
	}
	buf[0] = cmd;
	buf[1] = (uint8_t)(ctr & 0xFFU);
	buf[2] = (uint8_t)(ctr >> 8);
	(void)memcpy(&buf[3], ti, MF_PLUS_TI_SIZE);
	if (n > 0U) {
		(void)memcpy(&buf[3U + MF_PLUS_TI_SIZE], data, n);
	}
	ret = mimc_aes128_cmac(k_mac, buf, 3U + MF_PLUS_TI_SIZE + n, full);
	if (ret == 0) {
		mac8_from(full, mac);
	}
	mimc_wipe(buf, sizeof(buf));
	mimc_wipe(full, sizeof(full));
	return ret;
}

void mf_plus_read_iv(const uint8_t ti[MF_PLUS_TI_SIZE], uint16_t r_ctr, uint16_t w_ctr,
		     uint8_t iv[MIMC_AES_BLOCK])
{
	const uint8_t c[4] = {
		(uint8_t)(r_ctr & 0xFFU),
		(uint8_t)(r_ctr >> 8),
		(uint8_t)(w_ctr & 0xFFU),
		(uint8_t)(w_ctr >> 8),
	};

	for (size_t i = 0U; i < 3U; i++) {
		(void)memcpy(&iv[i * sizeof(c)], c, sizeof(c));
	}
	(void)memcpy(&iv[12], ti, MF_PLUS_TI_SIZE);
}

void mf_plus_write_iv(const uint8_t ti[MF_PLUS_TI_SIZE], uint16_t r_ctr, uint16_t w_ctr,
		      uint8_t iv[MIMC_AES_BLOCK])
{
	const uint8_t c[4] = {
		(uint8_t)(r_ctr & 0xFFU),
		(uint8_t)(r_ctr >> 8),
		(uint8_t)(w_ctr & 0xFFU),
		(uint8_t)(w_ctr >> 8),
	};

	(void)memcpy(iv, ti, MF_PLUS_TI_SIZE);
	for (size_t i = 0U; i < 3U; i++) {
		(void)memcpy(&iv[MF_PLUS_TI_SIZE + (i * sizeof(c))], c, sizeof(c));
	}
}

bool mf_plus_mac_equal(const uint8_t got[MF_PLUS_MAC_SIZE],
		       const uint8_t want[MF_PLUS_MAC_SIZE])
{
	return mimc_mem_equal_ct(got, want, MF_PLUS_MAC_SIZE);
}
