/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * AES-128 (FIPS 197) in ECB and CBC mode, plus CMAC-16 (RFC 4493).
 * The expanded key is caller-owned; no heap, no mutable statics.
 */

#include "util/mimc_aes.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "util/mimc_buf.h"

#define AES_ROUNDS 10U
#define AES_RK_LEN 176U
#define AES_WORDS  44U
#define AES_RCON   10U

/* FIPS 197 Figure 7. */
static const uint8_t sbox[256] = {
	0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7,
	0xAB, 0x76, 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF,
	0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5,
	0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15, 0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A,
	0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E,
	0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED,
	0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF, 0xD0, 0xEF,
	0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
	0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF,
	0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D,
	0x64, 0x5D, 0x19, 0x73, 0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE,
	0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
	0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5,
	0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08, 0xBA, 0x78, 0x25, 0x2E,
	0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A, 0x70, 0x3E,
	0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
	0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55,
	0x28, 0xDF, 0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F,
	0xB0, 0x54, 0xBB, 0x16
};

/* FIPS 197 Figure 14. */
static const uint8_t rsbox[256] = {
	0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3,
	0xD7, 0xFB, 0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44,
	0xC4, 0xDE, 0xE9, 0xCB, 0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C,
	0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E, 0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2,
	0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25, 0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68,
	0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92, 0x6C, 0x70, 0x48, 0x50,
	0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84, 0x90, 0xD8,
	0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
	0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13,
	0x8A, 0x6B, 0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE,
	0xF0, 0xB4, 0xE6, 0x73, 0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9,
	0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E, 0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89,
	0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B, 0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2,
	0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4, 0x1F, 0xDD, 0xA8, 0x33,
	0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F, 0x60, 0x51,
	0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
	0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53,
	0x99, 0x61, 0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63,
	0x55, 0x21, 0x0C, 0x7D
};

/* Round constants for the key schedule: x^(i-1) in GF(2^8), i = 1..10. */
static const uint8_t rcon[AES_RCON] = {
	0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
};

static uint8_t xtime(uint8_t x)
{
	return (uint8_t)((uint8_t)(x << 1) ^ (((x & 0x80U) != 0U) ? 0x1BU : 0x00U));
}

static void add_round_key(uint8_t s[MIMC_AES_BLOCK], const uint8_t *rk)
{
	for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
		s[i] ^= rk[i];
	}
}

static void sub_bytes(uint8_t s[MIMC_AES_BLOCK])
{
	for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
		s[i] = sbox[s[i]];
	}
}

static void inv_sub_bytes(uint8_t s[MIMC_AES_BLOCK])
{
	for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
		s[i] = rsbox[s[i]];
	}
}

/* State bytes are in FIPS order: s[4 * column + row]. */
static void shift_rows(uint8_t s[MIMC_AES_BLOCK])
{
	uint8_t t[MIMC_AES_BLOCK];

	for (size_t c = 0U; c < 4U; c++) {
		for (size_t r = 0U; r < 4U; r++) {
			t[(4U * c) + r] = s[(4U * ((c + r) % 4U)) + r];
		}
	}
	(void)memcpy(s, t, sizeof(t));
}

static void inv_shift_rows(uint8_t s[MIMC_AES_BLOCK])
{
	uint8_t t[MIMC_AES_BLOCK];

	for (size_t c = 0U; c < 4U; c++) {
		for (size_t r = 0U; r < 4U; r++) {
			t[(4U * ((c + r) % 4U)) + r] = s[(4U * c) + r];
		}
	}
	(void)memcpy(s, t, sizeof(t));
}

static void mix_columns(uint8_t s[MIMC_AES_BLOCK])
{
	for (size_t c = 0U; c < 4U; c++) {
		uint8_t *a = &s[4U * c];
		uint8_t b0 = a[0];
		uint8_t b1 = a[1];
		uint8_t b2 = a[2];
		uint8_t b3 = a[3];
		uint8_t t = (uint8_t)(b0 ^ b1 ^ b2 ^ b3);

		a[0] = (uint8_t)(b0 ^ t ^ xtime((uint8_t)(b0 ^ b1)));
		a[1] = (uint8_t)(b1 ^ t ^ xtime((uint8_t)(b1 ^ b2)));
		a[2] = (uint8_t)(b2 ^ t ^ xtime((uint8_t)(b2 ^ b3)));
		a[3] = (uint8_t)(b3 ^ t ^ xtime((uint8_t)(b3 ^ b0)));
	}
}

static void inv_mix_columns(uint8_t s[MIMC_AES_BLOCK])
{
	for (size_t c = 0U; c < 4U; c++) {
		uint8_t *a = &s[4U * c];
		uint8_t u = xtime(xtime((uint8_t)(a[0] ^ a[2])));
		uint8_t v = xtime(xtime((uint8_t)(a[1] ^ a[3])));

		a[0] ^= u;
		a[1] ^= v;
		a[2] ^= u;
		a[3] ^= v;
	}
	mix_columns(s);
}

static void aes128_expand(uint8_t rk[AES_RK_LEN], const uint8_t key[MIMC_AES_KEY_LEN])
{
	uint8_t t[4];

	(void)memcpy(rk, key, MIMC_AES_KEY_LEN);

	for (size_t i = 4U; i < AES_WORDS; i++) {
		(void)memcpy(t, &rk[4U * (i - 1U)], sizeof(t));
		if ((i % 4U) == 0U) {
			uint8_t first = t[0];

			t[0] = (uint8_t)(sbox[t[1]] ^ rcon[(i / 4U) - 1U]);
			t[1] = sbox[t[2]];
			t[2] = sbox[t[3]];
			t[3] = sbox[first];
		}
		for (size_t j = 0U; j < 4U; j++) {
			rk[(4U * i) + j] = (uint8_t)(rk[4U * (i - 4U) + j] ^ t[j]);
		}
	}
	mimc_wipe(t, sizeof(t));
}

static void aes128_encrypt_block(const uint8_t rk[AES_RK_LEN], const uint8_t in[MIMC_AES_BLOCK],
				 uint8_t out[MIMC_AES_BLOCK])
{
	uint8_t s[MIMC_AES_BLOCK];

	(void)memcpy(s, in, sizeof(s));
	add_round_key(s, &rk[0]);

	for (size_t round = 1U; round < AES_ROUNDS; round++) {
		sub_bytes(s);
		shift_rows(s);
		mix_columns(s);
		add_round_key(s, &rk[MIMC_AES_BLOCK * round]);
	}

	sub_bytes(s);
	shift_rows(s);
	add_round_key(s, &rk[MIMC_AES_BLOCK * AES_ROUNDS]);

	(void)memcpy(out, s, sizeof(s));
}

static void aes128_decrypt_block(const uint8_t rk[AES_RK_LEN], const uint8_t in[MIMC_AES_BLOCK],
				 uint8_t out[MIMC_AES_BLOCK])
{
	uint8_t s[MIMC_AES_BLOCK];

	(void)memcpy(s, in, sizeof(s));
	add_round_key(s, &rk[MIMC_AES_BLOCK * AES_ROUNDS]);

	for (size_t round = AES_ROUNDS; round > 1U; round--) {
		inv_shift_rows(s);
		inv_sub_bytes(s);
		add_round_key(s, &rk[MIMC_AES_BLOCK * (round - 1U)]);
		inv_mix_columns(s);
	}

	inv_shift_rows(s);
	inv_sub_bytes(s);
	add_round_key(s, &rk[0]);

	(void)memcpy(out, s, sizeof(s));
}

void mimc_aes128_init(struct mimc_aes_ctx *ctx, const uint8_t key[MIMC_AES_KEY_LEN])
{
	aes128_expand(ctx->rk, key);
}

void mimc_aes128_ecb_encrypt(const struct mimc_aes_ctx *ctx, const uint8_t in[MIMC_AES_BLOCK],
			    uint8_t out[MIMC_AES_BLOCK])
{
	aes128_encrypt_block(ctx->rk, in, out);
}

void mimc_aes128_ecb_decrypt(const struct mimc_aes_ctx *ctx, const uint8_t in[MIMC_AES_BLOCK],
			    uint8_t out[MIMC_AES_BLOCK])
{
	aes128_decrypt_block(ctx->rk, in, out);
}

static bool cbc_args_invalid(const uint8_t *iv, const uint8_t *in, const uint8_t *out,
			     size_t len)
{
	if ((len % MIMC_AES_BLOCK) != 0U) {
		return true;
	}
	return (len > 0U) && ((iv == NULL) || (in == NULL) || (out == NULL));
}

int mimc_aes128_cbc_encrypt(const struct mimc_aes_ctx *ctx, uint8_t iv[MIMC_AES_BLOCK],
			   const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_AES_BLOCK];
	size_t off;
	size_t i;

	if ((ctx == NULL) || cbc_args_invalid(iv, in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0; /* nothing to do: iv is not read (NULL is not dereferenced) */
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_AES_BLOCK) {
		for (i = 0U; i < MIMC_AES_BLOCK; i++) {
			chain[i] ^= in[off + i];
		}
		aes128_encrypt_block(ctx->rk, chain, chain);
		(void)memcpy(&out[off], chain, sizeof(chain));
	}

	/* The last ciphertext block is the next IV. */
	(void)memcpy(iv, chain, sizeof(chain));
	return 0;
}

int mimc_aes128_cbc_decrypt(const struct mimc_aes_ctx *ctx, uint8_t iv[MIMC_AES_BLOCK],
			   const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_AES_BLOCK];
	uint8_t cipher[MIMC_AES_BLOCK];
	uint8_t plain[MIMC_AES_BLOCK];
	size_t off;
	size_t i;

	if ((ctx == NULL) || cbc_args_invalid(iv, in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0; /* nothing to do: iv is not read (NULL is not dereferenced) */
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_AES_BLOCK) {
		/* Save the ciphertext first: in == out is allowed. */
		(void)memcpy(cipher, &in[off], sizeof(cipher));
		aes128_decrypt_block(ctx->rk, cipher, plain);
		for (i = 0U; i < MIMC_AES_BLOCK; i++) {
			out[off + i] = (uint8_t)(plain[i] ^ chain[i]);
		}
		(void)memcpy(chain, cipher, sizeof(chain));
	}

	/* The last ciphertext block is the next IV. */
	(void)memcpy(iv, chain, sizeof(chain));
	return 0;
}

/* CMAC subkey derivation (RFC 4493 2.3): left shift one bit, xor Rb if the
 * shifted-out bit was set. */
static void cmac_dbl(const uint8_t in[MIMC_AES_BLOCK], uint8_t out[MIMC_AES_BLOCK])
{
	uint8_t carry = (uint8_t)((in[0] & 0x80U) != 0U ? 0x87U : 0x00U);

	for (size_t i = 0U; i < (MIMC_AES_BLOCK - 1U); i++) {
		out[i] = (uint8_t)((uint8_t)(in[i] << 1) | (uint8_t)(in[i + 1U] >> 7));
	}
	out[MIMC_AES_BLOCK - 1U] = (uint8_t)(in[MIMC_AES_BLOCK - 1U] << 1);
	out[MIMC_AES_BLOCK - 1U] ^= carry;
}

int mimc_aes128_cmac(const struct mimc_aes_ctx *ctx, const uint8_t *msg, size_t len,
		    uint8_t tag[MIMC_AES_BLOCK])
{
	uint8_t l[MIMC_AES_BLOCK] = {0};
	uint8_t k1[MIMC_AES_BLOCK];
	uint8_t k2[MIMC_AES_BLOCK];
	uint8_t x[MIMC_AES_BLOCK] = {0};
	uint8_t blk[MIMC_AES_BLOCK];
	size_t nblk;
	size_t nfull;
	size_t rem;

	if ((ctx == NULL) || (tag == NULL) || ((msg == NULL) && (len > 0U))) {
		return -EINVAL;
	}

	/* L = AES(K, 0^128), K1 = dbl(L), K2 = dbl(K1). */
	aes128_encrypt_block(ctx->rk, l, l);
	cmac_dbl(l, k1);
	cmac_dbl(k1, k2);

	nfull = len / MIMC_AES_BLOCK;
	rem = len % MIMC_AES_BLOCK;
	nblk = (rem == 0U) ? nfull : (nfull + 1U);

	/* All blocks before the last one are a complete CBC step. */
	for (size_t b = 0U; (b + 1U) < nblk; b++) {
		for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
			x[i] ^= msg[(b * MIMC_AES_BLOCK) + i];
		}
		aes128_encrypt_block(ctx->rk, x, x);
	}

	if ((len > 0U) && (rem == 0U)) {
		(void)memcpy(blk, &msg[len - MIMC_AES_BLOCK], MIMC_AES_BLOCK);
		for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
			blk[i] ^= k1[i];
		}
	} else {
		(void)memset(blk, 0, sizeof(blk));
		if (rem > 0U) {
			(void)memcpy(blk, &msg[len - rem], rem);
		}
		blk[rem] = (uint8_t)0x80U;
		for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
			blk[i] ^= k2[i];
		}
	}

	for (size_t i = 0U; i < MIMC_AES_BLOCK; i++) {
		x[i] ^= blk[i];
	}
	aes128_encrypt_block(ctx->rk, x, tag);

	/* Derived key material does not outlive the call. */
	mimc_wipe(l, sizeof(l));
	mimc_wipe(k1, sizeof(k1));
	mimc_wipe(k2, sizeof(k2));
	mimc_wipe(x, sizeof(x));
	mimc_wipe(blk, sizeof(blk));

	return 0;
}
