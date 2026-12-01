/*
 * Derived from Mbed TLS (Apache-2.0), library/des.c:
 * Copyright The Mbed TLS Contributors
 * Modified by Majid Ahmed, 2026: single-DES ECB only, the key schedule on the caller's stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: Apache-2.0 AND GPL-3.0-or-later
 *
 * Single-DES ECB derived from mbed TLS (Apache-2.0), plus 2-key 3DES-EDE-CBC.
 * No mutable statics; the key schedule lives on the caller's stack (32 words).
 */

#include "util/mimc_des.h"

#include <errno.h>
#include <string.h>

#define DES_SK_WORDS 32U
#define DES_ROUNDS   16U

/* S-boxes SB1..SB8 (pre-combined with the P permutation), then the PC1
 * left/right half bit-swap tables LHs and RHs.
 */
static const uint32_t SB1[64] =
{
    0x01010400U, 0x00000000U, 0x00010000U, 0x01010404U,
    0x01010004U, 0x00010404U, 0x00000004U, 0x00010000U,
    0x00000400U, 0x01010400U, 0x01010404U, 0x00000400U,
    0x01000404U, 0x01010004U, 0x01000000U, 0x00000004U,
    0x00000404U, 0x01000400U, 0x01000400U, 0x00010400U,
    0x00010400U, 0x01010000U, 0x01010000U, 0x01000404U,
    0x00010004U, 0x01000004U, 0x01000004U, 0x00010004U,
    0x00000000U, 0x00000404U, 0x00010404U, 0x01000000U,
    0x00010000U, 0x01010404U, 0x00000004U, 0x01010000U,
    0x01010400U, 0x01000000U, 0x01000000U, 0x00000400U,
    0x01010004U, 0x00010000U, 0x00010400U, 0x01000004U,
    0x00000400U, 0x00000004U, 0x01000404U, 0x00010404U,
    0x01010404U, 0x00010004U, 0x01010000U, 0x01000404U,
    0x01000004U, 0x00000404U, 0x00010404U, 0x01010400U,
    0x00000404U, 0x01000400U, 0x01000400U, 0x00000000U,
    0x00010004U, 0x00010400U, 0x00000000U, 0x01010004U
};

static const uint32_t SB2[64] =
{
    0x80108020U, 0x80008000U, 0x00008000U, 0x00108020U,
    0x00100000U, 0x00000020U, 0x80100020U, 0x80008020U,
    0x80000020U, 0x80108020U, 0x80108000U, 0x80000000U,
    0x80008000U, 0x00100000U, 0x00000020U, 0x80100020U,
    0x00108000U, 0x00100020U, 0x80008020U, 0x00000000U,
    0x80000000U, 0x00008000U, 0x00108020U, 0x80100000U,
    0x00100020U, 0x80000020U, 0x00000000U, 0x00108000U,
    0x00008020U, 0x80108000U, 0x80100000U, 0x00008020U,
    0x00000000U, 0x00108020U, 0x80100020U, 0x00100000U,
    0x80008020U, 0x80100000U, 0x80108000U, 0x00008000U,
    0x80100000U, 0x80008000U, 0x00000020U, 0x80108020U,
    0x00108020U, 0x00000020U, 0x00008000U, 0x80000000U,
    0x00008020U, 0x80108000U, 0x00100000U, 0x80000020U,
    0x00100020U, 0x80008020U, 0x80000020U, 0x00100020U,
    0x00108000U, 0x00000000U, 0x80008000U, 0x00008020U,
    0x80000000U, 0x80100020U, 0x80108020U, 0x00108000U
};

static const uint32_t SB3[64] =
{
    0x00000208U, 0x08020200U, 0x00000000U, 0x08020008U,
    0x08000200U, 0x00000000U, 0x00020208U, 0x08000200U,
    0x00020008U, 0x08000008U, 0x08000008U, 0x00020000U,
    0x08020208U, 0x00020008U, 0x08020000U, 0x00000208U,
    0x08000000U, 0x00000008U, 0x08020200U, 0x00000200U,
    0x00020200U, 0x08020000U, 0x08020008U, 0x00020208U,
    0x08000208U, 0x00020200U, 0x00020000U, 0x08000208U,
    0x00000008U, 0x08020208U, 0x00000200U, 0x08000000U,
    0x08020200U, 0x08000000U, 0x00020008U, 0x00000208U,
    0x00020000U, 0x08020200U, 0x08000200U, 0x00000000U,
    0x00000200U, 0x00020008U, 0x08020208U, 0x08000200U,
    0x08000008U, 0x00000200U, 0x00000000U, 0x08020008U,
    0x08000208U, 0x00020000U, 0x08000000U, 0x08020208U,
    0x00000008U, 0x00020208U, 0x00020200U, 0x08000008U,
    0x08020000U, 0x08000208U, 0x00000208U, 0x08020000U,
    0x00020208U, 0x00000008U, 0x08020008U, 0x00020200U
};

static const uint32_t SB4[64] =
{
    0x00802001U, 0x00002081U, 0x00002081U, 0x00000080U,
    0x00802080U, 0x00800081U, 0x00800001U, 0x00002001U,
    0x00000000U, 0x00802000U, 0x00802000U, 0x00802081U,
    0x00000081U, 0x00000000U, 0x00800080U, 0x00800001U,
    0x00000001U, 0x00002000U, 0x00800000U, 0x00802001U,
    0x00000080U, 0x00800000U, 0x00002001U, 0x00002080U,
    0x00800081U, 0x00000001U, 0x00002080U, 0x00800080U,
    0x00002000U, 0x00802080U, 0x00802081U, 0x00000081U,
    0x00800080U, 0x00800001U, 0x00802000U, 0x00802081U,
    0x00000081U, 0x00000000U, 0x00000000U, 0x00802000U,
    0x00002080U, 0x00800080U, 0x00800081U, 0x00000001U,
    0x00802001U, 0x00002081U, 0x00002081U, 0x00000080U,
    0x00802081U, 0x00000081U, 0x00000001U, 0x00002000U,
    0x00800001U, 0x00002001U, 0x00802080U, 0x00800081U,
    0x00002001U, 0x00002080U, 0x00800000U, 0x00802001U,
    0x00000080U, 0x00800000U, 0x00002000U, 0x00802080U
};

static const uint32_t SB5[64] =
{
    0x00000100U, 0x02080100U, 0x02080000U, 0x42000100U,
    0x00080000U, 0x00000100U, 0x40000000U, 0x02080000U,
    0x40080100U, 0x00080000U, 0x02000100U, 0x40080100U,
    0x42000100U, 0x42080000U, 0x00080100U, 0x40000000U,
    0x02000000U, 0x40080000U, 0x40080000U, 0x00000000U,
    0x40000100U, 0x42080100U, 0x42080100U, 0x02000100U,
    0x42080000U, 0x40000100U, 0x00000000U, 0x42000000U,
    0x02080100U, 0x02000000U, 0x42000000U, 0x00080100U,
    0x00080000U, 0x42000100U, 0x00000100U, 0x02000000U,
    0x40000000U, 0x02080000U, 0x42000100U, 0x40080100U,
    0x02000100U, 0x40000000U, 0x42080000U, 0x02080100U,
    0x40080100U, 0x00000100U, 0x02000000U, 0x42080000U,
    0x42080100U, 0x00080100U, 0x42000000U, 0x42080100U,
    0x02080000U, 0x00000000U, 0x40080000U, 0x42000000U,
    0x00080100U, 0x02000100U, 0x40000100U, 0x00080000U,
    0x00000000U, 0x40080000U, 0x02080100U, 0x40000100U
};

static const uint32_t SB6[64] =
{
    0x20000010U, 0x20400000U, 0x00004000U, 0x20404010U,
    0x20400000U, 0x00000010U, 0x20404010U, 0x00400000U,
    0x20004000U, 0x00404010U, 0x00400000U, 0x20000010U,
    0x00400010U, 0x20004000U, 0x20000000U, 0x00004010U,
    0x00000000U, 0x00400010U, 0x20004010U, 0x00004000U,
    0x00404000U, 0x20004010U, 0x00000010U, 0x20400010U,
    0x20400010U, 0x00000000U, 0x00404010U, 0x20404000U,
    0x00004010U, 0x00404000U, 0x20404000U, 0x20000000U,
    0x20004000U, 0x00000010U, 0x20400010U, 0x00404000U,
    0x20404010U, 0x00400000U, 0x00004010U, 0x20000010U,
    0x00400000U, 0x20004000U, 0x20000000U, 0x00004010U,
    0x20000010U, 0x20404010U, 0x00404000U, 0x20400000U,
    0x00404010U, 0x20404000U, 0x00000000U, 0x20400010U,
    0x00000010U, 0x00004000U, 0x20400000U, 0x00404010U,
    0x00004000U, 0x00400010U, 0x20004010U, 0x00000000U,
    0x20404000U, 0x20000000U, 0x00400010U, 0x20004010U
};

static const uint32_t SB7[64] =
{
    0x00200000U, 0x04200002U, 0x04000802U, 0x00000000U,
    0x00000800U, 0x04000802U, 0x00200802U, 0x04200800U,
    0x04200802U, 0x00200000U, 0x00000000U, 0x04000002U,
    0x00000002U, 0x04000000U, 0x04200002U, 0x00000802U,
    0x04000800U, 0x00200802U, 0x00200002U, 0x04000800U,
    0x04000002U, 0x04200000U, 0x04200800U, 0x00200002U,
    0x04200000U, 0x00000800U, 0x00000802U, 0x04200802U,
    0x00200800U, 0x00000002U, 0x04000000U, 0x00200800U,
    0x04000000U, 0x00200800U, 0x00200000U, 0x04000802U,
    0x04000802U, 0x04200002U, 0x04200002U, 0x00000002U,
    0x00200002U, 0x04000000U, 0x04000800U, 0x00200000U,
    0x04200800U, 0x00000802U, 0x00200802U, 0x04200800U,
    0x00000802U, 0x04000002U, 0x04200802U, 0x04200000U,
    0x00200800U, 0x00000000U, 0x00000002U, 0x04200802U,
    0x00000000U, 0x00200802U, 0x04200000U, 0x00000800U,
    0x04000002U, 0x04000800U, 0x00000800U, 0x00200002U
};

static const uint32_t SB8[64] =
{
    0x10001040U, 0x00001000U, 0x00040000U, 0x10041040U,
    0x10000000U, 0x10001040U, 0x00000040U, 0x10000000U,
    0x00040040U, 0x10040000U, 0x10041040U, 0x00041000U,
    0x10041000U, 0x00041040U, 0x00001000U, 0x00000040U,
    0x10040000U, 0x10000040U, 0x10001000U, 0x00001040U,
    0x00041000U, 0x00040040U, 0x10040040U, 0x10041000U,
    0x00001040U, 0x00000000U, 0x00000000U, 0x10040040U,
    0x10000040U, 0x10001000U, 0x00041040U, 0x00040000U,
    0x00041040U, 0x00040000U, 0x10041000U, 0x00001000U,
    0x00000040U, 0x10040040U, 0x00001000U, 0x00041040U,
    0x10001000U, 0x00000040U, 0x10000040U, 0x10040000U,
    0x10040040U, 0x10000000U, 0x00040000U, 0x10001040U,
    0x00000000U, 0x10041040U, 0x00040040U, 0x10000040U,
    0x10040000U, 0x10001000U, 0x10001040U, 0x00000000U,
    0x10041040U, 0x00041000U, 0x00041000U, 0x00001040U,
    0x00001040U, 0x00040040U, 0x10000000U, 0x10041000U
};

static const uint32_t LHs[16] =
{
    0x00000000U, 0x00000001U, 0x00000100U, 0x00000101U,
    0x00010000U, 0x00010001U, 0x00010100U, 0x00010101U,
    0x01000000U, 0x01000001U, 0x01000100U, 0x01000101U,
    0x01010000U, 0x01010001U, 0x01010100U, 0x01010101U
};

static const uint32_t RHs[16] =
{
    0x00000000U, 0x01000000U, 0x00010000U, 0x01010000U,
    0x00000100U, 0x01000100U, 0x00010100U, 0x01010100U,
    0x00000001U, 0x01000001U, 0x00010001U, 0x01010001U,
    0x00000101U, 0x01000101U, 0x00010101U, 0x01010101U,
};

static uint32_t get_be32(const uint8_t *b)
{
	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) |
	       (uint32_t)b[3];
}

static void put_be32(uint8_t *b, uint32_t v)
{
	b[0] = (uint8_t)(v >> 24);
	b[1] = (uint8_t)(v >> 16);
	b[2] = (uint8_t)(v >> 8);
	b[3] = (uint8_t)v;
}

static void des_setkey(uint32_t sk[DES_SK_WORDS], const uint8_t key[MIMC_DES_KEY])
{
	uint32_t x = get_be32(&key[0]);
	uint32_t y = get_be32(&key[4]);
	uint32_t t;
	uint32_t i;
	uint32_t k = 0U;

	t = ((y >> 4) ^ x) & 0x0F0F0F0FU;
	x ^= t;
	y ^= (t << 4);
	t = (y ^ x) & 0x10101010U;
	x ^= t;
	y ^= t;

	x = ((LHs[x & 0xFU] << 3) | (LHs[(x >> 8) & 0xFU] << 2) | (LHs[(x >> 16) & 0xFU] << 1) |
	     (LHs[(x >> 24) & 0xFU]) | (LHs[(x >> 5) & 0xFU] << 7) |
	     (LHs[(x >> 13) & 0xFU] << 6) | (LHs[(x >> 21) & 0xFU] << 5) |
	     (LHs[(x >> 29) & 0xFU] << 4));

	y = ((RHs[(y >> 1) & 0xFU] << 3) | (RHs[(y >> 9) & 0xFU] << 2) |
	     (RHs[(y >> 17) & 0xFU] << 1) | (RHs[(y >> 25) & 0xFU]) |
	     (RHs[(y >> 4) & 0xFU] << 7) | (RHs[(y >> 12) & 0xFU] << 6) |
	     (RHs[(y >> 20) & 0xFU] << 5) | (RHs[(y >> 28) & 0xFU] << 4));

	x &= 0x0FFFFFFFU;
	y &= 0x0FFFFFFFU;

	for (i = 0U; i < DES_ROUNDS; i++) {
		if ((i < 2U) || (i == 8U) || (i == 15U)) {
			x = ((x << 1) | (x >> 27)) & 0x0FFFFFFFU;
			y = ((y << 1) | (y >> 27)) & 0x0FFFFFFFU;
		} else {
			x = ((x << 2) | (x >> 26)) & 0x0FFFFFFFU;
			y = ((y << 2) | (y >> 26)) & 0x0FFFFFFFU;
		}

		sk[k] = ((x << 4) & 0x24000000U) | ((x << 28) & 0x10000000U) |
			((x << 14) & 0x08000000U) | ((x << 18) & 0x02080000U) |
			((x << 6) & 0x01000000U) | ((x << 9) & 0x00200000U) |
			((x >> 1) & 0x00100000U) | ((x << 10) & 0x00040000U) |
			((x << 2) & 0x00020000U) | ((x >> 10) & 0x00010000U) |
			((y >> 13) & 0x00002000U) | ((y >> 4) & 0x00001000U) |
			((y << 6) & 0x00000800U) | ((y >> 1) & 0x00000400U) |
			((y >> 14) & 0x00000200U) | (y & 0x00000100U) |
			((y >> 5) & 0x00000020U) | ((y >> 10) & 0x00000010U) |
			((y >> 3) & 0x00000008U) | ((y >> 18) & 0x00000004U) |
			((y >> 26) & 0x00000002U) | ((y >> 24) & 0x00000001U);
		k++;

		sk[k] = ((x << 15) & 0x20000000U) | ((x << 17) & 0x10000000U) |
			((x << 10) & 0x08000000U) | ((x << 22) & 0x04000000U) |
			((x >> 2) & 0x02000000U) | ((x << 1) & 0x01000000U) |
			((x << 16) & 0x00200000U) | ((x << 11) & 0x00100000U) |
			((x << 3) & 0x00080000U) | ((x >> 6) & 0x00040000U) |
			((x << 15) & 0x00020000U) | ((x >> 4) & 0x00010000U) |
			((y >> 2) & 0x00002000U) | ((y << 8) & 0x00001000U) |
			((y >> 14) & 0x00000808U) | ((y >> 9) & 0x00000400U) |
			(y & 0x00000200U) | ((y << 7) & 0x00000100U) |
			((y >> 7) & 0x00000020U) | ((y >> 3) & 0x00000011U) |
			((y << 2) & 0x00000004U) | ((y >> 21) & 0x00000002U);
		k++;
	}
}

/* Decryption uses the encryption schedule in reverse round order. */
static void des_setkey_dec(uint32_t sk[DES_SK_WORDS], const uint8_t key[MIMC_DES_KEY])
{
	uint32_t i;

	des_setkey(sk, key);

	for (i = 0U; i < DES_ROUNDS; i += 2U) {
		uint32_t t = sk[i];

		sk[i] = sk[30U - i];
		sk[30U - i] = t;
		t = sk[i + 1U];
		sk[i + 1U] = sk[31U - i];
		sk[31U - i] = t;
	}
}

/* Contribution of one half-round: f(x) for subkey words k0, k1. */
static uint32_t des_f(uint32_t x, uint32_t k0, uint32_t k1)
{
	uint32_t t = k0 ^ x;
	uint32_t r = SB8[t & 0x3FU] ^ SB6[(t >> 8) & 0x3FU] ^ SB4[(t >> 16) & 0x3FU] ^
		     SB2[(t >> 24) & 0x3FU];

	t = k1 ^ ((x << 28) | (x >> 4));
	r ^= SB7[t & 0x3FU] ^ SB5[(t >> 8) & 0x3FU] ^ SB3[(t >> 16) & 0x3FU] ^
	     SB1[(t >> 24) & 0x3FU];
	return r;
}

/* in/out may alias. */
static void des_crypt(const uint32_t sk[DES_SK_WORDS], const uint8_t in[MIMC_DES_BLOCK],
		      uint8_t out[MIMC_DES_BLOCK])
{
	uint32_t x = get_be32(&in[0]);
	uint32_t y = get_be32(&in[4]);
	uint32_t t;
	uint32_t i;

	/* Initial permutation */
	t = ((x >> 4) ^ y) & 0x0F0F0F0FU;
	y ^= t;
	x ^= (t << 4);
	t = ((x >> 16) ^ y) & 0x0000FFFFU;
	y ^= t;
	x ^= (t << 16);
	t = ((y >> 2) ^ x) & 0x33333333U;
	x ^= t;
	y ^= (t << 2);
	t = ((y >> 8) ^ x) & 0x00FF00FFU;
	x ^= t;
	y ^= (t << 8);
	y = (y << 1) | (y >> 31);
	t = (x ^ y) & 0xAAAAAAAAU;
	y ^= t;
	x ^= t;
	x = (x << 1) | (x >> 31);

	for (i = 0U; i < 8U; i++) {
		x ^= des_f(y, sk[4U * i], sk[(4U * i) + 1U]);
		y ^= des_f(x, sk[(4U * i) + 2U], sk[(4U * i) + 3U]);
	}

	/* Final permutation; output is y:x. */
	y = (y << 31) | (y >> 1);
	t = (y ^ x) & 0xAAAAAAAAU;
	y ^= t;
	x ^= t;
	x = (x << 31) | (x >> 1);
	t = ((x >> 8) ^ y) & 0x00FF00FFU;
	y ^= t;
	x ^= (t << 8);
	t = ((x >> 2) ^ y) & 0x33333333U;
	y ^= t;
	x ^= (t << 2);
	t = ((y >> 16) ^ x) & 0x0000FFFFU;
	x ^= t;
	y ^= (t << 16);
	t = ((y >> 4) ^ x) & 0x0F0F0F0FU;
	x ^= t;
	y ^= (t << 4);

	put_be32(&out[0], y);
	put_be32(&out[4], x);
}

void mimc_des_ecb_encrypt(const uint8_t key[MIMC_DES_KEY], const uint8_t in[MIMC_DES_BLOCK],
			 uint8_t out[MIMC_DES_BLOCK])
{
	uint32_t sk[DES_SK_WORDS];

	des_setkey(sk, key);
	des_crypt(sk, in, out);
	(void)memset(sk, 0, sizeof(sk));
}

/* One 2-key EDE block: E(k1) D(k2) E(k1), or its inverse. in/out may alias. */
static void tdes2_block(const uint8_t key[MIMC_3DES_KEY], const uint8_t in[MIMC_DES_BLOCK],
			uint8_t out[MIMC_DES_BLOCK], bool decrypt)
{
	uint32_t sk[DES_SK_WORDS];
	uint8_t tmp[MIMC_DES_BLOCK];
	const uint8_t *k1 = &key[0];
	const uint8_t *k2 = &key[MIMC_DES_KEY];

	if (decrypt) {
		des_setkey_dec(sk, k1);
	} else {
		des_setkey(sk, k1);
	}
	des_crypt(sk, in, tmp);

	if (decrypt) {
		des_setkey(sk, k2);
	} else {
		des_setkey_dec(sk, k2);
	}
	des_crypt(sk, tmp, tmp);

	if (decrypt) {
		des_setkey_dec(sk, k1);
	} else {
		des_setkey(sk, k1);
	}
	des_crypt(sk, tmp, out);

	(void)memset(sk, 0, sizeof(sk));
	(void)memset(tmp, 0, sizeof(tmp));
}

/* One 3-key EDE block: E(k1) D(k2) E(k3), or its inverse. in/out may alias. */
static void tdes3_block(const uint8_t key[MIMC_3K3DES_KEY], const uint8_t in[MIMC_DES_BLOCK],
			uint8_t out[MIMC_DES_BLOCK], bool decrypt)
{
	uint32_t sk[DES_SK_WORDS];
	uint8_t tmp[MIMC_DES_BLOCK];
	const uint8_t *k1 = &key[0];
	const uint8_t *k2 = &key[MIMC_DES_KEY];
	const uint8_t *k3 = &key[2U * MIMC_DES_KEY];

	if (decrypt) {
		des_setkey_dec(sk, k3);
	} else {
		des_setkey(sk, k1);
	}
	des_crypt(sk, in, tmp);

	if (decrypt) {
		des_setkey(sk, k2);
	} else {
		des_setkey_dec(sk, k2);
	}
	des_crypt(sk, tmp, tmp);

	if (decrypt) {
		des_setkey_dec(sk, k1);
	} else {
		des_setkey(sk, k3);
	}
	des_crypt(sk, tmp, out);

	(void)memset(sk, 0, sizeof(sk));
	(void)memset(tmp, 0, sizeof(tmp));
}

static bool cbc_args_invalid(const uint8_t *in, const uint8_t *out, size_t len)
{
	if ((len % MIMC_DES_BLOCK) != 0U) {
		return true;
	}
	return (len > 0U) && ((in == NULL) || (out == NULL));
}

int mimc_3des_cbc_encrypt(const uint8_t key[MIMC_3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
			 const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_DES_BLOCK];
	size_t off;
	size_t i;

	if (cbc_args_invalid(in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0; /* nothing to do: iv is not read (may be NULL, MISRA 1.3) */
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_DES_BLOCK) {
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			chain[i] ^= in[off + i];
		}
		tdes2_block(key, chain, chain, false);
		(void)memcpy(&out[off], chain, sizeof(chain));
	}

	return 0;
}

int mimc_3des_cbc_decrypt(const uint8_t key[MIMC_3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
			 const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_DES_BLOCK];
	uint8_t cipher[MIMC_DES_BLOCK];
	uint8_t plain[MIMC_DES_BLOCK];
	size_t off;
	size_t i;

	if (cbc_args_invalid(in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0; /* nothing to do: iv is not read (may be NULL, MISRA 1.3) */
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_DES_BLOCK) {
		/* Save the ciphertext first: in == out is allowed. */
		(void)memcpy(cipher, &in[off], sizeof(cipher));
		tdes2_block(key, cipher, plain, true);
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			out[off + i] = (uint8_t)(plain[i] ^ chain[i]);
		}
		(void)memcpy(chain, cipher, sizeof(chain));
	}

	return 0;
}

/* DESFire 0x0A sends each block as D(K, P xor chain), chaining on the output. */
int mimc_3des_cbc_encrypt_legacy(const uint8_t key[MIMC_3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
				const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_DES_BLOCK];
	uint8_t block[MIMC_DES_BLOCK];
	size_t off;
	size_t i;

	if ((key == NULL) || cbc_args_invalid(in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0;
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_DES_BLOCK) {
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			block[i] = (uint8_t)(in[off + i] ^ chain[i]);
		}
		tdes2_block(key, block, block, true); /* the legacy "encipher" */
		(void)memcpy(&out[off], block, sizeof(block));
		(void)memcpy(chain, block, sizeof(chain));
	}

	(void)memset(block, 0, sizeof(block));
	return 0;
}

/* The PICC side of the same token: encrypt each ciphertext block and XOR the
 * previous ciphertext (IV 0), undoing the reader's D primitive. */
int mimc_3des_cbc_decrypt_enc(const uint8_t key[MIMC_3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
			     const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_DES_BLOCK];
	uint8_t cipher[MIMC_DES_BLOCK];
	uint8_t plain[MIMC_DES_BLOCK];
	size_t off;
	size_t i;

	if ((key == NULL) || cbc_args_invalid(in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0;
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_DES_BLOCK) {
		(void)memcpy(cipher, &in[off], sizeof(cipher));
		tdes2_block(key, cipher, plain, false); /* E, the inverse of D */
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			out[off + i] = (uint8_t)(plain[i] ^ chain[i]);
		}
		(void)memcpy(chain, cipher, sizeof(chain));
	}

	(void)memset(chain, 0, sizeof(chain));
	(void)memset(cipher, 0, sizeof(cipher));
	(void)memset(plain, 0, sizeof(plain));
	return 0;
}

/* Zero-padded CBC, first four bytes of the last block: the DESFire 0x0A MAC. */
int mimc_3des_cbc_mac4(const uint8_t key[MIMC_3DES_KEY], const uint8_t *in, size_t len,
		      uint8_t mac[4])
{
	uint8_t chain[MIMC_DES_BLOCK] = {0};
	uint8_t block[MIMC_DES_BLOCK];
	size_t off = 0U;
	size_t i;

	if ((key == NULL) || (mac == NULL) || ((in == NULL) && (len > 0U))) {
		return -EINVAL;
	}

	while (off < len) {
		(void)memset(block, 0, sizeof(block));
		for (i = 0U; (i < MIMC_DES_BLOCK) && ((off + i) < len); i++) {
			block[i] = in[off + i];
		}
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			block[i] ^= chain[i];
		}
		tdes2_block(key, block, chain, false); /* normal CBC-MAC: encrypt */
		off += MIMC_DES_BLOCK;
	}
	if (len == 0U) {
		(void)memset(block, 0, sizeof(block));
		tdes2_block(key, block, chain, false);
	}

	(void)memcpy(mac, chain, 4U);
	(void)memset(chain, 0, sizeof(chain));
	(void)memset(block, 0, sizeof(block));
	return 0;
}

int mimc_3k3des_cbc_encrypt(const uint8_t key[MIMC_3K3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
			   const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_DES_BLOCK];
	size_t off;
	size_t i;

	if ((key == NULL) || cbc_args_invalid(in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0;
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_DES_BLOCK) {
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			chain[i] ^= in[off + i];
		}
		tdes3_block(key, chain, chain, false);
		(void)memcpy(&out[off], chain, sizeof(chain));
	}

	(void)memset(chain, 0, sizeof(chain));
	return 0;
}

int mimc_3k3des_cbc_decrypt(const uint8_t key[MIMC_3K3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
			   const uint8_t *in, uint8_t *out, size_t len)
{
	uint8_t chain[MIMC_DES_BLOCK];
	uint8_t cipher[MIMC_DES_BLOCK];
	uint8_t plain[MIMC_DES_BLOCK];
	size_t off;
	size_t i;

	if ((key == NULL) || cbc_args_invalid(in, out, len)) {
		return -EINVAL;
	}
	if (len == 0U) {
		return 0;
	}

	(void)memcpy(chain, iv, sizeof(chain));

	for (off = 0U; off < len; off += MIMC_DES_BLOCK) {
		(void)memcpy(cipher, &in[off], sizeof(cipher));
		tdes3_block(key, cipher, plain, true);
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			out[off + i] = (uint8_t)(plain[i] ^ chain[i]);
		}
		(void)memcpy(chain, cipher, sizeof(chain));
	}

	(void)memset(chain, 0, sizeof(chain));
	(void)memset(cipher, 0, sizeof(cipher));
	(void)memset(plain, 0, sizeof(plain));
	return 0;
}

/* Left shift one byte, Rb 0x1B for the 8-byte CMAC. */
static void cmac_dbl(uint8_t k[MIMC_DES_BLOCK])
{
	uint8_t carry = (uint8_t)(k[0] >> 7);
	size_t i;

	for (i = 0U; i < (MIMC_DES_BLOCK - 1U); i++) {
		k[i] = (uint8_t)((k[i] << 1) | (k[i + 1U] >> 7));
	}
	k[MIMC_DES_BLOCK - 1U] = (uint8_t)(k[MIMC_DES_BLOCK - 1U] << 1);
	if (carry != 0U) {
		k[MIMC_DES_BLOCK - 1U] ^= 0x1BU;
	}
}

int mimc_3k3des_cmac8(const uint8_t key[MIMC_3K3DES_KEY], const uint8_t iv[MIMC_DES_BLOCK],
		     const uint8_t *in, size_t len, uint8_t mac[MIMC_3K3DES_CMAC])
{
	uint8_t chain[MIMC_DES_BLOCK];
	uint8_t l[MIMC_DES_BLOCK] = {0};
	uint8_t k1[MIMC_DES_BLOCK];
	uint8_t k2[MIMC_DES_BLOCK];
	uint8_t last[MIMC_DES_BLOCK];
	size_t full = len / MIMC_DES_BLOCK;
	size_t rem = len % MIMC_DES_BLOCK;
	size_t i;

	if ((key == NULL) || (iv == NULL) || (mac == NULL) || ((in == NULL) && (len > 0U))) {
		return -EINVAL;
	}

	tdes3_block(key, l, l, false); /* L = E(K, 0^8) */
	(void)memcpy(k1, l, sizeof(k1));
	cmac_dbl(k1);
	(void)memcpy(k2, k1, sizeof(k2));
	cmac_dbl(k2);

	(void)memset(last, 0, sizeof(last));
	if ((len > 0U) && (rem == 0U)) {
		/* Complete final block: MB = M(n) xor K1 */
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			last[i] = (uint8_t)(in[(full - 1U) * MIMC_DES_BLOCK + i] ^ k1[i]);
		}
		full--;
	} else {
		/* Padded final block: 0x80 then zeros, xor K2 */
		for (i = 0U; i < rem; i++) {
			last[i] = in[full * MIMC_DES_BLOCK + i];
		}
		last[rem] = 0x80U;
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			last[i] ^= k2[i];
		}
	}

	(void)memcpy(chain, iv, sizeof(chain));
	for (size_t b = 0U; b < full; b++) {
		for (i = 0U; i < MIMC_DES_BLOCK; i++) {
			chain[i] ^= in[b * MIMC_DES_BLOCK + i];
		}
		tdes3_block(key, chain, chain, false);
	}
	for (i = 0U; i < MIMC_DES_BLOCK; i++) {
		chain[i] ^= last[i];
	}
	tdes3_block(key, chain, mac, false);

	(void)memset(chain, 0, sizeof(chain));
	(void)memset(l, 0, sizeof(l));
	(void)memset(k1, 0, sizeof(k1));
	(void)memset(k2, 0, sizeof(k2));
	(void)memset(last, 0, sizeof(last));
	return 0;
}
