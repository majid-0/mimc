/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * MIFARE Ultralight AES authentication codec. Behavioural reference:
 * MF0AES(H)20 §8.6.1/Table 16 and the numerical example in §8.6.2. The
 * KAT test pins that example (all-zero key, fixed RndA/RndB).
 */

#include "protocols/mf_ultralight/mf_ultralight_aes.h"

#include <errno.h>
#include <string.h>

#include "util/mimc_buf.h"

void mf_ul_aes_rotl(uint8_t b[MIMC_AES_BLOCK])
{
	const uint8_t first = b[0];

	(void)memmove(b, &b[1], MIMC_AES_BLOCK - 1U);
	b[MIMC_AES_BLOCK - 1U] = first;
}

int mf_ul_aes_token(const struct mimc_aes_ctx *ctx, const uint8_t rnd_a[MIMC_AES_BLOCK],
		    const uint8_t rnd_b[MIMC_AES_BLOCK], uint8_t out[2U * MIMC_AES_BLOCK])
{
	uint8_t plain[2U * MIMC_AES_BLOCK];
	uint8_t iv[MIMC_AES_BLOCK] = {0U};
	int ret;

	if ((ctx == NULL) || (rnd_a == NULL) || (rnd_b == NULL) || (out == NULL)) {
		return -EINVAL;
	}
	(void)memcpy(plain, rnd_a, MIMC_AES_BLOCK);
	(void)memcpy(&plain[MIMC_AES_BLOCK], rnd_b, MIMC_AES_BLOCK);
	mf_ul_aes_rotl(&plain[MIMC_AES_BLOCK]);
	ret = mimc_aes128_cbc_encrypt(ctx, iv, plain, out, sizeof(plain));
	mimc_wipe(plain, sizeof(plain));
	return ret;
}

int mf_ul_aes_check_rnda(const struct mimc_aes_ctx *ctx, const uint8_t rnd_a[MIMC_AES_BLOCK],
			 const uint8_t ek_rnda[MIMC_AES_BLOCK])
{
	uint8_t iv[MIMC_AES_BLOCK] = {0U};
	uint8_t plain[MIMC_AES_BLOCK];
	uint8_t want[MIMC_AES_BLOCK];
	int ret;

	if ((ctx == NULL) || (rnd_a == NULL) || (ek_rnda == NULL)) {
		return -EINVAL;
	}
	(void)memcpy(want, rnd_a, sizeof(want));
	mf_ul_aes_rotl(want);
	ret = mimc_aes128_cbc_decrypt(ctx, iv, ek_rnda, plain, sizeof(plain));
	if (ret == 0) {
		ret = mimc_mem_equal_ct(plain, want, sizeof(want)) ? 0 : -EACCES;
	}
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(want, sizeof(want));
	return ret;
}
