/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_des.h"

/* Vectors computed with openssl. */
static const uint8_t zero_key[16];
static const uint8_t zero_iv[8];
static const uint8_t ek_rndb[8] = {0x3B, 0x96, 0x7D, 0x9C, 0xCC, 0x84, 0x42, 0x93};
static const uint8_t rndb[8] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
/* RndA (00..07) || rot(RndB) */
static const uint8_t auth_pt[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
				    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x10};
static const uint8_t auth_ct[16] = {0x3D, 0x8D, 0x26, 0x48, 0xA6, 0xF6, 0x81, 0x6E,
				    0xE1, 0x6F, 0x5E, 0x05, 0xC7, 0x44, 0x32, 0xA2};
static const uint8_t rot_rnda[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00};
static const uint8_t final_ct[8] = {0xB7, 0x86, 0x17, 0x55, 0xAA, 0x23, 0x7F, 0xE1};

ZTEST_SUITE(mimc_des, NULL, NULL, NULL, NULL, NULL);

ZTEST(mimc_des, test_des_ecb_kat)
{
	static const uint8_t key[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
	static const uint8_t pt[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	static const uint8_t ct[8] = {0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05};
	uint8_t out[8] = {0};

	mimc_des_ecb_encrypt(key, pt, out);
	zassert_mem_equal(out, ct, 8);
}

ZTEST(mimc_des, test_des_ecb_in_place)
{
	static const uint8_t key[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};
	uint8_t buf[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
	static const uint8_t ct[8] = {0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05};

	mimc_des_ecb_encrypt(key, buf, buf);
	zassert_mem_equal(buf, ct, 8);
}

ZTEST(mimc_des, test_3des_decrypt_ek_rndb)
{
	uint8_t out[8] = {0};

	zassert_equal(mimc_3des_cbc_decrypt(zero_key, zero_iv, ek_rndb, out, 8U), 0);
	zassert_mem_equal(out, rndb, 8);
}

ZTEST(mimc_des, test_3des_encrypt_reader_payload)
{
	uint8_t out[16] = {0};

	zassert_equal(mimc_3des_cbc_encrypt(zero_key, ek_rndb, auth_pt, out, 16U), 0);
	zassert_mem_equal(out, auth_ct, 16);
}

ZTEST(mimc_des, test_3des_decrypt_reader_payload)
{
	uint8_t out[16] = {0};

	zassert_equal(mimc_3des_cbc_decrypt(zero_key, ek_rndb, auth_ct, out, 16U), 0);
	zassert_mem_equal(out, auth_pt, 16);
}

ZTEST(mimc_des, test_3des_encrypt_final_reply)
{
	static const uint8_t iv[8] = {0xE1, 0x6F, 0x5E, 0x05, 0xC7, 0x44, 0x32, 0xA2};
	uint8_t out[8] = {0};

	zassert_equal(mimc_3des_cbc_encrypt(zero_key, iv, rot_rnda, out, 8U), 0);
	zassert_mem_equal(out, final_ct, 8);
}

ZTEST(mimc_des, test_3des_len_not_block_multiple)
{
	uint8_t in[16] = {0};
	uint8_t out[16];

	(void)memset(out, 0xA5, sizeof(out));
	zassert_equal(mimc_3des_cbc_encrypt(zero_key, zero_iv, in, out, 7U), -EINVAL);
	zassert_equal(mimc_3des_cbc_decrypt(zero_key, zero_iv, in, out, 7U), -EINVAL);
	zassert_equal(out[0], 0xA5, "output untouched on error");
}

ZTEST(mimc_des, test_3des_len_zero)
{
	uint8_t out = 0x5A;

	zassert_equal(mimc_3des_cbc_encrypt(zero_key, zero_iv, NULL, NULL, 0U), 0);
	zassert_equal(mimc_3des_cbc_decrypt(zero_key, zero_iv, &out, &out, 0U), 0);
	zassert_equal(out, 0x5A);
}

/* Fails if len 0 touches the IV: with nothing to do, a NULL iv is never read
 * (MISRA 1.3: memcpy from NULL is undefined even for an unused copy). */
ZTEST(mimc_des, test_3des_len_zero_null_iv)
{
	zassert_equal(mimc_3des_cbc_encrypt(zero_key, NULL, NULL, NULL, 0U), 0);
	zassert_equal(mimc_3des_cbc_decrypt(zero_key, NULL, NULL, NULL, 0U), 0);
}

ZTEST(mimc_des, test_3des_null_buffers)
{
	uint8_t buf[8] = {0};

	zassert_equal(mimc_3des_cbc_encrypt(zero_key, zero_iv, NULL, buf, 8U), -EINVAL);
	zassert_equal(mimc_3des_cbc_decrypt(zero_key, zero_iv, buf, NULL, 8U), -EINVAL);
}

ZTEST(mimc_des, test_3des_in_place)
{
	uint8_t buf[16];

	(void)memcpy(buf, auth_pt, sizeof(buf));
	zassert_equal(mimc_3des_cbc_encrypt(zero_key, ek_rndb, buf, buf, 16U), 0);
	zassert_mem_equal(buf, auth_ct, 16);

	zassert_equal(mimc_3des_cbc_decrypt(zero_key, ek_rndb, buf, buf, 16U), 0);
	zassert_mem_equal(buf, auth_pt, 16);
}

ZTEST(mimc_des, test_3des_roundtrip_nonzero_key)
{
	static const uint8_t key[16] = {0x49, 0x45, 0x4D, 0x4B, 0x41, 0x45, 0x52, 0x42,
					0x21, 0x4E, 0x41, 0x43, 0x55, 0x4F, 0x59, 0x46};
	static const uint8_t iv[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	uint8_t pt[24];
	uint8_t ct[24];
	uint8_t back[24];

	for (uint8_t i = 0U; i < sizeof(pt); i++) {
		pt[i] = (uint8_t)(i * 7U + 3U);
	}
	zassert_equal(mimc_3des_cbc_encrypt(key, iv, pt, ct, sizeof(pt)), 0);
	zassert_not_equal(memcmp(pt, ct, sizeof(pt)), 0);
	zassert_equal(mimc_3des_cbc_decrypt(key, iv, ct, back, sizeof(ct)), 0);
	zassert_mem_equal(back, pt, sizeof(pt));
}

/* ---- EV1 (DESFire) additions ---- */

/* Elmue/libnxpsc 3K3DES authentication trace (zero key): E(K, RndB),
 * E(K, RndA || rol1(RndB)) and E(K, TI || rol1(RndA)). Independent of the
 * test code: the trace is the published card exchange. */
static const uint8_t ev1_3k_key[24];
static const uint8_t ev1_3k_rndb_enc[16] = {0x14, 0x65, 0x76, 0xAC, 0x1B, 0x7D, 0xB8, 0xCA,
					    0x24, 0x84, 0xC5, 0x69, 0x7F, 0x80, 0x12, 0xE1};
static const uint8_t ev1_3k_rndb[16] = {0xBA, 0x91, 0x37, 0xBB, 0x7A, 0x18, 0x33, 0xE7,
					0x39, 0xF0, 0x5E, 0x8F, 0x07, 0x87, 0xD0, 0xC4};
static const uint8_t ev1_3k_rnda[16] = {0xF5, 0x68, 0x6F, 0x3A, 0x39, 0x1C, 0xD3, 0x8E,
					0xBD, 0x10, 0x77, 0x22, 0x81, 0x44, 0x5B, 0xF6};
static const uint8_t ev1_3k_part2_enc[32] = {
	0xD0, 0x55, 0xBD, 0x5E, 0xA0, 0x1E, 0xBF, 0xC3, 0x02, 0x93, 0xD4, 0x8A,
	0x54, 0xA0, 0x51, 0xB4, 0x0A, 0x66, 0x57, 0x7A, 0x38, 0x3C, 0x58, 0xED,
	0x77, 0x5C, 0x51, 0xBC, 0x97, 0xD4, 0xFA, 0xBD};
static const uint8_t ev1_3k_final_enc[16] = {0xE1, 0xEE, 0x93, 0xF0, 0x12, 0xC8, 0xD6, 0x72,
					     0x11, 0xD4, 0x33, 0x7C, 0xAD, 0x56, 0x6A, 0x40};
static const uint8_t ev1_3k_final_plain[16] = {0x68, 0x6F, 0x3A, 0x39, 0x1C, 0xD3, 0x8E, 0xBD,
					       0x10, 0x77, 0x22, 0x81, 0x44, 0x5B, 0xF6, 0xF5};

ZTEST(mimc_des, test_3k3des_ev1_auth_trace)
{
	uint8_t rndb[16];
	uint8_t plain[32];
	uint8_t enc[32];
	uint8_t final[16];

	zassert_equal(mimc_3k3des_cbc_decrypt(ev1_3k_key, zero_iv, ev1_3k_rndb_enc, rndb, 16U), 0);
	zassert_mem_equal(rndb, ev1_3k_rndb, 16U);

	(void)memcpy(plain, ev1_3k_rnda, 16U);
	(void)memcpy(&plain[16], &ev1_3k_rndb[1], 15U);
	plain[31] = ev1_3k_rndb[0];
	zassert_equal(mimc_3k3des_cbc_encrypt(ev1_3k_key, &ev1_3k_rndb_enc[8], plain, enc, 32U), 0);
	zassert_mem_equal(enc, ev1_3k_part2_enc, 32U);

	zassert_equal(mimc_3k3des_cbc_decrypt(ev1_3k_key, &ev1_3k_part2_enc[24], ev1_3k_final_enc,
					     final, 16U),
		      0);
	zassert_mem_equal(final, ev1_3k_final_plain, 16U);
}

/* Cross-checked with an independent Python/OpenSSL 3K3DES CMAC (Rb 0x1B). */
ZTEST(mimc_des, test_3k3des_cmac8_reference)
{
	static const uint8_t key[24] = {0xF5, 0x68, 0x6F, 0x3A, 0xBA, 0x91, 0x37, 0xBB,
					0xD3, 0x8E, 0xBD, 0x10, 0x33, 0xE7, 0x39, 0xF0,
					0x81, 0x44, 0x5B, 0xF6, 0x07, 0x87, 0xD0, 0xC4};
	static const uint8_t cmd[] = {0x60};
	static const uint8_t want[8] = {0x51, 0xB0, 0xA3, 0x94, 0xC4, 0xFD, 0xFB, 0xA6};
	uint8_t mac[8];

	zassert_equal(mimc_3k3des_cmac8(key, zero_iv, cmd, sizeof(cmd), mac), 0);
	zassert_mem_equal(mac, want, sizeof(want));
}

/* Independent OpenSSL reference: 3K3DES-EDE-CBC, key 00..17, IV 00..07. */
ZTEST(mimc_des, test_3k3des_cbc_reference)
{
	uint8_t key[24];
	uint8_t iv[8];
	static const uint8_t pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
					0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
	static const uint8_t ct[16] = {0xEC, 0xB7, 0xC1, 0x34, 0x8C, 0x6F, 0xE0, 0x65,
					0x24, 0xF9, 0x9C, 0x01, 0x92, 0xC8, 0xA6, 0xA3};
	uint8_t out[16];
	uint8_t back[16];

	for (uint8_t i = 0U; i < sizeof(key); i++) {
		key[i] = i;
	}
	for (uint8_t i = 0U; i < sizeof(iv); i++) {
		iv[i] = i;
	}
	zassert_equal(mimc_3k3des_cbc_encrypt(key, iv, pt, out, sizeof(out)), 0);
	zassert_mem_equal(out, ct, sizeof(ct));
	zassert_equal(mimc_3k3des_cbc_decrypt(key, iv, ct, back, sizeof(back)), 0);
	zassert_mem_equal(back, pt, sizeof(pt));
}

/* Independent OpenSSL reference: legacy 0x0A send (D primitive, chaining on
 * the output) and CBC-MAC/4. */
ZTEST(mimc_des, test_2k3des_legacy_and_mac4_reference)
{
	static const uint8_t key[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
					0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
	static const uint8_t iv[8] = {0, 1, 2, 3, 4, 5, 6, 7};
	static const uint8_t pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				       0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
	static const uint8_t ct[16] = {0x1F, 0xDD, 0x68, 0x13, 0x51, 0x2D, 0xE2, 0x79,
				       0x5B, 0x42, 0x0D, 0x11, 0x72, 0x28, 0x99, 0x72};
	static const uint8_t msg[12] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
					0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0};
	static const uint8_t want_mac[4] = {0x05, 0xE2, 0x28, 0x80};
	static const uint8_t want_empty[4] = {0x08, 0xD7, 0xB4, 0xFB};
	uint8_t out[16];
	uint8_t back[16];
	uint8_t mac[4];

	zassert_equal(mimc_3des_cbc_encrypt_legacy(key, iv, pt, out, sizeof(out)), 0);
	zassert_mem_equal(out, ct, sizeof(ct));
	zassert_equal(mimc_3des_cbc_decrypt_enc(key, iv, out, back, sizeof(back)), 0);
	zassert_mem_equal(back, pt, sizeof(pt));
	zassert_equal(mimc_3des_cbc_mac4(key, msg, sizeof(msg), mac), 0);
	zassert_mem_equal(mac, want_mac, sizeof(want_mac));
	zassert_equal(mimc_3des_cbc_mac4(key, NULL, 0U, mac), 0);
	zassert_mem_equal(mac, want_empty, sizeof(want_empty));
}

ZTEST(mimc_des, test_new_ev1_calls_reject_bad_arguments)
{
	uint8_t buf[24] = {0};
	uint8_t mac[8];

	zassert_equal(mimc_3k3des_cbc_encrypt(NULL, zero_iv, buf, buf, 8U), -EINVAL);
	zassert_equal(mimc_3k3des_cbc_decrypt(NULL, zero_iv, buf, buf, 8U), -EINVAL);
	zassert_equal(mimc_3des_cbc_encrypt_legacy(NULL, zero_iv, buf, buf, 8U), -EINVAL);
	zassert_equal(mimc_3des_cbc_mac4(NULL, buf, 8U, mac), -EINVAL);
	zassert_equal(mimc_3k3des_cmac8(NULL, zero_iv, buf, 8U, mac), -EINVAL);
	zassert_equal(mimc_3k3des_cmac8(buf, zero_iv, NULL, 1U, mac), -EINVAL);
}
