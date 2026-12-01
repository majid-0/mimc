/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"
#include "util/mimc_crc.h"

MIMC_BUF_DEFINE(b16, 16);
MIMC_BUF_DEFINE(b4, 4);

/* Known answers: CRC bytes as they appear on air (low byte first). */
struct kat {
	const uint8_t *data;
	size_t len;
	uint8_t lo;
	uint8_t hi;
};

#define KAT(arr, l, h) { (arr), sizeof(arr), (l), (h) }

static const uint8_t d_ascii[] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
static const uint8_t d_hlta[] = { 0x50, 0x00 };
static const uint8_t d_rats[] = { 0xE0, 0x80 };
static const uint8_t d_read0[] = { 0x30, 0x00 };
static const uint8_t d_read4[] = { 0x30, 0x04 };
static const uint8_t d_auth[] = { 0x60 };
static const uint8_t d_3c[] = { 0x3C, 0x00 };
static const uint8_t d_1a[] = { 0x1A, 0x00 };
static const uint8_t d_04[] = { 0x04 };
static const uint8_t d_00[] = { 0x00 };
static const uint8_t d_sel1[] = { 0x93, 0x70, 0x88, 0x04, 0x11, 0x22, 0xBF };
static const uint8_t d_sel2[] = { 0x95, 0x70, 0x33, 0x44, 0x55, 0x66, 0x44 };

static const struct kat kats[] = {
	KAT(d_ascii, 0x05, 0xBF), KAT(d_hlta, 0x57, 0xCD), KAT(d_rats, 0x31, 0x73),
	KAT(d_read0, 0x02, 0xA8), KAT(d_read4, 0x26, 0xEE), KAT(d_auth, 0xF8, 0x32),
	KAT(d_3c, 0xA2, 0x01),    KAT(d_1a, 0x41, 0x76),    KAT(d_04, 0xDA, 0x17),
	KAT(d_00, 0xFE, 0x51),    KAT(d_sel1, 0xB3, 0xF9),  KAT(d_sel2, 0xEC, 0xA3),
};

ZTEST(util_crc, test_known_answers)
{
	for (size_t i = 0U; i < ARRAY_SIZE(kats); i++) {
		uint16_t crc = mimc_crc_a(kats[i].data, kats[i].len);

		zassert_equal((uint8_t)(crc & 0xFFU), kats[i].lo, "kat %zu low", i);
		zassert_equal((uint8_t)(crc >> 8), kats[i].hi, "kat %zu high", i);
	}
}

ZTEST(util_crc, test_empty_is_init)
{
	zassert_equal(mimc_crc_a(NULL, 0U), 0x6363U);
}

ZTEST(util_crc, test_append_check_trim_roundtrip)
{
	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_read4, sizeof(d_read4)), 0);

	zassert_equal(mimc_crc_a_append(&b16), 0);
	zassert_equal(mimc_buf_size_bytes(&b16), 4U);
	zassert_equal(mimc_buf_cdata(&b16)[2], 0x26U);
	zassert_equal(mimc_buf_cdata(&b16)[3], 0xEEU);
	zassert_true(mimc_crc_a_check(&b16));

	zassert_equal(mimc_crc_a_trim(&b16), 0);
	zassert_equal(mimc_buf_size_bytes(&b16), 2U);
	zassert_equal(mimc_buf_size_bits(&b16), 16U);
	zassert_equal(memcmp(mimc_buf_cdata(&b16), d_read4, sizeof(d_read4)), 0);
}

ZTEST(util_crc, test_append_full_buffer_unchanged)
{
	static const uint8_t full[] = { 0x30, 0x04, 0x01 };
	uint8_t before[4];

	mimc_buf_reset(&b4);
	zassert_equal(mimc_buf_set(&b4, full, sizeof(full)), 0);
	(void)memcpy(before, mimc_buf_cdata(&b4), sizeof(before));

	zassert_equal(mimc_crc_a_append(&b4), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bits(&b4), 24U);
	zassert_equal(memcmp(before, mimc_buf_cdata(&b4), sizeof(before)), 0);
}

ZTEST(util_crc, test_unaligned_rejected)
{
	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_read4, sizeof(d_read4)), 0);
	zassert_equal(mimc_buf_set_size_bits(&b16, 7U), 0);

	zassert_equal(mimc_crc_a_append(&b16), -EINVAL);
	zassert_equal(mimc_buf_size_bits(&b16), 7U);
	zassert_false(mimc_crc_a_check(&b16));
	zassert_equal(mimc_crc_a_trim(&b16), -EINVAL);
	zassert_equal(mimc_buf_size_bits(&b16), 7U);
}

ZTEST(util_crc, test_check_rejects_short_and_corrupt)
{
	static const uint8_t two[] = { 0x02, 0xA8 };

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, two, sizeof(two)), 0);
	zassert_false(mimc_crc_a_check(&b16), "2-byte frame has no payload");

	zassert_equal(mimc_buf_set(&b16, d_read0, sizeof(d_read0)), 0);
	zassert_equal(mimc_crc_a_append(&b16), 0);
	zassert_true(mimc_crc_a_check(&b16));
	mimc_buf_data(&b16)[0] ^= 0x01U;
	zassert_false(mimc_crc_a_check(&b16));
}

ZTEST(util_crc, test_trim_short)
{
	static const uint8_t one[] = { 0x55 };

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, one, sizeof(one)), 0);
	zassert_equal(mimc_crc_a_trim(&b16), -EINVAL);
	zassert_equal(mimc_buf_size_bits(&b16), 8U);
}

/* CRC_B / CRC_F.
 * Catalogue check values (CRC RevEng): CRC-16/X-25 "123456789" = 0x906E, CRC-16/XMODEM = 0x31C3.
 * Independent reference for the other vectors (crcmod is not installed, so: a bitwise CRC_B in
 * python3 and the standard library's CCITT-XMODEM):
 *   python3 -c "import binascii; print(hex(binascii.crc_hqx(bytes([6,0,0xff,0xff,1,0]), 0)))"
 *     -> 0x3a10
 *   CRC_B bitwise (init FFFF, reflected 0x8408, xorout FFFF): 05 00 08 -> 0x7339,
 *   26 01 00 -> 0x0af6
 * ISO/IEC 14443-3 Annex B example: 05 00 08 -> CRC_B bytes 39 73 (low byte first). */
static const uint8_t d_wupb[] = { 0x05, 0x00, 0x08 };
static const uint8_t d_sensf[] = { 0x06, 0x00, 0xFF, 0xFF, 0x01, 0x00 };
static const uint8_t d_inv15693[] = { 0x26, 0x01, 0x00 };

ZTEST(util_crc, test_crc_b_f_catalogue_check_values)
{
	zassert_equal(mimc_crc_b(d_ascii, sizeof(d_ascii)), 0x906EU);
	zassert_equal(mimc_crc_f(d_ascii, sizeof(d_ascii)), 0x31C3U);
	zassert_equal(mimc_crc_b(NULL, 0U), 0x0000U, "empty CRC_B: init ^ xorout");
	zassert_equal(mimc_crc_f(NULL, 0U), 0x0000U);
}

ZTEST(util_crc, test_crc_b_append_wupb_annex_b)
{
	static const uint8_t exp[] = { 0x05, 0x00, 0x08, 0x39, 0x73 };

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_wupb, sizeof(d_wupb)), 0);
	zassert_equal(mimc_crc_b_append(&b16), 0);
	zassert_equal(mimc_buf_size_bytes(&b16), 5U);
	zassert_equal(memcmp(mimc_buf_cdata(&b16), exp, sizeof(exp)), 0);
	zassert_true(mimc_crc_b_check(&b16));
}

ZTEST(util_crc, test_crc_b_15693_inventory)
{
	static const uint8_t exp[] = { 0x26, 0x01, 0x00, 0xF6, 0x0A };

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_inv15693, sizeof(d_inv15693)), 0);
	zassert_equal(mimc_crc_b_append(&b16), 0);
	zassert_equal(memcmp(mimc_buf_cdata(&b16), exp, sizeof(exp)), 0);
}

ZTEST(util_crc, test_crc_f_append_big_endian)
{
	static const uint8_t exp[] = { 0x06, 0x00, 0xFF, 0xFF, 0x01, 0x00, 0x3A, 0x10 };

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_sensf, sizeof(d_sensf)), 0);
	zassert_equal(mimc_crc_f_append(&b16), 0);
	zassert_equal(mimc_buf_size_bytes(&b16), 8U);
	zassert_equal(memcmp(mimc_buf_cdata(&b16), exp, sizeof(exp)), 0);
	zassert_true(mimc_crc_f_check(&b16));
}

ZTEST(util_crc, test_crc_b_f_check_trim_round_trips)
{
	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_wupb, sizeof(d_wupb)), 0);
	zassert_equal(mimc_crc_b_append(&b16), 0);
	zassert_equal(mimc_crc_b_trim(&b16), 0);
	zassert_equal(mimc_buf_size_bits(&b16), 24U);
	zassert_equal(memcmp(mimc_buf_cdata(&b16), d_wupb, sizeof(d_wupb)), 0);

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_sensf, sizeof(d_sensf)), 0);
	zassert_equal(mimc_crc_f_append(&b16), 0);
	zassert_equal(mimc_crc_f_trim(&b16), 0);
	zassert_equal(mimc_buf_size_bits(&b16), 48U);
}

ZTEST(util_crc, test_crc_b_f_trim_bad_crc_unchanged)
{
	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_wupb, sizeof(d_wupb)), 0);
	zassert_equal(mimc_crc_b_append(&b16), 0);
	mimc_buf_data(&b16)[1] ^= 0x10U;
	zassert_false(mimc_crc_b_check(&b16));
	zassert_equal(mimc_crc_b_trim(&b16), -EBADMSG);
	zassert_equal(mimc_buf_size_bits(&b16), 40U);

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_sensf, sizeof(d_sensf)), 0);
	zassert_equal(mimc_crc_f_append(&b16), 0);
	mimc_buf_data(&b16)[7] ^= 0x01U;
	zassert_false(mimc_crc_f_check(&b16));
	zassert_equal(mimc_crc_f_trim(&b16), -EBADMSG);
	zassert_equal(mimc_buf_size_bits(&b16), 64U);
}

ZTEST(util_crc, test_crc_b_f_full_buffer_and_unaligned)
{
	static const uint8_t full[] = { 0x30, 0x04, 0x01 };

	mimc_buf_reset(&b4);
	zassert_equal(mimc_buf_set(&b4, full, sizeof(full)), 0);
	zassert_equal(mimc_crc_b_append(&b4), -EMSGSIZE);
	zassert_equal(mimc_crc_f_append(&b4), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bits(&b4), 24U);

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, d_read4, sizeof(d_read4)), 0);
	zassert_equal(mimc_buf_set_size_bits(&b16, 7U), 0);
	zassert_equal(mimc_crc_b_append(&b16), -EINVAL);
	zassert_equal(mimc_crc_f_append(&b16), -EINVAL);
	zassert_false(mimc_crc_b_check(&b16));
	zassert_false(mimc_crc_f_check(&b16));
	zassert_equal(mimc_crc_b_trim(&b16), -EINVAL);
	zassert_equal(mimc_crc_f_trim(&b16), -EINVAL);
	zassert_equal(mimc_buf_size_bits(&b16), 7U);
}

ZTEST(util_crc, test_crc_b_f_check_short)
{
	static const uint8_t two[] = { 0x02, 0xA8 };

	mimc_buf_reset(&b16);
	zassert_equal(mimc_buf_set(&b16, two, sizeof(two)), 0);
	zassert_false(mimc_crc_b_check(&b16));
	zassert_false(mimc_crc_f_check(&b16));
	zassert_equal(mimc_crc_b_trim(&b16), -EINVAL);
}

/* CRC-32 catalogue check value (CRC RevEng): "123456789" = 0x340BC6D9
 * (reflected 0xEDB88320, init 0xFFFFFFFF, no final XOR). */
ZTEST(util_crc, test_crc32_catalogue_check_value)
{
	zassert_equal(mimc_crc32(d_ascii, sizeof(d_ascii)), 0x340BC6D9U);
	zassert_equal(mimc_crc32(NULL, 0U), 0xFFFFFFFFU, "empty CRC32: the init value");
}

ZTEST(util_crc, test_crc32_empty_and_single_byte)
{
	static const uint8_t zero[] = { 0x00 };
	static const uint8_t ff[] = { 0xFF };

	zassert_equal(mimc_crc32(zero, sizeof(zero)), 0x2DFD1072U);
	zassert_equal(mimc_crc32(ff, sizeof(ff)), 0x00FFFFFFU);
}

ZTEST_SUITE(util_crc, NULL, NULL, NULL, NULL, NULL);
