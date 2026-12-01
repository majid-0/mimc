/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "util/mimc_crc.h"

#include <errno.h>

#define CRC_A_INIT 0x6363U

uint16_t mimc_crc_a(const uint8_t *data, size_t len)
{
	uint16_t crc = CRC_A_INIT;

	if (data == NULL) {
		return crc;
	}

	for (size_t i = 0U; i < len; i++) {
		uint8_t byte = data[i];

		byte ^= (uint8_t)(crc & 0xFFU);
		byte ^= (uint8_t)(byte << 4U);
		crc = (uint16_t)((crc >> 8U) ^ ((uint16_t)byte << 8U) ^ ((uint16_t)byte << 3U) ^
				 ((uint16_t)byte >> 4U));
	}

	return crc;
}

static bool is_byte_aligned(const struct mimc_buf *b)
{
	return (b->size_bits % 8U) == 0U;
}

int mimc_crc_a_append(struct mimc_buf *b)
{
	if (!is_byte_aligned(b)) {
		return -EINVAL;
	}

	uint16_t len = mimc_buf_size_bytes(b);

	if (((uint32_t)len + MIMC_CRC_A_SIZE) > (uint32_t)b->capacity) {
		return -EMSGSIZE;
	}

	uint16_t crc = mimc_crc_a(mimc_buf_cdata(b), len);
	uint8_t trailer[MIMC_CRC_A_SIZE];

	/* LSB first, as sent on air */
	trailer[0] = (uint8_t)(crc & 0xFFU);
	trailer[1] = (uint8_t)((crc >> 8U) & 0xFFU);

	return mimc_buf_append(b, trailer, sizeof(trailer));
}

bool mimc_crc_a_check(const struct mimc_buf *b)
{
	if (!is_byte_aligned(b)) {
		return false;
	}

	uint16_t len = mimc_buf_size_bytes(b);

	if (len <= MIMC_CRC_A_SIZE) {
		return false;
	}

	const uint8_t *d = mimc_buf_cdata(b);
	uint16_t rx = (uint16_t)((uint16_t)d[len - 2U] | ((uint16_t)d[len - 1U] << 8U));

	return mimc_crc_a(d, (size_t)len - MIMC_CRC_A_SIZE) == rx;
}

int mimc_crc_a_trim(struct mimc_buf *b)
{
	if (!is_byte_aligned(b)) {
		return -EINVAL;
	}

	uint16_t len = mimc_buf_size_bytes(b);

	if (len < MIMC_CRC_A_SIZE) {
		return -EINVAL;
	}

	return mimc_buf_set_size_bits(b, (uint16_t)((len - MIMC_CRC_A_SIZE) * 8U));
}

/* CRC_B: CRC-16/X-25, bitwise (reflected polynomial 0x8408). */
#define CRC_B_INIT 0xFFFFU
#define CRC_B_POLY_REFLECTED 0x8408U

uint16_t mimc_crc_b(const uint8_t *data, size_t len)
{
	uint16_t crc = CRC_B_INIT;

	if (data != NULL) {
		for (size_t i = 0U; i < len; i++) {
			crc ^= (uint16_t)data[i];
			for (uint8_t bit = 0U; bit < 8U; bit++) {
				if ((crc & 1U) != 0U) {
					crc = (uint16_t)((crc >> 1U) ^ CRC_B_POLY_REFLECTED);
				} else {
					crc = (uint16_t)(crc >> 1U);
				}
			}
		}
	}

	return (uint16_t)(crc ^ 0xFFFFU);
}

/* CRC_F: CRC-16/XMODEM, bitwise MSB first. */
#define CRC_F_POLY 0x1021U

uint16_t mimc_crc_f(const uint8_t *data, size_t len)
{
	uint16_t crc = 0U;

	if (data != NULL) {
		for (size_t i = 0U; i < len; i++) {
			crc ^= (uint16_t)((uint16_t)data[i] << 8U);
			for (uint8_t bit = 0U; bit < 8U; bit++) {
				if ((crc & 0x8000U) != 0U) {
					crc = (uint16_t)((crc << 1U) ^ CRC_F_POLY);
				} else {
					crc = (uint16_t)(crc << 1U);
				}
			}
		}
	}

	return crc;
}

/* Shared append/check/trim for the two 16-bit trailers; high_first selects the byte order. */
static int crc16_append(struct mimc_buf *b, uint16_t (*fn)(const uint8_t *, size_t),
			bool high_first)
{
	if (!is_byte_aligned(b)) {
		return -EINVAL;
	}

	uint16_t len = mimc_buf_size_bytes(b);

	if (((uint32_t)len + 2U) > (uint32_t)b->capacity) {
		return -EMSGSIZE;
	}

	uint16_t crc = fn(mimc_buf_cdata(b), len);
	uint8_t trailer[2];

	trailer[0] = high_first ? (uint8_t)(crc >> 8U) : (uint8_t)(crc & 0xFFU);
	trailer[1] = high_first ? (uint8_t)(crc & 0xFFU) : (uint8_t)(crc >> 8U);

	return mimc_buf_append(b, trailer, sizeof(trailer));
}

static bool crc16_check(const struct mimc_buf *b, uint16_t (*fn)(const uint8_t *, size_t),
			bool high_first)
{
	if (!is_byte_aligned(b)) {
		return false;
	}

	uint16_t len = mimc_buf_size_bytes(b);

	if (len <= 2U) {
		return false;
	}

	const uint8_t *d = mimc_buf_cdata(b);
	uint16_t rx;

	if (high_first) {
		rx = (uint16_t)(((uint16_t)d[len - 2U] << 8U) | (uint16_t)d[len - 1U]);
	} else {
		rx = (uint16_t)((uint16_t)d[len - 2U] | ((uint16_t)d[len - 1U] << 8U));
	}

	return fn(d, (size_t)len - 2U) == rx;
}

static int crc16_trim(struct mimc_buf *b, uint16_t (*fn)(const uint8_t *, size_t), bool high_first)
{
	if (!is_byte_aligned(b) || (mimc_buf_size_bytes(b) <= 2U)) {
		return -EINVAL;
	}

	if (!crc16_check(b, fn, high_first)) {
		return -EBADMSG;
	}

	return mimc_buf_set_size_bits(b, (uint16_t)((mimc_buf_size_bytes(b) - 2U) * 8U));
}

int mimc_crc_b_append(struct mimc_buf *b)
{
	return crc16_append(b, mimc_crc_b, false);
}

bool mimc_crc_b_check(const struct mimc_buf *b)
{
	return crc16_check(b, mimc_crc_b, false);
}

int mimc_crc_b_trim(struct mimc_buf *b)
{
	return crc16_trim(b, mimc_crc_b, false);
}

int mimc_crc_f_append(struct mimc_buf *b)
{
	return crc16_append(b, mimc_crc_f, true);
}

bool mimc_crc_f_check(const struct mimc_buf *b)
{
	return crc16_check(b, mimc_crc_f, true);
}

int mimc_crc_f_trim(struct mimc_buf *b)
{
	return crc16_trim(b, mimc_crc_f, true);
}

/* CRC-32: reflected polynomial 0xEDB88320, init 0xFFFFFFFF, no final XOR. */
#define CRC32_POLY_REFLECTED 0xEDB88320U

uint32_t mimc_crc32(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFFU;

	if (data != NULL) {
		for (size_t i = 0U; i < len; i++) {
			crc ^= (uint32_t)data[i];
			for (uint8_t bit = 0U; bit < 8U; bit++) {
				if ((crc & 1U) != 0U) {
					crc = (crc >> 1U) ^ CRC32_POLY_REFLECTED;
				} else {
					crc = crc >> 1U;
				}
			}
		}
	}

	return crc;
}
