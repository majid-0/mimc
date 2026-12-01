/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "mimc_buf.h"

#include <errno.h>
#include <string.h>

static size_t parity_bytes(const struct mimc_buf *b)
{
	return DIV_ROUND_UP((size_t)b->capacity, 8U);
}

void mimc_buf_reset(struct mimc_buf *b)
{
	(void)memset(b->parity, 0, parity_bytes(b));
	b->size_bits = 0U;
}

int mimc_buf_set(struct mimc_buf *b, const uint8_t *src, size_t len)
{
	if (len > (size_t)b->capacity) {
		return -EMSGSIZE;
	}
	if ((len > 0U) && (src == NULL)) {
		return -EINVAL;
	}

	if (len > 0U) {
		(void)memcpy(b->data, src, len);
	}
	(void)memset(b->parity, 0, parity_bytes(b));
	b->size_bits = (uint16_t)(len * 8U);
	return 0;
}

int mimc_buf_append(struct mimc_buf *b, const uint8_t *src, size_t len)
{
	if ((b->size_bits % 8U) != 0U) {
		return -EINVAL;
	}
	if ((len > 0U) && (src == NULL)) {
		return -EINVAL;
	}

	const size_t used = mimc_buf_size_bytes(b);

	if (len > ((size_t)b->capacity - used)) {
		return -EMSGSIZE;
	}

	if (len > 0U) {
		(void)memcpy(&b->data[used], src, len);
		/* New bytes start with parity clear. */
		for (size_t i = used; i < (used + len); i++) {
			b->parity[i / 8U] &= (uint8_t)~(1U << (i % 8U));
		}
	}
	b->size_bits = (uint16_t)((used + len) * 8U);
	return 0;
}

int mimc_buf_append_byte(struct mimc_buf *b, uint8_t v)
{
	return mimc_buf_append(b, &v, 1U);
}

int mimc_buf_copy(struct mimc_buf *dst, const struct mimc_buf *src)
{
	if (dst == src) {
		return 0;
	}

	const size_t n = mimc_buf_size_bytes(src);

	if (n > (size_t)dst->capacity) {
		return -EMSGSIZE;
	}

	const size_t pbytes = DIV_ROUND_UP(n, 8U);

	(void)memcpy(dst->data, src->data, n);
	(void)memset(dst->parity, 0, parity_bytes(dst));
	(void)memcpy(dst->parity, src->parity, pbytes);
	if (((n % 8U) != 0U) && (pbytes > 0U)) {
		/* Drop stray parity bits beyond the last copied data byte. */
		dst->parity[pbytes - 1U] &= (uint8_t)((1U << (n % 8U)) - 1U);
	}
	dst->size_bits = src->size_bits;
	return 0;
}

int mimc_buf_set_size_bits(struct mimc_buf *b, uint16_t bits)
{
	if ((uint32_t)bits > ((uint32_t)b->capacity * 8U)) {
		return -EMSGSIZE;
	}
	b->size_bits = bits;
	return 0;
}

uint16_t mimc_buf_size_bits(const struct mimc_buf *b)
{
	return b->size_bits;
}

uint16_t mimc_buf_size_bytes(const struct mimc_buf *b)
{
	return (uint16_t)DIV_ROUND_UP((uint32_t)b->size_bits, 8U);
}

uint8_t *mimc_buf_data(struct mimc_buf *b)
{
	return b->data;
}

const uint8_t *mimc_buf_cdata(const struct mimc_buf *b)
{
	return b->data;
}

bool mimc_buf_parity(const struct mimc_buf *b, uint16_t byte_idx)
{
	if (byte_idx >= b->capacity) {
		return false;
	}
	return (b->parity[byte_idx / 8U] & (1U << (byte_idx % 8U))) != 0U;
}

int mimc_buf_set_parity(struct mimc_buf *b, uint16_t byte_idx, bool p)
{
	if (byte_idx >= b->capacity) {
		return -EINVAL;
	}
	if (p) {
		b->parity[byte_idx / 8U] |= (uint8_t)(1U << (byte_idx % 8U));
	} else {
		b->parity[byte_idx / 8U] &= (uint8_t)~(1U << (byte_idx % 8U));
	}
	return 0;
}

bool mimc_mem_equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint8_t diff = 0U;

	for (size_t i = 0U; i < n; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0U;
}

void mimc_wipe(void *p, size_t n)
{
	volatile uint8_t *v = p;

	for (size_t i = 0U; i < n; i++) {
		v[i] = 0U;
	}
}
