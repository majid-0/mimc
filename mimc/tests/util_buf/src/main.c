/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_buf.h"

MIMC_BUF_DEFINE(b16, 16);
MIMC_BUF_DEFINE(b16_other, 16);
MIMC_BUF_DEFINE(b2, 2);

/* Full state of a buffer: size, every data byte up to capacity, all parity bytes. */
struct snap {
	uint16_t size_bits;
	uint8_t data[16];
	uint8_t parity[2];
};

/* Static, not a local: keeps the ztest stack small. */
static struct snap snaps[2];

static void snap_take(struct snap *s, const struct mimc_buf *b)
{
	zassert_true(b->capacity <= sizeof(s->data));
	(void)memset(s, 0, sizeof(*s));
	s->size_bits = b->size_bits;
	(void)memcpy(s->data, b->data, b->capacity);
	(void)memcpy(s->parity, b->parity, DIV_ROUND_UP(b->capacity, 8U));
}

/* Assert @p b is identical to snapshot slot @p slot (called after a failing call). */
static void assert_unchanged(uint8_t slot, const struct mimc_buf *b)
{
	struct snap *now = &snaps[1];

	snap_take(now, b);
	zassert_equal(now->size_bits, snaps[slot].size_bits, "size_bits changed");
	zassert_mem_equal(now->data, snaps[slot].data, sizeof(now->data), "data changed");
	zassert_mem_equal(now->parity, snaps[slot].parity, sizeof(now->parity),
			  "parity changed");
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	mimc_buf_reset(&b16);
	mimc_buf_reset(&b16_other);
	mimc_buf_reset(&b2);
	/* reset leaves stale data bytes; start every test from zeroed data too. */
	(void)memset(b16.data, 0, b16.capacity);
	(void)memset(b16_other.data, 0, b16_other.capacity);
	(void)memset(b2.data, 0, b2.capacity);
}

ZTEST_SUITE(mimc_buf, NULL, NULL, before, NULL, NULL);

/* Fails if mimc_buf_set stops recording the length in bits or copying data. */
ZTEST(mimc_buf, test_set_then_read)
{
	static const uint8_t src[] = {1U, 2U, 3U, 4U, 5U};

	zassert_equal(mimc_buf_set(&b16, src, sizeof(src)), 0);
	zassert_equal(mimc_buf_size_bits(&b16), 40U);
	zassert_equal(mimc_buf_size_bytes(&b16), 5U);
	zassert_mem_equal(mimc_buf_cdata(&b16), src, sizeof(src));
}

/* Fails if an oversize set partially writes data/parity or changes the size. */
ZTEST(mimc_buf, test_set_oversize_rejected_unchanged)
{
	static const uint8_t small[] = {0xA1U, 0xA2U, 0xA3U};
	static const uint8_t big[17] = {0};

	zassert_equal(mimc_buf_set(&b16, small, sizeof(small)), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 1U, true), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 9U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_set(&b16, big, sizeof(big)), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bits(&b16), 24U);
	zassert_mem_equal(mimc_buf_cdata(&b16), small, sizeof(small));
	assert_unchanged(0U, &b16);
}

/* Fails if append_byte lacks a capacity check or checks it off by one. */
ZTEST(mimc_buf, test_append_until_full)
{
	for (uint8_t i = 0U; i < 16U; i++) {
		zassert_equal(mimc_buf_append_byte(&b16, i), 0);
	}
	zassert_equal(mimc_buf_set_parity(&b16, 15U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_append_byte(&b16, 0xFFU), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bytes(&b16), 16U);
	assert_unchanged(0U, &b16);
}

/* Fails if a multi-byte append that overflows writes any byte before rejecting. */
ZTEST(mimc_buf, test_append_overflow_rejected_unchanged)
{
	static const uint8_t first[] = {0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
					0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU};
	static const uint8_t more[] = {0xEEU, 0xEEU, 0xEEU, 0xEEU, 0xEEU};

	zassert_equal(mimc_buf_set(&b16, first, sizeof(first)), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 11U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_append(&b16, more, sizeof(more)), -EMSGSIZE);
	assert_unchanged(0U, &b16);
}

/* Fails if set_size_bits does not store the bit count or rounds bytes wrongly. */
ZTEST(mimc_buf, test_short_frame_7_bits)
{
	static const uint8_t src[] = {0x26U};

	zassert_equal(mimc_buf_set(&b16, src, 1U), 0);
	zassert_equal(mimc_buf_set_size_bits(&b16, 7U), 0);
	zassert_equal(mimc_buf_size_bits(&b16), 7U);
	zassert_equal(mimc_buf_size_bytes(&b16), 1U);
}

/* Fails if append ignores the partial-byte alignment rule or half-writes. */
ZTEST(mimc_buf, test_append_after_partial_byte_rejected)
{
	static const uint8_t src[] = {0x26U};

	zassert_equal(mimc_buf_set(&b16, src, 1U), 0);
	zassert_equal(mimc_buf_set_size_bits(&b16, 7U), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 0U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_append_byte(&b16, 0x01U), -EINVAL);
	zassert_equal(mimc_buf_size_bits(&b16), 7U);
	assert_unchanged(0U, &b16);
}

/* Fails if parity is not per byte index, or an out-of-range write touches other bits. */
ZTEST(mimc_buf, test_parity_roundtrip)
{
	zassert_equal(mimc_buf_set_parity(&b16, 3U, true), 0);
	zassert_true(mimc_buf_parity(&b16, 3U));
	zassert_false(mimc_buf_parity(&b16, 2U));
	zassert_equal(mimc_buf_set_parity(&b16, 8U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_set_parity(&b16, 16U, true), -EINVAL);
	assert_unchanged(0U, &b16);
}

/* Fails if copy drops size_bits or parity, or touches dst on -EMSGSIZE. */
ZTEST(mimc_buf, test_copy_preserves_bits_and_parity)
{
	static const uint8_t src[] = {0x26U};
	static const uint8_t three[] = {0x11U, 0x22U, 0x33U};
	static const uint8_t two[] = {0x77U, 0x88U};

	zassert_equal(mimc_buf_set(&b16, src, 1U), 0);
	zassert_equal(mimc_buf_set_size_bits(&b16, 7U), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 0U, true), 0);

	zassert_equal(mimc_buf_copy(&b16_other, &b16), 0);
	zassert_equal(mimc_buf_size_bits(&b16_other), 7U);
	zassert_equal(mimc_buf_cdata(&b16_other)[0], 0x26U);
	zassert_true(mimc_buf_parity(&b16_other, 0U));

	/* Oversize copy: dst keeps its previous contents, parity included. */
	zassert_equal(mimc_buf_set(&b2, two, sizeof(two)), 0);
	zassert_equal(mimc_buf_set_parity(&b2, 1U, true), 0);
	zassert_equal(mimc_buf_set(&b16, three, sizeof(three)), 0);
	snap_take(&snaps[0], &b2);

	zassert_equal(mimc_buf_copy(&b2, &b16), -EMSGSIZE);
	zassert_equal(mimc_buf_size_bits(&b2), 16U);
	zassert_mem_equal(mimc_buf_cdata(&b2), two, sizeof(two));
	assert_unchanged(0U, &b2);
}

/* Fails if set_size_bits accepts more bits than capacity * 8 or half-applies. */
ZTEST(mimc_buf, test_set_size_bits_beyond_capacity_rejected)
{
	static const uint8_t src[] = {0x5AU, 0xA5U};

	zassert_equal(mimc_buf_set(&b16, src, sizeof(src)), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 1U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_set_size_bits(&b16, 129U), -EMSGSIZE);
	assert_unchanged(0U, &b16);
	zassert_equal(mimc_buf_set_size_bits(&b16, 128U), 0);
}

/* Fails if set dereferences a NULL source or alters the buffer before rejecting. */
ZTEST(mimc_buf, test_null_src_rejected)
{
	static const uint8_t src[] = {0x01U, 0x02U};

	zassert_equal(mimc_buf_set(&b16, src, sizeof(src)), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 0U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_set(&b16, NULL, 3U), -EINVAL);
	assert_unchanged(0U, &b16);
	zassert_equal(mimc_buf_append(&b16, NULL, 3U), -EINVAL);
	assert_unchanged(0U, &b16);
}

/* Fails if copy carries stray src parity bits beyond the copied bytes into dst. */
ZTEST(mimc_buf, test_copy_clears_parity_beyond_size)
{
	static const uint8_t src[] = {0x01U, 0x02U, 0x03U};

	zassert_equal(mimc_buf_set(&b16, src, sizeof(src)), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 1U, true), 0);
	/* Stray bits past the 3 data bytes, in the same and in the next parity byte. */
	zassert_equal(mimc_buf_set_parity(&b16, 5U, true), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 9U, true), 0);
	/* dst holds old parity that the copy must also clear. */
	zassert_equal(mimc_buf_set_parity(&b16_other, 12U, true), 0);

	zassert_equal(mimc_buf_copy(&b16_other, &b16), 0);
	zassert_true(mimc_buf_parity(&b16_other, 1U));
	zassert_false(mimc_buf_parity(&b16_other, 5U));
	zassert_false(mimc_buf_parity(&b16_other, 9U));
	zassert_false(mimc_buf_parity(&b16_other, 12U));
}

/* Fails if copy(b, b) runs memcpy on overlapping memory or alters b. */
ZTEST(mimc_buf, test_copy_to_self_is_noop)
{
	static const uint8_t src[] = {0x01U, 0x02U, 0x03U};

	zassert_equal(mimc_buf_set(&b16, src, sizeof(src)), 0);
	zassert_equal(mimc_buf_set_parity(&b16, 2U, true), 0);
	snap_take(&snaps[0], &b16);

	zassert_equal(mimc_buf_copy(&b16, &b16), 0);
	assert_unchanged(0U, &b16);
}

/* Fails if mimc_mem_equal_ct is not a plain equality over all n bytes: a
 * difference in the first or the last byte, or in one bit, is found; n = 0
 * is equal. (Constant time is by construction, not measured on qemu.)
 */
ZTEST(mimc_buf, test_mem_equal_ct)
{
	static const uint8_t a[4] = {0x95, 0x3F, 0x52, 0xFF};
	static const uint8_t same[4] = {0x95, 0x3F, 0x52, 0xFF};
	static const uint8_t first[4] = {0x00, 0x3F, 0x52, 0xFF};
	static const uint8_t last[4] = {0x95, 0x3F, 0x52, 0xFE};

	zassert_true(mimc_mem_equal_ct(a, same, sizeof(a)));
	zassert_false(mimc_mem_equal_ct(a, first, sizeof(a)));
	zassert_false(mimc_mem_equal_ct(a, last, sizeof(a)));
	zassert_true(mimc_mem_equal_ct(a, first, 0U));
}

/* Fails if mimc_wipe is elided or writes past n. */
ZTEST(mimc_buf, test_wipe_zeroes_n)
{
	uint8_t data[4] = {1U, 2U, 3U, 4U};
	static const uint8_t zeros[2] = {0U, 0U};

	mimc_wipe(data, sizeof(zeros));
	zassert_mem_equal(data, zeros, sizeof(zeros));
	zassert_equal(data[2], 3U);
	zassert_equal(data[3], 4U);
}
