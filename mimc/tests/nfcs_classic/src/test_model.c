/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the Classic model, geometry and the MF1S50 access table. */

#include <stddef.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_classic.h>

#include "protocols/mimc_protocols_test_support.h"

static struct mf_classic_data a;
static struct mf_classic_data b;

/* The nonce and the cipher state never live in the model or the contexts: every field is
 * listed here and follows the previous one with no slack (only alignment), so a field added
 * anywhere breaks this build. */
#define FEND(S, f) (offsetof(S, f) + sizeof(((S *)0)->f))
#define ADJ(S, a, b) \
	BUILD_ASSERT(offsetof(S, b) == ROUND_UP(FEND(S, a), __alignof__(((S *)0)->b)), #S "." #b)
#define LAST(S, f) BUILD_ASSERT(sizeof(S) == ROUND_UP(FEND(S, f), __alignof__(S)), #S " tail")

ADJ(struct mf_classic_data, iso14443_3a, type);
ADJ(struct mf_classic_data, type, blocks_total);
ADJ(struct mf_classic_data, blocks_total, block);
ADJ(struct mf_classic_data, block, block_read);
ADJ(struct mf_classic_data, block_read, key_a_found);
ADJ(struct mf_classic_data, key_a_found, key_b_found);
LAST(struct mf_classic_data, key_b_found);

/* Fails if the model grew past the protocol-data union bound at defaults. */
ZTEST(mf_classic_model, test_model_has_no_nonce_field)
{
#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS == 64
	zassert_true(sizeof(struct mf_classic_data) <= 1104U, "%zu", sizeof(struct mf_classic_data));
#endif
	TC_PRINT("mf_classic_data %zu\n", sizeof(struct mf_classic_data));
}

ZTEST(mf_classic_model, test_geometry)
{
	zassert_equal(mf_classic_blocks(MF_CLASSIC_MINI), 20U);
	zassert_equal(mf_classic_blocks(MF_CLASSIC_1K), 64U);
	zassert_equal(mf_classic_blocks(MF_CLASSIC_4K), 256U);
	zassert_equal(mf_classic_blocks(MF_CLASSIC_2K), 128U);
	zassert_equal(mf_classic_sectors(MF_CLASSIC_MINI), 5U);
	zassert_equal(mf_classic_sectors(MF_CLASSIC_1K), 16U);
	zassert_equal(mf_classic_sectors(MF_CLASSIC_4K), 40U);
	zassert_equal(mf_classic_sectors(MF_CLASSIC_2K), 32U);
	zassert_equal(mf_classic_sector_of(63U), 15U);
	zassert_equal(mf_classic_sector_of(127U), 31U);
	zassert_equal(mf_classic_sector_of(128U), 32U);
	zassert_equal(mf_classic_sector_of(255U), 39U);
	zassert_equal(mf_classic_first_block(31U), 124U);
	zassert_equal(mf_classic_first_block(32U), 128U);
	zassert_equal(mf_classic_first_block(39U), 240U);
	zassert_equal(mf_classic_blocks_in(31U), 4U);
	zassert_equal(mf_classic_blocks_in(32U), 16U);
	zassert_true(mf_classic_is_trailer(3U));
	zassert_false(mf_classic_is_trailer(4U));
	zassert_true(mf_classic_is_trailer(143U));
	zassert_true(mf_classic_is_trailer(255U));
	zassert_false(mf_classic_is_trailer(254U));
	zassert_equal(mf_classic_access_group(130U), 0U);
	zassert_equal(mf_classic_access_group(133U), 1U);
	zassert_equal(mf_classic_access_group(139U), 2U);
	zassert_equal(mf_classic_access_group(142U), 2U);
	zassert_equal(mf_classic_access_group(6U), 2U);
	zassert_equal(mf_classic_access_group(7U), 3U);
	zassert_str_equal(mf_classic_type_name(MF_CLASSIC_MINI), "Mifare Classic Mini 0.3K");
	zassert_str_equal(mf_classic_type_name(MF_CLASSIC_1K), "Mifare Classic 1K");
	zassert_str_equal(mf_classic_type_name(MF_CLASSIC_4K), "Mifare Classic 4K");
	zassert_str_equal(mf_classic_type_name(MF_CLASSIC_2K), "Mifare Classic 2K");
	zassert_is_null(mf_classic_type_name(9U));
}

ZTEST(mf_classic_model, test_reset_copy_equal)
{
	static const uint8_t blk[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

	mf_classic_reset(&a);
	a.type = MF_CLASSIC_1K;
	a.blocks_total = 64U;
	mf_classic_block_set(&a, 5U, blk);
	a.key_a_found = 1U;
	mf_classic_copy(&b, &a);
	zassert_true(mf_classic_is_equal(&a, &b));
	zassert_true(mf_classic_block_is_read(&b, 5U));
	zassert_false(mf_classic_block_is_read(&b, 4U));
	b.block[9][0] = 1U;
	zassert_false(mf_classic_is_equal(&a, &b));
	mf_classic_copy(&b, &a);
	b.key_b_found = 2U;
	zassert_false(mf_classic_is_equal(&a, &b));
}

/* A trailer from C1C2C3 of the data groups g0..g2 and the trailer group g3 (each 0..7, as
 * the data sheet writes them: C1 C2 C3), bytes 6..8 with the inverted copies. */
static void trailer(uint8_t t[16], const uint8_t code[4])
{
	uint8_t c1 = 0U;
	uint8_t c2 = 0U;
	uint8_t c3 = 0U;

	(void)memset(t, 0, 16);
	for (uint8_t g = 0U; g < 4U; g++) {
		c1 |= (uint8_t)(((code[g] >> 2U) & 1U) << g);
		c2 |= (uint8_t)(((code[g] >> 1U) & 1U) << g);
		c3 |= (uint8_t)((code[g] & 1U) << g);
	}
	t[6] = (uint8_t)(((~c2 & 0x0FU) << 4U) | (~c1 & 0x0FU));
	t[7] = (uint8_t)((c1 << 4U) | (~c3 & 0x0FU));
	t[8] = (uint8_t)((c3 << 4U) | c2);
	t[9] = 0x69U;
}

#define TKA MF_CLASSIC_KEY_A
#define TKB MF_CLASSIC_KEY_B

/* Fails if a row of the MF1S50 data-block table is wrong. Columns: read, write, increment,
 * decrement/transfer/restore, each as {A allowed, B allowed}. */
ZTEST(mf_classic_model, test_access_conditions_table)
{
	static const uint8_t want[8][4][2] = {
		/* C1C2C3   read   write  inc    dec */
		/* 000 */ {{1, 1}, {1, 1}, {1, 1}, {1, 1}},
		/* 001 */ {{1, 1}, {0, 0}, {0, 0}, {1, 1}},
		/* 010 */ {{1, 1}, {0, 0}, {0, 0}, {0, 0}},
		/* 011 */ {{0, 1}, {0, 1}, {0, 0}, {0, 0}},
		/* 100 */ {{1, 1}, {0, 1}, {0, 0}, {0, 0}},
		/* 101 */ {{0, 1}, {0, 0}, {0, 0}, {0, 0}},
		/* 110 */ {{1, 1}, {0, 1}, {0, 1}, {1, 1}},
		/* 111 */ {{0, 0}, {0, 0}, {0, 0}, {0, 0}},
	};
	static const enum mf_classic_op ops[4] = {MF_CLASSIC_OP_READ, MF_CLASSIC_OP_WRITE,
						  MF_CLASSIC_OP_INC,
						  MF_CLASSIC_OP_DEC_TRANSFER_RESTORE};
	uint8_t t[16];

	for (uint8_t c = 0U; c < 8U; c++) {
		const uint8_t code[4] = {c, c, c, 1U};

		trailer(t, code);
		zassert_true(mf_classic_access_bits_valid(t));
		for (uint8_t g = 0U; g < 3U; g++) {
			for (uint8_t o = 0U; o < 4U; o++) {
				zassert_equal(mf_classic_access_allows(t, g, TKA, ops[o]),
					      want[c][o][0] != 0U, "code %u group %u op %u key A", c,
					      g, o);
				zassert_equal(mf_classic_access_allows(t, g, TKB, ops[o]),
					      want[c][o][1] != 0U, "code %u group %u op %u key B", c,
					      g, o);
			}
		}
	}
}

/* Fails if a row of the MF1S50 sector-trailer table is wrong. Columns: write key A, read
 * access bits, write access bits, read key B, write key B; {A, B}. Key A is never readable. */
ZTEST(mf_classic_model, test_access_conditions_trailer_table)
{
	static const uint8_t want[8][5][2] = {
		/* C1C2C3  wKA    rAC    wAC    rKB    wKB */
		/* 000 */ {{1, 0}, {1, 0}, {0, 0}, {1, 0}, {1, 0}},
		/* 001 */ {{1, 0}, {1, 0}, {1, 0}, {1, 0}, {1, 0}},
		/* 010 */ {{0, 0}, {1, 0}, {0, 0}, {1, 0}, {0, 0}},
		/* 011 */ {{0, 1}, {1, 1}, {0, 1}, {0, 0}, {0, 1}},
		/* 100 */ {{0, 1}, {1, 1}, {0, 0}, {0, 0}, {0, 1}},
		/* 101 */ {{0, 0}, {1, 1}, {0, 1}, {0, 0}, {0, 0}},
		/* 110 */ {{0, 0}, {1, 1}, {0, 0}, {0, 0}, {0, 0}},
		/* 111 */ {{0, 0}, {1, 1}, {0, 0}, {0, 0}, {0, 0}},
	};
	static const enum mf_classic_op ops[5] = {
		MF_CLASSIC_OP_WRITE_KEY_A, MF_CLASSIC_OP_READ_ACCESS, MF_CLASSIC_OP_WRITE_ACCESS,
		MF_CLASSIC_OP_READ_KEY_B, MF_CLASSIC_OP_WRITE_KEY_B};
	uint8_t t[16];

	for (uint8_t c = 0U; c < 8U; c++) {
		const uint8_t code[4] = {0U, 0U, 0U, c};

		trailer(t, code);
		for (uint8_t o = 0U; o < 5U; o++) {
			zassert_equal(mf_classic_access_allows(t, 3U, TKA, ops[o]), want[c][o][0] != 0U,
				      "trailer %u op %u key A", c, o);
			zassert_equal(mf_classic_access_allows(t, 3U, TKB, ops[o]), want[c][o][1] != 0U,
				      "trailer %u op %u key B", c, o);
		}
		zassert_false(mf_classic_access_allows(t, 3U, TKA, MF_CLASSIC_OP_READ_KEY_A));
		zassert_false(mf_classic_access_allows(t, 3U, TKB, MF_CLASSIC_OP_READ_KEY_A));
	}
}

/* Fails if inconsistent inverted copies are accepted, or an invalid trailer allows anything. */
ZTEST(mf_classic_model, test_access_bits_valid_and_invalid_deny)
{
	static const uint8_t ok[16] = {[6] = 0xFF, [7] = 0x07, [8] = 0x80, [9] = 0x69};
	uint8_t t[16];

	zassert_true(mf_classic_access_bits_valid(ok));
	zassert_true(mf_classic_access_allows(ok, 0U, TKA, MF_CLASSIC_OP_READ));
	(void)memcpy(t, ok, sizeof(t));
	t[7] ^= 0x10U;
	zassert_false(mf_classic_access_bits_valid(t));
	zassert_false(mf_classic_access_allows(t, 0U, TKA, MF_CLASSIC_OP_READ));
	(void)memset(t, 0, sizeof(t));
	zassert_false(mf_classic_access_bits_valid(t));
	zassert_false(mf_classic_access_allows(t, 3U, TKA, MF_CLASSIC_OP_READ_ACCESS));
}

ZTEST_SUITE(mf_classic_model, NULL, NULL, NULL, NULL, NULL);
