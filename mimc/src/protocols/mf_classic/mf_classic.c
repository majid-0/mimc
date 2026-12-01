/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Classic model, geometry and access conditions. Written from the
 * NXP MF1S50 / MF1S70 data sheets (sector layout, access bits, Table of
 * access conditions). Type names follow the Flipper Zero firmware's device names. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/mf_classic.h>

#include "protocols/mf_classic/mf_classic_file.h"
#include "util/mimc_buf.h"
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

#define ACC_A 1U /* allowed with key A */
#define ACC_B 2U /* allowed with key B */
#define ACC_AB (ACC_A | ACC_B)

#define SMALL_SECTOR_BLOCKS 4U
#define LARGE_SECTOR_BLOCKS 16U
#define LARGE_FIRST_BLOCK   128U
#define LARGE_FIRST_SECTOR  32U

void mf_classic_reset(struct mf_classic_data *d)
{
	__ASSERT_NO_MSG(d != NULL);
	(void)memset(d, 0, sizeof(*d));
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void mf_classic_copy(struct mf_classic_data *dst, const struct mf_classic_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));
	if (dst != src) {
		(void)memcpy(dst, src, sizeof(*dst));
	}
}
#endif

bool mf_classic_is_equal(const struct mf_classic_data *a, const struct mf_classic_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));
	return iso14443_3a_is_equal(&a->iso14443_3a, &b->iso14443_3a) && (a->type == b->type) &&
	       (a->blocks_total == b->blocks_total) && (a->key_a_found == b->key_a_found) &&
	       (a->key_b_found == b->key_b_found) &&
	       (memcmp(a->block_read, b->block_read, sizeof(a->block_read)) == 0) &&
	       (memcmp(a->block, b->block, sizeof(a->block)) == 0);
}

const char *mf_classic_type_name(uint8_t type)
{
	const char *n = NULL;

	if (type == (uint8_t)MF_CLASSIC_MINI) {
		n = "Mifare Classic Mini 0.3K";
	} else if (type == (uint8_t)MF_CLASSIC_1K) {
		n = "Mifare Classic 1K";
	} else if (type == (uint8_t)MF_CLASSIC_4K) {
		n = "Mifare Classic 4K";
	} else if (type == (uint8_t)MF_CLASSIC_2K) {
		n = "Mifare Classic 2K";
	} else {
		/* unknown */
	}
	return n;
}

const char *mf_classic_type_key(uint8_t type)
{
	const char *n = NULL;

	if (type == (uint8_t)MF_CLASSIC_MINI) {
		n = "MINI";
	} else if (type == (uint8_t)MF_CLASSIC_1K) {
		n = "1K";
	} else if (type == (uint8_t)MF_CLASSIC_4K) {
		n = "4K";
	} else if (type == (uint8_t)MF_CLASSIC_2K) {
		n = "2K";
	} else {
		/* unknown */
	}
	return n;
}

uint16_t mf_classic_blocks(uint8_t type)
{
	uint16_t n = 0U;

	if (type == (uint8_t)MF_CLASSIC_MINI) {
		n = 20U;
	} else if (type == (uint8_t)MF_CLASSIC_1K) {
		n = 64U;
	} else if (type == (uint8_t)MF_CLASSIC_4K) {
		n = MF_CLASSIC_BLOCKS_4K;
	} else if (type == (uint8_t)MF_CLASSIC_2K) {
		n = MF_CLASSIC_BLOCKS_2K;
	} else {
		/* unknown */
	}
	return n;
}

uint8_t mf_classic_sectors(uint8_t type)
{
	uint8_t n = 0U;

	if (type == (uint8_t)MF_CLASSIC_MINI) {
		n = 5U;
	} else if (type == (uint8_t)MF_CLASSIC_1K) {
		n = 16U;
	} else if (type == (uint8_t)MF_CLASSIC_4K) {
		n = 40U;
	} else if (type == (uint8_t)MF_CLASSIC_2K) {
		n = 32U;
	} else {
		/* unknown */
	}
	return n;
}

uint8_t mf_classic_sector_of(uint16_t block)
{
	return (block < LARGE_FIRST_BLOCK)
		       ? (uint8_t)(block / SMALL_SECTOR_BLOCKS)
		       : (uint8_t)(LARGE_FIRST_SECTOR +
				   ((block - LARGE_FIRST_BLOCK) / LARGE_SECTOR_BLOCKS));
}

uint16_t mf_classic_first_block(uint8_t sector)
{
	return (sector < LARGE_FIRST_SECTOR)
		       ? (uint16_t)((uint16_t)sector * SMALL_SECTOR_BLOCKS)
		       : (uint16_t)(LARGE_FIRST_BLOCK +
				    (((uint16_t)sector - LARGE_FIRST_SECTOR) * LARGE_SECTOR_BLOCKS));
}

uint8_t mf_classic_blocks_in(uint8_t sector)
{
	return (sector < LARGE_FIRST_SECTOR) ? (uint8_t)SMALL_SECTOR_BLOCKS
					     : (uint8_t)LARGE_SECTOR_BLOCKS;
}

bool mf_classic_is_trailer(uint16_t block)
{
	const uint8_t s = mf_classic_sector_of(block);

	return block == (uint16_t)(mf_classic_first_block(s) + mf_classic_blocks_in(s) - 1U);
}

uint8_t mf_classic_access_group(uint16_t block)
{
	uint8_t g;

	if (mf_classic_is_trailer(block)) {
		g = 3U;
	} else if (block < LARGE_FIRST_BLOCK) {
		g = (uint8_t)(block % SMALL_SECTOR_BLOCKS);
	} else {
		g = (uint8_t)(((block - LARGE_FIRST_BLOCK) % LARGE_SECTOR_BLOCKS) / 5U);
	}
	return g;
}

bool mf_classic_block_is_read(const struct mf_classic_data *d, uint16_t block)
{
	__ASSERT_NO_MSG(d != NULL);
	return (block < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS) &&
	       ((d->block_read[block / 8U] & (uint8_t)(1U << (block % 8U))) != 0U);
}

void mf_classic_block_set(struct mf_classic_data *d, uint16_t block, const uint8_t data[16])
{
	__ASSERT_NO_MSG((d != NULL) && (data != NULL));
	if (block < (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS) {
		(void)memcpy(d->block[block], data, MF_CLASSIC_BLOCK_LEN);
		d->block_read[block / 8U] |= (uint8_t)(1U << (block % 8U));
	}
}

/* ---- access conditions ---- */

/* C1, C2, C3 of group @p g (0..3: 3 is the trailer) as a 3-bit code C1C2C3. */
static uint8_t access_code(const uint8_t t[16], uint8_t g)
{
	const uint8_t c1 = (uint8_t)((t[7] >> (4U + g)) & 1U);
	const uint8_t c2 = (uint8_t)((t[8] >> g) & 1U);
	const uint8_t c3 = (uint8_t)((t[8] >> (4U + g)) & 1U);

	return (uint8_t)((c1 << 2U) | (c2 << 1U) | c3);
}

bool mf_classic_access_bits_valid(const uint8_t trailer[16])
{
	const uint8_t b6 = trailer[6];
	const uint8_t b7 = trailer[7];
	const uint8_t b8 = trailer[8];

	return ((b6 & 0x0FU) == ((uint8_t)((uint8_t)~b7 >> 4U) & 0x0FU)) &&
	       (((b6 >> 4U) & 0x0FU) == ((uint8_t)(~b8) & 0x0FU)) &&
	       ((b7 & 0x0FU) == ((uint8_t)((uint8_t)~b8 >> 4U) & 0x0FU));
}

/* Data blocks, by code C1C2C3 = 0..7 (000 001 010 011 100 101 110 111). */
static const uint8_t data_read[8] = {ACC_AB, ACC_AB, ACC_AB, ACC_B, ACC_AB, ACC_B, ACC_AB, 0U};
static const uint8_t data_write[8] = {ACC_AB, 0U, 0U, ACC_B, ACC_B, 0U, ACC_B, 0U};
static const uint8_t data_inc[8] = {ACC_AB, 0U, 0U, 0U, 0U, 0U, ACC_B, 0U};
static const uint8_t data_dec[8] = {ACC_AB, ACC_AB, 0U, 0U, 0U, 0U, ACC_AB, 0U};

/* Trailer, by code: key A write, access bits read, access bits write, key B read,
 * key B write. Key A is never readable. */
static const uint8_t tr_a_write[8] = {ACC_A, ACC_A, 0U, ACC_B, ACC_B, 0U, 0U, 0U};
static const uint8_t tr_ac_read[8] = {ACC_A, ACC_A, ACC_A, ACC_AB, ACC_AB, ACC_AB, ACC_AB, ACC_AB};
static const uint8_t tr_ac_write[8] = {0U, ACC_A, 0U, ACC_B, 0U, ACC_B, 0U, 0U};
static const uint8_t tr_b_read[8] = {ACC_A, ACC_A, ACC_A, 0U, 0U, 0U, 0U, 0U};
static const uint8_t tr_b_write[8] = {ACC_A, ACC_A, 0U, ACC_B, ACC_B, 0U, 0U, 0U};

bool mf_classic_access_allows(const uint8_t trailer[16], uint8_t group, uint8_t key_type,
			      enum mf_classic_op op)
{
	const uint8_t key = (key_type == MF_CLASSIC_KEY_A) ? ACC_A : ACC_B;
	uint8_t c;
	uint8_t mask = 0U;

	__ASSERT_NO_MSG(trailer != NULL);
	if ((key_type > MF_CLASSIC_KEY_B) || !mf_classic_access_bits_valid(trailer)) {
		return false;
	}
	/* The data tables are indexed by C1C2C3 with C3 the least significant bit;
	 * the trailer group (3) is the last. */
	if (group > 2U) {
		group = 3U;
	}
	c = access_code(trailer, ((op == MF_CLASSIC_OP_READ) || (op == MF_CLASSIC_OP_WRITE) ||
				  (op == MF_CLASSIC_OP_INC) ||
				  (op == MF_CLASSIC_OP_DEC_TRANSFER_RESTORE))
					 ? group
					 : 3U);
	switch (op) {
	case MF_CLASSIC_OP_READ:
		mask = data_read[c];
		break;
	case MF_CLASSIC_OP_WRITE:
		mask = data_write[c];
		break;
	case MF_CLASSIC_OP_INC:
		mask = data_inc[c];
		break;
	case MF_CLASSIC_OP_DEC_TRANSFER_RESTORE:
		mask = data_dec[c];
		break;
	case MF_CLASSIC_OP_WRITE_KEY_A:
		mask = tr_a_write[c];
		break;
	case MF_CLASSIC_OP_READ_ACCESS:
		mask = tr_ac_read[c];
		break;
	case MF_CLASSIC_OP_WRITE_ACCESS:
		mask = tr_ac_write[c];
		break;
	case MF_CLASSIC_OP_READ_KEY_B:
		mask = tr_b_read[c];
		break;
	case MF_CLASSIC_OP_WRITE_KEY_B:
		mask = tr_b_write[c];
		break;
	case MF_CLASSIC_OP_READ_KEY_A:
	default:
		mask = 0U; /* key A is never readable */
		break;
	}
	return (mask & key) != 0U;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *mf_classic_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->mf_classic.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool mf_classic_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return mf_classic_is_equal(&a->mf_classic, &b->mf_classic);
}

static void mf_classic_entry_reset(union mimc_protocol_data *d)
{
	mf_classic_reset(&d->mf_classic);
}

const struct mimc_protocol_entry mf_classic_entry = {
	.id = MIMC_PROTOCOL_MF_CLASSIC,
	.uid = mf_classic_uid,
	.is_equal = mf_classic_equal,
	.reset = mf_classic_entry_reset,
};
