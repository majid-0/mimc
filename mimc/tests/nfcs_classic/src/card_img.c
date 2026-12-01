/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <string.h>

#include <zephyr/sys/util.h>

#include "card_img.h"

const uint8_t card_keys_a[1][6] = {CARD_KEY_A};
const uint8_t card_keys_b[1][6] = {CARD_KEY_B};
const uint8_t card_uid[4] = {0x5C, 0x3A, 0x91, 0x07};

static void build(struct mf_classic_data *m, uint8_t type, uint16_t blocks, uint8_t sak)
{
	static const uint8_t acc[4] = {0xFF, 0x07, 0x80, 0x69};

	(void)memset(m, 0, sizeof(*m));
	(void)memcpy(m->iso14443_3a.uid, card_uid, 4U);
	m->iso14443_3a.uid_len = 4U;
	m->iso14443_3a.atqa[0] = 0x04U;
	m->iso14443_3a.atqa[1] = 0x00U;
	m->iso14443_3a.sak = sak;
	m->type = type;
	m->blocks_total = blocks;
	for (uint16_t b = 0U; b < blocks; b++) {
		uint8_t d[16];

		if (mf_classic_is_trailer(b)) {
			(void)memcpy(d, card_keys_a[0], 6U);
			(void)memcpy(&d[6], acc, 4U);
			(void)memcpy(&d[10], card_keys_b[0], 6U);
		} else {
			for (uint8_t i = 0U; i < 16U; i++) {
				d[i] = (uint8_t)((b * 7U) + (i * 13U) + 1U);
			}
			d[0] = (uint8_t)b;
		}
		if (b == 0U) {
			(void)memcpy(d, card_uid, 4U);
			d[4] = (uint8_t)(card_uid[0] ^ card_uid[1] ^ card_uid[2] ^ card_uid[3]);
			d[5] = sak;
		}
		mf_classic_block_set(m, b, d);
	}
	m->key_a_found = (uint64_t)(BIT64(mf_classic_sectors(type)) - 1U);
	m->key_b_found = m->key_a_found;
}

void card_img_1k(struct mf_classic_data *m)
{
	build(m, MF_CLASSIC_1K, 64U, 0x08U);
}

void card_img_type(struct mf_classic_data *m, uint8_t type)
{
	const uint16_t blocks = mf_classic_blocks(type);
	const uint16_t held = MIN(blocks, (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);
	uint8_t sak = 0x08U;
	uint8_t n = 0U;

	if (type == MF_CLASSIC_MINI) {
		sak = 0x09U;
	} else if (type == MF_CLASSIC_2K) {
		sak = 0x19U;
	} else if (type == MF_CLASSIC_4K) {
		sak = 0x18U;
	} else {
		/* 1K */
	}
	build(m, type, held, sak);
	m->blocks_total = blocks;
	/* The keys of the sectors the model holds whole. */
	while ((n < mf_classic_sectors(type)) &&
	       ((mf_classic_first_block(n) + mf_classic_blocks_in(n)) <= held)) {
		n++;
	}
	m->key_a_found = (uint64_t)(BIT64(n) - 1U);
	m->key_b_found = m->key_a_found;
}

void card_img_mini(struct mf_classic_data *m)
{
	build(m, MF_CLASSIC_MINI, 20U, 0x09U);
}

void card_img_1k_7b(struct mf_classic_data *m)
{
	static const uint8_t uid7[7] = {0x04, 0x5C, 0x3A, 0x91, 0x07, 0xB2, 0x6E};

	build(m, MF_CLASSIC_1K, 64U, 0x08U);
	(void)memcpy(m->iso14443_3a.uid, uid7, sizeof(uid7));
	m->iso14443_3a.uid_len = 7U;
	m->iso14443_3a.atqa[0] = 0x44U;
	(void)memcpy(m->block[0], uid7, sizeof(uid7));
	m->block[0][7] = 0x08U;
}

void card_img_sector_key_b_reads(struct mf_classic_data *m, uint8_t s)
{
	/* Key A reads data group 0 only (access bits 1F 01 EE as the card's own table has them);
	 * groups 1 and 2 only with key B. */
	static const uint8_t acc[4] = {0x1F, 0x01, 0xEE, 0x69};
	const uint16_t t = (uint16_t)(mf_classic_first_block(s) + mf_classic_blocks_in(s) - 1U);

	(void)memcpy(&m->block[t][6], acc, sizeof(acc));
}

void card_img_sector_b_only(struct mf_classic_data *m, uint8_t s)
{
	const uint16_t t = (uint16_t)(mf_classic_first_block(s) + mf_classic_blocks_in(s) - 1U);

	m->block[t][6] = 0x0FU;
	m->block[t][7] = 0x00U;
	m->block[t][8] = 0xFFU;
}
