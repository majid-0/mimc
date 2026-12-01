/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_plus/mf_plus_i.c
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * MIFARE Plus card rules (mf_plus_rules.h), kept apart from the I/O: pure functions the
 * reader on zephyr-nfc-stack (mf_plus_nfcs.c) calls. Behavioural
 * references as there: Flipper lib/nfc/protocols/mf_plus (GET_VERSION
 * detection, ATS historical bytes, type/size rules).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_write_types.h>

#include "protocols/mf_plus/mf_plus_cmd.h"
#include "protocols/mf_plus/mf_plus_rules.h"

#define SECTOR_4K    32U
#define SECTORS_MAX  (SECTOR_4K + 8U)
#define BLOCKS_SMALL 4U
#define BLOCKS_LARGE 16U

/* ATS historical bytes of the Plus S/X and SE families (Flipper
 * mf_plus_i.c:15-20; the last two bytes there are a CRC this tree strips). */
static const uint8_t ats_sx[4] = {0xC1U, 0x05U, 0x2FU, 0x2FU};
static const uint8_t ats_se[4] = {0xC1U, 0x05U, 0x21U, 0x30U};

static bool ats_has(const struct mf_plus_data *d, const uint8_t *want)
{
	const uint8_t t0 = (d->iso14443_4a.ats_len > 1U) ? d->iso14443_4a.ats[1] : 0U;
	size_t at = 2U;
	size_t hist_len;
	bool ok = false;

	if (d->iso14443_4a.ats_len <= 2U) {
		return false;
	}
	at += ((t0 & 0x10U) != 0U) ? 1U : 0U; /* TA(1) */
	at += ((t0 & 0x20U) != 0U) ? 1U : 0U; /* TB(1) */
	at += ((t0 & 0x40U) != 0U) ? 1U : 0U; /* TC(1) */
	if ((at + 4U) <= d->iso14443_4a.ats_len) {
		hist_len = (size_t)d->iso14443_4a.ats[0];
		if (hist_len > d->iso14443_4a.ats_len) {
			hist_len = d->iso14443_4a.ats_len;
		}
		if ((at + 4U) <= hist_len) {
			ok = (memcmp(&d->iso14443_4a.ats[at], want, 4U) == 0);
		}
	}
	return ok;
}

/* Type/size from the GET_VERSION bytes (Flipper mf_plus_i.c:22-79). */
void mf_plus_classify_version(struct mf_plus_data *d, uint8_t sl)
{
	const uint8_t major = d->version[3];
	const uint8_t storage = d->version[5];

	if (major == 0x11U) {
		d->type = (uint8_t)MF_PLUS_TYPE_EV1;
	} else if (major == 0x22U) {
		d->type = (uint8_t)MF_PLUS_TYPE_EV2;
	} else {
		d->type = (uint8_t)MF_PLUS_TYPE_PLUS;
	}
	if (storage == 0x16U) {
		d->size = (uint8_t)MF_PLUS_SIZE_2K;
	} else if (storage == 0x18U) {
		d->size = (uint8_t)MF_PLUS_SIZE_4K;
	} else {
		d->size = (uint8_t)MF_PLUS_SIZE_UNKNOWN;
	}
	d->sl = sl;
	d->blocks_total = mf_plus_blocks_total(d->size);
}

/* Fallback when GET_VERSION is refused: the ATS historical bytes identify
 * Plus S/X/SE (Flipper mf_plus_i.c:81-225). */
bool mf_plus_classify_ats(struct mf_plus_data *d, uint8_t sl)
{
	bool plus = false;

	if (ats_has(d, ats_sx)) {
		const uint8_t t0 = d->iso14443_4a.ats[1];
		size_t at = 2U;
		const size_t tl = MIN((size_t)d->iso14443_4a.ats[0],
				      (size_t)d->iso14443_4a.ats_len);

		if ((t0 & 0x10U) != 0U) {
			at++;
		}
		if ((t0 & 0x20U) != 0U) {
			at++;
		}
		if ((t0 & 0x40U) != 0U) {
			at++;
		}

		if ((at + 5U) <= tl) {
			d->type = (uint8_t)((d->iso14443_4a.ats[at + 4U] == 0x01U)
						    ? MF_PLUS_TYPE_X
						    : MF_PLUS_TYPE_S);
		} else {
			d->type = (uint8_t)MF_PLUS_TYPE_PLUS;
		}
		d->size = ((d->iso14443_4a.iso14443_3a.atqa[0] & 0x0FU) == 0x02U)
				  ? (uint8_t)MF_PLUS_SIZE_4K
				  : (uint8_t)MF_PLUS_SIZE_2K;
		plus = true;
	} else if (ats_has(d, ats_se)) {
		d->type = (uint8_t)MF_PLUS_TYPE_SE;
		d->size = (uint8_t)MF_PLUS_SIZE_1K;
		plus = true;
	} else {
		/* no known historical bytes */
	}
	if (plus) {
		d->sl = sl;
		d->blocks_total = mf_plus_blocks_total(d->size);
	}
	return plus;
}

bool mf_plus_sl1_version(struct mf_plus_data *d, const uint8_t *rx, size_t n)
{
	const uint8_t *v = rx;
	uint8_t ver[MF_PLUS_VERSION_SIZE];

	(void)memset(ver, 0, sizeof(ver));
	if (n > (MF_PLUS_VERSION_FRAME + 1U)) {
		return false; /* longer than the answer the reader takes */
	}
	if ((n == (MF_PLUS_VERSION_FRAME + 1U)) && (rx[0] == MF_PLUS_ST_OK)) {
		v = &rx[1];
	}
	if (n >= MF_PLUS_VERSION_FRAME) {
		(void)memcpy(ver, v, MF_PLUS_VERSION_FRAME);
	}
	if (!mf_plus_version_is_plus(ver)) {
		return false;
	}
	(void)memcpy(d->version, ver, MF_PLUS_VERSION_FRAME);
	mf_plus_classify_version(d, MF_PLUS_SL1);
	return true;
}

uint32_t mf_plus_key_sector(uint16_t key_block)
{
	return ((key_block >= MF_PLUS_KEY_BASE) && (key_block <= MF_PLUS_KEY_LAST))
		       ? (((uint32_t)key_block - (uint32_t)MF_PLUS_KEY_BASE) / 2U)
		       : MF_PLUS_NO_SECTOR;
}

uint32_t mf_plus_sector_of_block(uint16_t block)
{
	uint32_t sector;

	if (block < (SECTOR_4K * BLOCKS_SMALL)) {
		sector = (uint32_t)block / BLOCKS_SMALL;
	} else {
		sector = SECTOR_4K + (((uint32_t)block - (SECTOR_4K * BLOCKS_SMALL)) /
				      BLOCKS_LARGE);
	}
	return sector;
}

uint16_t mf_plus_sector_first_block(uint32_t sector)
{
	return (sector < SECTOR_4K) ? (uint16_t)(sector * BLOCKS_SMALL)
				    : (uint16_t)((SECTOR_4K * BLOCKS_SMALL) +
						 ((sector - SECTOR_4K) * BLOCKS_LARGE));
}

uint16_t mf_plus_sector_blocks(uint32_t sector)
{
	return (sector < SECTOR_4K) ? BLOCKS_SMALL : BLOCKS_LARGE;
}

bool mf_plus_block_is_trailer(uint16_t block)
{
	return (block < (SECTOR_4K * BLOCKS_SMALL))
		       ? ((block % BLOCKS_SMALL) == (BLOCKS_SMALL - 1U))
		       : ((block % BLOCKS_LARGE) == (BLOCKS_LARGE - 1U));
}

uint16_t mf_plus_writable_blocks(uint16_t first, uint16_t count)
{
	uint16_t total = 0U;

	for (uint32_t b = first; b < ((uint32_t)first + count); b++) {
		if ((b != 0U) && !mf_plus_block_is_trailer((uint16_t)b)) {
			total++;
		}
	}
	return total;
}

bool mf_plus_key_range(uint16_t key_block, uint16_t blocks_total, uint16_t *first,
		       uint16_t *end)
{
	const uint32_t sector = mf_plus_key_sector(key_block);
	const uint16_t f = (sector == MF_PLUS_NO_SECTOR) ? 0U : mf_plus_sector_first_block(sector);
	const uint16_t n = (sector == MF_PLUS_NO_SECTOR) ? 0U : mf_plus_sector_blocks(sector);

	if ((sector == MF_PLUS_NO_SECTOR) || (f >= blocks_total)) {
		return false;
	}
	*first = f;
	*end = (uint16_t)MIN((uint32_t)f + n, (uint32_t)blocks_total);
	return true;
}

bool mf_plus_block_was_read(const struct mf_plus_data *d, uint16_t block)
{
	return ((d->read_bitmap[block / 8U] & (uint8_t)(1U << (block % 8U))) != 0U);
}

void mf_plus_mark_read(struct mf_plus_data *d, uint16_t block)
{
	if (!mf_plus_block_was_read(d, block)) {
		d->read_bitmap[block / 8U] |= (uint8_t)(1U << (block % 8U));
		d->blocks_read++;
	}
}

static uint16_t source_blocks_total(const struct mf_plus_data *d)
{
	return (d->blocks_total != 0U) ? d->blocks_total : mf_plus_blocks_total(d->size);
}

int mf_plus_write_keys_check(const struct mf_plus_data *src, uint16_t first, uint16_t count,
			     const struct mimc_mfp_key *keys, uint8_t key_count)
{
	const uint16_t total = (src != NULL) ? source_blocks_total(src) : 0U;
	const uint32_t end = (uint32_t)first + count;
	bool any = false;

	if ((src == NULL) || (first == 0U) || (count == 0U) || (total == 0U) ||
	    (end > total)) {
		return -EINVAL;
	}
	for (uint32_t sector = mf_plus_sector_of_block(first);
	     (sector < SECTORS_MAX) && (mf_plus_sector_first_block(sector) < end); sector++) {
		const uint16_t f = mf_plus_sector_first_block(sector);
		const uint16_t n = mf_plus_sector_blocks(sector);
		const uint32_t lo = MAX((uint32_t)f, (uint32_t)first);
		const uint32_t hi = MIN((uint32_t)f + n, end);
		bool data = false;
		bool have_key = false;

		for (uint32_t b = lo; b < hi; b++) {
			if (!mf_plus_block_is_trailer((uint16_t)b)) {
				data = true;
			}
		}
		if (!data) {
			continue;
		}
		any = true;
		for (uint8_t i = 0U; (i < key_count) && (keys != NULL); i++) {
			const uint16_t kb = (uint16_t)(MF_PLUS_KEY_BASE + (sector * 2U));

			if ((keys[i].block == kb) || (keys[i].block == (uint16_t)(kb + 1U))) {
				have_key = true;
			}
		}
		if (!have_key) {
			return -EACCES;
		}
	}
	return any ? 0 : -ENOTSUP;
}

uint8_t mf_plus_write_status_reason(uint8_t status, int *err)
{
	switch (status) {
	case MF_PLUS_ST_MAC:
		*err = -EBADMSG;
		return (uint8_t)MIMC_WRITE_R_INTEGRITY;
	case MF_PLUS_ST_BLOCK:
	case MF_PLUS_ST_LENGTH:
		*err = -EFBIG;
		return (uint8_t)MIMC_WRITE_R_TOO_LARGE;
	case MF_PLUS_ST_COMMAND:
		*err = -ENOTSUP;
		return (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
	case MF_PLUS_ST_MANIP:
		*err = -EACCES;
		return (uint8_t)MIMC_WRITE_R_LOCKED;
	default:
		*err = -EACCES;
		return (uint8_t)MIMC_WRITE_R_LOCKED;
	}
}
