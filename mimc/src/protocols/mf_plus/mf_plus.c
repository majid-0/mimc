/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * MIFARE Plus card model. Behavioural reference (cited, not copied): Flipper
 * lib/nfc/protocols/mf_plus/mf_plus.c (type/size rules, is_equal) and
 * mf_plus_i.c (GET_VERSION fields). Diffs: no heap, the model is
 * caller-owned, and the read keeps a block bitmap instead of block data.
 */

#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/mf_plus.h>
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

#define MFP_VENDOR_NXP 0x04U
#define MFP_TYPE_MASK  0x0FU
#define MFP_TYPE_PLUS  0x02U

/* GET_VERSION byte indices (MF1P(H)x2, GetVersion). */
#define MFP_VER_VENDOR  0U
#define MFP_VER_TYPE    1U

void mf_plus_reset(struct mf_plus_data *d)
{
	__ASSERT_NO_MSG(d != NULL);

	(void)memset(d, 0, sizeof(*d));
	d->type = (uint8_t)MF_PLUS_TYPE_UNKNOWN;
	d->size = (uint8_t)MF_PLUS_SIZE_UNKNOWN;
	d->sl = MF_PLUS_SL_UNKNOWN;
	iso14443_4a_reset(&d->iso14443_4a);
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
void mf_plus_copy(struct mf_plus_data *dst, const struct mf_plus_data *src)
{
	__ASSERT_NO_MSG((dst != NULL) && (src != NULL));

	*dst = *src;
}
#endif

bool mf_plus_is_equal(const struct mf_plus_data *a, const struct mf_plus_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	if (!iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a) ||
	    (memcmp(a->version, b->version, sizeof(a->version)) != 0) ||
	    (a->type != b->type) || (a->size != b->size) || (a->sl != b->sl) ||
	    (a->blocks_total != b->blocks_total) || (a->blocks_read != b->blocks_read) ||
	    (memcmp(a->read_bitmap, b->read_bitmap, sizeof(a->read_bitmap)) != 0)) {
		return false;
	}
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	if (a->blocks_total <= MF_PLUS_BLOCKS_4K) {
		const size_t n = (size_t)a->blocks_total * MF_PLUS_BLOCK_BYTES;

		if (memcmp(a->blocks, b->blocks, n) != 0) {
			return false;
		}
	}
#endif
	return true;
}

uint16_t mf_plus_blocks_total(uint8_t size)
{
	uint16_t blocks;

	switch (size) {
	case MF_PLUS_SIZE_1K:
		blocks = MF_PLUS_BLOCKS_1K;
		break;
	case MF_PLUS_SIZE_2K:
		blocks = MF_PLUS_BLOCKS_2K;
		break;
	case MF_PLUS_SIZE_4K:
		blocks = MF_PLUS_BLOCKS_4K;
		break;
	default:
		blocks = 0U;
		break;
	}
	return blocks;
}

bool mf_plus_version_is_plus(const uint8_t version[MF_PLUS_VERSION_SIZE])
{
	__ASSERT_NO_MSG(version != NULL);

	return (version[MFP_VER_VENDOR] == MFP_VENDOR_NXP) &&
	       ((version[MFP_VER_TYPE] & MFP_TYPE_MASK) == MFP_TYPE_PLUS);
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *mf_plus_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->mf_plus.iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool mf_plus_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return mf_plus_is_equal(&a->mf_plus, &b->mf_plus);
}

static void mf_plus_entry_reset(union mimc_protocol_data *d)
{
	mf_plus_reset(&d->mf_plus);
}

const struct mimc_protocol_entry mf_plus_entry = {
	.id = MIMC_PROTOCOL_MF_PLUS,
	.uid = mf_plus_uid,
	.is_equal = mf_plus_equal,
	.reset = mf_plus_entry_reset,
};
