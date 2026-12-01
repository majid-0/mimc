/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The Classic reader and writer engine on zephyr-nfc-stack radios (mf_classic_nfcs.h).
 * One step per activation: one first authentication, then what it opens, then the card
 * is activated anew for the next one. The link (RF or vendor) carries the frames.
 *
 * Read, per sector: key A with each saved key until one is taken, then key B the same
 * way unless key A could read key B. In a session: with key A, the trailer first while it
 * is unknown (key A reads the access bits under every trailer code, MF1S50 sector trailer
 * access conditions), then the data blocks the access bits let this key read (all of them
 * while the bits are unknown), then, with key B, the trailer; a NAK ends the session (the
 * card leaves it), and what was read stays; a card that stops answering
 * ends the read with -ETIMEDOUT, and what was read stays. Key A of a trailer is the
 * key that opened it; key B is the key that opened it, or the bytes read where the access
 * bits let key A read them.
 *
 * Write, per sector: the same key order; in a session the trailer is read first for its
 * access bits, then each data block of the file the bits let this key write, never block
 * 0 and never a trailer, is written (A0h, then the 16 bytes) and read back. No value
 * command is sent. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_write_types.h>

#include "protocols/mf_classic/mf_classic_nfcs.h"
#include "util/mimc_buf.h"

#define BLOCK MF_CLASSIC_BLOCK_LEN

int mfc_nfcs_type_of(uint8_t sak, uint8_t *type)
{
	int ret = 0;

	switch (sak) {
	case 0x08U:
	case 0x88U:
		*type = (uint8_t)MF_CLASSIC_1K;
		break;
	case 0x09U:
		*type = (uint8_t)MF_CLASSIC_MINI;
		break;
	case 0x18U:
	case 0x38U: /* a phone's or a Flipper Zero's 4K emulation */
		*type = (uint8_t)MF_CLASSIC_4K;
		break;
	case 0x19U:
	case 0x39U: /* an emulated 2K: not a native NXP value */
		*type = (uint8_t)MF_CLASSIC_2K;
		break;
	default:
		ret = -ENODEV;
		break;
	}
	return ret;
}

/* Sectors the model holds of a card of @p type. */
static uint8_t sectors_held(uint8_t type)
{
	const uint16_t blocks = MIN(mf_classic_blocks(type), (uint16_t)CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS);
	uint8_t n = 0U;

	while (n < mf_classic_sectors(type)) {
		if ((mf_classic_first_block(n) + mf_classic_blocks_in(n)) > blocks) {
			break;
		}
		n++;
	}
	return n;
}

static void begin(struct mfc_run *r, const uint8_t (*keys)[6], uint8_t key_count, uint8_t type)
{
	r->keys = keys;
	r->key_count = (keys == NULL) ? 0U : MIN(key_count, (uint8_t)CONFIG_MIMC_MF_CLASSIC_KEYS_MAX);
	r->sectors = sectors_held(type);
	r->sector = 0U;
	r->key_type = MF_CLASSIC_KEY_A;
	r->key_idx = 0U;
	r->auths = 0U;
	r->auth_max = (uint32_t)r->sectors * 2U * r->key_count;
	r->written = 0U;
	r->b_useful = true;
	r->w.reason = 0U;
	r->w.done = 0U;
	r->w.skipped = 0U;
	r->w.at = -1;
	r->w.verified = false;
}

void mfc_nfcs_read_begin(struct mfc_run *r, struct mf_classic_data *data,
			 const uint8_t (*keys)[6], uint8_t key_count)
{
	const struct iso14443_3a_data id = data->iso14443_3a;
	const uint8_t type = data->type;

	(void)memset(r, 0, sizeof(*r));
	mf_classic_reset(data);
	data->iso14443_3a = id;
	data->type = type;
	data->blocks_total = mf_classic_blocks(type);
	r->data = data;
	begin(r, keys, key_count, type);
}

#if defined(CONFIG_MIMC_MF_CLASSIC_NFCS_WRITE)
void mfc_nfcs_write_begin(struct mfc_run *r, const struct mf_classic_data *src,
			  const uint8_t (*keys)[6], uint8_t key_count)
{
	(void)memset(r, 0, sizeof(*r));
	r->src = src;
	r->writing = true;
	begin(r, keys, key_count, src->type);
}

#endif

static uint16_t trailer_of(uint8_t s)
{
	return (uint16_t)(mf_classic_first_block(s) + mf_classic_blocks_in(s) - 1U);
}

/* The next authentication: the next key, else key B, else the next sector. */
static void advance(struct mfc_run *r, bool opened, bool need_b)
{
	bool next_sector = false;

	if (opened || ((r->key_idx + 1U) >= r->key_count)) {
		if ((r->key_type == MF_CLASSIC_KEY_A) && need_b) {
			r->key_type = MF_CLASSIC_KEY_B;
			r->key_idx = 0U;
		} else {
			next_sector = true;
		}
	} else {
		r->key_idx++;
	}
	if (next_sector) {
		r->sector++;
		r->key_type = MF_CLASSIC_KEY_A;
		r->key_idx = 0U;
		r->written = 0U;
		r->b_useful = true;
	}
}

/* One READ: 0 and 16 bytes; -EACCES a NAK; another error of the link. */
static int read_block(const struct mfc_link *l, uint16_t b, uint8_t out[BLOCK])
{
	const uint8_t cmd[2] = {MF_CLASSIC_CMD_READ, (uint8_t)b};
	size_t len = 0U;
	int nib = -1;
	int ret = l->ops->cmd(l->ctx, cmd, sizeof(cmd), out, BLOCK, &len, &nib);

	if ((ret == 0) && (nib >= 0)) {
		ret = -EACCES;
	} else if ((ret == 0) && (len != BLOCK)) {
		ret = -EIO;
	} else {
		/* 0 with 16 bytes, or the link's error */
	}
	return ret;
}

#if defined(CONFIG_MIMC_MF_CLASSIC_NFCS_WRITE)
/* One part of a WRITE: the answer must be the 4-bit ACK. */
static int write_part(const struct mfc_link *l, const uint8_t *part, size_t n)
{
	uint8_t rsp[BLOCK];
	size_t len = 0U;
	int nib = -1;
	int ret = l->ops->cmd(l->ctx, part, n, rsp, sizeof(rsp), &len, &nib);

	if (ret != 0) {
		return ret;
	}
	if (nib == (int)MF_CLASSIC_ACK) {
		return 0;
	}
	return (nib >= 0) ? -EACCES : -EIO;
}

#endif

/* READ of the trailer of sector r->sector into the model: access bits as read; key bytes as
 * known so far; key B as read where the access bits let key A read it (the card then gave it). */
static int read_trailer(const struct mfc_run *r, const struct mfc_link *l, uint8_t buf[BLOCK])
{
	struct mf_classic_data *d = r->data;
	const uint8_t s = r->sector;
	const uint16_t t = trailer_of(s);
	const int ret = read_block(l, t, buf);

	if (ret == 0) {
		bool b_as_read = false;

		(void)memcpy(buf, d->block[t], MF_CLASSIC_KEY_LEN);
		if (r->key_type == MF_CLASSIC_KEY_A) {
			b_as_read = mf_classic_access_allows(buf, 3U, MF_CLASSIC_KEY_A,
							     MF_CLASSIC_OP_READ_KEY_B);
		}
		if (b_as_read) {
			d->key_b_found |= BIT64(s);
		} else {
			(void)memcpy(&buf[10], &d->block[t][10], MF_CLASSIC_KEY_LEN);
		}
		mf_classic_block_set(d, t, buf);
	}
	return ret;
}

/* Read session of sector s with the key that opened it. */
static int read_sector(struct mfc_run *r, const struct mfc_link *l)
{
	struct mf_classic_data *d = r->data;
	const uint8_t s = r->sector;
	const uint16_t first = mf_classic_first_block(s);
	const uint16_t t = trailer_of(s);
	const uint8_t *key = r->keys[r->key_idx];
	uint8_t buf[BLOCK];
	bool known;
	int ret = 0;

	/* The key that opened the sector is known whatever the card lets it read. */
	if (r->key_type == MF_CLASSIC_KEY_A) {
		d->key_a_found |= BIT64(s);
		(void)memcpy(d->block[t], key, MF_CLASSIC_KEY_LEN);
	} else {
		d->key_b_found |= BIT64(s);
		(void)memcpy(&d->block[t][10], key, MF_CLASSIC_KEY_LEN);
	}
	/* Key A: the trailer before the data blocks, since a data block the bits refuse to key A
	 * is a NAK that ends the session (a sector whose blocks only key B reads would otherwise
	 * keep its access bits unknown). Key B: after them, as key B may not read the bits. */
	known = mf_classic_block_is_read(d, t);
	if ((r->key_type == MF_CLASSIC_KEY_A) && !known) {
		ret = read_trailer(r, l, buf);
		known = mf_classic_block_is_read(d, t);
	}
	for (uint16_t b = first; (b < t) && (ret == 0); b++) {
		bool skip = mf_classic_block_is_read(d, b);

		if (!skip && known) {
			skip = !mf_classic_access_allows(d->block[t], mf_classic_access_group(b),
							 r->key_type, MF_CLASSIC_OP_READ);
		}
		if (skip) {
			continue;
		}
		ret = read_block(l, b, buf);
		if (ret == 0) {
			mf_classic_block_set(d, b, buf);
		}
	}
	if ((ret == 0) && !known) {
		ret = read_trailer(r, l, buf);
	}
	mimc_wipe(buf, sizeof(buf));
	/* A NAK is the card's refusal: what was read stays and the read goes on. Silence is a
	 * card that has left: -ETIMEDOUT, and what was read stays in the model. */
	return (ret == -EACCES) ? 0 : ret;
}

#if defined(CONFIG_MIMC_MF_CLASSIC_NFCS_WRITE)
/* Is block @p b, of the sector whose first block is @p first, a data block of the file that no
 * key of this run has written? Block 0 is never one.
 */
static bool still_to_write(const struct mfc_run *r, uint16_t b, uint16_t first)
{
	const uint16_t off = (uint16_t)(b - first);
	bool left = (b != 0U);

	if (left) {
		left = mf_classic_block_is_read(r->src, b);
	}
	if (left) {
		left = ((r->written & BIT(off)) == 0U);
	}
	return left;
}

/* Write session of sector s with the key that opened it. */
static int write_sector(struct mfc_run *r, const struct mfc_link *l)
{
	const struct mf_classic_data *src = r->src;
	const uint8_t s = r->sector;
	const uint16_t first = mf_classic_first_block(s);
	const uint16_t t = trailer_of(s);
	uint8_t tr[BLOCK];
	uint8_t back[BLOCK];
	int ret = read_block(l, t, tr);

	if (ret != 0) {
		return ((ret == -EACCES) || (ret == -ETIMEDOUT)) ? 0 : ret;
	}
	for (uint16_t b = first; (b < t) && (ret == 0); b++) {
		const uint16_t off = (uint16_t)(b - first);
		uint8_t cmd[2] = {MF_CLASSIC_CMD_WRITE, (uint8_t)b};

		bool wanted = still_to_write(r, b, first);

		if (wanted) {
			wanted = mf_classic_access_allows(tr, mf_classic_access_group(b),
							  r->key_type, MF_CLASSIC_OP_WRITE);
		}
		if (!wanted) {
			continue;
		}
		ret = write_part(l, cmd, sizeof(cmd));
		if (ret == 0) {
			ret = write_part(l, src->block[b], BLOCK);
		}
		if (ret == 0) {
			ret = read_block(l, b, back);
			if ((ret == 0) && (memcmp(back, src->block[b], BLOCK) != 0)) {
				ret = -EIO;
			}
			if (ret != 0) {
				r->w.reason = (uint8_t)MIMC_WRITE_R_VERIFY;
				r->w.at = (int32_t)b;
				ret = -EIO;
			}
		} else if (ret == -EACCES) {
			r->w.reason = (uint8_t)MIMC_WRITE_R_LOCKED;
			r->w.at = (int32_t)b;
		} else if (ret == -ETIMEDOUT) {
			r->w.reason = (uint8_t)MIMC_WRITE_R_CARD_LOST;
			r->w.at = (int32_t)b;
		} else {
			/* the link's error */
		}
		if (ret == 0) {
			r->written |= (uint16_t)BIT(off);
			r->w.done++;
		}
	}
	/* A key B pass is for blocks key B may write: where the access bits, read with this key,
	 * give key B none of what is left, it is not made. */
	r->b_useful = false;
	for (uint16_t b = first; b < t; b++) {
		if (still_to_write(r, b, first)) {
			if (mf_classic_access_allows(tr, mf_classic_access_group(b),
						     MF_CLASSIC_KEY_B, MF_CLASSIC_OP_WRITE)) {
				r->b_useful = true;
			}
		}
	}
	mimc_wipe(tr, sizeof(tr));
	return ret;
}

/* Data blocks of the file in sector s that no key wrote. */
static uint16_t unwritten(const struct mfc_run *r, uint8_t s)
{
	const uint16_t first = mf_classic_first_block(s);
	uint16_t n = 0U;

	for (uint16_t b = first; b < trailer_of(s); b++) {
		if (still_to_write(r, b, first)) {
			n++;
		}
	}
	return n;
}

#else
static int write_sector(struct mfc_run *r, const struct mfc_link *l)
{
	ARG_UNUSED(r);
	ARG_UNUSED(l);
	return -ENOTSUP;
}

static uint16_t unwritten(const struct mfc_run *r, uint8_t s)
{
	ARG_UNUSED(r);
	ARG_UNUSED(s);
	return 0U;
}
#endif

/* Data blocks (block 0 and trailers excluded) of the sectors the run visits. */
static uint16_t data_total(const struct mfc_run *r)
{
	uint16_t n = 0U;

	for (uint8_t s = 0U; s < r->sectors; s++) {
		n = (uint16_t)(n + mf_classic_blocks_in(s) - 1U);
	}
	return (n > 0U) ? (uint16_t)(n - 1U) : 0U;
}

static int finish(struct mfc_run *r)
{
	if (!r->writing) {
		return 0;
	}
	r->w.skipped = (uint16_t)(data_total(r) - MIN(r->w.done, data_total(r)));
	if (r->w.done == 0U) {
		r->w.reason = (uint8_t)MIMC_WRITE_R_NO_KEY;
		return -EACCES;
	}
	r->w.verified = true;
	return 0;
}

int mfc_nfcs_step(struct mfc_run *r, const struct mfc_link *l)
{
	bool opened = false;
	int ret;

	/* A write visits only the sectors that hold a block of the file to write. */
	while (r->writing && (r->sector < r->sectors)) {
		if (unwritten(r, r->sector) != 0U) {
			break;
		}
		r->sector++;
		r->key_type = MF_CLASSIC_KEY_A;
		r->key_idx = 0U;
		r->written = 0U;
	}
	if ((r->key_count == 0U) || (r->sector >= r->sectors)) {
		return finish(r);
	}
	if (r->auths >= r->auth_max) {
		return -EIO;
	}
	r->auths++;
	ret = l->ops->auth(l->ctx, mf_classic_first_block(r->sector), r->key_type,
			   r->keys[r->key_idx]);
	if (ret == 0) {
		opened = true;
		ret = r->writing ? write_sector(r, l) : read_sector(r, l);
	} else if (ret == -EACCES) {
		ret = 0; /* refused: the next key, after a fresh activation */
	} else {
		/* -ECANCELED, -EIO, -EBUSY: the session ends */
	}
	l->ops->end(l->ctx);
	if (ret != 0) {
		return ret;
	}
	{
		const uint8_t s = r->sector;
		const uint16_t left = r->writing ? unwritten(r, s) : 0U;
		bool need_b = false;

		if (r->writing) {
			need_b = (left != 0U) && r->b_useful;
		} else {
			need_b = ((r->data->key_b_found & BIT64(s)) == 0U);
		}
		advance(r, opened, need_b);
	}
	return (r->sector >= r->sectors) ? finish(r) : -EAGAIN;
}
