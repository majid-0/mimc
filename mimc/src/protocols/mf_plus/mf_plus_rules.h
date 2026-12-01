/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_plus_rules.h
 *  MIFARE Plus card rules the reader on zephyr-nfc-stack (mf_plus_nfcs.c) uses. The
 *  type and size from GET_VERSION or the ATS, the sector and block layout, the
 *  saved-key rows, the write pre-flight and the write status reasons. Pure
 *  functions on caller-owned data: no I/O, no heap, no mutable static; thread
 *  any. Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_RULES_H_
#define MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_RULES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/mf_plus.h>

#ifdef __cplusplus
extern "C" {
#endif

/** First sector key block (key A of sector 0). */
#define MF_PLUS_KEY_BASE 0x4000U
/** Last sector key block: 40 sectors, key B of sector 39. */
#define MF_PLUS_KEY_LAST 0x404FU
/** GET_VERSION: frames of 7 data bytes, at most this many. */
#define MF_PLUS_VERSION_FRAMES 4U
#define MF_PLUS_VERSION_FRAME  7U
/** No sector (mf_plus_key_sector()). */
#define MF_PLUS_NO_SECTOR UINT32_MAX

/** Type, size, @p sl and blocks_total of @p d from its GET_VERSION bytes. */
void mf_plus_classify_version(struct mf_plus_data *d, uint8_t sl);

/** When GET_VERSION is refused: the ATS historical bytes of @p d identify Plus S/X/SE.
 *  @return true a Plus (type, size, @p sl and blocks_total set); false otherwise
 */
bool mf_plus_classify_ats(struct mf_plus_data *d, uint8_t sl);

/** SL1 GET_VERSION answer on ISO14443-3A: 7 data bytes, or the status 90h and 7 bytes.
 *  A Plus version is copied into @p d and classified at SL1.
 *  @param rx  borrowed, @p n bytes
 *  @return true a Plus (d set); false otherwise (d untouched)
 */
bool mf_plus_sl1_version(struct mf_plus_data *d, const uint8_t *rx, size_t n);

/** Sector of a saved key row's block, or MF_PLUS_NO_SECTOR when not a sector key. */
uint32_t mf_plus_key_sector(uint16_t key_block);

/** Sector of data block @p block. */
uint32_t mf_plus_sector_of_block(uint16_t block);

/** First block of @p sector. */
uint16_t mf_plus_sector_first_block(uint32_t sector);

/** Blocks of @p sector: 4 below sector 32, 16 from it. */
uint16_t mf_plus_sector_blocks(uint32_t sector);

/** A sector trailer, which a write never touches. */
bool mf_plus_block_is_trailer(uint16_t block);

/** Data blocks a write of [@p first, @p first + @p count) writes: block 0 and the
 *  trailers left out.
 */
uint16_t mf_plus_writable_blocks(uint16_t first, uint16_t count);

/** Block range a read with the key row at @p key_block covers on a card of
 *  @p blocks_total blocks.
 *  @return true @p first / @p end set; false the row opens no sector of this card
 */
bool mf_plus_key_range(uint16_t key_block, uint16_t blocks_total, uint16_t *first,
		       uint16_t *end);

/** Bit @p block of read_bitmap set. */
bool mf_plus_block_was_read(const struct mf_plus_data *d, uint16_t block);

/** Set bit @p block of read_bitmap, counting it once in blocks_read. */
void mf_plus_mark_read(struct mf_plus_data *d, uint16_t block);

/** Pre-flight a block write before the first exchange: the range lies inside
 *  the source's card, starts after block 0 and has at least one data block;
 *  every sector it spans has a saved key row.
 *  @param src borrowed, the saved model (blocks_total, or size)
 *  @param first first block to write (>= 1)
 *  @param count blocks in the range
 *  @param keys borrowed saved keys (@c key_count rows), NULL for none
 *  @param key_count rows in @p keys
 *  @return 0; -EINVAL a bad range or NULL src; -EACCES a spanned sector has
 *          no key; -ENOTSUP no data block in the range (only block 0 and
 *          sector trailers)
 */
int mf_plus_write_keys_check(const struct mf_plus_data *src, uint16_t first, uint16_t count,
			     const struct mimc_mfp_key *keys, uint8_t key_count);

/** The write reason (enum mimc_write_reason) and errno of a Plus status byte other than
 *  90h answering a write or its read-back.
 *  @param err  out: the errno
 */
uint8_t mf_plus_write_status_reason(uint8_t status, int *err);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_PLUS_MF_PLUS_RULES_H_ */
