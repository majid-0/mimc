/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_classic/mf_classic.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file mf_classic.h
 *  MIFARE Classic card model (Mini, 1K, 2K, 4K), geometry and access
 *  conditions (L2 data model, public). Child of iso14443_3a. Pure data: every
 *  function is thread any and the caller owns the struct. The model holds no
 *  nonce and no cipher state. The ".nfc" loader, the reader and the
 *  card-emulation filter are private (mimc/src/protocols/mf_classic/).
 *  See mimc/src/protocols/mf_classic/API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_CLASSIC_H_
#define MIMC_PROTOCOLS_MF_CLASSIC_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_3a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Sizes and timing.
 *  @ingroup nfc_proto_mf_classic
 */
#define MF_CLASSIC_BLOCK_LEN   16U  /**< block length in bytes */
#define MF_CLASSIC_KEY_LEN     6U   /**< key length in bytes */
#define MF_CLASSIC_SECTORS_MAX 40U  /**< sectors of a 4K card */
#define MF_CLASSIC_FWT_MS      5U   /**< host wait for a frame, in ms */
#define MF_CLASSIC_BLOCKS_2K   128U /**< blocks of a 2K card */
#define MF_CLASSIC_BLOCKS_4K   256U /**< blocks of a 4K card */

/** Commands (MF1S50 / MF1S70 data sheets).
 *  @ingroup nfc_proto_mf_classic
 */
#define MF_CLASSIC_CMD_AUTH_A    0x60U /**< authenticate with key A */
#define MF_CLASSIC_CMD_AUTH_B    0x61U /**< authenticate with key B */
#define MF_CLASSIC_CMD_READ      0x30U /**< read a block */
#define MF_CLASSIC_CMD_WRITE     0xA0U /**< write a block */
#define MF_CLASSIC_CMD_DECREMENT 0xC0U /**< decrement a value block */
#define MF_CLASSIC_CMD_INCREMENT 0xC1U /**< increment a value block */
#define MF_CLASSIC_CMD_RESTORE   0xC2U /**< restore a value block */
#define MF_CLASSIC_CMD_TRANSFER  0xB0U /**< transfer the value buffer */
#define MF_CLASSIC_CMD_HALT      0x50U /**< halt */

/** 4-bit replies (low nibble of a 4-bit frame).
 *  @ingroup nfc_proto_mf_classic
 */
#define MF_CLASSIC_ACK         0x0AU /**< acknowledge */
#define MF_CLASSIC_NAK_INVALID 0x00U /**< invalid operation / not allowed */
#define MF_CLASSIC_NAK_PARITY  0x01U /**< parity or CRC error */

/** Card type.
 *  @ingroup nfc_proto_mf_classic
 */
enum mf_classic_type {
	MF_CLASSIC_MINI, /**< Mini: 20 blocks, 5 sectors */
	MF_CLASSIC_1K,   /**< 1K: 64 blocks, 16 sectors */
	MF_CLASSIC_4K,   /**< 4K: 256 blocks, 40 sectors */
	MF_CLASSIC_2K    /**< 2K: 128 blocks, 32 sectors */
};

/** MIFARE Classic card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_mf_classic
 */
struct mf_classic_data {
	struct iso14443_3a_data iso14443_3a; /**< the 3A identity */
	uint8_t type;           /**< enum mf_classic_type */
	uint16_t blocks_total;  /**< blocks of the card type (may exceed the model) */
	/** Block bytes. A data block is valid iff its read bit is set; a trailer's
	 *  key A bytes iff key_a_found, key B bytes iff key_b_found, access bytes
	 *  6..9 iff the read bit. Unknown bytes are zero. */
	uint8_t block[CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS][16];
	/** One bit per block (bit b % 8 of byte b / 8): the block bytes are known. */
	uint8_t block_read[(CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS + 7) / 8];
	uint64_t key_a_found;   /**< bit per sector: key A of its trailer is known */
	uint64_t key_b_found;   /**< bit per sector: key B of its trailer is known */
};

/** Operation checked against the access conditions by mf_classic_access_allows().
 *  @ingroup nfc_proto_mf_classic
 */
enum mf_classic_op {
	MF_CLASSIC_OP_READ,                 /**< read a data block */
	MF_CLASSIC_OP_WRITE,                /**< write a data block */
	MF_CLASSIC_OP_INC,                  /**< increment a value block */
	MF_CLASSIC_OP_DEC_TRANSFER_RESTORE, /**< decrement, transfer or restore a value block */
	MF_CLASSIC_OP_READ_KEY_A,           /**< read key A of the trailer (never allowed) */
	MF_CLASSIC_OP_WRITE_KEY_A,          /**< write key A of the trailer */
	MF_CLASSIC_OP_READ_ACCESS,          /**< read the access bits of the trailer */
	MF_CLASSIC_OP_WRITE_ACCESS,         /**< write the access bits of the trailer */
	MF_CLASSIC_OP_READ_KEY_B,           /**< read key B of the trailer */
	MF_CLASSIC_OP_WRITE_KEY_B           /**< write key B of the trailer */
};

/** Key types as used in the model and the access table (AUTH 0x60 = A, 0x61 = B).
 *  @ingroup nfc_proto_mf_classic
 */
#define MF_CLASSIC_KEY_A 0U /**< key A */
#define MF_CLASSIC_KEY_B 1U /**< key B */

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
void mf_classic_reset(struct mf_classic_data *d);

/** Compare two card models: the 3A data, type, blocks_total, key flags, read
 *  bits and every block byte equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
bool mf_classic_is_equal(const struct mf_classic_data *a, const struct mf_classic_data *b);

/** Name a card type.
 *  @param type  enum mf_classic_type
 *  @return "Mifare Classic Mini 0.3K", "Mifare Classic 1K", "Mifare Classic
 *          2K" or "Mifare Classic 4K" (static strings); NULL if unknown
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
const char *mf_classic_type_name(uint8_t type);

/** Give the number of blocks of a card type.
 *  @param type  enum mf_classic_type
 *  @return 20, 64, 256 or 128; 0 if unknown
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
uint16_t mf_classic_blocks(uint8_t type);

/** Give the number of sectors of a card type.
 *  @param type  enum mf_classic_type
 *  @return 5, 16, 40 or 32; 0 if unknown
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
uint8_t mf_classic_sectors(uint8_t type);

/** Find the sector a block belongs to: sectors 0..31 have 4 blocks, sectors
 *  32..39 have 16 (from block 128).
 *  @param block  block number
 *  @return the sector number
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
uint8_t mf_classic_sector_of(uint16_t block);

/** Give the first block of a sector.
 *  @param sector  sector number
 *  @return the block number
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
uint16_t mf_classic_first_block(uint8_t sector);

/** Give the number of blocks of a sector.
 *  @param sector  sector number
 *  @return 4 for sectors 0..31, 16 above
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
uint8_t mf_classic_blocks_in(uint8_t sector);

/** Tell whether a block is the trailer (the last block) of its sector.
 *  @param block  block number
 *  @return true for a trailer
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
bool mf_classic_is_trailer(uint16_t block);

/** Give the access group of a block: 0..2 for a data block (a 16-block sector
 *  has 5 blocks per group), 3 for a trailer.
 *  @param block  block number
 *  @return the group
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
uint8_t mf_classic_access_group(uint16_t block);

/** Tell whether the model holds a block (its read bit is set).
 *  @param d      borrowed
 *  @param block  block number
 *  @return true if read; false for a block not read or past
 *          CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
bool mf_classic_block_is_read(const struct mf_classic_data *d, uint16_t block);

/** Store a block and set its read bit; does nothing for a block past
 *  CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS.
 *  @param d      caller-owned, updated
 *  @param block  block number
 *  @param data   borrowed; MF_CLASSIC_BLOCK_LEN bytes
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
void mf_classic_block_set(struct mf_classic_data *d, uint16_t block, const uint8_t data[16]);

/** Check an operation against the MF1S50 access table of a trailer.
 *  @param trailer   borrowed; the 16 bytes of the sector trailer (access bytes 6..9)
 *  @param group     access group of a data operation (mf_classic_access_group,
 *                   0..2); a value above 2 selects the trailer group; ignored for
 *                   the trailer operations
 *  @param key_type  MF_CLASSIC_KEY_A or MF_CLASSIC_KEY_B
 *  @param op        the operation
 *  @return true if the key may do it; false if not, if @p key_type is not A or
 *          B, if the access bytes are inconsistent (nothing is allowed), and
 *          always for MF_CLASSIC_OP_READ_KEY_A
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
bool mf_classic_access_allows(const uint8_t trailer[16], uint8_t group, uint8_t key_type,
			      enum mf_classic_op op);

/** Check that the inverted copies of C1, C2 and C3 in trailer bytes 6..8 are
 *  consistent.
 *  @param trailer  borrowed; the 16 bytes of the sector trailer
 *  @return true if consistent
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_classic
 */
bool mf_classic_access_bits_valid(const uint8_t trailer[16]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_CLASSIC_H_ */
