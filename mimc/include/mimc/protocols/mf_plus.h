/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_plus.h
 *  MIFARE Plus card model: the ISO-DEP identity, the hardware version and the
 *  security level (L2 data model, public). Child of iso14443_4a. Pure data:
 *  every function is thread any and the caller owns the struct. The default
 *  model has no key material and no block data: a read authenticates and
 *  records which blocks were verified readable in read_bitmap. A build with
 *  CONFIG_MIMC_MF_PLUS_EMULATION adds a block store that the SL3 listener
 *  serves; a read keeps the bytes of each block it
 *  verified there, and they are saved in the ".nfc" file, so a card read in
 *  the field emulates with them. The ".nfc" loader and the reader are private
 *  (mimc/src/protocols/mf_plus/). See mimc/src/protocols/mf_plus/API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_PLUS_H_
#define MIMC_PROTOCOLS_MF_PLUS_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_4a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Length of the GET_VERSION reply in bytes: hardware version (7), software
 *  version (7), UID (7), batch (5), production week and year.
 *  @ingroup nfc_proto_mf_plus
 */
#define MF_PLUS_VERSION_SIZE 28U

/** Blocks in one Plus card (16 B each).
 *  @ingroup nfc_proto_mf_plus
 */
#define MF_PLUS_BLOCKS_1K 64U  /**< 1K card */
#define MF_PLUS_BLOCKS_2K 128U /**< 2K card */
#define MF_PLUS_BLOCKS_4K 256U /**< 4K card */

/** Length of read_bitmap in bytes: one bit per block of a 4K card.
 *  @ingroup nfc_proto_mf_plus
 */
#define MF_PLUS_BITMAP_LEN 32U

/** Bytes of one Plus data block.
 *  @ingroup nfc_proto_mf_plus
 */
#define MF_PLUS_BLOCK_BYTES 16U

/** Card family (the Flipper Zero firmware's MfPlusType order).
 *  @ingroup nfc_proto_mf_plus
 */
enum mf_plus_type {
	MF_PLUS_TYPE_PLUS,    /**< MIFARE Plus */
	MF_PLUS_TYPE_EV1,     /**< MIFARE Plus EV1 */
	MF_PLUS_TYPE_EV2,     /**< MIFARE Plus EV2 */
	MF_PLUS_TYPE_S,       /**< MIFARE Plus S */
	MF_PLUS_TYPE_SE,      /**< MIFARE Plus SE */
	MF_PLUS_TYPE_X,       /**< MIFARE Plus X */
	MF_PLUS_TYPE_UNKNOWN, /**< not identified */
	MF_PLUS_TYPE_COUNT    /**< number of types (not a value) */
};

/** Memory size (the Flipper Zero firmware's MfPlusSize order).
 *  @ingroup nfc_proto_mf_plus
 */
enum mf_plus_size {
	MF_PLUS_SIZE_1K,      /**< 1K: 64 blocks */
	MF_PLUS_SIZE_2K,      /**< 2K: 128 blocks */
	MF_PLUS_SIZE_4K,      /**< 4K: 256 blocks */
	MF_PLUS_SIZE_UNKNOWN, /**< not identified */
	MF_PLUS_SIZE_COUNT    /**< number of sizes (not a value) */
};

/** Security level. SL0 is the personalization state.
 *  @ingroup nfc_proto_mf_plus
 */
#define MF_PLUS_SL0        0U    /**< SL0 */
#define MF_PLUS_SL1        1U    /**< SL1 */
#define MF_PLUS_SL2        2U    /**< SL2 */
#define MF_PLUS_SL3        3U    /**< SL3 */
#define MF_PLUS_SL_UNKNOWN 0xFFU /**< not known (the value after mf_plus_reset) */

/** MIFARE Plus card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_mf_plus
 */
struct mf_plus_data {
	struct iso14443_4a_data iso14443_4a;   /**< the 4A identity */
	uint8_t version[MF_PLUS_VERSION_SIZE]; /**< GET_VERSION reply; zero if refused */
	uint8_t type;                          /**< enum mf_plus_type */
	uint8_t size;                          /**< enum mf_plus_size */
	uint8_t sl;                            /**< MF_PLUS_SL*; _UNKNOWN when not known */
	uint16_t blocks_total;                 /**< 64, 128 or 256; 0 = unknown */
	uint16_t blocks_read;                  /**< one per bit set in read_bitmap */
	/** Bit n: block n answered an authenticated READ. A block that was not
	 *  read, or whose MAC did not verify, stays clear. */
	uint8_t read_bitmap[MF_PLUS_BITMAP_LEN];
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	/** Block bytes for card emulation; blocks_total of them are valid.
	 *  Present only with CONFIG_MIMC_MF_PLUS_EMULATION (4096 B); the
	 *  default build keeps the bitmap-only model. Filled by a read (each
	 *  verified block) or from a ".nfc" file.
	 */
	uint8_t blocks[MF_PLUS_BLOCKS_4K][MF_PLUS_BLOCK_BYTES];
#endif
};

/** Zero every field, then set type and size to UNKNOWN and sl to
 *  MF_PLUS_SL_UNKNOWN.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_plus
 */
void mf_plus_reset(struct mf_plus_data *d);

/** Compare two card models: the 4A identity, version, type, size, sl,
 *  blocks_total, blocks_read and read_bitmap equal and, with
 *  CONFIG_MIMC_MF_PLUS_EMULATION, the first blocks_total block bytes.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_plus
 */
bool mf_plus_is_equal(const struct mf_plus_data *a, const struct mf_plus_data *b);

/** Give the number of blocks of a card of a size.
 *  @param size  enum mf_plus_size
 *  @return 64, 128 or 256; 0 for MF_PLUS_SIZE_UNKNOWN or a value out of range
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_plus
 */
uint16_t mf_plus_blocks_total(uint8_t size);

/** Tell whether a GET_VERSION reply is the Plus family: NXP vendor 04h and
 *  hardware type low nibble 02h.
 *  @param version  borrowed; MF_PLUS_VERSION_SIZE bytes
 *  @return true if it is
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_plus
 */
bool mf_plus_version_is_plus(const uint8_t version[MF_PLUS_VERSION_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_PLUS_H_ */
