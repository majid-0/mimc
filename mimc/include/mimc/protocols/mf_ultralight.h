/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_ultralight/mf_ultralight.h
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file mf_ultralight.h
 *  MIFARE Ultralight / NTAG21x card model: type, GET_VERSION, signature,
 *  counters, tearing flags, pages (L2 data model, public). Child of
 *  iso14443_3a. Pure data: every function is thread any and the caller owns
 *  the struct. Needs CONFIG_MIMC_MF_ULTRALIGHT (the page array is sized by
 *  CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES). The ".nfc" line loader, the reader
 *  and the card-emulation filter are private
 *  (mimc/src/protocols/mf_ultralight/). See
 *  mimc/src/protocols/mf_ultralight/API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_ULTRALIGHT_H_
#define MIMC_PROTOCOLS_MF_ULTRALIGHT_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_3a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Commands (NXP NTAG21x / MF0ULx1 / MF0ICU2 datasheets).
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_CMD_GET_VERSION   0x60U /**< GET_VERSION */
#define MF_UL_CMD_READ          0x30U /**< READ (4 pages) */
#define MF_UL_CMD_WRITE         0xA2U /**< WRITE (1 page) */
#define MF_UL_CMD_READ_SIG      0x3CU /**< READ_SIG */
#define MF_UL_CMD_READ_CNT      0x39U /**< READ_CNT */
#define MF_UL_CMD_CHECK_TEARING 0x3EU /**< CHECK_TEARING_EVENT */
#define MF_UL_CMD_PWD_AUTH      0x1BU /**< PWD_AUTH */
#define MF_UL_CMD_AUTH          0x1AU /**< Ultralight C 3DES, step 1 */
#define MF_UL_CMD_AUTH_CONT     0xAFU /**< Ultralight C 3DES, step 2 / step-1 reply code */
#define MF_UL_CMD_SECTOR_SELECT 0xC2U /**< NTAG I2C: 2-frame sector select */

/** 4-bit replies (the low nibble of a 4-bit frame).
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_ACK      0x0AU /**< acknowledge */
#define MF_UL_NAK      0x00U /**< NAK */
#define MF_UL_AUTH_NAK 0x04U /**< authentication NAK */

/** Sizes, in bytes unless stated.
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_PAGE_SIZE      4U   /**< page size */
#define MF_UL_READ_PAGES     4U   /**< pages in one READ reply (16 bytes) */
#define MF_UL_VERSION_SIZE   8U   /**< GET_VERSION reply size */
#define MF_UL_SIGNATURE_SIZE 32U  /**< signature size */
#define MF_UL_COUNTER_NUM    3U   /**< counters */
#define MF_UL_COUNTER_SIZE   3U   /**< 24-bit, little-endian on air */
#define MF_UL_COUNTER_MAX    0x00FFFFFFU /**< largest counter value */
#define MF_UL_TEARING_NUM    3U   /**< tearing flags */
#define MF_UL_PWD_SIZE       4U   /**< password size */
#define MF_UL_PACK_SIZE      2U   /**< PACK size */
#define MF_UL_ULC_KEY_SIZE   16U  /**< Ultralight C 3DES key size */
#define MF_UL_ULC_KEY_PAGE   44U  /**< Ultralight C: the 3DES key lives in pages 44..47 */
#define MF_UL_AES_KEY_SIZE   16U  /**< Ultralight AES key size */
#define MF_UL_AES_KEY_NO     0U   /**< DataProtKey (UL AES AUTHENTICATE arg 00h) */
#define MF_UL_AES_KEY_PAGE   48U  /**< Ultralight AES: DataProtKey in pages 48..51 */
#define MF_UL_MAX_PAGES_FILE 510U /**< largest "Pages total" a ".nfc" file may hold, in pages */

/** Default NTAG21x / UL EV1 password (all ones).
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_DEFAULT_PWD 0xFFFFFFFFU

/** Index of each GET_VERSION byte in struct mf_ultralight_data.version.
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_VER_HEADER       0U /**< fixed header */
#define MF_UL_VER_VENDOR       1U /**< vendor id */
#define MF_UL_VER_PROD_TYPE    2U /**< product type */
#define MF_UL_VER_PROD_SUBTYPE 3U /**< product subtype */
#define MF_UL_VER_MAJOR        4U /**< major product version */
#define MF_UL_VER_MINOR        5U /**< minor product version */
#define MF_UL_VER_STORAGE      6U /**< storage size code */
#define MF_UL_VER_PROTOCOL     7U /**< protocol type */

/** Byte offsets in the configuration pages (CFG0 = config_page, CFG1 = +1),
 *  and the ACCESS byte bits.
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_CFG0_MIRROR      0U /**< CFG0 byte 0: MIRROR */
#define MF_UL_CFG0_MIRROR_PAGE 2U /**< CFG0 byte 2: MIRROR_PAGE */
#define MF_UL_CFG0_AUTH0       3U /**< CFG0 byte 3: AUTH0 */
#define MF_UL_CFG1_ACCESS      0U /**< CFG1 byte 0: ACCESS */
#define MF_UL_ACCESS_PROT      0x80U /**< ACCESS.PROT: reads are protected too */
#define MF_UL_ACCESS_CFGLCK    0x40U /**< ACCESS.CFGLCK: configuration locked */
#define MF_UL_ACCESS_CNT_EN    0x10U /**< ACCESS.NFC_CNT_EN: counter enabled */
#define MF_UL_ACCESS_CNT_PWD   0x08U /**< ACCESS.NFC_CNT_PWD_PROT: counter needs password */
#define MF_UL_ACCESS_AUTHLIM   0x07U /**< ACCESS.AUTHLIM mask */
/** UL AES CFG1 byte 0 (MF0AES(H)20 Table 10): bit 3 INC_EN, bit 2 RD_EN.
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_CNT_INC_EN       0x08U /**< INC_EN */
#define MF_UL_CNT_RD_EN        0x04U /**< RD_EN */
#define MF_UL_CFG_PWD_OFFSET   2U /**< PWD page = config_page + 2 */
#define MF_UL_CFG_PACK_OFFSET  3U /**< PACK page = config_page + 3 (bytes 0..1) */

/** Feature bits (mf_ultralight_features), same set and order as Flipper.
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_F_READ_VERSION     (1UL << 0)  /**< GET_VERSION */
#define MF_UL_F_READ_SIGNATURE   (1UL << 1)  /**< READ_SIG */
#define MF_UL_F_READ_COUNTER     (1UL << 2)  /**< READ_CNT */
#define MF_UL_F_CHECK_TEARING    (1UL << 3)  /**< CHECK_TEARING_EVENT */
#define MF_UL_F_FAST_READ        (1UL << 4)  /**< FAST_READ */
#define MF_UL_F_INC_COUNTER      (1UL << 5)  /**< INCR_CNT */
#define MF_UL_F_FAST_WRITE       (1UL << 6)  /**< FAST_WRITE */
#define MF_UL_F_COMPAT_WRITE     (1UL << 7)  /**< COMPATIBILITY_WRITE */
#define MF_UL_F_PWD_AUTH         (1UL << 8)  /**< PWD_AUTH */
#define MF_UL_F_VCSL             (1UL << 9)  /**< VCSL */
#define MF_UL_F_SECTOR_SELECT    (1UL << 10) /**< SECTOR_SELECT */
#define MF_UL_F_SINGLE_COUNTER   (1UL << 11) /**< one counter */
#define MF_UL_F_ASCII_MIRROR     (1UL << 12) /**< ASCII mirror */
#define MF_UL_F_COUNTER_IN_MEM   (1UL << 13) /**< counter in memory */
#define MF_UL_F_DYNAMIC_LOCK     (1UL << 14) /**< dynamic lock bytes */
#define MF_UL_F_AUTHENTICATE     (1UL << 15) /**< 3DES AUTHENTICATE (Ultralight C) */

/** Total pages of the NTAG I2C 2K and I2C Plus 2K.
 *  @ingroup nfc_proto_mf_ultralight
 */
#define MF_UL_PAGES_I2C_2K      485U /**< NTAG I2C 2K total pages */
#define MF_UL_PAGES_I2C_PLUS_2K 492U /**< NTAG I2C Plus 2K total pages */

/** Card types. Without CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K the two 2K rows
 *  do not exist and their GET_VERSION maps to MF_UL_TYPE_ORIGIN, which reads
 *  the first 16 pages only. NTAG I2C Plus 512 has no datasheet page map in
 *  this model: it always maps to MF_UL_TYPE_ORIGIN.
 *  @ingroup nfc_proto_mf_ultralight
 */
enum mf_ultralight_type {
	MF_UL_TYPE_ORIGIN,           /**< MIFARE Ultralight (also the unknown fallback) */
	MF_UL_TYPE_NTAG203,          /**< NTAG203 */
	MF_UL_TYPE_ULC,              /**< MIFARE Ultralight C */
	MF_UL_TYPE_UL11,             /**< MIFARE Ultralight 11 (EV1) */
	MF_UL_TYPE_UL21,             /**< MIFARE Ultralight 21 (EV1) */
	MF_UL_TYPE_NTAG213,          /**< NTAG213 */
	MF_UL_TYPE_NTAG215,          /**< NTAG215 */
	MF_UL_TYPE_NTAG216,          /**< NTAG216 */
	MF_UL_TYPE_NANO,             /**< MIFARE Ultralight Nano */
	MF_UL_TYPE_UL_AES,           /**< MIFARE Ultralight AES */
	MF_UL_TYPE_NTAG210,          /**< NTAG210 */
	MF_UL_TYPE_NTAG212,          /**< NTAG212 */
	MF_UL_TYPE_NTAG213F,         /**< NTAG213F */
	MF_UL_TYPE_NTAG215F,         /**< NTAG215F */
	MF_UL_TYPE_NTAG216F,         /**< NTAG216F */
	MF_UL_TYPE_NTAG_I2C_1K,      /**< NTAG I2C 1K */
	MF_UL_TYPE_NTAG_I2C_PLUS_1K, /**< NTAG I2C Plus 1K */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	MF_UL_TYPE_NTAG_I2C_2K,      /**< NTAG I2C 2K (with the 2K option) */
	MF_UL_TYPE_NTAG_I2C_PLUS_2K, /**< NTAG I2C Plus 2K (with the 2K option) */
#endif
	MF_UL_TYPE_COUNT             /**< number of types (not a value) */
};

/** Ultralight / NTAG card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_mf_ultralight
 */
struct mf_ultralight_data {
	struct iso14443_3a_data iso14443_3a;  /**< the 3A identity */
	uint8_t type;                         /**< enum mf_ultralight_type */
	uint8_t version[MF_UL_VERSION_SIZE];  /**< GET_VERSION reply, MF_UL_VER_* */
	uint8_t signature[MF_UL_SIGNATURE_SIZE]; /**< READ_SIG reply */
	uint32_t counter[MF_UL_COUNTER_NUM];  /**< 24-bit values (LE on air) */
	uint8_t tearing[MF_UL_TEARING_NUM];   /**< CHECK_TEARING_EVENT flags */
	/** One past the last page read. A whole-card read (first_page 0) makes
	 *  pages 0..pages_read-1 valid; a range read from first_page > 0 makes
	 *  pages first_page..pages_read-1 valid (the pages below are zero, not
	 *  read). Loaded from "Pages read" in a file. */
	uint16_t pages_read;
	uint16_t pages_total;                 /**< card size in pages; may exceed MAX_PAGES */
	uint32_t auth_attempts;               /**< failed PWD_AUTH attempts the card counted */
	uint8_t page[CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES][MF_UL_PAGE_SIZE]; /**< page bytes */
};

/** Zero every field, then set the type to MF_UL_TYPE_ORIGIN.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
void mf_ultralight_reset(struct mf_ultralight_data *d);

/** Compare two card models, as Flipper does: the 3A data, type, pages_read,
 *  pages_total, auth_attempts, version, signature, counters, tearing flags
 *  and all MAX_PAGES pages equal.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
bool mf_ultralight_is_equal(const struct mf_ultralight_data *a,
			    const struct mf_ultralight_data *b);

/** Find the type from a GET_VERSION reply: product type, subtype, major and
 *  minor version and the storage size code decide (the Flipper Zero firmware's storage-size
 *  rule); a reply that matches nothing gives MF_UL_TYPE_ORIGIN.
 *  @param version  borrowed; MF_UL_VERSION_SIZE bytes
 *  @return an enum mf_ultralight_type value
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
uint8_t mf_ultralight_type_by_version(const uint8_t version[MF_UL_VERSION_SIZE]);

/** Name a type: the Flipper Zero firmware's device name ("NTAG215", "Mifare Ultralight C"),
 *  the ".nfc" "NTAG/Ultralight type" value.
 *  @param type  enum mf_ultralight_type
 *  @return a static string; NULL for an unknown type
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
const char *mf_ultralight_type_name(uint8_t type);

/** Give the number of pages of a type (the Flipper Zero firmware's table).
 *  @param type  enum mf_ultralight_type
 *  @return the pages; 0 for an unknown type
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
uint16_t mf_ultralight_pages_total(uint8_t type);

/** Give the feature set of a type.
 *  @param type  enum mf_ultralight_type
 *  @return MF_UL_F_* bits; 0 for an unknown type
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
uint32_t mf_ultralight_features(uint8_t type);

/** Give the first configuration page (CFG0) of a type.
 *  @param type  enum mf_ultralight_type
 *  @return the page number; -ENOTSUP the type has none; -EINVAL unknown type
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
int mf_ultralight_config_page(uint8_t type);

/** Read AUTH0 (the first protected page) from the configuration page bytes.
 *  @param d  borrowed
 *  @return the page; 0xFF (nothing protected) if the type has no
 *          configuration page or CFG1 lies beyond MAX_PAGES
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
uint8_t mf_ultralight_auth0(const struct mf_ultralight_data *d);

/** Read the authentication attempt limit. For a type with ACCESS.AUTHLIM
 *  that is its low 3 bits; for Ultralight AES it is a 10-bit field, and the
 *  result is 0xFF if any bit is set (limited) and 0 otherwise.
 *  @param d  borrowed
 *  @return the limit; 0 means unlimited PWD_AUTH attempts, and is also the
 *          result if there is no configuration page
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_ultralight
 */
uint8_t mf_ultralight_authlim(const struct mf_ultralight_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_ULTRALIGHT_H_ */
