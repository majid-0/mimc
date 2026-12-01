/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire.h
 *  MIFARE DESFire card model as a keyless reader sees it (L2 data model,
 *  public): the 4A identity, GET_VERSION, free memory, the PICC and
 *  application key settings and key versions, the application and file
 *  directory, file settings and the data of free-read files. Child of
 *  iso14443_4a. Static, Kconfig-bounded: applications past
 *  MIMC_MF_DESFIRE_MAX_APPS are counted (apps_total), files past
 *  MIMC_MF_DESFIRE_MAX_FILES or over MIMC_MF_DESFIRE_FILE_MAX are counted
 *  (files_skipped). Pure data: every function is thread any and the caller
 *  owns the struct. Card emulation is keyless: an emulated card refuses
 *  every authentication and serves only free-read files. The ".nfc" loader,
 *  the reader, the destructive management mode and the card-emulation filter
 *  are private
 *  (mimc/src/protocols/mf_desfire/). See mimc/src/protocols/mf_desfire/API.md.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_4a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Key slots of an application (Flipper MF_DESFIRE_MAX_KEYS).
 *  @ingroup nfc_proto_mf_desfire
 */
#define MF_DESFIRE_MAX_KEYS 14U
/** Access-right sets of one file (EV2+ files carry several; free-read checks
 *  set 0 and the reader any set, as the Flipper Zero firmware's DESFire poller does).
 *  @ingroup nfc_proto_mf_desfire
 */
#define MF_DESFIRE_ACCESS_RIGHTS_MAX 14U
/** GET_VERSION reply length in bytes: hw 7 + sw 7 + UID 7 + batch 5 + week +
 *  year (Flipper MfDesfireVersion).
 *  @ingroup nfc_proto_mf_desfire
 */
#define MF_DESFIRE_VERSION_SIZE 28U
/** Application id length in bytes.
 *  @ingroup nfc_proto_mf_desfire
 */
#define MF_DESFIRE_APP_ID_SIZE  3U

/** File types (struct mf_desfire_file.type).
 *  @ingroup nfc_proto_mf_desfire
 */
#define MF_DESFIRE_FILE_STANDARD   0x00U /**< standard data file */
#define MF_DESFIRE_FILE_BACKUP     0x01U /**< backup data file */
#define MF_DESFIRE_FILE_VALUE      0x02U /**< value file */
#define MF_DESFIRE_FILE_LINEAR_REC 0x03U /**< linear record file */
#define MF_DESFIRE_FILE_CYCLIC_REC 0x04U /**< cyclic record file */
#define MF_DESFIRE_FILE_TMAC       0x05U /**< transaction MAC file (EV2+) */

/** GET_KEY_SETTINGS (two bytes, Flipper mf_desfire_i.c MfDesfireKeySettingsLayout).
 *  @ingroup nfc_proto_mf_desfire
 */
struct mf_desfire_key_settings {
	bool key_changeable;      /**< byte 0 bit 0 */
	bool free_directory_list; /**< byte 0 bit 1: id listing without auth */
	bool free_create_delete;  /**< byte 0 bit 2 */
	bool config_changeable;   /**< byte 0 bit 3 */
	uint8_t change_key_id;    /**< byte 0 bits 4..7 */
	uint8_t max_keys;         /**< byte 1 bits 0..3 */
	uint8_t flags;            /**< byte 1 bits 4..7 (crypto: 4 3K3DES, 8 AES) */
};

/** One file of an application: its settings and, if free-read and small
 *  enough, its data.
 *  @ingroup nfc_proto_mf_desfire
 */
struct mf_desfire_file {
	uint8_t id;    /**< file number */
	uint8_t type;  /**< MF_DESFIRE_FILE_* */
	uint8_t comm;  /**< communication settings, bits 0..1 (Flipper keeps comm & 03) */
	uint16_t access_rights[MF_DESFIRE_ACCESS_RIGHTS_MAX]; /**< little-endian as sent */
	uint8_t access_rights_len; /**< 1.. MF_DESFIRE_ACCESS_RIGHTS_MAX */
	uint32_t size;             /**< standard / backup: file size in bytes */
	int32_t lo_limit, hi_limit, limited_credit; /**< value file */
	bool limited_credit_enabled; /**< value file: limited credit enabled */
	uint32_t rec_size, rec_max, rec_cur;        /**< record files ("Size", "Max", "Cur") */
	uint8_t tmac_key_option, tmac_key_version;  /**< transaction MAC file */
	uint32_t tmac_counter_limit; /**< transaction MAC file: counter limit */
	uint16_t data_len; /**< bytes in data: 0 = not read (not free-read, or over FILE_MAX) */
	uint8_t data[CONFIG_MIMC_MF_DESFIRE_FILE_MAX]; /**< file data */
};

/** @var mf_desfire_file::hi_limit
 *  Value file: upper limit.
 */
/** @var mf_desfire_file::limited_credit
 *  Value file: limited credit value.
 */
/** @var mf_desfire_file::rec_max
 *  Record files: "Max", the capacity in records.
 */
/** @var mf_desfire_file::rec_cur
 *  Record files: "Cur", the records stored.
 */
/** @var mf_desfire_file::tmac_key_version
 *  Transaction MAC file: key version.
 */
/** @var mf_desfire_file::lo_limit
 *  Value file: lower limit.
 */
/** @var mf_desfire_file::rec_size
 *  Record files: "Size", the record size in bytes.
 */
/** @var mf_desfire_file::tmac_key_option
 *  Transaction MAC file: key option.
 */

/** One application: its key settings, key versions and files.
 *  @ingroup nfc_proto_mf_desfire
 */
struct mf_desfire_app {
	uint8_t id[MF_DESFIRE_APP_ID_SIZE]; /**< application id */
	struct mf_desfire_key_settings ks;  /**< application key settings */
	uint8_t key_versions[MF_DESFIRE_MAX_KEYS]; /**< MIN(ks.max_keys, 14) valid */
	uint8_t file_count;                        /**< files kept (first MAX_FILES) */
	struct mf_desfire_file file[CONFIG_MIMC_MF_DESFIRE_MAX_FILES]; /**< files */
};

/** MIFARE DESFire card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_mf_desfire
 */
struct mf_desfire_data {
	struct iso14443_4a_data iso14443_4a; /**< the 4A identity */
	uint8_t version[MF_DESFIRE_VERSION_SIZE]; /**< GET_VERSION reply */
	bool has_free_memory; /**< GET_FREE_MEMORY answered (EV1+) */
	uint32_t free_memory; /**< free memory in bytes, valid if has_free_memory */
	struct mf_desfire_key_settings master; /**< PICC (master application) key settings */
	uint8_t master_key_versions[MF_DESFIRE_MAX_KEYS]; /**< PICC key versions */
	uint8_t app_count;     /**< applications kept: MIN(apps_total, MAX_APPS) */
	uint8_t apps_total;    /**< applications the card (or file) listed */
	uint8_t files_skipped; /**< files not kept (saturates) */
	/** application ids */
	uint8_t app_ids[CONFIG_MIMC_MF_DESFIRE_MAX_APPS][MF_DESFIRE_APP_ID_SIZE];
	struct mf_desfire_app app[CONFIG_MIMC_MF_DESFIRE_MAX_APPS]; /**< applications kept */
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_desfire
 */
void mf_desfire_reset(struct mf_desfire_data *d);

/** Compare two card models: the 4A parts, version, free memory, key settings
 *  and versions, app ids and apps (files, their settings and their first
 *  data_len bytes) equal. files_skipped and apps_total (counters) are not
 *  compared.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal; false otherwise, and for an app_count above
 *          CONFIG_MIMC_MF_DESFIRE_MAX_APPS (an invalid model is never equal)
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_desfire
 */
bool mf_desfire_is_equal(const struct mf_desfire_data *a, const struct mf_desfire_data *b);

/** Tell whether a reader without a key may read a file: the read nibble (bits
 *  12..15) or the read/write nibble (bits 4..7) is 0xE (free): NXP's
 *  R|W|RW|CAR layout, as the Flipper Zero firmware's DESFire poller reads it. The write
 *  (11..8) and change-access-rights (3..0) nibbles say nothing about reading
 *  (see API.md "Free read").
 *  @param access_rights  one access-right set, as sent (little-endian)
 *  @return true if the set says free read
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_desfire
 */
bool mf_desfire_file_free_read(uint16_t access_rights);

/** Name the card from the hardware version: major version[3], minor [4],
 *  storage [5], product type [1] (Flipper mf_desfire.c get_type_from_version).
 *  @param d  borrowed
 *  @return a static string: "DESFire EV1", "DESFire EV2", "DESFire EV2 XL",
 *          "DESFire EV3", "MIFARE DUOX" (product type 01 with the DUOX major;
 *          any other product type with that major, e.g. an NTAG X DNA, is not
 *          DUOX), "DESFire (MF3ICD40)" or "DESFire (unknown)"
 *  @note Thread: any.
 *  @ingroup nfc_proto_mf_desfire
 */
const char *mf_desfire_type_name(const struct mf_desfire_data *d);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_H_ */
