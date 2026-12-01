/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_cmd.h
 *  Private: DESFire native command codes and status bytes shared by the
 *  reader and the listener (NXP MIFARE DESFire EV1 command set, as Flipper
 *  mf_desfire.h and nxp_native_command.h name them), and the key-settings
 *  and file-settings codecs both sides use. Thread: any.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_CMD_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_CMD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/mf_desfire.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ISO wrapping (F nxp_native_command.c:29-38). */
#define MF_DESFIRE_CLA_WRAP 0x90U
#define MF_DESFIRE_SW1      0x91U

/* Commands. */
#define MF_DESFIRE_CMD_GET_VERSION      0x60U
#define MF_DESFIRE_CMD_GET_FREE_MEMORY  0x6EU
#define MF_DESFIRE_CMD_GET_KEY_SETTINGS 0x45U
#define MF_DESFIRE_CMD_GET_KEY_VERSION  0x64U
#define MF_DESFIRE_CMD_GET_APP_IDS      0x6AU
#define MF_DESFIRE_CMD_SELECT_APP       0x5AU
#define MF_DESFIRE_CMD_AUTH_EV2_FIRST   0x71U
#define MF_DESFIRE_CMD_GET_FILE_IDS     0x6FU
#define MF_DESFIRE_CMD_GET_FILE_SETTINGS 0xF5U
#define MF_DESFIRE_CMD_READ_DATA        0xBDU
#define MF_DESFIRE_CMD_GET_VALUE        0x6CU
#define MF_DESFIRE_CMD_READ_RECORDS     0xBBU
#define MF_DESFIRE_CMD_WRITE_DATA       0x3DU
#define MF_DESFIRE_CMD_WRITE_VALUE      0x0CU
#define MF_DESFIRE_CMD_WRITE_RECORD     0x3BU
#define MF_DESFIRE_CMD_COMMIT           0xC7U
#define MF_DESFIRE_CMD_ABORT            0xA7U
#define MF_DESFIRE_CMD_CREATE_STD       0xCDU
#define MF_DESFIRE_CMD_CREATE_BACKUP    0xCBU
#define MF_DESFIRE_CMD_CREATE_VALUE     0xCCU
#define MF_DESFIRE_CMD_CREATE_LINEAR    0xC1U
#define MF_DESFIRE_CMD_CREATE_CYCLIC    0xC0U
#define MF_DESFIRE_CMD_CHANGE_KEY       0xC4U
#define MF_DESFIRE_CMD_DELETE_APP       0xDAU
#define MF_DESFIRE_CMD_DELETE_FILE      0xDFU
#define MF_DESFIRE_CMD_FORMAT           0xFCU
#define MF_DESFIRE_CMD_ADDITIONAL_FRAME 0xAFU

/* Status bytes (SW2 after 91, or the first byte of a plain reply). */
#define MF_DESFIRE_ST_OK          0x00U
#define MF_DESFIRE_ST_NO_MEMORY   0x0EU
#define MF_DESFIRE_ST_INTEGRITY   0x1EU
#define MF_DESFIRE_ST_ILLEGAL_CMD 0x1CU
#define MF_DESFIRE_ST_NO_SUCH_KEY 0x40U
#define MF_DESFIRE_ST_LENGTH      0x7EU
#define MF_DESFIRE_ST_PERMISSION  0x9DU
#define MF_DESFIRE_ST_PARAMETER   0x9EU
#define MF_DESFIRE_ST_APP_NOT_FOUND 0xA0U
#define MF_DESFIRE_ST_AUTH_DELAY  0xADU
#define MF_DESFIRE_ST_AUTH        0xAEU
#define MF_DESFIRE_ST_MORE        0xAFU
#define MF_DESFIRE_ST_BOUNDARY    0xBEU
#define MF_DESFIRE_ST_FILE_NOT_FOUND 0xF0U

/** Bytes of one EV1 data frame before 91 AF (the PICC's frame buffer). */
#define MF_DESFIRE_FRAME_DATA_MAX 59U
/** GET_APPLICATION_IDS frames carry whole ids: 19 (57 B), as an EV1. */
#define MF_DESFIRE_APP_IDS_FRAME_MAX 57U
/** Longest GET_FILE_SETTINGS reply: header 4, value 13, count 1, 13 sets x 2. */
#define MF_DESFIRE_SETTINGS_MAX 44U

/** The two's-complement int32 a value file's uint32 field holds (Flipper
 *  writes and the card sends the signed limits as uint32). */
int32_t mf_desfire_s32_of(uint32_t v);

/** Two GET_KEY_SETTINGS bytes from @p ks. */
void mf_desfire_ks_encode(const struct mf_desfire_key_settings *ks, uint8_t out[2]);

/** @p ks from two GET_KEY_SETTINGS bytes. */
void mf_desfire_ks_decode(const uint8_t in[2], struct mf_desfire_key_settings *ks);

/** The settings of one file, without its data: what GET_FILE_SETTINGS says
 *  about a file the caller does not store (the write path's target check).
 */
struct mf_desfire_file_info {
	uint8_t type;
	uint8_t comm;
	uint16_t access_rights[MF_DESFIRE_ACCESS_RIGHTS_MAX];
	uint8_t access_rights_len;
	uint32_t size;
	int32_t lo_limit;
	int32_t hi_limit;
	int32_t limited_credit;
	bool limited_credit_enabled;
	uint32_t rec_size;
	uint32_t rec_max;
	uint32_t rec_cur;
	uint8_t tmac_key_option;
	uint8_t tmac_key_version;
	uint32_t tmac_counter_limit;
};

/** GET_FILE_SETTINGS reply into @p info: type, comm (bit 7: more
 *  access-right sets follow the type fields), access rights, the type's
 *  fields; no file data.
 *  @return 0; -ENOTSUP a type this build does not know (type, comm and the
 *          first access-right set are stored, the rest zero); -EBADMSG a
 *          reply that does not parse (@p info unchanged) */
int mf_desfire_settings_decode_info(const uint8_t *in, size_t n,
				    struct mf_desfire_file_info *info);

/** GET_FILE_SETTINGS reply (Flipper mf_desfire_i.c:164-293): as
 *  mf_desfire_settings_decode_info, assigned into @p f field by field: @p f's
 *  data is never read, copied or written.
 *  @return as mf_desfire_settings_decode_info */
int mf_desfire_settings_decode(const uint8_t *in, size_t n, struct mf_desfire_file *f);

/** Bytes of a transaction MAC file's counter limit: 4 with an AES key
 *  option (bit 1), 2 with LRP (Flipper mf_desfire_i.c:241-249). */
size_t mf_desfire_tmac_limit_size(uint8_t key_option);

/** The GET_FILE_SETTINGS reply for @p f into @p out
 *  (MF_DESFIRE_SETTINGS_MAX bytes). @return its length */
size_t mf_desfire_settings_encode(const struct mf_desfire_file *f, uint8_t *out);

/** A reader without a key may read @p f: some access-right set is
 *  free-read (mf_desfire_file_free_read; Flipper checks every set). */
bool mf_desfire_file_readable(const struct mf_desfire_file *f);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_CMD_H_ */
