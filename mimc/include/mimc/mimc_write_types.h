/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_write_types.h
 *  Why a write was refused or failed: the one writer type the protocol layer (L2) reports.
 *
 *  Split from mimc_writer.h (L3) so protocols include no L3 header. The enum is
 *  append-only. See mimc/src/l3/API.md.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_WRITE_TYPES_H_
#define MIMC_NFC_WRITE_TYPES_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Why a write was refused or failed (struct mimc_write_report.reason).
 *  @ingroup nfc_api_session
 */
enum mimc_write_reason {
	MIMC_WRITE_R_NONE = 0,              /**< written and verified */
	MIMC_WRITE_R_UID_MISMATCH = 1,      /**< -EPERM: another UID, card not blank */
	MIMC_WRITE_R_TYPE_MISMATCH = 2,     /**< -ENODEV: another type or protocol */
	MIMC_WRITE_R_LOCKED = 3,            /**< -EACCES: lock bits set, or a unit NAKed */
	MIMC_WRITE_R_PASSWORD_NEEDED = 4,   /**< -EACCES: protected, no saved password */
	MIMC_WRITE_R_PASSWORD_REJECTED = 5, /**< -EACCES: the password was refused */
	MIMC_WRITE_R_READ_ONLY = 6,         /**< -EROFS: the card says read-only */
	MIMC_WRITE_R_TOO_LARGE = 7,         /**< -EFBIG: the message does not fit */
	MIMC_WRITE_R_NOT_FORMATTED = 8,     /**< -ENOTSUP: no NDEF application */
	MIMC_WRITE_R_UNSUPPORTED = 9,       /**< -ENOTSUP: protocol or type not writable */
	MIMC_WRITE_R_PARTIAL_FILE = 10,     /**< -ENODATA: the file was not read whole */
	MIMC_WRITE_R_ANOTHER_CARD = 11,     /**< -ENODEV: another UID after a field cycle */
	MIMC_WRITE_R_CARD_LOST = 12,        /**< -ETIMEDOUT: max_resets cycles, no card */
	MIMC_WRITE_R_VERIFY = 13,           /**< -EIO: the read-back differs */
	MIMC_WRITE_R_NO_KEY = 14,           /**< -EACCES: no saved key opens a sector */
	MIMC_WRITE_R_KEY_REJECTED = 15,     /**< -EACCES: the card refused the key */
	MIMC_WRITE_R_INTEGRITY = 16,        /**< -EBADMSG: a MAC or frame did not verify */
	MIMC_WRITE_R_COMMIT = 17            /**< -EIO: commit did not complete */
};

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_WRITE_TYPES_H_ */
