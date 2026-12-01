/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_admin.h
 *  The types of the destructive MIFARE DESFire management session.
 *
 *  Operation, reason, request, typed confirmation, report and event. The functions are
 *  in mimc_desfire_admin.h (L3). Split out so the DESFire protocol includes no L3
 *  header. The enums are append-only.
 *  See mimc/src/protocols/mf_desfire/API.md.
 *
 *  @ingroup nfc_proto_mf_desfire
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_ADMIN_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_ADMIN_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_types.h>
#include <mimc/protocols/mf_desfire.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Longest UID a confirmation names, in bytes (ISO/IEC 14443-3).
 *  @ingroup nfc_proto_mf_desfire
 */
#define MIMC_DESFIRE_ADMIN_UID_MAX 10U

/** The operation a request names (append-only).
 *  @ingroup nfc_proto_mf_desfire
 */
enum mimc_desfire_admin_op {
	MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY = 0, /**< change the key used to authenticate */
	MIMC_DESFIRE_ADMIN_OP_DELETE_FILE = 1, /**< delete one file of an application */
	MIMC_DESFIRE_ADMIN_OP_DELETE_APP = 2,  /**< delete one application */
	MIMC_DESFIRE_ADMIN_OP_FORMAT = 3       /**< format the card (all applications) */
};

/** Why a destructive operation was refused or failed (append-only).
 *  @ingroup nfc_proto_mf_desfire
 */
enum mimc_desfire_admin_reason {
	MIMC_DESFIRE_ADMIN_R_NONE = 0,           /**< acknowledged, the operation is done */
	MIMC_DESFIRE_ADMIN_R_UNCONFIRMED = 1,    /**< -EPERM: no typed confirmation */
	MIMC_DESFIRE_ADMIN_R_UID_MISMATCH = 2,   /**< -EPERM: another card than the confirmed UID */
	MIMC_DESFIRE_ADMIN_R_SOURCE_MISMATCH = 3,/**< -ENODEV: saved card and field card differ */
	MIMC_DESFIRE_ADMIN_R_PARTIAL = 4,        /**< -ENODATA: the saved card is a partial read */
	MIMC_DESFIRE_ADMIN_R_NO_KEY = 5,         /**< -EACCES: no stored key for the operation */
	MIMC_DESFIRE_ADMIN_R_KEY_REJECTED = 6,   /**< -EACCES: the card refused the stored key */
	MIMC_DESFIRE_ADMIN_R_UNSUPPORTED = 7,    /**< -ENOTSUP: key type or operation unsupported */
	MIMC_DESFIRE_ADMIN_R_CARD_LOST = 8,      /**< -ETIMEDOUT/-EIO: no answer; see report.sent */
	MIMC_DESFIRE_ADMIN_R_INTEGRITY = 9,      /**< -EBADMSG: a MAC or reply did not verify */
	MIMC_DESFIRE_ADMIN_R_REFUSED = 10        /**< -EACCES: the card refused the command */
};

/** One operation. Zero it, then fill the fields of its @c op.
 *  @ingroup nfc_proto_mf_desfire
 */
struct mimc_desfire_admin_request {
	uint8_t op;                          /**< enum mimc_desfire_admin_op */
	uint8_t aid[MF_DESFIRE_APP_ID_SIZE]; /**< target application; 00 00 00 is the PICC */
	uint8_t file_id;                     /**< DELETE_FILE: the file */
	/** CHANGE_KEY: the key number to change and authenticate with. The other
	 *  operations always use key 0.
	 */
	uint8_t key_no;
	uint8_t new_key_type; /**< CHANGE_KEY: NFC_DESFIRE_KEY_TYPE_* */
	/** CHANGE_KEY: the new key version. AES uses it as its version byte; a
	 *  2K3DES/3K3DES key carries its version in the key's low bits and this
	 *  must equal them.
	 */
	uint8_t new_key_version;
	uint8_t new_key_len; /**< CHANGE_KEY: 16 (AES/2K3DES) or 24 (3K3DES) */
	uint8_t new_key[MIMC_DESFIRE_KEY_MAX]; /**< CHANGE_KEY: the new key bytes */
};

/** The typed `yes <UID> <operation>` token, as the app read it, with the target the user
 *  confirmed: the application of every operation but FORMAT, the file of DELETE_FILE and the
 *  key number of CHANGE_KEY must equal the request's (a number the operation does not use is
 *  not compared).
 *  @ingroup nfc_proto_mf_desfire
 */
struct mimc_desfire_admin_confirm {
	bool accepted; /**< true only after the user typed the token */
	uint8_t uid[MIMC_DESFIRE_ADMIN_UID_MAX]; /**< the UID the user typed */
	uint8_t uid_len; /**< 4, 7 or 10; 0 is unconfirmed */
	uint8_t op;      /**< enum mimc_desfire_admin_op the user named */
	uint8_t aid[MF_DESFIRE_APP_ID_SIZE]; /**< the application the user confirmed */
	uint8_t file_id; /**< DELETE_FILE: the file the user confirmed */
	uint8_t key_no;  /**< CHANGE_KEY: the key number the user confirmed */
};

/** What the session did: the only input the app prints from. Holds no key.
 *  @ingroup nfc_proto_mf_desfire
 */
struct mimc_desfire_admin_report {
	uint8_t op;   /**< enum mimc_desfire_admin_op */
	uint8_t reason; /**< enum mimc_desfire_admin_reason */
	uint8_t aid[MF_DESFIRE_APP_ID_SIZE]; /**< target application, 3 bytes */
	uint8_t file_id;       /**< DELETE_FILE */
	uint8_t key_no;        /**< CHANGE_KEY */
	uint8_t new_key_type;  /**< CHANGE_KEY */
	uint8_t new_key_version; /**< CHANGE_KEY (AES) */
	/** The destructive command was sent. With @c done false the card may or
	 *  may not have executed it (the answer was lost).
	 */
	bool sent;
	/** The card acknowledged the command: what @c op names happened. */
	bool done;
	/** The authentication was invalidated by the command (CHANGE_KEY,
	 *  FORMAT): the session ends without another exchange.
	 */
	bool session_ended;
	uint8_t uid[MIMC_DESFIRE_ADMIN_UID_MAX]; /**< the activated card */
	uint8_t uid_len; /**< bytes of uid in use: 4, 7 or 10 */
};

/** What an admin callback is told.
 *  @ingroup nfc_proto_mf_desfire
 */
enum mimc_desfire_admin_event_type {
	/** The card acknowledged the destructive command. */
	MIMC_DESFIRE_ADMIN_EV_SUCCESS,
	/** Refused or failed; err and report.reason say why. */
	MIMC_DESFIRE_ADMIN_EV_FAILED,
	/** mimc_desfire_admin_stop() before the end, or a radio error. */
	MIMC_DESFIRE_ADMIN_EV_ABORTED
};

/** One event of an admin session, passed to mimc_desfire_admin_cb.
 *  @ingroup nfc_proto_mf_desfire
 */
struct mimc_desfire_admin_event {
	enum mimc_desfire_admin_event_type type; /**< which event this is */
	int err;                          /**< FAILED: negative errno; 0 otherwise */
	struct mimc_desfire_admin_report report; /**< every event carries it */
};

/** Session callback of a DESFire admin session.
 *
 *  A session delivers exactly one event, its last, and ends whatever the callback
 *  returns (return MIMC_STEP_STOP). It must not call mimc_desfire_admin_stop() (-EDEADLK).
 *
 *  @param ev   borrowed, valid during the call
 *  @param ctx  the ctx given to mimc_desfire_admin_start()
 *  @return MIMC_STEP_STOP
 *  @note Thread: worker only.
 *  @ingroup nfc_proto_mf_desfire
 */
typedef enum mimc_step (*mimc_desfire_admin_cb)(const struct mimc_desfire_admin_event *ev,
						 void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_ADMIN_H_ */
