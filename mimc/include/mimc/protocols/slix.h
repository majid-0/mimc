/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file slix.h
 *  NXP SLIX family card model (ICODE SLIX, SLIX-S, SLIX-L, SLIX2): an
 *  ISO/IEC 15693-3 model plus the NXP additions the replay needs (passwords,
 *  signature bytes, privacy mode, protection pointer) (L2 data model,
 *  public). Child of ISO15693-3. Every function is thread any and the caller
 *  owns the struct. Read and replay only: the signature is stored and never
 *  verified, and the reader never sends a password. The ".nfc" loader, the
 *  reader and the listener are private (mimc/src/protocols/slix/).
 *  See mimc/src/protocols/slix/API.md.
 */

#ifndef MIMC_PROTOCOLS_SLIX_H_
#define MIMC_PROTOCOLS_SLIX_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso15693_3.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Length of one password in bytes.
 *  @ingroup nfc_proto_slix
 */
#define SLIX_PASSWORD_LEN  4U
/** Length of the stored signature in bytes.
 *  @ingroup nfc_proto_slix
 */
#define SLIX_SIGNATURE_LEN 32U

/** slix_data.capabilities values (the listener's password rule).
 *  @ingroup nfc_proto_slix
 */
#define SLIX_CAP_DEFAULT    0U /**< the password must equal the stored one */
#define SLIX_CAP_ACCEPT_ALL 1U /**< any password is accepted */

/** NXP custom commands (manufacturer code 04) the replay knows.
 *  @ingroup nfc_proto_slix
 */
#define SLIX_CMD_GET_NXP_SYSTEM_INFO 0xABU /**< GET NXP SYSTEM INFORMATION */
#define SLIX_CMD_GET_RANDOM_NUMBER   0xB2U /**< GET RANDOM NUMBER */
#define SLIX_CMD_SET_PASSWORD        0xB3U /**< SET PASSWORD */
#define SLIX_CMD_ENABLE_PRIVACY      0xBAU /**< ENABLE PRIVACY */
#define SLIX_CMD_READ_SIGNATURE      0xBDU /**< READ SIGNATURE */

/** Family member, derived from the UID by slix_type_of().
 *  @ingroup nfc_proto_slix
 */
enum slix_type {
	SLIX_TYPE_SLIX,    /**< ICODE SLIX */
	SLIX_TYPE_SLIX_S,  /**< ICODE SLIX-S */
	SLIX_TYPE_SLIX_L,  /**< ICODE SLIX-L */
	SLIX_TYPE_SLIX2,   /**< ICODE SLIX2 */
	SLIX_TYPE_UNKNOWN, /**< not an NXP SLIX UID */
};

/** Password kinds; kind k travels as the identifier bit (1 << k).
 *  @ingroup nfc_proto_slix
 */
enum slix_password {
	SLIX_PWD_READ,    /**< read password */
	SLIX_PWD_WRITE,   /**< write password */
	SLIX_PWD_PRIVACY, /**< privacy password */
	SLIX_PWD_DESTROY, /**< destroy password */
	SLIX_PWD_EAS,     /**< EAS password */
	SLIX_PWD_COUNT,   /**< number of kinds (array size, not a kind) */
};

/** SLIX card model. Caller-owned; no heap.
 *  @ingroup nfc_proto_slix
 */
struct slix_data {
	struct iso15693_3_data iso15693_3;             /**< the ISO15693-3 model (UID, blocks) */
	uint8_t capabilities;                          /**< SLIX_CAP_* */
	/** Password values in file order (the bytes of the "Password ..." lines).
	 *  Only the listener and the file use them; they are never logged. */
	uint8_t password[SLIX_PWD_COUNT][SLIX_PASSWORD_LEN];
	/** Bit k set: password k came from a file (the others hold the type
	 *  default and are not written back). */
	uint8_t password_set;
	uint8_t signature[SLIX_SIGNATURE_LEN];         /**< stored, never verified */
	bool has_signature;                            /**< signature holds card data */
	bool privacy;                                  /**< the card is in privacy mode */
	uint8_t protection_pointer;                    /**< SLIX2: first block of the high area */
	uint8_t protection_condition;                  /**< SLIX2: ISO15693_3_PROT_* bits */
	bool lock_eas;                                 /**< EAS/AFI locked */
	bool lock_ppl;                                 /**< SLIX2: protection pointer locked */
};

/** Find the family member a model UID belongs to: UID byte 1 is 04 (NXP),
 *  then the IC type (byte 2) and bits 4..3 of byte 3 decide.
 *  @param uid  borrowed; ISO15693_3_UID_LEN bytes, model order (E0 first)
 *  @return the type; SLIX_TYPE_UNKNOWN if it is not an NXP SLIX UID
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
enum slix_type slix_type_of(const uint8_t uid[ISO15693_3_UID_LEN]);

/** Name a type.
 *  @param t  type
 *  @return a static string: "SLIX", "SLIX-S", "SLIX-L" or "SLIX2"; NULL for
 *          SLIX_TYPE_UNKNOWN or a value out of range
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
const char *slix_type_name(enum slix_type t);

/** Find the type of a model: slix_type_of() of its UID.
 *  @param d  borrowed
 *  @return the type
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
enum slix_type slix_data_type(const struct slix_data *d);

/** Tell whether a type has password kind @p k (SLIX: EAS; SLIX-S and SLIX2:
 *  all five; SLIX-L: privacy, destroy, EAS).
 *  @param t  type
 *  @param k  password kind
 *  @return true if the type has it; false for SLIX_TYPE_UNKNOWN or a kind out
 *          of range
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
bool slix_type_has_password(enum slix_type t, enum slix_password k);

/** Tell whether a type can hold a signature (READ SIGNATURE): SLIX-S and SLIX2.
 *  @param t  type
 *  @return true if it can
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
bool slix_type_has_signature(enum slix_type t);

/** Zero the model, set the capabilities to SLIX_CAP_DEFAULT and the
 *  passwords to a type-less default (READ, WRITE, EAS 00000000; PRIVACY,
 *  DESTROY 0F0F0F0F); password_set is 0.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
void slix_reset(struct slix_data *d);

/** Compare two card models: every field equal (the ISO15693-3 part by
 *  iso15693_3_is_equal()).
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_slix
 */
bool slix_is_equal(const struct slix_data *a, const struct slix_data *b);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_SLIX_H_ */
