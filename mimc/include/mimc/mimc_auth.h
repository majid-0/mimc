/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_auth.h
 *  Credentials for one read (L3, application API).
 *
 *  The app looks them up (keys module) and passes them to mimc_poller_start(), which
 *  copies them. Tag safety: at most one Ultralight password and one Ultralight C key,
 *  so a read sends at most one PWD_AUTH. Classic, DESFire, Plus and Ultralight AES keys
 *  are the user's saved keys only (for a Classic read, with
 *  CONFIG_MIMC_KEYS_CLASSIC_FACTORY, also the published factory keys after them), at most
 *  CONFIG_MIMC_MF_CLASSIC_KEYS_MAX,
 *  CONFIG_MIMC_MF_DESFIRE_KEYS_MAX and CONFIG_MIMC_MF_PLUS_KEYS_MAX per read, plus
 *  one Ultralight AES key. The types are plain data, usable from any thread.
 *
 *  @ingroup nfc_api_session
 */

#ifndef MIMC_NFC_AUTH_H_
#define MIMC_NFC_AUTH_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes of one DESFire key: 3K3DES room. AES-128 uses the first 16.
 *  @ingroup nfc_api_session
 */
#define MIMC_DESFIRE_KEY_MAX 24U

/** Bytes of one MIFARE Plus SL3 sector key (AES-128).
 *  @ingroup nfc_api_session
 */
#define MIMC_MFP_KEY_MAX 16U

/** Bytes of the MIFARE Ultralight AES DataProtKey.
 *  @ingroup nfc_api_session
 */
#define MIMC_UL_AES_KEY_LEN 16U

/** One MIFARE Plus SL3 sector key: the AES key and the card's key block it
 *  belongs to (0x4000 + sector * 2 + key type, at most 0x404F: 40 sectors).
 *  A read uses each row only on its own sector, once.
 *  @ingroup nfc_api_session
 */
struct mimc_mfp_key {
	uint8_t key[MIMC_MFP_KEY_MAX]; /**< AES-128 key, MIMC_MFP_KEY_MAX bytes */
	uint16_t block;   /**< key block, 0x4000..0x404F for sector keys */
	uint8_t uid[10];  /**< card UID this key is scoped to */
	uint8_t uid_len;  /**< 0 = every card */
};

/** Highest DESFire key number (the slot in the application's key set).
 *  @ingroup nfc_api_session
 */
#define MIMC_DESFIRE_KEY_NO_MAX 13U

/** Key types this build parses ("type=..." in a keys-file entry).
 *  @ingroup nfc_api_session
 */
#define MIMC_DESFIRE_KEY_TYPE_AES    0U /**< AES-128 (EV2 0x71, 16 B) */
#define MIMC_DESFIRE_KEY_TYPE_2K3DES 1U /**< EV1 0x0A, 16 B */
#define MIMC_DESFIRE_KEY_TYPE_3K3DES 2U /**< EV1 0x1A, 24 B */

/** One DESFire application key. A read keeps only the keys it may use: the
 *  lookup returns the rows scoped to the card first, then the unscoped ones
 *  (mimc_keys_lookup_desfire). Zero after a wipe.
 *  @ingroup nfc_api_session
 */
struct mimc_desfire_key {
	uint8_t aid[3];   /**< application id, 3 B */
	uint8_t key_no;   /**< 0..MIMC_DESFIRE_KEY_NO_MAX */
	uint8_t type;     /**< NFC_DESFIRE_KEY_TYPE_* */
	uint8_t len;      /**< key bytes used (16 AES/2K3DES, 24 3K3DES) */
	uint8_t key[MIMC_DESFIRE_KEY_MAX]; /**< key bytes, the first @c len used */
	uint8_t uid[10];  /**< card UID this key is scoped to */
	uint8_t uid_len;  /**< 0 = every card */
};

/** The credentials of one read, copied by mimc_poller_start().
 *
 *  Every pointer is borrowed and may be NULL; a key count above 0 with a NULL array is
 *  -EINVAL at start. The key bytes are copied, so the caller's buffers need not outlive
 *  mimc_poller_start().
 *  @ingroup nfc_api_session
 */
struct mimc_auth {
	const uint8_t *ul_pwd;  /**< Ultralight/NTAG PWD_AUTH password, 4 B, or NULL */
	const uint8_t *ulc_key; /**< Ultralight C 3DES key, 16 B, or NULL */
	/** MIFARE Classic keys, 6 B each, @c classic_key_count of them, or NULL (the
	 *  UID's own keys first: mimc_keys_lookup_classic). Borrowed; mimc_poller_start
	 *  copies up to CONFIG_MIMC_MF_CLASSIC_KEYS_MAX and returns -E2BIG for more
	 *  (nothing started, the device untouched). A key is tried only on this read. */
	const uint8_t (*classic_keys)[6];
	uint8_t classic_key_count; /**< rows in @c classic_keys */
	/** DESFire application keys, @c desfire_key_count of them, or NULL. The
	 *  UID's own rows first, then the unscoped ones (mimc_keys_lookup_desfire).
	 *  Borrowed; mimc_poller_start copies up to
	 *  CONFIG_MIMC_MF_DESFIRE_KEYS_MAX and returns -E2BIG for more (nothing
	 *  started, the device untouched). A key is tried only on this read. */
	const struct mimc_desfire_key *desfire_keys;
	uint8_t desfire_key_count; /**< rows in @c desfire_keys */
	/** MIFARE Plus SL3 sector keys, @c mfp_key_count of them, or NULL. The
	 *  UID's own rows first, then the unscoped ones (mimc_keys_lookup_mfp).
	 *  Borrowed; mimc_poller_start copies up to
	 *  CONFIG_MIMC_MF_PLUS_KEYS_MAX and returns -E2BIG for more. */
	const struct mimc_mfp_key *mfp_keys;
	uint8_t mfp_key_count; /**< rows in @c mfp_keys */
	/** MIFARE Ultralight AES DataProtKey, 16 B, or NULL. One attempt; the
	 *  key number is always 0 (DataProtKey). Borrowed; mimc_poller_start
	 *  copies it. */
	const uint8_t *ul_aes_key;
};

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_AUTH_H_ */
