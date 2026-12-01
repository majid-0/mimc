/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_keys.h
 *  The keys file (L3b): the saved keys the app looks up before a read.
 *
 *  Ultralight passwords, Ultralight C keys, Classic keys, DESFire keys, MIFARE Plus keys
 *  and Ultralight AES keys. A text file, one entry per line:
 *  @code
 *  # comment
 *  ulpwd 11223344 [uid hex]        4-byte NTAG/Ultralight password
 *  ulc   <32 hex> [uid hex]        16-byte Ultralight C key
 *  classic A0A1A2A3A4A5 [uid hex]  6-byte Classic key (tried only on a card it is scoped to,
 *                                  or on any card when unscoped)
 *  desfire <32|48 hex> app=<6 hex> key=<0..13> type=<aes|2k3des|3k3des> [uid=<hex>]
 *                                  DESFire application key: AES-128/2K3DES (16 B)
 *                                  or 3K3DES (24 B)
 *  mfp <32 hex> block=<4 hex> [uid=<hex>]
 *                                  AES-128 MIFARE Plus SL3 sector key
 *                                  (block 0x4000..0x404F)
 *  ulaes <32 hex> [uid hex]        AES-128 Ultralight AES DataProtKey
 *  @endcode
 *  A '#' token after the entry starts a trailing comment ("ulpwd 11223344 # office").
 *  Hex is case-insensitive; a UID is 4, 7 or 10 bytes (8, 14 or 20 digits).
 *  Calls block on the shared storage lock: they return -EDEADLK on a
 *  worker and when called back from a keys callback. Not for ISRs.
 *  See mimc/src/keys/API.md.
 *
 *  @ingroup nfc_api_keys
 */

#ifndef MIMC_NFC_KEYS_H_
#define MIMC_NFC_KEYS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes of one Classic key.
 *  @ingroup nfc_api_keys
 */
#define MIMC_KEYS_CLASSIC_LEN 6U

/** Entry kinds (mimc_keys_add(), mimc_keys_list()).
 *  @ingroup nfc_api_keys
 *  @{
 */
#define MIMC_KEY_KIND_ULPWD   ((uint8_t)0U) /**< "ulpwd <8 hex> [uid]" */
#define MIMC_KEY_KIND_ULC     ((uint8_t)1U) /**< "ulc <32 hex> [uid]" */
/** "classic <12 hex> [uid]": mimc_keys_lookup_classic */
#define MIMC_KEY_KIND_CLASSIC ((uint8_t)2U)
/** "desfire <32|48 hex> app=<6 hex> key=<0..13> type=<aes|2k3des|3k3des> [uid=<hex>]":
 *  mimc_keys_lookup_desfire / mimc_keys_add_desfire */
#define MIMC_KEY_KIND_DESFIRE ((uint8_t)3U)
/** "mfp <32 hex> block=<4 hex> [uid=<hex>]":
 *  mimc_keys_lookup_mfp / mimc_keys_add_mfp */
#define MIMC_KEY_KIND_MFP ((uint8_t)4U)
/** "ulaes <32 hex> [uid]": mimc_keys_lookup_ul_aes */
#define MIMC_KEY_KIND_UL_AES ((uint8_t)5U)
/** @} */

/** Look up the credentials for one card.
 *
 *  At most ONE ulpwd and ONE ulc are returned (a read sends at most one PWD_AUTH): per
 *  kind the first entry scoped to @p uid, else the first unscoped entry. A missing keys
 *  file means no keys. Reads the file on the caller's thread.
 *
 *  @param uid       borrowed, @p uid_len bytes; NULL with @p uid_len 0 for unscoped keys only
 *  @param uid_len   4, 7 or 10 (bytes); 0 with a NULL @p uid
 *  @param out       caller-owned, filled; points into @p pwd_buf / @p key_buf
 *  @param pwd_buf   caller-owned, filled, 4 bytes
 *  @param key_buf   caller-owned, filled, 16 bytes
 *  @return 0 (@p out filled; a field is NULL when there is no key);
 *          -EINVAL NULL @p out / buffers, or @p uid_len not 4, 7 or 10 (0 with a
 *          NULL @p uid = unscoped keys only); -EBADMSG a malformed line (see
 *          mimc_keys_error_line()); -EDEADLK worker or re-entry; storage errors.
 *          On any error @p out has every key field NULL / 0 and @p pwd_buf /
 *          @p key_buf are zeroed (no key leaks from before the failure). DESFire,
 *          MFP and UL AES lines are parsed but never picked: they come from
 *          mimc_keys_lookup_desfire / mimc_keys_lookup_mfp /
 *          mimc_keys_lookup_ul_aes.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_lookup(const uint8_t *uid, size_t uid_len, struct mimc_auth *out, uint8_t pwd_buf[4],
		    uint8_t key_buf[16]);

/** Look up the Classic keys for one card.
 *
 *  The entries scoped to @p uid first, in file order, then the unscoped ones, each key
 *  once, at most @p limit. Entries scoped to another UID never appear. A missing file or no
 *  classic entry gives *@p n = 0. Reads the file on the caller's thread.
 *
 *  @param uid      borrowed, @p uid_len bytes; NULL with @p uid_len 0 for unscoped keys only
 *  @param uid_len  4, 7 or 10 (bytes); 0 with a NULL @p uid
 *  @param keys     caller-owned, filled; @p limit rows of MIMC_KEYS_CLASSIC_LEN bytes
 *  @param limit    rows in @p keys
 *  @param n        caller-owned, filled: keys found
 *  @return 0 (the first *@p n rows of @p keys are filled); -EINVAL NULL
 *          @p keys / @p n, @p limit 0, or @p uid_len not 4, 7 or 10 (0 with a NULL
 *          @p uid = unscoped keys only); -EBADMSG a malformed line (see
 *          mimc_keys_error_line()); -EDEADLK worker or re-entry; storage errors.
 *          On any error *@p n is 0 and @p keys is zeroed (no key leaks).
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_lookup_classic(const uint8_t *uid, size_t uid_len, uint8_t keys[][MIMC_KEYS_CLASSIC_LEN],
			    size_t limit, size_t *n);

/** Look up the DESFire keys for one card.
 *
 *  The entries scoped to @p uid first, in file order, then the unscoped ones, skipping an
 *  unscoped entry whose (application, key number) the scoped pass already returned. Every
 *  key is returned once; at most @p limit rows. Entries scoped to another UID never appear.
 *  A missing file or no desfire entry gives *@p n = 0. Reads the file on the caller's thread.
 *
 *  @param uid      borrowed, @p uid_len bytes; NULL with @p uid_len 0 for unscoped keys only
 *  @param uid_len  4, 7 or 10 (bytes); 0 with a NULL @p uid
 *  @param keys     caller-owned, filled; @p limit rows
 *  @param limit    rows in @p keys
 *  @param n        caller-owned, filled: keys found
 *  @return 0 (the first *@p n rows of @p keys are filled); -EINVAL NULL
 *          @p keys / @p n, @p limit 0, or @p uid_len not 4, 7 or 10 (0 with a
 *          NULL @p uid = unscoped keys only); -ENOTUNIQ two entries of equal
 *          specificity for one (application, key number) (the file names two
 *          possible keys, so no auth is safe); -E2BIG more matching keys than
 *          @p limit; -EBADMSG a malformed line (see mimc_keys_error_line());
 *          -EDEADLK worker or re-entry; storage errors. On any error *@p n is
 *          0 and @p keys is zeroed (no key leaks and nothing to try).
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_lookup_desfire(const uint8_t *uid, size_t uid_len, struct mimc_desfire_key *keys,
			    size_t limit, size_t *n);

/** Look up the MIFARE Plus SL3 keys for one card.
 *
 *  The entries scoped to @p uid first, in file order, then the unscoped ones, skipping an
 *  unscoped entry whose key block the scoped pass already returned. At most @p limit rows.
 *  A card is sent one authentication per row only, on that row's own sector; a missing file
 *  or no mfp entry gives *@p n = 0.
 *
 *  @param uid      borrowed, @p uid_len bytes; NULL with @p uid_len 0 for unscoped keys only
 *  @param uid_len  4, 7 or 10 (bytes); 0 with a NULL @p uid
 *  @param keys     caller-owned, filled; @p limit rows
 *  @param limit    rows in @p keys
 *  @param n        caller-owned, filled: keys found
 *  @return 0; -EINVAL NULL @p keys / @p n, @p limit 0, or @p uid_len not
 *          4/7/10 (0 with a NULL @p uid = unscoped only); -ENOTUNIQ two
 *          entries of equal specificity for one key block; -E2BIG more than
 *          @p limit; -EBADMSG malformed line (see mimc_keys_error_line());
 *          -EDEADLK; storage errors. On error *@p n is 0 and @p keys is zeroed.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_lookup_mfp(const uint8_t *uid, size_t uid_len, struct mimc_mfp_key *keys,
			size_t limit, size_t *n);

/** Look up the one Ultralight AES DataProtKey for one card.
 *
 *  The first entry scoped to @p uid, else the first unscoped entry. At most one attempt is
 *  ever sent (AUTH_LIM).
 *
 *  @param uid      borrowed, @p uid_len bytes; NULL with @p uid_len 0 for unscoped keys only
 *  @param uid_len  4, 7 or 10 (bytes); 0 with a NULL @p uid
 *  @param key      caller-owned, filled, 16 bytes
 *  @return 0 (key filled); -ENOENT no key or no file; -EINVAL NULL @p key, or
 *          @p uid_len not 4/7/10 (0 with a NULL @p uid = unscoped only);
 *          -EBADMSG malformed line (see mimc_keys_error_line()); -EDEADLK;
 *          storage errors (on any error @p key is zeroed).
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_lookup_ul_aes(const uint8_t *uid, size_t uid_len, uint8_t key[16]);

/** Append a MIFARE Plus SL3 key.
 *
 *  @p attrs holds the attributes of one entry line, in any order and separated by blanks:
 *  "block=<4 hex> [uid=<8|14|20 hex>]". block is required and is the card's key block
 *  (0x4000 + sector * 2 + key type). The written line is canonical (key second, then block,
 *  uid; hex upper-case), so a trailing comment of @p attrs is dropped. The file is rewritten
 *  atomically (created if missing).
 *
 *  @param hex    borrowed, NUL-terminated, 32 digits
 *  @param attrs  borrowed, NUL-terminated
 *  @return 0; -EINVAL a NULL or non-32-digit @p hex, or a missing, duplicated
 *          or out-of-range block/uid; -ENOSPC; -EBADMSG; -EDEADLK; storage
 *          errors. On any error the old file is unchanged.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_add_mfp(const char *hex, const char *attrs);

/** Append an entry; the file is rewritten atomically (created if missing).
 *
 *  DESFire entries are mimc_keys_add_desfire and MFP entries mimc_keys_add_mfp; this call
 *  refuses both kinds (they name attributes, not one optional UID).
 *
 *  @param kind     MIMC_KEY_KIND_ULPWD, _ULC, _CLASSIC or _UL_AES
 *  @param hex      borrowed, NUL-terminated
 *  @param uid_hex  borrowed, NUL-terminated; NULL or "" = unscoped
 *  @return 0; -EINVAL bad kind, or hex digits/length wrong for the kind or UID;
 *          -ENOSPC no room; -EDEADLK; storage errors. On any error the old file is
 *          unchanged. A line of the old file too long to read is dropped (logged);
 *          -EBADMSG a line holding a NUL byte.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_add(uint8_t kind, const char *hex, const char *uid_hex);

/** Append a DESFire key.
 *
 *  @p attrs holds the attributes of one entry line, in any order and separated by blanks:
 *  "app=<6 hex> key=<0..13> type=<aes|2k3des|3k3des> [uid=<8|14|20 hex>]". app, key and
 *  type are required. @p hex is 32 digits for AES-128/2K3DES and 48 for 3K3DES; a type that
 *  does not match the key length is refused. The written line is canonical (key second, then
 *  app, key, type, uid; hex upper-case), so a trailing comment of @p attrs is dropped. The
 *  file is rewritten atomically (created if missing).
 *
 *  @param hex    borrowed, NUL-terminated
 *  @param attrs  borrowed, NUL-terminated
 *  @return 0; -EINVAL a NULL or wrong-length @p hex, or a missing, duplicated
 *          or out-of-range attribute; -ENOSPC; -EDEADLK; storage errors. On any error
 *          the old file is unchanged. A line of the old file too long to read is
 *          dropped (logged); -EBADMSG a line holding a NUL byte.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_add_desfire(const char *hex, const char *attrs);

/** Remove the entry at @p index.
 *
 *  0-based among entry lines; comments and blank lines are not counted, a malformed entry
 *  line is. Atomic rewrite; removing the last entry leaves no keys. A line too long to read
 *  is dropped by the rewrite (logged with its number) and is not counted.
 *
 *  @param index  0-based entry index
 *  @return 0; -ENOENT @p index out of range or no file; -EBADMSG a line holding a NUL byte;
 *          -EDEADLK; storage errors. The old file is unchanged on error.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_remove(uint32_t index);

/** Remove every line of the keys file.
 *
 *  The file is not read first, so a file that a lookup, a list, an add or a remove refuses is
 *  cleared too. The module's line buffer is wiped. A missing file is cleared already.
 *
 *  @return 0; -EDEADLK; storage errors (the old file is then unchanged)
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_clear(void);

/** Call @p cb for each entry in file order.
 *
 *  @c line is the entry as written, trimmed, NUL-terminated, valid during the call. @p cb
 *  returns 0 to continue. A missing file is an empty list. @p cb must not call mimc_keys_*.
 *
 *  @param cb   called for each entry with its 0-based index, its NFC_KEY_KIND_* and the line;
 *              NULL is -EINVAL
 *  @param ctx  passed through to @p cb
 *  @return 0, or @p cb's non-zero value (the walk stops); -EINVAL @p cb NULL; -EBADMSG a malformed
 *          line (entries before it were reported; see mimc_keys_error_line());
 *          -EDEADLK; storage errors
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_list(int (*cb)(uint32_t index, uint8_t kind, const char *line, void *ctx), void *ctx);

/** Get the line that made the last mimc_keys_* call return -EBADMSG.
 *
 *  1-based; comments and blank lines are counted. Valid right after the call when no other
 *  thread uses mimc_keys_* meanwhile.
 *
 *  @return the line number; 0 if the last call did not return -EBADMSG
 *  @note Thread: any.
 *  @ingroup nfc_api_keys
 */
uint32_t mimc_keys_error_line(void);

/** The key bytes of one read or write (mimc_keys_auth_for, mimc_keys_auth_for_write).
 *
 *  Caller-owned: the module keeps no copy. The filled struct mimc_auth points into it, valid
 *  until the next call into the same buffer or mimc_keys_auth_wipe(). No MIFARE Plus rows: no
 *  app path reads them.
 *  @ingroup nfc_api_keys
 */
struct mimc_keys_auth_buf {
	uint8_t ul_pwd[4];                    /**< Ultralight/NTAG password */
	uint8_t ulc_key[16];                  /**< Ultralight C key */
	uint8_t ul_aes[MIMC_UL_AES_KEY_LEN];   /**< Ultralight AES DataProtKey */
#if defined(CONFIG_MIMC_MF_CLASSIC)
	/** Classic keys, CONFIG_MIMC_MF_CLASSIC_KEYS_MAX rows: the saved ones first. */
	uint8_t classic[CONFIG_MIMC_MF_CLASSIC_KEYS_MAX][MIMC_KEYS_CLASSIC_LEN];
#endif
	/** How many Classic rows are saved keys (the rest are factory keys); 0 without Classic. */
	uint8_t classic_saved;
#if defined(CONFIG_MIMC_MF_DESFIRE)
	/** DESFire keys, CONFIG_MIMC_MF_DESFIRE_KEYS_MAX rows. */
	struct mimc_desfire_key desfire[CONFIG_MIMC_MF_DESFIRE_KEYS_MAX];
#endif
};

/** Look up the saved keys a read of the card @p uid uses.
 *
 *  *@p out is zeroed and @p buf wiped on entry. mimc_keys_lookup() (ulpwd, ulc) for
 *  MIMC_PROTOCOL_MF_ULTRALIGHT only, and not with an 8-byte UID; mimc_keys_lookup_classic() for
 *  MIMC_PROTOCOL_MF_CLASSIC or mimc_keys_lookup_desfire() for MIMC_PROTOCOL_MF_DESFIRE when built,
 *  whatever the length; a count of 0 leaves its pointer NULL; no UL AES, no MFP. Any other
 *  protocol (a family that uses no saved key) and an 8-byte Ultralight UID: 0, *@p out empty
 *  and no storage access, so a malformed keys file does not stop that read; an 8-byte UID is
 *  -EINVAL for Classic and DESFire.
 *  Classic with CONFIG_MIMC_KEYS_CLASSIC_FACTORY: after the saved keys, each published factory
 *  key (keys/DEFAULTS.md) that is not among them, in list order, while a row is free (saved keys
 *  always win); classic_key_count is the total and @p buf->classic_saved the saved keys. A lookup
 *  error offers no factory key.
 *
 *  @param uid       borrowed, @p uid_len bytes
 *  @param uid_len   bytes of @p uid
 *  @param protocol  the card's MIMC_PROTOCOL_* (scanner protocols[0])
 *  @param buf       caller-owned, filled
 *  @param out       caller-owned, filled; points into @p buf
 *  @return 0; the lookups' errors unchanged: -EINVAL (also NULL @p buf / @p out), -EBADMSG (see
 *          mimc_keys_error_line()), -E2BIG more than CONFIG_MIMC_MF_DESFIRE_KEYS_MAX DESFire
 *          keys, -ENOTUNIQ, -EDEADLK, storage errors; -ENOTSUP @p protocol is
 *          MIMC_PROTOCOL_MF_CLASSIC or MIMC_PROTOCOL_MF_DESFIRE and that protocol is not built.
 *          On any error *@p out is empty and @p buf zeroed.
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_auth_for(const uint8_t *uid, size_t uid_len, uint8_t protocol,
		      struct mimc_keys_auth_buf *buf, struct mimc_auth *out);

/** Look up the saved keys a write onto the card @p uid uses, by the file's @p protocol only.
 *
 *  Entry, errors and wipe as mimc_keys_auth_for(). Classic and DESFire: their saved keys as
 *  mimc_keys_auth_for() (no ulpwd or ulc lookup); never a factory Classic key (a write never
 *  guesses a key), @p buf->classic_saved is the count. MIMC_PROTOCOL_MF_ULTRALIGHT with a UID
 *  that is not 8 bytes: the
 *  ulpwd only (a write never sends the ulc key) and, when @p ul_aes, the UL AES key
 *  (mimc_keys_lookup_ul_aes(); -ENOENT is not an error: a plain write needs none). Any other
 *  protocol or an 8-byte Ultralight UID: 0, *@p out empty, no storage access.
 *
 *  @param uid       borrowed, @p uid_len bytes
 *  @param uid_len   bytes of @p uid
 *  @param protocol  the file's MIMC_PROTOCOL_*
 *  @param ul_aes    the file is an Ultralight AES card
 *  @param buf       caller-owned, filled
 *  @param out       caller-owned, filled; points into @p buf
 *  @return 0; the lookups' errors as mimc_keys_auth_for(), also -ENOTSUP for Classic or DESFire
 *          when that protocol is not built
 *  @note Thread: not worker, not ISR (storage lock).
 *  @ingroup nfc_api_keys
 */
int mimc_keys_auth_for_write(const uint8_t *uid, size_t uid_len, uint8_t protocol, bool ul_aes,
			    struct mimc_keys_auth_buf *buf, struct mimc_auth *out);

/** Wipe all of @p buf (volatile store). NULL is a no-op.
 *  @param buf  caller-owned, zeroed; may be NULL
 *  @note Thread: any.
 *  @ingroup nfc_api_keys
 */
void mimc_keys_auth_wipe(struct mimc_keys_auth_buf *buf);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_KEYS_H_ */
