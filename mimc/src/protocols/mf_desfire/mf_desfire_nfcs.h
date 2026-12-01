/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_nfcs.h
 *  MIFARE DESFire read on a zephyr-nfc-stack ISO-DEP target: GET_VERSION, free memory, the
 *  PICC and application key settings and key versions, the application and file
 *  directories, the file settings and every file the saved keys let it read (standard,
 *  backup, value, linear and cyclic record files), plain or with the file's MACed or Full
 *  secure messaging after an EV2 AES (key 0) or EV1 2K3DES/3K3DES authentication. The ISO-DEP
 *  link and the activation are the stack's. One call per
 *  target: a transport error ends the target (the stack takes an ISO-DEP target that failed
 *  an exchange out of step until it is released), and the session tries the next one.
 *
 *  Private to `mimc/src`; not part of the application API.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_NFCS_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_NFCS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/mf_desfire.h>
#include <mimc/protocols/mf_desfire_admin.h>

#include "util/mimc_ev2.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_ev1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** One response's data: the largest reply the read asks for (a file of FILE_MAX in one
 *  READ, an APDU_MAX reply) plus an 8-byte MAC, or the application id list.
 */
#define MF_DESFIRE_NFCS_BUF_MAX                                                            \
	(MAX(MAX((size_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX,                                  \
		 (size_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX),                                 \
	     ((size_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS * 3U)) +                               \
	 8U)

/** How far a write got (mf_desfire_nfcs_write()): the fields of
 *  struct mimc_protocol_write_view the family knows.
 */
struct mf_desfire_nfcs_wr {
	uint8_t reason;           /**< enum mimc_write_reason; 0 when none */
	bool verified;            /**< every written file read back and equal */
	bool cleanup_incomplete;  /**< a transaction or a created file may be left on the card */
	uint16_t total;           /**< files this run writes */
	uint16_t done;            /**< files written */
	int32_t at;               /**< file being written, -1 when none */
	uint16_t detail;          /**< file id (or key number, or status) the reason names */
};

/** State of one read or write. Caller-owned; set up by mf_desfire_nfcs_read() or
 *  mf_desfire_nfcs_write(), keys wiped at its end.
 */
struct mf_desfire_nfcs {
	const struct mimc_desfire_key *keys; /**< borrowed rows; NULL for a keyless read */
	uint8_t key_count;                   /**< rows in @c keys */
	/** Test-only: fill RndA instead of sys_csrand_get(); NULL draws. */
	void (*rnd_a_fill)(uint8_t out[MIMC_EV2_RND_LEN]);
	/* private */
	struct mimc_ev2_session session; /**< EV2: after an AES authentication */
	struct mf_desfire_ev1 ev1;       /**< EV1: after a 2K3DES/3K3DES authentication */
	uint16_t cmd_ctr;                /**< EV2 command counter */
	uint8_t key_no;                  /**< key the session was opened with */
	bool auth_off;                   /**< 91 AD seen: no more authentication */
	/** Out: bit i set when row i of @c keys was tried and did not open a session. A
	 *  session's caller drops those rows, so a refused key is sent once per session, not
	 *  once per target.
	 */
	uint32_t refused;
	uint8_t rnd_a[MIMC_EV2_RND_LEN];
	uint8_t rnd_b[MIMC_EV2_RND_LEN];
	uint8_t buf[MF_DESFIRE_NFCS_BUF_MAX]; /**< one response's data */
	/* write mode */
	struct mf_desfire_nfcs_wr w;           /**< out: the write's outcome */
	struct mf_desfire_file_info card_file; /**< settings of the target file (no data) */
	uint32_t created;                      /**< bit per file id this run created */
	uint8_t card_ids[32];                  /**< file ids of the selected application */
	uint8_t card_id_count;
	bool txn;    /**< a transactional file was written, COMMIT pending */
	bool secure; /**< a MACed or Full file was written */
};

/** Read the active target into @p d, which the caller has reset (mf_desfire_reset()) and
 *  filled with the target's 4A identity. @p n's keys, key count and test hook are read,
 *  the rest is set up here; the session keys are wiped before the return.
 *  @return 0, also a partial card (a directory or a file that needs a key it does not
 *          have); -EBADMSG a reply that breaks the card's protocol, or a MAC that does not
 *          verify; -ENOTSUP a secure reply in more than one frame; the exchange's errors
 *          (xfer.h) as they are
 */
int mf_desfire_nfcs_read(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			 struct mf_desfire_data *d);

/** Write the saved card @p src to the active target, whose 3A identity is @p card: every
 *  application's files (create what is missing, write, COMMIT, read back and compare), with
 *  the saved row for the key a file's write right names, one authentication per application.
 *  The outcome is in @p n->w, the keys are wiped before the return. @p n's keys, key count and
 *  test hook are read, the rest is set up here.
 *  @return 0 written and read back; -ENODATA a source not read whole; -EFBIG a backup file over
 *          one frame; -ENOTSUP nothing to write, a cyclic record file, a non-empty record
 *          target; -EACCES no saved key, a 0xF write right or a refused key; -EPERM another
 *          card (UID); -ENODEV a target file that is not the source's; -EIO a read-back that
 *          differs or a COMMIT that failed; -EBADMSG a reply that breaks the protocol; the
 *          exchange's errors (xfer.h) as they are
 */
int mf_desfire_nfcs_write(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			  const struct mf_desfire_data *src, const struct iso14443_3a_data *card);

/** The refusals of mf_desfire_nfcs_write() that need only the saved card: it is read whole, no
 *  backup file is over one frame, there is a file to write. mf_desfire_nfcs_write() calls it
 *  first. @p total is the number of files a write would send; @p reason an enum mimc_write_reason.
 *  @return 0; -ENODATA; -EFBIG; -ENOTSUP
 */
int mf_desfire_nfcs_write_source_check(const struct mf_desfire_data *src, uint16_t *total,
				       uint8_t *reason);

/** The refusal of mf_desfire_nfcs_write() that needs the saved card and the key rows: a write
 *  right no key opens (0xF), two keys in one application, a key with no saved AES or EV1 row.
 *  mf_desfire_nfcs_write() calls it after the source and the UID. @p reason an enum
 *  mimc_write_reason.
 *  @return 0; -EACCES
 */
int mf_desfire_nfcs_write_keys_check(const struct mf_desfire_data *src,
				     const struct mimc_desfire_key *keys, uint8_t key_count,
				     uint8_t *reason);

/** What a destructive management request needs before the card is asked anything: a whole
 *  saved card of the typed UID, the target application or file in it, the saved key the
 *  operation authenticates with, and for CHANGE_KEY a new key the application's crypto takes.
 *  @return 0; -EINVAL a malformed request; -EPERM no typed UID of 4, 7 or 10 bytes; -ENOTSUP
 *          not a DESFire, a key type the card or the session cannot take; -ENODATA a partial
 *          source; -ENODEV another card than the source; -ENOENT an application or file the
 *          source does not hold; -EACCES no saved key for the operation or a key number the
 *          level does not have
 */
int mf_desfire_nfcs_admin_check(const struct mf_desfire_data *src,
				const struct mimc_desfire_admin_request *req, const uint8_t *uid,
				uint8_t uid_len, const struct mimc_desfire_key *keys, uint8_t key_count);

/** Run one destructive request (CHANGE_KEY, DELETE_FILE, DELETE_APP or FORMAT) on the active
 *  target, whose 3A identity is @p card: the check above, the typed UID against @p card, the
 *  card's GET_VERSION, key settings, key version (and file settings) against the source, one
 *  authentication with the saved key, then the one destructive command, MACed. The command is
 *  sent once and never again; a transport error ends the target. @p rep says what happened
 *  (reason, @c sent, @c done, @c session_ended); the keys are wiped before the return. @p n's
 *  keys, key count and test hook are read, the rest is set up here.
 *  @return 0 the card acknowledged; -EPERM, -ENODATA, -ENODEV, -ENOENT, -EACCES, -ENOTSUP as
 *          the check, or at the card (rep->reason says which); -EBADMSG a reply that breaks the
 *          protocol or a MAC that does not verify; the exchange's errors (xfer.h) as they are
 */
int mf_desfire_nfcs_admin(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			  const struct mf_desfire_data *src,
			  const struct mimc_desfire_admin_request *req, const uint8_t *uid,
			  uint8_t uid_len, const struct iso14443_3a_data *card,
			  struct mimc_desfire_admin_report *rep);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_NFCS_H_ */
