/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE DESFire write on a zephyr-nfc-stack ISO-DEP target (mf_desfire_nfcs.h): the commands,
 * key rules and cleanup, run straight through on one target over mimc_nfcs_native(). Per
 * application: SELECT, one
 * authentication when a file's write right names a key, the file ids; per file the missing
 * ones are created, the data written in the file's communication setting; one COMMIT; every
 * written file read back and compared. A write is never sent again after a transport error.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_write_types.h>
#include <mimc/protocols/mf_desfire.h>

#include "util/mimc_buf.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "protocols/mf_desfire/mf_desfire_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_nfcs_i.h"

#define LE3                 3U
#define HDR_MAX             (1U + (2U * LE3)) /* file, offset, length or count */
#define VALUE_SIZE          4U
#define FILE_ID_MAX         32U
#define DATA_CAP            MF_DESFIRE_FRAME_DATA_MAX
#define APDU_OVERHEAD       13U /* 90 cmd 00 00 Lc, file, offset, length and Le */
#define CREATE_MAX          17U
#define ACCESS_FREE         0x0EU
#define KEY_NO_MAX          13U
#define SEC_CIPHER_MAX      48U
#define EV1_WRAP_OVERHEAD   6U
#define EV1_PLAIN_MAX       48U
#define EV1_ARGS_MAX        (HDR_MAX + MF_DESFIRE_EV1_CMD_DATA_MAX + 8U)

#define COMM_MASK  0x03U
#define COMM_PLAIN 0U
#define COMM_MAC   1U
#define COMM_FULL  3U

/* ---- what the source holds ---- */

/* The key a file's write right names: -1 free, -2 never, 0..13 a key. */
static int dw_key_no(const struct mf_desfire_file *f)
{
	const uint16_t ar = (f->access_rights_len > 0U) ? f->access_rights[0] : 0xFFFFU;
	const uint8_t write = (uint8_t)((ar >> 8U) & 0x0FU);
	const uint8_t rw = (uint8_t)((ar >> 4U) & 0x0FU);
	int key = -2;

	if ((write == ACCESS_FREE) || (rw == ACCESS_FREE)) {
		key = -1;
	} else if (write <= KEY_NO_MAX) {
		key = (int)write;
	} else if (rw <= KEY_NO_MAX) {
		key = (int)rw;
	} else {
		/* never: no key opens the write */
	}
	return key;
}

static bool dw_is_txn(const struct mf_desfire_file *f)
{
	return (f->type == MF_DESFIRE_FILE_BACKUP) || (f->type == MF_DESFIRE_FILE_VALUE) ||
	       (f->type == MF_DESFIRE_FILE_LINEAR_REC) || (f->type == MF_DESFIRE_FILE_CYCLIC_REC);
}

static uint32_t dw_record_bytes(const struct mf_desfire_file *f)
{
	const uint64_t b = (uint64_t)f->rec_size * (uint64_t)f->rec_cur;

	return (b > UINT32_MAX) ? UINT32_MAX : (uint32_t)b;
}

/* A file this build writes: standard/backup with data, every value file, a linear record file
 * with records. Transaction MAC, empty and cyclic files are not written.
 */
static bool dw_has_data(const struct mf_desfire_file *f)
{
	bool has = false;

	switch (f->type) {
	case MF_DESFIRE_FILE_STANDARD:
	case MF_DESFIRE_FILE_BACKUP:
		has = f->size > 0U;
		break;
	case MF_DESFIRE_FILE_VALUE:
		has = true;
		break;
	case MF_DESFIRE_FILE_LINEAR_REC:
		has = f->rec_cur > 0U;
		break;
	default:
		break;
	}
	return has;
}

/* The source is whole: a partial read is refused before a scan. @p total: files to write.
 * @return 0; -ENODATA a file not read whole, or applications or files the read did not keep;
 *         -EFBIG a backup file over one frame; -ENOTSUP a cyclic file or nothing to write
 */
static int dw_source_check(const struct mf_desfire_data *src, uint16_t *total)
{
	uint32_t files = 0U;

	if ((src->apps_total != src->app_count) || (src->files_skipped != 0U)) {
		return -ENODATA; /* the read stopped at the build's bounds: only a part of the card */
	}
	for (uint8_t a = 0U; a < src->app_count; a++) {
		for (uint8_t i = 0U; i < src->app[a].file_count; i++) {
			const struct mf_desfire_file *f = &src->app[a].file[i];

			if ((f->type == MF_DESFIRE_FILE_STANDARD) ||
			    (f->type == MF_DESFIRE_FILE_BACKUP)) {
				if (f->data_len != f->size) {
					return -ENODATA;
				}
				if ((f->type == MF_DESFIRE_FILE_BACKUP) && (f->size > DATA_CAP)) {
					return -EFBIG; /* a backup file is written in one command */
				}
			} else if (f->type == MF_DESFIRE_FILE_VALUE) {
				if (f->data_len != VALUE_SIZE) {
					return -ENODATA;
				}
			} else if (f->type == MF_DESFIRE_FILE_LINEAR_REC) {
				if ((f->rec_size == 0U) || (f->rec_cur > f->rec_max) ||
				    (f->data_len != dw_record_bytes(f))) {
					return -ENODATA;
				}
			} else if (f->type == MF_DESFIRE_FILE_CYCLIC_REC) {
				return -ENOTSUP; /* the ring order is not rebuilt */
			} else {
				/* transaction MAC: nothing to write */
			}
			files += dw_has_data(f) ? 1U : 0U;
		}
	}
	*total = (uint16_t)MIN(files, (uint32_t)UINT16_MAX);
	return (files > 0U) ? 0 : -ENOTSUP;
}

/* Every file's write right before the first exchange: no 0xF, one key per application (one
 * authentication), a saved AES or EV1 row for it. @return 0, or -EACCES with @p reason
 */
int mf_desfire_nfcs_write_keys_check(const struct mf_desfire_data *src,
				     const struct mimc_desfire_key *keys, uint8_t key_count,
				     uint8_t *reason)
{
	for (uint8_t a = 0U; a < src->app_count; a++) {
		const struct mf_desfire_app *app = &src->app[a];
		int key = -1;

		for (uint8_t i = 0U; i < app->file_count; i++) {
			const int k = dw_key_no(&app->file[i]);

			if (!dw_has_data(&app->file[i]) || (k == -1)) {
				continue;
			}
			if (k == -2) {
				*reason = (uint8_t)MIMC_WRITE_R_LOCKED;
				return -EACCES;
			}
			if ((key >= 0) && (key != k)) {
				*reason = (uint8_t)MIMC_WRITE_R_NO_KEY; /* two authentications */
				return -EACCES;
			}
			key = k;
		}
		if (key >= 0) {
			bool ev1 = false;
			uint8_t row = 0U;

			if (df_key_in(keys, key_count, app->id, (uint8_t)key, true, &ev1, &row) ==
			    NULL) {
				*reason = (uint8_t)MIMC_WRITE_R_NO_KEY;
				return -EACCES;
			}
		}
	}
	return 0;
}

static bool dw_same_uid(const struct iso14443_3a_data *a, const struct iso14443_3a_data *b)
{
	return (a->uid_len == b->uid_len) && (a->uid_len <= ISO14443_3A_UID_MAX) &&
	       (memcmp(a->uid, b->uid, a->uid_len) == 0);
}

int mf_desfire_nfcs_write_source_check(const struct mf_desfire_data *src, uint16_t *total,
				       uint8_t *reason)
{
	const int ret = dw_source_check(src, total);

	if (ret == -ENODATA) {
		*reason = (uint8_t)MIMC_WRITE_R_PARTIAL_FILE;
	} else if (ret == -EFBIG) {
		*reason = (uint8_t)MIMC_WRITE_R_TOO_LARGE;
	} else if (ret != 0) {
		*reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
	} else {
		/* the source is whole */
	}
	return ret;
}

/* Before the first exchange: the source, the target's UID, the keys. */
static int dw_check(struct mf_desfire_nfcs *n, const struct mf_desfire_data *src,
		    const struct iso14443_3a_data *card)
{
	int ret = mf_desfire_nfcs_write_source_check(src, &n->w.total, &n->w.reason);

	if ((ret == 0) && (src->iso14443_4a.iso14443_3a.uid_len > 0U) &&
	    !dw_same_uid(&src->iso14443_4a.iso14443_3a, card)) {
		n->w.reason = (uint8_t)MIMC_WRITE_R_UID_MISMATCH; /* a write is same-card only */
		ret = -EPERM;
	} else if (ret == 0) {
		ret = mf_desfire_nfcs_write_keys_check(src, n->keys, n->key_count, &n->w.reason);
	} else {
		/* the source's refusal */
	}
	return ret;
}

/* ---- one command ---- */

/* One EV1 write command: the plain, MACed or enciphered bytes after the command code, one
 * native frame, the status opened. An error status carries no MAC and ends the session.
 */
static __noinline int dw_ev1_cmd(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
				 uint8_t cmd, uint8_t comm, const uint8_t *hdr, size_t hdr_len,
				 const uint8_t *data, size_t data_len, uint8_t *status)
{
	uint8_t args[EV1_ARGS_MAX];
	uint8_t none[8];
	uint32_t total = 0U;
	size_t out = 0U;
	size_t got = 0U;
	int ret = mf_desfire_ev1_cmd_build(&n->ev1, cmd, comm, hdr, hdr_len, data, data_len, args,
					   sizeof(args), &out);

	if (ret == 0) {
		ret = df_once(io, cmd, args, out, n->buf, sizeof(n->buf), &total, status);
	}
	mimc_wipe(args, sizeof(args));
	if (ret != 0) {
		return ret;
	}
	if (*status != MF_DESFIRE_ST_OK) {
		df_session_wipe(n);
		return 0;
	}
	ret = (total > sizeof(n->buf))
		      ? -EBADMSG
		      : mf_desfire_ev1_rsp_open(&n->ev1, comm, n->buf, total, *status, none,
						sizeof(none), &got);
	if ((ret != 0) || (got != 0U)) {
		df_session_wipe(n); /* a bad MAC or CRC, or data a write does not return */
		return -EBADMSG;
	}
	return 0;
}

static bool dw_secure_comm(const struct mf_desfire_nfcs *n, uint8_t comm)
{
	const uint8_t c = comm & COMM_MASK;

	return n->session.valid && ((c == COMM_MAC) || (c == COMM_FULL));
}

/* One write command in the file's communication setting. */
int df_cmd(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
	   uint8_t comm, const uint8_t *hdr, size_t hdr_len, const uint8_t *data,
	   size_t data_len, uint8_t *status)
{
	uint32_t total = 0U;
	size_t got = 0U;

	if (n->ev1.valid) {
		return dw_ev1_cmd(io, n, cmd, comm, hdr, hdr_len, data, data_len, status);
	}
	if (dw_secure_comm(n, comm)) {
		return df_secure(io, n, cmd, comm, hdr, hdr_len, data, data_len, NULL, 0U, &got,
				 status);
	}
	if (((hdr_len + data_len) > sizeof(n->buf)) || ((data == NULL) && (data_len > 0U))) {
		return -EINVAL;
	}
	if (hdr_len > 0U) {
		(void)memcpy(n->buf, hdr, hdr_len);
	}
	if (data_len > 0U) {
		(void)memcpy(&n->buf[hdr_len], data, data_len);
	}
	return df_native(io, n, cmd, n->buf, hdr_len + data_len, NULL, 0U, &total, status);
}

/* One read-back command into @p dst. EV1 sends a plain-mode read plain (its IV chains a
 * 3K3DES command) and opens the file's MAC or CRC; an EV2 MACed or Full file verifies the
 * response MAC first.
 */
static int dw_read(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
		   uint8_t comm, const uint8_t *hdr, size_t hdr_len, uint8_t *dst, size_t cap,
		   size_t *got, uint8_t *status)
{
	const bool secure = n->ev1.valid ? ((comm & COMM_MASK) != COMM_PLAIN)
					 : dw_secure_comm(n, comm);
	uint32_t total = 0U;
	int ret;

	if (secure) {
		return df_secure(io, n, cmd, comm, hdr, hdr_len, NULL, 0U, dst, cap, got, status);
	}
	ret = df_native(io, n, cmd, hdr, hdr_len, dst, cap, &total, status);
	*got = total;
	return ret;
}

/* Largest plaintext one EV1 write request carries: the wrapped command holds the 7-byte header
 * and, MACed, the MAC (8 for 3K3DES, 4 for 2K3DES); Full holds the padded ciphertext and CRC.
 */
static uint32_t dw_cap_ev1(const struct mimc_nfcs_io *io, const struct mf_desfire_nfcs *n,
			   bool full)
{
	const uint32_t apdu = df_apdu_max(io);
	const bool k3 = n->ev1.type == MF_DESFIRE_KEY_EV1_3K3DES;
	const uint32_t mac = k3 ? 8U : 4U;
	const uint32_t crc = k3 ? 4U : 2U;
	uint32_t room;
	uint32_t ct;

	if (full) {
		room = (apdu > (EV1_WRAP_OVERHEAD + HDR_MAX)) ? (apdu - (EV1_WRAP_OVERHEAD + HDR_MAX))
							      : 0U;
		ct = (MIN(room, (uint32_t)SEC_CIPHER_MAX) / 8U) * 8U;
		return (ct > crc) ? (ct - crc) : 0U;
	}
	room = (apdu > (EV1_WRAP_OVERHEAD + HDR_MAX + mac)) ? (apdu - (EV1_WRAP_OVERHEAD + HDR_MAX + mac))
							    : 0U;
	return MIN(room, EV1_PLAIN_MAX);
}

static uint32_t dw_cap(const struct mimc_nfcs_io *io, const struct mf_desfire_nfcs *n,
		       bool secure, bool full)
{
	const uint32_t apdu = df_apdu_max(io);

	if (secure) {
		return n->ev1.valid ? dw_cap_ev1(io, n, full) : df_secure_cap(io, n, full);
	}
	return MIN((uint32_t)DATA_CAP, (apdu > APDU_OVERHEAD) ? (apdu - APDU_OVERHEAD) : 0U);
}

/* ---- failure ---- */

static uint8_t dw_status_reason(uint8_t status, int *err)
{
	uint8_t reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;

	*err = -ENOTSUP;
	switch (status) {
	case MF_DESFIRE_ST_PERMISSION:
		reason = (uint8_t)MIMC_WRITE_R_LOCKED;
		*err = -EACCES;
		break;
	case MF_DESFIRE_ST_AUTH:
		reason = (uint8_t)MIMC_WRITE_R_NO_KEY; /* the source's free right was wrong */
		*err = -EACCES;
		break;
	case MF_DESFIRE_ST_NO_SUCH_KEY:
		reason = (uint8_t)MIMC_WRITE_R_KEY_REJECTED;
		*err = -EACCES;
		break;
	case MF_DESFIRE_ST_APP_NOT_FOUND:
	case MF_DESFIRE_ST_FILE_NOT_FOUND:
		reason = (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH;
		*err = -ENODEV;
		break;
	case MF_DESFIRE_ST_BOUNDARY:
	case MF_DESFIRE_ST_LENGTH:
	case MF_DESFIRE_ST_NO_MEMORY:
		reason = (uint8_t)MIMC_WRITE_R_TOO_LARGE;
		*err = -EFBIG;
		break;
	case MF_DESFIRE_ST_INTEGRITY:
		reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
		*err = -EBADMSG;
		break;
	default:
		break;
	}
	return reason;
}

/* Best effort: abort a pending transaction (while a session can sign it) and delete the files
 * this run created, then record the reason. Never turns a reported write into a success.
 * @return @p err
 */
static int dw_fail(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t reason,
		   int err, uint16_t detail)
{
	bool pending = n->txn;
	uint8_t status = MF_DESFIRE_ST_MORE;
	int ret = 0;

	if (pending) {
		if (df_session_valid(n)) {
			ret = df_cmd(io, n, MF_DESFIRE_CMD_ABORT,
				     n->secure ? COMM_MAC : COMM_PLAIN, NULL, 0U, NULL, 0U, &status);
			pending = !((ret == 0) && (status == MF_DESFIRE_ST_OK));
		}
	}
	for (uint8_t id = 0U; (ret == 0) && (id < FILE_ID_MAX); id++) {
		if ((n->created & BIT(id)) != 0U) {
			status = MF_DESFIRE_ST_MORE;
			ret = df_cmd(io, n, MF_DESFIRE_CMD_DELETE_FILE, COMM_PLAIN, &id, 1U, NULL, 0U,
				     &status);
			if ((ret == 0) && (status == MF_DESFIRE_ST_OK)) {
				n->created &= ~BIT(id);
			}
		}
	}
	n->txn = pending;
	n->w.cleanup_incomplete = pending || (n->created != 0U);
	n->w.reason = reason;
	n->w.detail = detail;
	return err;
}

static int dw_bad_status(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t status,
			 uint16_t detail)
{
	int err = -EIO;
	const uint8_t reason = dw_status_reason(status, &err);

	return dw_fail(io, n, reason, err, detail);
}

/* An exchange error. A protocol error is cleaned up like a bad status; a transport error ends
 * the target (the stack takes it out of step), so no command follows and the report says what
 * may be left on the card.
 */
static int dw_xchg_error(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, int err)
{
	if (err == -EBADMSG) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_INTEGRITY, err, 0U);
	}
	if (err != -ECANCELED) {
		n->w.reason = ((err == -ETIMEDOUT) || (err == -EIO))
				      ? (uint8_t)MIMC_WRITE_R_CARD_LOST
				      : (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
		n->w.cleanup_incomplete = n->txn || (n->created != 0U);
	}
	return err;
}

/* ---- one file ---- */

static size_t dw_create_args(const struct mf_desfire_file *f, uint8_t out[CREATE_MAX])
{
	const uint16_t ar = (f->access_rights_len > 0U) ? f->access_rights[0] : 0xFFFFU;
	size_t n = 0U;

	out[0] = f->id;
	out[1] = (uint8_t)(f->comm & COMM_MASK);
	out[2] = (uint8_t)ar;
	out[3] = (uint8_t)(ar >> 8);
	switch (f->type) {
	case MF_DESFIRE_FILE_STANDARD:
	case MF_DESFIRE_FILE_BACKUP:
		df_put_le3(&out[4], f->size);
		n = 7U;
		break;
	case MF_DESFIRE_FILE_VALUE:
		sys_put_le32((uint32_t)f->lo_limit, &out[4]);
		sys_put_le32((uint32_t)f->hi_limit, &out[8]);
		sys_put_le32((uint32_t)f->limited_credit, &out[12]);
		out[16] = f->limited_credit_enabled ? 0x01U : 0x00U;
		n = CREATE_MAX;
		break;
	case MF_DESFIRE_FILE_LINEAR_REC:
		df_put_le3(&out[4], f->rec_size);
		df_put_le3(&out[7], f->rec_max);
		n = 10U;
		break;
	default:
		break;
	}
	return n;
}

static uint8_t dw_create_cmd(uint8_t type)
{
	uint8_t cmd = MF_DESFIRE_CMD_CREATE_STD;

	if (type == MF_DESFIRE_FILE_BACKUP) {
		cmd = MF_DESFIRE_CMD_CREATE_BACKUP;
	} else if (type == MF_DESFIRE_FILE_VALUE) {
		cmd = MF_DESFIRE_CMD_CREATE_VALUE;
	} else if (type == MF_DESFIRE_FILE_LINEAR_REC) {
		cmd = MF_DESFIRE_CMD_CREATE_LINEAR;
	} else {
		/* standard */
	}
	return cmd;
}

/* The target file has the source's type, communication setting, access-right sets and
 * geometry: a write never sends cleartext to a MACed or Full file, nor data the target cannot
 * hold exactly.
 */
static bool dw_target_matches(const struct mf_desfire_nfcs *n, const struct mf_desfire_file *f)
{
	const struct mf_desfire_file_info *c = &n->card_file;
	bool same = (c->type == f->type) && (c->comm == (uint8_t)(f->comm & COMM_MASK)) &&
		    (c->access_rights_len == f->access_rights_len);

	for (uint8_t i = 0U; same && (i < f->access_rights_len); i++) {
		same = c->access_rights[i] == f->access_rights[i];
	}
	if (!same) {
		return false;
	}
	if ((f->type == MF_DESFIRE_FILE_STANDARD) || (f->type == MF_DESFIRE_FILE_BACKUP)) {
		return c->size == f->size;
	}
	if (f->type == MF_DESFIRE_FILE_LINEAR_REC) {
		return (c->rec_size == f->rec_size) && (c->rec_max == f->rec_max);
	}
	return f->type == MF_DESFIRE_FILE_VALUE;
}

static bool dw_secure_mode(const struct mf_desfire_nfcs *n, const struct mf_desfire_file *f)
{
	const uint8_t c = f->comm & COMM_MASK;

	return df_session_valid(n) && ((c == COMM_MAC) || (c == COMM_FULL));
}

static bool dw_card_has(const struct mf_desfire_nfcs *n, uint8_t id)
{
	for (uint8_t i = 0U; i < n->card_id_count; i++) {
		if (n->card_ids[i] == id) {
			return true;
		}
	}
	return false;
}

/* Create the file, or check that the card's is the source's. @return 0 or the failure */
static int dw_setup(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		    const struct mf_desfire_file *f)
{
	uint8_t b[MF_DESFIRE_SETTINGS_MAX];
	uint32_t total = 0U;
	uint8_t status = MF_DESFIRE_ST_OK;
	int ret;

	if (f->id >= FILE_ID_MAX) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_TOO_LARGE, -EFBIG, f->id);
	}
	if (!dw_card_has(n, f->id)) {
		uint8_t args[CREATE_MAX];
		const size_t len = dw_create_args(f, args);

		ret = df_cmd(io, n, dw_create_cmd(f->type), COMM_PLAIN, args, len, NULL, 0U, &status);
		mimc_wipe(args, sizeof(args));
		if (ret != 0) {
			return dw_xchg_error(io, n, ret);
		}
		if (status != MF_DESFIRE_ST_OK) {
			return dw_bad_status(io, n, status, f->id);
		}
		n->created |= BIT(f->id);
		return 0;
	}
	ret = df_native(io, n, MF_DESFIRE_CMD_GET_FILE_SETTINGS, &f->id, 1U, b, sizeof(b), &total,
			&status);
	if (ret != 0) {
		return dw_xchg_error(io, n, ret);
	}
	if (status != MF_DESFIRE_ST_OK) {
		return dw_bad_status(io, n, status, f->id);
	}
	if (total > sizeof(b)) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_INTEGRITY, -EBADMSG, f->id);
	}
	(void)memset(&n->card_file, 0, sizeof(n->card_file));
	if (mf_desfire_settings_decode_info(b, total, &n->card_file) != 0) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_UNSUPPORTED, -EBADMSG, f->id);
	}
	if (!dw_target_matches(n, f)) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH, -ENODEV, f->id);
	}
	if ((f->type == MF_DESFIRE_FILE_LINEAR_REC) && (n->card_file.rec_cur != 0U)) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_UNSUPPORTED, -ENOTSUP, f->id);
	}
	return 0;
}

/* One data command; a failure is reported. */
static int dw_send(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		   const struct mf_desfire_file *f, uint8_t cmd, const uint8_t *hdr, size_t hdr_len,
		   const uint8_t *data, size_t data_len)
{
	uint8_t status = MF_DESFIRE_ST_OK;
	const int ret = df_cmd(io, n, cmd, f->comm, hdr, hdr_len, data, data_len, &status);

	if (ret != 0) {
		return dw_xchg_error(io, n, ret);
	}
	if (status != MF_DESFIRE_ST_OK) {
		return dw_bad_status(io, n, status, f->id);
	}
	n->txn = n->txn || dw_is_txn(f);
	if (!n->secure) {
		n->secure = dw_secure_mode(n, f);
	}
	return 0;
}

/* The data of one file: a standard file in as many frames as it takes, a backup or value file
 * in one command, a linear record file one record a command.
 */
static int dw_write_data(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			 const struct mf_desfire_file *f)
{
	const uint8_t comm = f->comm & COMM_MASK;
	const uint32_t cap = dw_cap(io, n, dw_secure_mode(n, f), comm == COMM_FULL);
	const bool std = (f->type == MF_DESFIRE_FILE_STANDARD) || (f->type == MF_DESFIRE_FILE_BACKUP);
	uint8_t hdr[HDR_MAX] = {0U};
	int ret = 0;

	hdr[0] = f->id;
	n->w.at = (int32_t)f->id;
	if (std) {
		uint32_t off = 0U;

		while ((ret == 0) && (off < f->size)) {
			const uint32_t want = MIN(f->size - off, cap);

			if ((want == 0U) || ((f->type == MF_DESFIRE_FILE_BACKUP) && (want < f->size))) {
				return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_TOO_LARGE, -EFBIG, f->id);
			}
			df_put_le3(&hdr[1], off);
			df_put_le3(&hdr[1U + LE3], want);
			ret = dw_send(io, n, f, MF_DESFIRE_CMD_WRITE_DATA, hdr, HDR_MAX, &f->data[off],
				      want);
			off += want;
		}
	} else if (f->type == MF_DESFIRE_FILE_VALUE) {
		ret = (cap < VALUE_SIZE)
			      ? dw_fail(io, n, (uint8_t)MIMC_WRITE_R_TOO_LARGE, -EFBIG, f->id)
			      : dw_send(io, n, f, MF_DESFIRE_CMD_WRITE_VALUE, hdr, 1U, f->data,
					VALUE_SIZE);
	} else {
		/* a linear file appends: the card ignores the record number, and the target was
		 * checked empty
		 */
		df_put_le3(&hdr[1], 0U);
		df_put_le3(&hdr[1U + LE3], 1U);
		for (uint32_t r = 0U; (ret == 0) && (r < f->rec_cur); r++) {
			ret = (f->rec_size > cap)
				      ? dw_fail(io, n, (uint8_t)MIMC_WRITE_R_TOO_LARGE, -EFBIG, f->id)
				      : dw_send(io, n, f, MF_DESFIRE_CMD_WRITE_RECORD, hdr, HDR_MAX,
						&f->data[r * f->rec_size], f->rec_size);
		}
	}
	if (ret == 0) {
		n->w.done++;
		n->w.at = -1;
	}
	return ret;
}

/* The file read back and compared with the source. */
static __noinline int dw_check_file(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
				    const struct mf_desfire_file *f)
{
	const uint8_t comm = f->comm & COMM_MASK;
	const uint32_t cap = dw_cap(io, n, dw_secure_mode(n, f), comm == COMM_FULL);
	const bool std = (f->type == MF_DESFIRE_FILE_STANDARD) || (f->type == MF_DESFIRE_FILE_BACKUP);
	const uint32_t size = std ? f->size : ((f->type == MF_DESFIRE_FILE_VALUE) ? VALUE_SIZE
										   : dw_record_bytes(f));
	uint8_t b[DATA_CAP];
	uint8_t hdr[HDR_MAX] = {0U};
	uint8_t status = MF_DESFIRE_ST_OK;
	uint32_t off = 0U;
	int ret = 0;

	hdr[0] = f->id;
	n->w.at = (int32_t)f->id;
	while ((ret == 0) && (off < size)) {
		uint8_t cmd = MF_DESFIRE_CMD_READ_DATA;
		size_t hdr_len = HDR_MAX;
		uint32_t want = MIN(size - off, cap);
		size_t got = 0U;

		if (f->type == MF_DESFIRE_FILE_VALUE) {
			cmd = MF_DESFIRE_CMD_GET_VALUE;
			hdr_len = 1U;
			want = VALUE_SIZE;
		} else if (std) {
			df_put_le3(&hdr[1], off);
			df_put_le3(&hdr[1U + LE3], want);
		} else {
			/* oldest first, as many whole records as one bound holds (at least one) */
			const uint32_t left = f->rec_cur - (off / f->rec_size);
			const uint32_t k = MIN(left, MAX(cap / f->rec_size, 1U));

			cmd = MF_DESFIRE_CMD_READ_RECORDS;
			want = k * f->rec_size;
			df_put_le3(&hdr[1], left - k);
			df_put_le3(&hdr[1U + LE3], k);
		}
		if ((want == 0U) || (want > sizeof(b))) {
			return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_TOO_LARGE, -EFBIG, f->id);
		}
		ret = dw_read(io, n, cmd, comm, hdr, hdr_len, b, sizeof(b), &got, &status);
		if (ret != 0) {
			return dw_xchg_error(io, n, ret);
		}
		if (status != MF_DESFIRE_ST_OK) {
			return dw_bad_status(io, n, status, f->id);
		}
		if ((got != want) || (memcmp(b, &f->data[off], want) != 0)) {
			return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_VERIFY, -EIO, f->id);
		}
		off += want;
	}
	n->w.at = -1;
	return 0;
}

/* ---- one application ---- */

static int dw_app(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		  const struct mf_desfire_app *app)
{
	uint32_t total = 0U;
	uint8_t status = MF_DESFIRE_ST_OK;
	bool tried = false;
	int need = -1;
	int ret;

	df_session_wipe(n); /* SELECT_APPLICATION ends any authentication on the card */
	n->txn = false;
	n->secure = false;
	n->created = 0U;
	ret = df_native(io, n, MF_DESFIRE_CMD_SELECT_APP, app->id, MF_DESFIRE_APP_ID_SIZE, NULL, 0U,
			&total, &status);
	if (ret != 0) {
		return dw_xchg_error(io, n, ret);
	}
	if (status != MF_DESFIRE_ST_OK) {
		return dw_bad_status(io, n, status, 0U);
	}
	for (uint8_t i = 0U; (need < 0) && (i < app->file_count); i++) {
		need = dw_has_data(&app->file[i]) ? dw_key_no(&app->file[i]) : -1;
	}
	if (need >= 0) {
		ret = df_open(io, n, app->id, (uint8_t)need, true, &tried);
		if (ret < 0) {
			return dw_xchg_error(io, n, ret);
		}
		if (ret == 0) {
			return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_KEY_REJECTED, -EACCES,
				       (uint16_t)need);
		}
	}
	ret = df_native(io, n, MF_DESFIRE_CMD_GET_FILE_IDS, NULL, 0U, n->card_ids,
			sizeof(n->card_ids), &total, &status);
	if (ret != 0) {
		return dw_xchg_error(io, n, ret);
	}
	if (status == MF_DESFIRE_ST_AUTH) {
		return dw_fail(io, n,
			       (uint8_t)(df_session_valid(n) ? MIMC_WRITE_R_KEY_REJECTED
							     : MIMC_WRITE_R_NO_KEY),
			       -EACCES, (uint16_t)MAX(need, 0));
	}
	if ((status != MF_DESFIRE_ST_OK) || (total > sizeof(n->card_ids))) {
		return dw_bad_status(io, n, (status != MF_DESFIRE_ST_OK) ? status : MF_DESFIRE_ST_LENGTH,
				     0U);
	}
	n->card_id_count = (uint8_t)total;
	for (uint8_t i = 0U; (ret == 0) && (i < app->file_count); i++) {
		const struct mf_desfire_file *f = &app->file[i];

		if (dw_has_data(f)) {
			ret = dw_setup(io, n, f);
			if (ret == 0) {
				ret = dw_write_data(io, n, f);
			}
		}
	}
	if ((ret == 0) && n->txn) {
		status = MF_DESFIRE_ST_OK;
		ret = df_cmd(io, n, MF_DESFIRE_CMD_COMMIT, n->secure ? COMM_MAC : COMM_PLAIN, NULL,
			     0U, NULL, 0U, &status);
		if (ret != 0) {
			return dw_xchg_error(io, n, ret);
		}
		if (status != MF_DESFIRE_ST_OK) {
			return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_COMMIT, -EIO, status);
		}
	}
	n->txn = false;
	n->secure = false;
	n->created = 0U;
	for (uint8_t i = 0U; (ret == 0) && (i < app->file_count); i++) {
		ret = dw_has_data(&app->file[i]) ? dw_check_file(io, n, &app->file[i]) : 0;
	}
	return ret;
}

static int dw_run(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		  const struct mf_desfire_data *src)
{
	uint32_t total = 0U;
	uint8_t status = MF_DESFIRE_ST_OK;
	int ret = df_native(io, n, MF_DESFIRE_CMD_GET_VERSION, NULL, 0U, n->buf,
			    MF_DESFIRE_VERSION_SIZE, &total, &status);

	if (ret != 0) {
		return dw_xchg_error(io, n, ret);
	}
	if ((status != MF_DESFIRE_ST_OK) || (total != MF_DESFIRE_VERSION_SIZE)) {
		return dw_fail(io, n, (uint8_t)MIMC_WRITE_R_INTEGRITY, -EBADMSG, 0U);
	}
	for (uint8_t a = 0U; (ret == 0) && (a < src->app_count); a++) {
		ret = dw_app(io, n, &src->app[a]);
	}
	n->w.verified = (ret == 0);
	return ret;
}

int mf_desfire_nfcs_write(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			  const struct mf_desfire_data *src, const struct iso14443_3a_data *card)
{
	int ret;

	df_session_wipe(n);
	n->auth_off = false;
	n->key_no = 0U;
	n->refused = 0U;
	n->created = 0U;
	n->txn = false;
	n->secure = false;
	(void)memset(&n->w, 0, sizeof(n->w));
	n->w.at = -1;
	ret = dw_check(n, src, card);
	if (ret == 0) {
		ret = dw_run(io, n, src);
	}
	df_session_wipe(n);
	return ret;
}

/* ---- the session's entry points (mimc_protocol_nfcs.h) ---- */

bool mf_desfire_nfcs_writable(const struct mimc_card *src)
{
	return (src->protocol == MIMC_PROTOCOL_MF_DESFIRE) && (src->data.mf_desfire.app_count > 0U);
}

void mf_desfire_nfcs_write_range(const struct mimc_card *src, struct mimc_protocol_write_view *rep)
{
	const struct mf_desfire_data *d = &src->data.mf_desfire;
	uint16_t total = 0U;

	for (uint8_t a = 0U; a < d->app_count; a++) {
		for (uint8_t i = 0U; i < d->app[a].file_count; i++) {
			total = (uint16_t)(total + (dw_has_data(&d->app[a].file[i]) ? 1U : 0U));
		}
	}
	rep->unit = (uint8_t)MIMC_PROTOCOL_WRITE_FILE;
	rep->first = 0U;
	rep->last = (total > 0U) ? (uint16_t)(total - 1U) : 0U;
}

int mf_desfire_nfcs_write_card(const struct mimc_nfcs_io *io, const struct iso14443_3a_data *card,
			       const struct mimc_card *src, struct mimc_protocol_write_view *rep,
			       const struct mimc_l3_poll_creds *c)
{
	/* The session runner's: one write at a time. */
	static struct mf_desfire_nfcs n;
	size_t count = 0U;
	int ret;

	(void)memset(&n, 0, sizeof(n));
	if (c != NULL) {
		n.keys = mimc_protocol_creds_desfire(c, &count);
		n.key_count = (uint8_t)count;
	}
	ret = mf_desfire_nfcs_write(io, &n, &src->data.mf_desfire, card);
	rep->unit = (uint8_t)MIMC_PROTOCOL_WRITE_FILE;
	rep->reason = n.w.reason;
	rep->verified = n.w.verified;
	rep->cleanup_incomplete = n.w.cleanup_incomplete;
	rep->first = 0U;
	rep->last = (n.w.total > 0U) ? (uint16_t)(n.w.total - 1U) : 0U;
	rep->done = n.w.done;
	rep->at = n.w.at;
	rep->detail = n.w.detail;
	mimc_wipe(&n, sizeof(n));
	return ret;
}
