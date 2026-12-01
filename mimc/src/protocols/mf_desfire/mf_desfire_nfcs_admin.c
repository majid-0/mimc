/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE DESFire destructive management on a zephyr-nfc-stack ISO-DEP target
 * (mf_desfire_nfcs.h): CHANGE_KEY, DELETE_FILE, DELETE_APP and FORMAT, with the pre-flight and
 * the commands, run straight through on one target over mimc_nfcs_native(). Nothing destructive is sent before
 * the card has shown it is the saved one: its version, its key settings and key version, for a
 * file its settings; the one command is sent once and a lost answer is reported, never resent.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/protocols/mf_desfire.h>
#include <mimc/protocols/mf_desfire_admin.h>

#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_des.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "protocols/mf_desfire/mf_desfire_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_nfcs_i.h"

#define TYPE_3K3DES  0x40U /* key-type bits of the key number of a PICC ChangeKey */
#define TYPE_AES     0x80U
#define C4_ARGS_MAX  48U
#define COMM_MAC     1U
#define COMM_FULL    3U
#define PLAIN_MAX    (MIMC_DESFIRE_KEY_MAX + 8U)

/* ---- the pre-flight ---- */

static bool ad_is_picc(const uint8_t aid[MF_DESFIRE_APP_ID_SIZE])
{
	return (aid[0] == 0U) && (aid[1] == 0U) && (aid[2] == 0U);
}

static const struct mf_desfire_app *ad_app(const struct mf_desfire_data *s,
					   const uint8_t aid[MF_DESFIRE_APP_ID_SIZE])
{
	for (uint8_t i = 0U; i < MIN(s->app_count, (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS); i++) {
		if (memcmp(s->app[i].id, aid, MF_DESFIRE_APP_ID_SIZE) == 0) {
			return &s->app[i];
		}
	}
	return NULL;
}

static const struct mf_desfire_file *ad_file(const struct mf_desfire_app *a, uint8_t id)
{
	for (uint8_t i = 0U; (a != NULL) && (i < a->file_count); i++) {
		if (a->file[i].id == id) {
			return &a->file[i];
		}
	}
	return NULL;
}

static bool ad_uid_is(const uint8_t *uid, uint8_t uid_len, const uint8_t *want, uint8_t want_len)
{
	return (uid_len == want_len) && (uid_len <= MIMC_DESFIRE_ADMIN_UID_MAX) &&
	       (memcmp(uid, want, uid_len) == 0);
}

/* The saved row for key @p key_no of @p aid: an AES-128 row for any key number, or an EV1 row. */
static const struct mimc_desfire_key *ad_key_find(const struct mimc_desfire_key *keys,
						  uint8_t key_count,
						  const uint8_t aid[MF_DESFIRE_APP_ID_SIZE],
						  uint8_t key_no)
{
	for (uint8_t i = 0U; (keys != NULL) && (i < key_count); i++) {
		const struct mimc_desfire_key *k = &keys[i];
		const bool aes = (k->type == MIMC_DESFIRE_KEY_TYPE_AES) && (k->len == MIMC_EV2_KEY_LEN);

		if ((k->key_no == key_no) && (memcmp(k->aid, aid, MF_DESFIRE_APP_ID_SIZE) == 0)) {
			bool usable = aes;

			if (!usable) {
				usable = mf_desfire_ev1_key_ok(k);
			}
			if (usable) {
				return k;
			}
		}
	}
	return NULL;
}

static bool ad_type_fits(const struct mf_desfire_key_settings *ks, uint8_t type)
{
	if ((ks->flags & 0x08U) != 0U) {
		return type == MIMC_DESFIRE_KEY_TYPE_AES;
	}
	if ((ks->flags & 0x04U) != 0U) {
		return type == MIMC_DESFIRE_KEY_TYPE_3K3DES;
	}
	return type == MIMC_DESFIRE_KEY_TYPE_2K3DES;
}

static size_t ad_key_len(uint8_t type)
{
	if (type == MIMC_DESFIRE_KEY_TYPE_AES) {
		return MIMC_EV2_KEY_LEN;
	}
	return (type == MIMC_DESFIRE_KEY_TYPE_3K3DES) ? MIMC_DESFIRE_KEY_MAX : 16U;
}

/* The application or file the request names is in the saved card. @p app: its application, or
 * NULL for the PICC.
 */
static int ad_target(const struct mf_desfire_data *src, const struct mimc_desfire_admin_request *req,
		     const struct mf_desfire_app **app)
{
	const bool picc = ad_is_picc(req->aid);

	*app = NULL;
	if (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_FORMAT) {
		return picc ? 0 : -EINVAL;
	}
	if (picc) {
		return (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY) ? 0 : -EINVAL;
	}
	*app = ad_app(src, req->aid);
	if ((*app == NULL) || ((req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_DELETE_FILE) &&
			       (ad_file(*app, req->file_id) == NULL))) {
		return -ENOENT;
	}
	return 0;
}

/* The new key of a CHANGE_KEY fits the level it is for: its number, type, length, and for a DES
 * key the version in its low bits.
 */
static int ad_new_key_check(const struct mf_desfire_data *src,
			    const struct mimc_desfire_admin_request *req,
			    const struct mf_desfire_app *app)
{
	const struct mf_desfire_key_settings *ks = (app != NULL) ? &app->ks : &src->master;
	struct mimc_desfire_key tmp = {.type = req->new_key_type, .len = req->new_key_len};
	const uint8_t keys_held = df_keys_of(ks);
	int ret = 0;

	if ((req->key_no >= MF_DESFIRE_MAX_KEYS) || (req->key_no >= keys_held)) {
		ret = -EINVAL;
	} else if ((req->new_key_type != MIMC_DESFIRE_KEY_TYPE_AES) &&
		   (req->new_key_type != MIMC_DESFIRE_KEY_TYPE_2K3DES) &&
		   (req->new_key_type != MIMC_DESFIRE_KEY_TYPE_3K3DES)) {
		ret = -ENOTSUP;
	} else if (req->new_key_len != ad_key_len(req->new_key_type)) {
		ret = -EINVAL;
	} else if ((app != NULL) && !ad_type_fits(&app->ks, req->new_key_type)) {
		ret = -ENOTSUP;
	} else if (req->new_key_type != MIMC_DESFIRE_KEY_TYPE_AES) {
		/* a DES key's version is in its low bits; the request carries the same value */
		(void)memcpy(tmp.key, req->new_key, req->new_key_len);
		ret = (mf_desfire_ev1_key_version(&tmp) == req->new_key_version) ? 0 : -EINVAL;
		mimc_wipe(&tmp, sizeof(tmp));
	} else {
		/* an AES key: any version byte */
	}
	return ret;
}

int mf_desfire_nfcs_admin_check(const struct mf_desfire_data *src,
				const struct mimc_desfire_admin_request *req, const uint8_t *uid,
				uint8_t uid_len, const struct mimc_desfire_key *keys, uint8_t key_count)
{
	static const uint8_t zero[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	const bool change = (req != NULL) && (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY);
	const struct mf_desfire_app *app = NULL;
	const struct mimc_desfire_key *k;
	bool app_level;
	uint8_t key_no;
	int ret;

	if ((src == NULL) || (req == NULL) || (uid == NULL) ||
	    (req->op > (uint8_t)MIMC_DESFIRE_ADMIN_OP_FORMAT)) {
		return -EINVAL;
	}
	if ((uid_len != 4U) && (uid_len != 7U) && (uid_len != 10U)) {
		return -EPERM;
	}
	if ((src->version[0] != DETECT_VENDOR_NXP) || (src->version[1] != DETECT_TYPE_DESFIRE)) {
		return -ENOTSUP;
	}
	if ((src->apps_total != src->app_count) || (src->files_skipped != 0U)) {
		return -ENODATA;
	}
	if ((src->iso14443_4a.iso14443_3a.uid_len > 0U) &&
	    !ad_uid_is(uid, uid_len, src->iso14443_4a.iso14443_3a.uid,
		       src->iso14443_4a.iso14443_3a.uid_len)) {
		return -ENODEV;
	}
	ret = ad_target(src, req, &app);
	if (ret != 0) {
		return ret;
	}
	key_no = change ? req->key_no : 0U;
	app_level = (app != NULL) && (req->op != (uint8_t)MIMC_DESFIRE_ADMIN_OP_DELETE_APP);
	if (change) {
		ret = ad_new_key_check(src, req, app);
	} else if (key_no >= df_keys_of(app_level ? &app->ks : &src->master)) {
		ret = -EACCES;
	} else {
		/* key 0 of the level exists */
	}
	if (ret != 0) {
		return ret;
	}
	/* DELETE_APP runs at the PICC though it names an application: the PICC key. */
	k = ad_key_find(keys, key_count, app_level ? app->id : zero, key_no);
	if (k == NULL) {
		return -EACCES;
	}
	if (change && (k->type != MIMC_DESFIRE_KEY_TYPE_AES) && (k->type != req->new_key_type)) {
		return -ENOTSUP; /* the EV1 cryptogram is built with the key that authenticated */
	}
	return 0;
}

/* ---- failures ---- */

static int ad_fail(struct mimc_desfire_admin_report *rep, uint8_t reason, int err)
{
	rep->reason = reason;
	return err;
}

/* An exchange error: nothing follows it, a destructive command is never sent again. */
static int ad_xchg_error(struct mimc_desfire_admin_report *rep, int err)
{
	uint8_t reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_CARD_LOST;

	if (err == -EBADMSG) {
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_INTEGRITY;
	} else if ((err == -ENOTSUP) || (err == -EINVAL) || (err == -EMSGSIZE)) {
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_UNSUPPORTED;
	} else {
		/* a lost answer or a broken link */
	}
	return ad_fail(rep, reason, err);
}

static int ad_bad_status(struct mimc_desfire_admin_report *rep, uint8_t status)
{
	uint8_t reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_REFUSED;
	int err = -EACCES;

	switch (status) {
	case MF_DESFIRE_ST_AUTH:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_KEY_REJECTED;
		break;
	case MF_DESFIRE_ST_NO_SUCH_KEY:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_NO_KEY;
		break;
	case MF_DESFIRE_ST_APP_NOT_FOUND:
	case MF_DESFIRE_ST_FILE_NOT_FOUND:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_SOURCE_MISMATCH;
		err = -ENODEV;
		break;
	case MF_DESFIRE_ST_INTEGRITY:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_INTEGRITY;
		err = -EBADMSG;
		break;
	case MF_DESFIRE_ST_ILLEGAL_CMD:
	case MF_DESFIRE_ST_PARAMETER:
	case MF_DESFIRE_ST_LENGTH:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_UNSUPPORTED;
		err = -ENOTSUP;
		break;
	default:
		break;
	}
	return ad_fail(rep, reason, err);
}

/* ---- before the command: the card is the saved one ---- */

/* One post-authentication information command: an EV1 session chains it into its IV and opens
 * the plain reply, an EV2 session MACs it and verifies the reply MAC.
 */
static int ad_info(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
		   const uint8_t *hdr, size_t hdr_len, uint8_t *dst, size_t cap, size_t *got,
		   uint8_t *status)
{
	uint32_t total = 0U;
	int ret;

	*got = 0U;
	if (n->ev1.valid) {
		ret = df_native(io, n, cmd, hdr, hdr_len, dst, cap, &total, status);
		*got = total;
		return ((ret == 0) && (total > cap)) ? -EMSGSIZE : ret;
	}
	if (n->session.valid) {
		return df_secure(io, n, cmd, COMM_MAC, hdr, hdr_len, NULL, 0U, dst, cap, got, status);
	}
	return -EACCES;
}

/* An information command that must answer OK with @p want bytes (0: any, but some). @return 0
 * and the length in @p got, or the failure as ad_fail() left it
 */
static int ad_ask(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		  struct mimc_desfire_admin_report *rep, uint8_t cmd, const uint8_t *hdr,
		  size_t hdr_len, uint8_t *dst, size_t cap, size_t want, size_t *got)
{
	uint8_t status = MF_DESFIRE_ST_MORE;
	int ret = ad_info(io, n, cmd, hdr, hdr_len, dst, cap, got, &status);

	if (ret != 0) {
		return ad_xchg_error(rep, ret);
	}
	if (status != MF_DESFIRE_ST_OK) {
		return ad_bad_status(rep, status);
	}
	if (((want != 0U) && (*got != want)) || (*got == 0U)) {
		return ad_fail(rep, (uint8_t)MIMC_DESFIRE_ADMIN_R_INTEGRITY, -EBADMSG);
	}
	return 0;
}

static int ad_mismatch(struct mimc_desfire_admin_report *rep)
{
	return ad_fail(rep, (uint8_t)MIMC_DESFIRE_ADMIN_R_SOURCE_MISMATCH, -ENODEV);
}

static int ad_select(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		     struct mimc_desfire_admin_report *rep, const uint8_t aid[MF_DESFIRE_APP_ID_SIZE])
{
	uint32_t total = 0U;
	uint8_t status = MF_DESFIRE_ST_MORE;
	int ret;

	df_session_wipe(n); /* SELECT_APPLICATION ends any authentication on the card */
	ret = df_native(io, n, MF_DESFIRE_CMD_SELECT_APP, aid, MF_DESFIRE_APP_ID_SIZE, NULL, 0U,
			&total, &status);
	if (ret != 0) {
		return ad_xchg_error(rep, ret);
	}
	return ((status == MF_DESFIRE_ST_OK) && (total == 0U)) ? 0 : ad_mismatch(rep);
}

/* GET_VERSION is the saved card's, then the application (or the PICC) is selected. */
static int ad_open_level(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			 const struct mf_desfire_data *src,
			 const struct mimc_desfire_admin_request *req,
			 struct mimc_desfire_admin_report *rep)
{
	static const uint8_t picc[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	uint32_t total = 0U;
	uint8_t status = MF_DESFIRE_ST_MORE;
	int ret = df_native(io, n, MF_DESFIRE_CMD_GET_VERSION, NULL, 0U, n->buf,
			    MF_DESFIRE_VERSION_SIZE, &total, &status);

	if (ret != 0) {
		return ad_xchg_error(rep, ret);
	}
	if ((status != MF_DESFIRE_ST_OK) || (total != MF_DESFIRE_VERSION_SIZE)) {
		return ad_fail(rep, (uint8_t)MIMC_DESFIRE_ADMIN_R_INTEGRITY, -EBADMSG);
	}
	if (memcmp(n->buf, src->version, MF_DESFIRE_VERSION_SIZE) != 0) {
		return ad_mismatch(rep);
	}
	if (!ad_is_picc(req->aid)) {
		ret = ad_select(io, n, rep, req->aid); /* DELETE_APP: to prove it is there */
		if ((ret == 0) && (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_DELETE_APP)) {
			ret = ad_select(io, n, rep, picc);
		}
	}
	return ret;
}

/* One authentication with the saved key of the level. @return 0 a session is open */
static int ad_authenticate(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			   const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no,
			   struct mimc_desfire_admin_report *rep)
{
	bool tried = false;
	const int ret = df_open(io, n, aid, key_no, true, &tried);

	if (ret < 0) {
		return ad_xchg_error(rep, ret);
	}
	if (ret == 0) {
		/* no row (or the card ended authentication), or the card refused the row */
		return ad_fail(rep, tried ? (uint8_t)MIMC_DESFIRE_ADMIN_R_KEY_REJECTED
					  : (uint8_t)MIMC_DESFIRE_ADMIN_R_NO_KEY,
			       -EACCES);
	}
	return 0;
}

/* The key settings and key version of the level are the saved card's. */
static int ad_compare_keys(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			   const struct mf_desfire_app *app, const struct mf_desfire_data *src,
			   uint8_t key_no, struct mimc_desfire_admin_report *rep)
{
	const struct mf_desfire_key_settings *want = (app != NULL) ? &app->ks : &src->master;
	const uint8_t *versions = (app != NULL) ? app->key_versions : src->master_key_versions;
	struct mf_desfire_key_settings got;
	uint8_t b[2];
	uint8_t v = 0U;
	size_t len = 0U;
	int ret = ad_ask(io, n, rep, MF_DESFIRE_CMD_GET_KEY_SETTINGS, NULL, 0U, b, sizeof(b),
			 sizeof(b), &len);

	if (ret != 0) {
		return ret;
	}
	mf_desfire_ks_decode(b, &got);
	if ((got.key_changeable != want->key_changeable) ||
	    (got.free_directory_list != want->free_directory_list) ||
	    (got.free_create_delete != want->free_create_delete) ||
	    (got.config_changeable != want->config_changeable) ||
	    (got.change_key_id != want->change_key_id) || (got.max_keys != want->max_keys) ||
	    (got.flags != want->flags)) {
		return ad_mismatch(rep);
	}
	ret = ad_ask(io, n, rep, MF_DESFIRE_CMD_GET_KEY_VERSION, &key_no, 1U, &v, 1U, 1U, &len);
	if (ret != 0) {
		return ret;
	}
	return (v == versions[key_no]) ? 0 : ad_mismatch(rep);
}

/* The file to delete is the saved one: type, communication setting, access rights, size. */
static int ad_compare_file(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			   const struct mf_desfire_file *want,
			   struct mimc_desfire_admin_report *rep)
{
	struct mf_desfire_file_info *info = &n->card_file;
	uint8_t b[MF_DESFIRE_SETTINGS_MAX];
	size_t len = 0U;
	int ret = ad_ask(io, n, rep, MF_DESFIRE_CMD_GET_FILE_SETTINGS, &want->id, 1U, b, sizeof(b),
			 0U, &len);

	if (ret != 0) {
		return ret;
	}
	(void)memset(info, 0, sizeof(*info));
	if (mf_desfire_settings_decode_info(b, len, info) != 0) {
		return ad_fail(rep, (uint8_t)MIMC_DESFIRE_ADMIN_R_INTEGRITY, -EBADMSG);
	}
	if ((info->type != want->type) || (info->comm != (uint8_t)(want->comm & 0x03U)) ||
	    (info->access_rights_len != want->access_rights_len) ||
	    (memcmp(info->access_rights, want->access_rights,
		    sizeof(info->access_rights[0]) * info->access_rights_len) != 0) ||
	    (info->size != want->size)) {
		return ad_mismatch(rep);
	}
	return 0;
}

/* ---- the destructive command ---- */

/* The EV1 ChangeKey of the authenticated key: one frame, the answer opened with the session. */
static __noinline int ad_change_key_ev1(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
					const struct mimc_desfire_admin_request *req,
					uint8_t *status)
{
	const bool k3 = n->ev1.type == MF_DESFIRE_KEY_EV1_3K3DES;
	const uint8_t cmd = MF_DESFIRE_CMD_CHANGE_KEY;
	uint8_t keyno = req->key_no | ((ad_is_picc(req->aid) && k3) ? TYPE_3K3DES : 0U);
	uint8_t args[C4_ARGS_MAX];
	size_t out = 0U;
	size_t got = 0U;
	uint32_t total = 0U;
	int ret;

	if (n->ev1.type != req->new_key_type) {
		return -ENOTSUP;
	}
	if (k3) {
		ret = mf_desfire_ev1_cmd_build(&n->ev1, cmd, COMM_FULL, &keyno, 1U, req->new_key,
					       req->new_key_len, args, sizeof(args), &out);
	} else {
		/* 0x0A is the legacy authentication: CRC16 over keyNo || newKey, not the EV1 CRC32 */
		static const uint8_t zero_iv[8];
		uint8_t plain[PLAIN_MAX] = {0};
		uint8_t crc_in[1U + MIMC_DESFIRE_KEY_MAX];
		const size_t len = (req->new_key_len + 2U + 7U) & ~(size_t)7U;
		uint16_t crc;

		crc_in[0] = keyno;
		(void)memcpy(&crc_in[1], req->new_key, req->new_key_len);
		crc = mimc_crc_a(crc_in, 1U + req->new_key_len);
		(void)memcpy(plain, req->new_key, req->new_key_len);
		plain[req->new_key_len] = (uint8_t)crc;
		plain[req->new_key_len + 1U] = (uint8_t)(crc >> 8);
		args[0] = keyno;
		ret = mimc_3des_cbc_encrypt_legacy(n->ev1.key, zero_iv, plain, &args[1], len);
		out = 1U + len;
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(crc_in, sizeof(crc_in));
	}
	if (ret == 0) {
		ret = df_once(io, cmd, args, out, n->buf, sizeof(n->buf), &total, status);
	}
	mimc_wipe(args, sizeof(args));
	if ((ret != 0) || (*status != MF_DESFIRE_ST_OK)) {
		df_session_wipe(n);
		return ret;
	}
	ret = (total > 16U) ? -EBADMSG
			    : mf_desfire_ev1_rsp_open(&n->ev1, k3 ? 0U : COMM_MAC, n->buf, total,
						      *status, NULL, 0U, &got);
	df_session_wipe(n);
	return ((ret != 0) || (got != 0U)) ? -EBADMSG : 0;
}

/* The EV2 ChangeKey of the authenticated key: the new key (and, AES, its version) enciphered
 * under the command IV, the key number plain, all MACed.
 */
static __noinline int ad_change_key_ev2(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
					const struct mimc_desfire_admin_request *req,
					uint8_t *status)
{
	uint8_t keyno = req->key_no;
	uint8_t plain[MIMC_DESFIRE_KEY_MAX + 1U];
	size_t len = req->new_key_len;
	int ret;

	if (ad_is_picc(req->aid)) {
		keyno |= (req->new_key_type == MIMC_DESFIRE_KEY_TYPE_AES)	  ? TYPE_AES
			 : (req->new_key_type == MIMC_DESFIRE_KEY_TYPE_3K3DES) ? TYPE_3K3DES
									   : 0U;
	}
	(void)memcpy(plain, req->new_key, len);
	if (req->new_key_type == MIMC_DESFIRE_KEY_TYPE_AES) {
		plain[len++] = req->new_key_version;
	}
	ret = df_cmd(io, n, MF_DESFIRE_CMD_CHANGE_KEY, COMM_FULL, &keyno, 1U, plain, len, status);
	mimc_wipe(plain, sizeof(plain));
	return ret;
}

/* The one destructive command. @return 0 acknowledged; the failure, reported */
static int ad_command(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		      const struct mimc_desfire_admin_request *req,
		      struct mimc_desfire_admin_report *rep)
{
	uint8_t status = MF_DESFIRE_ST_MORE;
	int ret;

	if (!df_session_valid(n)) {
		return ad_fail(rep, (uint8_t)MIMC_DESFIRE_ADMIN_R_KEY_REJECTED, -EACCES);
	}
	rep->sent = true; /* from here the card may have executed it, whatever comes back */
	switch (req->op) {
	case MIMC_DESFIRE_ADMIN_OP_DELETE_FILE:
		ret = df_cmd(io, n, MF_DESFIRE_CMD_DELETE_FILE, COMM_MAC, &req->file_id, 1U, NULL, 0U,
			     &status);
		break;
	case MIMC_DESFIRE_ADMIN_OP_DELETE_APP:
		ret = df_cmd(io, n, MF_DESFIRE_CMD_DELETE_APP, COMM_MAC, req->aid,
			     MF_DESFIRE_APP_ID_SIZE, NULL, 0U, &status);
		break;
	case MIMC_DESFIRE_ADMIN_OP_FORMAT:
		ret = df_cmd(io, n, MF_DESFIRE_CMD_FORMAT, COMM_MAC, NULL, 0U, NULL, 0U, &status);
		break;
	default:
		ret = n->ev1.valid ? ad_change_key_ev1(io, n, req, &status)
				   : ad_change_key_ev2(io, n, req, &status);
		break;
	}
	if (ret != 0) {
		return ad_xchg_error(rep, ret);
	}
	if (status != MF_DESFIRE_ST_OK) {
		return ad_bad_status(rep, status);
	}
	rep->done = true;
	rep->session_ended = (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_FORMAT) ||
			     (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY);
	return 0;
}

/* ---- the entry ---- */

static int ad_run(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		  const struct mf_desfire_data *src, const struct mimc_desfire_admin_request *req,
		  struct mimc_desfire_admin_report *rep)
{
	const struct mf_desfire_app *app = NULL;
	const bool change = req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY;
	const bool at_app = !ad_is_picc(req->aid) && (req->op != (uint8_t)MIMC_DESFIRE_ADMIN_OP_DELETE_APP);
	static const uint8_t picc[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	const uint8_t key_no = change ? req->key_no : 0U;
	int ret = ad_open_level(io, n, src, req, rep);

	if ((ret == 0) && at_app) {
		app = ad_app(src, req->aid);
	}
	if (ret == 0) {
		ret = ad_authenticate(io, n, at_app ? req->aid : picc, key_no, rep);
	}
	if (ret == 0) {
		ret = ad_compare_keys(io, n, app, src, key_no, rep);
	}
	if ((ret == 0) && (req->op == (uint8_t)MIMC_DESFIRE_ADMIN_OP_DELETE_FILE)) {
		ret = ad_compare_file(io, n, ad_file(app, req->file_id), rep);
	}
	return (ret == 0) ? ad_command(io, n, req, rep) : ret;
}

static uint8_t ad_check_reason(int err)
{
	uint8_t reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_UNSUPPORTED;

	switch (err) {
	case -EPERM:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_UNCONFIRMED;
		break;
	case -ENODATA:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_PARTIAL;
		break;
	case -ENOENT:
	case -ENODEV:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_SOURCE_MISMATCH;
		break;
	case -EACCES:
		reason = (uint8_t)MIMC_DESFIRE_ADMIN_R_NO_KEY;
		break;
	default:
		break;
	}
	return reason;
}

int mf_desfire_nfcs_admin(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			  const struct mf_desfire_data *src,
			  const struct mimc_desfire_admin_request *req, const uint8_t *uid,
			  uint8_t uid_len, const struct iso14443_3a_data *card,
			  struct mimc_desfire_admin_report *rep)
{
	int ret = mf_desfire_nfcs_admin_check(src, req, uid, uid_len, n->keys, n->key_count);

	(void)memset(rep, 0, sizeof(*rep));
	df_session_wipe(n);
	n->auth_off = false;
	n->key_no = 0U;
	n->refused = 0U;
	if (req != NULL) {
		rep->op = req->op;
		(void)memcpy(rep->aid, req->aid, MF_DESFIRE_APP_ID_SIZE);
		rep->file_id = req->file_id;
		rep->key_no = req->key_no;
		rep->new_key_type = req->new_key_type;
		rep->new_key_version = req->new_key_version;
	}
	if ((uid != NULL) && (uid_len <= MIMC_DESFIRE_ADMIN_UID_MAX)) {
		(void)memcpy(rep->uid, uid, uid_len);
		rep->uid_len = uid_len;
	}
	if (ret != 0) {
		return ad_fail(rep, ad_check_reason(ret), ret);
	}
	if (!ad_uid_is(uid, uid_len, card->uid, card->uid_len)) {
		return ad_fail(rep, (uint8_t)MIMC_DESFIRE_ADMIN_R_UID_MISMATCH, -EPERM);
	}
	ret = ad_run(io, n, src, req, rep);
	df_session_wipe(n);
	return ret;
}
