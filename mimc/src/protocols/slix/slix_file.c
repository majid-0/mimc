/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" line loader and writer for the SLIX model. Keys and comments as
 * Flipper slix_load/_save (slix.c:17-28, 173-330), one line at a time; the
 * ISO15693-3 part is the parent's. A password the file omits keeps the type
 * default and is not written back.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/slix/slix_file.h"
#include "protocols/mimc_protocols.h"

#define KEY_CAPS     "Capabilities"
#define KEY_SIG      "Signature"
#define KEY_PRIVACY  "Privacy Mode"
#define KEY_PP_PTR   "Protection Pointer"
#define KEY_PP_COND  "Protection Condition"
#define KEY_LOCK_EAS "Lock EAS"
#define KEY_LOCK_PPL "Lock PPL"

#define CAPS_DEFAULT_TEXT    "Default"
#define CAPS_ACCEPT_ALL_TEXT "AcceptAllPasswords"

/* Required-key progress bits of the SLIX keys (the parent uses bits 0..5). */
#define SLIX_REQ_CAPS     ((uint32_t)1U << 8)
#define SLIX_REQ_PWD(k)   ((uint32_t)1U << (9U + (uint32_t)(k)))
#define SLIX_REQ_SIG      ((uint32_t)1U << 14)
#define SLIX_REQ_PRIVACY  ((uint32_t)1U << 15)
#define SLIX_REQ_PP_PTR   ((uint32_t)1U << 16)
#define SLIX_REQ_PP_COND  ((uint32_t)1U << 17)
#define SLIX_REQ_LOCK_EAS ((uint32_t)1U << 18)
#define SLIX_REQ_LOCK_PPL ((uint32_t)1U << 19)

static const char *const pwd_keys[SLIX_PWD_COUNT] = {
	[SLIX_PWD_READ] = "Password Read",
	[SLIX_PWD_WRITE] = "Password Write",
	[SLIX_PWD_PRIVACY] = "Password Privacy",
	[SLIX_PWD_DESTROY] = "Password Destroy",
	[SLIX_PWD_EAS] = "Password EAS",
};

/* ---- type gates: a key of a feature the (known) type lacks is dropped ---- */

static bool has_password_feature(enum slix_type t, enum slix_password k)
{
	bool has = (t == SLIX_TYPE_UNKNOWN);

	if (!has) {
		has = slix_type_has_password(t, k);
	}
	return has;
}

static bool has_privacy_feature(enum slix_type t)
{
	return has_password_feature(t, SLIX_PWD_PRIVACY);
}

static bool has_protection_feature(enum slix_type t)
{
	return (t == SLIX_TYPE_UNKNOWN) || (t == SLIX_TYPE_SLIX2);
}

static bool has_signature_feature(enum slix_type t)
{
	bool has = (t == SLIX_TYPE_UNKNOWN);

	if (!has) {
		has = slix_type_has_signature(t);
	}
	return has;
}

/* ---- value parsers ---- */

static int hex_exact(const struct mimc_kv_line *l, uint8_t *out, size_t want)
{
	uint8_t tmp[SLIX_SIGNATURE_LEN];
	size_t n = 0U;
	int ret;

	__ASSERT_NO_MSG(want <= sizeof(tmp));
	ret = mimc_kv_hex(l, tmp, sizeof(tmp), &n);
	if ((ret == 0) && (n != want)) {
		ret = -EBADMSG;
	}
	if ((ret == 0) && (out != NULL)) {
		(void)memcpy(out, tmp, want);
	}
	return ret;
}

static int load_bool(const struct mimc_kv_line *l, bool *out)
{
	int ret = 0;
	bool v = false;

	if (mimc_kv_value_is(l, "true")) {
		v = true;
	} else if (mimc_kv_value_is(l, "false")) {
		v = false;
	} else {
		ret = -EBADMSG;
	}
	if ((ret == 0) && (out != NULL)) {
		*out = v;
	}
	return ret;
}

static int load_caps(struct slix_data *d, const struct mimc_kv_line *l)
{
	int ret = 0;

	if (mimc_kv_value_is(l, CAPS_DEFAULT_TEXT)) {
		d->capabilities = SLIX_CAP_DEFAULT;
	} else if (mimc_kv_value_is(l, CAPS_ACCEPT_ALL_TEXT)) {
		d->capabilities = SLIX_CAP_ACCEPT_ALL;
	} else {
		ret = -EBADMSG;
	}
	return ret;
}

/* The key of @p l as a password kind, SLIX_PWD_COUNT if it is not one. */
static enum slix_password pwd_kind_of(const struct mimc_kv_line *l)
{
	enum slix_password found = SLIX_PWD_COUNT;

	for (unsigned int k = 0U; k < (unsigned int)SLIX_PWD_COUNT; k++) {
		if (mimc_kv_key_is(l, pwd_keys[k])) {
			found = (enum slix_password)k;
		}
	}
	return found;
}

/* The required-progress bit of a SLIX key, 0 if @p l is not one. */
static uint32_t bit_of(const struct mimc_kv_line *l)
{
	const enum slix_password k = pwd_kind_of(l);
	uint32_t bit = 0U;

	if (k != SLIX_PWD_COUNT) {
		bit = SLIX_REQ_PWD(k);
	} else if (mimc_kv_key_is(l, KEY_CAPS)) {
		bit = SLIX_REQ_CAPS;
	} else if (mimc_kv_key_is(l, KEY_SIG)) {
		bit = SLIX_REQ_SIG;
	} else if (mimc_kv_key_is(l, KEY_PRIVACY)) {
		bit = SLIX_REQ_PRIVACY;
	} else if (mimc_kv_key_is(l, KEY_PP_PTR)) {
		bit = SLIX_REQ_PP_PTR;
	} else if (mimc_kv_key_is(l, KEY_PP_COND)) {
		bit = SLIX_REQ_PP_COND;
	} else if (mimc_kv_key_is(l, KEY_LOCK_EAS)) {
		bit = SLIX_REQ_LOCK_EAS;
	} else if (mimc_kv_key_is(l, KEY_LOCK_PPL)) {
		bit = SLIX_REQ_LOCK_PPL;
	} else {
		/* not ours */
	}
	return bit;
}

static int consume_password(struct slix_data *d, const struct mimc_kv_line *l,
			    enum slix_password k)
{
	const enum slix_type t = slix_data_type(d);
	const bool keep = has_password_feature(t, k);
	int ret = hex_exact(l, keep ? d->password[k] : NULL, SLIX_PASSWORD_LEN);

	if ((ret == 0) && keep) {
		d->password_set |= (uint8_t)(1U << (unsigned int)k);
	}
	return ret;
}

static int consume(struct slix_data *d, const struct mimc_kv_line *l)
{
	const enum slix_type t = slix_data_type(d);
	const enum slix_password k = pwd_kind_of(l);
	int ret = -ENOENT;

	if (k != SLIX_PWD_COUNT) {
		ret = consume_password(d, l, k);
	} else if (mimc_kv_key_is(l, KEY_CAPS)) {
		ret = load_caps(d, l);
	} else if (mimc_kv_key_is(l, KEY_SIG)) {
		const bool keep = has_signature_feature(t);

		ret = hex_exact(l, keep ? d->signature : NULL, SLIX_SIGNATURE_LEN);
		d->has_signature = d->has_signature || ((ret == 0) && keep);
	} else if (mimc_kv_key_is(l, KEY_PRIVACY)) {
		ret = load_bool(l, has_privacy_feature(t) ? &d->privacy : NULL);
	} else if (mimc_kv_key_is(l, KEY_PP_PTR)) {
		ret = hex_exact(l, has_protection_feature(t) ? &d->protection_pointer : NULL, 1U);
	} else if (mimc_kv_key_is(l, KEY_PP_COND)) {
		ret = hex_exact(l, has_protection_feature(t) ? &d->protection_condition : NULL,
				1U);
	} else if (mimc_kv_key_is(l, KEY_LOCK_EAS)) {
		ret = load_bool(l, &d->lock_eas);
	} else if (mimc_kv_key_is(l, KEY_LOCK_PPL)) {
		ret = load_bool(l, has_protection_feature(t) ? &d->lock_ppl : NULL);
	} else {
		/* -ENOENT */
	}
	return ret;
}

int slix_load_line_req(struct slix_data *d, const struct mimc_kv_line *l, uint32_t version,
		       struct mimc_file_req *req)
{
	uint32_t bit;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	ret = iso15693_3_load_line_req(&d->iso15693_3, l, version, req);
	if (ret != -ENOENT) {
		return ret;
	}
	bit = bit_of(l);
	if ((req->seen & bit) != 0U) {
		return -EBADMSG;
	}
	ret = consume(d, l);
	if (ret == 0) {
		req->seen |= bit;
	}
	return ret;
}

int slix_load_check(const struct slix_data *d, const struct mimc_file_req *req)
{
	int ret;
	enum slix_type t;

	__ASSERT_NO_MSG((d != NULL) && (req != NULL));

	ret = iso15693_3_load_check(req);
	t = slix_data_type(d);
	if ((ret == 0) && (t == SLIX_TYPE_UNKNOWN)) {
		ret = -EBADMSG;
	}
	return ret;
}

int slix_load_hex_begin(struct slix_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			size_t *cap, struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(d != NULL);
	return iso15693_3_load_hex_begin(&d->iso15693_3, key, dst, cap, req);
}

int slix_load_hex_end(struct slix_data *d, const struct mimc_kv_line *key, size_t n,
		      struct mimc_file_req *req)
{
	__ASSERT_NO_MSG(d != NULL);
	return iso15693_3_load_hex_end(&d->iso15693_3, key, n, req);
}

/* ---- saving ---- */

static int comment(mimc_line_sink sink, void *ctx, const char *text)
{
	return mimc_kv_write_comment(sink, ctx, &text, 1U);
}

static int save_caps(const struct slix_data *d, mimc_line_sink sink, void *ctx)
{
	int ret = comment(sink, ctx,
			  "SLIX capabilities field affects emulation modes. Possible options: "
			  CAPS_DEFAULT_TEXT ", " CAPS_ACCEPT_ALL_TEXT);

	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_CAPS,
				       (d->capabilities == SLIX_CAP_ACCEPT_ALL)
					       ? CAPS_ACCEPT_ALL_TEXT
					       : CAPS_DEFAULT_TEXT);
	}
	return ret;
}

static int save_passwords(const struct slix_data *d, mimc_line_sink sink, void *ctx)
{
	int ret = comment(sink, ctx,
			  "Passwords are optional. If a password is omitted, a default value will "
			  "be used");

	for (unsigned int k = 0U; (ret == 0) && (k < (unsigned int)SLIX_PWD_COUNT); k++) {
		if ((d->password_set & (uint8_t)(1U << k)) != 0U) {
			ret = mimc_kv_write_hex(sink, ctx, pwd_keys[k], MIMC_KV_NO_INDEX,
					       d->password[k], SLIX_PASSWORD_LEN);
		}
	}
	return ret;
}

static int save_flags(const struct slix_data *d, enum slix_type t, mimc_line_sink sink,
		      void *ctx)
{
	int ret = 0;

	if (has_privacy_feature(t)) {
		ret = mimc_kv_write_str(sink, ctx, KEY_PRIVACY, d->privacy ? "true" : "false");
	}
	if ((ret == 0) && (t == SLIX_TYPE_SLIX2)) {
		ret = comment(sink, ctx, "Protection pointer configuration");
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_PP_PTR, MIMC_KV_NO_INDEX,
					       &d->protection_pointer, 1U);
		}
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_PP_COND, MIMC_KV_NO_INDEX,
					       &d->protection_condition, 1U);
		}
	}
	if (ret == 0) {
		ret = comment(sink, ctx, "SLIX Lock Bits");
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_LOCK_EAS, d->lock_eas ? "true" : "false");
	}
	if ((ret == 0) && (t == SLIX_TYPE_SLIX2)) {
		ret = mimc_kv_write_str(sink, ctx, KEY_LOCK_PPL, d->lock_ppl ? "true" : "false");
	}
	return ret;
}

int slix_save(const struct slix_data *d, mimc_line_sink sink, void *ctx)
{
	const enum slix_type t = slix_data_type(d);
	bool sig = d->has_signature;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if (t == SLIX_TYPE_UNKNOWN) {
		return -EINVAL;
	}
	if (sig) {
		sig = slix_type_has_signature(t);
	}
	ret = iso15693_3_save(&d->iso15693_3, sink, ctx);
	if (ret == 0) {
		const char *const title[2] = {MIMC_PROTOCOL_NAME_SLIX, " specific data"};

		ret = mimc_kv_write_comment(sink, ctx, title, 2U);
	}
	if (ret == 0) {
		ret = save_caps(d, sink, ctx);
	}
	if (ret == 0) {
		ret = save_passwords(d, sink, ctx);
	}
	if ((ret == 0) && sig) {
		ret = comment(sink, ctx,
			      "This is the card's originality signature, stored as read from the "
			      "card. It is never verified here.");
		if (ret == 0) {
			ret = mimc_kv_write_hex(sink, ctx, KEY_SIG, MIMC_KV_NO_INDEX, d->signature,
					       SLIX_SIGNATURE_LEN);
		}
	}
	if (ret == 0) {
		ret = save_flags(d, t, sink, ctx);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int slix_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			    uint32_t version, struct mimc_file_req *req)
{
	return slix_load_line_req(&d->slix, l, version, req);
}

static int slix_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return slix_load_hex_begin(&d->slix, key, dst, cap, req);
}

static int slix_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req)
{
	return slix_load_hex_end(&d->slix, key, n, req);
}

static int slix_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return slix_load_check(&d->slix, req);
}

static int slix_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return slix_save(&d->slix, sink, ctx);
}

const struct mimc_protocol_file_ops slix_file_ops = {
	.load_line = slix_ops_load_line,
	.load_hex_begin = slix_ops_hex_begin,
	.load_hex_end = slix_ops_hex_end,
	.load_check = slix_ops_check,
	.save = slix_ops_save,
};
