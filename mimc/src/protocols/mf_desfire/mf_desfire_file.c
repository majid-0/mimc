/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_desfire/mf_desfire_i.c
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* ".nfc" keys of the DESFire model. Behavioural reference: Flipper
 * lib/nfc/protocols/mf_desfire/mf_desfire_i.c:9-54 (key names), :386-560
 * (load), :562-850 (save) and mf_desfire.c:120-250 (order, the
 * "Application %02x%02x%02x" prefix). Differences: the keys come one line at
 * a time (no seek); a long line streams through the hooks; the model
 * is bounded: applications past MAX_APPS and files past MAX_FILES
 * are consumed and dropped, a file's data over FILE_MAX is skipped and
 * counted (data_len 0, as the read does); "Flags" is optional on load (Flipper
 * writes it always, so do we); every kept file needs "Access Rights"; a
 * value file's signed limits are written as the Flipper Zero firmware's uint32. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/mimc_protocols.h" /* MIMC_PROTOCOL_NAME_MF_DESFIRE */

#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_file.h"
#include "util/mimc_buf.h"

#define KEY_BUF       64U   /* longest key: "Application xxxxxx File 255 Limited Credit Enabled" */
#define IDS_LINE_MAX  85U   /* bytes in a value of a 255 B line */
#define FILE_IDS_MAX  32U   /* Flipper MF_DESFIRE_MAX_FILES */
#define NIBBLE_MAX    0x0FU
#define BYTE_MAX      255U

/* Field of a parsed key. */
enum field {
	F_VERSION,
	F_FREE_MEM,
	F_CKI,
	F_CC,
	F_FCD,
	F_FDL,
	F_KC,
	F_FLAGS,
	F_MAXK,
	F_KEYVER,
	F_APP_COUNT,
	F_APP_IDS,
	F_FILE_IDS,
	F_TYPE,
	F_COMM,
	F_AR,
	F_SIZE,
	F_HI,
	F_LO,
	F_LCV,
	F_LCE,
	F_MAX,
	F_CUR,
	F_KOPT,
	F_KVER,
	F_CLIM,
	F_DATA,
};

/* A parsed DESFire key. */
struct dkey {
	enum field f;
	bool picc;       /* PICC scope (else application) */
	uint8_t aid[MF_DESFIRE_APP_ID_SIZE];
	uint32_t idx;    /* N of "Key N Version" or "File N" */
};

/* ---- key text ---- */

struct kcur {
	const char *s;
	size_t n;
};

/* Does the key text at @p c start with the NUL-terminated @p lit? Character
 * by character (no memcmp on character data, rules 21.14/21.16).
 * @return the length of @p lit when it matches, 0 otherwise */
static size_t k_prefix(const struct kcur *c, const char *lit)
{
	size_t i = 0U;

	while ((lit[i] != '\0') && (i < c->n) && (c->s[i] == lit[i])) {
		i++;
	}
	return (lit[i] == '\0') ? i : 0U;
}

static bool k_eat(struct kcur *c, const char *lit)
{
	const size_t len = k_prefix(c, lit);

	if (len != 0U) {
		c->s = &c->s[len];
		c->n -= len;
	}
	return (len != 0U);
}

static bool k_is(const struct kcur *c, const char *lit)
{
	const size_t len = k_prefix(c, lit);

	return (len != 0U) && (len == c->n);
}

/* Decimal 0..255 without leading zeros. */
static bool k_uint(struct kcur *c, uint32_t *v)
{
	uint32_t x = 0U;
	size_t i = 0U;

	while ((i < c->n) && (c->s[i] >= '0') && (c->s[i] <= '9') && (i < 4U)) {
		const uint32_t digit = (uint32_t)(uint8_t)c->s[i];

		x = (x * 10U) + (digit - (uint32_t)'0');
		i++;
	}
	if ((i == 0U) || (x > BYTE_MAX) || ((i > 1U) && (c->s[0] == '0'))) {
		return false;
	}
	c->s = &c->s[i];
	c->n -= i;
	*v = x;
	return true;
}

/* Six hex digits, either case (Flipper writes lowercase). */
static bool k_aid(struct kcur *c, uint8_t aid[MF_DESFIRE_APP_ID_SIZE])
{
	bool ok = (c->n >= 6U);

	for (size_t i = 0U; ok && (i < MF_DESFIRE_APP_ID_SIZE); i++) {
		const int hi = mimc_kv_hex_digit(c->s[2U * i]);
		const int lo = mimc_kv_hex_digit(c->s[(2U * i) + 1U]);

		ok = (hi >= 0) && (lo >= 0);
		if (ok) {
			aid[i] = (uint8_t)(((uint32_t)hi << 4) | (uint32_t)lo);
		}
	}
	if (ok) {
		c->s = &c->s[6];
		c->n -= 6U;
	}
	return ok;
}

struct name {
	const char *s;
	enum field f;
};

static const struct name ks_names[] = {
	{"Change Key ID", F_CKI},
	{"Config Changeable", F_CC},
	{"Free Create Delete", F_FCD},
	{"Free Directory List", F_FDL},
	{"Key Changeable", F_KC},
	{"Flags", F_FLAGS},
	{"Max Keys", F_MAXK},
};

static const struct name file_names[] = {
	{"Type", F_TYPE},
	{"Communication Settings", F_COMM},
	{"Access Rights", F_AR},
	{"Size", F_SIZE},
	{"Hi Limit", F_HI},
	{"Lo Limit", F_LO},
	{"Limited Credit Value", F_LCV},
	{"Limited Credit Enabled", F_LCE},
	{"Max", F_MAX},
	{"Cur", F_CUR},
	{"Key Option", F_KOPT},
	{"Key Version", F_KVER},
	{"Counter Limit", F_CLIM},
};

static bool k_name(const struct kcur *c, const struct name *t, size_t n, enum field *f)
{
	bool found = false;

	for (size_t i = 0U; (i < n) && !found; i++) {
		if (k_is(c, t[i].s)) {
			*f = t[i].f;
			found = true;
		}
	}
	return found;
}

/* Key settings, "Key N Version" (after the scope prefix and its blank). */
static bool k_scope_tail(struct kcur *c, struct dkey *k)
{
	bool ok = k_name(c, ks_names, ARRAY_SIZE(ks_names), &k->f);
	bool key = false;

	if (!ok) {
		key = k_eat(c, "Key ");
	}
	if (key) {
		ok = k_uint(c, &k->idx);
		if (ok) {
			ok = k_is(c, " Version");
		}
		k->f = F_KEYVER;
	}
	return ok;
}

static bool k_file_tail(struct kcur *c, struct dkey *k)
{
	bool ok = false;
	bool file = false;

	if (k_is(c, "File IDs")) {
		k->f = F_FILE_IDS;
		ok = true;
	} else {
		file = k_eat(c, "File ");
	}
	if (file) {
		file = k_uint(c, &k->idx);
	}
	if (file) {
		if (c->n == 0U) {
			k->f = F_DATA;
			ok = true;
		} else if (k_eat(c, " ")) {
			ok = k_name(c, file_names, ARRAY_SIZE(file_names), &k->f);
		} else {
			/* not a key of ours */
		}
	}
	return ok;
}

/* "Application xxxxxx " then a key-settings or file key. */
static bool k_app(struct kcur *c, struct dkey *k)
{
	bool ok = k_aid(c, k->aid);
	struct kcur save;

	if (ok) {
		ok = k_eat(c, " ");
	}
	if (ok) {
		save = *c;
		ok = k_scope_tail(c, k);
		if (!ok) {
			*c = save;
			ok = k_file_tail(c, k);
		}
	}
	return ok;
}

/* @return true for a DESFire key, filled into @p k */
static bool parse_key(const struct mimc_kv_line *l, struct dkey *k)
{
	struct kcur c = {.s = l->key, .n = l->key_len};
	bool ok = false;

	mimc_wipe(k, sizeof(*k));
	if (k_is(&c, "PICC Version")) {
		k->f = F_VERSION;
		k->picc = true;
		ok = true;
	} else if (k_is(&c, "PICC Free Memory")) {
		k->f = F_FREE_MEM;
		k->picc = true;
		ok = true;
	} else if (k_eat(&c, "PICC ")) {
		k->picc = true;
		ok = k_scope_tail(&c, k);
	} else if (k_is(&c, "Application Count")) {
		k->f = F_APP_COUNT;
		ok = true;
	} else if (k_is(&c, "Application IDs")) {
		k->f = F_APP_IDS;
		ok = true;
	} else if (k_eat(&c, "Application ")) {
		ok = k_app(&c, k);
	} else {
		/* not a DESFire key */
	}
	return ok;
}

/* ---- values ---- */

static int val_bool(const struct mimc_kv_line *l, bool *out)
{
	int ret = 0;

	if (mimc_kv_value_is(l, "true")) {
		*out = true;
	} else if (mimc_kv_value_is(l, "false")) {
		*out = false;
	} else {
		ret = -EBADMSG;
	}
	return ret;
}

/* Exactly one hex byte, at most @p limit. */
static int val_byte(const struct mimc_kv_line *l, uint8_t limit, uint8_t *out)
{
	uint8_t b[1];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, b, sizeof(b), &n);

	if ((ret == 0) && ((n != 1U) || (b[0] > limit))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		*out = b[0];
	}
	return ret;
}

/* Flipper writes the signed value-file fields as uint32 (two's complement):
 * mf_desfire_s32_of reads them back. */
static uint32_t u32_of(int32_t v)
{
	return (uint32_t)v; /* modulo 2^32 (C11 6.3.1.3) */
}

/* ---- lookups ---- */

static struct mf_desfire_app *app_of(struct mf_desfire_data *d, const uint8_t *aid)
{
	struct mf_desfire_app *a = NULL;

	for (uint8_t i = 0U; (i < d->app_count) && (a == NULL); i++) {
		if (memcmp(d->app[i].id, aid, MF_DESFIRE_APP_ID_SIZE) == 0) {
			a = &d->app[i];
		}
	}
	return a;
}

static struct mf_desfire_file *file_of(struct mf_desfire_app *a, uint32_t id)
{
	struct mf_desfire_file *f = NULL;

	for (uint8_t i = 0U; (i < a->file_count) && (f == NULL); i++) {
		if ((uint32_t)a->file[i].id == id) {
			f = &a->file[i];
		}
	}
	return f;
}

static uint8_t keys_of(const struct mf_desfire_key_settings *ks)
{
	return (uint8_t)MIN(ks->max_keys, (uint8_t)MF_DESFIRE_MAX_KEYS);
}

static void add_skipped(struct mf_desfire_data *d, uint32_t n)
{
	const uint32_t s = (uint32_t)d->files_skipped + n;

	d->files_skipped = (uint8_t)MIN(s, (uint32_t)BYTE_MAX);
}

/* ---- loading ---- */

static uint32_t picc_bit(enum field f)
{
	uint32_t bit;

	switch (f) {
	case F_VERSION:
		bit = MF_DESFIRE_REQ_VERSION;
		break;
	case F_FREE_MEM:
		bit = MF_DESFIRE_REQ_FREE_MEM;
		break;
	case F_CKI:
		bit = MF_DESFIRE_REQ_CKI;
		break;
	case F_CC:
		bit = MF_DESFIRE_REQ_CC;
		break;
	case F_FCD:
		bit = MF_DESFIRE_REQ_FCD;
		break;
	case F_FDL:
		bit = MF_DESFIRE_REQ_FDL;
		break;
	case F_KC:
		bit = MF_DESFIRE_REQ_KC;
		break;
	case F_FLAGS:
		bit = MF_DESFIRE_REQ_FLAGS;
		break;
	case F_MAXK:
		bit = MF_DESFIRE_REQ_MAXK;
		break;
	case F_APP_COUNT:
		bit = MF_DESFIRE_REQ_APP_COUNT;
		break;
	case F_APP_IDS:
		bit = MF_DESFIRE_REQ_APP_IDS;
		break;
	default:
		bit = 0U; /* key versions: counted in next_index */
		break;
	}
	return bit;
}

static int load_ks(struct mf_desfire_key_settings *ks, uint8_t *versions, uint8_t *next,
		   const struct dkey *k, const struct mimc_kv_line *l)
{
	int ret;

	switch (k->f) {
	case F_CKI:
		ret = val_byte(l, NIBBLE_MAX, &ks->change_key_id);
		break;
	case F_CC:
		ret = val_bool(l, &ks->config_changeable);
		break;
	case F_FCD:
		ret = val_bool(l, &ks->free_create_delete);
		break;
	case F_FDL:
		ret = val_bool(l, &ks->free_directory_list);
		break;
	case F_KC:
		ret = val_bool(l, &ks->key_changeable);
		break;
	case F_FLAGS:
		ret = val_byte(l, NIBBLE_MAX, &ks->flags);
		break;
	case F_MAXK:
		ret = val_byte(l, NIBBLE_MAX, &ks->max_keys);
		break;
	default: /* F_KEYVER: in order, below the key count */
		ret = -EBADMSG;
		if ((k->idx == (uint32_t)*next) && (k->idx < (uint32_t)keys_of(ks))) {
			ret = val_byte(l, (uint8_t)BYTE_MAX, &versions[k->idx]);
		}
		if (ret == 0) {
			(*next)++;
		}
		break;
	}
	return ret;
}

static int load_app_count(struct mf_desfire_data *d, const struct mimc_kv_line *l)
{
	uint32_t v = 0U;
	int ret = mimc_kv_u32(l, &v);

	if ((ret == 0) && (v > BYTE_MAX)) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		d->apps_total = (uint8_t)v;
		d->app_count = (uint8_t)MIN(v, (uint32_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS);
	}
	return ret;
}

/* The ids are in app_ids: give each kept application its id. */
static void ids_to_apps(struct mf_desfire_data *d)
{
	for (uint8_t i = 0U; i < d->app_count; i++) {
		(void)memcpy(d->app[i].id, d->app_ids[i], MF_DESFIRE_APP_ID_SIZE);
	}
}

static int load_app_ids(struct mf_desfire_data *d, const struct mimc_kv_line *l)
{
	uint8_t b[IDS_LINE_MAX];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, b, sizeof(b), &n);

	if ((ret == 0) && (n != ((size_t)d->apps_total * MF_DESFIRE_APP_ID_SIZE))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		(void)memcpy(d->app_ids, b, (size_t)d->app_count * MF_DESFIRE_APP_ID_SIZE);
		ids_to_apps(d);
	}
	return ret;
}

static int load_file_ids(struct mf_desfire_data *d, struct mf_desfire_app *a,
			 const struct mimc_kv_line *l)
{
	uint8_t b[FILE_IDS_MAX];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, b, sizeof(b), &n);

	if ((ret == 0) && ((n == 0U) || (a->file_count != 0U))) {
		ret = -EBADMSG; /* empty, or a second "File IDs" */
	}
	if (ret == 0) {
		a->file_count = (uint8_t)MIN(n, (size_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES);
		for (uint8_t i = 0U; i < a->file_count; i++) {
			a->file[i].id = b[i];
		}
		add_skipped(d, (uint32_t)(n - a->file_count));
	}
	return ret;
}

static int load_access_rights(struct mf_desfire_file *f, const struct mimc_kv_line *l)
{
	uint8_t b[2U * MF_DESFIRE_ACCESS_RIGHTS_MAX];
	size_t n = 0U;
	int ret = mimc_kv_hex(l, b, sizeof(b), &n);

	if ((ret == 0) && ((n == 0U) || ((n % 2U) != 0U))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		f->access_rights_len = (uint8_t)(n / 2U);
		for (uint8_t i = 0U; i < f->access_rights_len; i++) {
			f->access_rights[i] =
				(uint16_t)((uint16_t)b[2U * i] | (uint16_t)((uint16_t)b[(2U * i) + 1U] << 8));
		}
	}
	return ret;
}

static bool is_record(uint8_t type)
{
	return (type == MF_DESFIRE_FILE_LINEAR_REC) || (type == MF_DESFIRE_FILE_CYCLIC_REC);
}

static int load_u32_field(struct mf_desfire_file *f, enum field fld, const struct mimc_kv_line *l)
{
	uint32_t v = 0U;
	const int ret = mimc_kv_u32(l, &v);

	if (ret == 0) {
		switch (fld) {
		case F_SIZE:
			if (is_record(f->type)) {
				f->rec_size = v;
			} else {
				f->size = v;
			}
			break;
		case F_HI:
			f->hi_limit = mf_desfire_s32_of(v);
			break;
		case F_LO:
			f->lo_limit = mf_desfire_s32_of(v);
			break;
		case F_LCV:
			f->limited_credit = mf_desfire_s32_of(v);
			break;
		case F_MAX:
			f->rec_max = v;
			break;
		case F_CUR:
			f->rec_cur = v;
			break;
		default: /* F_CLIM */
			f->tmac_counter_limit = v;
			break;
		}
	}
	return ret;
}

/* A file's data of @p n bytes is in: kept, or (over FILE_MAX) skipped and
 * counted with data_len 0, as the read does.
 */
static void data_done(struct mf_desfire_data *d, struct mf_desfire_file *f, size_t n)
{
	if (n > (size_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX) {
		f->data_len = 0U;
		add_skipped(d, 1U);
	} else {
		f->data_len = (uint16_t)n;
	}
}

/* A short "File N" data line. @p f NULL: a file this build does not keep,
 * consumed whatever its length.
 */
static int load_data_short(struct mf_desfire_data *d, struct mf_desfire_file *f,
			   const struct mimc_kv_line *l)
{
	uint8_t b[IDS_LINE_MAX];
	size_t n = 0U;
	const int ret = mimc_kv_hex(l, b, sizeof(b), &n);

	if ((ret == 0) && (f != NULL)) {
		if (n <= (size_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX) {
			(void)memcpy(f->data, b, n);
		}
		data_done(d, f, n);
	}
	return ret;
}

static int load_file_field(struct mf_desfire_file *f, const struct dkey *k,
			   const struct mimc_kv_line *l)
{
	int ret;

	switch (k->f) {
	case F_TYPE:
		/* any type: one this build does not know is kept, not read */
		ret = val_byte(l, (uint8_t)BYTE_MAX, &f->type);
		break;
	case F_COMM:
		ret = val_byte(l, (uint8_t)BYTE_MAX, &f->comm);
		break;
	case F_AR:
		ret = load_access_rights(f, l);
		break;
	case F_LCE:
		ret = val_bool(l, &f->limited_credit_enabled);
		break;
	case F_KOPT:
		ret = val_byte(l, (uint8_t)BYTE_MAX, &f->tmac_key_option);
		break;
	case F_KVER:
		ret = val_byte(l, (uint8_t)BYTE_MAX, &f->tmac_key_version);
		break;
	default:
		ret = load_u32_field(f, k->f, l);
		break;
	}
	return ret;
}

/* An application key. @p a NULL: an application past MAX_APPS (consumed). */
static int load_app_key(struct mf_desfire_data *d, struct mf_desfire_app *a, const struct dkey *k,
			const struct mimc_kv_line *l)
{
	struct mf_desfire_file *f;
	uint8_t next;
	int ret;

	if (a == NULL) {
		ret = 0;
	} else if (k->f == F_FILE_IDS) {
		ret = load_file_ids(d, a, l);
	} else if (k->f < F_APP_COUNT) {
		/* key versions of an app in order: the count so far is the first
		 * index whose version was not loaded; the model has no counter */
		next = 0U;
		while ((next < keys_of(&a->ks)) && (next < (uint8_t)k->idx)) {
			next++;
		}
		ret = load_ks(&a->ks, a->key_versions, &next, k, l);
	} else {
		f = file_of(a, k->idx);
		if ((f != NULL) && (k->f == F_DATA)) {
			ret = load_data_short(d, f, l);
		} else if (f != NULL) {
			ret = load_file_field(f, k, l);
		} else if ((k->idx <= BYTE_MAX) &&
			   (a->file_count == (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES)) {
			ret = (k->f == F_DATA) ? load_data_short(d, NULL, l) : 0; /* past MAX_FILES */
		} else {
			ret = -EBADMSG; /* not in "File IDs" */
		}
	}
	return ret;
}

static int load_desfire(struct mf_desfire_data *d, const struct dkey *k,
			const struct mimc_kv_line *l, struct mimc_file_req *req)
{
	const uint32_t bit = (k->picc || (k->f == F_APP_COUNT) || (k->f == F_APP_IDS)) ? picc_bit(k->f) : 0U;
	uint8_t next = (uint8_t)MIN(req->next_index, (uint32_t)MF_DESFIRE_MAX_KEYS);
	size_t n = 0U;
	int ret = 0;

	if ((bit != 0U) && ((req->seen & bit) != 0U)) {
		return -EBADMSG; /* a repeated PICC key */
	}
	if (k->f == F_VERSION) {
		ret = mimc_kv_hex(l, d->version, sizeof(d->version), &n);
		if ((ret == 0) && (n != MF_DESFIRE_VERSION_SIZE)) {
			ret = -EBADMSG;
		}
	} else if (k->f == F_FREE_MEM) {
		ret = mimc_kv_u32(l, &d->free_memory);
		d->has_free_memory = (ret == 0);
	} else if (k->f == F_APP_COUNT) {
		ret = load_app_count(d, l);
	} else if (k->f == F_APP_IDS) {
		ret = ((req->seen & MF_DESFIRE_REQ_APP_COUNT) != 0U) ? load_app_ids(d, l) : -EBADMSG;
	} else if (k->picc) {
		if ((k->f == F_KEYVER) && ((req->seen & MF_DESFIRE_REQ_MAXK) == 0U)) {
			ret = -EBADMSG;
		} else {
			ret = load_ks(&d->master, d->master_key_versions, &next, k, l);
		}
		if (ret == 0) {
			req->next_index = next;
		}
	} else if ((req->seen & MF_DESFIRE_REQ_APP_IDS) == 0U) {
		ret = -EBADMSG; /* an application key before "Application IDs" */
	} else {
		ret = load_app_key(d, app_of(d, k->aid), k, l);
	}
	if (ret == 0) {
		req->seen |= bit;
	}
	return ret;
}

int mf_desfire_load_line_req(struct mf_desfire_data *d, const struct mimc_kv_line *l,
			     uint32_t version, struct mimc_file_req *req)
{
	struct dkey k;
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (l != NULL) && (req != NULL));

	if (parse_key(l, &k)) {
		ret = load_desfire(d, &k, l, req);
	} else {
		ret = iso14443_4a_load_line_req(&d->iso14443_4a, l, version, req);
	}
	return ret;
}

/* Every kept file had its settings block (Flipper requires "Access Rights",
 * never empty), and a transaction MAC file's counter limit
 * fits the size its key option gives it on the air.
 */
static bool files_ok(const struct mf_desfire_data *d)
{
	bool ok = true;

	for (uint8_t i = 0U; ok && (i < d->app_count); i++) {
		const struct mf_desfire_app *a = &d->app[i];

		for (uint8_t j = 0U; ok && (j < a->file_count); j++) {
			const struct mf_desfire_file *f = &a->file[j];
			const size_t cl = mf_desfire_tmac_limit_size(f->tmac_key_option);

			ok = (f->access_rights_len >= 1U);
			if (ok && (f->type == MF_DESFIRE_FILE_TMAC) && (cl == 2U)) {
				ok = (f->tmac_counter_limit <= 0xFFFFU);
			}
		}
	}
	return ok;
}

int mf_desfire_load_check(const struct mimc_file_req *req, const struct mf_desfire_data *d)
{
	const uint32_t need = MF_DESFIRE_REQ_VERSION | MF_DESFIRE_REQ_CKI | MF_DESFIRE_REQ_CC |
			      MF_DESFIRE_REQ_FCD | MF_DESFIRE_REQ_FDL | MF_DESFIRE_REQ_KC |
			      MF_DESFIRE_REQ_MAXK | MF_DESFIRE_REQ_APP_COUNT;
	int ret;

	__ASSERT_NO_MSG((req != NULL) && (d != NULL));

	ret = iso14443_4a_load_check(req);
	if ((ret == 0) && (((req->seen & need) != need) ||
			   (req->next_index != (uint32_t)keys_of(&d->master)) ||
			   ((d->apps_total != 0U) && ((req->seen & MF_DESFIRE_REQ_APP_IDS) == 0U)))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		ret = files_ok(d) ? 0 : -EBADMSG;
	}
	return ret;
}

int mf_desfire_load_hex_begin(struct mf_desfire_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	struct mf_desfire_app *a;
	struct mf_desfire_file *f;
	struct dkey k;
	int ret = -EMSGSIZE;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (dst != NULL) && (cap != NULL) &&
			(req != NULL));

	if (!parse_key(key, &k)) {
		return iso14443_4a_load_hex_begin(&d->iso14443_4a, key, dst, cap, req);
	}
	*dst = NULL;
	*cap = 0U;
	if (k.f == F_APP_IDS) {
		ret = -EBADMSG;
		if (((req->seen & MF_DESFIRE_REQ_APP_COUNT) != 0U) &&
		    ((req->seen & MF_DESFIRE_REQ_APP_IDS) == 0U)) {
			*dst = &d->app_ids[0][0];
			*cap = (size_t)d->app_count * MF_DESFIRE_APP_ID_SIZE;
			ret = 0;
		}
	} else if ((k.f == F_DATA) && !k.picc) {
		ret = -EBADMSG;
		if ((req->seen & MF_DESFIRE_REQ_APP_IDS) != 0U) {
			a = app_of(d, k.aid);
			f = (a != NULL) ? file_of(a, k.idx) : NULL;
			if (f != NULL) {
				*dst = f->data;
				*cap = (size_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX;
				ret = 0;
			} else if ((a == NULL) ||
				   (a->file_count == (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES)) {
				ret = 0; /* an app or file this build does not keep: consumed */
			} else {
				/* not in "File IDs" */
			}
		}
	} else {
		/* a DESFire key that is never long */
	}
	return ret;
}

int mf_desfire_load_hex_end(struct mf_desfire_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req)
{
	struct mf_desfire_app *a;
	struct mf_desfire_file *f;
	struct dkey k;
	size_t cap;
	int ret = -EBADMSG;

	__ASSERT_NO_MSG((d != NULL) && (key != NULL) && (req != NULL));

	if (!parse_key(key, &k)) {
		return -EBADMSG;
	}
	if (k.f == F_APP_IDS) {
		cap = (size_t)d->app_count * MF_DESFIRE_APP_ID_SIZE;
		if ((d->apps_total == d->app_count) ? (n == cap) : (n == (cap + 1U))) {
			ids_to_apps(d);
			req->seen |= MF_DESFIRE_REQ_APP_IDS;
			ret = 0;
		}
	} else if (k.f == F_DATA) {
		a = app_of(d, k.aid);
		f = (a != NULL) ? file_of(a, k.idx) : NULL;
		if (f != NULL) {
			data_done(d, f, n); /* over FILE_MAX (n == cap + 1): skipped, counted */
		}
		ret = 0; /* a file this build does not keep: consumed */
	} else {
		/* begin never streams another key */
	}
	return ret;
}

/* ---- saving ---- */

struct out {
	mimc_line_sink sink;
	void *ctx;
	char key[KEY_BUF];
	size_t base; /* length of the scope prefix in key */
};

static void key_cat(struct out *o, size_t at, const char *s)
{
	const size_t n = strlen(s);

	__ASSERT_NO_MSG((at + n) < KEY_BUF);
	(void)memcpy(&o->key[at], s, n);
	o->key[at + n] = '\0';
}

/* key = prefix + @p tail */
static const char *key_with(struct out *o, const char *tail)
{
	key_cat(o, o->base, tail);
	return o->key;
}

static size_t u8_dec(char *s, uint8_t v)
{
	size_t n = 0U;

	if (v >= 100U) {
		s[n] = (char)('0' + (v / 100U));
		n++;
	}
	if (v >= 10U) {
		s[n] = (char)('0' + ((v / 10U) % 10U));
		n++;
	}
	s[n] = (char)('0' + (v % 10U));
	n++;
	s[n] = '\0';
	return n;
}

static int w_hex(struct out *o, const char *tail, const uint8_t *b, size_t n)
{
	return mimc_kv_write_hex(o->sink, o->ctx, key_with(o, tail), MIMC_KV_NO_INDEX, b, n);
}

static int w_u32(struct out *o, const char *tail, uint32_t v)
{
	return mimc_kv_write_u32(o->sink, o->ctx, key_with(o, tail), MIMC_KV_NO_INDEX, v);
}

static int w_bool(struct out *o, const char *tail, bool v)
{
	return mimc_kv_write_str(o->sink, o->ctx, key_with(o, tail), v ? "true" : "false");
}

static int save_ks(struct out *o, const struct mf_desfire_key_settings *ks,
		   const uint8_t *versions)
{
	char tail[24];
	size_t t;
	int ret = w_hex(o, "Change Key ID", &ks->change_key_id, 1U);

	if (ret == 0) {
		ret = w_bool(o, "Config Changeable", ks->config_changeable);
	}
	if (ret == 0) {
		ret = w_bool(o, "Free Create Delete", ks->free_create_delete);
	}
	if (ret == 0) {
		ret = w_bool(o, "Free Directory List", ks->free_directory_list);
	}
	if (ret == 0) {
		ret = w_bool(o, "Key Changeable", ks->key_changeable);
	}
	if (ret == 0) {
		ret = w_hex(o, "Flags", &ks->flags, 1U); /* always, as Flipper :672 */
	}
	if (ret == 0) {
		ret = w_hex(o, "Max Keys", &ks->max_keys, 1U);
	}
	for (uint8_t i = 0U; (ret == 0) && (i < keys_of(ks)); i++) {
		(void)memcpy(tail, "Key ", 4U);
		t = 4U + u8_dec(&tail[4], i);
		(void)memcpy(&tail[t], " Version", sizeof(" Version"));
		ret = w_hex(o, tail, &versions[i], 1U);
	}
	return ret;
}

static int save_file_type(struct out *o, const struct mf_desfire_file *f)
{
	int ret = 0;

	if ((f->type == MF_DESFIRE_FILE_STANDARD) || (f->type == MF_DESFIRE_FILE_BACKUP)) {
		ret = w_u32(o, "Size", f->size);
	} else if (f->type == MF_DESFIRE_FILE_VALUE) {
		ret = w_u32(o, "Hi Limit", u32_of(f->hi_limit));
		if (ret == 0) {
			ret = w_u32(o, "Lo Limit", u32_of(f->lo_limit));
		}
		if (ret == 0) {
			ret = w_u32(o, "Limited Credit Value", u32_of(f->limited_credit));
		}
		if (ret == 0) {
			ret = w_bool(o, "Limited Credit Enabled", f->limited_credit_enabled);
		}
	} else if (is_record(f->type)) {
		ret = w_u32(o, "Size", f->rec_size);
		if (ret == 0) {
			ret = w_u32(o, "Max", f->rec_max);
		}
		if (ret == 0) {
			ret = w_u32(o, "Cur", f->rec_cur);
		}
	} else if (f->type == MF_DESFIRE_FILE_TMAC) {
		ret = w_hex(o, "Key Option", &f->tmac_key_option, 1U);
		if (ret == 0) {
			ret = w_hex(o, "Key Version", &f->tmac_key_version, 1U);
		}
		if (ret == 0) {
			ret = w_u32(o, "Counter Limit", f->tmac_counter_limit);
		}
	} else {
		/* unknown type: Flipper writes no type fields either */
	}
	return ret;
}

static int save_file(struct out *o, size_t app_base, const struct mf_desfire_file *f)
{
	uint8_t ar[2U * MF_DESFIRE_ACCESS_RIGHTS_MAX];
	const size_t n = MIN(f->access_rights_len, (uint8_t)MF_DESFIRE_ACCESS_RIGHTS_MAX);
	size_t b;
	int ret;

	/* prefix "Application xxxxxx File N " */
	key_cat(o, app_base, "File ");
	b = app_base + 5U;
	b += u8_dec(&o->key[b], f->id);
	o->base = b;
	ret = w_hex(o, " Type", &f->type, 1U);
	if (ret == 0) {
		ret = w_hex(o, " Communication Settings", &f->comm, 1U);
	}
	for (size_t i = 0U; i < n; i++) {
		ar[2U * i] = (uint8_t)(f->access_rights[i] & 0xFFU);
		ar[(2U * i) + 1U] = (uint8_t)(f->access_rights[i] >> 8);
	}
	if (ret == 0) {
		ret = w_hex(o, " Access Rights", ar, 2U * n);
	}
	if (ret == 0) {
		key_cat(o, b, " ");
		o->base = b + 1U;
		ret = save_file_type(o, f);
	}
	if ((ret == 0) && (f->data_len > 0U)) {
		o->key[b] = '\0';
		ret = mimc_kv_write_hex_parts(o->sink, o->ctx, o->key, f->data,
					     MIN(f->data_len, (uint16_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX));
	}
	return ret;
}

static const char hexl[] = "0123456789abcdef";

static int save_app(struct out *o, const struct mf_desfire_app *a)
{
	uint8_t ids[CONFIG_MIMC_MF_DESFIRE_MAX_FILES];
	size_t b = sizeof("Application ") - 1U;
	int ret;

	key_cat(o, 0U, "Application ");
	for (size_t i = 0U; i < MF_DESFIRE_APP_ID_SIZE; i++) {
		o->key[b] = hexl[a->id[i] >> 4];
		o->key[b + 1U] = hexl[a->id[i] & 0x0FU];
		b += 2U;
	}
	key_cat(o, b, " ");
	b++;
	o->base = b;
	ret = save_ks(o, &a->ks, a->key_versions);
	if ((ret == 0) && (a->file_count > 0U)) {
		for (uint8_t i = 0U; i < a->file_count; i++) {
			ids[i] = a->file[i].id;
		}
		o->base = b;
		ret = w_hex(o, "File IDs", ids, a->file_count);
	}
	for (uint8_t i = 0U; (ret == 0) && (i < a->file_count); i++) {
		ret = save_file(o, b, &a->file[i]);
	}
	return ret;
}

int mf_desfire_save(const struct mf_desfire_data *d, mimc_line_sink sink, void *ctx)
{
	static const char *const comment[2] = {MIMC_PROTOCOL_NAME_MF_DESFIRE, " specific data"};
	struct out o = {.sink = sink, .ctx = ctx};
	int ret;

	__ASSERT_NO_MSG((d != NULL) && (sink != NULL));

	if ((d->app_count > (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS)) {
		return -EINVAL;
	}
	for (uint8_t i = 0U; i < d->app_count; i++) {
		if (d->app[i].file_count > (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES) {
			return -EINVAL;
		}
	}
	ret = iso14443_4a_save(&d->iso14443_4a, sink, ctx);
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, ctx, comment, ARRAY_SIZE(comment));
	}
	key_cat(&o, 0U, "PICC ");
	o.base = sizeof("PICC ") - 1U;
	if (ret == 0) {
		ret = w_hex(&o, "Version", d->version, MF_DESFIRE_VERSION_SIZE);
	}
	if ((ret == 0) && d->has_free_memory) {
		ret = w_u32(&o, "Free Memory", d->free_memory);
	}
	if (ret == 0) {
		ret = save_ks(&o, &d->master, d->master_key_versions);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, "Application Count", MIMC_KV_NO_INDEX, d->app_count);
	}
	if ((ret == 0) && (d->app_count > 0U)) {
		ret = mimc_kv_write_hex_parts(sink, ctx, "Application IDs", &d->app_ids[0][0],
					     (size_t)d->app_count * MF_DESFIRE_APP_ID_SIZE);
	}
	for (uint8_t i = 0U; (ret == 0) && (i < d->app_count); i++) {
		ret = save_app(&o, &d->app[i]);
	}
	return ret;
}

/* The file hooks of the protocol table (protocols/mimc_protocols.h): adapters
 * from the model union to this protocol's own functions.
 */
static int mf_desfire_ops_load_line(union mimc_protocol_data *d, const struct mimc_kv_line *l,
				  uint32_t version, struct mimc_file_req *req)
{
	return mf_desfire_load_line_req(&d->mf_desfire, l, version, req);
}

static int mf_desfire_ops_hex_begin(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				    uint8_t **dst, size_t *cap, struct mimc_file_req *req)
{
	return mf_desfire_load_hex_begin(&d->mf_desfire, key, dst, cap, req);
}

static int mf_desfire_ops_hex_end(union mimc_protocol_data *d, const struct mimc_kv_line *key,
				  size_t n, struct mimc_file_req *req)
{
	return mf_desfire_load_hex_end(&d->mf_desfire, key, n, req);
}

static int mf_desfire_ops_check(const struct mimc_file_req *req, union mimc_protocol_data *d)
{
	return mf_desfire_load_check(req, &d->mf_desfire);
}

static int mf_desfire_ops_save(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx)
{
	return mf_desfire_save(&d->mf_desfire, sink, ctx);
}

const struct mimc_protocol_file_ops mf_desfire_file_ops = {
	.load_line = mf_desfire_ops_load_line,
	.load_hex_begin = mf_desfire_ops_hex_begin,
	.load_hex_end = mf_desfire_ops_hex_end,
	.load_check = mf_desfire_ops_check,
	.save = mf_desfire_ops_save,
};
