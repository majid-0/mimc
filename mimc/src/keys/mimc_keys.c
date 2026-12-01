/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The keys file (L3b, R2b §D): lookup, add, remove, list.
 *
 * The file is streamed line by line through one static buffer; there is no
 * table, so the file size is bounded only by the storage backend. Every call
 * holds the shared storage lock (mimc_storage_lock) from open to close, so a
 * keys write never races a card save and the static state below is private
 * to the caller. Add and remove copy the old file to the storage staging
 * handle with the change applied and commit it (atomic: any error closes
 * without commit and the old file stays). A line too long to read is dropped
 * by that copy (logged with its number, never its text). Committing an empty file removes
 * it, so removing the last entry leaves "no keys"; mimc_keys_clear commits one without
 * reading the old file. */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_keys.h>
#include <mimc/mimc_protocol.h>

#include "storage/mimc_storage.h"
#include "util/mimc_kv.h"
#include "util/mimc_buf.h"
#include "keys/mimc_keys_test.h"
#include "protocols/mimc_protocols.h"

LOG_MODULE_REGISTER(mimc_keys, LOG_LEVEL_INF);

/* A line is at most LINE_CAP - 1 characters, with "\n" or "\r\n" (parity: a
 * line that fits with LF fits with CRLF). The buffer holds that plus the CR
 * (BUF_CAP bytes read) and a NUL. */
#define LINE_CAP ((size_t)CONFIG_MIMC_KEYS_LINE_MAX)
#define BUF_CAP  (LINE_CAP + 1U)

#define NO_INDEX UINT32_MAX
#define UID_MAX  10U
#define KEY_MAX  16U /* longest key of the ulpwd/ulc/classic kinds */

/* Lines built on the stack by one add call. The simple kinds fit 96
 * characters; a DESFire line with a 48-digit 3K3DES key and a 10-byte UID is
 * 111, so 128. The keys module's own streaming line buffer is static. */
#define SIMPLE_LINE_MAX  96U
#define DESFIRE_LINE_MAX 128U

struct kind_info {
	uint8_t kind;
	const char *name;
	size_t hex_len; /* digits */
};

/* Every simple kind, in the order the shell lists them. DESFire and MFP lines
 * carry attributes, not one optional UID, so they have their own parser and
 * writer (MIMC_KEY_KIND_DESFIRE / MIMC_KEY_KIND_MFP). */
#define KIND_COUNT 4U
BUILD_ASSERT((MIMC_KEY_KIND_ULPWD == 0U) && (MIMC_KEY_KIND_ULC == 1U) &&
	     (MIMC_KEY_KIND_CLASSIC == 2U) && (MIMC_KEY_KIND_DESFIRE == 3U) &&
	     (MIMC_KEY_KIND_MFP == 4U) && (MIMC_KEY_KIND_UL_AES == 5U), "kind values");
static const struct kind_info kinds[KIND_COUNT] = {
	{MIMC_KEY_KIND_ULPWD, "ulpwd", 8U},
	{MIMC_KEY_KIND_ULC, "ulc", 32U},
	{MIMC_KEY_KIND_CLASSIC, "classic", 12U},
	{MIMC_KEY_KIND_UL_AES, "ulaes", 32U},
};

/* The simple-kind row of @p kind, or NULL (DESFire/MFP/bad). */
static const struct kind_info *kind_info_of(uint8_t kind)
{
	const struct kind_info *found = NULL;

	for (size_t i = 0U; (i < ARRAY_SIZE(kinds)) && (found == NULL); i++) {
		if (kinds[i].kind == kind) {
			found = &kinds[i];
		}
	}
	return found;
}

/* One entry line, decoded. */
struct entry {
	uint8_t kind;
	uint8_t key[MIMC_DESFIRE_KEY_MAX];
	size_t key_len;
	uint8_t uid[UID_MAX];
	size_t uid_len; /* 0 = unscoped */
	uint8_t aid[3]; /* DESFire */
	uint8_t key_no;
	uint8_t type;
	uint16_t block; /* MFP key block */
};

/* The reader over the open keys file. */
struct reader {
	size_t pos;      /* start of the unread part of line_buf */
	size_t fill;     /* bytes in line_buf */
	uint32_t lineno; /* lines returned so far (1-based number of the last) */
	bool eof;
	bool exists;     /* the file was found and is open in @c file */
	bool skip;       /* the rest of a line longer than the buffer is being dropped */
	bool too_long;   /* the last -EBADMSG of next_line() was a line too long */
};

/* All used only with the storage lock held. */
static char line_buf[BUF_CAP + 1U];
static struct mimc_storage_file rfile;
static struct mimc_storage_file wfile;
static struct reader rd;

/* Line of the last -EBADMSG (read by mimc_keys_error_line without the lock). */
static atomic_t err_line = ATOMIC_INIT(0);

uint32_t mimc_keys_error_line(void)
{
	return (uint32_t)atomic_get(&err_line);
}

/* ---- text helpers ---- */

static bool is_blank(char c)
{
	return (c == ' ') || (c == '\t');
}

/* Decode @p n contiguous digits into n/2 bytes of @p out (@p limit bytes).
 * Nothing is written on failure (mimc_kv_hex_contig). */
static bool hex_decode(const char *s, size_t n, uint8_t *out, size_t limit)
{
	return mimc_kv_hex_contig(s, n, out, limit) == 0;
}

static bool uid_digits_ok(size_t digits)
{
	return (digits == 8U) || (digits == 14U) || (digits == 20U);
}

/* Trim leading and trailing blanks in place: the text moves to the start of
 * @p line, so a blank-only line becomes "". @p line is NUL-terminated and
 * writable. @return @p line */
static char *trim(char *line)
{
	char *p = line;
	size_t n;

	while (is_blank(*p)) {
		p++;
	}
	n = strlen(p);
	while ((n > 0U) && is_blank(p[n - 1U])) {
		n--;
		p[n] = '\0';
	}
	if (p != line) {
		(void)memmove(line, p, n + 1U);
	}
	return line;
}

static bool is_skip(const char *trimmed)
{
	return (trimmed[0] == '\0') || (trimmed[0] == '#');
}

/* Next blank-separated token of @p *p. @return length (0 = none left). */
static size_t next_token(const char **p, const char **tok)
{
	const char *s = *p;
	size_t n = 0U;

	while (is_blank(*s)) {
		s++;
	}
	*tok = s;
	while ((s[n] != '\0') && !is_blank(s[n])) {
		n++;
	}
	*p = &s[n];
	return n;
}

static bool tok_is(const char *tok, size_t n, const char *word)
{
	return (strlen(word) == n) && (strncmp(tok, word, n) == 0);
}

/* No token left, or a '#' token: the rest of the line is a comment. */
static bool ends_entry(const char *tok, size_t n)
{
	return (n == 0U) || (tok[0] == '#');
}

/* Split an attribute token "<name>=<value>". @return false when it holds no
 * '=', an empty name or an empty value. */
static bool attr_split(const char *tok, size_t n, const char **name, size_t *name_len,
		       const char **val, size_t *val_len)
{
	const char *eq = memchr(tok, '=', n);
	bool ok = false;

	if ((eq != NULL) && (eq != tok)) {
		const size_t nl = (size_t)(eq - tok);
		const size_t vl = n - nl - 1U;

		if (vl > 0U) {
			*name = tok;
			*name_len = nl;
			*val = &eq[1];
			*val_len = vl;
			ok = true;
		}
	}
	return ok;
}

/* Decode 1..3 decimal digits into @p out (@p max at most 999). */
static bool decode_uint8(const char *s, size_t n, uint8_t limit, uint8_t *out)
{
	uint32_t v = 0U;
	bool ok = (n > 0U) && (n <= 3U);

	for (size_t i = 0U; ok && (i < n); i++) {
		if ((s[i] < '0') || (s[i] > '9')) {
			ok = false;
		} else {
			v = (v * 10U) + (uint32_t)s[i] - (uint32_t)'0';
			ok = (v <= (uint32_t)limit);
		}
	}
	if (ok) {
		*out = (uint8_t)v;
	}
	return ok;
}

/* Decode a "type=" value into its key type and key length. A type this build
 * does not hold (des/lrp) is refused: a wrong guess must never reach a card. */
static bool desfire_type_parse(const char *val, size_t n, uint8_t *type, uint8_t *key_len)
{
	bool ok = true;

	if (tok_is(val, n, "aes")) {
		*type = MIMC_DESFIRE_KEY_TYPE_AES;
		*key_len = 16U;
	} else if (tok_is(val, n, "2k3des")) {
		*type = MIMC_DESFIRE_KEY_TYPE_2K3DES;
		*key_len = 16U;
	} else if (tok_is(val, n, "3k3des")) {
		*type = MIMC_DESFIRE_KEY_TYPE_3K3DES;
		*key_len = 24U;
	} else {
		ok = false;
	}
	return ok;
}

/* Decode "desfire <32|48 hex> app=<6 hex> key=<0..13>
 * type=<aes|2k3des|3k3des> [uid=<hex>]" starting after the kind token. The
 * attributes may be in any order; each one once. A 3K3DES key is 48 hex
 * digits, AES and 2K3DES 32; a type that does not match the key length is
 * refused. @return 0, -EBADMSG */
static int parse_desfire(const char **pp, struct entry *e)
{
	const char *p = *pp;
	const char *tok = NULL;
	const char *name = NULL;
	const char *val = NULL;
	size_t n = next_token(&p, &tok);
	size_t name_n = 0U;
	size_t val_n = 0U;
	bool have_app = false;
	bool have_key = false;
	bool have_type = false;
	bool have_uid = false;
	bool done = false;
	bool key_ok = false;
	int ret = -EBADMSG;

	if ((n == 32U) || (n == 48U)) {
		key_ok = hex_decode(tok, n, e->key, sizeof(e->key));
	}
	if (key_ok) {
		e->key_len = n / 2U;
		while (!done) {
			n = next_token(&p, &tok);
			if (ends_entry(tok, n)) {
				done = true;
			} else if (!attr_split(tok, n, &name, &name_n, &val, &val_n)) {
				ret = -EBADMSG;
				break;
			} else if (tok_is(name, name_n, "app")) {
				bool ok = !have_app && (val_n == 6U);

				if (ok) {
					ok = hex_decode(val, val_n, e->aid, sizeof(e->aid));
				}
				if (!ok) {
					break;
				}
				have_app = true;
			} else if (tok_is(name, name_n, "key")) {
				bool ok = !have_key;

				if (ok) {
					ok = decode_uint8(val, val_n, MIMC_DESFIRE_KEY_NO_MAX,
						    &e->key_no);
				}
				if (!ok) {
					break;
				}
				have_key = true;
			} else if (tok_is(name, name_n, "type")) {
				uint8_t type = 0U;
				uint8_t key_len = 0U;
				bool ok = !have_type;

				if (ok) {
					ok = desfire_type_parse(val, val_n, &type, &key_len);
				}
				if (!ok || (e->key_len != (size_t)key_len)) {
					break;
				}
				e->type = type;
				have_type = true;
			} else if (tok_is(name, name_n, "uid")) {
				bool ok = !have_uid && uid_digits_ok(val_n);

				if (ok) {
					ok = hex_decode(val, val_n, e->uid, sizeof(e->uid));
				}
				if (!ok) {
					break;
				}
				e->uid_len = val_n / 2U;
				have_uid = true;
			} else {
				break; /* unknown attribute */
			}
		}
		if (done && have_app && have_key && have_type) {
			ret = 0;
		}
	}
	return ret;
}

/* Decode exactly four hex digits into @p out. @return 0, -EBADMSG */
static int decode_hex16(const char *s, size_t n, uint16_t *out)
{
	uint8_t b[2];
	bool args_ok = (s != NULL) && (n == 4U);
	bool decoded = false;
	int ret = -EBADMSG;

	if (args_ok) {
		decoded = hex_decode(s, n, b, sizeof(b));
	}
	if (decoded) {
		*out = (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
		ret = 0;
	}
	return ret;
}

/* Decode "mfp <32 hex> block=<4 hex> [uid=<hex>]" starting after the kind
 * token. The attributes may be in any order; each one once.
 * @return 0, -EBADMSG */
static int parse_mfp(const char **pp, struct entry *e)
{
	const char *p = *pp;
	const char *tok = NULL;
	const char *name = NULL;
	const char *val = NULL;
	size_t n = next_token(&p, &tok);
	size_t name_n = 0U;
	size_t val_n = 0U;
	bool have_block = false;
	bool have_uid = false;
	bool done = false;
	bool key_ok = false;
	int ret = -EBADMSG;

	if (n == 32U) {
		key_ok = hex_decode(tok, n, e->key, sizeof(e->key));
	}
	if (key_ok) {
		e->key_len = n / 2U;
		while (!done) {
			n = next_token(&p, &tok);
			if (ends_entry(tok, n)) {
				done = true;
			} else if (!attr_split(tok, n, &name, &name_n, &val, &val_n)) {
				break;
			} else if (tok_is(name, name_n, "block")) {
				int block_ret = -EBADMSG;

				if (have_block) {
					break;
				}
				block_ret = decode_hex16(val, val_n, &e->block);
				if (block_ret != 0) {
					break;
				}
				if ((e->block < 0x4000U) || (e->block > 0x404FU)) {
					break;
				}
				have_block = true;
			} else if (tok_is(name, name_n, "uid")) {
				bool ok = !have_uid && uid_digits_ok(val_n);

				if (ok) {
					ok = hex_decode(val, val_n, e->uid, sizeof(e->uid));
				}
				if (!ok) {
					break;
				}
				e->uid_len = val_n / 2U;
				have_uid = true;
			} else {
				break; /* unknown attribute */
			}
		}
		if (done && have_block) {
			ret = 0;
		}
	}
	return ret;
}

/* Decode a trimmed entry line "<kind> <hex> [uid]" or a DESFire/MFP entry.
 * @return 0, -EBADMSG */
static int parse_entry(const char *line, struct entry *e)
{
	const char *p = line;
	const char *tok = NULL;
	size_t n = next_token(&p, &tok);
	int ret = -EBADMSG;

	mimc_wipe(e, sizeof(*e)); /* a refused line leaves no key on the stack */
	if (tok_is(tok, n, "desfire")) {
		e->kind = MIMC_KEY_KIND_DESFIRE;
		ret = parse_desfire(&p, e);
	} else if (tok_is(tok, n, "mfp")) {
		e->kind = MIMC_KEY_KIND_MFP;
		ret = parse_mfp(&p, e);
	} else {
		size_t k = 0U;

		while ((k < ARRAY_SIZE(kinds)) && !tok_is(tok, n, kinds[k].name)) {
			k++;
		}
		if (k < ARRAY_SIZE(kinds)) {
			bool key_ok = false;

			n = next_token(&p, &tok);
			/* hex_decode writes the entry: never the right operand of && (MISRA 13.5) */
			if (n == kinds[k].hex_len) {
				key_ok = hex_decode(tok, n, e->key, sizeof(e->key));
			}
			if (key_ok) {
				bool uid_ok = false;

				e->kind = kinds[k].kind;
				e->key_len = n / 2U;
				e->uid_len = 0U;
				n = next_token(&p, &tok);
				if (ends_entry(tok, n)) {
					ret = 0;
				} else {
					if (uid_digits_ok(n)) {
						uid_ok = hex_decode(tok, n, e->uid,
								    sizeof(e->uid));
					}
					if (uid_ok) {
						e->uid_len = n / 2U;
						n = next_token(&p, &tok);
						ret = ends_entry(tok, n) ? 0 : -EBADMSG;
					}
				}
			}
		}
	}
	if (ret != 0) {
		mimc_wipe(e, sizeof(*e));
	}
	return ret;
}

/* ---- the lock and the reader ---- */

static int begin(void)
{
	const int ret = mimc_storage_lock();

	if (ret == 0) {
		(void)atomic_set(&err_line, 0);
		mimc_wipe(&rd, sizeof(rd));
	}
	return ret;
}

static void end(void)
{
	mimc_storage_unlock();
}

/* A malformed line @p rd.lineno: remember it for mimc_keys_error_line. */
static int bad_line(void)
{
	(void)atomic_set(&err_line, (atomic_val_t)rd.lineno);
	return -EBADMSG;
}

/* Open the keys file for reading. A missing file is an empty one. */
static int reader_open(void)
{
	int ret = mimc_storage_open(&rfile, MIMC_STORAGE_KEYS, NULL, false);

	if (ret == 0) {
		rd.exists = true;
	} else if (ret == -ENOENT) {
		rd.eof = true;
		ret = 0;
	} else {
		/* storage error */
	}
	return ret;
}

static void reader_close(void)
{
	if (rd.exists) {
		(void)mimc_storage_close(&rfile, false);
	}
	/* No key text stays in RAM after the call (line_buf held the last chunk). */
	mimc_wipe(line_buf, sizeof(line_buf));
	mimc_wipe(&rd, sizeof(rd));
}

/* Next line, NUL-terminated in line_buf, without its "\n" or "\r\n".
 * @return 1 (*line, *len set), 0 at the end of the file, -EBADMSG a line
 *         that does not fit (rd.lineno is its number; the next call goes on after it), a read
 *         error */
static int next_line(char **line, size_t *len)
{
	int ret = 2; /* working */

	while (ret == 2) {
		char *start = &line_buf[rd.pos];
		const char *nl = memchr(start, '\n', rd.fill - rd.pos);

		if (rd.skip) {
			/* the rest of a line too long for the buffer: dropped up to its end */
			if (nl != NULL) {
				const ptrdiff_t d = nl - start; /* >= 0 */

				rd.pos += (size_t)d + 1U;
				rd.skip = false;
			} else {
				rd.pos = rd.fill;
				rd.skip = !rd.eof;
			}
			start = &line_buf[rd.pos];
			nl = memchr(start, '\n', rd.fill - rd.pos);
		}
		if ((nl != NULL) || (rd.eof && (rd.fill > rd.pos))) {
			const ptrdiff_t d = (nl != NULL) ? (nl - start) : 0; /* >= 0 */
			size_t n = (nl != NULL) ? (size_t)d : (rd.fill - rd.pos);

			rd.pos += n + ((nl != NULL) ? 1U : 0U);
			start[n] = '\0';
			if ((n > 0U) && (start[n - 1U] == '\r')) {
				n--;
				start[n] = '\0';
			}
			rd.lineno++;
			*line = start;
			*len = n;
			/* too long, or a NUL byte inside (strlen would truncate it) */
			rd.too_long = (n >= LINE_CAP);
			ret = (!rd.too_long && (strlen(start) == n)) ? 1 : -EBADMSG;
		} else if (rd.eof) {
			ret = 0;
		} else {
			if (rd.pos > 0U) {
				rd.fill -= rd.pos;
				(void)memmove(line_buf, &line_buf[rd.pos], rd.fill);
				rd.pos = 0U;
			}
			if (rd.fill >= BUF_CAP) {
				/* no line end in a full buffer: this line is too long; its rest is
				 * dropped by the next call
				 */
				rd.lineno++;
				rd.fill = 0U;
				rd.skip = true;
				rd.too_long = true;
				ret = -EBADMSG;
			} else {
				const ssize_t r = mimc_storage_read(
					&rfile, (uint8_t *)&line_buf[rd.fill], BUF_CAP - rd.fill);

				if (r < 0) {
					ret = (int)r;
				} else if (r == 0) {
					rd.eof = true;
				} else {
					rd.fill += (size_t)r;
				}
			}
		}
	}
	return ret;
}

/* ---- lookup ---- */

struct pick {
	bool have;   /* a key is in the buffer */
	bool scoped; /* ... and it is UID-scoped */
};

static bool uid_equal(const struct entry *e, const uint8_t *uid, size_t uid_len)
{
	bool eq = (e->uid_len == uid_len);

	for (size_t i = 0U; eq && (i < uid_len); i++) {
		eq = (e->uid[i] == uid[i]);
	}
	return eq;
}

/* First scoped match wins; else the first unscoped entry. */
static void pick_key(struct pick *pk, const struct entry *e, const uint8_t *uid, size_t uid_len,
		     uint8_t *buf)
{
	const bool scoped = (e->uid_len != 0U) && uid_equal(e, uid, uid_len);
	const bool unscoped = (e->uid_len == 0U);

	if ((scoped && !pk->scoped) || (unscoped && !pk->have)) {
		(void)memcpy(buf, e->key, e->key_len);
		pk->have = true;
		pk->scoped = pk->scoped || scoped;
	}
}

static int lookup_locked(const uint8_t *uid, size_t uid_len, struct mimc_auth *out,
			 uint8_t pwd_buf[4], uint8_t key_buf[16])
{
	struct pick pwd = {false, false};
	struct pick ulc = {false, false};
	char *line = NULL;
	size_t len = 0U;
	bool done = false;
	int ret = reader_open();

	while ((ret == 0) && !done) {
		const int r = next_line(&line, &len);

		if (r == 1) {
			const char *t = trim(line);
			struct entry e;

			if (!is_skip(t)) {
				ret = parse_entry(t, &e);
				if (ret == 0) {
					if (e.kind == MIMC_KEY_KIND_ULPWD) {
						pick_key(&pwd, &e, uid, uid_len, pwd_buf);
					} else if (e.kind == MIMC_KEY_KIND_ULC) {
						pick_key(&ulc, &e, uid, uid_len, key_buf);
					} else {
						/* classic, mfp, ulaes: their own lookups */
					}
				} else {
					(void)bad_line();
				}
				mimc_wipe(&e, sizeof(e)); /* no key left on the stack */
			}
		} else if (r == 0) {
			done = true;
		} else {
			ret = r;
			if (r == -EBADMSG) {
				(void)bad_line();
			}
		}
	}
	reader_close();
	out->ul_pwd = ((ret == 0) && pwd.have) ? pwd_buf : NULL;
	out->ulc_key = ((ret == 0) && ulc.have) ? key_buf : NULL;
	if (ret != 0) {
		/* Leave no key from before the failure in the caller's buffers. */
		mimc_wipe(pwd_buf, 4U);
		mimc_wipe(key_buf, KEY_MAX);
	}
	return ret;
}

int mimc_keys_lookup(const uint8_t *uid, size_t uid_len, struct mimc_auth *out, uint8_t pwd_buf[4],
		    uint8_t key_buf[16])
{
	int ret = -EINVAL;
	const bool uid_ok = ((uid != NULL) && ((uid_len == 4U) || (uid_len == 7U) ||
					       (uid_len == 10U))) ||
			    ((uid == NULL) && (uid_len == 0U));

	/* First, whatever happens next: no key from before this call (and no
	 * stale pointer) is left in what the caller passed. */
	if (out != NULL) {
		out->ul_pwd = NULL;
		out->ulc_key = NULL;
		out->classic_keys = NULL; /* Classic keys come from mimc_keys_lookup_classic */
		out->classic_key_count = 0U;
		/* DESFire keys come from mimc_keys_lookup_desfire */
		out->desfire_keys = NULL;
		out->desfire_key_count = 0U;
		/* MFP and UL AES keys come from their own lookups */
		out->mfp_keys = NULL;
		out->mfp_key_count = 0U;
		out->ul_aes_key = NULL;
	}
	if (pwd_buf != NULL) {
		mimc_wipe(pwd_buf, 4U);
	}
	if (key_buf != NULL) {
		mimc_wipe(key_buf, KEY_MAX);
	}
	if ((out != NULL) && (pwd_buf != NULL) && (key_buf != NULL) && uid_ok) {
		ret = begin();
		if (ret == 0) {
			ret = lookup_locked(uid, uid_len, out, pwd_buf, key_buf);
			end();
		}
	}
	return ret;
}

/* ---- classic lookup ---- */

#if defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)
/* The published factory keys a Classic read tries after the saved ones. Public values,
 * still secrets here: never printed or logged. Adding a value is a ticket.
 */
#define CLASSIC_FACTORY_COUNT 3U

static const uint8_t classic_factory_keys[CLASSIC_FACTORY_COUNT][MIMC_KEYS_CLASSIC_LEN] = {
	/* NXP transport key of a blank card */
	{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU},
	/* the public MAD key A (NXP AN10787) */
	{0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U},
	/* the public NFC Forum NDEF key (NXP AN1304) */
	{0xD3U, 0xF7U, 0xD3U, 0xF7U, 0xD3U, 0xF7U},
};
#endif

static bool key_known(uint8_t keys[][MIMC_KEYS_CLASSIC_LEN], size_t n, const uint8_t *key)
{
	bool known = false;

	for (size_t i = 0U; (i < n) && !known; i++) {
		known = (memcmp(keys[i], key, MIMC_KEYS_CLASSIC_LEN) == 0);
	}
	return known;
}

/* One pass over the file: the classic entries scoped to @p uid (@p scoped_pass)
 * or the unscoped ones, appended to @p keys after *@p n, de-duplicated, up to
 * @p limit. The whole file is still read after @p limit is reached, so a malformed
 * line is always reported. */
static int classic_pass(bool scoped_pass, const uint8_t *uid, size_t uid_len,
			uint8_t keys[][MIMC_KEYS_CLASSIC_LEN], size_t limit, size_t *n)
{
	char *line = NULL;
	size_t len = 0U;
	bool done = false;
	int ret;

	mimc_wipe(&rd, sizeof(rd));
	ret = reader_open();
	while ((ret == 0) && !done) {
		const int r = next_line(&line, &len);

		if (r == 1) {
			const char *t = trim(line);
			struct entry e;

			if (!is_skip(t)) {
				ret = parse_entry(t, &e);
				if (ret != 0) {
					(void)bad_line();
				} else if (e.kind == MIMC_KEY_KIND_CLASSIC) {
					bool mine;

					if (scoped_pass) { /* MISRA 13.5 / 10.4: plain branches */
						mine = (e.uid_len != 0U);
						if (mine) {
							mine = uid_equal(&e, uid, uid_len);
						}
					} else {
						mine = (e.uid_len == 0U);
					}

					if (mine && (*n < limit) && !key_known(keys, *n, e.key)) {
						(void)memcpy(keys[*n], e.key,
							     MIMC_KEYS_CLASSIC_LEN);
						(*n)++;
					}
				} else {
					/* another kind */
				}
				mimc_wipe(&e, sizeof(e)); /* no key left on the stack */
			}
		} else if (r == 0) {
			done = true;
		} else {
			ret = r;
			if (r == -EBADMSG) {
				(void)bad_line();
			}
		}
	}
	reader_close();
	return ret;
}

int mimc_keys_lookup_classic(const uint8_t *uid, size_t uid_len, uint8_t keys[][MIMC_KEYS_CLASSIC_LEN],
			    size_t limit, size_t *n)
{
	int ret = -EINVAL;
	const bool uid_ok = ((uid != NULL) && ((uid_len == 4U) || (uid_len == 7U) ||
					       (uid_len == 10U))) ||
			    ((uid == NULL) && (uid_len == 0U));

	if (n != NULL) {
		*n = 0U;
	}
	if ((keys != NULL) && (limit > 0U)) {
		mimc_wipe(keys, limit * MIMC_KEYS_CLASSIC_LEN);
	}
	if ((keys != NULL) && (n != NULL) && (limit > 0U) && uid_ok) {
		ret = begin();
		if (ret == 0) {
			ret = classic_pass(true, uid, uid_len, keys, limit, n);
			if (ret == 0) {
				ret = classic_pass(false, uid, uid_len, keys, limit, n);
			}
			end();
		}
		if (ret != 0) {
			*n = 0U;
			mimc_wipe(keys, limit * MIMC_KEYS_CLASSIC_LEN);
		}
	}
	return ret;
}

/* ---- DESFire lookup ---- */

/* Index of the row with @p e's application and key number, -1 when none. */
static ssize_t desfire_slot_index(const struct mimc_desfire_key *keys, size_t n,
				  const struct entry *e)
{
	ssize_t found = -1;

	for (size_t i = 0U; (i < n) && (found < 0); i++) {
		if ((keys[i].key_no == e->key_no) &&
		    (memcmp(keys[i].aid, e->aid, sizeof(e->aid)) == 0)) {
			found = (ssize_t)i;
		}
	}
	return found;
}

static void desfire_fill(struct mimc_desfire_key *out, const struct entry *e)
{
	(void)memcpy(out->aid, e->aid, sizeof(out->aid));
	out->key_no = e->key_no;
	out->type = e->type;
	out->len = (uint8_t)e->key_len;
	(void)memcpy(out->key, e->key, e->key_len);
	(void)memcpy(out->uid, e->uid, e->uid_len);
	out->uid_len = (uint8_t)e->uid_len;
}

/* One pass over the file: the DESFire entries scoped to @p uid (@p scoped_pass)
 * or the unscoped ones, appended to @p keys after *@p n. A scoped row shadows
 * an unscoped row of the same (application, key number); two rows of the same
 * specificity are -ENOTUNIQ. More matching rows than @p limit set
 * @p too_many (the whole file is still read, so a malformed line is always
 * reported). */
static int desfire_pass(bool scoped_pass, const uint8_t *uid, size_t uid_len,
			struct mimc_desfire_key *keys, size_t limit, size_t *n,
			size_t scoped_n, bool *too_many)
{
	char *line = NULL;
	size_t len = 0U;
	bool done = false;
	int ret;

	mimc_wipe(&rd, sizeof(rd));
	ret = reader_open();
	while ((ret == 0) && !done) {
		const int r = next_line(&line, &len);

		if (r == 1) {
			const char *t = trim(line);
			struct entry e;

			if (!is_skip(t)) {
				ret = parse_entry(t, &e);
				if (ret != 0) {
					(void)bad_line();
				} else {
					if (e.kind == MIMC_KEY_KIND_DESFIRE) {
						bool mine = scoped_pass ? (e.uid_len != 0U) :
									  (e.uid_len == 0U);

						if (mine && scoped_pass) {
							mine = uid_equal(&e, uid, uid_len);
						}
						if (mine) {
							const ssize_t found =
								desfire_slot_index(keys, *n, &e);

							if (found < 0) {
								if (*n < limit) {
									desfire_fill(&keys[*n], &e);
									(*n)++;
								} else {
									*too_many = true;
								}
							} else if (scoped_pass ||
								   ((size_t)found >= scoped_n)) {
								ret = -ENOTUNIQ;
							} else {
								/* shadowed by the scoped row */
							}
						}
					}
					mimc_wipe(&e, sizeof(e)); /* no key left on the stack */
				}
			}
		} else if (r == 0) {
			done = true;
		} else {
			ret = r;
			if (r == -EBADMSG) {
				(void)bad_line();
			}
		}
	}
	reader_close();
	return ret;
}

int mimc_keys_lookup_desfire(const uint8_t *uid, size_t uid_len, struct mimc_desfire_key *keys,
			    size_t limit, size_t *n)
{
	int ret = -EINVAL;
	const bool uid_ok = ((uid != NULL) && ((uid_len == 4U) || (uid_len == 7U) ||
					       (uid_len == 10U))) ||
			    ((uid == NULL) && (uid_len == 0U));

	if (n != NULL) {
		*n = 0U;
	}
	if ((keys != NULL) && (limit > 0U)) {
		mimc_wipe(keys, limit * sizeof(*keys));
	}
	if ((keys != NULL) && (n != NULL) && (limit > 0U) && uid_ok) {
		size_t found = 0U;
		bool too_many = false;

		ret = begin();
		if (ret == 0) {
			ret = desfire_pass(true, uid, uid_len, keys, limit, &found, 0U,
					   &too_many);
			if (ret == 0) {
				ret = desfire_pass(false, uid, uid_len, keys, limit, &found,
						   found, &too_many);
			}
			if ((ret == 0) && too_many) {
				ret = -E2BIG;
			}
			end();
		}
		if (ret == 0) {
			*n = found;
		} else {
			*n = 0U;
			mimc_wipe(keys, limit * sizeof(*keys));
		}
	}
	return ret;
}

/* ---- MFP lookup ---- */

/* Index of the row with @p e's key block, -1 when none. */
static ssize_t mfp_slot_index(const struct mimc_mfp_key *keys, size_t n, const struct entry *e)
{
	ssize_t found = -1;

	for (size_t i = 0U; (i < n) && (found < 0); i++) {
		if (keys[i].block == e->block) {
			found = (ssize_t)i;
		}
	}
	return found;
}

static void mfp_fill(struct mimc_mfp_key *out, const struct entry *e)
{
	out->block = e->block;
	(void)memcpy(out->key, e->key, e->key_len);
	(void)memcpy(out->uid, e->uid, e->uid_len);
	out->uid_len = (uint8_t)e->uid_len;
}

/* One pass over the file: the MFP entries scoped to @p uid (@p scoped_pass)
 * or the unscoped ones, appended to @p keys after *@p n. A scoped row shadows
 * an unscoped row of the same key block; two rows of the same specificity are
 * -ENOTUNIQ. More matching rows than @p limit set @p too_many (the whole file
 * is still read, so a malformed line is always reported). */
static int mfp_pass(bool scoped_pass, const uint8_t *uid, size_t uid_len,
		    struct mimc_mfp_key *keys, size_t limit, size_t *n, size_t scoped_n,
		    bool *too_many)
{
	char *line = NULL;
	size_t len = 0U;
	bool done = false;
	int ret;

	mimc_wipe(&rd, sizeof(rd));
	ret = reader_open();
	while ((ret == 0) && !done) {
		const int r = next_line(&line, &len);

		if (r == 1) {
			const char *t = trim(line);
			struct entry e;

			if (!is_skip(t)) {
				ret = parse_entry(t, &e);
				if (ret != 0) {
					(void)bad_line();
				} else {
					if (e.kind == MIMC_KEY_KIND_MFP) {
						bool mine = scoped_pass ? (e.uid_len != 0U) :
									  (e.uid_len == 0U);

						if (mine && scoped_pass) {
							mine = uid_equal(&e, uid, uid_len);
						}
						if (mine) {
							const ssize_t found =
								mfp_slot_index(keys, *n, &e);

							if (found < 0) {
								if (*n < limit) {
									mfp_fill(&keys[*n], &e);
									(*n)++;
								} else {
									*too_many = true;
								}
							} else if (scoped_pass ||
								   ((size_t)found >= scoped_n)) {
								ret = -ENOTUNIQ;
							} else {
								/* shadowed by the scoped row */
							}
						}
					}
					mimc_wipe(&e, sizeof(e)); /* no key left on the stack */
				}
			}
		} else if (r == 0) {
			done = true;
		} else {
			ret = r;
			if (r == -EBADMSG) {
				(void)bad_line();
			}
		}
	}
	reader_close();
	return ret;
}

int mimc_keys_lookup_mfp(const uint8_t *uid, size_t uid_len, struct mimc_mfp_key *keys,
			size_t limit, size_t *n)
{
	int ret = -EINVAL;
	const bool uid_ok = ((uid != NULL) && ((uid_len == 4U) || (uid_len == 7U) ||
					       (uid_len == 10U))) ||
			    ((uid == NULL) && (uid_len == 0U));

	if (n != NULL) {
		*n = 0U;
	}
	if ((keys != NULL) && (limit > 0U)) {
		mimc_wipe(keys, limit * sizeof(*keys));
	}
	if ((keys != NULL) && (n != NULL) && (limit > 0U) && uid_ok) {
		size_t found = 0U;
		bool too_many = false;

		ret = begin();
		if (ret == 0) {
			ret = mfp_pass(true, uid, uid_len, keys, limit, &found, 0U, &too_many);
			if (ret == 0) {
				ret = mfp_pass(false, uid, uid_len, keys, limit, &found, found,
					       &too_many);
			}
			if ((ret == 0) && too_many) {
				ret = -E2BIG;
			}
			end();
		}
		if (ret == 0) {
			*n = found;
		} else {
			*n = 0U;
			mimc_wipe(keys, limit * sizeof(*keys));
		}
	}
	return ret;
}

/* ---- Ultralight AES lookup ---- */

int mimc_keys_lookup_ul_aes(const uint8_t *uid, size_t uid_len, uint8_t key[16])
{
	struct pick pk = {false, false};
	char *line = NULL;
	size_t len = 0U;
	bool done = false;
	bool uid_ok;
	int ret = -EINVAL;

	uid_ok = ((uid != NULL) && ((uid_len == 4U) || (uid_len == 7U) || (uid_len == 10U))) ||
		 ((uid == NULL) && (uid_len == 0U));
	if (key != NULL) {
		mimc_wipe(key, 16U);
	}
	if ((key != NULL) && uid_ok) {
		ret = begin();
		if (ret == 0) {
			ret = reader_open();
		}
		while ((ret == 0) && !done) {
			const int r = next_line(&line, &len);

			if (r == 1) {
				const char *t = trim(line);
				struct entry e;

				if (!is_skip(t)) {
					ret = parse_entry(t, &e);
					if (ret != 0) {
						(void)bad_line();
					} else {
						if (e.kind == MIMC_KEY_KIND_UL_AES) {
							pick_key(&pk, &e, uid, uid_len, key);
						}
						mimc_wipe(&e, sizeof(e));
					}
				}
			} else if (r == 0) {
				done = true;
			} else {
				ret = r;
				if (r == -EBADMSG) {
					(void)bad_line();
				}
			}
		}
		if (ret == 0) {
			ret = pk.have ? 0 : -ENOENT;
		}
		reader_close();
		end();
	}
	if (ret != 0) {
		if (key != NULL) {
			mimc_wipe(key, 16U);
		}
	} else {
		/* a key from before the failure is not left behind */
	}
	return ret;
}

/* ---- the keys of one read or write ---- */

/* A V UID or a FeliCa IDm: no ulpwd / ulc (mimc_keys_lookup refuses the length). */
#define AUTH_NO_KEYS_UID_LEN 8U

static void auth_clear(struct mimc_auth *out)
{
	out->ul_pwd = NULL;
	out->ulc_key = NULL;
	out->classic_keys = NULL;
	out->classic_key_count = 0U;
	out->desfire_keys = NULL;
	out->desfire_key_count = 0U;
	out->mfp_keys = NULL;
	out->mfp_key_count = 0U;
	out->ul_aes_key = NULL;
}

void mimc_keys_auth_wipe(struct mimc_keys_auth_buf *buf)
{
	if (buf != NULL) {
		mimc_wipe(buf, sizeof(*buf));
	}
}

#if defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)
/* Append to the @p n saved rows of @p keys each factory key not among them, in list order, while
 * a row of @p limit is free (a full buffer drops the rest: saved keys always win); the new count.
 */
static size_t classic_add_factory(uint8_t keys[][MIMC_KEYS_CLASSIC_LEN], size_t n, size_t limit)
{
	size_t total = n;

	for (size_t i = 0U; i < CLASSIC_FACTORY_COUNT; i++) {
		if ((total < limit) && !key_known(keys, total, classic_factory_keys[i])) {
			(void)memcpy(keys[total], classic_factory_keys[i], MIMC_KEYS_CLASSIC_LEN);
			total++;
		}
	}
	return total;
}
#endif

/* The Classic keys (@p protocol Classic) or the DESFire keys (DESFire) of @p uid into @p buf,
 * pointed at from @p out when there are any; nothing for another protocol. -ENOTSUP when
 * @p protocol is Classic or DESFire and this build has no such protocol (no table entry).
 * @p factory (a read): the factory Classic keys follow the saved ones; buf->classic_saved is the
 * number of saved keys either way.
 */
static int auth_card_keys(const uint8_t *uid, size_t uid_len, uint8_t protocol, bool factory,
			  struct mimc_keys_auth_buf *buf, struct mimc_auth *out)
{
	const bool keyed = (protocol == MIMC_PROTOCOL_MF_CLASSIC) ||
			   (protocol == MIMC_PROTOCOL_MF_DESFIRE);
	const bool built = (mimc_protocol_entry(protocol) != NULL);
	int ret = (keyed && !built) ? -ENOTSUP : 0;

#if defined(CONFIG_MIMC_MF_CLASSIC)
	if ((ret == 0) && (protocol == MIMC_PROTOCOL_MF_CLASSIC)) {
		size_t n = 0U;

		ret = mimc_keys_lookup_classic(uid, uid_len, buf->classic,
					      (size_t)CONFIG_MIMC_MF_CLASSIC_KEYS_MAX, &n);
		buf->classic_saved = (uint8_t)n; /* 0 after an error: n is 0 */
#if defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)
		if ((ret == 0) && factory) { /* a lookup error offers no key (fail closed) */
			n = classic_add_factory(buf->classic, n,
						(size_t)CONFIG_MIMC_MF_CLASSIC_KEYS_MAX);
		}
#endif
		if ((ret == 0) && (n > 0U)) {
			out->classic_keys = (const uint8_t (*)[MIMC_KEYS_CLASSIC_LEN])buf->classic;
			out->classic_key_count = (uint8_t)n;
		}
	}
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	if ((ret == 0) && (protocol == MIMC_PROTOCOL_MF_DESFIRE)) {
		size_t n = 0U;

		ret = mimc_keys_lookup_desfire(uid, uid_len, buf->desfire,
					      (size_t)CONFIG_MIMC_MF_DESFIRE_KEYS_MAX, &n);
		if ((ret == 0) && (n > 0U)) {
			out->desfire_keys = buf->desfire;
			out->desfire_key_count = (uint8_t)n;
		}
	}
#endif
#if !defined(CONFIG_MIMC_MF_CLASSIC) || !defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)
	ARG_UNUSED(factory);
#endif
#if !defined(CONFIG_MIMC_MF_CLASSIC) && !defined(CONFIG_MIMC_MF_DESFIRE)
	ARG_UNUSED(uid);
	ARG_UNUSED(uid_len);
	ARG_UNUSED(buf);
	ARG_UNUSED(out);
#endif
	return ret;
}

/* Zero what the caller passed; true when both are there. */
static bool auth_begin(struct mimc_keys_auth_buf *buf, struct mimc_auth *out)
{
	if (out != NULL) {
		auth_clear(out);
	}
	mimc_keys_auth_wipe(buf);
	return (buf != NULL) && (out != NULL);
}

/* No key survives a failure. */
static int auth_end(int ret, struct mimc_keys_auth_buf *buf, struct mimc_auth *out)
{
	if (ret != 0) {
		auth_clear(out);
		mimc_keys_auth_wipe(buf);
	}
	return ret;
}

int mimc_keys_auth_for(const uint8_t *uid, size_t uid_len, uint8_t protocol,
		      struct mimc_keys_auth_buf *buf, struct mimc_auth *out)
{
	int ret = -EINVAL;

	if (auth_begin(buf, out)) {
		ret = 0;
		/* Only an Ultralight read sends a ulpwd or ulc key, so only it reads them: a
		 * card of a family that uses no key is read whatever the keys file holds. 8
		 * bytes skip the lookup, as nfc read.
		 */
		if ((protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) &&
		    (uid_len != AUTH_NO_KEYS_UID_LEN)) {
			ret = mimc_keys_lookup(uid, uid_len, out, buf->ul_pwd, buf->ulc_key);
		}
		if (ret == 0) {
			ret = auth_card_keys(uid, uid_len, protocol, true, buf, out);
		}
		ret = auth_end(ret, buf, out);
	}
	return ret;
}

int mimc_keys_auth_for_write(const uint8_t *uid, size_t uid_len, uint8_t protocol, bool ul_aes,
			    struct mimc_keys_auth_buf *buf, struct mimc_auth *out)
{
	int ret = -EINVAL;

	if (auth_begin(buf, out)) {
		ret = 0;
		if ((protocol == MIMC_PROTOCOL_MF_CLASSIC) ||
		    (protocol == MIMC_PROTOCOL_MF_DESFIRE)) {
			ret = auth_card_keys(uid, uid_len, protocol, false, buf, out);
		} else if ((protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) &&
			   (uid_len != AUTH_NO_KEYS_UID_LEN)) {
			ret = mimc_keys_lookup(uid, uid_len, out, buf->ul_pwd, buf->ulc_key);
			out->ulc_key = NULL; /* a write never sends the UL C key */
			mimc_wipe(buf->ulc_key, sizeof(buf->ulc_key));
			if ((ret == 0) && ul_aes) {
				const int r = mimc_keys_lookup_ul_aes(uid, uid_len, buf->ul_aes);

				if (r == 0) {
					out->ul_aes_key = buf->ul_aes;
				} else if (r != -ENOENT) {
					ret = r;
				} else {
					/* no saved key: a plain write needs none */
				}
			}
		} else {
			/* a Type 4 write has no password: the file is not read */
		}
		ret = auth_end(ret, buf, out);
	}
	return ret;
}

/* ---- list ---- */

int mimc_keys_list(int (*cb)(uint32_t index, uint8_t kind, const char *line, void *ctx), void *ctx)
{
	char *line = NULL;
	size_t len = 0U;
	uint32_t index = 0U;
	bool done = false;
	int ret = (cb == NULL) ? -EINVAL : begin();

	if ((cb != NULL) && (ret == 0)) {
		ret = reader_open();
		while ((ret == 0) && !done) {
			const int r = next_line(&line, &len);

			if (r == 1) {
				const char *t = trim(line);
				struct entry e;

				if (!is_skip(t)) {
					ret = parse_entry(t, &e);
					if (ret == 0) {
						ret = cb(index, e.kind, t, ctx);
						index++;
					} else {
						(void)bad_line();
					}
					mimc_wipe(&e, sizeof(e)); /* no key left on the stack */
				}
			} else if (r == 0) {
				done = true;
			} else {
				ret = r;
				if (r == -EBADMSG) {
					(void)bad_line();
				}
			}
		}
		reader_close();
		end();
	}
	return ret;
}

/* ---- add / remove: atomic rewrite ---- */

static int put(const char *s, size_t n)
{
	const ssize_t w = mimc_storage_write(&wfile, (const uint8_t *)s, n);

	return (w < 0) ? (int)w : 0;
}

/* The warning of a line the rewrite drops: its number, never its text. Out of line, so the
 * rewrite's own frame does not grow by the log call.
 */
static __noinline void log_dropped(uint32_t lineno)
{
	LOG_WRN("keys file line %u is too long: dropped", (unsigned int)lineno);
}

/* Copy the old file to the staging handle, dropping entry line @p skip
 * (NO_INDEX: none) and appending @p append (NULL: nothing), then commit.
 * @return 0; -ENOENT @p skip not found; -EBADMSG; storage errors */
static int rewrite_locked(uint32_t skip, const char *append)
{
	char *line = NULL;
	size_t len = 0U;
	uint32_t index = 0U;
	bool dropped = false;
	bool wopen = false;
	bool done = false;
	int ret = reader_open();

	if ((ret == 0) && (skip != NO_INDEX) && !rd.exists) {
		ret = -ENOENT;
	}
	if (ret == 0) {
		ret = mimc_storage_open(&wfile, MIMC_STORAGE_KEYS, NULL, true);
		wopen = (ret == 0);
	}
	while ((ret == 0) && !done) {
		const int r = next_line(&line, &len);

		if (r == 1) {
			const bool entry = !is_skip(trim(line));

			if (entry && (index == skip)) {
				dropped = true;
			} else {
				ret = put(line, strlen(line));
				if (ret == 0) {
					ret = put("\n", 1U);
				}
			}
			if (entry) {
				index++;
			}
		} else if (r == 0) {
			done = true;
		} else if ((r == -EBADMSG) && rd.too_long) {
			/* A line too long to read cannot be copied: dropped from the new file,
			 * so the file can be repaired through the API. Not counted as an entry.
			 */
			log_dropped(rd.lineno);
		} else {
			ret = r;
			if (r == -EBADMSG) {
				(void)bad_line();
			}
		}
	}
	if ((ret == 0) && (append != NULL)) {
		ret = put(append, strlen(append));
	}
	if ((ret == 0) && (skip != NO_INDEX) && !dropped) {
		ret = -ENOENT;
	}
	reader_close();
	if (wopen) {
		const int cr = mimc_storage_close(&wfile, ret == 0);

		if (ret == 0) {
			ret = cr;
		}
	}
	return ret;
}

static int rewrite(uint32_t skip, const char *append)
{
	int ret = begin();

	if (ret == 0) {
		ret = rewrite_locked(skip, append);
		end();
	}
	return ret;
}

static char upper(char c)
{
	char r = c;

	if ((c >= 'a') && (c <= 'f')) {
		const uint32_t u = ((uint32_t)c - (uint32_t)'a') + (uint32_t)'A';

		r = (char)u;
	}
	return r;
}

/* Append @p len chars of @p s to @p out at @p n (hex digits upper-cased when
 * @p up). @return the new length. */
static size_t put_chars(char *out, size_t n, const char *s, size_t len, bool up)
{
	size_t k = n;

	for (size_t i = 0U; i < len; i++) {
		out[k] = (up) ? upper(s[i]) : s[i];
		k++;
	}
	return k;
}

/* Build "<kind> <HEX>[ <UID>]\n" into @p out (SIMPLE_LINE_MAX). Validates every
 * argument. @return 0, -EINVAL */
static int build_line(uint8_t kind, const char *hex, const char *uid_hex, char *out)
{
	const struct kind_info *info = kind_info_of(kind);
	uint8_t scratch[KEY_MAX];
	size_t n = 0U;
	size_t uid_n = 0U;
	int ret = -EINVAL;

	bool key_ok = false;

	/* hex_decode writes scratch: never the right operand of && / || (MISRA 13.5) */
	if ((info != NULL) && (hex != NULL) && (strlen(hex) == info->hex_len)) {
		key_ok = hex_decode(hex, strlen(hex), scratch, sizeof(scratch));
	}
	if (key_ok) {
		uid_n = (uid_hex != NULL) ? strlen(uid_hex) : 0U;
		if (uid_n == 0U) {
			ret = 0;
		} else if (uid_digits_ok(uid_n)) {
			ret = hex_decode(uid_hex, uid_n, scratch, sizeof(scratch)) ? 0 : -EINVAL;
		} else {
			/* bad UID length */
		}
	}
	if (ret == 0) {
		n = put_chars(out, n, info->name, strlen(info->name), false);
		out[n] = ' ';
		n++;
		n = put_chars(out, n, hex, strlen(hex), true);
		if (uid_n > 0U) {
			out[n] = ' ';
			n++;
			n = put_chars(out, n, uid_hex, uid_n, true);
		}
		out[n] = '\n';
		n++;
		out[n] = '\0';
	}
	mimc_wipe(scratch, sizeof(scratch)); /* the decoded key */
	return ret;
}

int mimc_keys_add(uint8_t kind, const char *hex, const char *uid_hex)
{
	char entry[SIMPLE_LINE_MAX];
	int ret = build_line(kind, hex, uid_hex, entry);

	if (ret == 0) {
		ret = rewrite(NO_INDEX, entry);
	}
	mimc_wipe(entry, sizeof(entry)); /* the key in hex */
	return ret;
}

/* Append @p len bytes of @p b as upper-case hex at @p n. @return the new length. */
static size_t put_hex(char *out, size_t n, const uint8_t *b, size_t len)
{
	static const char digits[] = "0123456789ABCDEF";

	for (size_t i = 0U; i < len; i++) {
		out[n] = digits[b[i] >> 4];
		n++;
		out[n] = digits[b[i] & 0x0FU];
		n++;
	}
	return n;
}

/* Append @p v (0..99) as decimal at @p n. @return the new length. */
static size_t put_dec(char *out, size_t n, uint8_t v)
{
	if (v >= 10U) {
		out[n] = (char)('0' + (v / 10U));
		n++;
	}
	out[n] = (char)('0' + (v % 10U));
	n++;
	return n;
}

/* The keys-file "type=" word of @p type, or NULL. */
static const char *desfire_type_name(uint8_t type)
{
	const char *name = NULL;

	if (type == MIMC_DESFIRE_KEY_TYPE_AES) {
		name = "aes";
	} else if (type == MIMC_DESFIRE_KEY_TYPE_2K3DES) {
		name = "2k3des";
	} else if (type == MIMC_DESFIRE_KEY_TYPE_3K3DES) {
		name = "3k3des";
	} else {
		/* refused by parse_desfire: never written */
	}
	return name;
}

/* Build "desfire <HEX> app=<AID> key=<no> type=<type>[ uid=<UID>]\n" into
 * @p out (DESFIRE_LINE_MAX) from @p hex and the attribute text. Validates both by
 * parsing the line they would form, so the writer has exactly the reader's
 * rules. @return 0, -EINVAL */
static int build_desfire_line(const char *hex, const char *attrs, char *out)
{
	char probe[DESFIRE_LINE_MAX];
	struct entry e;
	size_t hn = (hex != NULL) ? strlen(hex) : 0U;
	size_t an = (attrs != NULL) ? strlen(attrs) : 0U;
	size_t at = 0U;
	size_t n = 0U;
	int ret = -EINVAL;

	/* 8 "desfire " + hex + 1 ' ' + attrs + NUL */
	if ((hex != NULL) && (attrs != NULL) && ((hn == 32U) || (hn == 48U)) &&
	    ((8U + hn + 1U + an) < sizeof(probe))) {
		(void)memcpy(&probe[at], "desfire ", 8U);
		at += 8U;
		(void)memcpy(&probe[at], hex, hn);
		at += hn;
		probe[at] = ' ';
		at++;
		(void)memcpy(&probe[at], attrs, an);
		at += an;
		probe[at] = '\0';
		if (parse_entry(probe, &e) == 0) {
			const char *type_name = desfire_type_name(e.type);

			n = put_chars(out, n, "desfire", 7U, false);
			out[n] = ' ';
			n++;
			n = put_hex(out, n, e.key, e.key_len);
			n = put_chars(out, n, " app=", 5U, false);
			n = put_hex(out, n, e.aid, sizeof(e.aid));
			n = put_chars(out, n, " key=", 5U, false);
			n = put_dec(out, n, e.key_no);
			n = put_chars(out, n, " type=", 6U, false);
			n = put_chars(out, n, type_name, strlen(type_name), false);
			if (e.uid_len > 0U) {
				n = put_chars(out, n, " uid=", 5U, false);
				n = put_hex(out, n, e.uid, e.uid_len);
			}
			if (n > (LINE_CAP - 1U)) {
				/* a line this build's reader would refuse */
				ret = -EINVAL;
			} else {
				out[n] = '\n';
				n++;
				out[n] = '\0';
				ret = 0;
			}
		}
		mimc_wipe(&e, sizeof(e));
	}
	mimc_wipe(probe, sizeof(probe));
	return ret;
}

int mimc_keys_add_desfire(const char *hex, const char *attrs)
{
	char entry[DESFIRE_LINE_MAX];
	int ret = build_desfire_line(hex, attrs, entry);

	if (ret == 0) {
		ret = rewrite(NO_INDEX, entry);
	}
	mimc_wipe(entry, sizeof(entry));
	return ret;
}

/* Build "mfp <HEX> block=<BLOCK>[ uid=<UID>]\n" into @p out (SIMPLE_LINE_MAX)
 * from @p hex and the attribute text. Validates by parsing the line it would
 * form, so the writer has exactly the reader's rules.
 * @return 0, -EINVAL */
static int build_mfp_line(const char *hex, const char *attrs, char *out)
{
	char probe[SIMPLE_LINE_MAX];
	struct entry e;
	size_t hn = (hex != NULL) ? strlen(hex) : 0U;
	size_t an = (attrs != NULL) ? strlen(attrs) : 0U;
	size_t at = 0U;
	size_t n = 0U;
	int ret = -EINVAL;

	/* 4 "mfp " + hex + 1 ' ' + attrs + NUL */
	if ((hex != NULL) && (attrs != NULL) && (hn == 32U) &&
	    ((4U + hn + 1U + an) < sizeof(probe))) {
		(void)memcpy(&probe[at], "mfp ", 4U);
		at += 4U;
		(void)memcpy(&probe[at], hex, hn);
		at += hn;
		probe[at] = ' ';
		at++;
		(void)memcpy(&probe[at], attrs, an);
		at += an;
		probe[at] = '\0';
		if (parse_entry(probe, &e) == 0) {
			static const char digits[] = "0123456789ABCDEF";

			n = put_chars(out, n, "mfp", 3U, false);
			out[n] = ' ';
			n++;
			n = put_hex(out, n, e.key, e.key_len);
			n = put_chars(out, n, " block=", 7U, false);
			out[n] = digits[(e.block >> 12) & 0x0FU];
			n++;
			out[n] = digits[(e.block >> 8) & 0x0FU];
			n++;
			out[n] = digits[(e.block >> 4) & 0x0FU];
			n++;
			out[n] = digits[e.block & 0x0FU];
			n++;
			if (e.uid_len > 0U) {
				n = put_chars(out, n, " uid=", 5U, false);
				n = put_hex(out, n, e.uid, e.uid_len);
			}
			if (n > (LINE_CAP - 1U)) {
				/* a line this build's reader would refuse */
				ret = -EINVAL;
			} else {
				out[n] = '\n';
				n++;
				out[n] = '\0';
				ret = 0;
			}
		}
		mimc_wipe(&e, sizeof(e));
	}
	mimc_wipe(probe, sizeof(probe));
	return ret;
}

int mimc_keys_add_mfp(const char *hex, const char *attrs)
{
	char entry[SIMPLE_LINE_MAX];
	int ret = build_mfp_line(hex, attrs, entry);

	if (ret == 0) {
		ret = rewrite(NO_INDEX, entry);
	}
	mimc_wipe(entry, sizeof(entry));
	return ret;
}

int mimc_keys_remove(uint32_t index)
{
	return (index == NO_INDEX) ? -ENOENT : rewrite(index, NULL);
}

int mimc_keys_clear(void)
{
	int ret = begin();

	if (ret == 0) {
		/* An empty staged file, committed, removes the file; the old one is not read. */
		ret = mimc_storage_open(&wfile, MIMC_STORAGE_KEYS, NULL, true);
		if (ret == 0) {
			ret = mimc_storage_close(&wfile, true);
		}
		mimc_wipe(line_buf, sizeof(line_buf));
		mimc_wipe(&rd, sizeof(rd));
		end();
	}
	return ret;
}

#if defined(CONFIG_MIMC_KEYS_TEST_RAW)
int mimc_keys_test_put_raw(const char *text)
{
	int ret = (text == NULL) ? -EINVAL : begin();

	if (ret == 0) {
		const size_t n = strlen(text);

		ret = mimc_storage_open(&wfile, MIMC_STORAGE_KEYS, NULL, true);
		if (ret == 0) {
			if (n > 0U) {
				ret = put(text, n);
			}
			const int cr = mimc_storage_close(&wfile, ret == 0);

			if (ret == 0) {
				ret = cr;
			}
		}
		end();
	}
	return ret;
}
#endif /* CONFIG_MIMC_KEYS_TEST_RAW */
