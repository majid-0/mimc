/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "aliro_text.h"
#include "isodep_fixtures.h"
#include "util/mimc_kv.h"
#include "protocols/aliro/aliro_file.h"

#define LINE_MAX_SHORT 255U

struct aliro_text_out aliro_text_out;

static bool blank(char c)
{
	return (c == ' ') || (c == '\t') || (c == '\r');
}

/* A long line: the hook path of mimc_card_parse_part. */
static int load_long(const char *s, size_t n, struct aliro_data *d, struct mimc_file_req *req)
{
	struct mimc_kv_line k = {0};
	const char *colon = memchr(s, ':', n);
	uint8_t *dst = NULL;
	size_t cap = 0U;
	size_t got = 0U;
	int hi = -1;
	int ret;

	if (s[0] == '#') {
		return 0; /* a comment of any length */
	}
	if (colon == NULL) {
		return -EMSGSIZE;
	}
	k.key = s;
	k.key_len = (size_t)(colon - s);
	while ((k.key_len > 0U) && blank(k.key[k.key_len - 1U])) {
		k.key_len--;
	}
	ret = aliro_load_hex_begin(d, &k, &dst, &cap, req);
	if (ret == -ENOENT) {
		return 0; /* unknown key: skipped */
	}
	if (ret != 0) {
		return ret;
	}
	for (const char *c = colon + 1; c < (s + n); c++) {
		int v;

		if (blank(*c)) {
			if (hi >= 0) {
				return -EBADMSG; /* lone digit */
			}
			continue;
		}
		v = mimc_kv_hex_digit(*c);
		if (v < 0) {
			return -EBADMSG;
		}
		if (hi < 0) {
			hi = v;
			continue;
		}
		if ((c + 1 < (s + n)) && !blank(c[1])) {
			return -EBADMSG; /* third digit */
		}
		if (got < cap) {
			dst[got] = (uint8_t)((hi << 4) | v);
		}
		if (got <= cap) {
			got++; /* saturates at cap + 1 */
		}
		hi = -1;
	}
	if (hi >= 0) {
		return -EBADMSG;
	}
	return aliro_load_hex_end(d, &k, got, req);
}

int aliro_text_load(const char *text, size_t len, struct aliro_data *d)
{
	struct mimc_file_req req = {0};
	uint32_t version = 0U;
	size_t pos = 0U;
	int ret = 0;

	aliro_reset(d);
	while ((ret == 0) && (pos < len)) {
		const char *s = &text[pos];
		const char *nl = memchr(s, '\n', len - pos);
		size_t n = (nl != NULL) ? (size_t)(nl - s) : (len - pos);
		struct mimc_kv_line l;

		pos += n + ((nl != NULL) ? 1U : 0U);
		while ((n > 0U) && (s[n - 1U] == '\r')) {
			n--;
		}
		if (n > LINE_MAX_SHORT) {
			ret = load_long(s, n, d, &req);
			continue;
		}
		ret = mimc_kv_parse_line(s, n, &l);
		if (ret == -ENODATA) {
			ret = 0;
			continue;
		}
		if (ret != 0) {
			break;
		}
		if (mimc_kv_key_is(&l, "Version")) {
			ret = mimc_kv_u32(&l, &version);
		} else if (mimc_kv_key_is(&l, "Filetype")) {
			ret = 0;
		} else if (mimc_kv_key_is(&l, "Device type")) {
			ret = mimc_kv_value_is(&l, "Aliro") ? 0 : -EBADMSG;
		} else {
			ret = aliro_load_line_req(d, &l, version, &req);
			if (ret == -ENOENT) {
				ret = 0; /* unknown keys are skipped (as Flipper) */
			}
		}
	}
	if (ret == 0) {
		ret = aliro_load_check(&req);
	}
	if (ret != 0) {
		TC_PRINT("aliro_text_load: %d at offset %u\n", ret, (unsigned int)pos);
	}
	return ret;
}

int aliro_text_load_fixture(const char *name, struct aliro_data *d)
{
	const struct isodep_fixture *fx = isodep_fixture_get(name);

	zassert_not_null(fx, "%s", name);
	return aliro_text_load(fx->text, fx->len, d);
}

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct aliro_text_out *o = ctx;

	if ((o->len + len + 1U) > sizeof(o->text)) {
		return -ENOSPC;
	}
	zassert_true(len <= LINE_MAX_SHORT, "part of %u B", (unsigned int)len);
	zassert_is_null(memchr(part, '\n', len));
	(void)memcpy(&o->text[o->len], part, len);
	o->len += len;
	o->parts++;
	o->longest_part = MAX(o->longest_part, len);
	if (eol) {
		o->text[o->len] = '\n';
		o->len++;
	}
	return 0;
}

static int line(const char *s)
{
	return sink(&aliro_text_out, s, strlen(s), true);
}

int aliro_text_save(const struct aliro_data *d)
{
	const struct iso14443_3a_data *a = &d->iso14443_4a.iso14443_3a;
	int ret;

	(void)memset(&aliro_text_out, 0, sizeof(aliro_text_out));
	ret = line("Filetype: Flipper NFC device");
	if (ret == 0) {
		ret = line("Version: 4");
	}
	if (ret == 0) {
		ret = line("# Device type can be ISO14443-3A, NTAG/Ultralight, ISO14443-4A, "
			   "Type 4 Tag, Mifare DESFire, EMV, Aliro");
	}
	if (ret == 0) {
		ret = line("Device type: Aliro");
	}
	if (ret == 0) {
		ret = line("# UID is common for all formats");
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, &aliro_text_out, "UID", MIMC_KV_NO_INDEX, a->uid,
				       a->uid_len);
	}
	if (ret == 0) {
		ret = aliro_save(d, sink, &aliro_text_out);
	}
	return ret;
}
