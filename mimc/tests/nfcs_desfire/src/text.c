/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" text driver for the DESFire hooks (test-only). It plays the part of
 * device/mimc_device_text.c for one protocol (T13 wires DESFire into the
 * device): short lines to load_line_req, long lines streamed hex digit by
 * hex digit into the buffer load_hex_begin hands out, with n saturating at
 * cap + 1, as mimc_card_parse_part does.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "isodep_fixtures.h"
#include "session.h"
#include "util/mimc_kv.h"
#include "protocols/mf_desfire/mf_desfire_file.h"

#define TEXT_MAX 3072U

char saved_text[TEXT_MAX];
size_t saved_len;
uint32_t saved_max_parts;
static uint32_t parts_now;

static bool is_blank(char c)
{
	return (c == ' ') || (c == '\t') || (c == '\r');
}

static int load_long(struct mf_desfire_data *d, const char *line, size_t len,
		     struct mimc_file_req *req)
{
	struct mimc_kv_line key = {0};
	const char *colon = memchr(line, ':', len);
	uint8_t *dst = NULL;
	size_t cap = 0U;
	size_t n = 0U;
	int hi = -1;
	int ret;

	if (colon == NULL) {
		return -EBADMSG;
	}
	key.key = line;
	key.key_len = (size_t)(colon - line);
	ret = mf_desfire_load_hex_begin(d, &key, &dst, &cap, req);
	if (ret == -ENOENT) {
		return 0; /* unknown key: skipped */
	}
	if (ret != 0) {
		return ret;
	}
	for (const char *s = colon + 1; s < (line + len); s++) {
		const int v = mimc_kv_hex_digit(*s);

		if (is_blank(*s)) {
			if (hi >= 0) {
				return -EBADMSG;
			}
			continue;
		}
		if (v < 0) {
			return -EBADMSG;
		}
		if (hi < 0) {
			hi = v;
			continue;
		}
		if ((dst != NULL) && (n < cap)) {
			dst[n] = (uint8_t)((hi << 4) | v);
		}
		if (n <= cap) {
			n++; /* saturates at cap + 1 */
		}
		hi = -1;
		if ((s + 1 < line + len) && !is_blank(s[1])) {
			return -EBADMSG; /* a third digit */
		}
	}
	if (hi >= 0) {
		return -EBADMSG;
	}
	return mf_desfire_load_hex_end(d, &key, n, req);
}

int load_text(const char *text, size_t len, struct mf_desfire_data *d)
{
	struct mimc_file_req req = {0};
	uint32_t version = 0U;
	size_t pos = 0U;
	int ret = 0;

	mf_desfire_reset(d);
	while ((ret == 0) && (pos < len)) {
		const char *line = &text[pos];
		const char *nl = memchr(line, '\n', len - pos);
		size_t n = (nl != NULL) ? (size_t)(nl - line) : (len - pos);
		struct mimc_kv_line l;

		pos += n + ((nl != NULL) ? 1U : 0U);
		if ((n > 0U) && (line[n - 1U] == '\r')) {
			n--;
		}
		if ((n == 0U) || (line[0] == '#')) {
			continue;
		}
		if (n > MIMC_KV_LINE_MAX) {
			ret = load_long(d, line, n, &req);
		} else if (mimc_kv_parse_line(line, n, &l) != 0) {
			ret = -EBADMSG;
		} else if (mimc_kv_key_is(&l, "Version")) {
			ret = mimc_kv_u32(&l, &version);
		} else if (mimc_kv_key_is(&l, "Filetype") || mimc_kv_key_is(&l, "Device type")) {
			ret = 0;
		} else {
			ret = mf_desfire_load_line_req(d, &l, version, &req);
			if (ret == -ENOENT) {
				ret = 0; /* unknown keys are skipped (as the device) */
			}
		}
		if (ret != 0) {
			TC_PRINT("line '%.*s' gave %d\n", (int)MIN(n, 60U), line, ret);
		}
	}
	if (ret == 0) {
		ret = mf_desfire_load_check(&req, d);
	}
	return ret;
}

int load_fixture(const char *name, struct mf_desfire_data *d)
{
	const struct isodep_fixture *fx = isodep_fixture_get(name);

	zassert_not_null(fx, "%s", name);
	return load_text(fx->text, fx->len, d);
}

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true(len <= MIMC_KV_LINE_MAX, "part of %u B", (unsigned int)len);
	zassert_is_null(memchr(part, '\n', len));
	if ((saved_len + len + 2U) > sizeof(saved_text)) {
		return -ENOSPC;
	}
	(void)memcpy(&saved_text[saved_len], part, len);
	saved_len += len;
	parts_now++;
	if (eol) {
		saved_text[saved_len] = '\n';
		saved_len++;
		saved_max_parts = MAX(saved_max_parts, parts_now);
		parts_now = 0U;
	}
	saved_text[saved_len] = '\0';
	return 0;
}

int save_text(const struct mf_desfire_data *d, const char *prefix, size_t plen)
{
	zassert_true(plen < sizeof(saved_text));
	(void)memcpy(saved_text, prefix, plen);
	saved_len = plen;
	saved_max_parts = 0U;
	parts_now = 0U;
	saved_text[saved_len] = '\0';
	return mf_desfire_save(d, sink, NULL);
}

static size_t counted;

static int count_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(part);
	counted += len + (eol ? 1U : 0U);
	return 0;
}

size_t count_text(const struct mf_desfire_data *d)
{
	counted = 0U;
	zassert_ok(mf_desfire_save(d, count_sink, NULL));
	return counted;
}

/* Next line at or after *pos that is not a comment (and not empty). */
static bool next_line(const char *t, size_t len, size_t *pos, const char **line, size_t *n)
{
	while (*pos < len) {
		const char *l = &t[*pos];
		const char *nl = memchr(l, '\n', len - *pos);
		const size_t k = (nl != NULL) ? (size_t)(nl - l) : (len - *pos);

		*pos += k + ((nl != NULL) ? 1U : 0U);
		if ((k > 0U) && (l[0] != '#')) {
			*line = l;
			*n = k;
			return true;
		}
	}
	return false;
}

static size_t seek(const char *t, size_t len, const char *from)
{
	const char *at = strstr(t, from);

	zassert_not_null(at, "no '%s' line", from);
	zassert_true((size_t)(at - t) < len);
	return (size_t)(at - t);
}

bool same_text(const char *a, size_t an, const char *b, size_t bn, const char *from)
{
	size_t pa = seek(a, an, from);
	size_t pb = seek(b, bn, from);
	const char *la;
	const char *lb;
	size_t na;
	size_t nb;
	bool more_a;
	bool more_b;

	do {
		more_a = next_line(a, an, &pa, &la, &na);
		more_b = next_line(b, bn, &pb, &lb, &nb);
		if (more_a != more_b) {
			TC_PRINT("one text ends early\n");
			return false;
		}
		if (more_a && ((na != nb) || (memcmp(la, lb, na) != 0))) {
			TC_PRINT("differ:\n%.*s\n%.*s\n", (int)MIN(na, 120U), la, (int)MIN(nb, 120U),
				 lb);
			return false;
		}
	} while (more_a);
	return true;
}
