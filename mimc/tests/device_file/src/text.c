/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "text.h"

void text_reset(struct text_buf *t)
{
	t->len = 0U;
	t->lines = 0U;
}

const char *text_cstr(struct text_buf *t)
{
	zassert_true(t->len < sizeof(t->buf), "no room for the NUL");
	t->buf[t->len] = '\0';
	return t->buf;
}

struct text_buf text_buf_a;
struct text_buf text_buf_b;

int text_sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct text_buf *t = ctx;
	const size_t nl = eol ? 1U : 0U;

	for (size_t i = 0U; i < len; i++) {
		if ((part[i] == '\n') || (part[i] == '\r') || (part[i] == '\0')) {
			return -EINVAL;
		}
	}
	if ((t->len + len + nl) > sizeof(t->buf)) {
		return -ENOSPC;
	}
	(void)memcpy(&t->buf[t->len], part, len);
	t->len += len;
	if (eol) {
		t->buf[t->len] = '\n';
		t->len++;
		t->lines++;
	}
	return 0;
}

int text_save(const struct mimc_card *dev, struct text_buf *t)
{
	text_reset(t);
	return mimc_card_serialize(dev, text_sink, t);
}

int text_parse(struct mimc_card *dev, const char *text, size_t len, uint32_t *err_line)
{
	struct mimc_card_parser p;
	size_t pos = 0U;
	int ret = 0;

	mimc_card_parse_begin(&p, dev);
	while ((ret == 0) && (pos < len)) {
		const char *nl = memchr(&text[pos], '\n', len - pos);
		const size_t n = (nl != NULL) ? (size_t)(nl - &text[pos]) : (len - pos);

		ret = mimc_card_parse_line(&p, &text[pos], n);
		pos += n + 1U;
	}
	if (ret == 0) {
		ret = mimc_card_parse_end(&p);
	}
	*err_line = mimc_card_parse_error_line(&p);
	return ret;
}

int text_parse_parts(struct mimc_card *dev, const char *text, size_t len, size_t chunk,
		     uint32_t *err_line)
{
	struct mimc_card_parser p;
	size_t pos = 0U;
	int ret = 0;

	mimc_card_parse_begin(&p, dev);
	while ((ret == 0) && (pos < len)) {
		const char *nl = memchr(&text[pos], '\n', len - pos);
		const size_t n = (nl != NULL) ? (size_t)(nl - &text[pos]) : (len - pos);
		const char *l = &text[pos];

		if (n <= MIMC_DEVICE_LINE_MAX) {
			ret = mimc_card_parse_part(&p, l, n, true);
		} else {
			/* the line's first MIMC_DEVICE_LINE_MAX bytes, then chunks */
			size_t off = MIMC_DEVICE_LINE_MAX;

			ret = mimc_card_parse_part(&p, l, off, false);
			while ((ret == 0) && (off < n)) {
				const size_t k = MIN(chunk, n - off);

				ret = mimc_card_parse_part(&p, &l[off], k, (off + k) == n);
				off += k;
			}
		}
		pos += n + 1U;
	}
	if (ret == 0) {
		ret = mimc_card_parse_end(&p);
	}
	*err_line = mimc_card_parse_error_line(&p);
	return ret;
}

/* Next line not starting with '#': [*s, *s + *n). false at end. */
static bool next_data_line(const char *t, size_t len, size_t *pos, const char **s, size_t *n)
{
	while (*pos < len) {
		const char *nl = memchr(&t[*pos], '\n', len - *pos);
		const size_t ln = (nl != NULL) ? (size_t)(nl - &t[*pos]) : (len - *pos);
		const char *start = &t[*pos];

		*pos += ln + 1U;
		if ((ln > 0U) && (start[0] == '#')) {
			continue;
		}
		*s = start;
		*n = ln;
		return true;
	}
	return false;
}

bool text_same_ignoring_comments(const char *a, size_t na, const char *b, size_t nb)
{
	size_t pa = 0U;
	size_t pb = 0U;
	uint32_t line = 0U;

	for (;;) {
		const char *sa = NULL;
		const char *sb = NULL;
		size_t la = 0U;
		size_t lb = 0U;
		const bool ha = next_data_line(a, na, &pa, &sa, &la);
		const bool hb = next_data_line(b, nb, &pb, &sb, &lb);

		line++;
		if (!ha || !hb) {
			if (ha != hb) {
				TC_PRINT("data line %u: one text ended early\n", line);
			}
			return ha == hb;
		}
		if ((la != lb) || (memcmp(sa, sb, la) != 0)) {
			TC_PRINT("data line %u: '%.*s' != '%.*s'\n", line, (int)la, sa, (int)lb, sb);
			return false;
		}
	}
}

size_t text_edit(char *out, size_t cap, const char *text, size_t len, const char *prefix,
		 const char *repl)
{
	const size_t np = strlen(prefix);
	size_t pos = 0U;

	while (pos < len) {
		const char *nl = memchr(&text[pos], '\n', len - pos);
		const size_t ln = (nl != NULL) ? (size_t)(nl - &text[pos]) : (len - pos);
		const size_t end = (nl != NULL) ? (pos + ln + 1U) : len;

		if ((ln >= np) && (memcmp(&text[pos], prefix, np) == 0)) {
			const size_t nr = (repl != NULL) ? (strlen(repl) + 1U) : 0U;
			const size_t total = pos + nr + (len - end);

			if (total > cap) {
				return 0U;
			}
			(void)memcpy(out, text, pos);
			if (repl != NULL) {
				(void)memcpy(&out[pos], repl, nr - 1U);
				out[pos + nr - 1U] = '\n';
			}
			(void)memcpy(&out[pos + nr], &text[end], len - end);
			return total;
		}
		pos = end;
	}
	return 0U;
}
