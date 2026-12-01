/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>

#include "util/mimc_kv.h"

static bool is_blank(char c)
{
	return (c == ' ') || (c == '\t');
}

/* Narrow [*s, *s + *n) to exclude leading and trailing blanks. */
static void trim(const char **s, size_t *n)
{
	const char *p = *s;
	size_t len = *n;

	while ((len > 0U) && is_blank(p[0])) {
		p++;
		len--;
	}
	while ((len > 0U) && is_blank(p[len - 1U])) {
		len--;
	}
	*s = p;
	*n = len;
}

int mimc_kv_hex_digit(char c)
{
	int v = -1;

	if ((c >= '0') && (c <= '9')) {
		v = (int)c - (int)'0';
	} else if ((c >= 'A') && (c <= 'F')) {
		v = ((int)c - (int)'A') + 10;
	} else if ((c >= 'a') && (c <= 'f')) {
		v = ((int)c - (int)'a') + 10;
	} else {
		/* not a hex digit */
	}
	return v;
}

int mimc_kv_parse_line(const char *line, size_t len, struct mimc_kv_line *out)
{
	const char *p = line;
	size_t n = len;
	size_t colon = 0U;
	bool found = false;

	if ((line == NULL) || (out == NULL)) {
		return -EINVAL;
	}

	/* Drop the line terminator, then surrounding blanks. */
	if ((n > 0U) && (p[n - 1U] == '\n')) {
		n--;
	}
	if ((n > 0U) && (p[n - 1U] == '\r')) {
		n--;
	}
	trim(&p, &n);

	if ((n == 0U) || (p[0] == '#')) {
		return -ENODATA;
	}

	for (size_t i = 0U; i < n; i++) {
		if (p[i] == ':') {
			colon = i;
			found = true;
			break;
		}
	}
	if (!found) {
		return -EBADMSG;
	}

	const char *key = p;
	size_t key_len = colon;
	const char *val = &p[colon + 1U];
	size_t val_len = n - colon - 1U;

	trim(&key, &key_len);
	trim(&val, &val_len);
	if (key_len == 0U) {
		return -EBADMSG;
	}

	out->key = key;
	out->key_len = key_len;
	out->value = val;
	out->value_len = val_len;
	return 0;
}

void mimc_kv_reader_init(struct mimc_kv_reader *r, const char *text, size_t len)
{
	if (r != NULL) {
		r->text = text;
		r->len = (text != NULL) ? len : 0U;
		r->pos = 0U;
	}
}

int mimc_kv_next(struct mimc_kv_reader *r, struct mimc_kv_line *out)
{
	if ((r == NULL) || (out == NULL)) {
		return -EINVAL;
	}

	while (r->pos < r->len) {
		const char *line = &r->text[r->pos];
		size_t avail = r->len - r->pos;
		size_t n = 0U;

		while ((n < avail) && (line[n] != '\n')) {
			n++;
		}
		/* Consume the line and its '\n' (if present) before parsing so a
		 * malformed line cannot stall the reader.
		 */
		r->pos += (n < avail) ? (n + 1U) : n;

		int ret = mimc_kv_parse_line(line, n, out);

		if (ret != -ENODATA) {
			return ret;
		}
	}
	return -ENOENT;
}

bool mimc_kv_key_is(const struct mimc_kv_line *l, const char *key)
{
	if ((l == NULL) || (key == NULL)) {
		return false;
	}
	size_t klen = strlen(key);
	bool eq = (klen == l->key_len); /* length first: never read past either */

	/* Byte loop, not memcmp: MISRA 21.14/21.16 (no memcmp on char strings). */
	for (size_t i = 0U; eq && (i < klen); i++) {
		eq = (l->key[i] == key[i]);
	}
	return eq;
}

bool mimc_kv_value_is(const struct mimc_kv_line *l, const char *value)
{
	bool eq = false;

	if ((l != NULL) && (value != NULL)) {
		const size_t vlen = strlen(value);

		eq = (vlen == l->value_len); /* length first: never read past either */
		/* Byte loop, not memcmp: MISRA 21.14/21.16. */
		for (size_t i = 0U; eq && (i < vlen); i++) {
			eq = (l->value[i] == value[i]);
		}
	}
	return eq;
}

int mimc_kv_hex(const struct mimc_kv_line *l, uint8_t *out, size_t limit, size_t *n)
{
	size_t count = 0U;
	size_t i = 0U;

	if ((l == NULL) || (n == NULL) || ((out == NULL) && (limit > 0U))) {
		return -EINVAL;
	}

	/* Pass 1: validate and count, so a failure leaves out untouched. */
	while (i < l->value_len) {
		if (is_blank(l->value[i])) {
			i++;
			continue;
		}
		if (((i + 1U) >= l->value_len) || (mimc_kv_hex_digit(l->value[i]) < 0) ||
		    (mimc_kv_hex_digit(l->value[i + 1U]) < 0)) {
			return -EBADMSG;
		}
		/* A byte is exactly two digits: the next char must end the token. */
		if (((i + 2U) < l->value_len) && !is_blank(l->value[i + 2U])) {
			return -EBADMSG;
		}
		count++;
		i += 2U;
	}
	if (count > limit) {
		return -EBADMSG;
	}

	/* Pass 2: store. */
	count = 0U;
	i = 0U;
	while (i < l->value_len) {
		if (is_blank(l->value[i])) {
			i++;
			continue;
		}
		out[count] = (uint8_t)(((uint32_t)mimc_kv_hex_digit(l->value[i]) << 4U) |
				       (uint32_t)mimc_kv_hex_digit(l->value[i + 1U]));
		count++;
		i += 2U;
	}
	*n = count;
	return 0;
}

int mimc_kv_hex_contig(const char *s, size_t len, uint8_t *out, size_t limit)
{
	int ret = 0;

	if ((s == NULL) || (out == NULL)) {
		ret = -EINVAL;
	} else if (((len % 2U) != 0U) || ((len / 2U) > limit)) {
		ret = -EBADMSG;
	} else {
		/* Validate first, so a failure leaves out untouched. */
		for (size_t i = 0U; (ret == 0) && (i < len); i++) {
			ret = (mimc_kv_hex_digit(s[i]) < 0) ? -EBADMSG : 0;
		}
	}
	for (size_t i = 0U; (ret == 0) && (i < (len / 2U)); i++) {
		out[i] = (uint8_t)(((uint32_t)mimc_kv_hex_digit(s[2U * i]) << 4U) |
				   (uint32_t)mimc_kv_hex_digit(s[(2U * i) + 1U]));
	}
	return ret;
}

int mimc_kv_u32(const struct mimc_kv_line *l, uint32_t *out)
{
	uint32_t acc = 0U;

	if ((l == NULL) || (out == NULL)) {
		return -EINVAL;
	}
	if (l->value_len == 0U) {
		return -EBADMSG;
	}
	for (size_t i = 0U; i < l->value_len; i++) {
		char c = l->value[i];

		if ((c < '0') || (c > '9')) {
			return -EBADMSG;
		}
		uint32_t d = (uint32_t)c - (uint32_t)'0';

		if (acc > ((UINT32_MAX - d) / 10U)) {
			return -EBADMSG;
		}
		acc = (acc * 10U) + d;
	}
	*out = acc;
	return 0;
}

/* ---- Writing ---- */

/* One output line under construction, on the writer's stack. */
struct line_out {
	char buf[MIMC_KV_LINE_MAX];
	size_t len;
	bool over; /* something did not fit: the line is refused */
};

static void put_char(struct line_out *o, char c)
{
	if (o->len < sizeof(o->buf)) {
		o->buf[o->len] = c;
		o->len++;
	} else {
		o->over = true;
	}
}

static void put_str(struct line_out *o, const char *s)
{
	for (size_t i = 0U; s[i] != '\0'; i++) {
		put_char(o, s[i]);
	}
}

static void put_dec(struct line_out *o, uint32_t v)
{
	static const char dec[] = "0123456789";
	char digits[10]; /* UINT32_MAX has 10 */
	size_t n = 0U;
	uint32_t rest = v;

	do {
		digits[n] = dec[rest % 10U];
		n++;
		rest /= 10U;
	} while (rest > 0U);
	while (n > 0U) {
		n--;
		put_char(o, digits[n]);
	}
}

static void put_hex_byte(struct line_out *o, uint8_t b)
{
	static const char hex[] = "0123456789ABCDEF";

	put_char(o, hex[(b >> 4) & 0x0FU]);
	put_char(o, hex[b & 0x0FU]);
}

/* "<key>[ <idx>]: " */
static void put_key(struct line_out *o, const char *key, uint32_t idx)
{
	put_str(o, key);
	if (idx != MIMC_KV_NO_INDEX) {
		put_char(o, ' ');
		put_dec(o, idx);
	}
	put_str(o, ": ");
}

static int flush(const struct line_out *o, mimc_kv_sink sink, void *ctx)
{
	return o->over ? -EMSGSIZE : sink(ctx, o->buf, o->len, true);
}

int mimc_kv_write_hex(mimc_kv_sink sink, void *ctx, const char *key, uint32_t idx,
		     const uint8_t *b, size_t n)
{
	struct line_out o = {.len = 0U, .over = false};

	__ASSERT_NO_MSG((sink != NULL) && (key != NULL) && ((b != NULL) || (n == 0U)));
	put_key(&o, key, idx);
	for (size_t i = 0U; i < n; i++) {
		if (i > 0U) {
			put_char(&o, ' ');
		}
		put_hex_byte(&o, b[i]);
	}
	return flush(&o, sink, ctx);
}

int mimc_kv_write_hex_parts(mimc_kv_sink sink, void *ctx, const char *key, const uint8_t *data,
			   size_t n)
{
	struct line_out o = {.len = 0U, .over = false};
	int ret;

	__ASSERT_NO_MSG((sink != NULL) && (key != NULL) && ((data != NULL) || (n == 0U)));
	put_key(&o, key, MIMC_KV_NO_INDEX);
	ret = o.over ? -EMSGSIZE : 0;
	for (size_t i = 0U; (ret == 0) && (i < n); i++) {
		const size_t need = (i > 0U) ? 3U : 2U; /* [" "]"XX" */

		if ((o.len + need) > sizeof(o.buf)) {
			ret = sink(ctx, o.buf, o.len, false); /* cut after a whole pair */
			o.len = 0U;
		}
		if (i > 0U) {
			put_char(&o, ' ');
		}
		put_hex_byte(&o, data[i]);
	}
	if (ret == 0) {
		ret = sink(ctx, o.buf, o.len, true);
	}
	return ret;
}

int mimc_kv_write_u32(mimc_kv_sink sink, void *ctx, const char *key, uint32_t idx, uint32_t v)
{
	struct line_out o = {.len = 0U, .over = false};

	__ASSERT_NO_MSG((sink != NULL) && (key != NULL));
	put_key(&o, key, idx);
	put_dec(&o, v);
	return flush(&o, sink, ctx);
}

int mimc_kv_write_str(mimc_kv_sink sink, void *ctx, const char *key, const char *value)
{
	struct line_out o = {.len = 0U, .over = false};

	__ASSERT_NO_MSG((sink != NULL) && (key != NULL) && (value != NULL));
	put_key(&o, key, MIMC_KV_NO_INDEX);
	put_str(&o, value);
	return flush(&o, sink, ctx);
}

int mimc_kv_write_comment(mimc_kv_sink sink, void *ctx, const char *const *parts, size_t n)
{
	struct line_out o = {.len = 0U, .over = false};

	__ASSERT_NO_MSG((sink != NULL) && ((parts != NULL) || (n == 0U)));
	put_str(&o, "# ");
	for (size_t i = 0U; i < n; i++) {
		put_str(&o, parts[i]);
	}
	return flush(&o, sink, ctx);
}
