/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include "file_drv.h"

#define LINE_PART 255U

void fdrv_begin(struct fdrv *f, void *d, const struct fdrv_ops *ops)
{
	(void)memset(f, 0, sizeof(*f));
	f->d = d;
	f->ops = ops;
	ops->reset(d);
}

static int stream(struct fdrv *f, const char *s, size_t len)
{
	int ret = 0;

	for (size_t i = 0U; (ret == 0) && (i < len); i++) {
		const int v = mimc_kv_hex_digit(s[i]);

		if ((s[i] == ' ') && !f->half) {
			continue;
		}
		if (v < 0) {
			ret = -EBADMSG;
		} else if (!f->half) {
			f->nib = (uint8_t)v;
			f->half = true;
		} else {
			if (f->n < f->cap) {
				f->dst[f->n] = (uint8_t)((f->nib << 4U) | (uint8_t)v);
			}
			if (f->n <= f->cap) {
				f->n++;
			}
			f->half = false;
		}
	}
	return ret;
}

static bool is_header(const struct mimc_kv_line *l)
{
	return mimc_kv_key_is(l, "Filetype") || mimc_kv_key_is(l, "Version") ||
	       mimc_kv_key_is(l, "Device type");
}

int fdrv_feed(struct fdrv *f, const char *part, size_t len, bool eol)
{
	int ret = 0;

	f->parts++;
	if (!f->in_line && eol) {
		struct mimc_kv_line l;

		ret = mimc_kv_parse_line(part, len, &l);
		if (ret == -ENODATA) {
			return 0;
		}
		if ((ret == 0) && !is_header(&l)) {
			ret = f->ops->load_line_req(f->d, &l, 4U, &f->req);
		}
		return ret;
	}
	if (!f->in_line) {
		const char *colon = memchr(part, ':', len);
		struct mimc_kv_line key;
		size_t head;

		if (colon == NULL) {
			return -EBADMSG;
		}
		head = (size_t)(colon - part);
		key.key = part;
		key.key_len = head;
		key.value = &part[head + 1U];
		key.value_len = 0U;
		ret = f->ops->load_hex_begin(f->d, &key, &f->dst, &f->cap, &f->req);
		if (ret != 0) {
			return ret;
		}
		(void)memcpy(f->key, part, MIN(head, sizeof(f->key)));
		f->key_len = head;
		f->in_line = true;
		f->n = 0U;
		f->half = false;
		f->long_lines++;
		part = &part[head + 1U];
		len -= head + 1U;
	}
	ret = stream(f, part, len);
	if ((ret == 0) && eol) {
		const struct mimc_kv_line key = {.key = f->key, .key_len = f->key_len};

		f->in_line = false;
		ret = f->half ? -EBADMSG
			      : f->ops->load_hex_end(f->d, &key, f->n, &f->req);
	}
	return ret;
}

int fdrv_sink(void *ctx, const char *part, size_t len, bool eol)
{
	return fdrv_feed(ctx, part, len, eol);
}

int fdrv_text(struct fdrv *f, const char *text, size_t len)
{
	size_t pos = 0U;
	int ret = 0;

	while ((ret == 0) && (pos < len)) {
		const char *nl = memchr(&text[pos], '\n', len - pos);
		const size_t end = (nl != NULL) ? (size_t)(nl - text) : len;
		size_t cur = pos;

		if ((end - pos) <= LINE_PART) {
			ret = fdrv_feed(f, &text[pos], end - pos, true);
		} else {
			while ((ret == 0) && (cur < end)) {
				const size_t n = MIN((size_t)LINE_PART, end - cur);

				ret = fdrv_feed(f, &text[cur], n, (cur + n) == end);
				cur += n;
			}
		}
		pos = end + 1U;
	}
	return (ret == 0) ? f->ops->load_check(f->d, &f->req) : ret;
}
