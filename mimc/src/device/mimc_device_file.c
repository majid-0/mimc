/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ".nfc" files on the storage backend (R2b §B.4, §C.4, §C.5): the public
 * mimc_card_save / load / list / remove / cat.
 *
 * The shared storage lock (storage/) serialises every call from storage open to close (audit #9,
 * #10): it guards the static line buffer, the static file handle and the
 * parser, and with the RAM backend it makes "a reader sees the old or the
 * new file" true by construction. A save that fails at any point closes
 * without commit, so the old file stays and nothing partial is visible.
 * A load streams the file through the line buffer (the chunk buffer) into
 * the push parser in parts: a line longer than the buffer goes on in
 * parts, so no line length is refused here; the parser decides.
 * Every call returns -EDEADLK on a runner thread: a session callback must not
 * block on storage (callbacks return at once). */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_device.h>

#include "device/mimc_device_text_max.h"
#include "storage/mimc_storage.h"

#define LINE_CAP ((size_t)CONFIG_MIMC_STORAGE_LINE_MAX)

/* The chunk buffer holds a whole short line and its "\r\n": load and
 * cat hand every line of at most MIMC_DEVICE_LINE_MAX bytes on as one part,
 * as mimc_card_parse_part requires, and save writes it with its '\n' in one
 * write. */
BUILD_ASSERT(LINE_CAP >= ((size_t)MIMC_DEVICE_LINE_MAX + 2U), "chunk holds a line + CRLF");

/* What the parts of a file are handed to (the parser or a cat sink). */
typedef int (*part_fn)(void *ctx, const char *part, size_t len, bool eol);

/* All three are used only with the storage lock held. */
static char line_buf[LINE_CAP];
static struct mimc_storage_file file;
static struct mimc_card_parser parser;

/* The buffer is the Kconfig size: DEFAULTS.md and storage/Kconfig
 * (CONFIG_MIMC_STORAGE_LINE_MAX) describe this array. */
BUILD_ASSERT(sizeof(line_buf) == (size_t)CONFIG_MIMC_STORAGE_LINE_MAX, "line_buf is LINE_MAX");

#if defined(CONFIG_MIMC_STORAGE_RAM)
/* A RAM slot holds the largest card text this build saves: the largest
 * <P>_FILE_TEXT_MAX of the enabled protocols (mimc_device_text_max.h). The
 * file system backend streams, so only the RAM backend is checked (a DK
 * with large ISO-DEP ceilings uses LittleFS). */
BUILD_ASSERT((size_t)CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE >= MIMC_DEVICE_FILE_TEXT_MAX,
	     "MIMC_STORAGE_RAM_SLOT_SIZE below the largest .nfc text of this build");
#endif

/* The shared storage lock (mimc_storage_lock): -EDEADLK on a worker and on
 * re-entry by the holder (a list or cat callback calling an nfc_device_*
 * file function). */
static int enter(void)
{
	return mimc_storage_lock();
}

static void leave(void)
{
	mimc_storage_unlock();
}

/* Length without a trailing '\r' (the '\n' is already gone). */
static size_t strip_cr(const char *line, size_t len)
{
	return ((len > 0U) && (line[len - 1U] == '\r')) ? (len - 1U) : len;
}

/* Drop the first @p n bytes of line_buf (of *fill). */
static void consume(size_t *fill, size_t n)
{
	*fill -= n;
	(void)memmove(line_buf, &line_buf[n], *fill);
}

/* Hand @p n bytes on as parts of at most MIMC_DEVICE_LINE_MAX (a buffer of
 * CONFIG_MIMC_STORAGE_LINE_MAX holds more), @p eol on the last. */
static int emit(part_fn fn, void *ctx, const char *s, size_t n, bool eol)
{
	size_t pos = 0U;
	int ret = 0;

	do {
		const size_t k = MIN(n - pos, (size_t)MIMC_DEVICE_LINE_MAX);
		const bool last = ((pos + k) == n);

		ret = fn(ctx, &s[pos], k, last && eol);
		pos += k;
	} while ((ret == 0) && (pos < n));
	return ret;
}

/* Stream the open file through line_buf in parts: a line up to
 * MIMC_DEVICE_LINE_MAX bytes comes whole, as one part with eol; a longer one
 * in parts of at most MIMC_DEVICE_LINE_MAX bytes, eol on its last. Line endings are
 * not passed on ("\n" or "\r\n"; a '\r' at the end of a part is held back
 * until the next byte shows whether it ends the line). A last line without
 * '\n' counts.
 * @return 0; fn's first error; a read error */
static int for_each_part(part_fn fn, void *ctx)
{
	size_t fill = 0U;
	bool eof = false;
	bool open_line = false; /* parts of the current line already sent */
	bool done = false;
	int ret = 0;

	while ((ret == 0) && !done) {
		const char *nl = memchr(line_buf, '\n', fill);

		if (nl != NULL) {
			const ptrdiff_t d = nl - line_buf; /* >= 0: nl is in line_buf */
			const size_t n = (size_t)d;

			ret = emit(fn, ctx, line_buf, strip_cr(line_buf, n), true);
			open_line = false;
			consume(&fill, n + 1U);
		} else if (eof) {
			if ((fill > 0U) || open_line) {
				ret = emit(fn, ctx, line_buf, strip_cr(line_buf, fill), true);
			}
			done = true;
		} else if (fill == LINE_CAP) {
			/* no '\n' in a full buffer: a long line, sent in parts */
			size_t k = fill;

			if (line_buf[k - 1U] == '\r') {
				k--; /* maybe the start of "\r\n": keep it */
			}
			ret = emit(fn, ctx, line_buf, k, false);
			open_line = true;
			consume(&fill, k);
		} else {
			const ssize_t n = mimc_storage_read(&file, (uint8_t *)&line_buf[fill],
							   LINE_CAP - fill);

			if (n < 0) {
				ret = (int)n;
			} else if (n == 0) {
				eof = true;
			} else {
				fill += (size_t)n;
			}
		}
	}
	return ret;
}

/* Serializer sink: a whole short line + '\n' in one storage write; the parts
 * of a long line as they come, then '\n' at eol. */
static int save_sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct mimc_storage_file *f = ctx;
	ssize_t n;

	if (eol && (len < LINE_CAP)) {
		(void)memcpy(line_buf, part, len);
		line_buf[len] = '\n';
		n = mimc_storage_write(f, (const uint8_t *)line_buf, len + 1U);
	} else {
		n = mimc_storage_write(f, (const uint8_t *)part, len);
		if ((n >= 0) && eol) {
			n = mimc_storage_write(f, (const uint8_t *)"\n", 1U);
		}
	}
	return (n < 0) ? (int)n : 0;
}

static int parse_fn(void *ctx, const char *part, size_t len, bool eol)
{
	return mimc_card_parse_part(ctx, part, len, eol);
}

bool mimc_card_name_valid(const char *name)
{
	return mimc_storage_name_valid(name);
}

int mimc_card_save(const struct mimc_card *dev, const char *name)
{
	int ret;

	__ASSERT_NO_MSG(dev != NULL);
	if (!mimc_storage_name_valid(name)) {
		ret = -EINVAL;
	} else {
		ret = enter();
		if (ret == 0) {
			ret = mimc_storage_open(&file, MIMC_STORAGE_CARD, name, true);
			if (ret == 0) {
				ret = mimc_card_serialize(dev, save_sink, &file);
				if (ret == 0) {
					ret = mimc_storage_close(&file, true);
				} else {
					/* lines may already be written: discard them all */
					(void)mimc_storage_close(&file, false);
				}
			}
			leave();
		}
	}
	return ret;
}

int mimc_card_load(struct mimc_card *dev, const char *name)
{
	int ret;

	__ASSERT_NO_MSG(dev != NULL);
	if (!mimc_storage_name_valid(name)) {
		mimc_card_reset(dev);
		ret = -EINVAL;
	} else {
		ret = enter();
		/* -EDEADLK does nothing: @p dev is untouched (on a worker it may be
		 * the card a listener emulates). Reset only once the lock is held. */
		if (ret == 0) {
			mimc_card_reset(dev);
			ret = mimc_storage_open(&file, MIMC_STORAGE_CARD, name, false);
			if (ret == 0) {
				mimc_card_parse_begin(&parser, dev);
				ret = for_each_part(parse_fn, &parser);
				if (ret == 0) {
					ret = mimc_card_parse_end(&parser);
				}
				(void)mimc_storage_close(&file, false);
			}
			if (ret != 0) {
				mimc_card_reset(dev);
			}
			leave();
		}
	}
	return ret;
}

int mimc_card_remove(const char *name)
{
	int ret;

	if (!mimc_storage_name_valid(name)) {
		ret = -EINVAL;
	} else {
		ret = enter();
		if (ret == 0) {
			ret = mimc_storage_remove(name);
			leave();
		}
	}
	return ret;
}

int mimc_card_list(mimc_card_list_cb cb, void *ctx)
{
	int ret = -EINVAL;

	if (cb != NULL) {
		ret = enter();
		if (ret == 0) {
			ret = mimc_storage_list(cb, ctx);
			leave();
		}
	}
	return ret;
}

int mimc_card_cat(const char *name, mimc_line_sink sink, void *ctx)
{
	int ret;

	__ASSERT_NO_MSG(sink != NULL);
	if (!mimc_storage_name_valid(name)) {
		ret = -EINVAL;
	} else {
		ret = enter();
		if (ret == 0) {
			ret = mimc_storage_open(&file, MIMC_STORAGE_CARD, name, false);
			if (ret == 0) {
				ret = for_each_part(sink, ctx);
				(void)mimc_storage_close(&file, false);
			}
			leave();
		}
	}
	return ret;
}
