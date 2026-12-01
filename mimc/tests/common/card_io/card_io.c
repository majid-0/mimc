/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>

#include "card_io.h"
#include "storage/mimc_storage.h"

void card_io_load(struct mimc_card *dev, const char *name, const char *text, size_t len)
{
	struct mimc_card_parser p;
	size_t pos = 0U;
	int ret = 0;

	zassert_not_null(text, "fixture %s", name);
	mimc_card_parse_begin(&p, dev);
	while ((ret == 0) && (pos < len)) {
		const char *nl = memchr(&text[pos], '\n', len - pos);
		const size_t end = (nl != NULL) ? (size_t)(nl - text) : len;
		size_t at = pos;

		do {
			const size_t k = MIN(end - at, (size_t)MIMC_DEVICE_LINE_MAX);
			const bool eol = ((at + k) == end);

			ret = mimc_card_parse_part(&p, &text[at], k, eol);
			at += k;
		} while ((ret == 0) && (at < end));
		pos = end + 1U;
	}
	if (ret == 0) {
		ret = mimc_card_parse_end(&p);
	}
	zassert_ok(ret, "%s: %d at line %u", name, ret, mimc_card_parse_error_line(&p));
}

void card_io_seed(const char *file, const char *fixture, const char *text, size_t len)
{
	static struct mimc_storage_file f;

	zassert_not_null(text, "%s", fixture);
	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, file, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)text, len), (ssize_t)len, "%s",
		      fixture);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
}

void card_io_remove(const char *file)
{
	const int ret = mimc_card_remove(file);

	zassert_true((ret == 0) || (ret == -ENOENT), "remove %s: %d", file, ret);
}

void card_io_clear_keys(void)
{
	uint32_t n = 0U;

	while ((mimc_keys_remove(0U) == 0) && (n < 64U)) {
		n++;
	}
	zassert_equal(mimc_keys_remove(0U), -ENOENT, "keys file not empty");
}
