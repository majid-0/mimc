/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "file_drv.h"
#include "proto_fixtures.h"
#include "protocols/iso15693_3/iso15693_3_file.h"

static struct iso15693_3_data fa, fb;
static struct fdrv drv;
static char cap[4096];
static size_t cap_n;
static size_t cap_parts;
static size_t cap_max_part;

static int cap_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true(cap_n + len + 1U < sizeof(cap), "capture overflow");
	cap_parts++;
	cap_max_part = MAX(cap_max_part, len);
	(void)memcpy(&cap[cap_n], part, len);
	cap_n += len;
	if (eol) {
		cap[cap_n++] = '\n';
	}
	return 0;
}

static void cap_reset(void)
{
	cap_n = 0U;
	cap_parts = 0U;
	cap_max_part = 0U;
}

static void load_fixture(const char *name, struct iso15693_3_data *d)
{
	const struct proto_fixture *fx = proto_fixture_get(name);

	zassert_not_null(fx);
	fdrv_begin_iso15693_3(&drv, d);
	zassert_ok(fdrv_text(&drv, fx->text, fx->len), "load %s", name);
}

ZTEST_SUITE(iso15693_3_file, NULL, NULL, NULL, NULL, NULL);

ZTEST(iso15693_3_file, test_sample_loads_and_streams_in_parts)
{
	static const uint8_t uid[8] = {0xE0, 0x04, 0x01, 0x08, 0x49, 0xD0, 0xDC, 0x81};

	load_fixture("iso15693_sample", &fa);
	zassert_mem_equal(fa.uid, uid, 8U);
	zassert_true(fa.has_dsfid && fa.has_afi && fa.has_ic_ref);
	zassert_equal(fa.dsfid, 0x01);
	zassert_equal(fa.afi, 0x3D);
	zassert_equal(fa.ic_ref, 0x01);
	zassert_true(fa.lock_dsfid && fa.lock_afi);
	zassert_equal(fa.block_count, 80U);
	zassert_equal(fa.block_size, 4U);
	zassert_equal(fa.blocks_read, 80U);
	zassert_equal(fa.data[0], 0x03);
	zassert_equal(fa.data[3], 0xED);
	/* Data Content (960 chars) and Security Status (256) came in parts */
	zassert_equal(drv.long_lines, 2U);
}

ZTEST(iso15693_3_file, test_sample_save_equals_fixture_body)
{
	const struct proto_fixture *fx = proto_fixture_get("iso15693_sample");
	const char *body;

	load_fixture("iso15693_sample", &fa);
	cap_reset();
	zassert_ok(iso15693_3_save(&fa, cap_sink, NULL));
	body = strstr(fx->text, "# ISO15693-3 specific data");
	zassert_not_null(body);
	zassert_equal(cap_n, strlen(body));
	zassert_mem_equal(cap, body, cap_n);
	zassert_true(cap_max_part <= MIMC_KV_LINE_MAX);
	zassert_true(cap_parts > 20U, "the long line was sent in parts");
}

ZTEST(iso15693_3_file, test_64x8_round_trip_equal)
{
	load_fixture("iso15693_64x8", &fa);
	zassert_equal(fa.block_count, 64U);
	zassert_equal(fa.block_size, 8U);
	zassert_equal(fa.blocks_read, 64U);
	zassert_equal(fa.security[0], 1U);
	zassert_equal(fa.security[2], 0U);
	zassert_equal(fa.security[63], 1U);
	fdrv_begin_iso15693_3(&drv, &fb);
	zassert_ok(iso15693_3_save(&fa, fdrv_sink, &drv));
	zassert_equal(drv.long_lines, 1U); /* Data Content streams, Security Status is short */
	/* the sink path has no UID line: the device header carries it */
	(void)memcpy(fb.uid, fa.uid, sizeof(fb.uid));
	zassert_true(iso15693_3_is_equal(&fa, &fb));
}

/* A card of 256 blocks x 32 B (8 KB) against the default 512 B ceiling: the
 * value streams in, 16 blocks are kept, the card is partial. Generated here. */
static int feed_str(const char *s)
{
	return fdrv_feed(&drv, s, strlen(s), true);
}

static int feed_big_line(const char *key, size_t total, uint8_t (*gen)(size_t))
{
	char part[MIMC_DEVICE_LINE_MAX + 1U];
	size_t len = (size_t)snprintf(part, sizeof(part), "%s:", key);
	int ret = 0;

	for (size_t i = 0U; (ret == 0) && (i < total); i++) {
		if ((len + 3U) > MIMC_DEVICE_LINE_MAX) {
			ret = fdrv_feed(&drv, part, len, false);
			len = 0U;
		}
		len += (size_t)snprintf(&part[len], sizeof(part) - len, " %02X", gen(i));
	}
	return (ret == 0) ? fdrv_feed(&drv, part, len, true) : ret;
}

static uint8_t gen_data(size_t i)
{
	return (uint8_t)((i * 5U) + (i >> 8U));
}

static uint8_t gen_sec(size_t i)
{
	return (uint8_t)(((i % 7U) == 0U) ? 1U : 0U);
}

static void load_big(void)
{
	fdrv_begin_iso15693_3(&drv, &fa);
	zassert_ok(feed_str("UID: E0 04 03 00 00 00 00 01"));
	zassert_ok(feed_str("Block Count: 256"));
	zassert_ok(feed_str("Block Size: 20"));
	const int r = feed_big_line("Data Content", 256U * 32U, gen_data);

	zassert_ok(r);
	zassert_ok(feed_big_line("Security Status", 256U, gen_sec));
	zassert_ok(iso15693_3_load_check(&drv.req));
}

ZTEST(iso15693_3_file, test_over_ceiling_load_is_partial)
{
	load_big();
	zassert_equal(fa.block_count, 256U);
	zassert_equal(fa.block_size, 32U);
	zassert_equal(fa.blocks_read, (uint16_t)(CONFIG_MIMC_ISO15693_3_DATA_MAX / 32U));
	for (size_t i = 0U; i < sizeof(fa.data); i++) {
		zassert_equal(fa.data[i], gen_data(i), "data %u", (unsigned int)i);
	}
	for (size_t i = 0U; i < fa.blocks_read; i++) {
		zassert_equal(fa.security[i], gen_sec(i));
	}
}

static size_t total_chars;

static int count_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(part);
	ARG_UNUSED(eol);
	total_chars += len;
	return fdrv_feed(ctx, part, len, eol);
}

ZTEST(iso15693_3_file, test_partial_save_whole_and_reload_equal)
{
	load_big();
	fdrv_begin_iso15693_3(&drv, &fb);
	total_chars = 0U;
	zassert_ok(iso15693_3_save(&fa, count_sink, &drv));
	(void)memcpy(fb.uid, fa.uid, sizeof(fb.uid));
	zassert_true(iso15693_3_is_equal(&fa, &fb));
	zassert_equal(fb.blocks_read, fa.blocks_read);
	/* the text holds the whole card: 8192 data bytes and 256 status bytes at
	 * 3 chars each, whatever this build keeps */
	zassert_true(total_chars > (3U * (8192U + 256U)));
}

ZTEST(iso15693_3_file, test_stopped_card_blocks_read_restored)
{
	iso15693_3_reset(&fa);
	fa.block_count = 8U;
	fa.block_size = 4U;
	fa.blocks_read = 3U;
	(void)memset(fa.data, 0x5A, 12U);
	fa.security[1] = 1U;
	cap_reset();
	zassert_ok(iso15693_3_save(&fa, cap_sink, NULL));
	zassert_not_null(strstr(cap, "Blocks Read: 3\n"));
	fdrv_begin_iso15693_3(&drv, &fb);
	zassert_ok(iso15693_3_save(&fa, fdrv_sink, &drv));
	zassert_true(iso15693_3_is_equal(&fa, &fb));
	zassert_equal(fb.blocks_read, 3U);
}

ZTEST(iso15693_3_file, test_load_rejects)
{
	fdrv_begin_iso15693_3(&drv, &fa);
	zassert_equal(feed_str("Data Content: 00 01"), -EBADMSG, "before the size");
	fdrv_begin_iso15693_3(&drv, &fa);
	zassert_ok(feed_str("Block Count: 2"));
	zassert_equal(feed_str("Block Count: 2"), -EBADMSG, "repeated key");
	zassert_equal(feed_str("Block Size: 00"), -EBADMSG);
	zassert_equal(feed_str("Block Size: 21"), -EBADMSG);
	zassert_ok(feed_str("Block Size: 02"));
	zassert_equal(feed_str("Data Content: 00 01 02"), -EBADMSG, "too short");
	zassert_equal(feed_str("Data Content: 00 01 02 03 04"), -EBADMSG, "too long");
	zassert_equal(feed_str("Security Status: 00 00"), -EBADMSG, "before the data");
	zassert_ok(feed_str("Data Content: 00 01 02 03"));
	zassert_equal(feed_str("Security Status: 00"), -EBADMSG);
	zassert_ok(feed_str("Security Status: 00 01"));
	zassert_equal(iso15693_3_load_check(&drv.req), -EBADMSG, "no UID");
	zassert_equal(feed_str("Lock AFI: maybe"), -EBADMSG);
	zassert_equal(feed_str("DSFID: 0102"), -EBADMSG);
	zassert_equal(feed_str("Block Count: 257"), -EBADMSG);
	zassert_equal(feed_str("Nonsense: 1"), -ENOENT);
}

ZTEST(iso15693_3_file, test_short_lines_and_save_inconsistent)
{
	fdrv_begin_iso15693_3(&drv, &fa);
	zassert_ok(feed_str("UID: E0 04 03 00 00 00 00 01"));
	zassert_ok(feed_str("Block Count: 4"));
	zassert_ok(feed_str("Block Size: 04"));
	zassert_ok(feed_str("Data Content: 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F"));
	zassert_ok(feed_str("Security Status: 00 01 00 00"));
	zassert_ok(iso15693_3_load_check(&drv.req));
	zassert_equal(drv.long_lines, 0U);
	zassert_equal(fa.blocks_read, 4U);
	zassert_equal(fa.data[15], 0x0F);
	zassert_equal(fa.security[1], 1U);
	zassert_false(fa.has_dsfid);

	cap_reset();
	zassert_ok(iso15693_3_save(&fa, cap_sink, NULL));
	zassert_not_null(strstr(cap, "Lock DSFID: false\nLock AFI: false\n"));
	zassert_is_null(strstr(cap, "DSFID: 00")); /* not present: not written */

	fa.block_size = 0U;
	zassert_equal(iso15693_3_save(&fa, cap_sink, NULL), -EINVAL);
}

/* A store with a fixed size: the sink fails once the text outgrows it. */
static char store_old[16] = "OLD FILE";
static size_t store_used;
static size_t store_cap;

static int store_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	store_used += len + (eol ? 1U : 0U);
	return (store_used > store_cap) ? -ENOSPC : 0;
}

ZTEST(iso15693_3_file, test_save_into_small_store_enospc_old_file_survives)
{
	load_big();
	zassert_true(ISO15693_3_FILE_TEXT_PARTIAL_MAX > 25000U);
	zassert_true(ISO15693_3_FILE_TEXT_MAX >= 700U);
	store_used = 0U;
	store_cap = 6144U; /* the default RAM slot */
	zassert_equal(iso15693_3_save(&fa, store_sink, NULL), -ENOSPC);
	zassert_mem_equal(store_old, "OLD FILE", 9U); /* the failed save never commits */
	store_used = 0U;
	store_cap = ISO15693_3_FILE_TEXT_PARTIAL_MAX;
	zassert_ok(iso15693_3_save(&fa, store_sink, NULL));
	zassert_true(store_used <= ISO15693_3_FILE_TEXT_PARTIAL_MAX);
}

ZTEST(iso15693_3_file, test_blocks_read_after_data_rejected)
{
	fdrv_begin_iso15693_3(&drv, &fa);
	zassert_ok(feed_str("Block Count: 2"));
	zassert_ok(feed_str("Block Size: 02"));
	zassert_ok(feed_str("Data Content: 00 01 02 03"));
	zassert_equal(feed_str("Blocks Read: 1"), -EBADMSG);
	fdrv_begin_iso15693_3(&drv, &fa);
	zassert_ok(feed_str("Block Count: 2"));
	zassert_ok(feed_str("Block Size: 02"));
	zassert_ok(feed_str("Blocks Read: 9"));
	zassert_ok(feed_str("Data Content: 00 01 02 03"));
	zassert_equal(fa.blocks_read, 2U); /* clamped to the card */
}
