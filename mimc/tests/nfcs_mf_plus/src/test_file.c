/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Plus ".nfc" I/O: Flipper key names and strings, required keys,
 * round trip and no key material. */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "protocols/mf_plus/mf_plus_file.h"
#include "util/mimc_kv.h"

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#define TEXT_MAX 16384U
#else
#define TEXT_MAX 2048U
#endif

static struct mf_plus_data a;
static struct mf_plus_data b;
static char saved[TEXT_MAX];
static size_t saved_len;

static const char valid_text[] =
	"UID: 04 11 22 33\n"
	"ATQA: 00 04\n"
	"SAK: 20\n"
	"T0: 78\n"
	"TA(1): 80\n"
	"TB(1): 70\n"
	"TC(1): 02\n"
	"# Mifare Plus specific data\n"
	"Version: 04 02 02 11 00 16 05 04 02 02 11 00 16 05 04 11 22 33 44 55 66 00 00 00 00 "
	"00 1A 26\n"
	"Card Type: Mifare Plus EV1\n"
	"Security Level: SL3\n"
	"Memory Size: 2K\n";

static int load_text(const char *text, struct mf_plus_data *d)
{
	struct mimc_file_req req = {0};
	struct mimc_kv_reader r;
	struct mimc_kv_line l;
	int ret = 0;

	mf_plus_reset(d);
	mimc_kv_reader_init(&r, text, strlen(text));
	while (ret == 0) {
		const int nr = mimc_kv_next(&r, &l);

		if (nr == -ENOENT) {
			break;
		}
		if (nr != 0) {
			ret = nr;
			break;
		}
		ret = mf_plus_load_line_req(d, &l, 4U, &req);
		if (ret == -ENOENT) {
			ret = 0;
		}
	}
	if (ret == 0) {
		ret = mf_plus_load_check(&req, d);
	}
	return ret;
}

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	if ((saved_len + len + 1U) > sizeof(saved)) {
		return -ENOSPC;
	}
	(void)memcpy(&saved[saved_len], part, len);
	saved_len += len;
	if (eol) {
		saved[saved_len] = '\n';
		saved_len++;
	}
	saved[saved_len] = '\0';
	return 0;
}

static int save_text(const struct mf_plus_data *d)
{
	/* The device writes the UID and header; the protocol section starts at
	 * ATQA. The test adds the UID so the saved text loads on its own. */
	static const char uid[] = "UID: 04 11 22 33\n";
	int ret;

	(void)memcpy(saved, uid, sizeof(uid) - 1U);
	saved_len = sizeof(uid) - 1U;
	saved[saved_len] = '\0';
	ret = mf_plus_save(d, sink, NULL);
	return ret;
}

ZTEST(mf_plus_file, test_load_valid)
{
	zassert_ok(load_text(valid_text, &a));
	zassert_equal(a.type, MF_PLUS_TYPE_EV1);
	zassert_equal(a.size, MF_PLUS_SIZE_2K);
	zassert_equal(a.sl, MF_PLUS_SL3);
	zassert_equal(a.blocks_total, 128U);
	zassert_equal(a.version[0], 0x04U);
	zassert_equal(a.version[3], 0x11U);
	zassert_equal(a.iso14443_4a.iso14443_3a.sak, 0x20U);
	zassert_equal(a.iso14443_4a.iso14443_3a.uid_len, 4U);
	zassert_equal(a.iso14443_4a.ats_len, 5U);
}

ZTEST(mf_plus_file, test_missing_plus_key_is_badmsg)
{
	char text[sizeof(valid_text)];

	(void)memcpy(text, valid_text, sizeof(text) - 1U);
	text[sizeof(text) - 1U] = '\0';
	{
		char *line = strstr(text, "Card Type:");

		zassert_not_null(line);
		(void)memmove(line, line + strlen("Card Type: Mifare Plus EV1\n"),
			      strlen(line + strlen("Card Type: Mifare Plus EV1\n")) + 1U);
	}
	zassert_equal(load_text(text, &a), -EBADMSG);
}

ZTEST(mf_plus_file, test_sl0_loads)
{
	char text[sizeof(valid_text)];

	(void)memcpy(text, valid_text, sizeof(text));
	{
		char *line = strstr(text, "Security Level: SL3");

		zassert_not_null(line);
		(void)memcpy(line, "Security Level: SL0", strlen("Security Level: SL0"));
	}
	zassert_ok(load_text(text, &a));
	zassert_equal(a.sl, MF_PLUS_SL0);
	zassert_ok(save_text(&a));
	zassert_not_null(strstr(saved, "Security Level: SL0"));
}

ZTEST(mf_plus_file, test_bad_strings_are_badmsg)
{
	zassert_equal(load_text("Card Type: Mifare Classic\n", &a), -EBADMSG);
	zassert_equal(load_text("Security Level: SL9\n", &a), -EBADMSG);
	zassert_equal(load_text("Memory Size: 8K\n", &a), -EBADMSG);
}

ZTEST(mf_plus_file, test_roundtrip)
{
	zassert_ok(load_text(valid_text, &a));
	zassert_ok(save_text(&a));
	zassert_not_null(strstr(saved, "Version: 04 02 02 11 00 16 05"));
	zassert_not_null(strstr(saved, "Card Type: Mifare Plus EV1"));
	zassert_not_null(strstr(saved, "Security Level: SL3"));
	zassert_not_null(strstr(saved, "Memory Size: 2K"));
	zassert_is_null(strstr(saved, "key"));
	zassert_ok(load_text(saved, &b));
	zassert_true(mf_plus_is_equal(&a, &b));
}

ZTEST(mf_plus_file, test_roundtrip_blocks_read_and_bitmap)
{
	zassert_ok(load_text(valid_text, &a));
	a.read_bitmap[0] = 0x09U;   /* blocks 0 and 3 */
	a.read_bitmap[15] = 0x80U;  /* block 127 */
	a.blocks_read = 3U;
	zassert_ok(save_text(&a));
	zassert_not_null(strstr(saved, "Blocks read: 3"));
	zassert_not_null(strstr(saved, "Read bitmap:"));
	zassert_ok(load_text(saved, &b));
	zassert_true(mf_plus_is_equal(&a, &b));
	zassert_equal(b.blocks_read, 3U);
	zassert_equal(b.read_bitmap[0], 0x09U);
	zassert_equal(b.read_bitmap[15], 0x80U);
}

ZTEST(mf_plus_file, test_bitmap_past_card_is_badmsg)
{
	zassert_ok(load_text(valid_text, &a));
	a.size = (uint8_t)MF_PLUS_SIZE_1K;
	a.blocks_total = 64U;       /* 1K: block 64 does not exist */
	a.blocks_read = 1U;
	a.read_bitmap[8] = 0x01U;   /* block 64 */
	zassert_equal(save_text(&a), -EINVAL);
}

ZTEST(mf_plus_file, test_save_rejects_bad_model)
{
	mf_plus_reset(&a);
	a.type = (uint8_t)MF_PLUS_TYPE_COUNT;
	zassert_equal(save_text(&a), -EINVAL);
}

ZTEST(mf_plus_file, test_save_writes_blocks_only_with_gate)
{
	zassert_ok(load_text(valid_text, &a));
	zassert_ok(save_text(&a));
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	zassert_not_null(strstr(saved, "Blocks data"), "the gated model saves block bytes");
#else
	zassert_is_null(strstr(saved, "Blocks data"),
			"the default model must not save block bytes");
#endif
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* Fails if a 4K block store does not survive save/load byte for byte. */
ZTEST(mf_plus_file, test_blocks_roundtrip)
{
	zassert_ok(load_text(valid_text, &a));
	a.size = (uint8_t)MF_PLUS_SIZE_4K;
	a.blocks_total = MF_PLUS_BLOCKS_4K;
	for (uint16_t block = 0U; block < MF_PLUS_BLOCKS_4K; block++) {
		for (uint8_t i = 0U; i < MF_PLUS_BLOCK_BYTES; i++) {
			a.blocks[block][i] = (uint8_t)(block + i + 1U);
		}
	}
	zassert_ok(save_text(&a));
	TC_PRINT("Plus 4K text: %zu B (bound %zu)\n", saved_len,
		 (size_t)MF_PLUS_FILE_TEXT_MAX);
	zassert_true(saved_len <= (size_t)MF_PLUS_FILE_TEXT_MAX);
	zassert_not_null(strstr(saved, "Blocks data:"));
	zassert_ok(load_text(saved, &b));
	zassert_true(mf_plus_is_equal(&a, &b));
	zassert_mem_equal(b.blocks, a.blocks, sizeof(a.blocks));
}

/* A file written by the default build has no block value: it loads with an
 * all-zero store, and the model is unchanged.
 */
ZTEST(mf_plus_file, test_blocks_absent_load_zero)
{
	zassert_ok(load_text(valid_text, &a));
	zassert_equal(a.blocks_total, 128U);
	for (uint16_t i = 0U; i < 128U; i++) {
		for (uint8_t j = 0U; j < MF_PLUS_BLOCK_BYTES; j++) {
			zassert_equal(a.blocks[i][j], 0U);
		}
	}
}

/* The value must be exactly blocks_total * 16 B. */
ZTEST(mf_plus_file, test_blocks_short_is_badmsg)
{
	char text[sizeof(valid_text) + 20U];
	static const char line[] = "Blocks data: 00\n";

	(void)memcpy(text, valid_text, sizeof(valid_text) - 1U);
	(void)memcpy(&text[sizeof(valid_text) - 1U], line, sizeof(line));
	zassert_equal(load_text(text, &a), -EBADMSG);
}
#endif

ZTEST_SUITE(mf_plus_file, NULL, NULL, NULL, NULL, NULL);
