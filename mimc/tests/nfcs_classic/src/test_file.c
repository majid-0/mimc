/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Tier 1: the Classic ".nfc" file (P5-14): the Flipper Zero fixtures load, the round-trip
 * copies save back to the same lines, unknown bytes ("??") survive, the 4K card is
 * partial at the default ceiling. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <mimc/protocols/mf_classic.h>

#include "fx.h"
#include "proto_fixtures.h"
#include "util/mimc_kv.h"
#include "protocols/mf_classic/mf_classic_file.h"

static struct mf_classic_data m;
static struct mf_classic_data again;
static char saved[MF_CLASSIC_FILE_TEXT_MAX];

/* Next line of @p *p that is neither a comment nor one of the header keys the device
 * writes (the model's save starts at the 3A section). false at the end. */
static bool next_line(const char **p, const char *end, const char **ln, size_t *len)
{
	while (*p < end) {
		const char *s = *p;
		const char *e = s;

		while ((e < end) && (*e != '\n')) {
			e++;
		}
		*p = (e < end) ? (e + 1) : e;
		if ((s == e) || (*s == '#') || (strncmp(s, "Filetype", 8U) == 0) ||
		    (strncmp(s, "Version", 7U) == 0) || (strncmp(s, "Device type", 11U) == 0) ||
		    (strncmp(s, "UID", 3U) == 0)) {
			continue;
		}
		*ln = s;
		*len = (size_t)(e - s);
		return true;
	}
	return false;
}

/* Both texts carry the same significant lines, in order. */
static void assert_same_lines(const char *a, size_t an, const char *b, size_t bn, const char *name)
{
	const char *pa = a;
	const char *pb = b;
	const char *la = NULL;
	const char *lb = NULL;
	size_t na = 0U;
	size_t nb = 0U;
	uint32_t i = 0U;

	for (;;) {
		const bool ha = next_line(&pa, a + an, &la, &na);
		const bool hb = next_line(&pb, b + bn, &lb, &nb);

		zassert_equal(ha, hb, "%s: line count differs at %u", name, i);
		if (!ha) {
			break;
		}
		zassert_equal(na, nb, "%s: line %u length: '%.*s' vs '%.*s'", name, i, (int)na, la,
			      (int)nb, lb);
		zassert_mem_equal(la, lb, na, "%s: line %u: '%.*s' vs '%.*s'", name, i, (int)na, la,
				  (int)nb, lb);
		i++;
	}
}

static void round_trip(const char *fixture)
{
	const struct proto_fixture *f = proto_fixture_get(fixture);
	size_t n = 0U;

	zassert_not_null(f);
	zassert_ok(fx_load(fixture, &m), "%s", fixture);
	zassert_ok(fx_save(&m, saved, sizeof(saved), &n), "%s", fixture);
	assert_same_lines(f->text, f->len, saved, n, fixture);
	zassert_ok(fx_load_text(saved, n, &again), "%s", fixture);
	zassert_true(mf_classic_is_equal(&m, &again), "%s", fixture);
}

/* Fails if one of the Flipper Zero firmware's six Classic fixtures does not load. */
ZTEST(mf_classic_file, test_all_flipper_fixtures_load)
{
	static const struct {
		const char *name;
		uint8_t type;
		uint8_t uid_len;
		uint8_t sak;
	} want[] = {
		{"flip_1k_4b", MF_CLASSIC_1K, 4U, 0x08U},   {"flip_1k_7b", MF_CLASSIC_1K, 7U, 0x08U},
		{"flip_4k_4b", MF_CLASSIC_4K, 4U, 0x18U},   {"flip_4k_7b", MF_CLASSIC_4K, 7U, 0x18U},
		{"flip_mini_4b", MF_CLASSIC_MINI, 4U, 0x09U},
		{"flip_mini_7b", MF_CLASSIC_MINI, 7U, 0x09U},
	};

	for (size_t i = 0U; i < ARRAY_SIZE(want); i++) {
		zassert_ok(fx_load(want[i].name, &m), "%s", want[i].name);
		zassert_equal(m.type, want[i].type, "%s", want[i].name);
		zassert_equal(m.blocks_total, mf_classic_blocks(want[i].type), "%s", want[i].name);
		zassert_equal(m.iso14443_3a.uid_len, want[i].uid_len, "%s", want[i].name);
		zassert_equal(m.iso14443_3a.sak, want[i].sak, "%s", want[i].name);
		/* sector 0 is fully known: keys FF, access 07 80 69 */
		zassert_true((m.key_a_found & 1U) != 0U, "%s", want[i].name);
		zassert_true((m.key_b_found & 1U) != 0U, "%s", want[i].name);
		zassert_true(mf_classic_block_is_read(&m, 0U), "%s", want[i].name);
		zassert_true(mf_classic_block_is_read(&m, 3U), "%s", want[i].name);
	}
}

/* Fails if the ATQA byte order or the UID of a v3 file is wrong (Flipper writes MSB first). */
ZTEST(mf_classic_file, test_atqa_v3_byte_order)
{
	zassert_ok(fx_load("flip_1k_4b", &m));
	zassert_equal(m.iso14443_3a.atqa[0], 0x04U);
	zassert_equal(m.iso14443_3a.atqa[1], 0x00U);
	zassert_ok(fx_load("flip_4k_7b", &m));
	/* 7-byte UID: file `00 44` is 44 00 on air (UID-size bits b8b7 = 01, one SDD bit). */
	zassert_equal(m.iso14443_3a.atqa[0], 0x44U);
	zassert_equal(m.iso14443_3a.atqa[1], 0x00U);
}

/* Fails if a round-trip copy does not save back to its lines or does not reload equal. */
ZTEST(mf_classic_file, test_round_trip_copies)
{
	round_trip("rt_1k_4b");
	round_trip("rt_1k_7b");
	round_trip("rt_mini_4b");
#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS >= 256
	round_trip("rt_4k_4b");
#endif
}

/* Fails if a card with unknown keys and blocks does not survive save and load. */
ZTEST(mf_classic_file, test_partial_fixture_unknown_bytes_round_trip)
{
	size_t n = 0U;

	zassert_ok(fx_load("partial_1k", &m));
	/* sector 1: key A known, key B unknown, access bits known, block 4 known, 5-6 unknown */
	zassert_true((m.key_a_found & 2U) != 0U);
	zassert_true((m.key_b_found & 2U) == 0U);
	zassert_true(mf_classic_block_is_read(&m, 4U));
	zassert_false(mf_classic_block_is_read(&m, 5U));
	zassert_false(mf_classic_block_is_read(&m, 6U));
	zassert_true(mf_classic_block_is_read(&m, 7U));
	zassert_equal(m.block[7][6], 0x1FU);
	zassert_equal(m.block[7][10], 0U, "an unknown key stays zero");
	round_trip("partial_1k");
	zassert_ok(fx_save(&m, saved, sizeof(saved), &n));
	zassert_not_null(strstr(saved, "Block 5: ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??\n"));
	zassert_not_null(strstr(saved, "Block 7: FF FF FF FF FF FF 1F 01 EE 69 ?? ?? ?? ?? ?? ??\n"));
}

#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS == 64
/* A 2K saves all 128 lines (upper blocks unknown at the default ceiling) and reloads with
 * the 2K type and 128-block geometry. */
ZTEST(mf_classic_file, test_2k_saves_and_reloads)
{
	size_t n = 0U;

	zassert_ok(fx_load("flip_2k_4b", &m));
	zassert_ok(fx_save(&m, saved, sizeof(saved), &n));
	zassert_not_null(strstr(saved, "Mifare Classic type: 2K\n"));
	zassert_not_null(strstr(saved, "Block 127:"));
	zassert_ok(fx_load_text(saved, n, &again));
	zassert_equal(again.type, MF_CLASSIC_2K);
	zassert_equal(again.blocks_total, 128U);
	zassert_true(mf_classic_is_equal(&m, &again));
}

#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS >= 128
/* A 2K saves all 128 blocks when the model holds them and reloads equal. */
ZTEST(mf_classic_file, test_2k_full_save)
{
	size_t n = 0U;

	zassert_ok(fx_load("flip_2k_4b", &m));
	zassert_equal(m.blocks_total, 128U);
	zassert_ok(fx_save(&m, saved, sizeof(saved), &n));
	zassert_ok(fx_load_text(saved, n, &again));
	zassert_true(mf_classic_is_equal(&m, &again));
}
#endif

/* Fails if a 4K card at the default ceiling is not partial: blocks 0..63 kept, blocks_total
 * 256, blocks 64..255 saved as "??", and the result reloads equal. */
ZTEST(mf_classic_file, test_4k_at_default_ceiling_partial)
{
	size_t n = 0U;
	char line[64];

	zassert_ok(fx_load("flip_4k_4b", &m));
	zassert_equal(m.blocks_total, 256U);
	zassert_true(mf_classic_block_is_read(&m, 63U));
	zassert_false(mf_classic_block_is_read(&m, 64U), "past the ceiling");
	zassert_equal(m.key_a_found >> 16U, 0U, "no key past the ceiling");
	zassert_ok(fx_save(&m, saved, sizeof(saved), &n));
	for (uint32_t b = 64U; b < 256U; b++) {
		(void)snprintf(line, sizeof(line), "Block %u: ?? ?? ??", (unsigned int)b);
		zassert_not_null(strstr(saved, line), "block %u saved as unknown", b);
	}
	zassert_ok(fx_load_text(saved, n, &again));
	zassert_true(mf_classic_is_equal(&m, &again));
}
#endif

/* Fails if a block line is not strictly parsed, or the key/access/key B rules of a trailer
 * (F mf_classic.c:101-149) are not followed. */
ZTEST(mf_classic_file, test_block_line_rules)
{
	static const char hdr[] =
		"Filetype: Flipper NFC device\nVersion: 4\nDevice type: Mifare Classic\n"
		"UID: 04 DE AD BE\nATQA: 00 04\nSAK: 08\nMifare Classic type: MINI\n"
		"Data format version: 2\n";
	static char text[1024];
	size_t n = (size_t)snprintf(text, sizeof(text), "%s", hdr);
	const char *tr_unknown_a = "?? ?? ?? ?? ?? ?? FF 07 80 69 FF FF FF FF FF FF";
	int ret;

	n += (size_t)snprintf(&text[n], 200U, "Block 0: %s\n", "04 DE AD BE 00 08 00 04 FF FF FF FF FF FF FF FF");
	for (uint32_t b = 1U; b < 3U; b++) {
		n += (size_t)snprintf(&text[n], 100U, "Block %u: %s\n", (unsigned int)b,
				      "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00");
	}
	n += (size_t)snprintf(&text[n], 100U, "Block 3: %s\n", tr_unknown_a);
	for (uint32_t b = 4U; b < 20U; b++) {
		n += (size_t)snprintf(&text[n], 100U, "Block %u: %s\n", (unsigned int)b,
				      ((b % 4U) == 3U)
					      ? "FF FF FF FF FF FF FF 07 80 69 ?? ?? ?? ?? ?? ??"
					      : "?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??");
	}
	zassert_ok(fx_load_text(text, n, &m));
	zassert_true((m.key_a_found & 1U) == 0U, "key A with ?? bytes is unknown");
	zassert_true((m.key_b_found & 1U) != 0U);
	zassert_true(mf_classic_block_is_read(&m, 3U), "access bits known");
	zassert_true((m.key_a_found & 2U) != 0U);
	zassert_true((m.key_b_found & 2U) == 0U);
	zassert_false(mf_classic_block_is_read(&m, 4U));

	/* strict: one block too short, a bad token, a missing blank, a block out of order */
	struct mimc_kv_line l;
	struct mimc_file_req req = {0};

	zassert_ok(mimc_kv_parse_line("Block 0: 00 00", 14U, &l));
	zassert_equal(mf_classic_load_line(&m, &l, 4U), -EBADMSG);
	zassert_ok(mimc_kv_parse_line("Block 1: 0G 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00", 56U, &l));
	zassert_equal(mf_classic_load_line(&m, &l, 4U), -EBADMSG);
	zassert_ok(mimc_kv_parse_line("Block 1: 00-00 00 00 00 00 00 00 00 00 00 00 00 00 00 00", 56U, &l));
	zassert_equal(mf_classic_load_line(&m, &l, 4U), -EBADMSG);
	zassert_ok(mimc_kv_parse_line("Block 256: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00", 58U, &l));
	zassert_equal(mf_classic_load_line(&m, &l, 4U), -EBADMSG);
	zassert_ok(mimc_kv_parse_line("Mifare Classic type: 2K", 23U, &l));
	zassert_ok(mf_classic_load_line(&m, &l, 4U));
	zassert_equal(m.type, MF_CLASSIC_2K);
	zassert_equal(m.blocks_total, 128U);
	zassert_ok(mimc_kv_parse_line("Mifare Classic type: MINI", 25U, &l));
	zassert_ok(mf_classic_load_line_req(&m, &l, 4U, &req));
	zassert_ok(mimc_kv_parse_line("Block 1: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00", 57U, &l));
	ret = mf_classic_load_line_req(&m, &l, 4U, &req);
	zassert_equal(ret, -EBADMSG, "block 1 before block 0");
}

/* Fails if a file without "Data format version: 2" keeps its keys and blocks (Flipper:
 * old format reads as unknown). */
ZTEST(mf_classic_file, test_old_format_is_unknown)
{
	const struct proto_fixture *f = proto_fixture_get("flip_1k_4b");
	static char text[4096];
	const char *dfv = strstr(f->text, "Data format version: 2\n");
	size_t head;

	zassert_not_null(dfv);
	head = (size_t)(dfv - f->text);
	(void)memcpy(text, f->text, head);
	(void)memcpy(&text[head], dfv + strlen("Data format version: 2\n"),
		     f->len - head - strlen("Data format version: 2\n"));
	zassert_ok(fx_load_text(text, f->len - strlen("Data format version: 2\n"), &m));
	zassert_equal(m.key_a_found, 0U);
	zassert_equal(m.key_b_found, 0U);
	zassert_false(mf_classic_block_is_read(&m, 0U));
	zassert_equal(m.type, MF_CLASSIC_1K);
}

ZTEST_SUITE(mf_classic_file, NULL, NULL, NULL, NULL, NULL);
