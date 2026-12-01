/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Keys file (L3b) on the RAM storage backend: parse of every
 * kind, bad lines with their number, lookup precedence (at most one ulpwd and
 * one ulc: UID-scoped first, else first unscoped), missing file = no keys,
 * add / remove / list round trip with atomic rewrite, re-entry, the shared
 * storage lock against a concurrent card save, and the stack used.
 * Big buffers are static, not locals (T9). */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_protocol.h>

#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "storage/mimc_storage.h"
#include "util/mimc_des.h"

#if defined(CONFIG_MIMC_STORAGE_RAM)
#define FILE_MAX (CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE + 16U)
#else
#define FILE_MAX (6144U + 16U) /* fs variant (testcase mimc.keys.fs) */
#endif

static char fbuf[FILE_MAX];
static char old_txt[FILE_MAX]; /* a saved copy of the file */

static const uint8_t uid4[4] = {0x04U, 0x11U, 0x22U, 0x33U};
static const uint8_t uid7[7] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
static const uint8_t uid_other[4] = {0x04U, 0x99U, 0x99U, 0x99U};

/* ---- helpers ---- */

/* Replace the keys file with @p text (empty text removes it). */
void put_file(const char *text)
{
	static struct mimc_storage_file f;
	const size_t n = strlen(text);

	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	if (n > 0U) {
		zassert_equal(mimc_storage_write(&f, (const uint8_t *)text, n), (ssize_t)n);
	}
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
}

/* Replace the keys file with @p n raw bytes (may hold NUL). */
static void put_one(const char *text, size_t n)
{
	static struct mimc_storage_file f;

	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)text, n), (ssize_t)n);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
}

/* Read the keys file into fbuf (NUL-terminated); false when missing. */
static bool get_file(void)
{
	static struct mimc_storage_file f;
	bool found = false;

	fbuf[0] = '\0';
	zassert_ok(mimc_storage_lock());
	if (mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, false) == 0) {
		const ssize_t n = mimc_storage_read(&f, (uint8_t *)fbuf, FILE_MAX - 1U);

		zassert_true(n >= 0);
		fbuf[n] = '\0';
		found = true;
		zassert_ok(mimc_storage_close(&f, false));
	}
	mimc_storage_unlock();
	return found;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	put_file("");
	zassert_false(get_file());
}

ZTEST_SUITE(mimc_keys, NULL, NULL, before, NULL, NULL);

struct lst {
	uint32_t n;
	uint8_t kinds[8];
	char lines[8][112];
	uint32_t idx[8];
};

static struct lst scratch; /* a throw-away list target (kept off the stack) */

static int collect(uint32_t index, uint8_t kind, const char *line, void *ctx)
{
	struct lst *l = ctx;

	if (l->n < 8U) {
		l->idx[l->n] = index;
		l->kinds[l->n] = kind;
		(void)strncpy(l->lines[l->n], line, sizeof(l->lines[0]) - 1U);
		l->lines[l->n][sizeof(l->lines[0]) - 1U] = '\0';
	}
	l->n++;
	return 0;
}

/* ---- parse ---- */

ZTEST(mimc_keys, test_parse_all_kinds_and_comments)
{
	static struct lst l;

	put_file("# Keys for the lab\n"
		 "\n"
		 "ulpwd 11223344\n"
		 "  # indented comment\n"
		 "ulc 49454d4b41455242214E4143554F5946 04112233\n"
		 "\tclassic a0A1a2A3a4A5 04112233445566\r\n"
		 "ULPWD_NOT_A_KIND_BUT_COMMENTED_OUT_BELOW\n");
	/* The last line is a bad entry: everything before it is listed first. */
	(void)memset(&l, 0, sizeof(l));
	zassert_equal(mimc_keys_list(collect, &l), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 7U);
	zassert_equal(l.n, 3U);
	zassert_equal(l.idx[0], 0U);
	zassert_equal(l.idx[1], 1U);
	zassert_equal(l.idx[2], 2U);
	zassert_equal(l.kinds[0], MIMC_KEY_KIND_ULPWD);
	zassert_equal(l.kinds[1], MIMC_KEY_KIND_ULC);
	zassert_equal(l.kinds[2], MIMC_KEY_KIND_CLASSIC);
	zassert_str_equal(l.lines[0], "ulpwd 11223344");
	zassert_str_equal(l.lines[1], "ulc 49454d4b41455242214E4143554F5946 04112233");
	zassert_str_equal(l.lines[2], "classic a0A1a2A3a4A5 04112233445566");
}

ZTEST(mimc_keys, test_list_without_bad_line_returns_zero)
{
	static struct lst l;

	put_file("# c\nulpwd AABBCCDD\n\nulc 000102030405060708090a0b0c0d0e0f\n");
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(mimc_keys_error_line(), 0U);
	zassert_equal(l.n, 2U);
	zassert_equal(l.idx[1], 1U);
}

static int stop_at_first(uint32_t index, uint8_t kind, const char *line, void *ctx)
{
	ARG_UNUSED(kind);
	ARG_UNUSED(line);
	(*(uint32_t *)ctx)++;
	return (int)index + 42;
}

ZTEST(mimc_keys, test_list_callback_nonzero_returned)
{
	uint32_t calls = 0U;

	put_file("ulpwd 11223344\nulpwd 55667788\n");
	zassert_equal(mimc_keys_list(stop_at_first, &calls), 42);
	zassert_equal(calls, 1U);
}

static const char *const bad_lines[] = {
	"frob 11223344\n",                        /* unknown kind */
	"ulpwd\n",                                /* no hex */
	"ulpwd 112233\n",                         /* too short */
	"ulpwd 1122334455\n",                     /* too long */
	"ulpwd 1122334G\n",                       /* not hex */
	"ulc 00112233445566778899AABBCCDDEE\n",   /* 30 digits */
	"classic A0A1A2A3A4\n",                   /* 10 digits */
	"ulpwd 11223344 0411223\n",               /* uid of 7 digits */
	"ulpwd 11223344 0411223344\n",            /* uid of 5 bytes */
	"ulpwd 11223344 04112233 extra\n",        /* extra token */
	"ulpwd 11 22 33 44\n",                    /* spaced hex is not the format */
	"ulpwd 11223344 0411223z\n",              /* uid not hex */
	"ulpwd 11223344 "
	"041122334455667788990011223344556677889900112233445566778899001122334455667788990011223344556677889900\n",
	/* longer than the line buffer */
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=0\n", /* no type */
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=0 type=des\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=14 type=aes\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=-1 type=aes\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=04112 key=0 type=aes\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=0 type=aes uid=0411223\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=0 type=aes extra\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=0 key=1 type=aes\n",
	"desfire 00112233445566778899AABBCCDDEEFF app=041122 key=0 type=aes type=aes\n",
	"desfire 00112233445566778899AABBCCDDEEFF frob=1 app=041122 key=0 type=aes\n",
	"desfire 00112233445566778899AABBCCDDEE app=041122 key=0 type=aes\n",
};

ZTEST(mimc_keys, test_bad_lines_report_line_number)
{
	static struct lst l;
	static char text[300];

	for (size_t i = 0U; i < ARRAY_SIZE(bad_lines); i++) {
		/* line 1 comment, line 2 good, line 3 blank, line 4 the bad one */
		(void)snprintf(text, sizeof(text), "# c\nulpwd 00000000\n\n%s", bad_lines[i]);
		put_file(text);
		(void)memset(&l, 0, sizeof(l));
		zassert_equal(mimc_keys_list(collect, &l), -EBADMSG, "case %zu", i);
		zassert_equal(mimc_keys_error_line(), 4U, "case %zu", i);
		zassert_equal(l.n, 1U, "case %zu", i);

		struct mimc_auth a = {0};
		uint8_t pwd[4];
		uint8_t key[16];

		zassert_equal(mimc_keys_lookup(uid4, 4U, &a, pwd, key), -EBADMSG, "case %zu", i);
		zassert_equal(mimc_keys_error_line(), 4U);
		zassert_is_null(a.ul_pwd);
		zassert_is_null(a.ulc_key);
	}
}

/* ---- lookup ---- */

ZTEST(mimc_keys, test_missing_file_is_no_keys)
{
	struct mimc_auth a = {(const uint8_t *)"x", (const uint8_t *)"y"};
	uint8_t pwd[4];
	uint8_t key[16];

	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_is_null(a.ul_pwd);
	zassert_is_null(a.ulc_key);
	zassert_ok(mimc_keys_list(collect, &scratch));
	zassert_equal(mimc_keys_remove(0U), -ENOENT);
}

ZTEST(mimc_keys, test_lookup_scoped_beats_unscoped)
{
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("ulpwd 01010101\n"                      /* unscoped, first */
		 "ulpwd 02020202 04992999\n"             /* malformed? no: 4 bytes below */
		 );
	/* "04992999" is 4 bytes, not uid_other; a different card */
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_not_null(a.ul_pwd);
	zassert_mem_equal(a.ul_pwd, "\x01\x01\x01\x01", 4);
	zassert_equal_ptr(a.ul_pwd, pwd);
	zassert_is_null(a.ulc_key);

	put_file("ulpwd 01010101\n"
		 "ulc 0F0E0D0C0B0A09080706050403020100\n"
		 "ulpwd 02020202 04112233\n"
		 "ulc 10101010101010101010101010101010 04112233\n"
		 "ulpwd 03030303 04112233\n");
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_equal_ptr(a.ul_pwd, pwd);
	zassert_equal_ptr(a.ulc_key, key);
	zassert_mem_equal(pwd, "\x02\x02\x02\x02", 4);
	zassert_equal(key[0], 0x10U);
	zassert_equal(key[15], 0x10U);

	/* another card gets the unscoped entries */
	zassert_ok(mimc_keys_lookup(uid_other, 4U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x01\x01\x01\x01", 4);
	zassert_equal(key[0], 0x0FU);
	zassert_equal(key[15], 0x00U);
}

/* Two ulpwd for one UID -> exactly one (never a second
 * PWD_AUTH attempt that could burn the tag's AUTHLIM). */
ZTEST(mimc_keys, test_two_ulpwd_same_uid_returns_exactly_one)
{
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("ulpwd AAAAAAAA 04112233\nulpwd BBBBBBBB 04112233\n");
	(void)memset(pwd, 0, sizeof(pwd));
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_equal_ptr(a.ul_pwd, pwd);
	zassert_is_null(a.ulc_key);
	zassert_mem_equal(pwd, "\xAA\xAA\xAA\xAA", 4); /* the first, not the second */

	/* same with unscoped entries */
	put_file("ulpwd CCCCCCCC\nulpwd DDDDDDDD\nulc 000102030405060708090A0B0C0D0E0F\n"
		 "ulc F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF\n");
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_mem_equal(pwd, "\xCC\xCC\xCC\xCC", 4);
	zassert_equal(key[0], 0x00U);
}

ZTEST(mimc_keys, test_lookup_seven_byte_uid_and_classic_ignored)
{
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("classic A0A1A2A3A4A5\nulpwd 11111111 04112233\nulpwd 22222222 04112233445566\n");
	zassert_ok(mimc_keys_lookup(uid7, 7U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x22\x22\x22\x22", 4);
	zassert_is_null(a.ulc_key);
	/* a 10-byte uid matches none of them */
	static const uint8_t uid10[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

	zassert_ok(mimc_keys_lookup(uid10, 10U, &a, pwd, key));
	zassert_is_null(a.ul_pwd);
}

ZTEST(mimc_keys, test_lookup_arguments)
{
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("ulpwd 11111111\nulpwd 22222222 04112233\n");
	zassert_equal(mimc_keys_lookup(uid4, 4U, NULL, pwd, key), -EINVAL);
	zassert_equal(mimc_keys_lookup(uid4, 4U, &a, NULL, key), -EINVAL);
	zassert_equal(mimc_keys_lookup(uid4, 4U, &a, pwd, NULL), -EINVAL);
	zassert_equal(mimc_keys_lookup(uid4, 5U, &a, pwd, key), -EINVAL);
	zassert_equal(mimc_keys_lookup(NULL, 4U, &a, pwd, key), -EINVAL);
	/* no uid: unscoped keys only */
	zassert_ok(mimc_keys_lookup(NULL, 0U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x11\x11\x11\x11", 4);
}

/* ---- classic lookup ---- */

#define K1 {0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U}
#define K2 {0xB0U, 0xB1U, 0xB2U, 0xB3U, 0xB4U, 0xB5U}
#define K3 {0xC0U, 0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U}

/* Fails unless the UID's own keys come first, then the unscoped ones, each key
 * once, at most max, and another card's scoped key never appears. */
ZTEST(mimc_keys, test_lookup_classic_scoped_first_dedup_max)
{
	static uint8_t keys[4][MIMC_KEYS_CLASSIC_LEN];
	static const uint8_t k1[6] = K1;
	static const uint8_t k2[6] = K2;
	size_t n = 99U;

	put_file("classic A0A1A2A3A4A5\n"
		 "classic B0B1B2B3B4B5 04112233\n"
		 "classic A0A1A2A3A4A5\n"
		 "ulpwd 11111111\n"
		 "classic C0C1C2C3C4C5 04999999\n");
	zassert_ok(mimc_keys_lookup_classic(uid4, 4U, keys, 4U, &n));
	zassert_equal(n, 2U);
	zassert_mem_equal(keys[0], k2, 6U);
	zassert_mem_equal(keys[1], k1, 6U);

	(void)memset(keys, 0, sizeof(keys));
	zassert_ok(mimc_keys_lookup_classic(uid4, 4U, keys, 1U, &n));
	zassert_equal(n, 1U);
	zassert_mem_equal(keys[0], k2, 6U);

	/* A card with no scoped key gets the unscoped one only. */
	zassert_ok(mimc_keys_lookup_classic(uid_other, 4U, keys, 4U, &n));
	zassert_equal(n, 2U, "unscoped K1 and its own scoped key");
	zassert_ok(mimc_keys_lookup_classic(uid7, 7U, keys, 4U, &n));
	zassert_equal(n, 1U);
	zassert_mem_equal(keys[0], k1, 6U);
	/* no uid: unscoped keys only */
	zassert_ok(mimc_keys_lookup_classic(NULL, 0U, keys, 4U, &n));
	zassert_equal(n, 1U);
}

ZTEST(mimc_keys, test_lookup_classic_no_file_zero)
{
	static uint8_t keys[2][MIMC_KEYS_CLASSIC_LEN];
	size_t n = 7U;

	zassert_ok(mimc_keys_lookup_classic(uid4, 4U, keys, 2U, &n));
	zassert_equal(n, 0U);
	put_file("ulpwd 11111111\n"); /* a file with no classic entry */
	n = 7U;
	zassert_ok(mimc_keys_lookup_classic(uid4, 4U, keys, 2U, &n));
	zassert_equal(n, 0U);
}

ZTEST(mimc_keys, test_lookup_classic_bad_line_ebadmsg_line_number)
{
	static uint8_t keys[2][MIMC_KEYS_CLASSIC_LEN];
	size_t n = 7U;

	put_file("# c\nclassic A0A1A2A3A4A5\n\nclassic A0A1A2\n");
	zassert_equal(mimc_keys_lookup_classic(uid4, 4U, keys, 2U, &n), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 4U);
	zassert_equal(n, 0U, "no count after an error");
	/* no key from before the failure is left in the buffer */
	for (size_t i = 0U; i < 2U; i++) {
		for (size_t j = 0U; j < MIMC_KEYS_CLASSIC_LEN; j++) {
			zassert_equal(keys[i][j], 0U);
		}
	}
}

ZTEST(mimc_keys, test_lookup_classic_arguments)
{
	static uint8_t keys[2][MIMC_KEYS_CLASSIC_LEN];
	size_t n = 0U;

	put_file("classic A0A1A2A3A4A5\n");
	zassert_equal(mimc_keys_lookup_classic(uid4, 4U, NULL, 2U, &n), -EINVAL);
	zassert_equal(mimc_keys_lookup_classic(uid4, 4U, keys, 2U, NULL), -EINVAL);
	zassert_equal(mimc_keys_lookup_classic(uid4, 5U, keys, 2U, &n), -EINVAL);
	zassert_equal(mimc_keys_lookup_classic(NULL, 4U, keys, 2U, &n), -EINVAL);
	zassert_equal(mimc_keys_lookup_classic(uid4, 4U, keys, 0U, &n), -EINVAL);
}

/* mimc_keys_lookup never leaves stale Classic or DESFire fields in the struct
 * it fills. */
ZTEST(mimc_keys, test_lookup_clears_classic_fields)
{
	static const uint8_t stale[1][6] = {K3};
	static const struct mimc_desfire_key stale_df[1] = {{
		.aid = {0x01U, 0x02U, 0x03U},
		.key_no = 1U,
		.type = MIMC_DESFIRE_KEY_TYPE_AES,
		.len = 16U,
	}};
	struct mimc_auth a = {.classic_keys = stale,
			     .classic_key_count = 1U,
			     .desfire_keys = stale_df,
			     .desfire_key_count = 1U};
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("classic A0A1A2A3A4A5\n");
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_is_null(a.classic_keys);
	zassert_equal(a.classic_key_count, 0U);
	zassert_is_null(a.desfire_keys);
	zassert_equal(a.desfire_key_count, 0U);
}

/* ---- DESFire lookup ---- */

#define D0 "000102030405060708090A0B0C0D0E0F"
#define D1 "101112131415161718191A1B1C1D1E1F"
#define D2 "202122232425262728292A2B2C2D2E2F"
#define D3 "303132333435363738393A3B3C3D3E3F"
#define D4 "404142434445464748494A4B4C4D4E4F"
#define E0 "000102030405060708090A0B0C0D0E0F1011121314151617"
#define Z48 "000000000000000000000000000000000000000000000000"

/* The published 3K3DES authentication trace (zero key) and the EV1 codec
 * driven by a row parsed from the keys file: authentication, session key and
 * a MACed secure read. */
static const uint8_t ev1_rnda[16] = {0xF5, 0x68, 0x6F, 0x3A, 0x39, 0x1C, 0xD3, 0x8E,
				     0xBD, 0x10, 0x77, 0x22, 0x81, 0x44, 0x5B, 0xF6};
static const uint8_t ev1_rndb[16] = {0xBA, 0x91, 0x37, 0xBB, 0x7A, 0x18, 0x33, 0xE7,
				     0x39, 0xF0, 0x5E, 0x8F, 0x07, 0x87, 0xD0, 0xC4};
static const uint8_t ev1_p1[16] = {0x14, 0x65, 0x76, 0xAC, 0x1B, 0x7D, 0xB8, 0xCA,
				   0x24, 0x84, 0xC5, 0x69, 0x7F, 0x80, 0x12, 0xE1};
static const uint8_t ev1_p2[32] = {
	0xD0, 0x55, 0xBD, 0x5E, 0xA0, 0x1E, 0xBF, 0xC3, 0x02, 0x93, 0xD4, 0x8A,
	0x54, 0xA0, 0x51, 0xB4, 0x0A, 0x66, 0x57, 0x7A, 0x38, 0x3C, 0x58, 0xED,
	0x77, 0x5C, 0x51, 0xBC, 0x97, 0xD4, 0xFA, 0xBD};
static const uint8_t ev1_sk[24] = {0xF4, 0x68, 0x6E, 0x3A, 0xBA, 0x90, 0x36, 0xBA,
				   0xD2, 0x8E, 0xBC, 0x10, 0x32, 0xE6, 0x38, 0xF0,
				   0x80, 0x44, 0x5A, 0xF6, 0x06, 0x86, 0xD0, 0xC4};

ZTEST(mimc_keys, test_desfire_ev1_3k3des_row_drives_auth_and_read)
{
	static struct mimc_desfire_key key[1];
	static const uint8_t hdr[7] = {0x01U, 0x00U, 0x00U, 0x00U, 0x0FU, 0x00U, 0x00U};
	static const uint8_t text[15] = "HELLO DESFIRE!!";
	uint8_t rndb[16];
	uint8_t plain[32];
	uint8_t enc[32];
	uint8_t frame[23];
	uint8_t mac[8];
	uint8_t out[15];
	size_t out_len = 0U;
	size_t n = 0U;
	struct mf_desfire_ev1 s;

	put_file("# none\n");
	zassert_ok(mimc_keys_add_desfire(Z48, "app=010203 key=0 type=3k3des"));
	zassert_ok(mimc_keys_lookup_desfire(NULL, 0U, key, 1U, &n));
	zassert_equal(n, 1U);
	zassert_equal(key[0].type, MIMC_DESFIRE_KEY_TYPE_3K3DES);
	zassert_equal(key[0].len, MIMC_3K3DES_KEY);

	zassert_ok(mf_desfire_ev1_auth_begin(&s, &key[0]));
	zassert_ok(mf_desfire_ev1_auth_decrypt(&s, ev1_p1, rndb, sizeof(rndb)));
	zassert_mem_equal(rndb, ev1_rndb, sizeof(rndb));
	for (size_t i = 0U; i < 16U; i++) {
		plain[i] = ev1_rnda[i];
	}
	for (size_t i = 0U; i < 15U; i++) {
		plain[16U + i] = rndb[i + 1U];
	}
	plain[31] = rndb[0];
	zassert_ok(mf_desfire_ev1_auth_encrypt(&s, plain, enc, sizeof(enc)));
	zassert_mem_equal(enc, ev1_p2, sizeof(ev1_p2));
	zassert_ok(mf_desfire_ev1_session_start(&s, ev1_rnda, ev1_rndb));
	zassert_mem_equal(s.key, ev1_sk, sizeof(ev1_sk));

	/* A card reply to READ_DATA: data || CMAC(data || SW2). */
	zassert_ok(mf_desfire_ev1_cmd_update(&s, 0xBDU, hdr, sizeof(hdr)));
	(void)memcpy(frame, text, sizeof(text));
	frame[sizeof(text)] = 0x00U;
	zassert_ok(mimc_3k3des_cmac8(ev1_sk, s.iv, frame, sizeof(text) + 1U, mac));
	(void)memcpy(&frame[sizeof(text)], mac, sizeof(mac));
	zassert_ok(mf_desfire_ev1_rsp_open(&s, 0U, frame, sizeof(frame), 0x00U, out, sizeof(out),
					   &out_len));
	zassert_equal(out_len, sizeof(text));
	zassert_mem_equal(out, text, sizeof(text));
	mf_desfire_ev1_wipe(&s);
}

/* A 2K3DES row and a 3K3DES row carry their key type and 16/24-byte length
 * through the lookup; 48 hex digits are a 3K3DES key. */
ZTEST(mimc_keys, test_desfire_lookup_ev1_types)
{
	static struct mimc_desfire_key keys[2];
	size_t n = 0U;

	put_file("desfire " D0 " app=041122 key=0 type=2k3des\n"
		 "desfire " E0 " app=041122 key=1 type=3k3des\n");
	zassert_ok(mimc_keys_lookup_desfire(uid4, 4U, keys, 2U, &n));
	zassert_equal(n, 2U);
	zassert_equal(keys[0].type, MIMC_DESFIRE_KEY_TYPE_2K3DES);
	zassert_equal(keys[0].len, 16U);
	zassert_mem_equal(keys[0].key, "\x00\x01\x02\x03", 4U);
	zassert_equal(keys[1].type, MIMC_DESFIRE_KEY_TYPE_3K3DES);
	zassert_equal(keys[1].len, 24U);
	zassert_mem_equal(keys[1].key, "\x00\x01\x02\x03", 4U);
	zassert_mem_equal(&keys[1].key[20], "\x14\x15\x16\x17", 4U);
}

/* A type and key length that disagree, and the types this build does not
 * implement, are malformed lines: nothing is handed to a card. */
ZTEST(mimc_keys, test_desfire_type_length_mismatch)
{
	static struct mimc_desfire_key keys[1];
	size_t n = 9U;

	put_file("desfire " D0 " app=041122 key=0 type=3k3des\n");
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 1U);
	put_file("desfire " E0 " app=041122 key=0 type=2k3des\n");
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n), -EBADMSG);
	put_file("desfire " E0 " app=041122 key=0 type=aes\n");
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n), -EBADMSG);
	put_file("desfire " D0 " app=041122 key=0 type=des\n");
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n), -EBADMSG);
	put_file("desfire " D0 " app=041122 key=0 type=lrp\n");
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n), -EBADMSG);
}

ZTEST(mimc_keys, test_desfire_parse_and_list)
{
	static struct lst l;

	put_file("# d\n"
		 "desfire " D0 " app=041122 key=0 type=aes\n"
		 "desfire " D1 " uid=04112233445566 key=13 type=aes app=AABBCC\n"
		 "ulpwd 11223344\n");
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 3U);
	zassert_equal(l.kinds[0], MIMC_KEY_KIND_DESFIRE);
	zassert_equal(l.kinds[1], MIMC_KEY_KIND_DESFIRE);
	zassert_equal(l.kinds[2], MIMC_KEY_KIND_ULPWD);
	zassert_str_equal(l.lines[0], "desfire " D0 " app=041122 key=0 type=aes");
	zassert_str_equal(l.lines[1],
			  "desfire " D1 " uid=04112233445566 key=13 type=aes app=AABBCC");
}

/* The card's own rows come first, then the unscoped ones; an unscoped row of
 * a slot the card has a scoped row for is shadowed. */
ZTEST(mimc_keys, test_desfire_lookup_scoped_first_and_shadowed)
{
	static struct mimc_desfire_key keys[4];
	size_t n = 0U;

	put_file("desfire " D0 " app=041122 key=0 type=aes\n"
		 "desfire " D1 " app=041122 key=0 type=aes uid=04112233\n"
		 "desfire " D2 " app=041122 key=1 type=aes\n"
		 "desfire " D3 " app=041122 key=1 type=aes uid=04999999\n"
		 "desfire " D4 " app=AABBCC key=2 type=aes\n"
		 "ulpwd 11111111\n");
	zassert_ok(mimc_keys_lookup_desfire(uid4, 4U, keys, 4U, &n));
	zassert_equal(n, 3U);
	zassert_mem_equal(keys[0].key, "\x10\x11\x12\x13", 4);
	zassert_equal(keys[0].key_no, 0U);
	zassert_mem_equal(keys[0].aid, "\x04\x11\x22", 3);
	zassert_equal(keys[0].uid_len, 4U);
	zassert_mem_equal(keys[1].key, "\x20\x21\x22\x23", 4);
	zassert_equal(keys[1].key_no, 1U);
	zassert_mem_equal(keys[2].aid, "\xAA\xBB\xCC", 3);
	zassert_equal(keys[2].key_no, 2U);

	/* The other card's scoped key replaces the unscoped row for its slot. */
	zassert_ok(mimc_keys_lookup_desfire(uid_other, 4U, keys, 4U, &n));
	zassert_equal(n, 3U);
	zassert_mem_equal(keys[0].key, "\x30\x31\x32\x33", 4);
	zassert_equal(keys[0].key_no, 1U);
	zassert_mem_equal(keys[1].key, "\x00\x01\x02\x03", 4);
	zassert_equal(keys[1].key_no, 0U);

	/* No UID: the unscoped rows only. */
	zassert_ok(mimc_keys_lookup_desfire(NULL, 0U, keys, 4U, &n));
	zassert_equal(n, 3U);
	zassert_mem_equal(keys[0].key, "\x00\x01\x02\x03", 4);
	zassert_equal(keys[1].key_no, 1U);
	zassert_equal(keys[2].key_no, 2U);
}

ZTEST(mimc_keys, test_desfire_two_keys_for_one_slot_enotuniq)
{
	static struct mimc_desfire_key keys[2];
	static const uint8_t zero[sizeof(keys)];
	size_t n = 9U;

	/* two unscoped rows for one (application, key number) */
	put_file("desfire " D0 " app=041122 key=0 type=aes\n"
		 "desfire " D1 " app=041122 key=0 type=aes\n");
	(void)memset(keys, 0xAA, sizeof(keys));
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 2U, &n), -ENOTUNIQ);
	zassert_equal(n, 0U);
	zassert_mem_equal(keys, zero, sizeof(keys));

	/* two rows scoped to the same card for one slot */
	put_file("desfire " D0 " app=041122 key=0 type=aes uid=04112233\n"
		 "desfire " D1 " app=041122 key=0 type=aes uid=04112233\n");
	(void)memset(keys, 0xAA, sizeof(keys));
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 2U, &n), -ENOTUNIQ);
	zassert_equal(n, 0U);
	zassert_mem_equal(keys, zero, sizeof(keys));
}

ZTEST(mimc_keys, test_desfire_lookup_over_max_e2big)
{
	static struct mimc_desfire_key keys[2];
	static const uint8_t zero[sizeof(keys[0])];
	size_t n = 9U;

	put_file("desfire " D0 " app=041122 key=0 type=aes\n"
		 "desfire " D1 " app=041122 key=1 type=aes\n");
	(void)memset(keys, 0xAA, sizeof(keys));
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n), -E2BIG);
	zassert_equal(n, 0U);
	/* the limit rows handed over are wiped: no partial key set is left */
	zassert_mem_equal(keys, zero, sizeof(zero));

	zassert_ok(mimc_keys_lookup_desfire(uid4, 4U, keys, 2U, &n));
	zassert_equal(n, 2U);
	zassert_equal(keys[1].key_no, 1U);
}

ZTEST(mimc_keys, test_desfire_lookup_bad_line_wipes)
{
	static struct mimc_desfire_key keys[2];
	static const uint8_t zero[sizeof(keys)];
	size_t n = 9U;

	put_file("desfire " D0 " app=041122 key=0 type=aes\nulpwd zz\n");
	(void)memset(keys, 0xAA, sizeof(keys));
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 2U, &n), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 2U);
	zassert_equal(n, 0U);
	zassert_mem_equal(keys, zero, sizeof(keys));
}

ZTEST(mimc_keys, test_desfire_lookup_arguments)
{
	static struct mimc_desfire_key keys[1];
	size_t n = 0U;

	put_file("desfire " D0 " app=041122 key=0 type=aes\n");
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, NULL, 1U, &n), -EINVAL);
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, NULL), -EINVAL);
	zassert_equal(mimc_keys_lookup_desfire(uid4, 4U, keys, 0U, &n), -EINVAL);
	zassert_equal(mimc_keys_lookup_desfire(uid4, 5U, keys, 1U, &n), -EINVAL);
	zassert_equal(mimc_keys_lookup_desfire(NULL, 4U, keys, 1U, &n), -EINVAL);
}

ZTEST(mimc_keys, test_desfire_missing_file_is_no_keys)
{
	static struct mimc_desfire_key keys[1];
	size_t n = 9U;

	zassert_ok(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n));
	zassert_equal(n, 0U);
	put_file("ulpwd 11223344\n");
	n = 9U;
	zassert_ok(mimc_keys_lookup_desfire(uid4, 4U, keys, 1U, &n));
	zassert_equal(n, 0U);
}

/* mimc_keys_lookup parses DESFire lines but never returns one: its own fields
 * are the password and UL-C key only. */
ZTEST(mimc_keys, test_lookup_ignores_desfire_lines)
{
	static const struct mimc_desfire_key stale[1] = {{
		.aid = {1U, 2U, 3U},
		.key_no = 1U,
		.len = 16U,
	}};
	struct mimc_auth a = {.desfire_keys = stale, .desfire_key_count = 1U};
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("desfire " D0 " app=041122 key=0 type=aes uid=04112233\n");
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_is_null(a.ul_pwd);
	zassert_is_null(a.ulc_key);
	zassert_is_null(a.desfire_keys);
	zassert_equal(a.desfire_key_count, 0U);

	put_file("ulpwd 11223344\n"
		 "desfire " D0 " app=041122 key=0 type=aes uid=04112233\n");
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x11\x22\x33\x44", 4);
	zassert_is_null(a.desfire_keys);
}

/* The longest valid line: "desfire " + 48 + " app=" + 6 + " key=13" +
 * " type=3k3des" + " uid=" + 20 = 111 characters. */
ZTEST(mimc_keys, test_desfire_longest_line_fits)
{
	static const char line[] = "desfire " E0
				   " app=041122 key=13 type=3k3des uid=04112233445566778899";
	static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
					  0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
	static struct mimc_desfire_key keys[1];
	size_t n = 0U;

	zassert_equal(strlen(line), 111U);
	if (CONFIG_MIMC_KEYS_LINE_MAX < 112) {
		ztest_test_skip();
	}
	put_file(line);
	(void)memset(&scratch, 0, sizeof(scratch));
	zassert_ok(mimc_keys_list(collect, &scratch));
	zassert_equal(scratch.n, 1U);
	zassert_ok(mimc_keys_lookup_desfire(uid10, 10U, keys, 1U, &n));
	zassert_equal(n, 1U);
	zassert_equal(keys[0].key_no, 13U);
	zassert_equal(keys[0].type, MIMC_DESFIRE_KEY_TYPE_3K3DES);
	zassert_equal(keys[0].len, 24U);
	zassert_equal(keys[0].uid_len, 10U);
	zassert_mem_equal(keys[0].uid, uid10, 10U);
}

/* ---- MFP lookup ---- */

ZTEST(mimc_keys, test_mfp_lookup_scope_blocks)
{
	static struct mimc_mfp_key keys[4];
	size_t n = 0U;

	put_file("mfp " D0 " block=4000 uid=04112233\n"
		 "mfp " D1 " block=4002\n"
		 "mfp " D2 " block=4000\n"
		 "mfp " D3 " block=4004 uid=04999999\n");
	zassert_ok(mimc_keys_lookup_mfp(uid4, 4U, keys, 4U, &n));
	zassert_equal(n, 2U);
	zassert_equal(keys[0].block, 0x4000U);
	zassert_mem_equal(keys[0].key, "\x00\x01\x02\x03", 4U);
	zassert_equal(keys[0].uid_len, 4U);
	zassert_equal(keys[1].block, 0x4002U);
	zassert_mem_equal(keys[1].key, "\x10\x11\x12\x13", 4U);

	/* The other card sees its own row plus the unscoped one, not our scoped
	 * row for 0x4000. */
	zassert_ok(mimc_keys_lookup_mfp(uid_other, 4U, keys, 4U, &n));
	zassert_equal(n, 3U);
	zassert_equal(keys[0].block, 0x4004U);
	zassert_equal(keys[1].block, 0x4002U);
	zassert_equal(keys[2].block, 0x4000U);

	zassert_ok(mimc_keys_lookup_mfp(NULL, 0U, keys, 4U, &n));
	zassert_equal(n, 2U);
	zassert_equal(keys[0].block, 0x4002U);
	zassert_equal(keys[1].block, 0x4000U);
}

ZTEST(mimc_keys, test_mfp_duplicate_and_limits)
{
	static struct mimc_mfp_key keys[2];
	static const uint8_t zero[sizeof(keys)];

	put_file("mfp " D0 " block=4000\nmfp " D1 " block=4000\n");
	(void)memset(keys, 0xAA, sizeof(keys));
	zassert_equal(mimc_keys_lookup_mfp(uid4, 4U, keys, 2U, NULL), -EINVAL);

	{
		size_t n = 9U;

		zassert_equal(mimc_keys_lookup_mfp(uid4, 4U, keys, 2U, &n), -ENOTUNIQ);
		zassert_equal(n, 0U);
		zassert_mem_equal(keys, zero, sizeof(keys));
	}
	put_file("mfp " D0 " block=4000\nmfp " D1 " block=4002\n");
	{
		size_t n = 9U;

		(void)memset(keys, 0xAA, sizeof(keys));
		zassert_equal(mimc_keys_lookup_mfp(uid4, 4U, keys, 1U, &n), -E2BIG);
		zassert_equal(n, 0U);
		zassert_mem_equal(keys, zero, sizeof(keys[0]));
	}
}

ZTEST(mimc_keys, test_mfp_bad_lines)
{
	static struct mimc_mfp_key keys[2];
	static const char *const bad[] = {
		"mfp " D0 "\n",                          /* no block */
		"mfp " D0 " block=400\n",                /* 3 digits */
		"mfp " D0 " block=3FFF\n",               /* below 0x4000 */
		"mfp " D0 " block=4050\n",               /* above 0x404F */
		"mfp " D0 " block=4100\n",               /* above 0x404F */
		"mfp " D0 " block=4000 block=4002\n",    /* duplicate */
		"mfp " D0 " block=4000 frob=1\n",        /* unknown */
		"mfp " D0 " block=4000 uid=0411223\n",   /* bad UID length */
		"mfp 00112233445566778899AABBCCDDEE block=4000\n", /* 30 digits */
	};
	size_t n = 0U;

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		put_file(bad[i]);
		zassert_equal(mimc_keys_lookup_mfp(uid4, 4U, keys, 2U, &n), -EBADMSG,
			      "line %u", (unsigned int)i);
		zassert_equal(n, 0U);
	}
}

ZTEST(mimc_keys, test_mfp_add_round_trip)
{
	static struct mimc_mfp_key keys[2];
	size_t n = 0U;

	zassert_ok(mimc_keys_add_mfp(D0, "uid=04112233 block=4000"));
	zassert_ok(mimc_keys_add_mfp(D1, "block=4002"));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "mfp " D0 " block=4000 uid=04112233\n"
			 "mfp " D1 " block=4002\n");
	zassert_ok(mimc_keys_lookup_mfp(uid4, 4U, keys, 2U, &n));
	zassert_equal(n, 2U);
	zassert_equal(keys[0].block, 0x4000U);
	zassert_equal(keys[1].block, 0x4002U);

	/* The generic add cannot name a block: MFP has its own writer. */
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_MFP, D0, NULL), -EINVAL);
}

/* ---- Ultralight AES lookup ---- */

ZTEST(mimc_keys, test_ulaes_lookup_scope_and_add)
{
	uint8_t key[16];

	put_file("ulaes " D0 "\n"
		 "ulaes " D1 " 04112233\n"
		 "ulaes " D2 " 04999999\n");
	{
		const int r = mimc_keys_lookup_ul_aes(uid4, 4U, key);

		TC_PRINT("ulaes ret %d line %u\n", r, mimc_keys_error_line());
		zassert_ok(r);
	}
	zassert_mem_equal(key, "\x10\x11\x12\x13\x14\x15\x16\x17", 8U);

	zassert_ok(mimc_keys_lookup_ul_aes(uid_other, 4U, key));
	zassert_mem_equal(key, "\x20\x21\x22\x23", 4U);

	zassert_ok(mimc_keys_lookup_ul_aes(NULL, 0U, key));
	zassert_mem_equal(key, "\x00\x01\x02\x03", 4U);

	{
		static const uint8_t zero16[16] = {0U};

		put_file("");
		zassert_equal(mimc_keys_lookup_ul_aes(uid4, 4U, key), -ENOENT);
		zassert_mem_equal(key, zero16, 16U);
	}

	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_UL_AES, D4, "04112233"));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "ulaes " D4 " 04112233\n");
	zassert_ok(mimc_keys_lookup_ul_aes(uid4, 4U, key));
	zassert_mem_equal(key, "\x40\x41\x42\x43", 4U);
}

ZTEST(mimc_keys, test_ulaes_bad_line_and_args)
{
	static const uint8_t zero16[16] = {0U};
	uint8_t key[16];

	put_file("ulaes 00112233445566778899AABBCCDDEEFF 0411223\n");
	zassert_equal(mimc_keys_lookup_ul_aes(uid4, 4U, key), -EBADMSG);
	zassert_mem_equal(key, zero16, 16U);
	zassert_equal(mimc_keys_lookup_ul_aes(uid4, 4U, NULL), -EINVAL);
	zassert_equal(mimc_keys_lookup_ul_aes(uid4, 5U, key), -EINVAL);
}

/* mimc_keys_lookup leaves the new credential kinds to their own lookups. */
ZTEST(mimc_keys, test_lookup_ignores_new_kinds)
{
	struct mimc_auth a = {0};
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("mfp " D0 " block=4000\nulaes " D1 "\n");
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_is_null(a.ul_pwd);
	zassert_is_null(a.ulc_key);
	zassert_is_null(a.mfp_keys);
	zassert_equal(a.mfp_key_count, 0U);
	zassert_is_null(a.ul_aes_key);
}

/* ---- add / remove / list ---- */

/* Fails if mimc_keys_list takes a NULL callback instead of -EINVAL (the same
 * rule as mimc_card_list).
 */
ZTEST(mimc_keys, test_list_null_cb_einval)
{
	zassert_equal(mimc_keys_list(NULL, NULL), -EINVAL);
}

ZTEST(mimc_keys, test_add_creates_file_and_round_trips)
{
	static struct lst l;
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "aabbccdd", NULL));
	zassert_ok(
		mimc_keys_add(MIMC_KEY_KIND_ULC, "00112233445566778899aabbccddeeff", "04112233"));
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_CLASSIC, "A0A1A2A3A4A5", ""));
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "01020304", "04112233445566"));

	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 4U);
	zassert_str_equal(l.lines[0], "ulpwd AABBCCDD");
	zassert_str_equal(l.lines[1], "ulc 00112233445566778899AABBCCDDEEFF 04112233");
	zassert_str_equal(l.lines[2], "classic A0A1A2A3A4A5");
	zassert_str_equal(l.lines[3], "ulpwd 01020304 04112233445566");
	zassert_equal(l.kinds[2], MIMC_KEY_KIND_CLASSIC);

	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_mem_equal(pwd, "\xAA\xBB\xCC\xDD", 4);
	zassert_equal(key[1], 0x11U);
	zassert_ok(mimc_keys_lookup(uid7, 7U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x01\x02\x03\x04", 4);
}

ZTEST(mimc_keys, test_add_validates_before_writing)
{
	put_file("# keep me\nulpwd 11223344\n");
	zassert_true(get_file());

	(void)strcpy(old_txt, fbuf);

	zassert_equal(mimc_keys_add(3U, "11223344", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, NULL, NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "1122334", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "112233445", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "1122334Z", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344 ", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULC, "11223344", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_CLASSIC, "11223344", NULL), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", "0411"), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", "0411223G"), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", "0411223344"), -EINVAL);

	zassert_true(get_file());
	zassert_str_equal(fbuf, old_txt);
}

ZTEST(mimc_keys, test_add_preserves_comments_and_old_entries)
{
	put_file("# lab keys\nulpwd 11223344\n\n# more\n");
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "55667788", NULL));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "# lab keys\nulpwd 11223344\n\n# more\nulpwd 55667788\n");
}

ZTEST(mimc_keys, test_add_after_file_without_final_newline)
{
	put_file("ulpwd 11223344");
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "55667788", NULL));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "ulpwd 11223344\nulpwd 55667788\n");
}

ZTEST(mimc_keys, test_add_desfire_round_trip_and_remove)
{
	static struct mimc_desfire_key keys[3];
	size_t n = 0U;

	/* attribute order and hex case are the caller's; the file is canonical */
	zassert_ok(mimc_keys_add_desfire("000102030405060708090a0b0c0d0e0f",
					"type=aes key=0 app=041122"));
	zassert_ok(mimc_keys_add_desfire(D1,
					"uid=04112233 app=aabbcc key=13 type=aes"));
	zassert_ok(mimc_keys_add_desfire(E0, "type=3k3des key=2 app=041122"));
	zassert_true(get_file());
	zassert_str_equal(fbuf,
			  "desfire " D0 " app=041122 key=0 type=aes\n"
			  "desfire " D1 " app=AABBCC key=13 type=aes uid=04112233\n"
			  "desfire " E0 " app=041122 key=2 type=3k3des\n");
	zassert_ok(mimc_keys_lookup_desfire(uid4, 4U, keys, 3U, &n));
	zassert_equal(n, 3U);
	zassert_equal(keys[0].key_no, 13U); /* scoped row first */
	zassert_equal(keys[1].key_no, 0U);
	zassert_equal(keys[2].key_no, 2U);
	zassert_equal(keys[2].type, MIMC_DESFIRE_KEY_TYPE_3K3DES);
	zassert_equal(keys[2].len, 24U);

	zassert_ok(mimc_keys_remove(0U));
	zassert_true(get_file());
	zassert_str_equal(fbuf,
			  "desfire " D1 " app=AABBCC key=13 type=aes uid=04112233\n"
			  "desfire " E0 " app=041122 key=2 type=3k3des\n");
}

ZTEST(mimc_keys, test_add_desfire_validates_before_writing)
{
	static char too_long[80];

	put_file("# keep me\nulpwd 11223344\n");
	zassert_true(get_file());
	(void)strcpy(old_txt, fbuf);

	zassert_equal(mimc_keys_add_desfire(NULL, "app=041122 key=0 type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire("00", "app=041122 key=0 type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, NULL), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, ""), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "key=0 type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 key=0"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=04112 key=0 type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 key=14 type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 key=x type=aes"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 key=0 type=des"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 key=0 type=3k3des"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(E0, "app=041122 key=0 type=2k3des"), -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0,
					   "app=041122 key=0 type=aes uid=0411223"),
		      -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0,
					   "app=041122 key=0 type=aes app=041122"),
		      -EINVAL);
	zassert_equal(mimc_keys_add_desfire(D0, "app=041122 key=0 type=aes junk"), -EINVAL);
	(void)memset(too_long, 'x', sizeof(too_long) - 1U);
	too_long[sizeof(too_long) - 1U] = '\0';
	zassert_equal(mimc_keys_add_desfire(D0, too_long), -EINVAL);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_DESFIRE, D0, NULL), -EINVAL);

	zassert_true(get_file());
	zassert_str_equal(fbuf, old_txt);
}

ZTEST(mimc_keys, test_remove_by_entry_index)
{
	static struct lst l;

	put_file("# head\nulpwd 11111111\n# mid\n\nulc 000102030405060708090A0B0C0D0E0F\n"
		 "ulpwd 22222222 04112233\n");
	zassert_equal(mimc_keys_remove(3U), -ENOENT);
	zassert_equal(mimc_keys_remove(UINT32_MAX), -ENOENT);
	zassert_ok(mimc_keys_remove(1U));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "# head\nulpwd 11111111\n# mid\n\nulpwd 22222222 04112233\n");
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 2U);
	zassert_ok(mimc_keys_remove(0U));
	zassert_ok(mimc_keys_remove(0U));
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 0U);
	zassert_equal(mimc_keys_remove(0U), -ENOENT);
}

ZTEST(mimc_keys, test_remove_last_entry_leaves_no_keys)
{
	struct mimc_auth a = {(const uint8_t *)"x", (const uint8_t *)"y"};
	uint8_t pwd[4];
	uint8_t key[16];

	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", NULL));
	zassert_ok(mimc_keys_remove(0U));
	zassert_false(get_file()); /* the empty file is gone */
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_is_null(a.ul_pwd);
	zassert_is_null(a.ulc_key);
	/* and the file can be created again */
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", NULL));
	zassert_true(get_file());
}

ZTEST(mimc_keys, test_remove_malformed_entry_by_index)
{
	/* A bad line counts as an entry, so the user can remove it. */
	put_file("ulpwd 11223344\nulpwd oops\nulpwd 55667788\n");
	zassert_ok(mimc_keys_remove(1U));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "ulpwd 11223344\nulpwd 55667788\n");
}

/* The file of test_rewrite_drops_over_long_lines: an entry, a line one character too long (it fits
 * the buffer with its newline), an entry, a line far past the buffer, an entry.
 */
static void put_over_long_lines(void)
{
	static char big[600];
	const size_t cap = (size_t)CONFIG_MIMC_KEYS_LINE_MAX; /* one past the longest line */
	size_t n = 0U;

	n += (size_t)snprintf(&big[n], sizeof(big) - n, "ulpwd 11223344\n#");
	(void)memset(&big[n], 'x', cap - 1U);
	n += cap - 1U;
	n += (size_t)snprintf(&big[n], sizeof(big) - n, "\nulpwd 55667788\nulpwd ");
	(void)memset(&big[n], 'y', 300U);
	n += 300U;
	(void)snprintf(&big[n], sizeof(big) - n, "\nulpwd 99AABBCC\n");
	put_file(big);
}

/* Fails if an add or a remove stops at a line too long to read instead of dropping it: the rewrite
 * keeps every other line, a dropped line is not counted as an entry, and lookups and the list
 * still refuse the file before the rewrite.
 */
ZTEST(mimc_keys, test_rewrite_drops_over_long_lines)
{
	put_over_long_lines();
	zassert_equal(mimc_keys_list(collect, &scratch), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 2U);
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "01020304", NULL));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "ulpwd 11223344\nulpwd 55667788\nulpwd 99AABBCC\nulpwd 01020304\n");

	put_over_long_lines();
	zassert_ok(mimc_keys_remove(2U)); /* the third readable entry */
	zassert_true(get_file());
	zassert_str_equal(fbuf, "ulpwd 11223344\nulpwd 55667788\n");
}

/* Fails if mimc_keys_clear() keeps any line, reads the file first (a file no rewrite could copy
 * is cleared too), or fails on a missing file.
 */
ZTEST(mimc_keys, test_clear_removes_every_line)
{
	static struct lst l;

	put_file("ulpwd 11223344\nulpwd oops\nbogus 00\n");
	zassert_ok(mimc_keys_clear());
	zassert_false(get_file());
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 0U);
	zassert_ok(mimc_keys_clear());
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", NULL));
	zassert_true(get_file());
}

/* ---- re-entry ---- */

static int reenter(uint32_t index, uint8_t kind, const char *line, void *ctx)
{
	struct mimc_auth a;
	struct mimc_desfire_key df[1];
	uint8_t pwd[4];
	uint8_t key[16];
	size_t df_n = 0U;
	int *res = ctx;

	ARG_UNUSED(index);
	ARG_UNUSED(kind);
	ARG_UNUSED(line);
	res[0] = mimc_keys_lookup(uid4, 4U, &a, pwd, key);
	res[1] = mimc_keys_add(MIMC_KEY_KIND_ULPWD, "11223344", NULL);
	res[2] = mimc_keys_remove(0U);
	res[3] = mimc_keys_list(collect, &scratch);
	res[4] = mimc_card_remove("nothing");
	res[5] = mimc_keys_lookup_desfire(uid4, 4U, df, 1U, &df_n);
	res[6] = mimc_keys_add_desfire(D0, "app=041122 key=0 type=aes");
	return 0;
}

ZTEST(mimc_keys, test_reentry_from_callback_is_deadlock_error)
{
	int res[7] = {0};

	put_file("ulpwd 11223344\n");
	zassert_ok(mimc_keys_list(reenter, res));
	for (size_t i = 0U; i < ARRAY_SIZE(res); i++) {
		zassert_equal(res[i], -EDEADLK, "call %zu", i);
	}
	/* the lock was released properly */
	zassert_ok(mimc_keys_list(collect, &scratch));
}

/* ---- the shared lock: a keys write racing a card save ---- */

#define ITERATIONS   100U
#if defined(CONFIG_MIMC_STORAGE_FS)
#define THREAD_STACK 3072U /* LittleFS is deeper (storage/DEFAULTS.md) */
#else
#define THREAD_STACK 2048U
#endif
#define THREAD_PRIO  5

K_THREAD_STACK_DEFINE(stack_1, THREAD_STACK);
K_THREAD_STACK_DEFINE(stack_2, THREAD_STACK);
static struct k_thread thread_1;
static struct k_thread thread_2;

static struct {
	uint32_t errors;
	int first_err;
	uint32_t bad;
} rc;

static struct mimc_card card;

static void rc_error(int err)
{
	if (rc.first_err == 0) {
		rc.first_err = err;
	}
	rc.errors++;
}

/* thread_1: add an entry and remove it again, ITERATIONS times. */
static void key_writer(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (uint32_t i = 0U; i < ITERATIONS; i++) {
		int ret = mimc_keys_add(MIMC_KEY_KIND_ULPWD, "DEADBEEF", "04112233");

		if (ret != 0) {
			rc_error(ret);
		}
		ret = mimc_keys_remove(2U);
		if (ret != 0) {
			rc_error(ret);
		}
	}
}

/* thread_2: save a card and load it back, ITERATIONS times. */
static void card_saver(void *p1, void *p2, void *p3)
{
	static struct mimc_card mine;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (uint32_t i = 0U; i < ITERATIONS; i++) {
		int ret = mimc_card_save(&card, "cardA");

		if (ret != 0) {
			rc_error(ret);
		}
		ret = mimc_card_load(&mine, "cardA");
		if (ret != 0) {
			rc_error(ret);
		} else if ((mine.data.iso14443_3a.uid_len != 4U) ||
			   (mine.data.iso14443_3a.sak != 0x28U)) {
			rc.bad++;
		}
	}
}

ZTEST(mimc_keys, test_keys_write_races_card_save)
{
	static struct lst l;
	static const char base[] = "# base\nulpwd 11111111\nulc 000102030405060708090A0B0C0D0E0F\n";

	mimc_card_reset(&card);
	card.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(card.data.iso14443_3a.uid, uid4, 4U);
	card.data.iso14443_3a.uid_len = 4U;
	card.data.iso14443_3a.atqa[0] = 0x44U;
	card.data.iso14443_3a.sak = 0x28U;
	zassert_ok(mimc_card_save(&card, "cardA"));
	put_file(base);

	(void)memset(&rc, 0, sizeof(rc));
	(void)k_thread_create(&thread_1, stack_1, K_THREAD_STACK_SIZEOF(stack_1), key_writer, NULL,
			      NULL, NULL, THREAD_PRIO, 0, K_NO_WAIT);
	(void)k_thread_create(&thread_2, stack_2, K_THREAD_STACK_SIZEOF(stack_2), card_saver, NULL,
			      NULL, NULL, THREAD_PRIO, 0, K_NO_WAIT);
	zassert_ok(k_thread_join(&thread_1, K_SECONDS(120)));
	zassert_ok(k_thread_join(&thread_2, K_SECONDS(120)));

	zassert_equal(rc.errors, 0U, "first error %d", rc.first_err);
	zassert_equal(rc.bad, 0U);
	/* both files intact */
	zassert_true(get_file());
	zassert_str_equal(fbuf, base);
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 2U);
	static struct mimc_card back;

	zassert_ok(mimc_card_load(&back, "cardA"));
	zassert_equal(back.data.iso14443_3a.sak, 0x28U);
	zassert_ok(mimc_card_remove("cardA"));
}

/* ---- stack ---- */

static void stack_user(void *p1, void *p2, void *p3)
{
	struct mimc_auth a;
	struct mimc_desfire_key df[1];
	uint8_t pwd[4];
	uint8_t key[16];
	size_t df_n = 0U;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	(void)mimc_keys_add(MIMC_KEY_KIND_ULC, "00112233445566778899aabbccddeeff", "04112233");
	(void)mimc_keys_lookup(uid4, 4U, &a, pwd, key);
	(void)mimc_keys_lookup_desfire(uid4, 4U, df, 1U, &df_n);
	(void)mimc_keys_remove(0U);
	(void)mimc_keys_list(collect, &scratch);
}

ZTEST(mimc_keys, test_stack_use)
{
	size_t unused = 0U;

	put_file("ulpwd 11223344\n");
	(void)k_thread_create(&thread_1, stack_1, K_THREAD_STACK_SIZEOF(stack_1), stack_user, NULL,
			      NULL, NULL, THREAD_PRIO, 0, K_NO_WAIT);
	zassert_ok(k_thread_join(&thread_1, K_SECONDS(10)));
	zassert_ok(k_thread_stack_space_get(&thread_1, &unused));
	printk("keys stack used: %u of %u\n",
	       (unsigned int)(K_THREAD_STACK_SIZEOF(stack_1) - unused),
	       (unsigned int)K_THREAD_STACK_SIZEOF(stack_1));
	zassert_true(unused > (THREAD_STACK / 2U));
}

/* ---- Comments, blank lines, line endings, failed lookups, ENOSPC ---- */

ZTEST(mimc_keys, test_trailing_comment_after_entry)
{
	static struct lst l;
	static const uint8_t uid7b[7] = {0x04U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU};
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	put_file("ulpwd 11223344 # office\n"
		 "ulc 49454d4b41455242214E4143554F5946 04AABBCCDDEEFF # door\n"
		 "ulpwd 55667788 04112233 #tight\n"
		 "ulpwd 99999999 # c extra tokens after the hash are comment\n");
	(void)memset(&l, 0, sizeof(l));
	zassert_ok(mimc_keys_list(collect, &l));
	zassert_equal(l.n, 4U);
	zassert_str_equal(l.lines[0], "ulpwd 11223344 # office");
	zassert_ok(mimc_keys_lookup(uid7b, 7U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x11\x22\x33\x44", 4);
	zassert_equal(key[0], 0x49U);
	zassert_ok(mimc_keys_lookup(uid4, 4U, &a, pwd, key));
	zassert_mem_equal(pwd, "\x55\x66\x77\x88", 4); /* scoped, with a glued comment */

	/* anything else extra is still malformed */
	put_file("ulpwd 11223344 extra # c\n");
	zassert_equal(mimc_keys_list(collect, &scratch), -EBADMSG);
	put_file("ulpwd 11223344 04112233 extra\n");
	zassert_equal(mimc_keys_list(collect, &scratch), -EBADMSG);
}

ZTEST(mimc_keys, test_blank_only_line_becomes_empty)
{
	put_file("ulpwd 11223344\n   \t \nulpwd 55667788\n");
	zassert_ok(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "99999999", NULL));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "ulpwd 11223344\n\nulpwd 55667788\nulpwd 99999999\n");
	put_file("  # indented  \nulpwd 11223344  \n");
	zassert_ok(mimc_keys_remove(0U));
	zassert_true(get_file());
	zassert_str_equal(fbuf, "# indented\n");
}

/* A line that fits with LF fits with CRLF; one char more fits with neither. */
ZTEST(mimc_keys, test_line_length_parity_lf_and_crlf)
{
	static char text[CONFIG_MIMC_KEYS_LINE_MAX + 8];
	const size_t max = (size_t)CONFIG_MIMC_KEYS_LINE_MAX - 1U;
	static const char *const eol[] = {"\n", "\r\n"};

	for (size_t e = 0U; e < 2U; e++) {
		for (size_t len = max; len <= (max + 1U); len++) {
			const char *head = "ulpwd 11223344 # ";
			const size_t h = strlen(head);

			(void)strcpy(text, head);
			(void)memset(&text[h], 'x', len - h);
			(void)strcpy(&text[len], eol[e]);
			put_file(text);
			zassert_equal(mimc_keys_list(collect, &scratch),
				      (len == max) ? 0 : -EBADMSG, "eol %zu len %zu", e, len);
			if (len > max) {
				zassert_equal(mimc_keys_error_line(), 1U);
			}
		}
	}
	/* no final line ending at all */
	(void)strcpy(text, "ulpwd 11223344 # ");
	(void)memset(&text[17], 'x', max - 17U);
	text[max] = '\0';
	put_file(text);
	zassert_ok(mimc_keys_list(collect, &scratch));
}

ZTEST(mimc_keys, test_failed_lookup_wipes_buffers)
{
	struct mimc_auth a = {(const uint8_t *)"x", (const uint8_t *)"y"};
	uint8_t pwd[4];
	uint8_t key[16];
	static const uint8_t zero[16];

	put_file("ulpwd 11223344\nulc 000102030405060708090A0B0C0D0E0F\nulpwd zz\n");
	(void)memset(pwd, 0xAA, sizeof(pwd));
	(void)memset(key, 0xAA, sizeof(key));
	zassert_equal(mimc_keys_lookup(uid4, 4U, &a, pwd, key), -EBADMSG);
	zassert_is_null(a.ul_pwd);
	zassert_is_null(a.ulc_key);
	zassert_mem_equal(pwd, zero, sizeof(pwd));
	zassert_mem_equal(key, zero, sizeof(key));
}

ZTEST(mimc_keys, test_add_enospc_mid_rewrite_keeps_old_file)
{
#if defined(CONFIG_MIMC_STORAGE_RAM)
	static const char entry[] = "ulpwd 11223344\n";
	const size_t n = (CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE / (sizeof(entry) - 1U));
	static char big[CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE + 16U];

	/* the largest whole number of entries that fits the slot */
	for (size_t i = 0U; i < n; i++) {
		(void)memcpy(&big[i * (sizeof(entry) - 1U)], entry, sizeof(entry) - 1U);
	}
	big[n * (sizeof(entry) - 1U)] = '\0';
	zassert_true(strlen(big) <= CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE);
	put_file(big);
	zassert_true(get_file());
	(void)strcpy(old_txt, fbuf);
	zassert_equal(strlen(old_txt), strlen(big));

	/* the new entry no longer fits: -ENOSPC, the old file is untouched */
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "55667788", NULL), -ENOSPC);
	zassert_true(get_file());
	zassert_str_equal(fbuf, old_txt);
	zassert_ok(mimc_keys_list(collect, &scratch));
#else
	/* RAM slot size limit; the fs full-disk case is storage_fs's
	 * test_full_disk_enospc_no_partial */
	ztest_test_skip();
#endif
}

/* ---- Lookup errors clear the outputs ---- */

ZTEST(mimc_keys, test_einval_lookup_clears_out_and_buffers)
{
	struct mimc_auth a = {(const uint8_t *)"x", (const uint8_t *)"y"};
	uint8_t pwd[4];
	uint8_t key[16];
	static const uint8_t zero[16];

	put_file("ulpwd 11223344\n");
	(void)memset(pwd, 0xAA, sizeof(pwd));
	(void)memset(key, 0xAA, sizeof(key));
	zassert_equal(mimc_keys_lookup(uid4, 3U, &a, pwd, key), -EINVAL);
	zassert_is_null(a.ul_pwd);
	zassert_is_null(a.ulc_key);
	zassert_mem_equal(pwd, zero, sizeof(pwd));
	zassert_mem_equal(key, zero, sizeof(key));
}

static int lookup_in_cb(uint32_t index, uint8_t kind, const char *line, void *ctx)
{
	struct mimc_auth *a = ctx;
	uint8_t pwd[4];
	uint8_t key[16];
	int ret;

	ARG_UNUSED(index);
	ARG_UNUSED(kind);
	ARG_UNUSED(line);
	(void)memset(pwd, 0xAA, sizeof(pwd));
	(void)memset(key, 0xAA, sizeof(key));
	a->ul_pwd = pwd;
	a->ulc_key = key;
	ret = mimc_keys_lookup(uid4, 4U, a, pwd, key);
	zassert_equal(ret, -EDEADLK);
	zassert_is_null(a->ul_pwd);
	zassert_is_null(a->ulc_key);
	for (size_t i = 0U; i < sizeof(pwd); i++) {
		zassert_equal(pwd[i], 0U);
	}
	for (size_t i = 0U; i < sizeof(key); i++) {
		zassert_equal(key[i], 0U);
	}
	return 0;
}

ZTEST(mimc_keys, test_edeadlk_lookup_clears_out_and_buffers)
{
	struct mimc_auth a;

	put_file("ulpwd 11223344\n");
	zassert_ok(mimc_keys_list(lookup_in_cb, &a));
}

ZTEST(mimc_keys, test_nul_byte_in_line_is_bad)
{
	static const char with_nul[] = "# c\nulpwd 11223344\nulpwd 55\0\0667788\nulpwd 99999999\n";
	static const char nul_comment[] = "ulpwd 11223344\n# a\0b\n";
	struct mimc_auth a;
	uint8_t pwd[4];
	uint8_t key[16];

	put_one(with_nul, sizeof(with_nul) - 1U);
	zassert_equal(mimc_keys_list(collect, &scratch), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 3U);
	zassert_equal(mimc_keys_lookup(uid4, 4U, &a, pwd, key), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 3U);
	zassert_equal(mimc_keys_add(MIMC_KEY_KIND_ULPWD, "AAAAAAAA", NULL), -EBADMSG);
	zassert_equal(mimc_keys_remove(0U), -EBADMSG);
	put_one(nul_comment, sizeof(nul_comment) - 1U);
	zassert_equal(mimc_keys_list(collect, &scratch), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 2U);
	/* the stored file was left alone by the failed rewrites */
	zassert_true(get_file());
	zassert_mem_equal(fbuf, nul_comment, sizeof(nul_comment) - 1U);
}
