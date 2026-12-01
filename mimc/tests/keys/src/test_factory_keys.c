/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A Classic read (mimc_keys_auth_for) also offers the three published factory keys,
 * after the saved ones, without a duplicate, while a row is free; a write
 * (mimc_keys_auth_for_write) never does; a lookup error offers none. With
 * CONFIG_MIMC_KEYS_CLASSIC_FACTORY=n (scenario mimc.keys.factory_off) only the off test is built.
 * No assertion message prints a key row.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_keys.h>
#include <mimc/mimc_protocol.h>

extern void put_file(const char *text);

static const uint8_t uid4[4] = {0x04U, 0x11U, 0x22U, 0x33U};
static const struct mimc_keys_auth_buf zero;
static struct mimc_keys_auth_buf buf;
static struct mimc_auth out;

static void poison(void)
{
	(void)memset(&buf, 0xAA, sizeof(buf));
	(void)memset(&out, 0xAA, sizeof(out));
}

#if defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)

static const uint8_t uid8[8] = {0xE0U, 0x04U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U};
static const uint8_t k_ff[6] = {0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU};
static const uint8_t k_mad[6] = {0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U};
static const uint8_t k_ndef[6] = {0xD3U, 0xF7U, 0xD3U, 0xF7U, 0xD3U, 0xF7U};
static const uint8_t k1[6] = {0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
static char text[1024];

/* Row @p i of the buffer equals @p key (the message names the row, never a byte). */
static void expect_row(size_t i, const uint8_t key[6])
{
	zassert_true(memcmp(buf.classic[i], key, 6U) == 0, "row %u differs", (unsigned int)i);
}

/* @p n saved unscoped keys 10 00 00 00 00 <i>, i = 0..n-1 (none a factory key). */
static void put_saved(size_t n)
{
	size_t len = 0U;

	text[0] = '\0';
	for (size_t i = 0U; i < n; i++) {
		len += (size_t)snprintf(&text[len], sizeof(text) - len, "classic 10000000%04X\n",
					(unsigned int)i);
	}
	zassert_true(len < sizeof(text));
	put_file(text);
}

ZTEST(mimc_keys, test_auth_for_classic_appends_factory_keys)
{
	put_file("");
	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, 3U);
	zassert_equal_ptr(out.classic_keys, buf.classic);
	expect_row(0U, k_ff);
	expect_row(1U, k_mad);
	expect_row(2U, k_ndef);
	zassert_equal(buf.classic_saved, 0U);
}

ZTEST(mimc_keys, test_auth_for_classic_saved_first_no_duplicate)
{
	put_file("classic 112233445566\nclassic FFFFFFFFFFFF 04112233\n");
	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, 4U);
	expect_row(0U, k_ff); /* scoped first */
	expect_row(1U, k1);
	expect_row(2U, k_mad);
	expect_row(3U, k_ndef);
	zassert_equal(buf.classic_saved, 2U);
}

ZTEST(mimc_keys, test_auth_for_classic_full_buffer_drops_factory)
{
	const size_t max = (size_t)CONFIG_MIMC_MF_CLASSIC_KEYS_MAX;

	put_saved(max);
	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, (uint8_t)max);
	zassert_equal(buf.classic_saved, (uint8_t)max);
	for (size_t i = 0U; i < max; i++) {
		zassert_equal(buf.classic[i][0], 0x10U, "row %u not saved", (unsigned int)i);
		zassert_equal(buf.classic[i][5], (uint8_t)i, "row %u not saved", (unsigned int)i);
	}

	put_saved(max - 1U);
	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, (uint8_t)max);
	zassert_equal(buf.classic_saved, (uint8_t)(max - 1U));
	expect_row(max - 1U, k_ff);
}

ZTEST(mimc_keys, test_auth_for_classic_bad_file_gives_no_keys)
{
	put_file("classic 112233445566\nclassic ZZ\n");
	poison();
	zassert_equal(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out),
		      -EBADMSG);
	zassert_equal(out.classic_key_count, 0U);
	zassert_is_null(out.classic_keys);
	zassert_true(memcmp(&buf, &zero, sizeof(buf)) == 0, "buffer not zero");

	/* an error of the Classic lookup alone (the generic lookup above also refuses a bad line):
	 * an 8-byte UID is -EINVAL there, with a valid file
	 */
	put_file("classic 112233445566\n");
	poison();
	zassert_equal(mimc_keys_auth_for(uid8, 8U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out), -EINVAL);
	zassert_equal(out.classic_key_count, 0U);
	zassert_is_null(out.classic_keys);
	zassert_true(memcmp(&buf, &zero, sizeof(buf)) == 0, "buffer not zero");
}

ZTEST(mimc_keys, test_auth_for_write_never_adds_factory_keys)
{
	put_file("");
	poison();
	zassert_ok(mimc_keys_auth_for_write(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, false, &buf, &out));
	zassert_equal(out.classic_key_count, 0U);
	zassert_is_null(out.classic_keys);
	zassert_equal(buf.classic_saved, 0U);
	zassert_true(memcmp(&buf, &zero, sizeof(buf)) == 0, "buffer not zero");

	put_file("classic 112233445566\n");
	poison();
	zassert_ok(mimc_keys_auth_for_write(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, false, &buf, &out));
	zassert_equal(out.classic_key_count, 1U);
	zassert_equal(buf.classic_saved, 1U);
	expect_row(0U, k1);
	zassert_equal(buf.classic[1][0], 0U, "a second row was filled");
}

ZTEST(mimc_keys, test_auth_wipe_clears_factory_keys)
{
	put_file("");
	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, 3U);
	mimc_keys_auth_wipe(&buf);
	zassert_true(memcmp(&buf, &zero, sizeof(buf)) == 0, "buffer not zero");
}

#else /* !CONFIG_MIMC_KEYS_CLASSIC_FACTORY */

ZTEST(mimc_keys, test_auth_for_classic_factory_off)
{
	put_file("");
	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, 0U);
	zassert_is_null(out.classic_keys);
	zassert_equal(buf.classic_saved, 0U);
	zassert_true(memcmp(&buf, &zero, sizeof(buf)) == 0, "buffer not zero");
}

#endif /* CONFIG_MIMC_KEYS_CLASSIC_FACTORY */
