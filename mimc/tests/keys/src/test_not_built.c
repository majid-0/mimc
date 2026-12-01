/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The key choice of a read or write for a protocol this build does not have: scenario
 * mimc.keys.not_built (Classic and DESFire off). mimc_keys_auth_for() and
 * mimc_keys_auth_for_write() still exist; for Classic and DESFire they return -ENOTSUP, wipe
 * the buffer and leave *out empty. Every other protocol keeps its answer. Before every call
 * `buf` is filled with 0xAA and `out` with dummy pointers, so "empty" is written by the call
 * under test.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_keys.h>
#include <mimc/mimc_protocol.h>

#include "storage/mimc_storage.h"

BUILD_ASSERT(!IS_ENABLED(CONFIG_MIMC_MF_CLASSIC), "scenario without Classic");
BUILD_ASSERT(!IS_ENABLED(CONFIG_MIMC_MF_DESFIRE), "scenario without DESFire");

static const uint8_t uid4[4] = {0x04U, 0x11U, 0x22U, 0x33U};
static const struct mimc_keys_auth_buf zero;
static struct mimc_keys_auth_buf buf;
static struct mimc_auth out;

static void put_file(const char *text)
{
	static struct mimc_storage_file f;
	const size_t n = strlen(text);

	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, NULL, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)text, n), (ssize_t)n);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
}

static void poison(void)
{
	(void)memset(&buf, 0xAA, sizeof(buf));
	(void)memset(&out, 0xAA, sizeof(out));
}

/* *out has no key at all and buf is wiped. */
static void expect_empty(void)
{
	zassert_is_null(out.ul_pwd);
	zassert_is_null(out.ulc_key);
	zassert_is_null(out.classic_keys);
	zassert_equal(out.classic_key_count, 0U);
	zassert_is_null(out.desfire_keys);
	zassert_equal(out.desfire_key_count, 0U);
	zassert_is_null(out.mfp_keys);
	zassert_equal(out.mfp_key_count, 0U);
	zassert_is_null(out.ul_aes_key);
	zassert_mem_equal(&buf, &zero, sizeof(buf));
}

#define KEYS_FILE                                                                                  \
	"ulpwd 11223344\n"                                                                         \
	"classic A0A1A2A3A4A5\n"                                                                   \
	"desfire 00112233445566778899AABBCCDDEEFF app=010203 key=1 type=aes\n"

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	put_file(KEYS_FILE);
}

ZTEST(mimc_keys_not_built, test_classic_keys_enotsup_when_not_built)
{
	poison();
	zassert_equal(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out), -ENOTSUP);
	expect_empty();
	poison();
	zassert_equal(
		mimc_keys_auth_for_write(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, false, &buf, &out),
		-ENOTSUP);
	expect_empty();
}

ZTEST(mimc_keys_not_built, test_desfire_keys_enotsup_when_not_built)
{
	poison();
	zassert_equal(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE, &buf, &out), -ENOTSUP);
	expect_empty();
	poison();
	zassert_equal(
		mimc_keys_auth_for_write(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE, false, &buf, &out),
		-ENOTSUP);
	expect_empty();
}

/* Fails if the check refuses a protocol that is not Classic or DESFire: the Ultralight
 * password is still found, a Type 4 card still gets none.
 */
ZTEST(mimc_keys_not_built, test_other_protocols_unchanged)
{
	static const uint8_t pwd[4] = {0x11U, 0x22U, 0x33U, 0x44U};

	poison();
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT, &buf, &out));
	zassert_equal_ptr(out.ul_pwd, buf.ul_pwd);
	zassert_mem_equal(buf.ul_pwd, pwd, sizeof(pwd));
	zassert_is_null(out.classic_keys);
	zassert_equal(out.classic_key_count, 0U);
	zassert_is_null(out.desfire_keys);
	zassert_equal(out.desfire_key_count, 0U);

	poison();
	zassert_ok(mimc_keys_auth_for_write(uid4, 4U, MIMC_PROTOCOL_TYPE4, false, &buf, &out));
	zassert_mem_equal(&buf, &zero, sizeof(buf));
}

ZTEST_SUITE(mimc_keys_not_built, NULL, NULL, before, NULL, NULL);
