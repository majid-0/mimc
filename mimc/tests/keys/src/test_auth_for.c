/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* mimc_keys_auth_for / mimc_keys_auth_for_write / mimc_keys_auth_wipe: the key
 * choice of the shell's read and write paths, into caller-owned storage.
 * Before every call `buf` is filled with 0xAA and `out` with dummy pointers,
 * so "empty" and "zero" are written by the call under test.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_keys.h>
#include <mimc/mimc_protocol.h>

extern void put_file(const char *text);

#define ALL                                                                                        \
	"ulpwd 11223344\n"                                                                         \
	"ulc 000102030405060708090A0B0C0D0E0F\n"                                                   \
	"classic A0A1A2A3A4A5\n"                                                                   \
	"classic B0B1B2B3B4B5 04112233\n"                                                          \
	"desfire 00112233445566778899AABBCCDDEEFF app=010203 key=1 type=aes\n"                     \
	"ulaes 0F0E0D0C0B0A09080706050403020100\n"

BUILD_ASSERT(CONFIG_MIMC_MF_DESFIRE_KEYS_MAX < 14, "one key number per line");

/* A read also offers the factory Classic keys that are not saved (test_factory_keys.c):
 * @p n of them here, none with CONFIG_MIMC_KEYS_CLASSIC_FACTORY=n.
 */
#define FACTORY(n) (IS_ENABLED(CONFIG_MIMC_KEYS_CLASSIC_FACTORY) ? (uint8_t)(n) : 0U)

static const uint8_t uid4[4] = {0x04U, 0x11U, 0x22U, 0x33U};
static const uint8_t uid8[8] = {0xE0U, 0x04U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U};
static const struct mimc_keys_auth_buf zero;
static struct mimc_keys_auth_buf buf;
static struct mimc_auth out;
static char text[1024];

static void poison(void)
{
	(void)memset(&buf, 0xAA, sizeof(buf));
	(void)memset(&out, 0xAA, sizeof(out));
}

/* @p out points into @p buf for exactly the kinds named; every other field is NULL / 0. */
static void expect_kinds(bool pwd, bool ulc, uint8_t classic, uint8_t desfire, bool aes)
{
	zassert_equal_ptr(out.ul_pwd, pwd ? buf.ul_pwd : NULL);
	zassert_equal_ptr(out.ulc_key, ulc ? buf.ulc_key : NULL);
	zassert_equal_ptr(out.classic_keys, (classic > 0U) ? buf.classic : NULL);
	zassert_equal(out.classic_key_count, classic);
	zassert_equal_ptr(out.desfire_keys, (desfire > 0U) ? buf.desfire : NULL);
	zassert_equal(out.desfire_key_count, desfire);
	zassert_is_null(out.mfp_keys);
	zassert_equal(out.mfp_key_count, 0U);
	zassert_equal_ptr(out.ul_aes_key, aes ? buf.ul_aes : NULL);
}

static void expect_out_empty(void)
{
	expect_kinds(false, false, 0U, 0U, false);
}

static void expect_buf_zero(void)
{
	zassert_mem_equal(&buf, &zero, sizeof(buf));
}

static int auth_for(const uint8_t *uid, size_t uid_len, uint8_t protocol)
{
	poison();
	return mimc_keys_auth_for(uid, uid_len, protocol, &buf, &out);
}

static int auth_write(const uint8_t *uid, size_t uid_len, uint8_t protocol, bool ul_aes)
{
	poison();
	return mimc_keys_auth_for_write(uid, uid_len, protocol, ul_aes, &buf, &out);
}

static const uint8_t pwd[4] = {0x11U, 0x22U, 0x33U, 0x44U};

static void expect_ul_bytes(void)
{
	static const uint8_t ulc[16] = {0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
					0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU};

	zassert_mem_equal(buf.ul_pwd, pwd, sizeof(pwd));
	zassert_mem_equal(buf.ulc_key, ulc, sizeof(ulc));
}

/* MAX + 1 unscoped desfire lines, key numbers 0..MAX, after @p head. */
static void put_desfire_over_max(const char *head)
{
	size_t n = (size_t)snprintf(text, sizeof(text), "%s", head);

	for (int k = 0; k <= CONFIG_MIMC_MF_DESFIRE_KEYS_MAX; k++) {
		n += (size_t)snprintf(&text[n], sizeof(text) - n,
				      "desfire 00112233445566778899AABBCCDDEEFF app=010203 "
				      "key=%d type=aes\n",
				      k);
	}
	zassert_true(n < sizeof(text));
	put_file(text);
}

ZTEST(mimc_keys, test_auth_for_classic_card)
{
	static const uint8_t b0[6] = {0xB0U, 0xB1U, 0xB2U, 0xB3U, 0xB4U, 0xB5U};
	static const uint8_t a0[6] = {0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U};

	put_file(ALL);
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC));
	expect_kinds(false, false, 2U + FACTORY(2), 0U, false); /* no Ultralight key */
	zassert_mem_equal(buf.classic[0], b0, sizeof(b0)); /* scoped first */
	zassert_mem_equal(buf.classic[1], a0, sizeof(a0));
}

ZTEST(mimc_keys, test_auth_for_desfire_card)
{
	static const uint8_t aid[3] = {0x01U, 0x02U, 0x03U};

	put_file(ALL);
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE));
	expect_kinds(false, false, 0U, 1U, false); /* no Ultralight key */
	zassert_mem_equal(buf.desfire[0].aid, aid, sizeof(aid));
	zassert_equal(buf.desfire[0].key_no, 1U);
	zassert_equal(buf.desfire[0].type, MIMC_DESFIRE_KEY_TYPE_AES);
	zassert_equal(buf.desfire[0].len, 16U);
}

/* Fails if an Ultralight read does not get its ulpwd and ulc keys only, or a family that uses
 * no saved key (Type 4) gets any.
 */
ZTEST(mimc_keys, test_auth_for_other_protocols_get_ul_keys_only)
{
	put_file(ALL);
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT));
	expect_kinds(true, true, 0U, 0U, false);
	expect_ul_bytes();
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_TYPE4));
	expect_out_empty();
	expect_buf_zero();
}

/* Fails if a malformed line of the keys file stops the read of a card that uses no saved key
 * (Type 4, ISO 14443-3A), or no longer stops an Ultralight, Classic or DESFire read.
 */
ZTEST(mimc_keys, test_auth_for_bad_line_blocks_only_keyed_reads)
{
	put_file("ulpwd 11223344\nbogus 1\n");
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_TYPE4));
	expect_out_empty();
	expect_buf_zero();
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_ISO14443_3A));
	expect_out_empty();
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 2U);
	expect_out_empty();
	expect_buf_zero();
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC), -EBADMSG);
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE), -EBADMSG);
}

ZTEST(mimc_keys, test_auth_for_eight_byte_uid_skips_storage)
{
	put_file("ulpwd zz\n");
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 1U);
	zassert_ok(auth_for(uid8, 8U, MIMC_PROTOCOL_FELICA));
	expect_out_empty();
	expect_buf_zero();
	zassert_ok(auth_for(uid8, 8U, MIMC_PROTOCOL_SLIX));
	expect_out_empty();
	expect_buf_zero();
	/* only begin() resets the line: still 1 shows the file was not opened */
	zassert_equal(mimc_keys_error_line(), 1U);
}

ZTEST(mimc_keys, test_auth_for_eight_byte_uid_classic_and_desfire_as_read_card)
{
	static uint8_t ck[1][MIMC_KEYS_CLASSIC_LEN];
	static struct mimc_desfire_key dk[1];
	size_t n = 0U;

	put_file("ulpwd 11223344\nclassic A0A1A2A3A4A5\n"
		 "desfire 00112233445566778899AABBCCDDEEFF app=010203 key=1 type=aes\n");
	/* the shell skips only the generic lookup for 8 bytes; the per-protocol one still runs */
	zassert_equal(auth_for(uid8, 8U, MIMC_PROTOCOL_MF_CLASSIC),
		      mimc_keys_lookup_classic(uid8, 8U, ck, 1U, &n));
	zassert_equal(auth_for(uid8, 8U, MIMC_PROTOCOL_MF_CLASSIC), -EINVAL);
	expect_out_empty();
	expect_buf_zero();
	zassert_equal(auth_for(uid8, 8U, MIMC_PROTOCOL_MF_DESFIRE),
		      mimc_keys_lookup_desfire(uid8, 8U, dk, 1U, &n));
	zassert_equal(auth_for(uid8, 8U, MIMC_PROTOCOL_MF_DESFIRE), -EINVAL);
	expect_out_empty();
	expect_buf_zero();
}

ZTEST(mimc_keys, test_auth_for_bad_line_wipes_everything)
{
	put_file("ulpwd 11223344\nclassic ZZ\n");
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC), -EBADMSG);
	zassert_equal(mimc_keys_error_line(), 2U);
	expect_out_empty();
	expect_buf_zero();
}

ZTEST(mimc_keys, test_auth_for_no_file_and_over_max)
{
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC)); /* (a) no file */
	expect_kinds(false, false, FACTORY(3), 0U, false);
	zassert_ok(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE));
	expect_out_empty();

	put_desfire_over_max(""); /* (b) */
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE), -E2BIG);
	expect_out_empty();
	expect_buf_zero();

	/* (c) the password was found before the failure: it is wiped too */
	put_desfire_over_max("ulpwd 11223344\n");
	zassert_equal(auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE), -E2BIG);
	expect_out_empty();
	expect_buf_zero();
}

static int auth_in_cb(uint32_t index, uint8_t kind, const char *line, void *ctx)
{
	int *ret = ctx;

	ARG_UNUSED(index);
	ARG_UNUSED(kind);
	ARG_UNUSED(line);
	*ret = auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC);
	return 0;
}

ZTEST(mimc_keys, test_auth_for_arguments_and_reentry)
{
	const uint8_t c = MIMC_PROTOCOL_MF_CLASSIC;
	int ret = 0;

	put_file("classic A0A1A2A3A4A5\nclassic B0B1B2B3B4B5 04112233\n");
	zassert_equal(mimc_keys_auth_for(uid4, 4U, c, NULL, &out), -EINVAL);
	zassert_equal(mimc_keys_auth_for(uid4, 4U, c, &buf, NULL), -EINVAL);
	zassert_equal(mimc_keys_auth_for_write(uid4, 4U, c, false, NULL, &out), -EINVAL);
	zassert_equal(mimc_keys_auth_for_write(uid4, 4U, c, false, &buf, NULL), -EINVAL);
	zassert_equal(auth_for(uid4, 3U, c), -EINVAL);
	expect_out_empty();
	expect_buf_zero();

	zassert_ok(auth_for(NULL, 0U, c)); /* unscoped only */
	expect_kinds(false, false, 1U + FACTORY(2), 0U, false);
	zassert_equal(buf.classic[0][0], 0xA0U);

	zassert_ok(mimc_keys_list(auth_in_cb, &ret));
	zassert_equal(ret, -EDEADLK);
	expect_out_empty();
	expect_buf_zero();
}

ZTEST(mimc_keys, test_auth_wipe_clears_buffer)
{
	static const uint8_t zero_classic[sizeof(buf.classic)];

	put_file(ALL);
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, &buf, &out));
	zassert_equal(out.classic_key_count, 2U + FACTORY(2));
	zassert_ok(mimc_keys_auth_for(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE, &buf, &out));
	zassert_equal(out.desfire_key_count, 1U);
	/* wiped on entry: the first call's Classic rows are gone */
	zassert_mem_equal(buf.classic, zero_classic, sizeof(zero_classic));
	mimc_keys_auth_wipe(&buf);
	zassert_equal(memcmp(&buf, &zero, sizeof(buf)), 0);
	mimc_keys_auth_wipe(NULL);
}

ZTEST(mimc_keys, test_auth_for_write_choice)
{
	static const uint8_t aes[16] = {0x0FU, 0x0EU, 0x0DU, 0x0CU, 0x0BU, 0x0AU, 0x09U, 0x08U,
					0x07U, 0x06U, 0x05U, 0x04U, 0x03U, 0x02U, 0x01U, 0x00U};

	put_file(ALL);
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_CLASSIC, false));
	expect_kinds(false, false, 2U, 0U, false);
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT, false));
	expect_kinds(true, false, 0U, 0U, false);
	zassert_mem_equal(buf.ul_pwd, pwd, sizeof(pwd));
	zassert_mem_equal(buf.ulc_key, zero.ulc_key, sizeof(buf.ulc_key)); /* ALL has a ulc */
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT, true));
	expect_kinds(true, false, 0U, 0U, true);
	zassert_mem_equal(buf.ul_aes, aes, sizeof(aes));
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_DESFIRE, false));
	expect_kinds(false, false, 0U, 1U, false);

	put_file("ulpwd 11223344\n");
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT, true));
	expect_kinds(true, false, 0U, 0U, false);
}

ZTEST(mimc_keys, test_auth_for_write_type4_never_reads_keys)
{
	put_file("ulpwd zz\n");
	zassert_equal(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_ULTRALIGHT, false), -EBADMSG);
	expect_out_empty();
	expect_buf_zero();
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_TYPE4, false));
	expect_out_empty();
	expect_buf_zero();
	zassert_ok(auth_write(uid4, 4U, MIMC_PROTOCOL_MF_PLUS, false));
	expect_out_empty();
	zassert_ok(auth_write(uid8, 8U, MIMC_PROTOCOL_MF_ULTRALIGHT, true));
	expect_out_empty();
	expect_buf_zero();
}
