/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "util/mimc_ndef_build.h"
#include "util/mimc_util_test_support.h"

static uint8_t buf[512];

/* Known answer for "https://example.com": 19 bytes. A builder that mis-counts the TLV
 * header would give 03 11 and a stray byte. (PR 4372's own defects, pinned elsewhere: uint8_t
 * URI length above 254 bytes, and a 4-byte header reserve in the capacity check.) */
static const uint8_t kat_uri[] = {
	0x03, 0x10, 0xD1, 0x01, 0x0C, 0x55, 0x04, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.',
	'c', 'o', 'm', 0xFE,
};

static const uint8_t kat_text[] = {
	0x03, 0x0C, 0xD1, 0x01, 0x08, 0x54, 0x02, 'e', 'n', 'h', 'e', 'l', 'l', 'o', 0xFE,
};

static const uint8_t kat_wifi[] = {
	0x03, 0x4D, 0xD2, 0x17, 0x33,
	'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'v', 'n', 'd', '.',
	'w', 'f', 'a', '.', 'w', 's', 'c',
	0x10, 0x0E, 0x00, 0x2F,
	0x10, 0x26, 0x00, 0x01, 0x01,
	0x10, 0x45, 0x00, 0x03, 'n', 'e', 't',
	0x10, 0x03, 0x00, 0x02, 0x00, 0x20,
	0x10, 0x0F, 0x00, 0x02, 0x00, 0x08,
	0x10, 0x27, 0x00, 0x09, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', '1',
	0x10, 0x20, 0x00, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFE,
};

static char longtxt[301];
/* 64 chars: lang64 + 1 is 63 chars */
static const char lang64[] = "0123456789012345678901234567890123456789012345678901234567890123";

static void before(void *f)
{
	ARG_UNUSED(f);
	(void)memset(longtxt, 'a', 300);
	longtxt[300] = '\0';
}

ZTEST(util_ndef_build, test_uri_kat)
{
	size_t n = 0;

	zassert_equal(mimc_ndef_build_uri("https://example.com", buf, sizeof(buf), &n), 0);
	zassert_equal(n, sizeof(kat_uri));
	zassert_mem_equal(buf, kat_uri, sizeof(kat_uri));
}

ZTEST(util_ndef_build, test_uri_prefix_order_and_none)
{
	size_t n = 0;

	/* "http://www." (0x01) must win over "http://" (0x03). */
	zassert_equal(mimc_ndef_build_uri("http://www.a.b", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[5], 0x55);
	zassert_equal(buf[6], 0x01);
	zassert_equal(mimc_ndef_build_uri("mailto:x@y", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[6], 0x06);
	zassert_equal(mimc_ndef_build_uri("file://x", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[6], 0x1D);
	/* no prefix: code 0, whole string kept */
	zassert_equal(mimc_ndef_build_uri("xyz", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[6], 0x00);
	zassert_equal(n, 11U);
	/* prefix only: empty remainder */
	zassert_equal(mimc_ndef_build_uri("tel:", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[4], 0x01);
	zassert_equal(buf[6], 0x05);
}

ZTEST(util_ndef_build, test_uri_errors)
{
	size_t n = 7;

	zassert_equal(mimc_ndef_build_uri("", buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_uri(NULL, buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_uri("http://a", NULL, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_uri("http://a", buf, sizeof(buf), NULL), -EINVAL);
	zassert_equal(n, 7U);
}

ZTEST(util_ndef_build, test_text_kat)
{
	size_t n = 0;

	zassert_equal(mimc_ndef_build_text("hello", "en", buf, sizeof(buf), &n), 0);
	zassert_equal(n, sizeof(kat_text));
	zassert_mem_equal(buf, kat_text, sizeof(kat_text));
	/* lang NULL defaults to "en" */
	(void)memset(buf, 0, sizeof(buf));
	zassert_equal(mimc_ndef_build_text("hello", NULL, buf, sizeof(buf), &n), 0);
	zassert_mem_equal(buf, kat_text, sizeof(kat_text));
}

ZTEST(util_ndef_build, test_text_long_form)
{
	size_t n = 0;
	const uint8_t *msg = NULL;
	size_t len = 0;

	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, sizeof(buf), &n), 0);
	/* TLV 03 FF 01 36 (310), record C1 01 00 00 01 2F 'T' (no SR) */
	zassert_equal(buf[0], 0x03);
	zassert_equal(buf[1], 0xFF);
	zassert_equal(buf[2], 0x01);
	zassert_equal(buf[3], 0x36);
	zassert_equal(buf[4], 0xC1);
	zassert_equal(buf[5], 0x01);
	zassert_equal(buf[6], 0x00);
	zassert_equal(buf[7], 0x00);
	zassert_equal(buf[8], 0x01);
	zassert_equal(buf[9], 0x2F);
	zassert_equal(buf[10], 'T');
	zassert_equal(n, 4U + 310U + 1U);
	zassert_equal(buf[n - 1U], 0xFE);

	zassert_equal(mimc_ndef_tlv_message(buf, n, &msg, &len), 0);
	zassert_equal(len, 310U);
	zassert_equal_ptr(msg, &buf[4]);
}

ZTEST(util_ndef_build, test_boundaries)
{
	size_t n = 0;

	/* payload = 1 + 2 + text: 252 chars -> 255 (SR), 253 -> 256 (long record). */
	longtxt[252] = '\0';
	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[4], 0xD1);
	longtxt[252] = 'a';
	longtxt[253] = '\0';
	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[4], 0xC1);
	/* TLV length: record = 3+1+3+text; 247 chars -> 254 (short), 248 -> 255 (long
	 * form: 0xFF is the long marker, so it must not be written as a short length). */
	longtxt[253] = 'a';
	longtxt[247] = '\0';
	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[0], 0x03);
	zassert_equal(buf[1], 0xFE);
	zassert_equal(n, 2U + 254U + 1U);
	longtxt[247] = 'a';
	longtxt[248] = '\0';
	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, sizeof(buf), &n), 0);
	zassert_equal(buf[1], 0xFF);
	zassert_equal(buf[2], 0x00);
	zassert_equal(buf[3], 0xFF);
	zassert_equal(n, 4U + 255U + 1U);
}

ZTEST(util_ndef_build, test_text_errors)
{
	size_t n = 5;
	uint8_t small[20];

	(void)memset(small, 0xA5, sizeof(small));
	zassert_equal(mimc_ndef_build_text("", "en", buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_text(NULL, "en", buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_text("x", "", buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_text("x", lang64, buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_text("012345678901234567890123456789012345678901234567890"
					  "123456789", "en", small, sizeof(small), &n),
		      -EMSGSIZE);
	for (size_t i = 0; i < sizeof(small); i++) {
		zassert_equal(small[i], 0xA5);
	}
	zassert_equal(n, 5U);
	/* 63-byte language code is the maximum (status bits 5..0) */
	zassert_equal(mimc_ndef_build_text("x", lang64 + 1, buf, sizeof(buf), &n), 0);
	zassert_equal(buf[6], 0x3F);
}

ZTEST(util_ndef_build, test_exact_capacity)
{
	size_t n = 0;

	zassert_equal(mimc_ndef_build_uri("https://example.com", buf, sizeof(kat_uri) - 1U, &n),
		      -EMSGSIZE);
	zassert_equal(mimc_ndef_build_uri("https://example.com", buf, sizeof(kat_uri), &n), 0);
	zassert_equal(n, sizeof(kat_uri));
}

ZTEST(util_ndef_build, test_wifi_kat)
{
	size_t n = 0;

	zassert_equal(mimc_ndef_build_wifi_wpa2("net", "password1", buf, sizeof(buf), &n), 0);
	zassert_equal(n, sizeof(kat_wifi));
	zassert_mem_equal(buf, kat_wifi, sizeof(kat_wifi));
}

ZTEST(util_ndef_build, test_wifi_errors)
{
	size_t n = 0;

	zassert_equal(mimc_ndef_build_wifi_wpa2("", "password1", buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_wifi_wpa2("net", "short", buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_wifi_wpa2(NULL, "password1", buf, sizeof(buf), &n),
		      -EINVAL);
	zassert_equal(mimc_ndef_build_wifi_wpa2("012345678901234567890123456789012", "password1",
					       buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_wifi_wpa2("net", longtxt, buf, sizeof(buf), &n), -EINVAL);
	zassert_equal(mimc_ndef_build_wifi_wpa2("net", "password1", buf, 40U, &n), -EMSGSIZE);
	/* max-length ssid (32) and key (63) fit */
	zassert_equal(mimc_ndef_build_wifi_wpa2("01234567890123456789012345678901",
					       "012345678901234567890123456789012345678901"
					       "234567890123456789012",
					       buf, sizeof(buf), &n), 0);
}

ZTEST(util_ndef_build, test_tlv_message)
{
	const uint8_t *msg = NULL;
	size_t len = 0;
	static const uint8_t bad[] = {0x03, 0x10, 0x01, 0x02, 0x03};
	static const uint8_t nulls[] = {0x00, 0x00, 0x03, 0x02, 0xAA, 0xBB, 0xFE};
	static const uint8_t other[] = {0x01, 0x03, 0x01, 0x02, 0x03, 0x03, 0x01, 0x77, 0xFE};
	static const uint8_t none[] = {0xFE};

	zassert_equal(mimc_ndef_tlv_message(kat_uri, sizeof(kat_uri), &msg, &len), 0);
	zassert_equal(len, 16U);
	zassert_equal(msg[0], 0xD1);
	zassert_equal(msg[3], 0x55);
	zassert_equal(mimc_ndef_tlv_message(bad, sizeof(bad), &msg, &len), -EBADMSG);
	zassert_equal(mimc_ndef_tlv_message(nulls, sizeof(nulls), &msg, &len), 0);
	zassert_equal(len, 2U);
	zassert_equal(msg[0], 0xAA);
	zassert_equal(mimc_ndef_tlv_message(other, sizeof(other), &msg, &len), 0);
	zassert_equal(len, 1U);
	zassert_equal(msg[0], 0x77);
	zassert_equal(mimc_ndef_tlv_message(none, sizeof(none), &msg, &len), -EBADMSG);
	zassert_equal(mimc_ndef_tlv_message(kat_uri, 1U, &msg, &len), -EBADMSG);
	zassert_equal(mimc_ndef_tlv_message(NULL, 4U, &msg, &len), -EINVAL);
	zassert_equal(mimc_ndef_tlv_message(kat_uri, 4U, NULL, &len), -EINVAL);
}

/* Independently typed from NFC Forum RTD-URI 1.0 table 3 (not from the source table). */
static const struct {
	uint8_t code;
	const char *prefix;
} uri_codes[] = {
	{0x01, "http://www."}, {0x02, "https://www."}, {0x03, "http://"}, {0x04, "https://"},
	{0x05, "tel:"}, {0x06, "mailto:"}, {0x07, "ftp://anonymous:anonymous@"},
	{0x08, "ftp://ftp."}, {0x09, "ftps://"}, {0x0A, "sftp://"}, {0x0B, "smb://"},
	{0x0C, "nfs://"}, {0x0D, "ftp://"}, {0x0E, "dav://"}, {0x0F, "news:"},
	{0x10, "telnet://"}, {0x11, "imap:"}, {0x12, "rtsp://"}, {0x13, "urn:"},
	{0x14, "pop:"}, {0x15, "sip:"}, {0x16, "sips:"}, {0x17, "tftp:"},
	{0x18, "btspp://"}, {0x19, "btl2cap://"}, {0x1A, "btgoep://"},
	{0x1B, "tcpobex://"}, {0x1C, "irdaobex://"}, {0x1D, "file://"},
};

ZTEST(util_ndef_build, test_uri_all_prefix_codes)
{
	char uri[48];
	size_t n = 0;

	zassert_equal(ARRAY_SIZE(uri_codes), 29U);
	for (size_t i = 0; i < ARRAY_SIZE(uri_codes); i++) {
		const size_t pl = strlen(uri_codes[i].prefix);

		(void)memcpy(uri, uri_codes[i].prefix, pl);
		(void)memcpy(&uri[pl], "x.y", 4);
		zassert_equal(mimc_ndef_build_uri(uri, buf, sizeof(buf), &n), 0);
		zassert_equal(buf[5], 0x55);
		zassert_equal(buf[6], uri_codes[i].code, "prefix %s", uri_codes[i].prefix);
		zassert_equal(n, 11U);
		zassert_mem_equal(&buf[7], "x.y", 3);
	}
}

ZTEST(util_ndef_build, test_uri_long_non_sr)
{
	size_t n = 0;
	const uint8_t *msg = NULL;
	size_t len = 0;

	/* "http://" + 292 'a': payload 1 + 292 = 293 (> 255) -> non-SR, long TLV form. */
	(void)memcpy(longtxt, "http://", 7);
	longtxt[7 + 292] = '\0';
	zassert_equal(mimc_ndef_build_uri(longtxt, buf, sizeof(buf), &n), 0);
	/* record = 1 flags + 1 type len + 4 length + 1 type + 293 = 300 = 0x012C */
	zassert_equal(buf[0], 0x03);
	zassert_equal(buf[1], 0xFF);
	zassert_equal(buf[2], 0x01);
	zassert_equal(buf[3], 0x2C);
	zassert_equal(buf[4], 0xC1);
	zassert_equal(buf[5], 0x01);
	zassert_equal(buf[6], 0x00);
	zassert_equal(buf[7], 0x00);
	zassert_equal(buf[8], 0x01);
	zassert_equal(buf[9], 0x25); /* 293; a uint8_t cast would have truncated it */
	zassert_equal(buf[10], 'U');
	zassert_equal(buf[11], 0x03);
	zassert_equal(n, 4U + 300U + 1U);
	zassert_equal(buf[n - 1U], 0xFE);
	zassert_equal(mimc_ndef_tlv_message(buf, n, &msg, &len), 0);
	zassert_equal(len, 300U);
}

ZTEST(util_ndef_build, test_long_tlv_exact_capacity)
{
	size_t n = 0;
	const size_t total = 4U + 310U + 1U;

	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, total - 1U, &n), -EMSGSIZE);
	zassert_equal(mimc_ndef_build_text(longtxt, "en", buf, total, &n), 0);
	zassert_equal(n, total);
}

ZTEST(util_ndef_build, test_wifi_always_sr_short_tlv)
{
	/* Largest credential (ssid 32, key 63): record 160 bytes, so the Wi-Fi builder can
	 * never need the non-SR or long-TLV forms. Exact-fit checked both ways. */
	static const char key63[] =
		"012345678901234567890123456789012345678901234567890123456789012";
	static const char ssid32[] = "01234567890123456789012345678901";
	size_t n = 0;
	size_t total;

	zassert_equal(mimc_ndef_build_wifi_wpa2(ssid32, key63, buf, sizeof(buf), &n), 0);
	zassert_equal(buf[1], 160U);
	zassert_equal(buf[2], 0xD2);
	total = n;
	zassert_equal(total, 2U + 160U + 1U);
	zassert_equal(mimc_ndef_build_wifi_wpa2(ssid32, key63, buf, total - 1U, &n), -EMSGSIZE);
	zassert_equal(mimc_ndef_build_wifi_wpa2(ssid32, key63, buf, total, &n), 0);
}

ZTEST_SUITE(util_ndef_build, NULL, NULL, before, NULL, NULL);
