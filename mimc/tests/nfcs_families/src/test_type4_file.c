/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Type 4 ".nfc" keys: "NDEF Data Size", "NDEF Data" 16 bytes a
 * line repeated in order (Flipper type_4_tag_i.c:121-160), "NDEF Length" for a
 * partial card only. The text is fed line by line through util/mimc_kv, as the
 * device parser does. */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "isodep_fixtures.h"
#include "util/mimc_kv.h"
#include "protocols/type4/type4_file.h"

#define HEAD_ID  "Version: 4\nUID: 04 A1 B2 C3 D4 E5 F6\n"
#define HEAD     HEAD_ID "ATQA: 00 44\nSAK: 20\n"
#define NDEF_MAX CONFIG_MIMC_TYPE4_NDEF_MAX

/* Load a ".nfc" text through type4_load_line_req (device-level keys skipped). */
static int load_text(const char *text, size_t len, struct type4_data *d)
{
	struct mimc_kv_reader r;
	struct mimc_kv_line l;
	struct mimc_file_req req = {0};
	uint32_t version = 0U;
	int ret;

	type4_reset(d);
	mimc_kv_reader_init(&r, text, len);
	while ((ret = mimc_kv_next(&r, &l)) == 0) {
		if (mimc_kv_key_is(&l, "Version")) {
			ret = mimc_kv_u32(&l, &version);
		} else {
			ret = type4_load_line_req(d, &l, version, &req);
			if (ret == -ENOENT) {
				ret = 0;
			}
		}
		if (ret != 0) {
			return ret;
		}
	}
	return (ret == -ENOENT) ? type4_load_check(&req, d) : ret;
}

static int load_fixture(const char *name, struct type4_data *d)
{
	const struct isodep_fixture *fx = isodep_fixture_get(name);

	zassert_not_null(fx, "%s", name);
	return load_text(fx->text, fx->len, d);
}

/* Text of the last save: the device header lines a reload needs, then type4_save's output. */
static struct {
	char text[TYPE4_FILE_TEXT_MAX(CONFIG_MIMC_TYPE4_NDEF_MAX)];
	size_t len;
} out;

static int sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	if ((out.len + len + 1U) >= sizeof(out.text)) {
		return -ENOSPC;
	}
	(void)memcpy(&out.text[out.len], part, len);
	out.len += len;
	if (eol) {
		out.text[out.len] = '\n';
		out.len++;
	}
	return 0;
}

/* type4_save into out, after "Version: 4" and a UID line. */
static int save(const struct type4_data *d)
{
	const struct iso14443_3a_data *a = &d->iso14443_4a.iso14443_3a;
	int ret;

	(void)memset(&out, 0, sizeof(out));
	ret = mimc_kv_write_str(sink, NULL, "Version", "4");
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, NULL, "UID", MIMC_KV_NO_INDEX, a->uid, a->uid_len);
	}
	if (ret == 0) {
		ret = type4_save(d, sink, NULL);
	}
	out.text[out.len] = '\0';
	return ret;
}

/* Next line of @p *p (up to @p end) that is not a comment or a device-header
 * key; false at the end. */
static bool next_line(const char **p, const char *end, const char **line, size_t *len)
{
	while (*p < end) {
		const char *s = *p;
		const char *nl = memchr(s, '\n', (size_t)(end - s));
		const size_t ll = (nl != NULL) ? (size_t)(nl - s) + 1U : (size_t)(end - s);
		const bool skip = (s[0] == '#') || (strncmp(s, "Filetype", 8U) == 0) ||
				  (strncmp(s, "Version", 7U) == 0) ||
				  (strncmp(s, "Device type", 11U) == 0) ||
				  (strncmp(s, "UID", 3U) == 0);

		*p += ll;
		if (!skip) {
			*line = s;
			*len = ll;
			return true;
		}
	}
	return false;
}

/* The two texts have the same lines, ignoring comments and the device header. */
static void expect_same_lines(const char *a, size_t an, const char *b, size_t bn,
			      const char *what)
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

		zassert_equal(ha, hb, "%s: the texts have different line counts (line %u)", what, i);
		if (!ha) {
			break;
		}
		zassert_equal(na, nb, "%s: line %u: '%.*s' vs '%.*s'", what, i, (int)na, la,
			      (int)nb, lb);
		zassert_mem_equal(la, lb, na, "%s: line %u", what, i);
		i++;
	}
}

static void check_fixture_roundtrip(const char *name)
{
	static struct type4_data a;
	static struct type4_data b;
	const struct isodep_fixture *fx = isodep_fixture_get(name);

	zassert_not_null(fx);
	zassert_ok(load_fixture(name, &a), "%s", name);
	zassert_equal(a.ndef_read, a.ndef_len, "%s: a full card", name);
	zassert_equal(a.iso14443_4a.iso14443_3a.sak, 0x20U);
	zassert_ok(save(&a), "%s", name);
	expect_same_lines(out.text, out.len, fx->text, fx->len, name);

	zassert_ok(load_text(out.text, out.len, &b), "%s: reload", name);
	zassert_true(type4_is_equal(&a, &b), "%s", name);
}

/* Fails if a fixture does not load, save back to the same lines (ignoring
 * comments and the device header) and reload equal. */
ZTEST(nfcs_type4_file,test_fixture_uri_roundtrip)
{
	static struct type4_data a;
	static const uint8_t uri[16] = {0xD1, 0x01, 0x0C, 0x55, 0x04, 'e', 'x', 'a',
					'm',  'p',  'l',  'e',  '.',  'c', 'o', 'm'};

	check_fixture_roundtrip("type4_uri");
	zassert_ok(load_fixture("type4_uri", &a));
	zassert_equal(a.ndef_len, 16U);
	zassert_mem_equal(a.ndef, uri, sizeof(uri));
	zassert_equal(a.ndef_file_id, TYPE4_NDEF_FILE_ID_DEFAULT, "emulation defaults");
	zassert_equal(a.ndef_max_len, NDEF_MAX + 2U, "NLEN + NDEF_MAX message bytes");
	zassert_equal(a.t4t_version, TYPE4_VERSION_DEFAULT);
	zassert_equal(a.mle, TYPE4_MLE_DEFAULT);
	zassert_equal(a.mlc, TYPE4_MLC_DEFAULT);
	zassert_equal(a.write_lock, TYPE4_ACCESS_OPEN);
}

ZTEST(nfcs_type4_file,test_fixture_empty_roundtrip)
{
	static struct type4_data a;

	check_fixture_roundtrip("type4_empty");
	zassert_ok(load_fixture("type4_empty", &a));
	zassert_equal(a.ndef_len, 0U);
}

#if (CONFIG_MIMC_TYPE4_NDEF_MAX >= 1200)
/* Fails if the 1200-byte Text message does not round-trip, or is not 75 data
 * lines of 16 bytes (the Flipper Zero firmware's layout, F type_4_tag_i.c:141-160). */
ZTEST(nfcs_type4_file,test_1200_saves_75_lines_of_16_bytes)
{
	static struct type4_data a;
	const char *p;
	uint32_t n = 0U;

	check_fixture_roundtrip("type4_1200");
	zassert_ok(load_fixture("type4_1200", &a));
	zassert_equal(a.ndef_len, 1200U);
	zassert_equal(a.ndef[0], 0xC1U, "a long (non-SR) Text record");
	zassert_ok(save(&a));
	zassert_not_null(strstr(out.text, "NDEF Data Size: 1200\n"));
	for (p = out.text; (p = strstr(p, "NDEF Data: ")) != NULL; p++) {
		n++;
	}
	zassert_equal(n, 75U);
	zassert_not_null(strstr(out.text, "NDEF Data: 61 62 63 64 65 66 67 68 69 6A 30 31 32 33 34 35\n"));
}
#else
/* Fails if a message over NDEF_MAX loads (it would not fit the buffer): the
 * Size line is -ENOTSUP, as an Ultralight with too many pages. */
ZTEST(nfcs_type4_file,test_1200_over_default_ndef_max_is_enotsup)
{
	static struct type4_data a;

	zassert_equal(load_fixture("type4_1200", &a), -ENOTSUP);
}
#endif

/* Fails if lines that do not add up to "NDEF Data Size" load: too few (caught
 * by load_check), too many (the overshooting line), or a line over 16 bytes
 * or empty. */
ZTEST(nfcs_type4_file,test_ndef_data_lines_out_of_total_ebadmsg)
{
	static struct type4_data d;
	static const char l16[] = "NDEF Data: 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F\n";
	static char text[512];

	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 20\n%s", l16);
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "16 of 20 bytes");

	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 20\n%s%s", l16, l16);
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "32 of 20 bytes");

	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 20\n%s" "NDEF Data: 10 11 12 13\n",
		       l16);
	zassert_ok(load_text(text, strlen(text), &d), "16 + 4 = 20");
	zassert_equal(d.ndef_len, 20U);
	zassert_equal(d.ndef[19], 0x13U);

	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 20\nNDEF Data: 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10\n");
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "17 bytes on a line");

	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 20\nNDEF Data: \n");
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "empty line");
}

/* Fails if the Size key is optional, repeated or after the data, or a size 0
 * card needs data lines. */
ZTEST(nfcs_type4_file,test_size_key_rules)
{
	static struct type4_data d;
	static char text[512];

	zassert_equal(load_text(HEAD, strlen(HEAD), &d), -EBADMSG, "no Size key");
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data: 00\nNDEF Data Size: 1\n");
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "data before the Size");
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 1\nNDEF Data Size: 1\nNDEF Data: 00\n");
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "Size twice");
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 0\n");
	zassert_ok(load_text(text, strlen(text), &d), "size 0, no lines");
	zassert_equal(d.ndef_len, 0U);
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: x\n");
	zassert_equal(load_text(text, strlen(text), &d), -EBADMSG, "not a number");
}

/* Fails if a size over NDEF_MAX is accepted (-ENOTSUP, as UL pages); NDEF_MAX
 * itself loads. */
ZTEST(nfcs_type4_file,test_size_over_ndef_max_enotsup)
{
	static struct type4_data d;
	static char text[128];

	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: %u\n", NDEF_MAX + 1U);
	zassert_equal(load_text(text, strlen(text), &d), -ENOTSUP);
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 4294967295\n");
	zassert_equal(load_text(text, strlen(text), &d), -ENOTSUP, "UINT32_MAX");
}

/* Fails if a partial card (ndef_read < ndef_len) does not save its
 * "NDEF Length" after the last data line and load back equal, or if
 * "NDEF Length" is accepted before the data is complete or below the size. */
ZTEST(nfcs_type4_file,test_partial_card_saves_ndef_length_and_reloads)
{
	static struct type4_data a;
	static struct type4_data b;
	static char text[512];
	const char *len_line;

	zassert_ok(load_fixture("type4_uri", &a));
	a.ndef_len = 2000U; /* the card has more than we read */
	zassert_ok(save(&a));
	len_line = strstr(out.text, "NDEF Length: 2000\n");
	zassert_not_null(len_line, "%s", out.text);
	zassert_equal(strstr(out.text, "NDEF Data Size: 16\n") != NULL, true, "size = bytes read");
	zassert_true(len_line > strstr(out.text, "NDEF Data: D1"), "after the last data line");

	zassert_ok(load_text(out.text, out.len, &b));
	zassert_equal(b.ndef_len, 2000U);
	zassert_equal(b.ndef_read, 16U);
	zassert_true(type4_is_equal(&a, &b));
	zassert_ok(save(&b));
	zassert_not_null(strstr(out.text, "NDEF Length: 2000\n"));

	(void)snprintf(text, sizeof(text),
		       HEAD "NDEF Data Size: 4\nNDEF Length: 9\nNDEF Data: 00 01 02 03\n");
	zassert_equal(load_text(text, strlen(text), &b), -EBADMSG, "Length before the data");
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 4\nNDEF Data: 00 01 02 03\nNDEF Length: 3\n");
	zassert_equal(load_text(text, strlen(text), &b), -EBADMSG, "Length below the size");
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 4\nNDEF Data: 00 01 02 03\nNDEF Length: 4\n");
	zassert_ok(load_text(text, strlen(text), &b), "Length equal to the size");
	(void)snprintf(text, sizeof(text), HEAD "NDEF Data Size: 4\nNDEF Data: 00 01 02 03\nNDEF Length: 9\nNDEF Length: 9\n");
	zassert_equal(load_text(text, strlen(text), &b), -EBADMSG, "Length twice");
}

/* Fails if a full card writes "NDEF Length" (Flipper would not know the key
 * is ours; only partial cards carry it). */
ZTEST(nfcs_type4_file,test_full_card_has_no_ndef_length)
{
	static struct type4_data a;

	zassert_ok(load_fixture("type4_uri", &a));
	zassert_ok(save(&a));
	zassert_is_null(strstr(out.text, "NDEF Length"));
}

/* Fails if save accepts a model whose ndef_read exceeds ndef_len or NDEF_MAX. */
ZTEST(nfcs_type4_file,test_save_rejects_inconsistent_model)
{
	static struct type4_data a;

	zassert_ok(load_fixture("type4_uri", &a));
	a.ndef_len = 4U;
	zassert_equal(save(&a), -EINVAL, "read > len");
	a.ndef_len = 0xFFFFU;
	a.ndef_read = NDEF_MAX + 1U;
	zassert_equal(save(&a), -EINVAL, "read > NDEF_MAX");
}

/* Fails if the long-line hooks stream a Type 4 key (no key is long) or
 * swallow an unknown key. */
ZTEST(nfcs_type4_file,test_long_line_hooks)
{
	static struct type4_data d;
	struct mimc_file_req req = {0};
	struct mimc_kv_line key;
	uint8_t *dst = NULL;
	size_t cap = 0U;
	static const char k1[] = "NDEF Data: 00";
	static const char k2[] = "NDEF Data Size: 5";
	static const char k3[] = "NDEF Length: 5";
	static const char k4[] = "T0: 75";
	static const char k5[] = "Page 4: 00";
	static const char k6[] = "SAK: 20";

	type4_reset(&d);
	zassert_ok(mimc_kv_parse_line(k1, strlen(k1), &key));
	zassert_equal(type4_load_hex_begin(&d, &key, &dst, &cap, &req), -EMSGSIZE);
	zassert_ok(mimc_kv_parse_line(k2, strlen(k2), &key));
	zassert_equal(type4_load_hex_begin(&d, &key, &dst, &cap, &req), -EMSGSIZE);
	zassert_ok(mimc_kv_parse_line(k3, strlen(k3), &key));
	zassert_equal(type4_load_hex_begin(&d, &key, &dst, &cap, &req), -EMSGSIZE);
	zassert_ok(mimc_kv_parse_line(k4, strlen(k4), &key));
	zassert_equal(type4_load_hex_begin(&d, &key, &dst, &cap, &req), -EMSGSIZE, "a 4A key");
	zassert_ok(mimc_kv_parse_line(k6, strlen(k6), &key));
	zassert_equal(type4_load_hex_begin(&d, &key, &dst, &cap, &req), -EMSGSIZE, "a 3A key");
	zassert_ok(mimc_kv_parse_line(k5, strlen(k5), &key));
	zassert_equal(type4_load_hex_begin(&d, &key, &dst, &cap, &req), -ENOENT, "not ours: skipped");
	zassert_equal(type4_load_hex_end(&d, &key, 1U, &req), -EBADMSG);
	zassert_is_null(dst);
	zassert_equal(cap, 0U);
}

/* Fails if TYPE4_FILE_TEXT_MAX is not the exact length of the worst-case
 * file (10-byte UID, full ATS, partial card with a 5-digit NDEF Length) up to
 * the digits of the Size line: what storage sizes its RAM slot from. */
ZTEST(nfcs_type4_file,test_file_text_max_is_exact)
{
	static struct type4_data a;
	static const char *const header[] = {
		"Filetype: Flipper NFC device\n",
		"# Device type can be ISO14443-3A, NTAG/Ultralight, ISO14443-4A, Type 4 Tag, Mifare DESFire, EMV, Aliro\n",
		"Device type: Type 4 Tag\n",
		"# UID is common for all formats\n",
	};
	size_t head = 0U;
	size_t digits = 1U;

	type4_reset(&a);
	a.iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08, 0x09}, .uid_len = 10U,
		.atqa = {0x00, 0x44}, .sak = 0x20U};
	a.iso14443_4a.ats[0] = 32U; /* TL, T0 (all three), TA, TB, TC, 27 historical bytes */
	a.iso14443_4a.ats[1] = 0x77U;
	for (uint8_t i = 2U; i < 32U; i++) {
		a.iso14443_4a.ats[i] = i;
	}
	a.iso14443_4a.ats_len = 32U;
	a.ndef_read = NDEF_MAX;
	a.ndef_len = 0xFFFFU;
	for (size_t i = 0U; i < ARRAY_SIZE(header); i++) {
		head += strlen(header[i]);
	}
	zassert_ok(save(&a));
	for (uint32_t v = NDEF_MAX; v >= 10U; v /= 10U) {
		digits++;
	}
	TC_PRINT("header %u, section %u B, max %u B\n", (unsigned int)head,
		 (unsigned int)out.len, (unsigned int)TYPE4_FILE_TEXT_MAX(NDEF_MAX));
	zassert_equal(head + out.len + (5U - digits), TYPE4_FILE_TEXT_MAX(NDEF_MAX));
}

ZTEST_SUITE(nfcs_type4_file, NULL, NULL, NULL, NULL, NULL);
