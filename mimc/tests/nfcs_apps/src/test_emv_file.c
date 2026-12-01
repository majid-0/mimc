/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV ".nfc" keys, tier 1: Emv_visa.nfc loads to the expected model, save →
 * load is equal, lines over 255 B stream through the hooks, hostile and oversized files are
 * refused, and a GPO response with
 * cryptogram tags never lands in the model.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "emv_text.h"
#include "protocols/emv/emv_file.h"

static const uint8_t visa_aid[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10};
static const uint8_t visa_afl[] = {0x08, 0x01, 0x01, 0x00};

static struct emv_data a;
static struct emv_data b;
static char text[EMV_FILE_TEXT_MAX + 64U];

/* Fails if any key of Emv_visa.nfc is not loaded as written, AIP/AFL are
 * not taken from the GPO response, or the view is not parsed from the
 * record. */
ZTEST(emv_file, test_load_fixture_visa)
{
	zassert_ok(emv_test_load_fixture("emv_visa", &a));
	zassert_equal(a.iso14443_4a.iso14443_3a.uid_len, 4U);
	zassert_equal(a.iso14443_4a.iso14443_3a.sak, 0x20U);
	zassert_equal(a.iso14443_4a.ats_len, 5U);
	zassert_equal(a.ppse_len, 37U);
	zassert_equal(a.ppse_fci[0], 0x6FU);
	zassert_equal(a.aid_len, sizeof(visa_aid));
	zassert_mem_equal(a.aid, visa_aid, sizeof(visa_aid));
	zassert_equal(a.app_fci_len, 22U);
	zassert_equal(a.gpo_data_len, 2U);
	zassert_mem_equal(a.gpo_data, ((uint8_t[]){0x83, 0x00}), 2U);
	zassert_equal(a.gpo_rsp_len, 8U);
	zassert_mem_equal(a.aip, ((uint8_t[]){0x00, 0x00}), 2U);
	zassert_equal(a.afl_len, sizeof(visa_afl));
	zassert_mem_equal(a.afl_data, visa_afl, sizeof(visa_afl));
	zassert_equal(a.record_count, 1U);
	zassert_equal(a.record[0].sfi, 1U);
	zassert_equal(a.record[0].number, 1U);
	zassert_equal(a.record[0].len, 30U);
	zassert_equal(a.record[0].data[0], 0x70U);
	zassert_equal(a.pan_len, 8U);
	zassert_equal(a.pan[7], 0x99U);
	zassert_equal(a.track2_len, 16U);
	zassert_equal(a.track2[8], 0xD9U);
}

/* Tier 1 round trip. Fails if save → load of the fixture is not equal, or
 * the keys are not written in the documented order. */
ZTEST(emv_file, test_round_trip_fixture_visa)
{
	static const char *const order[] = {
		"Device type: EMV\n", "# ISO14443-4A specific data\n", "# EMV specific data\n",
		"\nPPSE FCI: 6F 23 84 0E", "\nApplication AID: A0 00 00 00 03 10 10\n",
		"\nApplication FCI: 6F 14", "\nGPO Data: 83 00\n",
		"\nGPO Response: 80 06 00 00 08 01 01 00\n", "\nRecord Count: 1\n",
		"\nRecord 0 SFI: 1\n", "\nRecord 0 Number: 1\n", "\nRecord 0: 70 1C 5A 08"};
	const char *t = NULL;
	size_t len = 0U;
	const char *at;

	zassert_ok(emv_test_load_fixture("emv_visa", &a));
	zassert_ok(emv_test_save(&a, &t, &len, NULL));
	at = t;
	for (size_t i = 0U; i < ARRAY_SIZE(order); i++) {
		const char *p = strstr(at, order[i]);

		zassert_not_null(p, "'%s' missing or out of order in:\n%s", order[i], t);
		at = p;
	}
	(void)memcpy(text, t, len);
	zassert_ok(emv_test_load(text, len, &b));
	zassert_true(emv_is_equal(&a, &b));
	zassert_equal(b.pan_len, a.pan_len);
}

/* @p n bytes of one primitive TLV, DF01 81 (n - 4) <seed, seed + 1, ...>. */
static void tlv_fill(uint8_t *b, size_t n, uint8_t seed)
{
	b[0] = 0xDFU;
	b[1] = 0x01U;
	b[2] = 0x81U;
	b[3] = (uint8_t)(n - 4U);
	for (size_t i = 4U; i < n; i++) {
		b[i] = (uint8_t)(seed + i);
	}
}

static void make_max(struct emv_data *d)
{
	emv_reset(d);
	d->iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99},
		.uid_len = 10U,
		.atqa = {0x44, 0x00},
		.sak = 0x20U};
	d->iso14443_4a.ats[0] = ISO14443_4A_ATS_MAX;
	d->iso14443_4a.ats[1] = 0x78U;
	d->iso14443_4a.ats[2] = 0x80U;
	d->iso14443_4a.ats[3] = 0x70U;
	d->iso14443_4a.ats[4] = 0x02U;
	for (uint8_t i = 5U; i < ISO14443_4A_ATS_MAX; i++) {
		d->iso14443_4a.ats[i] = i;
	}
	d->iso14443_4a.ats_len = ISO14443_4A_ATS_MAX;
	/* Well-formed TLV at the ceilings (a value that does not walk is refused,
	 * fail closed): one primitive DF01 81 L filling each field.
	 */
	tlv_fill(d->ppse_fci, EMV_FCI_MAX, 1U);
	tlv_fill(d->app_fci, EMV_FCI_MAX, 2U);
	d->ppse_len = EMV_FCI_MAX;
	d->app_fci_len = EMV_FCI_MAX;
	(void)memset(d->aid, 0xA5, EMV_AID_MAX);
	d->aid_len = EMV_AID_MAX;
	d->gpo_data[0] = 0x83U;
	d->gpo_data[1] = EMV_PDOL_MAX;
	d->gpo_data_len = EMV_PDOL_MAX + 2U;
	/* 64 B of format 2 that stores as is: 77 3E { 82 02 AIP, 94 10 <4 AFL
	 * entries>, 5F30 25 <37 B> } (the rebuild rule rebuilds a format 1
	 * with more AFL than the model keeps, so format 1 cannot fill 64 B) */
	{
		size_t i = 0U;

		d->gpo_rsp[i++] = 0x77U;
		d->gpo_rsp[i++] = EMV_GPO_MAX - 2U;
		d->gpo_rsp[i++] = 0x82U;
		d->gpo_rsp[i++] = 0x02U;
		d->gpo_rsp[i++] = 0x19U;
		d->gpo_rsp[i++] = 0x80U;
		d->gpo_rsp[i++] = 0x94U;
		d->gpo_rsp[i++] = EMV_AFL_MAX;
		for (uint32_t e = 0U; e < (EMV_AFL_MAX / 4U); e++) {
			d->afl_data[(4U * e)] = 0x08U;
			d->afl_data[(4U * e) + 1U] = 0x01U;
			d->afl_data[(4U * e) + 2U] = 0x10U;
			d->afl_data[(4U * e) + 3U] = 0x00U;
		}
		(void)memcpy(&d->gpo_rsp[i], d->afl_data, EMV_AFL_MAX);
		i += EMV_AFL_MAX;
		d->gpo_rsp[i++] = 0x5FU;
		d->gpo_rsp[i++] = 0x30U;
		d->gpo_rsp[i] = (uint8_t)(EMV_GPO_MAX - i - 1U);
		i++;
		(void)memset(&d->gpo_rsp[i], 0x20, EMV_GPO_MAX - i);
		d->gpo_rsp_len = EMV_GPO_MAX;
	}
	d->aip[0] = 0x19U;
	d->aip[1] = 0x80U;
	d->afl_len = EMV_AFL_MAX;
	d->record_count = CONFIG_MIMC_EMV_MAX_RECORDS;
	d->records_cut = true; /* its line is part of the longest text */
	for (uint32_t r = 0U; r < CONFIG_MIMC_EMV_MAX_RECORDS; r++) {
		d->record[r].sfi = 30U;
		d->record[r].number = 255U;
		d->record[r].len = CONFIG_MIMC_EMV_RECORD_MAX;
		tlv_fill(d->record[r].data, CONFIG_MIMC_EMV_RECORD_MAX, (uint8_t)(r + 3U));
	}
}

/* fails if FCIs and records over 255 B of text do not stream back
 * equal through emv_load_hex_begin/_end, a part is over 255 B, or the text
 * passes EMV_FILE_TEXT_MAX. */
ZTEST(emv_file, test_round_trip_long_lines_stream)
{
	const char *t = NULL;
	size_t len = 0U;
	size_t longest = 0U;

	make_max(&a);
	zassert_ok(emv_test_save(&a, &t, &len, &longest));
	TC_PRINT("max text %u B (EMV_FILE_TEXT_MAX %u), longest line %u B\n",
		 (unsigned int)len, (unsigned int)EMV_FILE_TEXT_MAX, (unsigned int)longest);
	zassert_true(longest > MIMC_DEVICE_LINE_MAX, "nothing streamed");
	zassert_true(len <= EMV_FILE_TEXT_MAX);
	(void)memcpy(text, t, len);
	zassert_ok(emv_test_load(text, len, &b));
	zassert_true(emv_is_equal(&a, &b));
}

/* Fails if the "Records cut short" key is written for a whole read, is not written after the
 * records for a read cut at the ceiling, or does not load back; or a file with it twice or with a
 * value other than 1 loads.
 */
ZTEST(emv_file, test_records_cut_short_key)
{
	const char *t = NULL;
	size_t len = 0U;
	const char *rec;
	const char *cut;

	zassert_ok(emv_test_load_fixture("emv_visa", &a));
	zassert_false(a.records_cut);
	zassert_ok(emv_test_save(&a, &t, &len, NULL));
	zassert_is_null(strstr(t, "Records cut short"), "written for a whole read");
	a.records_cut = true;
	zassert_ok(emv_test_save(&a, &t, &len, NULL));
	rec = strstr(t, "\nRecord 0: ");
	cut = strstr(t, "\nRecords cut short: 1\n");
	zassert_not_null(cut);
	zassert_true((rec != NULL) && (cut > rec), "the key comes after the records");
	(void)memcpy(text, t, len);
	zassert_ok(emv_test_load(text, len, &b));
	zassert_true(b.records_cut);
	zassert_true(emv_is_equal(&a, &b));

	/* twice */
	(void)memcpy(text, t, len);
	(void)memcpy(&text[len], "Records cut short: 1\n", 22U);
	zassert_equal(emv_test_load(text, len + 22U, &b), -EBADMSG);
	/* a value other than 1 */
	(void)memcpy(text, t, len);
	text[(size_t)(cut - t) + 20U] = '2';
	zassert_equal(emv_test_load(text, len, &b), -EBADMSG);
}

/* Fails if the head (device header, 3A, 4A at their longest) passes
 * EMV_FILE_HEAD_MAX, or the EMV keys pass the documented 1332 + 51 + 3 x
 * RECORD_MAX per record. */
ZTEST(emv_file, test_file_text_max)
{
	const char *t = NULL;
	size_t len = 0U;
	const char *emv;

	make_max(&a);
	zassert_ok(emv_test_save(&a, &t, &len, NULL));
	emv = strstr(t, "# EMV specific data\n");
	zassert_not_null(emv);
	TC_PRINT("head %u B, EMV keys %u B\n", (unsigned int)(emv - t),
		 (unsigned int)(len - (size_t)(emv - t)));
	zassert_true((size_t)(emv - t) <= EMV_FILE_HEAD_MAX);
	zassert_true((len - (size_t)(emv - t)) <=
		     (1332U + (CONFIG_MIMC_EMV_MAX_RECORDS *
			       (51U + (3U * CONFIG_MIMC_EMV_RECORD_MAX)))));
}

/* Fails if begin does not stream the FCIs and the next record, does
 * not refuse an EMV key that is never long (-EMSGSIZE) or a 3A/4A key, does
 * not skip an unknown key (-ENOENT), accepts a record out of order, or end
 * accepts a value over its field. */
ZTEST(emv_file, test_hex_hook_rules)
{
	struct mimc_file_req req = {0};
	uint8_t *dst = NULL;
	size_t cap = 0U;
	struct mimc_kv_line k;

#define KEY(s) (k = (struct mimc_kv_line){.key = (s), .key_len = sizeof(s) - 1U}, &k)
	emv_reset(&a);
	zassert_ok(emv_load_hex_begin(&a, KEY("PPSE FCI"), &dst, &cap, &req));
	zassert_equal_ptr(dst, a.ppse_fci);
	zassert_equal(cap, EMV_FCI_MAX);
	zassert_equal(emv_load_hex_end(&a, KEY("PPSE FCI"), EMV_FCI_MAX + 1U, &req), -ENOTSUP);
	zassert_equal(emv_load_hex_begin(&a, KEY("Application AID"), &dst, &cap, &req),
		      -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("GPO Data"), &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("GPO Response"), &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("Record Count"), &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("Record 0 SFI"), &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("UID"), &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("T1...Tk"), &dst, &cap, &req), -EMSGSIZE);
	zassert_equal(emv_load_hex_begin(&a, KEY("Application label"), &dst, &cap, &req),
		      -ENOENT);
	/* a record before "Record Count" and its SFI/Number */
	zassert_equal(emv_load_hex_begin(&a, KEY("Record 0"), &dst, &cap, &req), -EBADMSG);
#undef KEY
}

static int load_str(const char *s, struct emv_data *d)
{
	(void)snprintf(text, sizeof(text), "%s", s);
	return emv_test_load(text, strlen(text), d);
}

#define HEAD                                                                                \
	"Version: 4\nUID: 08 B2 C4 D6\nATQA: 04 00\nSAK: 20\nT0: 78\nTA(1): 80\n"           \
	"TB(1): 70\nTC(1): 02\nPPSE FCI: 6F 00\nApplication AID: A0 00 00 00 03 10 10\n"    \
	"Application FCI: 6F 00\nGPO Data: 83 00\n"
#define GPO1 "GPO Response: 80 06 00 00 08 01 01 00\n"

/* Hostile and oversized files. Fails if any is accepted. */
ZTEST(emv_file, test_load_rejects_bad_files)
{
	static const struct {
		const char *text;
		int err;
	} bad[] = {
		{HEAD GPO1 "Record Count: 1\nRecord 0 SFI: 0\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 1\nRecord 0 SFI: 31\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 1\nRecord 0 SFI: 1\nRecord 0 Number: 0\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 1\nRecord 0 Number: 1\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 1\nRecord 1 SFI: 1\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 1\nRecord 0 SFI: 1\nRecord 0 Number: 1\n"
			   "Record 0: 70 00\nRecord 1 SFI: 1\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 2\nRecord 0 SFI: 1\nRecord 0 Number: 1\n"
			   "Record 0: 70 00\n", -EBADMSG},
		{HEAD GPO1 "Record Count: 17\n", -ENOTSUP},
		{HEAD GPO1 "Record 0 SFI: 1\n", -EBADMSG},
		{HEAD "GPO Response: 77 04 9F 36 01 00\nRecord Count: 0\n", -EBADMSG},
		{HEAD "GPO Response: 80 05 00 00 08 01 01\nRecord Count: 0\n", -EBADMSG},
		{HEAD GPO1 GPO1 "Record Count: 0\n", -EBADMSG},
		{"Version: 4\nUID: 08 B2 C4 D6\nATQA: 04 00\nSAK: 20\n"
		 "Application AID: A0 00 00 00 03 10 10\n", -EBADMSG},
		{"Version: 4\nUID: 08 B2 C4 D6\nATQA: 04 00\nSAK: 20\nPPSE FCI: 6F 00\n"
		 "Application AID: 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10\n",
		 -EBADMSG},
		{HEAD GPO1, -EBADMSG}, /* no Record Count */
	};

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		const int r = load_str(bad[i].text, &a);

		zassert_true((r == bad[i].err) || ((bad[i].err == -ENOTSUP) && (r == -ENOTSUP)),
			     "case %u: %d, want %d", (unsigned int)i, r, bad[i].err);
	}
	zassert_ok(load_str(HEAD GPO1 "Record Count: 0\n", &a), "the good base");
}

/* Fail-closed load path. Fails if a hand-edited format-2 GPO response
 * keeps 9F26, 9F4B, 9F10, 9F36 or 9F27, or loses AIP/AFL or another tag. */
ZTEST(emv_file, test_load_strips_cryptogram_tags)
{
	static const uint8_t want[] = {0x77, 0x0E, 0x82, 0x02, 0x19, 0x80, 0x94, 0x04,
				       0x08, 0x01, 0x01, 0x00, 0x5F, 0x34, 0x01, 0x00};
	const uint8_t *v = NULL;
	size_t l = 0U;

	zassert_ok(load_str(HEAD "GPO Response: 77 2F 82 02 19 80 9F 36 02 00 01 94 04 08 01 01 "
				 "00 9F 26 08 11 22 33 44 55 66 77 88 9F 27 01 80 9F 10 07 06 01 "
				 "0A 03 A0 00 00 5F 34 01 00 9F 4B 00\nRecord Count: 0\n",
			    &a));
	zassert_equal(a.gpo_rsp_len, sizeof(want));
	zassert_mem_equal(a.gpo_rsp, want, sizeof(want));
	zassert_mem_equal(a.aip, ((uint8_t[]){0x19, 0x80}), 2U);
	zassert_equal(a.afl_len, 4U);
	for (size_t i = 0U; i < 5U; i++) {
		static const uint16_t crypto[] = {0x9F26U, 0x9F4BU, 0x9F10U, 0x9F36U, 0x9F27U};

		zassert_equal(emv_tlv_find(a.gpo_rsp, a.gpo_rsp_len, crypto[i], &v, &l), -ENOENT,
			      "%04x kept", crypto[i]);
	}
}

/* Fails if a GPO Response line whose kept children
 * pass EMV_GPO_MAX (82, 94, then 5F30 of 52 B, then 5F31) overflows the
 * store (stack canary) or is not stored as format 1. */
ZTEST(emv_file, test_load_gpo_overflow_line_stores_format1)
{
	char *const t = text; /* the suite's text buffer (RAM) */
	static const uint8_t want[] = {0x80, 0x06, 0x19, 0x80, 0x08, 0x01, 0x01, 0x00};
	size_t n;

	n = (size_t)snprintf(t, sizeof(text), "%sGPO Response: 77 45 82 02 19 80 94 04 08 01 01 00 "
				       "5F 30 34",
			     HEAD);
	for (uint32_t i = 0U; i < 0x34U; i++) {
		n += (size_t)snprintf(&t[n], sizeof(text) - n, " AB");
	}
	n += (size_t)snprintf(&t[n], sizeof(text) - n, " 5F 31 01 CD\nRecord Count: 0\n");
	zassert_ok(emv_test_load(t, n, &a));
	zassert_equal(a.gpo_rsp_len, sizeof(want));
	zassert_mem_equal(a.gpo_rsp, want, sizeof(want));
}

/* Fails if a record (short or streamed) or an FCI
 * holding a cryptogram tag at any depth loads: -EBADMSG, the model never
 * holds one.
 */
static bool all_zero(const uint8_t *b, size_t n)
{
	bool z = true;

	for (size_t i = 0U; z && (i < n); i++) {
		z = (b[i] == 0U);
	}
	return z;
}

/* Re-review N2: a rejected line leaves no byte of it in its slot. */
ZTEST(emv_file, test_load_rejects_cryptogram_record_and_fci)
{
	char *const t = text;
	size_t n;

	zassert_equal(load_str(HEAD GPO1 "Record Count: 1\nRecord 0 SFI: 1\nRecord 0 Number: 1\n"
					 "Record 0: 70 06 9F 4B 03 AA BB CC\n",
			       &a),
		      -EBADMSG);
	zassert_true(all_zero(a.record[0].data, CONFIG_MIMC_EMV_RECORD_MAX), "record slot kept");
	zassert_equal(load_str("Version: 4\nUID: 08 B2 C4 D6\nATQA: 04 00\nSAK: 20\n"
			       "PPSE FCI: 6F 0B A5 09 BF 0C 06 61 04 9F 10 01 00\n",
			       &a),
		      -EBADMSG);
	zassert_true(all_zero(a.ppse_fci, EMV_FCI_MAX), "FCI slot kept");
	/* a streamed record (> 255 B of text) with 9F26 at its end */
	n = (size_t)snprintf(t, sizeof(text),
			     "%s%sRecord Count: 1\nRecord 0 SFI: 1\nRecord 0 Number: 1\n"
			     "Record 0: 70 63 DF 01 55",
			     HEAD, GPO1);
	for (uint32_t i = 0U; i < 0x55U; i++) {
		n += (size_t)snprintf(&t[n], sizeof(text) - n, " 00");
	}
	n += (size_t)snprintf(&t[n], sizeof(text) - n, " 9F 26 08 11 22 33 44 55 66 77 88\n");
	zassert_equal(emv_test_load(t, n, &a), -EBADMSG);
	zassert_true(all_zero(a.record[0].data, CONFIG_MIMC_EMV_RECORD_MAX),
		     "streamed record slot kept");
}

ZTEST_SUITE(emv_file, NULL, NULL, NULL, NULL, NULL);
