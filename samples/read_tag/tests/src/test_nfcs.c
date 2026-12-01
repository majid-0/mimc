/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * sample_read_once() on a zephyr-nfc-stack radio: nfc-radio0 is the stack's emulated
 * ST25R3916B or PN7160 (the scenario's overlay), and the tag is a card model of the stack's
 * test support on its antenna (<nfc_stack/test/card_model.h>): a Type 4 tag with one NDEF
 * file, the stack's own Type 4 application. The whole path runs: the sample, the app service,
 * the session runner, the scan and the Type 4 read on the stack, its backend and the chip.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_radio.h>

#include "sample.h"

#define RA  mimc_radio_get(0)
#define CAP 256U

static const struct device *const antenna = DEVICE_DT_GET(DT_ALIAS(nfc_radio0));

static struct nfcs_card_model card;
static struct nfcs_card_model_t4t t4;
static uint8_t file[128];
static char text[CAP];

/* The identity of the test's card: UID 04 A1 B2 C3 D4 E5 F6, ATQA 00 44, SAK 20. */
static const struct nfcs_card_model_a id = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x20,
	.nfcid1 = {0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6},
	.nfcid1_len = 7,
	.fwi = 8,
};

/* Text "hello" (en) and URI https://example.com: NDEF 1.0, RTD Text 1.0, RTD URI 1.0. */
static const uint8_t two_records[] = {0x91, 0x01, 0x08, 0x54, 0x02, 0x65, 0x6E, 0x68, 0x65, 0x6C,
				      0x6C, 0x6F, 0x51, 0x01, 0x0C, 0x55, 0x04, 0x65, 0x78, 0x61,
				      0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D};

static void place(const uint8_t *msg, size_t n)
{
	(void)memset(file, 0, sizeof(file));
	file[0] = (uint8_t)(n >> 8);
	file[1] = (uint8_t)n;
	(void)memcpy(&file[2], msg, n);
	zassert_ok(nfcs_card_model_t4t_init(&t4, file, sizeof(file), false));
	zassert_ok(nfcs_card_model_init_apdu(&card, &id, nfcs_card_model_t4t_apdu, &t4));
	zassert_ok(nfcs_card_model_place(antenna, &card));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)nfcs_card_model_remove(antenna);
}

ZTEST_SUITE(read_tag_nfcs, NULL, NULL, NULL, after, NULL);

ZTEST(read_tag_nfcs, test_read_prints_text_and_uri_records)
{
	place(two_records, sizeof(two_records));
	zassert_ok(sample_read_once(RA, K_SECONDS(10), text, CAP));
	zassert_str_equal(text, "Tag: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6\n"
				"NDEF message: 28 bytes\n"
				"Record 1: T hello\n"
				"Record 2: U https://example.com\n");
}

/* A Type 4 tag whose NDEF file is empty (NLEN 0): the scan finds it as a Type 4 tag and the sample says there is no message.
 */
ZTEST(read_tag_nfcs, test_read_tag_without_ndef)
{
	place(NULL, 0U);
	zassert_ok(sample_read_once(RA, K_SECONDS(10), text, CAP));
	zassert_str_equal(text, "Tag: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6\nNo NDEF message\n",
			  "printed '%s'", text);
}

ZTEST(read_tag_nfcs, test_read_truncated_ndef_is_refused)
{
	static const uint8_t cut[] = {0xD1, 0x01, 0x20, 0x55, 0x04, 0x61, 0x62, 0x63};

	place(cut, sizeof(cut));
	zassert_equal(sample_read_once(RA, K_SECONDS(10), text, CAP), -EBADMSG);
	zassert_str_equal(text, "Tag: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6\nBad NDEF message\n");
}

ZTEST(read_tag_nfcs, test_empty_antenna_times_out)
{
	zassert_equal(sample_read_once(RA, K_SECONDS(1), text, CAP), -ETIMEDOUT);
	zassert_str_equal(text, "No tag\n");
}

ZTEST(read_tag_nfcs, test_read_second_record_truncated_prints_no_records)
{
	/* A good first record, then a record cut short: nothing of the message is printed. */
	static const uint8_t cut[] = {0x91, 0x01, 0x08, 0x54, 0x02, 0x65, 0x6E,
				      0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x51, 0x01};

	place(cut, sizeof(cut));
	zassert_equal(sample_read_once(RA, K_SECONDS(10), text, CAP), -EBADMSG);
	zassert_str_equal(text, "Tag: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6\nBad NDEF message\n");
}

struct bad_case {
	const char *name;
	uint8_t msg[12];
	size_t len;
};

/* One malformed message each; the walker must refuse every one and print nothing of it. */
static const struct bad_case bad_cases[] = {
	{"no MB on the first record", {0x51, 0x01, 0x02, 0x54, 0x00, 0x41}, 6U},
	{"chunked record", {0xF1, 0x01, 0x02, 0x54, 0x00, 0x41}, 6U},
	{"long record", {0xC1, 0x01, 0x00, 0x58}, 4U},
	{"bytes after the ME record", {0xD1, 0x01, 0x02, 0x54, 0x00, 0x41, 0x00}, 7U},
	{"TNF 7", {0xD7, 0x01, 0x00, 0x58}, 4U},
	{"URI prefix code 0x24", {0xD1, 0x01, 0x02, 0x55, 0x24, 0x41}, 6U},
	{"text language length beyond the payload", {0xD1, 0x01, 0x02, 0x54, 0x05, 0x41}, 6U},
	{"text language length equal to the payload", {0xD1, 0x01, 0x02, 0x54, 0x02, 0x41}, 6U},
	{"missing ID length byte", {0xD9, 0x01, 0x00}, 3U},
	{"second record with MB",
	 {0x91, 0x01, 0x02, 0x54, 0x00, 0x41, 0xD1, 0x01, 0x02, 0x54, 0x00, 0x42}, 12U},
};

ZTEST(read_tag_nfcs, test_read_malformed_is_refused)
{
	for (size_t i = 0U; i < ARRAY_SIZE(bad_cases); i++) {
		const struct bad_case *c = &bad_cases[i];

		place(c->msg, c->len);
		zassert_equal(sample_read_once(RA, K_SECONDS(10), text, CAP), -EBADMSG, "%s",
			      c->name);
		zassert_str_equal(text,
				  "Tag: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6\nBad NDEF message\n",
				  "%s", c->name);
		zassert_ok(nfcs_card_model_remove(antenna));
	}
}

/* An NTAG213 (45 pages) as a Type 2 card model: the header pages, the capability container of
 * page 3, a Lock Control TLV and then the NDEF TLV from page 4, and AUTH0 at its default in
 * page 41.
 */
static const struct nfcs_card_model_a id_ntag = {
	.sens_res = {0x44, 0x00},
	.sel_res = 0x00,
	.nfcid1 = {0x04, 0xAC, 0x6B, 0x72, 0xBA, 0x6C, 0x80},
	.nfcid1_len = 7,
};
static uint8_t ntag_mem[45U * 4U];

static void place_ntag213(const uint8_t *area, size_t n)
{
	static const uint8_t head[16] = {0x04, 0xAC, 0x6B, 0x4B, 0x72, 0xBA, 0x6C, 0x80,
					 0x24, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x12, 0x00};

	(void)memset(ntag_mem, 0, sizeof(ntag_mem));
	(void)memcpy(ntag_mem, head, sizeof(head));
	zassert_true(n <= (sizeof(ntag_mem) - sizeof(head)));
	(void)memcpy(&ntag_mem[sizeof(head)], area, n);
	ntag_mem[41U * 4U] = 0x04U;
	ntag_mem[(41U * 4U) + 3U] = 0xFFU;
	zassert_ok(nfcs_card_model_init_t2t(&card, &id_ntag, ntag_mem, sizeof(ntag_mem), false));
	zassert_ok(nfcs_card_model_place(antenna, &card));
}

/* A Lock Control TLV, then the NDEF TLV of the 28-byte message of the Type 4 case above,
 * then the terminator, as a factory-formatted NTAG213 lays them out from page 4.
 */
static const uint8_t ntag_area[] = {
	0x01, 0x03, 0xA0, 0x0C, 0x34, 0x03, 0x1C, 0x91, 0x01, 0x08, 0x54, 0x02,
	0x65, 0x6E, 0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x51, 0x01, 0x0C, 0x55, 0x04,
	0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D, 0xFE,
};

ZTEST(read_tag_nfcs, test_read_ntag213_prints_its_records)
{
	place_ntag213(ntag_area, sizeof(ntag_area));
	zassert_ok(sample_read_once(RA, K_SECONDS(10), text, CAP));
	zassert_str_equal(text, "Tag: NTAG/Ultralight UID 04 AC 6B 72 BA 6C 80\n"
				"NDEF message: 28 bytes\n"
				"Record 1: T hello\n"
				"Record 2: U https://example.com\n",
			  "printed '%s'", text);
}

/* The bench tag's shape (sitting 11): an NTAG213 holding a 131-byte message of three short
 * records, after the factory Lock Control TLV. The payloads are made up here.
 */
#define BIG_U_LEN  59U /* URI text after the prefix code */
#define BIG_T1_LEN 30U
#define BIG_T2_LEN 23U
#define BIG_MSG_LEN (12U + (1U + BIG_U_LEN) + (3U + BIG_T1_LEN) + (3U + BIG_T2_LEN))

BUILD_ASSERT(BIG_MSG_LEN == 131U, "the bench message is 131 bytes");

static size_t big_record(uint8_t *out, uint8_t flags, char type, const char *pre, size_t pre_len,
			 char fill, size_t n)
{
	size_t k = 0U;

	out[k++] = flags;
	out[k++] = 0x01U;
	out[k++] = (uint8_t)(pre_len + n);
	out[k++] = (uint8_t)type;
	(void)memcpy(&out[k], pre, pre_len);
	k += pre_len;
	(void)memset(&out[k], fill, n);
	return k + n;
}

ZTEST(read_tag_nfcs, test_read_ntag213_prints_the_message_length)
{
	static uint8_t area[5U + 2U + BIG_MSG_LEN + 1U];
	static char want[512];
	static char big_text[512];
	size_t k = 0U;
	int w;

	area[k++] = 0x01U; /* Lock Control TLV */
	area[k++] = 0x03U;
	area[k++] = 0xA0U;
	area[k++] = 0x0CU;
	area[k++] = 0x34U;
	area[k++] = 0x03U; /* NDEF Message TLV, 1-byte length */
	area[k++] = (uint8_t)BIG_MSG_LEN;
	k += big_record(&area[k], 0x91U, 'U', "\x04", 1U, 'u', BIG_U_LEN);
	k += big_record(&area[k], 0x11U, 'T', "\x02" "en", 3U, 's', BIG_T1_LEN);
	k += big_record(&area[k], 0x51U, 'T', "\x02" "en", 3U, 't', BIG_T2_LEN);
	zassert_equal(k, 7U + BIG_MSG_LEN);
	area[k++] = 0xFEU;
	place_ntag213(area, k);
	zassert_ok(sample_read_once(RA, K_SECONDS(10), big_text, sizeof(big_text)));
	w = snprintf(want, sizeof(want),
		     "Tag: NTAG/Ultralight UID 04 AC 6B 72 BA 6C 80\n"
		     "NDEF message: 131 bytes\n"
		     "Record 1: U https://%.*s\n"
		     "Record 2: T %.*s\n"
		     "Record 3: T %.*s\n",
		     (int)BIG_U_LEN, (const char *)&area[7U + 5U], (int)BIG_T1_LEN,
		     (const char *)&area[7U + 4U + 1U + BIG_U_LEN + 4U + 3U], (int)BIG_T2_LEN,
		     (const char *)&area[7U + 4U + 1U + BIG_U_LEN + 4U + 3U + BIG_T1_LEN + 4U + 3U]);
	zassert_true((w > 0) && ((size_t)w < sizeof(want)));
	zassert_str_equal(big_text, want);
}
