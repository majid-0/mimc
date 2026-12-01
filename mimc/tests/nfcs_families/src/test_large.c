/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The large configuration (boards/large.conf: a 32 KB Type 4 message, an 8 KB DESFire file, 128 KB
 * RAM storage slots), for the cases that need no radio: a card text of the largest size saved
 * through the RAM storage and loaded back equal. The fixtures are built at run time
 * (mimc_ndef_build_text, a generated DESFire model) and never committed.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_ndef_build.h>
#include <mimc/protocols/mf_desfire.h>
#include <mimc/protocols/type4.h>

#include "storage/mimc_storage.h"

#define TEXT_LEN    30000U
#define DF_FILE_LEN 8192U
#define NDEF_LINE   16U /* bytes of one "NDEF Data" line */

BUILD_ASSERT(CONFIG_MIMC_MAX_FRAME == 4096, "the large configuration is the point of this suite");

/* The size of every storage write of a save (write side). */
static struct {
	uint32_t writes;
	size_t max_len;
	size_t total;
} wr;

ssize_t __real_mimc_storage_write(struct mimc_storage_file *f, const uint8_t *buf, size_t len);
ssize_t __wrap_mimc_storage_write(struct mimc_storage_file *f, const uint8_t *buf, size_t len);

ssize_t __wrap_mimc_storage_write(struct mimc_storage_file *f, const uint8_t *buf, size_t len)
{
	wr.writes++;
	wr.total += len;
	if (len > wr.max_len) {
		wr.max_len = len;
	}
	return __real_mimc_storage_write(f, buf, len);
}

static struct type4_data t4_model;
static struct mf_desfire_data df_model;

static char text_buf[TEXT_LEN + 1U];
static uint8_t tlv_buf[TEXT_LEN + 64U];

/* A Type 4 card whose message is a Text record of @p text_len bytes. */
static void t4_make(size_t text_len)
{
	const uint8_t *msg = NULL;
	size_t tlv_n = 0U;
	size_t len = 0U;

	for (size_t i = 0U; i < text_len; i++) {
		text_buf[i] = (char)('a' + (char)(i % 26U));
	}
	text_buf[text_len] = '\0';
	zassert_ok(mimc_ndef_build_text(text_buf, NULL, tlv_buf, sizeof(tlv_buf), &tlv_n));
	zassert_ok(mimc_ndef_tlv_message(tlv_buf, tlv_n, &msg, &len));
	zassert_true(len <= CONFIG_MIMC_TYPE4_NDEF_MAX, "%u B", (unsigned int)len);

	type4_reset(&t4_model);
	(void)memcpy(t4_model.ndef, msg, len);
	t4_model.iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x48, 0x6A, 0x32, 0x33, 0x58, 0x80},
		.uid_len = 7U,
		.atqa = {0x44, 0x03},
		.sak = 0x20U,
	};
	t4_model.iso14443_4a.ats[0] = 0x06U;
	t4_model.iso14443_4a.ats[1] = 0x7CU;
	t4_model.iso14443_4a.ats[2] = 0x77U;
	t4_model.iso14443_4a.ats[3] = 0x71U;
	t4_model.iso14443_4a.ats[4] = 0x02U;
	t4_model.iso14443_4a.ats[5] = 0x80U;
	t4_model.iso14443_4a.ats_len = 6U;
	t4_model.t4t_version = TYPE4_VERSION_DEFAULT;
	t4_model.mle = 0xFFFFU;
	t4_model.mlc = TYPE4_MLC_DEFAULT;
	t4_model.ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
	t4_model.ndef_max_len = TYPE4_NDEF_FILE_MAX;
	t4_model.read_lock = TYPE4_ACCESS_OPEN;
	t4_model.write_lock = TYPE4_ACCESS_OPEN;
	t4_model.ndef_len = (uint16_t)len;
	t4_model.ndef_read = (uint16_t)len;
}

/* A DESFire EV1 with one application holding one standard file of
 * DF_FILE_LEN bytes, free to read. */
static void df_make(void)
{
	static const uint8_t version[MF_DESFIRE_VERSION_SIZE] = {
		0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05, 0x04, 0x01, 0x01,
		0x01, 0x04, 0x18, 0x05, 0x04, 0x11, 0x22, 0x33, 0x44, 0x55,
		0x66, 0xBA, 0x54, 0x4C, 0x41, 0x72, 0x30, 0x21};
	static const struct mf_desfire_key_settings ks = {
		.key_changeable = true,
		.free_directory_list = true,
		.free_create_delete = false,
		.config_changeable = true,
		.change_key_id = 0U,
		.max_keys = 1U,
		.flags = 0U,
	};
	struct mf_desfire_app *app = &df_model.app[0];
	struct mf_desfire_file *f = &app->file[0];

	mf_desfire_reset(&df_model);
	df_model.iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
		.uid_len = 7U,
		.atqa = {0x44, 0x03},
		.sak = 0x20U,
	};
	df_model.iso14443_4a.ats[0] = 0x06U;
	df_model.iso14443_4a.ats[1] = 0x75U;
	df_model.iso14443_4a.ats[2] = 0x77U;
	df_model.iso14443_4a.ats[3] = 0x81U;
	df_model.iso14443_4a.ats[4] = 0x02U;
	df_model.iso14443_4a.ats[5] = 0x80U;
	df_model.iso14443_4a.ats_len = 6U;
	(void)memcpy(df_model.version, version, sizeof(version));
	df_model.master = ks;
	df_model.app_count = 1U;
	df_model.apps_total = 1U;
	df_model.app_ids[0][0] = 0xA1U;
	df_model.app_ids[0][1] = 0xB2U;
	df_model.app_ids[0][2] = 0xC3U;
	(void)memcpy(app->id, df_model.app_ids[0], MF_DESFIRE_APP_ID_SIZE);
	app->ks = ks;
	app->ks.flags = 0x08U;
	app->file_count = 1U;
	f->id = 1U;
	f->type = MF_DESFIRE_FILE_STANDARD;
	f->comm = 0U;
	f->access_rights[0] = 0xEEEEU;
	f->access_rights_len = 1U;
	f->size = DF_FILE_LEN;
	f->data_len = DF_FILE_LEN;
	for (uint32_t i = 0U; i < DF_FILE_LEN; i++) {
		f->data[i] = (uint8_t)((i * 7U) + (i >> 8));
	}
}

struct cat_stat {
	uint32_t lines;    /* lines starting with the key */
	uint32_t total;    /* bytes of the matching line (all parts) */
	uint32_t hex;      /* bytes of that line after its key */
	uint32_t max_part; /* the longest part of any line */
	bool in_match;
};

static int cat_sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct cat_stat *s = ctx;
	static const char key[] = "Application a1b2c3 File 1: ";

	s->max_part = MAX(s->max_part, (uint32_t)len);
	if (!s->in_match && (len >= (sizeof(key) - 1U)) &&
	    (strncmp(part, key, sizeof(key) - 1U) == 0)) {
		s->in_match = true;
		s->lines++;
		s->total = 0U;
		s->hex = 0U;
		s->total += (uint32_t)len;
		s->hex += (uint32_t)len - (uint32_t)(sizeof(key) - 1U);
	} else if (s->in_match) {
		s->total += (uint32_t)len;
		s->hex += (uint32_t)len;
	} else {
		/* another line */
	}
	if (eol) {
		s->in_match = false;
	}
	return 0;
}

static int ndef_sink(void *ctx, const char *part, size_t len, bool eol)
{
	uint32_t *lines = ctx;
	static bool line_start = true;

	if (line_start && (len >= 10U) && (strncmp(part, "NDEF Data:", 10) == 0)) {
		(*lines)++;
	}
	line_start = eol;
	return 0;
}

static struct mimc_card dev_a;
static struct mimc_card dev_b;

/* Fails if a card with a 30 010-byte message does not save through the RAM
 * storage (128 KB slot) as one "NDEF Data" line of 16 bytes per 16 message
 * bytes (1876: 1875 full lines and one of 10 bytes) and load back equal. */
ZTEST(nfcs_large, test_30k_card_save_load_round_trip)
{
	uint32_t lines = 0U;

	t4_make(TEXT_LEN);
	mimc_card_reset(&dev_a);
	dev_a.protocol = MIMC_PROTOCOL_TYPE4;
	dev_a.data.type4 = t4_model;
	zassert_ok(mimc_card_save(&dev_a, "big30k"));
	zassert_ok(mimc_card_cat("big30k", ndef_sink, &lines));
	TC_PRINT("NDEF Data lines: %u\n", lines);
	zassert_equal(lines, DIV_ROUND_UP(t4_model.ndef_len, NDEF_LINE));
	zassert_equal(lines, 1876U);
	zassert_ok(mimc_card_load(&dev_b, "big30k"));
	zassert_equal(mimc_card_protocol(&dev_b), MIMC_PROTOCOL_TYPE4);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "reloaded card differs");
	zassert_equal(dev_b.data.type4.ndef_read, 30010U);
	zassert_mem_equal(dev_b.data.type4.ndef, t4_model.ndef, 30010U);
	zassert_ok(mimc_card_remove("big30k"));
}

/* Fails if an 8192-byte DESFire file does not save as one line of 8192 * 3 - 1
 * hex characters plus its key, written in parts of at most 255 bytes,
 * or does not load back equal. */
ZTEST(nfcs_large, test_desfire_8k_line_save_load_round_trip)
{
	struct cat_stat st = {0};

	df_make();
	mimc_card_reset(&dev_a);
	dev_a.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	dev_a.data.mf_desfire = df_model;
	(void)memset(&wr, 0, sizeof(wr));
	zassert_ok(mimc_card_save(&dev_a, "big8k"));
	zassert_ok(mimc_card_cat("big8k", cat_sink, &st));
	TC_PRINT("save: %u storage writes, longest %u B, %u B in all\n", wr.writes,
		 (unsigned int)wr.max_len, (unsigned int)wr.total);
	zassert_true(wr.max_len <= MIMC_DEVICE_LINE_MAX, "write of %u B", (unsigned int)wr.max_len);
	zassert_true(wr.writes > (DF_FILE_LEN * 3U / MIMC_DEVICE_LINE_MAX), "%u writes", wr.writes);
	zassert_true(wr.total >= st.total, "wrote %u B, cat reads %u B", (unsigned int)wr.total,
		     st.total);
	TC_PRINT("File 1 line: %u B (%u hex characters), longest part %u B\n", st.total, st.hex,
		 st.max_part);
	zassert_equal(st.lines, 1U);
	zassert_equal(st.hex, (DF_FILE_LEN * 3U) - 1U);
	zassert_true(st.max_part <= MIMC_DEVICE_LINE_MAX, "part %u B", st.max_part);
	zassert_ok(mimc_card_load(&dev_b, "big8k"));
	zassert_equal(mimc_card_protocol(&dev_b), MIMC_PROTOCOL_MF_DESFIRE);
	zassert_true(mimc_card_is_equal(&dev_a, &dev_b), "reloaded card differs");
	zassert_equal(dev_b.data.mf_desfire.app[0].file[0].data_len, DF_FILE_LEN);
	zassert_mem_equal(dev_b.data.mf_desfire.app[0].file[0].data, df_model.app[0].file[0].data,
			  DF_FILE_LEN);
	zassert_ok(mimc_card_remove("big8k"));
}

ZTEST_SUITE(nfcs_large, NULL, NULL, NULL, NULL, NULL);
