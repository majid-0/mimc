/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* DESFire ".nfc" keys (P4-12: Flipper mf_desfire_i.c:9-54): the fixtures
 * load, save to the same text (comments aside) and reload equal; the legacy
 * one-line ATS loads equal; long lines (a 100 B "File 1", "Application IDs")
 * stream through the hooks in parts.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "isodep_fixtures.h"
#include "session.h"
#include "protocols/mf_desfire/mf_desfire_file.h"

#define STRIP_MAX 2048U

/* Load @p name, save, compare with the fixture from "ATQA" on (the device
 * writes the header and UID), reload the saved text: equal. */
static void roundtrip(const char *name)
{
	const struct isodep_fixture *fx = isodep_fixture_get(name);
	const char *uid;
	size_t hn;

	zassert_not_null(fx);
	zassert_ok(load_text(fx->text, fx->len, &model_a), "%s", name);
	/* the device writes the header up to UID; the protocol the rest */
	uid = strstr(fx->text, "UID:");
	zassert_not_null(uid);
	hn = (size_t)(strchr(uid, '\n') - fx->text) + 1U;
	zassert_ok(save_text(&model_a, fx->text, hn), "%s", name);
	zassert_true(same_text(fx->text, fx->len, saved_text, saved_len, "ATQA:"), "%s", name);
	zassert_ok(load_text(saved_text, saved_len, &model_b), "%s reload", name);
	zassert_true(mf_desfire_is_equal(&model_a, &model_b), "%s", name);
}

/* Fails if the EV1 sample does not load into the expected model, or if
 * save does not write the fixture's keys back in the Flipper Zero firmware's order. */
ZTEST(nfcs_desfire_file, test_ev1_sample_roundtrip)
{
	static const uint8_t version[28] = {
		0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01,
		0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24};

	roundtrip("desfire_ev1_sample");
	zassert_mem_equal(model_a.version, version, sizeof(version));
	zassert_true(model_a.has_free_memory);
	zassert_equal(model_a.free_memory, 7520U);
	zassert_true(model_a.master.free_directory_list);
	zassert_true(model_a.master.key_changeable);
	zassert_true(model_a.master.config_changeable);
	zassert_false(model_a.master.free_create_delete);
	zassert_equal(model_a.master.max_keys, 1U);
	zassert_equal(model_a.app_count, 1U);
	zassert_mem_equal(model_a.app_ids[0], ((const uint8_t[]){1, 2, 3}), 3U);
	zassert_mem_equal(model_a.app[0].id, ((const uint8_t[]){1, 2, 3}), 3U);
	zassert_equal(model_a.app[0].file_count, 1U);
	zassert_equal(model_a.app[0].file[0].id, 1U);
	zassert_equal(model_a.app[0].file[0].access_rights_len, 1U);
	zassert_equal(model_a.app[0].file[0].access_rights[0], 0xEEEEU);
	zassert_equal(model_a.app[0].file[0].size, 15U);
	zassert_equal(model_a.app[0].file[0].data_len, 15U);
	zassert_mem_equal(model_a.app[0].file[0].data, "HELLO DESFIRE!!", 15U);
	zassert_equal(model_a.iso14443_4a.ats_len, 6U);
}

/* Fails if the legacy one-line "ATS" fixture does not load equal to the
 * rewritten Flipper-keys fixture (P4-9). */
ZTEST(nfcs_desfire_file, test_legacy_ats_loads_equal)
{
	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	zassert_ok(load_fixture("desfire_ev1_legacy_ats", &model_b));
	zassert_true(mf_desfire_is_equal(&model_a, &model_b));
}

/* Fails if the 2-app fixture (standard, value and record files, lowercase
 * Flipper app prefixes, an app "Flags" line, no "Free Memory") does not round
 * trip, or if its 300-character "File 1" line is not saved in parts. */
ZTEST(nfcs_desfire_file, test_2app_roundtrip_long_line_in_parts)
{
	roundtrip("desfire_2app");
	zassert_true(saved_max_parts >= 2U, "the 100 B file line came in %u parts",
		     saved_max_parts);
	zassert_false(model_a.has_free_memory);
	zassert_equal(model_a.app_count, 2U);
	zassert_equal(model_a.app[0].ks.flags, 0x08U);
	zassert_equal(model_a.app[0].file_count, 2U);
	zassert_equal(model_a.app[0].file[0].data_len, 100U);
	zassert_equal(model_a.app[0].file[0].data[99], (uint8_t)((99U * 7U) + 3U));
	zassert_equal(model_a.app[0].file[1].type, 2U);
	zassert_equal(model_a.app[0].file[1].hi_limit, 1000);
	zassert_equal(model_a.app[0].file[1].data_len, 4U);
	zassert_equal(model_a.app[1].file[0].type, 3U);
	zassert_equal(model_a.app[1].file[0].rec_size, 16U);
	zassert_equal(model_a.app[1].file[0].rec_max, 4U);
	zassert_equal(model_a.app[1].file[0].rec_cur, 2U);
	zassert_equal(model_a.app[1].file[0].data_len, 32U);
	zassert_equal(model_a.app[1].file_count, 2U);
	zassert_equal(model_a.app[1].file[1].access_rights[0], 0x000EU); /* "0E 00" */
	zassert_equal(model_a.app[1].file[1].data_len, 0U);
	/* Flags is always written, as Flipper does */
	zassert_not_null(strstr(saved_text, "\nPICC Flags: 00\n"));
	zassert_not_null(strstr(saved_text, "\nApplication 0a0b0c Flags: 00\n"));
}

/* A minimal card around a file section given by the test. */
static const char head[] = "Filetype: Flipper NFC device\nVersion: 4\nDevice type: Mifare DESFire\n"
			   "UID: 04 01 02 03 04 05 06\nATQA: 03 44\nSAK: 20\n"
			   "PICC Version: 04 01 01 00 18 05 01 04 01 01 00 18 05 01 04 01 02 03 "
			   "04 05 06 00 00 00 00 00 01 24\n"
			   "PICC Change Key ID: 00\nPICC Config Changeable: true\n"
			   "PICC Free Create Delete: false\nPICC Free Directory List: true\n"
			   "PICC Key Changeable: true\nPICC Max Keys: 00\n";

static char text[STRIP_MAX];

static int load_with(const char *tail)
{
	const size_t h = strlen(head);
	const size_t t = strlen(tail);

	zassert_true((h + t) < sizeof(text));
	(void)memcpy(text, head, h);
	(void)memcpy(&text[h], tail, t);
	return load_text(text, h + t, &model_a);
}

/* Appends "Application 010203 File 1: " and @p n bytes. */
static const char *file_line(size_t n)
{
	static char s[1024];
	size_t o = 0U;
	static const char k[] = "Application 010203 File 1:";

	(void)memcpy(s, k, sizeof(k) - 1U);
	o = sizeof(k) - 1U;
	for (size_t i = 0U; i < n; i++) {
		s[o++] = ' ';
		s[o++] = 'A';
		s[o++] = '5';
	}
	s[o++] = '\n';
	s[o] = '\0';
	return s;
}

static char tail[2048];

static const char *app_tail(size_t file_bytes)
{
	static const char app[] = "Application Count: 1\nApplication IDs: 01 02 03\n"
				  "Application 010203 Change Key ID: 00\n"
				  "Application 010203 Config Changeable: true\n"
				  "Application 010203 Free Create Delete: false\n"
				  "Application 010203 Free Directory List: true\n"
				  "Application 010203 Key Changeable: true\n"
				  "Application 010203 Max Keys: 00\n"
				  "Application 010203 File IDs: 01\n"
				  "Application 010203 File 1 Type: 00\n"
				  "Application 010203 File 1 Communication Settings: 00\n"
				  "Application 010203 File 1 Access Rights: EE EE\n"
				  "Application 010203 File 1 Size: 8192\n";

	(void)strcpy(tail, app);
	(void)strcat(tail, file_line(file_bytes));
	return tail;
}

/* Fails if a file line exactly FILE_MAX long does not load whole, or if a
 * longer one is not skipped and counted (file kept, data_len 0, one
 * files_skipped).
 */
ZTEST(nfcs_desfire_file, test_file_over_file_max_skipped_counted)
{
	zassert_ok(load_with(app_tail(CONFIG_MIMC_MF_DESFIRE_FILE_MAX)));
	zassert_equal(model_a.app[0].file[0].data_len, CONFIG_MIMC_MF_DESFIRE_FILE_MAX);
	zassert_equal(model_a.files_skipped, 0U);
	zassert_ok(load_with(app_tail(CONFIG_MIMC_MF_DESFIRE_FILE_MAX + 1U)));
	zassert_equal(model_a.app[0].file_count, 1U);
	zassert_equal(model_a.app[0].file[0].data_len, 0U);
	zassert_equal(model_a.app[0].file[0].size, 8192U);
	zassert_equal(model_a.files_skipped, 1U);
}

/* "Application 010203" with one app, File IDs @p ids, then @p rest. */
static int load_app(const char *ids, const char *rest)
{
	static char t[2048];

	(void)snprintk(t, sizeof(t),
		       "Application Count: 1\nApplication IDs: 01 02 03\n"
		       "Application 010203 Max Keys: 00\n%s%s",
		       ids, rest);
	return load_with(t);
}

#define F_SETTINGS(n)                                                                        \
	"Application 010203 File " #n " Type: 00\n"                                          \
	"Application 010203 File " #n " Communication Settings: 00\n"                        \
	"Application 010203 File " #n " Access Rights: EE EE\n"                              \
	"Application 010203 File " #n " Size: 2\n"                                           \
	"Application 010203 File " #n ": 0" #n " 0" #n "\n"

/* Fails if the keys of a file past MAX_FILES (settings and data) are not
 * consumed and dropped with the file counted, or if the kept files are not
 * loaded.
 */
ZTEST(nfcs_desfire_file, test_files_over_max_consumed)
{
	BUILD_ASSERT(CONFIG_MIMC_MF_DESFIRE_MAX_FILES == 2, "three files, two kept");
	zassert_ok(load_app("Application 010203 File IDs: 01 02 03\n",
			    F_SETTINGS(1) F_SETTINGS(2) F_SETTINGS(3)));
	zassert_equal(model_a.app[0].file_count, 2U);
	zassert_equal(model_a.app[0].file[1].id, 2U);
	zassert_equal(model_a.app[0].file[1].data_len, 2U);
	zassert_equal(model_a.app[0].file[1].data[0], 0x02U);
	zassert_equal(model_a.files_skipped, 1U);
}

/* Fails if a file key before "File IDs", or a file not in "File IDs", loads. */
ZTEST(nfcs_desfire_file, test_file_key_before_file_ids_ebadmsg)
{
	zassert_equal(load_app("", F_SETTINGS(1) "Application 010203 File IDs: 01\n"), -EBADMSG);
	zassert_equal(load_app("Application 010203 File IDs: 01\n", F_SETTINGS(1) F_SETTINGS(2)),
		      -EBADMSG);
}

/* Fails if a kept file without its settings block (no "Access Rights":
 * Flipper requires it) passes load_check.
 */
ZTEST(nfcs_desfire_file, test_file_without_settings_refused)
{
	zassert_equal(load_app("Application 010203 File IDs: 01\n", ""), -EBADMSG);
	zassert_equal(load_app("Application 010203 File IDs: 01\n",
			       "Application 010203 File 1 Type: 00\n"
			       "Application 010203 File 1 Size: 2\n"),
		      -EBADMSG);
	zassert_ok(load_app("Application 010203 File IDs: 01\n", F_SETTINGS(1)));
}

/* Fails if a transaction MAC file with an LRP key option (2-byte counter
 * limit) and a limit over 0xFFFF loads (the card's settings cannot carry it),
 * or if the AES option (4-byte limit) refuses it.
 */
ZTEST(nfcs_desfire_file, test_tmac_lrp_limit_over_16_bit_refused)
{
	static const char lrp[] = "Application 010203 File 1 Type: 05\n"
				  "Application 010203 File 1 Communication Settings: 00\n"
				  "Application 010203 File 1 Access Rights: EE EE\n"
				  "Application 010203 File 1 Key Option: 00\n"
				  "Application 010203 File 1 Key Version: 00\n"
				  "Application 010203 File 1 Counter Limit: 65536\n";
	static const char aes[] = "Application 010203 File 1 Type: 05\n"
				  "Application 010203 File 1 Communication Settings: 00\n"
				  "Application 010203 File 1 Access Rights: EE EE\n"
				  "Application 010203 File 1 Key Option: 02\n"
				  "Application 010203 File 1 Key Version: 00\n"
				  "Application 010203 File 1 Counter Limit: 65536\n";

	zassert_equal(load_app("Application 010203 File IDs: 01\n", lrp), -EBADMSG);
	zassert_ok(load_app("Application 010203 File IDs: 01\n", aes));
	zassert_equal(model_a.app[0].file[0].tmac_counter_limit, 65536U);
}

/* Fails if a file of a type this build does not know (Flipper writes no
 * type fields for it) does not load and save back.
 */
ZTEST(nfcs_desfire_file, test_unknown_file_type_loads)
{
	zassert_ok(load_app("Application 010203 File IDs: 01\n",
			    "Application 010203 File 1 Type: 07\n"
			    "Application 010203 File 1 Communication Settings: 00\n"
			    "Application 010203 File 1 Access Rights: EE EE\n"));
	zassert_equal(model_a.app[0].file[0].type, 7U);
	zassert_ok(save_text(&model_a, "", 0U));
	zassert_not_null(strstr(saved_text, "Application 010203 File 1 Type: 07\n"));
	zassert_is_null(strstr(saved_text, "File 1 Size"));
}

/* An "Application IDs" line of @p count ids (count x 3 bytes). */
static int load_ids(size_t count)
{
	static char t[2048];
	size_t o = (size_t)snprintk(t, sizeof(t), "Application Count: %u\nApplication IDs:",
				    (unsigned int)count);

	for (size_t i = 0U; i < count; i++) {
		o += (size_t)snprintk(&t[o], sizeof(t) - o, " %02X 00 01", (unsigned int)i);
	}
	(void)snprintk(&t[o], sizeof(t) - o, "\n");
	return load_with(t);
}

/* Fails if the longest "Application IDs" line that is still short (26 ids:
 * 250 B; 255 B cannot hold whole ids) does not load through load_line_req,
 * or the shortest long one (27 ids: 259 B) through the hooks.
 */
ZTEST(nfcs_desfire_file, test_app_ids_line_at_255_short_and_long)
{
	zassert_ok(load_ids(26U));
	zassert_equal(model_a.apps_total, 26U);
	zassert_mem_equal(model_a.app_ids[1], ((const uint8_t[]){1, 0, 1}), 3U);
	zassert_ok(load_ids(27U));
	zassert_equal(model_a.apps_total, 27U);
	zassert_mem_equal(model_a.app_ids[1], ((const uint8_t[]){1, 0, 1}), 3U);
}

/* Fails if apps past MAX_APPS (and their keys, long file lines included)
 * are not consumed and skipped with apps_total kept, or if a long
 * "Application IDs" line (85 ids, 255+ B) does not load.
 */
ZTEST(nfcs_desfire_file, test_apps_over_max_skipped_long_ids_line)
{
	static char t[2048];
	size_t o;
	const size_t count = 85U;

	o = (size_t)snprintk(t, sizeof(t), "Application Count: %u\nApplication IDs:",
			     (unsigned int)count);
	for (size_t i = 0U; i < count; i++) {
		o += (size_t)snprintk(&t[o], sizeof(t) - o, " %02X %02X %02X", (unsigned int)i,
				      0U, 1U);
	}
	o += (size_t)snprintk(&t[o], sizeof(t) - o,
			      "\nApplication 020001 Max Keys: 00\n"
			      "Application 020001 File IDs: 01\n"
			      "Application 020001 File 1 Type: 00\n");
	(void)strcpy(&t[o], &file_line(200U)[0]);
	/* the file line is app 010203's key text: give it app 020001 instead */
	(void)memcpy(&t[o + 12U], "020001", 6U);
	zassert_ok(load_with(t));
	zassert_equal(model_a.app_count, CONFIG_MIMC_MF_DESFIRE_MAX_APPS);
	zassert_equal(model_a.apps_total, count);
	zassert_mem_equal(model_a.app_ids[1], ((const uint8_t[]){1, 0, 1}), 3U);
}

/* Fails if "PICC Version" of other than 28 bytes loads (Flipper MfDesfireVersion). */
ZTEST(nfcs_desfire_file, test_version_28_bytes)
{
	static char t[1024];
	const char *v = strstr(head, "PICC Version:");
	const char *e = strchr(v, '\n');
	const size_t pre = (size_t)(e - head);

	(void)memcpy(t, head, pre);
	(void)strcpy(&t[pre], " 60");
	(void)strcat(t, e);
	zassert_equal(load_text(t, strlen(t), &model_a), -EBADMSG);
}

/* Fails if a card without "Application Count" or a PICC key-settings key
 * loads (the Flipper Zero firmware's loader needs them). */
ZTEST(nfcs_desfire_file, test_required_keys)
{
	static char t[1024];
	const char *k = strstr(head, "PICC Max Keys: 00\n");

	zassert_equal(load_text(head, strlen(head), &model_a), -EBADMSG); /* no Application Count */
	(void)memcpy(t, head, (size_t)(k - head));
	(void)strcpy(&t[k - head], "Application Count: 0\n");
	zassert_equal(load_text(t, strlen(t), &model_a), -EBADMSG); /* no PICC Max Keys */
	zassert_ok(load_with("Application Count: 0\n"));
}

/* The device's lines before the protocol's (Filetype, Version, the device
 * type comment, Device type, the UID comment, a 10-byte UID): an allowance. */
#define DEVICE_HEADER_MAX 320U

/* A card at its longest text: every count at its bound, every flag false,
 * every number at its widest; files of @p type. */
static void worst_case(struct mf_desfire_data *d, uint8_t type)
{
	static const uint8_t ats[ISO14443_4A_ATS_MAX] = {32U, 0x78U, 0x77U, 0x81U, 0x02U};

	mf_desfire_reset(d);
	d->iso14443_4a.iso14443_3a.uid_len = 10U;
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	(void)memcpy(d->iso14443_4a.ats, ats, sizeof(ats));
	d->iso14443_4a.ats_len = ISO14443_4A_ATS_MAX;
	d->has_free_memory = true;
	d->free_memory = UINT32_MAX;
	d->master.change_key_id = 0x0FU;
	d->master.max_keys = 0x0FU;
	d->master.flags = 0x0FU;
	d->app_count = CONFIG_MIMC_MF_DESFIRE_MAX_APPS;
	for (uint8_t i = 0U; i < d->app_count; i++) {
		struct mf_desfire_app *a = &d->app[i];

		a->ks = d->master;
		a->file_count = CONFIG_MIMC_MF_DESFIRE_MAX_FILES;
		for (uint8_t j = 0U; j < a->file_count; j++) {
			struct mf_desfire_file *f = &a->file[j];

			f->id = 255U;
			f->type = type;
			f->comm = 0xFFU;
			f->access_rights_len = MF_DESFIRE_ACCESS_RIGHTS_MAX;
			f->size = UINT32_MAX;
			f->lo_limit = -1;
			f->hi_limit = -1;
			f->limited_credit = -1;
			f->rec_size = UINT32_MAX;
			f->rec_max = UINT32_MAX;
			f->rec_cur = UINT32_MAX;
			f->tmac_counter_limit = UINT32_MAX;
			f->data_len = (type == MF_DESFIRE_FILE_VALUE) ? 4U
								     : CONFIG_MIMC_MF_DESFIRE_FILE_MAX;
		}
	}
}

/* Fails if MF_DESFIRE_FILE_TEXT_MAX (the bound the device and storage size
 * their buffers by) is below the text of a worst-case card with
 * record, value, standard or transaction MAC files. */
ZTEST(nfcs_desfire_file, test_text_max_bounds_worst_case)
{
	static const uint8_t types[] = {MF_DESFIRE_FILE_LINEAR_REC, MF_DESFIRE_FILE_VALUE,
					MF_DESFIRE_FILE_STANDARD, MF_DESFIRE_FILE_TMAC};

	for (size_t i = 0U; i < ARRAY_SIZE(types); i++) {
		size_t n;

		worst_case(&model_a, types[i]);
		n = count_text(&model_a) + DEVICE_HEADER_MAX;
		TC_PRINT("type %u: %u B of %u\n", types[i], (unsigned int)n,
			 (unsigned int)MF_DESFIRE_FILE_TEXT_MAX);
		zassert_true(n <= MF_DESFIRE_FILE_TEXT_MAX, "type %u: %u B", types[i],
			     (unsigned int)n);
	}
}

ZTEST_SUITE(nfcs_desfire_file, NULL, NULL, NULL, NULL, NULL);
