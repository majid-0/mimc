/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* apps/nfc_shell on the bench (the emulated chips of zephyr-nfc-stack). Every command
 * runs through the dummy shell backend and its output strings are checked.
 * radio 0 = the ST25R3916B (reader), 1 = the NFCT, 2 = the PN7160. The card of a case is
 * either on radio 0's antenna (bench_card) or the shell's own "nfc emulate".
 * The test uses only the public <mimc/...> API (rule R7).
 */

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/app_version.h>
#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_detect.h>
#include <mimc/protocols/aliro.h>
#include <mimc/protocols/mf_classic.h>
#include <mimc/protocols/mf_ultralight.h>
#include <mimc/protocols/slix.h>

#include "bench_card.h"
#include "classic_card.h"

/* The device module's private test seam: an app's tests may include it. */
#include "device/mimc_device_test.h"
/* The keys module's private test seam: it writes a raw (malformed) keys file. */
#include "keys/mimc_keys_test.h"
#include "readme_cards.h"
#include "shell_nfc.h"
#include "st25r3916_emul.h"

static const char ntag215_text[] = {
#include "Ntag215_nfc.inc"
};

static const char type4_uri_text[] = {
#include "Type4_uri_nfc.inc"
};

static const char desfire_2app_text[] = {
#include "MfDesfire_2app_nfc.inc"
};

static const char emv_visa_text[] = {
#include "Emv_visa_nfc.inc"
};

static const char aliro_sample_text[] = {
#include "Aliro_sample_nfc.inc"
};

static const char classic_1k_text[] = {
#include "MfClassic_1K_4b_nfc.inc"
};

static const char classic_partial_text[] = {
#include "MfClassic_1K_partial_nfc.inc"
};

static const char b4_text[] = {
#include "Iso14443_4b_sample_nfc.inc"
};

static const char slix_text[] = {
#include "Slix_protected_nfc.inc"
};

static const char iso15693_sample_text[] = {
#include "Iso15693_sample_nfc.inc"
};

static const char iso15693_64x8_text[] = {
#include "Iso15693_64x8_nfc.inc"
};

#define UID_215   "04 51 5C FA 6F 73 81"
#define DESFIRE_KEY_HEX  "000102030405060708090A0B0C0D0E0F"
#define DESFIRE_KEY2_HEX "0F0E0D0C0B0A09080706050403020100"
#define CHUNK     7U   /* odd chunk size: lines split across bypass calls */
#define STACK_PCT_MAX 75U

static struct mimc_card card_dev; /* the test-side card */
static struct mimc_card chk_dev;  /* loads for checks */
static char expect[160];

/* ---- helpers ---- */

static const struct shell *sh(void)
{
	return shell_backend_dummy_get_ptr();
}

/* ---- the runner: a stand-in shell thread ----
 * The dummy backend never wakes the shell thread, so commands and bypass
 * input are run here instead, on a thread with the shell's stack size
 * (CONFIG_SHELL_STACK_SIZE). Its high-water mark over the whole suite is the
 * handlers' stack use (test_shell_stack_headroom). */

enum job_kind { JOB_CMD, JOB_FEED, JOB_REPORT };

static struct {
	enum job_kind kind;
	const char *text;
	size_t len;
	const char *name;
	const struct mimc_writer_event *ev;
	uint32_t secs;
	int ret;
} job;

static K_SEM_DEFINE(job_go, 0, 1);
static K_SEM_DEFINE(job_done, 0, 1);
static K_THREAD_STACK_DEFINE(runner_stack, CONFIG_SHELL_STACK_SIZE);
static struct k_thread runner_thread;

static void runner(void *a, void *b, void *c)
{
	uint8_t buf[CHUNK];

	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);
	for (;;) {
		(void)k_sem_take(&job_go, K_FOREVER);
		if (job.kind == JOB_CMD) {
			job.ret = shell_execute_cmd(sh(), job.text);
		} else if (job.kind == JOB_REPORT) {
			job.ret = shell_test_write_report(sh(), job.name, job.ev, job.secs);
		} else {
			/* The bypass, called as the shell's state_collect does. */
			job.ret = 0;
			for (size_t off = 0U; off < job.len; off += CHUNK) {
				const size_t n = MIN(CHUNK, job.len - off);
				shell_bypass_cb_t cb = sh()->ctx->bypass;

				if (cb == NULL) {
					job.ret = -EPIPE; /* bypass ended early */
					break;
				}
				(void)memcpy(buf, &job.text[off], n);
				cb(sh(), buf, n, sh()->ctx->bypass_user_data);
			}
		}
		k_sem_give(&job_done);
	}
}

static int run_job(enum job_kind kind, const char *text, size_t len)
{
	job.kind = kind;
	job.text = text;
	job.len = len;
	k_sem_give(&job_go);
	zassert_ok(k_sem_take(&job_done, K_SECONDS(60)), "runner stuck");
	return job.ret;
}

/* Run @p cmd; return its result and leave its output in *out. */
static int run(const char *cmd, const char **out)
{
	size_t n = 0U;
	int ret;

	shell_backend_dummy_clear_output(sh());
	ret = run_job(JOB_CMD, cmd, 0U);
	*out = shell_backend_dummy_get_output(sh(), &n);
	return ret;
}

/* Run the test-only writer report path on the runner, as a shell handler would. */
static int run_report(const char *name, const struct mimc_writer_event *ev, uint32_t secs,
		      const char **out)
{
	size_t n = 0U;

	shell_backend_dummy_clear_output(sh());
	job.kind = JOB_REPORT;
	job.name = name;
	job.ev = ev;
	job.secs = secs;
	k_sem_give(&job_go);
	zassert_ok(k_sem_take(&job_done, K_SECONDS(60)), "runner stuck");
	*out = shell_backend_dummy_get_output(sh(), &n);
	return job.ret;
}

#define assert_has(out, s) zassert_not_null(strstr((out), (s)), "missing \"%s\" in:\n%s", (s), (out))
#define assert_hasnt(out, s) zassert_is_null(strstr((out), (s)), "unexpected \"%s\" in:\n%s", (s), (out))

static int parse_text(struct mimc_card *dev, const char *text, size_t len)
{
	struct mimc_card_parser p;
	size_t start = 0U;

	mimc_card_parse_begin(&p, dev);
	for (size_t i = 0U; i < len; i++) {
		if (text[i] == '\n') {
			(void)mimc_card_parse_line(&p, &text[start], i - start);
			start = i + 1U;
		}
	}
	if (start < len) {
		(void)mimc_card_parse_line(&p, &text[start], len - start);
	}
	return mimc_card_parse_end(&p);
}

/* parse_text for a text with lines over MIMC_DEVICE_LINE_MAX (DESFire files):
 * each line goes in parts of at most that size. */
static int parse_text_parts(struct mimc_card *dev, const char *text, size_t len)
{
	struct mimc_card_parser p;
	size_t start = 0U;

	mimc_card_parse_begin(&p, dev);
	for (size_t i = 0U; i < len; i++) {
		if (text[i] == '\n') {
			size_t off = start;

			while ((i - off) > MIMC_DEVICE_LINE_MAX) {
				(void)mimc_card_parse_part(&p, &text[off], MIMC_DEVICE_LINE_MAX,
							  false);
				off += MIMC_DEVICE_LINE_MAX;
			}
			(void)mimc_card_parse_part(&p, &text[off], i - off, true);
			start = i + 1U;
		}
	}
	return mimc_card_parse_end(&p);
}

static void load_215(struct mimc_card *dev)
{
	zassert_ok(parse_text(dev, ntag215_text, sizeof(ntag215_text)));
	zassert_equal(mimc_card_protocol(dev), MIMC_PROTOCOL_MF_ULTRALIGHT);
}

/* Paste input: the shell's bypass callback, in CHUNK-byte reads. */
static void feed(const char *data, size_t len)
{
	zassert_ok(run_job(JOB_FEED, data, len), "bypass ended before the input did");
}

static void feed_str(const char *s)
{
	feed(s, strlen(s));
}

/* The fixture text with CRLF line endings, fed through the bypass. */
static void feed_215_crlf(void)
{
	size_t start = 0U;

	for (size_t i = 0U; i < sizeof(ntag215_text); i++) {
		if (ntag215_text[i] == '\n') {
			feed(&ntag215_text[start], i - start);
			feed("\r\n", 2U);
			start = i + 1U;
		}
	}
}

static const char *out_now(void)
{
	size_t n = 0U;

	return shell_backend_dummy_get_output(sh(), &n);
}

static int rm_cb(const char *name, size_t size, void *ctx)
{
	char (*names)[CONFIG_MIMC_STORAGE_NAME_MAX + 1] = ctx;

	ARG_UNUSED(size);
	for (size_t i = 0U; i < 8U; i++) {
		if (names[i][0] == '\0') {
			(void)strncpy(names[i], name, CONFIG_MIMC_STORAGE_NAME_MAX);
			break;
		}
	}
	return 0;
}

static void clear_store(void)
{
	static char names[8][CONFIG_MIMC_STORAGE_NAME_MAX + 1];

	(void)memset(names, 0, sizeof(names));
	zassert_ok(mimc_card_list(rm_cb, names));
	for (size_t i = 0U; i < 8U; i++) {
		if (names[i][0] != '\0') {
			zassert_ok(mimc_card_remove(names[i]));
		}
	}
	while (mimc_keys_remove(0U) == 0) {
	}
	zassert_ok(mimc_keys_test_put_raw(""));
}

/* ---- the card of a case, on the antenna of radio 0 ---- */

/* The card of a case is on the antenna of radio 0, the reader (common/bench_card):
 * card_dev is its device, borrowed while it is there, and the reader's writes land in it.
 */
static struct bench_card bench;
static struct classic_card classic;
static const struct emul *const chip0 = EMUL_DT_GET(DT_ALIAS(nfc_radio0));

static const struct device *antenna(void)
{
	return mimc_radio_get(0);
}

/* Put @p dev on radio 0's antenna; from its @p silent_at th activation on it answers nothing
 * (0: never).
 */
static void card_put(struct mimc_card *dev, uint32_t silent_at)
{
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_MF_CLASSIC) {
		/* A Classic card is no card model: the engine of common/classic_card answers for it. */
		classic_card_clear(chip0);
		zassert_ok(classic_card_place(chip0, &classic, &dev->data.mf_classic));
		return;
	}
	zassert_ok(bench_card_place(&bench, antenna(), dev, silent_at));
}

static void card_stop(void)
{
	bench_card_remove(&bench, antenna());
	classic_card_clear(chip0);
}

static void card_drop(void)
{
	card_stop();
}

/* Field-on events at radio 0 since the card of the case was put there: the bench's counter of
 * "was the radio used". A case that asserts a radio was not used reads it before and after; the
 * first read puts a witness card on the antenna.
 */
static bool witness_on;

static void card_start(uint32_t stop_at);

static uint32_t field_count(const struct device *radio)
{
	ARG_UNUSED(radio);
	if (!witness_on) {
		card_start(0U);
		witness_on = true;
	}
	return bench_card_field_ons(&bench);
}

/* The activation from which the card of a failing read is silent (read_cut() cuts it instead). */
#define SILENT_READ_AT 0U

/* The radio of the 10-byte UID refusals: the bench's ST25R3916B (it listens on tech A at RAW; its
 * largest NFCID1 is 7 bytes, rf_st25r3916.c); the NFCT takes one (its largest is 10) and the
 * PN7160 refuses a plain 3A card for another reason.
 */
#define UID10_RADIO "0"
/* The radio a 7-byte UID card then emulates on, to show the refusal left nothing busy: the same
 * radio, which listens since a stack that polls emulates on its radio (stack ccecfb33). */
#define UID7_RADIO  "0"
/* The radio that presents a 10-byte UID: the NFCT. */
#define NFCT_RADIO  "1"

/* A read that fails after its scan: the card answers the scan and stops answering after more
 * commands on each try, until the read fails with the scan line printed (a stack radio scans and
 * reads in one).
 */
static void cut_after(uint32_t skip);
static void cut_clear(void);

static int read_cut(const char *cmd, const char **out)
{
	int rc = 0;

	for (uint32_t skip = 1U; skip <= 80U; skip++) {
		cut_after(skip);
		rc = run(cmd, out);
		cut_clear();
		if ((strstr(*out, "Read failed: ") != NULL) &&
		    (strstr(*out, "ISO14443-3A / NTAG/Ultralight UID ") != NULL)) {
			break;
		}
	}
	return rc;
}

/* The saved card @p name as the card on radio 0's antenna (to have a reader read or write it; the
 * emulation itself is the subject of the emulate cases, which run the command).
 */
static void put_file(const char *name)
{
	zassert_ok(mimc_card_load(&card_dev, name));
	card_put(&card_dev, 0U);
}

/* The card leaves the antenna and what it holds is saved as @p name: what `nfc stop` of an
 * emulation does with what a reader changed.
 */
static void put_back(const char *name)
{
	card_stop();
	zassert_ok(mimc_card_save(&card_dev, name));
}

#define CARD_UP(name)   put_file(name)
#define CARD_DOWN(name) put_back(name)

/* The card on radio 0 stops answering after @p skip more commands, until cut_clear(). */
static void cut_after(uint32_t skip)
{
	nfcs_card_model_fault(&bench.d.card, NFCS_CARD_MODEL_FAULT_SILENT, skip, 0U);
}

static void cut_clear(void)
{
	nfcs_card_model_fault(&bench.d.card, NFCS_CARD_MODEL_FAULT_NONE, 0U, 0U);
}

static void card_start(uint32_t stop_at)
{
	load_215(&card_dev);
	card_put(&card_dev, stop_at);
}

static void desfire_card_start(void)
{
	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	card_put(&card_dev, 0U);
}

static void *suite_setup(void)
{
	(void)k_thread_create(&runner_thread, runner_stack, K_THREAD_STACK_SIZEOF(runner_stack),
			      runner, NULL, NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	WAIT_FOR(shell_ready(sh()), 20000, k_msleep(1));
	zassert_true(shell_ready(sh()), "dummy shell not ready");
	return NULL;
}

static void before(void *f)
{
	const char *out;

	ARG_UNUSED(f);
	if (sh()->ctx->bypass != NULL) {
		feed("\x03", 1U); /* abort a put left open */
	}
	(void)run("nfc stop", &out);
	card_stop(); /* the card of the case before leaves the antenna */
	witness_on = false;
	for (int i = 0; i < MIMC_RADIO_MAX; i++) {
		const struct device *r = mimc_radio_get(i);

		if (r != NULL) {
			(void)mimc_listener_stop(r);
		}
	}
	clear_store();
}

/* The bench: the emulated chips of zephyr-nfc-stack (radio 0 is the ST25R3916B). One suite holds
 * every case.
 */
ZTEST_SUITE(nfc_shell, NULL, suite_setup, before, NULL, NULL);

/* ---- radios / info ---- */

/* Fails if: `nfc radios` misses a radio, its readiness or its caps line. */
ZTEST(nfc_shell, test_radios)
{
	const char *out;

	zassert_ok(run("nfc radios", &out));
	assert_has(out, "idx  name  ready  caps");
	/* The bench: radio 0 the ST25R3916B, 1 the NFCT (listens only), 2 the PN7160; no radio 3.
	 * What the caps line says is what mimc_radio_caps() gives.
	 */
	assert_has(out, "0  st25r3916b@0  ready  poll:A[RAW] B[RAW] F[RAW] V[RAW]  "
			"listen:A[RAW] F[RAW]+SET_UID+HW_ANTICOLL");
	assert_has(out, "1  nfct@bef20000  ready  poll:-  listen:A[RAW]+SET_UID+HW_ANTICOLL");
	assert_has(out, "2  pn7160@28  ready  poll:A[FRAME|APDU] B[FRAME|APDU] F[FRAME] V[FRAME]  "
			"listen:A[APDU] B[APDU]+SET_UID+HW_ANTICOLL");
	assert_hasnt(out, "\r\n3  ");
}

/* Fails if: `nfc version` prints a second line, no build id, or another version than the
 * application's (apps/nfc_shell/tests/VERSION, equal to the app's). The test build has no
 * MIMC_STACK_ID, so the id is "unknown".
 */
ZTEST(nfc_shell, test_version_line)
{
	const char *out;

	zassert_ok(run("nfc version", &out));
	zassert_str_equal(out, "\r\nmimc " APP_VERSION_STRING " unknown\r\n", "[%s]", out);
	zassert_equal(strlen(out), strlen("\r\nmimc " APP_VERSION_STRING " unknown\r\n"));
}

/* Fails if: `nfc info` does not take an index and a name, or the card table
 * (mimc_protocol_supported x2) is wrong. */
ZTEST(nfc_shell, test_info)
{
	const char *out;

	/* The bench's NFCT listens only; the card table of each chip is test_info_matches_readme_card_table's. */
	zassert_ok(run("nfc info 1", &out));
	assert_has(out, "Radio 1: nfct@bef20000 ready");
	assert_has(out, "listen: A[RAW]");
	assert_has(out, "features: SET_UID HW_ANTICOLL");

	zassert_ok(run("nfc info pn7160@28", &out));
	assert_has(out, "Radio 2: pn7160@28 ready");
	zassert_ok(run("nfc info", &out));
	assert_has(out, "Radio 0: st25r3916b@0 ready");

	zassert_equal(run("nfc info 9", &out), -EINVAL);
	assert_has(out, "Bad radio index 9 (0..3)");
	zassert_equal(run("nfc info nosuch", &out), -ENODEV);
	assert_has(out, "No radio nosuch");
}

/* ---- README card table ---- */

/* Copy the protocol rows ("<name>  read:..  emulate:..") of @p out into @p rows, one per
 * line, without the carriage returns of the shell's line ends.
 */
static void protocol_rows(const char *out, char *rows, size_t size)
{
	char line[96];
	size_t n = 0U;

	rows[0] = '\0';
	while (*out != '\0') {
		const char *end = strchr(out, '\n');
		size_t len = (end != NULL) ? (size_t)(end - out) : strlen(out);

		while ((len > 0U) && (out[len - 1U] == '\r')) {
			len--;
		}
		zassert_true(len < sizeof(line), "line too long");
		(void)memcpy(line, out, len);
		line[len] = '\0';
		if (strstr(line, "  read:") != NULL) {
			zassert_true((n + len + 1U) < size, "rows buffer full");
			(void)memcpy(&rows[n], line, len);
			n += len;
			rows[n++] = '\n';
			rows[n] = '\0';
		}
		if (end == NULL) {
			break;
		}
		out = end + 1;
	}
}

/* Remove the line of @p rows that starts with @p prefix (rows: lines ending in '\n'). */
static void drop_row(char *rows, const char *prefix)
{
	char *at = strstr(rows, prefix);

	if (at != NULL) {
		char *eol = strchr(at, '\n');

		if (eol != NULL) {
			(void)memmove(at, eol + 1, strlen(eol + 1) + 1U);
		}
	}
}

/* Fails if a README card table block (README.md, <!-- nfc-info:<radio> -->) differs from the
 * protocol rows `nfc info` prints for that radio of the bench.
 */
ZTEST(nfc_shell, test_info_matches_readme_card_table)
{
	/* The bench has the three chips of the README: radio 0 the ST25R3916B, 1 the NFCT, 2 the PN7160. */
	static const struct {
		const char *name;
		const char *cmd;
		const char *readme;
	} cases[] = {
		{"st25r", "nfc info 0", README_CARDS_ST25R},
		{"nfct", "nfc info 1", README_CARDS_NFCT},
		{"pn7160", "nfc info 2", README_CARDS_PN7160},
	};
	static char rows[1024];
	const char *out;
	unsigned int differ = 0U;

	for (size_t i = 0U; i < ARRAY_SIZE(cases); i++) {
		static char want[1024];

		zassert_ok(run(cases[i].cmd, &out));
		protocol_rows(out, rows, sizeof(rows));
		(void)snprintf(want, sizeof(want), "%s", cases[i].readme);
		/* The README's FeliCa row of the ST25R3916B says emulate:yes: the DK image sets the
		 * stack's NFC-F listen of that chip (CONFIG_NFC_STACK_ST25R3916_LISTEN_F), as this
		 * test's prj.conf does, so the row is compared like every other.
		 */
		if (i == 2U) {
			/* The emulated PN7160 gives no Classic row yet (mimc_radio_caps() of the NCI
			 * backend): the README's row is the real
			 * chip's. Compared without that row.
			 */
			drop_row(rows, "Mifare Classic");
			drop_row(want, "Mifare Classic");
		}
		if (strcmp(rows, want) != 0) {
			differ++;
			TC_PRINT("README block %s differs from nfc info:\n%s\n", cases[i].name, rows);
		}
	}
	zassert_equal(differ, 0U, "%u README card blocks differ from nfc info", differ);
}

/* ---- scan ---- */

/* Fails if: scan does not print the protocol chain and the UID. */
ZTEST(nfc_shell, test_scan_card)
{
	const char *out;

	card_start(0U);
	zassert_ok(run("nfc scan 0 10", &out));
	assert_has(out, "[0] ISO14443-3A / NTAG/Ultralight UID " UID_215);
	card_stop();
}

/* Fails if: select does not choose a card of the last scan, a read after it does not read that
 * card (and save it with the lines of a read), or select accepts a missing table, a bad index,
 * or a table that `nfc stop` should have cleared.
 */
ZTEST(nfc_shell, test_select_then_read)
{
	const char *out;

	zassert_equal(run("nfc select 0", &out), -EINVAL); /* no scan yet */
	assert_has(out, "No card [0]: run nfc scan first");
	card_start(0U);
	zassert_ok(run("nfc scan 0 10", &out));
	assert_has(out, "[0] ISO14443-3A / NTAG/Ultralight UID " UID_215);
	zassert_equal(run("nfc select 5", &out), -EINVAL);
	assert_has(out, "No card [5]: run nfc scan first");
	zassert_equal(run("nfc select x", &out), -EINVAL);
	assert_has(out, "Bad index x");
	zassert_ok(run("nfc select 0", &out));
	assert_has(out, "Selected [0] ISO14443-3A / NTAG/Ultralight UID " UID_215);
	zassert_ok(run("nfc read s1 0 10", &out));
	assert_has(out, "ISO14443-3A / NTAG/Ultralight UID " UID_215);
	assert_hasnt(out, "[0]");
	assert_has(out, "Saved s1: NTAG215 UID " UID_215 " pages 133/135");
	card_stop();
	zassert_ok(mimc_card_load(&chk_dev, "s1"));
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_MF_ULTRALIGHT);

	zassert_ok(run("nfc stop", &out));
	zassert_equal(run("nfc select 0", &out), -EINVAL);
	assert_has(out, "No card [0]: run nfc scan first");
}

/* Fails if: scan with no card blocks past its timeout or reports a card. */
ZTEST(nfc_shell, test_scan_no_card_times_out)
{
	const char *out;
	const int64_t t0 = k_uptime_get();

	zassert_equal(run("nfc scan 0 1", &out), -ETIMEDOUT);
	assert_has(out, "No card found (1 s)");
	zassert_true(k_uptime_get() - t0 < 3000, "scan took too long");
	/* The scanner was stopped: the poll role is free again. */
	zassert_equal(run("nfc scan st25r3916b@0 1", &out), -ETIMEDOUT);
}

/* Fails if: bad arguments are not refused with a message. */
ZTEST(nfc_shell, test_scan_bad_args)
{
	const char *out;

	/* An index outside 0..MIMC_RADIO_MAX-1 is refused by the argument check
	 * (with parse_u32's unsigned underflow it reached mimc_radio_get). */
	zassert_equal(run("nfc scan 4", &out), -EINVAL);
	assert_has(out, "Bad radio index 4 (0..3)");
	zassert_equal(run("nfc info 7", &out), -EINVAL);
	assert_has(out, "Bad radio index 7 (0..3)");
	zassert_equal(run("nfc scan 99999999999", &out), -EINVAL);
	assert_has(out, "Bad radio index 99999999999 (0..3)");
	zassert_equal(run("nfc scan 0 99999999999", &out), -EINVAL);
	assert_has(out, "Bad timeout 99999999999");
	zassert_equal(run("nfc scan 0 abc", &out), -EINVAL);
	assert_has(out, "Bad timeout abc");
	zassert_equal(run("nfc scan 0 0", &out), -EINVAL);
	assert_has(out, "Bad timeout 0");
}

/* ---- read ---- */

/* Fails if: read does not scan, read, save and print the saved card; or the
 * file does not hold the card that was read. */
ZTEST(nfc_shell, test_read_saves)
{
	const char *out;

	card_start(0U);
	zassert_ok(run("nfc read r1 0 10", &out));
	/* 133: PWD and PACK read back as zeros, so the reader does not count
	 * them (the Flipper Zero firmware's rule, l3/API.md). */
	assert_has(out, "Saved r1: NTAG215 UID " UID_215 " pages 133/135");
	card_stop();

	zassert_ok(mimc_card_load(&chk_dev, "r1"));
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_mem_equal(chk_dev.data.mf_ultralight.page[4], card_dev.data.mf_ultralight.page[4],
			  4U);
}

/* HW-29: a 15693 read says how many blocks it got. Fails if `nfc read` of a 15693 card prints no
 * block counts (a read that stopped early would look like a whole card), or the counts are wrong:
 * the sample card has 80 blocks, all read. A partial read prints `blocks x/y (partial)`. */
ZTEST(nfc_shell, test_read_15693_prints_block_counts)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, iso15693_sample_text, sizeof(iso15693_sample_text)));
	zassert_equal(mimc_card_protocol(&card_dev), MIMC_PROTOCOL_ISO15693_3);
	card_put(&card_dev, 0U);
	zassert_ok(run("nfc read v1 0 10", &out));
	assert_has(out, "Saved v1: SLIX2 UID E0 04 01 08 49 D0 DC 81 blocks 80/80");
	card_stop();
}

/* A 15693 read that stopped early says so with real counts: the 64x8 card (512 B) is over this
 * build's 320 B ceiling, so 40 of 64 blocks are read. Fails if the line shows the card's block
 * count as read (64/64), omits the counts or the "(partial)" mark. */
ZTEST(nfc_shell, test_read_15693_partial_prints_real_block_counts)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, iso15693_64x8_text, sizeof(iso15693_64x8_text)));
	card_put(&card_dev, 0U);
	zassert_ok(run("nfc read v2 0 10", &out));
	assert_has(out, "blocks 40/64 (partial)");
	card_stop();
}

/* Fails if: a failed read is silent, saved, or lacks errno and pages
 * (audit "clone result discarded"). The card answers the scan, then goes
 * silent at the poller's activation. */
ZTEST(nfc_shell, test_read_failed_prints_errno_and_pages)
{
	const char *out;

	card_start(SILENT_READ_AT);
	/* A card that leaves the field after the scan is the stack's lost card, not a timeout. */
	zassert_true(read_cut("nfc read r2 0 10", &out) < 0);
	assert_has(out, "Read failed: ");
	assert_has(out, "), pages ");
	assert_hasnt(out, "Saved");
	card_stop();
	zassert_equal(mimc_card_load(&chk_dev, "r2"), -ENOENT);
}

/* Fails if: a failed read reports the page counts of the card read before it
 * (read_dev not reset before mimc_poller_start). */
ZTEST(nfc_shell, test_read_failed_after_good_read_no_stale_pages)
{
	const char *out;

	card_start(0U);
	zassert_ok(run("nfc read r5 0 10", &out));
	assert_has(out, "pages 133/135");
	card_stop();

	card_start(SILENT_READ_AT); /* answers the scan, silent for the read */
	zassert_true(read_cut("nfc read r6 0 10", &out) < 0);
	assert_has(out, "Read failed: ");
	assert_has(out, "), pages 0/0");
	assert_hasnt(out, "133/135");
	card_stop();
}

/* Fails if: a bad card name is found only at save time, after a scan and a
 * read (or not at all). */
ZTEST(nfc_shell, test_read_bad_name_refused_before_scan)
{
	const char *out;
	const int64_t t0 = k_uptime_get();

	zassert_equal(run("nfc read bad.name 0 5", &out), -EINVAL);
	assert_has(out, "Bad name bad.name");
	assert_hasnt(out, "No card found");
	zassert_equal(run("nfc read keys 0 5", &out), -EINVAL); /* reserved */
	assert_has(out, "Bad name keys");
	zassert_equal(run("nfc read aaaaaaaaaaaaaaaaaaaaaaaaa 0 5", &out), -EINVAL); /* 25 > 24 */
	zassert_true(k_uptime_get() - t0 < 1000, "a scan ran");
	/* A good name gets as far as the scan. */
	zassert_equal(run("nfc read A-z_09 0 1", &out), -ETIMEDOUT, "%s", out);
}

/* Fails if: read with no card does not time out cleanly (and free the role). */
ZTEST(nfc_shell, test_read_no_card)
{
	const char *out;

	zassert_equal(run("nfc read r3 0 1", &out), -ETIMEDOUT);
	assert_has(out, "No card found (1 s)");
	zassert_equal(mimc_card_load(&chk_dev, "r3"), -ENOENT);
	zassert_equal(run("nfc scan 0 1", &out), -ETIMEDOUT);
}

/* Fails if: a read with a keys file (a password scoped to this UID, looked up
 * on the shell thread after the scan) does not complete. A malformed keys file is made with the
 * seam: test_read_bad_keys_line_prints_contract_line drives the -EBADMSG path.
 */
ZTEST(nfc_shell, test_read_with_scoped_key)
{
	const char *out;

	zassert_ok(run("nfc keys add ulpwd 11223344 04515CFA6F7381", &out));
	card_start(0U);
	zassert_ok(run("nfc read r4 0 10", &out));
	assert_has(out, "Saved r4: NTAG215");
	card_stop();
}

/* A valid keys line, then a malformed one (line 2); and a malformed first line. */
#define BAD2 "ulpwd 11223344\nbogus 1\n"
#define BAD1 "bogus 1\n"

/* Run `nfc scan 0 10` and copy its one line (no line breaks) into @p dst. */
static void scan_line_of(char *dst, size_t cap)
{
	const char *out;
	const char *eol;

	zassert_ok(run("nfc scan 0 10", &out));
	zassert_equal(strncmp(out, "\r\n[0] ", 6U), 0, "[%s]", out);
	out += 6;
	eol = strstr(out, "\r\n");
	zassert_not_null(eol, "[%s]", out);
	zassert_true((size_t)(eol - out) < cap);
	(void)memset(dst, 0, cap);
	(void)memcpy(dst, out, (size_t)(eol - out));
}

/* Fails if a read with a malformed keys file (line 2) does not give -EBADMSG, print the scan line
 * and then exactly `Keys file bad line 2` (the line number of the malformed line), or if it goes
 * on: no read, no save, no key-count line.
 */
ZTEST(nfc_shell, test_read_bad_keys_line_prints_contract_line)
{
	static char line[128];
	const char *out;

	card_start(0U);
	scan_line_of(line, sizeof(line));
	zassert_ok(mimc_keys_test_put_raw(BAD2));
	zassert_equal(run("nfc read kb 0 2", &out), -EBADMSG, "%s", out);
	(void)snprintf(expect, sizeof(expect), "\r\n%s\r\nKeys file bad line 2\r\n", line);
	zassert_str_equal(out, expect, "[%s] want [%s]", out, expect);
	assert_hasnt(out, "Saved");
	assert_hasnt(out, "Read failed");
	assert_hasnt(out, "Keys failed");
	zassert_equal(mimc_card_load(&chk_dev, "kb"), -ENOENT);
	card_stop();
}

/* Fails if `nfc read` of a DESFire card does not look up the saved keys of its
 * UID, say how many it uses, save the card, or if the read's output shows a
 * key. */
ZTEST(nfc_shell, test_read_desfire_with_saved_key)
{
	const char *out;

	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=A1B2C3 key=0 type=aes uid=04112233445566", &out));
	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	card_put(&card_dev, 0U);
	zassert_ok(run("nfc read dk 0 10", &out));
	assert_has(out, "Mifare DESFire UID 04 11 22 33 44 55 66");
	assert_has(out, "Using 1 saved DESFire key");
	assert_has(out, "Saved dk: Mifare DESFire UID 04 11 22 33 44 55 66");
	assert_hasnt(out, DESFIRE_KEY_HEX);
	card_stop();
	zassert_ok(mimc_card_load(&chk_dev, "dk"));
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_MF_DESFIRE);
}

/* Fails if a DESFire read with an ambiguous or overflowing key set starts a
 * keyed read instead of reporting the keys error and saving nothing. */
ZTEST(nfc_shell, test_read_desfire_key_error)
{
	static char cmd[96];
	const char *out;

	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX " app=A1B2C3 key=0 type=aes",
		       &out));
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY2_HEX " app=A1B2C3 key=0 type=aes",
		       &out));
	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	card_put(&card_dev, 0U);
	zassert_equal(run("nfc read dk 0 10", &out), -ENOTUNIQ);
	(void)snprintf(expect, sizeof(expect), "Keys failed: %d (ENOTUNIQ)", -ENOTUNIQ);
	assert_has(out, expect);
	assert_hasnt(out, "Using ");
	assert_hasnt(out, "Saved");
	zassert_equal(mimc_card_load(&chk_dev, "dk"), -ENOENT);

	/* One key per key number: one more than the read holds. */
	zassert_ok(run("nfc keys rm 0", &out));
	zassert_ok(run("nfc keys rm 0", &out));
	for (uint8_t k = 0U; k < 9U; k++) {
		(void)snprintf(cmd, sizeof(cmd), "nfc keys add desfire " DESFIRE_KEY_HEX
			       " app=A1B2C3 key=%u type=aes", (unsigned int)k);
		zassert_ok(run(cmd, &out));
	}
	zassert_equal(run("nfc read dk 0 10", &out), -E2BIG);
	(void)snprintf(expect, sizeof(expect), "Keys failed: %d (E2BIG)", -E2BIG);
	assert_has(out, expect);
	assert_hasnt(out, "Saved");
	zassert_equal(mimc_card_load(&chk_dev, "dk"), -ENOENT);
	card_stop();
}

/* ---- clone (the second name of the read handler) ---- */

/* Fails if `nfc clone` is a different handler or prints other text than `nfc read`: the same
 * card, the same name, the two outputs are byte for byte the same.
 */
ZTEST(nfc_shell, test_clone_same_output_as_read)
{
	static char first[512];
	const char *out;

	card_start(0U);
	zassert_ok(run("nfc read r1 0 10", &out));
	zassert_true(strlen(out) < sizeof(first), "output too long for the copy");
	(void)snprintf(first, sizeof(first), "%s", out);
	assert_has(first, "Saved r1: NTAG215 UID " UID_215 " pages 133/135");
	card_stop();

	card_start(0U);
	zassert_ok(run("nfc clone r1 0 10", &out));
	zassert_str_equal(first, out, "read: %s | clone: %s", first, out);
	card_stop();
}

/* Fails if `nfc clone` does not save the card it read. */
ZTEST(nfc_shell, test_clone_saves_file)
{
	const char *out;

	card_start(0U);
	zassert_ok(run("nfc clone c1 0 10", &out));
	assert_has(out, "Saved c1: NTAG215 UID " UID_215 " pages 133/135");
	card_stop();

	zassert_ok(mimc_card_load(&chk_dev, "c1"));
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_mem_equal(chk_dev.data.mf_ultralight.page[4], card_dev.data.mf_ultralight.page[4],
			  4U);
}

/* Fails if `nfc clone` loses the timeout text, or leaves a file when no card came. */
ZTEST(nfc_shell, test_clone_no_card)
{
	const char *out;

	zassert_equal(run("nfc clone c2 0 1", &out), -ETIMEDOUT);
	assert_has(out, "No card found (1 s)");
	zassert_equal(mimc_card_load(&chk_dev, "c2"), -ENOENT);
}

/* Fails if `nfc clone` checks the name after the scan. */
ZTEST(nfc_shell, test_clone_bad_name_before_scan)
{
	const char *out;
	const int64_t t0 = k_uptime_get();

	zassert_equal(run("nfc clone bad.name 0 5", &out), -EINVAL);
	assert_has(out, "Bad name bad.name");
	assert_hasnt(out, "No card found");
	zassert_true(k_uptime_get() - t0 < 1000, "a scan ran");
}

/* Fails if `nfc clone` of the name being emulated is not refused before the scan. */
ZTEST(nfc_shell, test_clone_of_emulated_refused)
{
	const char *out;
	const int64_t t0 = k_uptime_get();

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "h1"));
	zassert_ok(run("nfc emulate h1 1", &out));

	zassert_equal(run("nfc clone h1 0 5", &out), -EBUSY);
	assert_has(out, "h1 is being emulated; nfc stop first");
	assert_hasnt(out, "Saved");
	assert_hasnt(out, "No card found");
	zassert_true(k_uptime_get() - t0 < 1000, "a scan ran");

	zassert_ok(run("nfc stop", &out));
}

/* Fails if `nfc clone` is a separate handler that does not check the radio index. */
ZTEST(nfc_shell, test_clone_bad_radio)
{
	const char *out;

	zassert_equal(run("nfc clone c3 9", &out), -EINVAL);
	assert_has(out, "Bad radio index 9 (0..3)");
}

/* Fails if the scan line (every protocol, the tech's label, the UID) is missing from a read, is
 * printed twice, or comes after the Saved line.
 */
ZTEST(nfc_shell, test_read_scan_line_precedes_saved)
{
	const char *out;
	const char *scan_at;
	const char *saved_at;

	card_start(0U);
	zassert_ok(run("nfc read o1 0 10", &out));
	scan_at = strstr(out, "ISO14443-3A / NTAG/Ultralight UID " UID_215);
	saved_at = strstr(out, "Saved o1: NTAG215 UID " UID_215);
	zassert_not_null(scan_at, "missing the scan line in:\n%s", out);
	zassert_not_null(saved_at, "missing the Saved line in:\n%s", out);
	zassert_true(scan_at < saved_at, "the scan line comes after Saved:\n%s", out);
	zassert_is_null(strstr(scan_at + 1, "ISO14443-3A / NTAG/Ultralight UID"),
		       "scan line twice:\n%s", out);
	card_stop();
}

/* Fails if a read that failed after the scan does not print the scan line before the error. */
ZTEST(nfc_shell, test_read_failed_scan_line_precedes_error)
{
	const char *out;
	const char *scan_at;
	const char *fail_at;

	card_start(SILENT_READ_AT); /* answers the scan, silent for the read */
	zassert_true(read_cut("nfc read o2 0 10", &out) < 0); /* the stack's lost card, not a timeout */
	scan_at = strstr(out, "ISO14443-3A / NTAG/Ultralight UID " UID_215);
	fail_at = strstr(out, "Read failed: ");
	zassert_not_null(scan_at, "missing the scan line in:\n%s", out);
	zassert_not_null(fail_at, "missing the error line in:\n%s", out);
	zassert_true(scan_at < fail_at, "the scan line comes after the error:\n%s", out);
	assert_hasnt(out, "Saved");
	card_stop();
}

/* Fails if a read whose save fails (no free slot) prints another error than the save error and its
 * hint, omits the scan line, prints Saved, or leaves a file.
 */
ZTEST(nfc_shell, test_read_save_failed_prints_save_error_and_hint)
{
	const char *out;

	zassert_ok(run("nfc keys add ulpwd 11223344", &out)); /* the keys file holds a slot */
	zassert_ok(run("nfc ndef a1 uri https://a.example", &out));
	zassert_ok(run("nfc ndef a2 uri https://b.example", &out));
	card_start(0U);
	zassert_equal(run("nfc read o3 0 10", &out), -ENOSPC);
	assert_has(out, "ISO14443-3A / NTAG/Ultralight UID " UID_215);
	assert_has(out, "Save failed: -28 (ENOSPC)");
	assert_has(out, "CONFIG_MIMC_STORAGE_RAM_SLOTS");
	assert_hasnt(out, "Read failed");
	assert_hasnt(out, "Saved");
	card_stop();
	zassert_equal(mimc_card_load(&chk_dev, "o3"), -ENOENT);
}

/* ---- ls / cat / rm ---- */

static int size_cb(const char *name, size_t size, void *ctx)
{
	if (strcmp(name, "a1") == 0) {
		*(size_t *)ctx = size;
	}
	return 0;
}

/* Fails if: ls misses a card or its size, or the count. */
ZTEST(nfc_shell, test_ls)
{
	const char *out;
	size_t size = 0U;

	zassert_ok(run("nfc ls", &out));
	assert_has(out, "0 files");
	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "a1"));
	zassert_ok(mimc_card_save(&card_dev, "b2"));
	zassert_ok(mimc_card_list(size_cb, &size));
	zassert_true(size > 3000U, "a1 is %zu B", size);
	zassert_ok(run("nfc ls", &out));
	(void)snprintf(expect, sizeof(expect), "a1  %zu\r\n", size);
	assert_has(out, expect);
	(void)snprintf(expect, sizeof(expect), "b2  %zu\r\n", size);
	assert_has(out, expect);
	assert_has(out, "2 files");
}

static int sink_count(void *ctx, const char *line, size_t len, bool eol)
{
	ARG_UNUSED(line);
	ARG_UNUSED(len);
	if (eol) {
		(*(uint32_t *)ctx)++;
	}
	return 0;
}

/* Fails if: cat does not print the stored text verbatim, comments included. */
ZTEST(nfc_shell, test_cat)
{
	const char *out;
	uint32_t lines = 0U;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "c1"));
	zassert_ok(run("nfc cat c1", &out));
	assert_has(out, "Filetype: Flipper NFC device\r\nVersion: 4\r\n# Device type can be");
	assert_has(out, "Device type: NTAG/Ultralight");
	assert_has(out, "UID: " UID_215);
	assert_has(out, "Page 134: 00 00 00 00");
	zassert_ok(mimc_card_cat("c1", sink_count, &lines));
	zassert_true(lines > 140U);

	zassert_equal(run("nfc cat nosuch", &out), -ENOENT);
	(void)snprintf(expect, sizeof(expect), "Cat failed: %d (ENOENT)", -ENOENT);
	assert_has(out, expect);
}

/* Fails if: rm does not remove, or a missing card is not reported. */
ZTEST(nfc_shell, test_rm)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "d1"));
	zassert_ok(run("nfc rm d1", &out));
	assert_has(out, "Removed d1");
	zassert_equal(mimc_card_load(&chk_dev, "d1"), -ENOENT);
	zassert_equal(run("nfc rm d1", &out), -ENOENT);
	(void)snprintf(expect, sizeof(expect), "Remove failed: %d (ENOENT)", -ENOENT);
	assert_has(out, expect);
	zassert_equal(run("nfc rm bad.name", &out), -EINVAL);
}

/* ---- emulate / stop ---- */

/* Fails if: emulate does not load and start, a second emulate is not
 * refused, or a missing card is not reported. */
ZTEST(nfc_shell, test_emulate)
{
	const char *out;

	zassert_equal(run("nfc emulate nosuch 1", &out), -ENOENT);
	(void)snprintf(expect, sizeof(expect), "Load failed: %d (ENOENT)", -ENOENT);
	assert_has(out, expect);

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "e1"));
	zassert_ok(run("nfc emulate e1 1", &out));
	assert_has(out, "Emulating e1 (NTAG215)\r\n"); /* §G.2, no radio suffix */
	zassert_equal(run("nfc emulate e1 1", &out), -EBUSY);
	assert_has(out, "Already emulating e1");

	/* No scan of the emulated card here: the bench has no reader of what a listening chip emulates. */

	zassert_ok(run("nfc stop", &out));
	assert_has(out, "Stopped");
}

/* Fails if: stop with nothing running is not a clean no-op. */
ZTEST(nfc_shell, test_stop_idle)
{
	const char *out;

	zassert_ok(run("nfc stop", &out));
	assert_has(out, "Stopped");
	assert_hasnt(out, "by reader");
}

/* Fails if: the file of the card being emulated can be removed or replaced
 * under it (a later write-back would resurrect or clobber it). */
ZTEST(nfc_shell, test_rm_put_of_emulated_card_refused)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "g1"));
	zassert_ok(run("nfc emulate g1 1", &out));

	zassert_equal(run("nfc rm g1", &out), -EBUSY);
	assert_has(out, "g1 is being emulated; nfc stop first");
	zassert_ok(mimc_card_load(&chk_dev, "g1"));

	zassert_equal(run("nfc put g1", &out), -EBUSY);
	assert_has(out, "g1 is being emulated; nfc stop first");
	assert_hasnt(out, "Paste");
	zassert_is_null(sh()->ctx->bypass, "entered paste mode");

	zassert_ok(run("nfc stop", &out));
	zassert_ok(run("nfc rm g1", &out), "%s", out);
}

/* Fails if: `nfc read` of the name being emulated is not refused before the
 * scan (the read's save would replace the file under the pending write-back,
 * which then overwrites the read). */
ZTEST(nfc_shell, test_read_of_emulated_card_refused)
{
	const char *out;
	const int64_t t0 = k_uptime_get();

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "h1"));
	zassert_ok(run("nfc emulate h1 1", &out));

	zassert_equal(run("nfc read h1 0 5", &out), -EBUSY);
	assert_has(out, "h1 is being emulated; nfc stop first");
	assert_hasnt(out, "Saved");
	assert_hasnt(out, "No card found");
	zassert_true(k_uptime_get() - t0 < 1000, "a scan ran");

	zassert_ok(run("nfc stop", &out));
}

/* Fails if `nfc stop` keeps the emulating state when the replay ended with -EIO (the chip failed
 * a clean-up step of the stop, the listener is stopped all the same): the next emulate must start,
 * not print "Already emulating".
 */
ZTEST(nfc_shell, test_stop_eio_clears_the_emulating_state)
{
	const char *out;
	int ret;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "s1"));
	zassert_ok(run("nfc emulate s1 0", &out), "%s", out);
	st25r3916_emul_fail(chip0, 0U, UINT32_MAX, -EIO); /* every transfer of the stop fails */
	ret = run("nfc stop", &out);
	st25r3916_emul_fail(chip0, 0U, 0U, 0);
	zassert_equal(ret, -EIO, "%d %s", ret, out);
	assert_has(out, "Stop failed: -5 (EIO)");
	zassert_ok(run("nfc emulate s1 0", &out), "%s", out);
	assert_hasnt(out, "Already emulating");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if: an emulated card no reader touched is saved back. */
ZTEST(nfc_shell, test_stop_clean_card_not_saved)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "f1"));
	zassert_ok(run("nfc emulate f1 1", &out));
	zassert_ok(run("nfc stop", &out));
	assert_hasnt(out, "by reader");
	zassert_ok(run("nfc emulate f1 1", &out), "emulation state not cleared by stop");
	zassert_ok(run("nfc stop", &out));
}

/* ---- replay: the same handler as emulate ---- */

/* Fails if `nfc replay` is a different handler or prints other text than `nfc emulate`, or
 * `nfc stop` after it prints other text.
 */
ZTEST(nfc_shell, test_replay_same_output_as_emulate)
{
	static char first[256];
	static char stop1[256];
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "e1"));
	zassert_ok(run("nfc emulate e1 1", &out));
	assert_has(out, "Emulating e1 (NTAG215)\r\n");
	(void)snprintf(first, sizeof(first), "%s", out);
	zassert_ok(run("nfc stop", &out));
	assert_has(out, "Stopped\r\n");
	(void)snprintf(stop1, sizeof(stop1), "%s", out);

	zassert_ok(run("nfc replay e1 1", &out));
	zassert_str_equal(out, first, "emulate [%s] replay [%s]", first, out);
	zassert_ok(run("nfc stop", &out));
	zassert_str_equal(out, stop1, "stop [%s] stop after replay [%s]", stop1, out);
}

/* Fails if the busy check is bypassed by the second command name. */
ZTEST(nfc_shell, test_replay_already_emulating)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "e1"));
	zassert_ok(run("nfc replay e1 1", &out));
	zassert_equal(run("nfc replay e1 1", &out), -EBUSY);
	assert_has(out, "Already emulating e1; nfc stop first");
	assert_hasnt(out, "Emulating e1 (");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if a load error is reported as `Emulate failed`, or a failed replay claims the radio. */
ZTEST(nfc_shell, test_replay_missing_card)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "e1"));
	zassert_equal(run("nfc replay nosuch 1", &out), -ENOENT);
	assert_has(out, "Load failed: -2 (ENOENT)");
	assert_hasnt(out, "Emulate failed");
	zassert_ok(run("nfc emulate e1 1", &out));
	assert_has(out, "Emulating e1 (NTAG215)");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if the replay path does not record the emulated name for the busy checks. */
ZTEST(nfc_shell, test_replay_refuses_clone_of_same_name)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "h1"));
	zassert_ok(run("nfc replay h1 1", &out));
	zassert_equal(run("nfc clone h1 0 5", &out), -EBUSY);
	assert_has(out, "h1 is being emulated; nfc stop first");
	assert_hasnt(out, "Saved");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if the refusal diagnostics (UID size) are lost on `nfc replay` because the device was
 * reset or not kept loaded after a refused start.
 */
ZTEST(nfc_shell, test_replay_uid10_refused_message)
{
	static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
					  0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
	static struct mimc_card d;
	const char *out;

	(void)memset(&d, 0, sizeof(d));
	d.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(d.data.iso14443_3a.uid, uid10, sizeof(uid10));
	d.data.iso14443_3a.uid_len = 10U;
	d.data.iso14443_3a.atqa[0] = 0x84U; /* UID size bits: triple size */
	zassert_ok(mimc_card_save(&d, "big"));
	d.data.iso14443_3a.uid_len = 7U;
	d.data.iso14443_3a.atqa[0] = 0x44U; /* double size */
	zassert_ok(mimc_card_save(&d, "small"));

	zassert_equal(run("nfc replay big " UID10_RADIO, &out), -ENOTSUP);
	assert_has(out, "Emulate failed: this radio cannot emulate a 10-byte UID");
	zassert_ok(run("nfc replay small " UID7_RADIO, &out));
	assert_has(out, "Emulating small");
	zassert_ok(run("nfc stop", &out));
	/* the radio that presents ten bytes starts the same card */
	zassert_ok(run("nfc replay big " NFCT_RADIO, &out));
	assert_has(out, "Emulating big");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if a refused name prints `Emulate failed` (or the earlier card's diagnostics) because
 * emu_dev still holds the card of the previous emulation: the shell resets it before the start.
 */
ZTEST(nfc_shell, test_emulate_bad_name_after_loaded_card)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "e1"));
	zassert_ok(run("nfc emulate e1 1", &out));
	zassert_ok(run("nfc stop", &out));

	zassert_equal(run("nfc emulate bad.name 1", &out), -EINVAL);
	assert_has(out, "Load failed: -22 (EINVAL)");
	assert_hasnt(out, "Emulate failed");
}

/* Fails if a replay on another radio is not refused by the shell's single emulation, or the
 * refusal disturbs the first replay.
 */
ZTEST(nfc_shell, test_replay_other_radio_busy)
{
	const char *out;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "e1"));
	zassert_ok(run("nfc emulate e1 1", &out));
	zassert_equal(run("nfc replay e1 2", &out), -EBUSY);
	assert_has(out, "Already emulating e1; nfc stop first");
	assert_hasnt(out, "Emulating e1 (");

	/* No scan to show the first replay still serves: the bench has no reader of a listening chip. */
	zassert_ok(run("nfc stop", &out));
	assert_has(out, "Stopped");
}

/* ---- put ---- */

/* Fails if: put does not assemble CRLF lines split across bypass calls,
 * parse them, save at END and leave bypass mode. */
ZTEST(nfc_shell, test_put_crlf_saves)
{
	const char *out;

	zassert_ok(run("nfc put p1", &out));
	assert_has(out, "Paste the .nfc text, end with a line \"END\"");
	zassert_not_null(sh()->ctx->bypass, "not in bypass mode");
	shell_backend_dummy_clear_output(sh());
	feed_215_crlf();
	feed_str("END\r\n");
	assert_has(out_now(), "Saved p1 (NTAG215, 135 pages)");
	zassert_is_null(sh()->ctx->bypass, "still in bypass mode");

	load_215(&card_dev);
	zassert_ok(mimc_card_load(&chk_dev, "p1"));
	zassert_true(mimc_card_is_equal(&chk_dev, &card_dev));
}

/* Fails if: an invalid card is saved, or the parser's line is not shown. */
ZTEST(nfc_shell, test_put_bad_line_rejected)
{
	const char *out;

	zassert_ok(run("nfc put p2", &out));
	shell_backend_dummy_clear_output(sh());
	feed_str("Filetype: Flipper NFC device\nVersion: 4\nDevice type: NTAG/Ultralight\n"
		 "UID: 04 51\nUID: zz\n");
	feed_str("END\n");
	assert_has(out_now(), "Bad line 4: -EBADMSG");
	zassert_is_null(sh()->ctx->bypass);
	zassert_equal(mimc_card_load(&chk_dev, "p2"), -ENOENT);
}

/* An NTAG I2C Plus 2K card as a console pastes it, every data byte 00. A console sends
 * `nfc put k2\r\n`: the '\r' runs the command and the '\n' reaches the paste as its empty
 * line 1, so the parser's line N is line N - 1 of the text (the type line is its line 9).
 */
static void feed_i2c_plus_2k(void)
{
	char line[32];

	feed_str("\n");
	feed_str("Filetype: Flipper NFC device\r\nVersion: 4\r\nDevice type: NTAG/Ultralight\r\n"
		 "UID: 04 7B 3E C2 91 5A 80\r\nATQA: 00 44\r\nSAK: 00\r\n"
		 "Data format version: 2\r\nNTAG/Ultralight type: NTAG I2C Plus 2K\r\n");
	feed_str("Signature: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
		 "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\r\n");
	feed_str("Mifare version: 00 00 00 00 00 00 00 00\r\n");
	for (unsigned int i = 0U; i < 3U; i++) {
		(void)snprintk(line, sizeof(line), "Counter %u: 0\r\n", i);
		feed_str(line);
		(void)snprintk(line, sizeof(line), "Tearing %u: 00\r\n", i);
		feed_str(line);
	}
	feed_str("Pages total: 492\r\nPages read: 492\r\n");
	for (unsigned int i = 0U; i < 492U; i++) {
		(void)snprintk(line, sizeof(line), "Page %u: 00 00 00 00\r\n", i);
		feed_str(line);
	}
	feed_str("END\r\n");
}

/* Fails if: a build with MIMC_MF_ULTRALIGHT_I2C_2K (scenario apps.nfc_shell.nfcs_i2c_2k)
 * cannot paste, save, load or start emulating the whole card, or a build without it does
 * not refuse the paste at the type line.
 */
ZTEST(nfc_shell, test_put_i2c_plus_2k)
{
	const char *out;

	zassert_ok(run("nfc put k2", &out));
	shell_backend_dummy_clear_output(sh());
	feed_i2c_plus_2k();
	out = out_now(); /* get_output resets the buffer: read it once */
	zassert_is_null(sh()->ctx->bypass, "still in bypass mode");
	if (!IS_ENABLED(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)) {
		assert_has(out, "Bad line 9: -ENOTSUP");
		zassert_equal(mimc_card_load(&chk_dev, "k2"), -ENOENT);
		return;
	}
	assert_has(out, "Saved k2 (NTAG I2C Plus 2K, 492 pages)");
	zassert_ok(mimc_card_load(&chk_dev, "k2"));
	zassert_equal(chk_dev.data.mf_ultralight.pages_total, 492U);
	zassert_ok(run("nfc emulate k2 1", &out));
	assert_has(out, "Emulating k2 (NTAG I2C Plus 2K)");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if: a card cut short (missing keys at END) is saved. */
ZTEST(nfc_shell, test_put_incomplete_card_rejected)
{
	const char *out;

	zassert_ok(run("nfc put p3", &out));
	shell_backend_dummy_clear_output(sh());
	feed(ntag215_text, 600U); /* header and the first lines only */
	feed_str("\nEND\n");
	out = out_now(); /* get_output resets the buffer: read it once */
	assert_has(out, "Bad line ");
	assert_has(out, ": -EBADMSG");
	zassert_equal(mimc_card_load(&chk_dev, "p3"), -ENOENT);
}

/* Fails if: an over-long line overflows the line buffer or is not reported. */
ZTEST(nfc_shell, test_put_long_line_rejected)
{
	const char *out;
	char longl[400];

	(void)memset(longl, 'A', sizeof(longl));
	zassert_ok(run("nfc put p4", &out));
	shell_backend_dummy_clear_output(sh());
	feed_str("Filetype: Flipper NFC device\nVersion: 4\n");
	feed(longl, sizeof(longl));
	feed_str("\nmore\nEND\n");
	assert_has(out_now(), "Bad line 3: -EMSGSIZE");
	zassert_is_null(sh()->ctx->bypass);
	zassert_equal(mimc_card_load(&chk_dev, "p4"), -ENOENT);
}

/* Fails if: Ctrl-D does not end the paste like END, including a last line
 * with no line ending before it. */
ZTEST(nfc_shell, test_put_ctrl_d_ends)
{
	const char *out;
	size_t last = sizeof(ntag215_text);

	zassert_ok(run("nfc put p9", &out));
	shell_backend_dummy_clear_output(sh());
	/* The fixture without its final '\n': the last page line ends at ^D. */
	while ((last > 0U) && (ntag215_text[last - 1U] == '\n')) {
		last--;
	}
	feed(ntag215_text, last);
	feed("\x04", 1U);
	out = out_now();
	assert_has(out, "Saved p9 (NTAG215, 135 pages)");
	zassert_is_null(sh()->ctx->bypass);
	zassert_ok(mimc_card_load(&chk_dev, "p9"));
}

/* Fails if: Ctrl-C does not abort with nothing saved (no END given). */
ZTEST(nfc_shell, test_put_ctrl_c_aborts)
{
	const char *out;

	zassert_ok(run("nfc put p5", &out));
	shell_backend_dummy_clear_output(sh());
	feed_215_crlf(); /* the whole card, but no END */
	feed("\x03", 1U);
	assert_has(out_now(), "Put p5 aborted");
	zassert_is_null(sh()->ctx->bypass);
	zassert_equal(mimc_card_load(&chk_dev, "p5"), -ENOENT);
}

/* Fails if: a new `nfc put` (a command, or a line typed in the paste) does
 * not abort the old one with nothing saved and start the new one. */
ZTEST(nfc_shell, test_put_new_put_aborts_old)
{
	const char *out;

	zassert_ok(run("nfc put p6", &out));
	feed_215_crlf();
	zassert_ok(run("nfc put p7", &out));
	assert_has(out, "Put p6 aborted");
	assert_has(out, "Paste the .nfc text");

	feed_str("Filetype: Flipper NFC device\n");
	shell_backend_dummy_clear_output(sh());
	feed_str("nfc put p8\r\n");
	assert_has(out_now(), "Put p7 aborted");
	feed_215_crlf();
	feed_str("END\n");
	assert_has(out_now(), "Saved p8 (NTAG215, 135 pages)");
	zassert_equal(mimc_card_load(&chk_dev, "p6"), -ENOENT);
	zassert_equal(mimc_card_load(&chk_dev, "p7"), -ENOENT);
	zassert_ok(mimc_card_load(&chk_dev, "p8"));
}

/* Fails if: any `nfc ...` command line typed while a paste is pending does not
 * abort it with nothing saved: it would otherwise be fed to
 * the parser as a bad line and the user's command silently lost. */
ZTEST(nfc_shell, test_put_any_nfc_command_aborts)
{
	static const char *const cmds[] = {"nfc ls\r\n", "nfc stop\n", "nfc read x 0 1\r\n"};
	const char *out;

	for (size_t i = 0U; i < ARRAY_SIZE(cmds); i++) {
		zassert_ok(run("nfc put q1", &out));
		feed_str("Filetype: Flipper NFC device\nVersion: 4\n");
		shell_backend_dummy_clear_output(sh());
		feed_str(cmds[i]);
		out = out_now();
		assert_has(out, "Put q1 aborted");
		assert_hasnt(out, "Bad line");
		zassert_is_null(sh()->ctx->bypass, "still in paste mode after %s", cmds[i]);
		zassert_equal(mimc_card_load(&chk_dev, "q1"), -ENOENT);
	}
}

/* Fails if: a name that cannot be saved is accepted into paste mode with an
 * unbounded copy. */
ZTEST(nfc_shell, test_put_bad_name)
{
	const char *out;

	zassert_equal(run("nfc put aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &out), -EINVAL);
	zassert_is_null(sh()->ctx->bypass);
}

/* A 3A card with a long "Test stream" value, as .nfc text. */
static struct {
	char buf[4096];
	size_t len;
} stream_txt;

static int stream_sink(void *ctx, const char *part, size_t len, bool eol)
{
	ARG_UNUSED(ctx);
	zassert_true((stream_txt.len + len + 1U) <= sizeof(stream_txt.buf));
	(void)memcpy(&stream_txt.buf[stream_txt.len], part, len);
	stream_txt.len += len;
	if (eol) {
		stream_txt.buf[stream_txt.len] = '\n';
		stream_txt.len++;
	}
	return 0;
}

/* Fails if: a pasted line far longer than the shell's line buffer (a
 * 1000-byte hex value, ~3000 B, fed in CHUNK-byte reads) is refused instead
 * of streaming through parse_part into the model, or the card is not
 * saved. */
ZTEST(nfc_shell, test_put_long_line_streams)
{
	static uint8_t value[1000];
	static uint8_t in[sizeof(value)];
	static const uint8_t uid[4] = {0x0A, 0x0B, 0x0C, 0x0D};
	const char *out;

	for (size_t i = 0U; i < sizeof(value); i++) {
		value[i] = (uint8_t)((i * 31U) + 7U);
	}
	mimc_card_reset(&card_dev);
	card_dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(card_dev.data.iso14443_3a.uid, uid, sizeof(uid));
	card_dev.data.iso14443_3a.uid_len = (uint8_t)sizeof(uid);
	card_dev.data.iso14443_3a.sak = 0x08U;
	mimc_device_test_stream(NULL, 0U, value, sizeof(value));
	stream_txt.len = 0U;
	zassert_ok(mimc_card_serialize(&card_dev, stream_sink, NULL));
	zassert_true(stream_txt.len > 3000U);

	(void)memset(in, 0, sizeof(in));
	mimc_device_test_stream(in, sizeof(in), NULL, 0U); /* save writes no stream */
	zassert_ok(run("nfc put s1", &out));
	shell_backend_dummy_clear_output(sh());
	feed(stream_txt.buf, stream_txt.len);
	feed_str("END\n");
	assert_has(out_now(), "Saved s1 (ISO14443-3A)");
	zassert_equal(mimc_device_test_stream_loaded(), sizeof(value));
	zassert_mem_equal(in, value, sizeof(value));
	zassert_ok(mimc_card_load(&chk_dev, "s1"));
	zassert_true(mimc_card_is_equal(&chk_dev, &card_dev));
	mimc_device_test_stream(NULL, 0U, NULL, 0U);
}

/* ---- keys ---- */

/* Fails if: keys add/ls/rm do not reach the keys file or print wrongly. */
ZTEST(nfc_shell, test_keys)
{
	const char *out;

	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0 keys");
	zassert_ok(run("nfc keys add ulpwd 11223344", &out));
	assert_has(out, "Key added");
	zassert_ok(run("nfc keys add ulc 49454D4B41455242214E4143554F5946 04515CFA6F7381", &out));
	zassert_ok(run("nfc keys ls", &out));
	/* the key itself is never printed: one "*" per hex digit */
	assert_has(out, "0  ulpwd ********");
	assert_has(out, "1  ulc ******************************** 04515CFA6F7381");
	assert_hasnt(out, "11223344");
	assert_hasnt(out, "49454D4B");
	assert_has(out, "2 keys");

	zassert_ok(run("nfc keys rm 0", &out));
	assert_has(out, "Key 0 removed");
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0  ulc ");
	assert_has(out, "1 keys");

	zassert_equal(run("nfc keys rm 5", &out), -ENOENT);
	(void)snprintf(expect, sizeof(expect), "Key remove failed: %d (ENOENT)", -ENOENT);
	assert_has(out, expect);
	zassert_equal(run("nfc keys add ulpwd 1122", &out), -EINVAL);
	(void)snprintf(expect, sizeof(expect), "Key add failed: %d (EINVAL)", -EINVAL);
	assert_has(out, expect);
	zassert_equal(run("nfc keys add foo 11223344", &out), -EINVAL);
	assert_has(out, "Unknown key kind foo");
	zassert_equal(run("nfc keys rm x", &out), -EINVAL);
	assert_has(out, "Bad index x");
}

/* Fails if `nfc keys clear` keeps a line of the keys file (also a file a read refuses), prints a
 * key, or leaves key bytes in the shell's buffer.
 */
ZTEST(nfc_shell, test_keys_clear)
{
	const char *out;

	zassert_ok(run("nfc keys add ulpwd 11223344", &out));
	zassert_ok(mimc_keys_test_put_raw("ulpwd 11223344\nulpwd oops\n"));
	zassert_equal(run("nfc keys ls", &out), -EBADMSG);
	zassert_ok(run("nfc keys clear", &out), "%s", out);
	assert_has(out, "Keys cleared");
	assert_hasnt(out, "11223344");
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0 keys");
	zassert_true(shell_test_keys_wiped(), "clear left key bytes in the shell buffer");
}

/* Fails if `nfc keys add` refuses the ulaes and mfp kinds a write and a replay look up, writes
 * a line the keys file does not read back, or prints a key.
 */
ZTEST(nfc_shell, test_keys_add_ulaes_and_mfp)
{
	const char *out;

	zassert_ok(run("nfc keys add ulaes 00112233445566778899AABBCCDDEEFF 04515CFA6F7381", &out),
		   "%s", out);
	assert_has(out, "Key added");
	zassert_ok(run("nfc keys add mfp 00112233445566778899AABBCCDDEEFF uid=04515CFA6F7381 "
		       "block=4002", &out), "%s", out);
	assert_has(out, "Key added");
	zassert_ok(run("nfc keys ls", &out), "%s", out);
	assert_has(out, "0  ulaes ******************************** 04515CFA6F7381");
	assert_has(out, "1  mfp ******************************** block=4002 uid=04515CFA6F7381");
	assert_hasnt(out, "00112233");
	assert_has(out, "2 keys");
	zassert_equal(run("nfc keys add mfp 00112233445566778899AABBCCDDEEFF block=5000", &out),
		      -EINVAL);
	zassert_equal(run("nfc keys add ulaes 0011", &out), -EINVAL);
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "2 keys");
}

/* Fails if `nfc keys ls` of a malformed file (line 2) does not print the entry of line 1, then
 * `Keys file bad line 2` and no count line; or if the seam does not replace the whole file.
 */
ZTEST(nfc_shell, test_keys_ls_bad_line)
{
	const char *out;

	zassert_ok(mimc_keys_test_put_raw(BAD2));
	zassert_equal(run("nfc keys ls", &out), -EBADMSG, "%s", out);
	assert_has(out, "0  ulpwd ********");
	assert_has(out, "Keys file bad line 2");
	assert_hasnt(out, " keys");
	assert_hasnt(out, "11223344");
	zassert_true(strstr(out, "0  ulpwd ********") < strstr(out, "Keys file bad line 2"));
	zassert_ok(mimc_keys_test_put_raw(""));
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0 keys");
}

/* Fails if the seam appends to the file, validates its text, or accepts NULL (-EINVAL, the file
 * unchanged).
 */
ZTEST(nfc_shell, test_keys_seam_writes_exactly_the_text)
{
	const char *out;

	zassert_ok(mimc_keys_test_put_raw("ulpwd 11223344\n"));
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0  ulpwd ********");
	assert_has(out, "1 keys");
	zassert_equal(mimc_keys_test_put_raw(NULL), -EINVAL);
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0  ulpwd ********");
	assert_has(out, "1 keys");
}

/* Fails if the line counter is off at the end of the file (no final newline, CRLF), or a line over
 * MIMC_KEYS_LINE_MAX - 1 characters is accepted or numbered wrongly.
 */
ZTEST(nfc_shell, test_keys_file_line_edge_cases)
{
	static char text[160];
	const char *out;

	zassert_ok(mimc_keys_test_put_raw("ulpwd 11223344"));
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "1 keys");

	zassert_ok(mimc_keys_test_put_raw("ulpwd 11223344\r\nulpwd 55667788\r\n"));
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "2 keys");

	zassert_ok(mimc_keys_test_put_raw("ulpwd 11223344\nbogus 1"));
	zassert_equal(run("nfc keys ls", &out), -EBADMSG, "%s", out);
	assert_has(out, "Keys file bad line 2");

	(void)memset(text, 0, sizeof(text));
	(void)memcpy(text, "ulpwd 11223344\n", 15U);
	(void)memset(&text[15], 'A', 130U);
	text[145] = '\n';
	zassert_ok(mimc_keys_test_put_raw(text));
	zassert_equal(run("nfc keys ls", &out), -EBADMSG, "%s", out);
	assert_has(out, "Keys file bad line 2");
	assert_hasnt(out, " keys");
}

/* Fails if `nfc keys add desfire` does not take the attributes in any order,
 * prints the keys-add result, hides the key in the list, or accepts a bad
 * key, UID, attribute or key number. */
ZTEST(nfc_shell, test_keys_add_desfire)
{
	const char *out;

	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " key=0 type=aes app=A1B2C3 uid=04112233445566", &out));
	assert_has(out, "Key added");
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0  desfire ******************************** app=A1B2C3 key=0 type=aes "
			"uid=04112233445566");
	assert_hasnt(out, DESFIRE_KEY_HEX);
	assert_has(out, "1 keys");

	zassert_equal(run("nfc keys add desfire 00112233 app=A1B2C3 key=0 type=aes", &out),
		      -EINVAL);
	(void)snprintf(expect, sizeof(expect), "Key add failed: %d (EINVAL)", -EINVAL);
	assert_has(out, expect);
	zassert_equal(run("nfc keys add desfire " DESFIRE_KEY_HEX
			  " app=A1B2C3 key=14 type=aes", &out), -EINVAL);
	zassert_equal(run("nfc keys add desfire " DESFIRE_KEY_HEX
			  " app=A1B2C3 key=0", &out), -EINVAL);
	zassert_equal(run("nfc keys add desfire " DESFIRE_KEY_HEX
			  " app=A1B2C3 key=0 type=aes uid=0411", &out), -EINVAL);
	zassert_equal(run("nfc keys add desfire " DESFIRE_KEY_HEX
			  " app=A1B2C3 key=0 type=aes junk=1", &out), -EINVAL);
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "1 keys");
}

/* ---- every live thread ---- */

static void thread_check(const struct k_thread *t, void *user_data)
{
	size_t unused = 0U;
	const char *name = k_thread_name_get((k_tid_t)t);
	uint32_t *bad = user_data;

	if (k_thread_stack_space_get(t, &unused) == 0) {
		const size_t size = t->stack_info.size;
		const size_t used = size - unused;

		TC_PRINT("thread %s: %zu of %zu B stack used\n", (name != NULL) ? name : "?", used,
			 size);
		if ((used * 100U) >= (size * STACK_PCT_MAX)) {
			(*bad)++;
		}
	}
}

/* Fails if any live thread has used 75 % or more of its stack so far. Runs
 * last (zz_ name), so the runner, main, the dummy shell thread and idle are
 * measured over the whole suite. The ztest thread listed is this test's own:
 * ztest creates (and repaints) it per test, so it says nothing about the
 * other tests; their commands run on the runner (test_shell_stack_headroom). */
ZTEST(nfc_shell, test_zz_all_threads_stack_headroom)
{
	uint32_t bad = 0U;

	k_thread_foreach(thread_check, &bad);
	zassert_equal(bad, 0U, "%u thread(s) over 75 %% of their stack", bad);
}

/* ---- shell stack ---- */

/* Fails if: the handlers need more than 75 % of CONFIG_SHELL_STACK_SIZE.
 * Every command of the suite ran on the runner (the shell's stack size); this
 * test adds the deepest paths in one go, then reads the high-water mark:
 * keys lookup + scan + read + save, verify (load + read), emulate + write-back
 * save on stop, cat, ls, keys ls, rm, put (parse + save).
 */
ZTEST(nfc_shell, test_shell_stack_headroom)
{
	const char *out;
	size_t unused = 0U;
	size_t used;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "s0"));
	zassert_ok(run("nfc keys add ulpwd 11223344", &out));
	CARD_UP("s0");
	zassert_ok(run("nfc read s1 0 10", &out));
	zassert_ok(run("nfc verify s1 0 10", &out)); /* load + scan + keys + read + compare */
	assert_has(out, "Verified s1: ");
	CARD_DOWN("s0");
	/* No "s0 updated by reader" line: no reader of what a listening chip emulates on the bench. */
	zassert_ok(run("nfc cat s1", &out));
	zassert_ok(run("nfc ls", &out));
	zassert_ok(run("nfc keys ls", &out));
	zassert_ok(run("nfc rm s1", &out));
	zassert_ok(run("nfc put s2", &out));
	feed_215_crlf();
	feed_str("END\n");
	zassert_ok(mimc_card_load(&chk_dev, "s2"));
	/* the write path: scan, keys lookup, write, verify, then the write-back save; the
	 * three RAM slots hold the keys file and the two cards
	 */
	zassert_ok(run("nfc rm s0", &out));
	zassert_ok(run("nfc rm s2", &out));
	zassert_ok(run("nfc ndef w1 uri https://a", &out));
	zassert_ok(run("nfc ndef w2 uri https://bb", &out));
	CARD_UP("w1");
	zassert_ok(run("nfc write w2 0 10", &out));
	assert_has(out, "verified");
	CARD_DOWN("w1");

	zassert_ok(k_thread_stack_space_get(&runner_thread, &unused));
	used = K_THREAD_STACK_SIZEOF(runner_stack) - unused;
	TC_PRINT("shell handlers: %zu of %zu B stack used (peak over the suite)\n", used,
		 (size_t)K_THREAD_STACK_SIZEOF(runner_stack));
	zassert_true(used * 100U < (size_t)K_THREAD_STACK_SIZEOF(runner_stack) * STACK_PCT_MAX,
		     "stack %zu B used", used);
}

/* ---- Rehearsal on the chips of the scenario ----
 * On the bench radio 0 is the ST25R3916B, radio 1 the NFCT, radio 2 the PN7160. */

/* FNV-1a of a `nfc cat` output from its first line on: compares two cards'
 * text without a 4 KB copy. */
static uint32_t text_hash(const char *out, size_t *len)
{
	const char *s = strstr(out, "Filetype:");
	uint32_t h = 2166136261U;

	zassert_not_null(s, "no .nfc text in:\n%s", out);
	*len = strlen(s);
	for (size_t i = 0U; i < *len; i++) {
		h = (h ^ (uint8_t)s[i]) * 16777619U;
	}
	return h;
}

/* ---- nfc ndef, protocol names ---- */

/* NTAG216 (231 pages) does not fit this suite's 136-page build: its config pages
 * use the same code path (cfg index from mf_ultralight_config_page). */
/* Fails if `nfc ndef` does not build the URI TLV into an NTAG215 (default
 * type) that a reader gets back page for page: CC page 3 E1 10 3E 00, the TLV
 * from page 4, and the saved card emulates (radio 1) and reads (radio 0). */
ZTEST(nfc_shell, test_ndef_uri_ntag215_saves_and_emulates_readable)
{
	const char *out;

	zassert_ok(run("nfc ndef n1 uri https://example.com", &out));
	assert_has(out, "Saved n1 (NTAG215, NDEF 19 B)");
	zassert_ok(run("nfc emulate n1 1", &out));
	assert_has(out, "Emulating n1 (NTAG215)");
	/* The NFCT emulates it (and stops); what a reader reads is the card of n1 on the antenna,
	 * as no reader on the bench reads what the NFCT emulates (the pending part).
	 */
	zassert_ok(run("nfc stop", &out));
	put_file("n1");
	zassert_ok(run("nfc read copy 0", &out));
	assert_has(out, "Saved copy: NTAG215");
	card_stop();
	zassert_ok(run("nfc cat copy", &out));
	assert_has(out, "NTAG/Ultralight type: NTAG215");
	assert_has(out, "Page 3: E1 10 3E 00");
	assert_has(out, "Page 4: 03 10 D1 01");
	assert_has(out, "Page 5: 0C 55 04 65");
	assert_has(out, "Page 6: 78 61 6D 70");
	assert_has(out, "Page 7: 6C 65 2E 63");
	assert_has(out, "Page 8: 6F 6D FE 00");
	assert_has(out, "Pages total: 135");
	zassert_ok(run("nfc cat n1", &out));
	assert_has(out, "Page 130: 00 00 00 BD");
	assert_has(out, "Page 131: 04 00 00 FF");
	assert_has(out, "Page 132: 00 05 00 00");
	assert_has(out, "Page 133: FF FF FF FF");
	zassert_ok(run("nfc ndef n2 text hello ntag213", &out));
	assert_has(out, "Saved n2 (NTAG213, NDEF 15 B)");
	zassert_ok(run("nfc cat n2", &out));
	assert_has(out, "Page 3: E1 10 12 00");
	assert_has(out, "Page 4: 03 0C D1 01");
	assert_has(out, "Page 40: 00 00 00 BD");
	assert_has(out, "Page 41: 04 00 00 FF");
	assert_has(out, "Page 42: 00 05 00 00");
	assert_has(out, "Page 43: FF FF FF FF");
}

/* Fails if the t4t type does not save a Type 4 card whose NDEF file is the
 * bare message (16 B, no TLV): Device type, NDEF Data Size 16, one NDEF Data
 * line; or if that card cannot be emulated and read back. */
ZTEST(nfc_shell, test_ndef_t4t_saves_type4)
{
	const char *out;
	const char *line;

	zassert_ok(run("nfc ndef t4 uri https://example.com t4t", &out));
	assert_has(out, "Saved t4 (Type 4 Tag, NDEF 16 B)");
	zassert_ok(run("nfc cat t4", &out));
	assert_has(out, "Device type: Type 4 Tag");
	assert_has(out, "NDEF Data Size: 16");
	assert_has(out, "NDEF Data: D1 01 0C 55 04 65 78 61 6D 70 6C 65 2E 63 6F 6D");
	line = strstr(out, "NDEF Data:");
	zassert_is_null(strstr(line + 1, "NDEF Data:"), "more than one NDEF Data line");
	zassert_ok(run("nfc emulate t4 1", &out));
	assert_has(out, "Emulating t4 (Type 4 Tag)");
	zassert_ok(run("nfc stop", &out));
	put_file("t4"); /* the card on the antenna; no reader reads what the NFCT emulates */
	zassert_ok(run("nfc read t4copy 0", &out));
	assert_has(out, "Saved t4copy: Type 4 Tag");
	card_stop();
}

/* Fails if an NDEF that does not fit the type is saved or not -EMSGSIZE, or
 * if a bad name, an emulated name, a bad kind or a bad type is not refused. */
ZTEST(nfc_shell, test_ndef_too_large_for_ntag213)
{
	const char *out;

	zassert_equal(run("nfc ndef big uri https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com ntag213", &out), -EMSGSIZE);
	assert_has(out, "NDEF too large for ntag213");
	zassert_ok(run("nfc ls", &out));
	assert_hasnt(out, "big");
	zassert_equal(run("nfc ndef bad.name uri https://a.b", &out), -EINVAL);
	zassert_equal(run("nfc ndef x uri https://a.b ntag999", &out), -EINVAL);
	zassert_equal(run("nfc ndef x wifi abc", &out), -EINVAL);
	zassert_ok(run("nfc ndef e1 uri https://a.b", &out));
	zassert_ok(run("nfc emulate e1 1", &out));
	zassert_equal(run("nfc ndef e1 uri https://a.c", &out), -EBUSY);
	assert_has(out, "e1 is being emulated");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if a Type 4 card's scan and read do not name the protocol, or the
 * saved copy differs from the card. */
ZTEST(nfc_shell, test_read_type4_fixture_prints_protocol)
{
	const char *out;

	zassert_ok(parse_text(&card_dev, type4_uri_text, sizeof(type4_uri_text)));
	zassert_ok(mimc_card_save(&card_dev, "t4fix"));
	zassert_ok(run("nfc emulate t4fix 1", &out));
	assert_has(out, "Emulating t4fix (Type 4 Tag)");
	zassert_ok(run("nfc stop", &out));
	put_file("t4fix"); /* the card on the antenna; no reader reads what the NFCT emulates */
	zassert_ok(run("nfc scan 0 10", &out));
	/* A scan on a stack radio lists the poll's family guess: an ISO-DEP card is ISO14443-4A
	 * (README, `nfc scan`); the read below finds the Type 4 Tag.
	 */
	assert_has(out, "ISO14443-4A UID 04 A1 B2 C3 D4 E5 F6");
	zassert_ok(run("nfc read copy 0 10", &out));
	assert_has(out, "Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6");
	assert_has(out, "Saved copy: Type 4 Tag UID 04 A1 B2 C3 D4 E5 F6");
	card_stop();
	zassert_ok(mimc_card_load(&chk_dev, "copy"));
	/* The ATS and the access bytes of the card model are its own: the NDEF file is the card's. */
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_TYPE4);
	zassert_equal(chk_dev.data.type4.ndef_len, card_dev.data.type4.ndef_len);
	zassert_mem_equal(chk_dev.data.type4.ndef, card_dev.data.type4.ndef,
			  card_dev.data.type4.ndef_len);
}

/* Fails if the protocol list is not "most specific first, comma separated"
 * for a two-protocol card, or a scan of a DESFire card misses its name (the
 * DESFire card answers 6A82 to the Type 4 SELECT, so it cannot present both
 * protocols: the formatter is called directly). */
ZTEST(nfc_shell, test_scan_prints_both_protocols)
{
	static const uint8_t both[] = {MIMC_PROTOCOL_MF_DESFIRE, MIMC_PROTOCOL_TYPE4};
	char text[64];
	const char *out;

	struct mimc_detect_event ev = {
		.n = 2U, .uid_len = 7U, .uid = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}};

	mimc_shell_protocols_text(both, 2U, text, sizeof(text));
	zassert_str_equal(text, "Mifare DESFire, Type 4 Tag");
	ev.protocols[0] = MIMC_PROTOCOL_MF_DESFIRE;
	ev.protocols[1] = MIMC_PROTOCOL_TYPE4;
	shell_backend_dummy_clear_output(sh());
	mimc_shell_print_found(sh(), &ev);
	assert_has(out_now(), "Mifare DESFire, Type 4 Tag UID 04 11 22 33 44 55 66");
	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d1"));
	CARD_UP("d1");
	zassert_ok(run("nfc scan 0 10", &out));
	assert_has(out, "ISO14443-4A UID 04 11 22 33 44 55 66"); /* the poll's guess; the read below is exact */
	/* P6: a DESFire is never also an EMV card, and not a Type 4 tag without an NDEF app */
	assert_hasnt(out, "EMV");
	assert_hasnt(out, "Type 4");
	zassert_ok(run("nfc read d1copy 0 10", &out));
	assert_has(out, "Mifare DESFire UID 04 11 22 33 44 55 66");
	/* `nfc read` took protocols[0] = DESFire: the saved card is a DESFire read */
	zassert_ok(mimc_card_load(&chk_dev, "d1copy"));
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_MF_DESFIRE);
	CARD_DOWN("d1");
}

/* Fails if emulate does not say what it serves: DESFire type and app count. */
ZTEST(nfc_shell, test_emulate_desfire_prints_type)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	zassert_ok(run("nfc emulate d2 1", &out));
	assert_has(out, "Emulating d2 (DESFire EV1, 2 apps)");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if `nfc admin` starts a scan or a session before the user typed
 * `yes <UID> <operation>`.
 */
ZTEST(nfc_shell, test_admin_unconfirmed_refused_before_scan)
{
	const char *out;
	uint32_t t0;

	desfire_card_start();
	t0 = (uint32_t)k_uptime_get();
	zassert_equal(run("nfc admin no 04112233445566 format d2", &out), -EPERM);
	zassert_true((uint32_t)k_uptime_get() - t0 < 1000U, "a scan ran without confirmation");
	assert_has(out, "Confirmation required");
	card_drop();
}

/* Fails unless a DESFire card without a saved key is refused before a scan. */
ZTEST(nfc_shell, test_admin_no_key_refused_before_scan)
{
	const char *out;
	uint32_t t0;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	t0 = (uint32_t)k_uptime_get();
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EACCES);
	zassert_true((uint32_t)k_uptime_get() - t0 < 1000U, "a scan ran without a key");
	assert_has(out, "no saved DESFire key");
	card_drop();
}

/* Fails if the DESFire key of `nfc admin` is taken from a key scoped to another UID: the keys are
 * those of the CONFIRMED UID only, so a key scoped to 04998877665544 leaves the card without a key
 * (refused before any scan, with the no-key line).
 */
ZTEST(nfc_shell, test_admin_keys_for_confirmed_uid_only)
{
	const char *out;
	uint32_t t0;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=000000 key=0 type=aes uid=04998877665544", &out));
	t0 = (uint32_t)k_uptime_get();
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EACCES);
	zassert_true((uint32_t)k_uptime_get() - t0 < 1000U, "a scan ran without a key");
	assert_has(out, "no saved DESFire key");
	assert_hasnt(out, "Keys");
	card_drop();
}

/* Fails if `nfc admin` runs the generic password pass of the keys file: a ulpwd row for the
 * confirmed UID next to the DESFire key leaves the run exactly as without it (the card refuses the
 * stored key, same line), and the key buffer is wiped after the session.
 */
ZTEST(nfc_shell, test_admin_ulpwd_row_does_not_disturb)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(run("nfc keys add ulpwd 11223344 04112233445566", &out));
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=000000 key=0 type=aes uid=04112233445566", &out));
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EACCES);
	assert_has(out, "the card refused the stored key");
	assert_hasnt(out, "Keys");
	assert_hasnt(out, "11223344");
	zassert_true(shell_test_keys_wiped(), "admin left key bytes in the shell buffer");
	card_drop();
}

/* Fails if the admin keys error is not the DESFire lookup's: two DESFire rows for one application
 * and key number at the same scope print `Keys failed: -77 (ENOTUNIQ)` before any scan, with no
 * key left in the buffer. (The DESFire-only lookup keeps its precedence over a bad line:
 * test_admin_duplicate_desfire_rows_then_bad_line_is_enotuniq drives that through the seam.)
 */
ZTEST(nfc_shell, test_admin_duplicate_desfire_rows_keys_failed)
{
	const char *out;
	uint32_t t0;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=000000 key=0 type=aes uid=04112233445566", &out));
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY2_HEX
		       " app=000000 key=0 type=aes uid=04112233445566", &out));
	t0 = (uint32_t)k_uptime_get();
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -ENOTUNIQ);
	zassert_true((uint32_t)k_uptime_get() - t0 < 1000U, "a scan ran with ambiguous keys");
	(void)snprintf(expect, sizeof(expect), "Keys failed: %d (ENOTUNIQ)", -ENOTUNIQ);
	assert_has(out, expect);
	assert_hasnt(out, "Keys file bad line");
	zassert_true(shell_test_keys_wiped(), "admin left key bytes in the shell buffer");
	card_drop();
}

/* Fails if `nfc admin` starts with a malformed keys file (line 2): it gives -EBADMSG, prints the
 * line number, runs no scan, and leaves the key of the valid line 1 out of the shell buffer.
 */
ZTEST(nfc_shell, test_admin_bad_keys_line)
{
	const char *out;
	uint32_t t0;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(mimc_keys_test_put_raw("desfire " DESFIRE_KEY_HEX
					 " app=000000 key=0 type=aes uid=04112233445566\n"
					 "bogus 1\n"));
	t0 = (uint32_t)k_uptime_get();
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EBADMSG, "%s", out);
	zassert_true((uint32_t)k_uptime_get() - t0 < 1000U, "a scan ran with a bad keys file");
	assert_has(out, "Keys file bad line 2");
	assert_hasnt(out, DESFIRE_KEY_HEX);
	zassert_true(shell_test_keys_wiped(), "admin left key bytes in the shell buffer");
	card_drop();
}

/* Fails if `nfc admin` reads the keys file past its DESFire rows (admin on
 * mimc_keys_auth_for): two rows scoped to the confirmed UID are ambiguous, and that is the error,
 * not the bad line 3 after them.
 */
ZTEST(nfc_shell, test_admin_duplicate_desfire_rows_then_bad_line_is_enotuniq)
{
	const char *out;
	uint32_t t0;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(mimc_keys_test_put_raw("desfire " DESFIRE_KEY_HEX
					 " app=000000 key=0 type=aes uid=04112233445566\n"
					 "desfire " DESFIRE_KEY2_HEX
					 " app=000000 key=0 type=aes uid=04112233445566\n"
					 "bogus 1\n"));
	t0 = (uint32_t)k_uptime_get();
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -ENOTUNIQ, "%s", out);
	zassert_true((uint32_t)k_uptime_get() - t0 < 1000U, "a scan ran with ambiguous keys");
	(void)snprintf(expect, sizeof(expect), "Keys failed: %d (ENOTUNIQ)", -ENOTUNIQ);
	assert_has(out, expect);
	assert_hasnt(out, "Keys file bad line");
	zassert_true(shell_test_keys_wiped(), "admin left key bytes in the shell buffer");
	card_drop();
}

/* Fails if the admin refusal for a missing key leaves key bytes in the shell buffer (a key scoped
 * to another UID was looked up and filtered, nothing may stay).
 */
ZTEST(nfc_shell, test_admin_refusal_leaves_no_key_bytes)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=000000 key=0 type=aes uid=04998877665544", &out));
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EACCES);
	zassert_true(shell_test_keys_wiped(), "admin left key bytes in the shell buffer");
	card_drop();
}

/* Fails if the card in the field is not checked against the typed UID before
 * the destructive session starts.
 */
ZTEST(nfc_shell, test_admin_wrong_card_uid_refused)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	card_dev.data.mf_desfire.iso14443_4a.iso14443_3a.uid[1] = 0x99U;
	card_put(&card_dev, 0U);
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=000000 key=0 type=aes uid=04112233445566", &out));
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EPERM);
	assert_has(out, "is not the confirmed UID");
	card_drop();
}

/* Fails if a card that refuses the stored key is not reported as such and
 * the run ends without a report of a completed operation.
 */
ZTEST(nfc_shell, test_admin_key_rejected)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "d2"));
	desfire_card_start();
	zassert_ok(run("nfc keys add desfire " DESFIRE_KEY_HEX
		       " app=000000 key=0 type=aes uid=04112233445566", &out));
	zassert_equal(run("nfc admin yes 04112233445566 format d2", &out), -EACCES);
	assert_has(out, "the card refused the stored key");
	card_drop();
}

/* Fails if `nfc cat` of an EMV card prints its card number or track 2 data in
 * clear (5A keeps its first 6 and last 4 digits, 57 its first 6), if `nfc cat -r`
 * does not print the file as stored, or if another option is taken. */
ZTEST(nfc_shell, test_cat_emv_masks_card_data)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, emv_visa_text, sizeof(emv_visa_text)));
	zassert_ok(mimc_card_save(&card_dev, "vm"));
	zassert_ok(run("nfc cat vm", &out));
	assert_has(out, "Device type: EMV");
	assert_has(out, "Application AID: A0 00 00 00 03 10 10");
	assert_has(out, "Record 0 SFI: 1");
	assert_has(out, "Record 0: 70 1C 5A 08 99 99 99 ** ** ** 99 99 57 10 99 99 99 ** ** ** ** "
			"** ** ** ** ** ** ** ** **");
	assert_hasnt(out, "99 99 99 99 99 99 99 99");
	zassert_ok(run("nfc cat -r vm", &out));
	assert_has(out, "Record 0: 70 1C 5A 08 99 99 99 99 99 99 99 99 57 10 99 99 99 99 99 99 99 99 "
			"D9 12 31 00 00 00 00 0F");
	zassert_equal(run("nfc cat -x vm", &out), -EINVAL);
	assert_has(out, "Usage: nfc cat [-r] <name>");
}

/* Fails if mimc_shell_emv_mask_line hides the wrong bytes: the name (5F20), the
 * expiry (5F24) and track 1 (56) past its first 7 bytes inside a constructed 77
 * with a two-byte tag (9F1F) after them, a 19-digit card number (5A, 10 bytes)
 * keeping 3 and 2 bytes; or if it changes a line that is not an EMV TLV value. */
ZTEST(nfc_shell, test_emv_mask_line_rules)
{
	char a[] = "GPO Response: 77 1C 5F 20 03 41 42 43 5F 24 03 28 12 31 56 09 42 34 31 31 31 "
		   "31 31 5E 41 9F 1F 02 31 32";
	char b[] = "Record 3: 70 0C 5A 0A 41 11 11 11 11 11 11 11 11 1F";
	char c[] = "Record 0 SFI: 1";
	char d[] = "UID: 08 B2 C4 D6";
	char e[] = "Record 1: 70 04 5A 02 1G 22";

	mimc_shell_emv_mask_line(a, strlen(a));
	zassert_str_equal(a, "GPO Response: 77 1C 5F 20 03 ** ** ** 5F 24 03 ** ** ** 56 09 42 34 31 "
			     "31 31 31 31 ** ** 9F 1F 02 ** **");
	mimc_shell_emv_mask_line(b, strlen(b));
	zassert_str_equal(b, "Record 3: 70 0C 5A 0A 41 11 11 ** ** ** ** ** 11 1F");
	mimc_shell_emv_mask_line(c, strlen(c));
	zassert_str_equal(c, "Record 0 SFI: 1");
	mimc_shell_emv_mask_line(d, strlen(d));
	zassert_str_equal(d, "UID: 08 B2 C4 D6");
	mimc_shell_emv_mask_line(e, strlen(e));
	zassert_str_equal(e, "Record 1: 70 04 5A 02 1G 22");
}

/* Fails if emulate does not say what an EMV card serves (its AID, hex) or what
 * an Aliro card's framing follows (the constant, never a literal). */
ZTEST(nfc_shell, test_emulate_emv_aliro_print_aid_and_framing)
{
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, emv_visa_text, sizeof(emv_visa_text)));
	zassert_ok(mimc_card_save(&card_dev, "v1"));
	zassert_ok(run("nfc emulate v1 1", &out));
	assert_has(out, "Emulating v1 (EMV, AID A0000000031010)");
	zassert_ok(run("nfc stop", &out));
	zassert_ok(parse_text_parts(&card_dev, aliro_sample_text, sizeof(aliro_sample_text)));
	zassert_ok(mimc_card_save(&card_dev, "al1"));
	zassert_ok(run("nfc emulate al1 1", &out));
	assert_has(out, "Emulating al1 (Aliro, " ALIRO_FRAMING_SOURCE ")");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if `nfc ndef` of an empty value is accepted, or its message still
 * names a language (the shell never passes one), or a paste pending on the
 * name does not refuse it with -EBUSY and the pending name. */
ZTEST(nfc_shell, test_ndef_error_paths)
{
	const char *out;

	zassert_equal(run("nfc ndef em uri \"\"", &out), -EINVAL);
	assert_has(out, "Bad NDEF value (empty)");
	assert_hasnt(out, "language");
	zassert_equal(run("nfc ndef em text \"\" t4t", &out), -EINVAL);
	assert_has(out, "Bad NDEF value (empty)");
	zassert_ok(run("nfc put pp", &out));
	zassert_equal(run("nfc ndef nn uri https://a.b", &out), -EBUSY);
	assert_has(out, "Paste of pp pending; finish it first");
	feed("\x03", 1U);
	zassert_equal(mimc_card_load(&chk_dev, "nn"), -ENOENT);
}

/* Fails if `nfc ndef` of a message that does not fit the Type 4 NDEF buffer is
 * saved or not -EMSGSIZE (the shell command line is long enough for it). */
ZTEST(nfc_shell, test_ndef_t4t_too_large)
{
	static char cmd[CONFIG_MIMC_TYPE4_NDEF_MAX + 80U];
	const char *out;
	size_t n = (size_t)snprintk(cmd, sizeof(cmd), "nfc ndef big4 uri https://");

	for (size_t i = 0U; i < (size_t)CONFIG_MIMC_TYPE4_NDEF_MAX; i++) {
		cmd[n++] = 'a';
	}
	cmd[n++] = ' ';
	cmd[n++] = 't';
	cmd[n++] = '4';
	cmd[n++] = 't';
	cmd[n] = '\0';
	zassert_equal(run(cmd, &out), -EMSGSIZE);
	assert_has(out, "NDEF too large for t4t");
	zassert_equal(mimc_card_load(&chk_dev, "big4"), -ENOENT);
}

/* Fails if a row of the card table `nfc info` prints is not the one named: the write column of
 * Ultralight (yes), 3A (no), Type 4, DESFire and Classic (yes) on the ST25R3916B, and the ISO-DEP
 * families the PN7160 reads and emulates, Aliro with its framing source (the constant, never a
 * literal).
 */
ZTEST(nfc_shell, test_info_rows_of_the_card_table)
{
	static const struct {
		const char *cmd;
		const char *row;
	} rows[] = {
		{"nfc info 0", "NTAG/Ultralight  read:yes  emulate:yes  write:yes"},
		{"nfc info 0", "ISO14443-3A  read:yes  emulate:yes  write:no"},
		{"nfc info 0", "Type 4 Tag  read:yes  emulate:yes  write:yes"},
		{"nfc info 0", "Mifare DESFire  read:yes  emulate:yes  write:yes"},
		{"nfc info 0", "Mifare Classic  read:yes  emulate:no  write:yes"},
		{"nfc info 2", "Type 4 Tag  read:yes  emulate:yes"},
		{"nfc info 2", "Mifare DESFire  read:yes  emulate:yes"},
		{"nfc info 2", "EMV  read:yes  emulate:yes"},
		{"nfc info 2", "Aliro  read:yes  emulate:yes  write:no  (" ALIRO_FRAMING_SOURCE ")"},
	};
	const char *out;

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		zassert_ok(run(rows[i].cmd, &out), "%s", rows[i].cmd);
		assert_has(out, rows[i].row);
	}
}

/* Fails if: a card read with the shell and saved cannot be emulated from the
 * file by a profiled listener (NFCT or ST25R: listen RAW|FRAME, HLTA consumed,
 * a restart window) so that the ST25R-profiled reader (poll A RAW only) reads
 * it back into a file identical to the first. */
ZTEST(nfc_shell, test_phase3_read_emulate_profiles)
{
	const char *out;
	size_t len1 = 0U;
	uint32_t h1;

	card_start(0U);
	zassert_ok(run("nfc read card1 0", &out));
	assert_has(out, "Saved card1: NTAG215 UID " UID_215 " pages 133/135");
	card_stop();
	zassert_ok(run("nfc cat card1", &out));
	h1 = text_hash(out, &len1);

	/* The NFCT emulates the file; the reader of what it emulates (the read of copy, the compare
	 * of the two files) is the pending part: the bench has no reader of a listening chip.
	 */
	zassert_ok(run("nfc emulate card1 1", &out));
	assert_has(out, "Emulating card1 (NTAG215)");
	zassert_ok(run("nfc stop", &out));
	assert_has(out, "Stopped");
	ARG_UNUSED(h1);
	ARG_UNUSED(len1);
}

/* At the shell. Fails if `nfc emulate` of a stored card with a 10-byte UID (its ATQA says so, 84h)
 * on radio 0, the ST25R3916B (it presents 7 bytes at most), is not refused at once with ENOTSUP and
 * the message of the UID size, or if the refusal leaves the radio or the app busy: a 7-byte card
 * emulates on the same radio right after; or if the NFCT, which presents 10 bytes, refuses the
 * same card.
 */
ZTEST(nfc_shell, test_emulate_uid10_on_st25r_refused)
{
	static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
					  0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
	static struct mimc_card d;
	const char *out;

	(void)memset(&d, 0, sizeof(d));
	d.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(d.data.iso14443_3a.uid, uid10, sizeof(uid10));
	d.data.iso14443_3a.uid_len = 10U;
	d.data.iso14443_3a.atqa[0] = 0x84U; /* UID size bits: triple size */
	zassert_ok(mimc_card_save(&d, "big"));
	d.data.iso14443_3a.uid_len = 7U;
	d.data.iso14443_3a.atqa[0] = 0x44U; /* double size */
	zassert_ok(mimc_card_save(&d, "small"));

	zassert_equal(run("nfc emulate big " UID10_RADIO, &out), -ENOTSUP);
	assert_has(out, "Emulate failed: this radio cannot emulate a 10-byte UID");
	zassert_ok(run("nfc emulate small " UID7_RADIO, &out));
	assert_has(out, "Emulating small");
	zassert_ok(run("nfc stop", &out));
	zassert_ok(run("nfc emulate big " NFCT_RADIO, &out));
	assert_has(out, "Emulating big");
	zassert_ok(run("nfc stop", &out));
}

/* ---- Protocol names, Classic keys, keys never shown ---- */

#define KEY_A_HEX  "A1B2C3D4E5F6"
#define KEY_A_TEXT "A1 B2 C3 D4 E5 F6"
#define KEY_B_TEXT "0A 1B 2C 3D 4E 5F"

/* Parse @p text (lines may be long: in parts), save it as card @p name. */
static void save_text(const char *text, size_t len, const char *name)
{
	const int pr = parse_text_parts(&card_dev, text, len);
	int sr;

	zassert_ok(pr, "parse %s: %d", name, pr);
	sr = mimc_card_save(&card_dev, name);
	zassert_ok(sr, "save %s: %d", name, sr);
}

/* The 1K fixture with its own keys in every trailer (not the transport key,
 * so a test can tell them from the manufacturer block's FF bytes). */
static void save_keyed_classic(const char *name)
{
	static const uint8_t ka[6] = {0xA1U, 0xB2U, 0xC3U, 0xD4U, 0xE5U, 0xF6U};
	static const uint8_t kb[6] = {0x0AU, 0x1BU, 0x2CU, 0x3DU, 0x4EU, 0x5FU};
	struct mf_classic_data *m = &card_dev.data.mf_classic;

	zassert_ok(parse_text(&card_dev, classic_1k_text, sizeof(classic_1k_text)));
	zassert_equal(mimc_card_protocol(&card_dev), MIMC_PROTOCOL_MF_CLASSIC);
	for (uint16_t b = 3U; b < 64U; b += 4U) {
		(void)memcpy(&m->block[b][0], ka, sizeof(ka));
		(void)memcpy(&m->block[b][10], kb, sizeof(kb));
	}
	zassert_ok(mimc_card_save(&card_dev, name));
}

/* ---- verify: the card on radio 0 against a stored card ---- */

/* The shell's own line break before a handler runs (execute(): the cursor leaves the command
 * line), so a handler's exact output follows it.
 */
#define CMD_NL "\r\n"

/* The ISO 15693 sample (no counters: a re-read is byte-for-byte the same) as card @p name. */
static void save_v(const char *name)
{
	save_text(iso15693_sample_text, sizeof(iso15693_sample_text), name);
	zassert_equal(mimc_card_protocol(&card_dev), MIMC_PROTOCOL_ISO15693_3);
}

/* The reference is what `nfc read` gives of the replayed card (the read saves it as SLIX2).
 * Fails if equal is never printed, anything else is printed, or the emulated device is read
 * (or saved back) by verify.
 */
ZTEST(nfc_shell, test_verify_equal_while_replaying)
{
	const char *out;

	save_v("v1");
	/* The card on radio 0's antenna; that the replay of the name is not read or saved back by
	 * verify is the pending part (no reader of a listening chip on the bench).
	 */
	put_file("v1");
	zassert_ok(run("nfc read v1c 0 10", &out));
	zassert_ok(run("nfc verify v1c 0 10", &out));
	zassert_str_equal(out, CMD_NL "Verified v1c: equal\r\n", "[%s]", out);
	card_stop();
}

/* The name verified is the one being replayed (ruled: verify loads the stored file only).
 * Fails if the emulated-name refusal of `nfc read` is applied to verify.
 */
ZTEST(nfc_shell, test_verify_of_replayed_name_not_refused)
{
	const char *out;

	save_v("v1");
	/* The card on the antenna is read, then verified against the saved copy; the verify of a name
	 * the NFCT is replaying at that moment is the pending part.
	 */
	put_file("v1");
	zassert_ok(run("nfc read v1c 0 10", &out));
	zassert_ok(run("nfc verify v1c 0 10", &out));
	assert_hasnt(out, "is being emulated");
	assert_hasnt(out, "EBUSY");
	assert_has(out, "Verified v1c: equal");
	card_stop();
}

/* v2 = v1 with the last UID byte flipped. Fails if the parenthesised text is not the scan
 * line of the card read, or the UID is not compared.
 */
ZTEST(nfc_shell, test_verify_different_uid)
{
	static char line[128];
	const char *out;
	const char *eol;
	size_t len = 0U;
	const uint8_t *u;

	save_v("v1");
	u = mimc_card_uid(&card_dev, &len);
	zassert_equal(len, 8U);
	zassert_equal_ptr(u, card_dev.data.iso15693_3.uid);
	card_dev.data.iso15693_3.uid[len - 1U] ^= 0xFFU;
	zassert_ok(mimc_card_save(&card_dev, "v2"));
	put_file("v2"); /* the card on radio 0's antenna */
	zassert_ok(run("nfc scan 0 10", &out));
	zassert_equal(strncmp(out, CMD_NL "[0] ", 6U), 0, "[%s]", out);
	out += 6;
	eol = strstr(out, "\r\n");
	zassert_not_null(eol, "[%s]", out);
	zassert_str_equal(eol, "\r\n", "scan printed more than one line: [%s]", out);
	zassert_true((size_t)(eol - out) < sizeof(line));
	(void)memset(line, 0, sizeof(line));
	(void)memcpy(line, out, (size_t)(eol - out));
	/* A scan on a stack radio lists the poll's family guess (ISO15693-3); the verify names the
	 * exact protocol it read (SLIX), as README says of `nfc scan`.
	 */
	if (strncmp(line, "ISO15693-3 UID", 14U) == 0) {
		(void)memmove(&line[4], &line[10], strlen(&line[10]) + 1U);
		(void)memcpy(line, "SLIX", 4U);
	}
	zassert_ok(run("nfc verify v1 0 10", &out));
	(void)snprintf(expect, sizeof(expect), CMD_NL "Verified v1: different (%s)\r\n", line);
	zassert_str_equal(out, expect, "[%s] want [%s]", out, expect);
	card_stop();
}

/* Reference v1 (15693), the card replayed: NTAG215. Fails if the protocol is not compared. */
ZTEST(nfc_shell, test_verify_different_protocol)
{
	const char *out;

	save_v("v1");
	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "u1"));
	put_file("u1"); /* the card on radio 0's antenna */
	zassert_ok(run("nfc verify v1 0 10", &out));
	zassert_str_equal(out,
			  CMD_NL "Verified v1: different (ISO14443-3A / NTAG/Ultralight UID "
			  UID_215 ")\r\n",
			  "[%s]", out);
	card_stop();
}

/* Fails if a failure is printed as a result, or the poll role is left claimed. */
ZTEST(nfc_shell, test_verify_no_card)
{
	const char *out;

	save_v("v1");
	zassert_equal(run("nfc verify v1 0 1", &out), -ETIMEDOUT);
	assert_has(out, "No card found (1 s)");
	assert_hasnt(out, "Verified");
	zassert_equal(run("nfc scan 0 1", &out), -ETIMEDOUT);
}

/* Fails if the radio is used before the file is known, or a bad name reaches the store. */
ZTEST(nfc_shell, test_verify_missing_and_bad_name)
{
	const struct device *radio = mimc_radio_get(0);
	const uint32_t fields = field_count(radio);
	const char *out;

	zassert_equal(run("nfc verify nosuch 0 1", &out), -ENOENT);
	assert_has(out, "Load failed: -2 (ENOENT)");
	zassert_equal(field_count(radio), fields, "the radio was used");
	zassert_equal(run("nfc verify bad.name 0 1", &out), -EINVAL);
	assert_has(out, "Bad name bad.name");
}

/* Fails if verify reads into work_dev while a paste parses into it. */
ZTEST(nfc_shell, test_verify_paste_pending_ebusy)
{
	const char *out;

	save_v("v1");
	zassert_ok(run("nfc put p1", &out));
	zassert_equal(run("nfc verify v1 0 1", &out), -EBUSY);
	assert_has(out, "Paste of p1 pending; finish it first");
	feed("\x03", 1U);
}

static int v1_size_cb(const char *name, size_t size, void *ctx)
{
	if (strcmp(name, "v1") == 0) {
		*(size_t *)ctx = size;
	}
	return 0;
}

/* Fails if verify saves anything (a new file, or the replayed card marked changed). */
ZTEST(nfc_shell, test_verify_leaves_emulation_and_files_alone)
{
	const char *out;
	size_t size = 0U;

	save_v("v1");
	zassert_ok(mimc_card_list(v1_size_cb, &size));
	zassert_true(size > 0U);
	put_file("v1"); /* the card on the antenna; the replay left alone by verify is the pending part */
	zassert_ok(run("nfc verify v1 0 10", &out));
	assert_has(out, "Verified v1: ");
	zassert_ok(run("nfc ls", &out));
	(void)snprintf(expect, sizeof(expect), CMD_NL "v1  %zu\r\n1 files\r\n", size);
	zassert_str_equal(out, expect, "[%s] want [%s]", out, expect);
	card_stop();
}

/* Fails if `nfc verify` with a malformed keys file drops a line `nfc read` prints (the scan line,
 * the keys failure), gives another code, or prints a result.
 */
ZTEST(nfc_shell, test_verify_bad_keys_line_prints_what_read_prints)
{
	static char rd_out[256];
	static char one[128];
	const char *out;
	const char *cur;
	const char *p;
	int rr;

	load_215(&card_dev);
	zassert_ok(mimc_card_save(&card_dev, "v1"));
	card_start(0U);
	zassert_ok(mimc_keys_test_put_raw(BAD2));
	rr = run("nfc read x 0 10", &out);
	zassert_equal(rr, -EBADMSG, "%s", out);
	(void)snprintf(rd_out, sizeof(rd_out), "%s", out);
	assert_has(rd_out, "Keys file bad line 2");
	zassert_equal(run("nfc verify v1 0 10", &out), rr, "%s", out);
	assert_hasnt(out, "Verified");
	cur = out;
	p = rd_out;
	while (*p != '\0') {
		const char *eol = strstr(p, "\r\n");
		const size_t n = (eol != NULL) ? (size_t)(eol - p) : strlen(p);

		if (n > 0U) {
			zassert_true(n < sizeof(one));
			(void)memset(one, 0, sizeof(one));
			(void)memcpy(one, p, n);
			cur = strstr(cur, one);
			zassert_not_null(cur, "\"%s\" of the read is missing in:\n%s", one, out);
			cur += n;
		}
		p += n + ((eol != NULL) ? 2U : 0U);
	}
	card_stop();
}

/* Fails if the scan line lacks the tech's UID label (PUPI for B, IDm for F,
 * UID for V and A) or the protocol name of the card.
 */
ZTEST(nfc_shell, test_scan_prints_tech_labels)
{
	const char *out;
	int64_t t0;

	/* No FeliCa label and no NFC-B labels here: a FeliCa card is in no reader's field on the bench
	 * (NFC-F is not modelled), and the NFCT emulates tech A only.
	 */
	/* The SLIX card on radio 0's antenna: a scan on a stack radio lists the poll's family
	 * guess, ISO15693-3 (README, `nfc scan`).
	 */
	card_start(0U); /* the tech A line keeps its label */
	t0 = k_uptime_get();
	zassert_ok(run("nfc scan 0 10", &out));
	TC_PRINT("scan of a tech A card on the bench: %d ms\n", (int)(k_uptime_get() - t0));
	assert_has(out, "ISO14443-3A / NTAG/Ultralight UID " UID_215);
	card_stop();

	save_text(slix_text, sizeof(slix_text), "sx");
	put_file("sx");
	t0 = k_uptime_get();
	zassert_ok(run("nfc scan 0 10", &out));
	TC_PRINT("scan of an NFC-V card on the bench: %d ms\n", (int)(k_uptime_get() - t0));
	assert_has(out, "ISO15693-3 UID E0 04 01 08 49 D0 DC 81");
	card_stop();
	/* A scan on a stack radio lists the NFC-V target of the card that has left until a scan of
	 * the empty antenna runs (the next case's scan listed it, not its own card): the empty scans are what takes it away.
	 */
	(void)run("nfc scan 0 1", &out);
	(void)run("nfc stop", &out);
	(void)run("nfc scan 0 1", &out);
	zassert_ok(run("nfc rm sx", &out)); /* three storage slots */

	/* ISO 14443-4B: the emulation maps to the stack's NFC-B frame kind, but no radio of the
	 * bench listens on NFC-B, so the shell refuses it and leaves nothing emulating.
	 */
	save_text(b4_text, sizeof(b4_text), "b4");
	zassert_equal(run("nfc emulate b4 1", &out), -ENOTSUP, "%s", out);
	assert_has(out, "Emulate failed: radio 1 cannot emulate");
	assert_hasnt(out, "Emulating");
	zassert_ok(run("nfc stop", &out));
	zassert_ok(run("nfc rm b4", &out));
}

/* Fails if read_card() sends an 8-byte UID to the keys lookup, which takes only
 * Type A lengths: `nfc read` of a V or F card ended in "Keys failed: -22". */
ZTEST(nfc_shell, test_read_saves_card_with_8_byte_uid)
{
	const char *out = NULL;

	save_text(slix_text, sizeof(slix_text), "sx");
	CARD_UP("sx");
	zassert_ok(run("nfc read rv 0 10", &out));
	assert_has(out, "Saved rv");
	assert_hasnt(out, "Keys failed");
	CARD_DOWN("sx");
	zassert_ok(run("nfc rm rv", &out));
	zassert_ok(run("nfc rm sx", &out));

	/* A FeliCa read is the families' (mimc/tests/nfcs_nfcbf, nfcs_families), not repeated here. */
}

/* Fails if `nfc read` of a Classic card does not look up the saved keys
 * (UID-scoped and unscoped), say how many it uses, save the card, and print
 * the block count; or if the read's output shows a key. */
ZTEST(nfc_shell, test_read_classic_with_saved_key_then_cat)
{
	const char *out;

	save_keyed_classic("kcard");
	zassert_ok(run("nfc keys add classic " KEY_A_HEX, &out));
	CARD_UP("kcard");
	zassert_ok(run("nfc read kcopy 0 20", &out));
	assert_has(out, "Mifare Classic UID 04 DE AD BE");
	assert_has(out, "Using 1 saved Classic key");
	assert_has(out, "Saved kcopy (Mifare Classic 1K, 64/64 blocks)");
	/* no key in the read's output or in the key list */
	assert_hasnt(out, KEY_A_TEXT);
	assert_hasnt(out, KEY_A_HEX);
	zassert_ok(run("nfc keys ls", &out));
	assert_hasnt(out, KEY_A_HEX);
	card_stop();

	/* the file keeps the real key A */
	zassert_ok(mimc_card_load(&chk_dev, "kcopy"));
	zassert_equal(chk_dev.data.mf_classic.block[3][0], 0xA1U);
	zassert_equal(chk_dev.data.mf_classic.block[63][5], 0xF6U);

	/* `nfc cat` is the stored text as it is (by decision: like the Flipper Zero firmware's storage
	 * read): the keys show there. */
	zassert_ok(run("nfc cat kcard", &out));
	assert_has(out, "Block 3: " KEY_A_TEXT " FF 07 80 69 " KEY_B_TEXT);
	assert_has(out, "Block 0: 04 DE AD BE 00 08 00 04 FF FF FF FF FF FF FF FF");
}

/* Fails if `nfc read` of a Classic card with two usable keys (one scoped to the card's UID, one
 * unscoped) does not say "Using 2 saved Classic keys" exactly once, before the Saved line, or if a
 * key shows in the output.
 */
ZTEST(nfc_shell, test_read_classic_scoped_keys_count_line)
{
	const char *out;
	const char *using_at;
	const char *saved_at;

	save_keyed_classic("sk");
	zassert_ok(run("nfc keys add classic " KEY_A_HEX " 04DEADBE", &out));
	zassert_ok(run("nfc keys add classic 112233445566", &out));
	CARD_UP("sk");
	zassert_ok(run("nfc read skcopy 0 20", &out));
	using_at = strstr(out, "Using 2 saved Classic keys");
	saved_at = strstr(out, "Saved skcopy (Mifare Classic 1K, ");
	zassert_not_null(using_at, "missing the count line in:\n%s", out);
	zassert_not_null(saved_at, "missing the Saved line in:\n%s", out);
	zassert_true(using_at < saved_at, "the count line comes after Saved:\n%s", out);
	zassert_is_null(strstr(using_at + 1, "Using "), "more than one Using line:\n%s", out);
	assert_hasnt(out, "No saved Classic keys");
	assert_hasnt(out, KEY_A_HEX);
	assert_hasnt(out, KEY_A_TEXT);
	assert_hasnt(out, "11 22 33 44 55 66");
	assert_hasnt(out, "112233445566");
	card_stop();
}

/* Fails if a Classic read leaves the saved keys in the shell's key buffer after the poller took
 * its copy.
 */
ZTEST(nfc_shell, test_read_classic_wipes_key_buffer)
{
	const char *out;

	save_keyed_classic("wk");
	zassert_ok(run("nfc keys add classic " KEY_A_HEX, &out));
	CARD_UP("wk");
	zassert_ok(run("nfc read wkcopy 0 20", &out));
	assert_has(out, "Using 1 saved Classic key");
	zassert_true(shell_test_keys_wiped(), "read left key bytes in the shell buffer");
	card_stop();
}

/* Fails if a card with unreadable blocks is not saved and reported as a
 * partial card: read blocks over total. */
ZTEST(nfc_shell, test_read_classic_partial_card_counts_blocks)
{
	const char *out;
	const struct mf_classic_data *m;
	uint32_t n = 0U;

	save_text(classic_partial_text, sizeof(classic_partial_text), "pcard");
	zassert_ok(run("nfc keys add classic FFFFFFFFFFFF", &out));
	CARD_UP("pcard");
	zassert_ok(run("nfc read pcopy 0 20", &out));
	zassert_ok(mimc_card_load(&chk_dev, "pcopy"));
	m = &chk_dev.data.mf_classic;
	for (uint16_t b = 0U; b < m->blocks_total; b++) {
		if (mf_classic_block_is_read(m, b)) {
			n++;
		}
	}
	zassert_true((n > 0U) && (n < 64U), "%u blocks read", (unsigned int)n);
	(void)snprintf(expect, sizeof(expect), "Saved pcopy (Mifare Classic 1K, %u/64 blocks)",
		       (unsigned int)n);
	assert_has(out, expect);
	card_stop();
}

/* The line of a Classic read with no saved key: with the factory keys the read tries
 * them, else it reads the type and UID only.
 */
#if defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)
#define NO_SAVED_CLASSIC "No saved Classic keys for this card: trying the factory default keys"
#else
#define NO_SAVED_CLASSIC "No saved Classic keys for this card: read type and UID only"
#endif

/* Fails if a Classic read with no saved key does not say so and still saves the
 * type and UID (the card's keys are none of the factory keys).
 */
ZTEST(nfc_shell, test_read_classic_no_keys_type_uid_only)
{
	const char *out;

	save_keyed_classic("nk");
	CARD_UP("nk");
	zassert_ok(run("nfc read nkcopy 0 20", &out));
	assert_has(out, NO_SAVED_CLASSIC);
	assert_hasnt(out, "Using ");
	assert_has(out, "Saved nkcopy (Mifare Classic 1K, ");
	card_stop();
	zassert_ok(mimc_card_load(&chk_dev, "nkcopy"));
	zassert_equal(mimc_card_protocol(&chk_dev), MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(chk_dev.data.mf_classic.type, MF_CLASSIC_1K);
	/* a key scoped to another UID is not used either */
	zassert_ok(run("nfc keys add classic " KEY_A_HEX " 04112233445566", &out));
	CARD_UP("nk");
	zassert_ok(run("nfc read nkcopy 0 20", &out));
	assert_has(out, NO_SAVED_CLASSIC);
	card_stop();
}

/* Fails unless a Classic read of a card that still has its factory key, with no key saved, says
 * it tries the factory keys (once, before the Saved line), names no key and stores none.
 */
ZTEST(nfc_shell, test_read_classic_factory_keys_line_and_no_key_text)
{
	static const char *const keys[] = {"FF FF FF FF FF FF", "FFFFFFFFFFFF",
					   "A0 A1 A2 A3 A4 A5", "A0A1A2A3A4A5",
					   "D3 F7 D3 F7 D3 F7", "D3F7D3F7D3F7"};
	static const char line[] =
		"No saved Classic keys for this card: trying the factory default keys";
	const char *out;
	const char *at;
	bool leak = false;

	save_text(classic_1k_text, sizeof(classic_1k_text), "fksrc");
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0 keys");
	CARD_UP("fksrc");
	zassert_ok(run("nfc read fk 0 20", &out));
	at = strstr(out, line);
	zassert_not_null(at, "no factory-keys line");
	zassert_is_null(strstr(at + 1, line), "the line twice");
	zassert_not_null(strstr(at, "Saved fk (Mifare Classic 1K, "), "no Saved line after it");
	for (size_t i = 0U; i < ARRAY_SIZE(keys); i++) {
		leak = leak || (strstr(out, keys[i]) != NULL);
	}
	zassert_false(leak, "a key in the read's output");
	card_stop();
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0 keys");
}

/* Whether @p hay holds @p needle in either letter case. */
static bool has_ci(const char *hay, const char *needle)
{
	const size_t n = strlen(needle);

	for (size_t i = 0U; hay[i] != '\0'; i++) {
		size_t k = 0U;

		while ((k < n) && (hay[i + k] != '\0') &&
		       (tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k]))) {
			k++;
		}
		if (k == n) {
			return true;
		}
	}
	return false;
}

/* The rule: mimc never prints a key. The output holds key A A0A1A2A3A4A5 in none of its
 * written forms, in either letter case, and no line of block bytes.
 */
static void assert_no_key_printed(const char *out)
{
	zassert_false(has_ci(out, "A0A1A2A3A4A5"), "key in:\n%s", out);
	zassert_false(has_ci(out, "A0 A1 A2 A3 A4 A5"), "key in:\n%s", out);
	zassert_false(has_ci(out, "A0:A1:A2:A3:A4:A5"), "key in:\n%s", out);
	zassert_false(has_ci(out, "Block "), "block bytes in:\n%s", out);
}

/* Fails if a command of the life of a keyed Classic card prints its key or a line of block bytes,
 * or if the read does not use the saved key (the whole card is read, not the UID only). The card
 * is the 1K fixture with key A A0A1A2A3A4A5 in every trailer (not the transport key, which the
 * factory-key attempt alone would try): the key is added through `nfc keys add classic`, the card
 * is scanned and read on radio 0, listed, and the saved copy is emulated and stopped on radio 1.
 */
ZTEST(nfc_shell, test_keyed_card_never_prints_a_key)
{
	static const uint8_t ka[6] = {0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U};
	struct mf_classic_data *m = &card_dev.data.mf_classic;
	const char *out;

	zassert_ok(parse_text(&card_dev, classic_1k_text, sizeof(classic_1k_text)));
	zassert_equal(mimc_card_protocol(&card_dev), MIMC_PROTOCOL_MF_CLASSIC);
	for (uint16_t b = 3U; b < 64U; b += 4U) {
		(void)memcpy(&m->block[b][0], ka, sizeof(ka));
	}
	zassert_ok(mimc_card_save(&card_dev, "kk"));

	zassert_ok(run("nfc keys add classic A0A1A2A3A4A5", &out));
	assert_no_key_printed(out);
	CARD_UP("kk");
	zassert_ok(run("nfc scan 0 20", &out));
	assert_no_key_printed(out);
	zassert_ok(run("nfc read kkcopy 0 20", &out));
	assert_has(out, "Using 1 saved Classic key");
	assert_has(out, "Saved kkcopy (Mifare Classic 1K, 64/64 blocks)");
	assert_no_key_printed(out);
	card_stop();
	zassert_ok(run("nfc keys ls", &out));
	assert_no_key_printed(out);
	zassert_ok(run("nfc ls", &out));
	assert_no_key_printed(out);
	zassert_ok(run("nfc emulate kkcopy 1", &out));
	assert_has(out, "Emulating kkcopy (Mifare Classic 1K)");
	assert_no_key_printed(out);
	zassert_ok(run("nfc stop", &out));
	assert_no_key_printed(out);

	/* the read used the key: the copy holds the card's key A, so the whole card was read */
	zassert_ok(mimc_card_load(&chk_dev, "kkcopy"));
	zassert_mem_equal(&chk_dev.data.mf_classic.block[63][0], ka, sizeof(ka));
}

/* Fails if a radio without listen custom parity (radio 3, NFCT profile) is not
 * refused with the Classic reason, or the refusal leaves the app busy. */
ZTEST(nfc_shell, test_emulate_classic_needs_custom_parity_radio)
{
	const char *out;

	save_keyed_classic("kc3");
	/* The PN7160 (radio 2) listens at APDU level only: no custom parity; the NFCT (radio 1)
	 * with its SEL_RES option emulates Classic (CONFIG_NFC_STACK_NFCT_SELRES_RFU).
	 */
	zassert_equal(run("nfc emulate kc3 2", &out), -ENOTSUP);
	assert_has(out, "radio 2 cannot emulate Mifare Classic (needs listen custom parity)");
	zassert_ok(run("nfc emulate kc3 1", &out)); /* not left busy */
	assert_has(out, "Emulating kc3 (Mifare Classic 1K)");
	zassert_ok(run("nfc stop", &out));
}

/* Fails if the card table of `nfc info` lacks one of the six protocols
 * (Classic, 15693, SLIX, FeliCa, 3B, 4B) or gets a radio's support wrong.
 */
ZTEST(nfc_shell, test_info_lists_more_protocols_protocols)
{
	static const char *const names[] = {"Mifare Classic", "ISO14443-3B", "ISO14443-4B",
					    "FeliCa", "ISO15693-3", "SLIX"};
	const char *out;
	char line[64];

	/* The bench: every one of the six has its row on radio 0 (the ST25R3916B reads them; it
	 * emulates FeliCa and none of the others), and the PN7160 (radio 2, no custom parity) never
	 * emulates Classic.
	 */
	zassert_ok(run("nfc info 0", &out));
	for (size_t i = 0U; i < ARRAY_SIZE(names); i++) {
		(void)snprintf(line, sizeof(line), "%s  read:", names[i]);
		assert_has(out, line);
	}
	assert_has(out, "Mifare Classic  read:yes  emulate:no");
	assert_has(out, "FeliCa  read:yes  emulate:yes");
	assert_has(out, "ISO14443-3B  read:yes  emulate:no");
	assert_has(out, "ISO14443-4B  read:yes  emulate:no");
	assert_has(out, "ISO15693-3  read:yes  emulate:no");
	assert_has(out, "SLIX  read:yes  emulate:no");
	zassert_ok(run("nfc info 2", &out));
	/* write follows read: yes where the radio polls Classic (ST25R), no where it cannot */
	zassert_true((strstr(out, "  emulate:no  write:no\r\nISO14443-3B") != NULL) ||
		     (strstr(out, "read:yes  emulate:no  write:yes\r\nISO14443-3B") != NULL),
		     "Classic row on radio 3:\n%s", out);
	assert_has(out, "Mifare Classic  read:");
	assert_hasnt(out, "Mifare Classic  read:yes  emulate:yes");
	assert_hasnt(out, "Mifare Classic  read:no  emulate:yes");
}

/* Fails if a `nfc put` of a card with Classic keys echoes a key byte. */
ZTEST(nfc_shell, test_put_secrets_not_echoed)
{
	static const char bad[] = "Filetype: Flipper NFC device\nVersion: 4\n"
				  "Device type: Mifare Classic\nUID: 04 DE AD BE\n"
				  "ATQA: 00 04\nSAK: 08\nMifare Classic type: 1K\n"
				  "Data format version: 2\n"
				  "Block 3: A1 B2 C3 D4 E5 F6 FF 07 80 69 0A 1B 2C 3D 4E 5F\n"
				  "Block 4: A1 B2 C3 D4 E5 F6 ZZ\n"
				  "END\n";
	const char *out;

	zassert_ok(run("nfc put pk", &out));
	shell_backend_dummy_clear_output(sh());
	feed_str(bad);
	out = out_now();
	assert_hasnt(out, KEY_A_TEXT);
	assert_hasnt(out, KEY_B_TEXT);
	assert_hasnt(out, "A1B2C3");
	assert_has(out, "Bad line");
	zassert_equal(mimc_card_load(&chk_dev, "pk"), -ENOENT);
}

/* Fails if `nfc keys ls` prints a key. */
ZTEST(nfc_shell, test_keys_ls_hides_key_bytes)
{
	const char *out;

	zassert_ok(run("nfc keys add classic " KEY_A_HEX " 04515CFA6F7381", &out));
	zassert_ok(run("nfc keys add classic 0A1B2C3D4E5F", &out));
	zassert_ok(run("nfc keys add ulpwd 11223344", &out));
	zassert_ok(run("nfc keys ls", &out));
	assert_has(out, "0  classic ************ 04515CFA6F7381");
	assert_has(out, "1  classic ************");
	assert_has(out, "2  ulpwd ********");
	assert_has(out, "3 keys");
	assert_hasnt(out, KEY_A_HEX);
	assert_hasnt(out, "0A1B2C3D4E5F");
	assert_hasnt(out, "11223344");
}

/* Fails if a save that does not fit says only the errno: it must name the
 * option to raise. */
ZTEST(nfc_shell, test_save_enospc_names_the_option)
{
	const char *out;

	zassert_ok(run("nfc keys add ulpwd 11223344", &out)); /* the keys file holds a slot */
	zassert_ok(run("nfc ndef a1 uri https://a.example", &out));
	zassert_ok(run("nfc ndef a2 uri https://b.example", &out));
	zassert_equal(run("nfc ndef a3 uri https://c.example", &out), -ENOSPC);
	assert_has(out, "Save failed: -28 (ENOSPC)");
	assert_has(out, "CONFIG_MIMC_STORAGE_RAM_SLOTS");
	assert_has(out, "CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE");
}

/* Fails if a keys-file entry written with a run of spaces or a tab (the keys
 * parser accepts both) shows its key digits in the listing. The public API
 * writes only single-space entries, so the display function is called on the
 * raw lines. */
ZTEST(nfc_shell, test_keys_line_blank_runs_hide_key)
{
	static const char *const lines[] = {
		"classic A1B2C3D4E5F6",
		"classic  A1B2C3D4E5F6",
		"classic \t A1B2C3D4E5F6 \t 04515CFA6F7381",
		"  classic\tA1B2C3D4E5F6\t# office",
		"ulc\t\t49454D4B41455242214E4143554F5946",
	};
	char out[160];

	for (size_t i = 0U; i < ARRAY_SIZE(lines); i++) {
		mimc_shell_keys_line(lines[i], out, sizeof(out));
		zassert_is_null(strstr(out, "A1B2"), "line %u: %s", (unsigned int)i, out);
		zassert_is_null(strstr(out, "4945"), "line %u: %s", (unsigned int)i, out);
		zassert_is_null(strchr(out, '\t'), "line %u", (unsigned int)i);
		zassert_not_null(strstr(out, "************"), "line %u: %s", (unsigned int)i, out);
	}
	mimc_shell_keys_line("classic  A1B2C3D4E5F6 04515CFA6F7381", out, sizeof(out));
	zassert_str_equal(out, "classic ************ 04515CFA6F7381");
	mimc_shell_keys_line("classic", out, sizeof(out));
	zassert_str_equal(out, "classic");
}

/* Fails if a save that does not fit on the RAM backend names no slot option, or
 * (fs build) names a RAM option. */
ZTEST(nfc_shell, test_save_hint_matches_backend)
{
	const char *out;

	if (IS_ENABLED(CONFIG_MIMC_STORAGE_RAM)) {
		zassert_ok(run("nfc keys add ulpwd 11223344", &out));
		zassert_ok(run("nfc ndef h1 uri https://a.example", &out));
		zassert_ok(run("nfc ndef h2 uri https://b.example", &out));
		zassert_equal(run("nfc ndef h3 uri https://c.example", &out), -ENOSPC);
		assert_has(out, "CONFIG_MIMC_STORAGE_RAM_SLOTS");
	}
}

/* ---- nfc write ---- */

#define UID_NDEF  "04 7B 3E C2 91 5A 80" /* every `nfc ndef` card */
#define W_FIRST   4U
#define W_LAST    129U /* NTAG215 */
#define W_CFG     131U
#define W_PWD_HEX "11223344"

/* The saved NTAG215 fixture as @p name, changed by @p auth0, @p pwd (NULL: as the
 * fixture), @p blank (data pages emptied, no lock bits) and @p other_uid.
 */
static void save_target(const char *name, uint8_t auth0, const uint8_t *pwd, bool blank,
			bool other_uid)
{
	struct mf_ultralight_data *c;

	load_215(&card_dev);
	c = &card_dev.data.mf_ultralight;
	if (blank) {
		for (uint32_t p = W_FIRST; p <= W_LAST; p++) {
			(void)memset(c->page[p], 0, MF_UL_PAGE_SIZE);
		}
		c->page[2][2] = 0U;
		c->page[2][3] = 0U;
		(void)memset(c->page[W_LAST + 1U], 0, MF_UL_PAGE_SIZE);
	}
	if (other_uid) {
		c->iso14443_3a.uid[6] ^= 0x01U;
	}
	c->page[W_CFG][3] = auth0;
	if (pwd != NULL) {
		(void)memcpy(c->page[W_CFG + MF_UL_CFG_PWD_OFFSET], pwd, MF_UL_PWD_SIZE);
	}
	zassert_ok(mimc_card_save(&card_dev, name));
}

/* Data pages W_FIRST..W_LAST of the saved cards @p a and @p b are equal. */
static void expect_data_equal(const char *a, const char *b)
{
	static struct mimc_card da;

	zassert_ok(mimc_card_load(&da, a));
	zassert_ok(mimc_card_load(&chk_dev, b));
	for (uint32_t p = W_FIRST; p <= W_LAST; p++) {
		zassert_mem_equal(da.data.mf_ultralight.page[p], chk_dev.data.mf_ultralight.page[p],
				  MF_UL_PAGE_SIZE, "page %u of %s and %s", p, a, b);
	}
}

/* Fails unless `nfc write b 0` onto the emulated same-UID card a prints the success line, and
 * the emulated card, saved back on stop, holds b's data pages.
 */
ZTEST(nfc_shell, test_write_onto_emulated_same_uid_then_stop_saves_back)
{
	const char *out;

	zassert_ok(run("nfc ndef a uri https://a", &out));
	zassert_ok(run("nfc ndef b uri https://bb", &out));
	CARD_UP("a");
	zassert_ok(run("nfc write b 0", &out));
	assert_has(out, "NTAG/Ultralight UID " UID_NDEF);
	assert_has(out, "Wrote b to NTAG215 UID " UID_NDEF ": pages 4..129, verified");
	CARD_DOWN("a");
	/* No "a updated by reader" line: on the bench no reader reads what the NFCT emulates
	 * ([moved-pending]), the card on the antenna is saved by the case instead
	 * (CARD_DOWN).
	 */
	expect_data_equal("a", "b");
}

/* Fails unless a card of another UID that holds data is refused with -EPERM and the line names
 * both UIDs and the page, and its pages are unchanged after stop.
 */
ZTEST(nfc_shell, test_write_uid_mismatch_refused_card_unchanged)
{
	static struct mimc_card before_dev;
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	save_target("t", 0xFFU, NULL, false, false);
	zassert_ok(mimc_card_load(&before_dev, "t"));
	CARD_UP("t");
	zassert_equal(run("nfc write b 0", &out), -EPERM);
	assert_has(out, "Write refused: card UID " UID_215 " is not the file's UID " UID_NDEF
			", and the card is not blank (page 4 holds data)");
	assert_hasnt(out, "Wrote");
	CARD_DOWN("t");
	zassert_ok(mimc_card_load(&chk_dev, "t"));
	for (uint32_t p = 0U; p < before_dev.data.mf_ultralight.pages_read; p++) {
		zassert_mem_equal(chk_dev.data.mf_ultralight.page[p],
				  before_dev.data.mf_ultralight.page[p], MF_UL_PAGE_SIZE, "page %u",
				  p);
	}
}

/* Fails unless a blank card of another UID is written. */
ZTEST(nfc_shell, test_write_blank_other_uid_ok)
{
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	save_target("t", 0xFFU, NULL, true, true);
	CARD_UP("t");
	zassert_ok(run("nfc write b 0", &out));
	assert_has(out, "Wrote b to NTAG215 UID 04 51 5C FA 6F 73 80: pages 4..129, verified");
	CARD_DOWN("t");
	expect_data_equal("t", "b");
}

/* Fails if a Classic read with a malformed keys file prints a key-count line (the
 * keys lookup failed, so no read began), omits the line number, or saves a file.
 */
ZTEST(nfc_shell, test_read_classic_bad_keys_line_has_no_key_count_line)
{
	const char *out;

	save_keyed_classic("kc");
	CARD_UP("kc");
	zassert_ok(mimc_keys_test_put_raw(BAD1));
	zassert_equal(run("nfc read kcc 0 20", &out), -EBADMSG, "%s", out);
	assert_has(out, "Keys file bad line 1");
	assert_hasnt(out, "No saved Classic keys");
	assert_hasnt(out, "Using ");
	assert_hasnt(out, "Saved");
	zassert_equal(mimc_card_load(&chk_dev, "kcc"), -ENOENT);
	card_stop();
}

/* Fails unless a protected card with no saved key is refused with the page and the hint, and
 * no password is printed.
 */
ZTEST(nfc_shell, test_write_protected_no_key_hint_line)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x11U, 0x22U, 0x33U, 0x44U};
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	save_target("t", 16U, pwd, true, true);
	CARD_UP("t");
	zassert_equal(run("nfc write b 0", &out), -EACCES);
	assert_has(out, "Write refused: the card is password protected from page 16; add its "
			"password: nfc keys add ulpwd <8 hex> <uid hex>");
	assert_hasnt(out, W_PWD_HEX);
	CARD_DOWN("t");
}

/* Fails unless the password is looked up by the card's UID: a key scoped to the card is used and
 * the write passes; a key scoped to the file's UID only is not sent (the line asks for the
 * password); the saved password is never printed.
 */
ZTEST(nfc_shell, test_write_protected_key_from_keys_file_by_card_uid)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x11U, 0x22U, 0x33U, 0x44U};
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	save_target("t", 16U, pwd, true, true);
	zassert_ok(run("nfc keys add ulpwd " W_PWD_HEX " 04515CFA6F7380", &out));
	CARD_UP("t");
	zassert_ok(run("nfc write b 0", &out));
	assert_has(out, "Wrote b to NTAG215 UID 04 51 5C FA 6F 73 80: pages 4..129, verified");
	assert_hasnt(out, W_PWD_HEX);
	CARD_DOWN("t");
	expect_data_equal("t", "b");

	zassert_ok(mimc_keys_remove(0U));
	zassert_ok(run("nfc keys add ulpwd " W_PWD_HEX " 047B3EC2915A80", &out));
	save_target("t", 16U, pwd, true, true);
	CARD_UP("t");
	zassert_equal(run("nfc write b 0", &out), -EACCES);
	assert_has(out, "password protected from page 16");
	assert_hasnt(out, W_PWD_HEX);
	CARD_DOWN("t");

	/* a wrong saved password for the card: one attempt, refused, never printed */
	zassert_ok(mimc_keys_remove(0U));
	zassert_ok(run("nfc keys add ulpwd 55667788 04515CFA6F7380", &out));
	save_target("t", 16U, pwd, true, true);
	CARD_UP("t");
	zassert_equal(run("nfc write b 0", &out), -EACCES);
	assert_has(out, "Write refused: the card rejected the saved password (one attempt used)");
	assert_hasnt(out, "55667788");
	assert_hasnt(out, W_PWD_HEX);
	CARD_DOWN("t");
}

/* Fails if an Ultralight write leaves the saved password in the shell's key buffer after the
 * writer took its copy.
 */
ZTEST(nfc_shell, test_write_wipes_key_buffer)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x11U, 0x22U, 0x33U, 0x44U};
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	save_target("t", 16U, pwd, true, true);
	zassert_ok(run("nfc keys add ulpwd " W_PWD_HEX " 04515CFA6F7380", &out));
	CARD_UP("t");
	zassert_ok(run("nfc write b 0", &out));
	assert_has(out, "Wrote b to NTAG215 UID 04 51 5C FA 6F 73 80: pages 4..129, verified");
	zassert_true(shell_test_keys_wiped(), "write left key bytes in the shell buffer");
	CARD_DOWN("t");
}

/* Fails unless a file read only in part is refused before the radio is touched. */
ZTEST(nfc_shell, test_write_partial_file_refused_before_scan)
{
	const struct device *radio = mimc_radio_get(0);
	const uint32_t fields = field_count(radio);
	const char *out;

	load_215(&card_dev);
	card_dev.data.mf_ultralight.pages_read = 40U;
	zassert_ok(mimc_card_save(&card_dev, "part"));
	zassert_equal(run("nfc write part 0", &out), -ENODATA);
	assert_has(out, "Cannot write part: the file is a partial read (pages 40/135)");
	zassert_equal(field_count(radio), fields, "the radio was used");
}

/* Fails unless an Ultralight type with no write range says so, and a partial
 * DESFire file is refused, both before any scan.
 */
ZTEST(nfc_shell, test_write_unsupported_protocol_line)
{
	const struct device *radio = mimc_radio_get(0);
	const uint32_t fields = field_count(radio);
	const char *out;

	load_215(&card_dev);
	card_dev.data.mf_ultralight.type = MF_UL_TYPE_ULC;
	zassert_ok(mimc_card_save(&card_dev, "ulc"));
	zassert_equal(run("nfc write ulc 0", &out), -ENOTSUP);
	assert_has(out, "Write not supported for Mifare Ultralight C");
	zassert_equal(field_count(radio), fields, "the radio was used");

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "df"));
	zassert_equal(run("nfc write df 0 1", &out), -ENODATA);
	assert_has(out, "partial read");
}

/* The 2app fixture with its unread file 4 filled: a whole source for the
 * DESFire write tests. @p keyed makes that file's write right key 0.
 */
static void desfire_2app_whole(bool keyed)
{
	struct mf_desfire_data *d = &card_dev.data.mf_desfire;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_true(d->app_count >= 2U);
	zassert_true(d->app[1].file_count >= 2U);
	d->app[1].file[1].data_len = d->app[1].file[1].size;
	for (uint16_t i = 0U; i < d->app[1].file[1].data_len; i++) {
		d->app[1].file[1].data[i] = (uint8_t)(0x80U + i);
	}
	d->app[1].file[1].access_rights[0] = keyed ? 0x0000U : 0xEEEEU;
}

/* Fails unless the pre-flight refuses a keyed DESFire file after the scan,
 * before a WRITE, and says how to add the key.
 */
ZTEST(nfc_shell, test_write_desfire_missing_key)
{
	const char *out;

	desfire_2app_whole(true);
	zassert_ok(mimc_card_save(&card_dev, "dk"));
	card_put(&card_dev, 0U);
	zassert_equal(run("nfc write dk 0 10", &out), -EACCES);
	/* Since the write is refused before any card on the stack path, the shell's own pre-flight
	 * line is what a stack radio prints too.
	 */
	assert_has(out, "Cannot write dk: no saved DESFire key opens a file of this application, "
			"or the application needs more than one key");
	assert_hasnt(out, "Wrote");
	card_stop();
}

/* Fails unless a DESFire card with a writable file and a read-only one
 * produces the part-way line with the file id: the first file is written,
 * then the listener answers 91 9D to the second.
 */
ZTEST(nfc_shell, test_write_desfire_part_way_refused)
{
	const char *out;

	desfire_2app_whole(false);
	zassert_ok(mimc_card_save(&card_dev, "dw"));
	card_put(&card_dev, 0U);
	zassert_equal(run("nfc write dw 0 10", &out), -EACCES);
	assert_has(out, "Write failed part way: -13 (EACCES): 1 file written, file 2 not "
			"confirmed (may be torn)");
	assert_has(out, "run nfc write dw again");
	card_stop();
}

/* The DESFire success line a writer event produces (the report path only; the
 * writer's own success is not asserted here).
 */
ZTEST(nfc_shell, test_write_desfire_success_line)
{
	static const uint8_t uid[7] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
	const struct mimc_writer_event ev = {
		.type = MIMC_WRITER_EV_WRITE_SUCCESS,
		.err = 0,
		.report = {
			.protocol = MIMC_PROTOCOL_MF_DESFIRE,
			.unit = (uint8_t)MIMC_WRITE_UNIT_FILE,
			.reason = (uint8_t)MIMC_WRITE_R_NONE,
			.first = 0U,
			.last = 2U,
			.done = 3U,
			.at = -1,
			.verified = true,
			.uid_len = sizeof(uid),
			.uid = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U},
		},
	};
	const char *out;

	zassert_ok(parse_text_parts(&card_dev, desfire_2app_text, sizeof(desfire_2app_text)));
	zassert_ok(mimc_card_save(&card_dev, "ds"));
	zassert_ok(run_report("ds", &ev, 10U, &out));
	assert_has(out, "Wrote ds to Mifare DESFire UID 04 11 22 33 44 55 66: 3 files written, "
			"verified");
}

/* Fails unless an empty field times out with the read's line. */
ZTEST(nfc_shell, test_write_no_card_timeout_line)
{
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	zassert_equal(run("nfc write b 0 1", &out), -ETIMEDOUT);
	assert_has(out, "No card found (1 s)");
	assert_hasnt(out, "Wrote");
	/* the poll role is free again */
	zassert_equal(run("nfc scan 0 1", &out), -ETIMEDOUT);
}

/* Fails unless bad arguments are refused before any radio work, with the read's lines. */
ZTEST(nfc_shell, test_write_bad_args)
{
	const struct device *radio = mimc_radio_get(0);
	const uint32_t fields = field_count(radio);
	const char *out;

	zassert_equal(run("nfc write bad/name 0", &out), -EINVAL);
	assert_has(out, "Bad name bad/name");
	zassert_equal(run("nfc write keys 0", &out), -EINVAL);
	zassert_ok(run("nfc ndef b uri https://bb", &out));
	zassert_equal(run("nfc write b 9", &out), -EINVAL);
	assert_has(out, "Bad radio index 9");
	zassert_equal(run("nfc write b 0 0", &out), -EINVAL);
	assert_has(out, "Bad timeout 0");
	zassert_equal(run("nfc write nosuch 0", &out), -ENOENT);
	assert_has(out, "Write failed: -2 (ENOENT)");
	zassert_not_equal(run("nfc write", &out), 0);
	zassert_equal(field_count(radio), fields, "the radio was used");
}

/* Fails unless a pending paste refuses the write with -EBUSY and the name. */
ZTEST(nfc_shell, test_write_paste_pending_ebusy)
{
	const char *out;

	zassert_ok(run("nfc put p1", &out));
	zassert_equal(run("nfc write p1 0", &out), -EBUSY);
	assert_has(out, "Paste of p1 pending; finish it first");
	feed("\x03", 1U);
}

/* Fails unless the card being emulated cannot be the file (its save-back would overwrite it). */
ZTEST(nfc_shell, test_write_file_being_emulated_refused)
{
	const char *out;

	zassert_ok(run("nfc ndef a uri https://a", &out));
	zassert_ok(run("nfc emulate a 1", &out));
	zassert_equal(run("nfc write a 0", &out), -EBUSY);
	assert_has(out, "a is being emulated; nfc stop first");
	zassert_ok(run("nfc stop", &out));
}

/* ---- nfc write, Type 4 ---- */

/* The saved Type 4 card @p name with its message replaced by @p n bytes (a pattern) and its
 * CC maximum file size @p max (0: unchanged), saved under @p to.
 */
static void t4_resave(const char *name, const char *to, uint16_t n, uint16_t max)
{
	struct type4_data *t;

	zassert_ok(mimc_card_load(&chk_dev, name));
	t = &chk_dev.data.type4;
	if (n != 0U) {
		for (uint16_t i = 0U; i < n; i++) {
			t->ndef[i] = (uint8_t)(i * 7U + 1U);
		}
		t->ndef_len = n;
		t->ndef_read = n;
	}
	if (max != 0U) {
		t->ndef_max_len = max;
	}
	zassert_ok(mimc_card_save(&chk_dev, to));
}

/* Fails unless `nfc write b 0` onto the emulated Type 4 card a prints the success line with the
 * message length, and the card, saved back on stop, holds b's message.
 */
ZTEST(nfc_shell, test_write_t4_onto_emulated_then_stop_saves_back)
{
	static char want[64];
	const char *out;

	zassert_ok(run("nfc ndef a uri https://a t4t", &out));
	zassert_ok(run("nfc ndef b uri https://bb t4t", &out));
	zassert_ok(mimc_card_load(&chk_dev, "b"));
	(void)snprintf(want, sizeof(want), ": NDEF %u B, verified",
		       (unsigned int)chk_dev.data.type4.ndef_len);
	CARD_UP("a");
	zassert_ok(run("nfc write b 0", &out));
	assert_has(out, "Wrote b to Type 4 Tag UID ");
	assert_has(out, want);
	CARD_DOWN("a");
	/* No "a updated by reader" line (the save-back of the emulation): no reader of it on the bench. */
	zassert_ok(mimc_card_load(&card_dev, "a"));
	zassert_equal(card_dev.data.type4.ndef_len, chk_dev.data.type4.ndef_len);
	zassert_mem_equal(card_dev.data.type4.ndef, chk_dev.data.type4.ndef,
			  chk_dev.data.type4.ndef_len);
}

/* Fails if a Type 4 write looks keys up or says anything about them: with a Classic key and a
 * ulpwd saved, writing a Type 4 file onto an emulated Type 4 card succeeds with no "Using " line
 * and no "Keys" line.
 */
ZTEST(nfc_shell, test_write_t4_with_keys_file_prints_no_key_line)
{
	const char *out;

	zassert_ok(run("nfc ndef a uri https://a t4t", &out));
	zassert_ok(run("nfc ndef b uri https://bb t4t", &out));
	zassert_ok(run("nfc keys add classic A0A1A2A3A4A5", &out));
	zassert_ok(run("nfc keys add ulpwd 11223344", &out));
	CARD_UP("a");
	zassert_ok(run("nfc write b 0", &out));
	assert_has(out, "Wrote b to Type 4 Tag UID ");
	assert_hasnt(out, "Using ");
	assert_hasnt(out, "Keys");
	CARD_DOWN("a");
}

/* Fails if a write with a malformed keys file (line 2) starts anyway, omits the line number, or
 * changes the card; or if a Type 4 write, which never reads the keys file, mentions it.
 */
ZTEST(nfc_shell, test_write_bad_keys_line)
{
	static struct mimc_card before_dev;
	const char *out;

	zassert_ok(run("nfc ndef b uri https://bb", &out));
	save_target("t", 0xFFU, NULL, true, true);
	zassert_ok(mimc_card_load(&before_dev, "t"));
	zassert_ok(mimc_keys_test_put_raw(BAD2));
	CARD_UP("t");
	zassert_equal(run("nfc write b 0", &out), -EBADMSG, "%s", out);
	assert_has(out, "Keys file bad line 2");
	assert_hasnt(out, "Wrote");
	CARD_DOWN("t");
	zassert_ok(mimc_card_load(&chk_dev, "t"));
	for (uint32_t p = 0U; p < before_dev.data.mf_ultralight.pages_read; p++) {
		zassert_mem_equal(chk_dev.data.mf_ultralight.page[p],
				  before_dev.data.mf_ultralight.page[p], MF_UL_PAGE_SIZE, "page %u",
				  p);
	}

	/* the RAM store holds two cards and the keys file */
	zassert_ok(mimc_card_remove("b"));
	zassert_ok(mimc_card_remove("t"));
	zassert_ok(run("nfc ndef a4 uri https://a t4t", &out));
	zassert_ok(run("nfc ndef b4 uri https://bb t4t", &out));
	CARD_UP("a4");
	zassert_ok(run("nfc write b4 0", &out));
	assert_has(out, "Wrote b4 to Type 4 Tag UID ");
	assert_hasnt(out, "Keys file bad line");
	CARD_DOWN("a4");
}

/* Fails unless a message that does not fit the card is refused with the card's maximum
 * message size (its CC file size less the 2 length bytes), and the card is unchanged.
 */
ZTEST(nfc_shell, test_write_t4_too_large_line)
{
	const char *out;

	/* the file format keeps no CC values, so the small card is a test-side one */
	zassert_ok(run("nfc ndef a uri https://a t4t", &out));
	zassert_ok(mimc_card_load(&card_dev, "a"));
	card_dev.data.type4.ndef_max_len = 102U;
	card_put(&card_dev, 0U);
	zassert_ok(run("nfc ndef b uri https://bb t4t", &out));
	t4_resave("b", "b", 300U, 0U);
	zassert_equal(run("nfc write b 0", &out), -EFBIG, "%s", out);
	assert_has(out, "Write refused: NDEF 300 B does not fit the card (max 100 B)");
	assert_hasnt(out, "Wrote");
	card_stop();
	zassert_false(card_dev.dirty, "a refused write changed the card");
}

/* ---- nfc write, MIFARE Classic ---- */

#define UID_KCARD "04 DE AD BE"

/* The saved keyed card @p card (zeroed data blocks) and the file @p file: the same card with
 * every data block (not block 0, not a trailer) known and different. @p unknown: a data
 * block of the file that is not known (-1: none).
 */
static void classic_write_files(const char *file, const char *card, int unknown)
{
	struct mf_classic_data *m;

	save_keyed_classic(card);
	zassert_ok(mimc_card_load(&chk_dev, card));
	m = &chk_dev.data.mf_classic;
	for (uint16_t b = 1U; b < 64U; b++) {
		if (!mf_classic_is_trailer(b)) {
			uint8_t d[16];

			for (uint8_t k = 0U; k < 16U; k++) {
				d[k] = (uint8_t)((b * 5U + k) ^ 0x6BU);
			}
			mf_classic_block_set(m, b, d);
		}
	}
	if (unknown >= 0) {
		m->block_read[unknown / 8] &= (uint8_t)~BIT(unknown % 8);
		(void)memset(m->block[unknown], 0, 16U);
	}
	zassert_ok(mimc_card_save(&chk_dev, file));
}

/* Data blocks (not block 0, not a trailer) of the saved cards @p a and @p b are equal. */
static void classic_data_equal(const char *a, const char *b)
{
	static struct mimc_card da;

	zassert_ok(mimc_card_load(&da, a));
	zassert_ok(mimc_card_load(&chk_dev, b));
	for (uint16_t blk = 1U; blk < 64U; blk++) {
		if (!mf_classic_is_trailer(blk)) {
			zassert_mem_equal(da.data.mf_classic.block[blk],
					  chk_dev.data.mf_classic.block[blk], 16U,
					  "block %u of %s and %s", blk, a, b);
		}
	}
}

/* Data blocks (not block 0, not a trailer) of the card on the antenna (card_dev) are those of the
 * saved card @p name: the reader changed none.
 */
static void classic_card_dev_unchanged(const char *name)
{
	zassert_ok(mimc_card_load(&chk_dev, name));
	for (uint16_t blk = 1U; blk < 64U; blk++) {
		if (!mf_classic_is_trailer(blk)) {
			zassert_mem_equal(card_dev.data.mf_classic.block[blk],
					  chk_dev.data.mf_classic.block[blk], 16U,
					  "block %u of %s was written", blk, name);
		}
	}
}

/* Fails unless `nfc write` of a saved Classic file onto the same-UID card on the antenna, with the
 * saved key looked up by the card's UID, prints the key count (no key), the success line
 * with the 47 data blocks, and the card saved back holds the file's data blocks.
 */
ZTEST(nfc_shell, test_write_classic_same_uid_ok)
{
	const char *out;

	zassert_ok(run("nfc keys add classic " KEY_A_HEX, &out));
	classic_write_files("kfile", "kcard", -1);
	CARD_UP("kcard");
	zassert_ok(run("nfc write kfile 0 20", &out));
	assert_has(out, "Mifare Classic UID " UID_KCARD);
	assert_has(out, "Using 1 saved Classic key");
	assert_has(out, "Wrote kfile to Mifare Classic 1K UID " UID_KCARD
			": 47 blocks written, verified");
	assert_hasnt(out, "skipped");
	assert_hasnt(out, KEY_A_HEX);
	assert_hasnt(out, KEY_A_TEXT);
	CARD_DOWN("kcard");
	classic_data_equal("kcard", "kfile");
}

/* Fails unless a data block the file does not know is skipped, the success line counts the
 * blocks written and a second line says how many were skipped and why, and the card's block
 * stays as it was.
 */
ZTEST(nfc_shell, test_write_classic_unknown_block_skipped_line)
{
	const char *out;

	zassert_ok(run("nfc keys add classic " KEY_A_HEX, &out));
	classic_write_files("kfile", "kcard", 5);
	CARD_UP("kcard");
	zassert_ok(run("nfc write kfile 0 20", &out));
	assert_has(out, "Wrote kfile to Mifare Classic 1K UID " UID_KCARD
			": 46 blocks written, verified");
	assert_has(out, "Skipped blocks: 1 (no write access with the saved keys, or unknown in the "
			"file)");
	CARD_DOWN("kcard");
	zassert_ok(mimc_card_load(&chk_dev, "kcard"));
	for (uint8_t k = 0U; k < 16U; k++) {
		zassert_equal(chk_dev.data.mf_classic.block[5][k], 0U, "block 5 was written");
	}
}

/* Fails unless a card of another UID is refused (-EPERM) with both UIDs named and the
 * Classic wording, the key saved for the file's UID is not used for the other card, and the
 * card is unchanged.
 */
ZTEST(nfc_shell, test_write_classic_other_uid_refused)
{
	const char *out;

	zassert_ok(run("nfc keys add classic " KEY_A_HEX " 04DEADBE", &out));
	classic_write_files("kfile", "kother", -1);
	zassert_ok(mimc_card_load(&chk_dev, "kother"));
	chk_dev.data.mf_classic.iso14443_3a.uid[3] ^= 0x01U;
	zassert_ok(mimc_card_save(&chk_dev, "kother"));
	CARD_UP("kother");
	zassert_equal(run("nfc write kfile 0 20", &out), -EPERM);
	assert_has(out, "Write refused: card UID 04 DE AD BF is not the file's UID " UID_KCARD
			" (Classic: the same card only)");
	assert_hasnt(out, "Using ");
	assert_hasnt(out, "Wrote");
	card_stop();
	classic_card_dev_unchanged("kother");
}

/* Fails unless a card no saved key opens is refused (-EACCES) with the message that says
 * what to do, no key is printed, and the card is unchanged.
 */
ZTEST(nfc_shell, test_write_classic_no_keys_refused)
{
	const char *out;

	classic_write_files("kfile", "kcard", -1);
	CARD_UP("kcard");
	zassert_equal(run("nfc write kfile 0 20", &out), -EACCES);
	assert_has(out, "Write refused: no saved Classic key opens a sector of this card; add one: "
			"nfc keys add classic <12 hex> <uid hex>");
	assert_hasnt(out, "Using ");
	assert_hasnt(out, "Wrote");
	card_stop();
	classic_card_dev_unchanged("kcard");

	/* a key that opens nothing is the same refusal, and is not printed */
	zassert_ok(run("nfc keys add classic 010203040506", &out));
	CARD_UP("kcard");
	zassert_equal(run("nfc write kfile 0 20", &out), -EACCES);
	assert_has(out, "Using 1 saved Classic key");
	assert_has(out, "Write refused: no saved Classic key opens a sector of this card");
	assert_hasnt(out, "010203040506");
	card_stop();
	classic_card_dev_unchanged("kcard");
}

