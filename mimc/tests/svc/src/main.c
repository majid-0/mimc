/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The app services (L4) on zephyr-nfc-stack's emulated readers: mimc_svc_read_card(), the
 * private card-read seam (scan, keys, read; no save), mimc_svc_clone() (the read plus the save)
 * and mimc_svc_verify() (the read compared with a reference).
 * Reader = radio 0, the emulated ST25R3916B; the card = a ".nfc" file loaded from the RAM
 * storage, its own listener hosted as a card model of the stack's test support on that radio's
 * antenna (common/nfcs_card/nfcs_card_dev.h). Radio 1 is the emulated PN7160, for the calls that
 * must refuse a second caller on any radio.
 *
 * Cases that wait for something outside this repository say so and skip (ztest_test_skip()):
 * the Classic cases (the stack's public card model has no Classic card), the replay cases that
 * read the replayed card (no reader model for a listening emulated chip) and the replay cases
 * that start a listen session (the emulated chips do not listen, and
 * mimc_nfcs_listener_start() refuses a NULL callback until a change of the stack). Each says which in
 * its comment and in TC_PRINT.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_svc.h>

#include "fixtures.h"
#include "nfcs_card_dev.h"
#include "proto_fixtures.h"
#include "storage/mimc_storage.h"
#include "svc/mimc_svc_priv.h"
#include "svc/mimc_svc_test.h"
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#include "l3/mimc_nfcs.h"
#endif

BUILD_ASSERT(!IS_ENABLED(CONFIG_SHELL), "the svc suite must link no shell");

#define RA         mimc_radio_get(0)
#define RB         mimc_radio_get(0) /* the radio a replay listens on: the one the reader uses */
#define RC         mimc_radio_get(1) /* the emulated PN7160 */
#define ANT        DEVICE_DT_GET(DT_ALIAS(nfc_radio0))
#define READ_T     K_SECONDS(10)
#define CARD_NAME  "card"
#define CARD_FILL  0xA5U
#define A_STACK    2048
#define UID_HEX_MAX ((2U * ISO14443_3A_UID_MAX) + 1U)
#define KEY_HEX_MAX ((2U * MF_UL_ULC_KEY_SIZE) + 1U)
/* A read that fails at the poller's activation ends after max_resets field cycles: well under
 * half of READ_T (the whole call takes 650 ms on mps2/an385 today).
 */
#define FAIL_FAST_MS 5000
/* The late card: served LATE_MS into a LATE_T call; the call ends at LATE_T (1010 ms today). */
#define LATE_T     K_MSEC(1000)
#define LATE_T_MS  1000
#define LATE_MS    300

static const uint8_t ntag215_uid[7] = {0x04U, 0x51U, 0x5CU, 0xFAU, 0x6FU, 0x73U, 0x81U};

static struct mimc_card card_dev;  /* loaded from "card", emulated on radio 1 */
static struct mimc_card read_dev;  /* the service's read */
static struct mimc_card other_dev; /* a second caller's device */
static struct mimc_card snap_dev;  /* a copy to prove "untouched" */
static struct mimc_card emu_dev;   /* the device a replay serves */
static struct mf_ultralight_data ref;
static struct mimc_svc_card card;
static struct mimc_svc_card other_card;

/* The activation of the card that is the poller's: the scan takes two (measured: silent from 3
 * gives -ETIMEDOUT at the READ stage with a 0 of 0 Ultralight model; silent from 1 or 2 loses
 * the card before the poller starts, which is another case).
 */
#define POLLER_ACT 3U

/* ---- the test-side card on the antenna of radio 0 ---- */

/* The card in the field: card_dev's own listener as a card model (nfcs_card_dev.h), which counts
 * the field-on events and the activations the reader caused, and from its @c silent_at-th
 * activation on answers nothing (a card that has left).
 */
static struct nfcs_card_dev cdev;

static void unserve(void)
{
	nfcs_card_dev_remove(&cdev, ANT);
}

/* Field-on events the card saw: a call that must not touch the radio leaves it as it was. */
static uint32_t field_ons(void)
{
	return (uint32_t)atomic_get(&cdev.field_ons);
}

/* ---- storage and keys ---- */

/* The fixture's ".nfc" text becomes the file @p name in the RAM storage, as
 * a file copied onto the board would be.
 */
static void seed_file(const char *name, enum fixture_id id)
{
	static struct mimc_storage_file f;
	const size_t n = fixtures[id].len;

	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, name, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)fixtures[id].text, n), (ssize_t)n,
		      "%s", fixtures[id].name);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
}

static void remove_if_present(const char *name)
{
	const int ret = mimc_card_remove(name);

	zassert_true((ret == 0) || (ret == -ENOENT), "remove %s: %d", name, ret);
}

static void clear_keys(void)
{
	uint32_t n = 0U;

	while ((mimc_keys_remove(0U) == 0) && (n < 64U)) {
		n++;
	}
	zassert_equal(mimc_keys_remove(0U), -ENOENT, "keys file not empty");
}

/* seed + mimc_card_load; the device must equal the test loader's model. */
static void load_card(enum fixture_id id)
{
	seed_file(CARD_NAME, id);
	zassert_ok(mimc_card_load(&card_dev, CARD_NAME), "%s", fixtures[id].name);
	zassert_equal(card_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_false(card_dev.dirty);
	zassert_ok(fixture_load(id, &ref));
	zassert_true(mf_ultralight_is_equal(&card_dev.data.mf_ultralight, &ref), "%s",
		     fixtures[id].name);
}

/* ---- helpers of this suite ---- */

/* Serve fixture @p id on the antenna; silent from activation @p stop_at (0 = never). */
static void serve(enum fixture_id id, uint32_t stop_at)
{
	load_card(id);
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, stop_at));
}

/* @p dev holds a loaded card (a stale result the service must not keep). */
static void prefill(struct mimc_card *dev)
{
	seed_file(CARD_NAME, FX_NTAG215);
	zassert_ok(mimc_card_load(dev, CARD_NAME));
	zassert_equal(dev->protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
}

static int count_cb(const char *name, size_t size, void *ctx)
{
	ARG_UNUSED(name);
	ARG_UNUSED(size);
	(*(uint32_t *)ctx)++;
	return 0;
}

static uint32_t file_count(void)
{
	uint32_t n = 0U;

	zassert_ok(mimc_card_list(count_cb, &n));
	return n;
}

/* A normal NTAG215 on radio 1 reads with 0 (the role and the lock were given back). */
static void expect_read_works(void)
{
	serve(FX_NTAG215, 0U);
	zassert_ok(mimc_svc_read_card(RA, &read_dev, READ_T, &card));
	unserve();
}

/* ---- tests ---- */

/* Fails if the card fields are not filled from the scan, or a save slipped in. */
ZTEST(svc, test_read_card_ntag215)
{
	uint32_t files;

	serve(FX_NTAG215, 0U);
	files = file_count();
	/* Only the served card's file: no call of this suite saves (a save from an earlier test
	 * would show here, one from this call below).
	 */
	zassert_equal(files, 1U, "%u files", files);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_read_card(RA, &read_dev, READ_T, &card));
	unserve();
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.protocols[0], MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(card.uid_len, 7U);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_equal(card.tech, MIMC_TECH_A);
	zassert_equal(card.keys_tried, 0U);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 133U, "pages_read %u",
		      read_dev.data.mf_ultralight.pages_read);
	zassert_equal(file_count(), files, "a file was saved");
}

/* Fails if the scanner is left running (the second call gets -EBUSY) or a stale
 * card is kept in dev.
 */
ZTEST(svc, test_read_card_no_card_times_out_and_resets_dev)
{
	int64_t t0;

	prefill(&read_dev);
	(void)memset(&card, CARD_FILL, sizeof(card));
	t0 = k_uptime_get();
	zassert_equal(mimc_svc_read_card(RA, &read_dev, K_SECONDS(1), &card), -ETIMEDOUT);
	zassert_true((k_uptime_get() - t0) < 3000, "took %lld ms", k_uptime_get() - t0);
	zassert_equal(card.n, 0U);
	zassert_equal(card.stage, MIMC_SVC_STAGE_SCAN);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_INVALID);
	zassert_equal(mimc_svc_read_card(RA, &read_dev, K_SECONDS(1), &card), -ETIMEDOUT);
	zassert_true(mimc_svc_test_keys_wiped());
}

/* The card answers the scan, then goes silent at the poller's activation.
 * Fails if *card is cleared on the error, dev is reset on a read failure, or
 * the claim leaks.
 */
ZTEST(svc, test_read_card_read_fails_card_found)
{
	int64_t t0;
	int ret;

	serve(FX_NTAG215, POLLER_ACT);
	(void)memset(&card, CARD_FILL, sizeof(card));
	t0 = k_uptime_get();
	ret = mimc_svc_read_card(RA, &read_dev, READ_T, &card);
	zassert_equal(ret, -ETIMEDOUT, "ret %d, stage %u", ret, card.stage);
	/* max_resets ends it, not the 10 s timeout */
	zassert_true((k_uptime_get() - t0) < FAIL_FAST_MS, "took %lld ms", k_uptime_get() - t0);
	unserve();
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.uid_len, 7U);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_equal(card.stage, MIMC_SVC_STAGE_READ);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 0U);
	zassert_equal(read_dev.data.mf_ultralight.pages_total, 0U);
	expect_read_works();
}

K_THREAD_STACK_DEFINE(a_stack, A_STACK);
static struct k_thread a_thread;
static int a_ret;

static void reader_a(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	a_ret = mimc_svc_read_card(RA, &read_dev, K_SECONDS(3), &card);
}

/* A concurrent call on any radio gets -EBUSY at once, dev untouched. The L3 poll claim is one
 * per role across all radios, so this proves the -EBUSY of a concurrent call (module lock or L3
 * claim), not the module lock specifically: test_read_card_module_lock_ebusy_with_l3_claim_free
 * does that.
 */
ZTEST(svc, test_read_card_second_call_ebusy)
{
	int64_t t0;

	a_ret = 1;
	(void)k_thread_create(&a_thread, a_stack, K_THREAD_STACK_SIZEOF(a_stack), reader_a, NULL,
			      NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_msleep(200);
	prefill(&other_dev);
	snap_dev = other_dev;
	for (uint8_t i = 0U; i < 2U; i++) {
		(void)memset(&other_card, CARD_FILL, sizeof(other_card));
		t0 = k_uptime_get();
		zassert_equal(mimc_svc_read_card(mimc_radio_get(i), &other_dev, K_SECONDS(1),
						&other_card), -EBUSY, "radio %u", i);
		zassert_true((k_uptime_get() - t0) < 500, "radio %u: %lld ms", i,
			     k_uptime_get() - t0);
		zassert_equal(other_card.n, 0U, "radio %u", i);
		zassert_mem_equal(&other_dev, &snap_dev, sizeof(other_dev), "radio %u: dev touched",
				  i);
	}
	zassert_ok(k_thread_join(&a_thread, K_SECONDS(10)));
	zassert_equal(a_ret, -ETIMEDOUT);
	expect_read_works();
}

static enum mimc_step idle_scan_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_CONTINUE;
}

/* Another module holds the poll role. Fails if the lock is not given back on
 * the L3 error. dev is reset: the scan step failed (step 12).
 */
ZTEST(svc, test_read_card_poll_role_taken_ebusy)
{
	prefill(&read_dev);
	zassert_ok(mimc_detect_start(RA, idle_scan_cb, NULL));
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_equal(mimc_svc_read_card(RA, &read_dev, K_SECONDS(1), &card), -EBUSY);
	zassert_equal(card.n, 0U);
	zassert_equal(card.stage, MIMC_SVC_STAGE_SCAN);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_INVALID);
	zassert_ok(mimc_detect_stop(RA));
	expect_read_works();
}

/* The module lock alone (the L3 poll claim is free): the module's waits and key buffer are
 * shared statics a second caller would touch before it reaches the L3 claim, and the claim is
 * free for a moment between one call's scan and read. Fails if the lock is removed or taken
 * after the first shared-state write.
 */
ZTEST(svc, test_read_card_module_lock_ebusy_with_l3_claim_free)
{
	uint32_t fields;
	int64_t t0;

	zassert_ok(mimc_detect_start(RA, idle_scan_cb, NULL)); /* the claim is free ... */
	zassert_ok(mimc_detect_stop(RA));                      /* ... and given back */
	prefill(&read_dev);
	snap_dev = read_dev;
	serve(FX_NTAG215, 0U); /* a card in the field: it sees every field the call would switch on */
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_true(mimc_svc_test_lock_take());
	fields = field_ons();
	t0 = k_uptime_get();
	zassert_equal(mimc_svc_read_card(RA, &read_dev, K_SECONDS(1), &card), -EBUSY);
	zassert_true((k_uptime_get() - t0) < 200, "took %lld ms", k_uptime_get() - t0);
	zassert_equal(card.n, 0U);
	zassert_equal(field_ons(), fields, "the field was switched on");
	zassert_mem_equal(&read_dev, &snap_dev, sizeof(read_dev), "dev touched");
	zassert_false(mimc_svc_test_lock_take());
	mimc_svc_test_lock_give();
	expect_read_works();
}

/* ---- keys ---- */

static void to_hex(const uint8_t *bin, size_t len, char *hex, size_t hexlen)
{
	zassert_equal(bin2hex(bin, len, hex, hexlen), 2U * len);
}

static void add_key(uint8_t kind, const uint8_t *key, size_t key_len, const uint8_t *uid,
		    size_t uid_len)
{
	static char kh[KEY_HEX_MAX];
	static char uh[UID_HEX_MAX];

	to_hex(key, key_len, kh, sizeof(kh));
	to_hex(uid, uid_len, uh, sizeof(uh));
	zassert_ok(mimc_keys_add(kind, kh, uh), "add %s %s", kh, uh);
}

/* The password page of a PWD_AUTH card, or NULL. */
static const uint8_t *model_pwd(const struct mf_ultralight_data *d)
{
	const int cfg = mf_ultralight_config_page(d->type);
	const uint8_t *pwd = NULL;

	if (((mf_ultralight_features(d->type) & MF_UL_F_PWD_AUTH) != 0U) && (cfg > 0)) {
		pwd = d->page[cfg + (int)MF_UL_CFG_PWD_OFFSET];
	}
	return pwd;
}

/* The saved ulpwd of the locked NTAG213 is in the module's key buffer during the read: the
 * whole card is read (45 of 45 pages) and the buffer is zero afterwards. Fails if a wipe is
 * missing on the read path.
 */
ZTEST(svc, test_read_card_key_buffer_wiped_after_a_keyed_read)
{
	load_card(FX_NTAG213_LOCKED); /* also ref = the fixture */
	zassert_not_null(model_pwd(&ref));
	add_key(MIMC_KEY_KIND_ULPWD, model_pwd(&ref), MF_UL_PWD_SIZE, ref.iso14443_3a.uid,
		ref.iso14443_3a.uid_len);
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));
	zassert_ok(mimc_svc_read_card(RA, &read_dev, READ_T, &card));
	unserve();
	zassert_equal(read_dev.data.mf_ultralight.pages_total, 45U);
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 45U, "pages_read %u",
		      read_dev.data.mf_ultralight.pages_read);
	zassert_true(mimc_svc_test_keys_wiped());
}

/* ---- one deadline for scan and read ---- */

static void late_serve(struct k_work *w)
{
	ARG_UNUSED(w);
	(void)nfcs_card_dev_place(&cdev, ANT, &card_dev, POLLER_ACT);
}

static K_WORK_DELAYABLE_DEFINE(late_work, late_serve);

/* The card comes LATE_MS into a LATE_T call (system work queue, late_work), answers the scan
 * and is silent for the read. The ONE deadline ends the read at LATE_T: the poller is stopped
 * mid-read, ABORTED, -EIO at stage READ. Fails if the read takes a fresh deadline: max_resets
 * then ends it later (about 1.2 s) with -ETIMEDOUT.
 */
ZTEST(svc, test_read_card_one_deadline_for_scan_and_read)
{
	int64_t t0;
	int64_t took;
	int ret;

	load_card(FX_NTAG215);
	(void)memset(&card, CARD_FILL, sizeof(card));
	t0 = k_uptime_get();
	zassert_equal(k_work_schedule(&late_work, K_MSEC(LATE_MS)), 1);
	ret = mimc_svc_read_card(RA, &read_dev, LATE_T, &card);
	took = k_uptime_get() - t0;
	unserve();
	zassert_equal(ret, -EIO, "ret %d, stage %u, took %lld ms", ret, card.stage, took);
	zassert_equal(card.stage, MIMC_SVC_STAGE_READ);
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_true(took < (LATE_T_MS + 100), "took %lld ms", took);
}

/* The stop after @p skip successful sessions of the call reports -EIO (a failed clean-up step:
 * the chip may not be idle), through the service's test seam.
 */
static void fail_stop_after(uint32_t skip)
{
	mimc_svc_test_fail_stop(skip, -EIO);
}

static void fail_stop_none(void)
{
	mimc_svc_test_fail_stop(0U, 0);
}

/* Fails if the -EIO of the scan's stop is dropped when the scan found the card: the call returns
 * it at stage SCAN with no read, and dev reset.
 */
ZTEST(svc, test_read_card_scan_stop_eio_is_returned)
{
	int ret;

	serve(FX_NTAG215, 0U);
	fail_stop_after(0U);
	ret = mimc_svc_read_card(RA, &read_dev, READ_T, &card);
	fail_stop_none();
	unserve();
	zassert_equal(ret, -EIO, "ret %d stage %u", ret, card.stage);
	zassert_equal(card.stage, MIMC_SVC_STAGE_SCAN);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_INVALID);
}

/* Fails if the -EIO of the read's stop is dropped when the read succeeded: the call returns it at
 * stage READ, and dev holds the card that was read.
 */
ZTEST(svc, test_read_card_read_stop_eio_is_returned)
{
	int ret;

	serve(FX_NTAG215, 0U);
	fail_stop_after(1U); /* the scan's stop goes through, the read's fails */
	ret = mimc_svc_read_card(RA, &read_dev, READ_T, &card);
	fail_stop_none();
	unserve();
	zassert_equal(ret, -EIO, "ret %d stage %u", ret, card.stage);
	zassert_equal(card.stage, MIMC_SVC_STAGE_READ);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 133U);
}

/* Fails if a partial read (no password for the pages above AUTH0) is a failure. */
ZTEST(svc, test_read_card_locked_ntag213_without_key_is_partial_success)
{
	serve(FX_NTAG213_LOCKED, 0U);
	zassert_ok(mimc_svc_read_card(RA, &read_dev, READ_T, &card));
	unserve();
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_true(read_dev.data.mf_ultralight.pages_read <
			     read_dev.data.mf_ultralight.pages_total,
		     "pages %u/%u", read_dev.data.mf_ultralight.pages_read,
		     read_dev.data.mf_ultralight.pages_total);
}

/* Fails if an 8-byte UID makes the key lookup fail (`Keys failed: -22` for V/F). */
ZTEST(svc, test_read_card_iso15693_has_no_key_lookup)
{
	static struct mimc_storage_file f;
	const struct proto_fixture *fx = proto_fixture_get("v_sample");

	zassert_not_null(fx);
	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, CARD_NAME, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)fx->text, fx->len), (ssize_t)fx->len);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	zassert_ok(mimc_card_load(&card_dev, CARD_NAME));
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));

	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_read_card(RA, &read_dev, READ_T, &card));
	unserve();
	zassert_equal(card.keys_tried, 0U);
	zassert_equal(card.uid_len, 8U);
	zassert_equal(card.tech, MIMC_TECH_V);
	/* The NXP ICODE UID (E0 04 01 ..) is reported SLIX, which replaces ISO15693-3. */
	zassert_equal(card.protocols[0], MIMC_PROTOCOL_SLIX, "protocol %u", card.protocols[0]);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_SLIX);
	zassert_equal(read_dev.data.slix.iso15693_3.block_count, 80U);
	zassert_equal(read_dev.data.slix.iso15693_3.blocks_read, 80U);
}

/* Fails if a key-lookup error is not returned as is from the KEYS stage, with
 * the card filled and dev reset.
 */
ZTEST(svc, test_read_card_bad_keys_file_is_stage_keys)
{
	static const char bad[] = "bogus 11223344\n";
	static struct mimc_storage_file f;

	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, MIMC_STORAGE_KEYS_NAME, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)bad, sizeof(bad) - 1U),
		      (ssize_t)(sizeof(bad) - 1U));
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	prefill(&read_dev);
	serve(FX_NTAG215, 0U);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_equal(mimc_svc_read_card(RA, &read_dev, READ_T, &card), -EBADMSG);
	unserve();
	zassert_equal(card.stage, MIMC_SVC_STAGE_KEYS);
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_INVALID);
	zassert_true(mimc_svc_test_keys_wiped());
	clear_keys();
	expect_read_works();
}

/* Fails if a field cycle happens before the arguments are checked (a card is in the field to
 * see it).
 */
ZTEST(svc, test_read_card_null_args)
{
	uint32_t fields;

	prefill(&read_dev);
	snap_dev = read_dev;
	serve(FX_NTAG215, 0U);
	fields = field_ons();
	zassert_equal(mimc_svc_read_card(NULL, &read_dev, K_SECONDS(1), &card), -EINVAL);
	zassert_equal(mimc_svc_read_card(RA, NULL, K_SECONDS(1), &card), -EINVAL);
	zassert_equal(mimc_svc_read_card(RA, &read_dev, K_SECONDS(1), NULL), -EINVAL);
	zassert_equal(field_ons(), fields);
	zassert_mem_equal(&read_dev, &snap_dev, sizeof(read_dev));
}

/* ---- mimc_svc_clone: the read plus the save ---- */

/* The names the clone tests save under; removed before every test. */
#define CLONE_NAME   "c1"
#define FAIL_NAME    "r2"
#define FULL_NAME    "c3"
static const char *const clone_names[] = {CLONE_NAME, FAIL_NAME, FULL_NAME, "f0", "f1", "f2",
					  "f3"};

/* A name one character over the limit: the test says 25 characters. */
BUILD_ASSERT(CONFIG_MIMC_STORAGE_NAME_MAX == 24, "the 25-character name is one too long");

/* Fails if the save is skipped. */
ZTEST(svc, test_clone_ntag215_saves)
{
	serve(FX_NTAG215, 0U);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_clone(RA, &read_dev, CLONE_NAME, READ_T, &card));
	unserve();
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.protocols[0], MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(card.uid_len, 7U);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_ok(mimc_card_load(&other_dev, CLONE_NAME));
	zassert_true(mimc_card_is_equal(&other_dev, &read_dev), "saved file differs");
}

/* No name: nothing is saved. The served card's own file is removed once it is loaded, so the
 * store is empty before the call. Fails if a NULL name saves under a default name.
 */
ZTEST(svc, test_clone_name_null_saves_nothing)
{
	serve(FX_NTAG215, 0U);
	remove_if_present(CARD_NAME);
	zassert_equal(file_count(), 0U);
	zassert_ok(mimc_svc_clone(RA, &read_dev, NULL, READ_T, &card));
	unserve();
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 133U);
	zassert_equal(file_count(), 0U, "a file was saved");
}

/* A card is in the field. Fails if the name is checked only at the save (the field is
 * switched on, the card found and dev filled first).
 */
ZTEST(svc, test_clone_bad_name_before_radio)
{
	static const char *const bad[] = {"bad.name", "keys", "abcdefghijklmnopqrstuvwxy"};
	uint32_t fields;

	zassert_equal(strlen(bad[2]), 25U);
	prefill(&read_dev);
	snap_dev = read_dev;
	serve(FX_NTAG215, 0U);
	fields = field_ons();
	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		(void)memset(&card, CARD_FILL, sizeof(card));
		zassert_equal(mimc_svc_clone(RA, &read_dev, bad[i], READ_T, &card), -EINVAL, "%s",
			      bad[i]);
		zassert_equal(card.n, 0U, "%s", bad[i]);
		zassert_equal(field_ons(), fields, "%s: field switched on", bad[i]);
		zassert_mem_equal(&read_dev, &snap_dev, sizeof(read_dev), "%s: dev touched",
				  bad[i]);
	}
	unserve();
}

/* Fails if a field cycle happens or dev changes before the arguments are checked. */
ZTEST(svc, test_clone_null_args)
{
	uint32_t fields;

	prefill(&read_dev);
	snap_dev = read_dev;
	serve(FX_NTAG215, 0U); /* a card in the field sees the field cycle */
	fields = field_ons();
	zassert_equal(mimc_svc_clone(NULL, &read_dev, CLONE_NAME, K_SECONDS(1), &card), -EINVAL);
	zassert_equal(mimc_svc_clone(RA, NULL, CLONE_NAME, K_SECONDS(1), &card), -EINVAL);
	zassert_equal(mimc_svc_clone(RA, &read_dev, CLONE_NAME, K_SECONDS(1), NULL), -EINVAL);
	zassert_equal(field_ons(), fields);
	zassert_mem_equal(&read_dev, &snap_dev, sizeof(read_dev));
	zassert_equal(mimc_card_load(&other_dev, CLONE_NAME), -ENOENT);
}

/* The card answers the scan, then goes silent at the poller's activation. Fails if a partial
 * card is saved after a failed read.
 */
ZTEST(svc, test_clone_read_failure_saves_nothing)
{
	int ret;

	serve(FX_NTAG215, POLLER_ACT);
	(void)memset(&card, CARD_FILL, sizeof(card));
	ret = mimc_svc_clone(RA, &read_dev, FAIL_NAME, READ_T, &card);
	zassert_equal(ret, -ETIMEDOUT, "ret %d, stage %u", ret, card.stage);
	unserve();
	zassert_true(mimc_svc_test_lock_take(), "module lock held after an error");
	mimc_svc_test_lock_give();
	zassert_equal(card.stage, MIMC_SVC_STAGE_READ);
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(mimc_card_load(&other_dev, FAIL_NAME), -ENOENT, "a file was saved");
}

/* The store is full (3 slots: the served card and two others), the clone saves under a NEW
 * name (an overwrite would use the spare staging slot). Fails if the stage is not set or the
 * read card is thrown away after the save error.
 */
ZTEST(svc, test_clone_save_enospc_keeps_card)
{
	static char fname[3] = "f0";
	int ret = 0;
	uint32_t saved = 0U;

	load_card(FX_NTAG215);
	while ((ret == 0) && (saved < 4U)) {
		fname[1] = (char)('0' + (char)saved);
		ret = mimc_card_save(&card_dev, fname);
		saved += (ret == 0) ? 1U : 0U;
	}
	zassert_equal(ret, -ENOSPC, "filler save %s: %d", fname, ret);
	zassert_equal(saved, (uint32_t)CONFIG_MIMC_STORAGE_RAM_SLOTS - 1U, "%u saved", saved);
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_equal(mimc_svc_clone(RA, &read_dev, FULL_NAME, READ_T, &card), -ENOSPC);
	unserve();
	zassert_true(mimc_svc_test_keys_wiped());
	zassert_equal(card.stage, MIMC_SVC_STAGE_SAVE);
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.tech, MIMC_TECH_A);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 133U, "pages_read %u",
		      read_dev.data.mf_ultralight.pages_read);
	zassert_equal(mimc_card_load(&other_dev, FULL_NAME), -ENOENT, "a file was saved");
}

/* No key for the pages above AUTH0: a partial read is a success, and it is saved. Fails if a
 * partial read is treated as a failure.
 */
ZTEST(svc, test_clone_locked_ntag213_without_key_saves_partial)
{
	serve(FX_NTAG213_LOCKED, 0U);
	zassert_ok(mimc_svc_clone(RA, &read_dev, CLONE_NAME, READ_T, &card));
	unserve();
	zassert_true(mimc_svc_test_keys_wiped());
	zassert_ok(mimc_card_load(&other_dev, CLONE_NAME), "not saved");
	zassert_equal(other_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_true(other_dev.data.mf_ultralight.pages_read <
			     other_dev.data.mf_ultralight.pages_total,
		     "pages %u/%u", other_dev.data.mf_ultralight.pages_read,
		     other_dev.data.mf_ultralight.pages_total);
}

/* ---- mimc_svc_replay_start / _stop ---- */

/* The stored cards the replay tests use; removed before every test. */
#define RP1        "rp1"
#define RP2        "rp2"
#define BIG_NAME   "big"
#define SMALL_NAME "small"
static const char *const replay_names[] = {RP1, RP2, BIG_NAME, SMALL_NAME};

/* A replay is a listen session on a radio. Things are missing on zephyr-nfc-stack today, and
 * the cases that need them skip:
 * - a reader for a listening emulated chip: the stack's test support only puts a card on the
 *   antenna of an emulated reader, so a case that reads the replayed card has no reader
 *   (pending_reader(); the gap is the stack's, and the asserts stay in the bodies);
 * - a listen session with no callback: mimc_svc_replay_start() starts one that way
 *   (mimc_listener.h allows it) and mimc_nfcs_listener_start() on a stack radio returns -EINVAL
 *   for it until a later change of the stack is on this branch;
 * - a listening emulated chip: at the pin before ccecfb33 the emulated ST25R3916B and PN7160 of
 *   this image answered mimc_listener_start() with -ENOTSUP, whatever the callback (measured, both
 *   radios), because a stack that polls started no listen. At ccecfb33 a stack that polls emulates
 *   on its radio, so the emulated ST25R3916B (radio 0, RB) starts a listen
 *   session and the probes below pass; the emulated PN7160 (an NCI controller) still refuses the
 *   frame kind of the NTAG215 card, as it must.
 * require_listen_without_callback() and require_listen() probe the call, so the cases run by
 * themselves on a radio that listens.
 */
static void pending_reader(void)
{
	TC_PRINT("pending: no reader for a listening emulated chip (stack test support)\n");
	ztest_test_skip();
}

static enum mimc_step idle_listen_cb(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_CONTINUE;
}

/* Skip unless RB takes a listen session with callback @p cb (the probe starts and stops one). */
static void require_listen(mimc_listener_cb cb)
{
	int ret;

	load_card(FX_NTAG215);
	remove_if_present(CARD_NAME); /* the probe leaves the store as it found it */
	ret = mimc_listener_start(RB, &card_dev, cb, NULL);
	if ((ret == -EINVAL) || (ret == -ENOTSUP)) {
		TC_PRINT("pending: listen start %d (%s)\n", ret,
			 (ret == -EINVAL) ? "a NULL callback" : "no listening emulated chip");
		ztest_test_skip();
	}
	zassert_ok(ret);
	zassert_ok(mimc_listener_stop(RB));
}

static void require_listen_without_callback(void)
{
	require_listen(NULL);
}

/* One reader pass from radio 0 on the card the replay serves (a clone with no save). It reads
 * the replayed card, and with NFC_CNT_EN the NTAG215 counter 2 goes up by one.
 */
static void reader_pass(void)
{
	zassert_ok(mimc_svc_clone(RA, &read_dev, NULL, READ_T, &card));
	zassert_equal(card.uid_len, 7U);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
}

/* Fails if the stored card is not loaded and served: the clone gets the stored UID. */
ZTEST(svc, test_replay_start_serves_card)
{
	pending_reader();
	seed_file(RP1, FX_NTAG215);
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	zassert_ok(mimc_svc_clone(RA, &read_dev, NULL, READ_T, &card));
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.uid_len, 7U);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_ok(mimc_svc_replay_stop(RB, NULL));
}

/* Fails if stop saves a card no reader touched (an unconditional save), or sets dirty. */
ZTEST(svc, test_replay_stop_clean_not_saved)
{
	bool changed = true;

	require_listen_without_callback();
	seed_file(RP1, FX_NTAG215);
	zassert_ok(mimc_card_load(&snap_dev, RP1));
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	zassert_ok(mimc_svc_replay_stop(RB, &changed));
	zassert_false(changed);
	zassert_false(emu_dev.dirty);
	zassert_ok(mimc_card_load(&other_dev, RP1));
	zassert_true(mimc_card_is_equal(&other_dev, &snap_dev), "rp1 changed");
	zassert_equal(other_dev.data.mf_ultralight.counter[2],
		      snap_dev.data.mf_ultralight.counter[2]);
	zassert_equal(file_count(), 1U);
}

/* Fails if the reader's counter bump is not saved back to the stored copy, or dirty is not
 * cleared after the save.
 */
ZTEST(svc, test_replay_reader_counter_saved_back)
{
	bool changed = false;
	uint32_t before_cnt;

	pending_reader();
	seed_file(RP1, FX_NTAG215);
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	before_cnt = emu_dev.data.mf_ultralight.counter[2];
	reader_pass();
	zassert_ok(mimc_svc_replay_stop(RB, &changed));
	zassert_true(changed);
	zassert_false(emu_dev.dirty);
	zassert_ok(mimc_card_load(&other_dev, RP1));
	zassert_true(other_dev.data.mf_ultralight.counter[2] > before_cnt,
		     "counter 2 %u, before %u", other_dev.data.mf_ultralight.counter[2],
		     before_cnt);
	zassert_false(other_dev.dirty);
}

/* The write-back of rp1 is a NEW name on a full store (the file was removed, then the free
 * slots filled; an overwrite would use the spare staging slot and never fail). Fails if stop
 * leaves the listen role claimed or the replay slot active on a save error, loses the dirty
 * state, or hides the error.
 */
ZTEST(svc, test_replay_stop_save_failure_returned_after_stop)
{
	static char fname[3] = "f0";
	bool changed = false;
	int ret = 0;
	uint32_t saved = 0U;

	pending_reader();
	seed_file(RP1, FX_NTAG215);
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	reader_pass();
	zassert_ok(mimc_card_remove(RP1));
	while ((ret == 0) && (saved < 4U)) {
		fname[1] = (char)('0' + (char)saved);
		ret = mimc_card_save(&read_dev, fname);
		saved += (ret == 0) ? 1U : 0U;
	}
	zassert_equal(ret, -ENOSPC, "filler save %s: %d", fname, ret);
	zassert_equal(saved, (uint32_t)CONFIG_MIMC_STORAGE_RAM_SLOTS, "%u saved", saved);

	zassert_equal(mimc_svc_replay_stop(RB, &changed), -ENOSPC);
	zassert_true(changed);
	zassert_true(emu_dev.dirty);
	zassert_equal(mimc_card_load(&other_dev, RP1), -ENOENT, "a file was saved");
	/* The listener is stopped and the claim free. */
	zassert_ok(mimc_listener_start(RB, &emu_dev, NULL, NULL));
	zassert_ok(mimc_listener_stop(RB));
	/* The service's slot is free too (not -EBUSY): replay a stored filler, then stop it. */
	zassert_ok(mimc_card_remove("f0"));
	zassert_ok(mimc_svc_replay_start(RB, &other_dev, "f1"));
	zassert_ok(mimc_svc_replay_stop(RB, NULL));
}

/* Fails if the listener is started before the load (a claim leaks) or the failed load does
 * not leave dev INVALID.
 */
ZTEST(svc, test_replay_no_such_name)
{
	static struct mimc_card d;

	require_listen_without_callback();
	prefill(&d);
	zassert_equal(mimc_svc_replay_start(RB, &d, "nosuch"), -ENOENT);
	zassert_equal(mimc_card_protocol(&d), MIMC_PROTOCOL_INVALID);
	load_card(FX_NTAG215);
	zassert_ok(mimc_listener_start(RB, &card_dev, NULL, NULL));
	zassert_ok(mimc_listener_stop(RB));
}

/* Fails if the name is not validated before anything is touched (a load would reset dev) or a
 * claim is taken. NULL radio and dev are refused the same way.
 */
ZTEST(svc, test_replay_bad_name)
{
	static const char *const bad[] = {"bad.name", "keys", NULL};
	static struct mimc_card d;

	require_listen_without_callback();
	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		prefill(&d);
		zassert_equal(mimc_svc_replay_start(RB, &d, bad[i]), -EINVAL, "%zu", i);
		zassert_equal(mimc_card_protocol(&d), MIMC_PROTOCOL_MF_ULTRALIGHT,
			      "dev touched by name %zu", i);
	}
	prefill(&d);
	zassert_equal(mimc_svc_replay_start(NULL, &d, "card"), -EINVAL);
	zassert_equal(mimc_svc_replay_start(RB, NULL, "card"), -EINVAL);
	zassert_equal(mimc_card_protocol(&d), MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(mimc_svc_replay_stop(NULL, NULL), -EINVAL);
	load_card(FX_NTAG215);
	zassert_ok(mimc_listener_start(RB, &card_dev, NULL, NULL));
	zassert_ok(mimc_listener_stop(RB));
}

/* Fails if a second start loads into the device the listener is serving (the live card
 * changes), or gives anything but -EBUSY.
 */
ZTEST(svc, test_replay_second_start_ebusy_keeps_live_device)
{
	static struct mimc_card zero;

	pending_reader();
	seed_file(RP1, FX_NTAG215);
	seed_file(RP2, FX_NTAG213_LOCKED);
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	(void)memset(&other_dev, 0, sizeof(other_dev));
	zassert_equal(mimc_svc_replay_start(RB, &other_dev, RP1), -EBUSY);
	zassert_equal(mimc_svc_replay_start(RB, &other_dev, RP2), -EBUSY);
	zassert_equal(memcmp(&other_dev, &zero, sizeof(zero)), 0, "dev was loaded");
	(void)memset(&card, 0, sizeof(card));
	zassert_ok(mimc_svc_clone(RA, &read_dev, NULL, READ_T, &card));
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_equal(read_dev.data.mf_ultralight.pages_total, 135U);
	zassert_ok(mimc_svc_replay_stop(RB, NULL));
}

/* Fails if a start while another listener holds the listen role loads the file into the
 * caller's device: -EBUSY, the device byte for byte as it was, and the other listener untouched.
 */
ZTEST(svc, test_replay_listen_role_taken_keeps_dev_untouched)
{
	int busy;
	int ret;

	require_listen(idle_listen_cb);
	load_card(FX_NTAG215);
	seed_file(RP1, FX_NTAG213_LOCKED);
	ret = mimc_listener_start(RB, &card_dev, idle_listen_cb, NULL);
	zassert_ok(ret, "listener start %d", ret);
	(void)memset(&other_dev, CARD_FILL, sizeof(other_dev));
	(void)memcpy(&snap_dev, &other_dev, sizeof(snap_dev));
	ret = mimc_svc_replay_start(RB, &other_dev, RP1);
	busy = mimc_listener_start(RB, &card_dev, idle_listen_cb, NULL);
	/* the other listener is stopped before any assert, so no later case finds it */
	zassert_ok(mimc_listener_stop(RB));
	zassert_equal(ret, -EBUSY, "%d", ret);
	zassert_equal(memcmp(&other_dev, &snap_dev, sizeof(snap_dev)), 0, "dev was loaded");
	zassert_equal(busy, -EBUSY, "the other listener was stopped");
}

/* Fails if stop of a radio the service does not own stops somebody else's listener. The
 * foreign listener is a listen session of its own (a callback of its own, so it needs no
 * change of the stack): it is still there after the stop, as its claim shows (a second listener is
 * -EBUSY). The original read the card it serves with a clone; that reader leg has no reader
 * on a listening emulated chip, and is the part that waits.
 */
ZTEST(svc, test_replay_stop_idle_leaves_foreign_listener)
{
	bool changed = true;
	int ret;

	require_listen(idle_listen_cb);
	load_card(FX_NTAG215);
	ret = mimc_listener_start(RB, &card_dev, idle_listen_cb, NULL);
	zassert_ok(ret, "listener start %d", ret);
	zassert_ok(mimc_svc_replay_stop(RB, &changed));
	zassert_false(changed);
	zassert_equal(mimc_listener_start(RB, &card_dev, idle_listen_cb, NULL), -EBUSY,
		      "the foreign listener was stopped");
	zassert_ok(mimc_listener_stop(RB));
}

/* The radio's largest NFCID1 is its own (rf.h NFCS_RF_LIMIT_NFCID1_MAX): the emulated ST25R3916B
 * presents 7 bytes (rf_st25r3916.c), the NFCT 10. So a 10-byte UID on radio 0, the emulated
 * ST25R3916B, is refused by the radio with -ENOTSUP, a card whose ATQA says "10 bytes" (UID size
 * bits 10b, 84h) as a card of 10 bytes has it. Fails if dev is reset on that refusal (the shell
 * reads it for its message), or the slot or the radio stays claimed.
 */
ZTEST(svc, test_replay_uid10_refused_keeps_dev_loaded)
{
	static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
					  0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
	static struct mimc_card d;
	static struct mimc_card small;
	struct mimc_radio_caps caps = {0};

	require_listen_without_callback();
	zassert_ok(mimc_radio_caps(RB, &caps));
	zassert_true(mimc_radio_listen_uid_refused(&caps, 10U), "the caps state a 10-byte UID");
	(void)memset(&d, 0, sizeof(d));
	d.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(d.data.iso14443_3a.uid, uid10, sizeof(uid10));
	d.data.iso14443_3a.uid_len = 10U;
	d.data.iso14443_3a.atqa[0] = 0x84U; /* triple size UID */
	zassert_ok(mimc_card_save(&d, BIG_NAME));
	d.data.iso14443_3a.uid_len = 7U;
	d.data.iso14443_3a.atqa[0] = 0x44U; /* double size UID */
	zassert_ok(mimc_card_save(&d, SMALL_NAME));
	mimc_card_reset(&d);

	zassert_equal(mimc_svc_replay_start(RB, &d, BIG_NAME), -ENOTSUP);
	zassert_equal(mimc_card_protocol(&d), MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(d.data.iso14443_3a.uid_len, 10U);
	/* The slot and the radio are free: a 7-byte card replays on the same radio. */
	zassert_ok(mimc_svc_replay_start(RB, &small, SMALL_NAME));
	zassert_ok(mimc_svc_replay_stop(RB, NULL));
}

/* Cards whose stored UID-size bits disagree with their UID: 10 bytes stored with 44h (the bits of
 * 7) and 7 bytes stored with 04h (the bits of 4). The stack refuses such an identity with -EINVAL
 * (rf.h, nfcs_rf_listen_start_a()), so mimc gives it the bits of the UID's length: the 10-byte card
 * then gets the radio's own -ENOTSUP and the 7-byte card starts. Fails if the stored bits are
 * handed over, the loaded or the stored ATQA is written, dev is reset, or the slot or the radio
 * stays claimed.
 */
ZTEST(svc, test_replay_uid10_with_the_atqa_of_a_7_byte_card_gets_the_radios_answer)
{
	static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
					  0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
	static struct mimc_card d;
	static struct mimc_card small;

	require_listen_without_callback();
	(void)memset(&d, 0, sizeof(d));
	d.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(d.data.iso14443_3a.uid, uid10, sizeof(uid10));
	d.data.iso14443_3a.uid_len = 10U;
	d.data.iso14443_3a.atqa[0] = 0x44U;
	zassert_ok(mimc_card_save(&d, BIG_NAME));
	d.data.iso14443_3a.uid_len = 7U;
	d.data.iso14443_3a.atqa[0] = 0x04U;
	zassert_ok(mimc_card_save(&d, SMALL_NAME));
	mimc_card_reset(&d);

	zassert_equal(mimc_svc_replay_start(RB, &d, BIG_NAME), -ENOTSUP);
	zassert_equal(mimc_card_protocol(&d), MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(d.data.iso14443_3a.uid_len, 10U);
	zassert_equal(d.data.iso14443_3a.atqa[0], 0x44U, "the loaded card");
	zassert_ok(mimc_svc_replay_start(RB, &small, SMALL_NAME));
	zassert_equal(small.data.iso14443_3a.atqa[0], 0x04U, "the replayed card, in the session");
	zassert_ok(mimc_svc_replay_stop(RB, NULL));
	zassert_equal(small.data.iso14443_3a.atqa[0], 0x04U, "the replayed card, after it");
	mimc_card_reset(&d);
	zassert_ok(mimc_card_load(&d, SMALL_NAME));
	zassert_equal(d.data.iso14443_3a.atqa[0], 0x04U, "the stored file");
}

/* One replay across all radios (the L3 listen claim is one per role). Fails if the second
 * start is accepted per radio and fails later at L3 with a loaded device, or a stop on the
 * wrong radio ends the first replay.
 */
ZTEST(svc, test_replay_second_start_on_another_radio_ebusy)
{
	static struct mimc_card second;
	bool changed = true;

	pending_reader();
	seed_file(RP1, FX_NTAG215);
	seed_file(RP2, FX_NTAG213_LOCKED);
	prefill(&second);
	snap_dev = second;
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	zassert_equal(mimc_svc_replay_start(RC, &second, RP2), -EBUSY);
	zassert_true(mimc_card_is_equal(&second, &snap_dev), "second device was loaded");
	reader_pass();

	zassert_ok(mimc_svc_replay_stop(RC, &changed));
	zassert_false(changed);
	reader_pass(); /* the first replay still answers */

	zassert_ok(mimc_svc_replay_stop(RB, NULL));
	zassert_ok(mimc_svc_replay_start(RB, &emu_dev, RP1));
	zassert_ok(mimc_svc_replay_stop(RB, NULL));
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)

/* ---- the replay of a MIFARE Plus card: the saved keys (scenario mimc.svc.plus) ---- */

/* The replay's radio: the NFCT on its model (boards/plus.overlay), the only one of the image that
 * starts a listen session. No reader reads the replayed card here (no reader for a listening
 * chip): what these cases prove is the way of the keys.
 */
#define RN            mimc_radio_get(2)
#define PLUS_TEXT_MAX 16384U
#define KEYS_TEXT_MAX 2048U

static const uint8_t plus_uid[7] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
static const uint8_t plus_key_a[16] = {0xC1U, 0x5BU, 0xE2U, 0x39U, 0x7AU, 0x84U, 0x1DU, 0xF6U,
				       0x2EU, 0x93U, 0x60U, 0xB7U, 0x4CU, 0xA8U, 0x05U, 0xD3U};
static const uint8_t plus_key_b[16] = {0x3FU, 0x72U, 0x9DU, 0x08U, 0xE5U, 0x41U, 0xB6U, 0x1AU,
				       0xC4U, 0x57U, 0x8BU, 0x20U, 0xF9U, 0x6EU, 0xD1U, 0x93U};

static struct mimc_card plus_dev;
static uint8_t card_text_before[PLUS_TEXT_MAX];
static uint8_t card_text_after[PLUS_TEXT_MAX];
static uint8_t keys_text_before[KEYS_TEXT_MAX];
static uint8_t keys_text_after[KEYS_TEXT_MAX];

/* A Plus 2K card at SL3 with the UID plus_uid, saved as @p name (the block bytes are the model's). */
static void save_plus(const char *name)
{
	struct mf_plus_data *d = &plus_dev.data.mf_plus;

	mimc_card_reset(&plus_dev);
	plus_dev.protocol = MIMC_PROTOCOL_MF_PLUS;
	mf_plus_reset(d);
	d->iso14443_4a.iso14443_3a.uid_len = (uint8_t)sizeof(plus_uid);
	(void)memcpy(d->iso14443_4a.iso14443_3a.uid, plus_uid, sizeof(plus_uid));
	d->iso14443_4a.iso14443_3a.atqa[0] = 0x44U;
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	d->iso14443_4a.ats[0] = 0x01U;
	d->iso14443_4a.ats_len = 1U;
	d->version[0] = 0x04U;
	d->version[1] = 0x02U;
	d->version[2] = 0x02U;
	d->version[3] = 0x11U;
	d->version[5] = 0x16U;
	d->version[6] = 0x05U;
	d->type = (uint8_t)MF_PLUS_TYPE_EV1;
	d->size = (uint8_t)MF_PLUS_SIZE_2K;
	d->sl = MF_PLUS_SL3;
	d->blocks_total = 128U;
	for (uint16_t b = 0U; b < d->blocks_total; b++) {
		for (uint8_t i = 0U; i < MF_PLUS_BLOCK_BYTES; i++) {
			d->blocks[b][i] = (uint8_t)(b + i);
		}
	}
	zassert_ok(mimc_card_save(&plus_dev, name));
	mimc_card_reset(&plus_dev);
}

/* One saved "mfp" line: @p key for the key block and scope named by @p attrs. */
static void add_mfp(const uint8_t *key, const char *attrs)
{
	static char kh[(2U * MIMC_MFP_KEY_MAX) + 1U];

	to_hex(key, MIMC_MFP_KEY_MAX, kh, sizeof(kh));
	zassert_ok(mimc_keys_add_mfp(kh, attrs), "add mfp %s", attrs);
}

/* The keys file as the text @p text (a made-up file: two rows of one scope, or a bad line). */
static void put_keys_text(const char *text)
{
	static struct mimc_storage_file f;
	const size_t n = strlen(text);

	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_KEYS, MIMC_STORAGE_KEYS_NAME, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)text, n), (ssize_t)n);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
}

/* Two rows of one scope for one key block, as a made-up file. */
static void put_two_rows_for_one_block(void)
{
	static char text[256];
	static char ka[(2U * MIMC_MFP_KEY_MAX) + 1U];
	static char kb[(2U * MIMC_MFP_KEY_MAX) + 1U];

	to_hex(plus_key_a, MIMC_MFP_KEY_MAX, ka, sizeof(ka));
	to_hex(plus_key_b, MIMC_MFP_KEY_MAX, kb, sizeof(kb));
	(void)snprintf(text, sizeof(text), "mfp %s block=4000\nmfp %s block=4000\n", ka, kb);
	put_keys_text(text);
}

/* The file's whole text into @p buf (@p cap bytes), its length. */
static size_t snapshot(enum mimc_storage_kind kind, const char *name, uint8_t *buf, size_t cap)
{
	static struct mimc_storage_file f;
	size_t total = 0U;
	ssize_t n = 1;

	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, kind, name, false));
	while ((n > 0) && (total < cap)) {
		n = mimc_storage_read(&f, &buf[total], cap - total);
		zassert_true(n >= 0, "read %zd", n);
		total += (size_t)n;
	}
	zassert_ok(mimc_storage_close(&f, false));
	mimc_storage_unlock();
	return total;
}

/* The service holds no key and the L3 session holds none either. */
static void expect_no_key_held(void)
{
	zassert_true(mimc_svc_test_replay_rows_zero(), "the service kept the rows");
	zassert_true(mimc_l3_test_listener_creds_zero(), "the session kept a copy");
}

/* A Plus start refused for want of a key leaves the slot free: another card replays on the same radio. */
static void expect_slot_free(void)
{
	static struct mimc_card other;

	seed_file(RP2, FX_NTAG215);
	zassert_ok(mimc_svc_replay_start(RN, &other, RP2), "the slot or the listen role is held");
	zassert_ok(mimc_svc_replay_stop(RN, NULL));
}

/* Fails without the key lookup of mimc_svc_replay_start() (the start is -ENOTSUP for a Plus card
 * with a saved row), or if the service keeps its rows after the start, the session keeps a copy
 * after the stop, or a key reaches the stored card or the keys file changes.
 */
ZTEST(svc, test_replay_plus_with_a_saved_row_starts_and_no_key_is_left)
{
	bool changed = true;
	size_t card_n;
	size_t keys_n;

	save_plus(RP1);
	add_mfp(plus_key_a, "block=4000");
	add_mfp(plus_key_b, "block=4002 uid=04112233445566");
	card_n = snapshot(MIMC_STORAGE_CARD, RP1, card_text_before, sizeof(card_text_before));
	keys_n = snapshot(MIMC_STORAGE_KEYS, MIMC_STORAGE_KEYS_NAME, keys_text_before,
			  sizeof(keys_text_before));
	zassert_true(mimc_svc_test_replay_rows_zero(), "rows before any replay");

	zassert_ok(mimc_svc_replay_start(RN, &emu_dev, RP1));
	zassert_equal(mimc_card_protocol(&emu_dev), MIMC_PROTOCOL_MF_PLUS);
	zassert_true(mimc_svc_test_replay_rows_zero(), "the service kept the rows after the start");
	zassert_false(mimc_l3_test_listener_creds_zero(), "the session holds no copy of the keys");
	zassert_ok(mimc_svc_replay_stop(RN, &changed));
	zassert_false(changed, "nobody wrote");
	expect_no_key_held();

	zassert_equal(snapshot(MIMC_STORAGE_CARD, RP1, card_text_after, sizeof(card_text_after)),
		      card_n);
	zassert_mem_equal(card_text_after, card_text_before, card_n, "the stored card changed");
	zassert_equal(snapshot(MIMC_STORAGE_KEYS, MIMC_STORAGE_KEYS_NAME, keys_text_after,
			       sizeof(keys_text_after)),
		      keys_n);
	zassert_mem_equal(keys_text_after, keys_text_before, keys_n, "the keys file changed");
	expect_slot_free();
}

/* Fails if no saved row starts a session (a Plus card must not answer with no key), or the
 * refusal is another code, leaves a key, or keeps the slot or the listen role.
 */
ZTEST(svc, test_replay_plus_with_no_saved_row_is_enotsup_and_the_slot_is_free)
{
	save_plus(RP1);
	zassert_equal(mimc_svc_replay_start(RN, &emu_dev, RP1), -ENOTSUP);
	zassert_equal(mimc_card_protocol(&emu_dev), MIMC_PROTOCOL_MF_PLUS, "dev is not left loaded");
	expect_no_key_held();
	expect_slot_free();
}

/* Fails if a row scoped to another UID is lent to the card (the lookup lists the card's own and the
 * unscoped rows only): the start is not -ENOTSUP, or a key is left.
 */
ZTEST(svc, test_replay_plus_with_a_row_of_another_uid_only_is_enotsup)
{
	save_plus(RP1);
	add_mfp(plus_key_a, "block=4000 uid=04112233445567");
	zassert_equal(mimc_svc_replay_start(RN, &emu_dev, RP1), -ENOTSUP);
	expect_no_key_held();
	expect_slot_free();
}

/* Fails if the lookup's -ENOTUNIQ is not the service's answer (two rows of one scope for one key
 * block start a session, or the answer is another code), or a key is left, or the slot is held.
 */
ZTEST(svc, test_replay_plus_with_two_rows_of_one_scope_is_enotuniq)
{
	save_plus(RP1);
	put_two_rows_for_one_block();
	zassert_equal(mimc_svc_replay_start(RN, &emu_dev, RP1), -ENOTUNIQ);
	zassert_equal(mimc_card_protocol(&emu_dev), MIMC_PROTOCOL_MF_PLUS, "dev is not left loaded");
	expect_no_key_held();
	expect_slot_free();
	clear_keys();
}

/* Fails if a malformed keys file does not fail the start of a Plus card with -EBADMSG, or leaves a
 * key or the slot held.
 */
ZTEST(svc, test_replay_plus_with_a_malformed_keys_file_is_ebadmsg)
{
	save_plus(RP1);
	put_keys_text("bogus 11223344\n");
	zassert_equal(mimc_svc_replay_start(RN, &emu_dev, RP1), -EBADMSG);
	expect_no_key_held();
	expect_slot_free();
	clear_keys();
}

/* Fails if the keys file is read for a card that is not a Plus card: an Ultralight card replays
 * (0) with a keys file whose lookup would fail, which no part of it is read for.
 */
ZTEST(svc, test_replay_of_an_ultralight_card_does_not_read_the_keys_file)
{
	bool changed = true;

	seed_file(RP2, FX_NTAG215);
	put_keys_text("bogus 11223344\n");
	zassert_ok(mimc_svc_replay_start(RN, &emu_dev, RP2));
	expect_no_key_held();
	zassert_ok(mimc_svc_replay_stop(RN, &changed));
	zassert_false(changed);
	clear_keys();
}

/* The NFCT presents a 10-byte UID (rf_nfct.c: its largest NFCID1 is 10), where the emulated
 * ST25R3916B refuses one (test_replay_uid10_refused_keeps_dev_loaded): the radio's caps state it
 * and the replay of the same card starts and stops there. Fails if the caps of the NFCT leave the
 * size out, or the start is refused.
 */
ZTEST(svc, test_replay_uid10_starts_on_the_nfct)
{
	static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
					  0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
	static struct mimc_card d;
	struct mimc_radio_caps caps = {0};
	bool changed = true;

	zassert_ok(mimc_radio_caps(RN, &caps));
	zassert_false(mimc_radio_listen_uid_refused(&caps, 10U), "the NFCT states 10 bytes");
	(void)memset(&d, 0, sizeof(d));
	d.protocol = MIMC_PROTOCOL_ISO14443_3A;
	(void)memcpy(d.data.iso14443_3a.uid, uid10, sizeof(uid10));
	d.data.iso14443_3a.uid_len = 10U;
	d.data.iso14443_3a.atqa[0] = 0x84U;
	zassert_ok(mimc_card_save(&d, BIG_NAME));
	mimc_card_reset(&d);

	zassert_ok(mimc_svc_replay_start(RN, &d, BIG_NAME));
	zassert_equal(d.data.iso14443_3a.uid_len, 10U);
	zassert_ok(mimc_svc_replay_stop(RN, &changed));
	zassert_false(changed);
}

#endif /* CONFIG_MIMC_MF_PLUS_EMULATION */

/* ---- mimc_svc_verify: the read into a scratch device, compared with a reference ---- */

static const uint8_t v_uid[8] = {0xE0U, 0x04U, 0x01U, 0x08U, 0x49U, 0xD0U, 0xDCU, 0x81U};

static struct mimc_card vref_dev; /* the reference of a verify */

/* The ISO 15693 sample (no counters) as the file CARD_NAME, loaded into @p dev. */
static void load_v_sample(struct mimc_card *dev)
{
	static struct mimc_storage_file f;
	const struct proto_fixture *fx = proto_fixture_get("v_sample");

	zassert_not_null(fx);
	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, CARD_NAME, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)fx->text, fx->len), (ssize_t)fx->len);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	zassert_ok(mimc_card_load(dev, CARD_NAME));
	zassert_equal(dev->protocol, MIMC_PROTOCOL_ISO15693_3);
}

/* Serve the 15693 sample on the antenna and clone it (no save) into vref_dev: the reference is
 * what a read of the served card gives.
 */
static void serve_v_and_ref(void)
{
	load_v_sample(&card_dev);
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));
	zassert_ok(mimc_svc_clone(RA, &vref_dev, NULL, READ_T, &card));
	zassert_equal(vref_dev.protocol, MIMC_PROTOCOL_SLIX);
}

/* Fails if *equal is never set (or set false), or the reference is compared with itself. */
ZTEST(svc, test_verify_equal)
{
	bool eq = false;

	serve_v_and_ref();
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_verify(RA, &vref_dev, &read_dev, READ_T, &card, &eq));
	unserve();
	zassert_true(eq, "not equal");
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.uid_len, 8U);
	zassert_mem_equal(card.uid, v_uid, sizeof(v_uid));
}

/* The served card differs from the reference by one data byte (block 5, byte 0). A live
 * card's device is changed only after it is taken off the antenna (the listener borrows it).
 * Fails if is_equal is skipped or only the UID is compared.
 */
ZTEST(svc, test_verify_one_data_byte_different)
{
	bool eq = true;

	serve_v_and_ref();
	unserve();
	card_dev.data.iso15693_3.data[5U * card_dev.data.iso15693_3.block_size] ^= 0xFFU;
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_verify(RA, &vref_dev, &read_dev, READ_T, &card, &eq));
	unserve();
	zassert_false(eq, "equal");
	zassert_equal(card.uid_len, 8U);
	zassert_mem_equal(card.uid, v_uid, sizeof(v_uid));
}

/* Reference: the 15693 file; the card served: NTAG215. Fails if the protocols are not
 * compared.
 */
ZTEST(svc, test_verify_different_protocol)
{
	bool eq = true;

	load_v_sample(&vref_dev);
	serve(FX_NTAG215, 0U);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_verify(RA, &vref_dev, &read_dev, READ_T, &card, &eq));
	unserve();
	zassert_false(eq, "equal");
	zassert_equal(card.protocols[0], MIMC_PROTOCOL_MF_ULTRALIGHT, "protocol %u",
		      card.protocols[0]);
}

/* Nothing served. Fails if *equal is written on an error. */
ZTEST(svc, test_verify_no_card)
{
	bool eq = true;

	load_v_sample(&vref_dev);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_equal(mimc_svc_verify(RA, &vref_dev, &read_dev, K_SECONDS(1), &card, &eq),
		      -ETIMEDOUT);
	zassert_equal(card.n, 0U);
	zassert_true(eq, "eq written on an error");
}

/* Reference: the full read of the locked NTAG213 (its ulpwd in the keys file); then the key
 * is removed and the card read again: a partial model. Fails if a partial read is an error
 * or is reported equal.
 */
ZTEST(svc, test_verify_partial_read_reports_different)
{
	bool eq = true;

	load_card(FX_NTAG213_LOCKED); /* also ref = the fixture */
	zassert_not_null(model_pwd(&ref));
	add_key(MIMC_KEY_KIND_ULPWD, model_pwd(&ref), MF_UL_PWD_SIZE, ref.iso14443_3a.uid,
		ref.iso14443_3a.uid_len);
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));
	zassert_ok(mimc_svc_clone(RA, &vref_dev, NULL, READ_T, &card));
	zassert_equal(vref_dev.data.mf_ultralight.pages_read,
		      vref_dev.data.mf_ultralight.pages_total, "reference not full");
	clear_keys();
	zassert_ok(mimc_svc_verify(RA, &vref_dev, &read_dev, READ_T, &card, &eq));
	unserve();
	zassert_false(eq, "a partial read reported equal");
	zassert_true(read_dev.data.mf_ultralight.pages_read <
			     read_dev.data.mf_ultralight.pages_total,
		     "pages %u/%u", read_dev.data.mf_ultralight.pages_read,
		     read_dev.data.mf_ultralight.pages_total);
}

/* The card answers the scan, then goes silent at the poller's activation. Fails if *card is
 * cleared on the error, *equal written, or scratch reset after a failed read.
 */
ZTEST(svc, test_verify_read_fails_card_found)
{
	bool eq = true;
	int ret;

	load_v_sample(&vref_dev);
	serve(FX_NTAG215, POLLER_ACT);
	(void)memset(&card, CARD_FILL, sizeof(card));
	ret = mimc_svc_verify(RA, &vref_dev, &read_dev, READ_T, &card, &eq);
	zassert_equal(ret, -ETIMEDOUT, "ret %d, stage %u", ret, card.stage);
	unserve();
	zassert_true(card.n >= 1U, "n %u", card.n);
	zassert_equal(card.uid_len, 7U);
	zassert_mem_equal(card.uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_true(eq, "eq written on an error");
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 0U);
	zassert_equal(read_dev.data.mf_ultralight.pages_total, 0U);
}

static void cloner_a(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	a_ret = mimc_svc_clone(RA, &read_dev, NULL, K_SECONDS(3), &card);
}

/* A clone runs (no card, 3 s), then the module lock is held with the poll claim free. Fails
 * if verify bypasses the module's one clone-or-verify lock (or the claim) on either radio, or
 * touches *equal on that error.
 */
ZTEST(svc, test_verify_busy)
{
	bool eq = true;
	uint32_t fields;
	int64_t t0;

	load_v_sample(&vref_dev);
	a_ret = 1;
	(void)k_thread_create(&a_thread, a_stack, K_THREAD_STACK_SIZEOF(a_stack), cloner_a, NULL,
			      NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_msleep(200);
	for (uint8_t i = 0U; i < 2U; i++) {
		(void)memset(&other_card, CARD_FILL, sizeof(other_card));
		t0 = k_uptime_get();
		zassert_equal(mimc_svc_verify(mimc_radio_get(i), &vref_dev, &other_dev,
					      K_SECONDS(1), &other_card, &eq),
			      -EBUSY, "radio %u", i);
		zassert_true((k_uptime_get() - t0) < 500, "radio %u: %lld ms", i,
			     k_uptime_get() - t0);
		zassert_equal(other_card.n, 0U, "radio %u", i);
		zassert_true(eq, "radio %u: eq written", i);
	}
	zassert_ok(k_thread_join(&a_thread, K_SECONDS(10)));
	zassert_equal(a_ret, -ETIMEDOUT);
	/* The module lock alone, the poll claim free: a verify that skips the lock would scan (a
	 * card in the field sees the field it switches on).
	 */
	serve(FX_NTAG215, 0U);
	zassert_true(mimc_svc_test_lock_take());
	fields = field_ons();
	zassert_equal(mimc_svc_verify(RA, &vref_dev, &other_dev, K_SECONDS(1), &other_card, &eq),
		      -EBUSY);
	zassert_equal(field_ons(), fields, "the field was switched on");
	zassert_equal(other_card.n, 0U);
	zassert_true(eq, "eq written");
	mimc_svc_test_lock_give();
	serve_v_and_ref();
	eq = false;
	zassert_ok(mimc_svc_verify(RA, &vref_dev, &other_dev, READ_T, &other_card, &eq));
	unserve();
	zassert_true(eq);
}

/* Fails if ref == scratch is accepted (the device would be compared with itself: equal), or
 * a NULL argument reaches the radio.
 */
ZTEST(svc, test_verify_same_pointer_and_null)
{
	uint32_t fields;
	bool eq = true;

	load_v_sample(&vref_dev);
	serve(FX_NTAG215, 0U); /* a card in the field sees the field cycle */
	fields = field_ons();
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_equal(mimc_svc_verify(RA, &vref_dev, &vref_dev, K_SECONDS(1), &card, &eq),
		      -EINVAL);
	zassert_equal(card.n, 0U);
	zassert_equal(mimc_svc_verify(NULL, &vref_dev, &read_dev, K_SECONDS(1), &card, &eq),
		      -EINVAL);
	zassert_equal(mimc_svc_verify(RA, NULL, &read_dev, K_SECONDS(1), &card, &eq), -EINVAL);
	zassert_equal(mimc_svc_verify(RA, &vref_dev, NULL, K_SECONDS(1), &card, &eq), -EINVAL);
	zassert_equal(mimc_svc_verify(RA, &vref_dev, &read_dev, K_SECONDS(1), NULL, &eq),
		      -EINVAL);
	zassert_equal(mimc_svc_verify(RA, &vref_dev, &read_dev, K_SECONDS(1), &card, NULL),
		      -EINVAL);
	zassert_true(eq);
	zassert_equal(field_ons(), fields, "the field was switched on");
}

static int names_cb(const char *name, size_t size, void *ctx)
{
	char *out = ctx;
	char line[48];

	(void)snprintf(line, sizeof(line), "%s:%u;", name, (unsigned int)size);
	(void)strncat(out, line, 255U - strlen(out));
	return 0;
}

/* Fails if a save slipped into verify (a new name, or the reference or card file rewritten). */
ZTEST(svc, test_verify_nothing_saved)
{
	static char before_names[256];
	static char after_names[256];
	bool eq = false;

	serve_v_and_ref();
	(void)memset(before_names, 0, sizeof(before_names));
	zassert_ok(mimc_card_list(names_cb, before_names));
	zassert_ok(mimc_svc_verify(RA, &vref_dev, &read_dev, READ_T, &card, &eq));
	unserve();
	zassert_true(eq);
	(void)memset(after_names, 0, sizeof(after_names));
	zassert_ok(mimc_card_list(names_cb, after_names));
	zassert_str_equal(after_names, before_names, "before [%s] after [%s]", before_names,
			  after_names);
}

/* ---- suite ---- */

/* ---- Classic: the factory keys of the keys module ---- */

BUILD_ASSERT(IS_ENABLED(CONFIG_MIMC_MF_CLASSIC), "the Classic factory-key reads need Classic");

/* Sectors of a 1K card, times key A and B, times the three factory keys: the poller's bound on
 * keyed authentications when no key is saved (the removed Classic poller's h_auth).
 */
#define CLASSIC_1K_SECTORS 16U
#define FACTORY_AUTH_BOUND (CLASSIC_1K_SECTORS * 2U * 3U)
/* Activations that are not a failed authentication: the scan, the size probe, the read (5 on
 * mps2/an385 today: 101 with the three factory keys).
 */
#define ACTS_SLACK 8U

/* The Classic cases wait for a card the stack's public test support cannot model: a Classic
 * card is a raw NFC-A card with custom parity and its own Crypto1, and the only Classic card on
 * an emulated ST25R3916B is the one mimc/tests/nfcs_classic builds with the emulator's private
 * test interface (st25r3916_emul.h), which a suite of this ticket must not include (the stack is
 * reached through its public headers, <nfc_stack/...> and <nfc_stack/test/card_model.h>). The
 * read itself runs on the stack and is proved there (mimc.nfcs_classic.*). The service-level
 * asserts below stay for when a public Classic card model exists (a gap for the stack's project).
 */
static void pending_classic(void)
{
	TC_PRINT("pending: no Classic card in the stack's public test support\n");
	ztest_test_skip();
}

/* The Flipper 1K fixture (every key FF FF FF FF FF FF) loaded into card_dev and put on the
 * antenna; with @p keyed, every trailer's keys A and B set to 11 22 33 44 55 66 first.
 */
static void serve_classic(bool keyed)
{
	static const uint8_t k1[6] = {0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
	static struct mimc_storage_file f;
	const struct proto_fixture *fx = proto_fixture_get("mfc_1k_4b");
	struct mf_classic_data *m = &card_dev.data.mf_classic;

	zassert_not_null(fx);
	(void)memset(&f, 0, sizeof(f));
	zassert_ok(mimc_storage_lock());
	zassert_ok(mimc_storage_open(&f, MIMC_STORAGE_CARD, CARD_NAME, true));
	zassert_equal(mimc_storage_write(&f, (const uint8_t *)fx->text, fx->len),
		      (ssize_t)fx->len);
	zassert_ok(mimc_storage_close(&f, true));
	mimc_storage_unlock();
	zassert_ok(mimc_card_load(&card_dev, CARD_NAME));
	zassert_equal(card_dev.protocol, MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(m->type, MF_CLASSIC_1K);
	if (keyed) {
		for (uint16_t b = 3U; b < 64U; b += 4U) {
			(void)memcpy(&m->block[b][0], k1, sizeof(k1));
			(void)memcpy(&m->block[b][10], k1, sizeof(k1));
		}
	}
	remove_if_present(CARD_NAME); /* only the clone's file is in the store afterwards */
	zassert_ok(nfcs_card_dev_place(&cdev, ANT, &card_dev, 0U));
}

static uint32_t classic_blocks_read(const struct mf_classic_data *m)
{
	uint32_t n = 0U;

	for (uint16_t b = 0U; b < m->blocks_total; b++) {
		if (mf_classic_block_is_read(m, b)) {
			n++;
		}
	}
	return n;
}

/* Fails unless a Classic card that still has its factory key reads whole with no key saved,
 * the card says no saved key was handed to the read, and the key buffer is zero afterwards.
 */
ZTEST(svc, test_clone_classic_factory_keys_reads_all)
{
	pending_classic();
	serve_classic(false);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_clone(RA, &read_dev, CLONE_NAME, READ_T, &card));
	unserve();
	zassert_equal(card.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(read_dev.data.mf_classic.blocks_total, 64U);
	zassert_equal(classic_blocks_read(&read_dev.data.mf_classic), 64U, "%u blocks",
		      classic_blocks_read(&read_dev.data.mf_classic));
	zassert_equal(card.keys_tried, 0U, "keys_tried %u", card.keys_tried);
	zassert_true(mimc_svc_test_keys_wiped());
}

/* Fails unless a Classic card whose keys are none of the factory keys gives a partial model (no
 * data block), says no saved key was handed to the read, and the reader gives up within its
 * bound: a failed authentication halts the card, so the card's activations count the attempts.
 */
ZTEST(svc, test_clone_classic_unknown_keys_stays_partial)
{
	uint32_t acts;

	pending_classic();
	serve_classic(true);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_clone(RA, &read_dev, CLONE_NAME, READ_T, &card));
	acts = (uint32_t)atomic_get(&cdev.activations);
	unserve();
	TC_PRINT("unknown keys: %u activations\n", acts);
	zassert_equal(card.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(read_dev.data.mf_classic.type, MF_CLASSIC_1K);
	zassert_equal(classic_blocks_read(&read_dev.data.mf_classic), 0U, "%u blocks",
		      classic_blocks_read(&read_dev.data.mf_classic));
	zassert_equal(card.keys_tried, 0U, "keys_tried %u", card.keys_tried);
	zassert_true(mimc_svc_test_keys_wiped());
	zassert_true(acts <= (FACTORY_AUTH_BOUND + ACTS_SLACK), "%u activations", acts);
	zassert_true(acts > (CLASSIC_1K_SECTORS * 2U * 2U), "%u activations", acts);
}

/* ---- the card list and the choice (mimc_svc_list, mimc_svc_clone_card) ---- */

/* The card in the field is listed with its UID and the family the clone then reads. Fails if the
 * list is not filled from the scan, or its guess is not the scan's protocol.
 */
ZTEST(svc, test_list_one_card_with_guess)
{
	struct mimc_detect_card out[MIMC_DETECT_LIST_MAX];
	size_t count = 99U;

	serve(FX_NTAG215, 0U);
	(void)memset(out, CARD_FILL, sizeof(out));
	zassert_ok(mimc_svc_list(RA, READ_T, out, ARRAY_SIZE(out), &count));
	zassert_equal(count, 1U);
	zassert_equal(out[0].uid_len, 7U);
	zassert_mem_equal(out[0].uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_equal(out[0].tech, MIMC_TECH_A);
	zassert_ok(mimc_svc_clone(RA, &read_dev, NULL, READ_T, &card));
	unserve();
	zassert_equal(out[0].protocol, card.protocols[0]);
	zassert_equal(out[0].protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
}

/* Fails if the -EIO of the list's stop is dropped when the list found the card. */
ZTEST(svc, test_list_stop_eio_is_returned)
{
	struct mimc_detect_card out[MIMC_DETECT_LIST_MAX];
	size_t count = 0U;
	int ret;

	serve(FX_NTAG215, 0U);
	fail_stop_after(0U);
	ret = mimc_svc_list(RA, READ_T, out, ARRAY_SIZE(out), &count);
	fail_stop_none();
	unserve();
	zassert_equal(ret, -EIO, "%d", ret);
}

/* Fails if the list call keeps the poll claim or the service lock after it returns, or does not
 * give up at the timeout.
 */
ZTEST(svc, test_list_no_card_times_out)
{
	struct mimc_detect_card out[MIMC_DETECT_LIST_MAX];
	size_t count = 99U;

	zassert_equal(mimc_svc_list(RA, K_MSEC(500), out, ARRAY_SIZE(out), &count), -ETIMEDOUT);
	zassert_equal(mimc_svc_list(RA, K_MSEC(500), out, ARRAY_SIZE(out), &count), -ETIMEDOUT);
}

/* Fails if the chosen card's UID is not what the read is limited to: the card is read. */
ZTEST(svc, test_clone_card_reads_the_chosen_card)
{
	struct mimc_detect_card out[MIMC_DETECT_LIST_MAX];
	size_t count = 0U;
	size_t len = 0U;
	const uint8_t *uid;

	serve(FX_NTAG215, 0U);
	zassert_ok(mimc_svc_list(RA, READ_T, out, ARRAY_SIZE(out), &count));
	zassert_equal(count, 1U);
	(void)memset(&card, CARD_FILL, sizeof(card));
	zassert_ok(mimc_svc_clone_card(RA, &out[0], &read_dev, CLONE_NAME, READ_T, &card));
	unserve();
	uid = mimc_card_uid(&read_dev, &len);
	zassert_not_null(uid);
	zassert_equal(len, sizeof(ntag215_uid));
	zassert_mem_equal(uid, ntag215_uid, sizeof(ntag215_uid));
	zassert_equal(read_dev.data.mf_ultralight.pages_read, 133U);
	zassert_ok(mimc_card_load(&other_dev, CLONE_NAME));
	zassert_true(mimc_card_is_equal(&other_dev, &read_dev), "saved file differs");
}

/* A chosen card that is not in the field is never reported by the scan. Fails if the scan
 * accepts any card (the card in the field is read instead).
 */
ZTEST(svc, test_clone_card_other_uid_times_out)
{
	struct mimc_detect_card chosen = {.uid_len = sizeof(ntag215_uid), .tech = MIMC_TECH_A};
	uint32_t files;
	int64_t t0;

	(void)memcpy(chosen.uid, ntag215_uid, sizeof(ntag215_uid));
	chosen.uid[6] ^= 0x01U;
	prefill(&read_dev);
	serve(FX_NTAG215, 0U);
	files = file_count();
	(void)memset(&card, CARD_FILL, sizeof(card));
	t0 = k_uptime_get();
	zassert_equal(mimc_svc_clone_card(RA, &chosen, &read_dev, CLONE_NAME, K_SECONDS(2), &card),
		      -ETIMEDOUT);
	zassert_true((k_uptime_get() - t0) < 4000, "took %lld ms", k_uptime_get() - t0);
	unserve();
	zassert_equal(card.n, 0U);
	zassert_equal(card.stage, MIMC_SVC_STAGE_SCAN);
	zassert_equal(read_dev.protocol, MIMC_PROTOCOL_INVALID);
	zassert_equal(file_count(), files, "a file was saved");
}

/* Fails if an argument is not checked before the radio is used. */
ZTEST(svc, test_list_and_clone_card_args)
{
	struct mimc_detect_card out[MIMC_DETECT_LIST_MAX];
	struct mimc_detect_card chosen = {.uid_len = 4U};
	uint32_t fields;
	size_t count = 99U;

	serve(FX_NTAG215, 0U); /* a card in the field sees the field cycle */
	fields = field_ons();
	zassert_equal(mimc_svc_list(NULL, K_MSEC(100), out, ARRAY_SIZE(out), &count), -EINVAL);
	zassert_equal(mimc_svc_list(RA, K_MSEC(100), NULL, ARRAY_SIZE(out), &count), -EINVAL);
	zassert_equal(mimc_svc_list(RA, K_MSEC(100), out, 0U, &count), -EINVAL);
	zassert_equal(mimc_svc_list(RA, K_MSEC(100), out, ARRAY_SIZE(out), NULL), -EINVAL);
	zassert_equal(mimc_svc_clone_card(RA, NULL, &read_dev, NULL, K_MSEC(100), &card), -EINVAL);
	zassert_equal(mimc_svc_clone_card(NULL, &chosen, &read_dev, NULL, K_MSEC(100), &card),
		      -EINVAL);
	zassert_equal(mimc_svc_clone_card(RA, &chosen, NULL, NULL, K_MSEC(100), &card), -EINVAL);
	zassert_equal(mimc_svc_clone_card(RA, &chosen, &read_dev, NULL, K_MSEC(100), NULL),
		      -EINVAL);
	chosen.uid_len = 0U;
	zassert_equal(mimc_svc_clone_card(RA, &chosen, &read_dev, NULL, K_MSEC(100), &card),
		      -EINVAL);
	chosen.uid_len = 11U;
	zassert_equal(mimc_svc_clone_card(RA, &chosen, &read_dev, NULL, K_MSEC(100), &card),
		      -EINVAL);
	zassert_equal(count, 99U);
	zassert_equal(field_ons(), fields);
}

static void before(void *f)
{
	ARG_UNUSED(f);
	remove_if_present(CARD_NAME);
	for (size_t i = 0U; i < ARRAY_SIZE(replay_names); i++) {
		remove_if_present(replay_names[i]);
	}
	for (size_t i = 0U; i < ARRAY_SIZE(clone_names); i++) {
		remove_if_present(clone_names[i]);
	}
	clear_keys();
	mimc_card_reset(&read_dev);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	/* A test that failed half way must not leave a replay or a claim for the next one. */
	(void)mimc_svc_replay_stop(RB, NULL);
	(void)mimc_svc_replay_stop(RC, NULL);
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	(void)mimc_svc_replay_stop(RN, NULL);
#endif
	zassert_ok(mimc_detect_stop(RA));
	zassert_ok(mimc_poller_stop(RA));
	unserve();
}

ZTEST_SUITE(svc, NULL, NULL, before, after, NULL);
