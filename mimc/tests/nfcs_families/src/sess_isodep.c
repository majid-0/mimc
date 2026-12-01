/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The ISO-DEP cards through the public sessions on the emulated ST25R3916B nfc-radio0: the card
 * model runs ISO-DEP and mimc's Type 4 and DESFire listeners are its APDU logic, or a silent card
 * answers no APDU at all (the asserts are about the session: what the detection reports, what a
 * bounded read gives up on, the keys of a start, the runner's stack). The EMV and Aliro reads
 * and what each APDU of the families is are the family suites'.
 */

#include <errno.h>
#include <string.h>

#include "card_io.h"
#include "isodep_fixtures.h"
#include "l3/mimc_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_listener.h"
#include "protocols/type4/type4_listener.h"
#include "sess_common.h"

static struct sess_drec dr;
static struct sess_prec pr;
static struct sess_4a silent;
static struct mimc_card dev;
static struct mimc_card model;
static struct nfcs_card_host host;
static struct type4_listener t4l;
static struct mf_desfire_listener dfl;
static struct mimc_emul_params params;

static const struct iso14443_4a_data silent_id = {
	.iso14443_3a = {.uid = {0x04U, 0x04U, 0x08U, 0x30U, 0x00U, 0x11U, 0x05U},
			.uid_len = 7U,
			.atqa = {0x44U, 0x00U},
			.sak = 0x20U},
	.ats = {0x05U, 0x75U, 0x77U, 0x81U, 0x02U},
	.ats_len = 5U,
};

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_drec_init(&dr, SESS_RA);
	sess_prec_init(&pr, SESS_RA);
	mimc_card_reset(&dev);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_detect_stop(SESS_RA);
	(void)mimc_poller_stop(SESS_RA);
	(void)mimc_writer_stop(SESS_RA);
	sess_card_remove(SESS_RA);
}

ZTEST_SUITE(nfcs_sess_isodep, NULL, NULL, before, after, NULL);

static enum mimc_step t4_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return type4_listener_step(&t4l, ev);
}

static enum mimc_step df_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return mf_desfire_listener_step(&dfl, ev);
}

/* Load the fixture @p name into model. */
static void load_model(const char *name)
{
	const struct isodep_fixture *f = isodep_fixture_get(name);

	zassert_not_null(f, "fixture %s", name);
	card_io_load(&model, name, f->text, f->len);
}

/* The Type 4 card fixture on the antenna, its listener the card model's APDU logic. */
static void t4_place(void)
{
	load_model("type4_uri");
	zassert_equal(model.protocol, MIMC_PROTOCOL_TYPE4);
	zassert_ok(type4_listener_begin(&t4l, &model.data.type4, MIMC_LEVEL_APDU, &params));
	nfcs_card_host_init(&host, isodep_part_4a(&model), true, &t4l.iso.iso, t4_cb, NULL);
	zassert_ok(nfcs_card_model_place(SESS_RA, &host.card));
}

/* The DESFire card fixture on the antenna, its listener the card model's APDU logic. */
static void df_place(void)
{
	load_model("desfire_2app");
	zassert_equal(model.protocol, MIMC_PROTOCOL_MF_DESFIRE);
	zassert_ok(mf_desfire_listener_begin(&dfl, &model.data.mf_desfire, MIMC_LEVEL_APDU,
					     &params));
	nfcs_card_host_init(&host, isodep_part_4a(&model), true, &dfl.iso.iso, df_cb, NULL);
	zassert_ok(nfcs_card_model_place(SESS_RA, &host.card));
}

/* One detection of the card on the antenna: waits for the first event, stops. */
static void scan_once(void)
{
	sess_drec_init(&dr, SESS_RA);
	dr.stop_after = 1;
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(k_sem_take(&dr.done, SESS_WAIT), "the detection never reported");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless a Type 4 tag with a message is reported as {Type 4} alone with its UID. */
ZTEST(nfcs_sess_isodep, test_detect_reports_a_type4_card_alone)
{
	t4_place();
	scan_once();
	zassert_equal(atomic_get(&dr.calls), 1);
	zassert_equal(dr.last.n, 1U, "%u protocols", dr.last.n);
	zassert_equal(dr.last.protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_equal(dr.last.uid_len, model.data.type4.iso14443_4a.iso14443_3a.uid_len);
	zassert_mem_equal(dr.last.uid, model.data.type4.iso14443_4a.iso14443_3a.uid, dr.last.uid_len);
}

/* Fails unless a DESFire card without a message is reported as {DESFire} alone with its UID. */
ZTEST(nfcs_sess_isodep, test_detect_reports_a_desfire_card_alone)
{
	df_place();
	scan_once();
	zassert_equal(dr.last.n, 1U, "%u protocols", dr.last.n);
	zassert_equal(dr.last.protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
	zassert_equal(dr.last.uid_len, model.data.mf_desfire.iso14443_4a.iso14443_3a.uid_len);
	zassert_mem_equal(dr.last.uid, model.data.mf_desfire.iso14443_4a.iso14443_3a.uid,
			  dr.last.uid_len);
}

/* Fails unless a poller session reads the hosted Type 4 card whole: READ_SUCCESS and the message
 * the card holds.
 */
ZTEST(nfcs_sess_isodep, test_poller_reads_a_type4_card_message)
{
	t4_place();
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_TYPE4, &dev, NULL, 4U, sess_poller_cb,
				     &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT));
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS, "type %d err %d", pr.type, pr.err);
	zassert_equal(dev.protocol, MIMC_PROTOCOL_TYPE4);
	zassert_equal(dev.data.type4.ndef_len, model.data.type4.ndef_len);
	zassert_mem_equal(dev.data.type4.ndef, model.data.type4.ndef, model.data.type4.ndef_len);
}

/* Fails if a card that is selected and then silent to every APDU keeps a read of any ISO-DEP family
 * waiting for ever: the session gives up with READ_FAILED -ETIMEDOUT once max_resets targets in a
 * row have failed (3: the fourth failed target ends it), for Type 4, EMV and DESFire alike.
 */
ZTEST(nfcs_sess_isodep, test_poller_silent_isodep_card_is_bounded_by_max_resets)
{
	static const uint8_t protocols[] = {MIMC_PROTOCOL_TYPE4, MIMC_PROTOCOL_EMV,
					    MIMC_PROTOCOL_MF_DESFIRE};

	for (size_t i = 0U; i < sizeof(protocols); i++) {
		sess_4a_silent_place(&silent, SESS_RA, &silent_id);
		sess_prec_init(&pr, SESS_RA);
		mimc_card_reset(&dev);
		zassert_ok(mimc_poller_start(SESS_RA, protocols[i], &dev, NULL, 3U, sess_poller_cb,
					     &pr),
			   "protocol %u", protocols[i]);
		zassert_ok(k_sem_take(&pr.done, SESS_WAIT), "protocol %u never gave up",
			   protocols[i]);
		zassert_ok(mimc_poller_stop(SESS_RA));
		zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_FAILED, "protocol %u: type %d",
			      protocols[i], pr.type);
		zassert_equal(pr.err, -ETIMEDOUT, "protocol %u: err %d", protocols[i], pr.err);
		zassert_true(k_sem_take(&silent.seen, K_NO_WAIT) == 0, "protocol %u: no APDU sent",
			     protocols[i]);
		sess_card_remove(SESS_RA);
	}
}

/* Fails unless the session's copy of the DESFire keys (an AES row and a 3K3DES row of 24 bytes) is
 * held while a read runs, and is zero in the event's callback (the runner's thread) and after the
 * stop: for a read that gives up on its own (a silent card, READ_FAILED) and for a stop (ABORTED).
 * The copy is the poller's whatever the read ends with, and the hosted fixture's own keys are
 * not known here (a keyed read of it ends READ_FAILED).
 */
ZTEST(nfcs_sess_isodep, test_poller_desfire_keys_are_held_then_wiped)
{
	static struct mimc_desfire_key keys[2];
	struct mimc_auth auth = {.desfire_keys = keys, .desfire_key_count = 2U};

	keys[0].type = MIMC_DESFIRE_KEY_TYPE_AES;
	keys[0].len = 16U;
	(void)memset(keys[0].key, 0x5AU, 16U);
	keys[1].aid[0] = 0x01U;
	keys[1].type = MIMC_DESFIRE_KEY_TYPE_3K3DES;
	keys[1].len = 24U;
	(void)memset(keys[1].key, 0xA5U, 24U);
	zassert_true(mimc_nfcs_test_creds_zero());

	/* a stop: held while the session runs, zero when ABORTED is delivered and after the stop */
	sess_4a_silent_place(&silent, SESS_RA, &silent_id);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_DESFIRE, &dev, &auth, 0U,
				     sess_poller_cb, &pr));
	(void)memset(keys, 0, sizeof(keys)); /* the caller's rows go away */
	zassert_false(mimc_nfcs_test_creds_zero(), "the keys are not held while the session runs");
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_ABORTED, "type %d", pr.type);
	zassert_true(pr.creds_zero, "keys left when ABORTED was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "keys left after the stop");
	sess_card_remove(SESS_RA);

	/* a session that ends on its own: zero before its event's callback runs */
	keys[0].type = MIMC_DESFIRE_KEY_TYPE_AES;
	keys[0].len = 16U;
	(void)memset(keys[0].key, 0x5AU, 16U);
	keys[1].type = MIMC_DESFIRE_KEY_TYPE_3K3DES;
	keys[1].len = 24U;
	(void)memset(keys[1].key, 0xA5U, 24U);
	sess_4a_silent_place(&silent, SESS_RA, &silent_id);
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_DESFIRE, &dev, &auth, 3U,
				     sess_poller_cb, &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT), "the read never gave up");
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_FAILED, "type %d err %d", pr.type, pr.err);
	zassert_true(pr.creds_zero, "keys left when the event was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "keys left after the stop");
}

/* Fails if a stop that lands while the detection's probes wait on a card that answers no APDU
 * delivers an event for that cycle (not even a bogus {4A}), or leaves the claim.
 */
ZTEST(nfcs_sess_isodep, test_detect_stop_mid_chain_no_event)
{
	sess_4a_silent_place(&silent, SESS_RA, &silent_id);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(k_sem_take(&silent.seen, SESS_WAIT), "no probe reached the card");
	zassert_ok(mimc_detect_stop(SESS_RA));
	k_msleep(300);
	zassert_equal(atomic_get(&dr.calls), 0, "an event for a cancelled cycle");
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr), "the claim is stuck");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails if more DESFire keys than the build's maximum are accepted (-E2BIG, dev untouched, no
 * claim), a NULL array with a count (-EINVAL), or the limit itself is refused.
 */
ZTEST(nfcs_sess_isodep, test_poller_start_desfire_keys_over_max_e2big)
{
	static struct mimc_desfire_key keys[CONFIG_MIMC_MF_DESFIRE_KEYS_MAX + 1];
	static struct mimc_card copy;
	struct mimc_auth auth = {.desfire_keys = keys,
				 .desfire_key_count =
					 (uint8_t)(CONFIG_MIMC_MF_DESFIRE_KEYS_MAX + 1)};

	dev.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	copy = dev;
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_DESFIRE, &dev, &auth, 1U,
					sess_poller_cb, &pr),
		      -E2BIG);
	zassert_mem_equal(&dev, &copy, sizeof(copy), "the failed start changed dev");
	auth.desfire_keys = NULL;
	auth.desfire_key_count = 1U;
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_DESFIRE, &dev, &auth, 1U,
					sess_poller_cb, &pr),
		      -EINVAL);
	auth.desfire_keys = keys;
	auth.desfire_key_count = (uint8_t)CONFIG_MIMC_MF_DESFIRE_KEYS_MAX;
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_DESFIRE, &dev, &auth, 1U,
				     sess_poller_cb, &pr));
	zassert_ok(mimc_poller_stop(SESS_RA)); /* the earlier failures claimed nothing */
}

/* Fails unless a plain ISO-DEP card that answers no APDU is reported as {4A} alone with its UID: no
 * Type 4, DESFire, EMV or Aliro is guessed from silence.
 */
ZTEST(nfcs_sess_isodep, test_detect_reports_a_plain_4a_card_alone)
{
	sess_4a_silent_place(&silent, SESS_RA, &silent_id);
	scan_once();
	zassert_equal(dr.last.n, 1U, "%u protocols", dr.last.n);
	zassert_equal(dr.last.protocols[0], MIMC_PROTOCOL_ISO14443_4A);
	zassert_equal(dr.last.uid_len, silent_id.iso14443_3a.uid_len);
	zassert_mem_equal(dr.last.uid, silent_id.iso14443_3a.uid, dr.last.uid_len);
}

/* ---- the Type 4 writer ---- */

static struct mimc_card t4src;
static struct sess_wrec wr;

/* The file: the Type 4 fixture with a message of @p len bytes (a pattern past the fixture's); the
 * target on the antenna: the same card with an empty message, UPDATE BINARY in pieces of @p mlc.
 */
static void t4_files_and_target(uint16_t len, uint16_t mlc)
{
	struct type4_data *f = &t4src.data.type4;
	const struct isodep_fixture *fx = isodep_fixture_get("type4_uri");
	uint16_t base;

	zassert_not_null(fx);
	card_io_load(&t4src, "type4_uri", fx->text, fx->len);
	base = f->ndef_len;
	len = MIN(len, (uint16_t)(sizeof(f->ndef) - 2U));
	for (uint16_t i = base; i < len; i++) {
		f->ndef[i] = (uint8_t)(i * 7U + 1U);
	}
	f->ndef_len = MAX(len, base);
	f->ndef_read = f->ndef_len;

	load_model("type4_uri");
	model.data.type4.ndef_len = 0U;
	model.data.type4.ndef_read = 0U;
	(void)memset(model.data.type4.ndef, 0, sizeof(model.data.type4.ndef));
	if (mlc != 0U) {
		model.data.type4.mlc = mlc;
	}
	zassert_ok(type4_listener_begin(&t4l, &model.data.type4, MIMC_LEVEL_APDU, &params));
	nfcs_card_host_init(&host, isodep_part_4a(&model), true, &t4l.iso.iso, t4_cb, NULL);
	zassert_ok(nfcs_card_model_place(SESS_RA, &host.card));
}

/* Fails unless a saved Type 4 message is written onto a card of the same UID holding an empty NDEF,
 * read back, and reported in bytes: done and last cover the message, the card holds NLEN and the
 * message, and one WRITE_SUCCESS is the one event.
 */
ZTEST(nfcs_sess_isodep, test_writer_writes_a_type4_message_onto_an_empty_card)
{
	t4_files_and_target(0U, 0U);
	sess_wrec_init(&wr);
	zassert_ok(mimc_writer_start(SESS_RA, &t4src, NULL, 0U, 4U, sess_writer_cb, &wr));
	zassert_ok(k_sem_take(&wr.done, SESS_WAIT));
	zassert_ok(mimc_writer_stop(SESS_RA));
	zassert_equal(atomic_get(&wr.calls), 1, "one event per session");
	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS, "err %d reason %u", wr.ev.err,
		      wr.ev.report.reason);
	zassert_equal(wr.ev.report.protocol, MIMC_PROTOCOL_TYPE4);
	zassert_equal(wr.ev.report.reason, MIMC_WRITE_R_NONE);
	zassert_equal(wr.ev.report.unit, MIMC_WRITE_UNIT_BYTE);
	zassert_equal(wr.ev.report.first, 0U);
	zassert_equal(wr.ev.report.last, t4src.data.type4.ndef_len - 1U);
	zassert_equal(wr.ev.report.done, t4src.data.type4.ndef_len);
	zassert_equal(wr.ev.report.at, -1);
	zassert_true(wr.ev.report.verified);
	zassert_false(wr.ev.report.header_cleared);
	zassert_equal(model.data.type4.ndef_len, t4src.data.type4.ndef_len);
	zassert_mem_equal(model.data.type4.ndef, t4src.data.type4.ndef, t4src.data.type4.ndef_len);
}

/* Fails unless a stop while the message is on its way gives one ABORTED event whose report counts
 * the bytes the card confirmed, with the header cleared: the card then holds NLEN 0 (an empty, valid
 * NDEF), never an NLEN that claims bytes that were not written.
 */
ZTEST(nfcs_sess_isodep, test_writer_stopped_mid_data_clears_the_header)
{
	uint32_t mid = 0U;

	for (uint32_t n = 0U; n < 16U; n++) {
		t4_files_and_target(300U, 16U); /* many UPDATE BINARYs */
		sess_wrec_init(&wr);
		zassert_ok(mimc_writer_start(SESS_RA, &t4src, NULL, 0U, 4U, sess_writer_cb, &wr));
		k_msleep((int32_t)(10U * n));
		zassert_ok(mimc_writer_stop(SESS_RA));
		zassert_equal(atomic_get(&wr.calls), 1, "stop after %u ms", 10U * n);
		k_msleep(40);
		sess_card_remove(SESS_RA);
		if (wr.ev.type != MIMC_WRITER_EV_ABORTED) {
			continue;
		}
		zassert_false(wr.ev.report.verified);
		if ((wr.ev.report.done > 0U) || wr.ev.report.header_cleared) {
			/* A card was reached: the report is in bytes. A stop before the first card
			 * reports no unit on the stack (no prepare step).
			 */
			zassert_equal(wr.ev.report.unit, MIMC_WRITE_UNIT_BYTE);
		}
		if (wr.ev.report.header_cleared) {
			zassert_equal(model.data.type4.ndef_len, 0U,
				      "NLEN claims bytes after a stop (%u ms)", 10U * n);
			for (uint32_t k = 0U; k < wr.ev.report.done; k++) {
				zassert_equal(model.data.type4.ndef[k], t4src.data.type4.ndef[k],
					      "byte %u reported done", k);
			}
			if (wr.ev.report.done > 0U) {
				mid++;
			}
		}
	}
	TC_PRINT("stopped mid-data %u of 16 times\n", mid);
	zassert_true(mid > 1U, "the stops never landed mid-data (%u)", mid);
}

/* The runner's thread stays under 75 percent of its stack across a read of a two-application
 * DESFire card through the session (whatever the keyless read ends with).
 */
ZTEST(nfcs_sess_isodep, test_runner_stack_headroom_desfire_2app)
{
	df_place();
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_DESFIRE, &dev, NULL, 4U,
				     sess_poller_cb, &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT));
	zassert_ok(mimc_poller_stop(SESS_RA));

	const uint32_t used = sess_stack_used(pr.worker);

	TC_PRINT("DESFire runner stack high-water: %u of %u B (%u %%)\n", used,
		 (unsigned int)CONFIG_MIMC_NFCS_STACK_SIZE,
		 (unsigned int)((used * 100U) / CONFIG_MIMC_NFCS_STACK_SIZE));
	zassert_true((used * 100U) < (75U * CONFIG_MIMC_NFCS_STACK_SIZE), "runner used %u B", used);
}
