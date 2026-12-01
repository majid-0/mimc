/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* DESFire on the nfc-stack path (mf_desfire_nfcs.c) against mimc's DESFire card
 * (mf_desfire_listener) as a card model on each of zephyr-nfc-stack's emulated readers
 * (tests/common/nfcs_card). The read is compared with the saved card the listener serves:
 * the keyless EV1 sample, an EV2 AES key 0 MACed and Full file (AN12196 K1 randoms), EV1
 * 3K3DES and 2K3DES, a wrong key, the detect probe and a card that stops answering.
 * The write (mf_desfire_nfcs_write) runs on the same card for the standard files (plain, EV2
 * MACed and Full) and on a scripted target (a mimc_nfcs_io answering fixed APDUs) for what
 * the listener does not take: create, value and record files, COMMIT, delete and a failed
 * read-back.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include "nfcs_card.h"
#include "nfcs_listen_air.h"
#include "session.h"
#include "l3/mimc_l3_claim.h"
#include "l3/mimc_nfcs.h"
#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_des.h"
#include "util/mimc_ev2.h"
#include <mimc/mimc_desfire_admin.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_write_types.h>
#include <mimc/mimc_writer.h>

#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_nfcs.h"
#include <mimc/protocols/mf_desfire_admin.h>

static struct mf_desfire_nfcs reader;
static struct nfcs_card_host host;

/* The session scenario (testcase.yaml) makes the emulated ST25R3916B nfc-radio0 and links the
 * card host without nfcs_card.c, whose stack on that chip would be a second one beside the
 * runner's: the card runs of the cases below are not available there, and their suite is
 * skipped in its setup.
 */
#define SESSION_SCENARIO DT_SAME_NODE(DT_ALIAS(nfc_radio0), DT_NODELABEL(nfcs_emul_st25r))

#if SESSION_SCENARIO
const char *nfcs_card_reader_name(enum nfcs_card_reader rd)
{
	ARG_UNUSED(rd);
	return "none";
}

void nfcs_card_run(enum nfcs_card_reader rd, struct nfcs_card_model *card, nfcs_card_fn fn,
		   void *arg, struct nfcs_card_result *out)
{
	ARG_UNUSED(rd);
	ARG_UNUSED(card);
	ARG_UNUSED(fn);
	ARG_UNUSED(arg);
	(void)memset(out, 0, sizeof(*out));
	out->found = -ENOTSUP;
	zassert_unreachable("no card run in the session scenario");
}

static void *card_suite_setup(void)
{
	ztest_test_skip();
	return NULL;
}
#else
#define card_suite_setup NULL
#endif

#define EACH_READER(rd) for (enum nfcs_card_reader rd = 0; rd < NFCS_CARD_READERS; rd++)

/* The DESFire listener serving @p model as a card model: ISO-DEP in the card model, so the
 * listener at APDU level whatever level a case names.
 * Exchange @p fail_at and all after it go unanswered (0: none).
 */
static struct nfcs_card_model *model_card(struct mf_desfire_data *model, uint32_t fail_at)
{
	struct test_card card = desfire_card(model, MIMC_LEVEL_APDU);

	nfcs_card_host_init(&host, &model->iso14443_4a, true, &test_listener.iso.iso, card.cb,
			    card.ctx);
	if (fail_at != 0U) {
		nfcs_card_model_fault(&host.card, NFCS_CARD_MODEL_FAULT_SILENT, fail_at - 1U, 0U);
	}
	return &host.card;
}

/* ---- the run ---- */

struct read_arg {
	struct mf_desfire_data *out;
};

/* The link size the reader is told (struct mimc_nfcs_io.max_xfer); 0: the target's own. */
static size_t read_cap;

static int read_fn(const struct mimc_nfcs_io *io, void *arg)
{
	struct read_arg *a = arg;
	struct mimc_nfcs_io capped = *io;

	if (read_cap != 0U) {
		capped.max_xfer = read_cap;
	}
	return mf_desfire_nfcs_read(&capped, &reader, a->out);
}

/* The card serving @p model on @p rd, the nfc-stack read with @p keys into @p out. */
static struct nfcs_card_result nfcs_read(enum nfcs_card_reader rd, struct mf_desfire_data *model,
					 uint8_t level, const struct mimc_desfire_key *keys,
					 uint8_t n, void (*rnd_a)(uint8_t out[MIMC_EV2_RND_LEN]),
					 struct mf_desfire_data *out, uint32_t fail_at)
{
	struct read_arg a = {.out = out};
	struct nfcs_card_result r;
	struct nfcs_card_model *card;

	ARG_UNUSED(level);
	card = model_card(model, fail_at);
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = rnd_a;
	mf_desfire_reset(out);
	nfcs_card_run(rd, card, read_fn, &a, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	out->iso14443_4a = r.act; /* the session fills the identity from the target */
	return r;
}

static void expect_same(const struct mf_desfire_data *a, const struct mf_desfire_data *b)
{
	zassert_equal(a->app_count, b->app_count);
	zassert_equal(a->files_skipped, b->files_skipped, "%u %u", a->files_skipped,
		      b->files_skipped);
	for (uint8_t i = 0U; i < a->app_count; i++) {
		zassert_equal(a->app[i].file_count, b->app[i].file_count);
		for (uint8_t f = 0U; f < a->app[i].file_count; f++) {
			zassert_equal(a->app[i].file[f].data_len, b->app[i].file[f].data_len,
				      "app %u file %u", i, f);
		}
	}
	zassert_true(mf_desfire_is_equal(a, b), "the two reads differ");
}

/* ---- keyless ---- */

/* Fails if the keyless read of the EV1 sample is not the saved card: every application, file,
 * setting and byte, nothing skipped, no session left.
 */
ZTEST(nfcs_desfire, test_keyless_sample_is_the_saved_card)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, NULL, 0U, NULL, &model_b, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_true(model_b.app_count > 0U);
		/* The identity is the target's: the same UID, ATQA and SAK; the ATS is the one the
		 * card model presents.
		 */
		zassert_mem_equal(&model_b.iso14443_4a.iso14443_3a,
				  &model_a.iso14443_4a.iso14443_3a,
				  sizeof(model_b.iso14443_4a.iso14443_3a));
		model_b.iso14443_4a = model_a.iso14443_4a;
		expect_same(&model_b, &model_a);
		zassert_equal(model_b.files_skipped, 0U);
		zassert_equal(model_b.apps_total, 1U);
		zassert_false(reader.session.valid || reader.ev1.valid);
	}
}

ZTEST(nfcs_desfire, test_keyed_file_skipped_without_key)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
		model_a.app[0].file[0].access_rights[0] = 0x0000U; /* key 0 only */
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_FRAME, NULL, 0U, NULL, &model_b, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(model_b.app[0].file[0].data_len, 0U);
		zassert_true(model_b.files_skipped >= 1U);
	}
}

/* ---- EV2 ---- */

static const uint8_t ev2_rnda[16] = {0x13, 0xC5, 0xDB, 0x8A, 0x59, 0x30, 0x43, 0x9F,
				     0xC3, 0xDE, 0xF9, 0xA4, 0xC6, 0x75, 0x36, 0x0F};
static const uint8_t ev2_rndb[16] = {0xB9, 0xE2, 0xFC, 0x78, 0x9B, 0x64, 0xBF, 0x23,
				     0x7C, 0xCC, 0xAA, 0x20, 0xEC, 0x7E, 0x6E, 0x48};
static const uint8_t ev2_ti[4] = {0x9D, 0x00, 0xC4, 0xDF};
/* AN12196 K1: the all-zero AES key */
static const struct mimc_desfire_key ev2_key = {.aid = {0x01, 0x02, 0x03},
						.key_no = 0U,
						.type = MIMC_DESFIRE_KEY_TYPE_AES,
						.len = MIMC_EV2_KEY_LEN};
static const struct mimc_desfire_key ev2_wrong = {.aid = {0x01, 0x02, 0x03},
						  .key_no = 0U,
						  .type = MIMC_DESFIRE_KEY_TYPE_AES,
						  .len = MIMC_EV2_KEY_LEN,
						  .key = {0x5A}};

static void ev2_rnd_a(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, ev2_rnda, sizeof(ev2_rnda));
}

static void ev2_rnd_b(uint8_t out[MF_DESFIRE_EV1_RND_MAX])
{
	(void)memcpy(out, ev2_rndb, sizeof(ev2_rndb));
}

static void ev2_ti_fill(uint8_t out[MIMC_EV2_TI_LEN])
{
	(void)memcpy(out, ev2_ti, sizeof(ev2_ti));
}

static void keyed_model(struct mf_desfire_data *m, uint8_t comm, uint16_t len)
{
	zassert_ok(load_fixture("desfire_ev1_sample", m));
	m->app[0].file[0].access_rights[0] = 0x0000U; /* read and write by key 0 */
	m->app[0].file[0].comm = comm;
	m->app[0].file[0].size = len;
	m->app[0].file[0].data_len = len;
	for (uint16_t i = 0U; i < len; i++) {
		m->app[0].file[0].data[i] = (uint8_t)(0x30U + i);
	}
}

static void ev2_case(uint8_t comm, uint16_t len, uint8_t level)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		keyed_model(&model_a, comm, len);
		test_card_keys = &ev2_key;
		test_card_key_count = 1U;
		test_card_rnd_b_fill = ev2_rnd_b;
		test_card_ti_fill = ev2_ti_fill;
		r = nfcs_read(rd, &model_a, level, &ev2_key, 1U, ev2_rnd_a, &model_b, 0U);
		test_card_keys = NULL;
		test_card_key_count = 0U;
		test_card_rnd_b_fill = NULL;
		test_card_ti_fill = NULL;
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(model_b.app[0].file[0].data_len, len, "%u",
			      model_b.app[0].file[0].data_len);
		zassert_mem_equal(model_b.app[0].file[0].data, model_a.app[0].file[0].data, len);
		zassert_false(reader.session.valid, "keys wiped at the end");
	}
}

ZTEST(nfcs_desfire, test_ev2_mac_file)
{
	ev2_case(0x01U, 100U, MIMC_LEVEL_FRAME); /* two secure frames */
}

ZTEST(nfcs_desfire, test_ev2_full_file)
{
	ev2_case(0x03U, 90U, MIMC_LEVEL_APDU);
}

ZTEST(nfcs_desfire, test_ev2_wrong_key_skips_the_file)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		keyed_model(&model_a, 0x01U, 20U);
		test_card_keys = &ev2_key;
		test_card_key_count = 1U;
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, &ev2_wrong, 1U, NULL, &model_b, 0U);
		test_card_keys = NULL;
		test_card_key_count = 0U;
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(model_b.app[0].file[0].data_len, 0U);
		zassert_false(reader.session.valid);
	}
}

/* The session's copy of the keys: a row the card refused is dropped, so the next target
 * gets no authentication with it.
 */
static struct mimc_card dev;
static struct mimc_l3_poll_creds creds;

static int read_card_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_desfire_nfcs_read_card(io, &dev, &creds);
}

static uint32_t card_run(enum nfcs_card_reader rd)
{
	struct nfcs_card_result r;
	struct nfcs_card_model *card = model_card(&model_a, 0U);

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	nfcs_card_run(rd, card, read_card_fn, NULL, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
	return r.commands;
}

ZTEST(nfcs_desfire, test_refused_key_dropped_for_the_session)
{
	const struct mimc_auth auth = {.desfire_keys = &ev2_wrong, .desfire_key_count = 1U};
	EACH_READER(rd)
	{
		uint32_t first;
		uint32_t second;

		keyed_model(&model_a, 0x01U, 20U);
		test_card_keys = &ev2_key;
		test_card_key_count = 1U;
		mimc_protocol_creds_copy(&creds, &auth);
		first = card_run(rd);
		zassert_equal(creds.desfire[0].len, 0U, "the refused row is dropped");
		second = card_run(rd);
		test_card_keys = NULL;
		test_card_key_count = 0U;
		mimc_protocol_creds_wipe(&creds);
		zassert_equal(second + 2U, first,
			      "no AuthenticateEV2First (2 frames) on the next target: %u %u",
			      (unsigned int)first, (unsigned int)second);
	}
}

/* ---- EV1 ---- */

static const uint8_t ev1_rnda[16] = {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
				     0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF};
static const uint8_t ev1_rndb[16] = {0xBA, 0x91, 0x37, 0xBB, 0x7A, 0x18, 0x33, 0xE7,
				     0x39, 0xF0, 0x5E, 0x8F, 0x07, 0x87, 0xD0, 0xC4};
static const struct mimc_desfire_key key_3k = {.aid = {0x01, 0x02, 0x03},
					       .key_no = 0U,
					       .type = MF_DESFIRE_KEY_EV1_3K3DES,
					       .len = MIMC_3K3DES_KEY};
static const struct mimc_desfire_key key_2k = {.aid = {0x01, 0x02, 0x03},
					       .key_no = 0U,
					       .type = MF_DESFIRE_KEY_EV1_2K3DES,
					       .len = MIMC_3DES_KEY};

static void ev1_rnd_a(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, ev1_rnda, sizeof(ev1_rnda));
}

static void ev1_rnd_b(uint8_t out[MF_DESFIRE_EV1_RND_MAX])
{
	(void)memcpy(out, ev1_rndb, sizeof(ev1_rndb));
}

static void ev1_case(const struct mimc_desfire_key *k, uint8_t comm, uint16_t len)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		keyed_model(&model_a, comm, len);
		test_card_keys = k;
		test_card_key_count = 1U;
		test_card_rnd_b_fill = ev1_rnd_b;
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_FRAME, k, 1U, ev1_rnd_a, &model_b, 0U);
		test_card_keys = NULL;
		test_card_key_count = 0U;
		test_card_rnd_b_fill = NULL;
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(model_b.app[0].file[0].data_len, len, "%u",
			      model_b.app[0].file[0].data_len);
		zassert_mem_equal(model_b.app[0].file[0].data, model_a.app[0].file[0].data, len);
		zassert_false(reader.ev1.valid);
	}
}

/* The cryptographic random source, failing while csrand_fails is set. */
static bool csrand_fails;

int __real_z_impl_sys_csrand_get(void *dst, size_t len);
int __wrap_z_impl_sys_csrand_get(void *dst, size_t len);

int __wrap_z_impl_sys_csrand_get(void *dst, size_t len)
{
	return csrand_fails ? -EIO : __real_z_impl_sys_csrand_get(dst, len);
}

/* A keyed read while the random source fails: no session, the keyed file is not read. */
static void csrand_fail_case(const struct mimc_desfire_key *k,
			     void (*rnd_a)(uint8_t out[MIMC_EV2_RND_LEN]),
			     void (*rnd_b)(uint8_t out[MF_DESFIRE_EV1_RND_MAX]))
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		keyed_model(&model_a, 0x01U, 20U);
		test_card_keys = k;
		test_card_key_count = 1U;
		test_card_rnd_b_fill = rnd_b;
		test_card_ti_fill = (rnd_b != NULL) ? ev2_ti_fill : NULL;
		csrand_fails = true;
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, k, 1U, rnd_a, &model_b, 0U);
		csrand_fails = false;
		test_card_keys = NULL;
		test_card_key_count = 0U;
		test_card_rnd_b_fill = NULL;
		test_card_ti_fill = NULL;
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(model_b.app[0].file[0].data_len, 0U, "%s: the keyed file was read",
			      nfcs_card_reader_name(rd));
		zassert_false(reader.session.valid || reader.ev1.valid);
	}
}

/* The reader draws RndA from the cryptographic random source (EV2 and EV1). */
ZTEST(nfcs_desfire, test_reader_rnd_a_from_csprng)
{
	csrand_fail_case(&ev2_key, NULL, ev2_rnd_b);
	csrand_fail_case(&key_3k, NULL, ev1_rnd_b);
}

/* The card draws RndB and TI from the cryptographic random source (EV2 and EV1). */
ZTEST(nfcs_desfire, test_card_rnd_b_from_csprng)
{
	csrand_fail_case(&ev2_key, ev2_rnd_a, NULL);
	csrand_fail_case(&key_3k, ev1_rnd_a, NULL);
}

ZTEST(nfcs_desfire, test_ev1_3k3des_plain_in_two_frames)
{
	ev1_case(&key_3k, 0x00U, 60U); /* data and CMAC over two 91 AF frames */
}

ZTEST(nfcs_desfire, test_ev1_3k3des_mac_file)
{
	ev1_case(&key_3k, 0x01U, 40U);
}

ZTEST(nfcs_desfire, test_ev1_2k3des_full_file)
{
	ev1_case(&key_2k, 0x03U, 24U);
}

/* ---- detect and errors ---- */

static int detect_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_desfire_nfcs_detect(io);
}

ZTEST(nfcs_desfire, test_detect_then_read_on_the_same_target)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
		nfcs_card_run(rd, model_card(&model_a, 0U), detect_fn, NULL, &r);
		zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
		zassert_equal(r.ret, 1, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(r.commands, 3U, "GET_VERSION and its two AF frames: %u",
			      (unsigned int)r.commands);
	}
}

ZTEST(nfcs_desfire, test_silent_card_ends_the_read)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, NULL, 0U, NULL, &model_b, 6U);
		zassert_equal(r.ret, -ETIMEDOUT, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(r.commands, 6U, "nothing sent after the failure: %u",
			      (unsigned int)r.commands);
	}
}

/* A stack that refuses the call (-EBUSY: FAULT or stopped, errors.h) is not "not a DESFire". */
static int busy_xchg(void *ctx, struct nfcs_xfer *x)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(x);
	return -EBUSY;
}

ZTEST(nfcs_desfire, test_refused_call_ends_the_probe)
{
	const struct mimc_nfcs_io io = {.xchg = busy_xchg, .max_xfer = 261U};

	zassert_equal(mf_desfire_nfcs_detect(&io), -EBUSY);
}

/* ---- write ---- */

struct write_arg {
	const struct mf_desfire_data *src;
	const struct iso14443_3a_data *id;
};

static int write_fn(const struct mimc_nfcs_io *io, void *arg)
{
	const struct write_arg *a = arg;

	return mf_desfire_nfcs_write(io, &reader, a->src, a->id);
}

/* Write @p src to the card serving @p model on @p rd, with @p keys; the outcome is in
 * reader.w, the card's file data is @p model's.
 */
static struct nfcs_card_result nfcs_write(enum nfcs_card_reader rd, struct mf_desfire_data *model,
					  const struct mf_desfire_data *src,
					  const struct mimc_desfire_key *keys, uint8_t n,
					  void (*rnd_a)(uint8_t out[MIMC_EV2_RND_LEN]),
					  uint32_t fail_at)
{
	struct write_arg a = {.src = src, .id = &model->iso14443_4a.iso14443_3a};
	struct nfcs_card_result r;
	struct nfcs_card_model *card = model_card(model, fail_at);

	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = rnd_a;
	nfcs_card_run(rd, card, write_fn, &a, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	return r;
}

#define W_FILE      model_a.app[0].file[0]
#define W_FILE_SRC  model_b.app[0].file[0]
#define W_DATA_LEN  15U

/* The EV1 sample's file 1 on the card, scrambled; the source is the sample. */
static void write_models(void)
{
	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	(void)memset(W_FILE.data, 0xAA, W_DATA_LEN);
}

static void expect_written(const char *rd)
{
	zassert_mem_equal(W_FILE.data, W_FILE_SRC.data, W_FILE_SRC.size, "%s: the card's file", rd);
	zassert_true(reader.w.verified, "%s", rd);
	zassert_equal(reader.w.reason, 0U, "%s", rd);
	zassert_equal(reader.w.done, reader.w.total, "%s", rd);
	zassert_equal(reader.w.at, -1, "%s", rd);
	zassert_false(reader.w.cleanup_incomplete, "%s", rd);
	zassert_false(reader.session.valid || reader.ev1.valid, "%s: keys wiped", rd);
}

ZTEST(nfcs_desfire, test_write_plain_standard_file)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		write_models();
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(reader.w.total, 1U);
		expect_written(nfcs_card_reader_name(rd));
	}
}

/* EV2 AES key 0: the card's MACed or Full file is written in secure frames (the listener
 * checks every request MAC) and read back.
 */
static void ev2_write_case(uint8_t comm, uint16_t len)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		keyed_model(&model_b, comm, len);
		keyed_model(&model_a, comm, len);
		(void)memset(W_FILE.data, 0xAA, len);
		test_card_keys = &ev2_key;
		test_card_key_count = 1U;
		test_card_rnd_b_fill = ev2_rnd_b;
		test_card_ti_fill = ev2_ti_fill;
		r = nfcs_write(rd, &model_a, &model_b, &ev2_key, 1U, ev2_rnd_a, 0U);
		test_card_keys = NULL;
		test_card_key_count = 0U;
		test_card_rnd_b_fill = NULL;
		test_card_ti_fill = NULL;
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		expect_written(nfcs_card_reader_name(rd));
	}
}

ZTEST(nfcs_desfire, test_write_ev2_mac_file)
{
	ev2_write_case(0x01U, 100U); /* two MACed frames of 51 B */
}

ZTEST(nfcs_desfire, test_write_ev2_full_file)
{
	ev2_write_case(0x03U, 90U); /* two enciphered frames of 47 B */
}

/* A source or a key that cannot write is refused before the card is asked anything. */
ZTEST(nfcs_desfire, test_write_refused_before_any_exchange)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		keyed_model(&model_b, 0x01U, 20U);
		keyed_model(&model_a, 0x01U, 20U);
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_equal(r.ret, -EACCES, "no saved key: %d", r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
		zassert_equal(r.commands, 0U);

		model_b.app[0].file[0].access_rights[0] = 0xEFFFU; /* write right F: never */
		r = nfcs_write(rd, &model_a, &model_b, &ev2_key, 1U, NULL, 0U);
		zassert_equal(r.ret, -EACCES, "locked: %d", r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
		zassert_equal(r.commands, 0U);

		write_models();
		W_FILE_SRC.data_len = 3U; /* a partial read */
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_equal(r.ret, -ENODATA, "partial: %d", r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_PARTIAL_FILE);
		zassert_equal(r.commands, 0U);

		write_models();
		model_b.iso14443_4a.iso14443_3a.uid[0] ^= 0xFFU; /* another card */
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_equal(r.ret, -EPERM, "uid: %d", r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_UID_MISMATCH);
		zassert_equal(r.commands, 0U);
	}
}

/* A source read past the build's bounds (applications counted but not kept, files skipped)
 * is refused as partial before the card is asked anything.
 */
ZTEST(nfcs_desfire, test_write_refuses_source_over_bounds)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		write_models();
		model_b.apps_total = (uint8_t)(model_b.app_count + 1U); /* one app not kept */
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_equal(r.ret, -ENODATA, "apps: %d", r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_PARTIAL_FILE);
		zassert_equal(r.commands, 0U);

		write_models();
		model_b.files_skipped = 1U; /* one file not kept */
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_equal(r.ret, -ENODATA, "files: %d", r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_PARTIAL_FILE);
		zassert_equal(r.commands, 0U);
	}
}

/* A card file that is not the source's (here: larger) is refused before its data is touched. */
ZTEST(nfcs_desfire, test_write_target_file_mismatch)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		write_models();
		W_FILE.size = 20U;
		W_FILE.data_len = 20U;
		(void)memset(W_FILE.data, 0xAA, 20U);
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 0U);
		zassert_equal(r.ret, -ENODEV, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH);
		zassert_equal(reader.w.detail, W_FILE_SRC.id);
		zassert_equal(W_FILE.data[0], 0xAAU, "nothing was written");
	}
}

/* The card falls silent at the data command: the write is not sent again. */
ZTEST(nfcs_desfire, test_write_silent_card_is_not_resent)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		write_models();
		/* GET_VERSION (3 frames), SELECT, FILE_IDS, FILE_SETTINGS, then WRITE_DATA */
		r = nfcs_write(rd, &model_a, &model_b, NULL, 0U, NULL, 7U);
		zassert_equal(r.ret, -ETIMEDOUT, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_CARD_LOST);
		zassert_equal(r.commands, 7U, "nothing sent after the lost write: %u",
			      (unsigned int)r.commands);
		zassert_equal(reader.w.at, W_FILE_SRC.id);
		zassert_false(reader.w.verified);
	}
}

/* ---- scripted card: the commands the listener does not take ---- */

struct xchg {
	const uint8_t *c;
	size_t cn;
	const uint8_t *r;
	size_t rn;
};

#define B(...)  ((const uint8_t[]){__VA_ARGS__})
#define NB(...) sizeof((const uint8_t[]){__VA_ARGS__})
#define C(...)  .c = B(__VA_ARGS__), .cn = NB(__VA_ARGS__)
#define R(...)  .r = B(__VA_ARGS__), .rn = NB(__VA_ARGS__)

static struct {
	const struct xchg *s;
	size_t n;
	size_t next;
	uint32_t errors;
} sc;

static int sc_xchg(void *ctx, struct nfcs_xfer *x)
{
	ARG_UNUSED(ctx);
	if ((sc.next < sc.n) && (x->tx_len == sc.s[sc.next].cn) &&
	    (memcmp(x->tx, sc.s[sc.next].c, x->tx_len) == 0)) {
		if (sc.s[sc.next].r == NULL) {
			sc.next++; /* the card took the command and never answered */
			return -ETIMEDOUT;
		}
		(void)memcpy(x->rx, sc.s[sc.next].r, sc.s[sc.next].rn);
		x->rx_len = sc.s[sc.next].rn;
		x->rx_last_bits = 0U;
		sc.next++;
		return 0;
	}
	if (sc.errors++ == 0U) {
		TC_PRINT("unexpected C-APDU at entry %u:", (unsigned int)sc.next);
		for (size_t i = 0U; i < x->tx_len; i++) {
			TC_PRINT(" %02X", x->tx[i]);
		}
		TC_PRINT("\n");
	}
	return -EIO;
}

#define PICC_WRITE                                                                                 \
	{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x91, 0xAF)}, \
	{C(0x90, 0xAF, 0x00, 0x00, 0x00), R(0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x91, 0xAF)}, \
	{C(0x90, 0xAF, 0x00, 0x00, 0x00),                                                         \
	 R(0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24,     \
	   0x91, 0x00)},                                                                          \
	{C(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00), R(0x91, 0x00)}
#define FILE_IDS_NONE {C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x91, 0x00)}
#define FILE_IDS_1     {C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x01, 0x91, 0x00)}
#define COMMIT         {C(0x90, 0xC7, 0x00, 0x00, 0x00), R(0x91, 0x00)}
#define WRITE_15(id)                                                                              \
	{C(0x90, 0x3D, 0x00, 0x00, 0x16, id, 0, 0, 0, 0x0F, 0, 0, 'H', 'E', 'L', 'L', 'O', ' ',     \
	   'D', 'E', 'S', 'F', 'I', 'R', 'E', '!', '!', 0x00),                                    \
	 R(0x91, 0x00)}
#define READ_15(id, last)                                                                         \
	{C(0x90, 0xBD, 0x00, 0x00, 0x07, id, 0, 0, 0, 0x0F, 0, 0, 0),                              \
	 R('H', 'E', 'L', 'L', 'O', ' ', 'D', 'E', 'S', 'F', 'I', 'R', 'E', '!', last, 0x91, 0x00)}

/* The source (the EV1 sample) written to the scripted card with no keys. */
static int sc_write(const struct xchg *script, size_t n)
{
	const struct mimc_nfcs_io io = {.xchg = sc_xchg, .max_xfer = 261U};

	sc.s = script;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	(void)memset(&reader, 0, sizeof(reader));
	return mf_desfire_nfcs_write(&io, &reader, &model_b, &model_b.iso14443_4a.iso14443_3a);
}

static void sc_done(size_t n)
{
	zassert_equal(sc.errors, 0U, "the script broke at entry %u", (unsigned int)sc.next);
	zassert_equal(sc.next, n, "%u of %u exchanges", (unsigned int)sc.next, (unsigned int)n);
}

#define SC_RUN(script) sc_write(script, ARRAY_SIZE(script))

/* A file the card lacks is created with the source's settings, written and read back. */
ZTEST(nfcs_desfire, test_write_creates_a_missing_file)
{
	const struct xchg script[] = {
		PICC_WRITE, FILE_IDS_NONE,
		{C(0x90, 0xCD, 0x00, 0x00, 0x07, 0x05, 0x00, 0xEE, 0xEE, 0x0F, 0x00, 0x00, 0x00),
		 R(0x91, 0x00)},
		WRITE_15(0x05), READ_15(0x05, '!'),
	};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.id = 0x05U;
	zassert_ok(SC_RUN(script));
	sc_done(ARRAY_SIZE(script));
	zassert_true(reader.w.verified);
	zassert_equal(reader.w.done, 1U);
}

/* A value file: WRITE_VALUE, one COMMIT, GET_VALUE read-back. */
ZTEST(nfcs_desfire, test_write_value_file_is_committed)
{
	const struct xchg script[] = {
		PICC_WRITE, FILE_IDS_1,
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00),
		 R(0x02, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0x05, 0x00,
		   0x00, 0x00, 0x00, 0x91, 0x00)},
		{C(0x90, 0x0C, 0x00, 0x00, 0x05, 0x01, 0x2A, 0x00, 0x00, 0x00, 0x00), R(0x91, 0x00)},
		COMMIT,
		{C(0x90, 0x6C, 0x00, 0x00, 0x01, 0x01, 0x00), R(0x2A, 0x00, 0x00, 0x00, 0x91, 0x00)},
	};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.type = MF_DESFIRE_FILE_VALUE;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.data_len = 4U;
	(void)memset(W_FILE_SRC.data, 0, 4U);
	W_FILE_SRC.data[0] = 0x2AU;
	zassert_ok(SC_RUN(script));
	sc_done(ARRAY_SIZE(script));
	zassert_true(reader.w.verified);
}

/* An empty linear record file is appended one record a command, then read back oldest first. */
ZTEST(nfcs_desfire, test_write_records_are_appended)
{
	const struct xchg script[] = {
		PICC_WRITE, FILE_IDS_1,
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00),
		 R(0x03, 0x00, 0xEE, 0xEE, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x91,
		   0x00)},
		{C(0x90, 0x3B, 0x00, 0x00, 0x0B, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x02,
		   0x03, 0x04, 0x00),
		 R(0x91, 0x00)},
		{C(0x90, 0x3B, 0x00, 0x00, 0x0B, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x05, 0x06,
		   0x07, 0x08, 0x00),
		 R(0x91, 0x00)},
		COMMIT,
		{C(0x90, 0xBB, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00),
		 R(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x91, 0x00)},
	};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.type = MF_DESFIRE_FILE_LINEAR_REC;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.rec_size = 4U;
	W_FILE_SRC.rec_max = 4U;
	W_FILE_SRC.rec_cur = 2U;
	W_FILE_SRC.data_len = 8U;
	for (uint8_t i = 0U; i < 8U; i++) {
		W_FILE_SRC.data[i] = (uint8_t)(i + 1U);
	}
	zassert_ok(SC_RUN(script));
	sc_done(ARRAY_SIZE(script));
	zassert_true(reader.w.verified);
}

/* A read-back that differs is VERIFY, naming the file. */
ZTEST(nfcs_desfire, test_write_read_back_mismatch)
{
	const struct xchg script[] = {
		PICC_WRITE, FILE_IDS_1,
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00),
		 R(0x00, 0x00, 0xEE, 0xEE, 0x0F, 0x00, 0x00, 0x91, 0x00)},
		WRITE_15(0x01), READ_15(0x01, '?'),
	};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	zassert_equal(SC_RUN(script), -EIO);
	sc_done(ARRAY_SIZE(script));
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_VERIFY);
	zassert_equal(reader.w.at, 0x01);
	zassert_equal(reader.w.done, 1U);
	zassert_false(reader.w.verified);
}

/* A file this run created is deleted when its first write is refused; a failed COMMIT is
 * its own reason and leaves the transaction pending.
 */
ZTEST(nfcs_desfire, test_write_refusal_deletes_the_created_file)
{
	const struct xchg script[] = {
		PICC_WRITE, FILE_IDS_NONE,
		{C(0x90, 0xCC, 0x00, 0x00, 0x11, 0x05, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00, 0x00, 0xE8,
		   0x03, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00),
		 R(0x91, 0x00)},
		{C(0x90, 0x0C, 0x00, 0x00, 0x05, 0x05, 0x05, 0x00, 0x00, 0x00, 0x00), R(0x91, 0x9D)},
		{C(0x90, 0xDF, 0x00, 0x00, 0x01, 0x05, 0x00), R(0x91, 0x00)},
	};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.id = 0x05U;
	W_FILE_SRC.type = MF_DESFIRE_FILE_VALUE;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.data_len = 4U;
	W_FILE_SRC.hi_limit = 1000;
	W_FILE_SRC.limited_credit = 5;
	(void)memset(W_FILE_SRC.data, 0, 4U);
	W_FILE_SRC.data[0] = 0x05U;
	zassert_equal(SC_RUN(script), -EACCES);
	sc_done(ARRAY_SIZE(script));
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
	zassert_equal(reader.w.at, 0x05);
	zassert_equal(reader.w.detail, 0x05U);
	zassert_false(reader.w.cleanup_incomplete, "the created file was deleted");
}

ZTEST(nfcs_desfire, test_write_failed_commit_is_reported)
{
	const struct xchg script[] = {
		PICC_WRITE, FILE_IDS_1,
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00),
		 R(0x01, 0x00, 0xEE, 0xEE, 0x0F, 0x00, 0x00, 0x91, 0x00)},
		WRITE_15(0x01),
		{C(0x90, 0xC7, 0x00, 0x00, 0x00), R(0x91, 0x9D)},
	};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.type = MF_DESFIRE_FILE_BACKUP;
	zassert_equal(SC_RUN(script), -EIO);
	sc_done(ARRAY_SIZE(script));
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_COMMIT);
	zassert_equal(reader.w.detail, MF_DESFIRE_ST_PERMISSION);
	zassert_true(reader.w.cleanup_incomplete);
}

/* ---- EV1: a scripted 2K3DES card ---- */

/* The D40 0x0A trace of a zero 2K3DES key. */
static const uint8_t w1_rnda[8] = {0x5A, 0xAC, 0x38, 0x6E, 0x0E, 0x0B, 0x80, 0xF4};
static const uint8_t w1_rndb[8] = {0x3E, 0x48, 0xAA, 0x0B, 0xD6, 0x1F, 0x2E, 0xEA};
static const uint8_t w1_p1[8] = {0x8B, 0x95, 0x99, 0xDC, 0xC7, 0x71, 0xF4, 0xDB};
static const uint8_t w1_p2[16] = {0xF7, 0x69, 0xE9, 0x95, 0xDF, 0xA2, 0x3E, 0xA0,
				  0x5D, 0x5F, 0x47, 0xA9, 0x6A, 0x15, 0x40, 0xAD};
static const uint8_t w1_final[8] = {0x1F, 0x59, 0xB1, 0xE0, 0xAC, 0xFC, 0xBD, 0x3E};
static const uint8_t w1_text[15] = {'H', 'E', 'L', 'L', 'O', ' ', 'D', 'E',
				    'S', 'F', 'I', 'R', 'E', '!', '!'};

static struct {
	struct mf_desfire_ev1 s; /* the card's side of the session */
	uint8_t af;              /* 1, 2: GET_VERSION frames left; 3: the handshake's second step */
	uint8_t wrote;           /* WRITE_DATA commands that matched */
	uint32_t bad;
} w1;

static void w1_rnd_a(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, w1_rnda, sizeof(w1_rnda));
}

static void w1_reply(struct nfcs_xfer *x, const uint8_t *d, size_t n, uint8_t sw2)
{
	if (n > 0U) {
		(void)memcpy(x->rx, d, n);
	}
	x->rx[n] = 0x91U;
	x->rx[n + 1U] = sw2;
	x->rx_len = n + 2U;
	x->rx_last_bits = 0U;
}

/* The card holds file 1 (standard, 15 bytes, MACed, key 0 writes) and checks every command
 * against the bytes the EV1 codec builds for it.
 */
static int w1_xchg(void *ctx, struct nfcs_xfer *x)
{
	static const uint8_t v12[7] = {0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01};
	static const uint8_t v3[14] = {0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
				       0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24};
	static const uint8_t ids[1] = {0x01};
	static const uint8_t set[7] = {0x00, 0x01, 0x00, 0x00, 0x0F, 0x00, 0x00};
	static const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00};
	const uint8_t cmd = x->tx[1];
	const uint8_t *args = &x->tx[5];
	const size_t n = (x->tx_len > 6U) ? (x->tx_len - 6U) : 0U;
	uint8_t b[40];
	size_t k = 0U;

	ARG_UNUSED(ctx);
	if (cmd == 0x60U) {
		w1.af = 2U;
		w1_reply(x, v12, sizeof(v12), 0xAFU);
	} else if ((cmd == 0xAFU) && (w1.af == 2U)) {
		w1.af = 1U;
		w1_reply(x, v12, sizeof(v12), 0xAFU);
	} else if ((cmd == 0xAFU) && (w1.af == 1U)) {
		w1.af = 0U;
		w1_reply(x, v3, sizeof(v3), 0x00U);
	} else if (cmd == 0x0AU) {
		w1.af = 3U;
		w1_reply(x, w1_p1, sizeof(w1_p1), 0xAFU);
	} else if ((cmd == 0xAFU) && (w1.af == 3U)) {
		w1.af = 0U;
		w1.bad += ((n != sizeof(w1_p2)) || (memcmp(args, w1_p2, sizeof(w1_p2)) != 0)) ? 1U : 0U;
		(void)mf_desfire_ev1_auth_begin(&w1.s, &key_2k);
		(void)mf_desfire_ev1_session_start(&w1.s, w1_rnda, w1_rndb);
		w1_reply(x, w1_final, sizeof(w1_final), 0x00U);
	} else if (cmd == 0x5AU) {
		w1_reply(x, NULL, 0U, 0x00U);
	} else if (cmd == 0x6FU) {
		w1_reply(x, ids, sizeof(ids), 0x00U);
	} else if (cmd == 0xF5U) {
		w1_reply(x, set, sizeof(set), 0x00U);
	} else if (cmd == 0x3DU) {
		/* the MACed write the codec builds for these arguments */
		w1.bad += ((mf_desfire_ev1_cmd_build(&w1.s, cmd, 1U, hdr, sizeof(hdr), w1_text,
						     sizeof(w1_text), b, sizeof(b), &k) != 0) ||
			   (k != n) || (memcmp(b, args, n) != 0))
				  ? 1U
				  : 0U;
		w1.wrote++;
		(void)mf_desfire_ev1_rsp_build(&w1.s, 1U, NULL, 0U, 0U, b, sizeof(b), &k);
		w1_reply(x, b, k, 0x00U);
	} else if (cmd == 0xBDU) {
		(void)mf_desfire_ev1_cmd_update(&w1.s, cmd, args, n);
		(void)mf_desfire_ev1_rsp_build(&w1.s, 1U, w1_text, sizeof(w1_text), 0U, b, sizeof(b),
					       &k);
		w1_reply(x, b, k, 0x00U);
	} else {
		w1.bad++;
		return -EIO;
	}
	return 0;
}

/* EV1 2K3DES, key 0: the MACed WriteData is the EV1 codec's, its answer is opened with the
 * file's setting, the read-back chains the IV, and the session is gone at the end.
 */
ZTEST(nfcs_desfire, test_write_ev1_2k3des_maced_standard_file)
{
	const struct mimc_nfcs_io io = {.xchg = w1_xchg, .max_xfer = 261U};

	(void)memset(&w1, 0, sizeof(w1));
	keyed_model(&model_b, 0x01U, sizeof(w1_text));
	(void)memcpy(W_FILE_SRC.data, w1_text, sizeof(w1_text));
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = &key_2k;
	reader.key_count = 1U;
	reader.rnd_a_fill = w1_rnd_a;
	zassert_ok(mf_desfire_nfcs_write(&io, &reader, &model_b,
					 &model_b.iso14443_4a.iso14443_3a));
	zassert_equal(w1.bad, 0U, "a command differs from the codec's");
	zassert_equal(w1.wrote, 1U);
	zassert_true(reader.w.verified);
	zassert_equal(reader.w.done, 1U);
	zassert_false(reader.ev1.valid, "keys wiped at the end");
}

/* ---- administration: scripted cards ---- */

/* AN12196 K1 on the wire: an all-zero AES key, RndA and RndB of ev2_rnda and ev2_rndb, TI of
 * ev2_ti. p1 is E(K, RndB), p2 E(K, RndA || rol1(RndB)), resp E(K, TI || rol1(RndA) || caps);
 * the session keys are what both sides derive from them.
 */
static const uint8_t k1_p1[16] = {0xA0, 0x4C, 0x12, 0x42, 0x13, 0xC1, 0x86, 0xF2,
				  0x23, 0x99, 0xD3, 0x3A, 0xC2, 0xA3, 0x02, 0x15};
static const uint8_t k1_p2[32] = {0x35, 0xC3, 0xE0, 0x5A, 0x75, 0x2E, 0x01, 0x44, 0xBA, 0xC0, 0xDE,
				  0x51, 0xC1, 0xF2, 0x2C, 0x56, 0xB3, 0x44, 0x08, 0xA2, 0x3D, 0x8A,
				  0xEA, 0x26, 0x6C, 0xAB, 0x94, 0x7E, 0xA8, 0xE0, 0x11, 0x8D};
static const uint8_t k1_resp[32] = {0x3F, 0xA6, 0x4D, 0xB5, 0x44, 0x6D, 0x1F, 0x34, 0xCD, 0x6E, 0xA3,
				    0x11, 0x16, 0x7F, 0x5E, 0x49, 0x85, 0xB8, 0x96, 0x90, 0xC0, 0x4A,
				    0x05, 0xF1, 0x7F, 0xA7, 0xAB, 0x2F, 0x08, 0x12, 0x06, 0x63};
static const uint8_t k1_kenc[16] = {0x13, 0x09, 0xC8, 0x77, 0x50, 0x9E, 0x5A, 0x21,
				    0x50, 0x07, 0xFF, 0x0E, 0xD1, 0x9C, 0xA5, 0x64};
static const uint8_t k1_kmac[16] = {0x4C, 0x66, 0x26, 0xF5, 0xE7, 0x2E, 0xA6, 0x94,
				    0x20, 0x21, 0x39, 0x29, 0x5C, 0x7A, 0x7F, 0xC7};

#define ADM       model_c
#define ADM_CARD  (&model_c.iso14443_4a.iso14443_3a)
#define ADM_UID   model_c.iso14443_4a.iso14443_3a.uid
#define ADM_UIDN  model_c.iso14443_4a.iso14443_3a.uid_len
#define APP_ID    0xA1, 0xB2, 0xC3

static const struct mimc_desfire_key adm_app_key = {.aid = {APP_ID}, .type = MIMC_DESFIRE_KEY_TYPE_AES,
						    .len = MIMC_EV2_KEY_LEN};
static const struct mimc_desfire_key adm_picc_key = {.type = MIMC_DESFIRE_KEY_TYPE_AES,
						     .len = MIMC_EV2_KEY_LEN};
static const struct mimc_desfire_key adm_picc_2k = {.type = MF_DESFIRE_KEY_EV1_2K3DES,
						    .len = MIMC_3DES_KEY};

static struct mimc_desfire_admin_report arep;

/* The saved card (the two-application fixture) written through the scripted card @p script. */
static int adm_run(const struct xchg *script, size_t n, const struct mimc_desfire_admin_request *req,
		   const uint8_t *uid, uint8_t uid_len, const struct iso14443_3a_data *card,
		   const struct mimc_desfire_key *key, void (*rnd_a)(uint8_t out[MIMC_EV2_RND_LEN]))
{
	const struct mimc_nfcs_io io = {.xchg = sc_xchg, .max_xfer = 261U};
	int ret;

	sc.s = script;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = key;
	reader.key_count = (key != NULL) ? 1U : 0U;
	reader.rnd_a_fill = rnd_a;
	ret = mf_desfire_nfcs_admin(&io, &reader, &ADM, req, uid, uid_len, card, &arep);
	sc_done(n);
	zassert_false(reader.session.valid || reader.ev1.valid, "keys wiped at the end");
	return ret;
}

/* The card side of an EV2 session: the exchanges the reader must make, in order, with the
 * MACs of K1's session keys and the command counter the reader must be at.
 */
static struct {
	struct xchg e[12];
	uint8_t c[8][80];
	uint8_t r[8][80];
	uint8_t ver[3][18];
	uint8_t c1[8];
	uint8_t c2[38];
	uint8_t sel[2][9];
	size_t sels;
	uint8_t r1[18];
	uint8_t r2[34];
	struct mimc_ev2_session s;
	size_t n;
	size_t sec;
	uint16_t ctr;
} a2;

static void a2_add(const uint8_t *c, size_t cn, const uint8_t *r, size_t rn)
{
	a2.e[a2.n++] = (struct xchg){.c = c, .cn = cn, .r = r, .rn = rn};
}

/* GET_VERSION in its three frames, as @p v. */
static void a2_begin(const uint8_t v[MF_DESFIRE_VERSION_SIZE])
{
	static const uint8_t get[] = {0x90, 0x60, 0x00, 0x00, 0x00};
	static const uint8_t af[] = {0x90, 0xAF, 0x00, 0x00, 0x00};
	static const size_t part[3] = {7U, 7U, 14U};

	(void)memset(&a2, 0, sizeof(a2));
	mimc_aes128_init(&a2.s.k_enc, k1_kenc);
	mimc_aes128_init(&a2.s.k_mac, k1_kmac);
	(void)memcpy(a2.s.ti, ev2_ti, MIMC_EV2_TI_LEN);
	a2.s.valid = true;
	for (size_t i = 0U, off = 0U; i < 3U; off += part[i], i++) {
		(void)memcpy(a2.ver[i], &v[off], part[i]);
		a2.ver[i][part[i]] = 0x91U;
		a2.ver[i][part[i] + 1U] = (i < 2U) ? 0xAFU : 0x00U;
		a2_add((i == 0U) ? get : af, 5U, a2.ver[i], part[i] + 2U);
	}
}

/* AuthenticateEV2First with key 0. */
static void a2_auth(void)
{
	a2.c1[1] = 0x71U;
	a2.c1[0] = 0x90U;
	a2.c1[4] = 0x02U;
	(void)memcpy(a2.r1, k1_p1, sizeof(k1_p1));
	a2.r1[16] = 0x91U;
	a2.r1[17] = 0xAFU;
	a2.c2[0] = 0x90U;
	a2.c2[1] = 0xAFU;
	a2.c2[4] = 0x20U;
	(void)memcpy(&a2.c2[5], k1_p2, sizeof(k1_p2));
	(void)memcpy(a2.r2, k1_resp, sizeof(k1_resp));
	a2.r2[32] = 0x91U;
	a2.r2[33] = 0x00U;
	a2_add(a2.c1, sizeof(a2.c1), a2.r1, sizeof(a2.r1));
	a2_add(a2.c2, sizeof(a2.c2), a2.r2, sizeof(a2.r2));
}

/* One MACed command (header and data) at the counter the reader must be at, and the card's MACed
 * answer.
 */
static void a2_sec_data(uint8_t cmd, const uint8_t *hdr, size_t hl, const uint8_t *data, size_t dl,
			const uint8_t *rsp, size_t rl, bool lost)
{
	uint8_t *c = a2.c[a2.sec];
	uint8_t *r = a2.r[a2.sec];
	uint8_t mac[MIMC_EV2_CMAC_LEN];

	a2.sec++;
	c[0] = 0x90U;
	c[1] = cmd;
	c[4] = (uint8_t)(hl + dl + MIMC_EV2_MAC_TRUNC_LEN);
	(void)memcpy(&c[5], hdr, hl);
	(void)memcpy(&c[5U + hl], data, dl);
	zassert_ok(mimc_ev2_cmd_mac(&a2.s, a2.ctr, cmd, hdr, hl, data, dl, mac));
	mimc_ev2_mac_truncate_odd8(mac, &c[5U + hl + dl]);
	(void)memcpy(r, rsp, rl);
	zassert_ok(mimc_ev2_rsp_mac(&a2.s, a2.ctr, 0x00U, rsp, rl, mac));
	mimc_ev2_mac_truncate_odd8(mac, &r[rl]);
	r[rl + MIMC_EV2_MAC_TRUNC_LEN] = 0x91U;
	a2.ctr++;
	a2_add(c, 6U + hl + dl + MIMC_EV2_MAC_TRUNC_LEN, lost ? NULL : r,
	       rl + MIMC_EV2_MAC_TRUNC_LEN + 2U);
}

static void a2_sec(uint8_t cmd, const uint8_t *hdr, size_t hl, const uint8_t *rsp, size_t rl,
		   bool lost)
{
	a2_sec_data(cmd, hdr, hl, NULL, 0U, rsp, rl, lost);
}

static void a2_select(const uint8_t aid[3])
{
	static const uint8_t ok[] = {0x91, 0x00};
	uint8_t *c = a2.sel[a2.sels++];

	c[1] = 0x5AU;
	c[0] = 0x90U;
	c[4] = 0x03U;
	(void)memcpy(&c[5], aid, 3U);
	a2_add(c, sizeof(a2.sel[0]), ok, sizeof(ok));
}

#define A2_KS_PICC {0x0B, 0x01}
#define A2_KS_APP  {0x0B, 0x81}

static void a2_preflight(const uint8_t ks[2], const uint8_t *settings, size_t sn, uint8_t file)
{
	static const uint8_t kv[] = {0x00};

	a2_sec(MF_DESFIRE_CMD_GET_KEY_SETTINGS, NULL, 0U, ks, 2U, false);
	a2_sec(MF_DESFIRE_CMD_GET_KEY_VERSION, kv, 1U, kv, 1U, false);
	if (settings != NULL) {
		a2_sec(MF_DESFIRE_CMD_GET_FILE_SETTINGS, &file, 1U, settings, sn, false);
	}
}

/* A DELETE_FILE of file 1: the application selected, key 0 authenticated, the saved key
 * settings, key version and file settings compared, then one 0xDF; @p lost: no answer to it.
 */
static size_t a2_delete_file(bool lost)
{
	static const uint8_t ks[] = A2_KS_APP;
	static const uint8_t fset[] = {0x00, 0x00, 0xEE, 0xEE, 0x64, 0x00, 0x00};
	static const uint8_t app[3] = {APP_ID};
	static const uint8_t file = 0x01U;

	zassert_ok(load_fixture("desfire_2app", &ADM));
	a2_begin(ADM.version);
	a2_select(app);
	a2_auth();
	a2_preflight(ks, fset, sizeof(fset), file);
	a2_sec(MF_DESFIRE_CMD_DELETE_FILE, &file, 1U, NULL, 0U, lost);
	return a2.n;
}

#define DELETE_FILE_REQ                                                                            \
	{.op = MIMC_DESFIRE_ADMIN_OP_DELETE_FILE, .aid = {APP_ID}, .file_id = 0x01U}

/* Fails if DELETE_FILE does not select the application, authenticate its key 0, compare the
 * saved key settings, key version and file settings, and send one MACed 0xDF at the counter.
 */
ZTEST(nfcs_desfire, test_admin_delete_file_ev2)
{
	const struct mimc_desfire_admin_request req = DELETE_FILE_REQ;
	const size_t n = a2_delete_file(false);

	zassert_ok(adm_run(a2.e, n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_app_key, ev2_rnd_a));
	zassert_true(arep.done);
	zassert_true(arep.sent);
	zassert_false(arep.session_ended);
	zassert_equal(arep.reason, (uint8_t)MIMC_DESFIRE_ADMIN_R_NONE);
	zassert_equal(arep.file_id, 1U);
}

/* Fails if the answer to the destructive command is waited for again or sent again: the report
 * says sent, not done, and nothing follows the lost 0xDF.
 */
ZTEST(nfcs_desfire, test_admin_lost_answer_is_not_resent)
{
	const struct mimc_desfire_admin_request req = DELETE_FILE_REQ;
	const size_t n = a2_delete_file(true);

	zassert_equal(adm_run(a2.e, n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_app_key, ev2_rnd_a),
		      -ETIMEDOUT);
	zassert_true(arep.sent);
	zassert_false(arep.done);
	zassert_equal(arep.reason, (uint8_t)MIMC_DESFIRE_ADMIN_R_CARD_LOST);
}

/* Fails if DELETE_APP does not select the application to prove it, return to the PICC, and
 * authenticate the PICC key 0 for the one 0xDA.
 */
ZTEST(nfcs_desfire, test_admin_delete_app_ev2)
{
	static const uint8_t ks[] = A2_KS_PICC;
	static const uint8_t app[3] = {APP_ID};
	static const uint8_t picc[3] = {0U, 0U, 0U};
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_DELETE_APP,
						       .aid = {APP_ID}};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	a2_begin(ADM.version);
	a2_select(app);
	a2_select(picc);
	a2_auth();
	a2_preflight(ks, NULL, 0U, 0U);
	a2_sec(MF_DESFIRE_CMD_DELETE_APP, app, sizeof(app), NULL, 0U, false);
	zassert_ok(adm_run(a2.e, a2.n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_picc_key, ev2_rnd_a));
	zassert_true(arep.done);
	zassert_false(arep.session_ended);
	zassert_mem_equal(arep.aid, app, sizeof(app));
}

/* Fails if FORMAT does not authenticate the PICC key 0 and send one MACed 0xFC, or does not
 * report the session as ended.
 */
ZTEST(nfcs_desfire, test_admin_format_ev2)
{
	static const uint8_t ks[] = A2_KS_PICC;
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	a2_begin(ADM.version);
	a2_auth();
	a2_preflight(ks, NULL, 0U, 0U);
	a2_sec(MF_DESFIRE_CMD_FORMAT, NULL, 0U, NULL, 0U, false);
	zassert_ok(adm_run(a2.e, a2.n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_picc_key, ev2_rnd_a));
	zassert_true(arep.done);
	zassert_true(arep.session_ended);
}

/* Fails if the PICC key change is not one 0xC4 with the AES key-type bit, the new key and its
 * version enciphered under the command IV, MACed at the counter, and the session ended after.
 */
ZTEST(nfcs_desfire, test_admin_change_key_ev2)
{
	static const uint8_t ks[] = A2_KS_PICC;
	struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY,
						 .new_key_type = MIMC_DESFIRE_KEY_TYPE_AES,
						 .new_key_len = 16U,
						 .new_key_version = 1U};
	uint8_t plain[17];
	uint8_t buf[32];
	uint8_t iv[MIMC_EV2_IV_LEN];
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t *c;
	uint8_t *r;
	const uint8_t keyno = 0x80U;
	size_t ct = 0U;

	for (size_t i = 0U; i < req.new_key_len; i++) {
		req.new_key[i] = (uint8_t)(0x10U + i);
	}
	zassert_ok(load_fixture("desfire_2app", &ADM));
	a2_begin(ADM.version);
	a2_auth();
	a2_preflight(ks, NULL, 0U, 0U);
	(void)memcpy(plain, req.new_key, 16U);
	plain[16] = req.new_key_version;
	zassert_ok(mimc_ev2_pad(plain, sizeof(plain), buf, sizeof(buf), &ct));
	zassert_ok(mimc_ev2_cmd_iv(&a2.s, a2.ctr, iv));
	zassert_ok(mimc_aes128_cbc_encrypt(&a2.s.k_enc, iv, buf, buf, ct));
	zassert_ok(mimc_ev2_cmd_mac(&a2.s, a2.ctr, MF_DESFIRE_CMD_CHANGE_KEY, &keyno, 1U, buf, ct,
				    mac));
	c = a2.c[a2.sec];
	r = a2.r[a2.sec];
	c[0] = 0x90U;
	c[1] = MF_DESFIRE_CMD_CHANGE_KEY;
	c[4] = (uint8_t)(1U + ct + MIMC_EV2_MAC_TRUNC_LEN);
	c[5] = keyno;
	(void)memcpy(&c[6], buf, ct);
	mimc_ev2_mac_truncate_odd8(mac, &c[6U + ct]);
	zassert_ok(mimc_ev2_rsp_mac(&a2.s, a2.ctr, 0x00U, NULL, 0U, mac));
	mimc_ev2_mac_truncate_odd8(mac, r);
	r[MIMC_EV2_MAC_TRUNC_LEN] = 0x91U;
	a2_add(c, 7U + ct + MIMC_EV2_MAC_TRUNC_LEN, r, MIMC_EV2_MAC_TRUNC_LEN + 2U);
	zassert_ok(adm_run(a2.e, a2.n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_picc_key, ev2_rnd_a));
	zassert_true(arep.done);
	zassert_true(arep.session_ended);
}

/* Fails if the 2K3DES key change does not carry the legacy CRC16 over keyNo || newKey inside the
 * cryptogram, enciphered with the session key from IV 0, or does not open the CBC-MAC answer.
 */
ZTEST(nfcs_desfire, test_admin_change_key_ev1_2k3des)
{
	static const uint8_t ks_c[] = {0x90, 0x45, 0x00, 0x00, 0x00};
	static const uint8_t kv_c[] = {0x90, 0x64, 0x00, 0x00, 0x01, 0x00, 0x00};
	static const uint8_t zero_iv[8];
	static const uint8_t get[] = {0x90, 0x60, 0x00, 0x00, 0x00};
	static const uint8_t af[] = {0x90, 0xAF, 0x00, 0x00, 0x00};
	struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY,
						 .new_key_type = MIMC_DESFIRE_KEY_TYPE_2K3DES,
						 .new_key_len = 16U};
	static uint8_t ver[3][18];
	static uint8_t c1[7] = {0x90, 0x0A, 0x00, 0x00, 0x01, 0x00, 0x00};
	static uint8_t c2[22] = {0x90, 0xAF, 0x00, 0x00, 0x10};
	static uint8_t r1[10];
	static uint8_t r2[10];
	static uint8_t c4[32] = {0x90, MF_DESFIRE_CMD_CHANGE_KEY, 0x00, 0x00, 25U};
	static uint8_t r4[6];
	static const size_t part[3] = {7U, 7U, 14U};
	struct xchg script[9];
	struct mf_desfire_ev1 ev = {0};
	uint8_t buf[17];
	uint8_t plain[24] = {0};
	uint8_t sw = 0U;
	size_t n = 0U;
	uint16_t crc;

	zassert_ok(load_fixture("desfire_ev1_sample", &ADM));
	for (size_t i = 0U, off = 0U; i < 3U; off += part[i], i++) {
		(void)memcpy(ver[i], &ADM.version[off], part[i]);
		ver[i][part[i]] = 0x91U;
		ver[i][part[i] + 1U] = (i < 2U) ? 0xAFU : 0x00U;
		script[n++] = (struct xchg){.c = (i == 0U) ? get : af, .cn = 5U, .r = ver[i],
					    .rn = part[i] + 2U};
	}
	(void)memcpy(r1, w1_p1, sizeof(w1_p1));
	r1[8] = 0x91U;
	r1[9] = 0xAFU;
	script[n++] = (struct xchg){.c = c1, .cn = sizeof(c1), .r = r1, .rn = sizeof(r1)};
	(void)memcpy(&c2[5], w1_p2, sizeof(w1_p2));
	(void)memcpy(r2, w1_final, sizeof(w1_final));
	r2[8] = 0x91U;
	script[n++] = (struct xchg){.c = c2, .cn = sizeof(c2), .r = r2, .rn = sizeof(r2)};
	script[n++] = (struct xchg){.c = ks_c, .cn = sizeof(ks_c), R(0x0B, 0x01, 0x91, 0x00)};
	script[n++] = (struct xchg){.c = kv_c, .cn = sizeof(kv_c), R(0x00, 0x91, 0x00)};
	for (size_t i = 0U; i < req.new_key_len; i++) {
		req.new_key[i] = (uint8_t)(0x10U + (2U * i));
	}
	zassert_ok(mf_desfire_ev1_auth_begin(&ev, &adm_picc_2k));
	zassert_ok(mf_desfire_ev1_session_start(&ev, w1_rnda, w1_rndb));
	buf[0] = 0U; /* key number 0 */
	(void)memcpy(&buf[1], req.new_key, req.new_key_len);
	crc = mimc_crc_a(buf, 17U);
	(void)memcpy(plain, req.new_key, req.new_key_len);
	plain[16] = (uint8_t)crc;
	plain[17] = (uint8_t)(crc >> 8);
	zassert_ok(mimc_3des_cbc_encrypt_legacy(ev.key, zero_iv, plain, &c4[6], sizeof(plain)));
	zassert_ok(mimc_3des_cbc_mac4(ev.key, &sw, 1U, r4));
	r4[4] = 0x91U;
	script[n++] = (struct xchg){.c = c4, .cn = 7U + sizeof(plain), .r = r4, .rn = sizeof(r4)};
	zassert_ok(adm_run(script, n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_picc_2k, w1_rnd_a));
	zassert_true(arep.done);
	zassert_true(arep.session_ended);
}

/* Fails if a key the card refuses (91 AE) does not stop with KEY_REJECTED before any
 * destructive command.
 */
ZTEST(nfcs_desfire, test_admin_refused_key_sends_nothing)
{
	static const uint8_t app[3] = {APP_ID};
	static const uint8_t c1[] = {0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};
	static const uint8_t ae[] = {0x91, 0xAE};
	const struct mimc_desfire_admin_request req = DELETE_FILE_REQ;

	zassert_ok(load_fixture("desfire_2app", &ADM));
	a2_begin(ADM.version);
	a2_select(app);
	a2_add(c1, sizeof(c1), ae, sizeof(ae));
	zassert_equal(adm_run(a2.e, a2.n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_app_key,
			      ev2_rnd_a),
		      -EACCES);
	zassert_false(arep.sent);
	zassert_equal(arep.reason, (uint8_t)MIMC_DESFIRE_ADMIN_R_KEY_REJECTED);
}

/* Fails if a card whose GET_VERSION is not the saved card's is not stopped before the
 * authentication.
 */
ZTEST(nfcs_desfire, test_admin_other_card_version_stops_before_auth)
{
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	uint8_t other[MF_DESFIRE_VERSION_SIZE];

	zassert_ok(load_fixture("desfire_2app", &ADM));
	(void)memcpy(other, ADM.version, sizeof(other));
	other[27] ^= 0x01U;
	a2_begin(other);
	zassert_equal(adm_run(a2.e, a2.n, &req, ADM_UID, ADM_UIDN, ADM_CARD, &adm_picc_key,
			      ev2_rnd_a),
		      -ENODEV);
	zassert_equal(arep.reason, (uint8_t)MIMC_DESFIRE_ADMIN_R_SOURCE_MISMATCH);
	zassert_false(arep.sent);
}

/* Fails if the typed UID is not compared with the target before the first command. */
ZTEST(nfcs_desfire, test_admin_typed_uid_mismatch_sends_nothing)
{
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	struct iso14443_3a_data other;
	const struct xchg none[1] = {{0}};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	ADM.iso14443_4a.iso14443_3a.uid_len = 0U; /* a random-ID card: the typed UID is the proof */
	other = ADM.iso14443_4a.iso14443_3a;
	other.uid_len = 7U;
	(void)memset(other.uid, 0x55, 7U);
	zassert_equal(adm_run(none, 0U, &req, ADM_UID, 7U, &other, &adm_picc_key, ev2_rnd_a), -EPERM);
	zassert_equal(arep.reason, (uint8_t)MIMC_DESFIRE_ADMIN_R_UID_MISMATCH);
	zassert_false(arep.sent);
}

/* Fails if a request the saved card cannot back is not refused by the pre-flight, whatever
 * the exchange would say: the message of each case names its rule.
 */
ZTEST(nfcs_desfire, test_admin_check_refusals)
{
	struct mimc_desfire_admin_request req = DELETE_FILE_REQ;
	const uint8_t uid[7] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
	const struct mimc_desfire_key keys[] = {adm_app_key, adm_picc_key};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	zassert_ok(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 7U, keys, 2U));
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 3U, keys, 2U), -EPERM,
		      "no typed UID");
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 7U, keys, 0U), -EACCES,
		      "no saved key");
	req.file_id = 0x09U;
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 7U, keys, 2U), -ENOENT,
		      "a file the saved card lacks");
	req.op = MIMC_DESFIRE_ADMIN_OP_FORMAT; /* FORMAT names the PICC */
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 7U, keys, 2U), -EINVAL);
	req = (struct mimc_desfire_admin_request){.op = MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY,
						  .new_key_type = MIMC_DESFIRE_KEY_TYPE_2K3DES,
						  .aid = {APP_ID},
						  .new_key_len = 16U};
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 7U, keys, 2U), -ENOTSUP,
		      "an AES application takes an AES key");
	req = (struct mimc_desfire_admin_request){.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	ADM.files_skipped = 1U;
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, uid, 7U, keys, 2U), -ENODATA,
		      "a partial saved card");
	ADM.files_skipped = 0U;
	zassert_equal(mf_desfire_nfcs_admin_check(&ADM, &req, (const uint8_t[]){1, 2, 3, 4, 5, 6, 7},
						  7U, keys, 2U),
		      -ENODEV, "another card than the saved one");
}

/* ---- card emulation on the stack (mimc_nfcs_emul.c) ---- */

static struct nfcs_listen_air air;

static struct mimc_nfcs_io air_io(const struct nfcs_ce_profile *p)
{
	(void)memset(&air, 0, sizeof(air));
	air.profile = p;
	return (struct mimc_nfcs_io){.xchg = nfcs_listen_air_xchg, .ctx = &air, .max_xfer = 255U};
}

/* The saved card in @p dev, its profile. */
static const struct nfcs_ce_profile *emulate(const struct mf_desfire_data *card)
{
	const struct nfcs_ce_profile *p = NULL;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	dev.data.mf_desfire = *card;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_not_null(p);
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_APDU);
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, card->iso14443_4a.iso14443_3a.uid_len);
	zassert_mem_equal(p->listen_a->nfcid1, card->iso14443_4a.iso14443_3a.uid,
			  card->iso14443_4a.iso14443_3a.uid_len);
	zassert_equal(p->listen_a->sel_res, card->iso14443_4a.iso14443_3a.sak);
	zassert_not_null(p->apdu_fn);
	return p;
}

/* Fails without the DESFire card's ATS in the profile: the stack presents TA(1) 00h and no historical bytes. */
ZTEST(nfcs_desfire, test_profile_gives_the_stack_the_listeners_ats)
{
	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	nfcs_listen_air_expect_ats(emulate(&model_a), &model_a.iso14443_4a);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails without the DESFire row (no profile) or when the handler is not the listener: the keyless
 * read of the emulated card is the saved card.
 */
ZTEST(nfcs_desfire, test_card_is_emulated_on_the_stack)
{
	struct mimc_nfcs_io io;

	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	io = air_io(emulate(&model_a));
	(void)memset(&reader, 0, sizeof(reader));
	mf_desfire_reset(&model_b);
	zassert_ok(mf_desfire_nfcs_read(&io, &reader, &model_b));
	zassert_true(model_b.app_count > 0U);
	model_b.iso14443_4a = model_a.iso14443_4a;
	expect_same(&model_b, &model_a);
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a read changes nothing");
}

/* The same for the two-application card: the
 * keyless read of the emulated card is the saved card but for the key-0-only file, which is
 * counted (as the keyless read of the card model in test_keyless_two_app_card_is_the_saved_card),
 * and a read changes nothing.
 */
ZTEST(nfcs_desfire, test_two_application_card_is_emulated_on_the_stack)
{
	struct mimc_nfcs_io io;

	zassert_ok(load_fixture("desfire_2app", &model_a));
	io = air_io(emulate(&model_a));
	(void)memset(&reader, 0, sizeof(reader));
	mf_desfire_reset(&model_b);
	zassert_ok(mf_desfire_nfcs_read(&io, &reader, &model_b));
	zassert_true(model_b.app_count > 0U);
	model_b.iso14443_4a = model_a.iso14443_4a;
	zassert_true(mf_desfire_is_equal(&model_b, &model_a), "the reads differ");
	zassert_equal(model_b.files_skipped, 1U, "file 4: only the access-rights nibble free");
	zassert_equal(model_b.apps_total, model_a.app_count);
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a read changes nothing");
}

/* Fails without the model write at the stop: the reader's write is answered and the saved card
 * keeps its old file; or without the dirty flag.
 */
ZTEST(nfcs_desfire, test_reader_write_is_in_the_model_after_the_stop)
{
	struct mimc_nfcs_io io;

	write_models();
	io = air_io(emulate(&model_a));
	(void)memset(&reader, 0, sizeof(reader));
	zassert_ok(mf_desfire_nfcs_write(&io, &reader, &model_b,
					 &model_b.iso14443_4a.iso14443_3a));
	zassert_true(reader.w.verified);
	zassert_mem_equal(dev.data.mf_desfire.app[0].file[0].data, model_a.app[0].file[0].data,
			  W_DATA_LEN, "not returned before the stop");
	zassert_false(dev.dirty);
	mimc_nfcs_listen_stopped(&dev);
	zassert_true(dev.dirty, "a reader wrote the card");
	zassert_mem_equal(dev.data.mf_desfire.app[0].file[0].data, W_FILE_SRC.data,
			  W_FILE_SRC.size);
}

/* Fails without the identity checks: a UID the stack cannot present, a card that is not ISO-DEP
 * or an ATS the listener refuses is taken, and the start fails late.
 */
ZTEST(nfcs_desfire, test_emulation_refuses_a_malformed_card)
{
	const struct nfcs_ce_profile *p = NULL;

	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	dev.data.mf_desfire = model_a;
	dev.data.mf_desfire.iso14443_4a.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.mf_desfire.iso14443_4a.iso14443_3a.uid_len = 200U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.mf_desfire = model_a;
	dev.data.mf_desfire.iso14443_4a.iso14443_3a.sak = 0x00U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.mf_desfire = model_a;
	dev.data.mf_desfire.iso14443_4a.ats_len = (uint8_t)(MIMC_EMUL_ATS_MAX + 1U);
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
}

/* ---- reads and a write the cases above do not take ---- */

/* The key and communication pairs the EV1 cases above leave out (15 B files). */
ZTEST(nfcs_desfire, test_ev1_2k3des_plain_file)
{
	ev1_case(&key_2k, 0x00U, 15U);
}

ZTEST(nfcs_desfire, test_ev1_3k3des_full_file)
{
	ev1_case(&key_3k, 0x03U, 15U);
}

ZTEST(nfcs_desfire, test_ev1_2k3des_mac_file)
{
	ev1_case(&key_2k, 0x01U, 15U);
}

/* A plain file under an EV2 key: authenticated, no MAC, and the counter still advances. */
ZTEST(nfcs_desfire, test_write_ev2_plain_file)
{
	ev2_write_case(0x00U, 32U);
}

/* The 2-app card read keyless is the saved card but for the key-0-only file, which is counted. */
ZTEST(nfcs_desfire, test_keyless_two_app_card_is_the_saved_card)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		zassert_ok(load_fixture("desfire_2app", &model_a));
		r = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, NULL, 0U, NULL, &model_b, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		model_b.iso14443_4a = model_a.iso14443_4a;
		zassert_true(mf_desfire_is_equal(&model_b, &model_a), "%s: the reads differ",
			     nfcs_card_reader_name(rd));
		zassert_equal(model_b.files_skipped, 1U, "file 4: only the access-rights nibble free");
		zassert_equal(model_b.apps_total, model_a.app_count);
	}
}

/* A reader whose link takes 64 B asks for at most 62 B: more commands, the same model. */
ZTEST(nfcs_desfire, test_two_app_card_with_a_64_byte_link)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result full;
		struct nfcs_card_result capped;

		zassert_ok(load_fixture("desfire_2app", &model_a));
		full = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, NULL, 0U, NULL, &model_b, 0U);
		zassert_ok(full.ret, "%s: %d", nfcs_card_reader_name(rd), full.ret);
		read_cap = 64U;
		capped = nfcs_read(rd, &model_a, MIMC_LEVEL_APDU, NULL, 0U, NULL, &model_c, 0U);
		read_cap = 0U;
		zassert_ok(capped.ret, "%s: %d", nfcs_card_reader_name(rd), capped.ret);
		model_b.iso14443_4a = model_a.iso14443_4a;
		model_c.iso14443_4a = model_a.iso14443_4a;
		zassert_true(mf_desfire_is_equal(&model_c, &model_b), "%s: the reads differ",
			     nfcs_card_reader_name(rd));
		zassert_true(mf_desfire_is_equal(&model_c, &model_a));
		zassert_true(capped.commands > full.commands, "%s: the bound was not used: %u %u",
			     nfcs_card_reader_name(rd), (unsigned int)capped.commands,
			     (unsigned int)full.commands);
	}
}

/* ---- the listener as the card: raw exchanges on the card model ---- */

/* The scripts run on the test thread while the stack's session is up: no zassert in them (an
 * aborted case would leave the session running). CHECK keeps the first failing line and ends the
 * script with -EBADMSG; raw_run_on() asserts on it. A script that must see a reply of one byte or
 * a plain native frame sends it through the io directly: the listener answers both forms.
 */
static int bad_line;
static uint8_t raw_rsp[300];
static size_t raw_rsp_len;

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			bad_line = (bad_line == 0) ? __LINE__ : bad_line;                          \
			return -EBADMSG;                                                           \
		}                                                                                  \
	} while (false)

static int raw_xchg(const struct mimc_nfcs_io *io, const uint8_t *c, size_t n)
{
	struct nfcs_xfer x = {.tx = c,
			      .tx_len = n,
			      .rx = raw_rsp,
			      .rx_cap = sizeof(raw_rsp),
			      .timeout = K_MSEC(2000)};
	const int ret = io->xchg(io->ctx, &x);

	raw_rsp_len = (ret == 0) ? x.rx_len : 0U;
	return ret;
}

#define X(...)                                                                                     \
	CHECK(raw_xchg(io, (const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__})) \
	      == 0)

static bool raw_is(const uint8_t *want, size_t n)
{
	return (raw_rsp_len == n) && (memcmp(raw_rsp, want, n) == 0);
}

#define EXPECT(...) CHECK(raw_is((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__})))

/* Reply data then the two status bytes. */
static bool raw_is_data(const uint8_t *data, size_t n, uint8_t sw1, uint8_t sw2)
{
	return (raw_rsp_len == (n + 2U)) && (memcmp(raw_rsp, data, n) == 0) &&
	       (raw_rsp[n] == sw1) && (raw_rsp[n + 1U] == sw2);
}

#define CHECK_DATA(d, n, s1, s2) CHECK(raw_is_data((d), (n), (s1), (s2)))

typedef int (*raw_fn)(const struct mimc_nfcs_io *io);

static raw_fn raw_script;

static int raw_trampoline(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return raw_script(io);
}

/* @p fn on the card model of model_a, on each reader. */
static void raw_run_on(raw_fn fn)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		bad_line = 0;
		raw_script = fn;
		nfcs_card_run(rd, model_card(&model_a, 0U), raw_trampoline, NULL, &r);
		zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
		zassert_ok(r.ret, "%s: script line %d", nfcs_card_reader_name(rd), bad_line);
	}
}

static void raw_run(const char *fixture, raw_fn fn)
{
	zassert_ok(load_fixture(fixture, &model_a));
	raw_run_on(fn);
}

static int s_get_version(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x60, 0x00, 0x00, 0x00);
	CHECK_DATA(model_a.version, 7U, 0x91, 0xAF);
	X(0x90, 0xAF, 0x00, 0x00, 0x00);
	CHECK_DATA(&model_a.version[7], 7U, 0x91, 0xAF);
	X(0x90, 0xAF, 0x00, 0x00, 0x00);
	CHECK_DATA(&model_a.version[14], 14U, 0x91, 0x00);
	/* plain native: status first */
	X(0x60);
	CHECK(raw_rsp_len == 8U);
	CHECK(raw_rsp[0] == 0xAFU);
	CHECK(memcmp(&raw_rsp[1], model_a.version, 7U) == 0);
	X(0xAF);
	CHECK(raw_rsp[0] == 0xAFU);
	X(0xAF);
	CHECK(raw_rsp_len == 15U);
	CHECK(raw_rsp[0] == 0x00U);
	CHECK(memcmp(&raw_rsp[1], &model_a.version[14], 14U) == 0);
	/* an AF with nothing pending */
	X(0x90, 0xAF, 0x00, 0x00, 0x00);
	EXPECT(0x91, 0x1C);
	return 0;
}

/* Fails if GET_VERSION is not 7 + 7 + 14 B (91 AF, 91 AF, 91 00) in both request forms. */
ZTEST(nfcs_desfire, test_listener_get_version_chained)
{
	raw_run("desfire_ev1_sample", s_get_version);
}

static int s_picc(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x6E, 0x00, 0x00, 0x00);
	EXPECT(0x60, 0x1D, 0x00, 0x91, 0x00);
	X(0x90, 0x45, 0x00, 0x00, 0x00);
	EXPECT(0x0B, 0x01, 0x91, 0x00);
	X(0x90, 0x64, 0x00, 0x00, 0x01, 0x00, 0x00);
	EXPECT(0x00, 0x91, 0x00);
	X(0x90, 0x64, 0x00, 0x00, 0x01, 0x05, 0x00);
	EXPECT(0x91, 0x40); /* no such key */
	X(0x90, 0x6A, 0x00, 0x00, 0x00);
	EXPECT(0x01, 0x02, 0x03, 0x91, 0x00);
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x09, 0x09, 0x09, 0x00);
	EXPECT(0x91, 0xA0); /* application not found */
	X(0x90, 0x5A, 0x00, 0x00, 0x02, 0x01, 0x02, 0x00);
	EXPECT(0x91, 0x7E); /* length error */
	return 0;
}

/* Fails if PICC info or the SELECT errors are not answered from the model. */
ZTEST(nfcs_desfire, test_listener_picc_info)
{
	raw_run("desfire_ev1_sample", s_picc);
}

static int s_read_data(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0x45, 0x00, 0x00, 0x00);
	EXPECT(0x0B, 0x00, 0x91, 0x00);
	X(0x90, 0x6F, 0x00, 0x00, 0x00);
	EXPECT(0x01, 0x91, 0x00);
	X(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00);
	EXPECT(0x00, 0x00, 0xEE, 0xEE, 0x0F, 0x00, 0x00, 0x91, 0x00);
	X(0x90, 0xF5, 0x00, 0x00, 0x01, 0x07, 0x00);
	EXPECT(0x91, 0xF0); /* file not found */
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0, 0, 0, 0, 0, 0, 0x00);
	CHECK_DATA((const uint8_t *)"HELLO DESFIRE!!", 15U, 0x91, 0x00);
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 6, 0, 0, 7, 0, 0, 0x00);
	CHECK_DATA((const uint8_t *)"DESFIRE", 7U, 0x91, 0x00);
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 10, 0, 0, 10, 0, 0, 0x00);
	EXPECT(0x91, 0xBE); /* past the end */
	/* plain native READ_DATA */
	X(0xBD, 0x01, 0, 0, 0, 5, 0, 0);
	CHECK(raw_rsp_len == 6U);
	CHECK(raw_rsp[0] == 0x00U);
	CHECK(memcmp(&raw_rsp[1], "HELLO", 5U) == 0);
	/* back to the PICC */
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0x45, 0x00, 0x00, 0x00);
	EXPECT(0x0B, 0x01, 0x91, 0x00);
	return 0;
}

/* Fails if SELECT, key settings, file ids and settings or READ_DATA are not served. */
ZTEST(nfcs_desfire, test_listener_select_and_read_data)
{
	raw_run("desfire_ev1_sample", s_read_data);
}

static int s_frames(const struct mimc_nfcs_io *io)
{
	const uint8_t *f = model_a.app[0].file[0].data;

	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0xA1, 0xB2, 0xC3, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0, 0, 0, 0, 0, 0, 0x00);
	CHECK_DATA(f, 59U, 0x91, 0xAF);
	X(0x90, 0xAF, 0x00, 0x00, 0x00);
	CHECK_DATA(&f[59], 41U, 0x91, 0x00);
	return 0;
}

/* Fails if a 100 B READ_DATA is not answered as an EV1 does: 59 B + 91 AF, then 41 B + 91 00. */
ZTEST(nfcs_desfire, test_listener_read_data_in_59_byte_frames)
{
	raw_run("desfire_2app", s_frames);
}

static int s_value(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0xA1, 0xB2, 0xC3, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0xF5, 0x00, 0x00, 0x01, 0x02, 0x00);
	EXPECT(0x02, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0x00, 0x00,
	       0x00, 0x00, 0x00, 0x91, 0x00);
	X(0x90, 0x6C, 0x00, 0x00, 0x01, 0x02, 0x00);
	EXPECT(0x64, 0x00, 0x00, 0x00, 0x91, 0x00);
	X(0x90, 0x6F, 0x00, 0x00, 0x00);
	EXPECT(0x01, 0x02, 0x91, 0x00);
	return 0;
}

/* Fails if GET_VALUE or a value file's settings are not served. */
ZTEST(nfcs_desfire, test_listener_get_value)
{
	raw_run("desfire_2app", s_value);
}

static int s_records(const struct mimc_nfcs_io *io)
{
	const uint8_t *r = model_a.app[1].file[0].data;

	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x0A, 0x0B, 0x0C, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0xF5, 0x00, 0x00, 0x01, 0x03, 0x00);
	EXPECT(0x03, 0x00, 0xEE, 0xEE, 0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x02, 0x00, 0x00, 0x91,
	       0x00);
	X(0x90, 0xBB, 0x00, 0x00, 0x07, 0x03, 0, 0, 0, 0, 0, 0, 0x00);
	CHECK_DATA(r, 32U, 0x91, 0x00);
	X(0x90, 0xBB, 0x00, 0x00, 0x07, 0x03, 0, 0, 0, 1, 0, 0, 0x00);
	CHECK_DATA(&r[16], 16U, 0x91, 0x00); /* offset 0: the newest record */
	X(0x90, 0xBB, 0x00, 0x00, 0x07, 0x03, 1, 0, 0, 1, 0, 0, 0x00);
	CHECK_DATA(r, 16U, 0x91, 0x00);
	X(0x90, 0xBB, 0x00, 0x00, 0x07, 0x03, 2, 0, 0, 1, 0, 0, 0x00);
	EXPECT(0x91, 0xBE);
	return 0;
}

/* Fails if READ_RECORDS (offset from the newest, count 0 = all) is not served. */
ZTEST(nfcs_desfire, test_listener_read_records)
{
	raw_run("desfire_2app", s_records);
}

static int s_refuse(const struct mimc_nfcs_io *io)
{
	X(0x90, 0xAA, 0x00, 0x00, 0x01, 0x00, 0x00);
	EXPECT(0x91, 0xAE);
	X(0x90, 0x0A, 0x00, 0x00, 0x01, 0x00, 0x00);
	EXPECT(0x91, 0xAE);
	X(0x90, 0x1A, 0x00, 0x00, 0x01, 0x00, 0x00);
	EXPECT(0x91, 0xAE);
	X(0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00);
	EXPECT(0x91, 0xAE);
	X(0x0A, 0x00);
	EXPECT(0xAE);
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0x3D, 0x00, 0x00, 0x08, 0x01, 0, 0, 0, 1, 0, 0, 0x55, 0x00);
	EXPECT(0x91, 0x9D);
	X(0x90, 0xDF, 0x00, 0x00, 0x01, 0x01, 0x00);
	EXPECT(0x91, 0x9D);
	X(0x90, 0xCA, 0x00, 0x00, 0x05, 0x01, 0x01, 0x01, 0x0F, 0x01, 0x00);
	EXPECT(0x91, 0x9D);
	X(0x90, 0xFC, 0x00, 0x00, 0x00);
	EXPECT(0x91, 0x9D);
	return 0;
}

/* Fails if an authentication without a key is not 91 AE or a never-granted write not 91 9D. */
ZTEST(nfcs_desfire, test_listener_auth_refused_and_never_writable)
{
	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	model_a.app[0].file[0].access_rights[0] = 0x1111U; /* every right keyed */
	raw_run_on(s_refuse);
}

static int s_keyed(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0, 0, 0, 0, 0, 0, 0x00);
	EXPECT(0x91, 0x9D);
	return 0;
}

/* Fails if a file that is not free-read is served: rights 1111, 0E0E or 000E, data in the model. */
ZTEST(nfcs_desfire, test_listener_not_free_read_is_refused)
{
	static const uint16_t keyed[] = {0x1111U, 0x0E0EU, 0x000EU};

	for (size_t i = 0U; i < ARRAY_SIZE(keyed); i++) {
		zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
		zassert_equal(model_a.app[0].file[0].data_len, 15U); /* data present */
		model_a.app[0].file[0].access_rights[0] = keyed[i];
		raw_run_on(s_keyed);
	}
}

static int s_car_only(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x0A, 0x0B, 0x0C, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0x6F, 0x00, 0x00, 0x00);
	EXPECT(0x03, 0x04, 0x91, 0x00);
	X(0x90, 0xF5, 0x00, 0x00, 0x01, 0x04, 0x00);
	EXPECT(0x00, 0x00, 0x0E, 0x00, 0x10, 0x00, 0x00, 0x91, 0x00);
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x04, 0, 0, 0, 0, 0, 0, 0x00);
	EXPECT(0x91, 0x9D);
	return 0;
}

/* Fails if file 4 (only the change-access-rights nibble free) is not listed and refused 91 9D. */
ZTEST(nfcs_desfire, test_listener_car_only_file_is_refused)
{
	raw_run("desfire_2app", s_car_only);
}

static int s_flags(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0xA1, 0xB2, 0xC3, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0x45, 0x00, 0x00, 0x00);
	EXPECT(0x0B, 0x81, 0x91, 0x00); /* max keys 1, flags 8 (AES) */
	return 0;
}

/* Fails if the key-settings flags nibble is not served. */
ZTEST(nfcs_desfire, test_listener_key_settings_flags)
{
	raw_run("desfire_2app", s_flags);
}

static int s_illegal(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x99, 0x00, 0x00, 0x00);
	EXPECT(0x91, 0x1C);
	X(0x99);
	EXPECT(0x1C);
	X(0x00, 0xB0, 0x00, 0x00, 0x00);
	EXPECT(0x6D, 0x00);
	X(0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00, 0x00);
	EXPECT(0x6A, 0x82); /* NDEF application v1: no such DF name */
	X(0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00);
	EXPECT(0x6A, 0x82); /* v2 */
	X(0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0x00);
	EXPECT(0x6A, 0x82);
	return 0;
}

/* Fails if an unknown command is not 91 1C, another ISO INS not 6D 00, a SELECT by a DF name the
 * card lacks (NDEF v1 and v2, an EMV AID) not 6A 82.
 */
ZTEST(nfcs_desfire, test_listener_illegal_instructions)
{
	raw_run("desfire_ev1_sample", s_illegal);
}

/* The published 3K3DES challenge and response of the zero key (RndB BA91..., the reader's RndA
 * F568...): the listener's E(RndB), the reader's answer and the listener's final reply.
 */
static const uint8_t ev1l_p1[16] = {0x14, 0x65, 0x76, 0xAC, 0x1B, 0x7D, 0xB8, 0xCA,
				    0x24, 0x84, 0xC5, 0x69, 0x7F, 0x80, 0x12, 0xE1};
static const uint8_t ev1l_final[16] = {0xE1, 0xEE, 0x93, 0xF0, 0x12, 0xC8, 0xD6, 0x72,
				       0x11, 0xD4, 0x33, 0x7C, 0xAD, 0x56, 0x6A, 0x40};

static int s_ev1_select_invalidates(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0x1A, 0x00, 0x00, 0x01, 0x00, 0x00);
	CHECK_DATA(ev1l_p1, 16U, 0x91, 0xAF);
	X(0x90, 0xAF, 0x00, 0x00, 0x20, 0xD0, 0x55, 0xBD, 0x5E, 0xA0, 0x1E, 0xBF, 0xC3, 0x02, 0x93,
	  0xD4, 0x8A, 0x54, 0xA0, 0x51, 0xB4, 0x0A, 0x66, 0x57, 0x7A, 0x38, 0x3C, 0x58, 0xED, 0x77,
	  0x5C, 0x51, 0xBC, 0x97, 0xD4, 0xFA, 0xBD, 0x00);
	CHECK_DATA(ev1l_final, 16U, 0x91, 0x00);
	/* SELECT_APPLICATION invalidates the EV1 session. */
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	EXPECT(0x91, 0x00);
	X(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00);
	EXPECT(0x91, 0x9D);
	return 0;
}

/* Fails if a SELECT after the EV1 handshake leaves the session alive (the keyed read is 91 9D). */
ZTEST(nfcs_desfire, test_listener_ev1_select_ends_the_session)
{
	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	model_a.app[0].file[0].access_rights[0] = 0x0000U;
	test_card_keys = &key_3k;
	test_card_key_count = 1U;
	test_card_rnd_b_fill = ev1_rnd_b;
	raw_run_on(s_ev1_select_invalidates);
	test_card_keys = NULL;
	test_card_key_count = 0U;
	test_card_rnd_b_fill = NULL;
}

/* ---- the EV2 listener, raw (K1 of AN12196) ---- */

static void ev2_keys_set(const struct mimc_desfire_key *keys, uint8_t count)
{
	test_card_keys = keys;
	test_card_key_count = count;
	test_card_rnd_b_fill = ev2_rnd_b;
	test_card_ti_fill = ev2_ti_fill;
}

static void ev2_keys_clear(void)
{
	test_card_keys = NULL;
	test_card_key_count = 0U;
	test_card_rnd_b_fill = NULL;
	test_card_ti_fill = NULL;
}

static bool raw_is_sw(const uint8_t *data, size_t n, uint8_t sw2)
{
	return raw_is_data(data, n, 0x91U, sw2);
}

/* The app-level key rows belong to 01 02 03: select it first. */
static int select_app(const struct mimc_nfcs_io *io)
{
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_OK));
	return 0;
}

/* 0x71 then 0xAF with the K1 challenge; leaves the card with a live session. */
static int auth_k1(const struct mimc_nfcs_io *io)
{
	uint8_t cmd[5U + sizeof(k1_p2) + 1U] = {0x90, 0xAF, 0x00, 0x00};

	cmd[4] = (uint8_t)sizeof(k1_p2);
	(void)memcpy(&cmd[5], k1_p2, sizeof(k1_p2));
	X(0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00);
	CHECK(raw_is_sw(k1_p1, sizeof(k1_p1), MF_DESFIRE_ST_MORE));
	CHECK(raw_xchg(io, cmd, sizeof(cmd)) == 0);
	CHECK(raw_is_sw(k1_resp, sizeof(k1_resp), MF_DESFIRE_ST_OK));
	return 0;
}

static int k1_session(struct mimc_ev2_session *s)
{
	const int ret = mimc_ev2_keys_derive(s, ev2_key.key, ev2_rnda, ev2_rndb);

	if (ret != 0) {
		return ret;
	}
	mimc_ev2_session_set_ti(s, ev2_ti);
	return 0;
}

/* 90 BD 00 00 Lc hdr MACt 00 for file 1, offset @p off, @p len bytes; 0 on a MAC error. */
static size_t sec_read_at_cmd(struct mimc_ev2_session *s, uint16_t ctr, uint32_t off, uint16_t len,
			      uint8_t *out)
{
	uint8_t hdr[7] = {0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U};
	uint8_t mac[MIMC_EV2_CMAC_LEN];

	hdr[1] = (uint8_t)off;
	hdr[2] = (uint8_t)(off >> 8);
	hdr[3] = (uint8_t)(off >> 16);
	hdr[4] = (uint8_t)len;
	hdr[5] = (uint8_t)(len >> 8);
	if (mimc_ev2_cmd_mac(s, ctr, MF_DESFIRE_CMD_READ_DATA, hdr, sizeof(hdr), NULL, 0U, mac) !=
	    0) {
		return 0U;
	}
	out[0] = 0x90U;
	out[1] = MF_DESFIRE_CMD_READ_DATA;
	out[2] = 0x00U;
	out[3] = 0x00U;
	out[4] = (uint8_t)(sizeof(hdr) + MIMC_EV2_MAC_TRUNC_LEN);
	(void)memcpy(&out[5], hdr, sizeof(hdr));
	mimc_ev2_mac_truncate_odd8(mac, &out[5U + sizeof(hdr)]);
	out[5U + sizeof(hdr) + MIMC_EV2_MAC_TRUNC_LEN] = 0x00U;
	return (size_t)(5U + sizeof(hdr) + MIMC_EV2_MAC_TRUNC_LEN + 1U);
}

static size_t sec_read_cmd(struct mimc_ev2_session *s, uint16_t ctr, uint16_t len, uint8_t *out)
{
	return sec_read_at_cmd(s, ctr, 0U, len, out);
}

/* Fails if the card does not answer the published AN12196 K1 exchange byte for byte. */
static int s_auth_kat(const struct mimc_nfcs_io *io)
{
	return auth_k1(io);
}

ZTEST(nfcs_desfire, test_listener_answers_the_an12196_exchange)
{
	zassert_ok(load_fixture("desfire_ev1_sample", &model_a));
	test_card_keys = &adm_picc_key;
	test_card_key_count = 1U;
	test_card_rnd_b_fill = ev2_rnd_b;
	test_card_ti_fill = ev2_ti_fill;
	raw_run_on(s_auth_kat);
	test_card_keys = NULL;
	test_card_key_count = 0U;
	test_card_rnd_b_fill = NULL;
	test_card_ti_fill = NULL;
}

/* The wiped state: no session schedule, TI, randoms, key number or counter. */
static bool ev2_zeroed(void)
{
	const uint8_t *p = (const uint8_t *)&test_listener.ev2;

	for (size_t i = 0U; i < sizeof(test_listener.ev2); i++) {
		if (p[i] != 0U) {
			return false;
		}
	}
	p = (const uint8_t *)&test_listener.ev2_auth;
	for (size_t i = 0U; i < sizeof(test_listener.ev2_auth); i++) {
		if (p[i] != 0U) {
			return false;
		}
	}
	for (size_t i = 0U; i < sizeof(test_listener.ev2_rnd_b); i++) {
		if (test_listener.ev2_rnd_b[i] != 0U) {
			return false;
		}
	}
	for (size_t i = 0U; i < sizeof(test_listener.ev2_aid); i++) {
		if (test_listener.ev2_aid[i] != 0U) {
			return false;
		}
	}
	return (test_listener.ev2_key_no == 0U) && (test_listener.ev2_step == 0U) &&
	       (test_listener.ev2_ctr == 0U);
}

static int s_bad_mac(const struct mimc_nfcs_io *io)
{
	struct mimc_ev2_session s;
	uint8_t cmd[32];
	size_t n;

	CHECK(select_app(io) == 0);
	CHECK(auth_k1(io) == 0);
	CHECK(k1_session(&s) == 0);
	n = sec_read_cmd(&s, 0U, 8U, cmd);
	CHECK(n != 0U);
	cmd[n - 2U] ^= 0x01U; /* the last MAC byte */
	CHECK(raw_xchg(io, cmd, n) == 0);
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_INTEGRITY));
	CHECK(ev2_zeroed());
	return 0;
}

static int s_replay(const struct mimc_nfcs_io *io)
{
	struct mimc_ev2_session s;
	uint8_t cmd[32];
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t mac_t[MIMC_EV2_MAC_TRUNC_LEN];
	size_t n;

	CHECK(select_app(io) == 0);
	CHECK(auth_k1(io) == 0);
	CHECK(k1_session(&s) == 0);
	n = sec_read_cmd(&s, 0U, 8U, cmd);
	CHECK((n != 0U) && (raw_xchg(io, cmd, n) == 0));
	CHECK(mimc_ev2_rsp_mac(&s, 0U, MF_DESFIRE_ST_OK, model_a.app[0].file[0].data, 8U, mac) == 0);
	mimc_ev2_mac_truncate_odd8(mac, mac_t);
	CHECK(raw_rsp_len == 18U);
	CHECK(memcmp(raw_rsp, model_a.app[0].file[0].data, 8U) == 0);
	CHECK(memcmp(&raw_rsp[8], mac_t, sizeof(mac_t)) == 0);
	CHECK((raw_rsp[16] == 0x91U) && (raw_rsp[17] == MF_DESFIRE_ST_OK));
	/* The same command again: CmdCtr 0 is stale. */
	CHECK(raw_xchg(io, cmd, n) == 0);
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_INTEGRITY));
	CHECK(!test_listener.ev2.valid);
	return 0;
}

static int s_select_invalidates(const struct mimc_nfcs_io *io)
{
	struct mimc_ev2_session s;
	uint8_t cmd[32];
	size_t n;

	CHECK(select_app(io) == 0);
	CHECK(auth_k1(io) == 0);
	X(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00);
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_OK));
	CHECK(!test_listener.ev2.valid);
	CHECK(k1_session(&s) == 0);
	n = sec_read_cmd(&s, 0U, 8U, cmd);
	CHECK((n != 0U) && (raw_xchg(io, cmd, n) == 0));
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_PERMISSION));
	return 0;
}

static const struct mimc_desfire_key ev2_wrong_aid = {
	.aid = {0x0A, 0x0B, 0x0C},
	.key_no = 0U,
	.type = MIMC_DESFIRE_KEY_TYPE_AES,
	.len = MIMC_EV2_KEY_LEN,
	.key = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
		0x0E, 0x0F}};
static const struct mimc_desfire_key ev2_wrong_type = {
	.aid = {0x01, 0x02, 0x03}, .key_no = 0U, .type = MIMC_DESFIRE_KEY_TYPE_2K3DES, .len = MIMC_3DES_KEY};
static const struct mimc_desfire_key ev2_key2 = {
	.aid = {0x01, 0x02, 0x03},
	.key_no = 2U,
	.type = MIMC_DESFIRE_KEY_TYPE_AES,
	.len = MIMC_EV2_KEY_LEN,
	.key = {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D,
		0x4E, 0x4F}};

static int s_auth_refused(const struct mimc_nfcs_io *io)
{
	CHECK(select_app(io) == 0);
	X(0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00);
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_AUTH));
	CHECK(!test_listener.ev2.valid);
	return 0;
}

/* Fails if a bad command MAC is not 91 1E with the session wiped, a replayed counter is accepted,
 * a SELECT leaves the keys alive, or a key row of another AID or a non-AES type opens a session.
 */
ZTEST(nfcs_desfire, test_listener_ev2_bad_mac_wipes_the_session)
{
	keyed_model(&model_a, 0x01U, 32U);
	ev2_keys_set(&ev2_key, 1U);
	raw_run_on(s_bad_mac);
	ev2_keys_clear();
}

ZTEST(nfcs_desfire, test_listener_ev2_replayed_counter)
{
	keyed_model(&model_a, 0x01U, 32U);
	ev2_keys_set(&ev2_key, 1U);
	raw_run_on(s_replay);
	ev2_keys_clear();
}

ZTEST(nfcs_desfire, test_listener_ev2_select_ends_the_session)
{
	keyed_model(&model_a, 0x01U, 32U);
	ev2_keys_set(&ev2_key, 1U);
	raw_run_on(s_select_invalidates);
	ev2_keys_clear();
}

ZTEST(nfcs_desfire, test_listener_ev2_wrong_aid_or_type_is_refused)
{
	keyed_model(&model_a, 0x01U, 32U);
	ev2_keys_set(&ev2_wrong_aid, 1U);
	raw_run_on(s_auth_refused);
	ev2_keys_set(&ev2_wrong_type, 1U);
	raw_run_on(s_auth_refused);
	ev2_keys_clear();
}

/* COMMIT restarts CmdCtr: a secure read at counter 0 works after counter 1 was used and a
 * COMMIT followed.
 */
static int s_commit_resets_ctr(const struct mimc_nfcs_io *io)
{
	struct mimc_ev2_session s;
	uint8_t cmd[32];
	size_t n;

	CHECK(select_app(io) == 0);
	CHECK(auth_k1(io) == 0);
	X(0x90, 0x45, 0x00, 0x00, 0x00);
	X(0x90, 0xC7, 0x00, 0x00, 0x00);
	CHECK(raw_is_sw(NULL, 0U, MF_DESFIRE_ST_OK));
	CHECK(k1_session(&s) == 0);
	n = sec_read_cmd(&s, 0U, 8U, cmd);
	CHECK((n != 0U) && (raw_xchg(io, cmd, n) == 0));
	CHECK(raw_rsp_len >= 8U);
	CHECK(memcmp(raw_rsp, model_a.app[0].file[0].data, 8U) == 0);
	CHECK((raw_rsp[raw_rsp_len - 2U] == 0x91U) &&
	      (raw_rsp[raw_rsp_len - 1U] == MF_DESFIRE_ST_OK));
	return 0;
}

ZTEST(nfcs_desfire, test_listener_ev2_commit_restarts_the_counter)
{
	keyed_model(&model_a, 0x01U, 32U);
	ev2_keys_set(&ev2_key, 1U);
	raw_run_on(s_commit_resets_ctr);
	ev2_keys_clear();
}

/* A Full-mode read of zero bytes is MAC-only: no ciphertext block. */
static int s_full_empty_read(const struct mimc_nfcs_io *io)
{
	struct mimc_ev2_session s;
	uint8_t cmd[32];
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t mac_t[MIMC_EV2_MAC_TRUNC_LEN];
	size_t n;

	CHECK(select_app(io) == 0);
	CHECK(auth_k1(io) == 0);
	CHECK(k1_session(&s) == 0);
	n = sec_read_at_cmd(&s, 0U, 8U, 0U, cmd);
	CHECK((n != 0U) && (raw_xchg(io, cmd, n) == 0));
	CHECK(mimc_ev2_rsp_mac(&s, 0U, MF_DESFIRE_ST_OK, NULL, 0U, mac) == 0);
	mimc_ev2_mac_truncate_odd8(mac, mac_t);
	CHECK(raw_rsp_len == 10U);
	CHECK(memcmp(raw_rsp, mac_t, sizeof(mac_t)) == 0);
	CHECK((raw_rsp[8] == 0x91U) && (raw_rsp[9] == MF_DESFIRE_ST_OK));
	return 0;
}

ZTEST(nfcs_desfire, test_listener_ev2_full_read_of_zero_bytes_is_a_mac)
{
	keyed_model(&model_a, 0x03U, 8U);
	ev2_keys_set(&ev2_key, 1U);
	raw_run_on(s_full_empty_read);
	ev2_keys_clear();
}

/* 0x77 with key 2 after CmdCtr 1 and the K1 TI: the next secure read uses counter 1 and that
 * TI, so both are kept.
 */
static int s_nonfirst(const struct mimc_nfcs_io *io)
{
	static const uint8_t rnda2[MIMC_EV2_RND_LEN] = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
							0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F};
	uint8_t plain[2U * MIMC_EV2_RND_LEN];
	uint8_t expect[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	uint8_t enc[2U * MIMC_EV2_RND_LEN];
	uint8_t cmd[5U + (2U * MIMC_EV2_RND_LEN) + 1U] = {0x90, 0xAF, 0x00, 0x00};
	uint8_t out[32];
	struct mimc_aes_ctx kx;
	struct mimc_ev2_session s;
	size_t n;

	CHECK(select_app(io) == 0);
	CHECK(auth_k1(io) == 0);
	/* A plain command advances CmdCtr to 1 before the second handshake. */
	X(0x90, 0x45, 0x00, 0x00, 0x00);
	CHECK(raw_rsp_len >= 2U);
	mimc_aes128_init(&kx, ev2_key2.key);
	(void)memset(iv, 0, sizeof(iv));
	CHECK(mimc_aes128_cbc_encrypt(&kx, iv, ev2_rndb, expect, sizeof(expect)) == 0);
	X(0x90, 0x77, 0x00, 0x00, 0x01, 0x02, 0x00);
	CHECK(raw_is_sw(expect, sizeof(expect), MF_DESFIRE_ST_MORE));
	(void)memcpy(plain, rnda2, sizeof(rnda2));
	(void)memcpy(&plain[MIMC_EV2_RND_LEN], &ev2_rndb[1], MIMC_EV2_RND_LEN - 1U);
	plain[sizeof(plain) - 1U] = ev2_rndb[0];
	(void)memset(iv, 0, sizeof(iv));
	CHECK(mimc_aes128_cbc_encrypt(&kx, iv, plain, enc, sizeof(enc)) == 0);
	cmd[4] = (uint8_t)sizeof(enc);
	(void)memcpy(&cmd[5], enc, sizeof(enc));
	CHECK(raw_xchg(io, cmd, sizeof(cmd)) == 0);
	(void)memcpy(expect, &rnda2[1], MIMC_EV2_RND_LEN - 1U);
	expect[MIMC_EV2_RND_LEN - 1U] = rnda2[0];
	(void)memset(iv, 0, sizeof(iv));
	CHECK(mimc_aes128_cbc_encrypt(&kx, iv, expect, expect, sizeof(expect)) == 0);
	CHECK(raw_is_sw(expect, sizeof(expect), MF_DESFIRE_ST_OK));
	CHECK(mimc_ev2_keys_derive(&s, ev2_key2.key, rnda2, ev2_rndb) == 0);
	mimc_ev2_session_set_ti(&s, ev2_ti);
	n = sec_read_cmd(&s, 1U, 8U, out);
	CHECK((n != 0U) && (raw_xchg(io, out, n) == 0));
	CHECK(raw_rsp_len >= 8U);
	CHECK(memcmp(raw_rsp, model_a.app[0].file[0].data, 8U) == 0);
	CHECK((raw_rsp[raw_rsp_len - 2U] == 0x91U) &&
	      (raw_rsp[raw_rsp_len - 1U] == MF_DESFIRE_ST_OK));
	return 0;
}

ZTEST(nfcs_desfire, test_listener_ev2_non_first_keeps_ti_and_counter)
{
	const struct mimc_desfire_key keys[] = {ev2_key, ev2_key2};

	keyed_model(&model_a, 0x01U, 32U);
	ev2_keys_set(keys, ARRAY_SIZE(keys));
	raw_run_on(s_nonfirst);
	ev2_keys_clear();
}

/* ---- scripted reads: what a read asks of a card and what a hostile or partial one answers ---- */

BUILD_ASSERT(CONFIG_MIMC_MF_DESFIRE_MAX_APPS == 2, "the scripts read two applications");
BUILD_ASSERT(CONFIG_MIMC_MF_DESFIRE_MAX_FILES == 2, "the scripts list two files");
BUILD_ASSERT(CONFIG_MIMC_MF_DESFIRE_FILE_MAX == 128, "the scripts' files are 128 B at most");

static size_t sc_max = 261U; /* the link size of the next scripted read, then 261 again */

static int sc_read_keys(const struct xchg *script, size_t n, const struct mimc_desfire_key *keys,
			uint8_t kn, void (*rnd_a)(uint8_t out[MIMC_EV2_RND_LEN]))
{
	const struct mimc_nfcs_io io = {.xchg = sc_xchg, .max_xfer = sc_max};
	int ret;

	sc.s = script;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = kn;
	reader.rnd_a_fill = rnd_a;
	mf_desfire_reset(&model_c);
	ret = mf_desfire_nfcs_read(&io, &reader, &model_c);
	sc_max = 261U;
	return ret;
}

#define SC_READ(script) sc_read_keys(script, ARRAY_SIZE(script), NULL, 0U, NULL)

#define RD_VER                                                                                     \
	{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x91, 0xAF)}, \
	{C(0x90, 0xAF, 0x00, 0x00, 0x00), R(0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x91, 0xAF)}, \
	{C(0x90, 0xAF, 0x00, 0x00, 0x00),                                                         \
	 R(0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24,     \
	   0x91, 0x00)}
#define RD_FREE_MEM {C(0x90, 0x6E, 0x00, 0x00, 0x00), R(0x60, 0x1D, 0x00, 0x91, 0x00)}
#define RD_KS_PICC  {C(0x90, 0x45, 0x00, 0x00, 0x00), R(0x0B, 0x01, 0x91, 0x00)}
#define RD_KV_PICC  {C(0x90, 0x64, 0x00, 0x00, 0x01, 0x00, 0x00), R(0x00, 0x91, 0x00)}
#define RD_PICC     RD_VER, RD_FREE_MEM, RD_KS_PICC, RD_KV_PICC
#define RD_APPS_1   {C(0x90, 0x6A, 0x00, 0x00, 0x00), R(0x01, 0x02, 0x03, 0x91, 0x00)}
#define RD_SEL(a, b, c) {C(0x90, 0x5A, 0x00, 0x00, 0x03, a, b, c, 0x00), R(0x91, 0x00)}
#define RD_KS_FREE  {C(0x90, 0x45, 0x00, 0x00, 0x00), R(0x0B, 0x00, 0x91, 0x00)}
#define RD_KS_OPEN  {C(0x90, 0x45, 0x00, 0x00, 0x00), R(0x00, 0x00, 0x91, 0x00)}
#define RD_KS_AUTH  {C(0x90, 0x45, 0x00, 0x00, 0x00), R(0x91, 0xAE)}
#define RD_IDS(...) {C(0x90, 0x6F, 0x00, 0x00, 0x00), R(__VA_ARGS__, 0x91, 0x00)}
#define RD_SET(id, ...) {C(0x90, 0xF5, 0x00, 0x00, 0x01, id, 0x00), R(__VA_ARGS__, 0x91, 0x00)}
#define RD_STD4(id) RD_SET(id, 0x00, 0x00, 0xEE, 0xEE, 0x04, 0x00, 0x00)
#define RD_READ4(id) C(0x90, 0xBD, 0x00, 0x00, 0x07, id, 0, 0, 0, 0x04, 0x00, 0x00, 0x00)
#define RD_READREC(off, cnt) C(0x90, 0xBB, 0x00, 0x00, 0x07, 0x01, off, 0, 0, cnt, 0, 0, 0)
/* up to the file directory of application 010203 */
#define RD_HEAD     RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_FREE

/* Fails if the keyless read of the EV1 sample is not exactly these exchanges (GET_VERSION in three
 * frames, free memory, key settings and version, app ids, select, file ids, settings, READ_DATA)
 * or its model is not the fixture.
 */
ZTEST(nfcs_desfire, test_read_exchanges_of_the_ev1_sample)
{
	const struct xchg s[] = {RD_HEAD, RD_IDS(0x01),
				 RD_SET(0x01, 0x00, 0x00, 0xEE, 0xEE, 0x0F, 0x00, 0x00),
				 READ_15(0x01, '!')};

	zassert_ok(SC_READ(s));
	sc_done(ARRAY_SIZE(s));
	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	model_c.iso14443_4a = model_b.iso14443_4a;
	zassert_true(mf_desfire_is_equal(&model_c, &model_b));
	zassert_equal(model_c.files_skipped, 0U);
	zassert_equal(model_c.apps_total, 1U);
}

/* Fails if 91 AE to the PICC's GET_KEY_SETTINGS does not end the read after the PICC part with a
 * successful, partial card.
 */
ZTEST(nfcs_desfire, test_read_partial_without_the_free_directory)
{
	const struct xchg s[] = {RD_VER, RD_FREE_MEM, RD_KS_AUTH, RD_KV_PICC};

	zassert_ok(SC_READ(s));
	sc_done(ARRAY_SIZE(s));
	zassert_equal(model_c.free_memory, 7520U);
	zassert_false(model_c.master.free_directory_list);
	zassert_equal(model_c.master.max_keys, 1U);
	zassert_equal(model_c.app_count, 0U);
}

/* Fails if a free-read file over FILE_MAX is read (no READ_DATA may follow its settings) or is not
 * counted with data_len 0; the same for a record file whose size times count overflows 32 bits or
 * passes FILE_MAX.
 */
ZTEST(nfcs_desfire, test_files_over_the_bound_are_skipped_and_counted)
{
	const struct xchg big[] = {RD_HEAD, RD_IDS(0x01),
				   RD_SET(0x01, 0x00, 0x00, 0xEE, 0xEE, 0x00, 0x20, 0x00)};
	const struct xchg recs[] = {
		RD_HEAD, RD_IDS(0x01, 0x02),
		/* 0xFFFFFF records of 0xFFFFFF B */
		RD_SET(0x01, 0x03, 0x00, 0xEE, 0xEE, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x00, 0xFF, 0xFF,
		       0xFF),
		/* 9 records of 16 B: 144 B */
		RD_SET(0x02, 0x04, 0x00, 0xEE, 0xEE, 0x10, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x09, 0x00,
		       0x00)};

	zassert_ok(SC_READ(big));
	sc_done(ARRAY_SIZE(big));
	zassert_equal(model_c.app[0].file[0].size, 8192U);
	zassert_equal(model_c.app[0].file[0].data_len, 0U);
	zassert_equal(model_c.files_skipped, 1U);
	zassert_ok(SC_READ(recs));
	sc_done(ARRAY_SIZE(recs));
	zassert_equal(model_c.files_skipped, 2U);
	zassert_equal(model_c.app[0].file[0].data_len, 0U);
	zassert_equal(model_c.app[0].file[1].data_len, 0U);
}

/* Fails if apps past MAX_APPS are selected or apps_total does not count every app listed. */
ZTEST(nfcs_desfire, test_more_apps_than_the_model_keeps_are_counted)
{
	const struct xchg s[] = {
		RD_PICC,
		{C(0x90, 0x6A, 0x00, 0x00, 0x00),
		 R(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x91, 0x00)},
		RD_SEL(0x01, 0x02, 0x03), RD_KS_FREE, FILE_IDS_NONE,
		RD_SEL(0x04, 0x05, 0x06), RD_KS_FREE, FILE_IDS_NONE};

	zassert_ok(SC_READ(s));
	sc_done(ARRAY_SIZE(s));
	zassert_equal(model_c.app_count, 2U);
	zassert_equal(model_c.apps_total, 3U);
	zassert_mem_equal(model_c.app[1].id, ((const uint8_t[]){4, 5, 6}), 3U);
}

/* Fails if READ_DATA and READ_RECORDS are not split at what one APDU of the link holds (a 64 B
 * link: 62 B of data, whole records oldest first, the offset from the newest counting down) or the
 * parts are not joined in order.
 */
ZTEST(nfcs_desfire, test_reads_are_split_at_the_link_size)
{
	uint8_t f[112];
	uint8_t d0[62 + 2];
	uint8_t d1[38 + 2];
	uint8_t r0[48 + 2];
	uint8_t r1[48 + 2];
	uint8_t r2[16 + 2];

	for (size_t i = 0U; i < sizeof(f); i++) {
		f[i] = (uint8_t)((i * 7U) + 3U);
	}
	(void)memcpy(d0, f, 62U);
	(void)memcpy(d1, &f[62], 38U);
	(void)memcpy(r0, f, 48U);
	(void)memcpy(r1, &f[48], 48U);
	(void)memcpy(r2, &f[96], 16U);
	d0[62] = r0[48] = r1[48] = r2[16] = 0x91U;
	d1[38] = 0x91U;
	d0[63] = d1[39] = r0[49] = r1[49] = r2[17] = 0x00U;
	{
		const struct xchg s[] = {
			RD_HEAD, RD_IDS(0x01),
			RD_SET(0x01, 0x00, 0x00, 0xEE, 0xEE, 0x64, 0x00, 0x00),
			{C(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0, 0, 0, 62, 0, 0, 0), .r = d0, .rn = 64U},
			{C(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 62, 0, 0, 38, 0, 0, 0), .r = d1, .rn = 40U}};

		sc_max = 64U;
		zassert_ok(SC_READ(s));
		sc_done(ARRAY_SIZE(s));
		zassert_equal(model_c.app[0].file[0].data_len, 100U);
		zassert_mem_equal(model_c.app[0].file[0].data, f, 100U);
	}
	{
		/* 7 records of 16 B: 3 whole records fit 62 B, so (offset, count) = (4, 3), (1, 3), (0, 1) */
		const struct xchg s[] = {
			RD_HEAD, RD_IDS(0x01),
			RD_SET(0x01, 0x03, 0x00, 0xEE, 0xEE, 0x10, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x07,
			       0x00, 0x00),
			{RD_READREC(4, 3), .r = r0, .rn = 50U},
			{RD_READREC(1, 3), .r = r1, .rn = 50U},
			{RD_READREC(0, 1), .r = r2, .rn = 18U}};

		sc_max = 64U;
		zassert_ok(SC_READ(s));
		sc_done(ARRAY_SIZE(s));
		zassert_equal(model_c.app[0].file[0].data_len, 112U);
		zassert_mem_equal(model_c.app[0].file[0].data, f, 112U);
	}
}

/* Fails if a card listing more files than MAX_FILES gets settings asked for the extra one, or more
 * than 32 file ids (DESFire's limit) is not -EBADMSG.
 */
ZTEST(nfcs_desfire, test_file_ids_over_the_bounds)
{
	const struct xchg three[] = {RD_HEAD, RD_IDS(1, 2, 3),
				     RD_SET(0x01, 0x00, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00),
				     RD_SET(0x02, 0x00, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00)};
	const struct xchg many[] = {
		RD_HEAD, RD_IDS(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
				21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33)};

	zassert_ok(SC_READ(three));
	sc_done(ARRAY_SIZE(three));
	zassert_equal(model_c.app[0].file_count, 2U);
	zassert_equal(model_c.files_skipped, 1U);
	zassert_equal(SC_READ(many), -EBADMSG);
	sc_done(ARRAY_SIZE(many));
}

#define Z2    0xEE, 0xEE
#define Z26   Z2, Z2, Z2, Z2, Z2, Z2, Z2, Z2, Z2, Z2, Z2, Z2, Z2
#define SET44 0x02, 0x80, 0xEE, 0xEE, 0, 0, 0, 0, 0xE8, 0x03, 0, 0, 0, 0, 0, 0, 0, 13, Z26
BUILD_ASSERT(sizeof((const uint8_t[]){SET44}) == MF_DESFIRE_SETTINGS_MAX, "the longest settings");

/* Fails if file settings of 44 B (the longest) are not taken, or settings that are too short,
 * longer than 44 B, or whose extra access-right count does not match their length are (-EBADMSG).
 */
ZTEST(nfcs_desfire, test_bad_file_settings_are_a_protocol_error)
{
	const struct xchg ok[] = {RD_HEAD, RD_IDS(0x01), RD_SET(0x01, SET44),
				  {C(0x90, 0x6C, 0x00, 0x00, 0x01, 0x01, 0x00),
				   R(0x05, 0x00, 0x00, 0x00, 0x91, 0x00)}};
	const struct xchg shortset[] = {RD_HEAD, RD_IDS(0x01), RD_SET(0x01, 0x00, 0x00, 0xEE)};
	const struct xchg longset[] = {RD_HEAD, RD_IDS(0x01), RD_SET(0x01, SET44, 0x00)};
	const struct xchg badcount[] = {
		RD_HEAD, RD_IDS(0x01), RD_SET(0x01, 0x00, 0x80, 0xEE, 0xEE, 0x0F, 0x00, 0x00, 5, 0xEE, 0xEE)};

	zassert_ok(SC_READ(ok));
	sc_done(ARRAY_SIZE(ok));
	zassert_equal(model_c.app[0].file[0].access_rights_len, 14U);
	zassert_equal(model_c.app[0].file[0].hi_limit, 1000);
	zassert_equal(SC_READ(shortset), -EBADMSG);
	sc_done(ARRAY_SIZE(shortset));
	zassert_equal(SC_READ(longset), -EBADMSG);
	sc_done(ARRAY_SIZE(longset));
	zassert_equal(SC_READ(badcount), -EBADMSG);
	sc_done(ARRAY_SIZE(badcount));
}

/* Fails if a file of an unknown type fails the read, is read, or is not kept and counted. */
ZTEST(nfcs_desfire, test_unknown_file_type_is_kept_and_counted)
{
	const struct xchg s[] = {RD_HEAD, RD_IDS(0x01),
				 RD_SET(0x01, 0x07, 0x00, 0xEE, 0xEE, 0x01, 0x02)};

	zassert_ok(SC_READ(s));
	sc_done(ARRAY_SIZE(s));
	zassert_equal(model_c.app[0].file_count, 1U);
	zassert_equal(model_c.app[0].file[0].type, 0x07U);
	zassert_equal(model_c.app[0].file[0].access_rights[0], 0xEEEEU);
	zassert_equal(model_c.app[0].file[0].data_len, 0U);
	zassert_equal(model_c.files_skipped, 1U);
}

/* Fails if a free-read file the card refuses (91 9D, 91 AE) is not counted, or a file with no free
 * read nibble (0E00, 0E0E) gets a READ_DATA.
 */
ZTEST(nfcs_desfire, test_refused_and_keyed_files_are_skipped_and_counted)
{
	const struct xchg refused[] = {RD_HEAD, RD_IDS(0x01, 0x02), RD_STD4(0x01), RD_STD4(0x02),
				       {RD_READ4(0x01), R(0x91, 0x9D)},
				       {RD_READ4(0x02), R(0x91, 0xAE)}};
	const struct xchg keyed[] = {
		RD_HEAD, RD_IDS(0x01, 0x02),
		RD_SET(0x01, 0x00, 0x00, 0x0E, 0x00, 0x04, 0x00, 0x00),
		RD_SET(0x02, 0x00, 0x00, 0x0E, 0x0E, 0x04, 0x00, 0x00)};

	zassert_ok(SC_READ(refused));
	sc_done(ARRAY_SIZE(refused));
	zassert_equal(model_c.files_skipped, 2U);
	zassert_equal(model_c.app[0].file[0].data_len, 0U);
	zassert_equal(model_c.app[0].file[1].data_len, 0U);
	zassert_ok(SC_READ(keyed));
	sc_done(ARRAY_SIZE(keyed));
	zassert_equal(model_c.files_skipped, 2U);
	zassert_equal(model_c.app[0].file[0].access_rights[0], 0x000EU);
}

/* The chain bound of one command is mimc_nfcs_io.c's NATIVE_FRAMES. */
#define AF_FRAMES 64U

/* Fails if a read answered in exactly AF_FRAMES frames of one byte is not assembled, or a card that
 * keeps answering 91 AF past the bound is not -EBADMSG after AF_FRAMES frames.
 */
ZTEST(nfcs_desfire, test_a_chain_of_frames_is_bounded)
{
	const struct xchg head[] = {RD_HEAD, RD_IDS(0x01)};
	static const uint8_t more[3] = {0x5A, 0x91, 0xAF};
	static const uint8_t last[3] = {0x5A, 0x91, 0x00};
	static const uint8_t cont[5] = {0x90, 0xAF, 0x00, 0x00, 0x00};
	static struct xchg s[ARRAY_SIZE(head) + 1U + AF_FRAMES];
	uint8_t settings[9] = {0x00, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00, 0x91, 0x00};
	uint8_t read[13] = {0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
	const uint8_t sc7[7] = {0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00};

	for (uint8_t n = AF_FRAMES; n <= (AF_FRAMES + 1U); n++) {
		size_t k = ARRAY_SIZE(head);

		(void)memcpy(s, head, sizeof(head));
		settings[4] = n;
		read[9] = n;
		s[k++] = (struct xchg){.c = sc7, .cn = sizeof(sc7), .r = settings, .rn = sizeof(settings)};
		for (uint32_t i = 0U; i < AF_FRAMES; i++) {
			const bool end = (i + 1U) == n;

			s[k++] = (struct xchg){.c = (i == 0U) ? read : cont,
					       .cn = (i == 0U) ? sizeof(read) : sizeof(cont),
					       .r = end ? last : more, .rn = sizeof(more)};
		}
		if (n == AF_FRAMES) {
			zassert_ok(sc_read_keys(s, k, NULL, 0U, NULL));
			zassert_equal(model_c.app[0].file[0].data_len, n);
			zassert_equal(model_c.app[0].file[0].data[n - 1U], 0x5AU);
		} else {
			zassert_equal(sc_read_keys(s, k, NULL, 0U, NULL), -EBADMSG);
		}
		sc_done(k);
	}
}

static int sc_detect(const struct xchg *s, size_t n)
{
	const struct mimc_nfcs_io io = {.xchg = sc_xchg, .max_xfer = 261U};

	sc.s = s;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	return mf_desfire_nfcs_detect(&io);
}

/* Fails if a GET_VERSION answered as a DESFire's (91 AF chain) is not a DESFire, a card that refuses
 * the wrapper (6E 00) and the native 60 is, or a DESFire Light (type 08) is and its chain is not
 * closed, wrapped and then native (the native command is asked of every card that answered the
 * wrapper with something else), or a DESFire that takes only the native 60 is not.
 */
ZTEST(nfcs_desfire, test_detect_tells_a_desfire_from_other_cards)
{
	const struct xchg yes[] = {RD_VER};
	const struct xchg no[] = {{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x6E, 0x00)},
				  {C(0x60), R(0x6E, 0x00)}};
	const struct xchg light[] = {
		{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x04, 0x08, 0x01, 0x30, 0x00, 0x13, 0x05, 0x91, 0xAF)},
		{C(0x90, 0xAF, 0x00, 0x00, 0x00), R(0x04, 0x08, 0x01, 0x30, 0x00, 0x13, 0x05, 0x91, 0xAF)},
		{C(0x90, 0xAF, 0x00, 0x00, 0x00),
		 R(0x04, 0x08, 0x01, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24,
		   0x91, 0x00)},
		{C(0x60), R(0xAF, 0x04, 0x08, 0x01, 0x30, 0x00, 0x13, 0x05)},
		{C(0xAF), R(0xAF, 0x04, 0x08, 0x01, 0x30, 0x00, 0x13, 0x05)},
		{C(0xAF), R(0x00, 0x04, 0x08, 0x01, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00,
			    0x00, 0x01, 0x24)}};
	const struct xchg native[] = {
		{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x6E, 0x00)},
		{C(0x60), R(0xAF, 0x04, 0x01, 0x01, 0x12, 0x00, 0x1A, 0x05)},
		{C(0xAF), R(0xAF, 0x04, 0x01, 0x01, 0x02, 0x01, 0x1A, 0x05)},
		{C(0xAF), R(0x00, 0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xCE, 0x68, 0x99, 0x45, 0x00,
			    0x31, 0x17)}};

	zassert_equal(sc_detect(yes, ARRAY_SIZE(yes)), 1);
	sc_done(ARRAY_SIZE(yes));
	zassert_equal(sc_detect(no, ARRAY_SIZE(no)), 0);
	sc_done(ARRAY_SIZE(no));
	zassert_equal(sc_detect(light, ARRAY_SIZE(light)), 0);
	sc_done(ARRAY_SIZE(light));
	zassert_equal(sc_detect(native, ARRAY_SIZE(native)), 1);
	sc_done(ARRAY_SIZE(native));
}

/* ---- authentication inside the read: K1 of AN12196 and the second session of AN12343 ---- */

static uint8_t k1_c1_b[8] = {0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};
static uint8_t k1_c2_b[38];
static uint8_t k1_p1_sw[18];
static uint8_t k1_resp_sw[34];

static void k1_frames(void)
{
	(void)memcpy(k1_c2_b, (const uint8_t[]){0x90, 0xAF, 0x00, 0x00, 0x20}, 5U);
	(void)memcpy(&k1_c2_b[5], k1_p2, sizeof(k1_p2));
	k1_c2_b[37] = 0x00U;
	(void)memcpy(k1_p1_sw, k1_p1, sizeof(k1_p1));
	k1_p1_sw[16] = 0x91U;
	k1_p1_sw[17] = 0xAFU;
	(void)memcpy(k1_resp_sw, k1_resp, sizeof(k1_resp));
	k1_resp_sw[32] = 0x91U;
	k1_resp_sw[33] = 0x00U;
}

#define K1_C1 {.c = k1_c1_b, .cn = sizeof(k1_c1_b), .r = k1_p1_sw, .rn = sizeof(k1_p1_sw)}
#define K1_C2 {.c = k1_c2_b, .cn = sizeof(k1_c2_b), .r = k1_resp_sw, .rn = sizeof(k1_resp_sw)}
/* Fails if 91 AE to a key-settings read sends 0x71 without a matching saved key: none, another
 * application's, key 1, a non-AES row.
 */
ZTEST(nfcs_desfire, test_no_matching_key_sends_no_authentication)
{
	const struct xchg s[] = {RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_AUTH};
	const struct mimc_desfire_key other_app = {
		.aid = {0x04, 0x05, 0x06}, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = MIMC_EV2_KEY_LEN};
	const struct mimc_desfire_key key1 = {.aid = {0x01, 0x02, 0x03},
					      .key_no = 1U,
					      .type = MIMC_DESFIRE_KEY_TYPE_AES,
					      .len = MIMC_EV2_KEY_LEN};
	const struct mimc_desfire_key not_aes = {.aid = {0x01, 0x02, 0x03}, .type = 0x7FU, .len = 16U};
	const struct mimc_desfire_key *rows[] = {NULL, &other_app, &key1, &not_aes};

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		zassert_ok(sc_read_keys(s, ARRAY_SIZE(s), rows[i], (rows[i] != NULL) ? 1U : 0U,
					ev2_rnd_a));
		sc_done(ARRAY_SIZE(s));
		zassert_equal(reader.refused, 0U, "row %u", (unsigned int)i);
		zassert_false(reader.session.valid);
	}
}

/* Fails if a key the card refuses (91 AE, or 91 40 for a key number it lacks) is sent again or ends
 * the read, or 91 AD does not end authentication for the whole read (a second application with a
 * saved key sends no 0x71).
 */
ZTEST(nfcs_desfire, test_a_refused_key_is_one_attempt)
{
	const uint8_t status[3] = {0xAE, 0x40, 0xAD};
	const struct mimc_desfire_key keys[2] = {
		ev2_key,
		{.aid = {0x04, 0x05, 0x06}, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = MIMC_EV2_KEY_LEN}};

	k1_frames();
	for (size_t i = 0U; i < ARRAY_SIZE(status); i++) {
		const uint8_t no[2] = {0x91, status[i]};
		const struct xchg one[] = {
			RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_AUTH,
			{.c = k1_c1_b, .cn = sizeof(k1_c1_b), .r = no, .rn = sizeof(no)}};
		const struct xchg two[] = {
			RD_PICC,
			{C(0x90, 0x6A, 0x00, 0x00, 0x00), R(1, 2, 3, 4, 5, 6, 0x91, 0x00)},
			RD_SEL(0x01, 0x02, 0x03), RD_KS_AUTH,
			{.c = k1_c1_b, .cn = sizeof(k1_c1_b), .r = no, .rn = sizeof(no)},
			RD_SEL(0x04, 0x05, 0x06), RD_KS_AUTH};

		if (status[i] == 0xADU) {
			zassert_ok(sc_read_keys(two, ARRAY_SIZE(two), keys, 2U, ev2_rnd_a));
			sc_done(ARRAY_SIZE(two));
			zassert_true(reader.auth_off);
		} else {
			zassert_ok(sc_read_keys(one, ARRAY_SIZE(one), &ev2_key, 1U, ev2_rnd_a));
			sc_done(ARRAY_SIZE(one));
		}
		zassert_equal(reader.refused, 1U, "%02X", status[i]);
		zassert_false(reader.session.valid);
	}
}

/* Fails if a short or malformed authentication reply leaves a session or fails the read: the one
 * attempt is spent and the application continues without a key.
 */
ZTEST(nfcs_desfire, test_short_or_malformed_authentication_replies)
{
	const struct xchg head[] = {RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_AUTH};
	uint8_t p1_short[17];
	uint8_t p1_status[18];
	uint8_t resp_short[33];
	uint8_t resp_bad[34];
	struct xchg s[ARRAY_SIZE(head) + 2U];
	const struct {
		const uint8_t *r1;
		size_t n1;
		const uint8_t *r2;
		size_t n2;
	} v[] = {{p1_short, 17U, NULL, 0U},
		 {p1_status, 18U, NULL, 0U},
		 {k1_p1_sw, 18U, resp_short, 33U},
		 {k1_p1_sw, 18U, resp_bad, 34U}};

	k1_frames();
	(void)memcpy(p1_short, k1_p1, 15U);
	p1_short[15] = 0x91U;
	p1_short[16] = 0xAFU;
	(void)memcpy(p1_status, k1_p1_sw, sizeof(p1_status));
	p1_status[17] = 0x00U;
	(void)memcpy(resp_short, k1_resp, 31U);
	resp_short[31] = 0x91U;
	resp_short[32] = 0x00U;
	(void)memcpy(resp_bad, k1_resp_sw, sizeof(resp_bad));
	resp_bad[7] ^= 0x01U;
	for (size_t i = 0U; i < ARRAY_SIZE(v); i++) {
		size_t n = ARRAY_SIZE(head);

		(void)memcpy(s, head, sizeof(head));
		s[n++] = (struct xchg){.c = k1_c1_b, .cn = sizeof(k1_c1_b), .r = v[i].r1, .rn = v[i].n1};
		if (v[i].r2 != NULL) {
			s[n++] = (struct xchg){.c = k1_c2_b, .cn = sizeof(k1_c2_b), .r = v[i].r2,
					       .rn = v[i].n2};
		}
		zassert_ok(sc_read_keys(s, n, &ev2_key, 1U, ev2_rnd_a), "variant %u", (unsigned int)i);
		sc_done(n);
		zassert_equal(reader.refused, 1U, "variant %u", (unsigned int)i);
		zassert_false(reader.session.valid);
	}
}

/* Fails if 91 AE to GET_FILE_IDS does not start the handshake and a retry, a non-OK answer after a
 * session is not -EBADMSG, or a key-0 file is not read plain after the handshake.
 */
ZTEST(nfcs_desfire, test_authentication_when_the_card_asks_for_it)
{
	const struct xchg ids[] = {RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_OPEN,
				   {C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x91, 0xAE)}, K1_C1, K1_C2,
				   {C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x91, 0x00)}};
	const struct xchg late[] = {RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_AUTH, K1_C1,
				    K1_C2, RD_KS_OPEN, {C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x91, 0x9D)}};
	const struct xchg file[] = {
		RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_PICC, RD_KV_PICC, RD_IDS(0x01),
		RD_SET(0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00), K1_C1, K1_C2,
		{RD_READ4(0x01), R(0x05, 0x00, 0x00, 0x00, 0x91, 0x00)}};

	k1_frames();
	zassert_ok(sc_read_keys(ids, ARRAY_SIZE(ids), &ev2_key, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(ids));
	zassert_equal(reader.refused, 0U);
	zassert_equal(sc_read_keys(late, ARRAY_SIZE(late), &ev2_key, 1U, ev2_rnd_a), -EBADMSG);
	sc_done(ARRAY_SIZE(late));
	zassert_false(reader.session.valid);
	zassert_ok(sc_read_keys(file, ARRAY_SIZE(file), &ev2_key, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(file));
	zassert_equal(model_c.files_skipped, 0U);
	zassert_equal(model_c.app[0].file[0].data_len, 4U);
	zassert_equal(model_c.app[0].file[0].data[0], 0x05U);
}

/* AN12343's second published session (zero key): TI, RndA, RndB and the session keys. */
static const uint8_t k2_rnda[16] = {0xB0, 0x4D, 0x07, 0x87, 0xC9, 0x3E, 0xE0, 0xCC,
				    0x8C, 0xAC, 0xC8, 0xE8, 0x6F, 0x16, 0xC6, 0xFE};
static const uint8_t k2_rndb[16] = {0xFA, 0x65, 0x9A, 0xD0, 0xDC, 0xA7, 0x38, 0xDD,
				    0x65, 0xDC, 0x7D, 0xC3, 0x86, 0x12, 0xAD, 0x81};
static const uint8_t k2_ti[4] = {0x8C, 0xF1, 0x41, 0xF3};
static const uint8_t k2_kenc[16] = {0x63, 0xDC, 0x07, 0x28, 0x62, 0x89, 0xA7, 0xA6,
				    0xC0, 0x33, 0x4C, 0xA3, 0x1C, 0x31, 0x4A, 0x04};
static const uint8_t k2_kmac[16] = {0x77, 0x4F, 0x26, 0x74, 0x3E, 0xCE, 0x6A, 0xF5,
				    0x03, 0x3B, 0x6A, 0xE8, 0x52, 0x29, 0x46, 0xF6};
static uint8_t rnd_seq_i;

static void rnd_seq_fill(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, (rnd_seq_i == 0U) ? ev2_rnda : k2_rnda, MIMC_EV2_RND_LEN);
	rnd_seq_i++;
}

/* Used by the secure cases: the card side of K1's keys (a2_begin) with the exchanges dropped. */
static void sec_reset(void)
{
	static const uint8_t no_version[MF_DESFIRE_VERSION_SIZE];

	a2_begin(no_version);
	a2.n = 0U;
}

/* Fails if a second application reuses the first session, or its keys are not AN12343's (the
 * card's MACed reply at counter 3 only verifies with them).
 */
ZTEST(nfcs_desfire, test_each_application_authenticates_once_with_its_own_session)
{
	static const uint8_t zero_key[16];
	static const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00};
	static const uint8_t data[4] = {0x21, 0x22, 0x23, 0x24};
	const struct mimc_desfire_key keys[2] = {
		ev2_key,
		{.aid = {0x04, 0x05, 0x06}, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = MIMC_EV2_KEY_LEN}};
	uint8_t p1[18];
	uint8_t c2[38] = {0x90, 0xAF, 0x00, 0x00, 0x20};
	uint8_t resp[34];
	uint8_t plain[32];
	uint8_t iv[16] = {0};
	struct mimc_aes_ctx aes;
	struct xchg s[24];
	size_t n;

	k1_frames();
	mimc_aes128_init(&aes, zero_key);
	zassert_ok(mimc_aes128_cbc_encrypt(&aes, iv, k2_rndb, p1, 16U));
	p1[16] = 0x91U;
	p1[17] = 0xAFU;
	(void)memcpy(plain, k2_rnda, 16U);
	(void)memcpy(&plain[16], &k2_rndb[1], 15U);
	plain[31] = k2_rndb[0];
	(void)memset(iv, 0, sizeof(iv));
	zassert_ok(mimc_aes128_cbc_encrypt(&aes, iv, plain, &c2[5], 32U));
	(void)memcpy(plain, k2_ti, 4U);
	(void)memcpy(&plain[4], &k2_rnda[1], 15U);
	plain[19] = k2_rnda[0];
	(void)memset(&plain[20], 0, 12U);
	(void)memset(iv, 0, sizeof(iv));
	zassert_ok(mimc_aes128_cbc_encrypt(&aes, iv, plain, resp, 32U));
	resp[32] = 0x91U;
	resp[33] = 0x00U;
	sec_reset();
	mimc_aes128_init(&a2.s.k_enc, k2_kenc);
	mimc_aes128_init(&a2.s.k_mac, k2_kmac);
	(void)memcpy(a2.s.ti, k2_ti, 4U);
	a2.ctr = 3U; /* the plain key settings, file ids and file settings before it */
	a2_sec(MF_DESFIRE_CMD_READ_DATA, hdr, sizeof(hdr), data, sizeof(data), false);
	{
		const struct xchg t[] = {
			RD_PICC,
			{C(0x90, 0x6A, 0x00, 0x00, 0x00), R(1, 2, 3, 4, 5, 6, 0x91, 0x00)},
			RD_SEL(0x01, 0x02, 0x03), RD_KS_AUTH, K1_C1, K1_C2, RD_KS_OPEN,
			{C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x91, 0x00)},
			RD_SEL(0x04, 0x05, 0x06), RD_KS_AUTH,
			{.c = k1_c1_b, .cn = sizeof(k1_c1_b), .r = p1, .rn = sizeof(p1)},
			{.c = c2, .cn = sizeof(c2), .r = resp, .rn = sizeof(resp)}, RD_KS_OPEN,
			RD_IDS(0x01), RD_SET(0x01, 0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00)};

		(void)memcpy(s, t, sizeof(t));
		n = ARRAY_SIZE(t);
		s[n] = a2.e[0];
		rnd_seq_i = 0U;
		zassert_ok(sc_read_keys(s, n + 1U, keys, 2U, rnd_seq_fill));
		sc_done(n + 1U);
	}
	zassert_equal(reader.refused, 0U);
	zassert_equal(model_c.app[1].file[0].data_len, 4U);
	zassert_mem_equal(model_c.app[1].file[0].data, data, 4U);
}

/* ---- secure reads: the card's MACed replies at the counter the read must be at ---- */

/* The card's side of K1's session: up to the file settings of file 1, then the handshake. */
#define RD_SEC_HEAD(comm, size)                                                                    \
	RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_OPEN, RD_IDS(0x01),                    \
		RD_SET(0x01, 0x00, comm, 0x00, 0x00, size, 0x00, 0x00), K1_C1, K1_C2

/* Fails if a secure reply that is not usable (a flipped MAC, a reply shorter than its MAC) is not
 * -EBADMSG, a chained one (no 91 AF in secure mode) not -ENOTSUP, or any leaves a session or data.
 */
ZTEST(nfcs_desfire, test_a_bad_secure_reply_ends_the_session)
{
	static const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00};
	static const uint8_t data[4] = {0x10, 0x11, 0x12, 0x13};
	static const uint8_t short_rsp[] = {0x11, 0x22, 0x33, 0x44, 0x91, 0x00};
	static const uint8_t more_rsp[] = {0x11, 0x91, 0xAF};
	const int want[3] = {-EBADMSG, -EBADMSG, -ENOTSUP};
	const struct xchg head[] = {RD_SEC_HEAD(0x01, 0x04)};
	uint8_t bad[14];
	struct xchg s[ARRAY_SIZE(head) + 1U];

	k1_frames();
	sec_reset();
	a2_sec(MF_DESFIRE_CMD_READ_DATA, hdr, sizeof(hdr), data, sizeof(data), false);
	(void)memcpy(bad, a2.r[0], sizeof(bad));
	bad[4] ^= 0x01U; /* the first MAC byte */
	for (size_t i = 0U; i < 3U; i++) {
		const uint8_t *r = (i == 0U) ? bad : ((i == 1U) ? short_rsp : more_rsp);
		const size_t rn = (i == 0U) ? sizeof(bad)
					    : ((i == 1U) ? sizeof(short_rsp) : sizeof(more_rsp));

		(void)memcpy(s, head, sizeof(head));
		s[ARRAY_SIZE(head)] = (struct xchg){.c = a2.c[0], .cn = 21U, .r = r, .rn = rn};
		zassert_equal(sc_read_keys(s, ARRAY_SIZE(s), &ev2_key, 1U, ev2_rnd_a), want[i], "%u",
			      (unsigned int)i);
		sc_done(ARRAY_SIZE(s));
		zassert_false(reader.session.valid);
		zassert_equal(model_c.app[0].file[0].data_len, 0U);
	}
}

/* Fails if GET_VALUE and READ_RECORDS of MACed files are not served at counters 0 and 1. */
ZTEST(nfcs_desfire, test_secure_reads_of_value_and_record_files)
{
	static const uint8_t vid = 0x01U;
	static const uint8_t hdr[7] = {0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00};
	static const uint8_t val[4] = {0x11, 0x22, 0x33, 0x44};
	const struct xchg head[] = {
		RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_OPEN, RD_IDS(0x01, 0x02),
		RD_SET(0x01, 0x02, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0xE8, 0x03, 0, 0, 0, 0, 0, 0, 0x00),
		RD_SET(0x02, 0x03, 0x01, 0x00, 0x00, 0x10, 0, 0, 0x0A, 0, 0, 0x03, 0, 0), K1_C1, K1_C2};
	uint8_t rec[48];
	struct xchg s[ARRAY_SIZE(head) + 2U];

	for (size_t i = 0U; i < sizeof(rec); i++) {
		rec[i] = (uint8_t)(0xC0U + i);
	}
	k1_frames();
	sec_reset();
	a2_sec(MF_DESFIRE_CMD_GET_VALUE, &vid, 1U, val, sizeof(val), false);
	a2_sec(MF_DESFIRE_CMD_READ_RECORDS, hdr, sizeof(hdr), rec, sizeof(rec), false);
	(void)memcpy(s, head, sizeof(head));
	s[ARRAY_SIZE(head)] = a2.e[0];
	s[ARRAY_SIZE(head) + 1U] = a2.e[1];
	zassert_ok(sc_read_keys(s, ARRAY_SIZE(s), &ev2_key, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(s));
	zassert_equal(model_c.app[0].file[0].data_len, 4U);
	zassert_mem_equal(model_c.app[0].file[0].data, val, 4U);
	zassert_equal(model_c.app[0].file[1].data_len, 48U);
	zassert_mem_equal(model_c.app[0].file[1].data, rec, 48U);
	zassert_equal(model_c.files_skipped, 0U);
}

/* Fails if plain commands after the handshake do not advance the counter (the read must use 2). */
ZTEST(nfcs_desfire, test_a_secure_read_follows_the_plain_commands_in_the_counter)
{
	static const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x33, 0x00, 0x00};
	uint8_t data[51];
	struct xchg s[16];
	const struct xchg head[] = {
		RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_OPEN,
		{C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x91, 0xAE)}, K1_C1, K1_C2, RD_IDS(0x01),
		RD_SET(0x01, 0x00, 0x01, 0x00, 0x00, 0x33, 0x00, 0x00)};

	for (size_t i = 0U; i < sizeof(data); i++) {
		data[i] = (uint8_t)(0x70U + i);
	}
	k1_frames();
	sec_reset();
	a2.ctr = 2U;
	a2_sec(MF_DESFIRE_CMD_READ_DATA, hdr, sizeof(hdr), data, sizeof(data), false);
	(void)memcpy(s, head, sizeof(head));
	s[ARRAY_SIZE(head)] = a2.e[0];
	zassert_ok(sc_read_keys(s, ARRAY_SIZE(head) + 1U, &ev2_key, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(head) + 1U);
	zassert_equal(model_c.app[0].file[0].data_len, 51U);
	zassert_mem_equal(model_c.app[0].file[0].data, data, 51U);
}

/* Fails if a Full record of 50 B (over the 47 B secure request) is read truncated or not counted,
 * or a secure read refused 91 AE does not wipe the session and let a free file be read plain.
 */
ZTEST(nfcs_desfire, test_secure_files_the_card_or_the_bound_refuses_are_skipped)
{
	static const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00};
	static const uint8_t data[4] = {0x10, 0x11, 0x12, 0x13};
	static const uint8_t refused_rsp[] = {0x91, 0xAE};
	const struct xchg big[] = {
		RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_OPEN, RD_IDS(0x01),
		RD_SET(0x01, 0x03, 0x03, 0x00, 0x00, 0x32, 0x00, 0x00, 0x03, 0x00, 0x00, 0x02, 0x00,
		       0x00), K1_C1, K1_C2};
	const struct xchg head[] = {
		RD_PICC, RD_APPS_1, RD_SEL(0x01, 0x02, 0x03), RD_KS_OPEN, RD_IDS(0x01, 0x02),
		RD_SET(0x01, 0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00), RD_STD4(0x02), K1_C1, K1_C2};
	struct xchg s[ARRAY_SIZE(head) + 2U];

	k1_frames();
	zassert_ok(sc_read_keys(big, ARRAY_SIZE(big), &ev2_key, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(big));
	zassert_equal(model_c.app[0].file[0].data_len, 0U);
	zassert_equal(model_c.files_skipped, 1U);
	sec_reset();
	a2_sec(MF_DESFIRE_CMD_READ_DATA, hdr, sizeof(hdr), data, sizeof(data), false);
	(void)memcpy(s, head, sizeof(head));
	s[ARRAY_SIZE(head)] = (struct xchg){.c = a2.c[0], .cn = 21U, .r = refused_rsp,
					    .rn = sizeof(refused_rsp)};
	s[ARRAY_SIZE(head) + 1U] = (struct xchg){RD_READ4(0x02), R(0xAA, 0xBB, 0xCC, 0xDD, 0x91, 0x00)};
	zassert_ok(sc_read_keys(s, ARRAY_SIZE(s), &ev2_key, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(s));
	zassert_false(reader.session.valid);
	zassert_equal(model_c.app[0].file[0].data_len, 0U);
	zassert_equal(model_c.app[0].file[1].data_len, 4U);
	zassert_equal(model_c.app[0].file[1].data[0], 0xAAU);
	zassert_equal(model_c.files_skipped, 1U);
}

/* ---- writes the card model cannot serve: scripted refusals, the EV2 and the EV1 forms ---- */

static int sc_write_keys(const struct xchg *script, size_t n, const struct mimc_desfire_key *keys,
			 uint8_t kn, void (*rnd_a)(uint8_t out[MIMC_EV2_RND_LEN]))
{
	const struct mimc_nfcs_io io = {.xchg = sc_xchg, .max_xfer = 261U};

	sc.s = script;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = kn;
	reader.rnd_a_fill = rnd_a;
	return mf_desfire_nfcs_write(&io, &reader, &model_b, &model_b.iso14443_4a.iso14443_3a);
}

/* Fails if a source the writer cannot write (a 70 B backup file over one command, nothing to write,
 * a cyclic record file) reaches the card: each is refused before an exchange.
 */
ZTEST(nfcs_desfire, test_write_sources_the_writer_cannot_write_reach_no_card)
{
	static const struct {
		int err;
		uint8_t reason;
	} want[3] = {{-EFBIG, (uint8_t)MIMC_WRITE_R_TOO_LARGE},
		     {-ENOTSUP, (uint8_t)MIMC_WRITE_R_UNSUPPORTED},
		     {-ENOTSUP, (uint8_t)MIMC_WRITE_R_UNSUPPORTED}};

	for (size_t i = 0U; i < ARRAY_SIZE(want); i++) {
		zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
		W_FILE_SRC.size = (i == 0U) ? 70U : 0U;
		W_FILE_SRC.data_len = (i == 0U) ? 70U : ((i == 1U) ? 0U : 8U);
		if (i == 0U) {
			W_FILE_SRC.type = MF_DESFIRE_FILE_BACKUP;
		} else if (i == 2U) {
			W_FILE_SRC.type = MF_DESFIRE_FILE_CYCLIC_REC;
			W_FILE_SRC.rec_size = 4U;
			W_FILE_SRC.rec_max = 4U;
			W_FILE_SRC.rec_cur = 2U;
		}
		zassert_equal(sc_write_keys(NULL, 0U, NULL, 0U, NULL), want[i].err, "%u",
			      (unsigned int)i);
		zassert_equal(reader.w.reason, want[i].reason, "%u", (unsigned int)i);
		zassert_equal(sc.next, 0U, "%u", (unsigned int)i);
	}
}

/* Fails if a target file that is not the source's is written: another communication mode or other
 * access rights (-ENODEV, TYPE_MISMATCH), records where the writer only appends to an empty file
 * (-ENOTSUP), settings over the bound (-EBADMSG, INTEGRITY).
 */
ZTEST(nfcs_desfire, test_write_target_files_that_are_not_the_sources_are_refused)
{
	static uint8_t long_rsp[MF_DESFIRE_SETTINGS_MAX + 3U];
	const struct xchg comm[] = {PICC_WRITE, FILE_IDS_1,
				    RD_SET(0x01, 0x00, 0x01, 0xEE, 0xEE, 0x0F, 0x00, 0x00)};
	const struct xchg rights[] = {PICC_WRITE, FILE_IDS_1,
				      RD_SET(0x01, 0x00, 0x00, 0x0E, 0x00, 0x0F, 0x00, 0x00)};
	const struct xchg recs[] = {PICC_WRITE, FILE_IDS_1,
				    RD_SET(0x01, 0x03, 0x00, 0xEE, 0xEE, 0x04, 0x00, 0x00, 0x04, 0x00,
					   0x00, 0x02, 0x00, 0x00)};
	const struct xchg longs[] = {PICC_WRITE, FILE_IDS_1,
				     {C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00), .r = long_rsp,
				      .rn = sizeof(long_rsp)}};
	const struct {
		const struct xchg *s;
		size_t n;
		int err;
		uint8_t reason;
	} v[] = {{comm, ARRAY_SIZE(comm), -ENODEV, (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH},
		 {rights, ARRAY_SIZE(rights), -ENODEV, (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH},
		 {recs, ARRAY_SIZE(recs), -ENOTSUP, (uint8_t)MIMC_WRITE_R_UNSUPPORTED},
		 {longs, ARRAY_SIZE(longs), -EBADMSG, (uint8_t)MIMC_WRITE_R_INTEGRITY}};

	long_rsp[0] = 0x00U;
	long_rsp[2] = 0xEEU;
	long_rsp[3] = 0xEEU;
	long_rsp[4] = 0x0FU;
	long_rsp[sizeof(long_rsp) - 2U] = 0x91U;
	for (size_t i = 0U; i < ARRAY_SIZE(v); i++) {
		zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
		if (i == 2U) {
			W_FILE_SRC.type = MF_DESFIRE_FILE_LINEAR_REC;
			W_FILE_SRC.size = 0U;
			W_FILE_SRC.rec_size = 4U;
			W_FILE_SRC.rec_max = 4U;
			W_FILE_SRC.rec_cur = 2U;
			W_FILE_SRC.data_len = 8U;
		}
		zassert_equal(sc_write_keys(v[i].s, v[i].n, NULL, 0U, NULL), v[i].err, "%u",
			      (unsigned int)i);
		sc_done(v[i].n);
		zassert_equal(reader.w.reason, v[i].reason, "%u", (unsigned int)i);
		zassert_equal(reader.w.at, -1, "%u", (unsigned int)i);
		zassert_equal(reader.w.done, 0U, "%u", (unsigned int)i);
	}
}

/* A value file of id 5 the card lacks: created with the source's settings, then its first write
 * (a CREDIT) is refused.
 */
#define WR_CREATE5(...)                                                                            \
	{C(0x90, 0xCC, 0x00, 0x00, 0x11, 0x05, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00, 0x00, 0xE8,       \
	   0x03, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00),                                  \
	 R(__VA_ARGS__)}
#define WR_CREDIT5                                                                                 \
	{C(0x90, 0x0C, 0x00, 0x00, 0x05, 0x05, 0x05, 0x00, 0x00, 0x00, 0x00), R(0x91, 0x9D)}

/* Fails if a refused CREATE (91 9D) does not name the file with `at` still -1, or a created file
 * whose DELETE is refused too is reported as cleaned up.
 */
ZTEST(nfcs_desfire, test_write_create_and_delete_refusals_are_reported)
{
	const struct xchg create[] = {PICC_WRITE, FILE_IDS_NONE, WR_CREATE5(0x91, 0x9D)};
	const struct xchg del[] = {PICC_WRITE, FILE_IDS_NONE, WR_CREATE5(0x91, 0x00), WR_CREDIT5,
				   {C(0x90, 0xDF, 0x00, 0x00, 0x01, 0x05, 0x00), R(0x91, 0x9D)}};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.id = 0x05U;
	W_FILE_SRC.type = MF_DESFIRE_FILE_VALUE;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.data_len = 4U;
	W_FILE_SRC.hi_limit = 1000;
	W_FILE_SRC.limited_credit = 5;
	(void)memset(W_FILE_SRC.data, 0, 4U);
	W_FILE_SRC.data[0] = 0x05U;
	zassert_equal(sc_write_keys(create, ARRAY_SIZE(create), NULL, 0U, NULL), -EACCES);
	sc_done(ARRAY_SIZE(create));
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
	zassert_equal(reader.w.detail, 0x05U);
	zassert_equal(reader.w.at, -1);
	zassert_equal(reader.w.done, 0U);
	zassert_equal(sc_write_keys(del, ARRAY_SIZE(del), NULL, 0U, NULL), -EACCES);
	sc_done(ARRAY_SIZE(del));
	zassert_equal(reader.w.at, 0x05);
	zassert_true(reader.w.cleanup_incomplete, "the file may be left behind");
}

/* Fails if a write refused part way (a 70 B file in two WRITE_DATA, the second 91 9D) does not
 * report LOCKED naming the file, with nothing done.
 */
ZTEST(nfcs_desfire, test_write_refused_part_way_names_its_file)
{
	uint8_t c0[5U + 7U + 59U + 1U] = {0x90, 0x3D, 0x00, 0x00, 7U + 59U, 0x01, 0, 0, 0, 59U};
	const uint8_t c1[] = {0x90, 0x3D, 0x00, 0x00, 0x12, 0x01, 0x3B, 0, 0, 0x0B, 0, 0,
			      0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x00};
	const struct xchg s[] = {PICC_WRITE, FILE_IDS_1,
				 RD_SET(0x01, 0x00, 0x00, 0xEE, 0xEE, 70U, 0x00, 0x00),
				 {.c = c0, .cn = sizeof(c0), R(0x91, 0x00)},
				 {.c = c1, .cn = sizeof(c1), R(0x91, 0x9D)}};

	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.size = 70U;
	W_FILE_SRC.data_len = 70U;
	for (size_t i = 0U; i < 70U; i++) {
		W_FILE_SRC.data[i] = (uint8_t)(i + 1U);
	}
	(void)memcpy(&c0[12], W_FILE_SRC.data, 59U);
	zassert_equal(sc_write_keys(s, ARRAY_SIZE(s), NULL, 0U, NULL), -EACCES);
	sc_done(ARRAY_SIZE(s));
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_LOCKED);
	zassert_equal(reader.w.at, 0x01);
	zassert_equal(reader.w.done, 0U);
}

/* Fails if the write keys are not checked before the first exchange: two write rights in one
 * application, another application's or key number's row, a missing row; an EV1 row of the
 * application opens its key 0 (the empty script then fails the first command, not the check).
 */
ZTEST(nfcs_desfire, test_write_keys_are_checked_before_the_first_exchange)
{
	static const struct mimc_desfire_key key_1 = {.aid = {0x01, 0x02, 0x03},
						      .key_no = 1U,
						      .type = MF_DESFIRE_KEY_EV1_2K3DES,
						      .len = MIMC_3DES_KEY};
	static const struct mimc_desfire_key other_app = {.aid = {0x04, 0x05, 0x06},
							  .type = MF_DESFIRE_KEY_EV1_3K3DES,
							  .len = MIMC_3K3DES_KEY};

	keyed_model(&model_b, 0x01U, 15U); /* write right: key 0 */
	zassert_not_equal(sc_write_keys(NULL, 0U, &key_2k, 1U, NULL), -EACCES);
	zassert_not_equal(sc_write_keys(NULL, 0U, &key_3k, 1U, NULL), -EACCES);
	zassert_equal(sc_write_keys(NULL, 0U, NULL, 0U, NULL), -EACCES);
	zassert_equal(sc_write_keys(NULL, 0U, &other_app, 1U, NULL), -EACCES);
	W_FILE_SRC.access_rights[0] = 0x0100U; /* write right: key 1 */
	zassert_not_equal(sc_write_keys(NULL, 0U, &key_1, 1U, NULL), -EACCES);
	zassert_equal(sc_write_keys(NULL, 0U, &key_2k, 1U, NULL), -EACCES);
	W_FILE_SRC.access_rights[0] = 0x0000U;
	model_b.app[0].file_count = 2U;
	model_b.app[0].file[1] = W_FILE_SRC;
	model_b.app[0].file[1].id = 0x02U;
	model_b.app[0].file[1].access_rights[0] = 0x0100U;
	zassert_equal(sc_write_keys(NULL, 0U, &ev2_key, 1U, NULL), -EACCES);
}

/* ---- the EV2 write with secure messaging the listener does not take ---- */

/* Fails if a MACed backup over the 51 B frame is written (-EFBIG), a write right naming key 1 does
 * not authenticate as key 1, or a bad response MAC to a MACed write is not -EBADMSG.
 */
ZTEST(nfcs_desfire, test_write_ev2_limits_key_numbers_and_bad_replies)
{
	static const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00};
	uint8_t c1_key1[8];
	uint8_t bad[10];
	struct xchg s[12];
	size_t n;
	const struct xchg over[] = {PICC_WRITE, K1_C1, K1_C2, FILE_IDS_1,
				    RD_SET(0x01, 0x01, 0x01, 0x00, 0x00, 0x37, 0x00, 0x00)};
	const struct xchg key1[] = {PICC_WRITE,
				    {.c = c1_key1, .cn = sizeof(c1_key1), .r = k1_p1_sw,
				     .rn = sizeof(k1_p1_sw)},
				    K1_C2, FILE_IDS_1,
				    RD_SET(0x01, 0x00, 0x00, 0x00, 0x01, 0x0F, 0x00, 0x00),
				    WRITE_15(0x01), READ_15(0x01, '!')};
	const struct xchg macd[] = {PICC_WRITE, K1_C1, K1_C2, FILE_IDS_1,
				    RD_SET(0x01, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x00, 0x00)};
	const struct mimc_desfire_key row1 = {.aid = {0x01, 0x02, 0x03},
					      .key_no = 1U,
					      .type = MIMC_DESFIRE_KEY_TYPE_AES,
					      .len = MIMC_EV2_KEY_LEN};

	k1_frames();
	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.type = MF_DESFIRE_FILE_BACKUP;
	W_FILE_SRC.size = 55U;
	W_FILE_SRC.data_len = 55U;
	W_FILE_SRC.comm = 0x01U;
	W_FILE_SRC.access_rights[0] = 0x0000U;
	zassert_equal(sc_write_keys(over, ARRAY_SIZE(over), &ev2_key, 1U, ev2_rnd_a), -EFBIG);
	sc_done(ARRAY_SIZE(over));
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_TOO_LARGE);
	zassert_equal(reader.w.detail, 0x01U);
	zassert_equal(reader.w.at, 0x01, "the file it was about to write");
	zassert_false(reader.w.cleanup_incomplete);

	(void)memcpy(c1_key1, k1_c1_b, sizeof(c1_key1));
	c1_key1[5] = 1U; /* the key number of AuthenticateEV2First */
	zassert_ok(load_fixture("desfire_ev1_sample", &model_b));
	W_FILE_SRC.access_rights[0] = 0x0100U;
	zassert_ok(sc_write_keys(key1, ARRAY_SIZE(key1), &row1, 1U, ev2_rnd_a));
	sc_done(ARRAY_SIZE(key1));
	zassert_true(reader.w.verified);

	keyed_model(&model_b, 0x01U, 15U);
	sec_reset();
	a2.ctr = 2U; /* the plain file ids and file settings before it */
	a2_sec_data(MF_DESFIRE_CMD_WRITE_DATA, hdr, sizeof(hdr), W_FILE_SRC.data, 15U, NULL, 0U,
		    false);
	(void)memcpy(bad, a2.r[0], sizeof(bad));
	bad[0] ^= 0x01U;
	(void)memcpy(s, macd, sizeof(macd));
	n = ARRAY_SIZE(macd);
	s[n++] = (struct xchg){.c = a2.c[0], .cn = a2.e[0].cn, .r = bad, .rn = sizeof(bad)};
	zassert_equal(sc_write_keys(s, n, &ev2_key, 1U, ev2_rnd_a), -EBADMSG);
	sc_done(n);
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_INTEGRITY);
	zassert_false(reader.session.valid);
}

/* Fails if a MACed value write, COMMIT and GET_VALUE do not use counters 2, 3, 4, or a wrong-type
 * file after a written value does not end with one MACed ABORT so that the value never commits.
 */
ZTEST(nfcs_desfire, test_write_ev2_value_commit_and_abort)
{
	static const uint8_t id = 0x01U;
	static const uint8_t val[4] = {0x11, 0x22, 0x33, 0x44};
	const struct xchg head[] = {PICC_WRITE, K1_C1, K1_C2};
	const struct xchg set_val[] = {
		RD_SET(0x01, 0x02, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0xE8, 0x03, 0, 0, 0x05, 0, 0, 0, 0x00)};
	struct xchg s[12];
	size_t n = ARRAY_SIZE(head);

	k1_frames();
	keyed_model(&model_b, 0x01U, 15U);
	W_FILE_SRC.type = MF_DESFIRE_FILE_VALUE;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.data_len = 4U;
	(void)memcpy(W_FILE_SRC.data, val, sizeof(val));
	sec_reset();
	a2.ctr = 2U;
	a2_sec_data(MF_DESFIRE_CMD_WRITE_VALUE, &id, 1U, val, sizeof(val), NULL, 0U, false);
	a2_sec(MF_DESFIRE_CMD_COMMIT, NULL, 0U, NULL, 0U, false);
	a2_sec(MF_DESFIRE_CMD_GET_VALUE, &id, 1U, val, sizeof(val), false);
	(void)memcpy(s, head, sizeof(head));
	s[n++] = (struct xchg)FILE_IDS_1;
	s[n++] = set_val[0];
	s[n++] = a2.e[0];
	s[n++] = a2.e[1];
	s[n++] = a2.e[2];
	zassert_ok(sc_write_keys(s, n, &ev2_key, 1U, ev2_rnd_a));
	sc_done(n);
	zassert_true(reader.w.verified);
	zassert_false(reader.w.cleanup_incomplete);

	/* file 2 is a standard file on the card: the run aborts and sends one MACed ABORT */
	n = ARRAY_SIZE(head);
	model_b.app[0].file_count = 2U;
	model_b.app[0].file[1] = W_FILE_SRC;
	model_b.app[0].file[1].id = 0x02U;
	sec_reset();
	a2.ctr = 2U;
	a2_sec_data(MF_DESFIRE_CMD_WRITE_VALUE, &id, 1U, val, sizeof(val), NULL, 0U, false);
	a2.ctr++; /* the plain settings of file 2 */
	a2_sec(MF_DESFIRE_CMD_ABORT, NULL, 0U, NULL, 0U, false);
	(void)memcpy(s, head, sizeof(head));
	s[n++] = (struct xchg)RD_IDS(0x01, 0x02);
	s[n++] = set_val[0];
	s[n++] = a2.e[0];
	s[n++] = (struct xchg)RD_SET(0x02, 0x00, 0x01, 0x00, 0x00, 0x0F, 0x00, 0x00);
	s[n++] = a2.e[1];
	zassert_equal(sc_write_keys(s, n, &ev2_key, 1U, ev2_rnd_a), -ENODEV);
	sc_done(n);
	zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH);
	zassert_equal(reader.w.detail, 0x02U);
	zassert_equal(reader.w.done, 1U);
	zassert_false(reader.w.cleanup_incomplete, "the ABORT ran");
}

/* ---- EV1 writes: a card that holds the scripted steps; the commands it expects and the answers it
 * gives are built by the EV1 codec, which test_ev1_cmd_build_fixed_kat pins to fixed bytes ---- */

static const uint8_t ev1_3k_rnda[16] = {0xF5, 0x68, 0x6F, 0x3A, 0x39, 0x1C, 0xD3, 0x8E,
					0xBD, 0x10, 0x77, 0x22, 0x81, 0x44, 0x5B, 0xF6};
static const uint8_t ev1_3k_p2[32] = {0xD0, 0x55, 0xBD, 0x5E, 0xA0, 0x1E, 0xBF, 0xC3, 0x02, 0x93, 0xD4,
				      0x8A, 0x54, 0xA0, 0x51, 0xB4, 0x0A, 0x66, 0x57, 0x7A, 0x38, 0x3C,
				      0x58, 0xED, 0x77, 0x5C, 0x51, 0xBC, 0x97, 0xD4, 0xFA, 0xBD};

/* One command: its communication mode (@c ccomm) and header and data, and the answer's (@c rcomm)
 * data. A read is a plain command whose answer is secured.
 */
struct ev1_step {
	uint8_t cmd;
	uint8_t ccomm;
	uint8_t rcomm;
	const uint8_t *hdr;
	size_t hl;
	const uint8_t *data;
	size_t dl;
	const uint8_t *rsp;
	size_t rl;
};

static struct {
	struct mf_desfire_ev1 s;
	const struct mimc_desfire_key *key;
	const struct ev1_step *st;
	const uint8_t *ver;
	size_t n;
	size_t i;
	uint32_t bad;
	uint8_t af;
	bool tamper; /* the last answer's first byte is flipped */
} evc;

static void evc_rnd_a(uint8_t out[MIMC_EV2_RND_LEN])
{
	if (evc.key->type == MF_DESFIRE_KEY_EV1_3K3DES) {
		(void)memcpy(out, ev1_3k_rnda, sizeof(ev1_3k_rnda));
	} else {
		w1_rnd_a(out);
	}
}

static int evc_xchg(void *ctx, struct nfcs_xfer *x)
{
	const bool k3 = evc.key->type == MF_DESFIRE_KEY_EV1_3K3DES;
	const uint8_t cmd = x->tx[1];
	const uint8_t *args = &x->tx[5];
	const size_t n = (x->tx_len > 6U) ? (x->tx_len - 6U) : 0U;
	const uint8_t *p2 = k3 ? ev1_3k_p2 : w1_p2;
	const size_t p2n = k3 ? sizeof(ev1_3k_p2) : sizeof(w1_p2);
	uint8_t b[80];
	size_t k = 0U;

	ARG_UNUSED(ctx);
	if (cmd == 0x60U) {
		evc.af = 2U;
		w1_reply(x, evc.ver, 7U, 0xAFU);
	} else if ((cmd == 0xAFU) && (evc.af == 2U)) {
		evc.af = 1U;
		w1_reply(x, &evc.ver[7], 7U, 0xAFU);
	} else if ((cmd == 0xAFU) && (evc.af == 1U)) {
		evc.af = 0U;
		w1_reply(x, &evc.ver[14], 14U, 0x00U);
	} else if ((cmd == 0x0AU) || (cmd == 0x1AU)) {
		evc.af = 3U;
		w1_reply(x, k3 ? ev1l_p1 : w1_p1, k3 ? sizeof(ev1l_p1) : sizeof(w1_p1), 0xAFU);
	} else if ((cmd == 0xAFU) && (evc.af == 3U)) {
		evc.af = 0U;
		evc.bad += ((n != p2n) || (memcmp(args, p2, p2n) != 0)) ? 1U : 0U;
		(void)mf_desfire_ev1_auth_begin(&evc.s, evc.key);
		(void)mf_desfire_ev1_session_start(&evc.s, k3 ? ev1_3k_rnda : w1_rnda,
						   k3 ? ev1_rndb : w1_rndb);
		w1_reply(x, k3 ? ev1l_final : w1_final, k3 ? sizeof(ev1l_final) : sizeof(w1_final),
			 0x00U);
	} else if (cmd == 0x5AU) {
		w1_reply(x, NULL, 0U, 0x00U);
	} else if (evc.i < evc.n) {
		const struct ev1_step *t = &evc.st[evc.i++];

		evc.bad += ((cmd != t->cmd) ||
			    (mf_desfire_ev1_cmd_build(&evc.s, cmd, t->ccomm, t->hdr, t->hl, t->data,
						      t->dl, b, sizeof(b), &k) != 0) ||
			    (k != n) || (memcmp(b, args, n) != 0))
				   ? 1U
				   : 0U;
		(void)mf_desfire_ev1_rsp_build(&evc.s, t->rcomm, t->rsp, t->rl, 0U, b, sizeof(b), &k);
		if (evc.tamper && (evc.i == evc.n)) {
			b[0] ^= 0x01U;
		}
		w1_reply(x, b, k, 0x00U);
	} else {
		evc.bad++;
		return -EIO;
	}
	return 0;
}

static void evc_setup(const struct mimc_desfire_key *k, const struct ev1_step *st, size_t n,
		      bool tamper)
{
	(void)memset(&evc, 0, sizeof(evc));
	evc.key = k;
	evc.st = st;
	evc.n = n;
	evc.tamper = tamper;
	evc.ver = model_b.version;
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = k;
	reader.key_count = 1U;
	reader.rnd_a_fill = evc_rnd_a;
}

static int evc_write(const struct mimc_desfire_key *k, const struct ev1_step *st, size_t n,
		     bool tamper)
{
	const struct mimc_nfcs_io io = {.xchg = evc_xchg, .max_xfer = 261U};

	evc_setup(k, st, n, tamper);
	return mf_desfire_nfcs_write(&io, &reader, &model_b, &model_b.iso14443_4a.iso14443_3a);
}

static void evc_ok(size_t n)
{
	zassert_equal(evc.bad, 0U, "a command differs from the codec's");
	zassert_equal(evc.i, n);
	zassert_true(reader.w.verified);
	zassert_equal(reader.w.done, 1U);
	zassert_false(reader.ev1.valid, "keys wiped at the end");
}

/* A 15 B standard file on key @p k in mode @p comm, written and read back. @p mode: 0 whole, 1 the
 * answer to the write has a flipped byte, 2 the read-back differs.
 */
static void ev1_standard(const struct mimc_desfire_key *k, uint8_t comm, int mode)
{
	static const uint8_t ids[1] = {0x01};
	const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00};
	const uint8_t fset[7] = {0x00, comm, 0x00, 0x00, 0x0F, 0x00, 0x00};
	uint8_t other[15];
	struct ev1_step st[4];

	keyed_model(&model_b, comm, 15U);
	(void)memcpy(other, W_FILE_SRC.data, sizeof(other));
	other[0] ^= 0x01U;
	st[0] = (struct ev1_step){.cmd = 0x6F, .rsp = ids, .rl = 1U};
	st[1] = (struct ev1_step){.cmd = 0xF5, .hdr = ids, .hl = 1U, .rsp = fset, .rl = sizeof(fset)};
	st[2] = (struct ev1_step){.cmd = 0x3D, .ccomm = comm, .rcomm = comm, .hdr = hdr, .hl = 7U,
				  .data = W_FILE_SRC.data, .dl = 15U};
	st[3] = (struct ev1_step){.cmd = 0xBD, .rcomm = comm, .hdr = hdr, .hl = 7U,
				  .rsp = (mode == 2) ? other : W_FILE_SRC.data, .rl = 15U};
	if (mode == 0) {
		zassert_ok(evc_write(k, st, 4U, false));
		evc_ok(4U);
	} else if (mode == 1) {
		zassert_equal(evc_write(k, st, 3U, true), -EBADMSG);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_INTEGRITY);
		zassert_false(reader.ev1.valid, "keys wiped at the end");
		zassert_equal(reader.w.done, 0U);
	} else {
		zassert_equal(evc_write(k, st, 4U, false), -EIO);
		zassert_equal(reader.w.reason, (uint8_t)MIMC_WRITE_R_VERIFY);
		zassert_equal(reader.w.at, 0x01);
		zassert_equal(reader.w.done, 1U);
	}
	zassert_equal(evc.bad, 0U, "a command differs from the codec's");
}

/* Fails if the EV1 write (2K3DES Full, 3K3DES MACed and Full) is not the codec's command in the
 * file's mode, its answer not opened, the read-back not chained into the IV, or keys not wiped; a
 * bad answer MAC is INTEGRITY, a read-back that differs VERIFY naming the file.
 */
ZTEST(nfcs_desfire, test_write_ev1_standard_files_in_every_mode)
{
	ev1_standard(&key_2k, 0x03U, 0);
	ev1_standard(&key_3k, 0x01U, 0);
	ev1_standard(&key_3k, 0x03U, 0);
}

ZTEST(nfcs_desfire, test_write_ev1_bad_answer_and_read_back_mismatch)
{
	ev1_standard(&key_2k, 0x01U, 1);
	ev1_standard(&key_2k, 0x01U, 2);
}

/* Fails if the EV1 value (2K3DES), record (2K3DES) and backup (3K3DES) forms with COMMIT are not
 * the codec's commands.
 */
ZTEST(nfcs_desfire, test_write_ev1_value_record_and_backup_files_are_committed)
{
	static const uint8_t ids[1] = {0x01};
	static const uint8_t val[4] = {0x11, 0x22, 0x33, 0x44};
	static const uint8_t rec[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
	static const uint8_t h1[1] = {0x01};
	static const uint8_t hw[7] = {0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
	static const uint8_t hr[7] = {0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00};
	static const uint8_t hb[7] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00};
	static const uint8_t fval[17] = {0x02, 0x01, 0, 0, 0, 0, 0, 0, 0xE8, 0x03, 0, 0, 0, 0, 0, 0, 0};
	static const uint8_t frec[13] = {0x03, 0x01, 0, 0, 0x04, 0, 0, 0x04, 0, 0, 0, 0, 0};
	static const uint8_t fbak[7] = {0x01, 0x01, 0, 0, 0x0F, 0, 0};
	const struct ev1_step value[] = {
		{.cmd = 0x6F, .rsp = ids, .rl = 1U},
		{.cmd = 0xF5, .hdr = ids, .hl = 1U, .rsp = fval, .rl = sizeof(fval)},
		{.cmd = 0x0C, .ccomm = 1U, .rcomm = 1U, .hdr = h1, .hl = 1U, .data = val, .dl = 4U},
		{.cmd = 0xC7, .ccomm = 1U, .rcomm = 1U},
		{.cmd = 0x6C, .rcomm = 1U, .hdr = h1, .hl = 1U, .rsp = val, .rl = 4U}};
	const struct ev1_step records[] = {
		{.cmd = 0x6F, .rsp = ids, .rl = 1U},
		{.cmd = 0xF5, .hdr = ids, .hl = 1U, .rsp = frec, .rl = sizeof(frec)},
		{.cmd = 0x3B, .ccomm = 1U, .rcomm = 1U, .hdr = hw, .hl = 7U, .data = rec, .dl = 4U},
		{.cmd = 0x3B, .ccomm = 1U, .rcomm = 1U, .hdr = hw, .hl = 7U, .data = &rec[4], .dl = 4U},
		{.cmd = 0xC7, .ccomm = 1U, .rcomm = 1U},
		{.cmd = 0xBB, .rcomm = 1U, .hdr = hr, .hl = 7U, .rsp = rec, .rl = sizeof(rec)}};
	struct ev1_step backup[5] = {
		{.cmd = 0x6F, .rsp = ids, .rl = 1U},
		{.cmd = 0xF5, .hdr = ids, .hl = 1U, .rsp = fbak, .rl = sizeof(fbak)},
		{.cmd = 0x3D, .ccomm = 1U, .rcomm = 1U, .hdr = hb, .hl = 7U},
		{.cmd = 0xC7, .ccomm = 1U, .rcomm = 1U},
		{.cmd = 0xBD, .rcomm = 1U, .hdr = hb, .hl = 7U}};

	keyed_model(&model_b, 0x01U, 4U);
	W_FILE_SRC.type = MF_DESFIRE_FILE_VALUE;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.hi_limit = 1000;
	(void)memcpy(W_FILE_SRC.data, val, sizeof(val));
	zassert_ok(evc_write(&key_2k, value, ARRAY_SIZE(value), false));
	evc_ok(ARRAY_SIZE(value));

	keyed_model(&model_b, 0x01U, 4U);
	W_FILE_SRC.type = MF_DESFIRE_FILE_LINEAR_REC;
	W_FILE_SRC.size = 0U;
	W_FILE_SRC.rec_size = 4U;
	W_FILE_SRC.rec_max = 4U;
	W_FILE_SRC.rec_cur = 2U;
	W_FILE_SRC.data_len = sizeof(rec);
	(void)memcpy(W_FILE_SRC.data, rec, sizeof(rec));
	zassert_ok(evc_write(&key_2k, records, ARRAY_SIZE(records), false));
	evc_ok(ARRAY_SIZE(records));

	keyed_model(&model_b, 0x01U, 15U);
	W_FILE_SRC.type = MF_DESFIRE_FILE_BACKUP;
	backup[2].data = W_FILE_SRC.data;
	backup[2].dl = 15U;
	backup[4].rsp = W_FILE_SRC.data;
	backup[4].rl = 15U;
	zassert_ok(evc_write(&key_3k, backup, ARRAY_SIZE(backup), false));
	evc_ok(ARRAY_SIZE(backup));
	zassert_false(reader.w.cleanup_incomplete);
}

/* Fails if the 3K3DES CHANGE_KEY of the PICC key is not one 0xC4 frame, enciphered with the
 * session IV, with the key type in the key number byte, or its answer's CMAC is not verified.
 */
ZTEST(nfcs_desfire, test_admin_change_key_ev1_3k3des)
{
	static const uint8_t ks[2] = {0x0B, 0x01};
	static const uint8_t kv[1] = {0x00};
	static const uint8_t c4_keyno[1] = {0x40};
	static const struct mimc_desfire_key picc_3k = {.type = MF_DESFIRE_KEY_EV1_3K3DES,
							.len = MIMC_3K3DES_KEY};
	struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY,
						 .new_key_type = MIMC_DESFIRE_KEY_TYPE_3K3DES,
						 .new_key_len = 24U};
	const struct mimc_nfcs_io io = {.xchg = evc_xchg, .max_xfer = 261U};
	const struct ev1_step st[3] = {
		{.cmd = 0x45, .rsp = ks, .rl = sizeof(ks)},
		{.cmd = 0x64, .hdr = kv, .hl = 1U, .rsp = kv, .rl = 1U},
		{.cmd = MF_DESFIRE_CMD_CHANGE_KEY, .ccomm = 3U, .rcomm = 1U, .hdr = c4_keyno, .hl = 1U,
		 .data = req.new_key, .dl = 24U}};

	for (size_t i = 0U; i < req.new_key_len; i++) {
		req.new_key[i] = (uint8_t)(0x10U + (2U * i));
	}
	zassert_ok(load_fixture("desfire_ev1_sample", &ADM));
	evc_setup(&picc_3k, st, ARRAY_SIZE(st), false);
	evc.ver = ADM.version;
	zassert_ok(mf_desfire_nfcs_admin(&io, &reader, &ADM, &req, ADM_UID, ADM_UIDN, ADM_CARD,
					 &arep));
	zassert_equal(evc.bad, 0U, "a command differs from the codec's");
	zassert_equal(evc.i, ARRAY_SIZE(st));
	zassert_true(arep.done);
	zassert_true(arep.session_ended);
	zassert_false(reader.ev1.valid, "CHANGE_KEY ends the EV1 session");
}

/* ---- the EV1 codec: no radio ---- */

static const uint8_t ev1_text[15] = {'H', 'E', 'L', 'L', 'O', ' ', 'D', 'E',
				     'S', 'F', 'I', 'R', 'E', '!', '!'};

/* Fails if the EV1 command codec drifts from frames computed outside this code base (OpenSSL 3DES
 * CBC and CMAC, a reflected CRC32): WRITE_DATA of file 1, 15 B, zero IV, on the D40 2K3DES session
 * (MACed) and on the Elmue 3K3DES session (MACed, Full).
 */
ZTEST(nfcs_desfire_model, test_ev1_cmd_build_fixed_kat)
{
	static const uint8_t exp_2k[26] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x48, 0x45,
					   0x4C, 0x4C, 0x4F, 0x20, 0x44, 0x45, 0x53, 0x46, 0x49,
					   0x52, 0x45, 0x21, 0x21, 0x4C, 0x64, 0x43, 0x2F};
	static const uint8_t exp_3k_mac[30] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x48, 0x45,
					       0x4C, 0x4C, 0x4F, 0x20, 0x44, 0x45, 0x53, 0x46, 0x49,
					       0x52, 0x45, 0x21, 0x21, 0xAC, 0xF8, 0x49, 0x65, 0xF5,
					       0x17, 0x9F, 0x7E};
	static const uint8_t exp_3k_full[31] = {0x01, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0xE6, 0x81,
						0x02, 0x64, 0x64, 0x72, 0x2E, 0x68, 0x26, 0x3F, 0x47,
						0x68, 0x44, 0x21, 0x12, 0x33, 0x0A, 0x8A, 0x8F, 0xA8,
						0x59, 0x60, 0xD9, 0x90};
	const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, sizeof(ev1_text), 0x00, 0x00};
	struct mf_desfire_ev1 s;
	uint8_t out[48];
	size_t n = 0U;

	zassert_ok(mf_desfire_ev1_auth_begin(&s, &key_2k));
	zassert_ok(mf_desfire_ev1_session_start(&s, w1_rnda, w1_rndb));
	zassert_ok(mf_desfire_ev1_cmd_build(&s, 0x3DU, 1U, hdr, sizeof(hdr), ev1_text,
					    sizeof(ev1_text), out, sizeof(out), &n));
	zassert_equal(n, sizeof(exp_2k));
	zassert_mem_equal(out, exp_2k, sizeof(exp_2k));
	zassert_ok(mf_desfire_ev1_auth_begin(&s, &key_3k));
	zassert_ok(mf_desfire_ev1_session_start(&s, ev1_3k_rnda, ev1_rndb));
	zassert_ok(mf_desfire_ev1_cmd_build(&s, 0x3DU, 1U, hdr, sizeof(hdr), ev1_text,
					    sizeof(ev1_text), out, sizeof(out), &n));
	zassert_equal(n, sizeof(exp_3k_mac));
	zassert_mem_equal(out, exp_3k_mac, sizeof(exp_3k_mac));
	zassert_ok(mf_desfire_ev1_auth_begin(&s, &key_3k));
	zassert_ok(mf_desfire_ev1_session_start(&s, ev1_3k_rnda, ev1_rndb));
	zassert_ok(mf_desfire_ev1_cmd_build(&s, 0x3DU, 3U, hdr, sizeof(hdr), ev1_text,
					    sizeof(ev1_text), out, sizeof(out), &n));
	zassert_equal(n, sizeof(exp_3k_full));
	zassert_mem_equal(out, exp_3k_full, sizeof(exp_3k_full));
}

/* Fails if a cap below the header is written to, in any communication mode. */
ZTEST(nfcs_desfire_model, test_ev1_cmd_build_cap_below_header)
{
	static const uint8_t comms[3] = {0U, 1U, 3U};
	const uint8_t hdr[7] = {0x01, 0x00, 0x00, 0x00, sizeof(ev1_text), 0x00, 0x00};
	struct mf_desfire_ev1 s;
	uint8_t out[8];

	for (size_t i = 0U; i < ARRAY_SIZE(comms); i++) {
		size_t n = 0x55U;

		(void)memset(out, 0xAA, sizeof(out));
		zassert_ok(mf_desfire_ev1_auth_begin(&s, &key_2k));
		zassert_ok(mf_desfire_ev1_session_start(&s, w1_rnda, w1_rndb));
		zassert_equal(mf_desfire_ev1_cmd_build(&s, 0x3DU, comms[i], hdr, sizeof(hdr),
						       ev1_text, sizeof(ev1_text), out, 3U, &n),
			      -EMSGSIZE);
		zassert_equal(n, 0x55U, "out_len written on refusal");
		for (size_t j = 0U; j < sizeof(out); j++) {
			zassert_equal(out[j], 0xAAU, "out written on refusal");
		}
	}
}

/* Fails if an EV1 enciphered reply padded 0x80 then zeros (D40 and EV1 cards) is not opened. */
ZTEST(nfcs_desfire_model, test_ev1_crc_scan_accepts_80_padding)
{
	static const uint8_t data[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
	struct mf_desfire_ev1 s;
	uint8_t plain[16] = {0};
	uint8_t cipher[16];
	uint8_t out[8];
	size_t got = 0U;
	uint32_t crc;

	zassert_ok(mf_desfire_ev1_auth_begin(&s, &key_3k));
	zassert_ok(mf_desfire_ev1_session_start(&s, ev1_3k_rnda, ev1_rndb));
	(void)memcpy(plain, data, sizeof(data));
	crc = mimc_crc32(plain, 6U); /* data || SW2 (0) */
	for (size_t i = 0U; i < 4U; i++) {
		plain[6U + i] = (uint8_t)(crc >> (8U * i));
	}
	plain[10] = 0x80U;
	zassert_ok(mimc_3k3des_cbc_encrypt(s.key, (const uint8_t[8]){0}, plain, cipher,
					   sizeof(cipher)));
	zassert_ok(mf_desfire_ev1_rsp_open(&s, 3U, cipher, sizeof(cipher), 0x00U, out, sizeof(out),
					   &got));
	zassert_equal(got, sizeof(data));
	zassert_mem_equal(out, data, sizeof(data));
}

ZTEST_SUITE(nfcs_desfire, NULL, card_suite_setup, NULL, NULL, NULL);

/* ---- the administration as a session of the runner (scenario session: nfc-radio0 is the
 * emulated ST25R3916B) ----
 */

#if SESSION_SCENARIO

static struct {
	struct k_sem done;
	uint32_t events;
	struct mimc_desfire_admin_event ev;
	bool creds_zero; /* the session's copy of the keys and the request, in the callback */
} ses;

/* The card on the antenna: answers the scripted exchanges in order, anything else is counted. */
static struct {
	const struct xchg *s;
	size_t n;
	size_t next;
	uint32_t errors;
} script;

static enum mimc_step admin_cb(const struct mimc_desfire_admin_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	ses.creds_zero = mimc_nfcs_test_creds_zero(); /* the runner's thread, before anything else */
	ses.ev = *ev;
	ses.events++;
	k_sem_give(&ses.done);
	return MIMC_STEP_STOP;
}

static enum mimc_step script_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	if (ev->type == MIMC_EMUL_EV_RX) {
		const struct xchg *x = &script.s[script.next];

		if ((script.next < script.n) && (mimc_buf_size_bytes(ev->rx) == x->cn) &&
		    (memcmp(mimc_buf_cdata(ev->rx), x->c, x->cn) == 0)) {
			if (x->r != NULL) {
				(void)mimc_buf_set(host.iso->capture, x->r, x->rn);
			}
			script.next++;
		} else {
			script.errors++;
		}
	}
	return MIMC_STEP_CONTINUE;
}

static const struct device *session_radio(void)
{
	return mimc_radio_get(0);
}

/* The saved card @p ADM on the antenna as a card that answers @p e, @p n exchanges. */
static void place_script_card(const struct xchg *e, size_t n)
{
	script.s = e;
	script.n = n;
	script.next = 0U;
	script.errors = 0U;
	nfcs_card_host_init(&host, &ADM.iso14443_4a, true, &test_listener.iso.iso, script_cb, NULL);
	zassert_ok(nfcs_card_model_place(session_radio(), &host.card));
}

/* The typed confirmation of @p r: its operation, application, file and key number, and the saved
 * card's UID.
 */
static struct mimc_desfire_admin_confirm confirm_of(const struct mimc_desfire_admin_request *r)
{
	struct mimc_desfire_admin_confirm c = {.accepted = true,
					       .uid_len = ADM_UIDN,
					       .op = r->op,
					       .file_id = r->file_id,
					       .key_no = r->key_no};

	(void)memcpy(c.uid, ADM_UID, ADM_UIDN);
	(void)memcpy(c.aid, r->aid, sizeof(c.aid));
	return c;
}

/* What a start needs, one by one, so that a refusal names its cause. */
static void assert_startable(const struct mimc_auth *auth,
			     const struct mimc_desfire_admin_request *req,
			     const struct mimc_desfire_admin_confirm *confirm)
{
	zassert_true(device_is_ready(session_radio()), "the emulated radio is not ready");
	zassert_ok(mimc_desfire_admin_check(&ADM, auth, req, confirm), "the request is refused");
	zassert_true(mimc_protocol_supported(session_radio(), MIMC_PROTOCOL_MF_DESFIRE,
					     MIMC_ROLE_POLL),
		     "the radio does not poll DESFire");
}

static void session_before(void *f)
{
	ARG_UNUSED(f);
	k_sem_init(&ses.done, 0, 1);
	ses.events = 0U;
	script.n = 0U;
}

static void session_after(void *f)
{
	ARG_UNUSED(f);
	mimc_nfcs_desfire_admin_test_rnd_a(NULL);
	(void)nfcs_card_model_remove(session_radio());
}

/* Fails if mimc_desfire_admin_start() on a stack radio does not run the administration:
 * FORMAT must authenticate the PICC key 0, compare the saved card, send one MACed 0xFC and
 * deliver one SUCCESS with the card's acknowledgement, and the poll claim must be taken (a
 * second start is -EBUSY) and given back by the stop.
 */
ZTEST(nfcs_desfire_session, test_format_runs_on_the_stack_radio)
{
	static const uint8_t ks[] = A2_KS_PICC;
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	const struct mimc_auth auth = {.desfire_keys = &adm_picc_key, .desfire_key_count = 1U};
	struct mimc_desfire_admin_confirm confirm;
	int started;

	zassert_ok(load_fixture("desfire_2app", &ADM));
	confirm = confirm_of(&req); /* the typed UID is the saved card's */
	a2_begin(ADM.version);
	a2_auth();
	a2_preflight(ks, NULL, 0U, 0U);
	a2_sec(MF_DESFIRE_CMD_FORMAT, NULL, 0U, NULL, 0U, false);
	place_script_card(a2.e, a2.n);
	mimc_nfcs_desfire_admin_test_rnd_a(ev2_rnd_a);
	assert_startable(&auth, &req, &confirm);
	started = mimc_desfire_admin_start(session_radio(), &ADM, &auth, &req, &confirm, 3U,
					   admin_cb, NULL);
	zassert_ok(started, "start: %d", started);
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, &auth, &req, &confirm, 3U,
					       admin_cb, NULL),
		      -EBUSY);
	zassert_ok(k_sem_take(&ses.done, K_SECONDS(120)), "no event");
	zassert_equal(ses.ev.type, MIMC_DESFIRE_ADMIN_EV_SUCCESS, "%d", ses.ev.err);
	zassert_ok(ses.ev.err);
	zassert_true(ses.ev.report.sent);
	zassert_true(ses.ev.report.done);
	zassert_true(ses.ev.report.session_ended);
	zassert_equal(ses.ev.report.op, (uint8_t)MIMC_DESFIRE_ADMIN_OP_FORMAT);
	zassert_equal(script.errors, 0U, "a command the script did not expect");
	zassert_equal(script.next, script.n, "the card saw %u of %u exchanges",
		      (unsigned int)script.next, (unsigned int)script.n);
	zassert_ok(mimc_desfire_admin_stop(session_radio()));
	zassert_equal(ses.events, 1U, "exactly one event");
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
	zassert_true(ses.creds_zero, "the keys or the request were left when the event was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "the keys or the request were left after the stop");
}

/* Fails if a request the pre-flight refuses claims the radio, starts a runner or delivers an
 * event: the refusals are the errors of the public header, with the poll role still free.
 */
ZTEST(nfcs_desfire_session, test_refused_request_starts_nothing)
{
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	struct mimc_desfire_admin_confirm confirm = confirm_of(&req);
	const struct mimc_auth auth = {.desfire_keys = &adm_picc_key, .desfire_key_count = 1U};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, NULL, &req, &confirm, 3U,
					       admin_cb, NULL),
		      -EACCES, "no saved key");
	confirm.accepted = false;
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, &auth, &req, &confirm, 3U,
					       admin_cb, NULL),
		      -EPERM, "unconfirmed");
	confirm = confirm_of(&req);
	ADM.files_skipped = 1U;
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, &auth, &req, &confirm, 3U,
					       admin_cb, NULL),
		      -ENODATA, "a partial saved card");
	ADM.files_skipped = 0U;
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
	zassert_equal(ses.events, 0U);
	zassert_true(mimc_nfcs_test_creds_zero(), "a refused request copied the keys or itself");
	zassert_ok(mimc_desfire_admin_stop(session_radio()));
}

/* Fails if the stop does not end a session whose card is mid-command: one ABORTED with nothing
 * sent, no event after the stop returns, and the poll claim free again.
 */
ZTEST(nfcs_desfire_session, test_stop_in_the_middle_aborts)
{
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	const struct mimc_auth auth = {.desfire_keys = &adm_picc_key, .desfire_key_count = 1U};
	struct mimc_desfire_admin_confirm confirm;
	int started;

	zassert_ok(load_fixture("desfire_2app", &ADM));
	confirm = confirm_of(&req);
	/* The card takes the first command (GET_VERSION) and never answers. */
	place_script_card((const struct xchg[]){{C(0x90, 0x60, 0x00, 0x00, 0x00), .r = NULL}}, 1U);
	assert_startable(&auth, &req, &confirm);
	started = mimc_desfire_admin_start(session_radio(), &ADM, &auth, &req, &confirm, 3U,
					   admin_cb, NULL);
	zassert_ok(started, "start: %d", started);
	for (uint32_t i = 0U; (i < 6000U) && (script.next == 0U); i++) {
		k_msleep(10);
	}
	zassert_true(script.next > 0U, "the card never saw the first command");
	zassert_false(mimc_nfcs_test_creds_zero(), "the keys and the request are not held");
	zassert_ok(mimc_desfire_admin_stop(session_radio()));
	zassert_true(ses.creds_zero, "the keys or the request were left when ABORTED was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "the keys or the request were left after the stop");
	zassert_equal(ses.events, 1U, "exactly one event");
	zassert_equal(ses.ev.type, MIMC_DESFIRE_ADMIN_EV_ABORTED);
	zassert_false(ses.ev.report.sent);
	zassert_false(ses.ev.report.done);
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
	zassert_ok(mimc_desfire_admin_stop(session_radio()), "a second stop is a no-op");
}

/* Fails if an administration session with no card never ends: it must end FAILED -ETIMEDOUT with
 * CARD_LOST, nothing sent, one event (a radio with no card waited for the stop before).
 */
ZTEST(nfcs_desfire_session, test_admin_no_card_max_resets_card_lost)
{
	const struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT};
	const struct mimc_auth auth = {.desfire_keys = &adm_picc_key, .desfire_key_count = 1U};
	struct mimc_desfire_admin_confirm confirm;

	zassert_ok(load_fixture("desfire_2app", &ADM));
	confirm = confirm_of(&req);
	zassert_ok(mimc_desfire_admin_start(session_radio(), &ADM, &auth, &req, &confirm, 2U,
					    admin_cb, NULL));
	zassert_ok(k_sem_take(&ses.done, K_SECONDS(60)), "no event: a session with no card");
	zassert_ok(mimc_desfire_admin_stop(session_radio()));
	zassert_equal(ses.events, 1U, "exactly one event");
	zassert_equal(ses.ev.type, MIMC_DESFIRE_ADMIN_EV_FAILED);
	zassert_equal(ses.ev.err, -ETIMEDOUT);
	zassert_equal(ses.ev.report.reason, (uint8_t)MIMC_DESFIRE_ADMIN_R_CARD_LOST);
	zassert_false(ses.ev.report.sent);
}

static struct {
	struct k_sem done;
	uint32_t events;
	struct mimc_writer_event ev;
} wsess;

static enum mimc_step writer_cb(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	wsess.ev = *ev;
	wsess.events++;
	k_sem_give(&wsess.done);
	return MIMC_STEP_STOP;
}

/* Fails if a DESFire write with no card does not deliver one WRITE_FAILED report with the FILE
 * unit, the source's file range and CARD_LOST.
 */
ZTEST(nfcs_desfire_session, test_writer_desfire_no_card_report)
{
	static struct mimc_card wsrc;
	struct mf_desfire_data *d = &wsrc.data.mf_desfire;
	const uint16_t files = 2U; /* the two writable files below, free to write: no key needed */

	mimc_card_reset(&wsrc);
	wsrc.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	d->app_count = 1U;
	d->apps_total = 1U; /* the card listed one application: a whole read */
	d->app[0].id[0] = 0x01U;
	d->app[0].id[1] = 0x02U;
	d->app[0].id[2] = 0x03U;
	d->app[0].file_count = 2U;
	d->app[0].file[0].id = 0x01U;
	d->app[0].file[0].type = MF_DESFIRE_FILE_STANDARD;
	d->app[0].file[0].access_rights_len = 1U;
	d->app[0].file[0].access_rights[0] = 0xEEEEU;
	d->app[0].file[0].size = 4U;
	d->app[0].file[0].data_len = 4U;
	d->app[0].file[1].id = 0x02U;
	d->app[0].file[1].type = MF_DESFIRE_FILE_VALUE;
	d->app[0].file[1].access_rights_len = 1U;
	d->app[0].file[1].access_rights[0] = 0xEEEEU;
	d->app[0].file[1].data_len = 4U;
	d->iso14443_4a.iso14443_3a.uid_len = 7U;
	(void)memset(d->iso14443_4a.iso14443_3a.uid, 0x22, sizeof(d->iso14443_4a.iso14443_3a.uid));
	(void)memset(&wsess, 0, sizeof(wsess));
	(void)k_sem_init(&wsess.done, 0, 1);
	zassert_ok(mimc_writer_start(session_radio(), &wsrc, NULL, 0U, 1U, writer_cb, NULL));
	zassert_ok(k_sem_take(&wsess.done, K_SECONDS(60)), "no event: a session with no card");
	zassert_ok(mimc_writer_stop(session_radio()));
	zassert_equal(wsess.events, 1U);
	zassert_equal(wsess.ev.type, MIMC_WRITER_EV_WRITE_FAILED);
	zassert_equal(wsess.ev.err, -ETIMEDOUT);
	zassert_equal(wsess.ev.report.protocol, MIMC_PROTOCOL_MF_DESFIRE);
	zassert_equal(wsess.ev.report.unit, (uint8_t)MIMC_WRITE_UNIT_FILE);
	zassert_equal(wsess.ev.report.reason, (uint8_t)MIMC_WRITE_R_CARD_LOST);
	zassert_equal(wsess.ev.report.first, 0U);
	zassert_equal(wsess.ev.report.last, files - 1U, "the source's file range");
	zassert_equal(wsess.ev.report.done, 0U);
	zassert_false(wsess.ev.report.verified);
}

/* ---- the writer session ---- */

static struct mimc_writer_event wr_ev;
static K_SEM_DEFINE(wr_done, 0, 1);

static enum mimc_step wr_cb(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	wr_ev = *ev;
	k_sem_give(&wr_done);
	return MIMC_STEP_STOP;
}

/* The commands a scripted DESFire card (a standard file with a free write right) is written with. */
static const struct xchg df_write_script[] = {
	{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x91, 0xAF)},
	{C(0x90, 0xAF, 0x00, 0x00, 0x00), R(0x04, 0x01, 0x01, 0x00, 0x18, 0x05, 0x01, 0x91, 0xAF)},
	{C(0x90, 0xAF, 0x00, 0x00, 0x00),
	 R(0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24, 0x91,
	   0x00)},
	{C(0x90, 0x5A, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x00), R(0x91, 0x00)},
	{C(0x90, 0x6F, 0x00, 0x00, 0x00), R(0x01, 0x91, 0x00)},
	{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x01, 0x00),
	 R(0x00, 0x00, 0xEE, 0xEE, 0x04, 0x00, 0x00, 0x91, 0x00)},
	{C(0x90, 0x3D, 0x00, 0x00, 0x0B, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x11, 0x22, 0x33,
	   0x44, 0x00),
	 R(0x91, 0x00)},
	{C(0x90, 0xBD, 0x00, 0x00, 0x07, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00),
	 R(0x11, 0x22, 0x33, 0x44, 0x91, 0x00)},
};

/* Fails if mimc_writer_start() with a DESFire source on a stack radio does not write the file: the
 * card sees the commands of the write and no other, and one WRITE_SUCCESS reports one file written
 * and verified, first and last 0, in the FILE unit.
 */
ZTEST(nfcs_desfire_session, test_writer_writes_a_file_and_reports_it)
{
	static struct mimc_card src;
	struct mf_desfire_data *d = &src.data.mf_desfire;
	struct mf_desfire_file *f;

	(void)memset(&src, 0, sizeof(src));
	src.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	d->app_count = 1U;
	d->apps_total = 1U; /* the card listed one application: a whole read */
	d->app[0].id[0] = 0x01U;
	d->app[0].id[1] = 0x02U;
	d->app[0].id[2] = 0x03U;
	d->app[0].file_count = 1U;
	f = &d->app[0].file[0];
	f->id = 0x01U;
	f->type = MF_DESFIRE_FILE_STANDARD;
	f->access_rights_len = 1U;
	f->access_rights[0] = 0xEEEEU;
	f->size = 4U;
	f->data_len = 4U;
	f->data[0] = 0x11U;
	f->data[1] = 0x22U;
	f->data[2] = 0x33U;
	f->data[3] = 0x44U;
	d->iso14443_4a.iso14443_3a.atqa[0] = 0x03U;
	d->iso14443_4a.iso14443_3a.atqa[1] = 0x44U;
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	d->iso14443_4a.iso14443_3a.uid_len = 7U;
	(void)memset(d->iso14443_4a.iso14443_3a.uid, 0x22, sizeof(d->iso14443_4a.iso14443_3a.uid));

	ADM = *d;
	place_script_card(df_write_script, ARRAY_SIZE(df_write_script));
	(void)memset(&wr_ev, 0, sizeof(wr_ev));
	k_sem_reset(&wr_done);
	zassert_ok(mimc_writer_start(session_radio(), &src, NULL, 0U, 1U, wr_cb, NULL));
	zassert_ok(k_sem_take(&wr_done, K_SECONDS(120)), "no event");
	zassert_ok(mimc_writer_stop(session_radio()));
	zassert_equal(script.errors, 0U, "a command the script did not expect");
	zassert_equal(script.next, script.n, "the card saw %u of %u exchanges",
		      (unsigned int)script.next, (unsigned int)script.n);
	zassert_equal(wr_ev.type, MIMC_WRITER_EV_WRITE_SUCCESS, "err %d", wr_ev.err);
	zassert_equal(wr_ev.report.unit, (uint8_t)MIMC_WRITE_UNIT_FILE);
	zassert_equal(wr_ev.report.done, 1U);
	zassert_true(wr_ev.report.verified);
	zassert_equal(wr_ev.report.first, 0U);
	zassert_equal(wr_ev.report.last, 0U);
}

/* ---- the refusals of the administration that need no card, through the public check and
 * start on the stack radio ---- */

static enum mimc_step refused_admin_cb(const struct mimc_desfire_admin_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	zassert_unreachable("a refused admin request must deliver no event");
	return MIMC_STEP_STOP;
}

static enum mimc_step held_detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_CONTINUE;
}

static struct mimc_desfire_admin_request format_request(void)
{
	const struct mimc_desfire_admin_request r = {.op = MIMC_DESFIRE_ADMIN_OP_FORMAT,
						     .aid = {0, 0, 0}};

	return r;
}

/* Fails if an unconfirmed request is accepted by the check or the start: -EPERM from both, before
 * any session, and the poll role is free.
 */
ZTEST(nfcs_desfire_session, test_unconfirmed_is_eperm_from_check_and_start)
{
	const struct mimc_desfire_admin_request req = format_request();
	struct mimc_desfire_admin_confirm confirm = confirm_of(&req);

	zassert_ok(load_fixture("desfire_2app", &ADM));
	confirm.accepted = false;
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EPERM);
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, NULL, &req, &confirm, 3U,
					       refused_admin_cb, NULL),
		      -EPERM);
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
	zassert_ok(mimc_desfire_admin_stop(session_radio()));
}

/* Fails if a confirmation for another operation is accepted (-EPERM), or one whose UID differs
 * from the saved card's in one byte (-ENODEV).
 */
ZTEST(nfcs_desfire_session, test_wrong_operation_is_eperm_and_wrong_uid_is_enodev)
{
	const struct mimc_desfire_admin_request req = format_request();
	struct mimc_desfire_admin_confirm confirm = confirm_of(&req);

	zassert_ok(load_fixture("desfire_2app", &ADM));
	confirm.op = MIMC_DESFIRE_ADMIN_OP_DELETE_APP;
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EPERM);
	confirm = confirm_of(&req);
	confirm.uid[3] ^= 0xFFU;
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -ENODEV);
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
}

/* Fails if a confirmation is accepted for another application, file or key number than the
 * request names: -EPERM from the check and the start, before any key or card is looked at, and the
 * poll role free. The number an operation does not use is not compared.
 */
ZTEST(nfcs_desfire_session, test_confirm_binds_the_application_file_and_key)
{
	struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_DELETE_FILE,
						 .aid = {0xA1, 0xB2, 0xC3},
						 .file_id = 0x01U};
	struct mimc_desfire_admin_confirm confirm = confirm_of(&req);

	zassert_ok(load_fixture("desfire_2app", &ADM));
	confirm.file_id = 0x02U;
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EPERM, "file");
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, NULL, &req, &confirm, 3U,
					       refused_admin_cb, NULL),
		      -EPERM);
	confirm = confirm_of(&req);
	confirm.aid[2] ^= 0x01U;
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EPERM, "application");
	confirm = confirm_of(&req);
	confirm.key_no = 3U; /* DELETE_FILE authenticates with key 0 whatever key_no says */
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EACCES);
	req.op = MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY;
	req.key_no = 1U;
	confirm = confirm_of(&req);
	confirm.key_no = 0U;
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EPERM, "key");
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
}

/* Fails if a request with no saved key is accepted: -EACCES from the check and from the start,
 * the poll role free.
 */
ZTEST(nfcs_desfire_session, test_no_saved_key_is_eacces_from_check_and_start)
{
	const struct mimc_desfire_admin_request req = format_request();
	const struct mimc_desfire_admin_confirm confirm = confirm_of(&req);

	zassert_ok(load_fixture("desfire_2app", &ADM));
	zassert_equal(mimc_desfire_admin_check(&ADM, NULL, &req, &confirm), -EACCES);
	zassert_equal(mimc_desfire_admin_start(session_radio(), &ADM, NULL, &req, &confirm, 3U,
					       refused_admin_cb, NULL),
		      -EACCES);
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
}

/* Fails if the check accepts a partial saved card (-ENODATA: its application count is more than it
 * holds), a file that is not on the card (-ENOENT), or an application key row for a PICC-level
 * operation (-EACCES), and refuses the PICC key row that is accepted.
 */
ZTEST(nfcs_desfire_session, test_partial_card_missing_target_and_key_row_of_another_level)
{
	struct mf_desfire_data partial;
	struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_DELETE_FILE,
						 .aid = {0xA1, 0xB2, 0xC3},
						 .file_id = 0x01U};
	struct mimc_desfire_admin_confirm confirm = confirm_of(&req);
	struct mimc_auth auth = {0};
	struct mimc_desfire_key key = {.aid = {0xA1, 0xB2, 0xC3},
				       .key_no = 0U,
				       .type = MIMC_DESFIRE_KEY_TYPE_AES,
				       .len = 16U};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	partial = ADM;
	auth.desfire_keys = &key;
	auth.desfire_key_count = 1U;
	partial.apps_total++;
	zassert_equal(mimc_desfire_admin_check(&partial, &auth, &req, &confirm), -ENODATA);
	req.file_id = 0x77U;
	confirm = confirm_of(&req);
	zassert_equal(mimc_desfire_admin_check(&ADM, &auth, &req, &confirm), -ENOENT);
	req.op = MIMC_DESFIRE_ADMIN_OP_DELETE_APP;
	req.aid[0] = 0x0A;
	req.aid[1] = 0x0B;
	req.aid[2] = 0x0C;
	confirm = confirm_of(&req);
	zassert_equal(mimc_desfire_admin_check(&ADM, &auth, &req, &confirm), -EACCES,
		      "the application key row is not the PICC key");
	key.aid[0] = 0U;
	key.aid[1] = 0U;
	key.aid[2] = 0U;
	zassert_ok(mimc_desfire_admin_check(&ADM, &auth, &req, &confirm));
}

/* Fails if a new key of a type the card cannot take (0x7F) is accepted (-ENOTSUP), or a 3K3DES key
 * whose version differs from its low bits (-EINVAL), and refuses the good one.
 */
ZTEST(nfcs_desfire_session, test_unsupported_key_type_and_version_mismatch)
{
	struct mimc_desfire_admin_request req = {.op = MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY,
						 .aid = {0, 0, 0},
						 .key_no = 0U,
						 .new_key_type = 0x7FU,
						 .new_key_len = 16U};
	const struct mimc_desfire_admin_confirm confirm = confirm_of(&req);
	struct mimc_auth auth = {0};
	struct mimc_desfire_key key = {.aid = {0, 0, 0},
				       .key_no = 0U,
				       .type = MIMC_DESFIRE_KEY_TYPE_AES,
				       .len = 16U};

	zassert_ok(load_fixture("desfire_2app", &ADM));
	auth.desfire_keys = &key;
	auth.desfire_key_count = 1U;
	zassert_equal(mimc_desfire_admin_check(&ADM, &auth, &req, &confirm), -ENOTSUP);
	req.new_key_type = MIMC_DESFIRE_KEY_TYPE_3K3DES;
	req.new_key_len = 24U;
	req.new_key_version = 1U; /* the test key's low bits say version 0 */
	zassert_equal(mimc_desfire_admin_check(&ADM, &auth, &req, &confirm), -EINVAL);
	req.new_key_version = 0U;
	zassert_ok(mimc_desfire_admin_check(&ADM, &auth, &req, &confirm));
}

/* Fails if the admin start reorders or drops a check: the code of each refusal is exact (a valid
 * request, so only the radio, the callback and the claim are in play), the claim held by a real
 * detection session.
 */
ZTEST(nfcs_desfire_session, test_start_errors_in_check_order)
{
	const struct mimc_desfire_admin_request req = format_request();
	const struct mimc_desfire_admin_confirm confirm = confirm_of(&req);
	struct mimc_auth auth = {0};
	struct mimc_desfire_key key = {.aid = {0, 0, 0},
				       .key_no = 0U,
				       .type = MIMC_DESFIRE_KEY_TYPE_AES,
				       .len = 16U};
	const struct device *radio = session_radio();
	const bool was = radio->state->initialized;

	zassert_ok(load_fixture("desfire_2app", &ADM));
	auth.desfire_keys = &key;
	auth.desfire_key_count = 1U;
	zassert_equal(mimc_desfire_admin_start(NULL, &ADM, &auth, &req, &confirm, 3U,
					       refused_admin_cb, NULL),
		      -EINVAL);
	zassert_equal(mimc_desfire_admin_start(radio, &ADM, &auth, &req, &confirm, 3U, NULL, NULL),
		      -EINVAL);
	radio->state->initialized = false;
	zassert_equal(mimc_desfire_admin_start(radio, &ADM, &auth, &req, &confirm, 3U,
					       refused_admin_cb, NULL),
		      -ENODEV);
	radio->state->initialized = was;
	zassert_ok(mimc_detect_start(radio, held_detect_cb, NULL));
	zassert_equal(mimc_desfire_admin_start(radio, &ADM, &auth, &req, &confirm, 3U,
					       refused_admin_cb, NULL),
		      -EBUSY);
	zassert_equal(mimc_desfire_admin_start(radio, &ADM, &auth, &req, &confirm, 3U, NULL, NULL),
		      -EINVAL);
	zassert_ok(mimc_detect_stop(radio));
	zassert_equal(mimc_l3_owner(MIMC_ROLE_POLL), MIMC_L3_OWNER_NONE);
}

ZTEST_SUITE(nfcs_desfire_session, NULL, NULL, session_before, session_after, NULL);

#endif /* the emulated ST25R3916B is nfc-radio0 */
