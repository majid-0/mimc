/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NTAG 424 DNA on the nfc-stack path (ntag424_nfcs.c) against mimc's NTAG 424 card
 * (ntag424_listener) as a card model on each of zephyr-nfc-stack's emulated readers
 * (tests/common/nfcs_card): plain, MACed and Full files with the AN12196 K1 handshake, a
 * wrong key, a keyed file without a key, and a card that stops answering.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include "nfcs_card.h"
#include "protocols/ntag424/ntag424_listener.h"
#include "protocols/ntag424/ntag424_nfcs.h"
#include "util/mimc_ev2.h"

static const uint8_t k1_rnda[16] = {0x13, 0xC5, 0xDB, 0x8A, 0x59, 0x30, 0x43, 0x9F,
				    0xC3, 0xDE, 0xF9, 0xA4, 0xC6, 0x75, 0x36, 0x0F};
static const uint8_t k1_rndb[16] = {0xB9, 0xE2, 0xFC, 0x78, 0x9B, 0x64, 0xBF, 0x23,
				    0x7C, 0xCC, 0xAA, 0x20, 0xEC, 0x7E, 0x6E, 0x48};
/* AN12196 K1: the all-zero key 0 */
static const struct mimc_desfire_key key0 = {
	.aid = {0, 0, 0}, .key_no = 0U, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = 16U};
static const struct mimc_desfire_key key_wrong = {.aid = {0, 0, 0},
						  .key_no = 0U,
						  .type = MIMC_DESFIRE_KEY_TYPE_AES,
						  .len = 16U,
						  .key = {0x01}};

/* The cryptographic random source, failing while csrand_fails is set. */
static bool csrand_fails;

int __real_z_impl_sys_csrand_get(void *dst, size_t len);
int __wrap_z_impl_sys_csrand_get(void *dst, size_t len);

int __wrap_z_impl_sys_csrand_get(void *dst, size_t len)
{
	return csrand_fails ? -EIO : __real_z_impl_sys_csrand_get(dst, len);
}

static struct ntag424_data card_model;
static struct ntag424_data read_model;
static struct ntag424_listener listener;
static struct mimc_emul_params card_params;
static struct ntag424_nfcs reader;
static struct nfcs_card_host host;

static void rnd_a_fill(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, k1_rnda, sizeof(k1_rnda));
}

static void rnd_b_fill(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, k1_rndb, sizeof(k1_rndb));
}

static enum mimc_step card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return ntag424_listener_step(&listener, ev);
}

static void fill_model(uint8_t comm, uint16_t size)
{
	static const struct iso14443_4a_data id = {
		.iso14443_3a = {.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
				.uid_len = 7U,
				.atqa = {0x44, 0x00},
				.sak = 0x20U},
		.ats = {0x05, 0x75, 0x77, 0x81, 0x02},
		.ats_len = 5U,
	};

	ntag424_reset(&card_model);
	card_model.iso14443_4a = id;
	card_model.has_version = true;
	(void)memcpy(card_model.version,
		     (const uint8_t[]){0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05, 0x04, 0x04, 0x02,
				       0x01, 0x01, 0x11, 0x05, 0x04, 0x04, 0x08, 0x30, 0x00, 0x11,
				       0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0x26},
		     NTAG424_VERSION_SIZE);
	(void)memcpy(card_model.uid, &card_model.version[14], NTAG424_UID_SIZE);
	card_model.uid_len = NTAG424_UID_SIZE;
	card_model.file_comm = comm;
	card_model.file_size = size;
	for (uint16_t i = 0U; i < size; i++) {
		card_model.file[i] = (uint8_t)(i * 5U + 1U);
	}
}

static int read_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return ntag424_nfcs_read(io, &reader, &read_model);
}

/* The card (authenticating with key 0) on @p rd, the nfc-stack read with @p keys. The card
 * runs ISO-DEP in the card model whatever @p level.
 */
static struct nfcs_card_result run_read(enum nfcs_card_reader rd,
					const struct mimc_desfire_key *keys, uint8_t n,
					uint8_t level, uint32_t fail_at)
{
	struct nfcs_card_result r;

	ARG_UNUSED(level);
	zassert_ok(ntag424_listener_begin_auth(&listener, &card_model, &key0, 1U, MIMC_LEVEL_APDU,
					       &card_params));
	listener.rnd_b_fill = rnd_b_fill;
	nfcs_card_host_init(&host, &card_model.iso14443_4a, true, &listener.iso.iso, card_cb, NULL);
	if (fail_at != 0U) {
		/* Exchange fail_at and all after it: no answer, the reader times out. */
		nfcs_card_model_fault(&host.card, NFCS_CARD_MODEL_FAULT_SILENT, fail_at - 1U, 0U);
	}
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = rnd_a_fill;
	ntag424_reset(&read_model);
	nfcs_card_run(rd, &host.card, read_fn, NULL, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	return r;
}

#define EACH_READER(rd) for (enum nfcs_card_reader rd = 0; rd < NFCS_CARD_READERS; rd++)

static void expect_whole_file(void)
{
	zassert_true(read_model.has_version);
	zassert_equal(read_model.uid_len, NTAG424_UID_SIZE);
	zassert_mem_equal(read_model.uid, card_model.uid, NTAG424_UID_SIZE);
	zassert_mem_equal(read_model.version, card_model.version, NTAG424_VERSION_SIZE);
	zassert_equal(read_model.file_comm, card_model.file_comm);
	zassert_equal(read_model.file_size, card_model.file_size, "%u",
		      (unsigned int)read_model.file_size);
	zassert_mem_equal(read_model.file, card_model.file, card_model.file_size);
}

ZTEST(nfcs_ntag424, test_plain_keyless)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x00U, 96U);
		r = run_read(rd, NULL, 0U, MIMC_LEVEL_APDU, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		expect_whole_file();
		zassert_false(reader.session.valid, "keys wiped at the end");
	}
}

ZTEST(nfcs_ntag424, test_mac_file_with_key0)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x01U, 120U); /* three MACed frames */
		r = run_read(rd, &key0, 1U, MIMC_LEVEL_APDU, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		expect_whole_file();
	}
}

ZTEST(nfcs_ntag424, test_full_file_with_key0)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x03U, 100U); /* three encrypted frames */
		r = run_read(rd, &key0, 1U, MIMC_LEVEL_FRAME, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		expect_whole_file();
	}
}

ZTEST(nfcs_ntag424, test_keyed_file_without_key_is_partial)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x03U, 64U);
		card_model.file_comm = 0x03U;
		r = run_read(rd, NULL, 0U, MIMC_LEVEL_APDU, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_true(read_model.has_version);
		zassert_equal(read_model.file_size, 0U, "a refused file is not kept");
	}
}

ZTEST(nfcs_ntag424, test_wrong_key_reads_keyless)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x00U, 32U);
		r = run_read(rd, &key_wrong, 1U, MIMC_LEVEL_APDU, 0U);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_false(reader.session.valid);
		expect_whole_file();
	}
}

ZTEST(nfcs_ntag424, test_silent_card_ends_the_read)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x01U, 64U);
		/* GET_VERSION is 3 frames: the 4th is the authentication */
		r = run_read(rd, &key0, 1U, MIMC_LEVEL_APDU, 4U);
		zassert_equal(r.ret, -ETIMEDOUT, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(r.commands, 4U, "nothing sent after the failure: %u",
			      (unsigned int)r.commands);
		zassert_false(reader.session.valid);
		zassert_equal(read_model.file_size, 0U);
	}
}

/* The reader draws RndA from the cryptographic random source: when it fails no authentication
 * is finished and the MACed file is not read.
 */
ZTEST(nfcs_ntag424, test_reader_rnd_a_from_csprng)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x01U, 32U);
		zassert_ok(ntag424_listener_begin_auth(&listener, &card_model, &key0, 1U,
						       MIMC_LEVEL_APDU, &card_params));
		listener.rnd_b_fill = rnd_b_fill;
		nfcs_card_host_init(&host, &card_model.iso14443_4a, true, &listener.iso.iso, card_cb,
				    NULL);
		(void)memset(&reader, 0, sizeof(reader));
		reader.keys = &key0;
		reader.key_count = 1U;
		ntag424_reset(&read_model);
		csrand_fails = true;
		nfcs_card_run(rd, &host.card, read_fn, NULL, &r);
		csrand_fails = false;
		zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_true(read_model.has_version);
		zassert_false(reader.session.valid);
		zassert_equal(read_model.file_size, 0U, "no session: the MACed file is refused");
	}
}

/* The card draws RndB and TI from the cryptographic random source: when it fails it refuses
 * the authentication and the MACed file is not read.
 */
ZTEST(nfcs_ntag424, test_card_rnd_b_from_csprng)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_model(0x01U, 32U);
		zassert_ok(ntag424_listener_begin_auth(&listener, &card_model, &key0, 1U,
						       MIMC_LEVEL_APDU, &card_params));
		nfcs_card_host_init(&host, &card_model.iso14443_4a, true, &listener.iso.iso, card_cb,
				    NULL);
		(void)memset(&reader, 0, sizeof(reader));
		reader.keys = &key0;
		reader.key_count = 1U;
		reader.rnd_a_fill = rnd_a_fill;
		ntag424_reset(&read_model);
		csrand_fails = true;
		nfcs_card_run(rd, &host.card, read_fn, NULL, &r);
		csrand_fails = false;
		zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_false(reader.session.valid);
		zassert_equal(read_model.file_size, 0U, "no session: the MACed file is refused");
	}
}

/* The model and the card logic of the tests are contexts of a bounded size. */
ZTEST(nfcs_ntag424, test_context_sizes)
{
	TC_PRINT("sizeof(struct ntag424_data) = %u B, listener = %u B\n",
		 (unsigned int)sizeof(struct ntag424_data),
		 (unsigned int)sizeof(struct ntag424_listener));
	zassert_true(sizeof(struct ntag424_data) <= 1104U);
	zassert_true(sizeof(struct ntag424_listener) <= 4096U);
}

ZTEST_SUITE(nfcs_ntag424, NULL, NULL, NULL, NULL, NULL);
