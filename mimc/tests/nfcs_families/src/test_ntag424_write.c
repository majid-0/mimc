/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The NTAG 424 DNA write on the nfc-stack path (ntag424_nfcs_write()) against mimc's NTAG 424
 * card (ntag424_listener) as a card model on each of zephyr-nfc-stack's emulated readers
 * (tests/common/nfcs_card): a plain, a MACed and a Full file written with the AN12196 K1
 * handshake and read back, and the refusals before a byte is written. The cases against the
 * stack's own card of the same family (read-back differences, a bad MAC, the model of a
 * reader's write) are in test_ntag424_listen.c.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_write_types.h>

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

static struct ntag424_data card_model;
static struct ntag424_data src_model;
static struct ntag424_data wr_card;
static struct ntag424_listener listener;
static struct mimc_emul_params card_params;
static struct ntag424_nfcs writer;
static struct ntag424_nfcs_wr wr;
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

/* The card on the antenna (the old bytes) and the source to write (the new ones), one UID. */
static void fill_models(uint8_t comm, uint16_t size)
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
	src_model = card_model;
	for (uint16_t i = 0U; i < size; i++) {
		src_model.file[i] = (uint8_t)(i * 7U + 3U);
	}
}

static int write_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	ntag424_reset(&wr_card);
	wr_card.iso14443_4a = card_model.iso14443_4a;
	(void)memset(&wr, 0, sizeof(wr));
	return ntag424_nfcs_write(io, &writer, &src_model, &wr_card, &wr);
}

/* The card (authenticating with key 0) on @p rd, the write with @p keys. */
static struct nfcs_card_result run_write(enum nfcs_card_reader rd,
					 const struct mimc_desfire_key *keys, uint8_t n,
					 uint32_t fail_at)
{
	struct nfcs_card_result r;

	zassert_ok(ntag424_listener_begin_auth(&listener, &card_model, &key0, 1U, MIMC_LEVEL_APDU,
					       &card_params));
	listener.rnd_b_fill = rnd_b_fill;
	nfcs_card_host_init(&host, &card_model.iso14443_4a, true, &listener.iso.iso, card_cb, NULL);
	if (fail_at != 0U) {
		/* Exchange fail_at and all after it: no answer, the reader times out. */
		nfcs_card_model_fault(&host.card, NFCS_CARD_MODEL_FAULT_SILENT, fail_at - 1U, 0U);
	}
	(void)memset(&writer, 0, sizeof(writer));
	writer.keys = keys;
	writer.key_count = n;
	writer.rnd_a_fill = rnd_a_fill;
	nfcs_card_run(rd, &host.card, write_fn, NULL, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	return r;
}

#define EACH_READER(rd) for (enum nfcs_card_reader rd = 0; rd < NFCS_CARD_READERS; rd++)

/* The file of the card is the source's: the whole write landed and was read back. */
static void expect_written(const struct nfcs_card_result *r, enum nfcs_card_reader rd)
{
	zassert_ok(r->ret, "%s: %d", nfcs_card_reader_name(rd), r->ret);
	zassert_mem_equal(card_model.file, src_model.file, src_model.file_size,
			  "%s: the card holds the source", nfcs_card_reader_name(rd));
	zassert_true(wr.verified);
	zassert_equal(wr.reason, MIMC_WRITE_R_NONE);
	zassert_equal(wr.total, src_model.file_size);
	zassert_equal(wr.done, src_model.file_size);
	zassert_equal(wr.at, -1);
	zassert_false(writer.session.valid, "keys wiped at the end");
}

/* Without the plain write, the model keeps its old bytes (ntag424_nfcs_write() returns -ENOTSUP). */
ZTEST(nfcs_ntag424_write, test_plain_file_written_and_verified)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_models(0x00U, 96U); /* two plain frames of 48 B */
		r = run_write(rd, NULL, 0U, 0U);
		expect_written(&r, rd);
	}
}

/* Without the last short frame a plain file whose size is not a multiple of 48 is cut. */
ZTEST(nfcs_ntag424_write, test_plain_file_with_a_short_last_frame)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_models(0x00U, 100U); /* three plain frames: 48, 48, 4 */
		r = run_write(rd, NULL, 0U, 0U);
		expect_written(&r, rd);
	}
}

/* Without the command MAC and the response MAC check the MACed write is refused or lost. */
ZTEST(nfcs_ntag424_write, test_mac_file_written_with_key0)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_models(0x01U, 120U); /* three MACed frames: 51, 51, 18 */
		r = run_write(rd, &key0, 1U, 0U);
		expect_written(&r, rd);
	}
}

/* Without the padding, the command IV and the MAC over the ciphertext a Full write is refused. */
ZTEST(nfcs_ntag424_write, test_full_file_written_with_key0)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_models(0x03U, 100U); /* three Full frames: 47, 47, 6 */
		r = run_write(rd, &key0, 1U, 0U);
		expect_written(&r, rd);
	}
}

/* Without the size check a short target file would be written to its end and then fail late. */
ZTEST(nfcs_ntag424_write, test_source_larger_than_the_file_refused)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;
		uint8_t old[32];

		fill_models(0x00U, 32U);
		src_model.file_size = 33U;
		(void)memcpy(old, card_model.file, sizeof(old));
		r = run_write(rd, NULL, 0U, 0U);
		zassert_equal(r.ret, -EFBIG, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(wr.reason, MIMC_WRITE_R_TOO_LARGE);
		zassert_mem_equal(card_model.file, old, sizeof(old), "nothing was written");
		zassert_false(wr.verified);
	}
}

/* Without the key check a keyed file is written plain, or the write runs without a session. */
ZTEST(nfcs_ntag424_write, test_keyed_file_without_key_refused)
{
	static const uint8_t keyed[] = {0x01U, 0x03U}; /* MACed, Full */

	EACH_READER(rd)
	{
		for (size_t i = 0U; i < ARRAY_SIZE(keyed); i++) {
			struct nfcs_card_result r;
			uint8_t old[64];

			fill_models(keyed[i], 64U);
			(void)memcpy(old, card_model.file, sizeof(old));
			r = run_write(rd, NULL, 0U, 0U);
			zassert_equal(r.ret, -EACCES, "%s %u: %d", nfcs_card_reader_name(rd),
				      keyed[i], r.ret);
			zassert_equal(wr.reason, MIMC_WRITE_R_NO_KEY);
			zassert_mem_equal(card_model.file, old, sizeof(old), "nothing was written");
		}
	}
}

/* Without the UID check another card's file is overwritten by the source of this one. */
ZTEST(nfcs_ntag424_write, test_another_uid_refused_before_a_write)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;
		uint8_t old[48];

		fill_models(0x00U, 48U);
		src_model.uid[6] ^= 0x01U;
		(void)memcpy(old, card_model.file, sizeof(old));
		r = run_write(rd, NULL, 0U, 0U);
		zassert_equal(r.ret, -EPERM, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(wr.reason, MIMC_WRITE_R_UID_MISMATCH);
		zassert_mem_equal(card_model.file, old, sizeof(old), "nothing was written");
		zassert_equal(r.commands, 3U, "GET_VERSION only: %u", (unsigned int)r.commands);
	}
}

/* Without the empty-source check a write of no bytes sends commands or reports success. */
ZTEST(nfcs_ntag424_write, test_empty_source_refused)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_models(0x00U, 32U);
		src_model.file_size = 0U;
		r = run_write(rd, NULL, 0U, 0U);
		zassert_equal(r.ret, -ENODATA, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(wr.reason, MIMC_WRITE_R_UNSUPPORTED);
		zassert_equal(r.commands, 0U, "nothing sent: %u", (unsigned int)r.commands);
	}
}

/* Without the never-resent rule a lost 0x8D is sent again and the card writes it twice. */
ZTEST(nfcs_ntag424_write, test_silent_card_ends_the_write)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		fill_models(0x01U, 120U);
		/* GET_VERSION 3 frames, the authentication 2, the settings 1: the 7th is 0x8D */
		r = run_write(rd, &key0, 1U, 7U);
		zassert_equal(r.ret, -ETIMEDOUT, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(r.commands, 7U, "nothing sent after the failure: %u",
			      (unsigned int)r.commands);
		zassert_equal(wr.reason, MIMC_WRITE_R_CARD_LOST);
		zassert_equal(wr.at, 0);
		zassert_false(wr.verified);
		zassert_false(writer.session.valid);
	}
}

ZTEST_SUITE(nfcs_ntag424_write, NULL, NULL, NULL, NULL, NULL);
