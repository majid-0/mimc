/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The Type 4 reader on the nfc-stack path (type4_nfcs.c): the commands are mimc's own, sent
 * through the exchange of struct mimc_nfcs_io, in the order of the poller on mimc HAL radios. The
 * card is mimc's own Type 4 listener behind the stack's APDU card (t4_wire.h), whose answers a case
 * replaces where it needs a card that no model gives (a hostile CC, a refusal at one step).
 * Commands of a read of a short message: 1 SELECT the application, 2 SELECT the CC, 3 READ CCLEN,
 * 4 READ the CC, 5 SELECT the NDEF file, 6 READ NLEN, 7 and on READ the message.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/type4.h>

#include "protocols/mimc_protocol_nfcs.h"
#include "t4_wire.h"

#define NDEF_MAX CONFIG_MIMC_TYPE4_NDEF_MAX

static struct t4_wire w;
static struct mimc_card card; /* the card on the wire */
static struct mimc_card got;  /* what the reader read */
static uint8_t msg[NDEF_MAX];

/* A card holding the message of @p n bytes, on a wire with the target's limit of 261 bytes. */
static void setup(size_t n)
{
	for (size_t i = 0U; i < n; i++) {
		msg[i] = (uint8_t)((i * 7U) + 1U);
	}
	t4_wire_init(&w, 261U);
	t4_wire_card(&card, msg, n);
}

/* The card's profile is made after the case has changed the model. */
static int read_card(void)
{
	t4_wire_start(&w, &card);
	mimc_card_reset(&got);
	got.protocol = MIMC_PROTOCOL_TYPE4;
	return type4_nfcs_read(&w.io, &got);
}

static void set_ov(uint32_t i, uint32_t at, const uint8_t *d, size_t n)
{
	w.ov[i].at = at;
	w.ov[i].len = n;
	(void)memcpy(w.ov[i].data, d, n);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	mimc_nfcs_listen_stopped(&card);
}

/* Without the poller's order, or with other bytes, a card that checks them refuses a step. */
ZTEST(nfcs_type4_read, test_reads_the_commands_in_order)
{
	static const uint8_t c1[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00,
				     0x00, 0x85, 0x01, 0x01, 0x00};
	static const uint8_t c2[] = {0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03};
	static const uint8_t c3[] = {0x00, 0xB0, 0x00, 0x00, 0x02};
	static const uint8_t c4[] = {0x00, 0xB0, 0x00, 0x00, 0x0F};
	static const uint8_t c5[] = {0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04};
	static const uint8_t c7[] = {0x00, 0xB0, 0x00, 0x02, 0x09};

	setup(9U);
	zassert_ok(read_card());
	zassert_equal(w.n, 7U);
	t4_wire_expect(&w, 1U, c1, sizeof(c1), sizeof(c1));
	t4_wire_expect(&w, 2U, c2, sizeof(c2), sizeof(c2));
	t4_wire_expect(&w, 3U, c3, sizeof(c3), sizeof(c3));
	t4_wire_expect(&w, 4U, c4, sizeof(c4), sizeof(c4));
	t4_wire_expect(&w, 5U, c5, sizeof(c5), sizeof(c5));
	t4_wire_expect(&w, 6U, c3, sizeof(c3), sizeof(c3));
	t4_wire_expect(&w, 7U, c7, sizeof(c7), sizeof(c7));
	zassert_equal(got.data.type4.ndef_len, 9U);
	zassert_equal(got.data.type4.ndef_read, 9U);
	zassert_mem_equal(got.data.type4.ndef, msg, 9U);
}

/* Without the CC parsed into the model its CC fields stay 0: a saved card has no MLe, no file id,
 * no locks.
 */
ZTEST(nfcs_type4_read, test_reads_the_cc_fields_into_the_model)
{
	const struct type4_data *t = &got.data.type4;

	setup(9U);
	card.data.type4.mle = 64U;
	card.data.type4.mlc = 32U;
	card.data.type4.ndef_file_id = 0xE1A5U;
	card.data.type4.ndef_max_len = 256U;
	card.data.type4.write_lock = TYPE4_ACCESS_NONE;
	zassert_ok(read_card());
	zassert_equal(t->t4t_version, TYPE4_VERSION_DEFAULT);
	zassert_equal(t->mle, 64U);
	zassert_equal(t->mlc, 32U);
	zassert_equal(t->ndef_file_id, 0xE1A5U);
	zassert_equal(t->ndef_max_len, 256U);
	zassert_equal(t->read_lock, TYPE4_ACCESS_OPEN);
	zassert_equal(t->write_lock, TYPE4_ACCESS_NONE);
	zassert_equal(t->ndef_len, 9U);
}

/* Without the v1 name a card that knows only the first mapping version is not read. */
ZTEST(nfcs_type4_read, test_v1_name_when_v2_is_refused)
{
	static const uint8_t v1[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00,
				     0x00, 0x85, 0x01, 0x00};

	setup(9U);
	w.sw_first = 1U;
	w.sw_last = 1U;
	w.sw = 0x6A82U;
	zassert_ok(read_card());
	zassert_equal(w.n, 8U);
	t4_wire_expect(&w, 2U, v1, sizeof(v1), sizeof(v1));
	zassert_equal(got.data.type4.ndef_len, 9U);
}

/* Without the status word checked at each step the read goes on, and sends commands, after a card
 * refused one; a status word is -EPROTO (the poller's -EIO would end a stack session).
 */
ZTEST(nfcs_type4_read, test_refusal_at_every_step)
{
	for (uint32_t k = 2U; k <= 7U; k++) {
		setup(9U);
		w.sw_first = k;
		w.sw_last = k;
		w.sw = 0x6F00U;
		zassert_equal(read_card(), -EPROTO, "step %u", (unsigned int)k);
		zassert_equal(w.n, k, "nothing is sent after step %u", (unsigned int)k);
	}
	setup(9U); /* no NDEF application: both names refused */
	w.sw_first = 1U;
	w.sw_last = 2U;
	w.sw = 0x6A82U;
	zassert_equal(read_card(), -EPROTO);
	zassert_equal(w.n, 2U);
}

/* Without the CC checks a card whose CC breaks the specification is read from. */
ZTEST(nfcs_type4_read, test_hostile_ccs_are_ebadmsg)
{
	static const uint8_t bad[][17] = {
		{0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x05, 0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00},
		{0x00, 0x0F, 0x20, 0x00, 0x0E, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00},
		{0x00, 0x0F, 0x40, 0x00, 0xFF, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00},
		{0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x03, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00},
		{0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x04, 0x00, 0x04, 0x00, 0x00, 0x90, 0x00},
		{0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0x00, 0x04, 0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00},
	};
	static const uint8_t short_cclen[] = {0x00, 0x0E, 0x90, 0x00};

	for (size_t i = 0U; i < ARRAY_SIZE(bad); i++) {
		setup(9U);
		set_ov(0U, 4U, bad[i], sizeof(bad[i]));
		zassert_equal(read_card(), -EBADMSG, "CC %u", (unsigned int)i);
		zassert_equal(w.n, 4U, "the NDEF file is not selected");
	}
	setup(9U);
	set_ov(0U, 3U, short_cclen, sizeof(short_cclen));
	zassert_equal(read_card(), -EBADMSG, "CCLEN under 15");
	zassert_equal(w.n, 3U);
}

/* Without the follow-up reads a CC longer than 15 bytes, whose NDEF File Control TLV comes after
 * another TLV, is not found; a follow-up the card refuses or cuts short is a bad CC.
 */
ZTEST(nfcs_type4_read, test_cc_is_read_in_chunks_up_to_cclen)
{
	static const uint8_t len32[] = {0x00, 0x20, 0x90, 0x00};
	static const uint8_t first[] = {0x00, 0x20, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x01, 0x03,
					0xAA, 0xBB, 0xCC, 0x04, 0x06, 0xE1, 0x90, 0x00};
	static const uint8_t rest[] = {0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				       0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x90, 0x00};
	static const uint8_t follow[] = {0x00, 0xB0, 0x00, 0x0F, 0x11};
	static const uint8_t refused[] = {0x6A, 0x82};
	static const uint8_t cut[] = {0x04, 0x04, 0x00, 0x90, 0x00};

	setup(9U);
	set_ov(0U, 3U, len32, sizeof(len32));
	set_ov(1U, 4U, first, sizeof(first));
	set_ov(2U, 5U, rest, sizeof(rest));
	zassert_ok(read_card());
	t4_wire_expect(&w, 5U, follow, sizeof(follow), sizeof(follow));
	zassert_equal(w.n, 8U);
	zassert_equal(got.data.type4.mle, 0x00FFU);
	zassert_equal(got.data.type4.ndef_file_id, 0xE104U);
	zassert_mem_equal(got.data.type4.ndef, msg, 9U);

	setup(9U);
	set_ov(0U, 3U, len32, sizeof(len32));
	set_ov(1U, 4U, first, sizeof(first));
	set_ov(2U, 5U, refused, sizeof(refused));
	zassert_equal(read_card(), -EBADMSG, "a refused follow-up");
	zassert_equal(w.n, 5U);

	setup(9U);
	set_ov(0U, 3U, len32, sizeof(len32));
	set_ov(1U, 4U, first, sizeof(first));
	set_ov(2U, 5U, cut, sizeof(cut));
	zassert_equal(read_card(), -EBADMSG, "a follow-up that ends early");
	zassert_equal(w.n, 5U);
}

/* Without the read access check a card that denies the read is read from; the CC is in the model
 * all the same.
 */
ZTEST(nfcs_type4_read, test_read_access_not_open_is_eacces)
{
	setup(9U);
	card.data.type4.read_lock = TYPE4_ACCESS_NONE;
	zassert_equal(read_card(), -EACCES);
	zassert_equal(w.n, 4U, "the NDEF file is not selected");
	zassert_equal(got.data.type4.read_lock, TYPE4_ACCESS_NONE);
	zassert_equal(got.data.type4.ndef_len, 0U);
}

/* Without the NLEN check a length over the file is read as a partial card. */
ZTEST(nfcs_type4_read, test_nlen_over_the_file_is_ebadmsg)
{
	const uint8_t nlen[] = {(uint8_t)((NDEF_MAX + 1U) >> 8), (uint8_t)(NDEF_MAX + 1U), 0x90, 0x00};

	setup(9U);
	set_ov(0U, 6U, nlen, sizeof(nlen));
	zassert_equal(read_card(), -EBADMSG);
	zassert_equal(got.data.type4.ndef_len, 0U);
	zassert_equal(w.n, 6U);
}

/* Without the empty case a card with no message is an error, or reads a byte it has not. */
ZTEST(nfcs_type4_read, test_empty_message_reads_as_length_zero)
{
	setup(0U);
	zassert_ok(read_card());
	zassert_equal(got.data.type4.ndef_len, 0U);
	zassert_equal(got.data.type4.ndef_read, 0U);
	zassert_equal(w.n, 6U, "no READ of a message");
}

/* A card whose file is larger than the model: its first NDEF_MAX bytes, NLEN as the card has it. */
ZTEST(nfcs_type4_read, test_message_longer_than_the_model_is_a_partial_card)
{
	const uint16_t file = (uint16_t)(NDEF_MAX + 514U);
	/* MLe 00FEh: what the card on the wire answers at most (its own clamp) */
	const uint8_t cc[] = {0x00, 0x0F, 0x20, 0x00, 0xFE, 0x00, 0xFF, 0x04, 0x06, 0xE1, 0x04,
			      (uint8_t)(file >> 8), (uint8_t)file, 0x00, 0x00, 0x90, 0x00};
	const uint8_t nlen[] = {(uint8_t)((NDEF_MAX + 512U) >> 8), (uint8_t)(NDEF_MAX + 512U), 0x90, 0x00};

	setup(9U);
	set_ov(0U, 4U, cc, sizeof(cc));
	set_ov(1U, 6U, nlen, sizeof(nlen));
	zassert_ok(read_card());
	zassert_equal(got.data.type4.ndef_len, NDEF_MAX + 512U);
	zassert_equal(got.data.type4.ndef_read, NDEF_MAX);
	zassert_mem_equal(got.data.type4.ndef, msg, 9U);
}

/* Without the bounds a READ asks for more than the card's MLe or than the target carries. */
ZTEST(nfcs_type4_read, test_chunks_are_bounded_by_mle_and_max_xfer)
{
	static const uint8_t mle20[][5] = {{0x00, 0xB0, 0x00, 0x02, 0x14}, {0x00, 0xB0, 0x00, 0x16, 0x14},
					   {0x00, 0xB0, 0x00, 0x2A, 0x14}, {0x00, 0xB0, 0x00, 0x3E, 0x14},
					   {0x00, 0xB0, 0x00, 0x52, 0x14}};
	static const uint8_t lim30[][5] = {{0x00, 0xB0, 0x00, 0x02, 0x1C}, {0x00, 0xB0, 0x00, 0x1E, 0x1C},
					   {0x00, 0xB0, 0x00, 0x3A, 0x1C}, {0x00, 0xB0, 0x00, 0x56, 0x10}};

	setup(100U);
	card.data.type4.mle = 20U;
	zassert_ok(read_card());
	zassert_equal(w.n, 6U + ARRAY_SIZE(mle20));
	for (size_t i = 0U; i < ARRAY_SIZE(mle20); i++) {
		t4_wire_expect(&w, 7U + i, mle20[i], 5U, 5U);
	}
	zassert_equal(got.data.type4.ndef_read, 100U);
	zassert_mem_equal(got.data.type4.ndef, msg, 100U);

	setup(100U);
	w.io.max_xfer = 30U; /* an answer of 28 bytes and its status word */
	zassert_ok(read_card());
	zassert_equal(w.n, 6U + ARRAY_SIZE(lim30));
	for (size_t i = 0U; i < ARRAY_SIZE(lim30); i++) {
		t4_wire_expect(&w, 7U + i, lim30[i], 5U, 5U);
	}
	zassert_mem_equal(got.data.type4.ndef, msg, 100U);
}

/* Messages around the chunk and model sizes read whole. */
ZTEST(nfcs_type4_read, test_reads_messages_up_to_ndef_max)
{
	const size_t sizes[] = {21U, 255U, 256U, NDEF_MAX - 1U, NDEF_MAX};

	for (size_t i = 0U; i < ARRAY_SIZE(sizes); i++) {
		setup(sizes[i]);
		zassert_ok(read_card(), "%u bytes", (unsigned int)sizes[i]);
		zassert_equal(got.data.type4.ndef_len, sizes[i]);
		zassert_equal(got.data.type4.ndef_read, sizes[i]);
		zassert_mem_equal(got.data.type4.ndef, msg, sizes[i]);
	}
}

/* Without the target check a Type 2 target is sent ISO-DEP commands. */
ZTEST(nfcs_type4_read, test_a_target_that_is_not_iso_dep_is_not_read)
{
	const struct nfcs_target t2 = {.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_T2T, .max_xfer = 261U};

	setup(9U);
	mimc_card_reset(&got);
	zassert_equal(mimc_nfcs_read(&w.io, &t2, MIMC_PROTOCOL_TYPE4, &got, NULL), -ENOTSUP);
	zassert_equal(w.n, 0U);
}

/* The errors of the exchange are returned as they are: a stop, a silent card, the chip. */
ZTEST(nfcs_type4_read, test_ecanceled_and_a_timeout_pass_through)
{
	const int errs[] = {-ETIMEDOUT, -ECANCELED, -EIO, -EPROTO};

	for (size_t i = 0U; i < ARRAY_SIZE(errs); i++) {
		setup(9U);
		w.fail_at = 4U;
		w.fail_err = errs[i];
		zassert_equal(read_card(), errs[i]);
		zassert_equal(w.n, 4U, "the read stops where the exchange failed");
	}
}

ZTEST_SUITE(nfcs_type4_read, NULL, NULL, NULL, after, NULL);
