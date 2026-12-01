/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The Type 4 writer on the nfc-stack path (type4_nfcs.c): the commands are mimc's own, sent
 * through the exchange of struct mimc_nfcs_io, in the order of the writer on mimc HAL radios. The
 * card is mimc's own Type 4 listener behind the stack's APDU card (t4_wire.h); a case loses a
 * command or replaces an answer where it needs a card that no model gives.
 * Commands of a write of a short message on a card that takes it: 1 SELECT the application,
 * 2 SELECT the CC, 3 READ CCLEN, 4 READ the CC, 5 SELECT the NDEF file, 6 READ NLEN, 7 UPDATE
 * NLEN 0, 8 UPDATE the message, 9 UPDATE NLEN, 10 READ NLEN, 11 READ the message.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>

#include "protocols/mimc_protocol_nfcs.h"
#include "t4_wire.h"

#define INS_UPDATE 0xD6U
#define NDEF_MAX   CONFIG_MIMC_TYPE4_NDEF_MAX

static const uint8_t msg9[] = {0xD1, 0x01, 0x05, 0x54, 0x02, 0x65, 0x6E, 0x48, 0x69};
static const uint8_t uid[7] = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05};

static struct t4_wire w;
static struct mimc_card card; /* the card on the wire */
static struct mimc_card src;  /* the file to write */
static struct mimc_protocol_write_view rep;
static struct nfcs_target target = {
	.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_ISO_DEP, .max_xfer = 261U, .id_len = 7U};

/* The file holds msg9 (the card of its UID is @c target); the card on the wire holds @p n bytes of
 * @p card_msg.
 */
static void setup(const uint8_t *card_msg, size_t n)
{
	t4_wire_init(&w, 261U);
	t4_wire_card(&card, card_msg, n);
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_TYPE4;
	(void)memcpy(src.data.type4.iso14443_4a.iso14443_3a.uid, uid, sizeof(uid));
	src.data.type4.iso14443_4a.iso14443_3a.uid_len = 7U;
	(void)memcpy(src.data.type4.ndef, msg9, sizeof(msg9));
	src.data.type4.ndef_len = sizeof(msg9);
	src.data.type4.ndef_read = sizeof(msg9);
	(void)memset(&rep, 0, sizeof(rep));
	target.protocol = NFCS_PROTO_ISO_DEP;
	(void)memcpy(target.id, uid, sizeof(uid));
}

static int write_now(void)
{
	t4_wire_start(&w, &card);
	return mimc_nfcs_write(&w.io, &target, &src, &rep, NULL);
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

ZTEST(nfcs_type4_write, test_same_card_written_and_verified)
{
	static const uint8_t old[] = {1, 2, 3};

	setup(old, sizeof(old)); /* the file's own card is overwritten */
	zassert_ok(write_now());
	t4_wire_let_go(&card);
	zassert_equal(card.data.type4.ndef_len, sizeof(msg9));
	zassert_mem_equal(card.data.type4.ndef, msg9, sizeof(msg9));
	zassert_true(rep.verified);
	zassert_false(rep.header_cleared);
	zassert_equal(rep.reason, MIMC_WRITE_R_NONE);
	zassert_equal(rep.unit, MIMC_PROTOCOL_WRITE_BYTE);
	zassert_equal(rep.done, sizeof(msg9));
	zassert_equal(rep.last, sizeof(msg9) - 1U);
	zassert_equal(rep.uid_len, 7U);
}

/* Without NLEN 0 first the card presents a half-written message as a whole one; the CC is never
 * written: every UPDATE comes after the SELECT of the NDEF file.
 */
ZTEST(nfcs_type4_write, test_write_sequence_nlen_zero_data_nlen)
{
	static const uint8_t zero[] = {0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x00};
	static const uint8_t data[] = {0x00, 0xD6, 0x00, 0x02, 0x09, 0xD1, 0x01, 0x05,
				       0x54, 0x02, 0x65, 0x6E, 0x48, 0x69};
	static const uint8_t last[] = {0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x09};
	static const uint8_t nlen[] = {0x00, 0xB0, 0x00, 0x00, 0x02};
	static const uint8_t body[] = {0x00, 0xB0, 0x00, 0x02, 0x09};

	setup(NULL, 0U);
	zassert_ok(write_now());
	zassert_equal(w.n, 11U);
	t4_wire_expect(&w, 7U, zero, sizeof(zero), sizeof(zero));
	t4_wire_expect(&w, 8U, data, sizeof(data), sizeof(data));
	t4_wire_expect(&w, 9U, last, sizeof(last), sizeof(last));
	t4_wire_expect(&w, 10U, nlen, sizeof(nlen), sizeof(nlen));
	t4_wire_expect(&w, 11U, body, sizeof(body), sizeof(body));
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 3U);
	zassert_equal(t4_wire_find(&w, INS_UPDATE, 1U), 7U, "no UPDATE before the NDEF file is selected");
}

ZTEST(nfcs_type4_write, test_blank_other_card_written)
{
	setup(NULL, 0U);
	target.id[6] = 0x77U; /* another UID, NLEN 0 */
	zassert_ok(write_now());
	zassert_equal(w.n, 11U, "a blank card is not compared");
	zassert_true(rep.verified);
}

ZTEST(nfcs_type4_write, test_other_card_with_a_message_refused)
{
	static const uint8_t other[] = {0xAA, 0xAA, 0xAA, 0xAA};

	setup(other, sizeof(other));
	target.id[6] = 0x77U;
	zassert_equal(write_now(), -EPERM);
	zassert_equal(rep.reason, MIMC_WRITE_R_UID_MISMATCH);
	zassert_equal(rep.detail, 0U);
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 0U, "nothing written");
	t4_wire_let_go(&card);
	zassert_equal(card.data.type4.ndef_len, 4U);
}

ZTEST(nfcs_type4_write, test_other_card_with_the_same_message_rewritten)
{
	setup(msg9, sizeof(msg9));
	target.id[6] = 0x77U;
	zassert_ok(write_now());
	zassert_equal(w.n, 12U, "the message is read to be compared first");
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 3U);
}

ZTEST(nfcs_type4_write, test_other_card_same_length_other_bytes_refused)
{
	uint8_t other[sizeof(msg9)];

	(void)memcpy(other, msg9, sizeof(msg9));
	other[5] ^= 0xFFU;
	setup(other, sizeof(other));
	target.id[6] = 0x77U;
	zassert_equal(write_now(), -EPERM);
	zassert_equal(rep.reason, MIMC_WRITE_R_UID_MISMATCH);
	zassert_equal(rep.detail, 5U);
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 0U);
}

ZTEST(nfcs_type4_write, test_read_back_differs)
{
	uint8_t back[sizeof(msg9) + 2U];

	setup(NULL, 0U);
	(void)memcpy(back, msg9, sizeof(msg9));
	back[sizeof(msg9) - 1U] ^= 0x01U;
	back[sizeof(msg9)] = 0x90U;
	back[sizeof(msg9) + 1U] = 0x00U;
	set_ov(0U, 11U, back, sizeof(back));
	zassert_equal(write_now(), -EIO);
	zassert_equal(rep.reason, MIMC_WRITE_R_VERIFY);
	zassert_equal(rep.at, (int32_t)(sizeof(msg9) - 1U));
	zassert_false(rep.verified);
}

ZTEST(nfcs_type4_write, test_a_read_back_of_another_length_is_a_verify_failure)
{
	static const uint8_t nlen8[] = {0x00, 0x08, 0x90, 0x00};

	setup(NULL, 0U);
	set_ov(0U, 10U, nlen8, sizeof(nlen8));
	zassert_equal(write_now(), -EIO);
	zassert_equal(rep.reason, MIMC_WRITE_R_VERIFY);
	zassert_equal(rep.at, -1);
	zassert_false(rep.verified);
}

ZTEST(nfcs_type4_write, test_read_only_card_is_erofs_and_no_update_is_sent)
{
	setup(NULL, 0U);
	card.data.type4.write_lock = TYPE4_ACCESS_NONE;
	zassert_equal(write_now(), -EROFS);
	zassert_equal(rep.reason, MIMC_WRITE_R_READ_ONLY);
	zassert_equal(rep.detail, TYPE4_ACCESS_NONE, "the CC byte");
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 0U);
	zassert_equal(w.n, 4U, "refused on the CC, before the NDEF file is selected");
	zassert_false(rep.header_cleared);
}

ZTEST(nfcs_type4_write, test_message_over_the_card_maximum_is_efbig_with_the_maximum)
{
	setup(NULL, 0U);
	card.data.type4.ndef_max_len = 8U; /* NLEN and 6 bytes */
	zassert_equal(write_now(), -EFBIG);
	zassert_equal(rep.reason, MIMC_WRITE_R_TOO_LARGE);
	zassert_equal(rep.detail, 8U, "the card's maximum");
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 0U);
}

ZTEST(nfcs_type4_write, test_no_application_is_not_formatted)
{
	static const uint8_t bad_cc[] = {0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x05, 0x06,
					 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00};

	setup(NULL, 0U);
	w.sw_first = 1U;
	w.sw_last = 2U;
	w.sw = 0x6A82U; /* both names */
	zassert_equal(write_now(), -ENOTSUP);
	zassert_equal(rep.reason, MIMC_WRITE_R_NOT_FORMATTED);
	zassert_equal(w.n, 2U);

	setup(NULL, 0U);
	set_ov(0U, 4U, bad_cc, sizeof(bad_cc));
	zassert_equal(write_now(), -ENOTSUP, "a CC no reader can use is no formatted tag");
	zassert_equal(rep.reason, MIMC_WRITE_R_NOT_FORMATTED);
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 0U);
}

/* The refused chunk: how far the write got (done) and which chunk was in flight (at). */
ZTEST(nfcs_type4_write, test_refused_update_is_locked_and_reports_at_and_done)
{
	setup(NULL, 0U);
	for (uint32_t i = 0U; i < 300U; i++) {
		src.data.type4.ndef[i] = (uint8_t)i;
	}
	src.data.type4.ndef_len = 300U;
	src.data.type4.ndef_read = 300U;
	w.sw_first = 9U; /* the second chunk */
	w.sw_last = 9U;
	w.sw = 0x6985U;
	zassert_equal(write_now(), -EACCES);
	zassert_equal(rep.reason, MIMC_WRITE_R_LOCKED);
	zassert_equal(w.log[7].b[4], 251U, "the first chunk is the card's MLc");
	zassert_equal(rep.done, 251U);
	zassert_equal(rep.at, 251);
	zassert_true(rep.header_cleared, "NLEN 0 landed");

	setup(NULL, 0U);
	w.sw_first = 7U; /* NLEN 0 itself */
	w.sw_last = 7U;
	w.sw = 0x6982U;
	zassert_equal(write_now(), -EACCES);
	zassert_equal(rep.reason, MIMC_WRITE_R_LOCKED);
	zassert_equal(rep.done, 0U);
	zassert_false(rep.header_cleared, "the card refused it: nothing was written");
}

/* A status word that is no lock is not LOCKED: -EPROTO, with no reason (the poller's -EIO ends a
 * stack session).
 */
ZTEST(nfcs_type4_write, test_other_status_of_an_update_is_a_protocol_error)
{
	setup(NULL, 0U);
	w.sw_first = 8U;
	w.sw_last = 8U;
	w.sw = 0x6A80U;
	zassert_equal(write_now(), -EPROTO);
	zassert_equal(rep.reason, MIMC_WRITE_R_NONE);
	zassert_true(rep.header_cleared);
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 2U);
}

/* A card lost before anything was written leaves its header; one lost at NLEN 0 may have cleared it. */
ZTEST(nfcs_type4_write, test_a_timeout_before_the_first_update_leaves_the_header)
{
	setup(NULL, 0U);
	w.fail_at = 4U;
	w.fail_err = -ETIMEDOUT;
	zassert_equal(write_now(), -ETIMEDOUT);
	zassert_false(rep.header_cleared);
	zassert_equal(t4_wire_count(&w, INS_UPDATE), 0U);

	setup(NULL, 0U);
	w.fail_at = 7U;
	w.fail_err = -ETIMEDOUT;
	zassert_equal(write_now(), -ETIMEDOUT);
	zassert_true(rep.header_cleared, "NLEN 0 was sent: it may have landed");
}

/* The tear: the message is on the card, the final NLEN is not, and the card reads as empty. */
ZTEST(nfcs_type4_write, test_a_timeout_before_the_final_nlen_leaves_the_header_cleared)
{
	setup(NULL, 0U);
	w.fail_at = 9U;
	w.fail_err = -ETIMEDOUT;
	zassert_equal(write_now(), -ETIMEDOUT);
	zassert_true(mimc_nfcs_transient(-ETIMEDOUT));
	zassert_true(rep.header_cleared);
	zassert_false(rep.verified);
	zassert_equal(rep.done, sizeof(msg9));
	zassert_equal(rep.at, -1);
	t4_wire_let_go(&card);
	zassert_equal(card.data.type4.ndef_len, 0U, "the card presents an empty NDEF");
}

ZTEST(nfcs_type4_write, test_chunks_respect_mlc_and_max_xfer)
{
	static const uint8_t mlc20[][5] = {{0x00, 0xD6, 0x00, 0x02, 0x14}, {0x00, 0xD6, 0x00, 0x16, 0x14},
					   {0x00, 0xD6, 0x00, 0x2A, 0x0A}};
	static const uint8_t lim20[][5] = {{0x00, 0xD6, 0x00, 0x02, 0x0F}, {0x00, 0xD6, 0x00, 0x11, 0x0F},
					   {0x00, 0xD6, 0x00, 0x20, 0x0F}, {0x00, 0xD6, 0x00, 0x2F, 0x05}};

	setup(NULL, 0U);
	for (uint32_t i = 0U; i < 50U; i++) {
		src.data.type4.ndef[i] = (uint8_t)(i + 1U);
	}
	src.data.type4.ndef_len = 50U;
	src.data.type4.ndef_read = 50U;
	card.data.type4.mlc = 20U;
	zassert_ok(write_now());
	for (size_t i = 0U; i < ARRAY_SIZE(mlc20); i++) {
		t4_wire_expect(&w, 8U + i, mlc20[i], 5U, 5U + mlc20[i][4]);
	}
	t4_wire_let_go(&card);
	zassert_mem_equal(card.data.type4.ndef, src.data.type4.ndef, 50U);

	setup(NULL, 0U);
	for (uint32_t i = 0U; i < 50U; i++) {
		src.data.type4.ndef[i] = (uint8_t)(i + 1U);
	}
	src.data.type4.ndef_len = 50U;
	src.data.type4.ndef_read = 50U;
	w.io.max_xfer = 20U; /* a command of 20 bytes: 5 of header and 15 of data */
	zassert_ok(write_now());
	for (size_t i = 0U; i < ARRAY_SIZE(lim20); i++) {
		t4_wire_expect(&w, 8U + i, lim20[i], 5U, 5U + lim20[i][4]);
	}
	t4_wire_let_go(&card);
	zassert_mem_equal(card.data.type4.ndef, src.data.type4.ndef, 50U);
}

ZTEST(nfcs_type4_write, test_a_long_message_writes_and_verifies)
{
	setup(NULL, 0U);
	for (uint32_t i = 0U; i < NDEF_MAX; i++) {
		src.data.type4.ndef[i] = (uint8_t)((i * 7U) + 1U);
	}
	src.data.type4.ndef_len = NDEF_MAX;
	src.data.type4.ndef_read = NDEF_MAX;
	zassert_ok(write_now());
	zassert_equal(rep.done, NDEF_MAX);
	zassert_true(rep.verified);
	t4_wire_let_go(&card);
	zassert_equal(card.data.type4.ndef_len, NDEF_MAX);
	zassert_mem_equal(card.data.type4.ndef, src.data.type4.ndef, NDEF_MAX);
}

ZTEST(nfcs_type4_write, test_partial_file_is_refused)
{
	setup(NULL, 0U);
	src.data.type4.ndef_read = 2U;
	zassert_equal(write_now(), -ENODATA);
	zassert_equal(rep.reason, MIMC_WRITE_R_PARTIAL_FILE);
	zassert_equal(rep.detail, 2U);
	zassert_equal(w.n, 0U);
}

/* An empty message is writable: NLEN 0 and no data, read back as NLEN 0. */
ZTEST(nfcs_type4_write, test_empty_message_writes_nlen_only)
{
	setup(msg9, sizeof(msg9));
	src.data.type4.ndef_len = 0U;
	src.data.type4.ndef_read = 0U;
	zassert_true(mimc_nfcs_writable(&src));
	zassert_ok(write_now());
	zassert_equal(w.n, 9U, "no message to send or read back");
	for (uint32_t i = 7U; i <= 8U; i++) {
		zassert_equal(w.log[i - 1U].b[1], INS_UPDATE);
		zassert_equal(w.log[i - 1U].len, 7U, "NLEN 00 00 at offset 0 and nothing else");
		zassert_equal(w.log[i - 1U].b[2] | w.log[i - 1U].b[3], 0U);
	}
	zassert_true(rep.verified);
	zassert_equal(rep.done, 0U);
	t4_wire_let_go(&card);
	zassert_equal(card.data.type4.ndef_len, 0U);
}

ZTEST(nfcs_type4_write, test_not_iso_dep_refused)
{
	setup(NULL, 0U);
	target.protocol = NFCS_PROTO_T2T;
	zassert_equal(write_now(), -ENODEV);
	zassert_equal(rep.reason, MIMC_WRITE_R_TYPE_MISMATCH);
	zassert_equal(w.n, 0U);
}

/* A target that cannot carry a SELECT by name is sent nothing. */
ZTEST(nfcs_type4_write, test_max_xfer_too_small_refuses_and_sends_no_update)
{
	setup(NULL, 0U);
	w.io.max_xfer = 12U;
	zassert_equal(write_now(), -EMSGSIZE);
	zassert_equal(w.n, 0U);
	zassert_false(rep.header_cleared);
}

ZTEST_SUITE(nfcs_type4_write, NULL, NULL, NULL, after, NULL);
