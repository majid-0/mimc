/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The NTAG 424 DNA card emulation on the nfc-stack path (ntag424_nfcs_listen.c): the stack's
 * APDU card handler answers the native commands of the reader. The reader is mimc's own
 * (ntag424_nfcs_read(), ntag424_nfcs_write()) over a scripted exchange that hands each
 * command to the handler the way the stack's pump does, with the answer buffer of the stack's
 * APDU kind. A scripted exchange can also change a command or the card between two exchanges,
 * which an emulated chip cannot. The profile and its events are reached through the dispatch
 * of mimc_protocol_nfcs.h. Not run: a session on an emulated radio in listen mode.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_write_types.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs_listen.h"
#include "util/mimc_aes.h"
#include "util/mimc_ev2.h"

static const uint8_t k1_rnda[16] = {0x13, 0xC5, 0xDB, 0x8A, 0x59, 0x30, 0x43, 0x9F,
				    0xC3, 0xDE, 0xF9, 0xA4, 0xC6, 0x75, 0x36, 0x0F};
static const uint8_t k1_rndb[16] = {0xB9, 0xE2, 0xFC, 0x78, 0x9B, 0x64, 0xBF, 0x23,
				    0x7C, 0xCC, 0xAA, 0x20, 0xEC, 0x7E, 0x6E, 0x48};
/* AN12196 K1: the all-zero key 0 */
static const struct mimc_desfire_key key0 = {
	.aid = {0, 0, 0}, .key_no = 0U, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = 16U};

#define CMD_WRITE_DATA 0x8DU
#define CMD_READ_DATA  0xADU

/* The wire between the reader and the handler: what the pump would do, and what a test changes. */
static struct {
	struct ntag424_nfcs_card *card;
	size_t rsp_cap;          /* the answer buffer of the stack's APDU kind */
	uint32_t commands;       /* commands the handler took */
	uint32_t silent_from;    /* 1-based: this command and all after it get no answer; 0: never */
	uint8_t flip_cmd;        /* a command with this INS gets its last data byte flipped; 0: none */
	bool corrupt_after_write; /* the model's first file byte changes after a 0x8D is answered */
	uint8_t flip_rsp_cmd;    /* the first byte of the answer to this INS is flipped; 0: none */
	uint8_t short_rsp_cmd;   /* the answer to this INS is the single byte 00; 0: none */
	bool chain_read_back;    /* after a 0x8D, a read is answered 91AF: more frames */
	bool written;            /* a 0x8D was answered */
	uint8_t last_sw2;        /* status byte of the last answer */
} air;

static struct ntag424_data model;
static struct ntag424_data src_model;
static struct ntag424_data wr_card;
static struct ntag424_data read_model;
static struct ntag424_nfcs_card card;
static struct ntag424_nfcs reader;
static struct ntag424_nfcs_wr wr;

static void rnd_a_fill(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, k1_rnda, sizeof(k1_rnda));
}

static void rnd_b_fill(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, k1_rndb, sizeof(k1_rndb));
}

static int air_xchg(void *ctx, struct nfcs_xfer *x)
{
	uint8_t cmd[300];
	uint8_t rsp[CONFIG_NFC_STACK_CE_APDU_MAX];
	size_t rsp_len = 0U;
	enum nfcs_ce_action act;

	ARG_UNUSED(ctx);
	zassert_true(x->tx_len <= sizeof(cmd));
	air.commands++;
	if ((air.silent_from != 0U) && (air.commands >= air.silent_from)) {
		return -ETIMEDOUT;
	}
	(void)memcpy(cmd, x->tx, x->tx_len);
	if ((air.flip_cmd != 0U) && (x->tx_len > 7U) && (cmd[1] == air.flip_cmd)) {
		cmd[x->tx_len - 2U] ^= 0x01U; /* the last byte before Le: the MAC */
	}
	act = ntag424_nfcs_card_apdu(air.card, cmd, x->tx_len, rsp, MIN(air.rsp_cap, sizeof(rsp)),
				     &rsp_len);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_true(rsp_len >= 1U);
	if ((air.flip_rsp_cmd != 0U) && (cmd[1] == air.flip_rsp_cmd)) {
		rsp[0] ^= 0x01U;
	}
	if ((air.short_rsp_cmd != 0U) && (cmd[1] == air.short_rsp_cmd)) {
		rsp[0] = 0x00U;
		rsp_len = 1U;
	}
	if (air.chain_read_back && air.written && (cmd[1] == CMD_READ_DATA)) {
		rsp[0] = 0x91U;
		rsp[1] = 0xAFU;
		rsp_len = 2U;
	}
	if (cmd[1] == CMD_WRITE_DATA) {
		air.written = true;
	}
	zassert_true(rsp_len <= x->rx_cap);
	(void)memcpy(x->rx, rsp, rsp_len);
	x->rx_len = rsp_len;
	x->rx_last_bits = 0U;
	air.last_sw2 = rsp[rsp_len - 1U];
	if (air.corrupt_after_write && (cmd[1] == CMD_WRITE_DATA)) {
		air.card->model->file[0] ^= 0x01U;
	}
	return 0;
}

static const struct mimc_nfcs_io io = {.xchg = air_xchg, .max_xfer = 261U};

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

	ntag424_reset(&model);
	model.iso14443_4a = id;
	model.has_version = true;
	(void)memcpy(model.version,
		     (const uint8_t[]){0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05, 0x04, 0x04, 0x02,
				       0x01, 0x01, 0x11, 0x05, 0x04, 0x04, 0x08, 0x30, 0x00, 0x11,
				       0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19, 0x26},
		     NTAG424_VERSION_SIZE);
	(void)memcpy(model.uid, &model.version[14], NTAG424_UID_SIZE);
	model.uid_len = NTAG424_UID_SIZE;
	model.file_comm = comm;
	model.file_size = size;
	for (uint16_t i = 0U; i < size; i++) {
		model.file[i] = (uint8_t)(i * 5U + 1U);
	}
	src_model = model;
	for (uint16_t i = 0U; i < size; i++) {
		src_model.file[i] = (uint8_t)(i * 7U + 3U);
	}
	(void)memset(&air, 0, sizeof(air));
	air.card = &card;
	air.rsp_cap = CONFIG_NFC_STACK_CE_APDU_MAX;
	zassert_ok(ntag424_nfcs_card_begin(&card, &model, &key0, 1U));
	card.rnd_b_fill = rnd_b_fill;
}

static int do_read(const struct mimc_desfire_key *keys, uint8_t n)
{
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = rnd_a_fill;
	ntag424_reset(&read_model);
	read_model.iso14443_4a = model.iso14443_4a;
	return ntag424_nfcs_read(&io, &reader, &read_model);
}

static int do_write(const struct mimc_desfire_key *keys, uint8_t n)
{
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = rnd_a_fill;
	(void)memset(&wr, 0, sizeof(wr));
	ntag424_reset(&wr_card);
	wr_card.iso14443_4a = model.iso14443_4a;
	return ntag424_nfcs_write(&io, &reader, &src_model, &wr_card, &wr);
}

/* One raw command to the handler: the bytes and the length of the answer. */
static size_t raw(const uint8_t *cmd, size_t n, uint8_t *rsp, size_t cap)
{
	size_t len = 0U;

	zassert_equal(ntag424_nfcs_card_apdu(&card, cmd, n, rsp, cap, &len), NFCS_CE_SEND);
	return len;
}

static struct mimc_card dev;

static void before(void *f)
{
	ARG_UNUSED(f);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_NTAG424;
}

/* Without the dispatch row a 424 card has no profile on the stack (-ENOTSUP). */
ZTEST(nfcs_ntag424_listen, test_profile_presents_the_model)
{
	const struct nfcs_ce_profile *p = NULL;

	zassert_true(IS_ENABLED(CONFIG_NFC_STACK_CE_APDU), "the APDU kind is built");
	fill_model(0x00U, 32U);
	dev.data.ntag424 = model;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_not_null(p);
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_APDU);
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, 7U);
	zassert_mem_equal(p->listen_a->nfcid1, model.iso14443_4a.iso14443_3a.uid, 7U);
	zassert_equal(p->listen_a->sel_res, 0x20U);
	zassert_equal(p->listen_a->sens_res[0], 0x44U);
	zassert_not_null(p->apdu_fn);
}

/* Fails if ntag424_nfcs_listen.c hands the stored UID-size bits over instead of the ones of the
 * UID's length, changes another bit of the ATQA, or writes the model.
 */
ZTEST(nfcs_ntag424_listen, test_the_uid_size_bits_follow_the_uid)
{
	static const struct {
		uint8_t uid_len;
		uint8_t stored[2];
		uint8_t presented;
	} rows[] = {
		{7U, {0x04U, 0x03U}, 0x44U}, /* the bits of a 4-byte card, a platform value */
		{10U, {0x44U, 0x00U}, 0x84U},
		{4U, {0x44U, 0x00U}, 0x04U},
		{7U, {0x44U, 0x00U}, 0x44U}, /* agrees: as stored */
	};

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		const struct nfcs_ce_profile *p = NULL;
		struct iso14443_3a_data *a = &dev.data.ntag424.iso14443_4a.iso14443_3a;

		fill_model(0x00U, 32U);
		dev.data.ntag424 = model;
		a->uid_len = rows[i].uid_len;
		(void)memcpy(a->atqa, rows[i].stored, sizeof(a->atqa));
		zassert_ok(mimc_nfcs_listen_profile(&dev, &p), "row %zu", i);
		zassert_equal(p->listen_a->sens_res[0], rows[i].presented, "row %zu: %02x", i,
			      p->listen_a->sens_res[0]);
		zassert_equal(p->listen_a->sens_res[1], rows[i].stored[1], "row %zu", i);
		mimc_nfcs_listen_stopped(&dev);
		zassert_mem_equal(a->atqa, rows[i].stored, sizeof(a->atqa), "row %zu: the model", i);
	}
}

/* Without the identity checks the stack takes a malformed identity and refuses the start late. */
ZTEST(nfcs_ntag424_listen, test_profile_refuses_a_malformed_identity)
{
	const struct nfcs_ce_profile *p = NULL;

	fill_model(0x00U, 32U);
	dev.data.ntag424 = model;
	dev.data.ntag424.iso14443_4a.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.ntag424 = model;
	dev.data.ntag424.iso14443_4a.iso14443_3a.sak = 0x00U; /* not a Type 4A card */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.ntag424 = model;
	dev.data.ntag424.file_size = NTAG424_FILE_MAX + 1U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
}

/* Without the handler a reader gets no version and no file (the stub is silent). */
ZTEST(nfcs_ntag424_listen, test_plain_file_read_by_the_reader)
{
	fill_model(0x00U, 96U);
	zassert_ok(do_read(NULL, 0U));
	zassert_true(read_model.has_version);
	zassert_mem_equal(read_model.version, model.version, NTAG424_VERSION_SIZE);
	zassert_equal(read_model.file_size, 96U);
	zassert_mem_equal(read_model.file, model.file, 96U);
}

/* Without the EV2 handshake, the command MAC check and the response MAC a MACed read fails. */
ZTEST(nfcs_ntag424_listen, test_mac_file_read_with_key0)
{
	fill_model(0x01U, 120U);
	zassert_ok(do_read(&key0, 1U));
	zassert_equal(read_model.file_size, 120U);
	zassert_mem_equal(read_model.file, model.file, 120U);
	zassert_true(card.session.valid, "the session stays open on the card until the reader goes");
}

/* Without the response IV and the padding of a Full read the file does not decipher. */
ZTEST(nfcs_ntag424_listen, test_full_file_read_with_key0)
{
	fill_model(0x03U, 100U);
	zassert_ok(do_read(&key0, 1U));
	zassert_equal(read_model.file_size, 100U);
	zassert_mem_equal(read_model.file, model.file, 100U);
}

/* Without the 9D answer a keyed file is served without a session. */
ZTEST(nfcs_ntag424_listen, test_keyed_read_without_a_session_refused)
{
	const uint8_t read[] = {0x90, 0xAD, 0x00, 0x00, 0x07, 0x02, 0, 0, 0, 16, 0, 0, 0x00};
	uint8_t rsp[32];
	size_t n;

	fill_model(0x01U, 64U);
	n = raw(read, sizeof(read), rsp, sizeof(rsp));
	zassert_equal(n, 2U);
	zassert_equal(rsp[0], 0x91U);
	zassert_equal(rsp[1], 0x9DU);
}

/* Without the unknown-command answer a wrong command leaves the card silent or answering OK. */
ZTEST(nfcs_ntag424_listen, test_unknown_commands_refused)
{
	const uint8_t unknown[] = {0x90, 0x5A, 0x00, 0x00, 0x00};
	const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00, 0x00};
	const uint8_t other[] = {0x00, 0xB0, 0x00, 0x00, 0x00};
	uint8_t rsp[32];

	fill_model(0x00U, 32U);
	zassert_equal(raw(unknown, sizeof(unknown), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[0], 0x91U);
	zassert_equal(rsp[1], 0x1CU);
	zassert_equal(raw(select, sizeof(select), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[0], 0x6AU);
	zassert_equal(rsp[1], 0x82U);
	zassert_equal(raw(other, sizeof(other), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[0], 0x6DU);
	zassert_equal(rsp[1], 0x00U);
}

/* Without the model write a reader's plain 0x8D is answered OK and changes nothing. */
ZTEST(nfcs_ntag424_listen, test_plain_file_written_by_the_reader)
{
	fill_model(0x00U, 96U);
	zassert_ok(do_write(NULL, 0U));
	zassert_mem_equal(model.file, src_model.file, 96U);
	zassert_true(card.dirty);
	zassert_true(wr.verified);
	zassert_equal(model.file_size, 96U, "a write never changes the size");
}

/* Without the command MAC check and the response MAC a MACed write is lost or unproven. */
ZTEST(nfcs_ntag424_listen, test_mac_file_written_with_key0)
{
	fill_model(0x01U, 120U);
	zassert_ok(do_write(&key0, 1U));
	zassert_mem_equal(model.file, src_model.file, 120U);
	zassert_true(card.dirty);
	zassert_true(wr.verified);
}

/* Without the command IV, the unpadding and the length check a Full write lands wrong bytes. */
ZTEST(nfcs_ntag424_listen, test_full_file_written_with_key0)
{
	fill_model(0x03U, 100U);
	zassert_ok(do_write(&key0, 1U));
	zassert_mem_equal(model.file, src_model.file, 100U);
	zassert_true(card.dirty);
	zassert_true(wr.verified);
}

/* Without the MAC check before the write a forged frame changes the card; 1E ends the session. */
ZTEST(nfcs_ntag424_listen, test_bad_command_mac_changes_nothing_and_ends_the_session)
{
	uint8_t old[64];

	fill_model(0x01U, 64U);
	(void)memcpy(old, model.file, sizeof(old));
	air.flip_cmd = CMD_WRITE_DATA;
	zassert_equal(do_write(&key0, 1U), -EBADMSG);
	zassert_equal(air.last_sw2, 0x1EU);
	zassert_equal(wr.reason, MIMC_WRITE_R_INTEGRITY);
	zassert_mem_equal(model.file, old, sizeof(old), "the model is never changed");
	zassert_false(card.dirty);
	zassert_false(card.session.valid, "the card wiped its session");
	zassert_mem_equal(&card.session, &(const struct mimc_ev2_session){0}, sizeof(card.session),
			  "the session keys were not wiped");
	zassert_false(wr.verified);
}

/* Without the answer's MAC check a write whose answer was altered is taken as done. */
ZTEST(nfcs_ntag424_listen, test_bad_response_mac_ends_the_write)
{
	fill_model(0x01U, 32U);
	air.flip_rsp_cmd = CMD_WRITE_DATA;
	zassert_equal(do_write(&key0, 1U), -EBADMSG);
	zassert_equal(wr.reason, MIMC_WRITE_R_INTEGRITY);
	zassert_equal(wr.done, 0U);
	zassert_false(wr.verified);
}

/* Without the never-resent rule a malformed answer to 0x8D is sent again and the card writes
 * it twice: GET_VERSION 3, authentication 2, settings 1, the write 1.
 */
ZTEST(nfcs_ntag424_listen, test_malformed_write_reply_not_retried)
{
	fill_model(0x01U, 32U);
	air.short_rsp_cmd = CMD_WRITE_DATA;
	zassert_equal(do_write(&key0, 1U), -EBADMSG);
	zassert_equal(wr.reason, MIMC_WRITE_R_INTEGRITY);
	zassert_equal(wr.done, 0U);
	zassert_equal(air.commands, 7U, "the write was sent twice: %u", (unsigned int)air.commands);
}

/* A chained (91AF) secure read-back is not a lost card: this build cannot open it. */
ZTEST(nfcs_ntag424_listen, test_chained_read_back_is_unsupported)
{
	fill_model(0x01U, 32U);
	air.chain_read_back = true;
	zassert_equal(do_write(&key0, 1U), -ENOTSUP);
	zassert_equal(wr.reason, MIMC_WRITE_R_UNSUPPORTED);
	zassert_equal(wr.done, 32U);
	zassert_false(wr.verified);
}

/* Without the 9D answer a keyed write is applied without a session. */
ZTEST(nfcs_ntag424_listen, test_keyed_write_without_a_session_refused)
{
	const uint8_t write[] = {0x90, 0x8D, 0x00, 0x00, 0x07, 0x02, 0x00, 0x00,
				 0x00, 0x01, 0x00, 0x00, 0x00};
	uint8_t rsp[32];
	uint8_t old[32];

	fill_model(0x01U, 32U);
	(void)memcpy(old, model.file, sizeof(old));
	zassert_equal(raw(write, sizeof(write), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[0], 0x91U);
	zassert_equal(rsp[1], 0x9DU);
	zassert_mem_equal(model.file, old, sizeof(old), "the file was written");
	zassert_false(card.dirty);
}

/* A MACed read of 256 bytes needs 256 + 8 bytes and the status: when the stack's answer buffer
 * is smaller the card refuses with 7E and never writes past it.
 */
ZTEST(nfcs_ntag424_listen, test_maced_read_that_does_not_fit_refused)
{
	const uint8_t args[7] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00}; /* 256 bytes */
	uint8_t cmd[5U + 7U + 8U + 1U] = {0x90, 0xAD, 0x00, 0x00, 0x0F};
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t rsp[300];
	static const uint8_t zero[16];

	fill_model(0x01U, NTAG424_FILE_MAX);
	(void)memset(&card.session, 0, sizeof(card.session));
	mimc_aes128_init(&card.session.k_enc, zero);
	mimc_aes128_init(&card.session.k_mac, zero);
	card.session.valid = true;
	card.cmd_ctr = 0U;
	zassert_ok(mimc_ev2_cmd_mac(&card.session, 0U, CMD_READ_DATA, args, sizeof(args), NULL, 0U,
				    mac));
	(void)memcpy(&cmd[5], args, sizeof(args));
	mimc_ev2_mac_truncate_odd8(mac, &cmd[12]);
	cmd[20] = 0x00U;
	zassert_equal(raw(cmd, sizeof(cmd), rsp, 262U), 2U, "no part of the file is sent");
	zassert_equal(rsp[0], 0x91U);
	zassert_equal(rsp[1], 0x7EU);
}

/* The reader holds another key 0: the authentication is refused, the keyed file is not read,
 * and nothing derived stays in the card (the borrowed key rows are configuration).
 */
ZTEST(nfcs_ntag424_listen, test_wrong_key_leaves_no_session)
{
	static const struct mimc_desfire_key wrong_key = {
		.aid = {0, 0, 0}, .key_no = 0U, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = 16U,
		.key = {0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
			0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A}};
	static const struct mimc_ev2_session zero_session = {0};
	static const struct mimc_aes_ctx zero_ctx = {0};
	static const uint8_t zero_rnd[MIMC_EV2_RND_LEN] = {0};

	fill_model(0x01U, 32U);
	zassert_ok(do_read(&wrong_key, 1U));
	zassert_equal(read_model.file_size, 0U, "the keyed file was read");
	zassert_false(card.session.valid);
	zassert_mem_equal(&card.session, &zero_session, sizeof(zero_session));
	zassert_mem_equal(&card.auth_kx, &zero_ctx, sizeof(zero_ctx));
	zassert_mem_equal(card.rnd_b, zero_rnd, sizeof(zero_rnd));
	zassert_equal(card.auth_step, 0U);
	zassert_equal(card.auth_key_no, 0U);
	zassert_equal(card.cmd_ctr, 0U);
}

/* Without the read-back compare a card that kept other bytes is reported as written. */
ZTEST(nfcs_ntag424_listen, test_read_back_differs)
{
	fill_model(0x00U, 40U);
	air.corrupt_after_write = true;
	zassert_equal(do_write(NULL, 0U), -EIO);
	zassert_equal(wr.reason, MIMC_WRITE_R_VERIFY);
	zassert_equal(wr.at, 0);
	zassert_false(wr.verified);
	zassert_equal(wr.done, 40U, "everything was written");
}

/* Without the write error mapping a refused file or write is reported as a transport error. */
ZTEST(nfcs_ntag424_listen, test_write_outside_the_file_refused_by_the_card)
{
	/* 0x8D at offset 30, 4 bytes, in a 32-byte file: BE */
	const uint8_t wcmd[] = {0x90, 0x8D, 0x00, 0x00, 0x0B, 0x02, 30, 0, 0, 4, 0, 0,
				1,    2,    3,    4,    0x00};
	uint8_t rsp[32];

	fill_model(0x00U, 32U);
	zassert_equal(raw(wcmd, sizeof(wcmd), rsp, sizeof(rsp)), 2U);
	zassert_equal(rsp[1], 0xBEU);
	zassert_false(card.dirty);
}

/* Without the answer room taken from the stack a 256-byte file overflows its buffer. */
ZTEST(nfcs_ntag424_listen, test_whole_file_in_the_answer_buffer)
{
	fill_model(0x00U, NTAG424_FILE_MAX);
	zassert_ok(do_read(NULL, 0U));
	zassert_equal(read_model.file_size, NTAG424_FILE_MAX);
	zassert_mem_equal(read_model.file, model.file, NTAG424_FILE_MAX);
}

/* Without the room check an answer longer than the stack's buffer is cut or overruns it. */
ZTEST(nfcs_ntag424_listen, test_answer_that_does_not_fit_is_refused)
{
	const uint8_t read[] = {0x90, 0xAD, 0x00, 0x00, 0x07, 0x02, 0, 0, 0, 0, 1, 0, 0x00};
	uint8_t rsp[128];

	fill_model(0x00U, NTAG424_FILE_MAX);
	zassert_equal(raw(read, sizeof(read), rsp, 100U), 2U, "no part of the file is sent");
	zassert_equal(rsp[0], 0x91U);
	zassert_equal(rsp[1], 0x7EU);
}

/* Without the wipe on the events a reader that left keeps its session for the next one. */
ZTEST(nfcs_ntag424_listen, test_events_end_the_session_and_return_the_file)
{
	const struct nfcs_ce_profile *p = NULL;
	struct ntag424_nfcs_card *c;
	struct nfcs_event ev = {.type = NFCS_EVT_CE_ACTIVATED};
	const enum nfcs_event_type ends[] = {NFCS_EVT_CE_ACTIVATED, NFCS_EVT_CE_DEACTIVATED,
					     NFCS_EVT_FIELD};

	fill_model(0x01U, 64U);
	for (size_t i = 0U; i < ARRAY_SIZE(ends); i++) {
		dev.data.ntag424 = model;
		dev.dirty = false;
		zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
		c = p->user;
		/* The application's key rows are not in the model: the test gives the card's. */
		c->keys = &key0;
		c->key_count = 1U;
		c->rnd_b_fill = rnd_b_fill;
		air.card = c;
		zassert_ok(do_write(&key0, 1U));
		zassert_true(c->session.valid);
		zassert_true(c->dirty);
		zassert_mem_equal(dev.data.ntag424.file, model.file, 1U, "not returned yet");
		ev.type = ends[i];
		ev.field_present = false;
		mimc_nfcs_listen_event(&dev, &ev);
		zassert_false(c->session.valid, "session wiped on event %u", (unsigned int)ends[i]);
		zassert_equal(c->cmd_ctr, 0U);
		zassert_true(dev.dirty, "the file a reader wrote is back in the model");
		zassert_mem_equal(dev.data.ntag424.file, src_model.file, 64U);
		zassert_false(c->dirty);
		fill_model(0x01U, 64U);
	}
}

/* Without the field-present test a field that is still on ends the session. */
ZTEST(nfcs_ntag424_listen, test_field_on_keeps_the_session)
{
	const struct nfcs_ce_profile *p = NULL;
	struct ntag424_nfcs_card *c;
	struct nfcs_event ev = {.type = NFCS_EVT_FIELD, .field_present = true};

	fill_model(0x01U, 64U);
	dev.data.ntag424 = model;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	c = p->user;
	c->keys = &key0;
	c->key_count = 1U;
	c->rnd_b_fill = rnd_b_fill;
	air.card = c;
	zassert_ok(do_read(&key0, 1U));
	zassert_true(c->session.valid);
	mimc_nfcs_listen_event(&dev, &ev);
	zassert_true(c->session.valid);
}

ZTEST_SUITE(nfcs_ntag424_listen, NULL, NULL, before, NULL, NULL);
