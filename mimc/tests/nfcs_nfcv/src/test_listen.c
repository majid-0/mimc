/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO 15693-3 and SLIX card emulation on the nfc-stack path (mimc_nfcs_emul.c): the profile that
 * presents a card model (the frame kind NFCS_CE_FRAME_V_DEFINE of ce.h) and its frame handler,
 * driven the way the stack's pump drives it: one frame at a time, its CRC_V already removed, the
 * answer without its CRC_V. No radio of the stack's real ones listens on NFC-V, and the stack's
 * test support (include/nfc_stack/test/card_model.h) has no radio that listens, so no whole
 * listen session is run; the profile is reached through the dispatch of mimc_protocol_nfcs.h, as
 * the session does.
 *
 * The radio answers INVENTORY_REQ from the identity the profile gives, so the first frame the
 * handler sees is a request after it: a read, a write, a custom command. Every case starts there.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/iso15693_3.h>
#include <mimc/protocols/slix.h>

#include "protocols/mimc_protocol_nfcs.h"
#include "vframe.h"

#define RSP_CAP CONFIG_NFC_STACK_CE_FRAME_MAX

#define BLOCK_SIZE  4U
#define BLOCK_COUNT 8U

#define FLAGS_HIGH_RATE 0x02U
#define FLAGS_ADDRESSED 0x22U
#define CMD_READ_SINGLE  0x20U
#define CMD_WRITE_SINGLE 0x21U

/* UID, E0 first as the model keeps it. byte 1 is 04 (NXP), byte 2 is 01 and bits 4..3 of byte 3
 * are 01b: an ICODE SLIX2 (slix_type_of()).
 */
static const uint8_t uid[ISO15693_3_UID_LEN] = {0xE0, 0x04, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44};

static struct mimc_card dev;
static const struct nfcs_ce_profile *prof;

static void before(void *f)
{
	ARG_UNUSED(f);
	mimc_card_reset(&dev);
	prof = NULL;
}

static void after(void *f)
{
	ARG_UNUSED(f);
	mimc_nfcs_listen_stopped(&dev);
}

static size_t frame(const uint8_t *cmd, size_t n, uint8_t *rsp, enum nfcs_ce_action *act)
{
	size_t bits = 0U;

	*act = prof->fn(prof->user, cmd, n, rsp, RSP_CAP, &bits);
	zassert_equal(bits % 8U, 0U, "whole bytes");
	return (*act == NFCS_CE_SEND) ? (bits / 8U) : 0U;
}

static void field(bool present)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_FIELD, .field_present = present};

	mimc_nfcs_listen_event(&dev, &ev);
}

static void fill_iso(struct iso15693_3_data *d)
{
	(void)memcpy(d->uid, uid, sizeof(uid));
	d->dsfid = 0x5AU;
	d->has_dsfid = true;
	d->block_size = BLOCK_SIZE;
	d->block_count = BLOCK_COUNT;
	d->blocks_read = BLOCK_COUNT;
	for (size_t i = 0U; i < (BLOCK_SIZE * BLOCK_COUNT); i++) {
		d->data[i] = (uint8_t)(0x30U + i);
	}
}

static void model_v(void)
{
	dev.protocol = MIMC_PROTOCOL_ISO15693_3;
	fill_iso(&dev.data.iso15693_3);
}

static void model_slix(void)
{
	dev.protocol = MIMC_PROTOCOL_SLIX;
	fill_iso(&dev.data.slix.iso15693_3);
	dev.data.slix.has_signature = true;
	for (size_t i = 0U; i < SLIX_SIGNATURE_LEN; i++) {
		dev.data.slix.signature[i] = (uint8_t)(0xA0U + i);
	}
}

/* ---- ISO 15693-3 ---- */

/* Without the V row the card has no profile on the stack (-ENOTSUP); the identity the radio
 * answers INVENTORY_REQ from is the model's, its UID least significant byte first (INVENTORY_RES,
 * Digital 2.3 Figure 34), the model's being E0 first.
 */
ZTEST(nfcs_nfcv_listen, test_profile_presents_the_model)
{
	model_v();
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_ISO15693_3));
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_V);
	zassert_not_null(prof->fn);
	zassert_equal(prof->listen_v->dsfid, 0x5AU);
	for (size_t i = 0U; i < sizeof(uid); i++) {
		zassert_equal(prof->listen_v->uid[i], uid[sizeof(uid) - 1U - i], "byte %u",
			      (unsigned int)i);
	}
}

/* Without the CRC_V put back before the listener sees the request, and taken off its answer, a
 * request is not answered, or the answer is not a frame the stack can send.
 */
ZTEST(nfcs_nfcv_listen, test_read_single_block)
{
	const uint8_t req[3] = {FLAGS_HIGH_RATE, CMD_READ_SINGLE, 3U};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_v();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	n = frame(req, sizeof(req), rsp, &act);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(n, 1U + BLOCK_SIZE, "response flags and the block, no CRC_V");
	zassert_equal(rsp[0], 0x00U);
	zassert_mem_equal(&rsp[1], &dev.data.iso15693_3.data[3U * BLOCK_SIZE], BLOCK_SIZE);
}

/* An addressed request carries the UID on the air order (least significant byte first): a
 * listener given it the other way round is not addressed, and does not answer.
 */
ZTEST(nfcs_nfcv_listen, test_addressed_request_uses_the_air_order_of_the_uid)
{
	uint8_t req[2U + ISO15693_3_UID_LEN + 1U] = {FLAGS_ADDRESSED, CMD_READ_SINGLE};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_v();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		req[2U + i] = uid[ISO15693_3_UID_LEN - 1U - i];
	}
	req[2U + ISO15693_3_UID_LEN] = 1U;
	zassert_equal(frame(req, sizeof(req), rsp, &act), 1U + BLOCK_SIZE);
	zassert_mem_equal(&rsp[1], &dev.data.iso15693_3.data[BLOCK_SIZE], BLOCK_SIZE);

	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		req[2U + i] = uid[i];
	}
	zassert_equal(frame(req, sizeof(req), rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* Without the UID byte order of the answer (LSB first) a reader that asks again sees the UID
 * reversed: an INVENTORY that reaches the handler is answered with the DSFID and the UID as the
 * air has it.
 */
ZTEST(nfcs_nfcv_listen, test_inventory_after_activation)
{
	const uint8_t req[3] = {0x26U, 0x01U, 0x00U};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_v();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	n = frame(req, sizeof(req), rsp, &act);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(n, 2U + ISO15693_3_UID_LEN);
	zassert_equal(rsp[0], 0x00U);
	zassert_equal(rsp[1], 0x5AU);
	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		zassert_equal(rsp[2U + i], uid[ISO15693_3_UID_LEN - 1U - i]);
	}
}

/* A block a reader wrote goes back to the model when it lets go; without the flush the card the
 * application holds is the old one.
 */
ZTEST(nfcs_nfcv_listen, test_write_returns_to_the_model_when_the_field_goes)
{
	const uint8_t req[3U + BLOCK_SIZE] = {FLAGS_HIGH_RATE, CMD_WRITE_SINGLE, 2U, 0xDE, 0xAD, 0xBE,
					      0xEF};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_v();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(frame(req, sizeof(req), rsp, &act), 1U);
	zassert_equal(rsp[0], 0x00U);
	zassert_false(dev.dirty, "not returned yet");
	zassert_not_equal(dev.data.iso15693_3.data[2U * BLOCK_SIZE], 0xDEU);

	field(false);
	zassert_true(dev.dirty);
	zassert_equal(dev.data.iso15693_3.data[2U * BLOCK_SIZE], 0xDEU);
	zassert_equal(dev.data.iso15693_3.data[(2U * BLOCK_SIZE) + 3U], 0xEFU);
}

/* Without the listener's begin result passed on, a model it refuses (more blocks read than the
 * card has) has a profile and starts a card that answers wrong: -EINVAL.
 */
ZTEST(nfcs_nfcv_listen, test_inconsistent_model_is_refused)
{
	model_v();
	dev.data.iso15693_3.blocks_read = BLOCK_COUNT + 1U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -EINVAL);
}

/* ---- SLIX ---- */

/* The SLIX card is presented as an NFC-V card with its parent's identity, and the custom command
 * of the NXP family (READ SIGNATURE, manufacturer code 04) reaches the SLIX listener through the
 * parent: without the capture of the child's reply nothing is sent.
 */
ZTEST(nfcs_nfcv_listen, test_slix_signature)
{
	const uint8_t req[3] = {FLAGS_HIGH_RATE, 0xBDU, 0x04U};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_slix();
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_SLIX));
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_V);
	zassert_equal(prof->listen_v->uid[7], 0xE0U, "the identity of the parent");
	n = frame(req, sizeof(req), rsp, &act);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(n, 1U + SLIX_SIGNATURE_LEN);
	zassert_equal(rsp[0], 0x00U);
	zassert_mem_equal(&rsp[1], dev.data.slix.signature, SLIX_SIGNATURE_LEN);
}

/* Without the SLIX row's chain to its parent the standard commands of ISO 15693-3 get no answer:
 * they are answered through the SLIX listener too.
 */
ZTEST(nfcs_nfcv_listen, test_slix_standard_read)
{
	const uint8_t req[3] = {FLAGS_HIGH_RATE, CMD_READ_SINGLE, 0U};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_slix();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(frame(req, sizeof(req), rsp, &act), 1U + BLOCK_SIZE);
	zassert_mem_equal(&rsp[1], dev.data.slix.iso15693_3.data, BLOCK_SIZE);
}

/* Without the SLIX listener's UID check a card that is not a SLIX one is presented as such: the
 * listener refuses it.
 */
ZTEST(nfcs_nfcv_listen, test_slix_with_another_uid_is_refused)
{
	model_slix();
	dev.data.slix.iso15693_3.uid[1] = 0x02U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -EINVAL);
}

/* ---- the listener's own logic, one request at a time ---- */

#define FLAGS_SELECTED 0x12U
#define FLAGS_INVENTORY 0x26U
#define FLAGS_INV_AFI  0x36U

static uint8_t r_buf[RSP_CAP];
static size_t r_n;
static enum nfcs_ce_action r_act;

/* The card of these cases: 8 blocks of 4 bytes counting from 0, DSFID 5, AFI 10h,
 * IC reference 2, block 1 locked.
 */
static void model_eight_blocks(void)
{
	model_v();
	dev.data.iso15693_3.dsfid = 0x05U;
	dev.data.iso15693_3.has_afi = true;
	dev.data.iso15693_3.afi = 0x10U;
	dev.data.iso15693_3.has_ic_ref = true;
	dev.data.iso15693_3.ic_ref = 0x02U;
	for (size_t i = 0U; i < (BLOCK_SIZE * BLOCK_COUNT); i++) {
		dev.data.iso15693_3.data[i] = (uint8_t)i;
	}
	dev.data.iso15693_3.security[1] = 1U;
}

/* The card served afresh from the model as it is now (what a reader wrote and the card was not
 * let go of is not kept: the field goes first, field(false), where a case wants it kept).
 */
static void serve(void)
{
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
}

/* A request to the card @p to (model order UID, or NULL: no UID) and the handler's answer. */
static void req_to(const uint8_t *to, uint8_t flags, uint8_t cmd, const uint8_t *p, size_t n)
{
	uint8_t req[2U + 1U + ISO15693_3_UID_LEN + 16U];
	const size_t len = vframe_build(req, flags, cmd, to, p, n);

	zassert_true(len <= sizeof(req));
	r_n = frame(req, len, r_buf, &r_act);
}

/* A request to this card: addressed when @p addressed. */
static void req(uint8_t flags, uint8_t cmd, bool addressed, const uint8_t *p, size_t n)
{
	req_to(addressed ? uid : NULL, flags, cmd, p, n);
}

/* The answer is the response flags 00 and @p payload bytes (its CRC_V is the stack's). */
static void expect_ok_reply(size_t payload)
{
	zassert_equal(r_act, NFCS_CE_SEND, "no answer");
	zassert_equal(r_n, 1U + payload, "reply %u bytes", (unsigned int)r_n);
	zassert_equal(r_buf[0], 0x00U);
}

static void expect_err(uint8_t code)
{
	zassert_equal(r_act, NFCS_CE_SEND, "no answer");
	zassert_equal(r_n, 2U, "reply %u bytes", (unsigned int)r_n);
	zassert_equal(r_buf[0], 0x01U);
	zassert_equal(r_buf[1], code);
}

static void expect_none(void)
{
	zassert_not_equal(r_act, NFCS_CE_SEND, "answered with %u bytes", (unsigned int)r_n);
}

/* Fails if a card of more blocks than ISO 15693 has is presented (the listener refuses it). */
ZTEST(nfcs_nfcv_listen, test_a_model_the_listener_cannot_serve_is_refused)
{
	model_v();
	dev.data.iso15693_3.block_count = 257U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -EINVAL);
}

/* Fails if the AFI or the mask of an INVENTORY that reaches the card is not honoured, or a card
 * without an AFI answers a request for one. Its UID ends 44h.
 */
ZTEST(nfcs_nfcv_listen, test_inventory_afi_and_mask)
{
	static const uint8_t any[2] = {0x00, 0x00}; /* AFI 0 (any), mask 0 */
	static const uint8_t hit[2] = {0x10, 0x00};
	static const uint8_t miss[2] = {0x20, 0x00};
	static const uint8_t m_hit[2] = {0x08, 0x44};  /* the low 8 bits of the UID as sent */
	static const uint8_t m_miss[2] = {0x08, 0x45};
	static const uint8_t m_hit4[2] = {0x04, 0xF4}; /* only 4 bits count */
	static const uint8_t none[1] = {0x00};

	model_eight_blocks();
	serve();
	req(FLAGS_INVENTORY, 1U, false, none, 1U);
	expect_ok_reply(9U);
	zassert_equal(r_buf[1], 0x05U, "DSFID");
	zassert_equal(r_buf[2], 0x44U, "UID, least significant byte first");
	zassert_equal(r_buf[9], 0xE0U);

	req(FLAGS_INV_AFI, 1U, false, any, 2U);
	expect_ok_reply(9U);
	req(FLAGS_INV_AFI, 1U, false, hit, 2U);
	expect_ok_reply(9U);
	req(FLAGS_INV_AFI, 1U, false, miss, 2U);
	expect_none();

	req(FLAGS_INVENTORY, 1U, false, m_hit, 2U);
	expect_ok_reply(9U);
	req(FLAGS_INVENTORY, 1U, false, m_miss, 2U);
	expect_none();
	req(FLAGS_INVENTORY, 1U, false, m_hit4, 2U);
	expect_ok_reply(9U);
	req(FLAGS_INVENTORY, 1U, false, m_hit, 1U); /* the mask byte is missing: malformed */
	expect_none();

	dev.data.iso15693_3.has_afi = false; /* a card without AFI answers only AFI 0 */
	serve();
	req(FLAGS_INV_AFI, 1U, false, hit, 2U);
	expect_none();
	req(FLAGS_INV_AFI, 1U, false, any, 2U);
	expect_ok_reply(9U);
}

/* Fails if STAY QUIET, SELECT, RESET TO READY, another card's SELECT or a field cycle leave the
 * card in the wrong one of its states: what each state answers is the check.
 */
ZTEST(nfcs_nfcv_listen, test_stay_quiet_select_and_reset_to_ready)
{
	static const uint8_t blk0[1] = {0x00};
	static const uint8_t none[1] = {0x00};
	static const uint8_t other[ISO15693_3_UID_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};

	model_eight_blocks();
	serve();
	req(FLAGS_HIGH_RATE, CMD_READ_SINGLE, false, blk0, 1U); /* ready: a plain read is answered */
	expect_ok_reply(BLOCK_SIZE);
	req(FLAGS_SELECTED, CMD_READ_SINGLE, false, blk0, 1U); /* ready: selected mode is not for it */
	expect_none();
	req(0x32U, CMD_READ_SINGLE, true, blk0, 1U); /* both flags: ignored */
	expect_none();
	req(FLAGS_ADDRESSED, CMD_READ_SINGLE, true, blk0, 1U);
	expect_ok_reply(BLOCK_SIZE);

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_STAY_QUIET, true, NULL, 0U);
	expect_none();
	req(FLAGS_INVENTORY, 1U, false, none, 1U); /* quiet: inventory ignored */
	expect_none();
	req(FLAGS_HIGH_RATE, CMD_READ_SINGLE, false, blk0, 1U); /* not addressed: ignored */
	expect_none();
	req(FLAGS_ADDRESSED, CMD_READ_SINGLE, true, blk0, 1U); /* addressed: answered */
	expect_ok_reply(BLOCK_SIZE);
	req_to(other, FLAGS_ADDRESSED, CMD_READ_SINGLE, blk0, 1U); /* another UID: ignored */
	expect_none();

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_SELECT, true, NULL, 0U);
	expect_ok_reply(0U);
	req(FLAGS_SELECTED, CMD_READ_SINGLE, false, blk0, 1U);
	expect_ok_reply(BLOCK_SIZE);
	req(FLAGS_INVENTORY, 1U, false, none, 1U); /* selected: inventory answered */
	expect_ok_reply(9U);

	req_to(other, FLAGS_ADDRESSED, ISO15693_3_CMD_SELECT, NULL, 0U); /* another is selected */
	expect_none();
	req(FLAGS_SELECTED, CMD_READ_SINGLE, false, blk0, 1U); /* ready again */
	expect_none();

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_SELECT, true, NULL, 0U);
	req(FLAGS_SELECTED, ISO15693_3_CMD_RESET_TO_READY, false, NULL, 0U);
	expect_ok_reply(0U);
	req(FLAGS_SELECTED, CMD_READ_SINGLE, false, blk0, 1U);
	expect_none();
	req(FLAGS_HIGH_RATE, CMD_READ_SINGLE, false, blk0, 1U);
	expect_ok_reply(BLOCK_SIZE);

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_STAY_QUIET, true, NULL, 0U);
	field(false); /* a field cycle: ready again */
	req(FLAGS_HIGH_RATE, CMD_READ_SINGLE, false, blk0, 1U);
	expect_ok_reply(BLOCK_SIZE);
}

/* 12h is the standard's block-locked code, 10h block-not-available. Fails if a write to a locked
 * block is not 12, to a block the card has not 10, or a refused write changes the card.
 */
ZTEST(nfcs_nfcv_listen, test_write_to_a_locked_or_missing_block_is_an_error)
{
	static const uint8_t w[5] = {0x01, 9, 9, 9, 9};
	static const uint8_t far[5] = {200, 9, 9, 9, 9};

	model_eight_blocks();
	serve();
	req(FLAGS_ADDRESSED, CMD_WRITE_SINGLE, true, w, sizeof(w)); /* block 1: locked */
	expect_err(ISO15693_3_ERR_LOCKED);
	req(FLAGS_ADDRESSED, CMD_WRITE_SINGLE, true, far, sizeof(far));
	expect_err(ISO15693_3_ERR_BLOCK_NA);
	req(FLAGS_ADDRESSED, CMD_WRITE_SINGLE, true, w, 3U); /* wrong length */
	expect_err(ISO15693_3_ERR_FORMAT);
	field(false);
	zassert_false(dev.dirty, "a refused write is not a change");
	zassert_equal(dev.data.iso15693_3.data[BLOCK_SIZE], 4U);
}

/* Fails if a block written is not read back, a lock is not kept (or taken twice), a locked block
 * is written, a WRITE MULTIPLE has the wrong length accepted, or any of it is not given back to
 * the card model when the reader lets go.
 */
ZTEST(nfcs_nfcv_listen, test_write_lock_and_write_multiple)
{
	static const uint8_t w[5] = {0x02, 0xA1, 0xA2, 0xA3, 0xA4};
	static const uint8_t lock[1] = {0x02};
	static const uint8_t wm[10] = {0x04, 0x01, 1, 2, 3, 4, 5, 6, 7, 8};
	static const uint8_t rd[1] = {0x02};

	model_eight_blocks();
	serve();
	req(FLAGS_ADDRESSED, CMD_WRITE_SINGLE, true, w, sizeof(w));
	expect_ok_reply(0U);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_READ_BLOCK, true, rd, 1U);
	expect_ok_reply(BLOCK_SIZE);
	zassert_equal(r_buf[1], 0xA1U);

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_LOCK_BLOCK, true, lock, 1U);
	expect_ok_reply(0U);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_LOCK_BLOCK, true, lock, 1U);
	expect_err(ISO15693_3_ERR_ALREADY_LOCKED);
	req(FLAGS_ADDRESSED, CMD_WRITE_SINGLE, true, w, sizeof(w));
	expect_err(ISO15693_3_ERR_LOCKED);

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_WRITE_MULTI, true, wm, sizeof(wm));
	expect_ok_reply(0U);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_WRITE_MULTI, true, wm, sizeof(wm) - 1U);
	expect_err(ISO15693_3_ERR_FORMAT);

	field(false);
	zassert_true(dev.dirty);
	zassert_mem_equal(&dev.data.iso15693_3.data[2U * BLOCK_SIZE], &w[1], BLOCK_SIZE);
	zassert_equal(dev.data.iso15693_3.security[2], 1U);
	zassert_mem_equal(&dev.data.iso15693_3.data[4U * BLOCK_SIZE], &wm[2], 8U);
}

/* Fails if READ MULTIPLE (with or without the status bytes), the security status, the system
 * information or an unknown command is answered wrong, or a read past the card is not 10h.
 */
ZTEST(nfcs_nfcv_listen, test_read_multiple_security_status_and_system_information)
{
	static const uint8_t rm[2] = {0x01, 0x02}; /* blocks 1 to 3 */
	static const uint8_t far[2] = {0x06, 0x03};
	static const uint8_t all[2] = {0x00, 0x07};

	model_eight_blocks();
	serve();
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_READ_MULTI, true, rm, 2U);
	expect_ok_reply(3U * BLOCK_SIZE);
	zassert_mem_equal(&r_buf[1], &dev.data.iso15693_3.data[BLOCK_SIZE], 3U * BLOCK_SIZE);
	req(0x62U, ISO15693_3_CMD_READ_MULTI, true, rm, 2U); /* the option: and the status bytes */
	expect_ok_reply(3U + (3U * BLOCK_SIZE));
	zassert_equal(r_buf[1], 1U, "block 1 is locked");
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_READ_MULTI, true, far, 2U);
	expect_err(ISO15693_3_ERR_BLOCK_NA);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_GET_BLOCKS_SECURITY, true, all, 2U);
	expect_ok_reply(BLOCK_COUNT);
	zassert_equal(r_buf[1], 0U);
	zassert_equal(r_buf[2], 1U);

	req(FLAGS_ADDRESSED, ISO15693_3_CMD_GET_SYSTEM_INFO, true, NULL, 0U);
	expect_ok_reply(1U + ISO15693_3_UID_LEN + 1U + 1U + 2U + 1U);
	zassert_equal(r_buf[1], 0x0FU, "DSFID, AFI, memory size and IC reference");
	zassert_equal(r_buf[10], 0x05U, "DSFID");
	zassert_equal(r_buf[11], 0x10U, "AFI");
	zassert_equal(r_buf[12], BLOCK_COUNT - 1U);
	zassert_equal(r_buf[13], BLOCK_SIZE - 1U);
	zassert_equal(r_buf[14], 0x02U, "IC reference");

	req(FLAGS_ADDRESSED, 0x03U, true, NULL, 0U); /* an unknown command */
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
}

/* Fails if a READ MULTIPLE whose answer is over 128 bytes is answered (it is not, as a SLIX2's
 * is not): the frame buffer of this build holds it, so the listener's own limit decides. The
 * smaller read next to it is answered, so that silence is not a card that answers nothing.
 */
ZTEST(nfcs_nfcv_listen, test_a_read_that_does_not_fit_a_frame_is_not_answered)
{
	static const uint8_t four[2] = {0x00, 0x02};
	static const uint8_t eight[2] = {0x00, 0x07};

	model_v();
	dev.data.iso15693_3.block_size = 32U;
	dev.data.iso15693_3.block_count = 16U;
	dev.data.iso15693_3.blocks_read = 16U;
	serve();
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_READ_MULTI, true, four, 2U); /* 3 x 32 = 96 bytes */
	expect_ok_reply(96U);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_READ_MULTI, true, eight, 2U); /* 8 x 32 = 256 bytes */
	expect_none();
}

/* Fails if the AFI or the DSFID is not written, or is written when locked, a lock taken twice, or
 * a DSFID lock accepted on a card that has none.
 */
ZTEST(nfcs_nfcv_listen, test_afi_and_dsfid_write_and_lock)
{
	static const uint8_t v[1] = {0x77};

	model_eight_blocks();
	serve();
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_WRITE_AFI, true, v, 1U);
	expect_ok_reply(0U);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_LOCK_AFI, true, NULL, 0U);
	expect_ok_reply(0U);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_WRITE_AFI, true, v, 1U);
	expect_err(ISO15693_3_ERR_LOCKED);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_LOCK_AFI, true, NULL, 0U);
	expect_err(ISO15693_3_ERR_ALREADY_LOCKED);
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_WRITE_DSFID, true, v, 1U);
	expect_ok_reply(0U);
	field(false);
	zassert_equal(dev.data.iso15693_3.afi, 0x77U);
	zassert_true(dev.data.iso15693_3.lock_afi);
	zassert_equal(dev.data.iso15693_3.dsfid, 0x77U);

	dev.data.iso15693_3.has_dsfid = false;
	serve();
	req(FLAGS_ADDRESSED, ISO15693_3_CMD_LOCK_DSFID, true, NULL, 0U);
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
}

/* Fails if a custom command of this card's manufacturer is not "not supported" for a card with no
 * extension (a SLIX card's are the SLIX cases), or one of another manufacturer, or addressed to
 * another card, is answered.
 */
ZTEST(nfcs_nfcv_listen, test_custom_commands_are_error_01_for_a_plain_card)
{
	static const uint8_t nxp[2] = {0x04, 0x99};
	static const uint8_t other_mfg[2] = {0x05, 0x99};
	static const uint8_t other[ISO15693_3_UID_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};

	model_eight_blocks();
	serve();
	req(FLAGS_ADDRESSED, 0xABU, true, nxp, sizeof(nxp));
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	req(FLAGS_HIGH_RATE, 0xABU, false, nxp, sizeof(nxp)); /* the non-addressed form too */
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	req(FLAGS_ADDRESSED, 0xABU, true, other_mfg, sizeof(other_mfg));
	expect_none();
	req_to(other, FLAGS_ADDRESSED, 0xABU, nxp, sizeof(nxp));
	expect_none();
}

/* Fails if a frame of flags only, or an empty one, is answered, or leaves the card unable to
 * answer the next request.
 */
ZTEST(nfcs_nfcv_listen, test_short_frames_are_dropped)
{
	static const uint8_t blk0[1] = {0x00};
	const uint8_t flags_only[1] = {FLAGS_HIGH_RATE};

	model_eight_blocks();
	serve();
	r_n = frame(flags_only, sizeof(flags_only), r_buf, &r_act);
	expect_none();
	r_n = frame(flags_only, 0U, r_buf, &r_act);
	expect_none();
	req(FLAGS_HIGH_RATE, CMD_READ_SINGLE, false, blk0, 1U);
	expect_ok_reply(BLOCK_SIZE);
}

ZTEST_SUITE(nfcs_nfcv_listen, NULL, NULL, before, after, NULL);
