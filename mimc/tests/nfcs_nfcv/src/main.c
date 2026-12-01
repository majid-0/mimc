/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO 15693-3 and SLIX on the nfc-stack path (iso15693_3_nfcs.c, slix_nfcs.c). Two kinds of
 * case. The first runs the read as a session does: a small ISO 15693 / SLIX card (vcard.h) as an
 * NFC-V card model on the antenna of zephyr-nfc-stack's emulated ST25R3916B or, in the scenario
 * with TEST_READER=PN7160, of its emulated PN7160, the frames through the stack, its backend and
 * the chip. The second hands the read the
 * same card behind a scripted exchange (struct mimc_nfcs_io), for what a chip would not pass
 * on: a card that stays silent, a stack that refuses the call.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/rw.h>
#include <nfc_stack/stack.h>
#include <nfc_stack/test/card_model.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/protocols/iso15693_3.h>
#include <mimc/protocols/slix.h>

#include "file_drv.h"
#include "proto_fixtures.h"
#include "protocols/iso15693_3/iso15693_3_nfcs.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocols_test_support.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/slix/slix_nfcs.h"
#include "vcard.h"

#define FIND_TIMEOUT K_SECONDS(10)

/* The most data one request asks for: the stack's own Type 5 layer reads 64 bytes at a time
 * (NFCS_T5T_WIN_MAX), and the ST25R3916 holds 127 bytes of frame in all.
 */
#define READ_MAX 64U

#define MEM_MAX  1024U

/* Model order, E0 first. */
static const uint8_t uid_slix2[ISO15693_3_UID_LEN] = {0xE0, 0x04, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44};
static const uint8_t uid_slix_s[ISO15693_3_UID_LEN] = {0xE0, 0x04, 0x02, 0x00, 0x55, 0x66, 0x77, 0x88};
static const uint8_t uid_plain[ISO15693_3_UID_LEN] = {0xE0, 0x07, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04};
static const uint8_t uid_slix_plain[ISO15693_3_UID_LEN] = {0xE0, 0x04, 0x01, 0x10, 0x99, 0xAA, 0xBB, 0xCC};

/* The reader the card is on: the emulated ST25R3916B, or the emulated PN7160 (the NCI backend) in
 * the scenario with -DTEST_READER=PN7160.
 */
#if defined(TEST_READER_PN7160)
#define CHIP_NODE DT_NODELABEL(nfcs_emul_pn7160)
#else
#define CHIP_NODE DT_NODELABEL(nfcs_emul_st25r)
#endif

NFCS_STACK_DT_DEFINE(nfcv_stack, CHIP_NODE);

static struct vcard card;
static uint8_t mem[MEM_MAX];
static uint8_t sec[256];
static struct iso15693_3_data iso;
static struct slix_data slix;

static void reset_hooks(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&iso, 0xA5, sizeof(iso)); /* a read sets every field it reports */
	(void)memset(&slix, 0xA5, sizeof(slix));
}

/* @p blocks blocks of @p bs bytes with a content that tells every block and byte apart, and a
 * security status of 1 on every fifth block.
 */
static void make_card(const uint8_t *uid, uint16_t blocks, uint8_t bs)
{
	zassert_true(((size_t)blocks * bs) <= sizeof(mem));
	for (size_t i = 0U; i < ((size_t)blocks * bs); i++) {
		mem[i] = (uint8_t)((i * 7U) + (i / 251U) + 3U);
	}
	for (uint16_t b = 0U; b < blocks; b++) {
		sec[b] = ((b % 5U) == 0U) ? 1U : 0U;
	}
	vcard_init(&card, uid, mem, sec, blocks, bs);
	card.has_dsfid = true;
	card.dsfid = 0x11U;
	card.has_afi = true;
	card.afi = 0x22U;
	card.has_ic = true;
	card.ic = 0x03U;
}

/* A SLIX2: the NXP information (pointer 20, condition 11, AFI and DSFID locked) and a signature. */
static void make_slix2(void)
{
	make_card(uid_slix2, 80U, 4U);
	card.nxp_info = true;
	card.has_sig = true;
	(void)memcpy(card.nxp, (const uint8_t[]){0x20U, 0x11U, 0x05U, 0xFFU, 0x34U, 0x00U, 0x00U},
		     sizeof(card.nxp));
	for (size_t i = 0U; i < sizeof(card.sig); i++) {
		card.sig[i] = (uint8_t)(0xC0U + i);
	}
}

/* ---- the card on the emulated reader ---- */

typedef int (*run_fn)(const struct mimc_nfcs_io *io, const struct nfcs_target *target);

/* The card as an NFC-V card model on the reader's antenna: a session polls NFC-V, finds
 * it and runs @p fn on the target, as the session runner does.
 */
static int run_with(nfcs_card_model_frame_fn frame_fn, void *user, const uint8_t *uid_model,
		    uint8_t dsfid, run_fn fn)
{
	const struct device *chip = DEVICE_DT_GET(CHIP_NODE);
	const struct nfcs_discovery_cfg cfg = {.poll_techs = NFCS_TECH_BIT(NFCS_TECH_V)};
	struct nfcs_card_model model;
	struct nfcs_card_model_v id = {.dsfid = dsfid};
	struct nfcs_event evt = {0};
	struct mimc_nfcs_io io;
	int ret;

	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		id.uid[i] = uid_model[ISO15693_3_UID_LEN - 1U - i]; /* on the air: LSB first */
	}
	zassert_ok(nfcs_card_model_init_v_frame(&model, &id, frame_fn, user));
	zassert_ok(nfcs_card_model_place(chip, &model));
	zassert_ok(nfcs_start(&nfcv_stack, &cfg));
	ret = nfcs_process(&nfcv_stack, &evt, FIND_TIMEOUT);
	zassert_ok(ret, "the reader did not find the card: %d", ret);
	zassert_equal(evt.type, NFCS_EVT_TARGET_FOUND);
	zassert_equal(evt.target->tech, NFCS_TECH_V);
	zassert_equal(evt.target->protocol, NFCS_PROTO_T5T);
	mimc_nfcs_io_of_stack(&io, &nfcv_stack, evt.target);
	card.total = 0U; /* the stack's own probes are not the read's */
	(void)memset(card.seen, 0, sizeof(card.seen));
	ret = fn(&io, evt.target);
	zassert_ok(nfcs_stop(&nfcv_stack));
	zassert_ok(nfcs_card_model_remove(chip));
	return ret;
}

static int run_on_chip(run_fn fn)
{
	return run_with(vcard_frame, &card, card.uid, 0U, fn);
}

/* ---- mimc's own card: a listener of the product, hosted as the frame handler of a card ---- */

static struct mimc_card own;
static const struct nfcs_ce_profile *own_prof;
static struct fdrv own_drv;

/* The profile mimc_nfcs_listen_profile() gives (the listener behind NFCS_CE_FRAME_V_DEFINE, its
 * CRC_V put back before it and taken off its answer) as the frame function of a card model: what
 * a session would present on a radio that listens on NFC-V, on the stack's emulated reader.
 */
static enum nfcs_card_model_action own_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					     uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	ARG_UNUSED(user);
	*rsp_bits = 0U;
	return (own_prof->fn(own_prof->user, cmd, cmd_len, rsp, rsp_cap, rsp_bits) == NFCS_CE_SEND)
		       ? NFCS_CARD_MODEL_SEND
		       : NFCS_CARD_MODEL_SILENT;
}

/* The card of the fixture @p name (a Flipper Zero ".nfc" file) is presented. */
static void own_card(uint8_t protocol, const char *name)
{
	const struct proto_fixture *fx = proto_fixture_get(name);

	zassert_not_null(fx, "fixture %s", name);
	mimc_nfcs_listen_stopped(&own);
	mimc_card_reset(&own);
	own.protocol = protocol;
	if (protocol == MIMC_PROTOCOL_SLIX) {
		fdrv_begin_slix(&own_drv, &own.data.slix);
	} else {
		fdrv_begin_iso15693_3(&own_drv, &own.data.iso15693_3);
	}
	zassert_ok(fdrv_text(&own_drv, fx->text, fx->len), "load %s", name);
	zassert_ok(mimc_nfcs_listen_profile(&own, &own_prof));
}

/* ---- the card behind a scripted exchange ---- */

struct script {
	int err;          /* the exchanges after @c ok return it (0: the card answers) */
	uint32_t ok;      /* exchanges the card answers before that */
	uint32_t calls;
};

static struct script script;

static int script_xchg(void *ctx, struct nfcs_xfer *x)
{
	struct script *s = ctx;
	uint8_t buf[MEM_MAX / 4U];
	size_t bits = 0U;

	s->calls++;
	if ((s->err != 0) && (s->calls > s->ok)) {
		return s->err;
	}
	if (vcard_frame(&card, x->tx, x->tx_len, buf, sizeof(buf), &bits) != NFCS_CARD_MODEL_SEND) {
		return -ETIMEDOUT;
	}
	zassert_true((bits / 8U) <= x->rx_cap, "the answer does not fit the buffer: %u > %u",
		     (unsigned int)(bits / 8U), (unsigned int)x->rx_cap);
	(void)memcpy(x->rx, buf, bits / 8U);
	x->rx_len = bits / 8U;
	x->rx_last_bits = 0U;
	return 0;
}

static struct mimc_nfcs_io scripted_io(void)
{
	script = (struct script){0};
	return (struct mimc_nfcs_io){.xchg = script_xchg, .ctx = &script, .max_xfer = 255U};
}

/* ---- the family calls under test ---- */

static void take_uid(struct iso15693_3_data *d, const uint8_t *uid)
{
	(void)memset(d, 0, sizeof(*d));
	(void)memcpy(d->uid, uid, ISO15693_3_UID_LEN);
}

static int iso_read(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	uint8_t uid[ISO15693_3_UID_LEN];
	int ret = iso15693_3_nfcs_uid(target, uid);

	if (ret == 0) {
		take_uid(&iso, uid);
		ret = iso15693_3_nfcs_read(io, &iso);
	}
	return ret;
}

static int slix_read(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	uint8_t uid[ISO15693_3_UID_LEN];
	int ret = iso15693_3_nfcs_uid(target, uid);

	if (ret == 0) {
		slix_reset(&slix);
		(void)memcpy(slix.iso15693_3.uid, uid, sizeof(uid));
		ret = slix_nfcs_read(io, &slix);
	}
	return ret;
}

static void expect_card(const struct iso15693_3_data *d, uint16_t blocks, uint8_t bs,
			uint16_t read)
{
	zassert_equal(d->block_count, blocks, "%u", d->block_count);
	zassert_equal(d->block_size, bs);
	zassert_equal(d->blocks_read, read, "%u", d->blocks_read);
	zassert_mem_equal(d->data, mem, (size_t)read * bs);
	zassert_mem_equal(d->security, sec, read);
}

/* ---- ISO 15693-3 ---- */

/* Fails if not: the UID of the target is its on-air bytes reversed (E0 first). */
ZTEST(nfcs_nfcv, test_uid_of_the_target_is_in_model_order)
{
	uint8_t uid[ISO15693_3_UID_LEN] = {0};
	struct nfcs_target t = {.tech = NFCS_TECH_V, .protocol = NFCS_PROTO_T5T, .id_len = 8U};

	for (size_t i = 0U; i < 8U; i++) {
		t.id[i] = (uint8_t)(0x10U + i);
	}
	t.id[7] = 0xE0U;
	zassert_ok(iso15693_3_nfcs_uid(&t, uid));
	for (size_t i = 0U; i < 8U; i++) {
		zassert_equal(uid[i], t.id[7U - i], "byte %u", (unsigned int)i);
	}
	t.id_len = 7U;
	zassert_equal(iso15693_3_nfcs_uid(&t, uid), -ENODEV, "a short identifier");
	t.id_len = 8U;
	t.id[7] = 0x00U;
	zassert_equal(iso15693_3_nfcs_uid(&t, uid), -ENODEV, "not an E0 UID");
	t.id[7] = 0xE0U;
	t.tech = NFCS_TECH_A;
	zassert_equal(iso15693_3_nfcs_uid(&t, uid), -ENODEV, "not an NFC-V target");
}

/* Fails if the read drops a block, a chunk or the security status. */
ZTEST(nfcs_nfcv, test_reads_every_block_and_the_security_status)
{
	make_card(uid_plain, 80U, 4U);
	zassert_ok(run_on_chip(iso_read));
	expect_card(&iso, 80U, 4U, 80U);
	zassert_mem_equal(iso.uid, uid_plain, sizeof(uid_plain));
	zassert_true(iso.has_dsfid && iso.has_afi && iso.has_ic_ref);
	zassert_equal(iso.dsfid, 0x11U);
	zassert_equal(iso.afi, 0x22U);
	zassert_equal(iso.ic_ref, 0x03U);
	zassert_equal(card.unaddressed, 0U, "every request is addressed to the card's UID");
	zassert_equal(card.seen[ISO15693_3_CMD_READ_MULTI], DIV_ROUND_UP(80U * 4U, READ_MAX),
		      "one READ MULTIPLE per chunk of at most %u bytes", READ_MAX);
	zassert_equal(card.seen[ISO15693_3_CMD_READ_BLOCK], 0U, "no single READ: none was refused");
}

/* Fails if a block size of 32 (the 5-bit field's top) or the chunk of two blocks is wrong. */
ZTEST(nfcs_nfcv, test_blocks_of_32_bytes)
{
	make_card(uid_plain, 16U, 32U);
	zassert_ok(run_on_chip(iso_read));
	expect_card(&iso, 16U, 32U, 16U);
}

/* Fails if a refused READ MULTIPLE (error 01) does not fall back to single reads. */
ZTEST(nfcs_nfcv, test_refused_read_multiple_falls_back_to_single_blocks)
{
	make_card(uid_plain, 40U, 4U);
	card.refuse[ISO15693_3_CMD_READ_MULTI] = ISO15693_3_ERR_NOT_SUPPORTED;
	zassert_ok(run_on_chip(iso_read));
	expect_card(&iso, 40U, 4U, 40U);
	zassert_equal(card.seen[ISO15693_3_CMD_READ_MULTI], 1U, "READ MULTIPLE is tried once");
	zassert_equal(card.seen[ISO15693_3_CMD_READ_BLOCK], 40U);
}

/* Fails if a block the card cannot give (error 10) is an error, or is read past. */
ZTEST(nfcs_nfcv, test_a_block_error_leaves_a_partial_card)
{
	make_card(uid_plain, 80U, 4U);
	card.fail_from = 50U; /* the chunks cover 16 blocks: the fourth, 48 to 63, fails */
	zassert_ok(run_on_chip(iso_read));
	zassert_equal(iso.block_count, 80U);
	zassert_equal(iso.blocks_read, 48U, "%u", iso.blocks_read);
	zassert_mem_equal(iso.data, mem, 48U * 4U);
	zassert_mem_equal(iso.security, sec, 48U);
}

/* Fails if a card whose GET SYSTEM INFORMATION is refused is not the UID alone. */
ZTEST(nfcs_nfcv, test_no_system_information_is_the_uid_alone)
{
	make_card(uid_plain, 80U, 4U);
	card.refuse[ISO15693_3_CMD_GET_SYSTEM_INFO] = ISO15693_3_ERR_NOT_SUPPORTED;
	zassert_ok(run_on_chip(iso_read));
	zassert_equal(iso.block_count, 0U);
	zassert_equal(iso.blocks_read, 0U);
	zassert_mem_equal(iso.uid, uid_plain, sizeof(uid_plain));
	zassert_equal(card.seen[ISO15693_3_CMD_READ_MULTI], 0U, "nothing is read without a size");
}

/* Fails if a card larger than the build is not kept partial, at the build's ceilings. */
ZTEST(nfcs_nfcv, test_a_card_larger_than_the_build_is_partial)
{
	const uint16_t kept = (uint16_t)MIN(MIN(256U, (uint16_t)CONFIG_MIMC_ISO15693_3_MAX_BLOCKS),
					    sizeof(iso.data) / 4U);

	make_card(uid_plain, 256U, 4U);
	zassert_ok(run_on_chip(iso_read));
	zassert_equal(iso.block_count, 256U, "%u", iso.block_count);
	zassert_equal(iso.blocks_read, kept, "%u", iso.blocks_read);
	zassert_mem_equal(iso.data, mem, (size_t)kept * 4U);
	zassert_mem_equal(iso.security, sec, kept);
}

/* ---- SLIX ---- */

/* The NXP commands are custom ones (flags, command, manufacturer code, UID): nfc-stack's NFC-V
 * card model reads bytes 2 to 9 of every addressed request as the UID, so it drops them as meant
 * for another card. They are therefore run on the scripted exchange; the chip runs below show
 * that the card's blocks are read whole all the same.
 */
static int slix_read_scripted(const uint8_t *uid)
{
	struct mimc_nfcs_io io = scripted_io();

	slix_reset(&slix);
	(void)memcpy(slix.iso15693_3.uid, uid, ISO15693_3_UID_LEN);
	return slix_nfcs_read(&io, &slix);
}

/* Fails if the SLIX2 reads miss the NXP information, the lock bits or the signature. */
ZTEST(nfcs_nfcv, test_slix2_reads_the_nxp_information_and_the_signature)
{
	make_slix2();
	zassert_ok(slix_read_scripted(uid_slix2));
	expect_card(&slix.iso15693_3, 80U, 4U, 80U);
	zassert_equal(slix_data_type(&slix), SLIX_TYPE_SLIX2);
	zassert_equal(slix.protection_pointer, 0x20U);
	zassert_equal(slix.protection_condition, 0x11U);
	zassert_true(slix.iso15693_3.lock_afi, "bit 0 of the lock byte");
	zassert_true(slix.iso15693_3.lock_dsfid, "bit 2");
	zassert_false(slix.lock_eas);
	zassert_false(slix.lock_ppl);
	zassert_true(slix.has_signature);
	zassert_mem_equal(slix.signature, card.sig, sizeof(card.sig));
	zassert_equal(card.seen[SLIX_CMD_GET_NXP_SYSTEM_INFO], 1U);
	zassert_equal(card.seen[SLIX_CMD_READ_SIGNATURE], 1U);
	zassert_equal(card.unaddressed, 0U, "the custom commands are addressed to the card's UID");
	/* nothing is learned about the passwords: the read never sends one */
	zassert_equal(slix.password_set, 0U);
	zassert_false(slix.privacy);
	zassert_equal(slix.capabilities, SLIX_CAP_DEFAULT);
}

/* Fails if the lock byte of GET NXP SYSTEM INFORMATION is read wrong: with all four bits set the
 * AFI, EAS, DSFID and PPL locks are all set (the case above has 05h: AFI and DSFID only), and
 * with 09h (AFI and PPL) the EAS and DSFID locks are not, so no two of the bits are swapped.
 */
ZTEST(nfcs_nfcv, test_slix2_lock_bits_of_the_nxp_information)
{
	make_slix2();
	(void)memcpy(card.nxp, (const uint8_t[]){0x05U, 0x22U, 0x0FU, 0xFFU, 0x34U, 0x00U, 0x00U},
		     sizeof(card.nxp));
	zassert_ok(slix_read_scripted(uid_slix2));
	zassert_equal(slix.protection_pointer, 0x05U);
	zassert_equal(slix.protection_condition, 0x22U);
	zassert_true(slix.lock_eas);
	zassert_true(slix.lock_ppl);
	zassert_true(slix.iso15693_3.lock_dsfid);
	zassert_true(slix.iso15693_3.lock_afi);

	card.nxp[2] = 0x09U;
	zassert_ok(slix_read_scripted(uid_slix2));
	zassert_true(slix.iso15693_3.lock_afi);
	zassert_true(slix.lock_ppl);
	zassert_false(slix.lock_eas);
	zassert_false(slix.iso15693_3.lock_dsfid);
}

/* Fails if a SLIX-S is sent GET NXP SYSTEM INFORMATION (SLIX2 only) or not READ SIGNATURE. */
ZTEST(nfcs_nfcv, test_slix_s_reads_the_signature_only)
{
	make_card(uid_slix_s, 80U, 4U);
	card.has_sig = true;
	for (size_t i = 0U; i < sizeof(card.sig); i++) {
		card.sig[i] = (uint8_t)(0x40U + i);
	}
	zassert_ok(slix_read_scripted(uid_slix_s));
	zassert_equal(slix_data_type(&slix), SLIX_TYPE_SLIX_S);
	zassert_equal(card.seen[SLIX_CMD_GET_NXP_SYSTEM_INFO], 0U);
	zassert_equal(card.seen[SLIX_CMD_READ_SIGNATURE], 1U);
	zassert_true(slix.has_signature);
	zassert_mem_equal(slix.signature, card.sig, sizeof(card.sig));
	zassert_equal(slix.protection_condition, 0U, "no NXP system information, no condition");
}

/* Fails if a plain SLIX (no NXP system information, no signature) is sent either command, or its
 * blocks are not read.
 */
ZTEST(nfcs_nfcv, test_plain_slix_sends_no_nxp_command)
{
	make_card(uid_slix_plain, 80U, 4U);
	zassert_ok(slix_read_scripted(uid_slix_plain));
	zassert_equal(slix_data_type(&slix), SLIX_TYPE_SLIX);
	expect_card(&slix.iso15693_3, 80U, 4U, 80U);
	zassert_equal(card.seen[SLIX_CMD_GET_NXP_SYSTEM_INFO], 0U);
	zassert_equal(card.seen[SLIX_CMD_READ_SIGNATURE], 0U);
	zassert_false(slix.has_signature);
}

/* Fails if a read of a SLIX2, a SLIX-S or a plain SLIX sends GET RANDOM NUMBER, SET PASSWORD or
 * ENABLE PRIVACY: the read never tries a password. Each read is shown to have read the card.
 */
ZTEST(nfcs_nfcv, test_password_commands_are_never_sent)
{
	const uint8_t *const uids[] = {uid_slix2, uid_slix_s, uid_slix_plain};

	for (size_t i = 0U; i < ARRAY_SIZE(uids); i++) {
		make_slix2();
		(void)memcpy(card.uid, uids[i], ISO15693_3_UID_LEN);
		zassert_ok(slix_read_scripted(uids[i]));
		expect_card(&slix.iso15693_3, 80U, 4U, 80U);
		zassert_equal(card.seen[SLIX_CMD_GET_RANDOM_NUMBER], 0U, "type %u", (unsigned int)i);
		zassert_equal(card.seen[SLIX_CMD_SET_PASSWORD], 0U);
		zassert_equal(card.seen[SLIX_CMD_ENABLE_PRIVACY], 0U);
		zassert_equal(slix.password_set, 0U);
		zassert_false(slix.privacy);
	}
}

/* Fails if a signature shorter than 32 bytes is stored (it would be the card's own error). */
ZTEST(nfcs_nfcv, test_a_short_signature_is_not_stored)
{
	make_slix2();
	card.short_sig = true;
	zassert_ok(slix_read_scripted(uid_slix2));
	zassert_equal(card.seen[SLIX_CMD_READ_SIGNATURE], 1U, "it was asked for");
	zassert_false(slix.has_signature);
	expect_card(&slix.iso15693_3, 80U, 4U, 80U);
}

/* Fails if the SLIX read on the chip does not give the card's blocks, or the stack's silence to
 * the NXP commands (its model drops them) fails the read: they are optional.
 */
ZTEST(nfcs_nfcv, test_slix_blocks_are_read_through_the_stack)
{
	make_slix2();
	zassert_ok(run_on_chip(slix_read));
	expect_card(&slix.iso15693_3, 80U, 4U, 80U);
	zassert_equal(slix_data_type(&slix), SLIX_TYPE_SLIX2);
	zassert_false(slix.has_signature);
	zassert_equal(slix.protection_pointer, 0U);
}

/* Fails if a card that refuses the NXP commands is not the plain card (they are optional). */
ZTEST(nfcs_nfcv, test_refused_nxp_commands_leave_those_parts_empty)
{
	make_slix2();
	card.refuse[SLIX_CMD_GET_NXP_SYSTEM_INFO] = ISO15693_3_ERR_NOT_SUPPORTED;
	card.refuse[SLIX_CMD_READ_SIGNATURE] = ISO15693_3_ERR_NOT_SUPPORTED;
	zassert_ok(slix_read_scripted(uid_slix2));
	expect_card(&slix.iso15693_3, 80U, 4U, 80U);
	zassert_false(slix.has_signature);
	zassert_equal(slix.protection_pointer, 0U);
	zassert_false(slix.iso15693_3.lock_afi);
	zassert_equal(card.seen[SLIX_CMD_GET_NXP_SYSTEM_INFO], 1U, "both were tried");
	zassert_equal(card.seen[SLIX_CMD_READ_SIGNATURE], 1U);
}

/* Fails if a UID that is not a SLIX one is read at all, or is not -ENODEV. */
ZTEST(nfcs_nfcv, test_a_uid_that_is_not_slix_is_enodev_and_nothing_is_sent)
{
	struct mimc_nfcs_io io = scripted_io();

	make_card(uid_plain, 80U, 4U);
	slix_reset(&slix);
	(void)memcpy(slix.iso15693_3.uid, uid_plain, sizeof(uid_plain));
	zassert_equal(slix_nfcs_read(&io, &slix), -ENODEV);
	zassert_equal(script.calls, 0U);
}

/* ---- the protocol rows (mimc_protocol_nfcs.h) ---- */

static struct nfcs_target v_target(const uint8_t *uid)
{
	struct nfcs_target t = {.tech = NFCS_TECH_V, .protocol = NFCS_PROTO_T5T, .id_len = 8U};

	for (size_t i = 0U; i < 8U; i++) {
		t.id[i] = uid[7U - i]; /* the stack keeps it LSB first */
	}
	return t;
}

/* Fails if the scan of a V target lists another protocol than SLIX for an NXP SLIX UID and
 * ISO 15693-3 for the others, or the polls ask for no NFC-V.
 */
ZTEST(nfcs_nfcv, test_scan_and_poll_techs_of_an_nfc_v_target)
{
	struct nfcs_target plain = v_target(uid_plain);
	struct nfcs_target slix2 = v_target(uid_slix2);
	struct mimc_nfcs_io io = scripted_io();
	uint8_t protocols[4] = {0};

	zassert_equal(mimc_nfcs_scan(&io, &plain, protocols, sizeof(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO15693_3);
	zassert_equal(mimc_nfcs_scan(&io, &slix2, protocols, sizeof(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_SLIX);
	zassert_equal(script.calls, 0U, "the scan sends nothing to a V card");
	zassert_not_equal(mimc_nfcs_poll_techs() & NFCS_TECH_BIT(NFCS_TECH_V), 0U);
}

/* Fails if the V protocols are readable from another kind of target, or not from a V one. */
ZTEST(nfcs_nfcv, test_readable_only_from_an_nfc_v_target)
{
	struct nfcs_target v = v_target(uid_plain);
	struct nfcs_target a = {.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_T5T, .id_len = 8U};

	zassert_true(mimc_nfcs_reads(MIMC_PROTOCOL_ISO15693_3));
	zassert_true(mimc_nfcs_reads(MIMC_PROTOCOL_SLIX));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_ISO15693_3, &v));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_SLIX, &v));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO15693_3, &a));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_SLIX, &a));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3A, &v));
}

/* Fails if mimc_nfcs_read() does not reach the two reads, or fills the card with the UID in the
 * stack's order instead of the model's.
 */
ZTEST(nfcs_nfcv, test_read_row_of_the_two_protocols)
{
	static struct mimc_card sess_card;
	struct nfcs_target t = v_target(uid_slix2);
	struct mimc_nfcs_io io = scripted_io();

	make_slix2();
	zassert_ok(mimc_nfcs_read(&io, &t, MIMC_PROTOCOL_SLIX, &sess_card, NULL));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_SLIX);
	zassert_mem_equal(sess_card.data.slix.iso15693_3.uid, uid_slix2, sizeof(uid_slix2));
	zassert_equal(sess_card.data.slix.iso15693_3.blocks_read, 80U);
	zassert_true(sess_card.data.slix.has_signature);

	io = scripted_io();
	zassert_ok(mimc_nfcs_read(&io, &t, MIMC_PROTOCOL_ISO15693_3, &sess_card, NULL));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_ISO15693_3);
	zassert_mem_equal(sess_card.data.iso15693_3.uid, uid_slix2, sizeof(uid_slix2));
	zassert_equal(sess_card.data.iso15693_3.blocks_read, 80U);

	t.tech = NFCS_TECH_A;
	zassert_equal(mimc_nfcs_read(&io, &t, MIMC_PROTOCOL_ISO15693_3, &sess_card, NULL), -ENOTSUP);
}

/* ---- mimc's own card on the emulated reader: the fixtures ---- */

/* Fails if an ISO 15693 card of a saved file, presented by mimc's listener as an NFC-V card model
 * on the ST25R3916B and read by the session's read, is not the file: the 80 blocks of 4 bytes and
 * the 64 of 8 with their security status (blocks 0 and 63 locked), the DSFID, AFI and IC
 * reference. No command gives the lock bits of the DSFID and AFI, so they are the reader's false.
 */
ZTEST(nfcs_nfcv, test_the_iso15693_fixtures_are_read_equal)
{
	static const char *const names[] = {"iso15693_sample", "iso15693_64x8"};
	static struct iso15693_3_data want;

	for (size_t i = 0U; i < ARRAY_SIZE(names); i++) {
		own_card(MIMC_PROTOCOL_ISO15693_3, names[i]);
		iso15693_3_copy(&want, &own.data.iso15693_3);
		want.lock_dsfid = false;
		want.lock_afi = false;
		zassert_ok(run_with(own_frame, NULL, own.data.iso15693_3.uid,
				    own.data.iso15693_3.dsfid, iso_read), "%s", names[i]);
		zassert_true(iso15693_3_is_equal(&iso, &want), "%s: the model differs", names[i]);
		zassert_equal(iso.blocks_read, own.data.iso15693_3.block_count, "%s", names[i]);
		zassert_true(iso.has_dsfid && iso.has_afi && iso.has_ic_ref, "%s", names[i]);
	}
	zassert_equal(iso.security[63], 1U, "the last block of the 64x8 card is locked");
	mimc_nfcs_listen_stopped(&own);
	zassert_false(own.dirty, "a read never changes the card");
}

static int own_xchg(void *ctx, struct nfcs_xfer *x)
{
	size_t bits = 0U;

	ARG_UNUSED(ctx);
	if (own_prof->fn(own_prof->user, x->tx, x->tx_len, x->rx, x->rx_cap, &bits) != NFCS_CE_SEND) {
		return -ETIMEDOUT;
	}
	x->rx_len = bits / 8U;
	x->rx_last_bits = 0U;
	return 0;
}

/* Fails if a SLIX card of a saved file, presented by mimc's SLIX listener and read as a session
 * reads it, is not the file but for what no read can learn (the capabilities, the passwords and the
 * privacy flag: the read never sends a password). The NXP commands are custom ones the stack's
 * NFC-V model drops, so the card is behind the scripted exchange. The three capability files.
 */
ZTEST(nfcs_nfcv, test_the_slix_fixtures_are_read_equal)
{
	static const char *const names[] = {"slix_cap_default", "slix_cap_accept_all",
					    "slix_cap_missed"};
	static struct slix_data want;
	struct slix_data def;
	struct mimc_nfcs_io io = {.xchg = own_xchg, .max_xfer = 255U};

	slix_reset(&def);
	for (size_t i = 0U; i < ARRAY_SIZE(names); i++) {
		own_card(MIMC_PROTOCOL_SLIX, names[i]);
		slix_copy(&want, &own.data.slix);
		want.capabilities = def.capabilities;
		want.password_set = 0U;
		(void)memcpy(want.password, def.password, sizeof(want.password));
		want.privacy = false;

		slix_reset(&slix);
		(void)memcpy(slix.iso15693_3.uid, own.data.slix.iso15693_3.uid, ISO15693_3_UID_LEN);
		zassert_ok(slix_nfcs_read(&io, &slix), "%s", names[i]);
		zassert_true(slix_is_equal(&slix, &want), "%s: the model differs", names[i]);
		zassert_equal(slix.iso15693_3.blocks_read, 80U, "%s", names[i]);
		zassert_true(slix.has_signature, "%s", names[i]);
	}
	mimc_nfcs_listen_stopped(&own);
	zassert_false(own.dirty, "a read never changes the card");
}

/* ---- what a chip would not pass on ---- */

/* Fails if a call the stack refuses (stopped, chip fault, busy) is taken for the card's answer. */
ZTEST(nfcs_nfcv, test_a_refused_call_ends_the_read)
{
	const int ends[] = {-ECANCELED, -EIO, -EBUSY};

	for (size_t i = 0U; i < ARRAY_SIZE(ends); i++) {
		struct mimc_nfcs_io io = scripted_io();

		make_slix2();
		script.err = ends[i];
		take_uid(&iso, uid_slix2);
		zassert_equal(iso15693_3_nfcs_read(&io, &iso), ends[i]);
		zassert_equal(script.calls, 1U, "the read stops at once");
		io = scripted_io();
		script.err = ends[i];
		slix_reset(&slix);
		(void)memcpy(slix.iso15693_3.uid, uid_slix2, sizeof(uid_slix2));
		zassert_equal(slix_nfcs_read(&io, &slix), ends[i]);
		zassert_equal(script.calls, 1U);
	}
	script.err = 0;
}

/* Fails if the stack ending the call during a later request is taken for a partial card. */
ZTEST(nfcs_nfcv, test_the_session_ending_mid_read_is_returned)
{
	struct mimc_nfcs_io io = scripted_io();

	make_slix2();
	script.err = -ECANCELED;
	script.ok = 3U; /* system information and two reads, then the stack stops */
	take_uid(&iso, uid_slix2);
	zassert_equal(iso15693_3_nfcs_read(&io, &iso), -ECANCELED);
	zassert_equal(script.calls, 4U);

	/* and between the read and the NXP commands */
	io = scripted_io();
	script.err = -ECANCELED;
	script.ok = 1U + DIV_ROUND_UP(80U * 4U, READ_MAX) + DIV_ROUND_UP(80U, READ_MAX);
	slix_reset(&slix);
	(void)memcpy(slix.iso15693_3.uid, uid_slix2, sizeof(uid_slix2));
	zassert_equal(slix_nfcs_read(&io, &slix), -ECANCELED);
	zassert_false(slix.has_signature);
}

/* Fails if silence to READ MULTIPLE does not fall back to single reads. */
ZTEST(nfcs_nfcv, test_silent_read_multiple_falls_back_to_single_blocks)
{
	struct mimc_nfcs_io io = scripted_io();

	make_card(uid_plain, 24U, 4U);
	card.silent[ISO15693_3_CMD_READ_MULTI] = true;
	take_uid(&iso, uid_plain);
	zassert_ok(iso15693_3_nfcs_read(&io, &iso));
	expect_card(&iso, 24U, 4U, 24U);
	zassert_equal(card.seen[ISO15693_3_CMD_READ_BLOCK], 24U);
}

/* Fails if a card that stops answering is an error, or its blocks so far are lost. */
ZTEST(nfcs_nfcv, test_a_card_that_falls_silent_is_partial)
{
	struct mimc_nfcs_io io = scripted_io();

	make_card(uid_plain, 80U, 4U);
	card.silent[ISO15693_3_CMD_READ_MULTI] = true;
	card.silent[ISO15693_3_CMD_READ_BLOCK] = true;
	take_uid(&iso, uid_plain);
	zassert_ok(iso15693_3_nfcs_read(&io, &iso));
	zassert_equal(iso.block_count, 80U);
	zassert_equal(iso.blocks_read, 0U);
}

/* Fails if silence to a SLIX command is an error: the commands are optional. */
ZTEST(nfcs_nfcv, test_silent_nxp_commands_leave_those_parts_empty)
{
	struct mimc_nfcs_io io = scripted_io();

	make_slix2();
	card.silent[SLIX_CMD_GET_NXP_SYSTEM_INFO] = true;
	card.silent[SLIX_CMD_READ_SIGNATURE] = true;
	slix_reset(&slix);
	(void)memcpy(slix.iso15693_3.uid, uid_slix2, sizeof(uid_slix2));
	zassert_ok(slix_nfcs_read(&io, &slix));
	expect_card(&slix.iso15693_3, 80U, 4U, 80U);
	zassert_false(slix.has_signature);
	zassert_equal(slix.protection_pointer, 0U);
}

ZTEST_SUITE(nfcs_nfcv, NULL, NULL, reset_hooks, NULL, NULL);
