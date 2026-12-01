/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A Type 4 tag on the nfc-stack path (mimc_nfcs_emul.c): the stack's APDU card handler hands each
 * command to mimc's own Type 4 listener (type4_listener.c), which holds the NDEF Tag Application:
 * the model's file id, MLe and MLc, the read and write locks, extended Le, a partial card. The
 * commands reach the handler as the stack's pump gives them (a scripted exchange:
 * nfcs_listen_air.h); what a reader wrote reaches the card model when the reader lets go.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/type4.h>

#include "nfcs_listen_air.h"
#include "protocols/mimc_protocol_nfcs.h"

#define SW_OK        0x9000U
#define SW_LENGTH    0x6700U
#define SW_SECURITY  0x6982U
#define SW_CONDITION 0x6985U
#define SW_NO_FILE   0x6986U
#define SW_NOT_SUPP  0x6A81U
#define SW_NOT_FOUND 0x6A82U
#define SW_P1P2      0x6A86U
#define SW_OFFSET    0x6B00U
#define SW_INS       0x6D00U
#define SW_CLA       0x6E00U

/* What the listener bounds an APDU by at the APDU level while the radio's limits are unknown. */
#define BOUND MIN(CONFIG_MIMC_ISO14443_4A_APDU_MAX, CONFIG_MIMC_MAX_FRAME)

#define CC_LEN 15U

static struct mimc_card dev;
static struct nfcs_listen_air air;
static uint8_t out[CONFIG_NFC_STACK_CE_APDU_MAX];
static size_t out_len; /* data bytes of the last answer */

/* One command to the card's handler: the status word; the data before it is in out[]. */
static uint16_t send(const uint8_t *c, size_t n)
{
	uint8_t rsp[CONFIG_NFC_STACK_CE_APDU_MAX];
	const size_t len = nfcs_listen_air_cmd(&air, c, n, rsp, sizeof(rsp));

	zassert_true(len >= 2U);
	out_len = len - 2U;
	(void)memcpy(out, rsp, out_len);
	return (uint16_t)(((uint16_t)rsp[len - 2U] << 8) | rsp[len - 1U]);
}

#define CMD(...) send((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}))

#define SELECT_APP  0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01
#define SELECT_CC   0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03
#define SELECT_NDEF 0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04

static struct type4_data *model(void)
{
	return &dev.data.type4;
}

/* The model of a card: a 9-byte message, open locks, the defaults of a model read from a card. */
static void fill(void)
{
	static const uint8_t msg[] = {0xD1, 0x01, 0x05, 0x54, 0x02, 0x65, 0x6E, 0x48, 0x69};
	struct type4_data *t = model();

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_TYPE4;
	t->iso14443_4a.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x20U};
	t->iso14443_4a.ats[0] = 0x05U;
	t->iso14443_4a.ats[1] = 0x75U;
	t->iso14443_4a.ats[2] = 0x77U;
	t->iso14443_4a.ats[3] = 0x81U;
	t->iso14443_4a.ats[4] = 0x02U;
	t->iso14443_4a.ats_len = 5U;
	t->t4t_version = TYPE4_VERSION_DEFAULT;
	t->mle = TYPE4_MLE_DEFAULT;
	t->mlc = TYPE4_MLC_DEFAULT;
	t->ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
	t->ndef_max_len = TYPE4_NDEF_FILE_MAX;
	(void)memcpy(t->ndef, msg, sizeof(msg));
	t->ndef_len = sizeof(msg);
	t->ndef_read = sizeof(msg);
	(void)memset(&air, 0, sizeof(air));
}

/* The profile of the model, on the wire. Without the Type 4 row of listen_hosted() the profile is
 * the stack's own Type 4 kind: no handler, and none of these cases can send a command.
 */
static void start(void)
{
	const struct nfcs_ce_profile *p = NULL;

	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_not_null(p);
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_APDU, "a Type 4 card is hosted behind the APDU kind");
	air.profile = p;
}

/* The reader lets go: what it wrote goes back to the card model. */
static void let_go(void)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_CE_DEACTIVATED};

	mimc_nfcs_listen_event(&dev, &ev);
}

static void read_cc(uint8_t *cc)
{
	zassert_equal(CMD(SELECT_CC), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, CC_LEN), SW_OK);
	zassert_equal(out_len, CC_LEN);
	(void)memcpy(cc, out, CC_LEN);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	mimc_nfcs_listen_stopped(&dev);
}

/* Without the row the card has no profile of the APDU kind; without the identity checks the stack
 * takes a malformed identity and refuses the start late.
 */
ZTEST(nfcs_type4_listen, test_profile_presents_the_model)
{
	const struct nfcs_ce_profile *p = NULL;
	const struct iso14443_3a_data *a = &model()->iso14443_4a.iso14443_3a;

	fill();
	start();
	p = air.profile;
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, 7U);
	zassert_mem_equal(p->listen_a->nfcid1, a->uid, 7U);
	zassert_equal(p->listen_a->sel_res, 0x20U);
	zassert_equal(p->listen_a->sens_res[0], 0x44U);
	zassert_not_null(p->apdu_fn);

	fill();
	model()->iso14443_4a.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	fill();
	model()->iso14443_4a.iso14443_3a.sak = 0x00U; /* not a Type 4A card */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
}

/* Without the normalisation a model read from a card (no version, no MLe, a reserved file id, a
 * file of 3 bytes) is presented as it is: a CC that no reader accepts.
 */
ZTEST(nfcs_type4_listen, test_profile_normalises_the_model)
{
	uint8_t cc[CC_LEN];

	fill();
	model()->t4t_version = 0U;
	model()->mle = 0U;
	model()->mlc = 0U;
	model()->ndef_file_id = 0xE102U; /* reserved */
	model()->ndef_max_len = 3U;
	start();
	read_cc(cc);
	zassert_equal(cc[0], 0x00U);
	zassert_equal(cc[1], CC_LEN);
	zassert_equal(cc[2], TYPE4_VERSION_DEFAULT);
	zassert_equal(((uint32_t)cc[3] << 8) | cc[4], MIN(TYPE4_MLE_DEFAULT, BOUND - 2U));
	zassert_equal(((uint32_t)cc[5] << 8) | cc[6], MIN(TYPE4_MLC_DEFAULT, MIN(255U, BOUND - 5U)));
	zassert_equal(cc[7], 0x04U);
	zassert_equal(cc[8], 0x06U);
	zassert_equal(((uint32_t)cc[9] << 8) | cc[10], TYPE4_NDEF_FILE_ID_DEFAULT);
	zassert_equal(((uint32_t)cc[11] << 8) | cc[12], TYPE4_NDEF_FILE_MAX);
	zassert_equal(cc[13], 0x00U);
	zassert_equal(cc[14], 0x00U);
}

/* Without the SELECT rules a name, an id or a P1 P2 other than the first one tried gets the wrong
 * word, and a failed SELECT drops the file that was selected.
 */
ZTEST(nfcs_type4_listen, test_selects)
{
	fill();
	start();
	zassert_equal(CMD(SELECT_APP, 0x01, 0x00), SW_OK, "the v2 name, Le 00");
	zassert_equal(CMD(0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00), SW_OK,
		      "the v1 name");
	zassert_equal(CMD(SELECT_APP, 0x02), SW_NOT_FOUND, "another name");
	zassert_equal(CMD(0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01), SW_NOT_FOUND,
		      "a name of another length");
	zassert_equal(CMD(0x00, 0xA4, 0x04, 0x00, 0x08, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00),
		      SW_NOT_FOUND, "a longer name");
	zassert_equal(CMD(0x00, 0xA4, 0x04, 0x01, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01), SW_P1P2);
	zassert_equal(CMD(0x00, 0xA4, 0x08, 0x00, 0x02, 0xE1, 0x03), SW_P1P2, "P1 other than 00, 02, 04");
	zassert_equal(CMD(0x00, 0xA4, 0x00, 0x04, 0x02, 0xE1, 0x03), SW_P1P2);
	zassert_equal(CMD(SELECT_CC), SW_OK);
	zassert_equal(CMD(0x00, 0xA4, 0x02, 0x00, 0x02, 0xE1, 0x04), SW_OK, "by EF id, P2 00");
	zassert_equal(CMD(0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x05), SW_NOT_FOUND, "another id");
	zassert_equal(CMD(0x00, 0xA4, 0x00, 0x0C, 0x01, 0xE1), SW_LENGTH, "a one-byte id");
	/* The failed SELECTs kept the NDEF file: a READ still answers. */
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x02), SW_OK);
	zassert_equal(out_len, 2U);
}

/* Without the model's own file id the card serves E104h whatever the model says; without its MLe
 * the CC and the READ clamp are the build's.
 */
ZTEST(nfcs_type4_listen, test_the_models_file_id_and_mle_are_presented)
{
	uint8_t cc[CC_LEN];

	fill();
	model()->ndef_file_id = 0xE1A5U;
	model()->mle = 0x0020U;
	start();
	read_cc(cc);
	zassert_equal(((uint32_t)cc[3] << 8) | cc[4], 0x0020U, "the model's MLe");
	zassert_equal(((uint32_t)cc[9] << 8) | cc[10], 0xE1A5U, "the model's file id");
	zassert_equal(CMD(0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04), SW_NOT_FOUND, "E104h is not the file");
	zassert_equal(CMD(0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0xA5), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x80), SW_OK);
	zassert_equal(out_len, 0x20U, "a READ is at most the model's MLe");
}

/* Without the status words of the refusals the card answers 9000 or nothing where it must say why. */
ZTEST(nfcs_type4_listen, test_read_refusals)
{
	fill();
	start();
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x0F), SW_NO_FILE, "nothing selected");
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x80, 0x00, 0x02), SW_NOT_SUPP, "P1 bit 8: a short EF id");
	zassert_equal(CMD(0x00, 0xB1, 0x00, 0x00, 0x03, 0x54, 0x00, 0x00), SW_NOT_SUPP, "no ODO");
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00), SW_LENGTH, "no Le");
	zassert_equal(CMD(0x00, 0xB0, (uint8_t)(TYPE4_NDEF_FILE_MAX >> 8), (uint8_t)TYPE4_NDEF_FILE_MAX, 0x01),
		      SW_OFFSET, "at the end of the file");
	zassert_equal(CMD(SELECT_CC), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, CC_LEN, 0x01), SW_OFFSET, "at the end of the CC");
}

/* Without the read lock the card gives its message to a reader that must not have it. */
ZTEST(nfcs_type4_listen, test_read_lock_is_6982)
{
	uint8_t cc[CC_LEN];

	fill();
	model()->read_lock = TYPE4_ACCESS_NONE;
	start();
	read_cc(cc);
	zassert_equal(cc[13], TYPE4_ACCESS_NONE, "the CC says so");
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x02), SW_SECURITY);
	zassert_equal(CMD(SELECT_CC), SW_OK, "the CC stays readable");
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, CC_LEN), SW_OK);
}

/* Without NLEN first and the message after it a reader sees a different file. */
ZTEST(nfcs_type4_listen, test_the_model_message_is_what_a_reader_reads)
{
	fill();
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x0B), SW_OK);
	zassert_equal(out_len, 11U);
	zassert_equal(out[0], 0x00U);
	zassert_equal(out[1], 0x09U);
	zassert_mem_equal(&out[2], model()->ndef, 9U);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x02, 0x09), SW_OK, "the message alone, at offset 2");
	zassert_mem_equal(out, model()->ndef, 9U);

	model()->ndef_len = 0U;
	model()->ndef_read = 0U;
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x02), SW_OK);
	zassert_equal(out_len, 2U);
	zassert_equal(out[0], 0x00U);
	zassert_equal(out[1], 0x00U, "an empty message is NLEN 0");
}

/* Without the clamps a READ answers more than the card's MLe or the APDU bound, or fails on a
 * short Le 00 (256) and on an extended Le.
 */
ZTEST(nfcs_type4_listen, test_read_le_is_clamped)
{
	const uint32_t cap = MIN(MIN(TYPE4_MLE_DEFAULT, BOUND - 2U), 256U);
	uint8_t cc[CC_LEN];

	fill();
	for (uint32_t i = 0U; i < 300U; i++) {
		model()->ndef[i] = (uint8_t)(i * 7U + 1U);
	}
	model()->ndef_len = 300U;
	model()->ndef_read = 300U;
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x00), SW_OK, "short Le 00 is 256");
	zassert_equal(out_len, cap);
	zassert_equal(out[0], 0x01U, "NLEN 300");
	zassert_equal(out[1], 0x2CU);
	zassert_mem_equal(&out[2], model()->ndef, cap - 2U);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x00, 0x01, 0x03), SW_OK, "extended Le 259");
	zassert_equal(out_len, cap);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00), SW_OK, "extended Le 0000 is 65536");
	zassert_equal(out_len, cap);
	zassert_equal(CMD(0x00, 0xB0, 0x04, 0x00, 0x00, 0x01, 0x03), SW_OK, "the end of the file clamps");
	zassert_equal(out_len, TYPE4_NDEF_FILE_MAX - 0x0400U);

	zassert_equal(CMD(SELECT_CC), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x00), SW_OK, "the CC is 15 bytes whatever the Le");
	zassert_equal(out_len, CC_LEN);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x05, 0x20), SW_OK);
	zassert_equal(out_len, CC_LEN - 5U, "from offset 5");
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x04), SW_OK, "a part of the CC");
	zassert_equal(out_len, 4U);
	read_cc(cc);
}

/* Without ndef_read as NLEN a partial card presents bytes it never read (the defect of the stack's
 * Type 4 profile, which copied ndef_len bytes): it presents what it has.
 */
ZTEST(nfcs_type4_listen, test_partial_card_presents_what_was_read)
{
	fill();
	for (uint32_t i = 0U; i < 100U; i++) {
		model()->ndef[i] = (uint8_t)(i + 0x40U);
	}
	model()->ndef_len = 300U; /* the card's NLEN */
	model()->ndef_read = 100U; /* what was read */
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x02), SW_OK);
	zassert_equal(out[0], 0x00U);
	zassert_equal(out[1], 100U, "NLEN is ndef_read, not ndef_len");
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x02, 100U), SW_OK);
	zassert_mem_equal(out, model()->ndef, 100U);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 102U, 0x04), SW_OK);
	zassert_equal(out[0] | out[1] | out[2] | out[3], 0x00U, "nothing was read past it");
}

/* Without the hand-back at the reader's let-go the card model never sees the write; without the
 * order NLEN 0, data, NLEN n a phone's write is refused or half applied.
 */
ZTEST(nfcs_type4_listen, test_a_reader_write_lands_in_the_model)
{
	static const uint8_t data[] = {0xD1, 0x01, 0x04, 0x54, 0x02, 0x65, 0x6E};

	fill();
	start();
	zassert_equal(CMD(SELECT_APP, 0x01, 0x00), SW_OK);
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x00), SW_OK, "NLEN 0 first");
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x02, 0x07, 0xD1, 0x01, 0x04, 0x54, 0x02, 0x65, 0x6E), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x07), SW_OK, "NLEN last");
	zassert_false(dev.dirty, "the reader has not let go");
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x09), SW_OK, "the card reads back what it was given");
	zassert_equal(out[1], 0x07U);
	zassert_mem_equal(&out[2], data, sizeof(data));
	let_go();
	zassert_true(dev.dirty);
	zassert_equal(model()->ndef_len, 7U);
	zassert_equal(model()->ndef_read, 7U);
	zassert_mem_equal(model()->ndef, data, sizeof(data));
}

/* A reader that only reads leaves the card clean: the application and the capability container
 * selected and read, the message selected and read, the reader lets go: dirty stays false and the
 * model is what it was. Without the rule a read marks the card dirty and a save-back rewrites
 * the saved card on every phone read.
 */
ZTEST(nfcs_type4_listen, test_a_reader_that_only_reads_leaves_the_card_clean)
{
	static struct mimc_card before;
	uint8_t cc[CC_LEN];

	fill();
	before = dev;
	start();
	zassert_equal(CMD(SELECT_APP, 0x01, 0x00), SW_OK);
	read_cc(cc);
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x0B), SW_OK);
	zassert_equal(out_len, 11U);
	let_go();
	zassert_false(dev.dirty, "a read marked the card dirty");
	zassert_equal(model()->ndef_len, before.data.type4.ndef_len);
	zassert_mem_equal(model()->ndef, before.data.type4.ndef, before.data.type4.ndef_len);
}

/* Without the NLEN rules a write of one byte of NLEN, or of an NLEN over the file, changes the card. */
ZTEST(nfcs_type4_listen, test_update_nlen_rules)
{
	fill();
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x00, 0x02, 0xFF, 0xFF), SW_LENGTH, "NLEN over the file");
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x01, 0x01, 0x05), SW_OK, "the low byte of NLEN alone");
	let_go();
	zassert_true(dev.dirty);
	zassert_equal(model()->ndef_len, 5U, "NLEN 0005");

	fill();
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x00, 0x02, 0xFF, 0xFF), SW_LENGTH);
	let_go();
	zassert_false(dev.dirty, "a refused write changes nothing");
	zassert_equal(model()->ndef_len, 9U);
}

/* Without the write lock a read only card is written; without the other refusals a write goes to
 * the CC or to no file.
 */
ZTEST(nfcs_type4_listen, test_write_lock_makes_a_read_only_tag)
{
	uint8_t cc[CC_LEN];

	fill();
	model()->write_lock = TYPE4_ACCESS_NONE;
	start();
	read_cc(cc);
	zassert_equal(cc[14], TYPE4_ACCESS_NONE, "the CC carries the lock");
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x02, 0x01, 0xAA), SW_CONDITION, "read only");
	let_go();
	zassert_false(dev.dirty);

	fill();
	start();
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x02, 0x01, 0xAA), SW_NO_FILE, "no file selected");
	zassert_equal(CMD(SELECT_CC), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x00, 0x01, 0x00), SW_CONDITION, "the CC is never written");
	let_go();
	zassert_false(dev.dirty);
}

/* Without the length rules a write over MLc, over the file, or with P1 bit 8 or INS D7 goes through. */
ZTEST(nfcs_type4_listen, test_update_length_rules)
{
	fill();
	model()->mlc = 8U;
	model()->ndef_max_len = 20U;
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x02, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9), SW_LENGTH, "over MLc");
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x02, 0x00), SW_LENGTH, "no data");
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x0F, 0x05, 1, 2, 3, 4, 5), SW_OK, "up to the end of the file");
	zassert_equal(CMD(0x00, 0xD6, 0x00, 0x10, 0x05, 1, 2, 3, 4, 5), SW_LENGTH, "one byte past it");
	zassert_equal(CMD(0x00, 0xD6, 0x80, 0x00, 0x01, 0xAA), SW_NOT_SUPP, "P1 bit 8");
	zassert_equal(CMD(0x00, 0xD7, 0x00, 0x00, 0x03, 0x54, 0x01, 0xAA), SW_NOT_SUPP, "no ODO");
}

/* Without the dispatch rules an unknown instruction, class or a command too short for a header is
 * answered with the wrong word.
 */
ZTEST(nfcs_type4_listen, test_other_commands_are_refused)
{
	fill();
	start();
	zassert_equal(CMD(0x00, 0xB2, 0x00, 0x00, 0x00), SW_INS);
	zassert_equal(CMD(0x00, 0xA3, 0x00, 0x00), SW_INS);
	zassert_equal(CMD(0x80, 0xA4, 0x04, 0x00, 0x00), SW_CLA);
	zassert_equal(CMD(0x00, 0xA4, 0x04), SW_LENGTH, "three bytes are no C-APDU");
	zassert_equal(CMD(0x00), SW_LENGTH);
}

/* Without the activation, the field and the let-go the selection of a reader that left stays for
 * the next one.
 */
ZTEST(nfcs_type4_listen, test_events_clear_the_selection)
{
	const struct nfcs_event on = {.type = NFCS_EVT_CE_ACTIVATED};
	const struct nfcs_event field_on = {.type = NFCS_EVT_FIELD, .field_present = true};
	const struct nfcs_event field_off = {.type = NFCS_EVT_FIELD, .field_present = false};

	fill();
	start();
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	mimc_nfcs_listen_event(&dev, &on);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x02), SW_NO_FILE, "after an activation");
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	mimc_nfcs_listen_event(&dev, &field_off);
	mimc_nfcs_listen_event(&dev, &field_on);
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, 0x02), SW_NO_FILE, "after the field went and came");
}

/* Without the card's own limits the CC advertises what the handler cannot carry: the stack's
 * buffers hold a command of CONFIG_NFC_STACK_CE_APDU_MAX bytes and its answer. A READ of MLe bytes
 * and an UPDATE of MLc bytes must go through the handler whole.
 */
ZTEST(nfcs_type4_listen, test_the_card_answers_at_its_advertised_limits)
{
	uint8_t cc[CC_LEN];
	uint8_t upd[CONFIG_NFC_STACK_CE_APDU_MAX] = {0x00, 0xD6, 0x00, 0x02};
	uint32_t mle;
	uint32_t mlc;

	fill();
	start();
	read_cc(cc);
	mle = ((uint32_t)cc[3] << 8) | cc[4];
	mlc = ((uint32_t)cc[5] << 8) | cc[6];
	zassert_true((mle + 2U) <= CONFIG_NFC_STACK_CE_APDU_MAX, "an answer of MLe bytes fits the handler");
	zassert_true((mlc + 5U) <= CONFIG_NFC_STACK_CE_APDU_MAX, "a command of MLc bytes fits the handler");
	zassert_equal(CMD(SELECT_NDEF), SW_OK);
	zassert_true(mle <= 255U, "a short Le reaches MLe");
	zassert_equal(CMD(0x00, 0xB0, 0x00, 0x00, (uint8_t)mle), SW_OK);
	zassert_equal(out_len, mle, "MLe bytes");
	upd[4] = (uint8_t)mlc;
	(void)memset(&upd[5], 0x5A, mlc);
	zassert_equal(send(upd, 5U + mlc), SW_OK, "MLc bytes");
	let_go();
	zassert_true(dev.dirty);
	zassert_equal(model()->ndef[0], 0x5AU);
}

/* Fails without the Type 4 card's ATS in the profile: the stack presents TA(1) 00h and no historical bytes. */
ZTEST(nfcs_type4_listen, test_profile_gives_the_stack_the_listeners_ats)
{
	const struct nfcs_ce_profile *p = NULL;

	fill();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(nfcs_listen_air_expect_ats(p, &model()->iso14443_4a), 5U,
		      "the Type 4 card's stored FSCI 5 reaches the stack");
}

ZTEST_SUITE(nfcs_type4_listen, NULL, NULL, NULL, after, NULL);
