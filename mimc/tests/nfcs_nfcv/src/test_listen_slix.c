/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The SLIX card on the nfc-stack path: mimc's SLIX listener behind the frame kind of
 * NFCS_CE_FRAME_V_DEFINE (mimc_nfcs_emul.c), driven one request at a time as the stack's pump
 * drives it: the CRC_V already removed, the answer without it. The cards are the fixtures of the
 * SLIX file suite (synthetic passwords: nothing here tries any value but a deliberately wrong one
 * per case, to see the card refuse it). The listener is private to the host, so a case sees it
 * through its answers and through what goes back to the card model when the field goes.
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

#include "file_drv.h"
#include "proto_fixtures.h"
#include "protocols/iso15693_3/iso15693_3_listener.h"
#include "protocols/mimc_protocol_listen.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/slix/slix_listener.h"
#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "vframe.h"

#define RSP_CAP CONFIG_NFC_STACK_CE_FRAME_MAX

#define F_ADDR 0x22U
#define F_NON  0x02U
#define F_INV  0x26U

/* The passwords of the fixtures (file order). */
static const uint8_t pw_read[4] = {0x12, 0x34, 0x56, 0x78};
static const uint8_t pw_write[4] = {0x9A, 0xBC, 0xDE, 0xF0};
static const uint8_t pw_privacy[4] = {0x5A, 0x3C, 0x96, 0xE1};
static const uint8_t pw_wrong[4] = {0x01, 0x02, 0x03, 0x04};

static struct mimc_card dev;
static const struct nfcs_ce_profile *prof;
static struct fdrv drv;

static uint8_t r_buf[RSP_CAP];
static size_t r_n;
static enum nfcs_ce_action r_act;
static uint8_t rn_lo; /* the random number the card gave, low and high byte */
static uint8_t rn_hi;

static void before(void *f)
{
	ARG_UNUSED(f);
	mimc_card_reset(&dev);
	prof = NULL;
	rn_lo = 0x5AU; /* what a card that gave none would be sent a password against */
	rn_hi = 0x3CU;
}

static void after(void *f)
{
	ARG_UNUSED(f);
	mimc_nfcs_listen_stopped(&dev);
}

static void load(const char *name)
{
	const struct proto_fixture *fx = proto_fixture_get(name);

	zassert_not_null(fx, "fixture %s", name);
	dev.protocol = MIMC_PROTOCOL_SLIX;
	fdrv_begin_slix(&drv, &dev.data.slix);
	zassert_ok(fdrv_text(&drv, fx->text, fx->len), "load %s", name);
}

static void serve(void)
{
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
}

static void begin(const char *name)
{
	load(name);
	serve();
}

/* The reader lets go: the card is powered down, and what it was written goes back to the model. */
static void field_off(void)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_FIELD, .field_present = false};

	mimc_nfcs_listen_event(&dev, &ev);
}

/* A request to the card (@p addressed: with its UID) and the handler's answer, CRC_V off. */
static void req(uint8_t flags, uint8_t cmd, bool addressed, const uint8_t *p, size_t n)
{
	uint8_t frame[2U + 1U + ISO15693_3_UID_LEN + 16U];
	const size_t len = vframe_build(frame, flags, cmd,
					addressed ? dev.data.slix.iso15693_3.uid : NULL, p, n);
	size_t bits = 0U;

	zassert_true(len <= sizeof(frame));
	r_act = prof->fn(prof->user, frame, len, r_buf, sizeof(r_buf), &bits);
	zassert_equal(bits % 8U, 0U, "whole bytes");
	r_n = (r_act == NFCS_CE_SEND) ? (bits / 8U) : 0U;
}

/* A custom command of NXP: the manufacturer code 04 first. */
static void custom(uint8_t flags, uint8_t cmd, const uint8_t *p, size_t n)
{
	uint8_t body[16];

	zassert_true(n < (sizeof(body) - 1U));
	body[0] = 0x04U;
	if (n > 0U) {
		(void)memcpy(&body[1], p, n);
	}
	req(flags, cmd, ((flags & 0x20U) != 0U), body, n + 1U);
}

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

/* GET RANDOM NUMBER; the number is what the next password goes against. */
static void get_random(void)
{
	custom(F_NON, SLIX_CMD_GET_RANDOM_NUMBER, NULL, 0U);
	expect_ok_reply(2U);
	rn_lo = r_buf[1];
	rn_hi = r_buf[2];
}

/* The wire form of a password: the file bytes in reverse, XOR the random's low and high byte
 * alternately, low first.
 */
static void wire_pwd(uint8_t out[4], const uint8_t pwd[4])
{
	for (size_t i = 0U; i < 4U; i++) {
		out[i] = pwd[3U - i] ^ (((i & 1U) == 0U) ? rn_lo : rn_hi);
	}
}

static void set_password(enum slix_password k, const uint8_t pwd[4], uint8_t flags)
{
	uint8_t p[5];

	p[0] = (uint8_t)(1U << (unsigned int)k);
	wire_pwd(&p[1], pwd);
	custom(flags, SLIX_CMD_SET_PASSWORD, p, sizeof(p));
}

static void read_block(uint8_t b)
{
	req(F_ADDR, ISO15693_3_CMD_READ_BLOCK, true, &b, 1U);
}

static void write_block(uint8_t b)
{
	const uint8_t p[5] = {b, 0xDE, 0xAD, 0xBE, 0xEF};

	req(F_ADDR, ISO15693_3_CMD_WRITE_BLOCK, true, p, sizeof(p));
}

/* Block 5 is below the protection pointer of both fixtures that protect (32h), and block 40h
 * above it.
 */

/* Fails if the gate the saved card carries does not reach the card: the write protection below
 * its pointer. (The privacy flag saved with a card is gated at the listener's hooks, below: a
 * card saved in privacy mode has no profile.)
 */
ZTEST(nfcs_nfcv_slix, test_gates_come_from_the_model)
{
	begin("slix_protected");
	zassert_equal(dev.data.slix.protection_pointer, 0x32U);
	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
	read_block(5U);
	expect_ok_reply(4U);
}

/* Fails if a SLIX card saved in privacy mode is given a profile: the radio answers INVENTORY from
 * the identity of the profile, so the card would be found and then refuse every standard command.
 * The same model out of privacy mode has a profile, and so has a type without the privacy password
 * (the listener ignores the flag there).
 */
ZTEST(nfcs_nfcv_slix, test_a_card_saved_in_privacy_mode_has_no_profile)
{
	load("slix2_privacy");
	zassert_true(dev.data.slix.privacy);
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -ENOTSUP);
	zassert_is_null(prof, "no profile");
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_SLIX), "the family is still emulated");

	dev.data.slix.privacy = false;
	serve();
	zassert_not_null(prof);
	mimc_nfcs_listen_stopped(&dev);

	prof = NULL;
	dev.data.slix.privacy = true;
	dev.data.slix.iso15693_3.uid[3] = 0x10U; /* plain SLIX: no privacy password */
	serve();
	zassert_not_null(prof);
}

/* Fails if the write gate is open before the write password, opens for a wrong one or the read
 * password, does not open for the right one (addressed or not), or the write is not kept.
 */
ZTEST(nfcs_nfcv_slix, test_get_random_set_password_default_caps)
{
	begin("slix_protected"); /* default capabilities, write protected below block 32h */
	zassert_equal(dev.data.slix.capabilities, SLIX_CAP_DEFAULT);

	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
	field_off();
	zassert_false(dev.dirty, "a refused write is not a change");

	get_random();
	set_password(SLIX_PWD_WRITE, pw_wrong, F_ADDR); /* wrong: no answer, still locked */
	expect_none();
	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);

	set_password(SLIX_PWD_READ, pw_read, F_ADDR); /* the read password does not open writes */
	expect_ok_reply(0U);
	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);

	set_password(SLIX_PWD_WRITE, pw_write, F_NON); /* the right one, in the non-addressed form */
	expect_ok_reply(0U);
	write_block(5U);
	expect_ok_reply(0U);
	field_off();
	zassert_true(dev.dirty);
	zassert_equal(dev.data.slix.iso15693_3.data[5U * 4U], 0xDEU);
}

/* Fails if SET PASSWORD is answered or taken before the card gave a random number. The password
 * is the right one against the random 0 of a card that has none: only the rule that a random
 * number comes first refuses it.
 */
ZTEST(nfcs_nfcv_slix, test_set_password_needs_a_random_first)
{
	begin("slix_protected");
	rn_lo = 0U;
	rn_hi = 0U;
	set_password(SLIX_PWD_WRITE, pw_write, F_ADDR);
	expect_none();
	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
}

/* Fails if the random number is a constant. */
ZTEST(nfcs_nfcv_slix, test_random_numbers_differ)
{
	uint16_t first;

	begin("slix_protected");
	custom(F_NON, SLIX_CMD_GET_RANDOM_NUMBER, NULL, 0U);
	expect_ok_reply(2U);
	first = (uint16_t)(r_buf[1] | (r_buf[2] << 8U));
	for (uint32_t i = 0U; i < 8U; i++) {
		custom(F_NON, SLIX_CMD_GET_RANDOM_NUMBER, NULL, 0U);
		if ((uint16_t)(r_buf[1] | (r_buf[2] << 8U)) != first) {
			return;
		}
	}
	zassert_unreachable("nine equal 16-bit randoms");
}

/* Fails if a card saved as accepting every password refuses one, or a card that does not open
 * without one.
 */
ZTEST(nfcs_nfcv_slix, test_accept_all_passwords)
{
	begin("slix_cap_accept_all"); /* the stored passwords are not the ones sent */
	zassert_equal(dev.data.slix.capabilities, SLIX_CAP_ACCEPT_ALL);

	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
	get_random();
	set_password(SLIX_PWD_WRITE, pw_wrong, F_ADDR);
	expect_ok_reply(0U);
	write_block(5U);
	expect_ok_reply(0U);
	field_off();
	zassert_equal(dev.data.slix.iso15693_3.data[(5U * 4U) + 3U], 0xEFU);
}

/* Fails if a plain SLIX (a UID with the type bits of one, only the EAS password) takes a read
 * password: it answers error 01.
 */
ZTEST(nfcs_nfcv_slix, test_unsupported_password_kind_is_error_01)
{
	load("slix_cap_default");
	dev.data.slix.iso15693_3.uid[3] = 0x10U; /* plain SLIX */
	serve();
	get_random();
	set_password(SLIX_PWD_READ, pw_read, F_NON);
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
}

/* Fails if a card a reader puts into privacy mode in the session (ENABLE PRIVACY with the
 * password; a wrong one changes nothing) answers more than GET RANDOM NUMBER and SET PASSWORD,
 * takes another password, takes a wrong privacy password, does not leave privacy mode for the
 * right one, does not say so to the model, or the model loses the flag a reader set: the next
 * start of that model is refused.
 */
ZTEST(nfcs_nfcv_slix, test_privacy_answers_only_random_and_password_then_unlocks)
{
	static const uint8_t mask0 = 0U;
	const struct nfcs_ce_profile *again = NULL;
	uint8_t p[4];

	load("slix2_privacy");
	dev.data.slix.privacy = false; /* a card saved in privacy mode has no profile */
	serve();
	req(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	expect_ok_reply(9U);

	/* ENABLE PRIVACY needs the privacy password and puts the card in privacy mode */
	get_random();
	wire_pwd(p, pw_wrong);
	custom(F_NON, SLIX_CMD_ENABLE_PRIVACY, p, sizeof(p));
	expect_none();
	req(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	expect_ok_reply(9U);
	wire_pwd(p, pw_privacy);
	custom(F_NON, SLIX_CMD_ENABLE_PRIVACY, p, sizeof(p));
	expect_ok_reply(0U);

	req(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	expect_none();
	read_block(0U);
	expect_none();
	req(F_ADDR, ISO15693_3_CMD_GET_SYSTEM_INFO, true, NULL, 0U);
	expect_none();
	custom(F_ADDR, SLIX_CMD_GET_NXP_SYSTEM_INFO, NULL, 0U);
	expect_none();
	custom(F_ADDR, SLIX_CMD_READ_SIGNATURE, NULL, 0U);
	expect_none();

	get_random(); /* answered */
	set_password(SLIX_PWD_READ, pw_read, F_ADDR); /* another password is not taken */
	expect_none();
	set_password(SLIX_PWD_PRIVACY, pw_wrong, F_NON); /* a wrong privacy password: still private */
	expect_none();
	req(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	expect_none();
	set_password(SLIX_PWD_PRIVACY, pw_privacy, F_NON); /* the right one: the card leaves privacy */
	expect_ok_reply(0U);
	req(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	expect_ok_reply(9U);
	read_block(0U);
	expect_ok_reply(4U);
	field_off();
	zassert_true(dev.dirty);
	zassert_false(dev.data.slix.privacy, "the model is told");

	/* and back into it: the model keeps the flag, and the next start is refused */
	get_random();
	wire_pwd(p, pw_privacy);
	custom(F_NON, SLIX_CMD_ENABLE_PRIVACY, p, sizeof(p));
	expect_ok_reply(0U);
	req(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	expect_none();
	field_off();
	zassert_true(dev.data.slix.privacy);
	zassert_equal(mimc_nfcs_listen_profile(&dev, &again), -ENOTSUP);
	zassert_is_null(again);
}

/* Fails if a read protected area is read without the read password, a READ MULTIPLE into it
 * is answered, a wrong password opens it, or the right one does not (both areas).
 */
ZTEST(nfcs_nfcv_slix, test_protected_pages_need_read_password)
{
	static const uint8_t m[2] = {4U, 1U};

	load("slix_protected");
	/* the fixture protects writes below 32h only: reads are free */
	serve();
	read_block(5U);
	expect_ok_reply(4U);

	/* read protect both areas (RL | RH) */
	dev.data.slix.protection_condition = (uint8_t)(ISO15693_3_PROT_RL | ISO15693_3_PROT_RH);
	serve();
	read_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
	read_block(0x40U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
	req(F_ADDR, ISO15693_3_CMD_READ_MULTI, true, m, sizeof(m));
	expect_err(ISO15693_3_ERR_UNKNOWN);
	get_random();
	set_password(SLIX_PWD_READ, pw_wrong, F_ADDR);
	expect_none();
	read_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
	set_password(SLIX_PWD_READ, pw_read, F_ADDR);
	expect_ok_reply(0U);
	read_block(5U);
	expect_ok_reply(4U);
	read_block(0x40U);
	expect_ok_reply(4U);
}

/* Fails if what a password unlocked stays unlocked after the field went away. */
ZTEST(nfcs_nfcv_slix, test_field_cycle_drops_the_unlocks)
{
	begin("slix_protected");
	get_random();
	set_password(SLIX_PWD_WRITE, pw_write, F_ADDR);
	expect_ok_reply(0U);
	write_block(5U);
	expect_ok_reply(0U);
	field_off();
	write_block(6U);
	expect_err(ISO15693_3_ERR_UNKNOWN);
}

/* Fails if GET NXP SYSTEM INFORMATION does not give the pointer, the condition, the lock bits of
 * the model and the feature flags, or gives the lock bits of a model whose locks are not set.
 */
ZTEST(nfcs_nfcv_slix, test_nxp_system_info_reply)
{
	begin("slix_cap_default");
	custom(F_ADDR, SLIX_CMD_GET_NXP_SYSTEM_INFO, NULL, 0U);
	expect_ok_reply(7U);
	zassert_equal(r_buf[1], 0x32U, "protection pointer");
	zassert_equal(r_buf[2], 0x02U, "protection condition");
	zassert_equal(r_buf[3], 0x0FU, "AFI, EAS, DSFID, PPL locked");
	zassert_equal(r_buf[4], 0xFFU);
	zassert_equal(r_buf[5], 0x34U);
	zassert_equal(r_buf[6], 0x00U);
	zassert_equal(r_buf[7], 0x00U);

	dev.data.slix.lock_ppl = false;
	dev.data.slix.iso15693_3.lock_afi = false;
	serve();
	custom(F_ADDR, SLIX_CMD_GET_NXP_SYSTEM_INFO, NULL, 0U);
	expect_ok_reply(7U);
	zassert_equal(r_buf[3], 0x06U, "EAS, DSFID");
}

/* Fails if READ SIGNATURE does not give the 32 bytes of the model. */
ZTEST(nfcs_nfcv_slix, test_read_signature_reply)
{
	begin("slix_cap_default");
	custom(F_ADDR, SLIX_CMD_READ_SIGNATURE, NULL, 0U);
	expect_ok_reply(SLIX_SIGNATURE_LEN);
	zassert_mem_equal(&r_buf[1], dev.data.slix.signature, SLIX_SIGNATURE_LEN);
	zassert_equal(r_buf[1], 0xA6U);
}

/* Fails if a command of the family the card does not have (SET EAS, WRITE PASSWORD, DESTROY, an
 * unknown one) is not error 01, or a plain SLIX answers the SLIX2 commands.
 */
ZTEST(nfcs_nfcv_slix, test_unsupported_commands_are_error_01)
{
	uint8_t p[4];

	begin("slix_cap_default");
	custom(F_ADDR, 0xA2U, NULL, 0U); /* SET EAS */
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	custom(F_ADDR, 0xB4U, NULL, 0U); /* WRITE PASSWORD */
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	custom(F_ADDR, 0xB9U, NULL, 0U); /* DESTROY */
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	custom(F_ADDR, 0xA0U, NULL, 0U);
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);

	/* a plain SLIX has neither NXP system info, privacy nor signature */
	dev.data.slix.iso15693_3.uid[3] = 0x10U;
	serve();
	custom(F_NON, SLIX_CMD_GET_NXP_SYSTEM_INFO, NULL, 0U);
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	custom(F_NON, SLIX_CMD_READ_SIGNATURE, NULL, 0U);
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
	wire_pwd(p, pw_privacy);
	custom(F_NON, SLIX_CMD_ENABLE_PRIVACY, p, sizeof(p));
	expect_err(ISO15693_3_ERR_NOT_SUPPORTED);
}

/* Fails if another manufacturer's custom command, a SET PASSWORD of the wrong length, or a
 * request addressed to another card is answered.
 */
ZTEST(nfcs_nfcv_slix, test_malformed_and_foreign_custom_commands)
{
	static const uint8_t foreign[1] = {0x07U};
	uint8_t p[6];
	uint8_t other_uid[ISO15693_3_UID_LEN];
	uint8_t frame[2U + 1U + ISO15693_3_UID_LEN + 1U];
	const uint8_t nxp[1] = {0x04U};
	size_t bits = 0U;
	size_t len;

	begin("slix_cap_default");
	req(F_ADDR, SLIX_CMD_GET_NXP_SYSTEM_INFO, true, foreign, 1U); /* not NXP's: no answer */
	expect_none();
	get_random(); /* a SET PASSWORD of the wrong length gets no answer, the password right */
	p[0] = (uint8_t)(1U << (unsigned int)SLIX_PWD_WRITE);
	wire_pwd(&p[1], pw_write);
	p[5] = 0x00U;
	custom(F_ADDR, SLIX_CMD_SET_PASSWORD, p, sizeof(p));
	expect_none();
	write_block(5U);
	expect_err(ISO15693_3_ERR_UNKNOWN);

	(void)memcpy(other_uid, dev.data.slix.iso15693_3.uid, sizeof(other_uid));
	other_uid[7] ^= 1U;
	len = vframe_build(frame, F_ADDR, SLIX_CMD_GET_NXP_SYSTEM_INFO, other_uid, nxp, 1U);
	r_act = prof->fn(prof->user, frame, len, r_buf, sizeof(r_buf), &bits);
	zassert_not_equal(r_act, NFCS_CE_SEND, "addressed to another card");
}

/* ---- the flag a card was saved with, at the listener's own hooks ---- */

/* A card saved in privacy mode has no profile, so the gate that the flag sets at begin is driven
 * where it is set: slix_listen_ops, the 15693 listener's own capture (the reply with its CRC_B
 * instead of a send into a radio), no profile and no radio.
 */
#define HCAP 48U

static struct slix_listener hl;
static struct mimc_emul_params hparams;
MIMC_BUF_DEFINE(hcap, HCAP);
MIMC_BUF_DEFINE(hrx, HCAP);

static void hstart(void)
{
	zassert_ok(slix_listen_ops.begin(&hl, &dev, MIMC_LEVEL_RAW, &hparams));
	hl.iso.capture = &hcap;
}

/* A request with its CRC_B (the listener at RAW), the answer in hcap. */
static void hreq(uint8_t flags, uint8_t cmd, bool addressed, const uint8_t *p, size_t n)
{
	uint8_t frame[2U + 1U + ISO15693_3_UID_LEN + 16U];
	const size_t len = vframe_build(frame, flags, cmd,
					addressed ? dev.data.slix.iso15693_3.uid : NULL, p, n);
	const struct mimc_emul_event ev = {.type = MIMC_EMUL_EV_RX, .rx = &hrx, .tech = MIMC_TECH_V};

	zassert_true(len <= sizeof(frame));
	zassert_ok(mimc_buf_set(&hrx, frame, len));
	zassert_ok(mimc_crc_b_append(&hrx));
	mimc_buf_reset(&hcap);
	zassert_equal(slix_listen_ops.step(&hl, &ev), MIMC_STEP_CONTINUE);
}

static void hcustom(uint8_t flags, uint8_t cmd, const uint8_t *p, size_t n)
{
	uint8_t body[16];

	zassert_true(n < (sizeof(body) - 1U));
	body[0] = 0x04U;
	if (n > 0U) {
		(void)memcpy(&body[1], p, n);
	}
	hreq(flags, cmd, ((flags & 0x20U) != 0U), body, n + 1U);
}

static void hexpect_none(void)
{
	zassert_equal(mimc_buf_size_bytes(&hcap), 0U, "answered");
}

/* Success flags 00, @p payload bytes, the CRC_B. */
static void hexpect_ok(size_t payload)
{
	zassert_equal(mimc_buf_size_bytes(&hcap), 1U + payload + MIMC_CRC_B_SIZE, "reply size");
	zassert_equal(hcap.data[0], 0x00U);
}

static void hget_random(void)
{
	hcustom(F_NON, SLIX_CMD_GET_RANDOM_NUMBER, NULL, 0U);
	hexpect_ok(2U);
	rn_lo = hcap.data[1];
	rn_hi = hcap.data[2];
}

static void hset_password(enum slix_password k, const uint8_t pwd[4], uint8_t flags)
{
	uint8_t p[5];

	p[0] = (uint8_t)(1U << (unsigned int)k);
	wire_pwd(&p[1], pwd);
	hcustom(flags, SLIX_CMD_SET_PASSWORD, p, sizeof(p));
}

/* Fails if a card begun with the privacy flag its model was saved with answers more than GET
 * RANDOM NUMBER and SET PASSWORD, takes another password, takes a wrong privacy password, or does
 * not leave privacy mode for the right one, or does not say so to the model.
 */
ZTEST(nfcs_nfcv_slix, test_saved_privacy_flag_gates_the_listener_at_begin)
{
	static const uint8_t mask0 = 0U;
	static const uint8_t blk0 = 0U;

	load("slix2_privacy");
	zassert_true(dev.data.slix.privacy);
	hstart();
	hreq(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	hexpect_none();
	hreq(F_ADDR, ISO15693_3_CMD_READ_BLOCK, true, &blk0, 1U);
	hexpect_none();
	hreq(F_ADDR, ISO15693_3_CMD_GET_SYSTEM_INFO, true, NULL, 0U);
	hexpect_none();
	hcustom(F_ADDR, SLIX_CMD_GET_NXP_SYSTEM_INFO, NULL, 0U);
	hexpect_none();
	hcustom(F_ADDR, SLIX_CMD_READ_SIGNATURE, NULL, 0U);
	hexpect_none();

	hget_random(); /* answered */
	hset_password(SLIX_PWD_READ, pw_read, F_ADDR); /* another password is not taken */
	hexpect_none();
	hset_password(SLIX_PWD_PRIVACY, pw_wrong, F_NON); /* a wrong privacy password: still private */
	hexpect_none();
	hreq(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	hexpect_none();
	hset_password(SLIX_PWD_PRIVACY, pw_privacy, F_NON); /* the right one: the card leaves privacy */
	hexpect_ok(0U);
	hreq(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	hexpect_ok(9U);
	hreq(F_ADDR, ISO15693_3_CMD_READ_BLOCK, true, &blk0, 1U);
	hexpect_ok(4U);
	zassert_true(slix_listen_ops.dirty(&hl));
	zassert_false(dev.data.slix.privacy, "the model is told");
}

/* Fails if the flag gates a type that has no privacy password: the listener ignores it there. */
ZTEST(nfcs_nfcv_slix, test_saved_privacy_flag_is_ignored_without_the_password)
{
	static const uint8_t mask0 = 0U;

	load("slix2_privacy");
	dev.data.slix.iso15693_3.uid[3] = 0x10U; /* plain SLIX */
	hstart();
	hreq(F_INV, ISO15693_3_CMD_INVENTORY, false, &mask0, 1U);
	hexpect_ok(9U);
}

ZTEST_SUITE(nfcs_nfcv_slix, NULL, NULL, before, after, NULL);
