/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Type B and FeliCa card emulation on the nfc-stack path (mimc_nfcs_emul.c): the profile that
 * presents a card model (the frame kinds NFCS_CE_FRAME_B_DEFINE and NFCS_CE_FRAME_F_DEFINE of
 * ce.h) and its frame handler, driven the way the stack's pump drives it: one frame at a time,
 * its CRC already removed, the answer without its CRC. No radio of the stack's real ones listens
 * on NFC-B, and on NFC-F only the ST25R3916B with CONFIG_NFC_STACK_ST25R3916_LISTEN_F (stack
 * ccecfb33; run on the emulated chip only). The stack's test support
 * (include/nfc_stack/test/card_model.h) has no reader of a listening chip, so no frame goes over
 * the air in this suite; the profile is reached through the dispatch of mimc_protocol_nfcs.h, as
 * the session does. That a FeliCa card starts on the emulated ST25R3916B and stops is
 * mimc/tests/nfcs_families (src/sess_listen_kinds.c, scenario sessions.listen_f).
 *
 * The radio answers the detection (SENSB_REQ, SENSF_REQ) from the identity the profile gives,
 * so the first frame the handler sees is the one after it: an ATTRIB for type B, any command for
 * FeliCa. Every case starts there.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/felica.h>
#include <mimc/protocols/iso14443_3b.h>
#include <mimc/protocols/iso14443_4b.h>

#include "loader.h"
#include "nfcs_listen_air.h"
#include "protocols/felica/felica_listener.h"
#include "protocols/iso14443_4b/iso14443_4b_listener.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "util/mimc_buf.h"
#include "util/mimc_crc.h"

#define RSP_CAP CONFIG_NFC_STACK_CE_FRAME_MAX

static const uint8_t pupi[ISO14443_3B_PUPI_LEN] = {0x11, 0x22, 0x33, 0x44};
static const uint8_t app[ISO14443_3B_APP_DATA_LEN] = {0xA1, 0xA2, 0xA3, 0xA4};
static const uint8_t pinfo[ISO14443_3B_PROTO_INFO_LEN] = {0x00, 0x50, 0x70};

static const uint8_t idm[FELICA_IDM_LEN] = {0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
static const uint8_t pmm[FELICA_PMM_LEN] = {0x00, 0xF0, 0x00, 0x01, 0x43, 0x00, 0xB3, 0x7F};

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

/* One frame to the profile's handler; the length of the answer (0: none) and what the handler
 * told the stack to do.
 */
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

/* ---- ISO 14443-3B ---- */

static void model_3b(void)
{
	dev.protocol = MIMC_PROTOCOL_ISO14443_3B;
	(void)memcpy(dev.data.iso14443_3b.pupi, pupi, sizeof(pupi));
	(void)memcpy(dev.data.iso14443_3b.app_data, app, sizeof(app));
	(void)memcpy(dev.data.iso14443_3b.proto_info, pinfo, sizeof(pinfo));
}

/* ATTRIB: 1D, the PUPI, then Param 1 to 4 (FSDI 8). */
static size_t attrib(const uint8_t *id, uint8_t *rsp, enum nfcs_ce_action *act)
{
	uint8_t cmd[9] = {0x1D, 0, 0, 0, 0, 0x00, 0x08, 0x01, 0x00};

	(void)memcpy(&cmd[1], id, ISO14443_3B_PUPI_LEN);
	return frame(cmd, sizeof(cmd), rsp, act);
}

/* Without the 3B row the card has no profile on the stack (-ENOTSUP). */
ZTEST(nfcs_nfcbf_listen, test_3b_profile_presents_the_model)
{
	model_3b();
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_ISO14443_3B));
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_not_null(prof);
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_B);
	zassert_not_null(prof->fn);
	zassert_mem_equal(prof->listen_b->nfcid0, pupi, sizeof(pupi));
	zassert_mem_equal(prof->listen_b->application_data, app, sizeof(app));
}

/* Without priming the listener (the radio answered the SENSB_REQ, not the listener) the ATTRIB
 * that arrives first is not in the READY state and nothing answers it.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_first_frame_attrib_is_answered)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(attrib(pupi, rsp, &act), 1U, "the answer to ATTRIB is one byte, no CRC_B");
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(rsp[0], 0x00U, "MBLI 0, CID 0");
}

/* Without the PUPI check another card's ATTRIB is answered; without the state the card that is
 * ACTIVE answers a second one.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_attrib_for_another_card_or_twice_is_silent)
{
	static const uint8_t other[ISO14443_3B_PUPI_LEN] = {0x99, 0x22, 0x33, 0x44};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(attrib(other, rsp, &act), 0U);
	zassert_equal(act, NFCS_CE_SILENT);
	zassert_equal(attrib(pupi, rsp, &act), 1U);
	zassert_equal(attrib(pupi, rsp, &act), 0U, "ACTIVE: not a command of this state");
	zassert_equal(act, NFCS_CE_SILENT);
}

/* Without the listener's states behind the capture (READY, HALT) a halted card answers a REQB, or
 * a WUPB does not wake it. The detection frames that do reach the handler: a REQB is answered with
 * the ATQB (the card's identity, no CRC_B), HLTB halts the card and only a WUPB wakes it.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_reqb_hltb_wupb)
{
	const uint8_t reqb[3] = {0x05, 0x00, 0x00};
	const uint8_t wupb[3] = {0x05, 0x00, 0x08};
	uint8_t hltb[5] = {0x50, 0, 0, 0, 0};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	n = frame(reqb, sizeof(reqb), rsp, &act);
	zassert_equal(n, 12U, "0x50, PUPI, application data, protocol info");
	zassert_equal(rsp[0], 0x50U);
	zassert_mem_equal(&rsp[1], pupi, sizeof(pupi));
	zassert_mem_equal(&rsp[5], app, sizeof(app));
	zassert_mem_equal(&rsp[9], pinfo, sizeof(pinfo));

	(void)memcpy(&hltb[1], pupi, sizeof(pupi));
	n = frame(hltb, sizeof(hltb), rsp, &act);
	zassert_equal(n, 1U, "HLTB is answered 00 before the card halts");
	zassert_equal(rsp[0], 0x00U);
	zassert_equal(attrib(pupi, rsp, &act), 0U, "HALT: ATTRIB is not taken");
	zassert_equal(frame(reqb, sizeof(reqb), rsp, &act), 0U, "REQB does not wake a halted card");
	zassert_equal(frame(wupb, sizeof(wupb), rsp, &act), 12U, "WUPB does");
}

/* Without the reset on the field a card that went ACTIVE stays so for the next reader. */
ZTEST(nfcs_nfcbf_listen, test_3b_field_off_starts_the_card_afresh)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(attrib(pupi, rsp, &act), 1U);
	zassert_equal(attrib(pupi, rsp, &act), 0U);
	field(false);
	zassert_equal(attrib(pupi, rsp, &act), 1U, "a new reader, a new activation");
}

/* Without the length of the answer checked a frame the listener drops (a short REQB) is sent as
 * an empty answer: nothing is sent, and the handler tells the stack so.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_garbage_is_silent)
{
	const uint8_t junk[2] = {0x05, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(frame(junk, sizeof(junk), rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* ---- ISO 14443-4B: the frame kind of NFC-B, with mimc's own blocks ---- */

/* Without the radio's side (a radio of rf.h answers -ENOTSUP for the stack's ISO-DEP kind of NFC-B,
 * NFCS_CE_APDU_B_DEFINE) the card is the frame kind with the listener running the block protocol
 * itself at RAW. The card
 * model of a 4B card: the PUPI and application data the stack presents, and the protocol info the
 * listener checks for ISO-DEP (FSCI 7, ISO-DEP, FWI 8).
 */
static const uint8_t pinfo_4b[ISO14443_3B_PROTO_INFO_LEN] = {0x80, 0x71, 0x85};

static void model_4b(void)
{
	struct iso14443_4b_data *d = &dev.data.iso14443_4b;

	dev.protocol = MIMC_PROTOCOL_ISO14443_4B;
	(void)memcpy(d->iso14443_3b.pupi, pupi, sizeof(pupi));
	(void)memcpy(d->iso14443_3b.app_data, app, sizeof(app));
	(void)memcpy(d->iso14443_3b.proto_info, pinfo_4b, sizeof(pinfo_4b));
}

/* One block, PCB then INF, to the profile; the answer in @p rsp. */
static size_t blk(uint8_t pcb, const uint8_t *inf, size_t n, uint8_t *rsp, enum nfcs_ce_action *act)
{
	uint8_t b[RSP_CAP];

	zassert_true((n + 1U) <= sizeof(b));
	b[0] = pcb;
	if (n > 0U) {
		(void)memcpy(&b[1], inf, n);
	}
	return frame(b, n + 1U, rsp, act);
}

/* The profile of the 4B model, and ATTRIB answered: the card is in the block protocol. */
static void activate_4b(void)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_4b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(attrib(pupi, rsp, &act), 1U);
	zassert_equal(rsp[0], 0x00U);
}

/* The status word @p sw1 @p sw2 of a plain card for @p capdu, sent as an I-block of block number
 * @p bn: the answer is an I-block of the same number, the two bytes of the status word.
 */
static void expect_sw(uint8_t bn, const uint8_t *capdu, size_t n, uint8_t sw1, uint8_t sw2)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	zassert_equal(blk(0x02U | bn, capdu, n, rsp, &act), 3U);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(rsp[0], 0x02U | bn, "the answer carries the command's block number");
	zassert_equal(rsp[1], sw1);
	zassert_equal(rsp[2], sw2);
}

/* Fails if a 4B card has no profile (-ENOTSUP, as before the row) or the profile is not the frame
 * kind of NFC-B with the model's PUPI and application data.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_profile_presents_the_model)
{
	model_4b();
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_ISO14443_4B));
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_B);
	zassert_not_null(prof->fn);
	zassert_mem_equal(prof->listen_b->nfcid0, pupi, sizeof(pupi));
	zassert_mem_equal(prof->listen_b->application_data, app, sizeof(app));
}

/* Fails if a 4B model whose protocol info offers no ISO-DEP gets a profile: the listener refuses it
 * (-EINVAL) and the host passes that on.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_without_iso_dep_has_no_profile)
{
	model_4b();
	dev.data.iso14443_4b.iso14443_3b.proto_info[1] = 0x70U; /* protocol type 0 */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -EINVAL);
}

/* Fails if the SELECT of a plain 4B card (INS A4, whatever CLA, P1, P2 and data) is not answered 6A
 * 82 in an I-block of the command's number, or the INS is looked for at another byte.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_select_is_answered_6a82)
{
	activate_4b();
	expect_sw(0U, ((const uint8_t[]){0x00, 0xA4, 0x04, 0x00}), 4U, 0x6A, 0x82);
	expect_sw(1U, ((const uint8_t[]){0x00, 0xA4, 0x04, 0x00, 0x02, 0x3F, 0x00}), 7U, 0x6A, 0x82);
	expect_sw(0U, ((const uint8_t[]){0x80, 0xA4, 0x00, 0x00}), 4U, 0x6A, 0x82);
	/* A4 at another place than the INS byte is not a SELECT */
	expect_sw(1U, ((const uint8_t[]){0xA4, 0x00, 0x00, 0x00}), 4U, 0x6D, 0x00);
}

/* Fails if any other command, or a C-APDU shorter than CLA INS, is not answered 6D 00. */
ZTEST(nfcs_nfcbf_listen, test_4b_other_commands_are_answered_6d00)
{
	activate_4b();
	expect_sw(0U, ((const uint8_t[]){0x00, 0xB0, 0x00, 0x00}), 4U, 0x6D, 0x00);
	expect_sw(1U, ((const uint8_t[]){0x80, 0xAE, 0x00, 0x00}), 4U, 0x6D, 0x00);
	expect_sw(0U, ((const uint8_t[]){0x00, 0xA3}), 2U, 0x6D, 0x00);
	expect_sw(1U, ((const uint8_t[]){0x00}), 1U, 0x6D, 0x00);
}

/* Fails if a command the reader chains is not acknowledged block by block (R(ACK) of the block's
 * number) or not delivered whole: 00 | A4 | 04 00 is a SELECT only when it is joined.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_a_chained_command_is_acknowledged_per_block)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	activate_4b();
	zassert_equal(blk(0x12U, ((const uint8_t[]){0x00}), 1U, rsp, &act), 1U);
	zassert_equal(rsp[0], 0xA2U, "R(ACK, 0)");
	zassert_equal(blk(0x13U, ((const uint8_t[]){0xA4}), 1U, rsp, &act), 1U);
	zassert_equal(rsp[0], 0xA3U, "R(ACK, 1)");
	zassert_equal(blk(0x02U, ((const uint8_t[]){0x04, 0x00}), 2U, rsp, &act), 3U);
	zassert_equal(rsp[0], 0x02U);
	zassert_equal(rsp[1], 0x6AU);
	zassert_equal(rsp[2], 0x82U);
}

/* A command of @p total bytes (CLA 00, INS A4, then 11) the reader chains in blocks of 100 bytes,
 * block numbers 0, 1, 0, ...; the answer to its last block. Every block but the last must be
 * acknowledged.
 */
static size_t chained_command(size_t total, uint8_t *rsp, enum nfcs_ce_action *act)
{
	uint8_t inf[100];
	uint8_t bn = 0U;
	size_t sent = 0U;
	size_t n = 0U;

	while (sent < total) {
		const size_t k = MIN(total - sent, sizeof(inf));
		const bool more = (sent + k) < total;

		(void)memset(inf, 0x11, sizeof(inf));
		if (sent == 0U) {
			inf[0] = 0x00U;
			inf[1] = 0xA4U;
		}
		n = blk(0x02U | bn | (more ? 0x10U : 0U), inf, k, rsp, act);
		if (more) {
			zassert_equal(n, 1U);
			zassert_equal(rsp[0], 0xA2U | bn);
		}
		sent += k;
		bn ^= 1U;
	}
	return n;
}

/* Fails if a C-APDU of exactly the APDU bound is refused, or one byte more is not answered 67 00
 * (after every block was acknowledged to its end).
 */
ZTEST(nfcs_nfcbf_listen, test_4b_a_command_over_the_apdu_bound_is_answered_6700)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	activate_4b();
	zassert_equal(chained_command(CONFIG_MIMC_ISO14443_4B_APDU_MAX, rsp, &act), 3U);
	zassert_equal(rsp[0], 0x02U, "three blocks, numbers 0, 1, 0");
	zassert_equal(rsp[1], 0x6AU, "the SELECT of a command that fits");
	zassert_equal(rsp[2], 0x82U);
	zassert_equal(chained_command(CONFIG_MIMC_ISO14443_4B_APDU_MAX + 1U, rsp, &act), 3U);
	zassert_equal(rsp[0], 0x02U, "again numbers 0, 1, 0");
	zassert_equal(rsp[1], 0x67U);
	zassert_equal(rsp[2], 0x00U);
}

/* Fails if an R(NAK) of the answer's block number does not make the card send that block again, or
 * one of the other number is not answered with an R(ACK).
 */
ZTEST(nfcs_nfcbf_listen, test_4b_an_rnak_asks_for_the_last_block_again)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00};

	activate_4b();
	zassert_equal(blk(0x02U, select, sizeof(select), rsp, &act), 3U);
	zassert_equal(blk(0xB2U, NULL, 0U, rsp, &act), 3U, "R(NAK, 0)");
	zassert_equal(rsp[0], 0x02U);
	zassert_equal(rsp[1], 0x6AU);
	zassert_equal(rsp[2], 0x82U);
	zassert_equal(blk(0xB3U, NULL, 0U, rsp, &act), 1U, "R(NAK, 1)");
	zassert_equal(rsp[0], 0xA2U, "R(ACK, 0)");
}

/* Fails if S(DESELECT) is not answered with itself, the card not halted (REQB and ATTRIB silent),
 * or a WUPB then ATTRIB does not open the block protocol again.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_deselect_halts_and_wupb_wakes)
{
	const uint8_t reqb[3] = {0x05, 0x00, 0x00};
	const uint8_t wupb[3] = {0x05, 0x00, 0x08};
	const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	const uint8_t deselect[1] = {0xC2};

	activate_4b();
	expect_sw(0U, select, sizeof(select), 0x6A, 0x82);
	zassert_equal(frame(deselect, sizeof(deselect), rsp, &act), 1U);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(rsp[0], 0xC2U);

	zassert_equal(frame(reqb, sizeof(reqb), rsp, &act), 0U, "HALT: REQB is not taken");
	zassert_equal(attrib(pupi, rsp, &act), 0U, "HALT: ATTRIB is not taken");
	zassert_equal(frame(wupb, sizeof(wupb), rsp, &act), 12U);
	zassert_equal(rsp[0], 0x50U);
	zassert_equal(attrib(pupi, rsp, &act), 1U);
	expect_sw(0U, select, sizeof(select), 0x6A, 0x82);
}

/* Fails if the ATTRIB of another PUPI is answered, or it keeps the card from the right one. */
ZTEST(nfcs_nfcbf_listen, test_4b_attrib_for_another_pupi_is_silent)
{
	static const uint8_t other[ISO14443_3B_PUPI_LEN] = {0x99, 0x22, 0x33, 0x44};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_4b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(attrib(other, rsp, &act), 0U);
	zassert_equal(act, NFCS_CE_SILENT);
	zassert_equal(attrib(pupi, rsp, &act), 1U);
}

/* Fails if the field going away leaves the card in the block protocol: after it a block is not
 * answered until a new ATTRIB.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_field_off_starts_the_card_afresh)
{
	const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	activate_4b();
	field(false);
	zassert_equal(blk(0x02U, select, sizeof(select), rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
	zassert_equal(attrib(pupi, rsp, &act), 1U, "a new reader, a new activation");
	expect_sw(0U, select, sizeof(select), 0x6A, 0x82);
}

/* ---- the protocol info the identity states (rf.h, struct nfcs_listen_b) ---- */

/* What the profile hands to the stack of a 3B or 4B card is the model's protocol info as its
 * listener's ATQB holds it, but for what the listener cannot keep: byte 1 is the stored one with the same-rate flag b8 only (106 kbit/s), FSCI is at most
 * what the stack's frame kind takes (CONFIG_NFC_STACK_CE_FRAME_MAX 128 and the CRC_B: 130 bytes,
 * FSC 128, FSCI 7), the NAD and CID bits of FO (b2, b1) are clear. Protocol_Type, FWI and ADC are
 * as stored. The suite reads what the identity holds: no radio of the stack listens on NFC-B.
 */
BUILD_ASSERT(CONFIG_NFC_STACK_CE_FRAME_MAX == 128, "the cases below are about a frame of 128");

#define PI_FSCI_MAX 7U /* FSC 128 is the largest of Table 60 that fits 128 + CRC_B */

/* The 4B model with the protocol info @p b1, @p b2, @p b3 and its profile. */
static void profile_4b_info(uint8_t b1, uint8_t b2, uint8_t b3)
{
	uint8_t *pi = dev.data.iso14443_4b.iso14443_3b.proto_info;

	model_4b();
	pi[0] = b1;
	pi[1] = b2;
	pi[2] = b3;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
}

static void expect_info(uint8_t b1, uint8_t b2, uint8_t b3)
{
	const struct nfcs_listen_b *id = prof->listen_b;

	zassert_not_null(id);
	zassert_equal(id->protocol_info_len, 3U, "three bytes, no extended byte");
	zassert_equal(id->protocol_info[0], b1, "bit rate byte %02X", id->protocol_info[0]);
	zassert_equal(id->protocol_info[1], b2, "FSCI and protocol type %02X", id->protocol_info[1]);
	zassert_equal(id->protocol_info[2], b3, "FWI, ADC and FO %02X", id->protocol_info[2]);
}

/* Fails if a 3B card's identity states no protocol info (length 0: the radio chooses) or one that is
 * not the three bytes its listener's ATQB holds (FSCI 5, no ISO-DEP, FWI 7: nothing to clamp or clear).
 */
ZTEST(nfcs_nfcbf_listen, test_3b_identity_states_the_protocol_info_of_the_atqb)
{
	const uint8_t reqb[3] = {0x05, 0x00, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	expect_info(pinfo[0], pinfo[1], pinfo[2]);
	zassert_equal(frame(reqb, sizeof(reqb), rsp, &act), 12U);
	zassert_mem_equal(&rsp[9], prof->listen_b->protocol_info, ISO14443_3B_PROTO_INFO_LEN);
}

/* Fails if a 4B card's identity does not state ISO-DEP (b1 of byte 2), its FWI and ADC and its bit
 * rate flag as the ATQB holds them, or still states the CID bit (the listener takes no CID).
 */
ZTEST(nfcs_nfcbf_listen, test_4b_identity_states_iso_dep_and_the_atqb_but_no_cid)
{
	const uint8_t reqb[3] = {0x05, 0x00, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_4b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	expect_info(0x80U, 0x71U, 0x84U); /* the model's 80 71 85, FO 01b (CID) cleared */
	zassert_equal(frame(reqb, sizeof(reqb), rsp, &act), 12U);
	zassert_equal(rsp[9], prof->listen_b->protocol_info[0]);
	zassert_equal(rsp[10], prof->listen_b->protocol_info[1]);
	zassert_equal(rsp[11] & 0xFCU, prof->listen_b->protocol_info[2], "FWI and ADC as the ATQB");
	zassert_equal(rsp[11], 0x85U, "the listener's ATQB is the model's, unchanged");
}

/* Fails if the FSCI handed over is the stored one where it is larger than the frame the stack's
 * frame kind takes (FSCI 8 and the RFU codes up to 15), if the other bits of that byte are not the
 * stored ones, or a stored FSCI of 7 or less is changed; the model and the ATQB stay as stored.
 */
ZTEST(nfcs_nfcbf_listen, test_identity_clamps_the_fsci_to_the_frame_the_stack_takes)
{
	const uint8_t reqb[3] = {0x05, 0x00, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	for (uint8_t fsci = 0U; fsci <= 15U; fsci++) {
		const uint8_t kept = MIN(fsci, (uint8_t)PI_FSCI_MAX);

		profile_4b_info(0x80U, (uint8_t)((fsci << 4) | 0x03U), 0x85U);
		expect_info(0x80U, (uint8_t)((kept << 4) | 0x03U), 0x84U);
	}
	profile_4b_info(0x80U, 0x81U, 0x85U);
	zassert_equal(prof->listen_b->protocol_info[1], 0x71U, "FSCI 8 (256) is 7 (128)");
	zassert_equal(dev.data.iso14443_4b.iso14443_3b.proto_info[1], 0x81U, "the card model is not changed");
	zassert_equal(frame(reqb, sizeof(reqb), rsp, &act), 12U);
	zassert_equal(rsp[10], 0x81U, "the listener's ATQB is what it was");
}

/* Fails if the bit rate byte handed over announces a rate above 106 kbit/s (b7-b5, b3-b1) or an RFU
 * bit (b4) of the stored one, or loses the same-rate flag b8.
 */
ZTEST(nfcs_nfcbf_listen, test_identity_states_106_kbit_only)
{
	for (uint16_t b = 0U; b <= 0xFFU; b++) {
		profile_4b_info((uint8_t)b, 0x71U, 0x85U);
		zassert_equal(prof->listen_b->protocol_info[0], (uint8_t)(b & 0x80U), "stored %02X", b);
	}
}

/* Fails if the byte of FWI, ADC and FO handed over has the NAD (b2) or CID (b1) bit set, or does
 * not hold the stored FWI (b8-b5) and ADC (b4-b3).
 */
ZTEST(nfcs_nfcbf_listen, test_identity_clears_nad_and_cid_and_keeps_fwi_and_adc)
{
	for (uint16_t b = 0U; b <= 0xFFU; b++) {
		profile_4b_info(0x00U, 0x71U, (uint8_t)b);
		zassert_equal(prof->listen_b->protocol_info[2], (uint8_t)(b & 0xFCU), "stored %02X", b);
	}
}

/* Fails if a 3B model that offers no ISO-DEP states ISO-DEP, or one that offers it does not (as its
 * model says), or the Protocol_Type bits the 3B card has besides b1 are not the stored ones.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_identity_states_iso_dep_as_its_model_says)
{
	model_3b();
	dev.data.iso14443_3b.proto_info[1] = 0x50U; /* protocol type 0 */
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(prof->listen_b->protocol_info[1], 0x50U);
	zassert_equal(prof->listen_b->protocol_info[1] & 0x01U, 0U, "no ISO-DEP");

	model_3b();
	dev.data.iso14443_3b.proto_info[1] = 0x53U; /* ISO-DEP, protocol type bit 2 */
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(prof->listen_b->protocol_info[1], 0x53U);
}

/* Fails if the info of the card before stays in the identity of the next one (a 4B card, then a 3B
 * one): the second profile states its own three bytes.
 */
ZTEST(nfcs_nfcbf_listen, test_identity_is_the_info_of_the_card_of_the_profile)
{
	model_4b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	expect_info(0x80U, 0x71U, 0x84U);
	mimc_nfcs_listen_stopped(&dev);
	mimc_card_reset(&dev);
	model_3b();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	expect_info(pinfo[0], pinfo[1], pinfo[2]);
}

/* ---- ISO 14443-4B on a controller: the stack's ISO-DEP card on NFC-B, at the APDU level ---- */

/* A radio that serves the kind (an NCI controller whose caps state listen on NFC-B at APDU) is
 * told to the profile by struct mimc_nfcs_listen_opts::iso_dep_b. The controller answers ALLB_REQ,
 * SENSB_REQ and ATTRIB and runs the blocks; each whole C-APDU goes to the handler, which answers
 * the whole R-APDU (NFCS_CE_APDU_B_DEFINE, ce.h "Controller").
 */
static const struct mimc_nfcs_listen_opts on_controller = {.iso_dep_b = true};

static void activated(void)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_CE_ACTIVATED};

	mimc_nfcs_listen_event(&dev, &ev);
}

static struct nfcs_listen_air air;

/* The profile of the 4B model for the controller, and the controller's ATTRIB (ACTIVATED) done. */
static void activate_4b_apdu(void)
{
	model_4b();
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &on_controller, &prof));
	(void)memset(&air, 0, sizeof(air));
	air.profile = prof;
	activated();
}

static void expect_apdu_sw(const uint8_t *capdu, size_t n, uint8_t sw1, uint8_t sw2)
{
	uint8_t rsp[CONFIG_NFC_STACK_CE_APDU_MAX];

	zassert_equal(nfcs_listen_air_cmd(&air, capdu, n, rsp, sizeof(rsp)), 2U,
		      "the R-APDU whole: the status word, no block");
	zassert_equal(rsp[0], sw1);
	zassert_equal(rsp[1], sw2);
}

/* Fails if a 4B card started for a radio that serves the kind is not the stack's ISO-DEP card on
 * NFC-B (kind APDU, NFC-B, a handler of whole commands and no frame handler), or its identity is
 * not the model's PUPI and application data with the protocol info of the frame kind (the
 * controller takes the bit rate flag, ISO-DEP, FWI, ADC b3 and the DID bit of it).
 */
ZTEST(nfcs_nfcbf_listen, test_4b_on_a_controller_is_the_isodep_card_of_nfc_b)
{
	model_4b();
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &on_controller, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_APDU);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_B);
	zassert_not_null(prof->apdu_fn);
	zassert_is_null(prof->fn);
	zassert_mem_equal(prof->listen_b->nfcid0, pupi, sizeof(pupi), "the model's PUPI is the NFCID0");
	zassert_mem_equal(prof->listen_b->application_data, app, sizeof(app));
	expect_info(0x80U, 0x71U, 0x84U);
}

/* Fails if the SELECT and the READ of the plain 4B card are not answered through the handler as the
 * filter-level APDU cases answer them (6A 82, 6D 00) and bare: a status word of two bytes with no
 * PCB, as the controller frames it; or a long C-APDU, delivered whole, is not answered.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_on_a_controller_answers_select_and_read_through_the_handler)
{
	static uint8_t big[200];

	activate_4b_apdu();
	expect_apdu_sw(((const uint8_t[]){0x00, 0xA4, 0x04, 0x00, 0x00}), 5U, 0x6A, 0x82);
	expect_apdu_sw(((const uint8_t[]){0x00, 0xB0, 0x00, 0x00, 0x10}), 5U, 0x6D, 0x00);
	big[1] = 0xA4U;
	expect_apdu_sw(big, sizeof(big), 0x6A, 0x82);
	zassert_equal(air.commands, 3U);
}

/* Fails if the handler answers before the controller's ATTRIB (the listener is not in the ACTIVE
 * state: ACTIVATED is the controller's answer to it), or keeps answering after the field is gone.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_on_a_controller_waits_for_the_activation)
{
	static const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00};
	const struct nfcs_event off = {.type = NFCS_EVT_FIELD, .field_present = false};
	uint8_t rsp[RSP_CAP];
	size_t n = 0U;

	model_4b();
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &on_controller, &prof));
	zassert_not_null(prof->apdu_fn, "the ISO-DEP kind has an APDU handler");
	zassert_equal(prof->apdu_fn(prof->user, select, sizeof(select), rsp, sizeof(rsp), &n),
		      NFCS_CE_SILENT, "no answer before the activation");
	zassert_equal(n, 0U);
	activated();
	zassert_equal(prof->apdu_fn(prof->user, select, sizeof(select), rsp, sizeof(rsp), &n),
		      NFCS_CE_SEND);
	zassert_equal(n, 2U);
	mimc_nfcs_listen_event(&dev, &off);
	zassert_equal(prof->apdu_fn(prof->user, select, sizeof(select), rsp, sizeof(rsp), &n),
		      NFCS_CE_SILENT, "the field is gone: the card starts afresh");
}

/* Fails if the same 4B card without the radio's side (no options, or the member false) is not the
 * frame kind as before, or if the one session after the other leaves the kind of the first.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_without_the_radios_side_is_the_frame_kind)
{
	static const struct mimc_nfcs_listen_opts other_radio = {.iso_dep_b = false};

	model_4b();
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &on_controller, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_APDU);
	mimc_nfcs_listen_stopped(&dev);
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &other_radio, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_not_null(prof->fn);
	zassert_is_null(prof->apdu_fn);
	mimc_nfcs_listen_stopped(&dev);
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, NULL, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
}

/* Fails if a 3B card is the ISO-DEP kind for a radio that serves it: a controller serves no 3B card
 * (no profile of a 3B card is an ISO-DEP card), so the card is the frame kind on every radio.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_with_the_radios_side_is_the_frame_kind)
{
	model_3b();
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &on_controller, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_B);
	zassert_not_null(prof->fn);
	expect_info(pinfo[0], pinfo[1], pinfo[2]);
}

/* Fails if a 4B model whose protocol info offers no ISO-DEP has a profile on either kind: the
 * listener refuses it (-EINVAL), with the radio's side or without.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_without_iso_dep_has_no_profile_on_either_kind)
{
	model_4b();
	dev.data.iso14443_4b.iso14443_3b.proto_info[1] = 0x70U; /* protocol type 0 */
	zassert_equal(mimc_nfcs_listen_profile_opts(&dev, &on_controller, &prof), -EINVAL);
	zassert_equal(mimc_nfcs_listen_profile_opts(&dev, NULL, &prof), -EINVAL);
}

/* ---- FeliCa ---- */

static void model_felica(void)
{
	struct felica_data *f = &dev.data.felica;

	dev.protocol = MIMC_PROTOCOL_FELICA;
	(void)memcpy(f->idm, idm, sizeof(idm));
	(void)memcpy(f->pmm, pmm, sizeof(pmm));
	f->workflow = FELICA_WORKFLOW_LITE;
	f->blocks_total = FELICA_LITE_BLOCKS;
	f->blocks_read = FELICA_LITE_BLOCKS;
	for (size_t b = 0U; b < FELICA_LITE_BLOCKS; b++) {
		for (size_t i = 0U; i < FELICA_BLOCK_LEN; i++) {
			f->lite[b].data[i] = (uint8_t)((b * 16U) + i + 1U);
		}
	}
}

/* Read Without Encryption of Lite block @p blk: LEN, 06, IDm, one service (0009), one block. */
static size_t felica_read_block(uint8_t blk, uint8_t *rsp, enum nfcs_ce_action *act)
{
	uint8_t cmd[16] = {0x10, FELICA_CMD_READ};

	(void)memcpy(&cmd[2], idm, sizeof(idm));
	cmd[10] = 0x01U;
	cmd[11] = 0x09U; /* service code 0009, little-endian */
	cmd[12] = 0x00U;
	cmd[13] = 0x01U;
	cmd[14] = 0x80U; /* a two-byte block list element */
	cmd[15] = blk;
	return frame(cmd, sizeof(cmd), rsp, act);
}

/* Without the F row the card has no profile; the identity the radio answers SENSF_REQ from is the
 * model's: the IDm as the NFCID2, the PMm, the Lite system code with its most significant byte
 * first.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_profile_presents_the_model)
{
	model_felica();
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_FELICA));
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_F);
	zassert_not_null(prof->fn);
	zassert_mem_equal(prof->listen_f->nfcid2, idm, sizeof(idm));
	zassert_mem_equal(prof->listen_f->pad, pmm, 2U, "PAD0 is the first two bytes of the PMm");
	zassert_equal(prof->listen_f->system_code[0], 0x88U);
	zassert_equal(prof->listen_f->system_code[1], 0xB4U);
}

/* Without the CRC_F put back before the listener sees the frame, and taken off its answer, no
 * command is answered and no answer is a frame the stack can send. The first frame is a Read.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_read_without_encryption)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	n = felica_read_block(1U, rsp, &act);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(n, 29U, "LEN, 07, IDm, status flags, one block count, 16 bytes");
	zassert_equal(rsp[0], 29U, "the LEN byte is the first byte, and counts itself");
	zassert_equal(rsp[1], FELICA_CMD_READ + 1U);
	zassert_mem_equal(&rsp[2], idm, sizeof(idm));
	zassert_equal(rsp[10], 0x00U);
	zassert_equal(rsp[11], 0x00U);
	zassert_equal(rsp[12], 1U);
	zassert_mem_equal(&rsp[13], dev.data.felica.lite[1].data, FELICA_BLOCK_LEN);
}

/* Without the POLL answer taken through the capture a reader that polls again gets none: the PMm
 * and, with RC 01, the system code.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_poll_after_activation)
{
	const uint8_t poll[6] = {0x06, FELICA_CMD_POLL, 0xFF, 0xFF, 0x01, 0x00};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	n = frame(poll, sizeof(poll), rsp, &act);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(n, 20U, "LEN, 01, IDm, PMm, request data");
	zassert_equal(rsp[1], 0x01U);
	zassert_mem_equal(&rsp[2], idm, sizeof(idm));
	zassert_equal(rsp[18], 0x88U);
	zassert_equal(rsp[19], 0xB4U);
}

/* Without the listener's own checks behind the host, a command for another card's IDm or an
 * unknown command is answered.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_other_idm_and_unknown_command_are_silent)
{
	uint8_t cmd[16] = {0x10, FELICA_CMD_READ, 0x77};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	(void)memcpy(&cmd[3], &idm[1], sizeof(idm) - 1U);
	zassert_equal(frame(cmd, sizeof(cmd), rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
	(void)memcpy(cmd, (const uint8_t[]){0x0A, 0x7E}, 2U);
	(void)memcpy(&cmd[2], idm, sizeof(idm));
	zassert_equal(frame(cmd, 10U, rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* A Write Without Encryption the reader made goes back to the model when it lets go; without the
 * flush the card the application holds is the old one.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_lite_write_returns_to_the_model_when_the_field_goes)
{
	uint8_t cmd[32] = {0x20, FELICA_CMD_WRITE};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	(void)memcpy(&cmd[2], idm, sizeof(idm));
	cmd[10] = 0x01U;
	cmd[11] = 0x09U;
	cmd[12] = 0x00U;
	cmd[13] = 0x01U;
	cmd[14] = 0x80U;
	cmd[15] = 0x00U;
	for (size_t i = 0U; i < FELICA_BLOCK_LEN; i++) {
		cmd[16U + i] = (uint8_t)(0xC0U + i);
	}
	n = frame(cmd, sizeof(cmd), rsp, &act);
	zassert_equal(act, NFCS_CE_SEND);
	zassert_equal(n, 12U, "LEN, 09, IDm, status flags");
	zassert_equal(rsp[10], 0x00U);
	zassert_equal(rsp[11], 0x00U);
	zassert_false(dev.dirty, "not returned yet");
	zassert_not_equal(dev.data.felica.lite[0].data[0], 0xC0U);

	field(false);
	zassert_true(dev.dirty);
	zassert_equal(dev.data.felica.lite[0].data[0], 0xC0U);
	zassert_equal(dev.data.felica.lite[0].data[15], 0xCFU);
}

/* Without the room check an answer longer than the stack's buffer is cut or overruns it: it is
 * not sent.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_answer_that_does_not_fit_is_not_sent)
{
	uint8_t cmd[16] = {0x10, FELICA_CMD_READ};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t bits = 0U;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	(void)memcpy(&cmd[2], idm, sizeof(idm));
	cmd[10] = 0x01U;
	cmd[11] = 0x09U;
	cmd[13] = 0x01U;
	cmd[14] = 0x80U;
	act = prof->fn(prof->user, cmd, sizeof(cmd), rsp, 20U, &bits);
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* ---- the listeners' own rules, reached through the profile ---- */

/* Fails if the listener answers a WUPB of another AFI, or does not answer the family wildcard
 * (high nibble, low nibble 0) and AFI 00: the AFI is the first application data byte.
 */
ZTEST(nfcs_nfcbf_listen, test_3b_reqb_afi_selects_the_card)
{
	static const uint8_t lo[3] = {0x05, 0x13, 0x08};    /* AFI 13: the low nibble differs */
	static const uint8_t other[3] = {0x05, 0x20, 0x08}; /* AFI 20 */
	static const uint8_t wild[3] = {0x05, 0x10, 0x08};  /* AFI 10: family 1, any sub-family */
	static const uint8_t all[3] = {0x05, 0x00, 0x08};   /* AFI 00: every card */
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_3b();
	dev.data.iso14443_3b.app_data[0] = 0x12U; /* the card's AFI */
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(frame(lo, sizeof(lo), rsp, &act), 0U);
	zassert_equal(frame(other, sizeof(other), rsp, &act), 0U);
	zassert_equal(frame(wild, sizeof(wild), rsp, &act), 12U);
	zassert_equal(rsp[0], 0x50U);
	zassert_equal(frame(all, sizeof(all), rsp, &act), 12U);
}

/* One FeliCa command to the profile as the stack's pump gives it (no CRC_F): LEN, the code, the
 * IDm (NULL: a POLL), the parameters. The answer in @p rsp is LEN, its code, the IDm, the rest.
 */
static size_t fcmd(uint8_t code, const uint8_t *id, const uint8_t *par, size_t n, uint8_t *rsp,
		   enum nfcs_ce_action *act)
{
	uint8_t cmd[64];
	size_t k = 2U;

	zassert_true((n + 10U) <= sizeof(cmd));
	cmd[1] = code;
	if (id != NULL) {
		(void)memcpy(&cmd[k], id, FELICA_IDM_LEN);
		k += FELICA_IDM_LEN;
	}
	if (n > 0U) {
		(void)memcpy(&cmd[k], par, n);
		k += n;
	}
	cmd[0] = (uint8_t)k;
	return frame(cmd, k, rsp, act);
}

static size_t fpoll(uint16_t sc, uint8_t rc, uint8_t tsn, uint8_t *rsp, enum nfcs_ce_action *act)
{
	const uint8_t par[4] = {(uint8_t)(sc >> 8), (uint8_t)(sc & 0xFFU), rc, tsn};

	return fcmd(FELICA_CMD_POLL, NULL, par, sizeof(par), rsp, act);
}

static void model_standard(void)
{
	dev.protocol = MIMC_PROTOCOL_FELICA;
	zassert_ok(fx_load(&dev.data.felica, "felica_standard"));
	(void)memcpy(dev.data.felica.idm, idm, sizeof(idm)); /* the IDm the commands carry */
}

/* Fails if a POLL is answered for another system code, the request code does not decide the
 * RD, the time slot number is not ignored, or an answer breaks the LEN rule.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_poll_system_code_request_code_and_tsn)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	size_t n;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	n = fpoll(0xFFFFU, 0x00U, 0U, rsp, &act);
	zassert_equal(n, 18U, "RC 00: no RD, LEN 12");
	zassert_equal(rsp[0], 0x12U);
	zassert_mem_equal(&rsp[2], idm, sizeof(idm));
	n = fpoll(FELICA_SYSTEM_LITE, 0x01U, 3U, rsp, &act);
	zassert_equal(n, 20U, "TSN 3 is answered in slot 0: RC 01, RD, LEN 14");
	zassert_equal(rsp[0], 0x14U);
	zassert_equal(fpoll(0x1234U, 0x01U, 0U, rsp, &act), 0U, "another system code: silence");
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* Fails if a Standard card does not answer a POLL for any of its systems, or for FFFF with its
 * first one, or answers a system it has not.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_standard_poll_answers_any_of_its_systems)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_standard();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(fpoll(0x0003U, 0x01U, 0U, rsp, &act), 20U);
	zassert_equal(rsp[19], 0x03U);
	zassert_equal(fpoll(0xFFFFU, 0x01U, 0U, rsp, &act), 20U);
	zassert_equal(rsp[18], 0x00U);
	zassert_equal(rsp[19], 0x03U);
	zassert_equal(fpoll(FELICA_SYSTEM_LITE, 0x01U, 0U, rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* One block of the Lite service 0009 or 000B: READ (code 06) of @p blk through @p svc. */
static size_t lite_read(uint8_t svc, uint8_t blk, uint8_t *rsp, enum nfcs_ce_action *act)
{
	const uint8_t par[6] = {1U, svc, 0x00U, 1U, 0x80U, blk};

	return fcmd(FELICA_CMD_READ, idm, par, sizeof(par), rsp, act);
}

/* A Write Without Encryption of 16 bytes of @p fill to block @p blk through service @p svc. */
static size_t lite_write(uint8_t svc, uint8_t blk, uint8_t fill, uint8_t *rsp, enum nfcs_ce_action *act)
{
	uint8_t par[6U + FELICA_BLOCK_LEN] = {1U, svc, 0x00U, 1U, 0x80U, blk};

	(void)memset(&par[6], fill, FELICA_BLOCK_LEN);
	return fcmd(FELICA_CMD_WRITE, idm, par, sizeof(par), rsp, act);
}

/* Fails if a block that is not writable, or a read-only service, is written, or an accepted
 * write is not what the next READ gives (the other blocks stay).
 */
ZTEST(nfcs_nfcbf_listen, test_felica_lite_write_refusals_leave_the_card)
{
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;
	static struct felica_data pristine;

	model_felica();
	pristine = dev.data.felica;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(lite_write(0x09U, 0x80U, 0xA0U, rsp, &act), 12U);
	zassert_equal(rsp[1], FELICA_CMD_WRITE + 1U);
	zassert_equal(rsp[10], 0x01U);
	zassert_equal(rsp[11], FELICA_SF2_BLOCK_NUMBER, "block 80 is the ID block");
	zassert_equal(lite_write(0x0BU, 0x01U, 0xA0U, rsp, &act), 12U);
	zassert_equal(rsp[10], 0x01U);
	zassert_equal(rsp[11], FELICA_SF2_SERVICE_CODE, "service 000B is read-only");
	zassert_equal(lite_read(0x0BU, 0x01U, rsp, &act), 29U);
	zassert_mem_equal(&rsp[13], pristine.lite[1].data, FELICA_BLOCK_LEN, "nothing was written");

	zassert_equal(lite_write(0x09U, 0x01U, 0xA0U, rsp, &act), 12U);
	zassert_equal(rsp[10], 0x00U);
	zassert_equal(rsp[11], 0x00U);
	zassert_equal(lite_read(0x0BU, 0x01U, rsp, &act), 29U);
	for (size_t i = 0U; i < FELICA_BLOCK_LEN; i++) {
		zassert_equal(rsp[13U + i], 0xA0U);
	}
	zassert_equal(lite_read(0x0BU, 0x02U, rsp, &act), 29U);
	zassert_mem_equal(&rsp[13], pristine.lite[2].data, FELICA_BLOCK_LEN, "another block");
	field(false);
	zassert_true(dev.dirty);
	zassert_equal(dev.data.felica.lite[1].data[0], 0xA0U);
	zassert_false(felica_is_equal(&dev.data.felica, &pristine));
}

/* Fails if the PMm of an answer is the model's: each MRT byte under the presented floor (2400 us)
 * is widened to 48, the IC code and the bytes above it stay, and the model is not changed.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_presented_pmm_widens_the_mrt_bytes)
{
	static const uint8_t expect[FELICA_PMM_LEN] = {0x00, 0xF1, 0x48, 0x48, 0x48, 0x48, 0x43, 0x48};
	static struct felica_data pristine;
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	dev.protocol = MIMC_PROTOCOL_FELICA;
	zassert_ok(fx_load(&dev.data.felica, "felica_lite_v4"));
	pristine = dev.data.felica;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(fpoll(0xFFFFU, 0x00U, 0U, rsp, &act), 18U);
	zassert_mem_equal(&rsp[10], expect, FELICA_PMM_LEN);
	zassert_mem_equal(&dev.data.felica, &pristine, sizeof(pristine), "model unchanged");
	/* a byte already over the floor stays: 0x43 is 6042 us */
	zassert_true(felica_mrt_us(0x43U, 1U) >= FELICA_LISTEN_MRT_MIN_US);
}

/* Fails if a card the listener cannot emulate gets a profile: a model of an unknown workflow, or
 * a Standard card with no system.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_profile_refuses_what_it_cannot_emulate)
{
	model_felica();
	dev.data.felica.workflow = FELICA_WORKFLOW_UNKNOWN;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -ENOTSUP);
	model_standard();
	dev.data.felica.system_count = 0U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &prof), -ENOTSUP);
}

/* Fails if a READ the card cannot serve is answered without its JIS X 6319-4 status flags (A1
 * services, A2 blocks, A6 service code, A8 block), or a short block list is answered.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_read_errors_carry_status_flags)
{
	static const uint8_t five[] = {1, 0x0B, 0x00, 5, 0x80, 0, 0x80, 1, 0x80, 2, 0x80, 3, 0x80, 4};
	static const uint8_t zero_svc[] = {0, 1, 0x80, 0};
	static const uint8_t bad_blk[] = {1, 0x0B, 0x00, 1, 0x80, 0x20};
	static const uint8_t bad_svc[] = {1, 0x34, 0x12, 1, 0x80, 0};
	static const uint8_t trunc[] = {1, 0x0B, 0x00, 2, 0x80, 0};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	(void)fcmd(FELICA_CMD_READ, idm, five, sizeof(five), rsp, &act);
	zassert_equal(rsp[11], FELICA_SF2_BLOCK_COUNT);
	(void)fcmd(FELICA_CMD_READ, idm, zero_svc, sizeof(zero_svc), rsp, &act);
	zassert_equal(rsp[11], FELICA_SF2_SERVICE_COUNT);
	(void)fcmd(FELICA_CMD_READ, idm, bad_blk, sizeof(bad_blk), rsp, &act);
	zassert_equal(rsp[10], 0x01U);
	zassert_equal(rsp[11], FELICA_SF2_BLOCK_NUMBER);
	(void)fcmd(FELICA_CMD_READ, idm, bad_svc, sizeof(bad_svc), rsp, &act);
	zassert_equal(rsp[11], FELICA_SF2_SERVICE_CODE);
	zassert_equal(fcmd(FELICA_CMD_READ, idm, trunc, sizeof(trunc), rsp, &act), 0U,
		      "a short block list is not answered");
	zassert_not_equal(act, NFCS_CE_SEND);
}

/* Fails if a Standard card serves a private service or a block it has not, does not walk its
 * tree by Search Service Code (area, services, end), or answers Request System Code, Request
 * Service or Request Response from something else than its model.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_standard_commands)
{
	static const uint8_t r_pub1[] = {1, 0x0F, 0x09, 1, 0x80, 0x01};
	static const uint8_t r_pub9[] = {1, 0x0F, 0x09, 1, 0x80, 0x09};
	static const uint8_t r_priv[] = {1, 0x08, 0x10, 1, 0x80, 0x00};
	static const uint8_t c0[] = {0, 0};
	static const uint8_t c1[] = {1, 0};
	static const uint8_t c2[] = {2, 0};
	static const uint8_t c3[] = {3, 0};
	static const uint8_t reqsvc[] = {3, 0xFF, 0xFF, 0x0F, 0x09, 0x34, 0x12};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_standard();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	(void)fcmd(FELICA_CMD_READ, idm, r_pub1, sizeof(r_pub1), rsp, &act);
	zassert_equal(rsp[10], 0x00U);
	zassert_mem_equal(&rsp[13], dev.data.felica.pub[1].block.data, FELICA_BLOCK_LEN);
	(void)fcmd(FELICA_CMD_READ, idm, r_pub9, sizeof(r_pub9), rsp, &act);
	zassert_equal(rsp[10], 0x01U);
	zassert_equal(rsp[11], FELICA_SF2_BLOCK_NUMBER);
	(void)fcmd(FELICA_CMD_READ, idm, r_priv, sizeof(r_priv), rsp, &act);
	zassert_equal(rsp[11], FELICA_SF2_SERVICE_CODE, "a private service is not served");
	/* the tree: area 0000 to 07FF, service 090F, service 1008, the end */
	zassert_equal(fcmd(FELICA_CMD_SEARCH_SERVICE, idm, c0, sizeof(c0), rsp, &act), 14U);
	zassert_equal(rsp[1], 0x0BU);
	zassert_equal(rsp[12], 0xFFU);
	zassert_equal(rsp[13], 0x07U);
	zassert_equal(fcmd(FELICA_CMD_SEARCH_SERVICE, idm, c1, sizeof(c1), rsp, &act), 12U);
	zassert_equal(rsp[10], 0x0FU);
	zassert_equal(rsp[11], 0x09U);
	(void)fcmd(FELICA_CMD_SEARCH_SERVICE, idm, c2, sizeof(c2), rsp, &act);
	zassert_equal(rsp[10], 0x08U);
	zassert_equal(rsp[11], 0x10U);
	zassert_equal(fcmd(FELICA_CMD_SEARCH_SERVICE, idm, c3, sizeof(c3), rsp, &act), 12U);
	zassert_equal(rsp[10], 0xFFU);
	zassert_equal(rsp[11], 0xFFU);
	/* the system code */
	(void)fcmd(FELICA_CMD_REQUEST_SYSTEM, idm, NULL, 0U, rsp, &act);
	zassert_equal(rsp[1], 0x0DU);
	zassert_equal(rsp[10], 1U);
	zassert_equal(rsp[11], 0x00U);
	zassert_equal(rsp[12], 0x03U);
	/* the key versions: the system node 0000, the service 090F 0000, an unknown code FFFF */
	(void)fcmd(FELICA_CMD_REQUEST_SERVICE, idm, reqsvc, sizeof(reqsvc), rsp, &act);
	zassert_equal(rsp[1], 0x03U);
	zassert_equal(rsp[10], 3U);
	zassert_mem_equal(&rsp[11], ((const uint8_t[]){0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF}), 6U);
	(void)fcmd(FELICA_CMD_REQUEST_RESP, idm, NULL, 0U, rsp, &act);
	zassert_equal(rsp[1], 0x05U);
	zassert_equal(rsp[10], 0x00U);
	field(false);
	zassert_false(dev.dirty);
}

/* Fails if a Lite card answers Search Service Code (it has no tree), or Request System Code with
 * another system than 88B4.
 */
ZTEST(nfcs_nfcbf_listen, test_felica_lite_has_no_tree_and_one_system)
{
	static const uint8_t c0[] = {0, 0};
	uint8_t rsp[RSP_CAP];
	enum nfcs_ce_action act;

	model_felica();
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	zassert_equal(fcmd(FELICA_CMD_SEARCH_SERVICE, idm, c0, sizeof(c0), rsp, &act), 0U);
	zassert_not_equal(act, NFCS_CE_SEND);
	(void)fcmd(FELICA_CMD_REQUEST_SYSTEM, idm, NULL, 0U, rsp, &act);
	zassert_equal(rsp[10], 1U);
	zassert_equal(rsp[11], 0x88U);
	zassert_equal(rsp[12], 0xB4U);
}

/* ---- the 4B listener at its filter ---- */

/* What the profile's plain card cannot reach: it answers two bytes (so it never chains an R-APDU),
 * and the host begins the listener at RAW only. The cases drive the filter, iso14443_4b_listener_rx()
 * and _send(), as the host's handler does, with the listener's own capture (l.iso.capture: the reply
 * with its CRC_B, instead of a send into a radio) and no link wrap.
 */
#define FCAP 300U
#define FPAY 100U

static struct iso14443_4b_listener fl;
static struct iso14443_4b_data fcard;
static struct mimc_emul_params fparams;
MIMC_BUF_DEFINE(fcap, FCAP);
MIMC_BUF_DEFINE(frx, FCAP);
MIMC_BUF_DEFINE(fans, CONFIG_MIMC_ISO14443_4B_APDU_MAX);
static const struct mimc_buf *fgot;
static enum mimc_step fstep;

static void fmodel(void)
{
	iso14443_4b_reset(&fcard);
	(void)memcpy(fcard.iso14443_3b.pupi, pupi, sizeof(pupi));
	(void)memcpy(fcard.iso14443_3b.app_data, app, sizeof(app));
	(void)memcpy(fcard.iso14443_3b.proto_info, pinfo_4b, sizeof(pinfo_4b));
}

/* A frame of the reader with its CRC_B (at RAW) or bare (at APDU); the listener's answer is in fcap. */
static int ffeed_ev(enum mimc_emul_event_type type, const uint8_t *b, size_t n, bool crc)
{
	const struct mimc_emul_event ev = {.type = type, .rx = &frx, .tech = MIMC_TECH_B};

	if (b != NULL) {
		zassert_ok(mimc_buf_set(&frx, b, n));
		if (crc) {
			zassert_ok(mimc_crc_b_append(&frx));
		}
	}
	mimc_buf_reset(&fcap);
	fstep = (enum mimc_step)0xEE;
	return iso14443_4b_listener_rx(&fl, &ev, &fgot, &fstep);
}

static int ffeed(const uint8_t *b, size_t n)
{
	return ffeed_ev(MIMC_EMUL_EV_RX, b, n, true);
}

/* The length of the answer without its CRC_B (0: none). */
static size_t fsent(void)
{
	const size_t n = mimc_buf_size_bytes(&fcap);

	if (n == 0U) {
		return 0U;
	}
	zassert_true(mimc_crc_b_check(&fcap), "the reply has its CRC_B");
	return n - MIMC_CRC_B_SIZE;
}

/* Begin at RAW, WUPB and ATTRIB with @p fsdi, the radio's frame bound @p bound (CRC_B counted). */
static void fbegin(uint8_t fsdi, uint16_t bound)
{
	const uint8_t wupb[3] = {0x05, 0x00, 0x08};
	uint8_t attrib_cmd[9] = {0x1D, 0, 0, 0, 0, 0x00, fsdi, 0x01, 0x00};

	fmodel();
	zassert_ok(iso14443_4b_listener_begin(&fl, &fcard, MIMC_LEVEL_RAW, &fparams));
	fl.iso.capture = &fcap;
	fparams.caps.max_frame = bound;
	fparams.caps_set = true;
	zassert_equal(ffeed(wupb, sizeof(wupb)), 0);
	zassert_equal(fsent(), 12U, "the ATQB");
	(void)memcpy(&attrib_cmd[1], pupi, sizeof(pupi));
	zassert_equal(ffeed(attrib_cmd, sizeof(attrib_cmd)), 0);
	zassert_equal(fsent(), 1U);
	zassert_equal(fl.state, ISO14443_4B_LISTENER_ACTIVE);
}

/* The C-APDU 00 B0 00 00 in an I-block of number 0: delivered, the listener waits for an answer. */
static void fcommand(void)
{
	static const uint8_t read[] = {0x02, 0x00, 0xB0, 0x00, 0x00};

	zassert_equal(ffeed(read, sizeof(read)), 1);
	zassert_not_null(fgot);
}

/* The R-APDU @p r of @p n bytes sent as the child does, read back as the reader does (an R(ACK) of
 * the next block number for each chained block): every block fits @p fsx (the smaller of the
 * reader's frame size and the radio's bound, CRC_B counted), the blocks are as few as @p fsx
 * allows, and they join to @p r. The command it answers had block number 0.
 */
static void freply(const uint8_t *r, size_t n, uint16_t fsx)
{
	static uint8_t joined[CONFIG_MIMC_ISO14443_4B_APDU_MAX];
	size_t have = 0U;
	size_t blocks = 0U;
	uint8_t bn = 0U;

	zassert_ok(mimc_buf_set(&fans, r, n));
	mimc_buf_reset(&fcap);
	zassert_ok(iso14443_4b_listener_send(&fl, &fans));
	for (;;) {
		const size_t len = fsent();
		const uint8_t pcb = fcap.data[0];
		const uint8_t ack[1] = {(uint8_t)(0xA2U | (bn ^ 1U))};

		zassert_true((len + MIMC_CRC_B_SIZE) <= fsx, "a block of %u B in a frame of %u", (unsigned int)len,
			     fsx);
		zassert_equal(pcb & 0xEEU, 0x02U, "an I-block");
		zassert_equal(pcb & 0x01U, bn, "block number");
		zassert_true((have + len - 1U) <= sizeof(joined));
		(void)memcpy(&joined[have], &fcap.data[1], len - 1U);
		have += len - 1U;
		blocks++;
		if ((pcb & 0x10U) == 0U) {
			break;
		}
		zassert_equal(ffeed(ack, sizeof(ack)), 0);
		bn ^= 1U;
	}
	zassert_equal(have, n);
	zassert_mem_equal(joined, r, n);
	zassert_equal(blocks, DIV_ROUND_UP(n, (size_t)fsx - 3U), "%u blocks", (unsigned int)blocks);
}

/* Fails if a 256-byte R-APDU is not chained over the reader's frame size (FSD 16: 13 bytes a
 * block), over the radio's bound (a frame of 64 with CRC_B), or over the bound the host gives the
 * listener (the stack's frame buffer and its CRC_B), or a block is longer than the smaller of the
 * two.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_filter_chains_an_rapdu_over_the_frame_sizes)
{
	static uint8_t r[256];

	for (size_t i = 0U; i < sizeof(r); i++) {
		r[i] = (uint8_t)i;
	}
	fbegin(0U, 130U); /* FSDI 0: FSD 16 */
	zassert_equal(fl.fsd, 16U);
	fcommand();
	freply(r, sizeof(r), 16U); /* 20 blocks of 13 bytes */

	fbegin(8U, 64U); /* FSD 256, the radio takes 64 */
	fcommand();
	freply(r, sizeof(r), 64U);

	fbegin(8U, CONFIG_NFC_STACK_CE_FRAME_MAX + MIMC_CRC_B_SIZE);
	fcommand();
	freply(r, sizeof(r), CONFIG_NFC_STACK_CE_FRAME_MAX + MIMC_CRC_B_SIZE);
}

/* Fails if a C-APDU the reader chains in blocks is not delivered whole once, or its echo (reversed,
 * 90 00, the largest R-APDU the default APDU bound carries) is not chained out and reassembled
 * as it was.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_filter_echoes_the_largest_apdu_both_ways)
{
	static uint8_t c[CONFIG_MIMC_ISO14443_4B_APDU_MAX - 2U];
	static uint8_t r[CONFIG_MIMC_ISO14443_4B_APDU_MAX];
	uint8_t blockbuf[1U + FPAY];
	uint8_t bn = 0U;
	size_t sent = 0U;
	int ret = 0;

	for (size_t i = 0U; i < sizeof(c); i++) {
		c[i] = (uint8_t)((i * 13U) + 7U);
	}
	fbegin(8U, 64U);
	while (sent < sizeof(c)) {
		const size_t k = MIN(sizeof(c) - sent, (size_t)FPAY);
		const bool more = (sent + k) < sizeof(c);

		blockbuf[0] = (uint8_t)(0x02U | bn | (more ? 0x10U : 0U));
		(void)memcpy(&blockbuf[1], &c[sent], k);
		ret = ffeed(blockbuf, k + 1U);
		if (more) {
			zassert_equal(ret, 0);
			zassert_equal(fsent(), 1U);
			zassert_equal(fcap.data[0], 0xA2U | bn, "R(ACK) of the block's number");
		}
		sent += k;
		bn ^= 1U;
	}
	zassert_equal(ret, 1);
	zassert_equal(mimc_buf_size_bytes(fgot), sizeof(c));
	zassert_mem_equal(mimc_buf_cdata(fgot), c, sizeof(c));
	for (size_t i = 0U; i < sizeof(c); i++) {
		r[i] = c[sizeof(c) - 1U - i];
	}
	r[sizeof(c)] = 0x90U;
	r[sizeof(c) + 1U] = 0x00U;
	/* The last command block had number 0 (blocks 0, 1, 0 of 100, 100 and 59 bytes) */
	zassert_equal(bn, 1U);
	freply(r, sizeof(r), 64U);
}

/* Fails if begin at APDU does not hand a chip the card's ATQB (PUPI, application data and protocol
 * info: 11 bytes after 0x50, with no UID, as B has no NFCID1), or does not ask for level APDU.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_filter_apdu_level_presents_the_atqb)
{
	static const uint8_t want[11] = {0x11, 0x22, 0x33, 0x44, 0xA1, 0xA2,
					 0xA3, 0xA4, 0x80, 0x71, 0x85};

	fmodel();
	(void)memset(&fparams, 0xEE, sizeof(fparams));
	zassert_ok(iso14443_4b_listener_begin(&fl, &fcard, MIMC_LEVEL_APDU, &fparams));
	zassert_equal(fparams.tech, MIMC_TECH_B);
	zassert_equal(fparams.level, MIMC_LEVEL_APDU);
	zassert_equal(fparams.uid_len, 0U);
	zassert_equal(fparams.atqb_len, sizeof(want));
	zassert_mem_equal(fparams.atqb, want, sizeof(want));
	zassert_equal(fparams.ats_len, 0U);
}

/* Fails if at APDU the chip's ACTIVATED does not open the protocol with nothing sent, a whole C-APDU
 * is not delivered as it came (no block decoding, no CRC_B check), the R-APDU does not go out bare,
 * or FIELD_OFF does not end the session.
 */
ZTEST(nfcs_nfcbf_listen, test_4b_filter_apdu_level_passes_bare_apdus)
{
	static const uint8_t capdu[5] = {0x00, 0xB0, 0x00, 0x00, 0x10};
	static const uint8_t rapdu[4] = {0x11, 0x22, 0x90, 0x00};

	fmodel();
	zassert_ok(iso14443_4b_listener_begin(&fl, &fcard, MIMC_LEVEL_APDU, &fparams));
	fl.iso.capture = &fcap;
	zassert_equal(ffeed_ev(MIMC_EMUL_EV_FIELD_ON, NULL, 0U, false), 0);
	zassert_equal(ffeed_ev(MIMC_EMUL_EV_ACTIVATED, NULL, 0U, false), 0);
	zassert_equal(mimc_buf_size_bytes(&fcap), 0U, "the chip answered ATTRIB, not the listener");
	zassert_equal(fl.state, ISO14443_4B_LISTENER_ACTIVE);
	zassert_equal(ffeed_ev(MIMC_EMUL_EV_RX, capdu, sizeof(capdu), false), 1);
	zassert_not_null(fgot);
	zassert_equal(mimc_buf_size_bytes(fgot), sizeof(capdu));
	zassert_mem_equal(mimc_buf_cdata(fgot), capdu, sizeof(capdu));
	zassert_ok(mimc_buf_set(&fans, rapdu, sizeof(rapdu)));
	zassert_ok(iso14443_4b_listener_send(&fl, &fans));
	zassert_equal(mimc_buf_size_bytes(&fcap), sizeof(rapdu));
	zassert_mem_equal(mimc_buf_cdata(&fcap), rapdu, sizeof(rapdu));
	zassert_equal(ffeed_ev(MIMC_EMUL_EV_FIELD_OFF, NULL, 0U, false), 0);
	zassert_equal(fl.state, ISO14443_4B_LISTENER_IDLE);
	zassert_equal(iso14443_4b_listener_send(&fl, &fans), -EINVAL);
}

ZTEST_SUITE(nfcs_nfcbf_listen, NULL, NULL, before, after, NULL);
