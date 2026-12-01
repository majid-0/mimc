/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* What each radio of the sessions scenario emulates, kind by kind, and what mimc says of it: a
 * frame card of type A (an NTAG), an ISO-DEP card of type A and a FeliCa card, each on the emulated
 * ST25R3916B (a stack that polls: at ccecfb33 it emulates on its radio, ce.h "Radio"), the NFCT on
 * its model and the emulated PN7160 (a controller). The rule the closing run plans from: a kind
 * is `mimc_protocol_supported()` for the listen role on a radio exactly when a listen of a card of
 * that kind starts there and stops, and a kind the stack refuses is not stated. The stack's test
 * support (include/nfc_stack/test/) has no reader of a listening chip, so the cases of the table
 * start and stop a session and no frame goes over the air; the last cases stand the chip layer's
 * own reader model on the antenna of the emulated ST25R3916B (sess_listen_air.h) and read the
 * cards the chip emulates.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/drivers/emul.h>

#include <mimc/protocols/felica.h>
#include <mimc/protocols/iso14443_4a.h>

#include "sess_common.h"
/* The reader model of the emulated ST25R3916B's listen side: the chip layer's test interface, not a
 * public nfc-stack header (as nfct_model.h is not, for the NFCT model of test_listen_session.c).
 * The stack's own tests/integration/st25r_ce drives the chip with it.
 */
#include "st25r3916_emul_listen.h"

#define LISTEN_F IS_ENABLED(CONFIG_NFC_STACK_ST25R3916_LISTEN_F)

static const uint8_t felica_idm[FELICA_IDM_LEN] = {0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
static const uint8_t felica_pmm[FELICA_PMM_LEN] = {0x00, 0xF0, 0x00, 0x01, 0x43, 0x00, 0xB3, 0x7F};
static const uint8_t uid7[7] = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05};
static const uint8_t uid10[10] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};

static struct mimc_card dev;
static struct sess_lrec lr;
static struct sess_ul ul;

/* The emulated ST25R3916B of nfc-radio0, whose antenna the reader model stands on. */
#define EMUL_RA EMUL_DT_GET(DT_ALIAS(nfc_radio0))

/* The violations of the datasheets the emulator counted before the case (it counts since its reset,
 * and the suites before this one have used the chip).
 */
static uint32_t violations_before;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_lrec_init(&lr, SESS_RA);
	mimc_card_reset(&dev);
	sess_ul_load(&ul, FX_NTAG216);
	violations_before = st25r3916_emul_violations(EMUL_RA);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	st25r3916_emul_reader_field(EMUL_RA, false);
	(void)mimc_listener_stop(SESS_RA);
	(void)mimc_listener_stop(SESS_RN);
	(void)mimc_listener_stop(SESS_RP);
}

ZTEST_SUITE(nfcs_sess_listen_kinds, NULL, NULL, before, after, NULL);

/* The three kinds of card of this file, as models mimc hosts. */
enum kind {
	KIND_FRAME_A,  /* an NTAG216: the stack's frame kind of NFC-A */
	KIND_ISODEP_A, /* a plain ISO-DEP card: the stack's APDU card of NFC-A */
	KIND_FELICA,   /* a FeliCa Lite card: the stack's frame kind of NFC-F */
};

static const char *kind_name(enum kind k)
{
	return (k == KIND_FRAME_A) ? "frame A (NTAG216)"
				   : ((k == KIND_ISODEP_A) ? "ISO-DEP A" : "FeliCa");
}

static void make_card(enum kind k)
{
	mimc_card_reset(&dev);
	if (k == KIND_FRAME_A) {
		sess_ul_dev(&dev, &ul.tag);
	} else if (k == KIND_ISODEP_A) {
		struct iso14443_3a_data *a = &dev.data.iso14443_4a.iso14443_3a;

		dev.protocol = MIMC_PROTOCOL_ISO14443_4A;
		a->uid_len = (uint8_t)sizeof(uid7);
		(void)memcpy(a->uid, uid7, sizeof(uid7));
		a->atqa[0] = 0x44U;
		a->sak = 0x20U;
	} else {
		struct felica_data *f = &dev.data.felica;

		dev.protocol = MIMC_PROTOCOL_FELICA;
		(void)memcpy(f->idm, felica_idm, sizeof(felica_idm));
		(void)memcpy(f->pmm, felica_pmm, sizeof(felica_pmm));
		f->workflow = FELICA_WORKFLOW_LITE;
		f->blocks_total = FELICA_LITE_BLOCKS;
		f->blocks_read = FELICA_LITE_BLOCKS;
		for (size_t b = 0U; b < FELICA_LITE_BLOCKS; b++) {
			for (size_t i = 0U; i < FELICA_BLOCK_LEN; i++) {
				f->lite[b].data[i] = (uint8_t)((b * 16U) + i + 1U);
			}
		}
	}
}

/* The kind @p k on @p radio: the caps state it exactly when a listen starts and stops; a kind the
 * radio refuses answers -ENOTSUP, starts no session and leaves the listen role free.
 */
static void expect_kind(const struct device *radio, const char *radio_name, enum kind k,
			bool starts)
{
	make_card(k);
	zassert_equal(mimc_protocol_supported(radio, dev.protocol, MIMC_ROLE_LISTEN), starts,
		      "the caps of %s on %s", kind_name(k), radio_name);
	sess_lrec_init(&lr, radio);
	if (starts) {
		zassert_ok(mimc_listener_start(radio, &dev, sess_listener_cb, &lr), "%s on %s",
			   kind_name(k), radio_name);
		zassert_ok(mimc_listener_stop(radio));
		/* the role is free again */
		zassert_ok(mimc_listener_start(radio, &dev, sess_listener_cb, &lr), "%s on %s again",
			   kind_name(k), radio_name);
		zassert_ok(mimc_listener_stop(radio));
	} else {
		zassert_equal(mimc_listener_start(radio, &dev, sess_listener_cb, &lr), -ENOTSUP,
			      "%s on %s", kind_name(k), radio_name);
		k_msleep(50);
		zassert_equal(atomic_get(&lr.calls), 0, "a session ran: %s on %s", kind_name(k),
			      radio_name);
	}
}

/* Fails if the listen levels the caps state for a radio are not what its stack provider offers:
 * the ST25R3916B listens on NFC-A at the RF tier (RAW) without caller parity, and on NFC-F at the
 * RF tier only with CONFIG_NFC_STACK_ST25R3916_LISTEN_F; the NFCT on NFC-A at RAW with caller
 * parity; the controller on NFC-A and NFC-B at APDU. No radio listens on NFC-V.
 */
ZTEST(nfcs_sess_listen_kinds, test_the_listen_caps_of_each_radio)
{
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(SESS_RA, &caps));
	zassert_equal(caps.listen[MIMC_TECH_A], MIMC_LEVEL_RAW);
	zassert_equal(caps.listen[MIMC_TECH_B], 0U);
	zassert_equal(caps.listen[MIMC_TECH_F], LISTEN_F ? MIMC_LEVEL_RAW : 0U);
	zassert_equal(caps.listen[MIMC_TECH_V], 0U);
	zassert_equal(caps.features & MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY, 0U);
	zassert_equal(caps.listen_uid_sizes, MIMC_RADIO_UID_SIZE_4 | MIMC_RADIO_UID_SIZE_7,
		      "the ST25R3916B presents 7 bytes at most");

	zassert_ok(mimc_radio_caps(SESS_RN, &caps));
	zassert_equal(caps.listen[MIMC_TECH_A], MIMC_LEVEL_RAW);
	zassert_equal(caps.listen[MIMC_TECH_B], 0U);
	zassert_equal(caps.listen[MIMC_TECH_F], 0U);
	zassert_equal(caps.listen[MIMC_TECH_V], 0U);
	zassert_not_equal(caps.features & MIMC_RADIO_F_LISTEN_RAW_CUSTOM_PARITY, 0U);
	zassert_equal(caps.listen_uid_sizes, MIMC_RADIO_UID_SIZE_ALL, "the NFCT presents 10 bytes");

	zassert_ok(mimc_radio_caps(SESS_RP, &caps));
	zassert_equal(caps.listen[MIMC_TECH_A], MIMC_LEVEL_APDU);
	zassert_equal(caps.listen[MIMC_TECH_B], MIMC_LEVEL_APDU);
	zassert_equal(caps.listen[MIMC_TECH_F], 0U);
	zassert_equal(caps.listen[MIMC_TECH_V], 0U);
}

/* Fails if the emulated ST25R3916B does not start an NTAG (the stack's frame kind) or an ISO-DEP
 * card (its APDU card) and stop: a stack that polls emulates on its radio. A start refused here is
 * what the caps (listen on NFC-A at RAW, which both kinds run at) must not state.
 */
ZTEST(nfcs_sess_listen_kinds, test_the_st25r_starts_the_frame_and_the_isodep_card_of_type_a)
{
	expect_kind(SESS_RA, "the ST25R3916B", KIND_FRAME_A, true);
	expect_kind(SESS_RA, "the ST25R3916B", KIND_ISODEP_A, true);
}

/* Fails if a FeliCa card is stated for the emulated ST25R3916B without the stack's NFC-F listen
 * (CONFIG_NFC_STACK_ST25R3916_LISTEN_F, off by default, run on the emulated chip only), or is not
 * started with it: the caps and the start say the same. The NFCT (NFC-A only) and the controller
 * (NFC-A and NFC-B) refuse a FeliCa card either way.
 */
ZTEST(nfcs_sess_listen_kinds, test_a_felica_card_is_emulated_on_the_st25r_only_with_the_nfc_f_listen)
{
	if (mimc_protocol_name(MIMC_PROTOCOL_FELICA) == NULL) {
		ztest_test_skip();
	}
	expect_kind(SESS_RA, "the ST25R3916B", KIND_FELICA, LISTEN_F);
	expect_kind(SESS_RN, "the NFCT", KIND_FELICA, false);
	expect_kind(SESS_RP, "the emulated PN7160", KIND_FELICA, false);
}

/* Fails if the NFCT does not start the two type A kinds (listen NFC-A at RAW, collision resolution
 * by the peripheral), or the controller starts a frame card (it serves the stack's ISO-DEP card
 * only) or refuses an ISO-DEP card.
 */
ZTEST(nfcs_sess_listen_kinds, test_the_nfct_and_the_controller_start_what_they_state)
{
	expect_kind(SESS_RN, "the NFCT", KIND_FRAME_A, true);
	expect_kind(SESS_RN, "the NFCT", KIND_ISODEP_A, true);
	expect_kind(SESS_RP, "the emulated PN7160", KIND_FRAME_A, false);
	expect_kind(SESS_RP, "the emulated PN7160", KIND_ISODEP_A, true);
}

/* A frame card of type A whose UID has @p len bytes: the UID size bits of its ATQA say so. */
static void make_plain_card(uint8_t len)
{
	struct iso14443_3a_data *a = &dev.data.iso14443_3a;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	a->uid_len = len;
	(void)memcpy(a->uid, uid10, len);
	a->atqa[0] = (len == 4U) ? 0x04U : ((len == 7U) ? 0x44U : 0x84U);
}

/* Fails if the ST25R3916B (it presents 7 bytes at most) takes a 10-byte UID, or the caps do not
 * say so before the start (mimc_radio_listen_uid_refused()), or the NFCT (which presents 10) or
 * a 7-byte UID on the ST25R3916B is refused. A refusal leaves the listen role free.
 */
ZTEST(nfcs_sess_listen_kinds, test_a_10_byte_uid_starts_where_the_radio_presents_10_bytes)
{
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(SESS_RA, &caps));
	zassert_true(mimc_radio_listen_uid_refused(&caps, 10U));
	zassert_false(mimc_radio_listen_uid_refused(&caps, 7U));
	make_plain_card(10U);
	zassert_equal(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr), -ENOTSUP);
	make_plain_card(7U);
	zassert_ok(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr));
	zassert_ok(mimc_listener_stop(SESS_RA));

	zassert_ok(mimc_radio_caps(SESS_RN, &caps));
	zassert_false(mimc_radio_listen_uid_refused(&caps, 10U));
	make_plain_card(10U);
	sess_lrec_init(&lr, SESS_RN);
	zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr));
	zassert_ok(mimc_listener_stop(SESS_RN));
}

/* Fails if a 10-byte UID stored with the UID-size bits of 7 bytes (44h) is handed over with them:
 * the stack answers -EINVAL before it looks at the radio's largest NFCID1, so the ST25R3916B would
 * not give its own -ENOTSUP and the NFCT, which takes only the bits of 10 bytes (84h) with a
 * 10-byte NFCID1, would not start. Or if the session writes the model's ATQA.
 */
ZTEST(nfcs_sess_listen_kinds, test_a_10_byte_uid_stored_with_the_bits_of_7_gets_the_radios_answer)
{
	make_plain_card(10U);
	dev.data.iso14443_3a.atqa[0] = 0x44U;
	zassert_equal(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr), -ENOTSUP);

	sess_lrec_init(&lr, SESS_RN);
	zassert_ok(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr));
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_equal(dev.data.iso14443_3a.atqa[0], 0x44U, "the model");
}

/* The cases with a reader on the antenna of the emulated ST25R3916B. */
#include "sess_listen_air.h"
