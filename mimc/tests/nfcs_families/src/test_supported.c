/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* mimc_protocol_supported() on a zephyr-nfc-stack radio (mimc/include/mimc/mimc_radio.h): on the
 * emulated ST25R3916B, whose capabilities the stack states (mimc_radio_caps()), the answer is
 * the levels the protocol needs against those capabilities; on the emulated PN7160, which the
 * stack reaches through its NCI backend only, mimc states the capabilities itself (what the
 * backend does at the pin) and the answer follows from them the same way.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_types.h>
#if defined(CONFIG_MIMC_ISO14443_4B)
#include <mimc/protocols/iso14443_4b.h>
#endif

#define RADIO DT_ALIAS(nfc_radio0)

static const struct device *const radio = DEVICE_DT_GET(RADIO);

static void *suite_setup(void)
{
	zassert_true(device_is_ready(radio));
	return NULL;
}

/* A protocol the build leaves out is supported on no radio: both scenarios turn Classic off. */
static void assert_classic_not_built(void)
{
	zassert_is_null(mimc_protocol_name(MIMC_PROTOCOL_MF_CLASSIC));
	zassert_false(mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_CLASSIC, MIMC_ROLE_POLL));
	zassert_false(mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_CLASSIC, MIMC_ROLE_LISTEN));
}

#if DT_NODE_HAS_COMPAT(RADIO, st_st25r3916b)

/* Fails if a stack radio answers false whatever it can do (the answer before this port): the
 * emulated ST25R3916B states a poll level for NFC-A that DESFire runs at.
 */
ZTEST(nfcs_supported, test_poll_is_the_levels_the_radio_states)
{
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(radio, &caps));
	zassert_not_equal(caps.poll[MIMC_TECH_A], 0U, "the chip polls NFC-A");
	zassert_true(mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_DESFIRE, MIMC_ROLE_POLL));
	zassert_true(mimc_protocol_supported(radio, MIMC_PROTOCOL_ISO14443_3A, MIMC_ROLE_POLL));
}

/* Fails if the answer ignores the capabilities: a protocol the build holds whose technology the
 * chip does not state for the role is not supported.
 */
ZTEST(nfcs_supported, test_role_without_a_level_is_not_supported)
{
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(radio, &caps));
	zassert_not_null(mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3B));
	zassert_equal(caps.listen[MIMC_TECH_B], 0U, "the chip does not emulate NFC-B");
	zassert_false(mimc_protocol_supported(radio, MIMC_PROTOCOL_ISO14443_3B, MIMC_ROLE_LISTEN));
	/* a radio of rf.h answers -ENOTSUP for the stack's ISO-DEP card on NFC-B (ce.h): 4B either */
	zassert_false(mimc_protocol_supported(radio, MIMC_PROTOCOL_ISO14443_4B, MIMC_ROLE_LISTEN));
}

static enum mimc_step on_listen(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_CONTINUE;
}

/* A type A card of mimc whose UID has 7 bytes: an ISO-DEP card (the stack's APDU card) or a frame
 * card (the stack's frame kind).
 */
static void card_a(struct mimc_card *card, bool iso_dep)
{
	struct iso14443_3a_data *a = iso_dep ? &card->data.iso14443_4a.iso14443_3a
					     : &card->data.iso14443_3a;

	mimc_card_reset(card);
	card->protocol = iso_dep ? MIMC_PROTOCOL_ISO14443_4A : MIMC_PROTOCOL_ISO14443_3A;
	a->uid_len = 7U;
	(void)memcpy(a->uid, (const uint8_t[]){0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05}, 7U);
	a->atqa[0] = 0x44U;
	a->sak = iso_dep ? 0x20U : 0x00U;
}

/* Fails if the listen level the caps state has no profile that starts there: the emulated
 * ST25R3916B states listen on NFC-A (RAW), and a stack that polls emulates on its radio (stack
 * ccecfb33), so an ISO-DEP card and a frame card of type A are accepted and stop again, and each
 * is a card the caps support. A card of NFC-B (no listen tier there) is neither.
 */
ZTEST(nfcs_supported, test_the_listen_level_of_the_caps_starts_a_profile)
{
	static struct mimc_card card;
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(radio, &caps));
	zassert_equal(caps.listen[MIMC_TECH_A], MIMC_LEVEL_RAW);
	card_a(&card, true);
	zassert_true(mimc_protocol_supported(radio, card.protocol, MIMC_ROLE_LISTEN));
	zassert_ok(mimc_listener_start(radio, &card, on_listen, NULL));
	zassert_ok(mimc_listener_stop(radio));
	card_a(&card, false);
	zassert_true(mimc_protocol_supported(radio, card.protocol, MIMC_ROLE_LISTEN));
	zassert_ok(mimc_listener_start(radio, &card, on_listen, NULL));
	zassert_ok(mimc_listener_stop(radio));
}

/* Fails if a FeliCa card is stated for this radio without the NFC-F listen option of the stack
 * (CONFIG_NFC_STACK_ST25R3916_LISTEN_F: the chip's NFC-F listen has run on the emulated chip only,
 * so it is off by default): the caps and the answer of mimc_protocol_supported() follow it.
 */
ZTEST(nfcs_supported, test_felica_listen_follows_the_nfc_f_listen_option_of_the_stack)
{
	zassert_equal(mimc_protocol_supported(radio, MIMC_PROTOCOL_FELICA, MIMC_ROLE_LISTEN),
		      IS_ENABLED(CONFIG_NFC_STACK_ST25R3916_LISTEN_F) &&
			      (mimc_protocol_name(MIMC_PROTOCOL_FELICA) != NULL));
}

ZTEST(nfcs_supported, test_protocol_not_built_is_not_supported)
{
	assert_classic_not_built();
}

#else /* the emulated PN7160 */

/* The levels the NCI backend serves in poll on NFC-A: a Type 2 tag on the Frame RF Interface
 * (FRAME), an ISO-DEP card on the ISO-DEP RF Interface (APDU), and the chip's TAG-CMD interface
 * for Classic when the stack is built with it (CLASSIC_CMD). Never RAW: a controller hands over
 * no bit-exact frame.
 */
#define NCI_POLL_A                                                                                 \
	((uint8_t)(MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU |                                            \
		   (IS_ENABLED(CONFIG_NFC_STACK_PN7160_TAGCMD) ? MIMC_LEVEL_CLASSIC_CMD : 0U)))

/* The backend polls NFC-B (an ISO-DEP card at APDU, a device without ISO-DEP on the Frame RF
 * Interface), NFC-F (Type 3) and NFC-V (Type 5) on the Frame RF Interface, for the families the
 * build has (a session asks for those technologies). The stack's card model presents a card of
 * each technology on the emulated PN7160, and test_poll_cards.c, in this scenario, reads one of
 * each in a detect session and a poller session on this radio (a 3B and a 4B card, a FeliCa
 * Lite and Standard card, an ISO 15693 card): that is the proof of the three caps below. What it
 * does not prove is the real chip: a project decision to state them
 * and the bench stand for that.
 */
#define NCI_POLL_B                                                                                 \
	((uint8_t)(IS_ENABLED(CONFIG_MIMC_ISO14443_3B) ? (MIMC_LEVEL_FRAME | MIMC_LEVEL_APDU) : 0U))
#define NCI_POLL_F ((uint8_t)(IS_ENABLED(CONFIG_MIMC_FELICA) ? MIMC_LEVEL_FRAME : 0U))
#define NCI_POLL_V ((uint8_t)(IS_ENABLED(CONFIG_MIMC_ISO15693_3) ? MIMC_LEVEL_FRAME : 0U))

/* Fails if the radio states none (-ENOTSUP, the answer before this port), or states a level the
 * backend does not serve (RAW anywhere, a listen but ISO-DEP on NFC-A and NFC-B, any listen on
 * NFC-F or NFC-V), or the features, the frame size or the UID sizes of another radio. A controller does the collision resolution with the profile's
 * NFCID1 (4, 7 or 10 bytes), and the stack presents the ATS of an ISO-DEP listener.
 */
ZTEST(nfcs_supported, test_the_nci_radio_states_its_caps)
{
	struct mimc_radio_caps caps;

	(void)memset(&caps, 0xA5, sizeof(caps));
	zassert_equal(mimc_radio_caps(radio, &caps), 0);
	zassert_equal(caps.poll[MIMC_TECH_A], NCI_POLL_A);
	zassert_equal(caps.poll[MIMC_TECH_B], NCI_POLL_B);
	zassert_equal(caps.poll[MIMC_TECH_F], NCI_POLL_F);
	zassert_equal(caps.poll[MIMC_TECH_V], NCI_POLL_V);
	zassert_equal(caps.listen[MIMC_TECH_A], MIMC_LEVEL_APDU);
	/* the stack's ISO-DEP card on NFC-B (NFCS_CE_APDU_B_DEFINE, ce.h "Controller"): at APDU, and
	 * nothing at FRAME or RAW (a controller serves no frame kind)
	 */
	zassert_equal(caps.listen[MIMC_TECH_B], MIMC_LEVEL_APDU);
	zassert_equal(caps.listen[MIMC_TECH_F], 0U);
	zassert_equal(caps.listen[MIMC_TECH_V], 0U);
	zassert_equal(caps.features, MIMC_RADIO_F_LISTEN_SET_UID | MIMC_RADIO_F_LISTEN_HW_ANTICOLL |
					     MIMC_RADIO_F_LISTEN_SET_ATS);
	zassert_equal(caps.max_frame, CONFIG_NFC_STACK_CE_APDU_MAX);
	zassert_equal(caps.listen_uid_sizes, MIMC_RADIO_UID_SIZE_ALL);
}

/* What mimc_protocol_supported() says of every protocol on the emulated PN7160, from the caps
 * above: poll where a poll level of the protocol is stated, listen where the ISO-DEP level is
 * and a profile exists. A frame-level type A card and the cards of NFC-F and NFC-V are not
 * emulated, nor is a 3B card (the frame kind of NFC-B is refused there); a 4B card is (the stack's
 * ISO-DEP card on NFC-B); NFC-B, NFC-F and NFC-V are polled (caps above). MIFARE Plus
 * has a profile (a row exists) in a build with the emulation symbol and none without it; the
 * session that lends its keys is not part of this model, so a start is still -ENOTSUP. The poll of Classic needs the chip's TAG-CMD interface
 * (stack option).
 */
struct supported_row {
	uint8_t protocol;
	bool poll;
	bool listen;
};

static const struct supported_row supported_rows[] = {
	{MIMC_PROTOCOL_ISO14443_3A, true, false},
	{MIMC_PROTOCOL_MF_ULTRALIGHT, true, false},
	{MIMC_PROTOCOL_ISO14443_4A, true, true},
	{MIMC_PROTOCOL_TYPE4, true, true},
	{MIMC_PROTOCOL_MF_DESFIRE, true, true},
	{MIMC_PROTOCOL_EMV, true, true},
	{MIMC_PROTOCOL_ALIRO, true, true},
	{MIMC_PROTOCOL_MF_CLASSIC, IS_ENABLED(CONFIG_NFC_STACK_PN7160_TAGCMD), false},
	/* a 4B card is the stack's ISO-DEP card on NFC-B; a 3B card has no profile a controller
	 * serves (the frame kind is refused there), so it is not emulated on this radio
	 */
	{MIMC_PROTOCOL_ISO14443_3B, true, false},
	{MIMC_PROTOCOL_ISO14443_4B, true, true},
	{MIMC_PROTOCOL_FELICA, true, false},
	{MIMC_PROTOCOL_ISO15693_3, true, false},
	{MIMC_PROTOCOL_SLIX, true, false},
	{MIMC_PROTOCOL_MF_PLUS, true, IS_ENABLED(CONFIG_MIMC_MF_PLUS_EMULATION)},
	{MIMC_PROTOCOL_NTAG424, true, true},
};
BUILD_ASSERT(ARRAY_SIZE(supported_rows) == MIMC_PROTOCOL_COUNT, "a row per protocol");

/* Fails if an answer is not the caps': the stand-in that answered from what the build reads and
 * emulates says yes to a frame-level type A card and to the kinds of NFC-B, NFC-F and NFC-V as
 * a card, and to their poll.
 */
ZTEST(nfcs_supported, test_protocol_supported_follows_the_nci_caps)
{
	for (size_t i = 0U; i < ARRAY_SIZE(supported_rows); i++) {
		const struct supported_row *r = &supported_rows[i];
		const bool built = mimc_protocol_name(r->protocol) != NULL;

		zassert_equal(mimc_protocol_supported(radio, r->protocol, MIMC_ROLE_POLL),
			      built && r->poll, "poll of protocol %u", r->protocol);
		zassert_equal(mimc_protocol_supported(radio, r->protocol, MIMC_ROLE_LISTEN),
			      built && r->listen, "listen of protocol %u", r->protocol);
	}
}

static enum mimc_step on_listen(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_CONTINUE;
}

/* Fails if the listen level the caps state has no profile that starts there: a plain ISO-DEP
 * type A card (the stack's APDU profile on the controller) is accepted and stops again.
 */
ZTEST(nfcs_supported, test_the_listen_level_of_the_caps_starts_a_profile)
{
	static struct mimc_card card;

	mimc_card_reset(&card);
	card.protocol = MIMC_PROTOCOL_ISO14443_4A;
	card.data.iso14443_4a.iso14443_3a.uid_len = 7U;
	(void)memcpy(card.data.iso14443_4a.iso14443_3a.uid,
		     (const uint8_t[]){0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05}, 7U);
	card.data.iso14443_4a.iso14443_3a.atqa[0] = 0x44U;
	card.data.iso14443_4a.iso14443_3a.sak = 0x20U;
	zassert_ok(mimc_listener_start(radio, &card, on_listen, NULL));
	zassert_ok(mimc_listener_stop(radio));
}

/* Fails if a 4B card (the stack's ISO-DEP card on NFC-B, at APDU) does not start on the emulated
 * controller and stop again, or a 3B card (the frame kind, which a controller refuses) starts.
 */
#if defined(CONFIG_MIMC_ISO14443_4B)
ZTEST(nfcs_supported, test_a_4b_card_starts_on_the_controller_and_a_3b_card_does_not)
{
	static struct mimc_card card;
	struct iso14443_3b_data *b = &card.data.iso14443_4b.iso14443_3b;

	mimc_card_reset(&card);
	card.protocol = MIMC_PROTOCOL_ISO14443_4B;
	(void)memcpy(b->pupi, (const uint8_t[]){0x11, 0x22, 0x33, 0x44}, ISO14443_3B_PUPI_LEN);
	(void)memcpy(b->app_data, (const uint8_t[]){0xA1, 0xA2, 0xA3, 0xA4}, ISO14443_3B_APP_DATA_LEN);
	(void)memcpy(b->proto_info, (const uint8_t[]){0x80, 0x71, 0x85}, ISO14443_3B_PROTO_INFO_LEN);
	zassert_ok(mimc_listener_start(radio, &card, on_listen, NULL));
	zassert_ok(mimc_listener_stop(radio));

	card.protocol = MIMC_PROTOCOL_ISO14443_3B;
	zassert_equal(mimc_listener_start(radio, &card, on_listen, NULL), -ENOTSUP);
}
#endif

ZTEST(nfcs_supported, test_protocol_not_built_is_not_supported)
{
	assert_classic_not_built();
}

#endif

ZTEST_SUITE(nfcs_supported, NULL, suite_setup, NULL, NULL, NULL);
