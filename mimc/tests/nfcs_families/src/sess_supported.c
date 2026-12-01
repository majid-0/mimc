/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* mimc_protocol_supported() on the three kinds of stack radio of the sessions scenario: the
 * emulated ST25R3916B (which states its capabilities), the NFCT model (which polls nothing) and the
 * emulated PN7160 (which states none: what this build can do there). The cases read what the
 * chips state.
 */

#include "sess_common.h"

ZTEST_SUITE(nfcs_sess_supported, NULL, NULL, NULL, NULL, NULL);

/* Fails if mimc_radio_get() does not map nfc-radio0..3 to their nodes in order or returns a device
 * past the end.
 */
ZTEST(nfcs_sess_supported, test_radio_get_aliases_null_past_end)
{
	zassert_equal_ptr(mimc_radio_get(0), SESS_RA);
	zassert_equal_ptr(mimc_radio_get(1), SESS_RB);
	zassert_equal_ptr(mimc_radio_get(2), SESS_RN);
	zassert_equal_ptr(mimc_radio_get(3), SESS_RP);
	zassert_is_null(mimc_radio_get(4));
	zassert_is_null(mimc_radio_get(-1));
}

/* Fails if the answer ignores the radio or the protocol: Ultralight and 3A are polled on the
 * emulated ST25R3916B and on the PN7160, an id outside the table and a NULL radio are not
 * supported.
 */
ZTEST(nfcs_sess_supported, test_poll_ultralight_and_3a_and_invalid)
{
	zassert_true(mimc_protocol_supported(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, MIMC_ROLE_POLL));
	zassert_true(mimc_protocol_supported(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, MIMC_ROLE_POLL));
	zassert_true(mimc_protocol_supported(SESS_RP, MIMC_PROTOCOL_MF_ULTRALIGHT, MIMC_ROLE_POLL));
	zassert_true(mimc_protocol_supported(SESS_RP, MIMC_PROTOCOL_ISO14443_3A, MIMC_ROLE_POLL));
	zassert_false(mimc_protocol_supported(SESS_RA, MIMC_PROTOCOL_INVALID, MIMC_ROLE_POLL));
	zassert_false(mimc_protocol_supported(NULL, MIMC_PROTOCOL_MF_ULTRALIGHT, MIMC_ROLE_POLL));
}

/* Fails if the ISO-DEP protocols (4A, Type 4, DESFire, EMV, Aliro) are not supported for a poll on
 * the radios that state an APDU-capable poll level (the emulated ST25R3916B) or none (the PN7160),
 * or are supported on the NFCT, which polls nothing.
 */
ZTEST(nfcs_sess_supported, test_isodep_protocols_follow_the_radio)
{
	static const uint8_t protocols[] = {MIMC_PROTOCOL_ISO14443_4A, MIMC_PROTOCOL_TYPE4,
					    MIMC_PROTOCOL_MF_DESFIRE, MIMC_PROTOCOL_EMV,
					    MIMC_PROTOCOL_ALIRO};

	for (size_t i = 0U; i < sizeof(protocols); i++) {
		zassert_true(mimc_protocol_supported(SESS_RA, protocols[i], MIMC_ROLE_POLL),
			     "protocol %u on the ST25R", protocols[i]);
		zassert_true(mimc_protocol_supported(SESS_RP, protocols[i], MIMC_ROLE_POLL),
			     "protocol %u on the PN7160", protocols[i]);
		zassert_false(mimc_protocol_supported(SESS_RN, protocols[i], MIMC_ROLE_POLL),
			      "protocol %u on the NFCT", protocols[i]);
	}
}

/* Fails if the NFCT model, which polls nothing, answers true for a poll of anything. */
ZTEST(nfcs_sess_supported, test_the_nfct_polls_nothing)
{
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(SESS_RN, &caps));
	for (size_t t = 0U; t < ARRAY_SIZE(caps.poll); t++) {
		zassert_equal(caps.poll[t], 0U, "tech %u", (unsigned int)t);
	}
	zassert_false(mimc_protocol_supported(SESS_RN, MIMC_PROTOCOL_MF_ULTRALIGHT, MIMC_ROLE_POLL));
	zassert_false(mimc_protocol_supported(SESS_RN, MIMC_PROTOCOL_ISO14443_3A, MIMC_ROLE_POLL));
}

/* Fails if the NFCT model, which emulates the type A cards at the frame and APDU tiers, answers
 * false for an Ultralight listen, or true for a protocol on a technology it does not listen on.
 */
ZTEST(nfcs_sess_supported, test_listen_on_the_nfct_follows_its_listen_tiers)
{
	zassert_true(mimc_protocol_supported(SESS_RN, MIMC_PROTOCOL_MF_ULTRALIGHT, MIMC_ROLE_LISTEN));
	zassert_false(mimc_protocol_supported(SESS_RN, MIMC_PROTOCOL_ISO14443_3B, MIMC_ROLE_LISTEN));
	zassert_false(mimc_protocol_supported(SESS_RN, MIMC_PROTOCOL_FELICA, MIMC_ROLE_LISTEN));
	zassert_false(mimc_protocol_supported(SESS_RN, MIMC_PROTOCOL_ISO15693_3, MIMC_ROLE_LISTEN));
}

/* Fails if Classic is not supported for a poll on the emulated ST25R3916B, which states the caller
 * parity feature Classic's raw frames need.
 */
ZTEST(nfcs_sess_supported, test_classic_poll_needs_the_parity_feature_the_chip_states)
{
	struct mimc_radio_caps caps = {0};

	zassert_ok(mimc_radio_caps(SESS_RA, &caps));
	zassert_true((caps.features & MIMC_RADIO_F_RAW_CUSTOM_PARITY) != 0U);
	zassert_true(mimc_protocol_supported(SESS_RA, MIMC_PROTOCOL_MF_CLASSIC, MIMC_ROLE_POLL));
}
