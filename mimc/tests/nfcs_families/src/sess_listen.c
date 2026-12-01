/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The refusals of mimc_listener_start() on the stack's radios (mimc_nfcs_listen.c and the host
 * of mimc_nfcs_emul.c): what a radio cannot emulate is -ENOTSUP before any session, with no event
 * and the listen role free. The listen sessions themselves need a reader of a listening chip (the
 * [moved-pending] rows of the map); what is asserted here needs none.
 */

#include <errno.h>
#include <string.h>

#include "sess_common.h"
#if defined(CONFIG_MIMC_ISO14443_4B)
#include <mimc/protocols/iso14443_4b.h>
#endif
#include "protocols/mimc_protocol_listen.h"
#include "protocols/mimc_protocol_nfcs.h"

static struct mimc_card dev;
static struct sess_lrec lr;
static struct sess_ul ul;

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_lrec_init(&lr, SESS_RN);
	mimc_card_reset(&dev);
	sess_ul_load(&ul, FX_NTAG216);
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_listener_stop(SESS_RN);
	(void)mimc_listener_stop(SESS_RA);
	(void)mimc_listener_stop(SESS_RP);
}

ZTEST_SUITE(nfcs_sess_listen, NULL, NULL, before, after, NULL);

/* The listen role is free: a listener starts on the NFCT and stops. */
static void expect_role_free(void)
{
	static struct mimc_card ok;

	sess_ul_dev(&ok, &ul.tag);
	sess_lrec_init(&lr, SESS_RN);
	zassert_ok(mimc_listener_start(SESS_RN, &ok, sess_listener_cb, &lr), "the role is held");
	zassert_ok(mimc_listener_stop(SESS_RN));
}

/* Fails unless a controller that cannot emulate at frame level (the emulated PN7160 refuses the
 * frame kind) refuses to listen with -ENOTSUP for an Ultralight and for a bare 3A card, starts no
 * session (no event) and leaves the role free.
 */
ZTEST(nfcs_sess_listen, test_listener_enotsup_on_a_controller_without_the_frame_kind)
{
	sess_ul_dev(&dev, &ul.tag);
	zassert_equal(mimc_listener_start(SESS_RP, &dev, sess_listener_cb, &lr), -ENOTSUP);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_3A;
	dev.data.iso14443_3a = ul.tag.iso14443_3a;
	zassert_equal(mimc_listener_start(SESS_RP, &dev, sess_listener_cb, &lr), -ENOTSUP);
	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}

/* Fails unless a radio that has no listen on the technology the protocol runs on refuses: the
 * stack's radios listen on NFC-A only (no listen on NFC-B, NFC-F, NFC-V), -ENOTSUP and no session.
 */
ZTEST(nfcs_sess_listen, test_listener_enotsup_for_a_technology_the_radios_do_not_listen_on)
{
	static const uint8_t protocols[] = {MIMC_PROTOCOL_ISO14443_3B, MIMC_PROTOCOL_FELICA,
					    MIMC_PROTOCOL_ISO15693_3};

	for (size_t i = 0U; i < sizeof(protocols); i++) {
		mimc_card_reset(&dev);
		dev.protocol = protocols[i];
		zassert_equal(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr), -ENOTSUP,
			      "protocol %u on the NFCT", protocols[i]);
		zassert_equal(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr), -ENOTSUP,
			      "protocol %u on the ST25R", protocols[i]);
	}
	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}

#if defined(CONFIG_MIMC_ISO14443_4B)
/* Fails unless a 4B card on a radio of rf.h (the NFCT, the emulated ST25R3916B) refuses with
 * -ENOTSUP and no session: the stack answers -ENOTSUP for its ISO-DEP card on NFC-B there (ce.h),
 * so the card is the frame kind, which no radio of rf.h listens at on NFC-B either.
 */
ZTEST(nfcs_sess_listen, test_a_4b_card_is_enotsup_on_the_radios_of_rf_h)
{
	struct iso14443_3b_data *b = &dev.data.iso14443_4b.iso14443_3b;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ISO14443_4B;
	(void)memcpy(b->proto_info, (const uint8_t[]){0x80, 0x71, 0x85}, ISO14443_3B_PROTO_INFO_LEN);
	zassert_equal(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr), -ENOTSUP);
	zassert_equal(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr), -ENOTSUP);
	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}
#endif

/* Fails if a build without the emulation options of NFC-B and NFC-V has a listener or a profile
 * for the frame kinds no radio of the stack listens at: a 3B card, an ISO 15693 or SLIX card, a 4B
 * card outside a controller. A 4B card keeps its listener: a controller serves it at APDU.
 */
#if !defined(CONFIG_MIMC_ISO14443_3B_EMULATION) && !defined(CONFIG_MIMC_ISO15693_3_EMULATION)
ZTEST(nfcs_sess_listen, test_no_frame_kind_of_b_or_v_without_its_emulation_option)
{
	static const uint8_t protocols[] = {MIMC_PROTOCOL_ISO14443_3B, MIMC_PROTOCOL_ISO15693_3,
					    MIMC_PROTOCOL_SLIX};

	for (size_t i = 0U; i < sizeof(protocols); i++) {
		zassert_false(mimc_nfcs_listens(protocols[i]), "protocol %u", protocols[i]);
		zassert_is_null(mimc_protocol_listen_ops_of(protocols[i]), "protocol %u",
				protocols[i]);
	}
#if defined(CONFIG_MIMC_ISO14443_4B)
	{
		const struct nfcs_ce_profile *p = NULL;
		struct iso14443_3b_data *b = &dev.data.iso14443_4b.iso14443_3b;

		mimc_card_reset(&dev);
		dev.protocol = MIMC_PROTOCOL_ISO14443_4B;
		(void)memcpy(b->proto_info, (const uint8_t[]){0x80, 0x71, 0x85},
			     ISO14443_3B_PROTO_INFO_LEN);
		zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_ISO14443_4B), "a controller serves it");
		zassert_not_null(mimc_protocol_listen_ops_of(MIMC_PROTOCOL_ISO14443_4B));
		zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -ENOTSUP);
		zassert_is_null(p);
	}
#endif
}
#endif

/* Fails unless the fail-closed -ENOTSUP of mf_ultralight_listener_begin() comes through (an NTAG215
 * whose configuration pages lie outside its pages_total) and the role is released.
 */
ZTEST(nfcs_sess_listen, test_listener_ul_fail_closed_enotsup)
{
	sess_ul_load(&ul, FX_NTAG215);
	ul.tag.pages_total = 20U;
	ul.tag.pages_read = 20U;
	sess_ul_dev(&dev, &ul.tag);
	zassert_equal(mimc_listener_start(SESS_RN, &dev, NULL, NULL), -ENOTSUP);
	sess_ul_load(&ul, FX_NTAG216);
	expect_role_free();
}

/* Fails if a model the listener cannot begin (an EMV card whose AFL length is not a multiple of
 * four) starts a session: -EINVAL, no event, the role free, and a good start then stops cleanly.
 */
ZTEST(nfcs_sess_listen, test_listener_start_with_a_model_that_cannot_begin_is_einval)
{
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_EMV;
	dev.data.emv.afl_len = 3U;
	zassert_equal(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr), -EINVAL);
	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}
