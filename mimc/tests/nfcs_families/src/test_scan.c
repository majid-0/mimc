/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The scan of an ISO-DEP target on the nfc-stack path (mimc_nfcs_scan()): which children
 * it lists, in which order, and that a GET_VERSION probe the card does not take cannot hide
 * a Type 4 tag. The card is scripted here, for answers no card model gives: the commands of the
 * Type 4 detection (SELECT the NDEF application, SELECT and READ the CC) are answered as the case
 * says, the exchanges return what xfer.h gives, an ISO-DEP target that failed an exchange
 * answering -EPROTO from then on.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/xfer.h>

#include <mimc/mimc_protocol.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"

enum answer {
	ANSWER_DESFIRE, /* GET_VERSION: three frames of a DESFire EV1 */
	ANSWER_ISO,     /* 6D 00: not a native command */
	ANSWER_SILENT,  /* -ETIMEDOUT, then the target is out of step */
	ANSWER_NTAG424, /* GET_VERSION: three frames of a type 04 chip (NTAG 424 DNA) */
};

/* What the card says to the Type 4 detection. */
enum t4 {
	T4_NONE,   /* no NDEF application: 6A82 */
	T4_FULL,   /* the application, a valid CC, a message */
	T4_EMPTY,  /* the same, a message of 0 bytes (NLEN 0 if it were read) */
	T4_NO_CC,  /* the application answers, the CC file does not: 6A82 */
	T4_BAD_CC, /* the CC file answers a CC with no NDEF File Control TLV */
};

static struct {
	enum answer answer;
	enum t4 t4;
	uint32_t fail_at; /* 1-based: this exchange returns fail_err */
	int fail_err;
	bool broken;      /* an exchange failed: -EPROTO from then on */
	uint32_t frame;   /* GET_VERSION frames answered */
	uint32_t xchgs;
	uint32_t t4_cmds; /* commands of the Type 4 detection and after it */
	uint32_t recovered; /* the target brought back (nfcs_rw_reactivate() in a session) */
} card;

static void reply(struct nfcs_xfer *x, const uint8_t *r, size_t n)
{
	zassert_true(n <= x->rx_cap);
	(void)memcpy(x->rx, r, n);
	x->rx_len = n;
	x->rx_last_bits = 0U;
}

/* The Type 4 commands: the NDEF application by name, the CC file, a READ. */
static bool is_type4(const struct nfcs_xfer *x)
{
	return (x->tx[0] == 0x00U) &&
	       (((x->tx[1] == 0xA4U) && (x->tx[2] == 0x04U) && (x->tx[5] == 0xD2U)) ||
		((x->tx[1] == 0xA4U) && (x->tx[2] == 0x00U)) || (x->tx[1] == 0xB0U));
}

static void answer_type4(struct nfcs_xfer *x)
{
	static const uint8_t ok[] = {0x90, 0x00};
	static const uint8_t none[] = {0x6A, 0x82};
	static const uint8_t cc[] = {0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x04,
				     0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00};
	static const uint8_t cc_bad[] = {0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x05,
					 0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00};
	static const uint8_t nlen5[] = {0x00, 0x05, 0x90, 0x00};
	static const uint8_t nlen0[] = {0x00, 0x00, 0x90, 0x00};

	card.t4_cmds++;
	if (x->tx[1] == 0xB0U) { /* READ: the CC (15 bytes) or NLEN (2) */
		if (x->tx[4] == 0x0FU) {
			reply(x, (card.t4 == T4_BAD_CC) ? cc_bad : cc, sizeof(cc));
		} else {
			reply(x, (card.t4 == T4_EMPTY) ? nlen0 : nlen5, sizeof(nlen5));
		}
	} else if (x->tx[2] == 0x04U) { /* the application */
		reply(x, (card.t4 == T4_NONE) ? none : ok, 2U);
	} else { /* the CC file */
		reply(x, ((card.t4 == T4_NONE) || (card.t4 == T4_NO_CC)) ? none : ok, 2U);
	}
}

static int script_xchg(void *ctx, struct nfcs_xfer *x)
{
	static const uint8_t hw[] = {0x04, 0x01, 0x01, 0x01, 0x00, 0x1A, 0x05, 0x91, 0xAF};
	static const uint8_t sw[] = {0x04, 0x01, 0x01, 0x01, 0x00, 0x1A, 0x05, 0x91, 0xAF};
	static const uint8_t uid[] = {0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00,
				      0x00, 0x00, 0x00, 0x00, 0x21, 0x14, 0x91, 0x00};
	static const uint8_t iso[] = {0x6D, 0x00};
	const uint8_t *r = iso;
	size_t n = sizeof(iso);

	ARG_UNUSED(ctx);
	card.xchgs++;
	if (card.xchgs == card.fail_at) {
		card.broken = true;
		return card.fail_err;
	}
	if (card.broken) {
		return -EPROTO;
	}
	if (is_type4(x)) {
		answer_type4(x);
		return 0;
	}
	if (card.answer == ANSWER_SILENT) {
		card.broken = true;
		return -ETIMEDOUT;
	}
	if ((card.answer == ANSWER_DESFIRE) || (card.answer == ANSWER_NTAG424)) {
		static const uint8_t hw424[] = {0x04, 0x04, 0x02, 0x30, 0x00, 0x11, 0x05, 0x91, 0xAF};
		const bool t424 = (card.answer == ANSWER_NTAG424);

		card.frame++;
		if (card.frame == 1U) {
			r = t424 ? hw424 : hw;
			n = t424 ? sizeof(hw424) : sizeof(hw);
		} else if (card.frame == 2U) {
			r = t424 ? hw424 : sw;
			n = t424 ? sizeof(hw424) : sizeof(sw);
		} else {
			r = uid;
			n = sizeof(uid);
		}
	}
	reply(x, r, n);
	return 0;
}

static int script_recover(void *ctx)
{
	ARG_UNUSED(ctx);
	card.recovered++;
	card.broken = false;
	return 0;
}

static const struct mimc_nfcs_io io = {
	.xchg = script_xchg, .max_xfer = 261U, .recover = script_recover};
static const struct nfcs_target target = {
	.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_ISO_DEP, .max_xfer = 261U, .id_len = 7U};

static uint8_t protocols[8];

static int scan(enum answer a, enum t4 t)
{
	(void)memset(&card, 0, sizeof(card));
	(void)memset(protocols, 0xFF, sizeof(protocols));
	card.answer = a;
	card.t4 = t;
	return mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols));
}

ZTEST(nfcs_scan, test_type4_tag)
{
	zassert_equal(scan(ANSWER_ISO, T4_FULL), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_equal(card.t4_cmds, 3U, "the application, the CC file, the CC");
}

/* Without the detection of mimc's own, a formatted tag whose message is empty has no message for
 * the stack's NDEF call to find and is a plain ISO-DEP card.
 */
ZTEST(nfcs_scan, test_formatted_tag_with_an_empty_message_is_type4)
{
	zassert_equal(scan(ANSWER_ISO, T4_EMPTY), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_equal(card.t4_cmds, 3U, "NLEN is not read: the CC is what shows a Type 4 tag");
}

ZTEST(nfcs_scan, test_card_without_the_application_is_not_type4)
{
	zassert_equal(scan(ANSWER_ISO, T4_NONE), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4A);
	zassert_equal(card.t4_cmds, 2U, "the v2 and the v1 name, nothing after them");
}

/* A card that answers any SELECT by name (a DESFire EV2) is no Type 4 tag without a valid CC. */
ZTEST(nfcs_scan, test_card_without_a_valid_cc_is_not_type4)
{
	zassert_equal(scan(ANSWER_ISO, T4_NO_CC), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4A);
	zassert_equal(scan(ANSWER_ISO, T4_BAD_CC), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4A);
}

/* The old scanner's order: a DESFire card with an NDEF application is {DESFire, Type 4}, so
 * `nfc read` takes the DESFire card; it was {Type 4, DESFire} on the stack path.
 */
ZTEST(nfcs_scan, test_desfire_with_a_message_lists_desfire_then_type4)
{
	zassert_equal(scan(ANSWER_DESFIRE, T4_FULL), 2);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
	zassert_equal(protocols[1], MIMC_PROTOCOL_TYPE4);
	zassert_equal(card.frame, 3U, "the AF chain is read to its end");
}

ZTEST(nfcs_scan, test_desfire_without_a_message)
{
	zassert_equal(scan(ANSWER_DESFIRE, T4_NONE), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
}

/* A card that answers every SELECT 90 00 with an empty body and has no valid CC: not Type 4, and a DESFire
 * version makes it {DESFire} alone, with no EMV probe after it (a bare 90 00 is not an EMV
 * directory: nfcs_apps test_emv_detect_scripted).
 */
ZTEST(nfcs_scan, test_a_card_answering_every_select_9000_is_desfire_alone)
{
	zassert_equal(scan(ANSWER_DESFIRE, T4_NO_CC), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
}

/* A type 04 chip (an NTAG 424 DNA style card) answers GET_VERSION 91 AF three times and holds a
 * Type 4 application: the scan lists {Type 4} and not DESFire.
 */
ZTEST(nfcs_scan, test_a_type_04_chip_is_type4_and_not_desfire)
{
	zassert_equal(scan(ANSWER_NTAG424, T4_FULL), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
}

ZTEST(nfcs_scan, test_plain_iso_dep)
{
	zassert_equal(scan(ANSWER_ISO, T4_NONE), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4A);
}

/* The DESFire probe is the first and the card is silent to it: the target is out of step (xfer.h)
 * and is brought back before the Type 4 detection, which would otherwise find -EPROTO.
 */
ZTEST(nfcs_scan, test_silent_probe_is_recovered_and_does_not_hide_the_message)
{
	zassert_equal(scan(ANSWER_SILENT, T4_FULL), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_true(card.recovered >= 1U, "the probe ran before the Type 4 detection");
}

/* A card that is silent to the first probe is brought back and asked on; with no Type 4
 * application it is the plain ISO-DEP card.
 */
ZTEST(nfcs_scan, test_a_silent_card_is_no_type4_tag)
{
	(void)memset(&card, 0, sizeof(card));
	card.fail_at = 1U;
	card.fail_err = -ETIMEDOUT;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4A);
}

ZTEST(nfcs_scan, test_fatal_error_ends_the_scan)
{
	(void)memset(&card, 0, sizeof(card));
	card.fail_at = 1U;
	card.fail_err = -EIO;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), -EIO);
	zassert_equal(card.xchgs, 1U, "no probe after the chip failed");
}

ZTEST(nfcs_scan, test_refused_call_ends_the_scan)
{
	/* -EBUSY: the stack is in FAULT or stopped (errors.h); not "no Type 4 tag", so no probe
	 * follows and the session runner gets the code.
	 */
	(void)memset(&card, 0, sizeof(card));
	card.fail_at = 1U;
	card.fail_err = -EBUSY;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), -EBUSY);
	zassert_equal(card.xchgs, 1U, "no probe on a stack that refuses calls");
}

/* A stop that lands in the middle of the probes (here in the second exchange: the native
 * GET_VERSION after the wrapped one was refused) ends the scan: no verdict on the card.
 */
ZTEST(nfcs_scan, test_stop_during_the_detection_ends_the_scan)
{
	(void)memset(&card, 0, sizeof(card));
	card.fail_at = 2U;
	card.fail_err = -ECANCELED;
	card.t4 = T4_FULL;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), -ECANCELED);
	zassert_equal(card.xchgs, 2U);
}

ZTEST_SUITE(nfcs_scan, NULL, NULL, NULL, NULL, NULL);
