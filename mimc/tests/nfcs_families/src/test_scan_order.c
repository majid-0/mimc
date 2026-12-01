/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The order of the scan of an ISO-DEP type A target on the nfc-stack path (mimc_nfcs_scan()) as the
 * old scanner had it: the children are probed and listed DESFire, Plus, Type 4, EMV, Aliro, and the
 * first command a card sees is GET_VERSION. The card is scripted: each case sets what it answers,
 * and `seen` is the commands it received, one letter each (G: wrapped GET_VERSION, N: native 60,
 * F and f: the AF frame wrapped and native, T: SELECT of the NDEF application, C: SELECT of the CC
 * file, R: READ BINARY). An exchange that failed leaves the target out of step (xfer.h): -EPROTO
 * from then on, until the recovery the io offers (nfcs_rw_reactivate() in a session) is called.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/xfer.h>

#include <mimc/mimc_protocol.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"

static struct {
	const uint8_t *version; /* the 7 bytes of frame 1 */
	bool ntag424;           /* another chip: 91 CA to any other command while its chain is open */
	bool refuse_wrapped;    /* 6E 00 to the wrapped command: only the native one is taken */
	bool silent;            /* no answer to GET_VERSION: -ETIMEDOUT, the target out of step */
	bool ok_after_select;   /* GET_VERSION is 91 0B once a SELECT was sent (bench EV2) */
	bool type4;             /* an NDEF application and a valid CC */
	bool any_name;          /* every SELECT by name is answered 6F ... 90 00 */
	bool plain;             /* no version at all: 6D 00 to GET_VERSION */
	bool silent_native;     /* no answer to a command of one byte (an EMV or Aliro card) */
	bool broken;
	bool chain;
	uint8_t frame;
	bool selected;
	int recover_ret;
	uint32_t recovered;
	char seen[24];
	size_t n_seen;
} card;

static const uint8_t ev1[] = {0x04, 0x01, 0x01, 0x01, 0x00, 0x1A, 0x05};
static const uint8_t ev2[] = {0x04, 0x01, 0x01, 0x12, 0x00, 0x1A, 0x05};
static const uint8_t t424[] = {0x04, 0x04, 0x02, 0x30, 0x00, 0x11, 0x05};

static void reply(struct nfcs_xfer *x, const uint8_t *r, size_t n)
{
	zassert_true(n <= x->rx_cap);
	(void)memcpy(x->rx, r, n);
	x->rx_len = n;
	x->rx_last_bits = 0U;
}

static char letter(const struct nfcs_xfer *x)
{
	char c = '?';

	if ((x->tx_len == 5U) && (x->tx[0] == 0x90U)) {
		c = (x->tx[1] == 0x60U) ? 'G' : 'F';
	} else if (x->tx_len == 1U) {
		c = (x->tx[0] == 0x60U) ? 'N' : 'f';
	} else if ((x->tx[0] == 0x00U) && (x->tx[1] == 0xA4U)) {
		c = (x->tx[2] == 0x04U) ? 'T' : 'C';
	} else if ((x->tx[0] == 0x00U) && (x->tx[1] == 0xB0U)) {
		c = 'R';
	} else {
		/* another command */
	}
	return c;
}

/* Frame @p k (1 to 3) of the version, in the framing of the command @p wrapped. */
static void version_frame(struct nfcs_xfer *x, bool wrapped, uint8_t k)
{
	uint8_t b[20] = {0};
	const size_t n = (k == 3U) ? 14U : 7U;
	const uint8_t st = (k == 3U) ? 0x00U : 0xAFU;
	size_t len = 0U;

	if (!wrapped) {
		b[len++] = st;
	}
	(void)memcpy(&b[len], card.version, 7U);
	if (k != 1U) {
		b[len] = 0x04U; /* the software and the production frames */
	}
	len += n;
	if (wrapped) {
		b[len++] = 0x91U;
		b[len++] = st;
	}
	reply(x, b, len);
}

static void answer_type4(struct nfcs_xfer *x, char c)
{
	static const uint8_t ok[] = {0x90, 0x00};
	static const uint8_t none[] = {0x6A, 0x82};
	static const uint8_t fci[] = {0x6F, 0x04, 0x84, 0x02, 0x01, 0x02, 0x90, 0x00};
	static const uint8_t cc[] = {0x00, 0x0F, 0x20, 0x00, 0xFF, 0x00, 0xFF, 0x04,
				     0x06, 0xE1, 0x04, 0x04, 0x00, 0x00, 0x00, 0x90, 0x00};

	if (c == 'R') {
		reply(x, cc, sizeof(cc));
	} else if (card.any_name && (c == 'T')) {
		reply(x, fci, sizeof(fci));
	} else {
		reply(x, (card.type4 && !card.any_name) ? ok : none, 2U);
	}
}

static int script_xchg(void *ctx, struct nfcs_xfer *x)
{
	static const uint8_t iso[] = {0x6D, 0x00};
	static const uint8_t refused[] = {0x6E, 0x00};
	static const uint8_t ca[] = {0x91, 0xCA};
	static const uint8_t late[] = {0x91, 0x0B};
	const char c = letter(x);
	const bool gv = (c == 'G') || (c == 'N');

	ARG_UNUSED(ctx);
	if (card.broken) {
		return -EPROTO;
	}
	if (card.n_seen < (sizeof(card.seen) - 1U)) {
		card.seen[card.n_seen++] = c;
	}
	if ((gv && card.silent) || ((c == 'N') && card.silent_native)) {
		card.broken = true;
		return -ETIMEDOUT;
	}
	if (gv && card.plain) {
		reply(x, iso, sizeof(iso));
	} else if (gv && card.ok_after_select && card.selected) {
		reply(x, late, (c == 'G') ? 2U : 1U);
	} else if ((c == 'G') && card.refuse_wrapped) {
		reply(x, refused, sizeof(refused));
	} else if (gv) {
		card.chain = true;
		card.frame = 1U;
		version_frame(x, c == 'G', 1U);
	} else if (((c == 'F') || (c == 'f')) && card.chain && (card.frame < 3U)) {
		card.frame++;
		card.chain = (card.frame < 3U);
		version_frame(x, c == 'F', card.frame);
	} else if (card.chain && card.ntag424) {
		reply(x, ca, sizeof(ca));
	} else if ((c == 'T') || (c == 'C') || (c == 'R')) {
		card.selected = card.selected || (c == 'T');
		answer_type4(x, c);
	} else {
		reply(x, iso, sizeof(iso));
	}
	return 0;
}

static int script_recover(void *ctx)
{
	ARG_UNUSED(ctx);
	card.recovered++;
	if (card.recover_ret == 0) {
		card.broken = false;
	}
	return card.recover_ret;
}

static const struct mimc_nfcs_io io = {
	.xchg = script_xchg, .max_xfer = 261U, .recover = script_recover};
static const struct nfcs_target target = {
	.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_ISO_DEP, .max_xfer = 261U, .id_len = 7U};

static uint8_t protocols[8];

static int scan(const uint8_t *version)
{
	(void)memset(&card, 0, sizeof(card));
	(void)memset(protocols, 0xFF, sizeof(protocols));
	card.version = version;
	return mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols));
}

static bool seen_starts(const char *s)
{
	return strncmp(card.seen, s, strlen(s)) == 0;
}

/* Fails if a DESFire EV1 or EV2 with the NDEF application is not {DESFire, Type 4} in that order,
 * or the Type 4 application of an EV1 is probed before the DESFire (the commands it saw).
 */
ZTEST(nfcs_scan, test_desfire_with_an_ndef_application_lists_desfire_then_type4)
{
	static const struct {
		const uint8_t *version;
		const char *seen; /* the commands the card must have seen first: NULL, not checked */
	} rows[] = {
		{ev1, "GFFTCR"},
		{ev2, NULL},
	};

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		(void)memset(&card, 0, sizeof(card));
		card.version = rows[i].version;
		card.type4 = true;
		zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 2,
			      "row %u", (unsigned int)i);
		zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE, "row %u", (unsigned int)i);
		zassert_equal(protocols[1], MIMC_PROTOCOL_TYPE4, "row %u", (unsigned int)i);
		if (rows[i].seen != NULL) {
			zassert_true(seen_starts(rows[i].seen), "saw %s", card.seen);
		}
	}
}

/* Fails if an EV2 or an EV1 without an NDEF application is not exactly {DESFire}. */
ZTEST(nfcs_scan, test_desfire_without_an_ndef_application_is_desfire_only)
{
	zassert_equal(scan(ev2), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
	zassert_equal(scan(ev1), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
}

/* The bench EV2 answers every SELECT by name and GET_VERSION after any SELECT 91 0B. Fails if a
 * SELECT goes out before GET_VERSION (the card is then missed), or if the card is more than
 * {DESFire} (its CC SELECT fails: no valid CC).
 */
ZTEST(nfcs_scan, test_get_version_goes_before_any_select)
{
	(void)memset(&card, 0, sizeof(card));
	card.version = ev2;
	card.ok_after_select = true;
	card.any_name = true;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
	zassert_equal(card.seen[0], 'G');
}

/* Fails if a DESFire that refuses the ISO-wrapped GET_VERSION (6E 00) but answers the native 60 is
 * not listed, or the native command is not the second one the card sees.
 */
ZTEST(nfcs_scan, test_native_get_version_is_tried_when_the_wrapper_is_refused)
{
	(void)memset(&card, 0, sizeof(card));
	card.version = ev2;
	card.refuse_wrapped = true;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_DESFIRE);
	zassert_true(seen_starts("GNff"), "saw %s", card.seen);
}

/* Fails if a card that does not answer the wrapped GET_VERSION is lost to the Type 4 detection
 * (the target is out of step: the recovery is what keeps the next probe possible), or if the native
 * command is tried after a failed exchange.
 */
ZTEST(nfcs_scan, test_a_silent_get_version_does_not_hide_the_type4_tag)
{
	(void)memset(&card, 0, sizeof(card));
	card.version = ev2;
	card.silent = true;
	card.type4 = true;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_true(card.recovered >= 1U, "the target was not brought back");
	zassert_equal(card.seen[1], 'T', "saw %s: no native 60 after a failed exchange", card.seen);
}

/* A type 04 chip (NTAG 424 DNA) answers 91 AF to GET_VERSION and 91 CA to anything else while its
 * chain is open. Fails if the chain is left open for the Type 4 detection, or if it is listed as
 * DESFire.
 */
ZTEST(nfcs_scan, test_ntag424_is_type4_only)
{
	(void)memset(&card, 0, sizeof(card));
	card.version = t424;
	card.ntag424 = true;
	card.type4 = true;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
}

/* Fails if a plain Type 4 tag (6D 00 to GET_VERSION, wrapped and native) is not {Type 4}. */
ZTEST(nfcs_scan, test_plain_type4_tag_is_type4_after_the_get_version_probes)
{
	(void)memset(&card, 0, sizeof(card));
	card.plain = true;
	card.type4 = true;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_true(seen_starts("GNT"), "saw %s", card.seen);
}

/* An EMV or Aliro card answers the wrapped GET_VERSION 6D 00 and says nothing to the unwrapped 60.
 * Fails if that silence ends the scan with -ETIMEDOUT (the card then is never found) or hides the
 * Type 4 detection after it.
 */
ZTEST(nfcs_scan, test_a_card_silent_to_the_native_command_is_scanned_on)
{
	(void)memset(&card, 0, sizeof(card));
	card.plain = true;
	card.silent_native = true;
	card.type4 = true;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_TYPE4);
	zassert_true(card.recovered >= 1U);
}

/* Fails if a target that could not be brought back (the card left: -ENOTCONN) is scanned on, or if
 * one the backend cannot activate again (-ENOTSUP) is dropped without an answer.
 */
ZTEST(nfcs_scan, test_a_target_that_cannot_be_recovered)
{
	(void)memset(&card, 0, sizeof(card));
	card.version = ev2;
	card.silent = true;
	card.type4 = true;
	card.recover_ret = -ENOTCONN;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), -ENOTCONN);

	(void)memset(&card, 0, sizeof(card));
	card.version = ev2;
	card.silent = true;
	card.type4 = true;
	card.recover_ret = -ENOTSUP;
	zassert_equal(mimc_nfcs_scan(&io, &target, protocols, ARRAY_SIZE(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4A, "no probe on an out-of-step target");
	zassert_equal(card.recovered, 1U);
}
