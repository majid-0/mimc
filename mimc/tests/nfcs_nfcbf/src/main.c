/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO 14443 type B and FeliCa on the nfc-stack path (iso14443_3b_nfcs.c, iso14443_4b_nfcs.c,
 * felica_nfcs.c). Three kinds of case. The pure ones hand the model reads the activation data of
 * an NFC-B target (struct nfcs_nfcb_params) as the stack would give it. The chip ones run the read
 * as a session does: an NFC-B card model (a frame card for 3B, an ISO-DEP card for 4B) or an NFC-F
 * card model (the Lite and the one-system Standard card of fcard.h) on the antenna of
 * zephyr-nfc-stack's emulated ST25R3916B, or, in the scenario with TEST_READER=PN7160, of its
 * emulated PN7160, the frames through the stack, its backend and the chip. The scripted ones hand
 * the read a card behind a scripted exchange (struct mimc_nfcs_io), for what a chip would not pass
 * on: a card of two or three systems (the card model answers SENSF_REQ for one system code), a
 * garbled reply, the errors of the exchange.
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
#include <mimc/protocols/iso14443_3b.h>
#include <mimc/protocols/felica.h>
#include <mimc/protocols/iso14443_4b.h>

#include "fcard.h"
#include "loader.h"
#include "proto_fixtures.h"
#include "protocols/iso14443_3b/iso14443_3b_file.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "util/mimc_kv.h"
#include "protocols/felica/felica_file.h"
#include "protocols/felica/felica_nfcs.h"
#include "protocols/iso14443_3b/iso14443_3b_nfcs.h"
#include "protocols/iso14443_4b/iso14443_4b_nfcs.h"
#include "protocols/mimc_nfcs_io.h"

#define FIND_TIMEOUT K_SECONDS(10)

/* The scenario small (ceilings of 1 system, 1 area and 1 service): only the cases that hold at
 * those ceilings run, and the truncation cases of the end of this file.
 */
#define FELICA_SMALL (CONFIG_MIMC_FELICA_MAX_SERVICES < 8)

/* The frame size code and the waiting time integer of the cards below. */
#define CARD_FSCI 5U /* 64-byte frames */
#define CARD_FWI  7U

/* A command APDU the stack must chain (more than one 64-byte frame holds). */
#define LONG_APDU 100U

/* The reader the cards are on: the emulated ST25R3916B, or the emulated PN7160 (the NCI backend)
 * in the scenario with -DTEST_READER=PN7160.
 */
#if defined(TEST_READER_PN7160)
#define CHIP_NODE DT_NODELABEL(nfcs_emul_pn7160)
#else
#define CHIP_NODE DT_NODELABEL(nfcs_emul_st25r)
#endif

NFCS_STACK_DT_DEFINE(nfcbf_stack, CHIP_NODE);

/* The identity every B case uses; the card model is given the same fields. */
static const uint8_t pupi[ISO14443_3B_PUPI_LEN] = {0x11, 0x22, 0x33, 0x44};
static const uint8_t app[ISO14443_3B_APP_DATA_LEN] = {0xA1, 0xA2, 0xA3, 0xA4};

static struct iso14443_3b_data b3;
static struct iso14443_4b_data b4;

static void reset_hooks(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&b3, 0xA5, sizeof(b3)); /* a read sets every field it reports */
	(void)memset(&b4, 0xA5, sizeof(b4));
}

/* ---- the activation data a target carries ---- */

/* SENSB_RES from byte 2 on (NFCID0, application data, protocol info) with @p proto_info,
 * @p len bytes of it kept; and an ATTRIB Response of @p attrib_len bytes, the first @p mbli_cid.
 */
static struct nfcs_nfcb_params params_of(const uint8_t proto_info[3], uint8_t len,
					 uint8_t attrib_len, uint8_t mbli_cid)
{
	struct nfcs_nfcb_params p = {0};

	(void)memcpy(&p.sensb_res[0], pupi, sizeof(pupi));
	(void)memcpy(&p.sensb_res[4], app, sizeof(app));
	(void)memcpy(&p.sensb_res[8], proto_info, 3U);
	p.sensb_res[11] = 0x5AU; /* the extended byte, when the card sent it */
	p.sensb_res_len = len;
	p.attrib_res[0] = mbli_cid;
	p.attrib_res_len = attrib_len;
	return p;
}

/* ---- the cards on the emulated reader ---- */

/* A B card without ISO-DEP: it answers no frame. */
static enum nfcs_card_model_action silent_frame(void *user, const uint8_t *cmd, size_t cmd_len,
						uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	ARG_UNUSED(user);
	ARG_UNUSED(cmd);
	ARG_UNUSED(cmd_len);
	ARG_UNUSED(rsp);
	ARG_UNUSED(rsp_cap);
	ARG_UNUSED(rsp_bits);
	return NFCS_CARD_MODEL_SILENT;
}

/* An ISO-DEP B card: the response is the command and 90 00. */
static enum nfcs_card_model_action echo_apdu(void *user, const uint8_t *cmd, size_t cmd_len,
					     uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	ARG_UNUSED(user);
	if ((cmd_len + 2U) > rsp_cap) {
		return NFCS_CARD_MODEL_SILENT;
	}
	(void)memcpy(rsp, cmd, cmd_len);
	rsp[cmd_len] = 0x90U;
	rsp[cmd_len + 1U] = 0x00U;
	*rsp_len = cmd_len + 2U;
	return NFCS_CARD_MODEL_SEND;
}

static struct nfcs_card_model_b b_identity(void)
{
	struct nfcs_card_model_b id = {.afi = 0x00, .slot = 1U, .fsci = CARD_FSCI, .fwi = CARD_FWI};

	(void)memcpy(id.nfcid0, pupi, sizeof(pupi));
	(void)memcpy(id.app, app, sizeof(app));
	return id;
}

typedef int (*run_fn)(const struct mimc_nfcs_io *io, const struct nfcs_target *target);

/* @p card on the reader's antenna: a session polls @p tech, finds it and runs @p fn on the
 * target, as the session runner does.
 */
static int run_on_chip(struct nfcs_card_model *card, enum nfcs_tech tech, run_fn fn)
{
	const struct device *chip = DEVICE_DT_GET(CHIP_NODE);
	const struct nfcs_discovery_cfg cfg = {.poll_techs = NFCS_TECH_BIT(tech)};
	struct nfcs_event evt = {0};
	struct mimc_nfcs_io io;
	int ret;

	zassert_ok(nfcs_card_model_place(chip, card));
	zassert_ok(nfcs_start(&nfcbf_stack, &cfg));
	ret = nfcs_process(&nfcbf_stack, &evt, FIND_TIMEOUT);
	zassert_ok(ret, "the reader did not find the card: %d", ret);
	zassert_equal(evt.type, NFCS_EVT_TARGET_FOUND);
	zassert_equal(evt.target->tech, tech);
	mimc_nfcs_io_of_stack(&io, &nfcbf_stack, evt.target);
	ret = fn(&io, evt.target);
	zassert_ok(nfcs_stop(&nfcbf_stack));
	zassert_ok(nfcs_card_model_remove(chip));
	return ret;
}

/* ---- the card behind a scripted exchange ---- */

struct script {
	int err;            /* what the exchange returns; 0: the answer below */
	uint8_t rsp[8];     /* the answer */
	size_t rsp_len;
	uint8_t rx_last_bits;
	uint8_t tx[8];      /* the last command */
	size_t tx_len;
	uint32_t calls;
};

static struct script script;

static int script_xchg(void *ctx, struct nfcs_xfer *x)
{
	struct script *s = ctx;

	s->calls++;
	s->tx_len = MIN(x->tx_len, sizeof(s->tx));
	(void)memcpy(s->tx, x->tx, s->tx_len);
	if (s->err != 0) {
		return s->err;
	}
	zassert_true(s->rsp_len <= x->rx_cap);
	(void)memcpy(x->rx, s->rsp, s->rsp_len);
	x->rx_len = s->rsp_len;
	x->rx_last_bits = s->rx_last_bits;
	return 0;
}

static struct mimc_nfcs_io scripted_io(void)
{
	script = (struct script){0};
	return (struct mimc_nfcs_io){.xchg = script_xchg, .ctx = &script, .max_xfer = 16U};
}

/* ---- ISO 14443-3B ---- */

/* Fails if not: PUPI, application data and protocol info are the SENSB_RES's. */
ZTEST(nfcs_nfcbf, test_3b_model_is_the_sensb_res)
{
	static const uint8_t info[3] = {0x00, 0x50, 0x70}; /* FSCI 5, no ISO-DEP, FWI 7 */
	const struct nfcs_nfcb_params p = params_of(info, 11U, 0U, 0U);

	zassert_ok(iso14443_3b_nfcs_model(&p, &b3));
	zassert_mem_equal(b3.pupi, pupi, sizeof(pupi));
	zassert_mem_equal(b3.app_data, app, sizeof(app));
	zassert_mem_equal(b3.proto_info, info, sizeof(info));
	zassert_equal(iso14443_3b_fsci(&b3), 5U);
	zassert_equal(iso14443_3b_fwi(&b3), 7U);
	zassert_false(iso14443_3b_supports_iso_dep(&b3));
}

/* Fails if the extended byte is part of the model, or a SENSB_RES that is shorter than its
 * fixed part is taken for an ATQB (the strict load).
 */
ZTEST(nfcs_nfcbf, test_3b_extended_byte_and_short_sensb_res)
{
	static const uint8_t info[3] = {0x00, 0x50, 0x70};
	const struct iso14443_3b_data zero = {0};
	struct nfcs_nfcb_params p = params_of(info, 12U, 0U, 0U);

	zassert_ok(iso14443_3b_nfcs_model(&p, &b3));
	zassert_mem_equal(b3.proto_info, info, sizeof(info));

	p.sensb_res_len = 10U;
	zassert_equal(iso14443_3b_nfcs_model(&p, &b3), -EBADMSG);
	zassert_mem_equal(&b3, &zero, sizeof(b3), "a failed read leaves zeros");
	p.sensb_res_len = 0U; /* a candidate of a backend that has none */
	zassert_equal(iso14443_3b_nfcs_model(&p, &b3), -EBADMSG);
	p.sensb_res_len = 13U; /* more than the stack keeps */
	zassert_equal(iso14443_3b_nfcs_model(&p, &b3), -EBADMSG);
}

static int read_3b(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	ARG_UNUSED(io);
	return iso14443_3b_nfcs_read(target, &b3);
}

/* The card on the emulated reader: the read of the target the stack found. */
ZTEST(nfcs_nfcbf, test_3b_card_on_the_chip)
{
	struct nfcs_card_model card;
	const struct nfcs_card_model_b id = b_identity();

	zassert_ok(nfcs_card_model_init_b_frame(&card, &id, silent_frame, NULL));
	zassert_ok(run_on_chip(&card, NFCS_TECH_B, read_3b));
	zassert_mem_equal(b3.pupi, pupi, sizeof(pupi));
	zassert_mem_equal(b3.app_data, app, sizeof(app));
	zassert_equal(iso14443_3b_fsci(&b3), CARD_FSCI);
	zassert_equal(iso14443_3b_fwi(&b3), CARD_FWI);
	zassert_false(iso14443_3b_supports_iso_dep(&b3));
}

/* The 3B card of a saved file: its text through the 3B line loader. */
static int load_3b_fixture(const char *name, struct iso14443_3b_data *d)
{
	const struct proto_fixture *fx = proto_fixture_get(name);
	struct mimc_file_req req = {0};
	struct mimc_kv_reader r;
	struct mimc_kv_line l;

	if (fx == NULL) {
		return -ENOENT;
	}
	iso14443_3b_reset(d);
	mimc_kv_reader_init(&r, fx->text, fx->len);
	while (mimc_kv_next(&r, &l) == 0) {
		const int lr = iso14443_3b_load_line_req(d, &l, &req);

		if ((lr != 0) && (lr != -ENOENT)) {
			return lr;
		}
	}
	return iso14443_3b_load_check(&req);
}

/* Fails if the 3B card of a saved file (the one without ISO-DEP: bit rates 106 only, FSCI 7, FWI 0,
 * the bytes the card model composes), as a frame card on the chip, is not read to the file: the PUPI,
 * the application data and the three bytes of protocol info. The file with ISO-DEP and bit rates
 * (80 71 85) is not one the model composes, so it is not here.
 */
ZTEST(nfcs_nfcbf, test_the_3b_nodep_fixture_is_read_equal_on_the_chip)
{
	static struct iso14443_3b_data want;
	struct nfcs_card_model card;
	struct nfcs_card_model_b id = {.afi = 0x00, .slot = 1U};

	zassert_ok(load_3b_fixture("nodep", &want));
	(void)memcpy(id.nfcid0, want.pupi, sizeof(id.nfcid0));
	(void)memcpy(id.app, want.app_data, sizeof(id.app));
	id.fsci = (uint8_t)(want.proto_info[1] >> 4);
	id.fwi = (uint8_t)(want.proto_info[2] >> 4);
	zassert_ok(nfcs_card_model_init_b_frame(&card, &id, silent_frame, NULL));
	zassert_ok(run_on_chip(&card, NFCS_TECH_B, read_3b));
	zassert_true(iso14443_3b_is_equal(&b3, &want), "the read is not the file");
}

/* ---- ISO 14443-4B ---- */

/* Fails if not: the model is the 3B one, frame size and waiting time are the card's,
 * and a card that offers no ISO-DEP is not a 4B card.
 */
ZTEST(nfcs_nfcbf, test_4b_model_and_refusals)
{
	static const uint8_t dep[3] = {0x00, 0x51, 0x41}; /* ISO-DEP, FSCI 5, FWI 4 */
	static const uint8_t plain[3] = {0x00, 0x50, 0x41};
	struct nfcs_nfcb_params p = params_of(dep, 11U, 1U, 0x00U);
	const struct iso14443_4b_data zero = {0};
	uint32_t fwt;

	zassert_ok(iso14443_4b_nfcs_model(&p, &b4));
	zassert_mem_equal(b4.iso14443_3b.pupi, pupi, sizeof(pupi));
	zassert_mem_equal(b4.iso14443_3b.proto_info, dep, sizeof(dep));
	zassert_equal(iso14443_4b_fsc(&b4), 64U, "FSCI 5");
	fwt = iso14443_4b_fwt_us(&b4); /* 256 * 16 / fc * 2^4 = 4833 us */
	zassert_true((fwt >= 4800U) && (fwt <= 4900U), "%u", (unsigned int)fwt);

	/* no ATTRIB Response (a candidate): the model is still the SENSB_RES's */
	p.attrib_res_len = 0U;
	zassert_ok(iso14443_4b_nfcs_model(&p, &b4));

	/* the card was given a CID: this port runs with CID 0 only */
	p = params_of(dep, 11U, 1U, 0x01U);
	zassert_equal(iso14443_4b_nfcs_model(&p, &b4), -EBADMSG);
	zassert_mem_equal(&b4, &zero, sizeof(b4), "a failed read leaves zeros");

	/* no ISO-DEP in the protocol type */
	p = params_of(plain, 11U, 0U, 0U);
	zassert_equal(iso14443_4b_nfcs_model(&p, &b4), -ENODEV);
	zassert_mem_equal(&b4, &zero, sizeof(b4), "a failed read leaves zeros");

	/* a SENSB_RES that is no ATQB */
	p = params_of(dep, 10U, 0U, 0U);
	zassert_equal(iso14443_4b_nfcs_model(&p, &b4), -EBADMSG);
}

static uint8_t capdu[LONG_APDU];
static uint8_t rapdu[LONG_APDU + 2U];
static size_t rapdu_len;

static int read_and_send(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	int ret = iso14443_4b_nfcs_read(target, &b4);

	if (ret == 0) {
		ret = iso14443_4b_nfcs_apdu(io, capdu, sizeof(capdu), rapdu, sizeof(rapdu),
					    &rapdu_len);
	}
	return ret;
}

/* The ISO-DEP card on the emulated reader: the read gives the card's model, and a command
 * longer than a frame goes over the stack's ISO-DEP (chained) and its response comes back whole.
 */
ZTEST(nfcs_nfcbf, test_4b_card_on_the_chip_with_a_chained_apdu)
{
	struct nfcs_card_model card;
	const struct nfcs_card_model_b id = b_identity();

	for (size_t i = 0U; i < sizeof(capdu); i++) {
		capdu[i] = (uint8_t)(i + 1U);
	}
	zassert_ok(nfcs_card_model_init_b_apdu(&card, &id, echo_apdu, NULL));
	zassert_ok(run_on_chip(&card, NFCS_TECH_B, read_and_send));
	zassert_mem_equal(b4.iso14443_3b.pupi, pupi, sizeof(pupi));
	zassert_mem_equal(b4.iso14443_3b.app_data, app, sizeof(app));
	zassert_true(iso14443_3b_supports_iso_dep(&b4.iso14443_3b));
	zassert_equal(iso14443_4b_fsc(&b4), 64U);
	zassert_equal(rapdu_len, sizeof(capdu) + 2U);
	zassert_mem_equal(rapdu, capdu, sizeof(capdu));
	zassert_equal(rapdu[sizeof(capdu)], 0x90U);
	zassert_equal(rapdu[sizeof(capdu) + 1U], 0x00U);
}

static int read_4b(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	ARG_UNUSED(io);
	return iso14443_4b_nfcs_read(target, &b4);
}

/* A B card without ISO-DEP is no 4B target: -ENODEV, and the 3B read still reads it. */
ZTEST(nfcs_nfcbf, test_4b_read_of_a_card_without_iso_dep_is_enodev)
{
	struct nfcs_card_model card;
	const struct nfcs_card_model_b id = b_identity();

	zassert_ok(nfcs_card_model_init_b_frame(&card, &id, silent_frame, NULL));
	zassert_equal(run_on_chip(&card, NFCS_TECH_B, read_4b), -ENODEV);
}

/* Both reads are of NFC-B targets only: an NFC-A one is -ENODEV. */
ZTEST(nfcs_nfcbf, test_an_nfc_a_target_is_refused)
{
	static uint8_t mem[64];
	const struct nfcs_card_model_a a = {.sens_res = {0x44, 0x00},
					    .sel_res = 0x00,
					    .nfcid1 = {0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
					    .nfcid1_len = 7U};
	struct nfcs_card_model card;

	zassert_ok(nfcs_card_model_init_t2t(&card, &a, mem, sizeof(mem), true));
	zassert_equal(run_on_chip(&card, NFCS_TECH_A, read_3b), -ENODEV);
	zassert_equal(run_on_chip(&card, NFCS_TECH_A, read_4b), -ENODEV);
}

/* ---- the APDU call behind a scripted exchange ---- */

/* The command goes out as it is; the response is whole bytes of any length (no status word is
 * asked for: the ISO-DEP layer below is the stack's).
 */
ZTEST(nfcs_nfcbf, test_apdu_passes_the_command_and_the_response)
{
	struct mimc_nfcs_io io = scripted_io();
	static const uint8_t cmd[5] = {0x00, 0xA4, 0x04, 0x00, 0x00};
	uint8_t rsp[8] = {0};
	size_t n = 99U;

	script.rsp[0] = 0x6AU;
	script.rsp[1] = 0x82U;
	script.rsp_len = 2U;
	zassert_ok(iso14443_4b_nfcs_apdu(&io, cmd, sizeof(cmd), rsp, sizeof(rsp), &n));
	zassert_equal(n, 2U);
	zassert_equal(rsp[0], 0x6AU);
	zassert_equal(rsp[1], 0x82U);
	zassert_equal(script.tx_len, sizeof(cmd));
	zassert_mem_equal(script.tx, cmd, sizeof(cmd));
}

/* The errors of the exchange are the call's, as they are; a command the target cannot take is
 * refused before anything is sent; a partial last byte is no answer.
 */
ZTEST(nfcs_nfcbf, test_apdu_errors)
{
	struct mimc_nfcs_io io = scripted_io();
	static const uint8_t cmd[5] = {0x00, 0xA4, 0x04, 0x00, 0x00};
	static const uint8_t long_cmd[17] = {0};
	uint8_t rsp[8];
	size_t n = 99U;

	script.err = -ETIMEDOUT;
	zassert_equal(iso14443_4b_nfcs_apdu(&io, cmd, sizeof(cmd), rsp, sizeof(rsp), &n), -ETIMEDOUT);
	zassert_equal(n, 0U, "no response");
	script.err = -EMSGSIZE;
	zassert_equal(iso14443_4b_nfcs_apdu(&io, cmd, sizeof(cmd), rsp, sizeof(rsp), &n), -EMSGSIZE);
	script.err = -ECANCELED;
	zassert_equal(iso14443_4b_nfcs_apdu(&io, cmd, sizeof(cmd), rsp, sizeof(rsp), &n), -ECANCELED);

	script = (struct script){0};
	zassert_equal(iso14443_4b_nfcs_apdu(&io, long_cmd, sizeof(long_cmd), rsp, sizeof(rsp), &n),
		      -EMSGSIZE, "over max_xfer");
	zassert_equal(script.calls, 0U, "nothing was sent");
	zassert_equal(iso14443_4b_nfcs_apdu(&io, cmd, 0U, rsp, sizeof(rsp), &n), -EINVAL);
	zassert_equal(script.calls, 0U);

	script.rsp_len = 2U;
	script.rx_last_bits = 3U;
	zassert_equal(iso14443_4b_nfcs_apdu(&io, cmd, sizeof(cmd), rsp, sizeof(rsp), &n), -EBADMSG);
	zassert_equal(n, 0U);
}

/* ---- FeliCa behind a scripted exchange ---- */

/* The stack's exchange to an NFC-F target carries a command without its LEN byte and CRC_F, and
 * an answer the same (xfer.h, stack.h); the card of fcard.h sits behind this exchange for what a
 * chip would not pass on (a second or third system, a garbled reply, the errors of the exchange)
 * and is the NFC-F card model of the cases on the chip further down, which compare their read
 * with the scripted one.
 */
struct fscript {
	struct fcard *card;
	int err;           /* what the exchanges after @c ok return; 0: the card answers */
	uint32_t ok;       /* exchanges the card answers before that */
	uint32_t calls;
	uint8_t first[16]; /* the first command sent */
	size_t first_len;
};

static struct fscript fscript;
static struct fcard fc;
static struct felica_data fd;

static int fscript_xchg(void *ctx, struct nfcs_xfer *x)
{
	struct fscript *s = ctx;
	size_t n;

	if (s->calls == 0U) {
		s->first_len = MIN(x->tx_len, sizeof(s->first));
		(void)memcpy(s->first, x->tx, s->first_len);
	}
	s->calls++;
	if ((s->err != 0) && (s->calls > s->ok)) {
		return s->err;
	}
	n = fcard_handle(s->card, x->tx, x->tx_len, x->rx, x->rx_cap);
	if (n == 0U) {
		return -ETIMEDOUT;
	}
	zassert_true(n <= x->rx_cap);
	x->rx_len = n;
	x->rx_last_bits = 0U;
	return 0;
}

static struct mimc_nfcs_io felica_io(void)
{
	fscript = (struct fscript){.card = &fc};
	return (struct mimc_nfcs_io){.xchg = fscript_xchg, .ctx = &fscript, .max_xfer = 254U};
}

static const uint8_t f_idm[FELICA_IDM_LEN] = {0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

/* A Lite card: IC 0xF0, the 28 blocks of a pattern that tells every block and byte apart. */
static void make_lite(void)
{
	fcard_make_lite(&fc, f_idm);
}

/* A Standard card: system 0003 (an area, a public service 0009, a keyed service 0008) and
 * system 12FC (a public service 000B).
 */
static void make_standard(void)
{
	fcard_make_standard(&fc, f_idm, true);
}

static int felica_read(struct mimc_nfcs_io *io)
{
	(void)memset(&fd, 0xA5, sizeof(fd));
	(void)memcpy(fd.idm, f_idm, sizeof(f_idm));
	return felica_nfcs_read(io, &fd);
}

/* Fails if not: the IDm of the target is its identifier, for an NFC-F target with
 * an 8-byte one only.
 */
ZTEST(nfcs_nfcbf, test_felica_idm_of_the_target)
{
	struct nfcs_target t = {.tech = NFCS_TECH_F, .protocol = NFCS_PROTO_T3T, .id_len = 8U};
	uint8_t idm[FELICA_IDM_LEN] = {0};

	(void)memcpy(t.id, f_idm, sizeof(f_idm));
	zassert_ok(felica_nfcs_idm(&t, idm));
	zassert_mem_equal(idm, f_idm, sizeof(f_idm));
	t.id_len = 7U;
	zassert_equal(felica_nfcs_idm(&t, idm), -ENODEV);
	t.id_len = 8U;
	t.tech = NFCS_TECH_A;
	zassert_equal(felica_nfcs_idm(&t, idm), -ENODEV);
	t.tech = NFCS_TECH_F;
	t.protocol = NFCS_PROTO_ISO_DEP;
	zassert_equal(felica_nfcs_idm(&t, idm), -ENODEV);
}

/* The Lite dump: POLL (system code FFFF, request code 01, no LEN byte), then the 28 blocks. */
ZTEST(nfcs_nfcbf, test_felica_lite_read)
{
	struct mimc_nfcs_io io = felica_io();
	static const uint8_t poll[5] = {0x00, 0xFF, 0xFF, 0x01, 0x00};

	make_lite();
	zassert_ok(felica_read(&io));
	zassert_equal(fscript.first_len, sizeof(poll), "no LEN byte: the POLL is 5 bytes");
	zassert_mem_equal(fscript.first, poll, sizeof(poll));
	zassert_mem_equal(fd.idm, f_idm, sizeof(f_idm));
	zassert_mem_equal(fd.pmm, fc.pmm, sizeof(fc.pmm));
	zassert_equal(fd.workflow, FELICA_WORKFLOW_LITE);
	zassert_equal(fd.blocks_total, FELICA_LITE_BLOCKS);
	zassert_equal(fd.blocks_read, FELICA_LITE_BLOCKS);
	for (size_t b = 0U; b < FELICA_LITE_BLOCKS; b++) {
		zassert_equal(fd.lite[b].sf1, 0U);
		zassert_equal(fd.lite[b].sf2, 0U);
		zassert_mem_equal(fd.lite[b].data, fc.blocks[b], 16U, "block %u", (unsigned int)b);
	}
	/* a POLL and 7 READs of 4 blocks, every one to the read-only service */
	zassert_equal(fscript.calls, 8U);
	zassert_equal(fc.reads, 7U);
	for (size_t i = 0U; i < fc.reads; i++) {
		zassert_equal(fc.read_service[i], FELICA_SERVICE_LITE_RO, "READ %u", (unsigned int)i);
		zassert_equal(fc.read_blocks[i], FELICA_READ_BLOCKS_MAX, "READ %u", (unsigned int)i);
	}
}

/* A card that refuses a group of blocks is read one block at a time, and a block it refuses is
 * recorded with its status flags and counted in blocks_total only.
 */
ZTEST(nfcs_nfcbf, test_felica_lite_single_block_fallback_and_refused_block)
{
	struct mimc_nfcs_io io = felica_io();

	make_lite();
	fc.refuse_multi = true;
	fc.refuse_index = 5;
	zassert_ok(felica_read(&io));
	zassert_equal(fd.blocks_total, FELICA_LITE_BLOCKS);
	zassert_equal(fd.blocks_read, FELICA_LITE_BLOCKS - 1U);
	for (size_t b = 0U; b < FELICA_LITE_BLOCKS; b++) {
		if (b == 5U) {
			zassert_equal(fd.lite[b].sf1, 0x01U);
			zassert_equal(fd.lite[b].sf2, 0xA8U);
		} else {
			zassert_equal(fd.lite[b].sf1, 0U, "block %u", (unsigned int)b);
			zassert_mem_equal(fd.lite[b].data, fc.blocks[b], 16U, "block %u",
					  (unsigned int)b);
		}
	}
}

#if !FELICA_SMALL
/* Standard: Request System Code, per system a POLL with its code, the tree by Search Service
 * Code, the blocks of the public services only (the keyed service is listed, never read: no READ
 * goes to it, and a public service is read up to its first failing READ).
 */
ZTEST(nfcs_nfcbf, test_felica_standard_read)
{
	struct mimc_nfcs_io io = felica_io();
	uint8_t want[16];

	make_standard();
	zassert_ok(felica_read(&io));
	zassert_equal(fd.workflow, FELICA_WORKFLOW_STANDARD);
	zassert_equal(fd.system_count, 2U);
	zassert_equal(fd.system[0].code, 0x0003U);
	zassert_equal(fd.system[1].code, 0x12FCU);
	zassert_equal(fd.system[0].key_version, FELICA_KEY_VERSION_UNKNOWN);
	zassert_equal(fd.system[0].area_count, 1U);
	zassert_equal(fd.system[0].area[0].code, 0x0000U);
	zassert_equal(fd.system[0].area[0].end, 0x03FFU);
	zassert_equal(fd.system[0].service_count, 2U);
	zassert_equal(fd.system[0].service[0].code, 0x0009U);
	zassert_equal(fd.system[0].service[0].attr, 0x09U);
	zassert_equal(fd.system[0].service[1].code, 0x0008U);
	zassert_equal(fd.system[1].service_count, 1U);
	zassert_equal(fd.system[1].service[0].code, 0x000BU);
	zassert_equal(fd.public_count, 2U * FCARD_PUBLIC_BLK, "the keyed service is not read");
	zassert_equal(fd.truncated, 0U, "nothing past a ceiling was dropped");
	zassert_equal(fd.system[0].public_count, FCARD_PUBLIC_BLK);
	zassert_equal(fd.system[1].public_count, FCARD_PUBLIC_BLK);
	for (size_t i = 0U; i < fd.public_count; i++) {
		const uint16_t svc = (i < FCARD_PUBLIC_BLK) ? 0x0009U : 0x000BU;

		zassert_equal(fd.pub[i].service_code, svc);
		zassert_equal(fd.pub[i].index, (uint8_t)(i % FCARD_PUBLIC_BLK));
		fcard_block_data(svc, fd.pub[i].index, want);
		zassert_mem_equal(fd.pub[i].block.data, want, 16U);
	}
	zassert_equal(fc.reads, 2U * (FCARD_PUBLIC_BLK + 1U), "three blocks and the READ that ends");
	for (size_t i = 0U; i < MIN(fc.reads, (uint32_t)FCARD_READS_MAX); i++) {
		zassert_not_equal(fc.read_service[i], 0x0008U, "READ to the keyed service");
	}
}

/* No answer to the system or the tree commands leaves the card as far as it was read. */
ZTEST(nfcs_nfcbf, test_felica_standard_without_search_service_code)
{
	struct mimc_nfcs_io io = felica_io();

	make_standard();
	fc.silent_cmd = FELICA_CMD_SEARCH_SERVICE;
	zassert_ok(felica_read(&io));
	zassert_equal(fd.system_count, 2U);
	zassert_equal(fd.system[0].service_count, 0U);
	zassert_equal(fd.public_count, 0U);
}
#endif /* !FELICA_SMALL */

/* Silence after the POLL is the card's: -ETIMEDOUT, with the IDm and PMm kept; silence to the
 * POLL itself is the same; a card that answers with another IDm is -ENODEV.
 */
ZTEST(nfcs_nfcbf, test_felica_silence_and_another_card)
{
	struct mimc_nfcs_io io = felica_io();

	make_lite();
	fc.silent_cmd = FELICA_CMD_READ;
	zassert_equal(felica_read(&io), -ETIMEDOUT);
	zassert_mem_equal(fd.pmm, fc.pmm, sizeof(fc.pmm));
	zassert_equal(fd.blocks_read, 0U);

	io = felica_io();
	make_lite();
	fc.silent_cmd = FELICA_CMD_POLL;
	zassert_equal(felica_read(&io), -ETIMEDOUT);

	io = felica_io();
	make_lite();
	fc.idm[7] ^= 0xFFU; /* another card answers the POLL */
	zassert_equal(felica_read(&io), -ENODEV);
}

/* An error that ends the session is returned as it is, from the first exchange or a later one. */
ZTEST(nfcs_nfcbf, test_felica_errors_that_end_the_session)
{
	struct mimc_nfcs_io io = felica_io();

	make_lite();
	fscript.err = -ECANCELED;
	zassert_equal(felica_read(&io), -ECANCELED);
	zassert_equal(fscript.calls, 1U);

	io = felica_io();
	fscript.err = -EIO;
	fscript.ok = 3U; /* the POLL and two READs */
	zassert_equal(felica_read(&io), -EIO);
	zassert_equal(fd.blocks_read, 8U, "what was read stays");
}

#if !FELICA_SMALL
/* ---- FeliCa cards as card models on the chip ---- */

/* The cards of fcard.h are NFC-F card models of the stack's test support: the model answers
 * SENSF_REQ (the POLL) from the identity, one system code, and hands every other frame to the
 * card (fcard_frame()). The read of the target the stack found goes through the stack, its
 * backend and the chip, and gives what the scripted read of the same card gives. The cards of two
 * or three systems stay behind the scripted exchange (above): the model answers no POLL for a
 * system code that is not its own.
 */
static struct felica_data fd_script;

/* The read of the target as a session does it: the IDm is the target's identifier. */
static int felica_read_target(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	int ret;

	fcard_counters_clear(&fc); /* what the card is asked from here on is the read's */
	(void)memset(&fd, 0xA5, sizeof(fd));
	ret = felica_nfcs_idm(target, fd.idm);
	if (ret == 0) {
		ret = felica_nfcs_read(io, &fd);
	}
	return ret;
}

/* The scripted read of fc into fd_script, then the read of the same card as a card model on the
 * chip into fd.
 */
static void read_scripted_then_on_the_chip(void)
{
	struct mimc_nfcs_io io = felica_io();
	struct nfcs_card_model_f id;
	struct nfcs_card_model card;

	zassert_ok(felica_read(&io));
	fd_script = fd;
	fc.cur = 0U; /* the model answers the POLLs, so no POLL moves the card off its first system */
	fcard_identity(&fc, &id);
	zassert_ok(nfcs_card_model_init_f_frame(&card, &id, fcard_frame, &fc));
	zassert_ok(run_on_chip(&card, NFCS_TECH_F, felica_read_target));
}

/* The card the read gave, written as a file and loaded again. */
static bool saved_and_reloaded_equal(const struct felica_data *d)
{
	static struct felica_data back;
	static char text[FELICA_FILE_TEXT_MAX + 512U];
	const int n = fx_save(d, text, sizeof(text));

	return (n > 0) && (fx_load_text(&back, text, (size_t)n) == 0) && felica_is_equal(d, &back);
}

/* Fails if the NFC-F poll does not find the card, the read of a Lite card through the stack and
 * the chip differs from the scripted read, or it sends the READs other than four blocks of the
 * read-only service at a time.
 */
ZTEST(nfcs_nfcbf, test_felica_lite_card_on_the_chip)
{
	make_lite();
	read_scripted_then_on_the_chip();
	zassert_true(felica_is_equal(&fd, &fd_script), "the chip read is not the scripted one");
	zassert_mem_equal(fd.idm, f_idm, sizeof(f_idm));
	zassert_mem_equal(fd.pmm, fc.pmm, sizeof(fc.pmm));
	zassert_equal(fd.workflow, FELICA_WORKFLOW_LITE);
	zassert_equal(fd.blocks_total, FELICA_LITE_BLOCKS);
	zassert_equal(fd.blocks_read, FELICA_LITE_BLOCKS);
	for (size_t b = 0U; b < FELICA_LITE_BLOCKS; b++) {
		zassert_mem_equal(fd.lite[b].data, fc.blocks[b], 16U, "block %u", (unsigned int)b);
	}
	zassert_equal(fc.reads, 7U, "7 READs of 4 blocks, as the scripted read");
	for (size_t i = 0U; i < fc.reads; i++) {
		zassert_equal(fc.read_service[i], FELICA_SERVICE_LITE_RO, "READ %u", (unsigned int)i);
		zassert_equal(fc.read_blocks[i], FELICA_READ_BLOCKS_MAX, "READ %u", (unsigned int)i);
	}
	zassert_equal(fc.other_cmds, 0U, "no command outside 00 0C 0A 06");
	zassert_true(saved_and_reloaded_equal(&fd), "the read card saved and loaded again differs");
}

/* Fails if a Lite card that refuses a group of blocks and one block is not read one block at a
 * time on the chip, with the refused block recorded as the scripted read records it.
 */
ZTEST(nfcs_nfcbf, test_felica_lite_refused_block_on_the_chip)
{
	make_lite();
	fc.refuse_multi = true;
	fc.refuse_index = 5;
	read_scripted_then_on_the_chip();
	zassert_true(felica_is_equal(&fd, &fd_script), "the chip read is not the scripted one");
	zassert_equal(fd.blocks_read, FELICA_LITE_BLOCKS - 1U);
	zassert_equal(fd.lite[5].sf1, 0x01U);
	zassert_equal(fd.lite[5].sf2, 0xA8U);
	zassert_mem_equal(fd.lite[4].data, fc.blocks[4], 16U);
}

/* A Standard card of one system: the area, the public service 0009 and the keyed service 0008. */
static void make_standard_one_system(void)
{
	fcard_make_standard(&fc, f_idm, false);
}

/* Fails if the read of a Standard card through the stack and the chip differs from the scripted
 * one: its system, its tree, its public blocks, and no READ to the keyed service.
 */
ZTEST(nfcs_nfcbf, test_felica_standard_card_on_the_chip)
{
	uint8_t want[16];

	make_standard_one_system();
	read_scripted_then_on_the_chip();
	zassert_true(felica_is_equal(&fd, &fd_script), "the chip read is not the scripted one");
	zassert_equal(fd.workflow, FELICA_WORKFLOW_STANDARD);
	zassert_equal(fd.system_count, 1U);
	zassert_equal(fd.system[0].code, 0x0003U);
	zassert_equal(fd.system[0].area_count, 1U);
	zassert_equal(fd.system[0].service_count, 2U);
	zassert_equal(fd.system[0].service[0].code, 0x0009U);
	zassert_equal(fd.system[0].service[1].code, 0x0008U);
	zassert_equal(fd.public_count, FCARD_PUBLIC_BLK, "the keyed service is not read");
	for (size_t i = 0U; i < fd.public_count; i++) {
		fcard_block_data(0x0009U, fd.pub[i].index, want);
		zassert_mem_equal(fd.pub[i].block.data, want, 16U);
	}
	zassert_equal(fc.reads, FCARD_PUBLIC_BLK + 1U, "three blocks and the READ that ends");
	for (size_t i = 0U; i < MIN(fc.reads, (uint32_t)FCARD_READS_MAX); i++) {
		zassert_not_equal(fc.read_service[i], 0x0008U, "READ to the keyed service");
	}
	zassert_equal(fc.other_cmds, 0U, "no command outside 00 0C 0A 06");
	zassert_true(saved_and_reloaded_equal(&fd), "the read card saved and loaded again differs");
}

/* Fails if a system whose POLL the card does not answer ends the read of a card that lists two,
 * or is read: the model answers SENSF_REQ for its one system code, so the second is left empty.
 */
ZTEST(nfcs_nfcbf, test_felica_second_system_is_left_empty_on_the_chip)
{
	make_standard();
	read_scripted_then_on_the_chip();
	zassert_equal(fd.system_count, 2U);
	zassert_equal(fd.system[0].code, 0x0003U);
	zassert_equal(fd.system[1].code, 0x12FCU);
	zassert_equal(fd.system[0].service_count, 2U);
	zassert_equal(fd.system[1].service_count, 0U, "no POLL answer: left empty");
	zassert_equal(fd.public_count, FCARD_PUBLIC_BLK, "the first system's blocks only");
}
#endif /* !FELICA_SMALL */

/* ---- the models' sizes, the read's ceilings and faults ---- */

/* Fails if a type B model grows past its documented size (the DEFAULTS.md of 3B and 4B). */
ZTEST(nfcs_nfcbf, test_data_sizes)
{
	zassert_equal(sizeof(struct iso14443_3b_data), 11U);
	zassert_equal(sizeof(struct iso14443_4b_data), 11U);
}

#if !FELICA_SMALL
/* Fails if a card with more public blocks than the model keeps is read as an error, the dropped
 * blocks are not counted in `truncated`, or the file of the partial card does not reload equal.
 */
ZTEST(nfcs_nfcbf, test_felica_ceiling_public_blocks_partial_saves_reloads)
{
	struct mimc_nfcs_io io = felica_io();
	static struct felica_data back;
	static char text[FELICA_FILE_TEXT_MAX + 512U];
	int n;

	make_standard();
	fc.public_blocks = 40U;
	zassert_ok(felica_read(&io), "a ceiling is not an error");
	zassert_equal(fd.public_count, CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS);
	zassert_equal(fd.system[0].public_count, CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS);
	zassert_true(fd.truncated >= 1U);
	n = fx_save(&fd, text, sizeof(text));
	zassert_true(n > 0);
	zassert_ok(fx_load_text(&back, text, (size_t)n));
	zassert_true(felica_is_equal(&fd, &back));
}

/* Fails if the read sends a command outside POLL, Request System Code, Search Service Code and
 * Read Without Encryption (an authentication, a write): R8.
 */
ZTEST(nfcs_nfcbf, test_felica_sends_no_authentication)
{
	struct mimc_nfcs_io io = felica_io();

	make_lite();
	zassert_ok(felica_read(&io));
	zassert_equal(fc.other_cmds, 0U, "Lite: a command outside 00 0C 0A 06");
	io = felica_io();
	make_standard();
	zassert_ok(felica_read(&io));
	zassert_equal(fc.other_cmds, 0U, "Standard: a command outside 00 0C 0A 06");
}

static void expect_garbled(const char *what, enum fcard_garble g, bool lite, bool single)
{
	struct mimc_nfcs_io io = felica_io();

	if (lite) {
		make_lite();
	} else {
		make_standard();
	}
	fc.garble = g;
	fc.garble_single = single;
	if (single) {
		fc.refuse_index = 3; /* the group with block 3 is refused: one block at a time */
	}
	zassert_equal(felica_read(&io), -EBADMSG, "%s: not an error", what);
	zassert_equal(fd.public_count, 0U, "%s", what);
	zassert_equal(fd.blocks_read, 0U, "%s", what);
}

/* Fails if a garbled reply is taken for data or for the end of it: a Search Service Code reply
 * of three bytes, a system count above the bytes, a short or odd READ reply of a Lite and of a
 * Standard card, and a single-block reply of the wrong length (not a block of zeros).
 */
ZTEST(nfcs_nfcbf, test_felica_garbled_replies_are_errors)
{
	expect_garbled("search3", FCARD_GARBLE_SEARCH3, false, false);
	expect_garbled("syscount", FCARD_GARBLE_SYSCOUNT, false, false);
	expect_garbled("lite short", FCARD_GARBLE_READ_SHORT, true, false);
	expect_garbled("lite odd", FCARD_GARBLE_READ_ODD, true, false);
	expect_garbled("std short", FCARD_GARBLE_READ_SHORT, false, false);
	expect_garbled("std odd", FCARD_GARBLE_READ_ODD, false, false);
	expect_garbled("lite single", FCARD_GARBLE_READ_SHORT, true, true);
}

#if CONFIG_MIMC_FELICA_MAX_SYSTEMS >= 3
/* make_standard plus the system 0004 (a public service 000D), and an IDm of its own for each
 * system: the commands after a system's POLL carry that IDm.
 */
static void make_three_systems(void)
{
	make_standard();
	fc.nsys = 3U;
	fc.sys[2] = 0x0004U;
	fc.node[2][0] = (struct fcard_node){.code = 0x000DU};
	fc.nnodes[2] = 1U;
	fc.per_system_idm = true;
	for (size_t i = 0U; i < FCARD_SYSTEMS; i++) {
		(void)memcpy(fc.sys_idm[i], f_idm, sizeof(f_idm));
		fc.sys_idm[i][7] = (uint8_t)(f_idm[7] + i);
	}
}

/* Fails if the commands of a system after the first are sent with the IDm of the first POLL: the
 * card answers them with silence, so the third system is not read.
 */
ZTEST(nfcs_nfcbf, test_felica_three_systems_per_system_idm)
{
	struct mimc_nfcs_io io = felica_io();
	uint8_t want[16];

	make_three_systems();
	zassert_ok(felica_read(&io));
	zassert_equal(fd.system_count, 3U);
	zassert_equal(fd.system[2].code, 0x0004U);
	zassert_equal(fd.system[2].service_count, 1U);
	zassert_equal(fd.public_count, 3U * FCARD_PUBLIC_BLK);
	fcard_block_data(0x000DU, 0U, want);
	zassert_mem_equal(fd.pub[2U * FCARD_PUBLIC_BLK].block.data, want, 16U,
			  "system 2 read with its own IDm");
	zassert_mem_equal(fd.idm, f_idm, sizeof(f_idm), "the first POLL's IDm is the card's");
}

/* Fails if a system that does not answer its POLL ends the read, or is read with another
 * system's IDm: it is left empty and the next system is still read.
 */
ZTEST(nfcs_nfcbf, test_felica_three_systems_silent_system_is_skipped)
{
	struct mimc_nfcs_io io = felica_io();

	make_three_systems();
	fc.silent_sys = 1;
	zassert_ok(felica_read(&io));
	zassert_equal(fd.system_count, 3U);
	zassert_equal(fd.system[1].code, 0x12FCU);
	zassert_equal(fd.system[1].service_count, 0U);
	zassert_equal(fd.system[2].service_count, 1U);
	zassert_equal(fd.public_count, 2U * FCARD_PUBLIC_BLK);
}
#endif /* MAX_SYSTEMS >= 3 */

/* ---- the card the listen profile hosts, read by the read port ---- */

static struct mimc_card host_dev;
static const struct nfcs_ce_profile *host_prof;

/* The read port's exchange into the profile's frame handler, as the stack's pump drives it: the
 * command gets its LEN byte, the answer's is taken off; no answer is -ETIMEDOUT.
 */
static int host_xchg(void *ctx, struct nfcs_xfer *x)
{
	static uint8_t cmd[CONFIG_NFC_STACK_CE_FRAME_MAX];
	static uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;
	size_t n;

	ARG_UNUSED(ctx);
	zassert_true((x->tx_len + 1U) <= sizeof(cmd));
	cmd[0] = (uint8_t)(x->tx_len + 1U);
	(void)memcpy(&cmd[1], x->tx, x->tx_len);
	if (host_prof->fn(host_prof->user, cmd, x->tx_len + 1U, rsp, sizeof(rsp), &bits) !=
	    NFCS_CE_SEND) {
		return -ETIMEDOUT;
	}
	n = bits / 8U;
	zassert_true(((bits % 8U) == 0U) && (n >= 1U) && ((n - 1U) <= x->rx_cap));
	x->rx_len = n - 1U;
	(void)memcpy(x->rx, &rsp[1], x->rx_len);
	x->rx_last_bits = 0U;
	return 0;
}

static void host_load(const char *fixture)
{
	mimc_card_reset(&host_dev);
	host_dev.protocol = MIMC_PROTOCOL_FELICA;
	zassert_ok(fx_load(&host_dev.data.felica, fixture));
}

/* The profile of host_dev read back, into fd. */
static int host_read(void)
{
	struct mimc_nfcs_io io = {.xchg = host_xchg, .max_xfer = 254U};

	zassert_ok(mimc_nfcs_listen_profile(&host_dev, &host_prof));
	(void)memset(&fd, 0xA5, sizeof(fd));
	(void)memcpy(fd.idm, host_dev.data.felica.idm, FELICA_IDM_LEN);
	return felica_nfcs_read(&io, &fd);
}

/* fd is the card of @p src as a read gives it: the PMm is the presented one (the MRT bytes
 * widened, the IC code kept) and the key versions are not asked for.
 */
static bool read_equals(const struct felica_data *src)
{
	static struct felica_data want;

	want = *src;
	(void)memcpy(want.pmm, fd.pmm, FELICA_PMM_LEN);
	for (uint8_t i = 0U; i < want.system_count; i++) {
		want.system[i].key_version = FELICA_KEY_VERSION_UNKNOWN;
		for (uint8_t j = 0U; j < want.system[i].area_count; j++) {
			want.system[i].area[j].key_version = FELICA_KEY_VERSION_UNKNOWN;
		}
		for (uint8_t j = 0U; j < want.system[i].service_count; j++) {
			want.system[i].service[j].key_version = FELICA_KEY_VERSION_UNKNOWN;
		}
	}
	return (fd.pmm[0] == src->pmm[0]) && (fd.pmm[1] == src->pmm[1]) && felica_is_equal(&fd, &want);
}

/* Fails if the card the profile hosts (a Lite and a Standard fixture, behind the stack's frame
 * handler) is read to anything but the card: its identity, blocks, systems, tree and public
 * blocks, with the PMm the profile presents.
 */
ZTEST(nfcs_nfcbf, test_felica_read_of_the_card_the_profile_hosts)
{
	static const char *const names[] = {"felica_lite_v4", "felica_standard"};

	for (size_t i = 0U; i < ARRAY_SIZE(names); i++) {
		host_load(names[i]);
		const int ret = host_read();

		zassert_ok(ret, "%s: %d", names[i], ret);
		zassert_true(read_equals(&host_dev.data.felica), "%s", names[i]);
		mimc_nfcs_listen_stopped(&host_dev);
		zassert_false(host_dev.dirty, "%s", names[i]);
	}
}

/* Fails if a write a reader made is lost when it lets go, is not reported as dirty, or is not what
 * the next read of the card gives.
 */
ZTEST(nfcs_nfcbf, test_felica_write_then_reread_dirty)
{
	static const uint8_t par[6U + 16U] = {1, 0x09, 0x00, 1, 0x80, 0x01, /* service 0009, block 01 */
					      0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
					      0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF};
	static struct felica_data before;
	const struct nfcs_event off = {.type = NFCS_EVT_FIELD, .field_present = false};
	uint8_t tx[1U + FELICA_IDM_LEN + sizeof(par)];
	uint8_t rx[16];
	struct nfcs_xfer x = {.tx = tx, .tx_len = sizeof(tx), .rx = rx, .rx_cap = sizeof(rx)};
	int n;

	host_load("felica_lite_v4");
	before = host_dev.data.felica;
	zassert_ok(mimc_nfcs_listen_profile(&host_dev, &host_prof));
	tx[0] = FELICA_CMD_WRITE;
	(void)memcpy(&tx[1], before.idm, FELICA_IDM_LEN);
	(void)memcpy(&tx[1U + FELICA_IDM_LEN], par, sizeof(par));
	zassert_ok(host_xchg(NULL, &x));
	zassert_equal(x.rx_len, 11U, "code, IDm, status flags");
	zassert_equal(rx[0], FELICA_CMD_WRITE + 1U);
	zassert_equal(rx[9], 0x00U);
	zassert_equal(rx[10], 0x00U);
	zassert_false(host_dev.dirty, "not returned yet");
	mimc_nfcs_listen_event(&host_dev, &off);
	zassert_true(host_dev.dirty);
	mimc_nfcs_listen_stopped(&host_dev);

	n = host_read();
	zassert_ok(n, "%d", n);
	zassert_mem_equal(fd.lite[1].data, &par[6], 16U);
	zassert_mem_equal(fd.lite[0].data, before.lite[0].data, 16U);
	zassert_true(read_equals(&host_dev.data.felica), "the reread equals the changed card");
	zassert_false(read_equals(&before), "and differs from the original");
	mimc_nfcs_listen_stopped(&host_dev);
}

/* The frame function of a card model that is the profile of host_dev: the profile's handler takes
 * the frame LEN first and answers LEN first, as the model does (what a radio that listens on NFC-F
 * would give it).
 */
static enum nfcs_card_model_action host_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					      uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	ARG_UNUSED(user);
	*rsp_bits = 0U;
	return (host_prof->fn(host_prof->user, cmd, cmd_len, rsp, rsp_cap, rsp_bits) == NFCS_CE_SEND)
		       ? NFCS_CARD_MODEL_SEND
		       : NFCS_CARD_MODEL_SILENT;
}

/* Fails if the card of a saved file (a Lite and a one-system Standard fixture), presented by mimc's
 * FeliCa listener as an NFC-F card model on the chip and read through the stack and the chip, is not
 * the file but for what a read cannot learn (the PMm the profile presents, the key versions), or the
 * read card saved and loaded again differs, or the read changed the card.
 */
ZTEST(nfcs_nfcbf, test_felica_fixtures_are_read_equal_on_the_chip)
{
	static const char *const names[] = {"felica_lite_v4", "felica_standard"};

	for (size_t i = 0U; i < ARRAY_SIZE(names); i++) {
		struct nfcs_card_model_f id = {0};
		struct nfcs_card_model card;

		host_load(names[i]);
		zassert_ok(mimc_nfcs_listen_profile(&host_dev, &host_prof), "%s", names[i]);
		(void)memcpy(id.system_code, host_prof->listen_f->system_code, sizeof(id.system_code));
		(void)memcpy(id.nfcid2, host_prof->listen_f->nfcid2, sizeof(id.nfcid2));
		(void)memcpy(id.pad, host_prof->listen_f->pad, sizeof(id.pad));
		zassert_ok(nfcs_card_model_init_f_frame(&card, &id, host_frame, NULL), "%s", names[i]);
		zassert_ok(run_on_chip(&card, NFCS_TECH_F, felica_read_target), "%s", names[i]);
		zassert_true(read_equals(&host_dev.data.felica), "%s: the read is not the file", names[i]);
		zassert_true(saved_and_reloaded_equal(&fd), "%s: save and load differ", names[i]);
		mimc_nfcs_listen_stopped(&host_dev);
		zassert_false(host_dev.dirty, "%s: a read changed the card", names[i]);
	}
}
#endif /* !FELICA_SMALL */

#if FELICA_SMALL
/* Ceilings of 1 system, 1 area and 1 service: the loader records what it drops. */
ZTEST(nfcs_nfcbf, test_small_load_truncates_services)
{
	zassert_ok(fx_load(&fd, "felica_standard"));
	zassert_equal(fd.system[0].service_count, 1U);
	zassert_true(fd.truncated >= 1U);
}

/* The read of fc at those ceilings: one drop counted, what was kept, and the kept service read. */
static void trunc_case(void)
{
	struct mimc_nfcs_io io = felica_io();

	zassert_ok(felica_read(&io));
	zassert_equal(fd.truncated, 1U);
	zassert_equal(fd.system_count, 1U);
	zassert_equal(fd.system[0].area_count, 1U);
	zassert_equal(fd.system[0].service_count, 1U);
	zassert_equal(fd.public_count, FCARD_PUBLIC_BLK, "the kept service is still read");
}

/* Fails if a system above the ceiling is not counted, or ends the read. */
ZTEST(nfcs_nfcbf, test_small_systems_truncated)
{
	make_standard();
	fc.nnodes[0] = 2U; /* the area and one service: the second system is the one drop */
	trunc_case();
}

/* Fails if a service above the ceiling is not counted, or the kept one is not read. */
ZTEST(nfcs_nfcbf, test_small_services_truncated)
{
	make_standard();
	fc.nsys = 1U; /* the area, the service 0009 and the keyed service 0008 above the ceiling */
	trunc_case();
}

/* Fails if an area above the ceiling is not counted, or the kept service is not read. */
ZTEST(nfcs_nfcbf, test_small_areas_truncated)
{
	make_standard();
	fc.nsys = 1U;
	fc.nnodes[0] = 3U;
	fc.node[0][2] = (struct fcard_node){.code = 0x0400U, .end = 0x07FFU, .area = true};
	trunc_case();
}
#endif /* FELICA_SMALL */

/* ---- the session layer's rows for NFC-B and NFC-F (mimc_protocol_nfcs.c) ---- */

static struct mimc_card sess_card;

static int sess_read_3b(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	return mimc_nfcs_read(io, target, MIMC_PROTOCOL_ISO14443_3B, &sess_card, NULL);
}

static int sess_read_4b(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	return mimc_nfcs_read(io, target, MIMC_PROTOCOL_ISO14443_4B, &sess_card, NULL);
}

/* Fails if the scan lists a B or F target as 3A, or the readable rows do not follow the target's
 * technology and protocol (an NFC-A family would read an NFC-B target as an empty identity).
 */
ZTEST(nfcs_nfcbf, test_scan_and_readable_follow_the_technology)
{
	const struct nfcs_target b_dep = {.tech = NFCS_TECH_B, .protocol = NFCS_PROTO_ISO_DEP,
					  .id_len = 4U};
	const struct nfcs_target b_frame = {.tech = NFCS_TECH_B, .protocol = NFCS_PROTO_NONE,
					    .id_len = 4U};
	const struct nfcs_target f = {.tech = NFCS_TECH_F, .protocol = NFCS_PROTO_T3T, .id_len = 8U};
	const struct nfcs_target a = {.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_T2T, .id_len = 7U};
	const struct mimc_nfcs_io io = {0};
	uint8_t protocols[MIMC_PROTOCOL_COUNT];

	zassert_equal(mimc_nfcs_scan(&io, &b_dep, protocols, sizeof(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_4B, "4B supersedes 3B");
	zassert_equal(mimc_nfcs_scan(&io, &b_frame, protocols, sizeof(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_ISO14443_3B);
	zassert_equal(mimc_nfcs_scan(&io, &f, protocols, sizeof(protocols)), 1);
	zassert_equal(protocols[0], MIMC_PROTOCOL_FELICA);

	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3B, &b_dep));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3B, &b_frame));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_4B, &b_dep));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_4B, &b_frame));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_FELICA, &f));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_FELICA, &a));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_FELICA, &b_dep));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3B, &a));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3B, &f));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3A, &b_dep));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3A, &f));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_4A, &b_dep));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_ISO14443_3A, &a));
}

/* Fails if mimc_nfcs_read() does not reach the 3B and 4B reads for a B target the stack found. */
ZTEST(nfcs_nfcbf, test_session_read_of_b_cards_on_the_chip)
{
	struct nfcs_card_model card;
	const struct nfcs_card_model_b id = b_identity();

	zassert_ok(nfcs_card_model_init_b_frame(&card, &id, silent_frame, NULL));
	zassert_ok(run_on_chip(&card, NFCS_TECH_B, sess_read_3b));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_ISO14443_3B);
	zassert_mem_equal(sess_card.data.iso14443_3b.pupi, pupi, sizeof(pupi));
	/* a card without ISO-DEP is not readable as 4B: nothing is read, not an empty model */
	zassert_equal(run_on_chip(&card, NFCS_TECH_B, sess_read_4b), -ENOTSUP);

	zassert_ok(nfcs_card_model_init_b_apdu(&card, &id, echo_apdu, NULL));
	zassert_ok(run_on_chip(&card, NFCS_TECH_B, sess_read_4b));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_ISO14443_4B);
	zassert_mem_equal(sess_card.data.iso14443_4b.iso14443_3b.pupi, pupi, sizeof(pupi));
	zassert_true(iso14443_3b_supports_iso_dep(&sess_card.data.iso14443_4b.iso14443_3b));
}

/* Fails if mimc_nfcs_read() does not reach the FeliCa read, or reads an NFC-A target as FeliCa.
 * The target is built here and the card is scripted: this case holds the row on a target of
 * any card, the case on the chip (test_session_read_of_a_felica_card_on_the_chip) the same row on
 * the target a chip found.
 */
ZTEST(nfcs_nfcbf, test_session_read_of_a_felica_target)
{
	struct mimc_nfcs_io io = felica_io();
	struct nfcs_target t = {.tech = NFCS_TECH_F, .protocol = NFCS_PROTO_T3T, .id_len = 8U};

	(void)memcpy(t.id, f_idm, sizeof(f_idm));
	make_lite();
	zassert_ok(mimc_nfcs_read(&io, &t, MIMC_PROTOCOL_FELICA, &sess_card, NULL));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_FELICA);
	zassert_mem_equal(sess_card.data.felica.idm, f_idm, sizeof(f_idm));
	zassert_equal(sess_card.data.felica.workflow, FELICA_WORKFLOW_LITE);
	zassert_equal(sess_card.data.felica.blocks_read, FELICA_LITE_BLOCKS);

	t.tech = NFCS_TECH_A;
	t.protocol = NFCS_PROTO_T2T;
	io = felica_io();
	zassert_equal(mimc_nfcs_read(&io, &t, MIMC_PROTOCOL_FELICA, &sess_card, NULL), -ENOTSUP);
	zassert_equal(fscript.calls, 0U, "nothing was sent");
}

#if !FELICA_SMALL
static uint8_t scan_found[MIMC_PROTOCOL_COUNT];
static int scan_found_n;

/* The session's scan and read of the NFC-F target the chip gave. */
static int sess_scan_and_read_f(const struct mimc_nfcs_io *io, const struct nfcs_target *target)
{
	scan_found_n = mimc_nfcs_scan(io, target, scan_found, sizeof(scan_found));
	return mimc_nfcs_read(io, target, MIMC_PROTOCOL_FELICA, &sess_card, NULL);
}

/* Fails if the scan of the NFC-F target a chip found does not list FeliCa alone, or mimc_nfcs_read()
 * does not give that target's IDm and the card's blocks, for a Lite and a Standard card.
 */
ZTEST(nfcs_nfcbf, test_session_read_of_a_felica_card_on_the_chip)
{
	struct nfcs_card_model_f id;
	struct nfcs_card_model card;

	make_lite();
	fcard_identity(&fc, &id);
	zassert_ok(nfcs_card_model_init_f_frame(&card, &id, fcard_frame, &fc));
	zassert_ok(run_on_chip(&card, NFCS_TECH_F, sess_scan_and_read_f));
	zassert_equal(scan_found_n, 1);
	zassert_equal(scan_found[0], MIMC_PROTOCOL_FELICA);
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_FELICA);
	zassert_mem_equal(sess_card.data.felica.idm, f_idm, sizeof(f_idm));
	zassert_equal(sess_card.data.felica.workflow, FELICA_WORKFLOW_LITE);
	zassert_equal(sess_card.data.felica.blocks_read, FELICA_LITE_BLOCKS);
	zassert_mem_equal(sess_card.data.felica.lite[17].data, fc.blocks[17], 16U);

	make_standard_one_system();
	fcard_identity(&fc, &id);
	zassert_ok(nfcs_card_model_init_f_frame(&card, &id, fcard_frame, &fc));
	zassert_ok(run_on_chip(&card, NFCS_TECH_F, sess_scan_and_read_f));
	zassert_equal(scan_found[0], MIMC_PROTOCOL_FELICA);
	zassert_equal(sess_card.data.felica.workflow, FELICA_WORKFLOW_STANDARD);
	zassert_equal(sess_card.data.felica.system_count, 1U);
	zassert_equal(sess_card.data.felica.public_count, FCARD_PUBLIC_BLK);
}
#endif /* !FELICA_SMALL */

ZTEST_SUITE(nfcs_nfcbf, NULL, NULL, reset_hooks, NULL, NULL);
