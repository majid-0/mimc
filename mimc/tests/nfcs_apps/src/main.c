/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* EMV and Aliro on the nfc-stack path (emv_nfcs.c, aliro_nfcs.c). Two kinds of case. The chip
 * ones run the read as a session does: mimc's own EMV or Aliro card (emv_listener,
 * aliro_listener) as a card model on each of zephyr-nfc-stack's emulated readers, the APDUs
 * through the stack, its backend and the chip. The scripted ones hand the read a card behind a
 * scripted exchange (struct mimc_nfcs_io), for what a listener never sends: cryptogram tags,
 * refusals, errors, and the exact commands the read puts on the air.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/protocols/aliro.h>
#include <mimc/protocols/emv.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include "nfcs_card.h"
#include "nfcs_listen_air.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/aliro/aliro_listener.h"
#include "protocols/aliro/aliro_nfcs.h"
#include "protocols/emv/emv_listener.h"
#include "protocols/emv/emv_nfcs.h"
#include "protocols/emv/emv_priv.h"

#define EACH_READER(rd) for (enum nfcs_card_reader rd = 0; rd < NFCS_CARD_READERS; rd++)

#define INS_SELECT      0xA4U
#define INS_GPO         0xA8U
#define INS_READ_RECORD 0xB2U
#define INS_AUTH0       0x80U

/* ---- the card data ---- */

/* The identity of every card below: a 7-byte UID and an ATS with 64-byte frames. */
static const struct iso14443_4a_data id = {
	.iso14443_3a = {.uid = {0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05},
			.uid_len = 7U,
			.atqa = {0x44, 0x00},
			.sak = 0x20U},
	.ats = {0x05, 0x75, 0x77, 0x81, 0x02},
	.ats_len = 5U,
};

/* SELECT 2PAY.SYS.DDF01: a PPSE with one application, A0000000031010 "VISA". */
#define PPSE_FCI                                                                                   \
	0x6F, 0x26, 0x84, 0x0E, '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F', '0',  \
		'1', 0xA5, 0x14, 0xBF, 0x0C, 0x11, 0x61, 0x0F, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, \
		0x03, 0x10, 0x10, 0x50, 0x04, 'V', 'I', 'S', 'A'
/* The application's FCI: the PDOL asks for 9F66 (4 bytes). */
#define APP_FCI                                                                                    \
	0x6F, 0x17, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0xA5, 0x0C, 0x50, 0x04, \
		'V', 'I', 'S', 'A', 0x9F, 0x38, 0x03, 0x9F, 0x66, 0x04
/* GPO, format 1: AIP 3900, AFL (SFI 1: record 1) (SFI 2: records 1 and 2). */
#define GPO_RSP 0x80, 0x0A, 0x39, 0x00, 0x08, 0x01, 0x01, 0x00, 0x10, 0x01, 0x02, 0x00
/* Records: a PAN and expiry, a Track 2 whose discretionary data is already zero (the card
 * replays it as stored), a name.
 */
#define REC_11                                                                                     \
	0x70, 0x10, 0x5A, 0x08, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x5F, 0x24, 0x03, \
		0x30, 0x12, 0x31
#define REC_21                                                                                     \
	0x70, 0x10, 0x57, 0x0E, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xD3, 0x01, 0x22, \
		0x01, 0x00, 0x0F
#define REC_22                                                                                     \
	0x70, 0x0D, 0x5F, 0x20, 0x0A, 'T', 'E', 'S', 'T', '/', 'C', 'A', 'R', 'D', ' '
#define SW_OK 0x90, 0x00

static const uint8_t ppse_fci[] = {PPSE_FCI};
static const uint8_t app_fci[] = {APP_FCI};
static const uint8_t gpo_rsp[] = {GPO_RSP};
static const uint8_t rec_11[] = {REC_11};
static const uint8_t rec_21[] = {REC_21};
static const uint8_t rec_22[] = {REC_22};
static const uint8_t aid[] = {0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10};
/* What the read sends to GPO: 83, then 4 zero bytes for the PDOL's 9F66. */
static const uint8_t gpo_data[] = {0x83, 0x04, 0x00, 0x00, 0x00, 0x00};

/* The answers of a card, each with its status word. */
static const uint8_t a_ppse[] = {PPSE_FCI, SW_OK};
static const uint8_t a_app[] = {APP_FCI, SW_OK};
static const uint8_t a_gpo[] = {GPO_RSP, SW_OK};
static const uint8_t a_11[] = {REC_11, SW_OK};
static const uint8_t a_21[] = {REC_21, SW_OK};
static const uint8_t a_22[] = {REC_22, SW_OK};
static const uint8_t a_6a82[] = {0x6A, 0x82};
static const uint8_t a_6985[] = {0x69, 0x85};
static const uint8_t a_bare_ok[] = {SW_OK};

/* The commands the read must send, byte for byte. */
static const uint8_t c_ppse[] = {0x00, 0xA4, 0x04, 0x00, 0x0E, '2', 'P', 'A', 'Y', '.', 'S', 'Y',
				 'S', '.', 'D', 'D', 'F', '0', '1', 0x00};
static const uint8_t c_app[] = {0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00,
				0x00, 0x03, 0x10, 0x10, 0x00};
static const uint8_t c_gpo[] = {0x80, 0xA8, 0x00, 0x00, 0x06, 0x83, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
static const uint8_t c_rec_11[] = {0x00, 0xB2, 0x01, 0x0C, 0x00}; /* SFI 1 */
static const uint8_t c_rec_21[] = {0x00, 0xB2, 0x01, 0x14, 0x00}; /* SFI 2 */
static const uint8_t c_rec_22[] = {0x00, 0xB2, 0x02, 0x14, 0x00};

/* ---- a scripted card ---- */

#define SCRIPT_MAX 12U
#define LOG_MAX    140U

struct sstep {
	const uint8_t *rsp; /* the answer, status word included */
	size_t len;
	int err; /* what the exchange returns instead, when not 0 */
};

struct script {
	struct sstep step[SCRIPT_MAX];
	uint32_t calls;
	uint8_t log[SCRIPT_MAX][LOG_MAX]; /* the commands sent */
	size_t log_len[SCRIPT_MAX];
};

static struct script script;

static int script_xchg(void *ctx, struct nfcs_xfer *x)
{
	struct script *s = ctx;
	const struct sstep *st;

	zassert_true(s->calls < SCRIPT_MAX, "too many commands");
	s->log_len[s->calls] = MIN(x->tx_len, LOG_MAX);
	(void)memcpy(s->log[s->calls], x->tx, s->log_len[s->calls]);
	st = &s->step[s->calls];
	s->calls++;
	if (st->err != 0) {
		return st->err;
	}
	zassert_not_null(st->rsp, "command %u has no scripted answer", s->calls);
	zassert_true(st->len <= x->rx_cap);
	(void)memcpy(x->rx, st->rsp, st->len);
	x->rx_len = st->len;
	x->rx_last_bits = 0U;
	return 0;
}

static struct mimc_nfcs_io scripted_io(void)
{
	(void)memset(&script, 0, sizeof(script));
	return (struct mimc_nfcs_io){.xchg = script_xchg, .ctx = &script, .max_xfer = 255U};
}

#define STEP(i, a) (script.step[i] = (struct sstep){.rsp = (a), .len = sizeof(a)})
#define FAIL(i, e) (script.step[i] = (struct sstep){.err = (e)})

static void expect_sent(uint32_t i, const uint8_t *cmd, size_t n)
{
	zassert_equal(script.log_len[i], n, "command %u: %u bytes", i, (unsigned int)script.log_len[i]);
	zassert_mem_equal(script.log[i], cmd, n, "command %u", i);
}

/* ---- EMV ---- */

static struct emv_data emv_card;
static struct emv_data emv_rd;
static struct emv_listener emv_lst;
static struct mimc_emul_params card_params;
static struct emv_nfcs emv_n;
static struct nfcs_card_host host;

static void emv_expected(void)
{
	emv_reset(&emv_card);
	emv_card.iso14443_4a = id;
	(void)memcpy(emv_card.ppse_fci, ppse_fci, sizeof(ppse_fci));
	emv_card.ppse_len = sizeof(ppse_fci);
	(void)memcpy(emv_card.aid, aid, sizeof(aid));
	emv_card.aid_len = sizeof(aid);
	(void)memcpy(emv_card.app_fci, app_fci, sizeof(app_fci));
	emv_card.app_fci_len = sizeof(app_fci);
	(void)memcpy(emv_card.gpo_data, gpo_data, sizeof(gpo_data));
	emv_card.gpo_data_len = sizeof(gpo_data);
	zassert_ok(emv_gpo_store(&emv_card, gpo_rsp, sizeof(gpo_rsp)));
	zassert_ok(emv_record_store(&emv_card, 1U, 1U, rec_11, sizeof(rec_11)));
	zassert_ok(emv_record_store(&emv_card, 2U, 1U, rec_21, sizeof(rec_21)));
	zassert_ok(emv_record_store(&emv_card, 2U, 2U, rec_22, sizeof(rec_22)));
}

static void emv_clear_read(void)
{
	emv_reset(&emv_rd);
	emv_rd.iso14443_4a = id; /* the caller fills the identity; the read keeps it */
	(void)memset(&emv_n, 0, sizeof(emv_n));
}

static enum mimc_step emv_card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return emv_listener_step(&emv_lst, ev);
}

static int emv_read_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return emv_nfcs_read(io, &emv_n, &emv_rd);
}

static int emv_detect_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return emv_nfcs_detect(io);
}

static struct nfcs_card_result run_emv(enum nfcs_card_reader rd, nfcs_card_fn fn)
{
	struct nfcs_card_result r;

	zassert_ok(emv_listener_begin(&emv_lst, &emv_card, MIMC_LEVEL_APDU, &card_params));
	nfcs_card_host_init(&host, &emv_card.iso14443_4a, true, &emv_lst.iso.iso, emv_card_cb, NULL);
	nfcs_card_run(rd, &host.card, fn, NULL, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	return r;
}

/* Fails if not: the card the read finds is the card that was replayed, byte for byte
 * (both FCIs, the AID, the GPO data sent and the response, the AFL, every record), through
 * either reader's ISO-DEP.
 */
ZTEST(nfcs_apps, test_emv_read_of_the_replayed_card)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		emv_expected();
		emv_clear_read();
		r = run_emv(rd, emv_read_fn);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_true(emv_is_equal(&emv_rd, &emv_card), "%s", nfcs_card_reader_name(rd));
		zassert_equal(emv_rd.record_count, 3U);
		zassert_false(emv_rd.records_cut, "every record of the AFL was read");
		zassert_equal(emv_rd.pan_len, 8U, "the view is parsed as the records land");
		zassert_equal(emv_rd.track2_len, 14U);
		zassert_str_equal(emv_rd.name, "TEST/CARD ");
		/* PPSE, application, GPO, three records: nothing else is sent */
		zassert_equal(r.commands, 6U, "%u", (unsigned int)r.commands);
	}
}

/* Fails if not: the scan's probe says EMV for a PPSE and not EMV for a card that
 * has none (it answers 6A 82), and the answer is the same on both readers.
 */
ZTEST(nfcs_apps, test_emv_detect_on_the_chip)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		emv_expected();
		r = run_emv(rd, emv_detect_fn);
		zassert_equal(r.ret, 1, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(r.commands, 1U);

		emv_card.ppse_len = 0U; /* the replay answers 6A 82 */
		r = run_emv(rd, emv_detect_fn);
		zassert_equal(r.ret, 0, "%s: %d", nfcs_card_reader_name(rd), r.ret);
	}
}

/* Fails if not: the read sends SELECT, GPO and READ RECORD and nothing else, each
 * byte for byte (the PDOL's 4 bytes of zero in the GPO data, the SFI in P2 of READ RECORD).
 */
ZTEST(nfcs_apps, test_emv_sends_only_select_gpo_and_read_record)
{
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(script.calls, 6U);
	expect_sent(0, c_ppse, sizeof(c_ppse));
	expect_sent(1, c_app, sizeof(c_app));
	expect_sent(2, c_gpo, sizeof(c_gpo));
	expect_sent(3, c_rec_11, sizeof(c_rec_11));
	expect_sent(4, c_rec_21, sizeof(c_rec_21));
	expect_sent(5, c_rec_22, sizeof(c_rec_22));
	for (uint32_t i = 0U; i < script.calls; i++) {
		const uint8_t ins = script.log[i][1];

		zassert_true((ins == INS_SELECT) || (ins == INS_GPO) || (ins == INS_READ_RECORD),
			     "command %u: INS %02x", i, ins);
	}
}

/* Fails if not: a format 2 GPO response loses 9F26, 9F10, 9F27 and 9F36 before it is
 * stored, and the AIP and AFL still come out of it.
 */
ZTEST(nfcs_apps, test_emv_format2_gpo_response_loses_its_cryptogram_tags)
{
	static const uint8_t gpo2[] = {
		0x77, 0x23, 0x82, 0x02, 0x39, 0x00, 0x94, 0x04, 0x08, 0x01, 0x01, 0x00, 0x9F, 0x26,
		0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x9F, 0x10, 0x02, 0xAA, 0xBB,
		0x9F, 0x27, 0x01, 0x80, 0x9F, 0x36, 0x02, 0x00, 0x01, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, gpo2);
	STEP(3, a_11);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_false(emv_tlv_has_cryptogram(emv_rd.gpo_rsp, emv_rd.gpo_rsp_len));
	zassert_true(emv_rd.gpo_rsp_len > 0U);
	zassert_equal(emv_rd.aip[0], 0x39U);
	zassert_equal(emv_rd.afl_len, 4U);
	zassert_equal(emv_rd.record_count, 1U);
}

/* Fails if not: a record holding a cryptogram tag is not stored, and it ends its AFL
 * entry (a hostile card cannot make the read go on through its records).
 */
ZTEST(nfcs_apps, test_emv_record_with_a_cryptogram_tag_ends_the_entry)
{
	static const uint8_t gpo3[] = {0x80, 0x06, 0x39, 0x00, 0x08, 0x01, 0x03, 0x00, SW_OK};
	static const uint8_t bad[] = {0x70, 0x06, 0x9F, 0x26, 0x03, 0x01, 0x02, 0x03, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, gpo3);
	STEP(3, a_11);
	STEP(4, bad);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(script.calls, 5U, "record 3 is not asked for");
	zassert_equal(emv_rd.record_count, 1U);
}

/* Fails if not: a PPSE FCI holding a cryptogram tag is not stored (length 0), and the
 * read still goes on with its AID.
 */
ZTEST(nfcs_apps, test_emv_ppse_fci_with_a_cryptogram_tag_is_not_stored)
{
	static const uint8_t ppse9[] = {
		0x6F, 0x25, 0x84, 0x0E, '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S', '.', 'D', 'D', 'F',
		'0', '1', 0xA5, 0x13, 0xBF, 0x0C, 0x10, 0x61, 0x0E, 0x4F, 0x07, 0xA0, 0x00, 0x00,
		0x00, 0x03, 0x10, 0x10, 0x9F, 0x10, 0x02, 0xAA, 0xBB, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, ppse9);
	STEP(1, a_app);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.ppse_len, 0U);
	zassert_equal(emv_rd.aid_len, sizeof(aid));
	zassert_equal(emv_rd.record_count, 3U);
}

/* Fails if not: no PPSE is -ENODEV after one command; no application is -ENODEV
 * with the PPSE kept; a card that wants a real terminal (69 85 to GPO) is -EACCES with both
 * FCIs kept; a PDOL over 64 bytes is -EACCES and no GPO is sent.
 */
ZTEST(nfcs_apps, test_emv_refusals)
{
	uint8_t big[sizeof(a_app)];
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_6a82);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -ENODEV);
	zassert_equal(script.calls, 1U);

	io = scripted_io();
	STEP(0, a_ppse);
	STEP(1, a_6a82);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -ENODEV);
	zassert_equal(script.calls, 2U);
	zassert_equal(emv_rd.ppse_len, sizeof(ppse_fci));

	io = scripted_io();
	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_6985);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -EACCES);
	zassert_equal(script.calls, 3U);
	zassert_equal(emv_rd.app_fci_len, sizeof(app_fci));
	zassert_equal(emv_rd.record_count, 0U);

	(void)memcpy(big, a_app, sizeof(big));
	big[sizeof(app_fci) - 1U] = 65U; /* the PDOL's 9F66 now asks for 65 bytes */
	io = scripted_io();
	STEP(0, a_ppse);
	script.step[1] = (struct sstep){.rsp = big, .len = sizeof(big)};
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -EACCES);
	zassert_equal(script.calls, 2U, "no GPO is sent");
}

/* Fails if not: an error of the exchange is the read's, as it is, and what was read
 * before stays; an answer that did not fit the buffer (-EMSGSIZE, the target stays usable) ends
 * only its AFL entry.
 */
ZTEST(nfcs_apps, test_emv_errors_of_the_exchange)
{
	struct mimc_nfcs_io io = scripted_io();

	FAIL(0, -ECANCELED);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -ECANCELED);
	zassert_equal(script.calls, 1U);

	io = scripted_io();
	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_gpo);
	STEP(3, a_11);
	FAIL(4, -ETIMEDOUT);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -ETIMEDOUT);
	zassert_equal(script.calls, 5U, "nothing is sent after a timeout");
	zassert_equal(emv_rd.record_count, 1U, "what was read stays");

	io = scripted_io();
	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_gpo);
	FAIL(3, -EMSGSIZE);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(script.calls, 6U);
	zassert_equal(emv_rd.record_count, 2U);
	zassert_equal(emv_rd.record[0].sfi, 2U, "SFI 1 was too long: its entry ended");
}

/* Fails if not: a card with more records than the model holds is read to the ceiling
 * and the read ends there with 0 (a partial card), marked as cut short.
 */
ZTEST(nfcs_apps, test_emv_stops_at_the_record_ceiling)
{
	static const uint8_t gpo6[] = {0x80, 0x06, 0x39, 0x00, 0x08, 0x01, 0x06, 0x00, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, gpo6);
	for (uint32_t i = 0U; i < (uint32_t)CONFIG_MIMC_EMV_MAX_RECORDS; i++) {
		STEP(3U + i, a_11);
	}
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.record_count, (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS);
	zassert_equal(script.calls, 3U + (uint32_t)CONFIG_MIMC_EMV_MAX_RECORDS);
	zassert_equal(emv_rd.records_cut, (CONFIG_MIMC_EMV_MAX_RECORDS < 6), "six on the card");
}

/* Fails if not: a card whose AFL names exactly as many records as the model holds is read whole
 * and not marked as cut short.
 */
ZTEST(nfcs_apps, test_emv_exactly_the_record_ceiling_is_not_cut)
{
	static const uint8_t gpo_n[] = {0x80, 0x06, 0x39, 0x00, 0x08, 0x01,
					(uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS, 0x00, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, gpo_n);
	for (uint32_t i = 0U; i < (uint32_t)CONFIG_MIMC_EMV_MAX_RECORDS; i++) {
		STEP(3U + i, a_11);
	}
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.record_count, (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS);
	zassert_false(emv_rd.records_cut);
}

/* Fails if not: a 90 00 without a PPSE (a DESFire answers any SELECT so) is not EMV,
 * and a stop passes through the probe.
 */
ZTEST(nfcs_apps, test_emv_detect_scripted)
{
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_bare_ok);
	zassert_equal(emv_nfcs_detect(&io), 0);

	io = scripted_io();
	FAIL(0, -ECANCELED);
	zassert_equal(emv_nfcs_detect(&io), -ECANCELED);

	io = scripted_io();
	FAIL(0, -ETIMEDOUT);
	zassert_equal(emv_nfcs_detect(&io), 0, "a silent card is not EMV");
}

/* ---- Aliro ---- */

#define ALIRO_SELECT_FCI                                                                           \
	0x6F, 0x15, 0x84, 0x09, 0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x01, 0xA5, 0x08, \
		0x80, 0x02, 0x00, 0x00, 0x5C, 0x02, 0x01, 0x00

static const uint8_t al_select_rsp[] = {ALIRO_SELECT_FCI, SW_OK};
/* SELECT with the expedited AID, then AUTH0 */
static const uint8_t al_c_select[] = {0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00,
				      0x09, 0x09, 0xAC, 0xCE, 0x55, 0x01, 0x00};

static struct aliro_data al_card;
static struct aliro_data al_rd;
static struct aliro_listener al_lst;
static struct aliro_nfcs al_n;
static uint8_t al_auth0[135];

/* AUTH0: 80 80 00 00 81, 41 01 00, 42 01 01, 5C 02 01 00, 87 41 04||G, 4C 10 0*16, 4D 20 0*32, 00 */
static void al_build_auth0(void)
{
	size_t o = 0U;
	static const uint8_t head[] = {0x80, 0x80, 0x00, 0x00, 0x81, 0x41, 0x01, 0x00, 0x42,
				       0x01, 0x01, 0x5C, 0x02, 0x01, 0x00, 0x87, 0x41};

	(void)memset(al_auth0, 0, sizeof(al_auth0));
	(void)memcpy(al_auth0, head, sizeof(head));
	o = sizeof(head);
	(void)memcpy(&al_auth0[o], aliro_reader_ephemeral_pub, ALIRO_PUB_KEY_LEN);
	o += ALIRO_PUB_KEY_LEN;
	al_auth0[o] = 0x4CU;
	al_auth0[o + 1U] = 0x10U;
	o += 2U + ALIRO_TRANSACTION_ID_LEN;
	al_auth0[o] = 0x4DU;
	al_auth0[o + 1U] = 0x20U;
	o += 2U + ALIRO_READER_ID_LEN;
	zassert_equal(o + 1U, sizeof(al_auth0));
}

static uint8_t al_auth0_rsp[69];

static void al_expected(void)
{
	size_t t = 0U;

	al_build_auth0();
	al_auth0_rsp[0] = 0x86U;
	al_auth0_rsp[1] = 0x41U;
	al_auth0_rsp[2] = 0x04U;
	for (size_t i = 3U; i < 67U; i++) {
		al_auth0_rsp[i] = (uint8_t)(i * 3U);
	}
	al_auth0_rsp[67] = 0x90U;
	al_auth0_rsp[68] = 0x00U;
	aliro_reset(&al_card);
	al_card.iso14443_4a = id;
	(void)memcpy(al_card.select_rsp, al_select_rsp, sizeof(al_select_rsp));
	al_card.select_len = sizeof(al_select_rsp);
	(void)memcpy(al_card.auth0_req, al_auth0, sizeof(al_auth0));
	al_card.auth0_req_len = sizeof(al_auth0);
	(void)memcpy(al_card.auth0_rsp, al_auth0_rsp, sizeof(al_auth0_rsp));
	al_card.auth0_rsp_len = sizeof(al_auth0_rsp);
	(void)memcpy(&al_card.transcript[t], al_select_rsp, sizeof(al_select_rsp));
	t += sizeof(al_select_rsp);
	(void)memcpy(&al_card.transcript[t], al_auth0, sizeof(al_auth0));
	t += sizeof(al_auth0);
	(void)memcpy(&al_card.transcript[t], al_auth0_rsp, sizeof(al_auth0_rsp));
	t += sizeof(al_auth0_rsp);
	al_card.transcript_len = (uint16_t)t;
}

static void al_clear_read(void)
{
	aliro_reset(&al_rd);
	al_rd.iso14443_4a = id;
	(void)memset(&al_n, 0, sizeof(al_n));
}

static enum mimc_step al_card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return aliro_listener_step(&al_lst, ev);
}

static int al_read_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return aliro_nfcs_read(io, &al_n, &al_rd);
}

static int al_detect_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return aliro_nfcs_detect(io);
}

static struct nfcs_card_result run_aliro(enum nfcs_card_reader rd, nfcs_card_fn fn)
{
	struct nfcs_card_result r;

	zassert_ok(aliro_listener_begin(&al_lst, &al_card, MIMC_LEVEL_APDU, &card_params));
	nfcs_card_host_init(&host, &al_card.iso14443_4a, true, &al_lst.iso.iso, al_card_cb, NULL);
	nfcs_card_run(rd, &host.card, fn, NULL, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	return r;
}

/* Fails if not: the read of the replayed credential gives its SELECT response, the
 * AUTH0 command as sent (135 bytes the stack chains), the AUTH0 response and the transcript of
 * the three, through either reader; two commands reach the card and no more.
 */
ZTEST(nfcs_apps, test_aliro_read_of_the_replayed_card)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		al_expected();
		al_clear_read();
		r = run_aliro(rd, al_read_fn);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_true(aliro_is_equal(&al_rd, &al_card), "%s", nfcs_card_reader_name(rd));
		zassert_equal(al_rd.transcript_len, 25U + 135U + 69U);
		zassert_equal(r.commands, 2U, "SELECT and AUTH0, nothing after");
	}
}

/* Fails if not: the probe says Aliro for the expedited AID and not Aliro for an EMV
 * card, on both readers.
 */
ZTEST(nfcs_apps, test_aliro_detect_on_the_chip)
{
	EACH_READER(rd)
	{
		struct nfcs_card_result r;

		al_expected();
		r = run_aliro(rd, al_detect_fn);
		zassert_equal(r.ret, 1, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(r.commands, 1U);

		emv_expected(); /* a payment card answers 6A 82 to the Aliro AID */
		r = run_emv(rd, al_detect_fn);
		zassert_equal(r.ret, 0, "%s: %d", nfcs_card_reader_name(rd), r.ret);
	}
}

/* Fails if not: the commands are SELECT and AUTH0 byte for byte, and nothing else
 * (no 81, 82, C9, D1 or 3C: the read stops after AUTH0).
 */
ZTEST(nfcs_apps, test_aliro_sends_select_then_auth0_only)
{
	struct mimc_nfcs_io io = scripted_io();

	al_expected();
	STEP(0, al_select_rsp);
	STEP(1, al_auth0_rsp);
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_equal(script.calls, 2U);
	expect_sent(0, al_c_select, sizeof(al_c_select));
	expect_sent(1, al_auth0, sizeof(al_auth0));
	for (uint32_t i = 0U; i < script.calls; i++) {
		const uint8_t ins = script.log[i][1];

		zassert_true((ins == INS_SELECT) || (ins == INS_AUTH0), "INS %02x", ins);
	}
}

/* Fails if not: a 9D field in the AUTH0 answer (fast mode) is -EPROTO and none of the
 * AUTH0 exchange is stored; the SELECT stays.
 */
ZTEST(nfcs_apps, test_aliro_9d_answer_is_eproto_and_stores_nothing_of_auth0)
{
	static uint8_t with9d[69 + 3];
	struct mimc_nfcs_io io = scripted_io();

	al_expected();
	(void)memcpy(with9d, al_auth0_rsp, 67U);
	with9d[67] = 0x9DU;
	with9d[68] = 0x01U;
	with9d[69] = 0x00U;
	with9d[70] = 0x90U;
	with9d[71] = 0x00U;
	STEP(0, al_select_rsp);
	STEP(1, with9d);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -EPROTO);
	zassert_equal(al_rd.select_len, sizeof(al_select_rsp));
	zassert_equal(al_rd.auth0_req_len, 0U);
	zassert_equal(al_rd.auth0_rsp_len, 0U);
	zassert_equal(al_rd.transcript_len, sizeof(al_select_rsp));
}

/* Fails if not: not Aliro is -ENODEV after one command; a refused AUTH0 is -EACCES
 * and a malformed one -EBADMSG, with the SELECT kept and no AUTH0 stored.
 */
ZTEST(nfcs_apps, test_aliro_refusals)
{
	static const uint8_t other[] = {0x6F, 0x03, 0x84, 0x01, 0x00, SW_OK};
	static const uint8_t junk[] = {0x00, 0x01, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	al_expected();
	STEP(0, a_6a82);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -ENODEV);
	zassert_equal(script.calls, 1U);
	zassert_equal(al_rd.select_len, 0U);

	io = scripted_io();
	STEP(0, other);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -ENODEV, "another application's FCI");
	zassert_equal(script.calls, 1U);

	io = scripted_io();
	STEP(0, al_select_rsp);
	STEP(1, a_6985);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -EACCES);
	zassert_equal(al_rd.select_len, sizeof(al_select_rsp));
	zassert_equal(al_rd.auth0_rsp_len, 0U);

	io = scripted_io();
	STEP(0, al_select_rsp);
	STEP(1, junk);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -EBADMSG);
	zassert_equal(al_rd.auth0_rsp_len, 0U);
}

/* Fails if not: an AUTH0 answer over the model's array keeps its first bytes and its
 * status word, still an R-APDU, and the read is whole (0).
 */
ZTEST(nfcs_apps, test_aliro_long_auth0_answer_is_kept_cut)
{
	static uint8_t longrsp[67 + 2 + 120 + 2];
	struct mimc_nfcs_io io = scripted_io();

	al_expected();
	(void)memcpy(longrsp, al_auth0_rsp, 67U);
	longrsp[67] = 0xB2U; /* an optional TLV of 120 bytes */
	longrsp[68] = 120U;
	longrsp[sizeof(longrsp) - 2U] = 0x90U;
	longrsp[sizeof(longrsp) - 1U] = 0x00U;
	STEP(0, al_select_rsp);
	STEP(1, longrsp);
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_equal(al_rd.auth0_rsp_len, ALIRO_AUTH0_MAX);
	zassert_mem_equal(al_rd.auth0_rsp, longrsp, ALIRO_AUTH0_MAX - 2U);
	zassert_equal(al_rd.auth0_rsp[ALIRO_AUTH0_MAX - 2U], 0x90U);
	zassert_equal(al_rd.auth0_rsp[ALIRO_AUTH0_MAX - 1U], 0x00U);
	zassert_equal(al_rd.transcript_len, 25U + 135U + sizeof(longrsp));
}

/* Fails if not: an error of the exchange is the read's as it is; a target that takes
 * no command of 135 bytes (max_xfer) is refused before AUTH0 is sent.
 */
ZTEST(nfcs_apps, test_aliro_errors_of_the_exchange)
{
	struct mimc_nfcs_io io = scripted_io();

	al_expected();
	FAIL(0, -ECANCELED);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -ECANCELED);
	zassert_equal(script.calls, 1U);

	io = scripted_io();
	STEP(0, al_select_rsp);
	FAIL(1, -ETIMEDOUT);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -ETIMEDOUT);
	zassert_equal(al_rd.select_len, sizeof(al_select_rsp), "the SELECT stays");

	io = scripted_io();
	io.max_xfer = 100U;
	STEP(0, al_select_rsp);
	al_clear_read();
	zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -EMSGSIZE);
	zassert_equal(script.calls, 1U, "AUTH0 is not sent");
}

/* ---- the protocol rows (mimc_protocol_nfcs.h) ---- */

static const struct nfcs_target iso_dep = {
	.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_ISO_DEP, .max_xfer = 261U, .id_len = 7U};

static uint8_t scanned[4];
static int scanned_n;

static int scan_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	(void)memset(scanned, 0, sizeof(scanned));
	scanned_n = mimc_nfcs_scan(io, &iso_dep, scanned, sizeof(scanned));
	return scanned_n;
}

/* Fails if the scan of an ISO-DEP card does not list the EMV card as EMV and the Aliro credential
 * as Aliro (not as plain 4A, and not both), through either reader's ISO-DEP.
 */
ZTEST(nfcs_apps, test_scan_probes_emv_then_aliro)
{
	EACH_READER(rd)
	{
		emv_expected();
		(void)run_emv(rd, scan_fn);
		zassert_equal(scanned_n, 1, "%s: %d", nfcs_card_reader_name(rd), scanned_n);
		zassert_equal(scanned[0], MIMC_PROTOCOL_EMV, "%s", nfcs_card_reader_name(rd));

		al_expected();
		(void)run_aliro(rd, scan_fn);
		zassert_equal(scanned_n, 1, "%s: %d", nfcs_card_reader_name(rd), scanned_n);
		zassert_equal(scanned[0], MIMC_PROTOCOL_ALIRO, "%s", nfcs_card_reader_name(rd));
	}
}

/* Fails if EMV or Aliro is readable from another kind of target (an NFC-A one without ISO-DEP,
 * or NFC-B) or not from an ISO-DEP one, or mimc_nfcs_read() does not reach their reads.
 */
ZTEST(nfcs_apps, test_readable_and_read_rows_of_emv_and_aliro)
{
	static struct mimc_card sess_card;
	struct nfcs_target t2t = {.tech = NFCS_TECH_A, .protocol = NFCS_PROTO_T2T};
	struct nfcs_target b_dep = {.tech = NFCS_TECH_B, .protocol = NFCS_PROTO_ISO_DEP};
	struct mimc_nfcs_io io = scripted_io();

	zassert_true(mimc_nfcs_reads(MIMC_PROTOCOL_EMV));
	zassert_true(mimc_nfcs_reads(MIMC_PROTOCOL_ALIRO));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_EMV, &iso_dep));
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_ALIRO, &iso_dep));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_EMV, &t2t));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ALIRO, &t2t));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_EMV, &b_dep));
	zassert_false(mimc_nfcs_readable(MIMC_PROTOCOL_ALIRO, &b_dep));

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	zassert_ok(mimc_nfcs_read(&io, &iso_dep, MIMC_PROTOCOL_EMV, &sess_card, NULL));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_EMV);
	zassert_equal(sess_card.data.emv.record_count, 3U);

	al_expected();
	io = scripted_io();
	STEP(0, al_select_rsp);
	STEP(1, al_auth0_rsp);
	zassert_ok(mimc_nfcs_read(&io, &iso_dep, MIMC_PROTOCOL_ALIRO, &sess_card, NULL));
	zassert_equal(sess_card.protocol, MIMC_PROTOCOL_ALIRO);
	zassert_equal(sess_card.data.aliro.auth0_rsp_len, sizeof(al_auth0_rsp));
}

/* ---- card emulation on the stack (mimc_nfcs_emul.c) ---- */

static struct mimc_card dev;
static struct nfcs_listen_air air;

/* The wire to the handler of @p p, as a target the reads of this suite can be given. */
static struct mimc_nfcs_io air_io(const struct nfcs_ce_profile *p)
{
	(void)memset(&air, 0, sizeof(air));
	air.profile = p;
	return (struct mimc_nfcs_io){.xchg = nfcs_listen_air_xchg, .ctx = &air, .max_xfer = 255U};
}

static void expect_presents_the_identity(const struct nfcs_ce_profile *p)
{
	zassert_not_null(p);
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_APDU);
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, id.iso14443_3a.uid_len);
	zassert_mem_equal(p->listen_a->nfcid1, id.iso14443_3a.uid, id.iso14443_3a.uid_len);
	zassert_equal(p->listen_a->sel_res, id.iso14443_3a.sak);
	zassert_equal(p->listen_a->sens_res[0], id.iso14443_3a.atqa[0]);
	zassert_equal(p->listen_a->sens_res[1], id.iso14443_3a.atqa[1]);
	zassert_not_null(p->apdu_fn);
}

/* Fails without the EMV row: no profile (-ENOTSUP), or one whose handler is not the listener:
 * the read of the emulated card is not the card that was saved.
 */
ZTEST(nfcs_apps, test_emv_card_is_emulated_on_the_stack)
{
	const struct nfcs_ce_profile *p = NULL;
	struct mimc_nfcs_io io;

	emv_expected();
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_EMV;
	dev.data.emv = emv_card;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	expect_presents_the_identity(p);

	io = air_io(p);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_true(emv_is_equal(&emv_rd, &emv_card));
	zassert_equal(air.commands, 6U, "PPSE, application, GPO, three records");
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a reader cannot write an EMV card");
}

/* Fails without the Aliro row, or when the AUTH0 command (135 bytes, chained by the stack) does
 * not reach the listener whole.
 */
ZTEST(nfcs_apps, test_aliro_card_is_emulated_on_the_stack)
{
	const struct nfcs_ce_profile *p = NULL;
	struct mimc_nfcs_io io;

	al_expected();
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_ALIRO;
	dev.data.aliro = al_card;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	expect_presents_the_identity(p);

	io = air_io(p);
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_true(aliro_is_equal(&al_rd, &al_card));
	zassert_equal(air.commands, 2U, "SELECT and AUTH0");
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty);
}

/* Fails without the EMV and Aliro cards' ATS in the profile: the stack presents TA(1) 00h and no historical bytes. */
ZTEST(nfcs_apps, test_emv_and_aliro_profiles_give_the_stack_the_listeners_ats)
{
	const struct nfcs_ce_profile *p = NULL;

	emv_expected();
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_EMV;
	dev.data.emv = emv_card;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(nfcs_listen_air_expect_ats(p, &emv_card.iso14443_4a), 5U,
		      "the EMV card's stored FSCI 5 reaches the stack");

	al_expected();
	dev.protocol = MIMC_PROTOCOL_ALIRO;
	dev.data.aliro = al_card;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &p));
	zassert_equal(nfcs_listen_air_expect_ats(p, &al_card.iso14443_4a), 5U,
		      "the Aliro card's stored FSCI 5 reaches the stack");
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails without the identity checks: the stack is given a UID it cannot present, or a card that
 * is not ISO-DEP, and refuses the start late (or the listener overruns its identity).
 */
ZTEST(nfcs_apps, test_emulation_refuses_a_malformed_identity)
{
	const struct nfcs_ce_profile *p = NULL;

	emv_expected();
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_EMV;
	dev.data.emv = emv_card;
	dev.data.emv.iso14443_4a.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.emv.iso14443_4a.iso14443_3a.uid_len = 200U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.emv = emv_card;
	dev.data.emv.iso14443_4a.iso14443_3a.sak = 0x00U; /* not a Type 4A card */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);

	al_expected();
	dev.protocol = MIMC_PROTOCOL_ALIRO;
	dev.data.aliro = al_card;
	dev.data.aliro.iso14443_4a.iso14443_3a.uid_len = 5U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	dev.data.aliro = al_card;
	dev.data.aliro.iso14443_4a.ats_len = (uint8_t)(MIMC_EMUL_ATS_MAX + 1U);
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL, "an ATS the listener refuses");
}

/* ---- more scripted EMV reads ---- */

/* Every command sent so far is SELECT, GPO or READ RECORD. */
static void expect_only_emv_instructions(void)
{
	for (uint32_t i = 0U; i < script.calls; i++) {
		const uint8_t ins = script.log[i][1];

		zassert_true((ins == INS_SELECT) || (ins == INS_GPO) || (ins == INS_READ_RECORD),
			     "command %u: INS %02x", i, ins);
	}
}

/* An application FCI without a PDOL: 84 and a name only. */
static const uint8_t a_app_nopdol[] = {0x6F, 0x11, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10,
				       0x10, 0xA5, 0x06, 0x50, 0x04, 'V',  'I',  'S',  'A',  SW_OK};
/* GPO, format 1: AIP 1980, AFL SFI 1, records 1 to 3 */
static const uint8_t a_gpo_1_to_3[] = {0x80, 0x06, 0x19, 0x80, 0x08, 0x01, 0x03, 0x00, SW_OK};
static const uint8_t a_rec_sig[] = {0x70, 0x06, 0x9F, 0x4B, 0x03, 0xAA, 0xBB, 0xCC, SW_OK};

/* Put @p tag and @p len as a BER header (a 2-byte tag over 0xFF, 81 for a length over 127). */
static void put_tl(uint8_t *b, size_t *i, uint16_t tag, size_t len)
{
	if (tag > 0xFFU) {
		b[(*i)++] = (uint8_t)(tag >> 8);
	}
	b[(*i)++] = (uint8_t)tag;
	if (len > 0x7FU) {
		b[(*i)++] = 0x81U;
	}
	b[(*i)++] = (uint8_t)len;
}

/* Fails if not: an application without a PDOL is sent GPO data 83 00, byte for byte. */
ZTEST(nfcs_apps, test_emv_without_a_pdol_sends_83_00)
{
	static const uint8_t c_gpo_no_pdol[] = {0x80, 0xA8, 0x00, 0x00, 0x02, 0x83, 0x00, 0x00};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	expect_sent(2, c_gpo_no_pdol, sizeof(c_gpo_no_pdol));
	zassert_equal(emv_rd.gpo_data_len, 2U);
	zassert_equal(emv_rd.record_count, 3U);
}

/* Fails if not: a PPSE FCI without a well-formed 4F (the AID's length passes the
 * template) is -ENODEV after one command.
 */
ZTEST(nfcs_apps, test_emv_ppse_without_a_well_formed_aid_is_enodev)
{
	static const uint8_t bad_fci[] = {0x6F, 0x05, 0x84, 0x07, 0x00, 0x00, 0x00, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, bad_fci);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -ENODEV);
	zassert_equal(script.calls, 1U);
}

/* Fails if the scan's probe takes a PPSE answer that is a well-formed FCI of a DESFire (a 6F
 * with a DF name 84 and no 4F directory entry) for an EMV card: it is not, one command and no
 * more.
 */
ZTEST(nfcs_apps, test_emv_detect_of_a_ppse_fci_without_an_aid_is_not_emv)
{
	static const uint8_t df_fci[] = {0x6F, 0x09, 0x84, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01,
					 0x01, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, df_fci);
	zassert_equal(emv_nfcs_detect(&io), 0);
	zassert_equal(script.calls, 1U);
}

/* Fails if not: a format 2 GPO response also loses 9F4B, keeps the tags that are not
 * cryptograms (57), gives the AIP and AFL from 82 and 94, reads the records it names, takes the
 * track 2 view from it, and the cryptogram's bytes land nowhere in the model.
 */
ZTEST(nfcs_apps, test_emv_format2_gpo_keeps_the_rest_and_the_view)
{
	static const uint8_t gpo2[] = {
		0x77, 0x3B, 0x82, 0x02, 0x20, 0x00, 0x9F, 0x36, 0x02, 0x00, 0x01, 0x94, 0x04,
		0x08, 0x01, 0x01, 0x00, 0x9F, 0x26, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
		0x77, 0x88, 0x9F, 0x27, 0x01, 0x80, 0x9F, 0x10, 0x07, 0x06, 0x01, 0x0A, 0x03,
		0xA0, 0x00, 0x00, 0x57, 0x0B, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
		0xD2, 0x81, 0x2F, 0x9F, 0x4B, 0x03, 0xAA, 0xBB, 0xCC, SW_OK};
	static const uint16_t crypto[] = {0x9F26U, 0x9F4BU, 0x9F10U, 0x9F36U, 0x9F27U};
	const uint8_t *v = NULL;
	size_t l = 0U;
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, gpo2);
	STEP(3, a_11);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.gpo_rsp[0], 0x77U);
	for (size_t i = 0U; i < ARRAY_SIZE(crypto); i++) {
		zassert_equal(emv_tlv_find(emv_rd.gpo_rsp, emv_rd.gpo_rsp_len, crypto[i], &v, &l),
			      -ENOENT, "%04x stored", crypto[i]);
	}
	zassert_ok(emv_tlv_find(emv_rd.gpo_rsp, emv_rd.gpo_rsp_len, 0x57U, &v, &l));
	zassert_equal(emv_rd.aip[0], 0x20U);
	zassert_equal(emv_rd.aip[1], 0x00U);
	zassert_equal(emv_rd.afl_len, 4U);
	zassert_equal(emv_rd.record_count, 1U);
	zassert_equal(emv_rd.track2_len, 11U, "track 2 from the GPO response");
	for (size_t i = 0U; (i + 8U) <= sizeof(emv_rd); i++) {
		zassert_false(memcmp((const uint8_t *)&emv_rd + i, &gpo2[20], 8U) == 0,
			      "the cryptogram is in the model at %u", (unsigned int)i);
	}
}

/* Fails if not: more AFL entries and records than CONFIG_MIMC_EMV_MAX_RECORDS stop at
 * the ceiling with 0 (a partial card); a record over CONFIG_MIMC_EMV_RECORD_MAX is not stored and
 * ends its entry; an entry with SFI 0 or first > last is not read.
 */
ZTEST(nfcs_apps, test_emv_ceilings_and_a_bad_afl)
{
	static uint8_t big[CONFIG_MIMC_EMV_RECORD_MAX + 3U + 2U];
	static const uint8_t gpo[] = {0x80, 0x12, 0x19, 0x80, 0x00, 0x01, 0x01, 0x00, 0x08, 0x03,
				      0x01, 0x00, 0x08, 0x01, 0x03, 0x00, 0x10, 0x01, 0x05, 0x00,
				      SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	/* 70 81 L <RECORD_MAX + 1 - 3 bytes>: one byte over the ceiling */
	big[0] = 0x70;
	big[1] = 0x81;
	big[2] = (uint8_t)(CONFIG_MIMC_EMV_RECORD_MAX - 2U);
	big[sizeof(big) - 2U] = 0x90;
	big[sizeof(big) - 1U] = 0x00;
	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, gpo);
	STEP(3, big); /* SFI 1 record 1: too long, ends SFI 1's entry */
	for (uint32_t i = 0U; i < (uint32_t)CONFIG_MIMC_EMV_MAX_RECORDS; i++) {
		STEP(4U + i, a_11); /* SFI 2 records 1 to 5: the model fills at its ceiling */
	}
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.afl_len, EMV_AFL_MAX);
	zassert_equal(emv_rd.record_count, (uint8_t)MIN(CONFIG_MIMC_EMV_MAX_RECORDS, 5));
	zassert_equal(emv_rd.record[0].sfi, 2U);
	zassert_equal(emv_rd.record[0].number, 1U);
	for (uint8_t i = 0U; i < emv_rd.record_count; i++) {
		zassert_true(emv_rd.record[i].sfi != 0U);
		zassert_true(emv_rd.record[i].len <= CONFIG_MIMC_EMV_RECORD_MAX);
	}
	zassert_equal(script.calls, 4U + (uint32_t)emv_rd.record_count);
}

/* Fails if not: over a full read with a PDOL, one without, a refused GPO and a card that
 * is not EMV, the read sends no command but SELECT, GPO and READ RECORD (no GENERATE AC, INTERNAL
 * AUTHENTICATE, GET CHALLENGE, COMPUTE CRYPTOGRAPHIC CHECKSUM).
 */
ZTEST(nfcs_apps, test_emv_never_sends_generate_ac)
{
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	expect_only_emv_instructions();

	io = scripted_io();
	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	expect_only_emv_instructions();

	io = scripted_io();
	STEP(0, a_ppse);
	STEP(1, a_app);
	STEP(2, a_6985);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -EACCES);
	expect_only_emv_instructions();

	io = scripted_io();
	STEP(0, a_6a82);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -ENODEV);
	expect_only_emv_instructions();
	zassert_true(script.calls > 0U);
}

/* Fails if not: a 191-byte format 2 GPO response (kept children past EMV_GPO_MAX) is
 * stored as format 1 and the read goes on to the records. A write past the store's stack buffer
 * trips CONFIG_STACK_CANARIES.
 */
ZTEST(nfcs_apps, test_emv_190_byte_gpo_falls_back_to_format1)
{
	static uint8_t gpo[193]; /* 77 81 BC: 191 B, then the SW */
	static const uint8_t head[] = {0x82, 0x02, 0x19, 0x80, 0x94, 0x04, 0x08,
				       0x01, 0x01, 0x00, 0x5F, 0x30, 0x34};
	static const uint8_t want[] = {0x80, 0x06, 0x19, 0x80, 0x08, 0x01, 0x01, 0x00};
	struct mimc_nfcs_io io = scripted_io();
	size_t i = 0U;

	gpo[i++] = 0x77;
	gpo[i++] = 0x81;
	gpo[i++] = 0xBC;
	(void)memcpy(&gpo[i], head, sizeof(head));
	i += sizeof(head);
	(void)memset(&gpo[i], 0xAB, 0x34);
	i += 0x34U;
	gpo[i++] = 0x5F;
	gpo[i++] = 0x31;
	gpo[i++] = 0x78;
	(void)memset(&gpo[i], 0xCD, 0x78);
	i += 0x78U;
	gpo[i++] = 0x90;
	gpo[i++] = 0x00;
	zassert_equal(i, sizeof(gpo));

	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, gpo);
	STEP(3, a_11);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.gpo_rsp_len, sizeof(want));
	zassert_mem_equal(emv_rd.gpo_rsp, want, sizeof(want));
	zassert_equal(emv_rd.record_count, 1U);
}

/* Fails if not: a PDOL whose length byte is missing is -EBADMSG; both it and an
 * oversize PDOL (the second is in test_emv_refusals) end the read before any GPO.
 */
ZTEST(nfcs_apps, test_emv_malformed_pdol_is_ebadmsg_before_gpo)
{
	/* 9F38 02 { 9F 66 }: the length byte is missing */
	static const uint8_t app_cut[] = {0x6F, 0x10, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03,
					  0x10, 0x10, 0xA5, 0x05, 0x9F, 0x38, 0x02, 0x9F, 0x66,
					  SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, app_cut);
	emv_clear_read();
	zassert_equal(emv_nfcs_read(&io, &emv_n, &emv_rd), -EBADMSG);
	zassert_equal(script.calls, 2U, "no GPO is sent");
}

/* Fails if not: AFL entries with SFI 31 or first record 0 are not read; only the valid
 * entry's record is asked for.
 */
ZTEST(nfcs_apps, test_emv_afl_entries_with_sfi_31_or_first_0_are_skipped)
{
	static const uint8_t gpo[] = {0x80, 0x0E, 0x19, 0x80, 0xF8, 0x01, 0x01, 0x00, 0x08,
				      0x00, 0x01, 0x00, 0x08, 0x01, 0x01, 0x00, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, gpo);
	STEP(3, a_11);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(script.calls, 4U, "one READ RECORD");
	zassert_equal(emv_rd.record_count, 1U);
}

/* Fails if not: a PPSE FCI over EMV_FCI_MAX is not stored (not even in part), and its
 * AID is still used for the read.
 */
ZTEST(nfcs_apps, test_emv_ppse_fci_over_the_ceiling_is_not_stored)
{
	static uint8_t ppse[160];
	static const uint8_t aid61[] = {0x61, 0x0C, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00,
					0x03, 0x10, 0x10, 0x87, 0x01, 0x01};
	const size_t filler = 120U;
	const size_t bf0c = sizeof(aid61) + 3U + filler; /* 61, DF01 78 <120> */
	const size_t a5 = 4U + bf0c;                     /* BF 0C 81 L */
	const size_t f6 = 3U + a5;                       /* A5 81 L */
	struct mimc_nfcs_io io = scripted_io();
	size_t i = 0U;

	put_tl(ppse, &i, 0x6FU, f6);
	put_tl(ppse, &i, 0xA5U, a5);
	put_tl(ppse, &i, 0xBF0CU, bf0c);
	(void)memcpy(&ppse[i], aid61, sizeof(aid61));
	i += sizeof(aid61);
	put_tl(ppse, &i, 0xDF01U, filler);
	(void)memset(&ppse[i], 0x20, filler);
	i += filler;
	zassert_true(i > EMV_FCI_MAX);
	ppse[i++] = 0x90;
	ppse[i++] = 0x00;

	script.step[0] = (struct sstep){.rsp = ppse, .len = i};
	STEP(1, a_app);
	STEP(2, a_gpo);
	STEP(3, a_11);
	STEP(4, a_21);
	STEP(5, a_22);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.ppse_len, 0U, "never half an FCI");
	zassert_equal(emv_rd.aid_len, sizeof(aid));
	zassert_equal(emv_rd.record_count, 3U);
}

/* Fails if not: a READ RECORD answered with a status word other than 90 00 (here 6A 82)
 * ends its AFL entry: one READ RECORD, not three.
 */
ZTEST(nfcs_apps, test_emv_record_with_a_bad_status_word_ends_its_entry)
{
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, a_gpo_1_to_3);
	STEP(3, a_6a82);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(script.calls, 4U);
	zassert_equal(emv_rd.record_count, 0U);
}

/* Fails if not: an application FCI holding 9F10 is not stored (length 0), and the
 * record holding 9F4B that follows is not either and ends its entry; the read ends 0.
 */
ZTEST(nfcs_apps, test_emv_application_fci_with_a_cryptogram_tag_is_not_stored)
{
	static const uint8_t app_iad[] = {0x6F, 0x16, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03,
					  0x10, 0x10, 0xA5, 0x0B, 0x50, 0x04, 0x56, 0x49, 0x53,
					  0x41, 0x9F, 0x10, 0x02, 0x06, 0x01, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	STEP(0, a_ppse);
	STEP(1, app_iad);
	STEP(2, a_gpo_1_to_3);
	STEP(3, a_rec_sig);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.app_fci_len, 0U, "FCI with 9F10 stored");
	zassert_equal(emv_rd.record_count, 0U, "record with 9F4B stored");
	zassert_equal(script.calls, 4U, "the skip did not end the entry");
}

/* Fails if not: a hostile card answering every READ RECORD 90 00 with a record the model
 * refuses (over RECORD_MAX, or a cryptogram tag) does not keep the read walking its AFL (records
 * 1 to FF): the first skip ends the entry, one READ RECORD per entry.
 */
ZTEST(nfcs_apps, test_emv_card_that_spams_refused_records_stops_early)
{
	static uint8_t big[CONFIG_MIMC_EMV_RECORD_MAX + 3U];
	/* two entries, records 1 to FF each */
	static const uint8_t gpo[] = {0x80, 0x0A, 0x19, 0x80, 0x08, 0x01, 0xFF,
				      0x00, 0x10, 0x01, 0xFF, 0x00, SW_OK};
	struct mimc_nfcs_io io = scripted_io();

	(void)memset(big, 0x00, sizeof(big));
	big[sizeof(big) - 2U] = 0x90;
	big[sizeof(big) - 1U] = 0x00;
	STEP(0, a_ppse);
	STEP(1, a_app_nopdol);
	STEP(2, gpo);
	STEP(3, big);
	STEP(4, a_rec_sig);
	emv_clear_read();
	zassert_ok(emv_nfcs_read(&io, &emv_n, &emv_rd));
	zassert_equal(emv_rd.record_count, 0U);
	zassert_equal(script.calls, 5U, "%u commands", (unsigned int)script.calls);
}

/* ---- more scripted Aliro reads ---- */

static const uint8_t aid_exp[] = {0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x01};
static const uint8_t aid_step[] = {0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x02};
static const uint8_t aid_old[] = {0xA0, 0x00, 0x00, 0x08, 0x58, 0x01, 0x01, 0x01, 0x00};

/* @p total bytes of a SELECT answer: 6F { 84 <aid>, A5 <filler> } and the status word @p sw. */
static size_t build_fci(uint8_t *b, size_t total, const uint8_t *aid9, uint16_t sw)
{
	const size_t payload = total - 2U;
	const size_t h6 = ((payload - 2U) > 127U) ? 3U : 2U;
	const size_t content = payload - h6;
	const size_t rest = content - 11U; /* after 84 09 <aid> */
	const size_t h5 = ((rest - 2U) > 127U) ? 3U : 2U;
	size_t i = 0U;

	put_tl(b, &i, 0x6FU, content);
	put_tl(b, &i, 0x84U, 9U);
	(void)memcpy(&b[i], aid9, 9U);
	i += 9U;
	put_tl(b, &i, 0xA5U, rest - h5);
	(void)memset(&b[i], 0x00, rest - h5);
	i += rest - h5;
	b[i++] = (uint8_t)(sw >> 8);
	b[i++] = (uint8_t)sw;
	zassert_equal(i, total);
	return i;
}

/* @p total bytes of an AUTH0 answer: the 86 field of al_auth0_rsp, a B2 field to fill, 90 00. */
static size_t build_auth0_rsp(uint8_t *b, size_t total)
{
	const size_t rest = total - 67U - 2U;
	size_t h = 2U;
	size_t i = 67U;

	if ((rest - 2U) > 127U) {
		h = ((rest - 3U) > 255U) ? 4U : 3U;
	}
	(void)memcpy(b, al_auth0_rsp, 67U);
	b[i++] = 0xB2U;
	if (h == 4U) {
		b[i++] = 0x82U;
		b[i++] = (uint8_t)((rest - 4U) >> 8);
	} else if (h == 3U) {
		b[i++] = 0x81U;
	} else {
		/* a one-byte length */
	}
	b[i++] = (uint8_t)(rest - h);
	(void)memset(&b[i], 0x01, rest - h);
	i += rest - h;
	b[i++] = 0x90U;
	b[i++] = 0x00U;
	zassert_equal(i, total);
	return i;
}

/* Fails if not: a SELECT answer with more proprietary TLVs (5C versions, 7F66 extended
 * length, B3; Table 10-2) and 90 00 is accepted and stored whole, and the transcript counts it.
 */
ZTEST(nfcs_apps, test_aliro_full_select_answer_is_accepted)
{
	static const uint8_t rich[] = {
		0x6F, 0x29, 0x84, 0x09, 0xA0, 0x00, 0x00, 0x09, 0x09, 0xAC, 0xCE, 0x55, 0x01,
		0xA5, 0x1C, 0x80, 0x02, 0x00, 0x00, 0x5C, 0x04, 0x01, 0x00, 0x00, 0x09,
		0x7F, 0x66, 0x08, 0x02, 0x02, 0x01, 0x00, 0x02, 0x02, 0x01, 0x00,
		0xB3, 0x05, 0x30, 0x03, 0x04, 0x01, 0x00, 0x90, 0x00};
	struct mimc_nfcs_io io = scripted_io();

	al_expected();
	STEP(0, rich);
	STEP(1, al_auth0_rsp);
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_equal(al_rd.select_len, sizeof(rich));
	zassert_mem_equal(al_rd.select_rsp, rich, sizeof(rich));
	zassert_equal(al_rd.transcript_len, sizeof(rich) + 135U + sizeof(al_auth0_rsp));
}

/* Fails if a SELECT answer other than "6F { 84 <expedited AID> ... } 90 00" is
 * accepted (fail closed): the old no-SW "00 00 || nonce" form, the pre-spec AID, the step-up AID,
 * no 84, an 84 of 8 bytes, a 6F length past the answer, a 6F with trailing bytes, an 84 length
 * past its template, a non-DER length, an FCI with an error status word, a bare 90 00. Each is
 * -ENODEV after one command, with nothing stored.
 */
ZTEST(nfcs_apps, test_aliro_hostile_select_answers_are_enodev)
{
	static const uint8_t old_form[] = {0x00, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
					   0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
	static const uint8_t no84[] = {0x6F, 0x06, 0xA5, 0x04, 0x80, 0x02, 0x00, 0x00, SW_OK};
	static const uint8_t short84[] = {0x6F, 0x0A, 0x84, 0x08, 0xA0, 0x00, 0x00, 0x09,
					  0x09, 0xAC, 0xCE, 0x55, SW_OK};
	static const uint8_t over[] = {0x6F, 0x20, 0x84, 0x09, 0xA0, 0x00, 0x00, 0x09,
				       0x09, 0xAC, 0xCE, 0x55, 0x01, SW_OK};
	static const uint8_t trail[] = {0x6F, 0x0B, 0x84, 0x09, 0xA0, 0x00, 0x00, 0x09, 0x09,
					0xAC, 0xCE, 0x55, 0x01, 0xEE, SW_OK};
	static const uint8_t len84_over[] = {0x6F, 0x04, 0x84, 0x7F, 0xA0, 0x00, SW_OK};
	static const uint8_t bad_len_form[] = {0x6F, 0x83, 0x00, 0x00, 0x0B, 0x84, 0x09, SW_OK};
	static const uint8_t bare[] = {SW_OK};
	static uint8_t built[3][40];
	struct {
		const uint8_t *b;
		size_t n;
	} cases[11];
	size_t k = 0U;

	(void)build_fci(built[0], 40U, aid_old, 0x9000U);
	(void)build_fci(built[1], 40U, aid_step, 0x9000U);
	(void)build_fci(built[2], 40U, aid_exp, 0x6A82U);
	cases[k].b = old_form, cases[k++].n = sizeof(old_form);
	cases[k].b = built[0], cases[k++].n = 40U;
	cases[k].b = built[1], cases[k++].n = 40U;
	cases[k].b = no84, cases[k++].n = sizeof(no84);
	cases[k].b = short84, cases[k++].n = sizeof(short84);
	cases[k].b = over, cases[k++].n = sizeof(over);
	cases[k].b = trail, cases[k++].n = sizeof(trail);
	cases[k].b = len84_over, cases[k++].n = sizeof(len84_over);
	cases[k].b = bad_len_form, cases[k++].n = sizeof(bad_len_form);
	cases[k].b = built[2], cases[k++].n = 40U;
	cases[k].b = bare, cases[k++].n = sizeof(bare);
	zassert_equal(k, ARRAY_SIZE(cases));
	for (size_t i = 0U; i < k; i++) {
		struct mimc_nfcs_io io = scripted_io();

		al_expected();
		script.step[0] = (struct sstep){.rsp = cases[i].b, .len = cases[i].n};
		STEP(1, al_auth0_rsp);
		al_clear_read();
		zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), -ENODEV, "case %u",
			      (unsigned int)i);
		zassert_equal(script.calls, 1U, "case %u: AUTH0 sent", (unsigned int)i);
		zassert_equal(al_rd.select_len, 0U, "case %u", (unsigned int)i);
		zassert_equal(al_rd.transcript_len, 0U, "case %u", (unsigned int)i);
	}
}

/* Fails if a malformed AUTH0 answer is accepted: a truncated 86 (86 41 with 10
 * bytes), 86 in the non-DER long form 81 41, a compressed point (03), 86 of 33 bytes, another tag
 * first (87), an empty body, a truncated TLV after 86, the old no-SW "00 00 || nonce || key" form.
 * Each is -EBADMSG (-EACCES for a status word that is not 90 00) with the SELECT kept and no AUTH0
 * stored.
 */
ZTEST(nfcs_apps, test_aliro_malformed_auth0_answers_are_refused)
{
	static const int want[] = {-EBADMSG, -EBADMSG, -EBADMSG, -EBADMSG,
				   -EBADMSG, -EBADMSG, -EBADMSG, -EACCES};
	static uint8_t c[100];

	for (size_t i = 0U; i < ARRAY_SIZE(want); i++) {
		struct mimc_nfcs_io io = scripted_io();
		size_t n = 0U;

		al_expected();
		(void)memset(c, 0, sizeof(c));
		switch (i) {
		case 0U: /* 86 41 04 and 10 bytes in all */
			c[0] = 0x86U;
			c[1] = 0x41U;
			c[2] = 0x04U;
			(void)memcpy(&c[3], &al_auth0_rsp[3], 7U);
			n = 10U;
			break;
		case 1U: /* non-DER long form 81 41 */
			c[0] = 0x86U;
			c[1] = 0x81U;
			c[2] = 0x41U;
			(void)memcpy(&c[3], &al_auth0_rsp[2], 65U);
			n = 68U;
			break;
		case 2U: /* compressed marker */
			(void)memcpy(c, al_auth0_rsp, 67U);
			c[2] = 0x03U;
			n = 67U;
			break;
		case 3U: /* a 33 B point */
			c[0] = 0x86U;
			c[1] = 0x21U;
			(void)memcpy(&c[2], &al_auth0_rsp[2], 33U);
			n = 35U;
			break;
		case 4U: /* 87 first */
			(void)memcpy(c, al_auth0_rsp, 67U);
			c[0] = 0x87U;
			n = 67U;
			break;
		case 5U: /* empty body */
			break;
		case 6U: /* B2 05 and 2 bytes */
			(void)memcpy(c, al_auth0_rsp, 67U);
			c[67] = 0xB2U;
			c[68] = 0x05U;
			c[69] = 0x01U;
			c[70] = 0x02U;
			n = 71U;
			break;
		default: /* the old form, no SW: it ends DD DD */
			c[0] = 0x00U;
			c[1] = 0x00U;
			(void)memset(&c[2], 0xDD, 81U);
			n = 83U;
			break;
		}
		if (i != 7U) {
			c[n++] = 0x90U;
			c[n++] = 0x00U;
		}
		STEP(0, al_select_rsp);
		script.step[1] = (struct sstep){.rsp = c, .len = n};
		al_clear_read();
		zassert_equal(aliro_nfcs_read(&io, &al_n, &al_rd), want[i], "case %u",
			      (unsigned int)i);
		zassert_equal(script.calls, 2U, "case %u", (unsigned int)i);
		zassert_equal(al_rd.auth0_rsp_len, 0U, "case %u", (unsigned int)i);
		zassert_equal(al_rd.transcript_len, sizeof(al_select_rsp), "case %u",
			      (unsigned int)i);
	}
}

/* Fails if not: unknown DER-TLVs are accepted and not interpreted (section 1.4.3): 86
 * followed by a B2 vendor extension (Table 8-5) and an unknown tag is stored whole.
 */
ZTEST(nfcs_apps, test_aliro_vendor_and_unknown_tlvs_are_accepted)
{
	static uint8_t c[67 + 12 + 5 + 2];
	struct mimc_nfcs_io io = scripted_io();
	size_t i = 67U;

	al_expected();
	(void)memcpy(c, al_auth0_rsp, 67U);
	c[i++] = 0xB2U; /* a vendor extension of 10 bytes */
	c[i++] = 10U;
	(void)memset(&c[i], 0x01, 10U);
	i += 10U;
	c[i++] = 0x53U; /* an unknown one-byte tag */
	c[i++] = 3U;
	(void)memset(&c[i], 0x70, 3U);
	i += 3U;
	c[i++] = 0x90U;
	c[i++] = 0x00U;
	zassert_equal(i, sizeof(c));
	STEP(0, al_select_rsp);
	STEP(1, c);
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_equal(al_rd.auth0_rsp_len, sizeof(c));
	zassert_mem_equal(al_rd.auth0_rsp, c, sizeof(c));
}

/* Fails if not: a 200-byte SELECT answer, the 135-byte AUTH0 and a 257-byte AUTH0
 * answer (592 bytes in all) give a transcript of TRANSCRIPT_MAX with the rest dropped, and the
 * stored answers keep their first MAX - 2 bytes plus the 90 00 status word (a replayable R-APDU).
 */
ZTEST(nfcs_apps, test_aliro_transcript_is_cut_at_its_cap)
{
	static uint8_t sel[200];
	static uint8_t rsp[257];
	const size_t tmax = CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX;
	struct mimc_nfcs_io io = scripted_io();

	if ((tmax > 590U) || (CONFIG_MIMC_ISO14443_4A_APDU_MAX < 257)) {
		ztest_test_skip();
	}
	al_expected();
	(void)build_fci(sel, sizeof(sel), aid_exp, 0x9000U);
	(void)build_auth0_rsp(rsp, sizeof(rsp));
	script.step[0] = (struct sstep){.rsp = sel, .len = sizeof(sel)};
	script.step[1] = (struct sstep){.rsp = rsp, .len = sizeof(rsp)};
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_equal(al_rd.transcript_len, tmax);
	zassert_mem_equal(al_rd.transcript, sel, sizeof(sel));
	zassert_mem_equal(&al_rd.transcript[335], rsp, tmax - 335U);
	zassert_equal(al_rd.select_len, ALIRO_FCI_MAX);
	zassert_mem_equal(al_rd.select_rsp, sel, ALIRO_FCI_MAX - 2U);
	zassert_equal(al_rd.select_rsp[ALIRO_FCI_MAX - 2U], 0x90U);
	zassert_equal(al_rd.select_rsp[ALIRO_FCI_MAX - 1U], 0x00U);
	zassert_equal(al_rd.auth0_rsp_len, ALIRO_AUTH0_MAX);
	zassert_mem_equal(al_rd.auth0_rsp, rsp, ALIRO_AUTH0_MAX - 2U);
	zassert_equal(al_rd.auth0_rsp[ALIRO_AUTH0_MAX - 2U], 0x90U);
	zassert_equal(al_rd.auth0_rsp[ALIRO_AUTH0_MAX - 1U], 0x00U);
}

/* Variant apdu_1024. Fails if not: a 600-byte AUTH0 answer (86, a 527-byte B2, 90 00)
 * gives a transcript of TRANSCRIPT_MAX, an auth0_rsp of its first ALIRO_AUTH0_MAX - 2 bytes plus
 * 90 00, and a successful read.
 */
ZTEST(nfcs_apps, test_aliro_600_byte_auth0_answer_is_cut)
{
	static uint8_t rsp[600];
	struct mimc_nfcs_io io = scripted_io();

	if (CONFIG_MIMC_ISO14443_4A_APDU_MAX < 602) {
		ztest_test_skip(); /* mimc.nfcs_apps.apdu_1024 */
	}
	al_expected();
	(void)build_auth0_rsp(rsp, sizeof(rsp));
	STEP(0, al_select_rsp);
	STEP(1, rsp);
	al_clear_read();
	zassert_ok(aliro_nfcs_read(&io, &al_n, &al_rd));
	zassert_equal(al_rd.transcript_len, CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX);
	zassert_equal(al_rd.auth0_rsp_len, ALIRO_AUTH0_MAX);
	zassert_mem_equal(al_rd.auth0_rsp, rsp, ALIRO_AUTH0_MAX - 2U);
	zassert_equal(al_rd.auth0_rsp[ALIRO_AUTH0_MAX - 2U], 0x90U);
	zassert_mem_equal(&al_rd.transcript[sizeof(al_select_rsp) + 135U], rsp,
			  CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX - sizeof(al_select_rsp) - 135U);
}

/* Fails if not: the probe says Aliro for a 250-byte FCI and not Aliro for the old
 * no-SW form and the pre-spec AID (the fixture's FCI and 6A 82 are in test_aliro_detect_on_the_chip
 * and the scripted cases).
 */
ZTEST(nfcs_apps, test_aliro_detect_of_a_long_fci_and_the_old_forms)
{
	static const uint8_t old_form[] = {0x00, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
					   0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
	static uint8_t sel[250];
	struct mimc_nfcs_io io = scripted_io();

	(void)build_fci(sel, sizeof(sel), aid_exp, 0x9000U);
	script.step[0] = (struct sstep){.rsp = sel, .len = sizeof(sel)};
	zassert_equal(aliro_nfcs_detect(&io), 1, "250 B FCI");
	zassert_equal(script.calls, 1U);

	io = scripted_io();
	STEP(0, old_form);
	zassert_equal(aliro_nfcs_detect(&io), 0, "old form");

	io = scripted_io();
	(void)build_fci(sel, 40U, aid_old, 0x9000U);
	script.step[0] = (struct sstep){.rsp = sel, .len = 40U};
	zassert_equal(aliro_nfcs_detect(&io), 0, "pre-spec AID");
}

ZTEST_SUITE(nfcs_apps, NULL, NULL, NULL, NULL, NULL);
