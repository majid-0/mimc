/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The page write of mf_ultralight_nfcs.c (mimc_nfcs_write()) against a card that is scripted
 * below the stack's tag layer: every command of the write goes through mimc_nfcs_io.xchg to
 * one of two cards. The first is mimc's Ultralight listener as the logic of the card (the 3A
 * filter's capture seam, as test_card.c), wrapped as the stack's exchange is: after a NAK the
 * card is idle, and only a READ or a WRITE gets it activated again (rw.h); any other command on
 * an idle card is silent (-ETIMEDOUT). The second is an Ultralight AES card scripted from
 * MF0AES(H)20 Table 17, since the listener answers no AES handshake. Every frame sent is
 * logged, so a case can check the order of the writes.
 *
 * The write takes a whole file (page 4 to the last user page of the type): a range of pages is
 * not a public interface.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>

#include "fixtures.h"
#include "kat.h"
#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"

#define LOG_MAX    512U
#define FIRST_USER 4U
#define NO_PAGE    (-1)
#define PWD_PAGE_OF_CARD 229U /* the password page of an NTAG216 */

/* ---- the frame log ---- */

static struct {
	uint8_t cmd;
	uint8_t page;
	uint8_t data[MF_UL_PAGE_SIZE];
} flog[LOG_MAX];
static uint32_t flog_n;

static void log_tx(const struct nfcs_xfer *x)
{
	if (flog_n < LOG_MAX) {
		flog[flog_n].cmd = x->tx[0];
		flog[flog_n].page = (x->tx_len > 1U) ? x->tx[1] : 0U;
		(void)memset(flog[flog_n].data, 0, MF_UL_PAGE_SIZE);
		if ((x->tx[0] == MF_UL_CMD_WRITE) && (x->tx_len == (2U + MF_UL_PAGE_SIZE))) {
			(void)memcpy(flog[flog_n].data, &x->tx[2], MF_UL_PAGE_SIZE);
		}
	}
	flog_n++;
}

static uint32_t frames_with(uint8_t cmd)
{
	uint32_t n = 0U;

	for (uint32_t i = 0U; (i < flog_n) && (i < LOG_MAX); i++) {
		if (flog[i].cmd == cmd) {
			n++;
		}
	}
	return n;
}

/* ---- the card of the listener ---- */

static struct mf_ultralight_listener ul;
static struct mf_ultralight_data card;
static struct mimc_emul_params params;
MIMC_BUF_DEFINE(frame, CONFIG_MIMC_MAX_FRAME);
MIMC_BUF_DEFINE(capbuf, CONFIG_MIMC_ISO14443_3A_BUF_SIZE);

/* What the scripted card does to a WRITE; NO_PAGE: nothing. */
static struct {
	int nak_page;   /* a WRITE of this page is NAKed, the card goes idle */
	int alter_page; /* after the ACK of this page its first byte is flipped */
	int tear_page;  /* this page lands, its ACK is lost and the card is gone */
	bool gone;
	bool nak_once;  /* the NAK of nak_page happens once, the authentication is lost with it */
	bool wake_on_pwd; /* an idle card is woken by PWD_AUTH too (a reader that authenticates again) */
	bool change_pwd;  /* the NAK also changes the card's password (the reader's is stale) */
} knob;

static void knobs_clear(void)
{
	knob.nak_page = NO_PAGE;
	knob.alter_page = NO_PAGE;
	knob.tear_page = NO_PAGE;
	knob.gone = false;
	knob.nak_once = false;
	knob.wake_on_pwd = false;
	knob.change_pwd = false;
}

static enum mimc_step ul_step(enum mimc_emul_event_type type, const struct mimc_buf *rx)
{
	const struct mimc_emul_event ev = {.type = type, .rx = rx};

	mimc_buf_reset(&capbuf);
	return mf_ultralight_listener_step(&ul, &ev);
}

static void answer_bits(struct nfcs_xfer *x, const uint8_t *data, uint16_t bits)
{
	const size_t n = (size_t)(bits + 7U) / 8U;

	zassert_true(n <= x->rx_cap, "%zu of %zu", n, x->rx_cap);
	(void)memcpy(x->rx, data, n);
	x->rx_len = n;
	x->rx_last_bits = (uint8_t)(bits % 8U);
}

static int card_xchg(void *ctx, struct nfcs_xfer *x)
{
	const uint8_t cmd = x->tx[0];
	const bool write = (cmd == MF_UL_CMD_WRITE) && (x->tx_len == (2U + MF_UL_PAGE_SIZE));
	const uint8_t page = (x->tx_len > 1U) ? x->tx[1] : 0U;
	static const uint8_t nak[1] = {MF_UL_NAK};
	int ret = 0;

	ARG_UNUSED(ctx);
	log_tx(x);
	if (knob.gone) {
		return -ETIMEDOUT;
	}
	if (ul.state != MF_UL_LISTENER_ACTIVE) {
		if ((cmd != MF_UL_CMD_READ) && (cmd != MF_UL_CMD_WRITE) &&
		    !(knob.wake_on_pwd && (cmd == MF_UL_CMD_PWD_AUTH))) {
			return -ETIMEDOUT;
		}
		(void)ul_step(MIMC_EMUL_EV_ACTIVATED, NULL);
	}
	if (write && ((int)page == knob.nak_page)) {
		ul.state = MF_UL_LISTENER_IDLE;
		if (knob.nak_once) {
			knob.nak_page = NO_PAGE;
		}
		if (knob.change_pwd) {
			card.page[PWD_PAGE_OF_CARD][0] ^= 0xFFU;
		}
		answer_bits(x, nak, 4U);
		return 0;
	}
	zassert_ok(mimc_buf_set(&frame, x->tx, x->tx_len));
	(void)ul_step(MIMC_EMUL_EV_RX, &frame);
	if (mimc_buf_size_bits(&capbuf) == 0U) {
		ret = -ETIMEDOUT; /* silent: an unknown command, or a card gone idle */
	} else if (write && ((int)page == knob.tear_page)) {
		knob.gone = true;
		ret = -ETIMEDOUT;
	} else {
		answer_bits(x, mimc_buf_cdata(&capbuf), mimc_buf_size_bits(&capbuf));
		if (write && ((int)page == knob.alter_page)) {
			card.page[page][0] ^= 0xFFU;
		}
	}
	return ret;
}

/* ---- the write ---- */

static struct mimc_card src_card;
static struct mimc_protocol_write_view view;
static struct nfcs_target tgt;
static struct mimc_l3_poll_creds creds;

static struct mf_ultralight_data *src(void)
{
	return &src_card.data.mf_ultralight;
}

/* The target the card answers as: its own UID. */
static void target_of(const struct mf_ultralight_data *d)
{
	(void)memset(&tgt, 0, sizeof(tgt));
	tgt.tech = NFCS_TECH_A;
	tgt.protocol = NFCS_PROTO_T2T;
	tgt.id_len = d->iso14443_3a.uid_len;
	(void)memcpy(tgt.id, d->iso14443_3a.uid, tgt.id_len);
}

/* Write src_card with the password @p pwd (NULL: none) and the AES key @p aes (NULL: none), the
 * frame log cleared.
 */
static int write_run(const struct mimc_nfcs_io *io, const uint8_t *pwd, const uint8_t *aes)
{
	const struct mimc_auth auth = {.ul_pwd = pwd, .ul_aes_key = aes};
	int ret;

	flog_n = 0U;
	(void)memset(&view, 0, sizeof(view));
	mimc_protocol_creds_copy(&creds, ((pwd != NULL) || (aes != NULL)) ? &auth : NULL);
	ret = mimc_nfcs_write(io, &tgt, &src_card, &view, &creds);
	mimc_protocol_creds_wipe(&creds);
	return ret;
}

/* Begin the listener on `card` and write src_card to it. */
static int card_write(const uint8_t *pwd)
{
	const struct mimc_nfcs_io io = {.xchg = card_xchg, .max_xfer = 64U};

	zassert_ok(mf_ultralight_listener_begin(&ul, &card, MIMC_LEVEL_FRAME, &params));
	ul.iso.capture = &capbuf;
	target_of(&card);
	return write_run(&io, pwd, NULL);
}

/* Begin the listener on `card` and write pages @p first to @p last of src_card to it (private to
 * mimc/src: no public function or session has a range).
 */
static int card_write_range(const uint8_t *pwd, uint16_t first, uint16_t last)
{
	const struct mimc_nfcs_io io = {.xchg = card_xchg, .max_xfer = 64U};
	const struct mimc_auth auth = {.ul_pwd = pwd};
	int ret;

	zassert_ok(mf_ultralight_listener_begin(&ul, &card, MIMC_LEVEL_FRAME, &params));
	ul.iso.capture = &capbuf;
	target_of(&card);
	flog_n = 0U;
	(void)memset(&view, 0, sizeof(view));
	mimc_protocol_creds_copy(&creds, (pwd != NULL) ? &auth : NULL);
	ret = mf_ultralight_nfcs_write_range(&io, &tgt, &src_card, &view, &creds, first, last);
	mimc_protocol_creds_wipe(&creds);
	return ret;
}

/* The page pattern of a file. */
static void fill_pattern(struct mf_ultralight_data *d, uint16_t first, uint16_t last)
{
	for (uint16_t p = first; p <= last; p++) {
		d->page[p][0] = (uint8_t)(p | 0x80U);
		d->page[p][1] = (uint8_t)(p + 1U);
		d->page[p][2] = 0x55U;
		d->page[p][3] = 0xAAU;
	}
}

/* The card is fixture @p id with no lock bit and blank user pages 4..@p last; the file is the
 * same card with a pattern in them (its page 4 starts with the NDEF TLV when @p ndef).
 */
static void load(enum fixture_id id, uint16_t last, bool ndef)
{
	struct mf_ultralight_data *d = src();
	int cfg;

	knobs_clear();
	mimc_card_reset(&src_card);
	src_card.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	zassert_ok(fixture_load(id, d));
	cfg = mf_ultralight_config_page(d->type);
	d->page[2][2] = 0U; /* static lock bytes */
	d->page[2][3] = 0U;
	if ((mf_ultralight_features(d->type) & MF_UL_F_DYNAMIC_LOCK) != 0U) {
		(void)memset(d->page[cfg - 1], 0, 2U); /* dynamic lock bytes */
	}
	card = *d;
	fill_pattern(d, FIRST_USER, last);
	if (ndef) {
		(void)memcpy(d->page[FIRST_USER], "\x03\x05\xD1\x01", MF_UL_PAGE_SIZE);
	}
	for (uint16_t p = FIRST_USER; p <= last; p++) {
		(void)memset(card.page[p], 0, MF_UL_PAGE_SIZE);
	}
}

/* Pages 4..@p last of the card are the file's. */
static void expect_card_equals_file(uint16_t last)
{
	for (uint16_t p = FIRST_USER; p <= last; p++) {
		zassert_mem_equal(card.page[p], src()->page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* The WRITE frames of the log, in order. */
static uint32_t writes_of_log(uint32_t *idx, uint32_t max)
{
	uint32_t n = 0U;

	for (uint32_t i = 0U; (i < flog_n) && (i < LOG_MAX) && (n < max); i++) {
		if (flog[i].cmd == MF_UL_CMD_WRITE) {
			idx[n++] = i;
		}
	}
	return n;
}

#define NTAG216_LAST 225U
#define PWD_PAGE     229U

static uint32_t w_idx[256];

/* ---- what is refused before a page is written ---- */

/* Fails if a card of another UID that holds data in the range is written, if the page that
 * holds it is not named, or any frame follows the READ that showed it: the type probe, READ of the
 * configuration page (227), READ 4 and READ 8 (page 9 is the first that holds data), the last
 * frame the READ that showed it, no PWD_AUTH and no WRITE. (The listener starts idle, so the type
 * probe is five frames.)
 */
ZTEST(nfcs_ultralight_write, test_other_uid_is_refused)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	card.iso14443_3a.uid[card.iso14443_3a.uid_len - 1U] ^= 0xFFU;
	card.page[9][1] = 0x42U; /* data in the range */
	ret = card_write(NULL);
	zassert_equal(ret, -EPERM, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_UID_MISMATCH, "%u", view.reason);
	zassert_equal(view.detail, 9U, "the page that holds data: %u", view.detail);
	zassert_equal(frames_with(MF_UL_CMD_WRITE), 0U);
	zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 0U);
	zassert_true(flog_n >= 3U, "frames %u", flog_n);
	zassert_equal(flog[flog_n - 1U].cmd, MF_UL_CMD_READ);
	zassert_equal(flog[flog_n - 1U].page, 8U, "the last frame is READ %u", flog[flog_n - 1U].page);
	zassert_equal(flog[flog_n - 2U].page, 4U);
	zassert_equal(flog[flog_n - 3U].page, 227U, "the configuration page is read first");
	zassert_equal(card.page[9][1], 0x42U);
}

/* A card of another UID: the last UID byte flipped. */
static void other_uid(void)
{
	card.iso14443_3a.uid[card.iso14443_3a.uid_len - 1U] ^= 0xFFU;
}

/* The pages written to a card of another UID are written only after every page of the range was
 * read: the READ of the configuration page (227), the 56 READs of pages 4, 8 .. 224, then the first
 * WRITE.
 */
static void expect_checked_before_the_first_write(void)
{
	uint32_t first_write = 0U;

	for (uint32_t i = 0U; (i < flog_n) && (i < LOG_MAX); i++) {
		if (flog[i].cmd == MF_UL_CMD_WRITE) {
			first_write = i;
			break;
		}
	}
	zassert_true(first_write > 56U, "the first WRITE is frame %u", first_write);
	zassert_equal(flog[first_write - 1U].page, 224U);
	zassert_equal(flog[first_write - 56U].page, FIRST_USER);
	zassert_equal(flog[first_write - 57U].page, 227U, "the configuration page");
	for (uint32_t i = first_write - 56U; i < first_write; i++) {
		zassert_equal(flog[i].cmd, MF_UL_CMD_READ, "frame %u", i);
	}
}

/* Fails if a blank card of another UID is refused (apps/nfc_shell test_write_blank_other_uid_ok):
 * the file lands, verified, and no WRITE goes out before every page was read.
 */
ZTEST(nfcs_ultralight_write, test_a_blank_card_of_another_uid_is_written)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	other_uid();
	ret = card_write(NULL);
	zassert_ok(ret, "%d", ret);
	zassert_true(view.verified);
	expect_card_equals_file(NTAG216_LAST);
	expect_checked_before_the_first_write();
}

/* Fails if the empty NDEF TLV that a factory NTAG holds in page 4 counts as data. */
ZTEST(nfcs_ultralight_write, test_the_empty_ndef_tlv_in_page_4_is_not_data)
{
	static const uint8_t empty_ndef[MF_UL_PAGE_SIZE] = {0x03U, 0x00U, 0xFEU, 0x00U};
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	other_uid();
	(void)memcpy(card.page[FIRST_USER], empty_ndef, MF_UL_PAGE_SIZE);
	ret = card_write(NULL);
	zassert_ok(ret, "%d", ret);
	zassert_true(view.verified);
	expect_card_equals_file(NTAG216_LAST);
}

/* Fails if a rerun after a torn write (pages 4..30 already the file's, the rest blank) is
 * refused.
 */
ZTEST(nfcs_ultralight_write, test_pages_that_equal_the_file_are_not_data)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	other_uid();
	for (uint16_t p = FIRST_USER; p <= 30U; p++) {
		(void)memcpy(card.page[p], src()->page[p], MF_UL_PAGE_SIZE);
	}
	ret = card_write(NULL);
	zassert_ok(ret, "%d", ret);
	zassert_true(view.verified);
	expect_card_equals_file(NTAG216_LAST);
}

/* Fails if a card of another type is written, or card_type is not what its GET_VERSION gives.
 */
ZTEST(nfcs_ultralight_write, test_type_mismatch_reports_card_type)
{
	struct mf_ultralight_data other;
	int ret;

	/* an NTAG215 file on an NTAG213 */
	load(FX_NTAG215, 129U, false);
	zassert_ok(fixture_load(FX_NTAG213_LOCKED, &other));
	card = other;
	ret = card_write(NULL);
	zassert_equal(ret, -ENODEV, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_TYPE_MISMATCH, "%u", view.reason);
	zassert_equal(view.card_type, MF_UL_TYPE_NTAG213, "%u", view.card_type);
	zassert_equal(frames_with(MF_UL_CMD_WRITE), 0U);

	/* an NTAG213 file on an NTAG213F (the F variant has its own type) */
	load(FX_NTAG213_LOCKED, 39U, false);
	card.version[MF_UL_VER_PROD_SUBTYPE] = 0x04U;
	ret = card_write(NULL);
	zassert_equal(ret, -ENODEV, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_TYPE_MISMATCH, "%u", view.reason);
	zassert_equal(view.card_type, MF_UL_TYPE_NTAG213F, "%u", view.card_type);

	/* an NTAG216 file on a card that says NTAG215 */
	load(FX_NTAG216, NTAG216_LAST, false);
	card.version[MF_UL_VER_STORAGE] = 0x11U;
	ret = card_write(NULL);
	zassert_equal(ret, -ENODEV, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_TYPE_MISMATCH, "%u", view.reason);
	zassert_equal(view.card_type, MF_UL_TYPE_NTAG215, "%u", view.card_type);
	zassert_equal(frames_with(MF_UL_CMD_WRITE), 0U);
}

/* Fails if a file that was not read whole reaches the card. */
ZTEST(nfcs_ultralight_write, test_partial_file_is_refused_with_no_frame)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	src()->pages_read = NTAG216_LAST; /* the last page of the range is missing */
	ret = card_write(NULL);
	zassert_equal(ret, -ENODATA, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_PARTIAL_FILE, "%u", view.reason);
	zassert_equal(view.detail, NTAG216_LAST, "%u", view.detail);
	zassert_equal(flog_n, 0U, "a frame reached the card");
}

/* Fails if a type without a write range is accepted, or any frame is sent. */
ZTEST(nfcs_ultralight_write, test_types_without_a_write_range_are_unsupported)
{
	static const uint8_t types[] = {
		MF_UL_TYPE_ULC,        MF_UL_TYPE_NTAG203,    MF_UL_TYPE_NTAG210,
		MF_UL_TYPE_NTAG212,    MF_UL_TYPE_NTAG213F,   MF_UL_TYPE_NTAG215F,
		MF_UL_TYPE_NTAG216F,   MF_UL_TYPE_NANO,       MF_UL_TYPE_NTAG_I2C_1K,
		MF_UL_TYPE_NTAG_I2C_PLUS_1K,
	};

	for (size_t i = 0U; i < ARRAY_SIZE(types); i++) {
		int ret;

		load(FX_NTAG216, NTAG216_LAST, false);
		src()->type = types[i];
		ret = card_write(NULL);
		zassert_equal(ret, -ENOTSUP, "type %u: %d", types[i], ret);
		zassert_equal(view.reason, MIMC_WRITE_R_UNSUPPORTED, "type %u", types[i]);
		zassert_equal(flog_n, 0U, "type %u: a frame reached the card", types[i]);
	}
}

/* Fails if a NAK on CFG0 (a read protected below the configuration page) is not protected: no
 * password is PASSWORD_NEEDED with no PWD_AUTH, with it one PWD_AUTH and the write goes
 * through.
 */
ZTEST(nfcs_ultralight_write, test_cfg0_nak_counts_as_protected)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF};
	const int cfg = mf_ultralight_config_page(MF_UL_TYPE_NTAG216);
	int ret;

	for (int pass = 0; pass < 2; pass++) {
		load(FX_NTAG216, NTAG216_LAST, false);
		/* AUTH0 227: the range 4..225 is free to write, but a READ of CFG0 and above needs PWD_AUTH */
		card.page[cfg][MF_UL_CFG0_AUTH0] = (uint8_t)cfg;
		card.page[cfg + 1][0] = MF_UL_ACCESS_PROT;
		(void)memcpy(card.page[PWD_PAGE], pwd, sizeof(pwd));
		if (pass == 0) {
			ret = card_write(NULL);
			zassert_equal(ret, -EACCES, "%d", ret);
			zassert_equal(view.reason, MIMC_WRITE_R_PASSWORD_NEEDED, "%u", view.reason);
			zassert_equal(view.detail, 0U, "%u", view.detail);
			zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 0U);
			zassert_equal(frames_with(MF_UL_CMD_WRITE), 0U);
		} else {
			ret = card_write(pwd);
			zassert_ok(ret, "%d", ret);
			zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 1U);
			zassert_true(view.verified);
			expect_card_equals_file(NTAG216_LAST);
		}
	}
}

/* A card protected from page 4 whose authentication lapses at a NAK of page 8 (the card goes idle):
 * the writer authenticates again and the write goes on: two PWD_AUTH frames and the whole file on
 * the card.
 */
ZTEST(nfcs_ultralight_write, test_a_lapsed_authentication_is_made_again_and_the_write_completes)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF};
	const int cfg = mf_ultralight_config_page(MF_UL_TYPE_NTAG216);
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	card.page[cfg][MF_UL_CFG0_AUTH0] = FIRST_USER; /* every user page needs the password */
	(void)memcpy(card.page[PWD_PAGE], pwd, sizeof(pwd));
	knob.nak_page = 8;
	knob.nak_once = true;
	knob.wake_on_pwd = true;
	ret = card_write(pwd);
	zassert_ok(ret, "%d", ret);
	zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 2U, "PWD_AUTH sent %u times",
		      frames_with(MF_UL_CMD_PWD_AUTH));
	zassert_true(view.verified);
	expect_card_equals_file(NTAG216_LAST);
}

/* The same with the password changed under the writer: the second authentication is refused, the
 * write ends -EACCES, and no page after the one that was refused is written.
 */
ZTEST(nfcs_ultralight_write, test_a_refused_second_authentication_ends_the_write)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0xDE, 0xAD, 0xBE, 0xEF};
	const int cfg = mf_ultralight_config_page(MF_UL_TYPE_NTAG216);
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	card.page[cfg][MF_UL_CFG0_AUTH0] = FIRST_USER;
	(void)memcpy(card.page[PWD_PAGE], pwd, sizeof(pwd));
	knob.nak_page = 8;
	knob.nak_once = true;
	knob.wake_on_pwd = true;
	knob.change_pwd = true;
	ret = card_write(pwd);
	zassert_equal(ret, -EACCES, "%d", ret);
	zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 2U, "PWD_AUTH sent %u times",
		      frames_with(MF_UL_CMD_PWD_AUTH));
	zassert_false(view.verified);
	for (uint16_t p = 9U; p <= 20U; p++) {
		zassert_true(memcmp(card.page[p], src()->page[p], MF_UL_PAGE_SIZE) != 0,
			     "page %u was written without an authentication", p);
	}
}

/* Fails if a card with a dynamic lock bit set is written as if free: the stack path sends the
 * WRITE and the card NAKs the first locked page, which is LOCKED at that page, the pages before
 * it written, the locked one unchanged. There is no pre-check of the lock page (226), so pages
 * before the locked one are written.
 */
ZTEST(nfcs_ultralight_write, test_dynamic_lock_page_is_refused_by_the_card)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	card.page[226][1] = 0x01U; /* a dynamic lock bit */
	ret = card_write(NULL);
	zassert_equal(ret, -EACCES, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_LOCKED, "%u", view.reason);
	zassert_true(view.at >= (int32_t)FIRST_USER, "at %d", view.at);
	zassert_true(view.at <= (int32_t)NTAG216_LAST, "at %d", view.at);
	zassert_mem_equal(card.page[view.at], "\0\0\0\0", MF_UL_PAGE_SIZE, "the locked page");
	for (uint16_t p = FIRST_USER; p < (uint16_t)view.at; p++) {
		zassert_mem_equal(card.page[p], src()->page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
	zassert_false(view.verified);
}

/* ---- the order of the pages ---- */

/* Fails if a file whose page 4 starts with the NDEF TLV is not written as 03 00 FE 00 first,
 * pages 5..end, then its own page 4 last (a torn write must read as an empty NDEF), or the
 * report does not say so: `done` counts the header's second write, so it is 222.
 */
ZTEST(nfcs_ultralight_write, test_ndef_header_is_cleared_first_and_written_last)
{
	static const uint8_t cleared[MF_UL_PAGE_SIZE] = {0x03U, 0x00U, 0xFEU, 0x00U};
	uint32_t n;
	int ret;

	load(FX_NTAG216, NTAG216_LAST, true);
	ret = card_write(NULL);
	zassert_ok(ret, "%d", ret);
	n = writes_of_log(w_idx, ARRAY_SIZE(w_idx));
	zassert_equal(n, 223U, "A2 frames %u", n);
	zassert_equal(flog[w_idx[0]].page, 4U);
	zassert_mem_equal(flog[w_idx[0]].data, cleared, MF_UL_PAGE_SIZE);
	for (uint32_t i = 1U; i <= 221U; i++) {
		zassert_equal(flog[w_idx[i]].page, (uint8_t)(4U + i), "write %u", i);
		zassert_mem_equal(flog[w_idx[i]].data, src()->page[4U + i], MF_UL_PAGE_SIZE,
				  "page %u", 4U + i);
	}
	zassert_equal(flog[w_idx[222]].page, 4U);
	zassert_mem_equal(flog[w_idx[222]].data, src()->page[4], MF_UL_PAGE_SIZE);
	zassert_equal(view.done, 222U, "%u", view.done);
	zassert_false(view.header_cleared);
	zassert_equal(view.reason, MIMC_WRITE_R_NONE);
	zassert_true(view.verified);
	expect_card_equals_file(NTAG216_LAST);
}

/* Fails if a file without an NDEF TLV in page 4 is not written 4..end in order with no header
 * step.
 */
ZTEST(nfcs_ultralight_write, test_page4_without_an_ndef_tlv_is_written_in_order)
{
	uint32_t n;
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	ret = card_write(NULL);
	zassert_ok(ret, "%d", ret);
	n = writes_of_log(w_idx, ARRAY_SIZE(w_idx));
	zassert_equal(n, 222U, "A2 frames %u", n);
	for (uint32_t i = 0U; i < n; i++) {
		zassert_equal(flog[w_idx[i]].page, (uint8_t)(4U + i), "write %u", i);
	}
	zassert_equal(view.done, 222U);
	zassert_false(view.header_cleared);
	expect_card_equals_file(NTAG216_LAST);
}

/* Fails if the range is not read back after the last WRITE, four pages a READ from page 4, with
 * the last READ from the last page minus 3 so that no READ reaches past the range (the pages
 * after it, the lock and configuration pages, may be unreadable to this reader), and nothing is
 * written once the read-back has begun.
 */
ZTEST(nfcs_ultralight_write, test_the_range_is_read_back_after_the_last_write)
{
	uint32_t last_write = 0U;
	uint32_t next = FIRST_USER;
	uint32_t page = 0U;
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	ret = card_write(NULL);
	zassert_ok(ret, "%d", ret);
	for (uint32_t i = 0U; (i < flog_n) && (i < LOG_MAX); i++) {
		if (flog[i].cmd == MF_UL_CMD_WRITE) {
			last_write = i;
		}
	}
	zassert_true((last_write + 1U) < flog_n, "no read-back after the last WRITE");
	for (uint32_t i = last_write + 1U; (i < flog_n) && (i < LOG_MAX); i++) {
		page = MIN(next, NTAG216_LAST - 3U);
		zassert_equal(flog[i].cmd, MF_UL_CMD_READ, "frame %u after the last WRITE", i);
		zassert_equal(flog[i].page, (uint8_t)page, "READ %u starts at page %u", i, page);
		next = page + 4U;
	}
	zassert_equal(page, NTAG216_LAST - 3U, "the last READ starts at page %u", page);
	zassert_true(view.verified);
}

/* Fails if a page that does not hold what was written is not caught by the read-back: the card
 * changes page 77 after its ACK; the run ends -EIO, VERIFY, not verified, and names page 77.
 */
ZTEST(nfcs_ultralight_write, test_verify_catches_a_page_changed_after_its_ack)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	knob.alter_page = 77;
	ret = card_write(NULL);
	zassert_equal(ret, -EIO, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_VERIFY, "%u", view.reason);
	zassert_false(view.verified);
	zassert_equal(view.at, 77, "%d", view.at);
}

/* Fails if a card that leaves after page 40 landed is not reported with done 35 (pages 5..39
 * acknowledged), at 40 and the header left cleared, or if a fresh run on the same card does not
 * finish verified with the header written.
 */
ZTEST(nfcs_ultralight_write, test_torn_write_reports_the_page_and_a_rerun_completes)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, true);
	knob.tear_page = 40;
	ret = card_write(NULL);
	zassert_equal(ret, -ETIMEDOUT, "%d", ret);
	zassert_equal(view.done, 35U, "done %u", view.done);
	zassert_equal(view.at, 40, "at %d", view.at);
	zassert_true(view.header_cleared);
	zassert_false(view.verified);
	zassert_mem_equal(card.page[4], "\x03\x00\xFE\x00", MF_UL_PAGE_SIZE,
			  "the card reads as empty");

	knob.gone = false;
	knob.tear_page = NO_PAGE;
	ret = card_write(NULL);
	zassert_ok(ret, "rerun %d", ret);
	zassert_true(view.verified);
	zassert_false(view.header_cleared);
	expect_card_equals_file(NTAG216_LAST);
}

/* Fails if a NAK on a page mid-range is not LOCKED with at = that page, the pages before it
 * counted and the header left cleared.
 */
ZTEST(nfcs_ultralight_write, test_nak_mid_range_is_locked_at_the_page)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, true);
	knob.nak_page = 50;
	ret = card_write(NULL);
	zassert_equal(ret, -EACCES, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_LOCKED, "%u", view.reason);
	zassert_equal(view.at, 50, "%d", view.at);
	zassert_equal(view.done, 45U, "done %u", view.done);
	zassert_true(view.header_cleared);
}

/* Fails if a NAK on the clearing WRITE of page 4 (nothing written) leaves the report saying
 * the header was cleared.
 */
ZTEST(nfcs_ultralight_write, test_nak_on_the_header_clear_leaves_it_not_cleared)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, true);
	knob.nak_page = 4;
	ret = card_write(NULL);
	zassert_equal(ret, -EACCES, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_LOCKED, "%u", view.reason);
	zassert_equal(view.at, 4, "%d", view.at);
	zassert_false(view.header_cleared);
	zassert_equal(view.done, 0U);
}

/* Fails if the write of any type of the table goes outside page 4 to the type's last user page
 * (UL11 15, UL21 35, NTAG213 39, NTAG215 129, NTAG216 225, Origin 15; the dynamic lock and
 * configuration pages are never written), or does not finish verified. (A page after the last is
 * refused before any frame only for a range of pages, Question 2.)
 */
ZTEST(nfcs_ultralight_write, test_each_type_is_written_up_to_its_last_user_page_only)
{
	static const struct {
		enum fixture_id id;
		uint8_t type;
		uint16_t last;
	} cases[] = {
		{FX_UL11, MF_UL_TYPE_UL11, 15U},
		{FX_UL21, MF_UL_TYPE_UL21, 35U},
		{FX_NTAG213_LOCKED, MF_UL_TYPE_NTAG213, 39U},
		{FX_NTAG215, MF_UL_TYPE_NTAG215, 129U},
		{FX_NTAG216, MF_UL_TYPE_NTAG216, NTAG216_LAST},
		{FX_NTAG216, MF_UL_TYPE_ORIGIN, 15U},
	};
	static struct mf_ultralight_data before;

	for (size_t c = 0U; c < ARRAY_SIZE(cases); c++) {
		const bool origin = (cases[c].type == (uint8_t)MF_UL_TYPE_ORIGIN);
		uint8_t pwd[MF_UL_PWD_SIZE] = {0U};
		bool have_pwd = false;
		uint32_t n;
		int ret;

		load(cases[c].id, cases[c].last, false);
		if (origin) {
			/* a card with no GET_VERSION: the type is the Ultralight of 16 pages */
			card.type = (uint8_t)MF_UL_TYPE_ORIGIN;
			card.pages_total = mf_ultralight_pages_total(MF_UL_TYPE_ORIGIN);
			card.pages_read = card.pages_total;
			src()->type = card.type;
			src()->pages_total = card.pages_total;
			src()->pages_read = card.pages_total;
		} else {
			const int cfg = mf_ultralight_config_page(cases[c].type);

			zassert_true(cfg > 0);
			(void)memcpy(pwd, card.page[cfg + (int)MF_UL_CFG_PWD_OFFSET], sizeof(pwd));
			have_pwd = true;
		}
		before = card;
		ret = card_write(have_pwd ? pwd : NULL);
		zassert_ok(ret, "type %u: %d (reason %u at %d)", cases[c].type, ret, view.reason,
			   view.at);
		zassert_true(view.verified, "type %u", cases[c].type);
		n = writes_of_log(w_idx, ARRAY_SIZE(w_idx));
		zassert_true(n > 0U, "type %u: nothing written", cases[c].type);
		for (uint32_t i = 0U; i < n; i++) {
			zassert_true((flog[w_idx[i]].page >= FIRST_USER) &&
					     (flog[w_idx[i]].page <= cases[c].last),
				     "type %u: WRITE to page %u", cases[c].type,
				     flog[w_idx[i]].page);
		}
		for (uint16_t p = 0U; p < card.pages_total; p++) {
			if ((p < FIRST_USER) || (p > cases[c].last)) {
				zassert_mem_equal(card.page[p], before.page[p], MF_UL_PAGE_SIZE,
						  "type %u: page %u changed", cases[c].type, p);
			}
		}
		expect_card_equals_file(cases[c].last);
	}
}

/* ---- Ultralight AES (MF0AES(H)20 section 8.6, Table 17) on a scripted card ---- */

#define AES_CFG   41U
#define AES_PAGES 60U
#define AES_LAST  39U

static const uint8_t t17_key[MF_UL_AES_KEY_SIZE] = {0U};
static const uint8_t t17_rnd_a[MIMC_AES_BLOCK] = {0xF2, 0x9B, 0x01, 0x23, 0xF5, 0xC0, 0x0D, 0xF6,
						  0x12, 0x48, 0x7B, 0xBF, 0x42, 0x46, 0x8C, 0x7E};
static const uint8_t t17_ek_rnd_b[MIMC_AES_BLOCK] = {0xD5, 0xA8, 0x47, 0xB8, 0x48, 0x62, 0xFF, 0x38,
						     0x74, 0xA7, 0xF0, 0x7B, 0x8D, 0xDF, 0x35, 0x1B};
static const uint8_t t17_token[2U * MIMC_AES_BLOCK] = {
	0xCD, 0xF2, 0x2C, 0x5F, 0x7A, 0x92, 0xF0, 0xAF, 0x01, 0x55, 0x61, 0x2B, 0x9B, 0x23, 0x6A, 0xC7,
	0xA4, 0x24, 0xBC, 0x52, 0x38, 0xD4, 0x1A, 0xD0, 0x41, 0xB8, 0x16, 0x5B, 0x7D, 0x99, 0xE5, 0x24};
static const uint8_t t17_ek_rnd_a[MIMC_AES_BLOCK] = {0x2C, 0x74, 0x3D, 0x6B, 0x1E, 0x12, 0x8F, 0x80,
						     0x76, 0xBD, 0x19, 0x7B, 0x76, 0x01, 0x2C, 0xE8};

static struct mf_ultralight_data aes_card;
static bool aes_pending; /* part 1 answered, part 2 awaited */
static bool aes_authed;
static uint32_t aes_handshakes;
static uint32_t aes_writes;

static void aes_answer(struct nfcs_xfer *x, const uint8_t *b, size_t n)
{
	zassert_true(n <= x->rx_cap, "%zu of %zu", n, x->rx_cap);
	(void)memcpy(x->rx, b, n);
	x->rx_len = n;
	x->rx_last_bits = 0U;
}

static void aes_nibble(struct nfcs_xfer *x, uint8_t nibble)
{
	x->rx[0] = nibble;
	x->rx_len = 1U;
	x->rx_last_bits = 4U;
}

static int aes_xchg(void *ctx, struct nfcs_xfer *x)
{
	static const uint8_t af = MF_UL_CMD_AUTH_CONT;
	const uint8_t cmd = x->tx[0];
	const uint8_t auth0 = aes_card.page[AES_CFG][3];
	const bool part2 = aes_pending && (cmd == MF_UL_CMD_AUTH_CONT);
	uint8_t out[1U + (2U * MIMC_AES_BLOCK)] = {0U};

	ARG_UNUSED(ctx);
	log_tx(x);
	if (!part2) {
		aes_pending = false;
	}
	if (cmd == MF_UL_CMD_GET_VERSION) {
		aes_answer(x, aes_card.version, MF_UL_VERSION_SIZE);
	} else if ((cmd == MF_UL_CMD_READ) && (x->tx_len == 2U)) {
		const uint16_t p = x->tx[1];

		if (((p + MF_UL_READ_PAGES) > AES_PAGES) || (!aes_authed && (p >= auth0))) {
			aes_nibble(x, MF_UL_NAK);
		} else {
			(void)memcpy(out, aes_card.page[p], MF_UL_READ_PAGES * MF_UL_PAGE_SIZE);
			aes_answer(x, out, MF_UL_READ_PAGES * MF_UL_PAGE_SIZE);
		}
	} else if ((cmd == MF_UL_CMD_WRITE) && (x->tx_len == (2U + MF_UL_PAGE_SIZE))) {
		const uint16_t p = x->tx[1];

		if ((p < FIRST_USER) || (p >= AES_PAGES) || (!aes_authed && (p >= auth0))) {
			aes_nibble(x, MF_UL_NAK);
		} else {
			(void)memcpy(aes_card.page[p], &x->tx[2], MF_UL_PAGE_SIZE);
			aes_writes++;
			aes_nibble(x, MF_UL_ACK);
		}
	} else if ((cmd == MF_UL_CMD_AUTH) && (x->tx_len == 2U) && (x->tx[1] == 0x00U)) {
		out[0] = af;
		(void)memcpy(&out[1], t17_ek_rnd_b, MIMC_AES_BLOCK);
		aes_handshakes++;
		aes_pending = true;
		aes_answer(x, out, 1U + MIMC_AES_BLOCK);
	} else if (part2 && (x->tx_len == (1U + sizeof(t17_token))) &&
		   (memcmp(&x->tx[1], t17_token, sizeof(t17_token)) == 0)) {
		out[0] = 0x00U;
		(void)memcpy(&out[1], t17_ek_rnd_a, MIMC_AES_BLOCK);
		aes_pending = false;
		aes_authed = true;
		aes_answer(x, out, 1U + MIMC_AES_BLOCK);
	} else {
		aes_pending = false;
		aes_nibble(x, MF_UL_NAK);
	}
	return 0;
}

/* The file is the AES card with pages 4..39 changed, the card the AES card as is; @p auth0 and
 * the access byte are the card's protection.
 */
static void aes_load(uint8_t auth0, uint8_t access)
{
	knobs_clear();
	mimc_card_reset(&src_card);
	src_card.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	zassert_ok(fixture_load(FX_UL_AES, &aes_card));
	zassert_equal(mf_ultralight_type_by_version(aes_card.version), MF_UL_TYPE_UL_AES);
	aes_card.page[AES_CFG][3] = auth0;
	aes_card.page[AES_CFG + 1U][0] = access;
	*src() = aes_card;
	src()->page[4][0] = 0x84U; /* not the NDEF TLV: no header step */
	src()->page[4][1] ^= 0xFFU;
	src()->page[6][3] ^= 0xFFU;
	src()->page[AES_LAST][3] ^= 0xFFU;
	aes_pending = false;
	aes_authed = false;
	aes_handshakes = 0U;
	aes_writes = 0U;
	target_of(&aes_card);
}

static int aes_write(const uint8_t *pwd, const uint8_t *key)
{
	const struct mimc_nfcs_io io = {.xchg = aes_xchg, .max_xfer = 64U};
	int ret;

	kat_aes_rnd_a(t17_rnd_a);
	ret = write_run(&io, pwd, key);
	kat_aes_rnd_a(NULL);
	return ret;
}

/* Fails if the user pages 4..39 of an unprotected AES card are not written (page 39 is its last
 * user page; 40 is the dynamic lock, 41 and 42 the configuration: never written). A write of the
 * range 40..40 is a case of the range (Question 2); here page 40 is left as it was.
 */
ZTEST(nfcs_ultralight_write, test_aes_card_user_pages_are_written_and_page_40_is_not)
{
	uint8_t page40[MF_UL_PAGE_SIZE];
	int ret;

	aes_load(0xFFU, 0U); /* protection disabled */
	(void)memcpy(page40, aes_card.page[40], sizeof(page40));
	ret = aes_write(NULL, NULL);
	zassert_ok(ret, "%d (reason %u at %d)", ret, view.reason, view.at);
	zassert_true(view.verified);
	zassert_equal(aes_writes, 36U, "%u", aes_writes);
	for (uint16_t p = FIRST_USER; p <= AES_LAST; p++) {
		zassert_mem_equal(aes_card.page[p], src()->page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
	zassert_mem_equal(aes_card.page[40], page40, sizeof(page40), "the dynamic lock page");
	zassert_equal(frames_with(MF_UL_CMD_AUTH), 0U);
}

/* Fails if a protected AES card without its DataProtKey is written, or any AUTH or PWD_AUTH is
 * sent (a failed attempt counts against AUTHLIM): PASSWORD_NEEDED.
 */
ZTEST(nfcs_ultralight_write, test_aes_protected_write_needs_the_key)
{
	int ret;

	aes_load(4U, 0x80U); /* AUTH0 4, PROT */
	ret = aes_write(NULL, NULL);
	zassert_equal(ret, -EACCES, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_PASSWORD_NEEDED, "%u", view.reason);
	zassert_equal(aes_writes, 0U);
	zassert_equal(frames_with(MF_UL_CMD_AUTH), 0U);
	zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 0U);
}

/* Fails if a saved Ultralight password is taken for the DataProtKey: it is never sent to an AES
 * card (a NAK would end the write before the handshake).
 */
ZTEST(nfcs_ultralight_write, test_aes_password_is_not_the_key)
{
	static const uint8_t ul_pwd[MF_UL_PWD_SIZE] = {1U, 2U, 3U, 4U};
	int ret;

	aes_load(4U, 0x80U);
	ret = aes_write(ul_pwd, NULL);
	zassert_equal(ret, -EACCES, "%d", ret);
	zassert_equal(view.reason, MIMC_WRITE_R_PASSWORD_NEEDED, "%u", view.reason);
	zassert_equal(aes_writes, 0U);
	zassert_equal(frames_with(MF_UL_CMD_AUTH), 0U);
	zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 0U);
}

/* Fails if the saved DataProtKey does not open a protected AES card with one handshake, or a
 * saved password is sent along (the file is written whole, not a range 4..6).
 */
ZTEST(nfcs_ultralight_write, test_aes_protected_write_with_the_key)
{
	static const uint8_t ul_pwd[MF_UL_PWD_SIZE] = {1U, 2U, 3U, 4U};
	int ret;

	aes_load(4U, 0x80U);
	ret = aes_write(ul_pwd, t17_key);
	zassert_ok(ret, "%d (reason %u at %d)", ret, view.reason, view.at);
	zassert_true(view.verified);
	zassert_equal(aes_handshakes, 1U, "one handshake");
	zassert_equal(frames_with(MF_UL_CMD_PWD_AUTH), 0U);
	zassert_true(aes_authed);
	for (uint16_t p = FIRST_USER; p <= AES_LAST; p++) {
		zassert_mem_equal(aes_card.page[p], src()->page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Fails if a saved key is sent to an unprotected range: no AUTH_LIM attempt and no handshake
 * before the pages are written.
 */
ZTEST(nfcs_ultralight_write, test_aes_unprotected_write_with_a_key_sends_no_handshake)
{
	int ret;

	aes_load(0xFFU, 0U); /* AUTH0: no page needs the key */
	ret = aes_write(NULL, t17_key);
	zassert_ok(ret, "%d", ret);
	zassert_equal(frames_with(MF_UL_CMD_AUTH), 0U);
	zassert_equal(aes_handshakes, 0U);
	zassert_mem_equal(aes_card.page[4], src()->page[4], MF_UL_PAGE_SIZE);
	zassert_true(aes_writes > 0U);
}

/* ---- a range of pages (first and last) ---- */

/* A write of pages @p first to @p last of an NTAG216 file whose type is @p type: -EINVAL and no
 * frame on the card.
 */
static void range_refused(uint8_t type, uint16_t first, uint16_t last)
{
	int ret;

	load(FX_NTAG216, NTAG216_LAST, false);
	src()->type = type;
	ret = card_write_range(NULL, first, last);
	zassert_equal(ret, -EINVAL, "type %u pages %u..%u: %d", type, first, last, ret);
	zassert_equal(flog_n, 0U, "type %u pages %u..%u: %u frames reached the card", type, first,
		      last, flog_n);
}

/* Fails if a range can touch pages 0..3 (serial number, static lock, OTP) or go past the type's
 * last user page (UL11: the page before the configuration page; UL21, NTAG21x: two before it,
 * never the dynamic lock page, whose bits are OR-only; Origin: all 16), or is taken for a type
 * without a write range (Ultralight C, NTAG203), or has its first page after its last. No frame
 * reaches the card (API.md, the refusals of the page range).
 */
ZTEST(nfcs_ultralight_write, test_a_write_range_outside_the_type_is_einval)
{
	for (uint16_t first = 0U; first < FIRST_USER; first++) {
		range_refused(MF_UL_TYPE_NTAG216, first, 6U);
	}
	range_refused(MF_UL_TYPE_NTAG216, FIRST_USER, 226U);
	range_refused(MF_UL_TYPE_NTAG215, FIRST_USER, 130U);
	range_refused(MF_UL_TYPE_NTAG213, FIRST_USER, 40U);
	range_refused(MF_UL_TYPE_UL11, FIRST_USER, 16U);
	range_refused(MF_UL_TYPE_UL21, FIRST_USER, 36U);
	range_refused(MF_UL_TYPE_ORIGIN, FIRST_USER, 16U);
	range_refused(MF_UL_TYPE_ULC, FIRST_USER, 6U);
	range_refused(MF_UL_TYPE_NTAG203, FIRST_USER, 6U);
	range_refused(MF_UL_TYPE_NTAG216, 7U, 6U);
}

/* Fails if pages 5..14 written by the reader do not land in the card (the page before and the page
 * after are untouched) and are not what a read of that range gives afterwards.
 */
ZTEST(nfcs_ultralight_write, test_a_written_range_lands_and_reads_back)
{
	const struct mimc_nfcs_io io = {.xchg = card_xchg, .max_xfer = 64U};
	static struct mimc_card back;
	uint8_t before_4[MF_UL_PAGE_SIZE];
	uint8_t before_15[MF_UL_PAGE_SIZE];
	int ret;

	load(FX_NTAG216, 14U, false);
	(void)memcpy(before_4, card.page[4], MF_UL_PAGE_SIZE);
	(void)memcpy(before_15, card.page[15], MF_UL_PAGE_SIZE);
	ret = card_write_range(NULL, 5U, 14U);
	zassert_ok(ret, "%d", ret);
	zassert_true(view.verified);
	zassert_equal(frames_with(MF_UL_CMD_WRITE), 10U);
	for (uint16_t p = 5U; p <= 14U; p++) {
		zassert_mem_equal(card.page[p], src()->page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
	zassert_mem_equal(card.page[4], before_4, MF_UL_PAGE_SIZE, "page 4 is outside the range");
	zassert_mem_equal(card.page[15], before_15, MF_UL_PAGE_SIZE, "page 15 is outside the range");

	mimc_card_reset(&back);
	back.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	ret = mf_ultralight_nfcs_read_range(&io, &back, NULL, 5U, 14U);
	zassert_ok(ret, "%d", ret);
	zassert_equal(back.data.mf_ultralight.pages_read, 15U);
	for (uint16_t p = 5U; p <= 14U; p++) {
		zassert_mem_equal(back.data.mf_ultralight.page[p], src()->page[p], MF_UL_PAGE_SIZE,
				  "page %u", p);
	}
}

static void after(void *arg)
{
	ARG_UNUSED(arg);
	kat_aes_rnd_a(NULL);
	knobs_clear();
}

ZTEST_SUITE(nfcs_ultralight_write, NULL, NULL, NULL, after, NULL);
