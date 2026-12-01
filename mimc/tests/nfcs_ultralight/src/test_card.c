/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Ultralight listener command matrix: the listener as the logic of a card (the plan's design 4:
 * mimc's listener, fed one command and read back through its 3A filter's capture, as
 * nfcs_card_host.c does for a card model of the stack).
 *
 * The test gives events to mf_ultralight_listener_step at FRAME listen level (payload =
 * ev->rx, as the stack's frame card hands it, CRC_A removed) and takes every reply from the
 * capture buffer of the listener's 3A filter (iso14443_3a_listener.capture, set after begin).
 * No radio, no core and no wrap of a mimc symbol. The frame card of the stack itself
 * (CRC_A, the 4-bit ACK on air, the SLP_REQ) is test_listen.c.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/xfer.h>

#include <mimc/mimc_device.h>

#include "fixtures.h"
#include "kat.h"
#include "util/mimc_buf.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mimc_protocols_test_support.h"

#define NIBBLE_BITS 4U
#define NO_SEND     0xFFFFU

static struct mf_ultralight_listener ul;
static struct mf_ultralight_data card;
static struct mimc_emul_params params;
MIMC_BUF_DEFINE(frame, CONFIG_MIMC_MAX_FRAME);

/* ---- reply capture (the 3A filter's capture buffer) ---- */

MIMC_BUF_DEFINE(capbuf, CONFIG_MIMC_ISO14443_3A_BUF_SIZE);

static struct {
	uint16_t bits;  /* NO_SEND: nothing sent by the last feed */
	uint16_t room;  /* free bytes left in the capture buffer */
	uint8_t data[CONFIG_MIMC_ISO14443_3A_BUF_SIZE];
} cap;

/* The reply of the step that just ran, if any. */
static void cap_take(void)
{
	const uint16_t bits = mimc_buf_size_bits(&capbuf);

	if (bits == 0U) {
		cap.bits = NO_SEND;
	} else {
		cap.bits = bits;
		cap.room = (uint16_t)(capbuf.capacity - mimc_buf_size_bytes(&capbuf));
		(void)memcpy(cap.data, mimc_buf_cdata(&capbuf), mimc_buf_size_bytes(&capbuf));
	}
}

/* begin clears the capture: set it after */
static int listener_begin(void)
{
	const int ret = mf_ultralight_listener_begin(&ul, &card, MIMC_LEVEL_FRAME, &params);

	ul.iso.capture = &capbuf;
	return ret;
}

/* ---- helpers ---- */

static enum mimc_step event(enum mimc_emul_event_type type)
{
	const struct mimc_emul_event ev = {.type = type, .rx = NULL};

	mimc_buf_reset(&capbuf);
	return mf_ultralight_listener_step(&ul, &ev);
}

static void activate(void)
{
	zassert_equal(event(MIMC_EMUL_EV_ACTIVATED), MIMC_STEP_CONTINUE);
	zassert_equal(ul.state, MF_UL_LISTENER_ACTIVE);
}

/* Begin at FRAME level on the current card model, then select the card. */
static void begin_card(void)
{
	zassert_ok(listener_begin());
	activate();
}

static void begin_fixture(enum fixture_id id)
{
	zassert_ok(fixture_load(id, &card), "%s", fixtures[id].name);
	begin_card();
}

/* Send @p n bytes to the card; the reply (if any) is in cap. */
static enum mimc_step feed(const uint8_t *b, size_t n)
{
	const struct mimc_emul_event ev = {.type = MIMC_EMUL_EV_RX, .rx = &frame};
	enum mimc_step step;

	zassert_ok(mimc_buf_set(&frame, b, n));
	mimc_buf_reset(&capbuf);
	step = mf_ultralight_listener_step(&ul, &ev);
	cap_take();
	return step;
}

#define FEED(...)                                                                           \
	feed((const uint8_t[]){__VA_ARGS__}, sizeof((const uint8_t[]){__VA_ARGS__}))

/* The last feed answered @p n bytes equal to @p want and kept the card active. */
static void expect_reply(enum mimc_step cmd, const uint8_t *want, size_t n)
{
	zassert_equal(cmd, MIMC_STEP_CONTINUE, "cmd %d", cmd);
	zassert_equal(cap.bits, n * 8U, "reply %u bits, want %u", cap.bits, (unsigned int)(n * 8U));
	zassert_mem_equal(cap.data, want, n);
	zassert_equal(ul.state, MF_UL_LISTENER_ACTIVE);
}

/* The last feed answered the 4-bit @p nibble; NAK/AUTH_NAK also send the
 * card back to IDLE: RESET (listen restarted, the card answers REQA). */
static void expect_nibble(enum mimc_step cmd, uint8_t nibble)
{
	const bool ack = (nibble == MF_UL_ACK);

	zassert_equal(cap.bits, NIBBLE_BITS, "reply %u bits, want a nibble", cap.bits);
	zassert_equal(cap.data[0] & 0x0FU, nibble, "nibble %x, want %x", cap.data[0], nibble);
	zassert_equal(cmd, ack ? MIMC_STEP_CONTINUE : MIMC_STEP_RESET, "cmd %d", cmd);
	zassert_equal(ul.state, ack ? MF_UL_LISTENER_ACTIVE : MF_UL_LISTENER_IDLE);
}

/* The last feed was not answered and sent the card back to IDLE (RESET). */
static void expect_silent_reset(enum mimc_step cmd)
{
	zassert_equal(cap.bits, NO_SEND, "a reply of %u bits was sent", cap.bits);
	zassert_equal(cmd, MIMC_STEP_RESET, "cmd %d", cmd);
	zassert_equal(ul.state, MF_UL_LISTENER_IDLE);
}

/* The last feed was not answered and left the card ACTIVE (C2 sector byte). */
static void expect_silent_active(enum mimc_step cmd)
{
	zassert_equal(cap.bits, NO_SEND, "a reply of %u bits was sent", cap.bits);
	zassert_equal(cmd, MIMC_STEP_CONTINUE, "cmd %d", cmd);
	zassert_equal(ul.state, MF_UL_LISTENER_ACTIVE);
}

/* NTAG203-shaped card (42 pages, no config page, no PWD): page p = p,p,p,p. */
static void make_ntag203(void)
{
	mf_ultralight_reset(&card);
	card.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x00};
	card.type = MF_UL_TYPE_NTAG203;
	card.pages_total = 42U;
	card.pages_read = 42U;
	for (uint16_t i = 0U; i < 42U; i++) {
		(void)memset(card.page[i], (int)i, MF_UL_PAGE_SIZE);
	}
}

/* NTAG I2C 1K: 231 pages; sector 0 holds 0..228, sector 3 the session registers. */
static void make_i2c_1k(void)
{
	mf_ultralight_reset(&card);
	card.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x05, 0x02, 0x01, 0x13, 0x44, 0x55}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x00};
	card.type = MF_UL_TYPE_NTAG_I2C_1K;
	card.pages_total = 231U;
	card.pages_read = 231U;
	for (uint16_t i = 0U; i < 231U; i++) {
		(void)memset(card.page[i], (int)(i & 0xFFU), MF_UL_PAGE_SIZE);
	}
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&cap, 0, sizeof(cap));
	mimc_buf_reset(&capbuf);
}

static void knobs_reset(void);

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	kat_reset();
	knobs_reset();
}

/* ---- begin / state ---- */

/* Fails if begin does not hand the card's UID/ATQA/SAK and the level to the
 * listen parameters, or starts dirty, authenticated or selected.
 */
ZTEST(nfcs_ultralight_card, test_begin_params_and_state)
{
	zassert_ok(fixture_load(FX_NTAG216, &card));
	ul.dirty = true;
	ul.authenticated = true;
	zassert_ok(mf_ultralight_listener_begin(&ul, &card, MIMC_LEVEL_RAW, &params));
	zassert_equal(params.tech, MIMC_TECH_A);
	zassert_equal(params.level, MIMC_LEVEL_RAW);
	zassert_equal(params.uid_len, 7U);
	zassert_mem_equal(params.uid, card.iso14443_3a.uid, 7U);
	zassert_equal(params.atqa[0], 0x44U);
	zassert_equal(params.sak, 0x00U);
	zassert_equal(ul.card, &card);
	zassert_false(ul.dirty);
	zassert_false(ul.authenticated);
	zassert_equal(ul.state, MF_UL_LISTENER_IDLE);
	zassert_equal(ul.pages, 231U);
}

/* Fails if a frame is answered before ACTIVATED (an IDLE tag is silent). */
ZTEST(nfcs_ultralight_card, test_frames_ignored_until_activated)
{
	zassert_ok(fixture_load(FX_UL11, &card));
	zassert_ok(listener_begin());
	zassert_equal(FEED(MF_UL_CMD_READ, 0x00), MIMC_STEP_CONTINUE);
	zassert_equal(cap.bits, NO_SEND);
	activate();
	expect_reply(FEED(MF_UL_CMD_READ, 0x00), card.page[0], 16U);
}

/* ---- READ ---- */

/* Fails if READ does not return 4 pages that roll over past the last page
 * (NTAG203, 42 pages: READ 40 -> 40, 41, 0, 1).
 */
ZTEST(nfcs_ultralight_card, test_read_rollover)
{
	static const uint8_t want[16] = {40, 40, 40, 40, 41, 41, 41, 41,
					 0, 0, 0, 0, 1, 1, 1, 1};

	make_ntag203();
	begin_card();
	expect_reply(FEED(MF_UL_CMD_READ, 40U), want, sizeof(want));
}

/* Pages of the NTAG I2C 1K model get distinct bytes: 227/228 are the
 * configuration registers (tag E8/E9 in sector 0), 229/230 the session
 * registers (tag F8/F9 in sector 3).
 */
static void i2c_1k_registers(void)
{
	for (uint16_t p = 0U; p < 231U; p++) {
		card.page[p][0] = (uint8_t)p;
		card.page[p][1] = (uint8_t)(p ^ 0xA5U);
		card.page[p][2] = 0x11U;
		card.page[p][3] = 0x22U;
	}
}

/* Fails if sector 0 does not serve the memory pages at their own tag past
 * page 63 (READ and WRITE), map the register tags E8/E9 to pages 227/228 and
 * the tags in between to zeros, or accepts a READ that starts on no page.
 */
ZTEST(nfcs_ultralight_card, test_i2c_sector0_tags)
{
	static const uint8_t wr[4] = {0xDE, 0xAD, 0xBE, 0xEF};
	uint8_t want[16] = {0};

	make_i2c_1k();
	i2c_1k_registers();
	begin_card();
	expect_reply(FEED(MF_UL_CMD_READ, 100U), card.page[100], 16U);
	expect_nibble(FEED(MF_UL_CMD_WRITE, 100U, wr[0], wr[1], wr[2], wr[3]), MF_UL_ACK);
	zassert_mem_equal(card.page[100], wr, sizeof(wr));
	(void)memcpy(&want[0], card.page[227], 4U);
	(void)memcpy(&want[4], card.page[228], 4U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xE8U), want, sizeof(want));
	(void)memcpy(want, card.page[224], 12U); /* 224..226 */
	(void)memset(&want[12], 0, 4U);          /* tag E3 is no page */
	expect_reply(FEED(MF_UL_CMD_READ, 0xE0U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_READ, 0xE4U), MF_UL_NAK); /* start must be a page */
}

/* Fails if C2 FF is not ACKed, the 4-byte sector frame is answered or leaves
 * the card IDLE, sector 3 does not read the session registers at F8/F9, a
 * later READ is not served from that sector, or the selection survives a NAK
 * (IDLE) or HLTA.
 */
ZTEST(nfcs_ultralight_card, test_i2c_sector_select_session_registers)
{
	uint8_t want[16] = {0};

	make_i2c_1k();
	i2c_1k_registers();
	begin_card();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x03U, 0U, 0U, 0U));
	(void)memcpy(&want[0], card.page[229], 4U);
	(void)memcpy(&want[4], card.page[230], 4U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xF8U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_READ, 0x00U), MF_UL_NAK); /* sector 3 has no tag 0 */
	activate();
	expect_reply(FEED(MF_UL_CMD_READ, 0x00U), card.page[0], 16U); /* sector 0 again */
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x03U, 0U, 0U, 0U));
	zassert_equal(FEED(0x50, 0x00), MIMC_STEP_SLEEP);
	activate();
	expect_reply(FEED(MF_UL_CMD_READ, 0x00U), card.page[0], 16U);
}

/* Fails if a sector without pages on a 1K (1, 4), a sector byte of FF or a
 * second frame that is not 4 bytes is not NAKed, a first frame that is not
 * C2 FF is answered, or a write reaches the session registers.
 */
ZTEST(nfcs_ultralight_card, test_i2c_sector_select_refused)
{
	make_i2c_1k();
	begin_card();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_nibble(FEED(0x01U, 0U, 0U, 0U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_nibble(FEED(0x04U, 0U, 0U, 0U), MF_UL_NAK);
	activate();
	expect_silent_reset(FEED(MF_UL_CMD_SECTOR_SELECT, 0x00U));
	activate();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_nibble(FEED(0xFFU, 0U, 0U, 0U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_nibble(FEED(0x03U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x03U, 0U, 0U, 0U));
	expect_nibble(FEED(MF_UL_CMD_WRITE, 0xF8U, 0xAA, 0xBB, 0xCC, 0xDD), MF_UL_NAK);
}

/* Fails if a type without SECTOR_SELECT answers C2 (an unknown command:
 * silent, RESET).
 */
ZTEST(nfcs_ultralight_card, test_sector_select_unsupported_silent)
{
	begin_fixture(FX_NTAG216);
	expect_silent_reset(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU));
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
/* A 2K card: every page holds its own index (little-endian) plus two marker
 * bytes, so a map mistake shows up in any page of a reply.
 */
static void make_i2c_2k(uint8_t type, uint16_t total)
{
	mf_ultralight_reset(&card);
	card.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x04, 0x05, 0x02, 0x02, 0x15, 0x22, 0x33}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x00};
	card.type = type;
	card.pages_total = total;
	card.pages_read = total;
	for (uint16_t i = 0U; i < total; i++) {
		card.page[i][0] = (uint8_t)i;
		card.page[i][1] = (uint8_t)(i >> 8U);
		card.page[i][2] = (uint8_t)(i ^ 0xA5U);
		card.page[i][3] = 0x77U;
	}
	if (type == (uint8_t)MF_UL_TYPE_NTAG_I2C_PLUS_2K) {
		/* Nothing protected, AUTHLIM 0: page 227 AUTH0, 228 ACCESS. */
		card.page[227][3] = 0xFFU;
		card.page[228][0] = 0x00U;
	}
}

/* Fails if the Plus 2K sectors are not 256 tags: sector 0 serves pages
 * 0..233 and the session registers EC/ED (234/235); sector 1 serves pages
 * 236..491 at tags 00..FF; a READ past tag FF reads zeros, never the next
 * 256-page block.
 */
ZTEST(nfcs_ultralight_card, test_i2c_plus_2k_sector_maps)
{
	uint8_t want[16] = {0};

	make_i2c_2k(MF_UL_TYPE_NTAG_I2C_PLUS_2K, 492U);
	begin_card();
	(void)memcpy(&want[0], card.page[233], 4U);
	(void)memset(&want[4], 0, 8U); /* tags EA/EB: no page */
	(void)memcpy(&want[12], card.page[234], 4U); /* tag EC */
	expect_reply(FEED(MF_UL_CMD_READ, 233U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x01U, 0U, 0U, 0U));
	expect_reply(FEED(MF_UL_CMD_READ, 0x00U), card.page[236], 16U);
	(void)memcpy(&want[0], card.page[491], 4U);
	(void)memset(&want[4], 0, 12U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xFFU), want, sizeof(want));
	(void)memcpy(&want[0], card.page[470], 4U);
	(void)memcpy(&want[4], card.page[471], 4U);
	(void)memcpy(&want[8], card.page[472], 4U);
	(void)memcpy(&want[12], card.page[473], 4U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xEAU), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x00U, 0U, 0U, 0U));
	(void)memcpy(&want[0], card.page[234], 4U);
	(void)memcpy(&want[4], card.page[235], 4U);
	(void)memset(&want[8], 0, 8U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xECU), want, sizeof(want));
}

/* Fails if the first-generation 2K map is wrong: sector 0 holds all 256 tags
 * as memory (a READ at tag FF reads zeros after page 255); sector 1 holds
 * pages 256..480 at tags 00..E0 and the configuration registers at E8/E9
 * (481/482); sector 3 F8/F9 are the session registers (483/484); a reserved
 * tag is NAKed.
 */
ZTEST(nfcs_ultralight_card, test_i2c_2k_sector_maps)
{
	uint8_t want[16] = {0};

	make_i2c_2k(MF_UL_TYPE_NTAG_I2C_2K, 485U);
	begin_card();
	(void)memcpy(&want[0], card.page[255], 4U);
	(void)memset(&want[4], 0, 12U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xFFU), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x01U, 0U, 0U, 0U));
	expect_reply(FEED(MF_UL_CMD_READ, 0x00U), card.page[256], 16U);
	(void)memcpy(&want[0], card.page[481], 4U);
	(void)memcpy(&want[4], card.page[482], 4U);
	(void)memset(&want[8], 0, 8U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xE8U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_READ, 0xE1U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_silent_active(FEED(0x03U, 0U, 0U, 0U));
	(void)memcpy(&want[0], card.page[483], 4U);
	(void)memcpy(&want[4], card.page[484], 4U);
	(void)memset(&want[8], 0, 8U);
	expect_reply(FEED(MF_UL_CMD_READ, 0xF8U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_READ, 0x00U), MF_UL_NAK);
}

/* Fails if a 1K listener accepts a second memory sector or reads past its
 * 236 pages (the 2K sectors are opt-in per type, not a mode).
 */
ZTEST(nfcs_ultralight_card, test_i2c_1k_sector1_refused)
{
	make_i2c_2k(MF_UL_TYPE_NTAG_I2C_PLUS_1K, 236U);
	begin_card();
	expect_nibble(FEED(MF_UL_CMD_SECTOR_SELECT, 0xFFU), MF_UL_ACK);
	expect_nibble(FEED(0x01U, 0U, 0U, 0U), MF_UL_NAK);
}
#endif

/* Fails if PWD and PACK are readable (they always read as zeros). */
ZTEST(nfcs_ultralight_card, test_read_pwd_pack_as_zeros)
{
	uint8_t want[16] = {0};

	begin_fixture(FX_UL11);
	(void)memcpy(&want[0], card.page[16], 4U);
	(void)memcpy(&want[4], card.page[17], 4U);
	zassert_equal(card.page[18][0], 0xFFU, "fixture PWD is FFFFFFFF");
	expect_reply(FEED(MF_UL_CMD_READ, 16U), want, sizeof(want));
}

/* Fails if AUTH0/PROT do not protect reads: NTAG213_locked (AUTH0 4, PROT 1)
 * NAKs READ 4, and READ 2 rolls the protected pages back to page 0.
 */
ZTEST(nfcs_ultralight_card, test_read_protected_pages)
{
	uint8_t want[16];

	begin_fixture(FX_NTAG213_LOCKED);
	(void)memcpy(&want[0], card.page[2], 4U);
	(void)memcpy(&want[4], card.page[3], 4U);
	(void)memcpy(&want[8], card.page[0], 4U);
	(void)memcpy(&want[12], card.page[1], 4U);
	expect_reply(FEED(MF_UL_CMD_READ, 2U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_READ, 4U), MF_UL_NAK);
}

/* ---- WRITE / COMP_WRITE ---- */

/* Fails if pages 0..1, a page past the card, or a page whose static lock bit
 * is set can be written; none of them may change the card or set dirty.
 */
ZTEST(nfcs_ultralight_card, test_write_refused_nak)
{
	uint8_t before5[4];

	begin_fixture(FX_NTAG216);
	expect_nibble(FEED(MF_UL_CMD_WRITE, 1U, 1, 2, 3, 4), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_WRITE, 231U, 1, 2, 3, 4), MF_UL_NAK);
	card.page[2][2] = 0x20U; /* static lock bit 5: page 5 */
	(void)memcpy(before5, card.page[5], 4U);
	activate();
	expect_nibble(FEED(MF_UL_CMD_WRITE, 5U, 1, 2, 3, 4), MF_UL_NAK);
	zassert_mem_equal(card.page[5], before5, 4U);
	zassert_false(ul.dirty);
}

/* Fails if a write to page 2 replaces the serial bytes or clears lock bits
 * (lock bits are OR-ed; bytes 0..1 are read-only).
 */
ZTEST(nfcs_ultralight_card, test_write_static_lock_bits_or)
{
	begin_fixture(FX_NTAG216);
	card.page[2][2] = 0x08U;
	expect_nibble(FEED(MF_UL_CMD_WRITE, 2U, 0x11, 0x22, 0x10, 0x01), MF_UL_ACK);
	zassert_equal(card.page[2][0], 0xE6U, "serial byte changed");
	zassert_equal(card.page[2][1], 0x48U, "internal byte changed");
	zassert_equal(card.page[2][2], 0x18U);
	zassert_equal(card.page[2][3], 0x01U);
}

/* Fails if a page covered by a set dynamic lock bit can be written
 * (NTAG216: 16 pages per bit from page 16).
 */
ZTEST(nfcs_ultralight_card, test_write_dynamic_lock_nak)
{
	begin_fixture(FX_NTAG216);
	card.page[226][0] = 0x01U; /* pages 16..31 */
	expect_nibble(FEED(MF_UL_CMD_WRITE, 20U, 1, 2, 3, 4), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_WRITE, 32U, 1, 2, 3, 4), MF_UL_ACK);
}

/* Fails if COMPATIBILITY_WRITE is not two-part: A0 p -> ACK, then 16 bytes ->
 * ACK, page p = the first 4 of them, dirty set.
 */
ZTEST(nfcs_ultralight_card, test_comp_write_two_part)
{
	uint8_t data[16];

	for (uint8_t i = 0U; i < sizeof(data); i++) {
		data[i] = (uint8_t)(0x40U + i);
	}
	begin_fixture(FX_NTAG216);
	expect_nibble(FEED(MF_UL_CMD_COMP_WRITE, 6U), MF_UL_ACK);
	zassert_false(ul.dirty, "nothing written yet");
	expect_nibble(feed(data, sizeof(data)), MF_UL_ACK);
	zassert_mem_equal(card.page[6], data, 4U);
	zassert_true(ul.dirty);
}

/* Fails if the second COMP_WRITE part of the wrong size is accepted, or if a
 * HLTA between the parts does not cancel the write.
 */
ZTEST(nfcs_ultralight_card, test_comp_write_cancelled)
{
	uint8_t data[16] = {0x77};
	uint8_t before6[4];

	begin_fixture(FX_NTAG216);
	(void)memcpy(before6, card.page[6], 4U);
	expect_nibble(FEED(MF_UL_CMD_COMP_WRITE, 6U), MF_UL_ACK);
	expect_nibble(feed(data, 15U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_COMP_WRITE, 6U), MF_UL_ACK);
	zassert_equal(FEED(0x50, 0x00), MIMC_STEP_SLEEP, "HLTA");
	activate();
	expect_silent_reset(feed(data, sizeof(data))); /* no part 1 pending */
	zassert_mem_equal(card.page[6], before6, 4U);
	zassert_false(ul.dirty);
}

/* ---- PWD_AUTH ---- */

/* Fails if the right password is not answered with PACK and unlocks the
 * protected pages (NTAG213_locked: PWD 953F52FF).
 */
ZTEST(nfcs_ultralight_card, test_pwd_auth_ok)
{
	begin_fixture(FX_NTAG213_LOCKED);
	expect_reply(FEED(MF_UL_CMD_PWD_AUTH, 0x95, 0x3F, 0x52, 0xFF), card.page[44], 2U);
	zassert_true(ul.authenticated);
	expect_reply(FEED(MF_UL_CMD_READ, 4U), card.page[4], 16U);
	zassert_false(ul.dirty, "AUTHLIM 0: no attempt counted");
}

/* Fails if a wrong password with AUTHLIM 0 is not a plain NAK, or counts an
 * attempt (UL11: AUTHLIM 0).
 */
ZTEST(nfcs_ultralight_card, test_pwd_auth_wrong_nak)
{
	begin_fixture(FX_UL11);
	expect_nibble(FEED(MF_UL_CMD_PWD_AUTH, 0x00, 0x00, 0x00, 0x00), MF_UL_NAK);
	zassert_false(ul.authenticated);
	zassert_equal(card.auth_attempts, 0U);
	zassert_false(ul.dirty);
}

/* Fails if AUTHLIM is not enforced (NTAG215: AUTHLIM 7, PWD 00000000):
 * wrong passwords 1..6 are NAKed and counted (dirty), the 7th reaches the
 * limit and is answered AUTH_NAK, and then even the right password is.
 */
ZTEST(nfcs_ultralight_card, test_pwd_auth_authlim_lock)
{
	begin_fixture(FX_NTAG215);
	zassert_equal(mf_ultralight_authlim(&card), 7U);
	for (uint32_t i = 1U; i <= 6U; i++) {
		expect_nibble(FEED(MF_UL_CMD_PWD_AUTH, 0x01, 0x02, 0x03, 0x04), MF_UL_NAK);
		zassert_equal(card.auth_attempts, i);
		activate();
	}
	zassert_true(ul.dirty);
	expect_nibble(FEED(MF_UL_CMD_PWD_AUTH, 0x01, 0x02, 0x03, 0x04), MF_UL_AUTH_NAK);
	zassert_equal(card.auth_attempts, 7U);
	activate();
	expect_nibble(FEED(MF_UL_CMD_PWD_AUTH, 0x00, 0x00, 0x00, 0x00), MF_UL_AUTH_NAK);
	zassert_false(ul.authenticated);
	zassert_equal(card.auth_attempts, 7U);
}

/* Fails if a right password does not reset the attempt count (dirty). */
ZTEST(nfcs_ultralight_card, test_pwd_auth_ok_resets_attempts)
{
	begin_fixture(FX_NTAG215);
	card.auth_attempts = 3U;
	expect_reply(FEED(MF_UL_CMD_PWD_AUTH, 0x00, 0x00, 0x00, 0x00), card.page[134], 2U);
	zassert_equal(card.auth_attempts, 0U);
	zassert_true(ul.dirty);
}

static void expect_write_refused(uint8_t page);

/* NTAG213_locked as `nfc read` saves it without the password: pages from
 * @p pages_read on were never read, so the PWD page (43) is zeros. A zero
 * PWD_AUTH must be NAKed (the password is unknown), must not authenticate or
 * touch the attempt count, and the protected pages stay closed.
 */
static void expect_unknown_pwd_refused(uint16_t pages_read)
{
	zassert_ok(fixture_load(FX_NTAG213_LOCKED, &card));
	card.pages_read = pages_read;
	(void)memset(card.page[43], 0, MF_UL_PAGE_SIZE);
	card.page[42][0] |= 0x02U; /* AUTHLIM 2: a counted attempt would show */
	zassert_equal(mf_ultralight_authlim(&card), 2U);
	begin_card();
	for (uint32_t i = 0U; i < 5U; i++) {
		/* NAK every time, never AUTH_NAK: AUTHLIM is never reached */
		expect_nibble(FEED(MF_UL_CMD_PWD_AUTH, 0x00, 0x00, 0x00, 0x00), MF_UL_NAK);
		zassert_false(ul.authenticated, "pages_read %u: authenticated", pages_read);
		zassert_equal(card.auth_attempts, 0U, "pages_read %u try %u", pages_read, i);
		zassert_false(ul.dirty, "pages_read %u try %u: dirty", pages_read, i);
		activate();
	}
	expect_nibble(FEED(MF_UL_CMD_READ, 4U), MF_UL_NAK);
	activate();
	expect_write_refused(5U);
}

/* Fails if h_pwd_auth compares against a PWD page that was never read
 * (audit M1), or counts the refused tries against AUTHLIM (set to 2 here):
 * NTAG213_locked with pages_read 4 (stopped at AUTH0) and
 * pages_total - 2 (PWD/PACK unread).
 */
ZTEST(nfcs_ultralight_card, test_pwd_auth_unknown_password_nak)
{
	expect_unknown_pwd_refused(4U);
	expect_unknown_pwd_refused(45U - 2U);
}

/* ---- counters, tearing, signature, version ---- */

/* Fails if INCR_CNT does not add the 24-bit LE value (ACK, dirty), READ_CNT
 * does not return it LE, or an overflowing increment is not NAKed (UL11).
 */
ZTEST(nfcs_ultralight_card, test_incr_cnt_read_cnt)
{
	static const uint8_t want[3] = {0x05, 0x01, 0x00};

	begin_fixture(FX_UL11);
	expect_nibble(FEED(MF_UL_CMD_INCR_CNT, 1U, 0x05, 0x01, 0x00, 0x00), MF_UL_ACK);
	zassert_equal(card.counter[1], 0x105U);
	zassert_true(ul.dirty);
	expect_reply(FEED(MF_UL_CMD_READ_CNT, 1U), want, sizeof(want));
	card.counter[0] = MF_UL_COUNTER_MAX;
	expect_nibble(FEED(MF_UL_CMD_INCR_CNT, 0U, 0x01, 0x00, 0x00, 0x00), MF_UL_NAK);
	zassert_equal(card.counter[0], MF_UL_COUNTER_MAX);
	activate();
	expect_nibble(FEED(MF_UL_CMD_READ_CNT, 3U), MF_UL_NAK);
}

/* Fails if NTAG21x READ_CNT answers anything but counter 2 when NFC_CNT_EN is
 * set, or answers it unauthenticated when NFC_CNT_PWD_PROT is set (NTAG215
 * ACCESS 5F: both set).
 */
ZTEST(nfcs_ultralight_card, test_read_cnt_ntag_single_counter)
{
	static const uint8_t want[3] = {0x00, 0x00, 0x00};

	begin_fixture(FX_NTAG215);
	expect_nibble(FEED(MF_UL_CMD_READ_CNT, 2U), MF_UL_NAK);
	activate();
	expect_reply(FEED(MF_UL_CMD_PWD_AUTH, 0x00, 0x00, 0x00, 0x00), card.page[134], 2U);
	expect_reply(FEED(MF_UL_CMD_READ_CNT, 2U), want, sizeof(want));
	expect_nibble(FEED(MF_UL_CMD_READ_CNT, 0U), MF_UL_NAK);
}

/* Fails if the NTAG21x NFC counter (counter 2, NFC_CNT_EN) is not counted on
 * the first READ of a field, or is counted twice in one field.
 */
ZTEST(nfcs_ultralight_card, test_nfc_counter_once_per_field)
{
	begin_fixture(FX_NTAG215);
	card.page[132][0] = MF_UL_ACCESS_CNT_EN; /* no PWD protection */
	(void)FEED(MF_UL_CMD_READ, 0U);
	(void)FEED(MF_UL_CMD_READ, 4U);
	zassert_equal(card.counter[2], 1U);
	zassert_true(ul.dirty);
	zassert_equal(event(MIMC_EMUL_EV_FIELD_OFF), MIMC_STEP_SLEEP);
	activate();
	(void)FEED(MF_UL_CMD_READ, 0U);
	zassert_equal(card.counter[2], 2U);
}

/* Fails if CHECK_TEARING does not return the flag, or an NTAG21x answers any
 * flag but 2.
 */
ZTEST(nfcs_ultralight_card, test_check_tearing)
{
	static const uint8_t bd = 0xBDU;
	const uint8_t zero = 0x00U;

	begin_fixture(FX_UL11);
	expect_reply(FEED(MF_UL_CMD_CHECK_TEARING, 1U), &bd, 1U);
	expect_nibble(FEED(MF_UL_CMD_CHECK_TEARING, 3U), MF_UL_NAK);
	begin_fixture(FX_NTAG216);
	expect_nibble(FEED(MF_UL_CMD_CHECK_TEARING, 0U), MF_UL_NAK);
	activate();
	expect_reply(FEED(MF_UL_CMD_CHECK_TEARING, 2U), &zero, 1U);
}

/* Fails if READ_SIG does not return the 32-byte signature, or if a type
 * without it (UL-C) answers instead of staying silent and going IDLE.
 */
ZTEST(nfcs_ultralight_card, test_read_sig)
{
	begin_fixture(FX_NTAG215);
	expect_reply(FEED(MF_UL_CMD_READ_SIG, 0x00), card.signature, MF_UL_SIGNATURE_SIZE);
	begin_fixture(FX_ULC);
	expect_silent_reset(FEED(MF_UL_CMD_READ_SIG, 0x00));
}

/* Fails if GET_VERSION does not return the 8 version bytes, or if a type
 * without it (UL-C) answers instead of staying silent and going IDLE.
 */
ZTEST(nfcs_ultralight_card, test_get_version)
{
	begin_fixture(FX_UL11);
	expect_reply(FEED(MF_UL_CMD_GET_VERSION), card.version, MF_UL_VERSION_SIZE);
	begin_fixture(FX_ULC);
	expect_silent_reset(FEED(MF_UL_CMD_GET_VERSION));
}

/* Fails if an unknown command (VCSL, a deferred one) or a known command of the
 * wrong length is answered: silent, RESET.
 */
ZTEST(nfcs_ultralight_card, test_unknown_command_silent)
{
	uint8_t vcsl[21] = {0x4B};

	begin_fixture(FX_UL11);
	expect_silent_reset(feed(vcsl, sizeof(vcsl)));
	activate();
	expect_silent_reset(FEED(MF_UL_CMD_READ, 0U, 0U));
}

/* ---- FAST_READ ---- */

/* Fails if FAST_READ can answer more than fits the 3A tx buffer with its
 * CRC_A: MF_UL_FAST_READ_MAX_PAGES pages are answered (with room for the
 * CRC_A), one more is NAKed, and 3A 00 FF on NTAG216 is NAKed.
 */
ZTEST(nfcs_ultralight_card, test_fast_read_capped)
{
	const uint8_t cap_pages = (uint8_t)MF_UL_FAST_READ_MAX_PAGES;

	begin_fixture(FX_NTAG216);
	TC_PRINT("FAST_READ cap: %u pages (3A buffer %u B)\n", cap_pages,
		 (unsigned int)CONFIG_MIMC_ISO14443_3A_BUF_SIZE);
	expect_reply(FEED(MF_UL_CMD_FAST_READ, 4U, (uint8_t)(4U + cap_pages - 1U)), card.page[4],
		     (size_t)cap_pages * MF_UL_PAGE_SIZE);
	zassert_true(cap.room >= MIMC_CRC_A_SIZE, "no room for CRC_A: %u", cap.room);
	expect_nibble(FEED(MF_UL_CMD_FAST_READ, 4U, (uint8_t)(4U + cap_pages)), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_FAST_READ, 0x00, 0xFF), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_FAST_READ, 0x06, 0x05), MF_UL_NAK);
}

/* Fails if FAST_READ ignores protection (NTAG213_locked: AUTH0 4). */
ZTEST(nfcs_ultralight_card, test_fast_read_protected_nak)
{
	begin_fixture(FX_NTAG213_LOCKED);
	expect_reply(FEED(MF_UL_CMD_FAST_READ, 0U, 3U), card.page[0], 16U);
	expect_nibble(FEED(MF_UL_CMD_FAST_READ, 0U, 4U), MF_UL_NAK);
}

/* Fails if an Ultralight AES card serves the pages from AUTH0 without authentication: the
 * emulated card has no AES handshake, so from AUTH0 (CFG0 byte 3, page 29h) every write is
 * refused, and with PROT (CFG1 byte 0 bit 7, page 2Ah) every read; below AUTH0 both work.
 */
ZTEST(nfcs_ultralight_card, test_ul_aes_protects_from_auth0)
{
	uint8_t before[4];

	zassert_ok(fixture_load(FX_UL_AES, &card));
	card.page[0x29][MF_UL_CFG0_AUTH0] = 5U;
	card.page[0x2A][MF_UL_CFG1_ACCESS] = 0U;
	begin_card();
	expect_reply(FEED(MF_UL_CMD_READ, 5U), card.page[5], 16U);
	activate();
	(void)memcpy(before, card.page[5], sizeof(before));
	expect_nibble(FEED(MF_UL_CMD_WRITE, 5U, 1, 2, 3, 4), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_COMP_WRITE, 5U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_WRITE, 4U, 1, 2, 3, 4), MF_UL_ACK);
	zassert_mem_equal(card.page[5], before, sizeof(before));

	card.page[0x2A][MF_UL_CFG1_ACCESS] = MF_UL_ACCESS_PROT;
	begin_card();
	expect_nibble(FEED(MF_UL_CMD_READ, 5U), MF_UL_NAK);
	activate();
	expect_nibble(FEED(MF_UL_CMD_FAST_READ, 0U, 5U), MF_UL_NAK);
	activate();
	expect_reply(FEED(MF_UL_CMD_FAST_READ, 0U, 4U), card.page[0], 20U);
}

/* ---- Ultralight C 3DES ---- */

static void ulc_key_00_0f(void)
{
	for (uint8_t i = 0U; i < MF_UL_ULC_KEY_SIZE; i++) {
		card.page[MF_UL_ULC_KEY_PAGE + (i / 4U)][i % 4U] = i;
	}
}

/* Fails if the UL-C mutual authentication differs from the T3/T8 known
 * answer (K = 00..0F, RndB = B0..B7, RndA = A0..A7):
 * 1A 00 -> AF 15B346EC93F9373D;
 * AF 66A723BA016CB16E DFC3D3D93E4FAF90 -> 00 EA6D100382A49A02.
 */
ZTEST(nfcs_ultralight_card, test_ulc_auth_kat)
{
	static const uint8_t want1[9] = {0xAF, 0x15, 0xB3, 0x46, 0xEC, 0x93, 0xF9, 0x37, 0x3D};
	static const uint8_t step2[17] = {
		0xAF, 0x66, 0xA7, 0x23, 0xBA, 0x01, 0x6C, 0xB1, 0x6E,
		0xDF, 0xC3, 0xD3, 0xD9, 0x3E, 0x4F, 0xAF, 0x90,
	};
	static const uint8_t want2[9] = {0x00, 0xEA, 0x6D, 0x10, 0x03, 0x82, 0xA4, 0x9A, 0x02};

	zassert_ok(fixture_load(FX_ULC, &card));
	ulc_key_00_0f();
	begin_card();
	kat_begin((const uint8_t[]){0xB0U}, 1U);
	expect_reply(FEED(MF_UL_CMD_AUTH, 0x00), want1, sizeof(want1));
	kat_reset();
	zassert_false(ul.authenticated);
	expect_reply(feed(step2, sizeof(step2)), want2, sizeof(want2));
	zassert_true(ul.authenticated);
	/* Round 1 (L5): no RndB nor ek(RndB) left once the handshake is done. */
	zassert_mem_equal(ul.rndb, (const uint8_t[8]){0U}, 8U, "RndB kept after auth");
	zassert_mem_equal(ul.encb, (const uint8_t[8]){0U}, 8U, "ek(RndB) kept after auth");
}

/* Fails if a step 2 that does not hold RndB' (wrong key) is accepted: NAK,
 * not authenticated, and the protected pages stay closed (UL-C fixture:
 * AUTH0 5, AUTH1 0: reads protected too).
 */
ZTEST(nfcs_ultralight_card, test_ulc_auth_wrong_key_nak)
{
	uint8_t step2[17] = {0xAF};

	begin_fixture(FX_ULC);
	expect_nibble(FEED(MF_UL_CMD_READ, 5U), MF_UL_NAK);
	activate();
	(void)FEED(MF_UL_CMD_AUTH, 0x00);
	zassert_equal(cap.bits, 9U * 8U);
	expect_nibble(feed(step2, sizeof(step2)), MF_UL_NAK);
	zassert_false(ul.authenticated);
}

/* Fails if an aborted UL-C handshake (1A 00, then HLTA, field off or a
 * NAKed frame, or the session ends: ABORTED) leaves RndB or ek(RndB) in the
 * listener (audit L5; white-box).
 */
ZTEST(nfcs_ultralight_card, test_ulc_aborted_auth_wipes_rndb)
{
	static const uint8_t zero[8] = {0U};

	begin_fixture(FX_ULC);
	(void)FEED(MF_UL_CMD_AUTH, 0x00);
	zassert_equal(cap.bits, 9U * 8U);
	zassert_equal(FEED(0x50, 0x00), MIMC_STEP_SLEEP);
	zassert_mem_equal(ul.rndb, zero, sizeof(zero), "RndB kept after HLTA");
	zassert_mem_equal(ul.encb, zero, sizeof(zero), "ek(RndB) kept after HLTA");

	activate();
	(void)FEED(MF_UL_CMD_AUTH, 0x00);
	zassert_equal(event(MIMC_EMUL_EV_FIELD_OFF), MIMC_STEP_SLEEP);
	zassert_mem_equal(ul.rndb, zero, sizeof(zero), "RndB kept after field off");
	zassert_mem_equal(ul.encb, zero, sizeof(zero), "ek(RndB) kept after field off");

	activate();
	(void)FEED(MF_UL_CMD_AUTH, 0x00);
	expect_nibble(FEED(MF_UL_CMD_READ, 0xFFU), MF_UL_NAK);
	zassert_mem_equal(ul.rndb, zero, sizeof(zero), "RndB kept after a NAK");
	zassert_mem_equal(ul.encb, zero, sizeof(zero), "ek(RndB) kept after a NAK");

	activate();
	(void)FEED(MF_UL_CMD_AUTH, 0x00);
	(void)event(MIMC_EMUL_EV_ABORTED);
	zassert_mem_equal(ul.rndb, zero, sizeof(zero), "RndB kept after ABORTED");
	zassert_mem_equal(ul.encb, zero, sizeof(zero), "ek(RndB) kept after ABORTED");
}

/* Fails if the 3DES key pages are ever readable, even authenticated. */
ZTEST(nfcs_ultralight_card, test_ulc_key_pages_never_readable)
{
	begin_fixture(FX_ULC);
	ul.authenticated = true;
	expect_nibble(FEED(MF_UL_CMD_READ, MF_UL_ULC_KEY_PAGE), MF_UL_NAK);
}

/* ---- HLTA / field ---- */

/* Fails if HLTA or field off do not clear the authentication, or return
 * anything but SLEEP (the card stays halted: only WUPA or a field cycle wakes
 * it, so listening must not restart).
 */
ZTEST(nfcs_ultralight_card, test_hlta_and_field_off_reset_auth)
{
	begin_fixture(FX_NTAG213_LOCKED);
	(void)FEED(MF_UL_CMD_PWD_AUTH, 0x95, 0x3F, 0x52, 0xFF);
	zassert_true(ul.authenticated);
	zassert_equal(FEED(0x50, 0x00), MIMC_STEP_SLEEP);
	zassert_false(ul.authenticated);
	zassert_equal(ul.state, MF_UL_LISTENER_IDLE);
	activate();
	(void)FEED(MF_UL_CMD_PWD_AUTH, 0x95, 0x3F, 0x52, 0xFF);
	zassert_equal(event(MIMC_EMUL_EV_FIELD_OFF), MIMC_STEP_SLEEP);
	zassert_false(ul.authenticated);
	zassert_equal(ul.state, MF_UL_LISTENER_IDLE);
}

/* ---- refused writes ---- */

/* WRITE @p page with 1,2,3,4: NAKed, the page unchanged, dirty still false. */
static void expect_write_refused(uint8_t page)
{
	uint8_t before_page[MF_UL_PAGE_SIZE];

	(void)memcpy(before_page, card.page[page], sizeof(before_page));
	expect_nibble(FEED(MF_UL_CMD_WRITE, page, 1, 2, 3, 4), MF_UL_NAK);
	zassert_mem_equal(card.page[page], before_page, sizeof(before_page), "page %u", page);
	zassert_false(ul.dirty, "page %u: dirty", page);
	activate();
}

/* Fails if pages from AUTH0 can be written without PWD_AUTH (NTAG213_locked:
 * AUTH0 4, PROT 1).
 */
ZTEST(nfcs_ultralight_card, test_write_past_auth0_refused_unauthenticated)
{
	begin_fixture(FX_NTAG213_LOCKED);
	expect_write_refused(4U);
	expect_write_refused(5U);
}

/* Fails if PROT = 0 (read open) also opens writes: NTAG215 (AUTH0 4, PROT 0)
 * answers READ 4 but NAKs WRITE 4 and WRITE 10 without PWD_AUTH.
 */
ZTEST(nfcs_ultralight_card, test_write_past_auth0_refused_prot0_read_ok)
{
	begin_fixture(FX_NTAG215);
	zassert_false(mf_ultralight_prot(&card));
	zassert_equal(mf_ultralight_auth0(&card), 4U);
	expect_reply(FEED(MF_UL_CMD_READ, 4U), card.page[4], 16U);
	ul.dirty = false; /* that READ counted the NFC counter (ACCESS 5F: NFC_CNT_EN) */
	expect_write_refused(4U);
	expect_write_refused(10U);
}

/* Fails if CFGLCK does not lock the two config pages against writes (NTAG216,
 * AUTH0 FF: nothing else protected); without CFGLCK the same write is ACKed.
 */
ZTEST(nfcs_ultralight_card, test_write_cfglck_refused)
{
	begin_fixture(FX_NTAG216);
	card.page[228][0] = MF_UL_ACCESS_CFGLCK;
	expect_write_refused(227U);
	expect_write_refused(228U);
	card.page[228][0] = 0x00U;
	expect_nibble(FEED(MF_UL_CMD_WRITE, 227U, 0x04, 0x00, 0x00, 0xFF), MF_UL_ACK);
}

/* Fails if UL-C AUTH1 = 1 (write-only protection) blocks reads or allows
 * writes from AUTH0 (fixture AUTH0 5).
 */
ZTEST(nfcs_ultralight_card, test_ulc_auth1_write_only)
{
	zassert_ok(fixture_load(FX_ULC, &card));
	card.page[43][0] = 0x01U;
	begin_card();
	expect_reply(FEED(MF_UL_CMD_READ, 5U), card.page[5], 16U);
	expect_write_refused(5U);
}

/* Fails if COMPATIBILITY_WRITE part 1 is ACKed on a protected page. */
ZTEST(nfcs_ultralight_card, test_comp_write_protected_nak)
{
	begin_fixture(FX_NTAG213_LOCKED);
	expect_nibble(FEED(MF_UL_CMD_COMP_WRITE, 5U), MF_UL_NAK);
	zassert_false(ul.dirty);
}

/* Fails if an INCR_CNT of 0 (no change) marks the model dirty. */
ZTEST(nfcs_ultralight_card, test_incr_cnt_zero_not_dirty)
{
	begin_fixture(FX_UL11);
	expect_nibble(FEED(MF_UL_CMD_INCR_CNT, 0U, 0x00, 0x00, 0x00, 0x00), MF_UL_ACK);
	zassert_false(ul.dirty);
}

/* ---- the read of mf_ultralight_nfcs.c against the listener as the card ----
 *
 * The exchange below is what the stack gives a family (nfcs_rw_exchange(), rw.h): one command,
 * the reply or an error. A card that sent a NAK is idle, and the stack activates a card again
 * for a READ or a WRITE only, then sends it once more; any other command to an idle card gets
 * no answer (-ETIMEDOUT). The card is the listener behind the capture of its 3A filter.
 */

static struct mimc_card dev;
static struct mimc_l3_poll_creds creds;

#define LOG_MAX 512U
static uint16_t log_n;
static uint8_t log_cmd[LOG_MAX];
static uint8_t last_af[17];
static uint8_t last_af_reply[9];
static bool short_version; /* GET_VERSION answers one byte too few */
static bool short_read;    /* READ answers one byte too few */
static bool short_sig;     /* READ_SIG answers one byte too few */
static bool damage_proof;  /* the card's answer to the second 3DES step is damaged */
static bool wrap_past_end;   /* a READ past the last page rolls over to page 0 (no NAK) */
static bool silent_past_end; /* a READ past the last page is not answered */

static void knobs_reset(void)
{
	short_version = false;
	short_read = false;
	short_sig = false;
	damage_proof = false;
	wrap_past_end = false;
	silent_past_end = false;
}

static uint32_t sent(uint8_t cmd)
{
	uint32_t n = 0U;

	for (uint16_t i = 0U; i < log_n; i++) {
		if (log_cmd[i] == cmd) {
			n++;
		}
	}
	return n;
}

static int card_xchg(void *c, struct nfcs_xfer *x)
{
	const uint8_t cmd = x->tx[0];
	size_t n;

	ARG_UNUSED(c);
	if (log_n < LOG_MAX) {
		log_cmd[log_n++] = cmd;
	}
	if (ul.state != MF_UL_LISTENER_ACTIVE) {
		if ((cmd != MF_UL_CMD_READ) && (cmd != MF_UL_CMD_WRITE)) {
			return -ETIMEDOUT;
		}
		activate();
	}
	if ((cmd == MF_UL_CMD_READ) && (x->tx_len == 2U) && (x->tx[1] >= card.pages_total) &&
	    (silent_past_end || wrap_past_end)) {
		const uint8_t again[2] = {MF_UL_CMD_READ, (uint8_t)(x->tx[1] % card.pages_total)};

		if (silent_past_end) {
			return -ETIMEDOUT;
		}
		(void)feed(again, sizeof(again));
	} else {
		(void)feed(x->tx, x->tx_len);
	}
	if (cap.bits == NO_SEND) {
		return -ETIMEDOUT;
	}
	n = ((size_t)cap.bits + 7U) / 8U;
	if (n > x->rx_cap) {
		return -EMSGSIZE;
	}
	(void)memcpy(x->rx, cap.data, n);
	if ((cmd == MF_UL_CMD_AUTH_CONT) && (x->tx_len == sizeof(last_af)) &&
	    (n == sizeof(last_af_reply))) {
		(void)memcpy(last_af, x->tx, sizeof(last_af));
		(void)memcpy(last_af_reply, x->rx, sizeof(last_af_reply));
		if (damage_proof) {
			x->rx[8] ^= 0xFFU;
		}
	}
	if ((short_version && (cmd == MF_UL_CMD_GET_VERSION)) ||
	    (short_read && (cmd == MF_UL_CMD_READ)) ||
	    (short_sig && (cmd == MF_UL_CMD_READ_SIG))) {
		n--;
	}
	x->rx_len = n;
	x->rx_last_bits = (uint8_t)(cap.bits % 8U);
	return 0;
}

/* The read of the card that is begun and selected, with the saved credentials @p auth. */
static int read_card(const struct mimc_auth *auth)
{
	const struct mimc_nfcs_io io = {.xchg = card_xchg, .max_xfer = 64U};
	int ret;

	mimc_protocol_creds_copy(&creds, auth);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	log_n = 0U;
	ret = mf_ultralight_nfcs_read(&io, &dev, &creds);
	mimc_protocol_creds_wipe(&creds);
	return ret;
}

/* The read of a range of pages (first and last), private to mimc/src:
 * no public function or session has one.
 */
static int read_card_range(const struct mimc_auth *auth, uint16_t first, uint16_t last)
{
	const struct mimc_nfcs_io io = {.xchg = card_xchg, .max_xfer = 64U};
	int ret;

	mimc_protocol_creds_copy(&creds, auth);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	log_n = 0U;
	ret = mf_ultralight_nfcs_read_range(&io, &dev, &creds, first, last);
	mimc_protocol_creds_wipe(&creds);
	return ret;
}

/* The model the read gave is the card's but for what a reader cannot learn: PWD and PACK (zeros
 * on air unless the card accepted a password).
 */
static void expect_read_equals_card(const struct mf_ultralight_data *d)
{
	const uint32_t f = mf_ultralight_features(card.type);
	const int cfg = mf_ultralight_config_page(card.type);

	/* PWD and PACK read as zeros: a read of a card whose password the reader does not know (the
	 * default one is not the card's) is two pages short, as the Flipper Zero firmware's.
	 */
	const bool default_pwd = (cfg >= 0) && (mf_ultralight_authlim(&card) == 0U) &&
				 (card.page[cfg + (int)MF_UL_CFG_PWD_OFFSET][0] == 0xFFU) &&
				 (card.page[cfg + (int)MF_UL_CFG_PWD_OFFSET][3] == 0xFFU);
	const uint16_t want_read = (uint16_t)(((f & MF_UL_F_PWD_AUTH) != 0U) && !default_pwd
						      ? (card.pages_total - 2U)
						      : card.pages_total);

	zassert_equal(d->type, card.type, "type %u", d->type);
	zassert_equal(d->pages_total, card.pages_total);
	zassert_equal(d->pages_read, want_read, "pages_read %u, want %u", d->pages_read, want_read);
	zassert_mem_equal(d->version, card.version, MF_UL_VERSION_SIZE);
	if ((f & MF_UL_F_READ_SIGNATURE) != 0U) {
		zassert_mem_equal(d->signature, card.signature, MF_UL_SIGNATURE_SIZE);
	}
	if (((f & MF_UL_F_READ_COUNTER) != 0U) && ((f & MF_UL_F_SINGLE_COUNTER) == 0U)) {
		for (uint8_t i = 0U; i < MF_UL_COUNTER_NUM; i++) {
			zassert_equal(d->counter[i], card.counter[i], "counter %u", i);
		}
	}
	if ((f & MF_UL_F_CHECK_TEARING) != 0U) {
		for (uint8_t i = 0U; i < MF_UL_TEARING_NUM; i++) {
			zassert_equal(d->tearing[i], card.tearing[i], "tearing %u", i);
		}
	}
	for (uint16_t p = 0U; p < d->pages_read; p++) {
		if ((cfg >= 0) && ((f & MF_UL_F_PWD_AUTH) != 0U) &&
		    ((p == (uint16_t)(cfg + (int)MF_UL_CFG_PWD_OFFSET)) ||
		     (p == (uint16_t)(cfg + (int)MF_UL_CFG_PACK_OFFSET)))) {
			continue;
		}
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Fails if a read of UL11, UL21, NTAG210, NTAG212 or NTAG216 does not give the card: the type
 * from GET_VERSION, the signature, the counters (24 bits, little endian), the tearing flags and
 * every page.
 */
ZTEST(nfcs_ultralight_card, test_read_of_the_fixtures_gives_the_card)
{
	static const enum fixture_id ids[] = {FX_UL11, FX_UL21, FX_NTAG210, FX_NTAG212, FX_NTAG216};

	for (size_t i = 0U; i < ARRAY_SIZE(ids); i++) {
		zassert_ok(fixture_load(ids[i], &card), "%s", fixtures[ids[i]].name);
		if (((mf_ultralight_features(card.type) & MF_UL_F_READ_COUNTER) != 0U) &&
		    ((mf_ultralight_features(card.type) & MF_UL_F_SINGLE_COUNTER) == 0U)) {
			card.counter[0] = 0x123456U;
			card.counter[2] = 0x00ABCDU;
		}
		begin_card();
		zassert_ok(read_card(NULL), "%s", fixtures[ids[i]].name);
		expect_read_equals_card(&dev.data.mf_ultralight);
	}
}

/* Fails if an NTAG210 or NTAG212 (PWD_AUTH, no default password on the card) is not two pages
 * short without the password (PWD and PACK read as zeros: pages_read - 2, never a wrap below 0)
 * and whole with the card's own.
 */
ZTEST(nfcs_ultralight_card, test_a_full_read_without_the_password_is_two_pages_short)
{
	static const uint8_t zero_pwd[MF_UL_PWD_SIZE] = {0U};
	static const enum fixture_id ids[] = {FX_NTAG210, FX_NTAG212};
	const struct mimc_auth keyed = {.ul_pwd = zero_pwd};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	for (size_t i = 0U; i < ARRAY_SIZE(ids); i++) {
		zassert_ok(fixture_load(ids[i], &card), "%s", fixtures[ids[i]].name);
		begin_card();
		zassert_ok(read_card(NULL), "%s", fixtures[ids[i]].name);
		zassert_equal(d->pages_read + 2U, d->pages_total, "%s: unkeyed %u of %u",
			      fixtures[ids[i]].name, d->pages_read, d->pages_total);
		begin_card();
		zassert_ok(read_card(&keyed), "%s", fixtures[ids[i]].name);
		zassert_equal(d->pages_read, d->pages_total, "%s: keyed %u of %u",
			      fixtures[ids[i]].name, d->pages_read, d->pages_total);
	}
}

/* Fails if a card that answers neither GET_VERSION nor the Ultralight C probe is not the
 * original Ultralight of 16 pages.
 */
ZTEST(nfcs_ultralight_card, test_a_card_without_probes_is_the_original_ultralight)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL11, &card));
	card.type = MF_UL_TYPE_ORIGIN;
	card.pages_total = 16U;
	card.pages_read = 16U;
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, MF_UL_TYPE_ORIGIN, "%u", d->type);
	zassert_equal(d->pages_total, 16U);
	zassert_equal(d->pages_read, 16U);
	for (uint16_t p = 0U; p < 16U; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Fails if a GET_VERSION answer of seven bytes is taken as a version instead of a failed probe
 * (the next probes run, the card is the original Ultralight).
 */
ZTEST(nfcs_ultralight_card, test_a_short_version_is_a_failed_probe)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL11, &card));
	begin_card();
	short_version = true;
	zassert_ok(read_card(NULL));
	short_version = false;
	zassert_equal(d->type, MF_UL_TYPE_ORIGIN, "%u", d->type);
	zassert_equal(d->pages_read, 16U);
}

/* Fails if a READ answer of 15 bytes is stored or does not end the read with -EBADMSG
 * (a reply of the wrong size, not a NAK, which is a refusal); nothing is stored.
 */
ZTEST(nfcs_ultralight_card, test_a_short_read_is_not_stored)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL11, &card));
	begin_card();
	short_read = true;
	zassert_equal(read_card(NULL), -EBADMSG);
	short_read = false;
	zassert_equal(d->pages_read, 0U);
}

/* Fails if a range of pages is not honoured: pages 0 to 7 only, pages_read 8, the pages after it
 * untouched, and no default-password step or adjustment of a partial range (the whole card of an
 * UL11 is sent PWD_AUTH with FFFFFFFF).
 */
ZTEST(nfcs_ultralight_card, test_a_range_of_pages_is_read_and_no_more)
{
	static const uint8_t zero[MF_UL_PAGE_SIZE] = {0U};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL11, &card));
	begin_card();
	zassert_ok(read_card_range(NULL, 0U, 7U));
	zassert_equal(d->type, MF_UL_TYPE_UL11);
	zassert_equal(d->pages_read, 8U, "%u", d->pages_read);
	for (uint16_t p = 0U; p < 8U; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
	for (uint16_t p = 8U; p < 20U; p++) {
		zassert_mem_equal(d->page[p], zero, MF_UL_PAGE_SIZE, "page %u", p);
	}
	zassert_equal(sent(MF_UL_CMD_PWD_AUTH), 0U, "a guess in a range read");
}

/* Fails if a range that starts past the card (UL11 has 20 pages) is not -EINVAL, or reads a page.
 */
ZTEST(nfcs_ultralight_card, test_a_range_past_the_card_is_einval)
{
	zassert_ok(fixture_load(FX_UL11, &card));
	begin_card();
	zassert_equal(read_card_range(NULL, 20U, 30U), -EINVAL);
	zassert_equal(dev.data.mf_ultralight.pages_read, 0U);
}

/* Fails if a READ_SIG answer of 31 bytes is zeroed and the read goes on instead of ending with
 * -EBADMSG, on an NTAG215, which has the command.
 */
ZTEST(nfcs_ultralight_card, test_a_short_signature_ends_the_read)
{
	zassert_ok(fixture_load(FX_NTAG215, &card));
	begin_card();
	short_sig = true;
	zassert_equal(read_card(NULL), -EBADMSG);
	short_sig = false;
}

/* ---- the size of a Type 2 tag with neither GET_VERSION nor 3DES (bench finding F-T2-1) ---- */

/* A Type 2 tag that answers neither GET_VERSION nor the Ultralight C probe, @p total pages, page
 * n = n, n, n, 5A (no page equals another), the capability container (page 3) E1 10 <cc_size> 00
 * when @p cc_size is not 0, else invalid (00 00 00 00). The listener serves it as the original
 * Ultralight of that many pages.
 */
static void make_t2t(uint16_t total, uint8_t cc_size)
{
	mf_ultralight_reset(&card);
	card.iso14443_3a = (struct iso14443_3a_data){
		.uid = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}, .uid_len = 7U,
		.atqa = {0x44, 0x00}, .sak = 0x00};
	card.type = MF_UL_TYPE_ORIGIN;
	card.pages_total = total;
	card.pages_read = total;
	for (uint16_t i = 0U; i < total; i++) {
		(void)memset(card.page[i], (int)i, 3U);
		card.page[i][3] = 0x5AU;
	}
	card.page[3][0] = (cc_size != 0U) ? 0xE1U : 0x00U;
	card.page[3][1] = (cc_size != 0U) ? 0x10U : 0x00U;
	card.page[3][2] = cc_size;
	card.page[3][3] = 0x00U;
}

/* The tag, read whole, is @p type with @p want pages, all of them the card's, and nothing was
 * written to it.
 */
static void expect_t2t(uint8_t type, uint16_t want)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, type, "type %u", d->type);
	zassert_equal(d->pages_total, want, "pages_total %u", d->pages_total);
	zassert_equal(d->pages_read, want, "pages_read %u", d->pages_read);
	for (uint16_t p = 0U; p < want; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
	zassert_equal(sent(MF_UL_CMD_WRITE), 0U, "the size probe wrote");
	zassert_false(ul.dirty, "the card was changed");
}

/* Fails if a tag whose capability container gives 160 data bytes (0x14: 4 + 40 pages) and that
 * NAKs a READ of page 44 is read as NTAG203 with 42 pages instead of the original Ultralight with
 * its 44 pages.
 */
ZTEST(nfcs_ultralight_card, test_t2t_size_comes_from_the_capability_container)
{
	make_t2t(44U, 0x14U);
	expect_t2t(MF_UL_TYPE_ORIGIN, 44U);
}

/* Fails as above for a tag whose READ past its end rolls over to page 0 and does not NAK: the
 * roll-over is the end, not more pages.
 */
ZTEST(nfcs_ultralight_card, test_t2t_size_ends_where_a_read_rolls_over)
{
	wrap_past_end = true;
	make_t2t(44U, 0x14U);
	expect_t2t(MF_UL_TYPE_ORIGIN, 44U);
}

/* Fails as above for a tag that does not answer a READ past its end. */
ZTEST(nfcs_ultralight_card, test_t2t_size_ends_where_a_read_is_silent)
{
	silent_past_end = true;
	make_t2t(44U, 0x14U);
	expect_t2t(MF_UL_TYPE_ORIGIN, 44U);
}

/* Fails if the pages that answer past the data area of the capability container (a tag with lock
 * or system pages after it: CC 0x14 is 44, the tag has 48) are not counted.
 */
ZTEST(nfcs_ultralight_card, test_t2t_size_counts_the_pages_past_the_capability_container)
{
	make_t2t(48U, 0x14U);
	expect_t2t(MF_UL_TYPE_ORIGIN, 48U);
}

/* Fails if a real NTAG203 (CC 0x12: 4 + 36 data pages, then its lock and counter pages 40 and 41,
 * a READ of page 42 NAKed) is not NTAG203 with 42 pages.
 */
ZTEST(nfcs_ultralight_card, test_a_real_ntag203_stays_ntag203)
{
	make_t2t(42U, 0x12U);
	expect_t2t(MF_UL_TYPE_NTAG203, 42U);
}

/* Fails if an NTAG203 whose READ past page 41 rolls over is not NTAG203 with 42 pages. */
ZTEST(nfcs_ultralight_card, test_a_real_ntag203_that_rolls_over_stays_ntag203)
{
	wrap_past_end = true;
	make_t2t(42U, 0x12U);
	expect_t2t(MF_UL_TYPE_NTAG203, 42U);
}

/* Fails if an invalid capability container does not take the READ 41 probe: a 44-page tag with no
 * container answers READ 41, so it is NTAG203 with 42 pages.
 */
ZTEST(nfcs_ultralight_card, test_an_invalid_capability_container_takes_the_read_41_probe)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	make_t2t(44U, 0U);
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, MF_UL_TYPE_NTAG203, "type %u", d->type);
	zassert_equal(d->pages_total, 42U);
	zassert_equal(d->pages_read, 42U, "pages_read %u", d->pages_read);
	for (uint16_t p = 0U; p < 42U; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Fails if a capability container that claims more than the tag holds (0x14 on a tag of 16
 * pages, a READ of page 43 NAKed) is believed, or does not fall back to the READ 41 probe, which
 * is NAKed too: the original Ultralight of 16 pages.
 */
ZTEST(nfcs_ultralight_card, test_a_capability_container_larger_than_the_tag_is_not_believed)
{
	make_t2t(16U, 0x14U);
	expect_t2t(MF_UL_TYPE_ORIGIN, 16U);
}

/* Fails if the size probe writes to the tag, whatever the end looks like. */
ZTEST(nfcs_ultralight_card, test_the_size_probe_never_writes)
{
	static const struct {
		uint16_t total;
		uint8_t cc;
		bool wrap;
	} tags[] = {{44U, 0x14U, false}, {44U, 0x14U, true}, {42U, 0x12U, false}, {44U, 0U, false},
		    {16U, 0x14U, false}};

	for (size_t i = 0U; i < ARRAY_SIZE(tags); i++) {
		wrap_past_end = tags[i].wrap;
		make_t2t(tags[i].total, tags[i].cc);
		begin_card();
		zassert_ok(read_card(NULL), "tag %u", (unsigned int)i);
		zassert_equal(sent(MF_UL_CMD_WRITE), 0U, "tag %u: a WRITE was sent", (unsigned int)i);
		zassert_false(ul.dirty, "tag %u: the card was changed", (unsigned int)i);
	}
}

/* An Ultralight C whose pages are all readable but the key pages (AUTH0 past the card). */
static void ulc_open_card(void)
{
	zassert_ok(fixture_load(FX_ULC, &card));
	card.page[42][0] = 0x30U;
}

/* Fails if the key pages that no reader may read end the read as an error instead of a model
 * of 44 pages.
 */
ZTEST(nfcs_ultralight_card, test_ulc_without_a_key_reads_to_the_key_pages)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	ulc_open_card();
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, MF_UL_TYPE_ULC);
	zassert_equal(d->pages_total, 48U);
	zassert_equal(d->pages_read, MF_UL_ULC_KEY_PAGE, "%u", d->pages_read);
	for (uint16_t p = 0U; p < MF_UL_ULC_KEY_PAGE; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Fails if the 3DES handshake is not 2-key 3DES-EDE-CBC with the right IV chaining, with a key
 * whose halves differ (K1 equal to K2 would be single DES and hide a mix-up of the halves). The
 * known answer (K 00..0F, RndB B0..B7 of the card, RndA A0..A7 of the reader): the reader's
 * frame AF 66A723BA016CB16E DFC3D3D93E4FAF90 and the card's answer 00 EA6D100382A49A02; the
 * key is kept in the model after the proof.
 */
ZTEST(nfcs_ultralight_card, test_ulc_3des_known_answer_with_different_key_halves)
{
	static const uint8_t key[MF_UL_ULC_KEY_SIZE] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
							0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
							0x0E, 0x0F};
	static const uint8_t want_af[17] = {0xAF, 0x66, 0xA7, 0x23, 0xBA, 0x01, 0x6C, 0xB1, 0x6E,
					    0xDF, 0xC3, 0xD3, 0xD9, 0x3E, 0x4F, 0xAF, 0x90};
	static const uint8_t want_reply[9] = {0x00, 0xEA, 0x6D, 0x10, 0x03, 0x82, 0xA4, 0x9A, 0x02};
	const struct mimc_auth auth = {.ulc_key = key};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_ULC, &card));
	ulc_key_00_0f();
	begin_card();
	kat_begin((const uint8_t[]){0xB0U, 0xA0U}, 2U);
	zassert_ok(read_card(&auth));
	kat_reset();
	zassert_mem_equal(last_af, want_af, sizeof(want_af), "the reader's frame");
	zassert_mem_equal(last_af_reply, want_reply, sizeof(want_reply), "the card's answer");
	zassert_equal(d->pages_read, 48U, "%u", d->pages_read);
	zassert_mem_equal(d->page[MF_UL_ULC_KEY_PAGE], key, sizeof(key), "the key it proved");
}

/* Fails if a card whose answer does not decrypt to RndA' (a card that does not know the key, or
 * a replay) is trusted: the key stays out of the model and the read goes on without it.
 */
ZTEST(nfcs_ultralight_card, test_ulc_card_that_proves_nothing_is_not_trusted)
{
	static const uint8_t zero_key[MF_UL_ULC_KEY_SIZE] = {0U};
	const struct mimc_auth auth = {.ulc_key = zero_key};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	ulc_open_card();
	for (uint16_t i = 0U; i < (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE); i++) {
		(void)memset(card.page[MF_UL_ULC_KEY_PAGE + i], 0, MF_UL_PAGE_SIZE);
	}
	begin_card();
	damage_proof = true;
	zassert_ok(read_card(&auth));
	damage_proof = false;
	zassert_equal(d->pages_read, MF_UL_ULC_KEY_PAGE, "%u", d->pages_read);
	zassert_equal(sent(MF_UL_CMD_AUTH_CONT), 1U, "one attempt");
}

/* Fails if a password that reaches AUTHLIM (NTAG213, limit 1) is sent twice or does not leave
 * the partial read of the pages before AUTH0, with the attempt counted on the card.
 */
ZTEST(nfcs_ultralight_card, test_a_wrong_password_at_the_limit_leaves_a_partial_read)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x01, 0x02, 0x03, 0x04};
	const struct mimc_auth auth = {.ul_pwd = wrong};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_NTAG213_LOCKED, &card));
	card.page[42][0] |= 0x01U; /* AUTHLIM 1 */
	begin_card();
	zassert_ok(read_card(&auth));
	zassert_equal(sent(MF_UL_CMD_PWD_AUTH), 1U, "PWD_AUTH sent %u times", sent(MF_UL_CMD_PWD_AUTH));
	zassert_equal(card.auth_attempts, 1U);
	zassert_true(ul.dirty, "the attempt count is the card's to keep");
	zassert_equal(d->pages_read, 4U, "%u", d->pages_read);
}

/* Fails if the right password of a card protected from page 4 is sent more than once, or does not
 * give the whole card (the right password first: PWD_AUTH goes out once and the pages above AUTH0
 * are read).
 */
ZTEST(nfcs_ultralight_card, test_the_right_password_is_sent_once_and_reads_the_whole_card)
{
	uint8_t right[MF_UL_PWD_SIZE];
	struct mimc_auth auth = {.ul_pwd = right};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_NTAG213_LOCKED, &card));
	(void)memcpy(right, card.page[mf_ultralight_config_page(card.type) + (int)MF_UL_CFG_PWD_OFFSET],
		     sizeof(right));
	begin_card();
	zassert_ok(read_card(&auth));
	zassert_equal(sent(MF_UL_CMD_PWD_AUTH), 1U, "PWD_AUTH sent %u times", sent(MF_UL_CMD_PWD_AUTH));
	zassert_equal(d->pages_read, card.pages_total, "%u of %u", d->pages_read, card.pages_total);
	/* the whole card equal to the model: main.c test_password_reads_every_page (PWD and PACK kept) */
}

/* Fails if a password that is wrong on a card with no attempt limit (NTAG216: AUTHLIM 0, the
 * configuration pages read) is followed by a guess of the default one: PWD_AUTH goes out once, and
 * the read is the card without its PWD and PACK pages.
 */
ZTEST(nfcs_ultralight_card, test_a_wrong_password_is_not_followed_by_the_default)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x11, 0x11, 0x11, 0x11};
	const struct mimc_auth auth = {.ul_pwd = wrong};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_NTAG216, &card));
	begin_card();
	zassert_ok(read_card(&auth));
	zassert_equal(sent(MF_UL_CMD_PWD_AUTH), 1U, "PWD_AUTH sent %u times", sent(MF_UL_CMD_PWD_AUTH));
	zassert_equal(d->pages_read, card.pages_total - 2U, "%u of %u", d->pages_read,
		      card.pages_total);
}

/* Fails if the default password is guessed when the configuration pages (AUTHLIM) were never
 * read: a card protected from page 4 read without a password stops there and sends no PWD_AUTH
 */
ZTEST(nfcs_ultralight_card, test_no_default_guess_when_the_config_pages_are_unread)
{
	zassert_ok(fixture_load(FX_NTAG213_LOCKED, &card));
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(dev.data.mf_ultralight.pages_read, 4U);
	zassert_equal(sent(MF_UL_CMD_PWD_AUTH), 0U, "default password guessed blind");
	zassert_equal(card.auth_attempts, 0U);
}

/* Fails if an NTAG I2C Plus 1K (236 pages: 0..233 plain tags, the session registers 234 and 235
 * at tags EC and ED) is not read whole.
 */
ZTEST(nfcs_ultralight_card, test_i2c_plus_1k_is_read_whole)
{
	static const uint8_t version[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
							   0x02, 0x02, 0x13, 0x03};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL_I2C_1K, &card));
	card.type = (uint8_t)MF_UL_TYPE_NTAG_I2C_PLUS_1K;
	card.pages_total = 236U;
	card.pages_read = 236U;
	(void)memcpy(card.version, version, sizeof(version));
	for (uint16_t p = 0U; p < 236U; p++) {
		card.page[p][0] = (uint8_t)p;
		card.page[p][1] = (uint8_t)(p ^ 0x5AU);
		card.page[p][2] = 0x33U;
		card.page[p][3] = 0x44U;
	}
	card.page[227][MF_UL_CFG0_AUTH0] = 0xFFU;  /* nothing protected */
	card.page[228][MF_UL_CFG1_ACCESS] = 0x00U; /* AUTHLIM 0: the default password is tried */
	(void)memset(card.page[229], 0xFF, MF_UL_PWD_SIZE);
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, MF_UL_TYPE_NTAG_I2C_PLUS_1K);
	zassert_equal(d->pages_read, 236U, "%u", d->pages_read);
	for (uint16_t p = 0U; p < 236U; p++) {
		if ((p == 229U) || (p == 230U)) {
			continue; /* PWD and PACK: what authenticated */
		}
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
/* Fails if the first-generation 2K map is wrong: sector 0 pages 0..255, sector 1 pages 256..480
 * and the configuration registers at E8 and E9 (481, 482), sector 3 the session registers at F8
 * and F9 (483, 484); no PWD_AUTH to a card that has none.
 */
ZTEST(nfcs_ultralight_card, test_i2c_2k_first_generation_is_read_whole)
{
	static const uint8_t ver[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
						       0x02, 0x01, 0x15, 0x03};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL_I2C_PLUS_2K, &card));
	card.type = (uint8_t)MF_UL_TYPE_NTAG_I2C_2K;
	card.pages_total = 485U;
	card.pages_read = 485U;
	(void)memcpy(card.version, ver, sizeof(ver));
	(void)memset(card.signature, 0, sizeof(card.signature)); /* no READ_SIG on this type */
	for (uint16_t p = 485U; p < (uint16_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES; p++) {
		(void)memset(card.page[p], 0, MF_UL_PAGE_SIZE); /* not on the 485-page card */
	}
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, MF_UL_TYPE_NTAG_I2C_2K);
	zassert_equal(d->pages_read, 485U, "%u", d->pages_read);
	zassert_equal(sent(MF_UL_CMD_PWD_AUTH), 0U, "PWD_AUTH sent to a card without it");
	for (uint16_t p = 0U; p < 485U; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Fails if a range across the 2K sector boundary (pages 250 to 300 of an NTAG I2C Plus 2K) leaves
 * pages below 250 anything but zero, misses a page, or does not record pages_read as one past the
 * last page.
 */
ZTEST(nfcs_ultralight_card, test_a_range_crosses_the_sector_boundary)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL_I2C_PLUS_2K, &card));
	begin_card();
	zassert_ok(read_card_range(NULL, 250U, 300U));
	zassert_equal(d->type, MF_UL_TYPE_NTAG_I2C_PLUS_2K);
	zassert_equal(d->pages_read, 301U, "%u", d->pages_read);
	zassert_equal(d->pages_total, 492U);
	for (uint16_t p = 0U; p < 250U; p++) {
		zassert_equal(d->page[p][0], 0U, "page %u below the range", p);
	}
	for (uint16_t p = 250U; p <= 300U; p++) {
		zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}
#else
/* Fails if, on a build without the 2K model, a 2K GET_VERSION reads as a 2K type (a silent
 * partial model) and not as the original Ultralight of 16 pages.
 */
ZTEST(nfcs_ultralight_card, test_a_2k_card_stays_the_original_ultralight_without_the_2k_model)
{
	static const uint8_t ver[MF_UL_VERSION_SIZE] = {0x00, 0x04, 0x04, 0x05,
						       0x02, 0x02, 0x15, 0x03};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;

	zassert_ok(fixture_load(FX_UL11, &card));
	(void)memcpy(card.version, ver, sizeof(ver));
	for (uint16_t p = 0U; p < 16U; p++) {
		(void)memset(card.page[p], (int)p, MF_UL_PAGE_SIZE);
	}
	begin_card();
	zassert_ok(read_card(NULL));
	zassert_equal(d->type, MF_UL_TYPE_ORIGIN, "%u", d->type);
	zassert_equal(d->pages_total, 16U);
	zassert_equal(d->pages_read, 16U);
}
#endif

ZTEST_SUITE(nfcs_ultralight_card, NULL, NULL, before, after, NULL);

