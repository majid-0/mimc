/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* An NTAG215 on the nfc-stack path (mimc_nfcs_emul.c): the stack's frame card handler hands each
 * frame, its CRC_A removed, to mimc's Ultralight listener, and sends the listener's reply as it
 * is, a 4-bit ACK or NAK included. The frames reach the handler as the stack's pump gives them
 * (a scripted exchange: nfcs_listen_air.h). What the stack itself does, the SLP_REQ of an HLTA and
 * the 4 bits on air, is the case of test_listen_session.c in suite nfcs_families (the NFCT model).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/mf_ultralight.h>

#include "fixtures.h"
#include "nfcs_listen_air.h"
#include "protocols/mimc_protocol_nfcs.h"

#define PAGE_USER 4U /* the first page after the capability container */
#define PAGE_SIZE MF_UL_PAGE_SIZE

static struct mimc_card dev;
static struct nfcs_listen_air air;
static const struct nfcs_ce_profile *prof;

/* An NTAG215 with no lock bit and no password (AUTH0 past the last page), begun as a profile. */
static void ntag215_profile(void)
{
	struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	int cfg;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	zassert_ok(fixture_load(FX_NTAG215, d));
	cfg = mf_ultralight_config_page(d->type);
	zassert_true(cfg > 0);
	d->page[2][2] = 0U; /* static lock bytes */
	d->page[2][3] = 0U;
	d->page[cfg - 1][0] = 0U; /* dynamic lock bytes */
	d->page[cfg - 1][1] = 0U;
	d->page[cfg][3] = 0xFFU; /* AUTH0: no page needs the password */
	(void)memset(&air, 0, sizeof(air));
	prof = NULL;
	zassert_ok(mimc_nfcs_listen_profile(&dev, &prof));
	air.profile = prof;
}

static void event(enum nfcs_event_type type)
{
	struct nfcs_event ev = {.type = type, .field_present = (type == NFCS_EVT_FIELD)};

	mimc_nfcs_listen_event(&dev, &ev);
}

static enum nfcs_ce_action frame(const uint8_t *cmd, size_t len, uint8_t *rsp, size_t *bits)
{
	return nfcs_listen_air_frame(&air, cmd, len, rsp, CONFIG_NFC_STACK_CE_FRAME_MAX, bits);
}

static void end_session(void)
{
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails without the Ultralight row: no profile (-ENOTSUP); or with the APDU kind: a frame card
 * cannot be one, the reader's READ would never reach the listener.
 */
ZTEST(nfcs_ultralight_listen, test_profile_presents_the_model)
{
	const struct mf_ultralight_data *d;

	ntag215_profile();
	d = &dev.data.mf_ultralight;
	zassert_equal(nfcs_ce_profile_kind(prof), NFCS_CE_FRAME);
	zassert_equal(nfcs_ce_profile_tech(prof), NFCS_TECH_A);
	zassert_equal(prof->listen_a->nfcid1_len, d->iso14443_3a.uid_len);
	zassert_mem_equal(prof->listen_a->nfcid1, d->iso14443_3a.uid, d->iso14443_3a.uid_len);
	zassert_equal(prof->listen_a->sel_res, d->iso14443_3a.sak);
	zassert_equal(prof->listen_a->sens_res[0], d->iso14443_3a.atqa[0]);
	zassert_equal(prof->listen_a->sel_res & 0x60U, 0U, "a Type 2 tag: no ISO-DEP bits");
	end_session();
}

/* Fails if the frame is not handed to the listener without its CRC_A as it came, or the 16 bytes
 * of the reply are cut or sent with a CRC_A of the host's.
 */
ZTEST(nfcs_ultralight_listen, test_read_gives_four_pages)
{
	const struct mf_ultralight_data *d;
	const uint8_t read[] = {MF_UL_CMD_READ, PAGE_USER};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;

	ntag215_profile();
	d = &dev.data.mf_ultralight;
	event(NFCS_EVT_CE_ACTIVATED);
	zassert_equal(frame(read, sizeof(read), rsp, &bits), NFCS_CE_SEND);
	zassert_equal(bits, 16U * 8U, "%zu", bits);
	for (uint8_t p = 0U; p < 4U; p++) {
		zassert_mem_equal(&rsp[p * PAGE_SIZE], d->page[PAGE_USER + p], PAGE_SIZE, "page %u",
				  p);
	}
	end_session();
}

/* Fails if the ACK of a WRITE goes out as a byte (8 bits), or the page is not written. */
ZTEST(nfcs_ultralight_listen, test_write_is_acked_with_four_bits_and_lands_in_the_model)
{
	const uint8_t write[] = {MF_UL_CMD_WRITE, PAGE_USER, 0x11, 0x22, 0x33, 0x44};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;

	ntag215_profile();
	event(NFCS_EVT_CE_ACTIVATED);
	zassert_equal(frame(write, sizeof(write), rsp, &bits), NFCS_CE_SEND);
	zassert_equal(bits, 4U, "an ACK is a 4-bit frame, not %zu", bits);
	zassert_equal(rsp[0] & 0x0FU, MF_UL_ACK);
	zassert_false(dev.dirty, "the model is the reader's after the stop, not before");
	end_session();
	zassert_true(dev.dirty);
	zassert_mem_equal(dev.data.mf_ultralight.page[PAGE_USER], &write[2], PAGE_SIZE);
}

/* Fails if a refused command is not answered with a 4-bit NAK, or the card stays selected after
 * it: the listener is back to idle, so the next frame gets no answer and the stack's card goes to
 * idle with it, as the Classic card does (ce.h has no send-then-idle action).
 */
ZTEST(nfcs_ultralight_listen, test_nak_sends_the_card_back_to_idle)
{
	const uint8_t past_the_end[] = {MF_UL_CMD_READ, 0xFFU};
	const uint8_t read[] = {MF_UL_CMD_READ, PAGE_USER};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;

	ntag215_profile();
	event(NFCS_EVT_CE_ACTIVATED);
	zassert_equal(frame(past_the_end, sizeof(past_the_end), rsp, &bits), NFCS_CE_SEND);
	zassert_equal(bits, 4U);
	zassert_not_equal(rsp[0] & 0x0FU, MF_UL_ACK, "a NAK");
	zassert_equal(frame(read, sizeof(read), rsp, &bits), NFCS_CE_GO_IDLE,
		      "the reader went on with a card that sent a NAK");
	zassert_equal(bits, 0U);
	event(NFCS_EVT_CE_DEACTIVATED);
	event(NFCS_EVT_CE_ACTIVATED);
	zassert_equal(frame(read, sizeof(read), rsp, &bits), NFCS_CE_SEND, "selected again");
	zassert_equal(bits, 16U * 8U);
	end_session();
}

/* The card @p id as a profile on a radio that sends no 4-bit frame (opts->no_ack). */
static void no_ack_profile(enum fixture_id id)
{
	static const struct mimc_nfcs_listen_opts opts = {.no_ack = true};

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	zassert_ok(fixture_load(id, &dev.data.mf_ultralight));
	(void)memset(&air, 0, sizeof(air));
	prof = NULL;
	zassert_ok(mimc_nfcs_listen_profile_opts(&dev, &opts, &prof));
	air.profile = prof;
	event(NFCS_EVT_CE_ACTIVATED);
}

/* @p cmd is refused: the answer is not the ACK, and the card goes to idle with the next frame. */
static void expect_refused(const uint8_t *cmd, size_t len)
{
	const uint8_t read[] = {MF_UL_CMD_READ, PAGE_USER};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX] = {0};
	size_t bits = 0U;

	zassert_equal(frame(cmd, len, rsp, &bits), NFCS_CE_SEND);
	zassert_equal(bits, 4U, "%zu", bits);
	zassert_not_equal(rsp[0] & 0x0FU, MF_UL_ACK, "command %02x was acknowledged", cmd[0]);
	zassert_equal(frame(read, sizeof(read), rsp, &bits), NFCS_CE_GO_IDLE);
}

/* Fails if the listener keeps a WRITE whose ACK the radio cannot send: the reader is told
 * nothing, so the card must not change.
 */
ZTEST(nfcs_ultralight_listen, test_a_write_that_cannot_be_acked_does_not_land)
{
	const uint8_t write[] = {MF_UL_CMD_WRITE, PAGE_USER, 0x11, 0x22, 0x33, 0x44};
	uint8_t before_page[PAGE_SIZE];

	no_ack_profile(FX_NTAG216);
	(void)memcpy(before_page, dev.data.mf_ultralight.page[PAGE_USER], PAGE_SIZE);
	expect_refused(write, sizeof(write));
	end_session();
	zassert_false(dev.dirty, "nothing was written");
	zassert_mem_equal(dev.data.mf_ultralight.page[PAGE_USER], before_page, PAGE_SIZE);
}

/* Fails if the first part of a COMPATIBILITY_WRITE is acknowledged: the listener would wait
 * for a second part that no reader sends without the ACK.
 */
ZTEST(nfcs_ultralight_listen, test_a_compatibility_write_that_cannot_be_acked_is_refused)
{
	const uint8_t part1[] = {0xA0U, PAGE_USER}; /* COMPATIBILITY_WRITE */

	no_ack_profile(FX_NTAG216);
	expect_refused(part1, sizeof(part1));
	end_session();
	zassert_false(dev.dirty);
}

/* Fails if a counter rises although the reader is never told: INCR_CNT answers with an ACK. */
ZTEST(nfcs_ultralight_listen, test_a_count_that_cannot_be_acked_does_not_rise)
{
	const uint8_t incr[] = {0xA5U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U}; /* INCR_CNT 0 by 1 */
	uint32_t before_count;

	no_ack_profile(FX_UL11);
	before_count = dev.data.mf_ultralight.counter[0];
	expect_refused(incr, sizeof(incr));
	end_session();
	zassert_false(dev.dirty);
	zassert_equal(dev.data.mf_ultralight.counter[0], before_count);
}

/* Fails if SECTOR_SELECT's first frame is acknowledged: the listener would take the reader's
 * next command for the sector number.
 */
ZTEST(nfcs_ultralight_listen, test_a_sector_select_that_cannot_be_acked_is_refused)
{
	const uint8_t select[] = {MF_UL_CMD_SECTOR_SELECT, 0xFFU};

	no_ack_profile(FX_UL_I2C_1K);
	expect_refused(select, sizeof(select));
	end_session();
}

/* Fails if a card on such a radio does not answer a READ as on any other. */
ZTEST(nfcs_ultralight_listen, test_a_read_is_answered_on_a_radio_without_acks)
{
	const uint8_t read[] = {MF_UL_CMD_READ, PAGE_USER};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;

	no_ack_profile(FX_NTAG216);
	zassert_equal(frame(read, sizeof(read), rsp, &bits), NFCS_CE_SEND);
	zassert_equal(bits, 16U * 8U);
	zassert_mem_equal(rsp, dev.data.mf_ultralight.page[PAGE_USER], PAGE_SIZE);
	end_session();
}

/* Fails if an HLTA that reaches the handler is answered or leaves the card active: the listener
 * halts, which is the profile's sleep.
 */
ZTEST(nfcs_ultralight_listen, test_halt_is_the_profiles_sleep)
{
	const uint8_t hlta[] = {0x50U, 0x00U};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;

	ntag215_profile();
	event(NFCS_EVT_CE_ACTIVATED);
	zassert_equal(frame(hlta, sizeof(hlta), rsp, &bits), NFCS_CE_GO_SLEEP);
	zassert_equal(bits, 0U);
	end_session();
}

/* Fails if a page a reader wrote stays in the listener's copy until the stop: the reader's HLTA
 * (the stack's SLP_REQ) ends its activation and the page is in the model then.
 */
ZTEST(nfcs_ultralight_listen, test_written_page_reaches_the_model_when_the_reader_lets_go)
{
	const uint8_t write[] = {MF_UL_CMD_WRITE, PAGE_USER + 1U, 0xA5, 0x5A, 0xA5, 0x5A};
	uint8_t rsp[CONFIG_NFC_STACK_CE_FRAME_MAX];
	size_t bits = 0U;

	ntag215_profile();
	event(NFCS_EVT_CE_ACTIVATED);
	zassert_equal(frame(write, sizeof(write), rsp, &bits), NFCS_CE_SEND);
	zassert_false(dev.dirty);
	event(NFCS_EVT_CE_DEACTIVATED);
	zassert_true(dev.dirty);
	zassert_mem_equal(dev.data.mf_ultralight.page[PAGE_USER + 1U], &write[2], PAGE_SIZE);
	end_session();
}

/* Fails if the profile is begun on a model the listener refuses (a type whose protection pages do
 * not fit) instead of -EINVAL, or on an identity the stack cannot present.
 */
ZTEST(nfcs_ultralight_listen, test_profile_refuses_a_malformed_identity)
{
	const struct nfcs_ce_profile *p = NULL;

	ntag215_profile();
	end_session();
	dev.data.mf_ultralight.iso14443_3a.uid_len = 3U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
	ntag215_profile();
	end_session();
	dev.data.mf_ultralight.iso14443_3a.sak = 0x20U; /* ISO-DEP: not a frame card */
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -EINVAL);
}

ZTEST_SUITE(nfcs_ultralight_listen, NULL, NULL, NULL, NULL, NULL);
