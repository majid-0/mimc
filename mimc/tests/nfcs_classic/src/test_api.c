/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* One mimc API whatever the radio: mimc_poller_start() and mimc_writer_start() with
 * MIMC_PROTOCOL_MF_CLASSIC on nfc-radio0, which is the emulated ST25R3916B (the RF link,
 * mimc's Crypto1) or the emulated PN7160 (the vendor link, the chip's Crypto1) depending on
 * the scenario. The session layer picks the link from the radio's capabilities; the test
 * only places the card in the chip's field (test equipment). */

#include <string.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/ztest.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_writer.h>

#include "card_img.h"
#include "protocols/mf_classic/mf_classic_nfcs.h"

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
#include "st_card.h"
#else
#include "nci_emul_rf.h"
#include "pn7160_emul.h"
#endif

#define RADIO DT_ALIAS(nfc_radio0)

static const struct device *const radio = DEVICE_DT_GET(RADIO);
static const struct emul *const chip = EMUL_DT_GET(RADIO);

static struct mf_classic_data img;
static struct mimc_card dev;
static struct mimc_card src;
static K_SEM_DEFINE(done, 0, 1);
static int got_type;
static int got_err;
static struct mimc_write_report got_rep;

/* The SAK the card is placed with: on the ST25R3916B 0 keeps the model's own (a 4K image is 18h), a case
 * that names one sets it; on the PN7160 the scripted target needs one (08h).
 */
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
#define SAK_DEFAULT 0U
#else
#define SAK_DEFAULT 0x08U
#endif
static uint8_t place_sak = SAK_DEFAULT;

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
static struct mfc_card card;
static struct front fe;
static struct nfcs_listen_a id;

static void place_card(void)
{
	if (place_sak != 0U) {
		img.iso14443_3a.sak = place_sak; /* the card presents the model's SAK */
	}
	st25r3916_emul_listeners_clear(chip);
	zassert_ok(mfc_card_begin(&card, &img, &id));
	front_init(&fe, &card, &img);
	zassert_ok(st_card_attach(chip, &fe));
}
#else
static void place_card(void)
{
	static struct pn7160_emul_tagcmd tc;
	uint8_t t3[16];

	(void)memset(&tc, 0, sizeof(tc));
	tc.sens_res[0] = 0x04U;
	tc.sel_res = place_sak;
	(void)memcpy(tc.nfcid1, card_uid, 4U);
	tc.nfcid1_len = 4U;
	(void)memcpy(tc.key, card_keys_a[0], 6U);
	(void)memcpy(t3, img.block[3], 16U);
	(void)memset(t3, 0, 6U);
	/* The chip's table holds four commands: the three data blocks and the trailer of sector 0.
	 * A read goes on to sector 1, where the card is silent. */
	for (uint8_t b = 0U; b < 3U; b++) {
		tc.table[b] = (struct pn7160_emul_tagcmd_entry){.cmd = {0x30, b}, .cmd_len = 2U,
								.ans_len = 16U};
		(void)memcpy(tc.table[b].ans, img.block[b], 16U);
	}
	tc.table[3] = (struct pn7160_emul_tagcmd_entry){.cmd = {0x30, 3}, .cmd_len = 2U,
							.ans_len = 16U};
	(void)memcpy(tc.table[3].ans, t3, 16U);
	tc.entries = 4U;
	zassert_ok(pn7160_emul_tagcmd_add(chip, 0U, &tc));
}
#endif

/* Whether the chip is idle, as a stopped stack leaves it (stack.h, nfcs_stop()): the
 * ST25R3916B's field off, the PN7160's RF state RFST_IDLE (a polling stack keeps it in
 * RFST_DISCOVERY or RFST_POLL_ACTIVE).
 */
static bool chip_idle(void)
{
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	return !st25r3916_emul_field_is_on(chip);
#else
	return nfcs_nci_emul_rf_state(pn7160_emul_nci(chip)) == (uint8_t)NFCS_NCI_EMUL_RFST_IDLE;
#endif
}

/* How long the chip must stay idle: three poll periods on the ST25R3916B, 100 ms (twenty
 * periods) on the PN7160. On the PN7160 the controller polls
 * on its own, so a stack left started stays in RFST_DISCOVERY or RFST_POLL_ACTIVE (its
 * period is 5 ms, pn7160_emul.h): there the check tells a stopped stack from a running one.
 * On the ST25R3916B the digital backend polls only inside nfcs_process() and switches the
 * field off between polls of CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS, so a started stack
 * that nobody pumps looks idle too: there the check is a guard only.
 */
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
#define IDLE_HOLD_MS (3U * (uint32_t)CONFIG_NFC_STACK_DIGITAL_POLL_PERIOD_MS)
#else
#define IDLE_HOLD_MS 100U
#endif

/* The chip goes idle within @p ms and stays idle for @p hold_ms more, with the card still
 * in the field: the runner stopped the stack when its job ended.
 */
static bool chip_stopped(uint32_t ms, uint32_t hold_ms)
{
	bool idle = chip_idle();

	for (uint32_t i = 0U; (i < ms) && !idle; i++) {
		k_msleep(1);
		idle = chip_idle();
	}
	for (uint32_t i = 0U; (i < hold_ms) && idle; i++) {
		k_msleep(1);
		idle = chip_idle();
	}
	return idle;
}

static k_tid_t got_worker;
/* Whether the run's copy of the keys was zero in the event's callback (the runner's thread). */
static bool got_keys_zero;

static enum mimc_step on_read(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	got_keys_zero = mf_classic_nfcs_test_keys_zero();
	got_worker = k_current_get();
	got_type = (int)ev->type;
	got_err = ev->err;
	k_sem_give(&done);
	return MIMC_STEP_STOP;
}

static enum mimc_step on_write(const struct mimc_writer_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	got_keys_zero = mf_classic_nfcs_test_keys_zero();
	got_type = (int)ev->type;
	got_err = ev->err;
	got_rep = ev->report;
	k_sem_give(&done);
	return MIMC_STEP_STOP;
}

static void before(void *f)
{
	ARG_UNUSED(f);
	card_img_1k(&img);
	k_sem_reset(&done);
	got_type = -1;
	place_sak = SAK_DEFAULT; /* a failed case does not leave its SAK to the next */
	place_card();
}

ZTEST(nfcs_classic_api, test_read_through_the_one_api)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	static struct mimc_card other;

	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &dev, &auth, 3U, on_read,
				     NULL));
	/* A second start while the first runs: refused, and the first is not disturbed. */
	zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &other, &auth, 3U,
					on_read, NULL),
		      -EBUSY);
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no read event");
	/* The job has ended (its one event is out): no stack is left running on the radio,
	 * before any stop of the caller.
	 */
	zassert_true(chip_stopped(1000U, IDLE_HOLD_MS), "a stack still runs after the job ended");
	zassert_ok(mimc_poller_stop(radio));
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	zassert_equal(got_type, (int)MIMC_POLLER_EV_READ_SUCCESS, "event %d err %d", got_type,
		      got_err);
#else
	/* The scripted chip answers the four commands of sector 0 only: the card is silent at
	 * the first READ of sector 1, the read ends -ETIMEDOUT and what the chip gave stays. */
	zassert_equal(got_type, (int)MIMC_POLLER_EV_READ_FAILED, "event %d err %d", got_type,
		      got_err);
	zassert_equal(got_err, -ETIMEDOUT);
#endif
	zassert_equal(dev.protocol, MIMC_PROTOCOL_MF_CLASSIC);
	zassert_mem_equal(dev.data.mf_classic.iso14443_3a.uid, card_uid, 4U);
	zassert_equal(dev.data.mf_classic.type, MF_CLASSIC_1K);
	zassert_true(mf_classic_block_is_read(&dev.data.mf_classic, 2U));
	zassert_mem_equal(dev.data.mf_classic.block[2], img.block[2], 16U);
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	zassert_true(mf_classic_block_is_read(&dev.data.mf_classic, 4U));
	zassert_mem_equal(dev.data.mf_classic.block[4], img.block[4], 16U);
#endif
}

#if !defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
/* Fails if a target the chip reports on its Classic interface with a SAK that is no Classic
 * value (here 01h) is refused: the chip has said it is a Classic, so any other SAK is a 1K, as
 * the old path's chip-command level took it. */
ZTEST(nfcs_classic_api, test_vendor_target_with_another_sak_is_a_1k)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	place_sak = 0x01U;
	place_card();
	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &dev, &auth, 3U, on_read,
				     NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(30)), "no read event: the card was not taken");
	zassert_ok(mimc_poller_stop(radio));
	place_sak = SAK_DEFAULT;
	zassert_equal(dev.protocol, MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(dev.data.mf_classic.type, MF_CLASSIC_1K);
	zassert_equal(dev.data.mf_classic.iso14443_3a.sak, 0x01U);
	zassert_true(mf_classic_block_is_read(&dev.data.mf_classic, 2U));
	zassert_mem_equal(dev.data.mf_classic.block[2], img.block[2], 16U);
}
#endif

static struct mimc_detect_event det;

static enum mimc_step on_detect(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	det = *ev;
	k_sem_give(&done);
	return MIMC_STEP_STOP;
}

/* One detect session on the card the chip presents: its first event, in @c det. */
static void detect_once(void)
{
	(void)memset(&det, 0, sizeof(det));
	det.err = -EINPROGRESS;
	zassert_ok(mimc_detect_start(radio, on_detect, NULL));
	const int got = k_sem_take(&done, K_SECONDS(30));

	zassert_ok(mimc_detect_stop(radio)); /* also after a miss: the next case starts clean */
	zassert_ok(got, "no detect event");
	zassert_equal(det.err, 0, "err %d", det.err);
	zassert_equal(det.tech, MIMC_TECH_A);
	zassert_equal(det.uid_len, 4U);
	zassert_mem_equal(det.uid, card_uid, 4U);
}

/* Fails without the Classic branch of mimc_nfcs_scan() for a target on the chip's Classic interface. */
ZTEST(nfcs_classic_api, test_detect_lists_a_classic_card)
{
	detect_once();
	zassert_equal(det.n, 1U);
	zassert_equal(det.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(det.sak, 0x08U);
}

/* Fails if the Classic branch of mimc_nfcs_scan() tests the SAK by value instead of by bit 08. */
ZTEST(nfcs_classic_api, test_detect_lists_every_classic_sak)
{
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	/* The stack's digital backend sends RATS to a card whose SAK has bit 20 (38, 39): the Classic
	 * card does not answer it and is never found, so those two run on
	 * the PN7160 only.
	 */
	static const uint8_t saks[] = {0x09U, 0x18U, 0x19U, 0x88U};
#else
	static const uint8_t saks[] = {0x09U, 0x18U, 0x38U, 0x19U, 0x88U};
#endif

	for (size_t i = 0U; i < ARRAY_SIZE(saks); i++) {
		place_sak = saks[i];
		place_card();
		detect_once();
		zassert_equal(det.n, 1U, "SAK %02x: n %u", saks[i], det.n);
		zassert_equal(det.protocols[0], MIMC_PROTOCOL_MF_CLASSIC, "SAK %02x", saks[i]);
		zassert_equal(det.sak, saks[i], "reported SAK %02x", saks[i]);
		zassert_equal(det.atqa[0], 0x04U);
		zassert_equal(det.atqa[1], 0x00U);
	}
	place_sak = SAK_DEFAULT;
}

/* Fails if the Classic branch of mimc_nfcs_scan() lists a vendor target whose SAK has no bit 08. */
ZTEST(nfcs_classic_api, test_detect_a_sak_without_bit_08_is_not_classic)
{
	place_sak = 0x01U;
	place_card();
	detect_once();
	place_sak = SAK_DEFAULT;
	zassert_equal(det.n, 1U);
	zassert_equal(det.protocols[0], MIMC_PROTOCOL_ISO14443_3A);
	zassert_equal(det.sak, 0x01U);
}

#if !defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
/* Fails if the vendor link lists a second entry for a SAK 28 target: the chip reports one interface,
 * so it is {Classic} alone there, a documented limit (docs/NFC_STACK_MAPPING.md).
 */
ZTEST(nfcs_classic_api, test_detect_a_sak_28_on_the_vendor_link_is_classic_alone)
{
	place_sak = 0x28U;
	place_card();
	detect_once();
	place_sak = SAK_DEFAULT;
	zassert_equal(det.n, 1U, "n %u", det.n);
	zassert_equal(det.protocols[0], MIMC_PROTOCOL_MF_CLASSIC);
	zassert_equal(det.sak, 0x28U);
}
#endif

ZTEST(nfcs_classic_api, test_write_through_the_one_api)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	/* The file: the card's UID and one data block (5) to write, as it already is. */
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	src.data.mf_classic.iso14443_3a = img.iso14443_3a;
	src.data.mf_classic.type = MF_CLASSIC_1K;
	src.data.mf_classic.blocks_total = 64U;
	mf_classic_block_set(&src.data.mf_classic, 5U, img.block[5]);
#if !defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	/* The scripted chip answers the read-back of block 5 from its table: none here. */
	ztest_test_skip();
#endif
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_SUCCESS, "event %d err %d", got_type,
		      got_err);
	zassert_true(got_rep.verified);
}

/* Fails if a card of another UID than the file's gets any authentication (no blank card for
 * Classic): the write is refused with UID_MISMATCH (-EPERM) and the card is not touched. */
ZTEST(nfcs_classic_api, test_write_other_uid_refused)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	src.data.mf_classic.iso14443_3a = img.iso14443_3a;
	src.data.mf_classic.iso14443_3a.uid[0] ^= 0x01U;
	src.data.mf_classic.type = MF_CLASSIC_1K;
	src.data.mf_classic.blocks_total = 64U;
	mf_classic_block_set(&src.data.mf_classic, 5U, img.block[5]);
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(60)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_FAILED, "event %d", got_type);
	zassert_equal(got_err, -EPERM);
	zassert_equal(got_rep.reason, (uint8_t)MIMC_WRITE_R_UID_MISMATCH);
	zassert_equal(got_rep.done, 0U);
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	zassert_equal(card.nt, 0U, "an authentication reached a card of another UID");
	zassert_false(card.dirty);
#else
	{
		struct pn7160_emul_tagcmd_stats st;

		pn7160_emul_tagcmd_stats_get(chip, &st);
		zassert_equal(st.auths, 0U, "an authentication reached a card of another UID");
	}
#endif
}

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
/* The file: the card's UID and one data block (5) that differs from the card's, so a write has a
 * block to put. */
static void src_with_block5_to_write(void)
{
	uint8_t d[16];

	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	src.data.mf_classic.iso14443_3a = img.iso14443_3a;
	src.data.mf_classic.type = MF_CLASSIC_1K;
	src.data.mf_classic.blocks_total = 64U;
	(void)memcpy(d, img.block[5], sizeof(d));
	d[15] ^= 0xFFU;
	mf_classic_block_set(&src.data.mf_classic, 5U, d);
}

/* Fails if the report of a refused write does not name the card's UID (4 bytes), not the file's:
 * the refusal of another UID's file still reads the identity of the target; or if the run's copy of
 * the keys is not zero in the event's callback and after the stop.
 */
ZTEST(nfcs_classic_api, test_write_other_uid_report_names_the_cards_uid)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	src_with_block5_to_write();
	src.data.mf_classic.iso14443_3a.uid[0] ^= 0x01U;
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(60)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_rep.uid_len, 4U);
	zassert_mem_equal(got_rep.uid, card_uid, 4U);
	zassert_true(got_keys_zero, "keys left when the event was delivered");
	zassert_true(mf_classic_nfcs_test_keys_zero(), "keys left after the stop");
}

/* Fails if a card no saved key opens is written, or does not end NO_KEY (-EACCES) with nothing
 * written and not verified.
 */
ZTEST(nfcs_classic_api, test_write_with_no_key_that_opens_the_card_is_no_key)
{
	static const uint8_t other[1][6] = {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}};
	const struct mimc_auth auth = {.classic_keys = other, .classic_key_count = 1U};

	src_with_block5_to_write();
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_FAILED, "event %d", got_type);
	zassert_equal(got_err, -EACCES);
	zassert_equal(got_rep.reason, (uint8_t)MIMC_WRITE_R_NO_KEY);
	zassert_equal(got_rep.done, 0U);
	zassert_false(got_rep.verified);
	zassert_false(card.dirty);
	zassert_true(got_keys_zero, "keys left when the event was delivered");
	zassert_true(mf_classic_nfcs_test_keys_zero(), "keys left after the stop");
}

/* Fails if a writer stopped before any card came gives anything but one ABORTED event, or keeps the
 * claim (a second writer then starts and stops), or if the keys are not held while it runs and zero
 * after the stop (the ABORTED event is delivered by the stop itself, before the run's copy is
 * wiped, so the zero is asserted only after the stop). The card is taken off the antenna first.
 */
ZTEST(nfcs_classic_api, test_write_stopped_before_any_card_is_one_aborted)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	st25r3916_emul_listeners_clear(chip);
	src_with_block5_to_write();
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 0U, on_write, NULL));
	k_msleep(300);
	zassert_false(mf_classic_nfcs_test_keys_zero(), "the keys are not held while it runs");
	zassert_ok(mimc_writer_stop(radio));
	zassert_true(mf_classic_nfcs_test_keys_zero(), "keys left after the stop");
	zassert_equal(got_type, (int)MIMC_WRITER_EV_ABORTED, "event %d", got_type);
	zassert_ok(k_sem_take(&done, K_NO_WAIT), "one event");
	zassert_equal(k_sem_take(&done, K_NO_WAIT), -EBUSY, "a second event");
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 0U, on_write, NULL));
	zassert_ok(mimc_writer_stop(radio));
}

#if CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS >= 256
/* The runner's thread stays under 75 percent of its stack across a read of a whole 4K card through
 * the session (CONFIG_MIMC_NFCS_STACK_SIZE).
 */
ZTEST(nfcs_classic_api, test_runner_stack_headroom_of_a_4k_read)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};
	size_t unused = 0U;

	card_img_type(&img, MF_CLASSIC_4K);
	st25r3916_emul_listeners_clear(chip);
	place_card();
	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &dev, &auth, 3U, on_read,
				     NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(900)), "no read event");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(got_type, (int)MIMC_POLLER_EV_READ_SUCCESS, "event %d err %d", got_type,
		      got_err);
	zassert_equal(dev.data.mf_classic.blocks_total, 256U);
	zassert_not_null(got_worker);
	zassert_ok(k_thread_stack_space_get(got_worker, &unused));

	const uint32_t used = (uint32_t)(got_worker->stack_info.size - unused);

	TC_PRINT("4K read runner stack high-water: %u of %u B\n", used,
		 (unsigned int)CONFIG_MIMC_NFCS_STACK_SIZE);
	zassert_true((used * 100U) < (75U * CONFIG_MIMC_NFCS_STACK_SIZE), "runner used %u B", used);
}
#endif

/* Fails if the writer keeps a pointer to the caller's key rows instead of a copy: the rows are
 * zeroed right after mimc_writer_start() and the write still opens the card with the original and
 * verifies.
 */
ZTEST(nfcs_classic_api, test_writer_keys_are_copied_at_start)
{
	static uint8_t keys[1][6] = {CARD_KEY_A};
	const struct mimc_auth auth = {.classic_keys = keys, .classic_key_count = 1U};

	src_with_block5_to_write();
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	(void)memset(keys, 0, sizeof(keys));
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no write event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_SUCCESS, "event %d err %d", got_type,
		      got_err);
	zassert_true(got_rep.verified);
	zassert_true(got_keys_zero, "keys left when the event was delivered");
	zassert_true(mf_classic_nfcs_test_keys_zero(), "keys left after the stop");
}

/* Fails if the session keeps a pointer to the caller's key rows instead of a copy: the rows are
 * overwritten right after the start and the read still opens the card with the right one (the
 * second of the list: a wrong key first is tried and dropped); or if the run's copy of the keys is
 * not zero when the READ_SUCCESS callback runs and after the stop.
 */
ZTEST(nfcs_classic_api, test_poller_keys_are_copied_at_start)
{
	static uint8_t keys[2][6] = {{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}, CARD_KEY_A};
	const struct mimc_auth auth = {.classic_keys = keys, .classic_key_count = 2U};

	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &dev, &auth, 3U, on_read,
				     NULL));
	(void)memset(keys, 0, sizeof(keys));
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no read event");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(got_type, (int)MIMC_POLLER_EV_READ_SUCCESS, "event %d err %d", got_type,
		      got_err);
	zassert_true(mf_classic_block_is_read(&dev.data.mf_classic, 4U));
	zassert_mem_equal(dev.data.mf_classic.block[4], img.block[4], 16U);
	zassert_true(got_keys_zero, "keys left when the event was delivered");
	zassert_true(mf_classic_nfcs_test_keys_zero(), "keys left after the stop");
}
#endif /* the emulated ST25R3916B */

static enum mimc_step on_listen(const struct mimc_listener_event *ev, void *ctx)
{
	ARG_UNUSED(ev);
	ARG_UNUSED(ctx);
	return MIMC_STEP_STOP;
}

ZTEST(nfcs_classic_api, test_no_classic_emulation_on_a_reader)
{
	static struct mimc_card m;

	mimc_card_reset(&m);
	m.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	m.data.mf_classic = img;
	/* Neither reader listens with caller parity: the start is refused. nfcs_start() on a
	 * stack that runs on a backend answers a profile other than a Type 4 tag with
	 * -ENOTSUP (stack.h, errors.h: this backend does not do that).
	 */
	zassert_equal(mimc_listener_start(radio, &m, on_listen, NULL), -ENOTSUP);
}

/* The card leaves the chip's field (test equipment). */
static void remove_card(void)
{
#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
	st25r3916_emul_listeners_clear(chip);
#else
	nfcs_nci_emul_rf_remove(pn7160_emul_nci(chip), 0U);
#endif
}

/* The Classic file of the write cases: the card's UID and blocks of several sectors (5, 9, ...). */
static void make_src(void)
{
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_CLASSIC;
	src.data.mf_classic.iso14443_3a = img.iso14443_3a;
	src.data.mf_classic.type = MF_CLASSIC_1K;
	src.data.mf_classic.blocks_total = 64U;
	for (uint8_t b = 5U; b < 40U; b += 4U) {
		mf_classic_block_set(&src.data.mf_classic, b, img.block[b]);
	}
}

/* Fails if a Classic read with no card and max_resets 3 does not end READ_FAILED -ETIMEDOUT
 * (before the budget counted rounds, a session on a radio with no card ran for ever).
 */
ZTEST(nfcs_classic_api, test_no_card_max_resets_3_read_failed_etimedout)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	remove_card();
	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &dev, &auth, 3U, on_read,
				     NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(60)), "no event: a session with no card never ends");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(got_type, (int)MIMC_POLLER_EV_READ_FAILED, "event %d", got_type);
	zassert_equal(got_err, -ETIMEDOUT);
}

/* Fails if a Classic write with no card ends other than WRITE_FAILED -ETIMEDOUT with CARD_LOST,
 * nothing written.
 */
ZTEST(nfcs_classic_api, test_writer_no_card_max_resets_card_lost)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	make_src();
	remove_card();
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 3U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(60)), "no event: a session with no card never ends");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_FAILED, "event %d", got_type);
	zassert_equal(got_err, -ETIMEDOUT);
	zassert_equal(got_rep.reason, (uint8_t)MIMC_WRITE_R_CARD_LOST);
	zassert_equal(got_rep.done, 0U);
}

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
/* Fails if a card that is gone for good after the first block was written does not end
 * CARD_LOST.
 */
ZTEST(nfcs_classic_api, test_writer_card_gone_after_first_block_card_lost)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	make_src();
	fe.gone_after_first_block = true; /* gone once the first block's read-back is answered */
	zassert_ok(mimc_writer_start(radio, &src, &auth, 0U, 2U, on_write, NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(60)), "no event");
	zassert_ok(mimc_writer_stop(radio));
	zassert_equal(got_type, (int)MIMC_WRITER_EV_WRITE_FAILED, "event %d err %d", got_type,
		      got_err);
	zassert_equal(got_err, -ETIMEDOUT, "err %d reason %u", got_err, got_rep.reason);
	zassert_equal(got_rep.reason, (uint8_t)MIMC_WRITE_R_CARD_LOST);
}
#endif

#if defined(CONFIG_TEST_NFCS_CLASSIC_API_ST25R)
/* Fails if the card coming back does not start the count of misses again: a read with
 * max_resets 1 where the card is away twice, each time for five activations (one budget step
 * each: the family counts one per four missed activations), must still end READ_SUCCESS. Added
 * up, the two absences would end it -ETIMEDOUT.
 */
ZTEST(nfcs_classic_api, test_read_card_away_twice_count_starts_again)
{
	const struct mimc_auth auth = {.classic_keys = card_keys_a, .classic_key_count = 1U};

	fe.gap_every = 4U;
	fe.gap_len = 5U;
	fe.gaps = 2U;
	zassert_ok(mimc_poller_start(radio, MIMC_PROTOCOL_MF_CLASSIC, &dev, &auth, 1U, on_read,
				     NULL));
	zassert_ok(k_sem_take(&done, K_SECONDS(240)), "no read event");
	zassert_ok(mimc_poller_stop(radio));
	zassert_equal(fe.gaps, 0U, "the card was away twice");
	zassert_equal(got_type, (int)MIMC_POLLER_EV_READ_SUCCESS, "event %d err %d", got_type,
		      got_err);
}
#endif

/* Fails if the radio's caps do not say what the sessions above do: Classic is read on both
 * readers (on the PN7160 through the chip's TAG-CMD interface, the CLASSIC_CMD poll level) and is
 * emulated on neither (the case before).
 */
ZTEST(nfcs_classic_api, test_classic_is_read_and_not_emulated_by_the_caps)
{
	zassert_true(mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_CLASSIC, MIMC_ROLE_POLL));
	zassert_false(mimc_protocol_supported(radio, MIMC_PROTOCOL_MF_CLASSIC, MIMC_ROLE_LISTEN));
}

ZTEST_SUITE(nfcs_classic_api, NULL, NULL, before, NULL, NULL);
