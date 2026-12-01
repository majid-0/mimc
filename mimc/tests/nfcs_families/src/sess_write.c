/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The writer session (mimc_writer_start(), mimc_nfcs.c writer_target() and the runner) writing
 * mimc's Ultralight cards hosted by a card model on the antenna of the emulated ST25R3916B
 * nfc-radio0. The card is the card model of the chip: mimc's listener logic answers on the
 * antenna, and the card's pages are read from the model it writes. What the cases assert about
 * the copied credentials: the caller's buffer overwritten after the start and the write still
 * succeeds, and the session's copy zero in the event's callback and after the stop
 * (mimc_nfcs_test_creds_zero()).
 */

#include <errno.h>
#include <string.h>

#include "l3/mimc_nfcs.h"
#include "sess_common.h"

#define W_FIRST_PAGE 4U
#define W_LAST_PAGE  129U /* NTAG215 last user page */
#define W_CFG_PAGE   131U

static struct sess_wrec wr;
static struct sess_prec pr;
static struct sess_drec dr;
static struct sess_ul card;
static struct mimc_card src;
static struct mimc_card read_dev;
static struct mf_ultralight_data snap;

static struct mf_ultralight_data *file_ul(void)
{
	return &src.data.mf_ultralight;
}

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_wrec_init(&wr);
	sess_prec_init(&pr, SESS_RA);
	sess_drec_init(&dr, SESS_RA);
	mimc_card_reset(&read_dev);
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	zassert_ok(fixture_load(FX_NTAG215, file_ul()));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_writer_stop(SESS_RA);
	(void)mimc_writer_stop(SESS_RB);
	(void)mimc_detect_stop(SESS_RA);
	(void)mimc_poller_stop(SESS_RA);
	sess_card_remove(SESS_RA);
}

ZTEST_SUITE(nfcs_sess_write, NULL, NULL, before, after, NULL);

/* The card on the antenna: the file's copy with pages W_FIRST_PAGE..W_LAST_PAGE empty, no lock
 * bits, AUTH0 @p auth0 and the password page @p pwd (NULL: as the file).
 */
static void make_blank(uint8_t auth0, const uint8_t *pwd)
{
	struct mf_ultralight_data *c;

	(void)memset(&card, 0, sizeof(card));
	c = &card.tag;
	*c = *file_ul();
	for (uint32_t p = W_FIRST_PAGE; p <= W_LAST_PAGE; p++) {
		(void)memset(c->page[p], 0, MF_UL_PAGE_SIZE);
	}
	c->page[2][2] = 0U;
	c->page[2][3] = 0U;
	(void)memset(c->page[W_LAST_PAGE + 1U], 0, MF_UL_PAGE_SIZE); /* dynamic lock */
	c->page[W_CFG_PAGE][3] = auth0;
	if (pwd != NULL) {
		(void)memcpy(c->page[W_CFG_PAGE + MF_UL_CFG_PWD_OFFSET], pwd, MF_UL_PWD_SIZE);
	}
}

/* Run one session to its event and stop it. */
static void run_write(const struct mimc_auth *auth, uint32_t max_resets)
{
	sess_wrec_init(&wr);
	zassert_ok(mimc_writer_start(SESS_RA, &src, auth, 0U, max_resets, sess_writer_cb, &wr));
	zassert_ok(k_sem_take(&wr.done, SESS_WAIT));
	zassert_equal(atomic_get(&wr.calls), 1, "one event per session");
	zassert_ok(mimc_writer_stop(SESS_RA));
	/* the poll claim is free after the stop */
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr), "the writer kept the claim");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Pages W_FIRST_PAGE..W_LAST_PAGE of @p c equal the file's. */
static void expect_range_is_file(const struct mf_ultralight_data *c)
{
	for (uint32_t p = W_FIRST_PAGE; p <= W_LAST_PAGE; p++) {
		zassert_mem_equal(c->page[p], file_ul()->page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* Every page outside the range equals the snapshot. */
static void expect_outside_is_snap(const struct mf_ultralight_data *c)
{
	for (uint32_t p = 0U; p < c->pages_read; p++) {
		if ((p >= W_FIRST_PAGE) && (p <= W_LAST_PAGE)) {
			continue;
		}
		zassert_mem_equal(c->page[p], snap.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

/* No page changed. */
static void expect_pages_are_snap(const struct mf_ultralight_data *c)
{
	for (uint32_t p = 0U; p < c->pages_read; p++) {
		zassert_mem_equal(c->page[p], snap.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
}

static void expect_uid(const struct mimc_write_report *r)
{
	zassert_equal(r->uid_len, file_ul()->iso14443_3a.uid_len);
	zassert_mem_equal(r->uid, file_ul()->iso14443_3a.uid, r->uid_len);
}

/* ---- refusals at the start ---- */

/* Fails unless NULL radio, src or cb, a flag other than MIMC_WRITE_F_CONFIG and a Classic key count
 * with NULL keys are -EINVAL, with no event and no claim.
 */
ZTEST(nfcs_sess_write, test_writer_start_null_args_einval)
{
	const struct mimc_auth no_keys = {.classic_keys = NULL, .classic_key_count = 1U};

	zassert_equal(mimc_writer_start(NULL, &src, NULL, 0U, 1U, sess_writer_cb, &wr), -EINVAL);
	zassert_equal(mimc_writer_start(SESS_RA, NULL, NULL, 0U, 1U, sess_writer_cb, &wr), -EINVAL);
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, NULL, NULL), -EINVAL);
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, BIT(1), 1U, sess_writer_cb, &wr),
		      -EINVAL);
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, MIMC_WRITE_F_CONFIG | BIT(31), 1U,
					sess_writer_cb, &wr),
		      -EINVAL);
	zassert_equal(mimc_writer_start(SESS_RA, &src, &no_keys, 0U, 1U, sess_writer_cb, &wr),
		      -EINVAL);
	zassert_equal(atomic_get(&wr.calls), 0);
	/* nothing was claimed */
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless the reserved configuration flag is refused with -ENOTSUP before anything starts. */
ZTEST(nfcs_sess_write, test_writer_config_flag_enotsup)
{
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, MIMC_WRITE_F_CONFIG, 1U,
					sess_writer_cb, &wr),
		      -ENOTSUP);
	zassert_equal(atomic_get(&wr.calls), 0);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless a protocol without a write mode, and a DESFire source with no writable file, are
 * -ENOTSUP (no event, the claim free).
 */
ZTEST(nfcs_sess_write, test_writer_unwritable_protocol_enotsup)
{
	mimc_card_reset(&src);
	src.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, sess_writer_cb, &wr),
		      -ENOTSUP);
	src.protocol = MIMC_PROTOCOL_FELICA;
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, sess_writer_cb, &wr),
		      -ENOTSUP);
	for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
		if (mimc_protocol_writable(p)) {
			continue;
		}
		src.protocol = p;
		zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, sess_writer_cb, &wr),
			      -ENOTSUP, "protocol %u", p);
	}
	zassert_equal(atomic_get(&wr.calls), 0);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr), "a refusal kept the claim");
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless a start with a Classic key count above the build's maximum is -E2BIG: no session, no
 * event, the claim free.
 */
ZTEST(nfcs_sess_write, test_writer_classic_key_count_over_max_e2big)
{
	static uint8_t keys[CONFIG_MIMC_MF_CLASSIC_KEYS_MAX + 1][6];
	const struct mimc_auth auth = {.classic_keys = keys,
				       .classic_key_count =
					       (uint8_t)(CONFIG_MIMC_MF_CLASSIC_KEYS_MAX + 1)};

	zassert_equal(mimc_writer_start(SESS_RA, &src, &auth, 0U, 1U, sess_writer_cb, &wr),
		      -E2BIG);
	zassert_equal(atomic_get(&wr.calls), 0);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails unless a whole-range file starts and stops (the claim free after), and a type with no
 * range (an Ultralight C) is -ENOTSUP at the start.
 */
ZTEST(nfcs_sess_write, test_writer_whole_range_starts_and_ulc_is_enotsup)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x11U, 0x22U, 0x33U, 0x44U};
	const struct mimc_auth auth = {.ul_pwd = pwd};

	file_ul()->pages_read = W_LAST_PAGE + 1U; /* whole range, pages up to 129 */
	zassert_ok(mimc_writer_start(SESS_RA, &src, &auth, 0U, 0U, sess_writer_cb, &wr));
	zassert_ok(mimc_writer_stop(SESS_RA));
	zassert_ok(fixture_load(FX_ULC, file_ul()));
	zassert_equal(mimc_writer_start(SESS_RA, &src, &auth, 0U, 1U, sess_writer_cb, &wr),
		      -ENOTSUP);
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* ---- claims ---- */

/* Fails unless the writer holds the poll claim: a poller start gets -EBUSY while it runs (also on
 * another radio), a detection too, and the reverse; a stop of another kind releases nothing.
 */
ZTEST(nfcs_sess_write, test_writer_shares_the_poll_claim)
{
	zassert_ok(mimc_writer_start(SESS_RA, &src, NULL, 0U, 0U, sess_writer_cb, &wr));
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &read_dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_equal(mimc_poller_start(SESS_RB, MIMC_PROTOCOL_ISO14443_3A, &read_dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY);
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &dr), -EBUSY);
	zassert_equal(mimc_writer_start(SESS_RB, &src, NULL, 0U, 1U, sess_writer_cb, &wr), -EBUSY);
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_ok(mimc_writer_stop(SESS_RB), "the writer stop on another radio");
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &dr), -EBUSY,
		      "another owner's stop released the claim");
	zassert_ok(mimc_writer_stop(SESS_RA));
	zassert_equal(atomic_get(&wr.calls), 1, "the held writer ends with one ABORTED");
	zassert_equal(wr.ev.type, MIMC_WRITER_EV_ABORTED);

	/* The reverse: a poller, then a detection, hold the claim. */
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &read_dev, NULL, 0U,
				     sess_poller_cb, &pr));
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, sess_writer_cb, &wr), -EBUSY);
	zassert_equal(mimc_writer_start(SESS_RB, &src, NULL, 0U, 1U, sess_writer_cb, &wr), -EBUSY);
	zassert_ok(mimc_writer_stop(SESS_RA));
	zassert_equal(mimc_detect_start(SESS_RA, sess_detect_cb, &dr), -EBUSY,
		      "the writer stop released the poller");
	zassert_ok(mimc_poller_stop(SESS_RA));

	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_equal(mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, sess_writer_cb, &wr), -EBUSY);
	zassert_ok(mimc_writer_stop(SESS_RA));
	zassert_equal(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &read_dev, NULL, 0U,
					sess_poller_cb, &pr),
		      -EBUSY,
		      "the writer stop released the detection");
	zassert_ok(mimc_detect_stop(SESS_RA));
	zassert_equal(atomic_get(&wr.calls), 1, "a refused start gave no event");
}

static struct {
	int start_ret;
	int stop_ret;
	int type;
	struct k_sem done;
} from_cb;

static enum mimc_step from_poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	from_cb.type = (int)ev->type;
	from_cb.start_ret = mimc_writer_start(SESS_RA, &src, NULL, 0U, 1U, sess_writer_cb, &wr);
	from_cb.stop_ret = mimc_writer_stop(SESS_RA);
	k_sem_give(&from_cb.done);
	return MIMC_STEP_STOP;
}

/* Fails unless mimc_writer_start from a session's callback is -EBUSY and mimc_writer_stop from it
 * -EDEADLK (a read of a card there: its one event runs the calls).
 */
ZTEST(nfcs_sess_write, test_writer_calls_from_a_callback)
{
	(void)memset(&from_cb, 0, sizeof(from_cb));
	(void)k_sem_init(&from_cb.done, 0U, 1U);
	sess_ul_load(&card, FX_NTAG216);
	sess_ul_place(&card, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &read_dev, NULL, 1U,
				     from_poller_cb, NULL));
	zassert_ok(k_sem_take(&from_cb.done, SESS_WAIT));
	zassert_equal(from_cb.type, (int)MIMC_POLLER_EV_READ_SUCCESS);
	zassert_equal(from_cb.start_ret, -EBUSY);
	zassert_equal(from_cb.stop_ret, -EDEADLK);
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(atomic_get(&wr.calls), 0);
}

/* Fails unless mimc_writer_stop with no writer (NULL, either radio) returns 0 and takes no claim. */
ZTEST(nfcs_sess_write, test_writer_stop_without_session_ok)
{
	zassert_ok(mimc_writer_stop(NULL));
	zassert_ok(mimc_writer_stop(SESS_RA));
	zassert_ok(mimc_writer_stop(SESS_RB));
	zassert_ok(mimc_detect_start(SESS_RA, sess_detect_cb, &dr));
	zassert_ok(mimc_detect_stop(SESS_RA));
}

/* Fails if a refused start or a writer stop leaks the poll claim over 100 cycles: each real
 * session's stop delivers its one ABORTED event, and a poller then still starts.
 */
ZTEST(nfcs_sess_write, test_writer_start_stop_x100_claim_free)
{
	static const uint8_t pwd[4] = {0x11U, 0x22U, 0x33U, 0x44U};
	const struct mimc_auth auth = {.ul_pwd = pwd};
	static struct mimc_card df;

	df.protocol = MIMC_PROTOCOL_MF_DESFIRE;
	for (uint32_t n = 0U; n < 100U; n++) {
		sess_wrec_init(&wr);
		zassert_equal(mimc_writer_start(SESS_RA, &df, &auth, 0U, 1U, sess_writer_cb, &wr),
			      -ENOTSUP, "cycle %u", n);
		zassert_true(mimc_nfcs_test_creds_zero(), "cycle %u: a refused start copied", n);
		zassert_ok(mimc_writer_start(SESS_RA, &src, &auth, 0U, 0U, sess_writer_cb, &wr),
			   "cycle %u", n);
		zassert_false(mimc_nfcs_test_creds_zero(), "cycle %u: the password is not held", n);
		zassert_ok(mimc_writer_stop(SESS_RA), "cycle %u", n);
		zassert_equal(atomic_get(&wr.calls), 1, "cycle %u", n);
		zassert_equal(wr.ev.type, MIMC_WRITER_EV_ABORTED, "cycle %u", n);
		zassert_true(wr.creds_zero, "cycle %u: left when the event was delivered", n);
		zassert_true(mimc_nfcs_test_creds_zero(), "cycle %u: left after the stop", n);
	}
	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_ISO14443_3A, &read_dev, NULL, 0U,
				     sess_poller_cb, &pr));
	zassert_ok(mimc_poller_stop(SESS_RA));
}

/* ---- the report ---- */

/* Fails unless a blank card with the file's UID is written, read back and reported: WRITE_SUCCESS,
 * the range, every page ACKed (page 4 is the empty-NDEF header first), verified, the card's data
 * pages equal to the file and pages 0-3 and the configuration pages untouched.
 */
ZTEST(nfcs_sess_write, test_writer_ul_blank_same_uid_success_report)
{
	/* a Type 2 NDEF TLV in page 4: the header is written first and last */
	(void)memcpy(file_ul()->page[4], (const uint8_t[]){0x03U, 0x20U, 0xD1U, 0x01U}, 4U);
	make_blank(0xFFU, NULL);
	snap = card.tag;
	sess_ul_place(&card, SESS_RA);
	run_write(NULL, 4U);
	sess_card_remove(SESS_RA);

	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS, "err %d reason %u", wr.ev.err,
		      wr.ev.report.reason);
	zassert_equal(wr.ev.err, 0);
	zassert_equal(wr.ev.report.protocol, MIMC_PROTOCOL_MF_ULTRALIGHT);
	zassert_equal(wr.ev.report.reason, MIMC_WRITE_R_NONE);
	zassert_equal(wr.ev.report.unit, MIMC_WRITE_UNIT_PAGE);
	zassert_equal(wr.ev.report.first, W_FIRST_PAGE);
	zassert_equal(wr.ev.report.last, W_LAST_PAGE);
	/* done is the number of pages of the range (126): the header's second write is counted, as
	 * nfcs_ultralight test_ndef_header_is_cleared_first_and_written_last records.
	 */
	zassert_equal(wr.ev.report.done, W_LAST_PAGE - W_FIRST_PAGE + 1U, "done %u",
		      (unsigned int)wr.ev.report.done);
	zassert_equal(wr.ev.report.at, -1);
	zassert_true(wr.ev.report.verified);
	zassert_false(wr.ev.report.header_cleared);
	zassert_equal(wr.ev.report.card_type, MF_UL_TYPE_NTAG215);
	expect_uid(&wr.ev.report);
	expect_range_is_file(&card.tag);
	expect_outside_is_snap(&card.tag);
}

/* Fails unless a card of another UID that holds data is refused with -EPERM and UID_MISMATCH
 * (detail: the first page with data) and nothing is written.
 */
ZTEST(nfcs_sess_write, test_writer_ul_uid_mismatch_failed_eperm_report)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x11U, 0x22U, 0x33U, 0x44U};
	const struct mimc_auth auth = {.ul_pwd = pwd};

	(void)memset(&card, 0, sizeof(card));
	card.tag = *file_ul(); /* data that is not the file's, under another UID */
	card.tag.page[W_FIRST_PAGE][0] ^= 0xFFU;
	card.tag.iso14443_3a.uid[6] ^= 0x01U;
	card.tag.page[W_CFG_PAGE][3] = 0xFFU; /* unprotected */
	snap = card.tag;
	sess_ul_place(&card, SESS_RA);
	run_write(&auth, 4U);
	sess_card_remove(SESS_RA);

	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_FAILED);
	zassert_equal(wr.ev.err, -EPERM);
	zassert_equal(wr.ev.report.reason, MIMC_WRITE_R_UID_MISMATCH);
	zassert_equal(wr.ev.report.detail, W_FIRST_PAGE);
	zassert_false(wr.ev.report.verified);
	zassert_equal(wr.ev.report.done, 0U);
	zassert_true(wr.creds_zero, "credentials left when the event was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "credentials left after the stop");
	expect_pages_are_snap(&card.tag);
	zassert_mem_equal(wr.ev.report.uid, snap.iso14443_3a.uid, snap.iso14443_3a.uid_len);
}

/* Fails unless the writer sends the password it copied (a card protected from page 4): the caller's
 * buffer is overwritten right after the start and the write still succeeds, and the copy is zero in
 * the event's callback and after the stop.
 */
ZTEST(nfcs_sess_write, test_writer_ul_password_is_copied_at_start)
{
	static uint8_t pwd[MF_UL_PWD_SIZE];
	static const uint8_t want[MF_UL_PWD_SIZE] = {0x5AU, 0xA5U, 0x01U, 0xFEU};
	struct mimc_auth auth = {.ul_pwd = pwd};

	(void)memcpy(pwd, want, sizeof(pwd));
	make_blank(4U, want);
	snap = card.tag;
	sess_ul_place(&card, SESS_RA);
	sess_wrec_init(&wr);
	zassert_ok(mimc_writer_start(SESS_RA, &src, &auth, 0U, 4U, sess_writer_cb, &wr));
	(void)memset(pwd, 0, sizeof(pwd)); /* the caller's buffer goes away */
	zassert_ok(k_sem_take(&wr.done, SESS_WAIT));
	zassert_equal(atomic_get(&wr.calls), 1);
	zassert_ok(mimc_writer_stop(SESS_RA));
	sess_card_remove(SESS_RA);

	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS, "err %d reason %u", wr.ev.err,
		      wr.ev.report.reason);
	expect_range_is_file(&card.tag);
	zassert_true(wr.creds_zero, "the password was left when the event was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "the password was left after the stop");
}

/* Fails unless a wrong password is PASSWORD_REJECTED -EACCES and the card unchanged. */
ZTEST(nfcs_sess_write, test_writer_ul_wrong_password_rejected)
{
	static const uint8_t card_pwd[MF_UL_PWD_SIZE] = {0x01U, 0x02U, 0x03U, 0x04U};
	static const uint8_t bad[MF_UL_PWD_SIZE] = {0x09U, 0x09U, 0x09U, 0x09U};
	const struct mimc_auth auth = {.ul_pwd = bad};

	make_blank(4U, card_pwd);
	snap = card.tag;
	sess_ul_place(&card, SESS_RA);
	run_write(&auth, 4U);
	sess_card_remove(SESS_RA);

	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_FAILED);
	zassert_equal(wr.ev.err, -EACCES);
	zassert_equal(wr.ev.report.reason, MIMC_WRITE_R_PASSWORD_REJECTED);
	zassert_true(wr.creds_zero, "the password was left when the event was delivered");
	zassert_true(mimc_nfcs_test_creds_zero(), "the password was left after the stop");
	expect_pages_are_snap(&card.tag);
}

/* Fails unless a stop while a write is in flight gives exactly one ABORTED event whose report
 * counts only what the card holds (every page reported done is the file's), writes nothing after
 * the stop returns and frees the claim. Stops land at 16 points of the write.
 */
ZTEST(nfcs_sess_write, test_writer_stop_mid_write_one_aborted_event_report)
{
	static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x5AU, 0xA5U, 0x01U, 0xFEU};
	const struct mimc_auth auth = {.ul_pwd = pwd};
	uint32_t aborted_mid = 0U;

	for (uint32_t n = 0U; n < 16U; n++) {
		static struct mf_ultralight_data after_stop;

		make_blank(4U, pwd);
		sess_ul_place(&card, SESS_RA);
		sess_wrec_init(&wr);
		zassert_ok(mimc_writer_start(SESS_RA, &src, &auth, 0U, 4U, sess_writer_cb, &wr));
		k_msleep((int32_t)(20U * n));
		zassert_ok(mimc_writer_stop(SESS_RA));
		zassert_equal(atomic_get(&wr.calls), 1, "stop after %u ms: %ld events", 20U * n,
			      (long)atomic_get(&wr.calls));
		zassert_true(wr.creds_zero, "stop after %u ms: left at the event", 20U * n);
		zassert_true(mimc_nfcs_test_creds_zero(), "stop after %u ms: left after the stop",
			     20U * n);
		after_stop = card.tag; /* the card may be mid-update: copy */
		k_msleep(60);
		sess_card_remove(SESS_RA);
		for (uint32_t k = 0U; k < after_stop.pages_read; k++) {
			zassert_mem_equal(card.tag.page[k], after_stop.page[k], MF_UL_PAGE_SIZE,
					  "page %u written after the stop returned (%u ms)", k,
					  20U * n);
		}
		if (wr.ev.type != MIMC_WRITER_EV_ABORTED) {
			zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS);
			continue;
		}
		zassert_equal(wr.ev.err, 0);
		zassert_false(wr.ev.report.verified);
		if ((wr.ev.report.last != 0U) || (wr.ev.report.done > 0U)) {
			/* A card was reached: the report names the range. A stop before the first
			 * card reports no range on the stack (no prepare step).
			 */
			zassert_equal(wr.ev.report.first, W_FIRST_PAGE);
			zassert_equal(wr.ev.report.last, W_LAST_PAGE);
		}
		for (uint32_t k = 0U; k < wr.ev.report.done; k++) {
			zassert_mem_equal(card.tag.page[W_FIRST_PAGE + k],
					  file_ul()->page[W_FIRST_PAGE + k], MF_UL_PAGE_SIZE,
					  "page %u reported done", W_FIRST_PAGE + k);
		}
		if (wr.ev.report.done > 0U) {
			aborted_mid++;
		}
	}
	TC_PRINT("stopped mid-write %u of 16 times\n", aborted_mid);
	zassert_true(aborted_mid > 2U, "the stops never landed mid-write (%u)", aborted_mid);

	/* The same call on a fresh blank card completes and verifies; the rerun on the card a tear left
	 * half written is nfcs_ultralight test_torn_write_reports_the_page_and_a_rerun_completes.
	 */
	make_blank(4U, pwd);
	sess_ul_place(&card, SESS_RA);
	run_write(&auth, 4U);
	sess_card_remove(SESS_RA);
	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS, "err %d reason %u", wr.ev.err,
		      wr.ev.report.reason);
	zassert_true(wr.ev.report.verified);
	expect_range_is_file(&card.tag);
}

/* Fails unless the claim is reusable: a writer, then a poller read of the written card, then a
 * writer again (the card now equals the file, so the rerun is accepted) each take it and give it
 * back.
 */
ZTEST(nfcs_sess_write, test_writer_then_poller_then_writer)
{
	make_blank(0xFFU, NULL);
	sess_ul_place(&card, SESS_RA);
	run_write(NULL, 4U);
	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS);

	sess_prec_init(&pr, SESS_RA);
	zassert_ok(mimc_poller_start(SESS_RA, MIMC_PROTOCOL_MF_ULTRALIGHT, &read_dev, NULL, 4U,
				     sess_poller_cb, &pr));
	zassert_ok(k_sem_take(&pr.done, SESS_WAIT));
	zassert_ok(mimc_poller_stop(SESS_RA));
	zassert_equal(pr.type, (int)MIMC_POLLER_EV_READ_SUCCESS);
	for (uint32_t p = W_FIRST_PAGE; p <= W_LAST_PAGE; p++) {
		zassert_mem_equal(read_dev.data.mf_ultralight.page[p], file_ul()->page[p],
				  MF_UL_PAGE_SIZE, "read page %u", p);
	}
	run_write(NULL, 4U);
	zassert_equal(wr.ev.type, MIMC_WRITER_EV_WRITE_SUCCESS);
	sess_card_remove(SESS_RA);
}
