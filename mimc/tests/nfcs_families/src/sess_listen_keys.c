/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The credentials of a listen session (mimc_listener_start_auth(), mimc_nfcs_listen.c): the
 * counts are checked before anything starts, a MIFARE Plus card's rows are copied into the
 * session's own storage and wiped when the start is refused and when the session is stopped, and a
 * card of another family copies nothing. What a reader sees of the emulated Plus card is proved on
 * the profile's handler (mimc/tests/nfcs_mf_plus), no reader of a listening chip reads it here.
 * The keys are made-up constants of this suite.
 */

#include <errno.h>
#include <string.h>

#include "card_io.h"
#include "isodep_fixtures.h"
#include "l3/mimc_nfcs.h"
#include "plus_fixture.h"
#include "sess_common.h"
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#include "protocols/mimc_nfcs_emul.h"
#include "protocols/mimc_protocol_listen_ctx.h"
#endif

/* One row more than the build keeps, so that a case can name a count one too many. */
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
#define ROWS_N ((size_t)CONFIG_MIMC_MF_PLUS_KEYS_MAX + 1U)
#else
#define ROWS_N 2U
#endif

static struct mimc_card dev;
static struct sess_lrec lr;
static struct sess_ul ul;
static struct mimc_mfp_key rows[ROWS_N];

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
static struct mimc_mfp_key expect[2];
#endif

static void before(void *f)
{
	ARG_UNUSED(f);
	sess_lrec_init(&lr, SESS_RN);
	mimc_card_reset(&dev);
	sess_ul_load(&ul, FX_NTAG216);
	(void)memset(rows, 0, sizeof(rows));
}

static void after(void *f)
{
	ARG_UNUSED(f);
	(void)mimc_listener_stop(SESS_RN);
	(void)mimc_listener_stop(SESS_RA);
	(void)mimc_listener_stop(SESS_RP);
	(void)memset(rows, 0, sizeof(rows));
}

ZTEST_SUITE(nfcs_sess_listen_keys, NULL, NULL, before, after, NULL);

/* The listen role is free: a listener of another card starts on the NFCT and stops. */
static void expect_role_free(void)
{
	static struct mimc_card ok;

	sess_ul_dev(&ok, &ul.tag);
	sess_lrec_init(&lr, SESS_RN);
	zassert_ok(mimc_listener_start(SESS_RN, &ok, sess_listener_cb, &lr), "the role is held");
	zassert_ok(mimc_listener_stop(SESS_RN));
}

/* The Type 4 tag of the fixtures as the card to emulate. */
static void type4_card(struct mimc_card *c)
{
	const struct isodep_fixture *f = isodep_fixture_get("type4_uri");

	zassert_not_null(f, "fixture type4_uri");
	card_io_load(c, "type4_uri", f->text, f->len);
	zassert_equal(c->protocol, MIMC_PROTOCOL_TYPE4);
}

/* Fails without the check of the counts in mimc_nfcs_listener_start(): a count above 0 with a NULL
 * array of the Plus or the Classic rows starts a session (0) instead of -EINVAL, or leaves the
 * listen role held or a copy behind.
 */
ZTEST(nfcs_sess_listen_keys, test_a_count_with_a_null_array_is_einval_and_starts_nothing)
{
	struct mimc_auth plus = {.mfp_keys = NULL, .mfp_key_count = 1U};
	struct mimc_auth classic = {.classic_keys = NULL, .classic_key_count = 1U};

	sess_ul_dev(&dev, &ul.tag);
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, &plus, sess_listener_cb, &lr), -EINVAL);
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, &classic, sess_listener_cb, &lr),
		      -EINVAL);
	zassert_true(mimc_l3_test_listener_creds_zero(), "a refused start left a copy");
	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}

/* Fails without the copy being limited to a Plus card: a Type 4 tag started with Plus rows holds a
 * copy during the session (the hook is not zero), or the start is not as it is without them.
 */
ZTEST(nfcs_sess_listen_keys, test_credentials_for_a_card_of_another_family_are_not_copied)
{
	static struct mimc_card t4;
	struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = 1U};

	rows[0].block = 0x4000U;
	(void)memset(rows[0].key, 0xC3, sizeof(rows[0].key)); /* a made-up key */
	type4_card(&t4);
	zassert_ok(mimc_listener_start_auth(SESS_RN, &t4, &auth, sess_listener_cb, &lr));
	zassert_true(mimc_l3_test_listener_creds_zero(), "the Type 4 session holds a Plus copy");
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_true(mimc_l3_test_listener_creds_zero(), "a copy after the stop");
	zassert_false(t4.dirty);
	expect_role_free();
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)

static const uint8_t uid7[7] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
static const uint8_t uid7_other[7] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x67U};
static const uint8_t uid10[10] = {0x04U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U, 0x99U};
static const uint8_t key_a[16] = {0xC1U, 0x5BU, 0xE2U, 0x39U, 0x7AU, 0x84U, 0x1DU, 0xF6U,
				  0x2EU, 0x93U, 0x60U, 0xB7U, 0x4CU, 0xA8U, 0x05U, 0xD3U};
static const uint8_t key_b[16] = {0x3FU, 0x72U, 0x9DU, 0x08U, 0xE5U, 0x41U, 0xB6U, 0x1AU,
				  0xC4U, 0x57U, 0x8BU, 0x20U, 0xF9U, 0x6EU, 0xD1U, 0x93U};

/* The rows the caller lends: key A on 4000h for every card, key B on 4002h for this UID. */
static void two_rows(void)
{
	(void)memset(rows, 0, sizeof(rows));
	plus_row(&rows[0], key_a, 0x4000U, NULL, 0U);
	plus_row(&rows[1], key_b, 0x4002U, uid7, (uint8_t)sizeof(uid7));
	(void)memcpy(expect, rows, sizeof(expect));
}

/* The profile's listener holds @p n rows of its own: not the caller's buffer, the same bytes as @p
 * want. Reads the context of the running session, which the runner does not write after the start.
 */
static void expect_session_rows(const struct mimc_mfp_key *want, uint8_t n)
{
	const struct mf_plus_listener *l = &mimc_nfcs_emul_test_ctx()->mfp;

	zassert_not_null(l->keys, "the listener has no rows");
	zassert_equal(l->key_count, n);
	zassert_true(l->keys != rows, "the listener borrows the caller's buffer");
	zassert_mem_equal(l->keys, want, (size_t)n * sizeof(want[0]), "not the caller's rows");
}

/* Fails without the session's copy of the rows: mimc_listener_start_auth() is -ENOTSUP for a Plus
 * card with a row; or the copy is not wiped by the stop (the hook is not zero, the listener's rows
 * stay); or the listener borrows the caller's buffer.
 */
ZTEST(nfcs_sess_listen_keys, test_a_plus_card_with_rows_starts_and_stops_with_no_copy_left)
{
	struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = 2U};

	two_rows();
	plus_card(&dev, uid7, (uint8_t)sizeof(uid7));
	zassert_true(mimc_l3_test_listener_creds_zero(), "a copy before any start");
	zassert_ok(mimc_listener_start_auth(SESS_RN, &dev, &auth, sess_listener_cb, &lr));
	zassert_false(mimc_l3_test_listener_creds_zero(), "the session holds no copy of the rows");
	expect_session_rows(expect, 2U);
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_true(mimc_l3_test_listener_creds_zero(), "a copy is left after the stop");
	zassert_is_null(mimc_nfcs_emul_test_ctx()->mfp.keys, "the listener still names rows");
	zassert_false(dev.dirty, "no reader wrote");
	expect_role_free();
}

/* Fails if the session lends the caller's buffer to the listener (or copies it late): the caller's
 * rows are overwritten right after the start, then the listener's rows are no longer the keys and the
 * stop may leave bytes behind.
 */
ZTEST(nfcs_sess_listen_keys, test_the_callers_rows_may_be_overwritten_after_the_start)
{
	struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = 2U};

	two_rows();
	plus_card(&dev, uid7, (uint8_t)sizeof(uid7));
	zassert_ok(mimc_listener_start_auth(SESS_RN, &dev, &auth, sess_listener_cb, &lr));
	(void)memset(rows, 0xA5, sizeof(rows));
	zassert_false(mimc_l3_test_listener_creds_zero(), "the copy follows the caller's buffer");
	expect_session_rows(expect, 2U);
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_true(mimc_l3_test_listener_creds_zero(), "a copy is left after the stop");
	expect_role_free();
}

/* Fails without the usable-row rule and the wipe of a refused start: a Plus card with no
 * credentials, with a count of 0, with rows of another UID only or with a row outside the key blocks
 * starts (0) or is refused with another code, leaves a copy (the hook is not zero), or holds the
 * listen role (the next start of another card is -EBUSY).
 */
ZTEST(nfcs_sess_listen_keys, test_a_plus_card_with_no_usable_row_is_enotsup_and_leaves_nothing)
{
	struct mimc_auth none = {.mfp_keys = rows, .mfp_key_count = 0U};
	struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = 1U};

	plus_card(&dev, uid7, (uint8_t)sizeof(uid7));
	zassert_equal(mimc_listener_start(SESS_RN, &dev, sess_listener_cb, &lr), -ENOTSUP);
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, NULL, sess_listener_cb, &lr), -ENOTSUP);
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, &none, sess_listener_cb, &lr), -ENOTSUP);
	zassert_true(mimc_l3_test_listener_creds_zero(), "a refused start left a copy");

	plus_row(&rows[0], key_a, 0x4000U, uid7_other, (uint8_t)sizeof(uid7_other));
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, &auth, sess_listener_cb, &lr), -ENOTSUP,
		      "a row of another UID");
	zassert_true(mimc_l3_test_listener_creds_zero(), "a row of another UID stayed");

	plus_row(&rows[0], key_a, 0x4050U, NULL, 0U);
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, &auth, sess_listener_cb, &lr), -ENOTSUP,
		      "a row past the key blocks");
	zassert_true(mimc_l3_test_listener_creds_zero(), "a row past the key blocks stayed");

	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}

/* Fails without the check of the count against CONFIG_MIMC_MF_PLUS_KEYS_MAX: one row too many
 * starts a session or is another error, or leaves a copy or the listen role held.
 */
ZTEST(nfcs_sess_listen_keys, test_one_row_too_many_is_e2big_and_starts_nothing)
{
	struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = (uint8_t)ARRAY_SIZE(rows)};

	for (size_t i = 0U; i < ARRAY_SIZE(rows); i++) {
		plus_row(&rows[i], key_a, (uint16_t)(0x4000U + i), NULL, 0U);
	}
	plus_card(&dev, uid7, (uint8_t)sizeof(uid7));
	zassert_equal(mimc_listener_start_auth(SESS_RN, &dev, &auth, sess_listener_cb, &lr), -E2BIG);
	zassert_true(mimc_l3_test_listener_creds_zero(), "a refused start left a copy");
	auth.mfp_key_count = (uint8_t)(ARRAY_SIZE(rows) - 1U); /* the most the build keeps */
	zassert_ok(mimc_listener_start_auth(SESS_RN, &dev, &auth, sess_listener_cb, &lr));
	zassert_false(mimc_l3_test_listener_creds_zero());
	zassert_ok(mimc_listener_stop(SESS_RN));
	zassert_true(mimc_l3_test_listener_creds_zero(), "a copy is left after the stop");
	k_msleep(50);
	expect_role_free();
}

/* Fails without the wipe after the stack's refusal: the emulated ST25R3916B starts no listen session
 * (the stack answers -ENOTSUP at nfcs_start(), after the rows were copied and the
 * profile built; a 10-byte UID is one more reason it could give), and the hook is not zero
 * afterwards or the listen role stays held.
 */
ZTEST(nfcs_sess_listen_keys, test_a_start_the_radio_refuses_leaves_no_copy)
{
	struct mimc_auth auth = {.mfp_keys = rows, .mfp_key_count = 1U};

	plus_row(&rows[0], key_a, 0x4000U, NULL, 0U);
	plus_card(&dev, uid10, (uint8_t)sizeof(uid10));
	sess_lrec_init(&lr, SESS_RA);
	zassert_equal(mimc_listener_start_auth(SESS_RA, &dev, &auth, sess_listener_cb, &lr), -ENOTSUP,
		      "the stack's refusal of the start");
	zassert_true(mimc_l3_test_listener_creds_zero(), "the radio's refusal left a copy");
	k_msleep(50);
	zassert_equal(atomic_get(&lr.calls), 0, "a session ran");
	expect_role_free();
}

#endif /* CONFIG_MIMC_MF_PLUS_EMULATION */
