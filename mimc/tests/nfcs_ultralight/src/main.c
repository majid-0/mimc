/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Ultralight / NTAG on the nfc-stack path (mf_ultralight_nfcs.c) against mimc's Ultralight
 * card (mf_ultralight_listener) as a card model on each of zephyr-nfc-stack's emulated
 * readers (tests/common/nfcs_card): the frames go through the stack, which activates the card
 * again and sends a refused READ or WRITE once more (rw.h), its backend and the emulated chip.
 * NTAG215 with a password: PWD_AUTH with the saved password reads the protected pages and
 * keeps PWD and PACK in the model, no or a wrong password stops at AUTH0; the NFC counter.
 * The default-password probe, the write to protected pages (mimc_nfcs_write()) and the pages
 * of the NTAG I2C sectors other than 0 (SECTOR SELECT) follow the same way.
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
#include "nfcs_card.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mimc_protocols_test_support.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#include "util/mimc_aes.h"

#define AUTH0_PAGE   0x10U
#define COUNTER      0x00123456U
/* NTAG21x: the NFC counter counts the first READ after the card is powered, so the read
 * finds it one higher.
 */
#define COUNTER_READ (COUNTER + 1U)

static const uint8_t pwd[MF_UL_PWD_SIZE] = {0x11, 0x22, 0x33, 0x44};
static const uint8_t pack[MF_UL_PACK_SIZE] = {0xAB, 0xCD};

static struct mf_ultralight_listener listener;
static struct mimc_emul_params params;
static struct mf_ultralight_data card;
static struct mimc_card dev;
static struct mimc_l3_poll_creds creds;
static struct nfcs_card_host host;

static enum mimc_step card_cb(const struct mimc_emul_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	return mf_ultralight_listener_step(&listener, ev);
}

/* An NTAG215 whose pages from AUTH0 on need the password to be read, its NFC counter on. */
static int cfg_page(void)
{
	return mf_ultralight_config_page(card.type);
}

/* An NTAG215 whose pages from @p auth0 on need the password @p pw, with the access byte @p access. */
static void ntag215_cfg(const uint8_t pw[MF_UL_PWD_SIZE], uint8_t auth0, uint8_t access)
{
	int cfg;

	zassert_ok(fixture_load(FX_NTAG215, &card));
	cfg = cfg_page();
	zassert_true(cfg > 0);
	card.page[cfg][3] = auth0;
	card.page[cfg + 1][0] = access;
	(void)memcpy(card.page[cfg + (int)MF_UL_CFG_PWD_OFFSET], pw, MF_UL_PWD_SIZE);
	(void)memset(card.page[cfg + (int)MF_UL_CFG_PACK_OFFSET], 0, MF_UL_PAGE_SIZE);
	(void)memcpy(card.page[cfg + (int)MF_UL_CFG_PACK_OFFSET], pack, sizeof(pack));
	card.counter[MF_UL_COUNTER_NUM - 1U] = COUNTER;
	card.auth_attempts = 0U;
}

static void protected_ntag215(uint8_t access)
{
	ntag215_cfg(pwd, AUTH0_PAGE, access);
}

static int read_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_ultralight_nfcs_read(io, &dev, &creds);
}

/* The card, as a model whose logic is the listener, on @p rd: @p fn runs against it. */
static struct nfcs_card_result run_with(enum nfcs_card_reader rd, nfcs_card_fn fn)
{
	struct nfcs_card_result r;
	struct iso14443_4a_data id = {.iso14443_3a = card.iso14443_3a};

	zassert_ok(mf_ultralight_listener_begin(&listener, &card, MIMC_LEVEL_FRAME, &params));
	nfcs_card_host_init(&host, &id, false, &listener.iso, card_cb, NULL);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	nfcs_card_run(rd, &host.card, fn, NULL, &r);
	zassert_ok(r.found, "%s: %d", nfcs_card_reader_name(rd), r.found);
	return r;
}

static struct nfcs_card_result run_on(enum nfcs_card_reader rd)
{
	return run_with(rd, read_fn);
}

static struct nfcs_card_result run(enum nfcs_card_reader rd, const uint8_t *password)
{
	struct nfcs_card_result r;
	const struct mimc_auth auth = {.ul_pwd = password};

	mimc_protocol_creds_copy(&creds, (password != NULL) ? &auth : NULL);
	r = run_on(rd);
	mimc_protocol_creds_wipe(&creds);
	return r;
}

#define EACH_READER(rd) for (enum nfcs_card_reader rd = 0; rd < NFCS_CARD_READERS; rd++)

/* The read after a refused PWD_AUTH: the card is back to IDLE (it NAKed), so the next READ
 * finds it silent. Both backends activate the card again and send the READ once more (rw.h,
 * nfcs_rw_exchange(); CHANGELOG 1.0.0: the NCI backend sends a timed-out Type 2 READ again
 * after a new activation), so the read goes on on both readers.
 */
static void expect_read_after_refusal(enum nfcs_card_reader rd, int ret)
{
	zassert_ok(ret, "%s: %d", nfcs_card_reader_name(rd), ret);
}

ZTEST(nfcs_ultralight, test_password_reads_every_page)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const int cfg = cfg_page();
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		protected_ntag215(MF_UL_ACCESS_PROT | MF_UL_ACCESS_CNT_EN);
		r = run(rd, pwd);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_NTAG215);
		zassert_equal(d->pages_read, d->pages_total, "%u of %u", d->pages_read,
			      d->pages_total);
		for (uint16_t p = 0U; p < (uint16_t)(cfg + (int)MF_UL_CFG_PWD_OFFSET); p++) {
			zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
		}
		zassert_mem_equal(d->page[cfg + (int)MF_UL_CFG_PWD_OFFSET], pwd, sizeof(pwd),
				  "the password the card accepted is kept");
		zassert_mem_equal(d->page[cfg + (int)MF_UL_CFG_PACK_OFFSET], pack, sizeof(pack),
				  "and its PACK");
		zassert_equal(d->counter[MF_UL_COUNTER_NUM - 1U], COUNTER_READ, "%x",
			      d->counter[MF_UL_COUNTER_NUM - 1U]);
	}
}

ZTEST(nfcs_ultralight, test_no_password_stops_at_auth0)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		protected_ntag215(MF_UL_ACCESS_PROT);
		r = run(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->pages_read, AUTH0_PAGE, "%u", d->pages_read);
		/* the config pages were never read: AUTH0 and PROT are recorded as the card has them */
		zassert_equal(mf_ultralight_auth0(d), AUTH0_PAGE, "AUTH0 %u", mf_ultralight_auth0(d));
		zassert_true(mf_ultralight_prot(d), "PROT");
	}
}

ZTEST(nfcs_ultralight, test_wrong_password_stops_at_auth0)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x99, 0x22, 0x33, 0x44};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		protected_ntag215(MF_UL_ACCESS_PROT);
		r = run(rd, wrong);
		expect_read_after_refusal(rd, r.ret);
		zassert_equal(d->pages_read, AUTH0_PAGE, "%s: %u", nfcs_card_reader_name(rd),
			      d->pages_read);
		zassert_false(creds.have_pwd, "the copy is wiped after the run");
	}
}

ZTEST(nfcs_ultralight, test_counter_needs_the_password)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		protected_ntag215(MF_UL_ACCESS_CNT_EN |
				  MF_UL_ACCESS_CNT_PWD); /* pages free, counter not */
		r = run(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		/* PWD and PACK read as zeros: two pages short
		 */
		zassert_equal(d->pages_read + 2U, d->pages_total, "%u of %u", d->pages_read,
			      d->pages_total);
		zassert_equal(d->counter[MF_UL_COUNTER_NUM - 1U], 0U, "a refused counter stays 0");
		r = run(rd, pwd);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->counter[MF_UL_COUNTER_NUM - 1U], COUNTER_READ + 1U, "%x",
			      d->counter[MF_UL_COUNTER_NUM - 1U]);
	}
}

/* A session reads target after target with one copy of the credentials: a refused password
 * is sent once, so the card counts one failed attempt (AUTHLIM), not one per target.
 */
ZTEST(nfcs_ultralight, test_refused_password_sent_once_per_session)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x99, 0x22, 0x33, 0x44};
	const struct mimc_auth auth = {.ul_pwd = wrong};
	EACH_READER(rd)
	{
		uint32_t before;

		protected_ntag215(MF_UL_ACCESS_PROT | 0x07U); /* AUTHLIM 7 */
		before = card.auth_attempts;
		mimc_protocol_creds_copy(&creds, &auth);
		expect_read_after_refusal(rd, run_on(rd).ret);
		zassert_false(creds.have_pwd, "dropped from the session's copy");
		zassert_ok(run_on(rd).ret);
		zassert_equal(card.auth_attempts, before + 1U, "%s: %u", nfcs_card_reader_name(rd),
			      card.auth_attempts - before);
		mimc_protocol_creds_wipe(&creds);
	}
}

/* A stack that refuses the call (-EBUSY: FAULT or stopped, errors.h) is not "not an Ultralight". */
static int busy_xchg(void *ctx, struct nfcs_xfer *x)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(x);
	return -EBUSY;
}

ZTEST(nfcs_ultralight, test_refused_call_ends_the_probe)
{
	const struct mimc_nfcs_io io = {.xchg = busy_xchg, .max_xfer = 16U};

	zassert_equal(mf_ultralight_nfcs_detect(&io), -EBUSY);
}

/* ---- Ultralight C (3DES) on the emulated readers, the listener as the card ---- */

#define ULC_AUTH0_PAGE 0x08U /* pages from 8 need the 3DES key; the key pages never read */
#define ULC_FIRST_KEY  MF_UL_ULC_KEY_PAGE
#define ULC_PAGES      (MF_UL_ULC_KEY_PAGE + (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE))

static const uint8_t ulc_key[MF_UL_ULC_KEY_SIZE] = {0x49, 0x45, 0x4D, 0x4B, 0x41, 0x45, 0x52, 0x42,
						    0x21, 0x4E, 0x41, 0x43, 0x55, 0x4F, 0x59, 0x46};
static const uint8_t ulc_wrong[MF_UL_ULC_KEY_SIZE] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
						      0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};

/* An Ultralight C whose pages from ULC_AUTH0_PAGE on need the key, and whose key is @p key. */
static void ulc_card(const uint8_t *key)
{
	zassert_ok(fixture_load(FX_ULC, &card));
	card.page[42][0] = ULC_AUTH0_PAGE;
	for (uint16_t i = 0U; i < (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE); i++) {
		(void)memcpy(card.page[ULC_FIRST_KEY + i], &key[i * MF_UL_PAGE_SIZE],
			     MF_UL_PAGE_SIZE);
	}
}

static struct nfcs_card_result run_auth(enum nfcs_card_reader rd, const struct mimc_auth *auth)
{
	struct nfcs_card_result r;

	mimc_protocol_creds_copy(&creds, auth);
	r = run_on(rd);
	mimc_protocol_creds_wipe(&creds);
	return r;
}

/* The nonces: a hook on the Zephyr CSPRNG (T10). With @c aes_rnd_a set a 16-byte request (the
 * Ultralight AES RndA) is answered with it. @c rng_fails_from is the number of requests that
 * still pass before every request fails (-1: none fails): the listener draws its RndB first
 * and the reader its RndA second, so 1 fails the reader's nonce only. The 8-byte request of
 * Ultralight C is the real generator: the listener checks that handshake.
 */
static const uint8_t *aes_rnd_a;
static int rng_fails_from = -1;

/* kat.h: the next requests of 8 bytes (Ultralight C nonces) with known bytes. */
static uint8_t kat_first[4];
static size_t kat_left;
static size_t kat_next;

void kat_begin(const uint8_t *first, size_t n)
{
	__ASSERT_NO_MSG(n <= ARRAY_SIZE(kat_first));
	(void)memcpy(kat_first, first, n);
	kat_left = n;
	kat_next = 0U;
}

void kat_reset(void)
{
	kat_left = 0U;
	kat_next = 0U;
}

void kat_aes_rnd_a(const uint8_t *rnd_a)
{
	aes_rnd_a = rnd_a;
}

int __real_z_impl_sys_csrand_get(void *dst, size_t len);
int __wrap_z_impl_sys_csrand_get(void *dst, size_t len);

int __wrap_z_impl_sys_csrand_get(void *dst, size_t len)
{
	int ret = 0;

	if ((kat_left > 0U) && (len == 8U)) {
		uint8_t *b = dst;

		for (size_t i = 0U; i < len; i++) {
			b[i] = (uint8_t)(kat_first[kat_next] + i);
		}
		kat_next++;
		kat_left--;
	} else if (rng_fails_from == 0) {
		ret = -EIO;
	} else if (rng_fails_from > 0) {
		rng_fails_from--;
		ret = __real_z_impl_sys_csrand_get(dst, len);
	} else if ((aes_rnd_a != NULL) && (len == MIMC_AES_BLOCK)) {
		(void)memcpy(dst, aes_rnd_a, len);
	} else {
		ret = __real_z_impl_sys_csrand_get(dst, len);
	}
	return ret;
}

static void reset_hooks(void *arg)
{
	ARG_UNUSED(arg);
	aes_rnd_a = NULL;
	rng_fails_from = -1;
	kat_reset();
}

/* Fails if the Ultralight C 3DES handshake is not on the path: the key pages stay unread. */
ZTEST(nfcs_ultralight, test_ulc_key_reads_every_page_and_keeps_the_key)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const struct mimc_auth auth = {.ulc_key = ulc_key};
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ulc_card(ulc_key);
		r = run_auth(rd, &auth);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_ULC, "%s: %u", nfcs_card_reader_name(rd), d->type);
		zassert_equal(d->pages_total, ULC_PAGES);
		zassert_equal(d->pages_read, ULC_PAGES, "%s: %u", nfcs_card_reader_name(rd),
			      d->pages_read);
		for (uint16_t p = 0U; p < ULC_PAGES; p++) {
			zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "%s: page %u",
					  nfcs_card_reader_name(rd), p);
		}
	}
}

/* Fails if a read without a key goes past the first protected page or does not recover from the
 * handshake the type probe left open.
 */
ZTEST(nfcs_ultralight, test_ulc_without_a_key_stops_at_the_protected_pages)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ulc_card(ulc_key);
		r = run_auth(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_ULC, "%s: %u", nfcs_card_reader_name(rd), d->type);
		zassert_equal(d->pages_read, ULC_AUTH0_PAGE, "%s: %u", nfcs_card_reader_name(rd),
			      d->pages_read);
	}
}

/* Fails if a card that proves nothing is trusted: the read goes on without the key pages. */
ZTEST(nfcs_ultralight, test_ulc_wrong_key_reads_unauthenticated)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const struct mimc_auth auth = {.ulc_key = ulc_wrong};
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ulc_card(ulc_key);
		r = run_auth(rd, &auth);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_ULC, "%s: %u", nfcs_card_reader_name(rd), d->type);
		zassert_equal(d->pages_read, ULC_AUTH0_PAGE, "%s: %u", nfcs_card_reader_name(rd),
			      d->pages_read);
	}
}

/* Fails if a CSPRNG error ends the session (-EIO does) instead of the authentication. */
ZTEST(nfcs_ultralight, test_ulc_random_source_failure_is_not_a_session_end)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const struct mimc_auth auth = {.ulc_key = ulc_key};
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ulc_card(ulc_key);
		rng_fails_from = 1; /* the listener's RndB passes, the reader's RndA fails */
		r = run_auth(rd, &auth);
		rng_fails_from = -1;
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_ULC, "%s: %u", nfcs_card_reader_name(rd), d->type);
		zassert_equal(d->pages_read, ULC_AUTH0_PAGE, "%s: %u", nfcs_card_reader_name(rd),
			      d->pages_read);
	}
}

/* ---- Ultralight AES (MF0AES(H)20 section 8.6, Table 17) on a scripted card ----
 *
 * The listener answers no AES authentication and the emulated readers carry only what a card
 * model gives them, so this card is scripted below the stack: one function answering
 * the commands of the family. Its answers to the handshake are the document's bytes, with the
 * key 0 and RndA fixed by the hook above; no code of the reader under test is in it.
 */

#define AES_AUTH0   0x10U
#define AES_CFG     41
#define AES_PAGES   60U
#define AES_NAK_LEN 1U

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
static const uint8_t aes_wrong[MF_UL_AES_KEY_SIZE] = {0x01U};

static struct mf_ultralight_data aes_card;
static bool aes_pending; /* part 1 answered, part 2 awaited */
static bool aes_authed;
static bool aes_bad_proof; /* the card answers the second step with a damaged ek(RndA') */
static uint32_t aes_part1_count;

static void aes_answer(struct nfcs_xfer *x, const uint8_t *b, size_t n)
{
	zassert_true(n <= x->rx_cap, "%zu of %zu", n, x->rx_cap);
	(void)memcpy(x->rx, b, n);
	x->rx_len = n;
	x->rx_last_bits = 0U;
}

static void aes_nak(struct nfcs_xfer *x)
{
	x->rx[0] = 0x00U;
	x->rx_len = AES_NAK_LEN;
	x->rx_last_bits = 4U;
	aes_pending = false;
}

static int aes_xchg(void *ctx, struct nfcs_xfer *x)
{
	static const uint8_t af = MF_UL_CMD_AUTH_CONT;
	uint8_t out[1U + (2U * MIMC_AES_BLOCK)] = {0U};
	const uint8_t cmd = x->tx[0];
	const bool part2 = aes_pending && (cmd == MF_UL_CMD_AUTH_CONT);

	ARG_UNUSED(ctx);
	if (!part2) {
		aes_pending = false;
	}
	if (cmd == MF_UL_CMD_GET_VERSION) {
		aes_answer(x, aes_card.version, MF_UL_VERSION_SIZE);
	} else if ((cmd == MF_UL_CMD_READ) && (x->tx_len == 2U)) {
		const uint16_t p = x->tx[1];

		if (((p + MF_UL_READ_PAGES) > AES_PAGES) || (!aes_authed && (p >= aes_card.page[AES_CFG][3]))) {
			aes_nak(x);
		} else {
			(void)memcpy(out, aes_card.page[p], MF_UL_READ_PAGES * MF_UL_PAGE_SIZE);
			aes_answer(x, out, MF_UL_READ_PAGES * MF_UL_PAGE_SIZE);
		}
	} else if (cmd == MF_UL_CMD_READ_SIG) {
		aes_answer(x, aes_card.signature, MF_UL_SIGNATURE_SIZE);
	} else if (cmd == MF_UL_CMD_READ_CNT) {
		const uint8_t idx = (x->tx_len > 1U) ? x->tx[1] : 0U;

		/* counter 2 answers a reader that proved the key only when CNT_RD_EN is set */
		if ((idx >= MF_UL_COUNTER_NUM) ||
		    ((idx == 2U) && !aes_authed &&
		     ((aes_card.page[AES_CFG + 1][0] & MF_UL_CNT_RD_EN) != 0U))) {
			aes_nak(x);
		} else {
			out[0] = (uint8_t)aes_card.counter[idx];
			out[1] = (uint8_t)(aes_card.counter[idx] >> 8);
			out[2] = (uint8_t)(aes_card.counter[idx] >> 16);
			aes_answer(x, out, MF_UL_COUNTER_SIZE);
		}
	} else if ((cmd == MF_UL_CMD_AUTH) && (x->tx_len == 2U) && (x->tx[1] == 0x00U)) {
		out[0] = af;
		(void)memcpy(&out[1], t17_ek_rnd_b, MIMC_AES_BLOCK);
		aes_part1_count++;
		aes_pending = true;
		aes_answer(x, out, 1U + MIMC_AES_BLOCK);
	} else if (part2 && (x->tx_len == (1U + sizeof(t17_token))) &&
		   (memcmp(&x->tx[1], t17_token, sizeof(t17_token)) == 0)) {
		/* the reader proved the key: 00 + ek(RndA') */
		out[0] = 0x00U;
		(void)memcpy(&out[1], t17_ek_rnd_a, MIMC_AES_BLOCK);
		aes_pending = false;
		if (aes_bad_proof) {
			out[1] ^= 0xFFU; /* a card that cannot prove the key */
		} else {
			aes_authed = true;
		}
		aes_answer(x, out, 1U + MIMC_AES_BLOCK);
	} else {
		aes_nak(x);
	}
	return 0;
}

/* The read of the scripted AES card with AUTH0 @p auth0 and the access byte @p access. */
static int aes_read_with(const uint8_t *key, uint8_t auth0, uint8_t access)
{
	const struct mimc_nfcs_io io = {.xchg = aes_xchg, .max_xfer = 64U};
	const struct mimc_auth auth = {.ul_aes_key = key};

	zassert_ok(fixture_load(FX_UL_AES, &aes_card));
	zassert_equal(mf_ultralight_type_by_version(aes_card.version), MF_UL_TYPE_UL_AES);
	aes_card.page[AES_CFG][3] = auth0;
	aes_card.page[AES_CFG + 1][0] = access;
	aes_card.counter[0] = 0x010203U;
	aes_card.counter[1] = 0x040506U;
	aes_card.counter[2] = 0x070809U;
	aes_pending = false;
	aes_authed = false;
	aes_part1_count = 0U;
	aes_rnd_a = t17_rnd_a;
	mimc_protocol_creds_copy(&creds, (key != NULL) ? &auth : NULL);
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	return mf_ultralight_nfcs_read(&io, &dev, &creds);
}

static int aes_read(const uint8_t *key)
{
	return aes_read_with(key, AES_AUTH0, 0U); /* counters free */
}

/* Fails if the Ultralight AES handshake is not on the path: the protected pages stay unread. */
ZTEST(nfcs_ultralight, test_aes_key_reads_the_protected_pages)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	int ret = aes_read(t17_key);

	zassert_ok(ret, "%d", ret);
	zassert_equal(d->type, MF_UL_TYPE_UL_AES);
	zassert_equal(aes_part1_count, 1U, "one attempt, %u", aes_part1_count);
	zassert_true(aes_authed);
	zassert_equal(d->pages_read, AES_PAGES, "%u", d->pages_read);
	for (uint16_t p = 0U; p < AES_PAGES; p++) {
		zassert_mem_equal(d->page[p], aes_card.page[p], MF_UL_PAGE_SIZE, "page %u", p);
	}
	zassert_true(creds.have_ul_aes, "an accepted key stays in the session's copy");
	mimc_protocol_creds_wipe(&creds);
}

/* Fails if a refused key is sent again (the card counts it, AUTH_LIM) or stays in the session. */
ZTEST(nfcs_ultralight, test_aes_wrong_key_is_one_attempt_and_is_dropped)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	int ret = aes_read(aes_wrong);

	zassert_ok(ret, "%d", ret);
	zassert_equal(aes_part1_count, 1U, "one attempt, %u", aes_part1_count);
	zassert_false(aes_authed);
	zassert_equal(d->pages_read, AES_AUTH0, "%u", d->pages_read);
	zassert_false(creds.have_ul_aes, "dropped from the session's copy");
	mimc_protocol_creds_wipe(&creds);
}

/* Fails if a CSPRNG error ends the session (-EIO does) or the AES key is sent with no RndA. */
ZTEST(nfcs_ultralight, test_aes_random_source_failure_is_not_a_session_end)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	int ret;

	rng_fails_from = 0;
	ret = aes_read(t17_key);
	rng_fails_from = -1;
	zassert_ok(ret, "%d", ret);
	zassert_equal(aes_part1_count, 1U, "the handshake was started, %u", aes_part1_count);
	zassert_false(aes_authed);
	zassert_equal(d->pages_read, AES_AUTH0, "%u", d->pages_read);
	mimc_protocol_creds_wipe(&creds);
}

/* Fails if a protected AES card read without a key goes past AUTH0, sends a handshake, or does
 * not record AUTH0 and PROT in the model of the partial read.
 */
ZTEST(nfcs_ultralight, test_aes_protected_read_without_a_key_is_partial)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const int ret = aes_read_with(NULL, 4U, MF_UL_ACCESS_PROT);

	zassert_ok(ret, "%d", ret);
	zassert_equal(d->pages_read, 4U, "%u", d->pages_read);
	zassert_equal(mf_ultralight_auth0(d), 4U, "AUTH0 %u", mf_ultralight_auth0(d));
	zassert_true(mf_ultralight_prot(d), "PROT");
	zassert_equal(aes_part1_count, 0U, "no key, no handshake");
	mimc_protocol_creds_wipe(&creds);
}

/* Fails if a card whose ek(RndA') is damaged (a card that cannot prove the key) is trusted:
 * the read goes on without it, one attempt only.
 */
ZTEST(nfcs_ultralight, test_aes_card_that_proves_nothing_is_not_trusted)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	int ret;

	aes_bad_proof = true;
	ret = aes_read_with(t17_key, 4U, MF_UL_ACCESS_PROT);
	aes_bad_proof = false;
	zassert_ok(ret, "%d", ret);
	zassert_equal(aes_part1_count, 1U, "one attempt, %u", aes_part1_count);
	zassert_false(aes_authed);
	zassert_equal(d->pages_read, 4U, "%u", d->pages_read);
	mimc_protocol_creds_wipe(&creds);
}

/* One read of the AES card whose counters are 010203, 040506 and 070809 and whose access byte
 * is @p access, with the key or without it.
 */
static void aes_counters(uint8_t access, bool with_key, bool expect_two)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const int ret = aes_read_with(with_key ? t17_key : NULL, 4U, access);

	zassert_ok(ret, "%d", ret);
	zassert_equal(d->counter[0], 0x010203U);
	zassert_equal(d->counter[1], 0x040506U);
	zassert_equal(d->counter[2], expect_two ? 0x070809U : 0U, "access %02x: %x", access,
		      d->counter[2]);
	mimc_protocol_creds_wipe(&creds);
}

/* Fails if counter 2 of an AES card is limited by anything but CNT_RD_EN: counters 0 and 1 stay
 * readable, CNT_INC_EN limits no read, and a reader that proved the key reads counter 2.
 */
ZTEST(nfcs_ultralight, test_aes_counter_two_is_limited_by_cnt_rd_en)
{
	aes_counters(0U, false, true);
	aes_counters(MF_UL_CNT_RD_EN, false, false);
	aes_counters(MF_UL_CNT_INC_EN, false, true);
	aes_counters((uint8_t)(MF_UL_CNT_RD_EN | MF_UL_CNT_INC_EN), false, false);
	aes_counters(MF_UL_CNT_RD_EN, true, true);
}

/* ---- the default-password probe ---- */

#define FREE_AUTH0 0xFFU /* no page needs the password */

static const uint8_t default_pwd[MF_UL_PWD_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t zero_pwd[MF_UL_PWD_SIZE] = {0U};

/* Fails if the read never tries the default password: PWD and PACK stay zeros in the model. */
ZTEST(nfcs_ultralight, test_default_password_is_probed_and_kept)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const int cfg = cfg_page();
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ntag215_cfg(default_pwd, FREE_AUTH0, 0U);
		r = run(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->pages_read, d->pages_total, "%u", d->pages_read);
		zassert_mem_equal(d->page[cfg + (int)MF_UL_CFG_PWD_OFFSET], default_pwd,
				  sizeof(default_pwd), "the password the card accepted is kept");
		zassert_mem_equal(d->page[cfg + (int)MF_UL_CFG_PACK_OFFSET], pack, sizeof(pack),
				  "and its PACK");
	}
}

/* Fails if a guess follows a password the card refused (a second failed attempt, and the
 * default password in the model of a card that did not accept the caller's).
 */
ZTEST(nfcs_ultralight, test_default_password_is_not_tried_after_a_refused_one)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x99, 0x22, 0x33, 0x44};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const int cfg = cfg_page();
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ntag215_cfg(default_pwd, FREE_AUTH0, 0U);
		r = run(rd, wrong);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_mem_equal(d->page[cfg + (int)MF_UL_CFG_PWD_OFFSET], zero_pwd,
				  sizeof(zero_pwd), "no guess after the caller's password");
	}
}

/* Fails if the guess ignores AUTHLIM: with a limit the card counts it, and a wrong guess
 * spends a real attempt.
 */
ZTEST(nfcs_ultralight, test_default_password_is_not_tried_with_an_attempt_limit)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	const int cfg = cfg_page();
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		ntag215_cfg(pwd, FREE_AUTH0, 0x03U); /* AUTHLIM 3, the password is not the default */
		r = run(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->pages_read + 2U, d->pages_total, "%u of %u", d->pages_read,
			      d->pages_total);
		zassert_mem_equal(d->page[cfg + (int)MF_UL_CFG_PWD_OFFSET], zero_pwd,
				  sizeof(zero_pwd));
		zassert_equal(card.auth_attempts, 0U, "%s: %u", nfcs_card_reader_name(rd),
			      card.auth_attempts);
	}
}

/* ---- write to password-protected pages, through mimc_nfcs_write() ---- */

#define W_AUTH0 0x20U /* pages from here need the password */
#define W_FIRST 4U
#define W_LAST  129U /* NTAG215: the last page below the dynamic lock page */

static struct mimc_card wsrc;
static struct mimc_protocol_write_view view;
static struct nfcs_target wr_target;
static uint8_t card_before[MF_UL_PAGE_SIZE];

static int write_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mimc_nfcs_write(io, &wr_target, &wsrc, &view, &creds);
}

/* A password-protected NTAG215 on the antenna, no lock bit set, and the file to write: the same
 * card with every user page changed.
 */
static void write_setup(uint8_t auth0, uint8_t access)
{
	ntag215_cfg(pwd, auth0, access);
	card.page[2][2] = 0U; /* static lock bytes */
	card.page[2][3] = 0U;
	card.page[cfg_page() - 1][0] = 0U; /* dynamic lock bytes */
	card.page[cfg_page() - 1][1] = 0U;
	(void)memcpy(card_before, card.page[W_FIRST], sizeof(card_before));
	mimc_card_reset(&wsrc);
	wsrc.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	wsrc.data.mf_ultralight = card;
	for (uint16_t p = W_FIRST; p <= W_LAST; p++) {
		wsrc.data.mf_ultralight.page[p][3] = (uint8_t)(card.page[p][3] ^ 0x5AU);
	}
	(void)memset(&view, 0, sizeof(view));
	(void)memset(&wr_target, 0, sizeof(wr_target));
	wr_target.tech = NFCS_TECH_A;
	wr_target.protocol = NFCS_PROTO_T2T;
	wr_target.id_len = card.iso14443_3a.uid_len;
	(void)memcpy(wr_target.id, card.iso14443_3a.uid, wr_target.id_len);
}

static struct nfcs_card_result write_run(enum nfcs_card_reader rd, const uint8_t *password)
{
	struct nfcs_card_result r;
	const struct mimc_auth auth = {.ul_pwd = password};

	mimc_protocol_creds_copy(&creds, (password != NULL) ? &auth : NULL);
	r = run_with(rd, write_fn);
	mimc_protocol_creds_wipe(&creds);
	return r;
}

/* Fails if the write sends no PWD_AUTH: the first protected page is refused (LOCKED). */
ZTEST(nfcs_ultralight, test_write_protected_pages_with_the_password)
{
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		write_setup(W_AUTH0, MF_UL_ACCESS_PROT); /* CFG0 itself is not readable */
		r = write_run(rd, pwd);
		zassert_ok(r.ret, "%s: %d (reason %u at %d)", nfcs_card_reader_name(rd), r.ret,
			   view.reason, view.at);
		zassert_true(view.verified);
		zassert_equal(view.reason, MIMC_WRITE_R_NONE);
		for (uint16_t p = W_FIRST; p <= W_LAST; p++) {
			zassert_mem_equal(card.page[p], wsrc.data.mf_ultralight.page[p],
					  MF_UL_PAGE_SIZE, "page %u", p);
		}
	}
}

/* Fails if a protected card is written without a password until a page refuses: the report
 * must say PASSWORD_NEEDED with AUTH0, and the card keeps its pages.
 */
ZTEST(nfcs_ultralight, test_write_protected_pages_needs_a_password)
{
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		write_setup(W_AUTH0, 0x07U); /* readable, AUTHLIM 7 */
		r = write_run(rd, NULL);
		zassert_equal(r.ret, -EACCES, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(view.reason, MIMC_WRITE_R_PASSWORD_NEEDED, "%u", view.reason);
		zassert_equal(view.detail, W_AUTH0, "%u", view.detail);
		zassert_mem_equal(card.page[W_FIRST], card_before, sizeof(card_before),
				  "nothing was written");
		zassert_equal(card.auth_attempts, 0U, "no frame was sent");
	}
}

/* Fails if a refused password is reported as a locked page, or the write goes on. */
ZTEST(nfcs_ultralight, test_write_wrong_password_is_rejected)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x99, 0x22, 0x33, 0x44};
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		write_setup(W_AUTH0, MF_UL_ACCESS_PROT);
		r = write_run(rd, wrong);
		zassert_equal(r.ret, -EACCES, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(view.reason, MIMC_WRITE_R_PASSWORD_REJECTED, "%u", view.reason);
		zassert_mem_equal(card.page[W_FIRST], card_before, sizeof(card_before),
				  "nothing was written");
	}
}

/* Fails if a password is sent to a card that does not need it (the card counts the attempt). */
ZTEST(nfcs_ultralight, test_write_unprotected_card_gets_no_password)
{
	static const uint8_t wrong[MF_UL_PWD_SIZE] = {0x99, 0x22, 0x33, 0x44};
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		write_setup(FREE_AUTH0, 0x07U); /* AUTHLIM 7: a wrong password would be counted */
		r = write_run(rd, wrong);
		zassert_ok(r.ret, "%s: %d (reason %u)", nfcs_card_reader_name(rd), r.ret,
			   view.reason);
		zassert_equal(card.auth_attempts, 0U, "%u", card.auth_attempts);
	}
}

/* Fails if a page the card locks is reported as anything but LOCKED at that page, also after
 * the password was accepted.
 */
ZTEST(nfcs_ultralight, test_write_locked_page_is_refused_with_the_password)
{
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		write_setup(W_AUTH0, MF_UL_ACCESS_PROT);
		card.page[2][2] = 0xFFU; /* static lock bits: pages 3..15 */
		card.page[2][3] = 0xFFU;
		r = write_run(rd, pwd);
		zassert_equal(r.ret, -EACCES, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(view.reason, MIMC_WRITE_R_LOCKED, "%u", view.reason);
		zassert_equal(view.at, (int32_t)W_FIRST, "%d", view.at);
	}
}

/* ---- NTAG I2C: a sector other than 0 (SECTOR SELECT) ---- */

#define I2C_1K_PAGES 231U
#define I2C_1K_CFG   227U /* sector 0, tags E8/E9 */
#define I2C_1K_SES   229U /* sector 3, tags F8/F9 */

/* Fails if the registers are read at their page number as a tag (E3..E6 are no registers): the
 * model holds zeros there instead of the registers of the card.
 */
ZTEST(nfcs_ultralight, test_i2c_1k_reads_its_registers_in_their_sectors)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		zassert_ok(fixture_load(FX_UL_I2C_1K, &card));
		for (uint16_t p = I2C_1K_CFG; p < I2C_1K_PAGES; p++) {
			(void)memset(card.page[p], (int)(0xA0U + p), MF_UL_PAGE_SIZE);
		}
		r = run(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_NTAG_I2C_1K);
		zassert_equal(d->pages_read, I2C_1K_PAGES, "%u", d->pages_read);
		for (uint16_t p = 0U; p < I2C_1K_PAGES; p++) {
			zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "%s: page %u",
					  nfcs_card_reader_name(rd), p);
		}
	}
}

/* A 1K card scripted below the stack: the memory and the configuration registers of sector 0,
 * and a NAK to the first frame of SECTOR SELECT (a card without sector 3).
 */
static struct mf_ultralight_data sec_card;
static uint32_t sec_select_count;

static void sec_nak(struct nfcs_xfer *x)
{
	x->rx[0] = 0x00U;
	x->rx_len = 1U;
	x->rx_last_bits = 4U;
}

static int sec_xchg(void *ctx, struct nfcs_xfer *x)
{
	const uint8_t cmd = x->tx[0];

	ARG_UNUSED(ctx);
	if (cmd == MF_UL_CMD_GET_VERSION) {
		(void)memcpy(x->rx, sec_card.version, MF_UL_VERSION_SIZE);
		x->rx_len = MF_UL_VERSION_SIZE;
		x->rx_last_bits = 0U;
	} else if ((cmd == MF_UL_CMD_READ) && (x->tx[1] <= 0xE9U)) {
		const uint8_t tag = x->tx[1];
		const uint16_t page = (tag >= 0xE8U) ? (uint16_t)(I2C_1K_CFG + (tag - 0xE8U)) : tag;

		(void)memset(x->rx, 0, MF_UL_READ_PAGES * MF_UL_PAGE_SIZE);
		(void)memcpy(x->rx, sec_card.page[page], MF_UL_PAGE_SIZE);
		x->rx_len = MF_UL_READ_PAGES * MF_UL_PAGE_SIZE;
		x->rx_last_bits = 0U;
	} else {
		if (cmd == MF_UL_CMD_SECTOR_SELECT) {
			sec_select_count++;
		}
		sec_nak(x);
	}
	return 0;
}

/* Fails if a card that refuses SECTOR SELECT ends the read with an error (a transient one: the
 * session would take the next target) instead of keeping what sector 0 gave.
 */
ZTEST(nfcs_ultralight, test_i2c_card_without_the_sector_is_a_partial_model)
{
	const struct mimc_nfcs_io io = {.xchg = sec_xchg, .max_xfer = 64U};
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	int ret;

	zassert_ok(fixture_load(FX_UL_I2C_1K, &sec_card));
	for (uint16_t p = I2C_1K_CFG; p < I2C_1K_PAGES; p++) {
		(void)memset(sec_card.page[p], (int)(0xA0U + p), MF_UL_PAGE_SIZE);
	}
	sec_select_count = 0U;
	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
	ret = mf_ultralight_nfcs_read(&io, &dev, NULL);
	zassert_ok(ret, "%d", ret);
	zassert_equal(d->type, MF_UL_TYPE_NTAG_I2C_1K);
	zassert_equal(sec_select_count, 2U, "the refused try and sector 0 again, %u",
		      sec_select_count);
	zassert_equal(d->pages_read, I2C_1K_SES, "%u", d->pages_read);
	zassert_mem_equal(d->page[I2C_1K_CFG], sec_card.page[I2C_1K_CFG], MF_UL_PAGE_SIZE);
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
#define PLUS_2K_PAGES 492U

/* Fails if the pages past 255 are not read: the model stops at the 256 tags of sector 0. */
ZTEST(nfcs_ultralight, test_i2c_plus_2k_reads_the_pages_of_sector_1)
{
	const struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct nfcs_card_result r;

	EACH_READER(rd)
	{
		zassert_ok(fixture_load(FX_UL_I2C_PLUS_2K, &card));
		for (uint16_t p = 236U; p < PLUS_2K_PAGES; p++) {
			(void)memset(card.page[p], (int)(p & 0xFFU), MF_UL_PAGE_SIZE);
		}
		r = run(rd, NULL);
		zassert_ok(r.ret, "%s: %d", nfcs_card_reader_name(rd), r.ret);
		zassert_equal(d->type, MF_UL_TYPE_NTAG_I2C_PLUS_2K);
		zassert_equal(d->pages_read, PLUS_2K_PAGES, "%u", d->pages_read);
		for (uint16_t p = 0U; p < PLUS_2K_PAGES; p++) {
			zassert_mem_equal(d->page[p], card.page[p], MF_UL_PAGE_SIZE, "%s: page %u",
					  nfcs_card_reader_name(rd), p);
		}
	}
}
#endif

ZTEST_SUITE(nfcs_ultralight, NULL, NULL, reset_hooks, NULL, NULL);
