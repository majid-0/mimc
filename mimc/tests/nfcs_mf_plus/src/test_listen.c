/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A MIFARE Plus SL3 card as the stack's APDU card (mimc_nfcs_emul.c): the profile
 * mimc_nfcs_listen_profile_opts() gives a saved model and the key rows a caller lends, with mimc's
 * own reader and writer on the profile's handler (nfcs_listen_air_xchg). A scripted reader (the
 * mf_plus_cmd.h codec) sends what mimc's reader does not: a bad MAC, a wrong length, the following
 * authentication, a bad RndB' proof and the writes the writer never sends. The keys are made-up constants of this suite.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/ztest.h>

#include <nfc_stack/ce.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "device/mimc_device_text_max.h"
#include "nfcs_listen_air.h"
#include "protocols/mimc_nfcs_emul.h"
#include "protocols/mimc_protocol_listen_ctx.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_plus/mf_plus_cmd.h"
#include "protocols/mf_plus/mf_plus_nfcs.h"

#define BLOCKS 128U

static const uint8_t key_a[16] = {0xC1U, 0x5BU, 0xE2U, 0x39U, 0x7AU, 0x84U, 0x1DU, 0xF6U,
				  0x2EU, 0x93U, 0x60U, 0xB7U, 0x4CU, 0xA8U, 0x05U, 0xD3U};
static const uint8_t uid[4] = {0x04U, 0x11U, 0x22U, 0x33U};

static struct mimc_card dev;

static void row(struct mimc_mfp_key *k, const uint8_t *key, uint16_t block, const uint8_t *u)
{
	(void)memset(k, 0, sizeof(*k));
	(void)memcpy(k->key, key, sizeof(k->key));
	k->block = block;
	if (u != NULL) {
		(void)memcpy(k->uid, u, sizeof(uid));
		k->uid_len = (uint8_t)sizeof(uid);
	}
}

/* A saved Plus 2K card at @p sl: UID 04112233, block b of byte i is b + i. */
static void model(uint8_t sl)
{
	struct mf_plus_data *d = &dev.data.mf_plus;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_PLUS;
	mf_plus_reset(d);
	d->iso14443_4a.iso14443_3a.uid_len = (uint8_t)sizeof(uid);
	(void)memcpy(d->iso14443_4a.iso14443_3a.uid, uid, sizeof(uid));
	d->iso14443_4a.iso14443_3a.atqa[0] = 0x04U;
	d->iso14443_4a.iso14443_3a.sak = 0x20U;
	d->iso14443_4a.ats[0] = 0x01U;
	d->iso14443_4a.ats_len = 1U;
	d->version[0] = 0x04U;
	d->version[1] = 0x02U;
	d->version[2] = 0x02U;
	d->version[3] = 0x11U;
	d->version[5] = 0x16U;
	d->version[6] = 0x05U;
	d->type = (uint8_t)MF_PLUS_TYPE_EV1;
	d->size = (uint8_t)MF_PLUS_SIZE_2K;
	d->sl = sl;
	d->blocks_total = BLOCKS;
#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	for (uint16_t b = 0U; b < BLOCKS; b++) {
		for (uint8_t i = 0U; i < MF_PLUS_BLOCK_BYTES; i++) {
			d->blocks[b][i] = (uint8_t)(b + i);
		}
	}
#endif
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)

static const uint8_t key_b[16] = {0x3FU, 0x72U, 0x9DU, 0x08U, 0xE5U, 0x41U, 0xB6U, 0x1AU,
				  0xC4U, 0x57U, 0x8BU, 0x20U, 0xF9U, 0x6EU, 0xD1U, 0x93U};
static const uint8_t uid_other[4] = {0x04U, 0x11U, 0x22U, 0x34U};

static struct mimc_mfp_key rows[3];
static struct nfcs_listen_air air;
static struct mf_plus_nfcs rd;
static struct mf_plus_data seen;
static uint8_t wdata[2U * MF_PLUS_BLOCK_BYTES];

static void fixed_rnd_a(uint8_t out[16])
{
	for (uint8_t i = 0U; i < 16U; i++) {
		out[i] = (uint8_t)(0x10U + i);
	}
}

/* The card at SL3, its rows 0x4000 (key A) and 0x4002 (key B). */
static void fresh(void)
{
	model(MF_PLUS_SL3);
	(void)memset(rows, 0, sizeof(rows));
	row(&rows[0], key_a, 0x4000U, NULL);
	row(&rows[1], key_b, 0x4002U, NULL);
}

static int profile(uint8_t n, const struct nfcs_ce_profile **p)
{
	const struct mimc_nfcs_listen_opts o = {.mfp_keys = (n != 0U) ? rows : NULL,
						.mfp_key_count = n};

	return mimc_nfcs_listen_profile_opts(&dev, &o, p);
}

/* The profile of the model with @p n rows, and the wire to its handler. */
static void begin(uint8_t n)
{
	const struct nfcs_ce_profile *p = NULL;

	zassert_ok(profile(n, &p));
	zassert_not_null(p);
	(void)memset(&air, 0, sizeof(air));
	air.profile = p;
}

static bool ctx_zero(void)
{
	const uint8_t *b = (const uint8_t *)mimc_nfcs_emul_test_ctx();

	for (size_t i = 0U; i < sizeof(union mimc_l3_listen_ctx); i++) {
		if (b[i] != 0U) {
			return false;
		}
	}
	return true;
}

static const struct mf_plus_listener *mfp(void)
{
	return &mimc_nfcs_emul_test_ctx()->mfp;
}

static bool session_zero(void)
{
	static const uint8_t z[sizeof(struct mimc_aes_ctx)];
	const struct mf_plus_listener *l = mfp();

	return !l->authed && (l->auth_step == 0U) && (l->r_ctr == 0U) && (l->w_ctr == 0U) &&
	       (memcmp(&l->kx, z, sizeof(l->kx)) == 0) && (memcmp(&l->k_enc, z, sizeof(l->k_enc)) == 0) &&
	       (memcmp(&l->k_mac, z, sizeof(l->k_mac)) == 0) && (memcmp(l->rnd_a, z, 16U) == 0) &&
	       (memcmp(l->rnd_b, z, 16U) == 0) && (memcmp(l->ti, z, MF_PLUS_TI_SIZE) == 0);
}

/* ---- mimc's reader and writer ---- */

static int do_read(const struct mimc_mfp_key *k, uint8_t n)
{
	const struct mimc_nfcs_io io = {.xchg = nfcs_listen_air_xchg, .ctx = &air, .max_xfer = 255U};

	(void)memset(&rd, 0, sizeof(rd));
	rd.keys = k;
	rd.key_count = n;
	rd.rnd_a_fill = fixed_rnd_a;
	mf_plus_reset(&seen);
	return mf_plus_nfcs_read(&io, &rd, &seen);
}

static int do_write(const struct mimc_mfp_key *k, uint8_t n)
{
	const struct mimc_nfcs_io io = {.xchg = nfcs_listen_air_xchg, .ctx = &air, .max_xfer = 255U};

	for (size_t i = 0U; i < sizeof(wdata); i++) {
		wdata[i] = (uint8_t)(0x90U + i);
	}
	(void)memset(&rd, 0, sizeof(rd));
	rd.keys = k;
	rd.key_count = n;
	rd.rnd_a_fill = fixed_rnd_a;
	mf_plus_reset(&seen);
	seen.iso14443_4a = dev.data.mf_plus.iso14443_4a;
	return mf_plus_nfcs_write(&io, &rd, &dev.data.mf_plus, wdata, 1U, 2U, &seen);
}

/* ---- the scripted reader: one command, its status and data ---- */

static struct {
	struct mimc_aes_ctx kx, k_enc, k_mac;
	uint8_t ti[MF_PLUS_TI_SIZE];
	uint16_t r_ctr, w_ctr;
} s;

static uint8_t xc(const uint8_t *c, size_t n, uint8_t *d)
{
	uint8_t rsp[1U + MF_PLUS_AUTH_MAX];
	const size_t len = nfcs_listen_air_cmd(&air, c, n, rsp, sizeof(rsp));

	zassert_true(len >= 1U);
	if (d != NULL) {
		(void)memcpy(d, &rsp[1], len - 1U);
	}
	return rsp[0];
}

static void rotl(uint8_t *b)
{
	const uint8_t first = b[0];

	(void)memmove(b, &b[1], 15U);
	b[15] = first;
}

/* 70 / 72: the first authentication with @p key on @p blk. @p bad_proof sends a wrong RndB'. */
static uint8_t auth_first(const uint8_t *key, uint16_t blk, bool bad_proof)
{
	uint8_t c[MF_PLUS_AUTH_MAX];
	uint8_t d[32];
	uint8_t ra[16];
	uint8_t rb[16];
	uint8_t st;

	(void)mf_plus_cmd_auth_first(MF_PLUS_CMD_AUTH_FIRST, blk, c);
	st = xc(c, 4U, d);
	if (st != MF_PLUS_ST_OK) {
		return st;
	}
	mimc_aes128_init(&s.kx, key);
	mimc_aes128_ecb_decrypt(&s.kx, d, rb);
	fixed_rnd_a(ra);
	rb[0] ^= bad_proof ? 0x01U : 0x00U;
	zassert_ok(mf_plus_cmd_auth_part2(&s.kx, ra, rb, c));
	st = xc(c, sizeof(c), d);
	if (st == MF_PLUS_ST_OK) {
		rb[0] ^= bad_proof ? 0x01U : 0x00U;
		zassert_ok(mf_plus_cmd_auth_check(&s.kx, ra, st, d, s.ti));
		mf_plus_session_keys(&s.kx, ra, rb, &s.k_enc, &s.k_mac);
		s.r_ctr = 0U;
		s.w_ctr = 0U;
	}
	return st;
}

/* 76 / 72: a new key in the session; TI and the counters stay. */
static uint8_t auth_follow(const uint8_t *key, uint16_t blk)
{
	uint8_t c[MF_PLUS_AUTH_MAX];
	uint8_t d[32];
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t ra[16];
	uint8_t rb[16];
	uint8_t pl[32];
	uint8_t st = xc(c, mf_plus_cmd_auth_first(MF_PLUS_CMD_AUTH_FOLLOW, blk, c), d);

	if (st != MF_PLUS_ST_OK) {
		return st;
	}
	mimc_aes128_init(&s.kx, key);
	mf_plus_read_iv(s.ti, s.r_ctr, s.w_ctr, iv);
	zassert_ok(mimc_aes128_cbc_decrypt(&s.kx, iv, d, rb, sizeof(rb)));
	fixed_rnd_a(ra);
	(void)memcpy(pl, ra, 16U);
	(void)memcpy(&pl[16], rb, 16U);
	rotl(&pl[16]);
	mf_plus_write_iv(s.ti, s.r_ctr, s.w_ctr, iv);
	c[0] = MF_PLUS_CMD_AUTH_PART2;
	zassert_ok(mimc_aes128_cbc_encrypt(&s.kx, iv, pl, &c[1], sizeof(pl)));
	st = xc(c, sizeof(c), d);
	if (st == MF_PLUS_ST_OK) {
		mf_plus_read_iv(s.ti, s.r_ctr, s.w_ctr, iv);
		zassert_ok(mimc_aes128_cbc_decrypt(&s.kx, iv, d, pl, 16U));
		(void)memcpy(&pl[16], ra, 16U);
		rotl(&pl[16]);
		zassert_mem_equal(pl, &pl[16], 16U, "the card's proof of RndA");
		mf_plus_session_keys(&s.kx, ra, rb, &s.k_enc, &s.k_mac);
	}
	return st;
}

/* 31: read block @p blk with a command MAC (flipped at its last bit when @p bad); @p out gets
 * the 16 decrypted bytes.
 */
static uint8_t read_raw(uint8_t blk, bool bad, uint8_t *out)
{
	const uint8_t h[3] = {blk, 0x00U, 0x01U};
	uint8_t c[1U + 3U + MF_PLUS_MAC_SIZE] = {MF_PLUS_CMD_READ_ENC_MAC, blk, 0x00U, 0x01U};
	uint8_t d[MF_PLUS_BLOCK_SIZE + MF_PLUS_MAC_SIZE];
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t st;

	zassert_ok(mf_plus_mac(&s.k_mac, MF_PLUS_CMD_READ_ENC_MAC, s.r_ctr, s.ti, h, 3U, &c[4]));
	c[sizeof(c) - 1U] ^= bad ? 0x01U : 0x00U;
	st = xc(c, sizeof(c), d);
	if (st == MF_PLUS_ST_OK) {
		s.r_ctr++;
		mf_plus_read_iv(s.ti, s.r_ctr, s.w_ctr, iv);
		zassert_ok(mimc_aes128_cbc_decrypt(&s.k_enc, iv, d, out, MF_PLUS_BLOCK_SIZE));
	}
	return st;
}

/* A1: write @p blk, 16 bytes, MACed. */
static uint8_t write_raw(uint16_t blk)
{
	uint8_t c[1U + 2U + MF_PLUS_BLOCK_SIZE + MF_PLUS_MAC_SIZE] = {
		MF_PLUS_CMD_WRITE_ENC_MAC, (uint8_t)blk, (uint8_t)(blk >> 8)};
	uint8_t plain[MF_PLUS_BLOCK_SIZE] = {0xE0U, 0xE1U, 0xE2U};
	uint8_t iv[MIMC_AES_BLOCK];
	uint8_t st;

	mf_plus_write_iv(s.ti, s.r_ctr, s.w_ctr, iv);
	zassert_ok(mimc_aes128_cbc_encrypt(&s.k_enc, iv, plain, &c[3], sizeof(plain)));
	zassert_ok(mf_plus_mac(&s.k_mac, MF_PLUS_CMD_WRITE_ENC_MAC, s.w_ctr, s.ti, &c[1],
			       2U + MF_PLUS_BLOCK_SIZE, &c[3U + MF_PLUS_BLOCK_SIZE]));
	st = xc(c, sizeof(c), NULL);
	s.w_ctr += (st == MF_PLUS_ST_OK) ? 1U : 0U;
	return st;
}

/* ---- the card file as text ---- */

static char text[MIMC_DEVICE_FILE_TEXT_MAX + 1U];

static int text_sink(void *ctx, const char *part, size_t len, bool eol)
{
	size_t *n = ctx;

	if ((*n + len + 1U) > (sizeof(text) - 1U)) {
		return -EMSGSIZE;
	}
	(void)memcpy(&text[*n], part, len);
	*n += len;
	if (eol) {
		text[(*n)++] = '\n';
	}
	return 0;
}

/* Is @p b (@p n bytes, at most 16) in @p t as hex, spaced as the writer emits it or not? */
static bool has_run(const char *t, const uint8_t *b, size_t n)
{
	static const char hx[] = "0123456789ABCDEF";
	char flat[(2U * 16U) + 1U];
	char spaced[(3U * 16U) + 1U];

	for (size_t i = 0U; i < n; i++) {
		flat[2U * i] = hx[b[i] >> 4];
		flat[(2U * i) + 1U] = hx[b[i] & 0x0FU];
		(void)memcpy(&spaced[3U * i], &flat[2U * i], 2U);
		spaced[(3U * i) + 2U] = ' ';
	}
	flat[2U * n] = '\0';
	spaced[(3U * n) - 1U] = '\0';
	return (strstr(t, spaced) != NULL) || (strstr(t, flat) != NULL);
}

/* ---- the cases ---- */

/* Fails if the keyed Plus card is not the stack's APDU card: no profile, another identity or ATS,
 * or a GET_VERSION that is not the model's.
 */
ZTEST(nfcs_mf_plus, test_listen_profile_is_the_apdu_card_with_the_models_identity)
{
	static const uint8_t gv = MF_PLUS_CMD_GET_VERSION;
	const struct nfcs_ce_profile *p;
	uint8_t d[7];

	fresh();
	begin(2U);
	p = air.profile;
	zassert_equal(nfcs_ce_profile_kind(p), NFCS_CE_APDU);
	zassert_equal(nfcs_ce_profile_tech(p), NFCS_TECH_A);
	zassert_equal(p->listen_a->nfcid1_len, sizeof(uid));
	zassert_mem_equal(p->listen_a->nfcid1, uid, sizeof(uid));
	zassert_equal(p->listen_a->sel_res, 0x20U);
	zassert_equal(nfcs_listen_air_expect_ats(p, &dev.data.mf_plus.iso14443_4a), 0U,
		      "the saved card has no ATS: no FSCI stated");
	zassert_equal(xc(&gv, 1U, d), MF_PLUS_ST_ADDITIONAL);
	zassert_mem_equal(d, dev.data.mf_plus.version, sizeof(d));
	zassert_true(mimc_nfcs_listens(MIMC_PROTOCOL_MF_PLUS));
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails without the FSCI in the profile: a Plus card saved with an ATS of FSCI 5 is given to the
 * stack as 5, not left to the stack's own.
 */
ZTEST(nfcs_mf_plus, test_listen_profile_states_the_fsci_of_the_saved_ats)
{
	static const uint8_t ats[] = {0x05U, 0x75U, 0x77U, 0x81U, 0x02U};
	const struct nfcs_ce_profile *p = NULL;

	fresh();
	(void)memcpy(dev.data.mf_plus.iso14443_4a.ats, ats, sizeof(ats));
	dev.data.mf_plus.iso14443_4a.ats_len = (uint8_t)sizeof(ats);
	zassert_ok(profile(2U, &p));
	zassert_equal(nfcs_listen_air_expect_ats(p, &dev.data.mf_plus.iso14443_4a), 5U);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if mimc's reader does not read the model's sector 0 with the right key through the
 * handler, or the listener changes the card or keeps its session after the stop.
 */
ZTEST(nfcs_mf_plus, test_listen_read_sl3_with_the_right_key)
{
	struct mimc_mfp_key k;

	fresh();
	begin(2U);
	row(&k, key_a, 0x4000U, NULL);
	zassert_ok(do_read(&k, 1U));
	zassert_equal(seen.sl, MF_PLUS_SL3);
	zassert_equal(seen.blocks_total, BLOCKS);
	zassert_equal(seen.blocks_read, 4U);
	zassert_equal(seen.read_bitmap[0], 0x0FU);
	zassert_false(ctx_zero(), "a session was begun");
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty, "a read changes nothing");
	zassert_true(ctx_zero(), "the stop wipes the listener");
}

/* Fails if a verified write of mimc's writer is not read back from the card, or does not reach the
 * model at the stop with dirty set (and not before).
 */
ZTEST(nfcs_mf_plus, test_listen_write_is_read_back_and_dirty_after_the_stop)
{
	struct mimc_mfp_key k;

	fresh();
	begin(2U);
	row(&k, key_a, 0x4000U, NULL);
	zassert_ok(do_write(&k, 1U));
	zassert_true(rd.w.verified);
	zassert_equal(rd.w.done, 2U);
	zassert_false(dev.dirty, "not returned before the stop");
	zassert_equal(dev.data.mf_plus.blocks[1][0], 1U);
	mimc_nfcs_listen_stopped(&dev);
	zassert_true(dev.dirty);
	zassert_mem_equal(dev.data.mf_plus.blocks[1], wdata, sizeof(wdata));
	zassert_equal(dev.data.mf_plus.blocks[3][0], 3U, "the trailer is untouched");
}

/* Fails if a wrong key opens the sector, or its failed proof leaves the session. */
ZTEST(nfcs_mf_plus, test_listen_wrong_key_is_refused_and_wipes)
{
	struct mimc_mfp_key k;

	fresh();
	begin(2U);
	row(&k, key_b, 0x4000U, NULL); /* not the card's key for this block */
	zassert_ok(do_read(&k, 1U));
	zassert_equal(seen.blocks_read, 0U);
	zassert_equal(rd.refused, 1U);
	zassert_equal(rd.auth_err, -EACCES);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a bad command MAC is served or leaves the session (the next correct READ is 06h). */
ZTEST(nfcs_mf_plus, test_listen_bad_command_mac_wipes_the_session)
{
	uint8_t b[16];

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(read_raw(1U, true, b), MF_PLUS_ST_MAC);
	zassert_true(session_zero());
	zassert_equal(read_raw(1U, false, b), MF_PLUS_ST_AUTH);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if the READ of block 200 of a 128-block card is not 09h, or keeps the session. */
ZTEST(nfcs_mf_plus, test_listen_block_out_of_range)
{
	uint8_t b[16];

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(read_raw(200U, false, b), MF_PLUS_ST_BLOCK);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if block 0 can be written (the model has no manufacturer block): 0Fh. */
ZTEST(nfcs_mf_plus, test_listen_write_of_block_0_is_refused)
{
	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(write_raw(0U), MF_PLUS_ST_MANIP);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty);
}

/* Fails if a sector trailer (block 3) can be written: 0Fh. */
ZTEST(nfcs_mf_plus, test_listen_write_of_a_trailer_is_refused)
{
	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(write_raw(3U), MF_PLUS_ST_MANIP);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
	zassert_false(dev.dirty);
}

/* Fails if a write past the model's block count is not 09h. */
ZTEST(nfcs_mf_plus, test_listen_write_out_of_range_is_refused)
{
	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(write_raw(200U), MF_PLUS_ST_BLOCK);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a READ of 11 bytes (more than one block's command) is not 0Ch. */
ZTEST(nfcs_mf_plus, test_listen_wrong_length_is_refused)
{
	static const uint8_t c[11] = {MF_PLUS_CMD_READ_ENC_MAC, 0x01U, 0x00U, 0x01U};

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(xc(c, sizeof(c), NULL), MF_PLUS_ST_LENGTH);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if the following authentication (76/72) with the second key does not keep TI and the
 * read counter, or a READ after it is not the model's block.
 */
ZTEST(nfcs_mf_plus, test_listen_following_authentication)
{
	uint8_t b[16];
	uint8_t ti[MF_PLUS_TI_SIZE];

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_equal(read_raw(1U, false, b), MF_PLUS_ST_OK);
	(void)memcpy(ti, s.ti, sizeof(ti));
	zassert_equal(auth_follow(key_b, 0x4002U), MF_PLUS_ST_OK);
	zassert_equal(mfp()->r_ctr, 1U, "the counter stays");
	zassert_mem_equal(mfp()->ti, ti, sizeof(ti));
	zassert_equal(read_raw(5U, false, b), MF_PLUS_ST_OK);
	zassert_equal(b[0], 5U);
	zassert_equal(mfp()->r_ctr, 2U);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a wrong RndB' proof opens a session: 06h and the session is zero. */
ZTEST(nfcs_mf_plus, test_listen_bad_rnd_b_proof_is_refused)
{
	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, true), MF_PLUS_ST_AUTH);
	zassert_true(session_zero());
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a new activation keeps the session. */
ZTEST(nfcs_mf_plus, test_listen_activation_wipes_the_session)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_CE_ACTIVATED};

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_true(mfp()->authed);
	mimc_nfcs_listen_event(&dev, &ev);
	zassert_true(session_zero(), "ACTIVATED kept the session");
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a field loss keeps the session. */
ZTEST(nfcs_mf_plus, test_listen_field_loss_wipes_the_session)
{
	const struct nfcs_event ev = {.type = NFCS_EVT_FIELD, .field_present = false};

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_true(mfp()->authed);
	mimc_nfcs_listen_event(&dev, &ev);
	zassert_true(session_zero(), "FIELD_OFF kept the session");
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if an SL1 or SL2 card, no row, or only unusable rows is given a profile: -ENOTSUP, and
 * the listener's context is zero after the refused begin although a session was open before.
 */
ZTEST(nfcs_mf_plus, test_listen_refusals_answer_enotsup_and_leave_nothing)
{
	const struct nfcs_ce_profile *p = NULL;

	fresh();
	begin(2U);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	zassert_false(ctx_zero());
	model(MF_PLUS_SL1);
	zassert_equal(profile(2U, &p), -ENOTSUP);
	zassert_true(ctx_zero(), "a refused begin leaves the context zero");
	model(MF_PLUS_SL2);
	zassert_equal(profile(2U, &p), -ENOTSUP);
	fresh();
	zassert_equal(profile(0U, &p), -ENOTSUP, "no rows");
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -ENOTSUP, "no options");
	row(&rows[0], key_a, 0x4050U, NULL); /* past the last key block */
	row(&rows[1], key_b, 0x4002U, uid_other);
	zassert_equal(profile(2U, &p), -ENOTSUP, "no usable row");
	zassert_is_null(p);
	zassert_true(ctx_zero());
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a model the card cannot present is taken: blocks_total 0 or above 256, a SAK without
 * the ISO-DEP bit, or rows given with no array (-EINVAL).
 */
ZTEST(nfcs_mf_plus, test_listen_malformed_models_are_einval)
{
	const struct nfcs_ce_profile *p = NULL;
	const struct mimc_nfcs_listen_opts none = {.mfp_keys = NULL, .mfp_key_count = 1U};

	fresh();
	dev.data.mf_plus.blocks_total = 0U;
	zassert_equal(profile(2U, &p), -EINVAL);
	dev.data.mf_plus.blocks_total = 257U;
	zassert_equal(profile(2U, &p), -EINVAL);
	fresh();
	dev.data.mf_plus.iso14443_4a.iso14443_3a.sak = 0x00U;
	zassert_equal(profile(2U, &p), -EINVAL);
	fresh();
	zassert_equal(mimc_nfcs_listen_profile_opts(&dev, &none, &p), -EINVAL);
	zassert_is_null(p);
	zassert_true(ctx_zero());
}

/* Fails if a row outside 4000h..404Fh is used: its block answers 09h, and a row of the range
 * next to it is used.
 */
ZTEST(nfcs_mf_plus, test_listen_row_outside_the_key_blocks_is_not_used)
{
	fresh();
	row(&rows[0], key_b, 0x4050U, NULL);
	row(&rows[1], key_a, 0x4000U, NULL);
	begin(2U);
	zassert_equal(auth_first(key_b, 0x4050U, false), MF_PLUS_ST_BLOCK);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if a row scoped to another UID is used (09h), or a row scoped to the model's own is not. */
ZTEST(nfcs_mf_plus, test_listen_row_of_another_uid_is_not_used)
{
	fresh();
	row(&rows[0], key_b, 0x4002U, uid_other);
	row(&rows[1], key_a, 0x4000U, NULL);
	row(&rows[2], key_b, 0x4004U, uid);
	begin(3U);
	zassert_equal(auth_first(key_b, 0x4002U, false), MF_PLUS_ST_BLOCK);
	zassert_equal(auth_first(key_b, 0x4004U, false), MF_PLUS_ST_OK);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if of two usable rows for one key block the last is used (key B opens, key A is refused). */
ZTEST(nfcs_mf_plus, test_listen_the_first_of_two_rows_for_a_block_is_used)
{
	fresh();
	row(&rows[0], key_a, 0x4000U, NULL);
	row(&rows[1], key_b, 0x4000U, NULL);
	begin(2U);
	zassert_equal(auth_first(key_b, 0x4000U, false), MF_PLUS_ST_AUTH);
	zassert_equal(auth_first(key_a, 0x4000U, false), MF_PLUS_ST_OK);
	mimc_nfcs_listen_stopped(&dev);
}

/* Fails if the stop leaves a byte of the listener's context, or a card file written after a
 * session in which a reader wrote a block holds a key of the session or lacks the new block.
 */
ZTEST(nfcs_mf_plus, test_listen_card_file_holds_the_block_and_no_key)
{
	struct mimc_mfp_key k;
	size_t n = 0U;

	fresh();
	begin(2U);
	row(&k, key_a, 0x4000U, NULL);
	zassert_ok(do_write(&k, 1U));
	mimc_nfcs_listen_stopped(&dev);
	zassert_true(ctx_zero());
	zassert_ok(mimc_card_serialize(&dev, text_sink, &n));
	text[n] = '\0';
	zassert_true(has_run(text, wdata, 16U), "the new block is in the text (and the search works)");
	zassert_false(has_run(text, key_a, 16U), "key A is in the card file");
	zassert_false(has_run(text, key_b, 16U), "key B is in the card file");
}

#else /* !CONFIG_MIMC_MF_PLUS_EMULATION */

/* Fails if a Plus card is given a profile or a row in a build without the block store, with rows
 * lent (-ENOTSUP): the listener is a stub there, and no emulation row is advertised.
 */
ZTEST(nfcs_mf_plus, test_listen_without_the_emulation_symbol_is_refused)
{
	struct mimc_mfp_key k;
	const struct mimc_nfcs_listen_opts o = {.mfp_keys = &k, .mfp_key_count = 1U};
	const struct nfcs_ce_profile *p = NULL;

	row(&k, key_a, 0x4000U, NULL);
	model(MF_PLUS_SL3);
	zassert_equal(mimc_nfcs_listen_profile_opts(&dev, &o, &p), -ENOTSUP);
	zassert_is_null(p);
	zassert_false(mimc_nfcs_listens(MIMC_PROTOCOL_MF_PLUS));
}

#endif /* CONFIG_MIMC_MF_PLUS_EMULATION */
