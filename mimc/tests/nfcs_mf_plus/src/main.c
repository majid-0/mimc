/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Plus on the nfc-stack path (mf_plus_nfcs.c) against the scripted Plus SL3 card
 * (tests/common/mf_plus_card) as a card model on one of zephyr-nfc-stack's emulated readers
 * (tests/common/nfcs_card; the scenario picks the ST25R3916B or the PN7160): the label, sectors
 * 0 and 1, a 4K upper sector, a wrong key, a bad RndA', a bad read MAC, a sector the card stops
 * reading, the ATS fallback, a card that is not a Plus, the block writes and their failures; then
 * the detect and scan probes, a transport error, a refused key dropped for the session, the SL1
 * label on a Type 2 target and the write row. The model, file and command suites of the family
 * (test_model.c, test_file.c, test_cmd.c) need no radio and run in the same image.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>

#include "card.h"
#include "nfcs_card.h"
#include "protocols/iso14443_3a/iso14443_3a_listener.h"
#include "protocols/mimc_emul.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_plus/mf_plus_cmd.h"
#include "protocols/mf_plus/mf_plus_nfcs.h"
#include "protocols/mf_plus/mf_plus_rules.h"

#define WR_BLOCKS 8U

static struct mf_plus_card card;
static struct mf_plus_nfcs reader;
static struct mf_plus_data out_nfcs;

static const uint8_t card_key[16] = {
	0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
	0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU,
};
static const uint8_t wrong_key[16] = {
	0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU,
	0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU, 0xAAU,
};
static const uint8_t ats_s[] = {0x0AU, 0x78U, 0x80U, 0x70U, 0x02U,
				0xC1U, 0x05U, 0x2FU, 0x2FU, 0x00U};

static void fixed_rnd_a(uint8_t out[16])
{
	for (uint8_t i = 0U; i < 16U; i++) {
		out[i] = (uint8_t)(0x10U + i);
	}
}

static void one_key(struct mimc_mfp_key *k, uint16_t block, const uint8_t *key)
{
	(void)memset(k, 0, sizeof(*k));
	(void)memcpy(k->key, key, sizeof(k->key));
	k->block = block;
}

/* ---- the card, as the case sets it up ---- */

struct card_cfg {
	uint16_t blocks_total;
	uint16_t key_block;
	uint16_t key_block2; /* 0: none */
	bool refuse_version;
	bool bad_rnd_a;
	bool bad_read_mac;
	bool bad_write_mac;
	bool corrupt_write;
	bool short_write_reply;
	uint32_t deny_after;
	const uint8_t *ats;
	size_t ats_len;
	uint8_t hw_type; /* 0: the Plus card's own (02h) */
};

#if defined(TEST_READER_PN7160)
#define READER NFCS_CARD_PN7160
#else
#define READER NFCS_CARD_ST25R
#endif

/* What one run on the card model saw (the counts the cases check). */
struct run_result {
	int activate;
	int ret;
	uint32_t exchanges;
	struct iso14443_4a_data act;
};

enum run_kind {
	RUN_ISO_DEP,
	RUN_T2T,
};

static void run_fail_at(uint32_t n, int err);
static void run_on_card(enum run_kind kind, nfcs_card_fn fn, void *arg, struct run_result *out);

/* The card the next run serves: the Plus card of @c pending, or the SL1 card. */
static const struct card_cfg *pending;
static bool pending_sl1;
static uint8_t pending_hw;

static void card_begin(const struct card_cfg *cfg, uint8_t level)
{
	mf_plus_card_begin(&card, card_key, cfg->key_block, cfg->blocks_total, level);
	if (cfg->key_block2 != 0U) {
		mf_plus_card_key2(&card, card_key, cfg->key_block2);
	}
	card.refuse_version = cfg->refuse_version;
	card.bad_rnd_a = cfg->bad_rnd_a;
	card.bad_read_mac = cfg->bad_read_mac;
	card.bad_write_mac = cfg->bad_write_mac;
	card.corrupt_write = cfg->corrupt_write;
	card.short_write_reply = cfg->short_write_reply;
	card.deny_after = cfg->deny_after;
	if (cfg->hw_type != 0U) {
		card.version[1] = cfg->hw_type;
	}
	if (cfg->ats != NULL) {
		mf_plus_card_ats(&card, cfg->ats, cfg->ats_len);
	}
}

/* The card for the next run: begun at APDU level as a card model by run_on_card(). */
static void card_start(const struct card_cfg *cfg)
{
	pending = cfg;
	pending_sl1 = false;
	card_begin(cfg, MIMC_LEVEL_RAW);
}

/* ---- the reader on nfc-stack ---- */

static int read_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_plus_nfcs_read(io, &reader, &out_nfcs);
}

static struct run_result nfcs_read(const struct card_cfg *cfg, const struct mimc_mfp_key *keys,
				   uint8_t n)
{
	struct run_result r;

	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = fixed_rnd_a;
	card_start(cfg);
	/* The session fills the identity and the ATS from the target before the read. */
	mf_plus_reset(&out_nfcs);
	run_on_card(RUN_ISO_DEP, read_fn, NULL, &r);
	return r;
}

static bool session_zero(const struct mf_plus_nfcs *n)
{
	static const uint8_t zero[sizeof(n->kx)] = {0U};

	return (memcmp(&n->kx, zero, sizeof(n->kx)) == 0) &&
	       (memcmp(&n->k_enc, zero, sizeof(n->k_enc)) == 0) &&
	       (memcmp(&n->k_mac, zero, sizeof(n->k_mac)) == 0) &&
	       (memcmp(n->rnd_a, zero, sizeof(n->rnd_a)) == 0) &&
	       (memcmp(n->rnd_b, zero, sizeof(n->rnd_b)) == 0) &&
	       (memcmp(n->ti, zero, sizeof(n->ti)) == 0) && (n->r_ctr == 0U) && (n->w_ctr == 0U);
}

/* The activation gives the identity; the read needs it before its first command
 * (the ATS fallback reads it), so the case runs the read in two steps: identity, then read.
 */
static struct mf_plus_data ident;

static int ident_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(io);
	ARG_UNUSED(arg);
	return 0;
}

/* One read of the card; its result is @p want and no session material is left. @return it. */
static int read_run(const struct card_cfg *cfg, const struct mimc_mfp_key *keys, uint8_t n,
		    int want)
{
	struct run_result r;

	/* The target's identity, as a session takes it from the stack. */
	card_start(cfg);
	run_on_card(RUN_ISO_DEP, ident_fn, NULL, &r);
	zassert_ok(r.activate);
	mf_plus_reset(&ident);
	ident.iso14443_4a = r.act;

	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = fixed_rnd_a;
	out_nfcs = ident;
	card_start(cfg);
	run_on_card(RUN_ISO_DEP, read_fn, NULL, &r);
	zassert_ok(r.activate);
	zassert_equal(r.ret, want, "nfc-stack read: %d", r.ret);
	zassert_true(session_zero(&reader), "session material left after the read");
	return r.ret;
}

/* ---- label and reads ---- */

ZTEST(nfcs_mf_plus, test_label_only)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};

	(void)read_run(&cfg, NULL, 0U, 0);
	zassert_equal(out_nfcs.type, MF_PLUS_TYPE_EV1);
	zassert_equal(out_nfcs.size, MF_PLUS_SIZE_2K);
	zassert_equal(out_nfcs.sl, MF_PLUS_SL3);
	zassert_equal(out_nfcs.blocks_total, 128U);
	zassert_equal(out_nfcs.blocks_read, 0U);
	zassert_equal(out_nfcs.read_bitmap[0], 0U);
	zassert_equal(out_nfcs.version[0], 0x04U);
	zassert_equal(card.auth_ok, 0U);
}

ZTEST(nfcs_mf_plus, test_sector_zero)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.type, MF_PLUS_TYPE_EV1);
	zassert_equal(out_nfcs.size, MF_PLUS_SIZE_2K);
	zassert_equal(out_nfcs.sl, MF_PLUS_SL3);
	zassert_equal(out_nfcs.blocks_total, 128U);
	zassert_equal(out_nfcs.blocks_read, 4U);
	zassert_equal(out_nfcs.read_bitmap[0], 0x0FU);
	zassert_equal(card.auth_ok, 1U);
	zassert_equal(card.auth_bad, 0U);
	zassert_equal(card.reads, 4U);
	zassert_equal(card.mac_bad, 0U);
}

ZTEST(nfcs_mf_plus, test_sector_one)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4002U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4002U, card_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.blocks_read, 4U);
	zassert_equal(out_nfcs.read_bitmap[0], 0xF0U);
}

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
/* With the block store, a read keeps the bytes of each block it verified; others stay zero. */
ZTEST(nfcs_mf_plus, test_read_keeps_block_bytes)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4002U};
	static const uint8_t zero[MF_PLUS_BLOCK_BYTES] = {0U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4002U, card_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.blocks_read, 4U);
	for (uint16_t b = 4U; b < 8U; b++) {
		zassert_mem_equal(out_nfcs.blocks[b], card.blocks[b], MF_PLUS_BLOCK_BYTES,
				  "block %u", b);
	}
	zassert_mem_equal(out_nfcs.blocks[0], zero, sizeof(zero));
	zassert_mem_equal(out_nfcs.blocks[8], zero, sizeof(zero));
}
#endif

ZTEST(nfcs_mf_plus, test_sector_one_and_zero)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .key_block2 = 0x4003U};
	struct mimc_mfp_key k[2];

	one_key(&k[0], 0x4003U, card_key); /* key B of sector 1 */
	one_key(&k[1], 0x4000U, card_key);
	(void)read_run(&cfg, k, 2U, 0);
	zassert_equal(out_nfcs.blocks_read, 8U);
	zassert_equal(out_nfcs.read_bitmap[0], 0xFFU);
	zassert_equal(reader.refused, 0U);
}

ZTEST(nfcs_mf_plus, test_4k_upper_sector)
{
	const struct card_cfg cfg = {.blocks_total = 256U, .key_block = 0x4040U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4040U, card_key); /* sector 32: blocks 128..143 */
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.size, MF_PLUS_SIZE_4K);
	zassert_equal(out_nfcs.blocks_total, 256U);
	zassert_equal(out_nfcs.blocks_read, 16U);
	zassert_equal(out_nfcs.read_bitmap[16], 0xFFU);
	zassert_equal(out_nfcs.read_bitmap[17], 0xFFU);
	zassert_equal(out_nfcs.read_bitmap[0], 0U);
}

ZTEST(nfcs_mf_plus, test_key_past_the_card_not_sent)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4040U, card_key); /* sector 32 of a 2K card */
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.blocks_read, 0U);
	zassert_equal(card.auth_ok + card.auth_bad, 0U, "no authentication sent");
}

ZTEST(nfcs_mf_plus, test_wrong_key)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, wrong_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.blocks_read, 0U);
	zassert_equal(card.auth_ok, 0U);
	zassert_equal(card.auth_bad, 1U, "one attempt");
	zassert_equal(reader.refused, 1U, "the row is reported refused");
	zassert_equal(reader.auth_err, -EACCES);
}

ZTEST(nfcs_mf_plus, test_bad_rnd_a_proof)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U, .bad_rnd_a = true};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.blocks_read, 0U);
	zassert_equal(card.auth_ok, 1U);
	zassert_equal(card.reads, 0U, "no READ without the card's proof");
	zassert_equal(reader.auth_err, -EACCES);
}

ZTEST(nfcs_mf_plus, test_bad_read_mac)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .bad_read_mac = true};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)read_run(&cfg, &k, 1U, -EBADMSG);
	zassert_equal(out_nfcs.blocks_read, 0U);
	zassert_equal(card.auth_ok, 1U);
	zassert_equal(card.reads, 1U);
}

ZTEST(nfcs_mf_plus, test_sector_stopped_is_partial)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U, .deny_after = 1U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.blocks_read, 1U);
	zassert_equal(out_nfcs.read_bitmap[0], 0x01U);
	zassert_equal(card.reads, 1U);
}

ZTEST(nfcs_mf_plus, test_ats_fallback)
{
	const struct card_cfg cfg = {.blocks_total = 128U,
				     .key_block = 0x4000U,
				     .refuse_version = true,
				     .ats = ats_s,
				     .ats_len = sizeof(ats_s)};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)read_run(&cfg, &k, 1U, 0);
	zassert_equal(out_nfcs.type, MF_PLUS_TYPE_S);
	zassert_equal(out_nfcs.size, MF_PLUS_SIZE_2K);
	zassert_equal(out_nfcs.sl, MF_PLUS_SL3);
	zassert_equal(out_nfcs.blocks_total, 128U);
	zassert_equal(out_nfcs.blocks_read, 4U);
}

ZTEST(nfcs_mf_plus, test_not_a_plus)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .refuse_version = true};

	(void)read_run(&cfg, NULL, 0U, -ENODEV);
}

/* ---- probes and errors ---- */

static int detect_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_plus_nfcs_detect(io);
}

ZTEST(nfcs_mf_plus, test_detect)
{
	struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct run_result r;

	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, detect_fn, NULL, &r);
	zassert_equal(r.ret, 1, "%d", r.ret);
	zassert_equal(r.exchanges, 4U, "GET_VERSION and its three AF frames: %u",
		      (unsigned int)r.exchanges);

	cfg.hw_type = 0x01U; /* a DESFire hardware type */
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, detect_fn, NULL, &r);
	zassert_equal(r.ret, 0, "%d", r.ret);

	cfg.hw_type = 0U;
	cfg.refuse_version = true;
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, detect_fn, NULL, &r);
	zassert_equal(r.ret, 0, "%d", r.ret);
}

/* The scan of an ISO-DEP target: the DESFire probe (ISO-wrapped) is refused by the Plus,
 * then its own GET_VERSION lists it.
 */
static struct nfcs_target scan_target;

static int scan_fn(const struct mimc_nfcs_io *io, void *arg)
{
	uint8_t *protocols = arg;

	return mimc_nfcs_scan(io, &scan_target, protocols, 4U);
}

ZTEST(nfcs_mf_plus, test_scan_lists_plus)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct run_result r;
	uint8_t protocols[4] = {0U};

	(void)memset(&scan_target, 0, sizeof(scan_target));
	scan_target.protocol = NFCS_PROTO_ISO_DEP;
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, scan_fn, protocols, &r);
	zassert_equal(r.ret, 1, "%d", r.ret);
	zassert_equal(protocols[0], MIMC_PROTOCOL_MF_PLUS, "%u", protocols[0]);
	zassert_true(mimc_nfcs_readable(MIMC_PROTOCOL_MF_PLUS, &scan_target));
}

ZTEST(nfcs_mf_plus, test_transport_error_ends_the_read)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;
	struct run_result r;

	one_key(&k, 0x4000U, card_key);
	run_fail_at(6U, -ETIMEDOUT); /* the second authentication step */
	r = nfcs_read(&cfg, &k, 1U);
	zassert_equal(r.ret, -ETIMEDOUT, "%d", r.ret);
	zassert_equal(r.exchanges, 6U, "nothing sent after the failure: %u",
		      (unsigned int)r.exchanges);
	zassert_equal(reader.refused, 0U, "an unfinished attempt is not a refusal");
	zassert_true(session_zero(&reader));
}

/* A key block this card does not have is not a refusal: the row stays for other cards. */
ZTEST(nfcs_mf_plus, test_unknown_key_block_not_refused)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;
	struct run_result r;

	one_key(&k, 0x4002U, card_key); /* the card opens sector 0 only */
	r = nfcs_read(&cfg, &k, 1U);
	zassert_ok(r.ret, "%d", r.ret);
	zassert_equal(out_nfcs.blocks_read, 0U);
	zassert_equal(reader.refused, 0U);
	zassert_equal(reader.auth_err, -EACCES);
}

/* The session's copy of the keys: a row the card refused is dropped, so the next target
 * gets no authentication with it.
 */
static struct mimc_card dev;
static struct mimc_l3_poll_creds creds;

static int read_card_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_plus_nfcs_read_card(io, &dev, &creds);
}

static uint32_t card_run(void)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct run_result r;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_PLUS;
	mf_plus_reset(&dev.data.mf_plus);
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, read_card_fn, NULL, &r);
	zassert_ok(r.activate);
	zassert_ok(r.ret, "%d", r.ret);
	return r.exchanges;
}

ZTEST(nfcs_mf_plus, test_refused_key_dropped_for_the_session)
{
	struct mimc_mfp_key k[2];
	const struct mimc_auth auth = {.mfp_keys = k, .mfp_key_count = 2U};
	uint32_t first;
	uint32_t second;

	one_key(&k[0], 0x4000U, wrong_key);
	one_key(&k[1], 0x4000U, card_key);
	mimc_protocol_creds_copy(&creds, &auth);
	first = card_run();
	zassert_equal(dev.data.mf_plus.blocks_read, 4U, "the second row reads sector 0");
	zassert_equal(creds.mfp[0].block, 0U, "the refused row is dropped");
	zassert_equal(creds.mfp[1].block, 0x4000U, "the accepted row stays");
	second = card_run();
	mimc_protocol_creds_wipe(&creds);
	zassert_equal(dev.data.mf_plus.blocks_read, 4U);
	zassert_equal(second + 2U, first,
		      "no 0x70/0x72 with the refused row on the next target: %u %u",
		      (unsigned int)first, (unsigned int)second);
}

/* ---- writes ---- */

static struct mf_plus_data wsrc;
static uint8_t wdata[WR_BLOCKS * MF_PLUS_BLOCK_SIZE];

static void wsrc_init(uint16_t blocks_total, uint16_t count)
{
	mf_plus_reset(&wsrc);
	wsrc.blocks_total = blocks_total;
	wsrc.size = (blocks_total > MF_PLUS_BLOCKS_2K) ? (uint8_t)MF_PLUS_SIZE_4K
						       : (uint8_t)MF_PLUS_SIZE_2K;
	wsrc.type = (uint8_t)MF_PLUS_TYPE_EV1;
	wsrc.sl = MF_PLUS_SL3;
	for (size_t i = 0U; i < ((size_t)count * MF_PLUS_BLOCK_SIZE); i++) {
		wdata[i] = (uint8_t)(0xA0U + i);
	}
}

struct write_arg {
	uint16_t first;
	uint16_t count;
};

static int write_fn(const struct mimc_nfcs_io *io, void *arg)
{
	const struct write_arg *a = arg;

	return mf_plus_nfcs_write(io, &reader, &wsrc, wdata, a->first, a->count, &ident);
}

/* One write on the card; its result is @p want and no session material is left. @return it
 * (reader.w set).
 */
static int write_run(const struct card_cfg *cfg, const struct mimc_mfp_key *keys, uint8_t n,
		     uint16_t first, uint16_t count, int want)
{
	struct write_arg a = {.first = first, .count = count};
	struct run_result r;

	wsrc_init(cfg->blocks_total, count);
	card_start(cfg);
	run_on_card(RUN_ISO_DEP, ident_fn, NULL, &r);
	mf_plus_reset(&ident);
	ident.iso14443_4a = r.act;

	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = keys;
	reader.key_count = n;
	reader.rnd_a_fill = fixed_rnd_a;
	card_start(cfg);
	run_on_card(RUN_ISO_DEP, write_fn, &a, &r);
	zassert_ok(r.activate);
	zassert_equal(r.ret, want, "nfc-stack write: %d", r.ret);
	zassert_true(session_zero(&reader), "session material left after the write");
	return r.ret;
}

ZTEST(nfcs_mf_plus, test_write_sector_zero)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)write_run(&cfg, &k, 1U, 1U, 2U, 0);
	zassert_true(reader.w.verified);
	zassert_equal(reader.w.total, 2U);
	zassert_equal(reader.w.done, 2U);
	zassert_equal(reader.w.at, -1);
	zassert_equal(card.writes, 2U);
	zassert_equal(card.write_mac_bad, 0U);
	zassert_mem_equal(card.blocks[1], wdata, 2U * MF_PLUS_BLOCK_SIZE);
}

ZTEST(nfcs_mf_plus, test_write_two_sectors_trailers_skipped)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .key_block2 = 0x4002U};
	struct mimc_mfp_key k[2];

	one_key(&k[0], 0x4000U, card_key);
	one_key(&k[1], 0x4002U, card_key);
	(void)write_run(&cfg, k, 2U, 1U, 7U, 0);
	zassert_true(reader.w.verified);
	zassert_equal(reader.w.total, 5U);
	zassert_equal(reader.w.done, 5U);
	zassert_equal(card.writes, 5U);
	for (uint8_t j = 0U; j < MF_PLUS_BLOCK_SIZE; j++) {
		zassert_equal(card.blocks[3][j], (uint8_t)(3U + j), "block 3 was written");
		zassert_equal(card.blocks[7][j], (uint8_t)(7U + j), "block 7 was written");
	}
	for (uint16_t b = 1U; b <= 7U; b++) {
		if ((b == 3U) || (b == 7U)) {
			continue;
		}
		zassert_mem_equal(card.blocks[b], &wdata[(b - 1U) * MF_PLUS_BLOCK_SIZE],
				  MF_PLUS_BLOCK_SIZE, "block %u", b);
	}
}

/* A sector trailer in the range is never written. */
ZTEST(nfcs_mf_plus, test_write_trailer_skipped)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)write_run(&cfg, &k, 1U, 1U, 3U, 0);
	zassert_equal(reader.w.total, 2U);
	zassert_equal(reader.w.done, 2U);
	zassert_equal(card.writes, 2U);
	for (uint8_t j = 0U; j < MF_PLUS_BLOCK_SIZE; j++) {
		zassert_equal(card.blocks[3][j], (uint8_t)(3U + j), "the trailer was written");
	}
}

ZTEST(nfcs_mf_plus, test_write_bad_response_mac)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .bad_write_mac = true};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)write_run(&cfg, &k, 1U, 1U, 2U, -EBADMSG);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_INTEGRITY);
	zassert_equal(reader.w.done, 0U);
	zassert_equal(card.writes, 1U, "nothing after the bad MAC");
}

/* A reply with the status only (applied, but no MAC) ends the run: the write is not resent. */
ZTEST(nfcs_mf_plus, test_write_short_reply_not_retried)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .short_write_reply = true};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)write_run(&cfg, &k, 1U, 1U, 1U, -EBADMSG);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_INTEGRITY);
	zassert_equal(reader.w.done, 0U);
	zassert_equal(card.writes, 1U, "the write was applied exactly once");
}

ZTEST(nfcs_mf_plus, test_write_read_back_mismatch)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .corrupt_write = true};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, card_key);
	(void)write_run(&cfg, &k, 1U, 1U, 2U, -EIO);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_VERIFY);
	zassert_equal(reader.w.at, 1);
	zassert_equal(reader.w.done, 0U);
}

ZTEST(nfcs_mf_plus, test_write_wrong_key)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;

	one_key(&k, 0x4000U, wrong_key);
	(void)write_run(&cfg, &k, 1U, 1U, 2U, -EACCES);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_KEY_REJECTED);
	zassert_equal(reader.w.done, 0U);
	zassert_equal(card.writes, 0U);
	zassert_equal(card.auth_bad, 1U);
}

ZTEST(nfcs_mf_plus, test_write_missing_key_before_the_card)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;
	struct write_arg a = {.first = 0U, .count = 3U};
	struct run_result r;

	/* A range that starts at block 0 is refused before any card is needed. */
	one_key(&k, 0x4000U, card_key);
	wsrc_init(128U, 3U);
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = &k;
	reader.key_count = 1U;
	mf_plus_reset(&ident);
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, write_fn, &a, &r);
	zassert_equal(r.ret, -EINVAL, "%d", r.ret);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_TOO_LARGE);
	zassert_equal(r.exchanges, 0U);

	a.first = 1U;
	a.count = 7U;
	wsrc_init(128U, 7U);
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = &k;
	reader.key_count = 1U;
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, write_fn, &a, &r); /* sector 1 has no key */
	zassert_equal(r.ret, -EACCES, "%d", r.ret);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_NO_KEY);
	zassert_equal(r.exchanges, 0U, "refused before the first exchange");
}

ZTEST(nfcs_mf_plus, test_write_card_smaller_and_other_uid)
{
	const struct card_cfg cfg = {.blocks_total = 128U, .key_block = 0x4000U};
	struct mimc_mfp_key k;
	struct write_arg a = {.first = 200U, .count = 2U};
	struct run_result r;

	/* A 4K source on a 2K card: the card is too small for the range. */
	one_key(&k, 0x4048U, card_key); /* sector 36: blocks 192..207 */
	wsrc_init(256U, 2U);
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = &k;
	reader.key_count = 1U;
	mf_plus_reset(&ident);
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, write_fn, &a, &r);
	zassert_equal(r.ret, -EFBIG, "%d", r.ret);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_TOO_LARGE);
	zassert_equal(card.writes, 0U);

	/* Another card's UID in the source. */
	k.block = 0x4000U;
	a.first = 1U;
	wsrc_init(128U, 2U);
	wsrc.iso14443_4a.iso14443_3a.uid_len = 4U;
	wsrc.iso14443_4a.iso14443_3a.uid[0] = 0x99U;
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = &k;
	reader.key_count = 1U;
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, ident_fn, NULL, &r);
	mf_plus_reset(&ident);
	ident.iso14443_4a = r.act;
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, write_fn, &a, &r);
	zassert_equal(r.ret, -EPERM, "%d", r.ret);
	zassert_equal(reader.w.reason, MIMC_WRITE_R_UID_MISMATCH);
	zassert_equal(r.exchanges, 0U);
}

/* The write row: a saved model, every sector keyed, through mimc_nfcs_write() on an ISO-DEP
 * target. A Plus card is not written through the session writer in any build: it is refused
 * before the card is touched.
 */
static struct mimc_card wsrc_card;
static struct mimc_protocol_write_view view;
static struct nfcs_target wr_target;

static int write_row_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mimc_nfcs_write(io, &wr_target, &wsrc_card, &view, &creds);
}

ZTEST(nfcs_mf_plus, test_write_row_refused)
{
	const struct card_cfg cfg = {
		.blocks_total = 128U, .key_block = 0x4000U, .key_block2 = 0x4002U};
	struct mimc_mfp_key k[2];
	const struct mimc_auth auth = {.mfp_keys = k, .mfp_key_count = 2U};
	struct run_result r;

	mimc_card_reset(&wsrc_card);
	wsrc_card.protocol = MIMC_PROTOCOL_MF_PLUS;
	mf_plus_reset(&wsrc_card.data.mf_plus);
	wsrc_card.data.mf_plus.blocks_total = 8U;
	zassert_false(mimc_nfcs_writable(&wsrc_card));
	zassert_equal(mimc_nfcs_write_check(&wsrc_card, &auth, true), -ENOTSUP);
	one_key(&k[0], 0x4000U, card_key);
	one_key(&k[1], 0x4002U, card_key);
	mimc_protocol_creds_copy(&creds, &auth);
	(void)memset(&wr_target, 0, sizeof(wr_target));
	wr_target.protocol = NFCS_PROTO_ISO_DEP;
	(void)memset(&view, 0, sizeof(view));
	card_start(&cfg);
	run_on_card(RUN_ISO_DEP, write_row_fn, NULL, &r);
	mimc_protocol_creds_wipe(&creds);
	zassert_equal(r.ret, -ENOTSUP, "%d", r.ret);
	zassert_equal(view.reason, MIMC_WRITE_R_UNSUPPORTED);
	zassert_equal(r.exchanges, 0U);
	zassert_equal(card.auth_ok, 0U);
}

/* ---- SL1: a Type 2 target with SAK 08h ---- */

static struct {
	struct iso14443_3a_listener l;
	struct iso14443_3a_data id;
	struct mimc_emul_params params;
	uint8_t version[MF_PLUS_VERSION_FRAME];
	uint32_t frames;
} sl1;

static enum mimc_step sl1_cb(const struct mimc_emul_event *ev, void *ctx)
{
	const struct mimc_buf *payload = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	const int r = iso14443_3a_listener_rx(&sl1.l, ev, &payload, &cmd);

	ARG_UNUSED(ctx);
	if (r == 1) {
		sl1.frames++;
		if ((mimc_buf_size_bits(payload) == 8U) &&
		    (mimc_buf_cdata(payload)[0] == MF_PLUS_CMD_GET_VERSION)) {
			uint8_t a[1U + MF_PLUS_VERSION_FRAME];

			a[0] = MF_PLUS_ST_OK;
			(void)memcpy(&a[1], sl1.version, sizeof(sl1.version));
			(void)mimc_buf_set(&sl1.l.tx, a, sizeof(a));
			(void)iso14443_3a_listener_send(&sl1.l, &sl1.l.tx);
		}
		cmd = MIMC_STEP_CONTINUE;
	} else if (r < 0) {
		cmd = MIMC_STEP_CONTINUE;
	} else {
		/* handled by the 3A listener */
	}
	return cmd;
}

static void sl1_begin(uint8_t hw_type, uint8_t level)
{
	static const uint8_t v[MF_PLUS_VERSION_FRAME] = {0x04U, 0x02U, 0x02U, 0x11U,
							 0x00U, 0x16U, 0x05U};

	(void)memset(&sl1, 0, sizeof(sl1));
	(void)memcpy(sl1.version, v, sizeof(v));
	sl1.version[1] = hw_type;
	sl1.id.uid_len = 4U;
	sl1.id.uid[0] = 0x04U;
	sl1.id.uid[1] = 0x55U;
	sl1.id.uid[2] = 0x66U;
	sl1.id.uid[3] = 0x77U;
	sl1.id.atqa[0] = 0x04U;
	sl1.id.sak = 0x08U;
	iso14443_3a_listener_begin(&sl1.l, &sl1.id, level, &sl1.params);
}

static void sl1_start(uint8_t hw_type)
{
	pending_sl1 = true;
	pending_hw = hw_type;
	sl1_begin(hw_type, MIMC_LEVEL_RAW);
}

/* ---- the card model ---- */

static struct nfcs_card_host host;
static uint32_t fail_at;

/* Exchange @p n and every one after it go unanswered, in the next run (0: none). */
static void run_fail_at(uint32_t n, int err)
{
	ARG_UNUSED(err); /* silence: the stack's own -ETIMEDOUT */
	fail_at = n;
}

/* The pending card as a card model on READER, the family call @p fn on the target. */
static void run_on_card(enum run_kind kind, nfcs_card_fn fn, void *arg, struct run_result *out)
{
	struct nfcs_card_result r;

	if (kind == RUN_ISO_DEP) {
		card_begin(pending, MIMC_LEVEL_APDU);
		nfcs_card_host_init(&host, &card.id, true, &card.l.iso, mf_plus_card_cb, &card);
	} else {
		struct iso14443_4a_data id;

		sl1_begin(pending_hw, MIMC_LEVEL_FRAME);
		(void)memset(&id, 0, sizeof(id));
		id.iso14443_3a = sl1.id;
		nfcs_card_host_init(&host, &id, false, &sl1.l, sl1_cb, NULL);
	}
	if (fail_at != 0U) {
		nfcs_card_model_fault(&host.card, NFCS_CARD_MODEL_FAULT_SILENT, fail_at - 1U, 0U);
	}
	nfcs_card_run(READER, &host.card, fn, arg, &r);
	fail_at = 0U;
	out->activate = r.found;
	out->ret = r.ret;
	out->exchanges = r.commands;
	out->act = r.act;
}

static int sl1_fn(const struct mimc_nfcs_io *io, void *arg)
{
	ARG_UNUSED(arg);
	return mf_plus_nfcs_read_sl1(io, &out_nfcs);
}

ZTEST(nfcs_mf_plus, test_sl1_label)
{
	struct run_result r;

	sl1_start(0x02U);
	mf_plus_reset(&out_nfcs);
	run_on_card(RUN_T2T, sl1_fn, NULL, &r);
	zassert_ok(r.activate);
	zassert_ok(r.ret, "%d", r.ret);
	zassert_equal(r.exchanges, 1U);
	out_nfcs.iso14443_4a.iso14443_3a = r.act.iso14443_3a;
	zassert_equal(out_nfcs.sl, MF_PLUS_SL1);
	zassert_equal(out_nfcs.type, MF_PLUS_TYPE_EV1);
	zassert_equal(out_nfcs.size, MF_PLUS_SIZE_2K);
	zassert_equal(out_nfcs.blocks_total, 128U);
	zassert_equal(out_nfcs.version[1], 0x02U, "the hardware type of the frame");
}

ZTEST(nfcs_mf_plus, test_sl1_not_a_plus)
{
	struct run_result r;

	sl1_start(0x01U);
	mf_plus_reset(&out_nfcs);
	run_on_card(RUN_T2T, sl1_fn, NULL, &r);
	zassert_equal(r.ret, -ENODEV, "%d", r.ret);
	zassert_equal(out_nfcs.sl, MF_PLUS_SL_UNKNOWN);
}

/* A stack that refuses the call (-EBUSY: FAULT or stopped, errors.h) is not "not a Plus". */
static int busy_xchg(void *ctx, struct nfcs_xfer *x)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(x);
	return -EBUSY;
}

ZTEST(nfcs_mf_plus, test_refused_call_ends_the_probes)
{
	const struct mimc_nfcs_io io = {.xchg = busy_xchg, .max_xfer = 261U};

	zassert_equal(mf_plus_nfcs_detect(&io), -EBUSY);
	zassert_equal(mf_plus_nfcs_read_sl1(&io, &out_nfcs), -EBUSY);
}

/* The unkeyed Plus card: mimc_nfcs_listen_profile() gives no options, and the saved card holds no
 * key rows, so there is nothing to answer an authentication with (mf_plus_listener_begin_auth,
 * API.md of the family): no profile. The keyed card is test_listen.c's. Fails if the call
 * presents a Plus card that answers nothing.
 */
ZTEST(nfcs_mf_plus, test_listen_profile_is_refused_for_a_plus_card)
{
	const struct nfcs_ce_profile *p = NULL;

	mimc_card_reset(&dev);
	dev.protocol = MIMC_PROTOCOL_MF_PLUS;
	dev.data.mf_plus.sl = MF_PLUS_SL3;
	dev.data.mf_plus.blocks_total = 128U;
	dev.data.mf_plus.iso14443_4a.iso14443_3a.uid_len = 4U;
	dev.data.mf_plus.iso14443_4a.iso14443_3a.sak = 0x20U;
	zassert_equal(mimc_nfcs_listen_profile(&dev, &p), -ENOTSUP);
	zassert_is_null(p, "no profile is given for a card that cannot be emulated");
}

/* The seam's send has one definition (protocols/mimc_emul.c) that every listener links against,
 * and no session of this build sends through it: the stack takes each reply through the
 * listener's capture. Called from a test thread it answers -EPERM, the header's value for a call
 * in a session that does not emulate. Fails to link without that file, and fails if the call
 * ever sent anything or answered another value.
 */
ZTEST(nfcs_mf_plus, test_emul_send_answers_eperm_outside_a_session)
{
	static const uint8_t reply[] = {0x0AU, 0x00U};
	MIMC_BUF_DEFINE(tx, 8U);

	zassert_ok(mimc_buf_set(&tx, reply, sizeof(reply)));
	zassert_equal(mimc_emul_send(&tx), -EPERM);
	zassert_equal(mimc_buf_size_bits(&tx), 16U, "the call leaves the reply as it was");
}

ZTEST_SUITE(nfcs_mf_plus, NULL, NULL, NULL, NULL, NULL);
