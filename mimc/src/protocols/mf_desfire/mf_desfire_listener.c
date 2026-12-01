/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* DESFire card emulation from a read model. Behaviour of the EV1 command set
 * re-derived from the NXP command list (GET_VERSION in three frames); response formats as
 * the Flipper Zero firmware's poller parses them (mf_desfire_i.c). EV2/EV3 secure messaging
 * follows the EV2 MAC/IV rules already used by the reader (mimc_ev2): the
 * authentication shape (0x71 keyno||00, TI || rol1(RndA) || caps) is the
 * one the reader side implements; 0x77 keeps TI and CmdCtr. The listener has
 * no file statics, no k_work deferral and no packed overlays; it
 * authenticates only with a caller-supplied user key, the reply form follows
 * the request form (ISO-wrapped or plain native), and data longer than one
 * EV1 frame is sent in 91 AF frames.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "util/mimc_apdu.h"
#include "util/mimc_des.h"
#include "util/mimc_ev2.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "protocols/mf_desfire/mf_desfire_listener.h"
#include "util/mimc_buf.h"
#include "protocols/mimc_protocol_listen.h"

#define CLA_ISO        0x00U
#define INS_SELECT     0xA4U
#define SW_LEN         2U
#define LE3            3U
#define VERSION_PART   7U  /* GET_VERSION frames: 7, 7, 14 bytes */
#define VERSION_FRAMES 3U
#define VALUE_SIZE     4U
#define APP_PICC       MF_DESFIRE_LISTENER_PICC
#define CMD_AUTH_EV1_2K3DES 0x0AU
#define CMD_AUTH_EV1_3K3DES 0x1AU
#define CMD_AUTH_EV2_FIRST  0x71U
#define CMD_AUTH_EV2_NONFIRST 0x77U
#define EV2_MAC_LEN    MIMC_EV2_MAC_TRUNC_LEN
/* One secure reply is one native frame: 51 B + MAC, 47 B padded + MAC. */
#define EV2_MAC_DATA_MAX (MF_DESFIRE_FRAME_DATA_MAX - EV2_MAC_LEN)
#define EV2_CIPHER_MAX   48U
#define EV2_FULL_DATA_MAX (EV2_CIPHER_MAX - 1U)
#define EV2_AUTH_REPLY   32U /* TI || rol1(RndA) || 12 capability bytes */
#define WRITE_HDR_LEN    7U  /* file, offset 3, length 3 */
BUILD_ASSERT(EV2_AUTH_REPLY == (MIMC_EV2_TI_LEN + MIMC_EV2_RND_LEN + 12U),
	     "EV2 First reply");
BUILD_ASSERT(WRITE_HDR_LEN == (1U + LE3 + LE3), "file command header");

/* Commands refused with 91 AE: the EV1 AES authentication. EV1 0x0A/0x1A and
 * EV2 0x71/0x77 are handled; without a key they answer the same.
 */
static const uint8_t cmd_auth[] = {0xAAU};
/* Commands refused with 91 9D: the remaining writes, value changes, create,
 * delete, format, key and setting changes. */
static const uint8_t cmd_write[] = {0xDBU, 0x0CU, 0xDCU, 0x1CU, 0xA7U, 0xEBU, 0xCAU,
				    0xDAU, 0xCDU, 0xCBU, 0xCCU, 0xC1U, 0xC0U, 0xDFU,
				    0xC4U, 0x54U, 0x5FU, 0xFCU, 0x5CU, 0x3BU};

/* The answer being built: data at out[0..len), then the status. */
struct ans {
	uint8_t *out;
	uint16_t room;
	uint16_t len;
	uint8_t st;
};

static bool in_list(uint8_t c, const uint8_t *list, size_t n)
{
	bool found = false;

	for (size_t i = 0U; (i < n) && !found; i++) {
		found = (list[i] == c);
	}
	return found;
}

static uint32_t le3(const uint8_t *b)
{
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16);
}

static void bind(struct mf_desfire_listener *l)
{
	l->rsp.data = l->rsp_data;
	l->rsp.parity = l->rsp_parity;
	l->rsp.capacity = (uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX;
}

static void ev1_reset(struct mf_desfire_listener *l)
{
	mf_desfire_ev1_wipe(&l->ev1);
	l->auth_step = 0U;
	l->auth_key_no = 0U;
	l->auth_type = 0U;
	(void)memset(l->auth_aid, 0, sizeof(l->auth_aid));
	(void)memset(l->auth_iv, 0, sizeof(l->auth_iv));
	mimc_wipe(l->auth_rnd_a, sizeof(l->auth_rnd_a));
	mimc_wipe(l->auth_rnd_b, sizeof(l->auth_rnd_b));
}

static void ev2_auth_clear(struct mf_desfire_listener *l)
{
	mimc_wipe(&l->ev2_auth, sizeof(l->ev2_auth));
	mimc_wipe(l->ev2_rnd_b, sizeof(l->ev2_rnd_b));
	l->ev2_step = 0U;
}

static void ev2_reset(struct mf_desfire_listener *l)
{
	mimc_ev2_session_wipe(&l->ev2);
	ev2_auth_clear(l);
	l->ev2_key_no = 0U;
	l->ev2_ctr = 0U;
	l->ev2_no_count = false;
	(void)memset(l->ev2_aid, 0, sizeof(l->ev2_aid));
}

/* An error or a SELECT ends both secure sessions but keeps the level. */
static void secure_reset(struct mf_desfire_listener *l)
{
	ev1_reset(l);
	ev2_reset(l);
}

static void session_reset(struct mf_desfire_listener *l)
{
	l->selected_app = (int8_t)APP_PICC;
	l->pending_cmd = 0U;
	l->pending_frame = 0U;
	l->pending_src = NULL;
	l->pending_left = 0U;
	secure_reset(l);
}

/* Data bytes of one frame: an EV1 sends 59; the reader's APDU bound too. */
static uint16_t frame_max(const struct mf_desfire_listener *l, const struct ans *a)
{
	const uint16_t apdu = iso14443_4a_listener_apdu_max(&l->iso);
	uint16_t f = (apdu > SW_LEN) ? (uint16_t)(apdu - SW_LEN) : 1U;

	f = MIN(f, (uint16_t)MF_DESFIRE_FRAME_DATA_MAX);
	return MIN(f, a->room);
}

static void put(struct ans *a, const uint8_t *b, uint16_t n)
{
	const uint16_t k = MIN(n, (uint16_t)(a->room - a->len));

	(void)memcpy(&a->out[a->len], b, k);
	a->len = (uint16_t)(a->len + k);
}

/* The next frame of a pending data stream. */
static void stream_next(struct mf_desfire_listener *l, struct ans *a)
{
	uint16_t f = frame_max(l, a);
	uint16_t k;

	if (l->pending_cmd == MF_DESFIRE_CMD_GET_APP_IDS) {
		/* whole ids, at most 19 a frame, as an EV1 */
		f = (uint16_t)MIN(f, (uint16_t)MF_DESFIRE_APP_IDS_FRAME_MAX);
		f = (uint16_t)(f - (f % MF_DESFIRE_APP_ID_SIZE));
		f = MAX(f, (uint16_t)MF_DESFIRE_APP_ID_SIZE);
	}
	k = MIN(l->pending_left, f);

	put(a, l->pending_src, k);
	l->pending_src = &l->pending_src[k];
	l->pending_left = (uint16_t)(l->pending_left - k);
	if (l->pending_left > 0U) {
		a->st = MF_DESFIRE_ST_MORE;
	} else {
		a->st = MF_DESFIRE_ST_OK;
		l->pending_cmd = 0U;
	}
}

static void stream_start(struct mf_desfire_listener *l, struct ans *a, uint8_t cmd,
			 const uint8_t *src, uint16_t n)
{
	l->pending_cmd = cmd;
	l->pending_src = src;
	l->pending_left = n;
	stream_next(l, a);
}

/* ---- EV1 authentication and secure responses ---- */

static const struct mf_desfire_app *sel_app(const struct mf_desfire_listener *l);

static void rol1(uint8_t *data, size_t n)
{
	const uint8_t first = data[0];

	for (size_t i = 0U; i < (n - 1U); i++) {
		data[i] = data[i + 1U];
	}
	data[n - 1U] = first;
}

static const struct mimc_desfire_key *ev1_key_for(const struct mf_desfire_listener *l,
						 const uint8_t aid[MF_DESFIRE_APP_ID_SIZE],
						 uint8_t key_no)
{
	for (uint8_t i = 0U; (l->keys != NULL) && (i < l->key_count); i++) {
		const struct mimc_desfire_key *k = &l->keys[i];
		const bool ok = mf_desfire_ev1_key_ok(k);

		if ((k->key_no == key_no) && ok &&
		    (memcmp(k->aid, aid, MF_DESFIRE_APP_ID_SIZE) == 0)) {
			return k;
		}
	}
	return NULL;
}

/* The file's communication setting for this read: a free-read file is served
 * plain, a keyed file uses its own setting. */
static uint8_t ev1_file_comm(const struct mf_desfire_file *f)
{
	return mf_desfire_file_readable(f) ? 0U : (uint8_t)(f->comm & 0x03U);
}

/* Stream @p data as the response, protecting it when an EV1 session is up. */
static void ev1_stream(struct mf_desfire_listener *l, struct ans *a, uint8_t cmd, uint8_t comm,
		       const uint8_t *data, uint16_t n)
{
	size_t outn = 0U;

	if (!l->ev1.valid) {
		stream_start(l, a, cmd, data, n);
		return;
	}
	if (n > MF_DESFIRE_EV1_SEC_MAX) {
		a->st = MF_DESFIRE_ST_LENGTH;
		a->len = 0U;
		return;
	}
	{
		const int r = mf_desfire_ev1_rsp_build(&l->ev1, comm, data, n, 0U, l->sec_buf,
						       sizeof(l->sec_buf), &outn);

		if (r != 0) {
			a->st = MF_DESFIRE_ST_LENGTH;
			a->len = 0U;
			return;
		}
	}
	stream_start(l, a, cmd, l->sec_buf, (uint16_t)outn);
}

/* Protect the single-frame data already in @p a. */
static void ev1_single(struct mf_desfire_listener *l, struct ans *a, uint8_t comm)
{
	size_t outn = 0U;

	if (!l->ev1.valid || (a->st != MF_DESFIRE_ST_OK)) {
		return;
	}
	if (a->len > MF_DESFIRE_EV1_SEC_MAX) {
		a->st = MF_DESFIRE_ST_LENGTH;
		a->len = 0U;
		return;
	}
	{
		const int r = mf_desfire_ev1_rsp_build(&l->ev1, comm, a->out, a->len, 0U,
						       l->sec_buf, sizeof(l->sec_buf), &outn);

		if ((r != 0) || (outn > a->room)) {
			a->st = MF_DESFIRE_ST_LENGTH;
			a->len = 0U;
			return;
		}
	}
	(void)memcpy(a->out, l->sec_buf, outn);
	a->len = (uint16_t)outn;
}

static void ev1_auth(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *arg, size_t n,
		     struct ans *a)
{
	static const uint8_t picc[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	const struct mf_desfire_app *app = sel_app(l);
	const uint8_t *aid = (app != NULL) ? app->id : picc;
	const struct mimc_desfire_key *k;
	uint8_t enc[MF_DESFIRE_EV1_RND_MAX];
	const size_t rl = mf_desfire_ev1_rnd_len((cmd == 0x1AU) ? MF_DESFIRE_KEY_EV1_3K3DES
								 : MF_DESFIRE_KEY_EV1_2K3DES);
	int ret;

	a->st = MF_DESFIRE_ST_AUTH;
	if ((n != 1U) || (arg == NULL)) {
		a->st = MF_DESFIRE_ST_LENGTH;
		return;
	}
	k = ev1_key_for(l, aid, arg[0]);
	if ((k == NULL) ||
	    ((cmd == 0x1AU) && (k->type != MF_DESFIRE_KEY_EV1_3K3DES)) ||
	    ((cmd == 0x0AU) && (k->type != MF_DESFIRE_KEY_EV1_2K3DES))) {
		return;
	}
	ret = mf_desfire_ev1_auth_begin(&l->ev1, k);
	if (ret != 0) {
		return;
	}
	if (l->rnd_b_fill != NULL) {
		l->rnd_b_fill(l->auth_rnd_b);
	} else if (sys_csrand_get(l->auth_rnd_b, rl) != 0) {
		ev1_reset(l); /* no nonce: the authentication is refused */
		return;
	} else {
		/* RndB drawn */
	}
	const uint8_t zero_iv[8] = {0};

	if (k->type == MF_DESFIRE_KEY_EV1_3K3DES) {
		ret = mimc_3k3des_cbc_encrypt(k->key, zero_iv, l->auth_rnd_b, enc, rl);
	} else {
		ret = mimc_3des_cbc_encrypt(k->key, zero_iv, l->auth_rnd_b, enc, rl);
	}
	if (ret != 0) {
		ev1_reset(l);
		a->st = MF_DESFIRE_ST_AUTH;
		return;
	}
	(void)memcpy(l->auth_iv, &enc[rl - 8U], 8U);
	l->auth_key_no = arg[0];
	l->auth_type = k->type;
	(void)memcpy(l->auth_aid, aid, MF_DESFIRE_APP_ID_SIZE);
	l->auth_step = 1U;
	put(a, enc, (uint16_t)rl);
	a->st = MF_DESFIRE_ST_MORE;
	mimc_wipe(enc, sizeof(enc));
}

static void ev1_auth_part2(struct mf_desfire_listener *l, const uint8_t *arg, size_t n,
			   struct ans *a)
{
	uint8_t plain[2U * MF_DESFIRE_EV1_RND_MAX];
	uint8_t enc[MF_DESFIRE_EV1_RND_MAX];
	uint8_t rot[MF_DESFIRE_EV1_RND_MAX];
	const size_t rl = mf_desfire_ev1_rnd_len(l->auth_type);
	int ret;

	if (l->auth_step != 1U) {
		a->st = MF_DESFIRE_ST_ILLEGAL_CMD;
		return;
	}
	if ((n != (2U * rl)) || (arg == NULL)) {
		ev1_reset(l);
		a->st = MF_DESFIRE_ST_LENGTH;
		return;
	}
	if (l->auth_type == MF_DESFIRE_KEY_EV1_3K3DES) {
		ret = mimc_3k3des_cbc_decrypt(l->ev1.key, l->auth_iv, arg, plain, n);
		if (ret == 0) {
			(void)memcpy(l->auth_iv, &arg[n - 8U], 8U);
		}
	} else {
		const uint8_t zero_iv[8] = {0};

		/* D40 0x0A: undo the reader's D-primitive token with E, IV 0. */
		ret = mimc_3des_cbc_decrypt_enc(l->ev1.key, zero_iv, arg, plain, n);
		(void)memset(l->auth_iv, 0, sizeof(l->auth_iv));
	}
	if (ret != 0) {
		ev1_reset(l);
		a->st = MF_DESFIRE_ST_AUTH;
		return;
	}
	(void)memcpy(l->auth_rnd_a, plain, rl);
	(void)memcpy(rot, l->auth_rnd_b, rl);
	rol1(rot, rl);
	if (!mimc_mem_equal_ct(&plain[rl], rot, rl)) {
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(rot, sizeof(rot));
		ev1_reset(l);
		a->st = MF_DESFIRE_ST_AUTH; /* the reader did not prove the key */
		return;
	}
	(void)memcpy(plain, l->auth_rnd_a, rl);
	rol1(plain, rl);
	if (l->auth_type == MF_DESFIRE_KEY_EV1_3K3DES) {
		ret = mimc_3k3des_cbc_encrypt(l->ev1.key, l->auth_iv, plain, enc, rl);
	} else {
		const uint8_t zero_iv[8] = {0};

		ret = mimc_3des_cbc_encrypt(l->ev1.key, zero_iv, plain, enc, rl);
	}
	if (ret == 0) {
		ret = mf_desfire_ev1_session_start(&l->ev1, l->auth_rnd_a, l->auth_rnd_b);
	}
	if (ret != 0) {
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(enc, sizeof(enc));
		mimc_wipe(rot, sizeof(rot));
		ev1_reset(l);
		a->st = MF_DESFIRE_ST_AUTH;
		return;
	}
	l->auth_step = 0U;
	put(a, enc, (uint16_t)rl);
	a->st = MF_DESFIRE_ST_OK;
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(enc, sizeof(enc));
	mimc_wipe(rot, sizeof(rot));
}

/* ---- EV2/EV3 authentication and secure messaging ---- */

static const uint8_t *sel_aid(const struct mf_desfire_listener *l)
{
	static const uint8_t picc[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	const struct mf_desfire_app *app = sel_app(l);

	return (app != NULL) ? app->id : picc;
}

/* The user key of @p key_no for the selected level. AES only, 16 bytes, and
 * the row's AID must be that level's: a key of another application is never
 * tried.
 */
static const struct mimc_desfire_key *ev2_key_for(const struct mf_desfire_listener *l,
						 const uint8_t aid[MF_DESFIRE_APP_ID_SIZE],
						 uint8_t key_no)
{
	for (uint8_t i = 0U; (l->keys != NULL) && (i < l->key_count); i++) {
		const struct mimc_desfire_key *k = &l->keys[i];

		if ((k->key_no == key_no) && (k->type == MIMC_DESFIRE_KEY_TYPE_AES) &&
		    (k->len == MIMC_EV2_KEY_LEN) &&
		    (memcmp(k->aid, aid, MF_DESFIRE_APP_ID_SIZE) == 0)) {
			return k;
		}
	}
	return NULL;
}

/* RndB from the cryptographic random source. @return 0, or -ENODATA when it fails */
static int draw_rnd_b(struct mf_desfire_listener *l, uint8_t out[MIMC_EV2_RND_LEN])
{
	if (l->rnd_b_fill != NULL) {
		l->rnd_b_fill(out);
		return 0;
	}
	return (sys_csrand_get(out, MIMC_EV2_RND_LEN) == 0) ? 0 : -ENODATA;
}

/* The TI from the cryptographic random source. @return 0, or -ENODATA when it fails */
static int draw_ti(struct mf_desfire_listener *l, uint8_t out[MIMC_EV2_TI_LEN])
{
	if (l->ti_fill != NULL) {
		l->ti_fill(out);
		return 0;
	}
	return (sys_csrand_get(out, MIMC_EV2_TI_LEN) == 0) ? 0 : -ENODATA;
}

/* 0x71: key number (1 byte, or 2 with the NTAG 424 PCDcap2 length 0). The
 * card answers E(Kx, RndB) and waits for 0xAF. A first authentication while a
 * session is up is refused and ends it, as a card does (a second key uses
 * 0x77).
 */
static void ev2_auth_first(struct mf_desfire_listener *l, const uint8_t *arg, size_t n,
			   struct ans *a)
{
	const uint8_t *aid = sel_aid(l);
	const struct mimc_desfire_key *k;
	uint8_t enc[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	uint8_t key_no;

	a->st = MF_DESFIRE_ST_AUTH;
	if ((arg == NULL) || ((n != 1U) && !((n == 2U) && (arg[1] == 0U)))) {
		a->st = MF_DESFIRE_ST_LENGTH;
		return;
	}
	key_no = arg[0];
	k = ev2_key_for(l, aid, key_no);
	if ((k == NULL) || l->ev2.valid) {
		ev2_reset(l); /* wrong key, type or AID: the session ends */
		return;
	}
	ev1_reset(l); /* one secure session at a time */
	ev2_reset(l);
	mimc_aes128_init(&l->ev2_auth, k->key);
	int rb = draw_rnd_b(l, l->ev2_rnd_b);

	if (rb == 0) {
		rb = mimc_aes128_cbc_encrypt(&l->ev2_auth, iv, l->ev2_rnd_b, enc, sizeof(enc));
	}
	if (rb != 0) {
		ev2_reset(l);
		return;
	}
	l->ev2_step = 1U;
	l->ev2_key_no = key_no;
	(void)memcpy(l->ev2_aid, aid, MF_DESFIRE_APP_ID_SIZE);
	put(a, enc, sizeof(enc));
	a->st = MF_DESFIRE_ST_MORE;
	mimc_wipe(enc, sizeof(enc));
}

/* 0x77: a new challenge under another key of the same application. TI and
 * CmdCtr stay, so the reply is only E(Kx, rol1(RndA)) (16 B): no TI and no
 * capability bytes. No published trace of this command exists; the shape is
 * the one the shared EV2 design fixes, and the pair test round-trips it.
 */
static void ev2_auth_nonfirst(struct mf_desfire_listener *l, const uint8_t *arg, size_t n,
			      struct ans *a)
{
	const struct mimc_desfire_key *k;
	uint8_t enc[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};

	a->st = MF_DESFIRE_ST_AUTH;
	if (!l->ev2.valid) {
		ev2_reset(l);
		return;
	}
	if ((n != 1U) || (arg == NULL)) {
		ev2_reset(l);
		a->st = MF_DESFIRE_ST_LENGTH;
		return;
	}
	k = ev2_key_for(l, l->ev2_aid, arg[0]);
	if (k == NULL) {
		ev2_reset(l);
		return;
	}
	mimc_aes128_init(&l->ev2_auth, k->key);
	int rb = draw_rnd_b(l, l->ev2_rnd_b);

	if (rb == 0) {
		rb = mimc_aes128_cbc_encrypt(&l->ev2_auth, iv, l->ev2_rnd_b, enc, sizeof(enc));
	}
	if (rb != 0) {
		ev2_reset(l);
		return;
	}
	l->ev2_step = 2U;
	l->ev2_key_no = arg[0];
	put(a, enc, sizeof(enc));
	a->st = MF_DESFIRE_ST_MORE;
	mimc_wipe(enc, sizeof(enc));
}

/* 0xAF after an EV2 challenge: verify E(Kx, RndA || rol1(RndB)), derive
 * Kenc/Kmac, then answer with 0x71's TI || rol1(RndA) || caps or 0x77's
 * rol1(RndA). A bad challenge ends the session with 0xAE.
 */
static void ev2_auth_part2(struct mf_desfire_listener *l, const uint8_t *arg, size_t n,
			   struct ans *a)
{
	const struct mimc_desfire_key *k;
	uint8_t plain[2U * MIMC_EV2_RND_LEN];
	uint8_t enc[EV2_AUTH_REPLY];
	uint8_t rot[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	uint8_t ti[MIMC_EV2_TI_LEN];
	uint16_t rlen;
	int ret;

	a->st = MF_DESFIRE_ST_AUTH;
	if (((l->ev2_step != 1U) && (l->ev2_step != 2U)) ||
	    (n != (2U * MIMC_EV2_RND_LEN)) || (arg == NULL)) {
		ev2_reset(l);
		a->st = MF_DESFIRE_ST_LENGTH;
		return;
	}
	ret = mimc_aes128_cbc_decrypt(&l->ev2_auth, iv, arg, plain, sizeof(plain));
	if (ret != 0) {
		ev2_reset(l);
		return;
	}
	(void)memcpy(rot, l->ev2_rnd_b, sizeof(rot));
	rol1(rot, sizeof(rot));
	if (!mimc_mem_equal_ct(&plain[MIMC_EV2_RND_LEN], rot, sizeof(rot))) {
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(rot, sizeof(rot));
		ev2_reset(l);
		return; /* the reader did not prove the key */
	}
	k = ev2_key_for(l, l->ev2_aid, l->ev2_key_no);
	if (k == NULL) {
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(rot, sizeof(rot));
		ev2_reset(l);
		return;
	}
	(void)memset(enc, 0, sizeof(enc));
	if (l->ev2_step == 1U) {
		if (draw_ti(l, ti) != 0) {
			mimc_wipe(plain, sizeof(plain));
			mimc_wipe(rot, sizeof(rot));
			ev2_reset(l);
			return; /* no TI: the authentication is refused */
		}
		(void)memcpy(enc, ti, sizeof(ti));
		(void)memcpy(&enc[MIMC_EV2_TI_LEN], &plain[1], MIMC_EV2_RND_LEN - 1U);
		enc[MIMC_EV2_TI_LEN + MIMC_EV2_RND_LEN - 1U] = plain[0];
	} else {
		(void)memcpy(enc, &plain[1], MIMC_EV2_RND_LEN - 1U);
		enc[MIMC_EV2_RND_LEN - 1U] = plain[0];
	}
	(void)memset(iv, 0, sizeof(iv));
	ret = mimc_aes128_cbc_encrypt(&l->ev2_auth, iv, enc, enc, sizeof(enc));
	if (ret == 0) {
		ret = mimc_ev2_keys_derive(&l->ev2, k->key, plain, l->ev2_rnd_b);
	}
	if (ret == 0) {
		if (l->ev2_step == 1U) {
			mimc_ev2_session_set_ti(&l->ev2, ti);
			l->ev2_ctr = 0U;
		}
		/* 0x77 keeps the TI and CmdCtr of the current session. */
		l->ev2_no_count = true;
		a->st = MF_DESFIRE_ST_OK;
		rlen = (uint16_t)MIMC_EV2_RND_LEN;
		if (l->ev2_step == 1U) {
			rlen = (uint16_t)EV2_AUTH_REPLY;
		}
		put(a, enc, rlen);
	} else {
		a->st = MF_DESFIRE_ST_AUTH;
	}
	l->ev2_step = 0U;
	ev2_auth_clear(l);
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rot, sizeof(rot));
	mimc_wipe(enc, sizeof(enc));
	mimc_wipe(ti, sizeof(ti));
}

static void ev2_auth(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *arg, size_t n,
		     struct ans *a)
{
	if (cmd == CMD_AUTH_EV2_FIRST) {
		ev2_auth_first(l, arg, n, a);
	} else {
		ev2_auth_nonfirst(l, arg, n, a);
	}
}

/* The command MAC of a MACed or Full command. A mismatch is answered 0x1E by
 * the caller and its error path wipes the session: a card never decrypts
 * data whose MAC did not verify.
 */
static int ev2_cmd_check(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *hdr,
			 size_t hdr_len, const uint8_t *data, size_t len, const uint8_t *got)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t mac_t[EV2_MAC_LEN];
	int ret;

	ret = mimc_ev2_cmd_mac(&l->ev2, l->ev2_ctr, cmd, hdr, hdr_len, data, len, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, mac_t);
		ret = mimc_ev2_mac_verify(got, mac_t, sizeof(mac_t));
	}
	mimc_wipe(mac, sizeof(mac));
	mimc_wipe(mac_t, sizeof(mac_t));
	return ret;
}

/* Verify a secure read's command MAC: @p hdr sits at @p arg and the command
 * carries no data field.
 */
static uint8_t ev2_read_check(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *arg,
			      size_t n, size_t hdr_len)
{
	if (n != (hdr_len + EV2_MAC_LEN)) {
		return MF_DESFIRE_ST_LENGTH;
	}
	if (ev2_cmd_check(l, cmd, arg, hdr_len, NULL, 0U, &arg[hdr_len]) != 0) {
		return MF_DESFIRE_ST_INTEGRITY;
	}
	return MF_DESFIRE_ST_OK;
}

/* Append @p data to the reply as the file's communication setting says: the
 * MACed form is data || MAC, the Full form is E(Kenc, IV(cmd) [padded data])
 * || MAC. One native frame bounds both.
 */
static void ev2_secure_add(struct mf_desfire_listener *l, struct ans *a, uint8_t comm,
			   const uint8_t *data, uint16_t n)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t iv[MIMC_EV2_IV_LEN];
	size_t ct_len = n;
	int ret;

	if (a->room < EV2_MAC_LEN) {
		a->st = MF_DESFIRE_ST_LENGTH;
		a->len = 0U;
		return;
	}
	if ((comm & 0x03U) == 0x03U) {
		if (n > EV2_FULL_DATA_MAX) {
			a->st = MF_DESFIRE_ST_LENGTH;
			a->len = 0U;
			return;
		}
		ret = 0;
		if (n > 0U) {
			/* An empty Full reply is MAC-only, as mimc_ev2_unpad's
			 * contract says: no block to pad.
			 */
			ret = mimc_ev2_pad(data, n, a->out, (size_t)(a->room - EV2_MAC_LEN),
					  &ct_len);
		} else {
			ct_len = 0U;
		}
		if ((ret != 0) || (ct_len > EV2_CIPHER_MAX)) {
			a->st = MF_DESFIRE_ST_LENGTH;
			a->len = 0U;
			return;
		}
		if (mimc_ev2_rsp_iv(&l->ev2, l->ev2_ctr, iv) == 0) {
			ret = mimc_aes128_cbc_encrypt(&l->ev2.k_enc, iv, a->out, a->out, ct_len);
		} else {
			ret = -1;
		}
		mimc_wipe(iv, sizeof(iv));
	} else {
		if ((n > EV2_MAC_DATA_MAX) || (((size_t)n + EV2_MAC_LEN) > a->room)) {
			a->st = MF_DESFIRE_ST_LENGTH;
			a->len = 0U;
			return;
		}
		(void)memcpy(a->out, data, n);
		ret = 0;
	}
	if (ret == 0) {
		ret = mimc_ev2_rsp_mac(&l->ev2, l->ev2_ctr, MF_DESFIRE_ST_OK, a->out, ct_len, mac);
	}
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, &a->out[ct_len]);
		a->len = (uint16_t)(ct_len + EV2_MAC_LEN);
		a->st = MF_DESFIRE_ST_OK;
	} else {
		a->st = MF_DESFIRE_ST_LENGTH;
		a->len = 0U;
	}
	mimc_wipe(mac, sizeof(mac));
}

/* The 8-byte MAC of a secure command that returns no data. */
static void ev2_secure_empty(struct mf_desfire_listener *l, struct ans *a)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];

	if (a->room < EV2_MAC_LEN) {
		a->st = MF_DESFIRE_ST_LENGTH;
		a->len = 0U;
		return;
	}
	if (mimc_ev2_rsp_mac(&l->ev2, l->ev2_ctr, MF_DESFIRE_ST_OK, NULL, 0U, mac) != 0) {
		a->st = MF_DESFIRE_ST_LENGTH;
		a->len = 0U;
		return;
	}
	mimc_ev2_mac_truncate_odd8(mac, a->out);
	a->len = EV2_MAC_LEN;
	a->st = MF_DESFIRE_ST_OK;
	mimc_wipe(mac, sizeof(mac));
}

/* Decrypt and unpad a Full command's data into @p out. The MAC must already
 * have been verified. @return 0; -EBADMSG bad padding.
 */
static int ev2_open_cmd_full(struct mf_desfire_listener *l, const uint8_t *in, size_t in_len,
			     uint8_t *out, size_t cap, size_t *plain_len)
{
	uint8_t iv[MIMC_EV2_IV_LEN];
	int ret;

	if (in_len > cap) {
		return -EMSGSIZE;
	}
	ret = mimc_ev2_cmd_iv(&l->ev2, l->ev2_ctr, iv);
	if (ret == 0) {
		ret = mimc_aes128_cbc_decrypt(&l->ev2.k_enc, iv, in, out, in_len);
	}
	mimc_wipe(iv, sizeof(iv));
	if (ret != 0) {
		return -EINVAL;
	}
	return mimc_ev2_unpad(out, in_len, out, cap, plain_len);
}

/* The key a file's write right names: -1 free, -2 never, 0..13 a key. */
static int file_write_key_no(const struct mf_desfire_file *f)
{
	const uint16_t ar = (f->access_rights_len > 0U) ? f->access_rights[0] : 0xFFFFU;
	const uint8_t write = (uint8_t)((ar >> 8U) & 0x0FU);
	const uint8_t rw = (uint8_t)((ar >> 4U) & 0x0FU);

	if ((write == 0x0EU) || (rw == 0x0EU)) {
		return -1;
	}
	if (write <= 13U) {
		return (int)write;
	}
	if (rw <= 13U) {
		return (int)rw;
	}
	return -2;
}

/* WRITE_DATA: a standard or backup file, at most one native frame of data.
 * The file's write right (free, or the authenticated EV2 key) gates it; a
 * MACed or Full request is verified before the model changes. EV1 writes stay
 * refused (the EV1 write mode is not emulated).
 */
static void on_write_data(struct mf_desfire_listener *l, struct mf_desfire_file *f,
			  const uint8_t *arg, size_t n, struct ans *a)
{
	uint32_t off;
	uint32_t len;
	uint8_t comm;
	bool full;
	bool secure;
	size_t ct_len;
	size_t plain_len = 0U;
	int key;

	if (n < WRITE_HDR_LEN) {
		a->st = MF_DESFIRE_ST_LENGTH;
		return;
	}
	off = le3(&arg[1]);
	len = le3(&arg[4]);
	comm = (uint8_t)(f->comm & 0x03U);
	full = comm == 0x03U;
	secure = l->ev2.valid && (comm != 0U);
	ct_len = len;
	if ((f->type != MF_DESFIRE_FILE_STANDARD) && (f->type != MF_DESFIRE_FILE_BACKUP)) {
		a->st = MF_DESFIRE_ST_PARAMETER;
		return;
	}
	if (l->ev1.valid) {
		a->st = MF_DESFIRE_ST_PERMISSION;
		return;
	}
	if ((comm != 0U) && !l->ev2.valid) {
		a->st = MF_DESFIRE_ST_PERMISSION;
		return;
	}
	key = file_write_key_no(f);
	if ((key == -2) || ((key >= 0) && ((!l->ev2.valid) || (l->ev2_key_no != (uint8_t)key)))) {
		a->st = MF_DESFIRE_ST_PERMISSION;
		return;
	}
	if ((f->size > sizeof(f->data)) || (off > f->size) || (len > (f->size - off))) {
		a->st = MF_DESFIRE_ST_BOUNDARY;
		return;
	}
	if (!secure) {
		if (n != (WRITE_HDR_LEN + (size_t)len)) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		if (len > 0U) {
			(void)memcpy(&f->data[off], &arg[WRITE_HDR_LEN], len);
		}
	} else if (!full) {
		if (n != (WRITE_HDR_LEN + (size_t)len + EV2_MAC_LEN)) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		if (ev2_cmd_check(l, MF_DESFIRE_CMD_WRITE_DATA, arg, WRITE_HDR_LEN,
				  &arg[WRITE_HDR_LEN], len, &arg[WRITE_HDR_LEN + len]) != 0) {
			a->st = MF_DESFIRE_ST_INTEGRITY;
			return;
		}
		if (len > 0U) {
			(void)memcpy(&f->data[off], &arg[WRITE_HDR_LEN], len);
		}
	} else {
		ct_len = ((size_t)len / MIMC_AES_BLOCK + 1U) * MIMC_AES_BLOCK;
		if ((ct_len > sizeof(l->sec_buf)) || (ct_len > EV2_CIPHER_MAX) ||
		    (n != (WRITE_HDR_LEN + ct_len + EV2_MAC_LEN))) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		if (ev2_cmd_check(l, MF_DESFIRE_CMD_WRITE_DATA, arg, WRITE_HDR_LEN,
				  &arg[WRITE_HDR_LEN], ct_len, &arg[WRITE_HDR_LEN + ct_len]) != 0) {
			a->st = MF_DESFIRE_ST_INTEGRITY;
			return;
		}
		if ((ev2_open_cmd_full(l, &arg[WRITE_HDR_LEN], ct_len, l->sec_buf,
				       sizeof(l->sec_buf), &plain_len) != 0) ||
		    (plain_len != len)) {
			mimc_wipe(l->sec_buf, sizeof(l->sec_buf));
			a->st = MF_DESFIRE_ST_INTEGRITY;
			return;
		}
		if (len > 0U) {
			(void)memcpy(&f->data[off], l->sec_buf, len);
		}
		mimc_wipe(l->sec_buf, sizeof(l->sec_buf));
	}
	if (f->data_len < f->size) {
		f->data_len = (uint16_t)f->size; /* the whole file is model data */
	}
	l->dirty = true;
	if (secure) {
		ev2_secure_empty(l, a);
	} else {
		a->st = MF_DESFIRE_ST_OK;
	}
}


static void version_frame(struct mf_desfire_listener *l, struct ans *a, uint8_t frame)
{
	const uint8_t *v = l->card->version;

	if (frame < (VERSION_FRAMES - 1U)) {
		put(a, &v[VERSION_PART * frame], VERSION_PART);
		a->st = MF_DESFIRE_ST_MORE;
		l->pending_cmd = MF_DESFIRE_CMD_GET_VERSION;
		l->pending_frame = (uint8_t)(frame + 1U);
	} else {
		put(a, &v[2U * VERSION_PART], MF_DESFIRE_VERSION_SIZE - (2U * VERSION_PART));
		a->st = MF_DESFIRE_ST_OK;
		l->pending_cmd = 0U;
	}
}

static struct mf_desfire_app *sel_app_mut(struct mf_desfire_listener *l)
{
	return (l->selected_app == (int8_t)APP_PICC) ? NULL : &l->card->app[l->selected_app];
}

static const struct mf_desfire_app *sel_app(const struct mf_desfire_listener *l)
{
	return (l->selected_app == (int8_t)APP_PICC) ? NULL : &l->card->app[l->selected_app];
}

static const struct mf_desfire_key_settings *sel_ks(const struct mf_desfire_listener *l,
						    const uint8_t **versions)
{
	const struct mf_desfire_app *app = sel_app(l);

	*versions = (app != NULL) ? app->key_versions : l->card->master_key_versions;
	return (app != NULL) ? &app->ks : &l->card->master;
}

static struct mf_desfire_file *find_file(struct mf_desfire_listener *l, uint8_t id)
{
	struct mf_desfire_app *app = sel_app_mut(l);
	struct mf_desfire_file *f = NULL;

	if (app != NULL) {
		for (uint8_t i = 0U; (i < MIN(app->file_count, (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES)) &&
				     (f == NULL);
		     i++) {
			if (app->file[i].id == id) {
				f = &app->file[i];
			}
		}
	}
	return f;
}

static void on_select(struct mf_desfire_listener *l, const uint8_t *arg, struct ans *a)
{
	static const uint8_t picc[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	const uint8_t n = MIN(l->card->app_count, (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS);

	a->st = MF_DESFIRE_ST_APP_NOT_FOUND;
	if (memcmp(arg, picc, MF_DESFIRE_APP_ID_SIZE) == 0) {
		l->selected_app = (int8_t)APP_PICC;
		a->st = MF_DESFIRE_ST_OK;
	}
	for (uint8_t i = 0U; (i < n) && (a->st != MF_DESFIRE_ST_OK); i++) {
		if (memcmp(arg, l->card->app[i].id, MF_DESFIRE_APP_ID_SIZE) == 0) {
			l->selected_app = (int8_t)i;
			a->st = MF_DESFIRE_ST_OK;
		}
	}
	if (a->st == MF_DESFIRE_ST_OK) {
		secure_reset(l); /* SELECT invalidates the authentication */
	}
}

/* Serve read data in the file's setting: an EV2 MACed/Full file is protected,
 * everything else follows the EV1/plain path.
 */
static void file_stream(struct mf_desfire_listener *l, struct ans *a, uint8_t cmd, uint8_t comm,
			const uint8_t *data, uint16_t n)
{
	if (l->ev2.valid && (comm != 0U)) {
		ev2_secure_add(l, a, comm, data, n);
	} else {
		ev1_stream(l, a, cmd, comm, data, n);
	}
}

/* READ_DATA: file, offset 3, length 3 (0: to the end). */
static void on_read_data(struct mf_desfire_listener *l, const struct mf_desfire_file *f,
			 const uint8_t *arg, struct ans *a, uint8_t comm)
{
	const uint32_t off = le3(&arg[1]);
	uint32_t len = le3(&arg[1U + LE3]);

	if ((f->type != MF_DESFIRE_FILE_STANDARD) && (f->type != MF_DESFIRE_FILE_BACKUP)) {
		a->st = MF_DESFIRE_ST_PARAMETER;
	} else if (off > f->data_len) {
		a->st = MF_DESFIRE_ST_BOUNDARY;
	} else {
		len = (len == 0U) ? ((uint32_t)f->data_len - off) : len;
		if ((off + len) > f->data_len) {
			a->st = MF_DESFIRE_ST_BOUNDARY;
		} else {
			file_stream(l, a, MF_DESFIRE_CMD_READ_DATA, comm, &f->data[off],
				    (uint16_t)len);
		}
	}
}

/* READ_RECORDS: file, offset 3 (records back from the newest), count 3 (0:
 * all from there); the records go oldest first. */
static void on_read_records(struct mf_desfire_listener *l, const struct mf_desfire_file *f,
			    const uint8_t *arg, struct ans *a, uint8_t comm)
{
	const uint32_t off = le3(&arg[1]);
	uint32_t cnt = le3(&arg[1U + LE3]);
	const uint32_t size = f->rec_size;
	const uint32_t nrec = (size != 0U) ? ((uint32_t)f->data_len / size) : 0U;

	if ((f->type != MF_DESFIRE_FILE_LINEAR_REC) && (f->type != MF_DESFIRE_FILE_CYCLIC_REC)) {
		a->st = MF_DESFIRE_ST_PARAMETER;
	} else if (off >= nrec) {
		a->st = MF_DESFIRE_ST_BOUNDARY;
	} else {
		cnt = (cnt == 0U) ? (nrec - off) : cnt;
		if ((off + cnt) > nrec) {
			a->st = MF_DESFIRE_ST_BOUNDARY;
		} else {
			const uint32_t first = nrec - off - cnt;

			file_stream(l, a, MF_DESFIRE_CMD_READ_RECORDS, comm, &f->data[first * size],
				    (uint16_t)(cnt * size));
		}
	}
}

static void on_value(struct mf_desfire_listener *l, const struct mf_desfire_file *f, struct ans *a,
		     uint8_t comm)
{
	if (f->type != MF_DESFIRE_FILE_VALUE) {
		a->st = MF_DESFIRE_ST_PARAMETER;
	} else if (f->data_len != VALUE_SIZE) {
		a->st = MF_DESFIRE_ST_BOUNDARY; /* the value was not read */
	} else {
		file_stream(l, a, MF_DESFIRE_CMD_GET_VALUE, comm, f->data, VALUE_SIZE);
	}
}

/* The file commands: GET_FILE_SETTINGS, READ_DATA, WRITE_DATA, GET_VALUE,
 * READ_RECORDS.
 */
static void on_file(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *arg, size_t n,
		    struct ans *a)
{
	struct mf_desfire_file *f = (n >= 1U) ? find_file(l, arg[0]) : NULL;
	uint8_t settings[MF_DESFIRE_SETTINGS_MAX];
	const uint8_t comm = (f != NULL) ? ev1_file_comm(f) : 0U;

	if (n < 1U) {
		a->st = MF_DESFIRE_ST_LENGTH;
	} else if (f == NULL) {
		a->st = MF_DESFIRE_ST_FILE_NOT_FOUND;
	} else if (cmd == MF_DESFIRE_CMD_GET_FILE_SETTINGS) {
		if (n != 1U) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		put(a, settings, (uint16_t)mf_desfire_settings_encode(f, settings));
		a->st = MF_DESFIRE_ST_OK;
		ev1_single(l, a, 0U);
	} else if (cmd == MF_DESFIRE_CMD_WRITE_DATA) {
		if (n < WRITE_HDR_LEN) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		on_write_data(l, f, arg, n, a);
	} else if (!mf_desfire_file_readable(f) && !l->ev1.valid && !l->ev2.valid) {
		a->st = MF_DESFIRE_ST_PERMISSION;
	} else if ((cmd == MF_DESFIRE_CMD_READ_DATA) ||
		   (cmd == MF_DESFIRE_CMD_READ_RECORDS)) {
		const size_t base = (size_t)WRITE_HDR_LEN;
		const size_t need = (l->ev2.valid && (comm != 0U))
					    ? (base + (size_t)EV2_MAC_LEN)
					    : base;

		if (n != need) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		if (l->ev2.valid && (comm != 0U)) {
			a->st = ev2_read_check(l, cmd, arg, n, WRITE_HDR_LEN);
			if (a->st != MF_DESFIRE_ST_OK) {
				return;
			}
		}
		if (cmd == MF_DESFIRE_CMD_READ_DATA) {
			on_read_data(l, f, arg, a, comm);
		} else {
			on_read_records(l, f, arg, a, comm);
		}
	} else if (cmd == MF_DESFIRE_CMD_GET_VALUE) {
		const size_t base = (size_t)1U;
		const size_t need = (l->ev2.valid && (comm != 0U))
					    ? (base + (size_t)EV2_MAC_LEN)
					    : base;

		if (n != need) {
			a->st = MF_DESFIRE_ST_LENGTH;
			return;
		}
		if (l->ev2.valid && (comm != 0U)) {
			a->st = ev2_read_check(l, cmd, arg, n, 1U);
			if (a->st != MF_DESFIRE_ST_OK) {
				return;
			}
		}
		on_value(l, f, a, comm);
	} else {
		a->st = MF_DESFIRE_ST_ILLEGAL_CMD;
	}
}

/* Directory and key commands. */
static void on_info(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *arg, size_t n,
		    struct ans *a)
{
	const struct mf_desfire_data *c = l->card;
	const struct mf_desfire_app *app = sel_app(l);
	const uint8_t *versions = NULL;
	const struct mf_desfire_key_settings *ks = sel_ks(l, &versions);
	uint8_t b[LE3];

	a->st = MF_DESFIRE_ST_LENGTH;
	if ((cmd == MF_DESFIRE_CMD_GET_KEY_VERSION) ? (n != 1U) : (n != 0U)) {
		return;
	}
	if (cmd == MF_DESFIRE_CMD_GET_FREE_MEMORY) {
		a->st = c->has_free_memory ? MF_DESFIRE_ST_OK : MF_DESFIRE_ST_ILLEGAL_CMD;
		if (c->has_free_memory) {
			b[0] = (uint8_t)(c->free_memory & 0xFFU);
			b[1] = (uint8_t)((c->free_memory >> 8) & 0xFFU);
			b[2] = (uint8_t)((c->free_memory >> 16) & 0xFFU);
			put(a, b, LE3);
			ev1_single(l, a, 0U);
		}
	} else if (cmd == MF_DESFIRE_CMD_GET_KEY_SETTINGS) {
		mf_desfire_ks_encode(ks, b);
		put(a, b, 2U);
		a->st = MF_DESFIRE_ST_OK;
		ev1_single(l, a, 0U);
	} else if (cmd == MF_DESFIRE_CMD_GET_KEY_VERSION) {
		const uint8_t keys = MIN(ks->max_keys, (uint8_t)MF_DESFIRE_MAX_KEYS);

		a->st = (arg[0] < keys) ? MF_DESFIRE_ST_OK : MF_DESFIRE_ST_NO_SUCH_KEY;
		if (arg[0] < keys) {
			put(a, &versions[arg[0]], 1U);
			ev1_single(l, a, 0U);
		}
	} else if (cmd == MF_DESFIRE_CMD_GET_APP_IDS) {
		if (app != NULL) {
			a->st = MF_DESFIRE_ST_ILLEGAL_CMD; /* a PICC-level command */
		} else if (!c->master.free_directory_list) {
			a->st = MF_DESFIRE_ST_AUTH;
		} else {
			ev1_stream(l, a, cmd, 0U, &c->app_ids[0][0],
				   (uint16_t)((uint16_t)MIN(c->app_count,
							    (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS) *
					      MF_DESFIRE_APP_ID_SIZE));
		}
	} else { /* GET_FILE_IDS */
		if (app == NULL) {
			a->st = MF_DESFIRE_ST_ILLEGAL_CMD; /* an application-level command */
		} else if (!app->ks.free_directory_list) {
			a->st = MF_DESFIRE_ST_AUTH;
		} else {
			for (uint8_t i = 0U;
			     i < MIN(app->file_count, (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES); i++) {
				put(a, &app->file[i].id, 1U);
			}
			a->st = MF_DESFIRE_ST_OK;
			ev1_single(l, a, 0U);
		}
	}
}

static void on_native(struct mf_desfire_listener *l, uint8_t cmd, const uint8_t *arg, size_t n,
		      struct ans *a)
{
	if (cmd == MF_DESFIRE_CMD_ADDITIONAL_FRAME) {
		if ((l->ev2_step == 1U) || (l->ev2_step == 2U)) {
			ev2_auth_part2(l, arg, n, a);
		} else if (l->auth_step == 1U) {
			ev1_auth_part2(l, arg, n, a);
		} else if (l->pending_cmd == MF_DESFIRE_CMD_GET_VERSION) {
			version_frame(l, a, l->pending_frame);
		} else if (l->pending_cmd != 0U) {
			stream_next(l, a);
		} else {
			a->st = MF_DESFIRE_ST_ILLEGAL_CMD;
		}
		return;
	}
	if ((cmd == CMD_AUTH_EV2_FIRST) || (cmd == CMD_AUTH_EV2_NONFIRST)) {
		ev2_auth(l, cmd, arg, n, a);
		return;
	}
	if ((cmd == CMD_AUTH_EV1_2K3DES) || (cmd == CMD_AUTH_EV1_3K3DES)) {
		ev1_auth(l, cmd, arg, n, a);
		return;
	}
	if (l->ev1.valid) {
		const int r = mf_desfire_ev1_cmd_update(&l->ev1, cmd, arg, n);

		if (r != 0) {
			a->st = MF_DESFIRE_ST_ILLEGAL_CMD;
			return;
		}
	}
	l->pending_cmd = 0U; /* a new command drops a pending reply */
	switch (cmd) {
	case MF_DESFIRE_CMD_GET_VERSION:
		if (n == 0U) {
			version_frame(l, a, 0U);
		} else {
			a->st = MF_DESFIRE_ST_LENGTH;
		}
		break;
	case MF_DESFIRE_CMD_SELECT_APP:
		if (n == MF_DESFIRE_APP_ID_SIZE) {
			on_select(l, arg, a);
		} else {
			a->st = MF_DESFIRE_ST_LENGTH;
		}
		break;
	case MF_DESFIRE_CMD_GET_FREE_MEMORY:
	case MF_DESFIRE_CMD_GET_KEY_SETTINGS:
	case MF_DESFIRE_CMD_GET_KEY_VERSION:
	case MF_DESFIRE_CMD_GET_APP_IDS:
	case MF_DESFIRE_CMD_GET_FILE_IDS:
		on_info(l, cmd, arg, n, a);
		break;
	case MF_DESFIRE_CMD_GET_FILE_SETTINGS:
	case MF_DESFIRE_CMD_READ_DATA:
	case MF_DESFIRE_CMD_WRITE_DATA:
	case MF_DESFIRE_CMD_GET_VALUE:
	case MF_DESFIRE_CMD_READ_RECORDS:
		on_file(l, cmd, arg, n, a);
		break;
	case MF_DESFIRE_CMD_COMMIT:
		/* This model applies a write at once, so a commit has nothing to
		 * apply; it still refreshes the transaction and restarts the
		 * command counter, as an EV2 card does.
		 */
		if (n != 0U) {
			a->st = MF_DESFIRE_ST_LENGTH;
		} else if (!l->ev2.valid) {
			a->st = MF_DESFIRE_ST_PERMISSION;
		} else {
			l->ev2_ctr = 0U;
			l->ev2_no_count = true;
			a->st = MF_DESFIRE_ST_OK;
		}
		break;
	default:
		if (in_list(cmd, cmd_auth, sizeof(cmd_auth))) {
			a->st = MF_DESFIRE_ST_AUTH; /* EV1 AES is not emulated */
		} else if (in_list(cmd, cmd_write, sizeof(cmd_write))) {
			a->st = MF_DESFIRE_ST_PERMISSION;
		} else {
			a->st = MF_DESFIRE_ST_ILLEGAL_CMD;
		}
		break;
	}
}

/* An ISO/IEC 7816-4 command (CLA 00): the R-APDU in rsp. */
static void on_iso(struct mf_desfire_listener *l, const uint8_t *c, size_t n)
{
	struct mimc_apdu ap;
	uint16_t sw = MIMC_SW_INS_NOT_SUPPORTED;

	l->pending_cmd = 0U;
	if (mimc_apdu_parse(c, n, &ap) != 0) {
		sw = MIMC_SW_WRONG_LENGTH;
	} else if (ap.ins == INS_SELECT) {
		/* ISO/IEC 7816-4: a DF name the card does not hold is 6A 82. The
		 * model keeps no ISO DF names (as the Flipper Zero firmware's), so every SELECT, by
		 * name (the NDEF application v1/v2 included) or otherwise, is
		 * refused: an emulated DESFire never claims a Type 4 application
		 * it does not have.
		 */
		sw = MIMC_SW_FILE_NOT_FOUND;
	} else {
		/* 6D 00 */
	}
	(void)mimc_apdu_rsp(&l->rsp, NULL, 0U, sw);
}

/* Common end of one native answer: any error ends both secure sessions, and
 * a 00 answer advances the EV2 command counter once (never the challenge
 * reply, and never twice for a chained reply).
 */
static void settle(struct mf_desfire_listener *l, uint8_t st)
{
	if ((l->ev1.valid || l->ev2.valid || (l->ev2_step != 0U)) &&
	    (st != MF_DESFIRE_ST_OK) && (st != MF_DESFIRE_ST_MORE)) {
		secure_reset(l);
	} else if (l->ev2.valid && (st == MF_DESFIRE_ST_OK)) {
		if (l->ev2_no_count) {
			l->ev2_no_count = false;
		} else {
			l->ev2_ctr = (uint16_t)(l->ev2_ctr + 1U);
		}
	} else {
		/* nothing to settle */
	}
}

/* Build the answer to @p capdu into l->rsp. */
static void answer(struct mf_desfire_listener *l, const struct mimc_buf *capdu)
{
	const uint8_t *c = mimc_buf_cdata(capdu);
	const size_t n = mimc_buf_size_bytes(capdu);
	struct mimc_apdu ap;
	struct ans a = {.len = 0U, .st = MF_DESFIRE_ST_OK};

	mimc_buf_reset(&l->rsp);
	if ((n == 0U) || ((mimc_buf_size_bits(capdu) % 8U) != 0U)) {
		(void)mimc_apdu_rsp(&l->rsp, NULL, 0U, MIMC_SW_WRONG_LENGTH);
	} else if (c[0] == CLA_ISO) {
		on_iso(l, c, n);
	} else if (c[0] == MF_DESFIRE_CLA_WRAP) {
		a.out = l->rsp_data;
		a.room = (uint16_t)((uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX - SW_LEN);
		if ((mimc_apdu_parse(c, n, &ap) != 0) || ap.extended || (ap.p1 != 0U) ||
		    (ap.p2 != 0U)) {
			a.st = MF_DESFIRE_ST_LENGTH;
		} else {
			on_native(l, ap.ins, ap.data, ap.lc, &a);
		}
		settle(l, a.st);
		l->rsp_data[a.len] = MF_DESFIRE_SW1;
		l->rsp_data[a.len + 1U] = a.st;
		(void)mimc_buf_set_size_bits(&l->rsp, (uint16_t)((a.len + SW_LEN) * 8U));
	} else {
		a.out = &l->rsp_data[1];
		a.room = (uint16_t)((uint16_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX - 1U);
		on_native(l, c[0], &c[1], n - 1U, &a);
		settle(l, a.st);
		l->rsp_data[0] = a.st;
		(void)mimc_buf_set_size_bits(&l->rsp, (uint16_t)((a.len + 1U) * 8U));
	}
}

int mf_desfire_listener_begin_auth(struct mf_desfire_listener *l,
				   struct mf_desfire_data *card,
				   const struct mimc_desfire_key *keys, uint8_t key_count,
				   uint8_t level, struct mimc_emul_params *params_out)
{
	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));
	__ASSERT_NO_MSG((keys != NULL) || (key_count == 0U));

	mimc_wipe(l, sizeof(*l));
	l->card = card;
	l->keys = keys;
	l->key_count = key_count;
	session_reset(l);
	bind(l);
	return iso14443_4a_listener_begin(&l->iso, &card->iso14443_4a, level, params_out);
}

int mf_desfire_listener_begin(struct mf_desfire_listener *l, struct mf_desfire_data *card,
			      uint8_t level, struct mimc_emul_params *params_out)
{
	return mf_desfire_listener_begin_auth(l, card, NULL, 0U, level, params_out);
}

enum mimc_step mf_desfire_listener_step(struct mf_desfire_listener *l,
					  const struct mimc_emul_event *ev)
{
	const struct mimc_buf *capdu = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	int r;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL));

	bind(l);
	r = iso14443_4a_listener_rx(&l->iso, ev, &capdu, &cmd);
	if ((ev->type == MIMC_EMUL_EV_ACTIVATED) || ((r == 0) && (cmd == MIMC_STEP_SLEEP))) {
		session_reset(l); /* a new selection starts at the PICC level */
	}
	if (r == 1) {
		answer(l, capdu);
		cmd = (iso14443_4a_listener_send(&l->iso, &l->rsp) == 0) ? MIMC_STEP_CONTINUE
									   : MIMC_STEP_RESET;
	}
	return cmd;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int mf_desfire_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				   struct mimc_emul_params *params)
{
	return mf_desfire_listener_begin(ctx, &dev->data.mf_desfire, level, params);
}

static enum mimc_step mf_desfire_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return mf_desfire_listener_step(ctx, ev);
}

static bool mf_desfire_listen_dirty(const void *ctx)
{
	const struct mf_desfire_listener *l = ctx;

	return l->dirty;
}

const struct mimc_protocol_listen_ops mf_desfire_listen_ops = {
	.begin = mf_desfire_listen_begin,
	.step = mf_desfire_listen_step,
	.dirty = mf_desfire_listen_dirty,
};
