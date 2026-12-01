/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE DESFire read on a zephyr-nfc-stack ISO-DEP target (mf_desfire_nfcs.h): the
 * commands, key rules and partial-card rules of the reader, run straight through on one
 * target over mimc_nfcs_native(). One authentication attempt per level (the PICC, each application), with the one saved row
 * for that level and key number, never a list (AUTHLIM); an AES row is used for key 0 only
 * (EV2), a 2K3DES/3K3DES row for any key (EV1).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_device.h>
#include <mimc/protocols/mf_desfire.h>

#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "util/mimc_ev2.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "protocols/mf_desfire/mf_desfire_nfcs.h"
#include "protocols/mf_desfire/mf_desfire_nfcs_i.h"

#define LE3          3U
#define VALUE_SIZE   4U
#define SW_LEN       2U
#define FILE_IDS_MAX 32U
#define APP_IDS_ALL  255U
#define BYTE_MAX     255U
#define AUTH_REPLY   (2U * MIMC_EV2_RND_LEN) /* TI || rol1(RndA) || caps */
#define KEY_NO_MAX   13U
#define ACCESS_FREE  0x0EU

#define COMM_MASK  0x03U
#define COMM_MAC   1U
#define COMM_FULL  3U
#define COMM_PLAIN 0U

/* Secure messaging after authentication: one native frame of at most
 * MF_DESFIRE_FRAME_DATA_MAX bytes (data plus its 8-byte MAC).
 */
#define SEC_MAC_LEN       MIMC_EV2_MAC_TRUNC_LEN
#define SEC_DATA_MAX      ((uint32_t)MF_DESFIRE_FRAME_DATA_MAX - SEC_MAC_LEN) /* 51 B */
#define EV1_DATA_MAX      ((uint32_t)MF_DESFIRE_FRAME_DATA_MAX - 8U) /* 51 B after the MAC */
#define SEC_CIPHER_MAX    48U
#define SEC_HDR_MAX       (1U + (2U * LE3))
#define SEC_ARGS_MAX      (SEC_HDR_MAX + SEC_DATA_MAX + SEC_MAC_LEN)
#define SEC_APDU_OVERHEAD (4U + 1U + SEC_HDR_MAX + SEC_MAC_LEN + 1U)
#define EV1_APDU_OVERHEAD 10U


/* mimc_nfcs_native(), an answer that is not a native one being a protocol error here. */
static int df_nfcs_native(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args,
		       size_t len, uint8_t *dst, size_t cap, size_t *total, uint8_t *status,
		       bool one)
{
	const int ret = mimc_nfcs_native(io, cmd, args, len, dst, cap, total, status, one);

	return (ret == -ENOMSG) ? -EBADMSG : ret;
}

bool df_session_valid(const struct mf_desfire_nfcs *n)
{
	return n->session.valid || n->ev1.valid;
}

void df_session_wipe(struct mf_desfire_nfcs *n)
{
	mimc_ev2_session_wipe(&n->session);
	mf_desfire_ev1_wipe(&n->ev1);
	mimc_wipe(n->rnd_a, sizeof(n->rnd_a));
	mimc_wipe(n->rnd_b, sizeof(n->rnd_b));
	n->cmd_ctr = 0U;
}

/* Largest APDU of the link in either direction. */
uint32_t df_apdu_max(const struct mimc_nfcs_io *io)
{
	return (uint32_t)MIN(io->max_xfer, (size_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX);
}

/* One native command with all its 91 AF frames into @p dst. An EV1 session chains the
 * command into its IV and checks the CMAC of the plain reply; a non-OK answer ends the
 * session, as on the card.
 */
int df_native(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
	      const uint8_t *args, size_t len, uint8_t *dst, size_t cap, uint32_t *total,
	      uint8_t *status)
{
	const bool ev1_mac = n->ev1.valid && (n->ev1.type == MF_DESFIRE_KEY_EV1_3K3DES);
	size_t got = 0U;
	int ret = 0;

	*total = 0U;
	if (n->ev1.valid) {
		if (mf_desfire_ev1_cmd_update(&n->ev1, cmd, args, len) != 0) {
			return -EBADMSG;
		}
	}
	ret = df_nfcs_native(io, cmd, args, len, ev1_mac ? n->buf : dst,
			       ev1_mac ? sizeof(n->buf) : cap, &got, status, false);
	if (ret != 0) {
		return ret;
	}
	*total = (uint32_t)got;
	if (ev1_mac && (*status == MF_DESFIRE_ST_OK)) {
		size_t plain = 0U;

		if (got > sizeof(n->buf)) {
			ret = -EBADMSG;
		} else {
			ret = mf_desfire_ev1_rsp_open(&n->ev1, COMM_PLAIN, n->buf, got, *status, dst,
						      cap, &plain);
		}
		if (ret != 0) {
			df_session_wipe(n);
			return -EBADMSG;
		}
		*total = (uint32_t)plain;
	}
	if (df_session_valid(n)) {
		if (*status == MF_DESFIRE_ST_OK) {
			n->cmd_ctr = n->session.valid ? (uint16_t)(n->cmd_ctr + 1U) : n->cmd_ctr;
		} else {
			df_session_wipe(n);
		}
	}
	return 0;
}

/* One frame, no continuation: an authentication step or a secure command. */
int df_once(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args, size_t len,
	    uint8_t *dst, size_t cap, uint32_t *total, uint8_t *status)
{
	size_t got = 0U;
	const int ret = df_nfcs_native(io, cmd, args, len, dst, cap, &got, status, true);

	*total = (uint32_t)got;
	return ret;
}

/* ---- authentication ---- */

const struct mimc_desfire_key *df_key_for(const struct mf_desfire_nfcs *n,
					  const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no,
					  bool aes_any, bool *ev1, uint8_t *row)
{
	return df_key_in(n->keys, n->key_count, aid, key_no, aes_any, ev1, row);
}

const struct mimc_desfire_key *df_key_in(const struct mimc_desfire_key *keys, uint8_t key_count,
					 const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no,
					 bool aes_any, bool *ev1, uint8_t *row)
{
	*ev1 = false;
	for (uint8_t i = 0U; i < key_count; i++) {
		const struct mimc_desfire_key *k = &keys[i];

		*row = i;
		if ((k->key_no != key_no) || (memcmp(k->aid, aid, MF_DESFIRE_APP_ID_SIZE) != 0)) {
			continue;
		}
		if ((k->type == MIMC_DESFIRE_KEY_TYPE_AES) && (k->len == MIMC_EV2_KEY_LEN) &&
		    (aes_any || (key_no == 0U))) {
			return k;
		}
		if (mf_desfire_ev1_key_ok(k)) {
			*ev1 = true;
			return k;
		}
	}
	return NULL;
}

/* RndA from the cryptographic random source. @return 0, or -ENODATA when it fails */
static int df_draw_rnd_a(struct mf_desfire_nfcs *n)
{
	if (n->rnd_a_fill != NULL) {
		n->rnd_a_fill(n->rnd_a);
		return 0;
	}
	return (sys_csrand_get(n->rnd_a, sizeof(n->rnd_a)) == 0) ? 0 : -ENODATA;
}

/* A refused or failed handshake: no session; 91 AD ends authentication for the read. */
static int df_auth_abort(struct mf_desfire_nfcs *n, uint8_t status)
{
	df_session_wipe(n);
	if (status == MF_DESFIRE_ST_AUTH_DELAY) {
		n->auth_off = true;
	}
	return 0;
}

/* EV1 (0x0A 2K3DES, 0x1A 3K3DES): E(RndB) in, E(RndA || rol1(RndB)) out, E(rol1(RndA))
 * back. @return 0 (session or not), or the exchange's error
 */
static __noinline int df_auth_ev1(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			       const struct mimc_desfire_key *k, uint8_t key_no)
{
	uint8_t plain[2U * MF_DESFIRE_EV1_RND_MAX];
	uint8_t enc[2U * MF_DESFIRE_EV1_RND_MAX];
	uint8_t rot[MF_DESFIRE_EV1_RND_MAX];
	const uint8_t arg[1] = {key_no};
	uint32_t total = 0U;
	uint8_t status = 0U;
	size_t rl;
	int ret;

	if (mf_desfire_ev1_auth_begin(&n->ev1, k) != 0) {
		return df_auth_abort(n, 0U);
	}
	rl = mf_desfire_ev1_rnd_len(n->ev1.type);
	ret = df_once(io, mf_desfire_ev1_auth_cmd(n->ev1.type), arg, sizeof(arg), enc, rl, &total,
		   &status);
	if ((ret != 0) || (status != MF_DESFIRE_ST_MORE) || (total != rl)) {
		mimc_wipe(enc, sizeof(enc));
		return (ret != 0) ? (df_session_wipe(n), ret) : df_auth_abort(n, status);
	}
	ret = mf_desfire_ev1_auth_decrypt(&n->ev1, enc, n->rnd_b, rl);
	if (ret == 0) {
		(void)memcpy(plain, n->rnd_a, rl);
		for (size_t i = 0U; i < (rl - 1U); i++) {
			plain[rl + i] = n->rnd_b[i + 1U];
		}
		plain[(2U * rl) - 1U] = n->rnd_b[0];
		ret = mf_desfire_ev1_auth_encrypt(&n->ev1, plain, enc, 2U * rl);
	}
	mimc_wipe(plain, sizeof(plain));
	if (ret != 0) {
		mimc_wipe(enc, sizeof(enc));
		return df_auth_abort(n, 0U);
	}
	ret = df_once(io, MF_DESFIRE_CMD_ADDITIONAL_FRAME, enc, 2U * rl, n->buf, rl, &total, &status);
	mimc_wipe(enc, sizeof(enc));
	if ((ret != 0) || (status != MF_DESFIRE_ST_OK) || (total != rl)) {
		mimc_wipe(n->buf, rl);
		return (ret != 0) ? (df_session_wipe(n), ret) : df_auth_abort(n, status);
	}
	ret = mf_desfire_ev1_auth_decrypt(&n->ev1, n->buf, plain, rl);
	mimc_wipe(n->buf, rl);
	for (size_t i = 0U; i < (rl - 1U); i++) {
		rot[i] = n->rnd_a[i + 1U];
	}
	rot[rl - 1U] = n->rnd_a[0];
	if ((ret == 0) && mimc_mem_equal_ct(plain, rot, rl)) {
		ret = mf_desfire_ev1_session_start(&n->ev1, n->rnd_a, n->rnd_b);
	} else {
		ret = -EACCES;
	}
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rot, sizeof(rot));
	if (ret != 0) {
		return df_auth_abort(n, 0U);
	}
	mimc_wipe(n->rnd_a, sizeof(n->rnd_a));
	mimc_wipe(n->rnd_b, sizeof(n->rnd_b));
	return 0;
}

/* EV2 AuthenticateEV2First with an AES key (AN12196 section 3.3). @return as df_auth_ev1() */
static __noinline int df_auth_ev2(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			       const struct mimc_desfire_key *k, uint8_t key_no)
{
	const uint8_t args[2] = {key_no, 0x00U};
	uint8_t plain[AUTH_REPLY];
	uint8_t enc[AUTH_REPLY];
	uint8_t rot[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	uint32_t total = 0U;
	uint8_t status = 0U;
	int ret = df_once(io, MF_DESFIRE_CMD_AUTH_EV2_FIRST, args, sizeof(args), enc,
		       MIMC_EV2_RND_LEN, &total, &status);

	if ((ret != 0) || (status != MF_DESFIRE_ST_MORE) || (total != MIMC_EV2_RND_LEN)) {
		mimc_wipe(enc, sizeof(enc));
		return (ret != 0) ? (df_session_wipe(n), ret) : df_auth_abort(n, status);
	}
	mimc_aes128_init(&n->session.k_enc, k->key);
	ret = mimc_aes128_cbc_decrypt(&n->session.k_enc, iv, enc, n->rnd_b, sizeof(n->rnd_b));
	if (ret == 0) {
		(void)memcpy(plain, n->rnd_a, MIMC_EV2_RND_LEN);
		for (size_t i = 0U; i < (MIMC_EV2_RND_LEN - 1U); i++) {
			plain[MIMC_EV2_RND_LEN + i] = n->rnd_b[i + 1U];
		}
		plain[sizeof(plain) - 1U] = n->rnd_b[0];
		(void)memset(iv, 0, sizeof(iv));
		ret = mimc_aes128_cbc_encrypt(&n->session.k_enc, iv, plain, enc, sizeof(enc));
	}
	mimc_wipe(plain, sizeof(plain));
	if (ret != 0) {
		mimc_wipe(enc, sizeof(enc));
		return df_auth_abort(n, 0U);
	}
	ret = df_once(io, MF_DESFIRE_CMD_ADDITIONAL_FRAME, enc, sizeof(enc), n->buf, AUTH_REPLY,
		   &total, &status);
	mimc_wipe(enc, sizeof(enc));
	if ((ret != 0) || (status != MF_DESFIRE_ST_OK) || (total != AUTH_REPLY)) {
		mimc_wipe(n->buf, AUTH_REPLY);
		return (ret != 0) ? (df_session_wipe(n), ret) : df_auth_abort(n, status);
	}
	(void)memset(iv, 0, sizeof(iv));
	ret = mimc_aes128_cbc_decrypt(&n->session.k_enc, iv, n->buf, plain, sizeof(plain));
	mimc_wipe(n->buf, AUTH_REPLY);
	for (size_t i = 0U; i < (MIMC_EV2_RND_LEN - 1U); i++) {
		rot[i] = n->rnd_a[i + 1U];
	}
	rot[MIMC_EV2_RND_LEN - 1U] = n->rnd_a[0];
	if ((ret == 0) && mimc_mem_equal_ct(&plain[MIMC_EV2_TI_LEN], rot, sizeof(rot))) {
		ret = mimc_ev2_keys_derive(&n->session, k->key, n->rnd_a, n->rnd_b);
		if (ret == 0) {
			mimc_ev2_session_set_ti(&n->session, plain);
		}
	} else {
		ret = -EACCES;
	}
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rot, sizeof(rot));
	if (ret != 0) {
		return df_auth_abort(n, 0U);
	}
	n->cmd_ctr = 0U;
	mimc_wipe(n->rnd_a, sizeof(n->rnd_a));
	mimc_wipe(n->rnd_b, sizeof(n->rnd_b));
	return 0;
}

/* One attempt at @p key_no of the level @p aid with its saved row, when the read may still
 * authenticate and no session is open. @p tried is the level's one-attempt flag.
 * @return 1 a session is open; 0 none (keyless from here); the exchange's error
 */
int df_open(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
	    const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no, bool aes_any, bool *tried)
{
	const struct mimc_desfire_key *k;
	bool ev1 = false;
	uint8_t row = 0U;
	int ret;

	if (n->auth_off || df_session_valid(n) || *tried) {
		return 0;
	}
	k = df_key_for(n, aid, key_no, aes_any, &ev1, &row);
	if (k == NULL) {
		return 0;
	}
	*tried = true;
	if (df_draw_rnd_a(n) != 0) {
		df_session_wipe(n);
		return 0; /* no nonce: no handshake, the read goes on without a key */
	}
	ret = ev1 ? df_auth_ev1(io, n, k, key_no) : df_auth_ev2(io, n, k, key_no);
	if ((ret == 0) && df_session_valid(n)) {
		n->key_no = key_no;
		ret = 1;
	} else if (ret == 0) {
		n->refused |= (uint32_t)1U << row; /* the card did not take it: not sent again */
	} else {
		/* a transport error: the attempt did not finish, the row may be tried again */
	}
	return ret;
}

/* The read's attempt: an AES row opens key 0 only (EV2), an EV1 row any key. */
static int df_authenticate(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			   const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], uint8_t key_no, bool *tried)
{
	return df_open(io, n, aid, key_no, false, tried);
}

/* ---- secure messaging ---- */

void df_put_le3(uint8_t *b, uint32_t v)
{
	b[0] = (uint8_t)(v & 0xFFU);
	b[1] = (uint8_t)((v >> 8) & 0xFFU);
	b[2] = (uint8_t)((v >> 16) & 0xFFU);
}

/* Largest plaintext one secure reply may carry. */
uint32_t df_secure_cap(const struct mimc_nfcs_io *io, const struct mf_desfire_nfcs *n,
		       bool encrypted)
{
	const uint32_t apdu = df_apdu_max(io);
	uint32_t cap;

	if (n->ev1.valid) {
		const uint32_t room = (apdu > EV1_APDU_OVERHEAD) ? (apdu - EV1_APDU_OVERHEAD) : 0U;

		cap = MIN(room, EV1_DATA_MAX);
	} else {
		const uint32_t room = (apdu > SEC_APDU_OVERHEAD) ? (apdu - SEC_APDU_OVERHEAD) : 0U;
		const uint32_t data = MIN(room, SEC_DATA_MAX);

		if (!encrypted) {
			cap = data;
		} else if (data < MIMC_AES_BLOCK) {
			cap = 0U;
		} else {
			cap = ((MIN(data, (uint32_t)SEC_CIPHER_MAX) / MIMC_AES_BLOCK) *
			       MIMC_AES_BLOCK) -
			      1U;
		}
	}
	return cap;
}

/* EV1 secured read: the command chained into the IV, the reply opened with the file's
 * communication setting.
 */
static int df_ev1_read(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
		    uint8_t comm, const uint8_t *hdr, size_t hdr_len, uint8_t *dst, size_t cap,
		    size_t *got, uint8_t *status)
{
	uint32_t total = 0U;
	int ret;

	if (mf_desfire_ev1_cmd_update(&n->ev1, cmd, hdr, hdr_len) != 0) {
		return -EINVAL;
	}
	ret = df_once(io, cmd, hdr, hdr_len, n->buf, sizeof(n->buf), &total, status);
	if ((ret != 0) || (*status != MF_DESFIRE_ST_OK)) {
		df_session_wipe(n); /* an error response carries no MAC and ends EV1 */
		return ret;
	}
	ret = mf_desfire_ev1_rsp_open(&n->ev1, comm, n->buf, total, *status, dst, cap, got);
	if (ret != 0) {
		df_session_wipe(n);
		return -EBADMSG;
	}
	return 0;
}

/* One MACed or Full command after an EV2 authentication (a read, or a write with @p data):
 * the command MAC over cmd || ctr || TI || hdr || data (Full: the padded, enciphered data),
 * the reply MAC checked before any decryption. An EV1 session takes a read only (a write
 * builds its own bytes, mf_desfire_ev1_cmd_build()).
 * @return 0 (@p status and @p got set; a non-OK status ends the session); -ENOTSUP a reply
 *         in more frames; -EBADMSG a bad MAC, length or padding; the exchange's error
 */
__noinline int df_secure(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t cmd,
			 uint8_t comm, const uint8_t *hdr, size_t hdr_len, const uint8_t *data,
			 size_t data_len, uint8_t *dst, size_t cap, size_t *got, uint8_t *status)
{
	uint8_t args[SEC_ARGS_MAX];
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t iv[MIMC_EV2_IV_LEN];
	const uint16_t ctr = n->cmd_ctr;
	const bool encrypted = (comm & COMM_MASK) == COMM_FULL;
	uint32_t total = 0U;
	size_t ct_len = data_len;
	size_t raw = 0U;
	int ret;

	*got = 0U;
	if (n->ev1.valid) {
		return df_ev1_read(io, n, cmd, comm, hdr, hdr_len, dst, cap, got, status);
	}
	if ((hdr_len > SEC_HDR_MAX) || ((data == NULL) && (data_len > 0U)) ||
	    (data_len > (encrypted ? (SEC_CIPHER_MAX - 1U) : SEC_DATA_MAX))) {
		return -EINVAL;
	}
	if (hdr_len > 0U) {
		(void)memcpy(args, hdr, hdr_len);
	}
	if (encrypted && (data_len > 0U)) {
		ret = mimc_ev2_pad(data, data_len, &args[hdr_len],
				   sizeof(args) - hdr_len - SEC_MAC_LEN, &ct_len);
		if (ret == 0) {
			ret = mimc_ev2_cmd_iv(&n->session, ctr, mac); /* scratch until the CMAC */
		}
		if (ret == 0) {
			ret = mimc_aes128_cbc_encrypt(&n->session.k_enc, mac, &args[hdr_len],
						      &args[hdr_len], ct_len);
		}
		if (ret != 0) {
			mimc_wipe(args, sizeof(args));
			mimc_wipe(mac, sizeof(mac));
			return -EINVAL;
		}
	} else if (data_len > 0U) {
		(void)memcpy(&args[hdr_len], data, data_len);
	} else {
		/* a read: no data */
	}
	ret = mimc_ev2_cmd_mac(&n->session, ctr, cmd, hdr, hdr_len, &args[hdr_len], ct_len, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, &args[hdr_len + ct_len]);
	}
	mimc_wipe(mac, sizeof(mac));
	if (ret != 0) {
		mimc_wipe(args, sizeof(args));
		return -EINVAL;
	}
	ret = df_once(io, cmd, args, hdr_len + ct_len + SEC_MAC_LEN, n->buf, sizeof(n->buf),
		      &total, status);
	mimc_wipe(args, sizeof(args));
	if (ret != 0) {
		return ret;
	}
	if (*status != MF_DESFIRE_ST_OK) {
		df_session_wipe(n);
		return (*status == MF_DESFIRE_ST_MORE) ? -ENOTSUP : 0;
	}
	if ((total < SEC_MAC_LEN) || (total > sizeof(n->buf))) {
		df_session_wipe(n);
		return -EBADMSG;
	}
	raw = total - SEC_MAC_LEN;
	if (encrypted && ((raw % MIMC_AES_BLOCK) != 0U)) {
		df_session_wipe(n);
		return -EBADMSG;
	}
	ret = mimc_ev2_rsp_mac(&n->session, ctr, *status, n->buf, raw, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, args);
		ret = mimc_ev2_mac_verify(&n->buf[raw], args, SEC_MAC_LEN);
	}
	mimc_wipe(mac, sizeof(mac));
	if (ret != 0) {
		df_session_wipe(n);
		return -EBADMSG;
	}
	n->cmd_ctr++;
	if (encrypted && (raw > 0U)) {
		ret = mimc_ev2_rsp_iv(&n->session, ctr, iv);
		if (ret == 0) {
			ret = mimc_aes128_cbc_decrypt(&n->session.k_enc, iv, n->buf, n->buf, raw);
		}
		mimc_wipe(iv, sizeof(iv));
		if (ret == 0) {
			ret = mimc_ev2_unpad(n->buf, raw, dst, cap, got);
		}
		if (ret != 0) {
			df_session_wipe(n);
			return -EBADMSG;
		}
	} else if (!encrypted) {
		if (raw > cap) {
			df_session_wipe(n);
			return -EBADMSG;
		}
		if (raw > 0U) {
			(void)memcpy(dst, n->buf, raw);
		}
		*got = raw;
	} else {
		/* a MAC and no data */
	}
	return 0;
}

/* ---- directories ---- */

uint8_t df_keys_of(const struct mf_desfire_key_settings *ks)
{
	return (uint8_t)MIN(ks->max_keys, (uint8_t)MF_DESFIRE_MAX_KEYS);
}

static void df_skip_files(struct mf_desfire_data *d, uint32_t k)
{
	const uint32_t s = (uint32_t)d->files_skipped + k;

	d->files_skipped = (uint8_t)MIN(s, (uint32_t)BYTE_MAX);
}

/* GET_KEY_SETTINGS. @return 0 read, 1 91 AE (needs a key), -EBADMSG, the exchange's error */
static int df_read_ks(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		   struct mf_desfire_key_settings *ks)
{
	uint8_t b[2];
	uint32_t total = 0U;
	uint8_t status = 0U;
	int ret = df_native(io, n, MF_DESFIRE_CMD_GET_KEY_SETTINGS, NULL, 0U, b, sizeof(b), &total,
			 &status);

	if (ret == 0) {
		if ((status == MF_DESFIRE_ST_OK) && (total == sizeof(b))) {
			mf_desfire_ks_decode(b, ks);
		} else if (status == MF_DESFIRE_ST_AUTH) {
			ret = 1;
		} else {
			ret = -EBADMSG;
		}
	}
	return ret;
}

/* The key settings of a level, with one authentication when the card asks for a key.
 * @return 0 read; 1 still refused (the caller drops the settings); else an error
 */
static int df_level_ks(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		    const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], struct mf_desfire_key_settings *ks,
		    bool *tried)
{
	int ret = df_read_ks(io, n, ks);

	if (ret == 1) {
		ret = df_authenticate(io, n, aid, 0U, tried);
		if (ret == 1) {
			ret = df_read_ks(io, n, ks);
		} else if (ret == 0) {
			ret = 1;
		} else {
			/* the exchange's error */
		}
	}
	return ret;
}

static int df_read_kvs(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n, uint8_t count,
		    uint8_t *v)
{
	int ret = 0;

	for (uint8_t i = 0U; (ret == 0) && (i < count); i++) {
		uint32_t total = 0U;
		uint8_t status = 0U;

		ret = df_native(io, n, MF_DESFIRE_CMD_GET_KEY_VERSION, &i, 1U, &v[i], 1U, &total,
			     &status);
		if ((ret == 0) && ((status != MF_DESFIRE_ST_OK) || (total != 1U))) {
			ret = -EBADMSG;
		}
	}
	return ret;
}

/* ---- files ---- */

/* Bytes a file holds: 0 nothing to read; UINT32_MAX too large to say. */
static uint32_t df_file_bytes(const struct mf_desfire_file *f)
{
	uint32_t b = 0U;

	if ((f->type == MF_DESFIRE_FILE_STANDARD) || (f->type == MF_DESFIRE_FILE_BACKUP)) {
		b = f->size;
	} else if (f->type == MF_DESFIRE_FILE_VALUE) {
		b = VALUE_SIZE;
	} else if ((f->type == MF_DESFIRE_FILE_LINEAR_REC) ||
		   (f->type == MF_DESFIRE_FILE_CYCLIC_REC)) {
		const uint64_t r = (uint64_t)f->rec_size * (uint64_t)f->rec_cur;

		b = (r > UINT32_MAX) ? UINT32_MAX : (uint32_t)r;
	} else {
		/* transaction MAC or unknown: no data */
	}
	return b;
}

static bool df_file_is_record(const struct mf_desfire_file *f)
{
	return (f->type == MF_DESFIRE_FILE_LINEAR_REC) || (f->type == MF_DESFIRE_FILE_CYCLIC_REC);
}

/* The key that may read the file: -1 when a set is free-read, else the first keyed read or
 * read/write key number (0..13).
 */
static int df_file_read_key_no(const struct mf_desfire_file *f)
{
	const uint8_t sets = MIN(f->access_rights_len, (uint8_t)MF_DESFIRE_ACCESS_RIGHTS_MAX);
	int key = -1;

	for (uint8_t i = 0U; i < sets; i++) {
		const uint16_t ar = f->access_rights[i];
		const uint8_t rd = (uint8_t)((ar >> 12U) & 0x0FU);
		const uint8_t rw = (uint8_t)((ar >> 4U) & 0x0FU);

		if ((rd == ACCESS_FREE) || (rw == ACCESS_FREE)) {
			return -1;
		}
		if (key < 0) {
			if (rd <= KEY_NO_MAX) {
				key = (int)rd;
			} else if (rw <= KEY_NO_MAX) {
				key = (int)rw;
			} else {
				/* no readable key in this set */
			}
		}
	}
	return key;
}

/* One read command of the file at @p off. @return 0 (@p got and @p status set) or an error */
static int df_read_chunk(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		      struct mf_desfire_file *f, uint32_t off, uint32_t size, bool secure,
		      uint32_t cap, uint32_t *want, uint32_t *got, uint8_t *status)
{
	uint8_t args[1U + LE3 + LE3];
	size_t argn = sizeof(args);
	uint8_t cmd = MF_DESFIRE_CMD_READ_DATA;
	int ret;

	args[0] = f->id;
	if (f->type == MF_DESFIRE_FILE_VALUE) {
		cmd = MF_DESFIRE_CMD_GET_VALUE;
		*want = VALUE_SIZE;
		argn = 1U;
	} else if ((f->type == MF_DESFIRE_FILE_STANDARD) || (f->type == MF_DESFIRE_FILE_BACKUP)) {
		*want = MIN(size - off, cap);
		df_put_le3(&args[1], off);
		df_put_le3(&args[1U + LE3], *want);
	} else {
		/* oldest first, as many whole records as one bound holds (at least one) */
		const uint32_t left = f->rec_cur - (off / f->rec_size);
		const uint32_t k = MIN(left, MAX(cap / f->rec_size, 1U));

		cmd = MF_DESFIRE_CMD_READ_RECORDS;
		*want = k * f->rec_size;
		df_put_le3(&args[1], left - k);
		df_put_le3(&args[1U + LE3], k);
	}
	if (secure) {
		size_t s = 0U;

		ret = df_secure(io, n, cmd, f->comm, args, argn, NULL, 0U, &f->data[off], *want, &s,
				status);
		*got = (uint32_t)s;
	} else {
		ret = df_native(io, n, cmd, args, argn, &f->data[off], *want, got, status);
	}
	return ret;
}

/* Read the data of file @p f of application @p aid. A file the saved keys cannot read is
 * skipped (counted in files_skipped). @return 0, -EBADMSG, or the exchange's error
 */
static int df_read_file(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		     struct mf_desfire_data *d, const uint8_t aid[MF_DESFIRE_APP_ID_SIZE],
		     struct mf_desfire_file *f, bool *tried)
{
	const uint32_t size = df_file_bytes(f);
	const bool readable = mf_desfire_file_readable(f);
	const int key = df_file_read_key_no(f);
	uint32_t off = 0U;
	bool secure;
	uint32_t cap;
	int ret = 0;

	f->data_len = 0U;
	if (size == 0U) {
		return 0;
	}
	if ((size > (uint32_t)CONFIG_MIMC_MF_DESFIRE_FILE_MAX) || (!readable && (key < 0))) {
		df_skip_files(d, 1U);
		return 0;
	}
	if (!readable && !df_session_valid(n)) {
		ret = df_authenticate(io, n, aid, (uint8_t)key, tried);
		if (ret < 0) {
			return ret;
		}
		ret = 0; /* a session or none: decided below */
	}
	if (!readable && (!df_session_valid(n) || ((int)n->key_no != key))) {
		df_skip_files(d, 1U); /* no key for it, or the session holds another key */
		return 0;
	}
	secure = df_session_valid(n) && !readable &&
		 (((f->comm & COMM_MASK) == COMM_MAC) || ((f->comm & COMM_MASK) == COMM_FULL));
	if (secure) {
		cap = df_secure_cap(io, n, (f->comm & COMM_MASK) == COMM_FULL);
	} else if (n->ev1.valid) {
		cap = df_secure_cap(io, n, false);
	} else {
		cap = df_apdu_max(io) - SW_LEN;
	}
	if ((cap == 0U) || (df_file_is_record(f) && (f->rec_size > cap))) {
		df_skip_files(d, 1U); /* never a truncated record */
		return 0;
	}
	while ((ret == 0) && (off < size)) {
		uint32_t want = 0U;
		uint32_t got = 0U;
		uint8_t status = 0U;

		ret = df_read_chunk(io, n, f, off, size, secure, cap, &want, &got, &status);
		if (ret != 0) {
			break;
		}
		if ((status == MF_DESFIRE_ST_PERMISSION) || (status == MF_DESFIRE_ST_AUTH)) {
			df_skip_files(d, 1U); /* the card wants a key after all */
			return 0;
		}
		if ((status != MF_DESFIRE_ST_OK) || (got != want)) {
			ret = -EBADMSG;
		} else {
			off += want;
		}
	}
	if (ret == 0) {
		f->data_len = (uint16_t)size;
	}
	return ret;
}

/* File ids, settings and data of the selected application @p a. */
static int df_read_app_files(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			  struct mf_desfire_data *d, struct mf_desfire_app *a, bool *tried)
{
	uint8_t ids[FILE_IDS_MAX];
	uint32_t total = 0U;
	uint8_t status = 0U;
	int ret = df_native(io, n, MF_DESFIRE_CMD_GET_FILE_IDS, NULL, 0U, ids, sizeof(ids), &total,
			 &status);

	if ((ret == 0) && (status == MF_DESFIRE_ST_AUTH)) {
		ret = df_authenticate(io, n, a->id, 0U, tried);
		if (ret == 1) {
			ret = df_native(io, n, MF_DESFIRE_CMD_GET_FILE_IDS, NULL, 0U, ids,
				     sizeof(ids), &total, &status);
		} else if (ret == 0) {
			return 0; /* the file directory needs a key */
		} else {
			return ret;
		}
	}
	if (ret != 0) {
		return ret;
	}
	if (status == MF_DESFIRE_ST_AUTH) {
		return 0;
	}
	if ((status != MF_DESFIRE_ST_OK) || (total > FILE_IDS_MAX)) {
		return -EBADMSG;
	}
	a->file_count = (uint8_t)MIN(total, (uint32_t)CONFIG_MIMC_MF_DESFIRE_MAX_FILES);
	df_skip_files(d, total - a->file_count);
	for (uint8_t i = 0U; (ret == 0) && (i < a->file_count); i++) {
		struct mf_desfire_file *f = &a->file[i];
		uint8_t b[MF_DESFIRE_SETTINGS_MAX];
		int dec;

		f->id = ids[i];
		ret = df_native(io, n, MF_DESFIRE_CMD_GET_FILE_SETTINGS, &f->id, 1U, b, sizeof(b),
			     &total, &status);
		if (ret != 0) {
			break;
		}
		if ((status != MF_DESFIRE_ST_OK) || (total > sizeof(b))) {
			ret = -EBADMSG;
			break;
		}
		dec = mf_desfire_settings_decode(b, total, f);
		if (dec == -ENOTSUP) {
			df_skip_files(d, 1U); /* an unknown type is kept, not read */
		} else if (dec != 0) {
			ret = -EBADMSG;
		} else {
			/* settings stored */
		}
	}
	for (uint8_t i = 0U; (ret == 0) && (i < a->file_count); i++) {
		ret = df_read_file(io, n, d, a->id, &a->file[i], tried);
	}
	return ret;
}

/* SELECT, key settings and versions, then the files of application @p i. */
static int df_read_app(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		    struct mf_desfire_data *d, uint8_t i)
{
	struct mf_desfire_app *a = &d->app[i];
	bool tried = false;
	uint32_t total = 0U;
	uint8_t status = 0U;
	int ret;

	df_session_wipe(n); /* SELECT_APPLICATION ends any authentication on the card */
	ret = df_native(io, n, MF_DESFIRE_CMD_SELECT_APP, a->id, MF_DESFIRE_APP_ID_SIZE, NULL, 0U,
		     &total, &status);
	if ((ret == 0) && ((status != MF_DESFIRE_ST_OK) || (total != 0U))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		ret = df_level_ks(io, n, a->id, &a->ks, &tried);
		if (ret == 1) {
			mimc_wipe(&a->ks, sizeof(a->ks)); /* no settings, no files without a key */
			return 0;
		}
	}
	if (ret == 0) {
		ret = df_read_kvs(io, n, df_keys_of(&a->ks), a->key_versions);
	}
	if (ret == 0) {
		ret = df_read_app_files(io, n, d, a, &tried);
	}
	return ret;
}

/* The PICC level: version, free memory, key settings and versions, the application ids.
 * @return 1 the applications are listed; 0 a partial card; an error
 */
static int df_read_picc(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
		     struct mf_desfire_data *d)
{
	static const uint8_t picc[MF_DESFIRE_APP_ID_SIZE] = {0U, 0U, 0U};
	uint8_t b[LE3];
	bool tried = false;
	uint32_t total = 0U;
	uint8_t status = 0U;
	int ret = df_native(io, n, MF_DESFIRE_CMD_GET_VERSION, NULL, 0U, d->version,
			 sizeof(d->version), &total, &status);

	if ((ret == 0) && ((status != MF_DESFIRE_ST_OK) || (total != MF_DESFIRE_VERSION_SIZE))) {
		ret = -EBADMSG;
	}
	if (ret == 0) {
		ret = df_native(io, n, MF_DESFIRE_CMD_GET_FREE_MEMORY, NULL, 0U, b, sizeof(b), &total,
			     &status);
	}
	if (ret == 0) {
		/* 91 1C (MF3ICD40) or another length: no free memory */
		d->has_free_memory = (status == MF_DESFIRE_ST_OK) && (total == LE3);
		if (d->has_free_memory) {
			d->free_memory = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
					 ((uint32_t)b[2] << 16);
		}
		ret = df_level_ks(io, n, picc, &d->master, &tried);
		if (ret == 1) {
			mimc_wipe(&d->master, sizeof(d->master));
			d->master.max_keys = 1U;
			ret = 0;
		}
	}
	if (ret == 0) {
		ret = df_read_kvs(io, n, df_keys_of(&d->master), d->master_key_versions);
	}
	if ((ret != 0) || !d->master.free_directory_list) {
		return ret; /* PICC only: a partial card */
	}
	ret = df_native(io, n, MF_DESFIRE_CMD_GET_APP_IDS, NULL, 0U, &d->app_ids[0][0],
		     sizeof(d->app_ids), &total, &status);
	if ((ret != 0) || (status == MF_DESFIRE_ST_AUTH)) {
		return ret; /* the directory needs a key: a partial card */
	}
	if ((status != MF_DESFIRE_ST_OK) || ((total % MF_DESFIRE_APP_ID_SIZE) != 0U)) {
		return -EBADMSG;
	}
	d->apps_total = (uint8_t)MIN(total / MF_DESFIRE_APP_ID_SIZE, (uint32_t)APP_IDS_ALL);
	d->app_count = (uint8_t)MIN(d->apps_total, (uint8_t)CONFIG_MIMC_MF_DESFIRE_MAX_APPS);
	for (uint8_t i = 0U; i < d->app_count; i++) {
		(void)memcpy(d->app[i].id, d->app_ids[i], MF_DESFIRE_APP_ID_SIZE);
	}
	return 1;
}

int mf_desfire_nfcs_read(const struct mimc_nfcs_io *io, struct mf_desfire_nfcs *n,
			 struct mf_desfire_data *d)
{
	int ret;

	df_session_wipe(n);
	n->auth_off = false;
	n->key_no = 0U;
	n->refused = 0U;
	ret = df_read_picc(io, n, d);
	if (ret == 1) {
		ret = 0;
		for (uint8_t i = 0U; (ret == 0) && (i < d->app_count); i++) {
			ret = df_read_app(io, n, d, i);
		}
	}
	df_session_wipe(n);
	return ret;
}

#define DETECT_HW_LEN        7U  /* GET_VERSION frame 1: the hardware version */
#define DETECT_FRAME_MAX     32U /* status byte and the longest frame (the 14 of the last) */
#define DETECT_NATIVE_FRAMES 3U  /* frame 1 and the two that follow it */

/* GET_VERSION unwrapped ("60", then "AF" for the next frames, an answer is its status byte first),
 * as the detect sends it to a card that refuses the ISO wrapper. Frame 1 is a DESFire hardware
 * version (vendor NXP 04h, type 01h); the chain is read to its end, at most two more frames, so
 * the next probe meets an idle card.
 * @return 1 a DESFire; 0 not; the exchange's error
 */
static int df_detect_native(const struct mimc_nfcs_io *io)
{
	uint8_t cmd = MF_DESFIRE_CMD_GET_VERSION;
	uint8_t rx[DETECT_FRAME_MAX];
	bool desfire = false;
	int ret = 0;

	for (uint8_t frame = 0U; (frame < DETECT_NATIVE_FRAMES) && (ret == 0); frame++) {
		struct nfcs_xfer x = {
			.tx = &cmd,
			.tx_len = 1U,
			.rx = rx,
			.rx_cap = sizeof(rx),
			.timeout = K_MSEC(MIMC_NFCS_APDU_TIMEOUT_MS),
		};

		ret = io->xchg(io->ctx, &x);
		if ((ret != 0) || (x.rx_len == 0U) || (x.rx_last_bits != 0U) ||
		    (rx[0] != MIMC_NFCS_NATIVE_MORE)) {
			break; /* the answer ends the chain (or a first frame that is not one) */
		}
		if (frame == 0U) {
			desfire = ((x.rx_len - 1U) == DETECT_HW_LEN) && (rx[1] == DETECT_VENDOR_NXP) &&
				  (rx[2] == DETECT_TYPE_DESFIRE);
		}
		cmd = MIMC_NFCS_NATIVE_MORE;
	}
	if ((ret != 0) && !mimc_nfcs_ends(ret)) {
		ret = 0; /* not a DESFire (the card fell silent, or the frame was damaged) */
	}
	return (ret == 0) ? (desfire ? 1 : 0) : ret;
}

int mf_desfire_nfcs_detect(const struct mimc_nfcs_io *io)
{
	/* GET_VERSION ISO-wrapped, its whole AF chain read (so the next probe meets an idle
	 * card): frame 1 is a DESFire hardware version, vendor NXP 04h, type 01h. A card that
	 * answered the wrapper with something else (an ISO status, or another chip's version) is
	 * asked once more unwrapped; a card that did not answer it is not.
	 */
	uint8_t v[MF_DESFIRE_VERSION_SIZE];
	size_t total = 0U;
	uint8_t status = 0U;
	int ret = mimc_nfcs_native(io, MF_DESFIRE_CMD_GET_VERSION, NULL, 0U, v, sizeof(v), &total,
				   &status, false);

	if ((ret == 0) && (status == MF_DESFIRE_ST_OK) && (total == MF_DESFIRE_VERSION_SIZE) &&
	    (v[0] == DETECT_VENDOR_NXP) && (v[1] == DETECT_TYPE_DESFIRE)) {
		ret = 1;
	} else if ((ret == 0) || (ret == -ENOMSG)) {
		ret = df_detect_native(io);
	} else if (mimc_nfcs_ends(ret)) {
		/* the session ends */
	} else {
		ret = 0; /* not a DESFire (the card fell silent or the frame was damaged) */
	}
	return ret;
}

int mf_desfire_nfcs_read_card(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			      struct mimc_l3_poll_creds *c)
{
	/* The session runner's: one read at a time. */
	static struct mf_desfire_nfcs n;
	size_t count = 0U;
	int ret;

	(void)memset(&n, 0, sizeof(n));
	n.keys = mimc_protocol_creds_desfire(c, &count);
	n.key_count = (uint8_t)count;
	ret = mf_desfire_nfcs_read(io, &n, &dev->data.mf_desfire);
	for (uint8_t i = 0U; i < n.key_count; i++) {
		if ((n.refused & ((uint32_t)1U << i)) != 0U) {
			mimc_wipe(&c->desfire[i], sizeof(c->desfire[i])); /* no type, no length */
		}
	}
	mimc_wipe(&n, sizeof(n));
	return ret;
}
