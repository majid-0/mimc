/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NTAG 424 DNA card emulation of a mimc card model on a zephyr-nfc-stack radio
 * (ntag424_nfcs_listen.h): an APDU-kind profile (ce.h NFCS_CE_APDU_A_DEFINE) whose handler,
 * ntag424_nfcs_card_apdu(), answers the native commands: the same ones, the same checks and
 * the same statuses as the listener (ntag424_listener.c), without its 4A
 * filter (the stack runs ISO-DEP). The session works on a copy of the model; the file bytes a
 * reader wrote go back to the card model when the reader lets go, the field goes or the
 * session stops, on the runner thread.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/random/random.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/rf.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>
#include <mimc/protocols/ntag424.h>

#include "util/mimc_aes.h"
#include "util/mimc_apdu.h"
#include "util/mimc_buf.h"
#include "util/mimc_ev2.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs_listen.h"

#define CMD_GET_VERSION       0x60U
#define CMD_AUTH_FIRST        0x71U
#define CMD_ADDITIONAL_FRAME  0xAFU
#define CMD_GET_FILE_IDS      0x6FU
#define CMD_GET_FILE_SETTINGS 0xF5U
#define CMD_READ_DATA         0xADU
#define CMD_WRITE_DATA        0x8DU

#define CLA_WRAP      0x90U
#define SW1           0x91U
#define SW_LEN        2U
#define LE3           3U
#define RSP_OK        0x00U
#define RSP_MORE      0xAFU
#define RSP_AUTH      0xAEU
#define RSP_INTEGRITY 0x1EU
#define RSP_PERM      0x9DU
#define RSP_LEN       0x7EU
#define RSP_ILL       0x1CU
#define RSP_FNF       0xF0U
#define RSP_BE        0xBEU
#define MAC_LEN       MIMC_EV2_MAC_TRUNC_LEN
#define WR_HDR_LEN    (1U + (2U * LE3))
#define SEL_RES_MASK  0x60U /* b7 and b6 of SEL_RES */
#define SEL_RES_4A    0x20U /* 01b: a Type 4A card (Digital 2.3 Table 20) */

static struct ntag424_data n4_model;
static struct ntag424_nfcs_card n4_card;
static struct nfcs_listen_a n4_id;

/* The stack builds the ATS from the radio's limits: the model's ATS is not sent, and the card
 * has no historical bytes of its own.
 */
NFCS_CE_APDU_A_DEFINE(ntag424_nfcs_profile, &n4_id, NULL, 0U, ntag424_nfcs_card_apdu, &n4_card);

/* One answer being built: the data (before the status), the room left for it. */
struct n424_nfcs_ans {
	uint8_t *out;
	uint16_t room;
	uint16_t len;
	uint8_t st;
};

static void session_reset(struct ntag424_nfcs_card *l)
{
	mimc_ev2_session_wipe(&l->session);
	mimc_wipe(&l->auth_kx, sizeof(l->auth_kx));
	mimc_wipe(l->rnd_b, sizeof(l->rnd_b));
	mimc_wipe(l->wr_buf, sizeof(l->wr_buf));
	l->cmd_ctr = 0U;
	l->pending_frame = 0U;
	l->auth_step = 0U;
	l->auth_key_no = 0U;
}

static uint32_t le3(const uint8_t *b)
{
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16);
}

static void put(struct n424_nfcs_ans *a, const uint8_t *b, uint16_t n)
{
	const uint16_t k = MIN(n, (uint16_t)(a->room - a->len));

	(void)memcpy(&a->out[a->len], b, k);
	a->len = (uint16_t)(a->len + k);
}

static void version_frame(struct ntag424_nfcs_card *l, struct n424_nfcs_ans *a, uint8_t frame)
{
	const uint8_t *v = l->model->version;
	const uint8_t part = 7U;

	if (frame < 2U) {
		put(a, &v[part * frame], part);
		a->st = RSP_MORE;
		l->pending_frame = (uint8_t)(frame + 1U);
	} else {
		put(a, &v[2U * part], NTAG424_VERSION_SIZE - (2U * part));
		a->st = RSP_OK;
		l->pending_frame = 0U;
	}
}

static const struct mimc_desfire_key *auth_key(const struct ntag424_nfcs_card *l, uint8_t key_no)
{
	static const uint8_t aid0[3U] = {0U, 0U, 0U};

	for (uint8_t i = 0U; (l->keys != NULL) && (i < l->key_count); i++) {
		const struct mimc_desfire_key *k = &l->keys[i];

		if ((k->key_no == key_no) && (k->type == MIMC_DESFIRE_KEY_TYPE_AES) &&
		    (k->len == MIMC_EV2_KEY_LEN) && (memcmp(k->aid, aid0, sizeof(aid0)) == 0)) {
			return k;
		}
	}
	return NULL;
}

/* RndB from the cryptographic random source. @return 0, or -ENODATA when it fails */
static int draw_rnd_b(struct ntag424_nfcs_card *l)
{
	if (l->rnd_b_fill != NULL) {
		l->rnd_b_fill(l->rnd_b);
		return 0;
	}
	return (sys_csrand_get(l->rnd_b, sizeof(l->rnd_b)) == 0) ? 0 : -ENODATA;
}

static void on_auth_first(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t n,
			  struct n424_nfcs_ans *a)
{
	uint8_t enc[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	const struct mimc_desfire_key *k;

	a->st = RSP_AUTH;
	if ((n != 2U) || (arg[0] != 0U)) {
		a->st = RSP_LEN;
		return;
	}
	k = auth_key(l, arg[0]);
	if (k == NULL) {
		return;
	}
	session_reset(l);
	if (draw_rnd_b(l) != 0) {
		return; /* no nonce: the authentication is refused */
	}
	mimc_aes128_init(&l->session.k_enc, k->key);
	if (mimc_aes128_cbc_encrypt(&l->session.k_enc, iv, l->rnd_b, enc, sizeof(enc)) != 0) {
		session_reset(l);
		return;
	}
	l->auth_step = 1U;
	l->auth_key_no = arg[0];
	put(a, enc, sizeof(enc));
	a->st = RSP_MORE;
	mimc_wipe(enc, sizeof(enc));
}

static void on_auth_part2(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t n,
			  struct n424_nfcs_ans *a)
{
	uint8_t plain[2U * MIMC_EV2_RND_LEN];
	uint8_t enc[2U * MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	uint8_t rot[MIMC_EV2_RND_LEN];
	struct mimc_aes_ctx *orig = &l->auth_kx;
	const struct mimc_desfire_key *k = auth_key(l, l->auth_key_no);

	a->st = RSP_AUTH;
	if ((l->auth_step != 1U) || (k == NULL) || (n != (2U * MIMC_EV2_RND_LEN)) ||
	    (arg == NULL)) {
		session_reset(l);
		a->st = RSP_LEN;
		return;
	}
	*orig = l->session.k_enc; /* the original-key schedule from the challenge */
	if (mimc_aes128_cbc_decrypt(orig, iv, arg, plain, n) != 0) {
		session_reset(l);
		return;
	}
	for (size_t i = 0U; i < (MIMC_EV2_RND_LEN - 1U); i++) {
		rot[i] = l->rnd_b[i + 1U];
	}
	rot[MIMC_EV2_RND_LEN - 1U] = l->rnd_b[0];
	if (!mimc_mem_equal_ct(&plain[MIMC_EV2_RND_LEN], rot, sizeof(rot))) {
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(rot, sizeof(rot));
		session_reset(l);
		return;
	}

	{
		uint8_t ti_b[MIMC_EV2_TI_LEN] = {0U};

		if (sys_csrand_get(ti_b, sizeof(ti_b)) != 0) {
			mimc_wipe(plain, sizeof(plain));
			mimc_wipe(rot, sizeof(rot));
			session_reset(l);
			return; /* no TI: the authentication is refused */
		}

		(void)memset(iv, 0, sizeof(iv));
		(void)memset(enc, 0, sizeof(enc));
		(void)memcpy(enc, ti_b, MIMC_EV2_TI_LEN);
		for (size_t i = 0U; i < (MIMC_EV2_RND_LEN - 1U); i++) {
			enc[MIMC_EV2_TI_LEN + i] = plain[i + 1U];
		}
		enc[MIMC_EV2_TI_LEN + MIMC_EV2_RND_LEN - 1U] = plain[0];
		if (mimc_aes128_cbc_encrypt(orig, iv, enc, enc, sizeof(enc)) != 0) {
			mimc_wipe(plain, sizeof(plain));
			mimc_wipe(rot, sizeof(rot));
			session_reset(l);
			return;
		}
		if (mimc_ev2_keys_derive(&l->session, k->key, plain, l->rnd_b) != 0) {
			mimc_wipe(plain, sizeof(plain));
			mimc_wipe(rot, sizeof(rot));
			mimc_wipe(enc, sizeof(enc));
			session_reset(l);
			return;
		}
		mimc_ev2_session_set_ti(&l->session, ti_b);
	}
	mimc_wipe(orig, sizeof(*orig));
	l->auth_step = 0U;
	l->cmd_ctr = 0U;
	put(a, enc, sizeof(enc));
	a->st = RSP_OK;
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rot, sizeof(rot));
	mimc_wipe(enc, sizeof(enc));
}

/* The settings of file 2 under the session (CommMode.MAC): the command MAC verified first
 * (1E on a mismatch), the settings and their MAC.
 */
static void settings_mac(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t n, const uint8_t *b,
			 struct n424_nfcs_ans *a)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t mac_t[MAC_LEN];
	int ret;

	if (n != (1U + MAC_LEN)) {
		a->st = RSP_LEN;
		return;
	}
	ret = mimc_ev2_cmd_mac(&l->session, l->cmd_ctr, CMD_GET_FILE_SETTINGS, arg, 1U, NULL, 0U,
			       mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, mac_t);
		ret = mimc_ev2_mac_verify(&arg[1], mac_t, sizeof(mac_t));
	}
	if (ret != 0) {
		mimc_wipe(mac, sizeof(mac));
		mimc_wipe(mac_t, sizeof(mac_t));
		a->st = RSP_INTEGRITY;
		return;
	}
	if (a->room < (7U + MAC_LEN)) {
		mimc_wipe(mac, sizeof(mac));
		mimc_wipe(mac_t, sizeof(mac_t));
		a->st = RSP_LEN;
		return;
	}
	put(a, b, 7U);
	if (mimc_ev2_rsp_mac(&l->session, l->cmd_ctr, RSP_OK, b, 7U, mac) != 0) {
		a->st = RSP_ILL;
	} else {
		mimc_ev2_mac_truncate_odd8(mac, &a->out[7]);
		a->len = 7U + MAC_LEN;
		a->st = RSP_OK;
	}
	mimc_wipe(mac, sizeof(mac));
	mimc_wipe(mac_t, sizeof(mac_t));
}

static void on_info(struct ntag424_nfcs_card *l, uint8_t cmd, const uint8_t *arg, size_t n,
		    struct n424_nfcs_ans *a)
{
	uint8_t b[16];
	const bool mac = l->session.valid && (cmd == CMD_GET_FILE_SETTINGS);

	bool bad_len = (n != 0U);

	if (cmd == CMD_GET_FILE_SETTINGS) {
		bad_len = (n == 0U) || ((n != 1U) && !mac);
	}
	if (bad_len) {
		a->st = RSP_LEN;
		return;
	}
	if (cmd == CMD_GET_FILE_IDS) {
		b[0] = NTAG424_FILE_ID;
		put(a, b, 1U);
		a->st = RSP_OK;
	} else {
		if (arg[0] != NTAG424_FILE_ID) {
			a->st = RSP_FNF;
			return;
		}
		b[0] = 0x00U; /* standard data file */
		b[1] = l->model->file_comm;
		b[2] = 0xEEU;
		b[3] = 0xEEU;
		b[4] = (uint8_t)l->model->file_size;
		b[5] = (uint8_t)(l->model->file_size >> 8);
		b[6] = 0x00U;
		if (mac) {
			settings_mac(l, arg, n, b, a);
		} else {
			put(a, b, 7U);
			a->st = RSP_OK;
		}
	}
}

static void on_read_plain(struct ntag424_nfcs_card *l, uint32_t off, uint32_t len,
			  struct n424_nfcs_ans *a)
{
	const uint32_t size = l->model->file_size;

	if (off > size) {
		a->st = RSP_BE;
	} else {
		len = (len == 0U) ? (size - off) : len;
		if ((off + len) > size) {
			a->st = RSP_BE;
		} else if (len > a->room) {
			a->st = RSP_LEN; /* the stack's buffer holds less than the file asked */
		} else {
			put(a, &l->model->file[off], (uint16_t)len);
			a->st = RSP_OK;
		}
	}
}

/* One secure READ_DATA reply: verify the command MAC, then MAC or encrypt. */
static void on_read_secure(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t n,
			   struct n424_nfcs_ans *a)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t hdr[7];
	uint32_t off;
	uint32_t len;
	const uint32_t size = l->model->file_size;
	const bool full = (l->model->file_comm & 0x03U) == 0x03U;

	if (n != (7U + MAC_LEN)) {
		a->st = RSP_LEN;
		return;
	}
	(void)memcpy(hdr, arg, sizeof(hdr));
	off = le3(&hdr[1]);
	len = le3(&hdr[4]);
	if (off > size) {
		a->st = RSP_BE;
		return;
	}
	len = (len == 0U) ? (size - off) : len;
	if ((off + len) > size) {
		a->st = RSP_BE;
		return;
	}
	if (mimc_ev2_cmd_mac(&l->session, l->cmd_ctr, CMD_READ_DATA, hdr, sizeof(hdr), NULL, 0U,
			     mac) != 0) {
		a->st = RSP_ILL;
		return;
	}
	{
		uint8_t mac_t[MAC_LEN];

		mimc_ev2_mac_truncate_odd8(mac, mac_t);
		if (!mimc_mem_equal_ct(&arg[7], mac_t, MAC_LEN)) {
			mimc_wipe(mac_t, sizeof(mac_t));
			mimc_wipe(mac, sizeof(mac));
			session_reset(l);
			a->st = RSP_INTEGRITY;
			return;
		}
	}
	mimc_wipe(mac, sizeof(mac));

	if (full) {
		uint8_t iv[MIMC_EV2_IV_LEN];
		size_t ct_len = 0U;

		if (a->room <= MAC_LEN) {
			a->st = RSP_LEN;
			return;
		}
		if (mimc_ev2_pad(&l->model->file[off], len, a->out, a->room - MAC_LEN, &ct_len) !=
		    0) {
			a->st = RSP_LEN;
			return;
		}
		if (mimc_ev2_rsp_iv(&l->session, l->cmd_ctr, iv) != 0) {
			a->st = RSP_ILL;
			return;
		}
		if (mimc_aes128_cbc_encrypt(&l->session.k_enc, iv, a->out, a->out, ct_len) != 0) {
			mimc_wipe(iv, sizeof(iv));
			a->st = RSP_ILL;
			return;
		}
		mimc_wipe(iv, sizeof(iv));
		if (mimc_ev2_rsp_mac(&l->session, l->cmd_ctr, RSP_OK, a->out, ct_len, mac) != 0) {
			a->st = RSP_ILL;
			return;
		}
		mimc_ev2_mac_truncate_odd8(mac, &a->out[ct_len]);
		a->len = (uint16_t)(ct_len + MAC_LEN);
	} else {
		if ((len + MAC_LEN) > a->room) {
			a->st = RSP_LEN;
			return;
		}
		put(a, &l->model->file[off], (uint16_t)len);
		if (mimc_ev2_rsp_mac(&l->session, l->cmd_ctr, RSP_OK, a->out, len, mac) != 0) {
			a->st = RSP_ILL;
			return;
		}
		mimc_ev2_mac_truncate_odd8(mac, &a->out[len]);
		a->len = (uint16_t)(len + MAC_LEN);
	}
	mimc_wipe(mac, sizeof(mac));
	a->st = RSP_OK;
}

static void on_read(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t n,
		    struct n424_nfcs_ans *a)
{
	const bool keyed = (l->model->file_comm & 0x03U) != 0U;

	if (n < (1U + (2U * LE3))) {
		a->st = RSP_LEN;
		return;
	}
	if (arg[0] != NTAG424_FILE_ID) {
		a->st = RSP_FNF;
		return;
	}
	if (keyed && !l->session.valid) {
		a->st = RSP_PERM;
		return;
	}
	if (l->session.valid && keyed) {
		on_read_secure(l, arg, n, a);
	} else {
		if (n != (1U + (2U * LE3))) {
			a->st = RSP_LEN;
			return;
		}
		on_read_plain(l, le3(&arg[1]), le3(&arg[4]), a);
	}
}

/* The response MAC of a secure write: 8 bytes, no data. */
static void write_rsp_mac(struct ntag424_nfcs_card *l, struct n424_nfcs_ans *a)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];

	if (a->room < MAC_LEN) {
		a->st = RSP_LEN;
		return;
	}
	if (mimc_ev2_rsp_mac(&l->session, l->cmd_ctr, RSP_OK, NULL, 0U, mac) != 0) {
		mimc_wipe(mac, sizeof(mac));
		a->st = RSP_LEN;
		return;
	}
	mimc_ev2_mac_truncate_odd8(mac, a->out);
	a->len = MAC_LEN;
	a->st = RSP_OK;
	mimc_wipe(mac, sizeof(mac));
}

/* The command MAC of a secure 0x8D, and for a Full file the data deciphered into wr_buf.
 * @return 0, or the status to answer
 */
static uint8_t write_secure_check(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t ct_len,
				  bool full, uint32_t len, const uint8_t **src)
{
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t mac_t[MAC_LEN];
	uint8_t iv[MIMC_EV2_IV_LEN];
	size_t plain_len = 0U;
	const uint8_t *data = &arg[WR_HDR_LEN];
	int ret = mimc_ev2_cmd_mac(&l->session, l->cmd_ctr, CMD_WRITE_DATA, arg, WR_HDR_LEN, data,
				   ct_len, mac);

	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, mac_t);
		ret = mimc_ev2_mac_verify(&data[ct_len], mac_t, sizeof(mac_t));
	}
	mimc_wipe(mac, sizeof(mac));
	mimc_wipe(mac_t, sizeof(mac_t));
	if (ret != 0) {
		return RSP_INTEGRITY;
	}
	if (!full) {
		return RSP_OK;
	}
	ret = mimc_ev2_cmd_iv(&l->session, l->cmd_ctr, iv);
	if (ret == 0) {
		ret = mimc_aes128_cbc_decrypt(&l->session.k_enc, iv, data, l->wr_buf, ct_len);
	}
	mimc_wipe(iv, sizeof(iv));
	if (ret != 0) {
		return RSP_INTEGRITY;
	}
	ret = mimc_ev2_unpad(l->wr_buf, ct_len, l->wr_buf, sizeof(l->wr_buf), &plain_len);
	if ((ret != 0) || (plain_len != len)) {
		mimc_wipe(l->wr_buf, sizeof(l->wr_buf));
		return RSP_INTEGRITY;
	}
	*src = l->wr_buf;
	return RSP_OK;
}

/* One 0x8D: file 2, an offset and length inside the file, the data as it stands (plain),
 * MACed or Full (padded and enciphered). The MAC is verified before any byte is decrypted or
 * written; a wrong one is 0x1E and ends the session.
 */
static void on_write(struct ntag424_nfcs_card *l, const uint8_t *arg, size_t n,
		     struct n424_nfcs_ans *a)
{
	uint32_t off;
	uint32_t len;
	uint32_t size;
	uint8_t comm;
	bool secure;
	bool full;
	const uint8_t *src;
	size_t ct_len;

	if (n < WR_HDR_LEN) {
		a->st = RSP_LEN;
		return;
	}
	off = le3(&arg[1]);
	len = le3(&arg[4]);
	size = l->model->file_size;
	comm = (uint8_t)(l->model->file_comm & 0x03U);
	secure = l->session.valid && (comm != 0U);
	full = comm == 0x03U;
	src = &arg[WR_HDR_LEN];
	ct_len = len;
	if (arg[0] != NTAG424_FILE_ID) {
		a->st = RSP_FNF;
		return;
	}
	if ((comm != 0U) && !l->session.valid) {
		a->st = RSP_PERM;
		return;
	}
	if ((off > size) || (len > (size - off))) {
		a->st = RSP_BE;
		return;
	}
	if (!secure) {
		if (n != (WR_HDR_LEN + (size_t)len)) {
			a->st = RSP_LEN;
			return;
		}
	} else {
		uint8_t st;

		if (full) {
			ct_len = ((size_t)len / MIMC_AES_BLOCK + 1U) * MIMC_AES_BLOCK;
		}
		if ((full && (ct_len > sizeof(l->wr_buf))) ||
		    (n != (WR_HDR_LEN + ct_len + MAC_LEN))) {
			a->st = RSP_LEN;
			return;
		}
		st = write_secure_check(l, arg, ct_len, full, len, &src);
		if (st != RSP_OK) {
			a->st = st;
			return;
		}
	}
	if (len > 0U) {
		(void)memcpy(&l->model->file[off], src, len);
	}
	l->dirty = true;
	if (secure) {
		write_rsp_mac(l, a);
	} else {
		a->st = RSP_OK;
	}
	mimc_wipe(l->wr_buf, sizeof(l->wr_buf));
}

static void on_native(struct ntag424_nfcs_card *l, uint8_t cmd, const uint8_t *arg, size_t n,
		      struct n424_nfcs_ans *a)
{
	if (cmd == CMD_ADDITIONAL_FRAME) {
		if (l->auth_step == 1U) {
			on_auth_part2(l, arg, n, a);
		} else if (l->pending_frame != 0U) {
			version_frame(l, a, l->pending_frame);
		} else {
			a->st = RSP_ILL;
		}
		return;
	}
	l->pending_frame = 0U;
	switch (cmd) {
	case CMD_GET_VERSION:
		if (n == 0U) {
			version_frame(l, a, 0U);
		} else {
			a->st = RSP_LEN;
		}
		break;
	case CMD_AUTH_FIRST:
		on_auth_first(l, arg, n, a);
		break;
	case CMD_GET_FILE_IDS:
	case CMD_GET_FILE_SETTINGS:
		on_info(l, cmd, arg, n, a);
		break;
	case CMD_READ_DATA:
		on_read(l, arg, n, a);
		break;
	case CMD_WRITE_DATA:
		on_write(l, arg, n, a);
		break;
	default:
		a->st = RSP_ILL;
		break;
	}
}

/* The session after one native command: a command answered OK moves the counter (not the
 * authentication's frames), any other answer than OK or MORE ends the session.
 */
static void after_native(struct ntag424_nfcs_card *l, uint8_t cmd,
			 const struct n424_nfcs_ans *a)
{
	if (l->session.valid && (a->st == RSP_OK) && (cmd != CMD_ADDITIONAL_FRAME) &&
	    (cmd != CMD_AUTH_FIRST)) {
		l->cmd_ctr++;
	}
	if ((l->session.valid || (l->auth_step != 0U)) && (a->st != RSP_OK) &&
	    (a->st != RSP_MORE)) {
		session_reset(l);
	}
}

/* An ISO 7816 status only: the card has no ISO commands but a SELECT it does not know. */
static size_t iso_sw(uint8_t *rsp, uint16_t sw)
{
	rsp[0] = (uint8_t)(sw >> 8);
	rsp[1] = (uint8_t)sw;
	return SW_LEN;
}

int ntag424_nfcs_card_begin(struct ntag424_nfcs_card *c, struct ntag424_data *model,
			    const struct mimc_desfire_key *keys, uint8_t key_count)
{
	if ((c == NULL) || (model == NULL) || ((keys == NULL) && (key_count != 0U)) ||
	    (model->file_size > NTAG424_FILE_MAX)) {
		return -EINVAL;
	}
	mimc_wipe(c, sizeof(*c));
	c->model = model;
	c->keys = keys;
	c->key_count = key_count;
	session_reset(c);
	return 0;
}

void ntag424_nfcs_card_reset(struct ntag424_nfcs_card *c)
{
	session_reset(c);
}

enum nfcs_ce_action ntag424_nfcs_card_apdu(void *user, const uint8_t *cmd, size_t cmd_len,
					   uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	struct ntag424_nfcs_card *l = user;
	struct n424_nfcs_ans a = {.len = 0U, .st = RSP_OK};
	struct mimc_apdu ap = {0};

	*rsp_len = 0U;
	if (rsp_cap < (SW_LEN + 1U)) {
		return NFCS_CE_SILENT; /* not even a status fits */
	}
	if (cmd_len == 0U) {
		*rsp_len = iso_sw(rsp, MIMC_SW_WRONG_LENGTH);
	} else if (cmd[0] == 0x00U) {
		*rsp_len = iso_sw(rsp, (cmd_len > 1U) && (cmd[1] == 0xA4U) ? MIMC_SW_FILE_NOT_FOUND
									  : MIMC_SW_INS_NOT_SUPPORTED);
	} else if (cmd[0] == CLA_WRAP) {
		a.out = rsp;
		a.room = (uint16_t)(MIN(rsp_cap, (size_t)UINT16_MAX) - SW_LEN);
		if ((mimc_apdu_parse(cmd, cmd_len, &ap) != 0) || ap.extended || (ap.p1 != 0U) ||
		    (ap.p2 != 0U)) {
			a.st = RSP_LEN;
		} else {
			on_native(l, ap.ins, ap.data, ap.lc, &a);
		}
		after_native(l, ap.ins, &a); /* a command that did not parse ends a session too */
		rsp[a.len] = SW1;
		rsp[a.len + 1U] = a.st;
		*rsp_len = (size_t)a.len + SW_LEN;
	} else {
		/* A bare native command: the command byte, its data, no wrapping. */
		a.out = &rsp[1];
		a.room = (uint16_t)(MIN(rsp_cap, (size_t)UINT16_MAX) - 1U);
		on_native(l, cmd[0], &cmd[1], cmd_len - 1U, &a);
		after_native(l, cmd[0], &a);
		rsp[0] = a.st;
		*rsp_len = (size_t)a.len + 1U;
	}
	return NFCS_CE_SEND;
}

int ntag424_nfcs_listen_profile(const struct mimc_card *dev, const struct nfcs_ce_profile **out)
{
	const struct iso14443_3a_data *a = &dev->data.ntag424.iso14443_4a.iso14443_3a;
	int ret;

	if ((a->uid_len != 4U) && (a->uid_len != 7U) && (a->uid_len != 10U)) {
		return -EINVAL;
	}
	if ((a->sak & SEL_RES_MASK) != SEL_RES_4A) {
		return -EINVAL;
	}
	n4_model = dev->data.ntag424;
	ret = ntag424_nfcs_card_begin(&n4_card, &n4_model, NULL, 0U);
	if (ret == 0) {
		(void)memset(&n4_id, 0, sizeof(n4_id));
		mimc_nfcs_sens_res(n4_id.sens_res, a->atqa, a->uid_len);
		n4_id.sel_res = a->sak;
		n4_id.nfcid1_len = a->uid_len;
		(void)memcpy(n4_id.nfcid1, a->uid, a->uid_len);
		*out = &ntag424_nfcs_profile;
	}
	return ret;
}

/* The file bytes a reader wrote go back to the card model (runner thread, or after the join). */
void ntag424_nfcs_listen_flush(struct mimc_card *dev)
{
	if (n4_card.dirty) {
		(void)memcpy(dev->data.ntag424.file, n4_model.file, sizeof(n4_model.file));
		dev->dirty = true;
		n4_card.dirty = false;
	}
}

void ntag424_nfcs_listen_event(struct mimc_card *dev, const struct nfcs_event *ev)
{
	/* A controller reports no field event: the activation and the deactivation end a session
	 * as well as the field.
	 */
	const bool over = (ev->type == NFCS_EVT_CE_ACTIVATED) ||
			  (ev->type == NFCS_EVT_CE_DEACTIVATED) ||
			  ((ev->type == NFCS_EVT_FIELD) && !ev->field_present);

	if (over) {
		ntag424_nfcs_card_reset(&n4_card);
		ntag424_nfcs_listen_flush(dev);
	}
}
