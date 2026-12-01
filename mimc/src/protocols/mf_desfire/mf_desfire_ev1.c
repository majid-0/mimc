/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * DESFire EV1 legacy secure messaging. Protocol facts re-derived from
 * NXP's public command list, the Elmue/libnxpsc trace and the libfreefare /
 * nfcjlib / Proxmark3 implementations (facts only, no code copied):
 * - 0x0A 2K3DES encrypts with the DES decrypt primitive (send mode),
 *   0x1A 3K3DES with normal CBC;
 * - session key by simple RndA/RndB concatenation (3K3DES skips bytes
 *   4..5 and 10..11, as the published trace shows);
 * - 0x0A has a zero IV per operation, 0x1A chains the IV;
 * - plain/MACed responses carry CMAC-8 (3K3DES) or CBC-MAC/4 (2K3DES
 *   MACed) over data || SW2; enciphered responses carry SW2 and a CRC
 *   (CRC32 for 3K3DES, CRC16 for 2K3DES) inside the encryption.
 */

#include <errno.h>
#include <string.h>

#include "protocols/mf_desfire/mf_desfire_ev1.h"
#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_des.h"

#define EV1_BLOCK   MIMC_DES_BLOCK
#define EV1_MAC_8   8U
#define EV1_MAC_4   4U
#define EV1_CRC_32  4U
#define EV1_CRC_16  2U
#define COMM_PLAIN  0U
#define COMM_MACED  1U
#define COMM_FULL   3U

bool mf_desfire_ev1_key_ok(const struct mimc_desfire_key *k)
{
	if (k == NULL) {
		return false;
	}
	return ((k->type == MF_DESFIRE_KEY_EV1_2K3DES) && (k->len == MIMC_3DES_KEY)) ||
	       ((k->type == MF_DESFIRE_KEY_EV1_3K3DES) && (k->len == MIMC_3K3DES_KEY));
}

uint8_t mf_desfire_ev1_key_version(const struct mimc_desfire_key *k)
{
	uint8_t version = 0U;

	if (k == NULL) {
		return 0U;
	}
	for (uint8_t i = 0U; i < 8U; i++) {
		version = (uint8_t)(version | (uint8_t)((k->key[i] & 1U) << (7U - i)));
	}
	return version;
}

size_t mf_desfire_ev1_rnd_len(uint8_t type)
{
	return (type == MF_DESFIRE_KEY_EV1_3K3DES) ? 16U : 8U;
}

uint8_t mf_desfire_ev1_auth_cmd(uint8_t type)
{
	return (type == MF_DESFIRE_KEY_EV1_3K3DES) ? 0x1AU : 0x0AU;
}

int mf_desfire_ev1_auth_begin(struct mf_desfire_ev1 *s, const struct mimc_desfire_key *k)
{
	if ((s == NULL) || !mf_desfire_ev1_key_ok(k)) {
		return -EINVAL;
	}
	(void)memset(s, 0, sizeof(*s));
	(void)memcpy(s->key, k->key, k->len);
	s->type = k->type;
	return 0;
}

int mf_desfire_ev1_auth_decrypt(struct mf_desfire_ev1 *s, const uint8_t *in, uint8_t *out,
				size_t len)
{
	int ret;

	if ((s == NULL) || (in == NULL) || (out == NULL) || ((len % EV1_BLOCK) != 0U) ||
	    (len == 0U)) {
		return -EINVAL;
	}
	if (s->type == MF_DESFIRE_KEY_EV1_3K3DES) {
		ret = mimc_3k3des_cbc_decrypt(s->key, s->iv, in, out, len);
		if (ret == 0) {
			(void)memcpy(s->iv, &in[len - EV1_BLOCK], EV1_BLOCK);
		}
	} else {
		const uint8_t zero_iv[EV1_BLOCK] = {0};

		/* D40 0x0A: IV 0 for every operation, no challenge chaining. */
		ret = mimc_3des_cbc_decrypt(s->key, zero_iv, in, out, len);
		(void)memset(s->iv, 0, sizeof(s->iv));
	}
	return ret;
}

int mf_desfire_ev1_auth_encrypt(struct mf_desfire_ev1 *s, const uint8_t *in, uint8_t *out,
				size_t len)
{
	int ret;

	if ((s == NULL) || (in == NULL) || (out == NULL) || ((len % EV1_BLOCK) != 0U) ||
	    (len == 0U)) {
		return -EINVAL;
	}
	if (s->type == MF_DESFIRE_KEY_EV1_3K3DES) {
		ret = mimc_3k3des_cbc_encrypt(s->key, s->iv, in, out, len);
		if (ret == 0) {
			(void)memcpy(s->iv, &out[len - EV1_BLOCK], EV1_BLOCK);
		}
	} else {
		const uint8_t zero_iv[EV1_BLOCK] = {0};

		/* The reader sends the D-primitive CBC token from IV 0. */
		ret = mimc_3des_cbc_encrypt_legacy(s->key, zero_iv, in, out, len);
		(void)memset(s->iv, 0, sizeof(s->iv));
	}
	return ret;
}

int mf_desfire_ev1_session_start(struct mf_desfire_ev1 *s, const uint8_t *rnd_a,
				 const uint8_t *rnd_b)
{
	uint8_t key[MIMC_3K3DES_KEY];
	size_t n = 0U;

	if ((s == NULL) || (rnd_a == NULL) || (rnd_b == NULL) || (s->type < MF_DESFIRE_KEY_EV1_2K3DES) ||
	    (s->type > MF_DESFIRE_KEY_EV1_3K3DES)) {
		return -EINVAL;
	}

	if (s->type == MF_DESFIRE_KEY_EV1_3K3DES) {
		(void)memcpy(&key[0], &rnd_a[0], 4U);
		(void)memcpy(&key[4], &rnd_b[0], 4U);
		(void)memcpy(&key[8], &rnd_a[6], 4U);
		(void)memcpy(&key[12], &rnd_b[6], 4U);
		(void)memcpy(&key[16], &rnd_a[12], 4U);
		(void)memcpy(&key[20], &rnd_b[12], 4U);
		n = MIMC_3K3DES_KEY;
	} else {
		(void)memcpy(&key[0], &rnd_a[0], 4U);
		(void)memcpy(&key[4], &rnd_b[0], 4U);
		(void)memcpy(&key[8], &rnd_a[4], 4U);
		(void)memcpy(&key[12], &rnd_b[4], 4U);
		n = MIMC_3DES_KEY;
	}

	if (s->type == MF_DESFIRE_KEY_EV1_3K3DES) {
		for (size_t i = 0U; i < n; i++) {
			key[i] &= 0xFEU; /* published SessKey clears the DES parity */
		}
	}
	mimc_wipe(s->key, sizeof(s->key));
	(void)memcpy(s->key, key, n);
	(void)memset(s->iv, 0, sizeof(s->iv));
	s->valid = true;
	mimc_wipe(key, sizeof(key));
	return 0;
}

void mf_desfire_ev1_wipe(struct mf_desfire_ev1 *s)
{
	if (s != NULL) {
		mimc_wipe(s, sizeof(*s));
	}
}

size_t mf_desfire_ev1_rsp_mac_len(uint8_t type, uint8_t comm)
{
	if (type == MF_DESFIRE_KEY_EV1_3K3DES) {
		return ((comm & 0x03U) == COMM_FULL) ? 0U : EV1_MAC_8;
	}
	return ((comm & 0x03U) == COMM_MACED) ? EV1_MAC_4 : 0U;
}

int mf_desfire_ev1_cmd_update(struct mf_desfire_ev1 *s, uint8_t cmd, const uint8_t *args,
			      size_t len)
{
	uint8_t buf[1U + MF_DESFIRE_EV1_CMD_HDR_MAX + MF_DESFIRE_EV1_CMD_DATA_MAX];
	uint8_t mac[EV1_MAC_8];

	if ((s == NULL) || !s->valid || ((args == NULL) && (len > 0U))) {
		return -EINVAL;
	}
	if ((len + 1U) > sizeof(buf)) {
		return -EMSGSIZE;
	}
	if (s->type != MF_DESFIRE_KEY_EV1_3K3DES) {
		(void)memset(s->iv, 0, sizeof(s->iv)); /* legacy: zero per operation */
		return 0;
	}
	buf[0] = cmd;
	if (len > 0U) {
		(void)memcpy(&buf[1], args, len);
	}
	if (mimc_3k3des_cmac8(s->key, s->iv, buf, len + 1U, mac) != 0) {
		return -EINVAL;
	}
	(void)memcpy(s->iv, mac, sizeof(mac));
	mimc_wipe(mac, sizeof(mac));
	mimc_wipe(buf, sizeof(buf));
	return 0;
}

/* CRC32 (3K3DES) or CRC16 (2K3DES) over data || status, little-endian. */
static uint32_t ev1_crc(uint8_t type, const uint8_t *data, size_t len)
{
	return (type == MF_DESFIRE_KEY_EV1_3K3DES) ? mimc_crc32(data, len)
						   : (uint32_t)mimc_crc_a(data, len);
}

int mf_desfire_ev1_cmd_build(struct mf_desfire_ev1 *s, uint8_t cmd, uint8_t comm,
			     const uint8_t *hdr, size_t hdr_len, const uint8_t *data,
			     size_t data_len, uint8_t *out, size_t cap, size_t *out_len)
{
	const uint8_t mode = (uint8_t)(comm & 0x03U);
	const bool k3 = (s != NULL) && (s->type == MF_DESFIRE_KEY_EV1_3K3DES);
	uint8_t buf[1U + MF_DESFIRE_EV1_CMD_HDR_MAX + MF_DESFIRE_EV1_CMD_DATA_MAX];
	uint8_t plain[MF_DESFIRE_EV1_CMD_DATA_MAX + 4U];
	uint8_t mac[EV1_MAC_8];
	size_t n;
	int ret = 0;

	if ((s == NULL) || !s->valid || (out == NULL) || (out_len == NULL) ||
	    ((hdr == NULL) && (hdr_len > 0U)) || ((data == NULL) && (data_len > 0U)) ||
	    (hdr_len > MF_DESFIRE_EV1_CMD_HDR_MAX) ||
	    (data_len > MF_DESFIRE_EV1_CMD_DATA_MAX)) {
		return -EINVAL;
	}
	if (mode == 2U) {
		return -ENOTSUP;
	}

	if (mode == COMM_PLAIN) {
		if ((hdr_len + data_len) > cap) {
			return -EMSGSIZE;
		}
		if (hdr_len > 0U) {
			(void)memcpy(out, hdr, hdr_len);
		}
		if (data_len > 0U) {
			(void)memcpy(&out[hdr_len], data, data_len);
		}
		n = hdr_len + data_len;
		ret = mf_desfire_ev1_cmd_update(s, cmd, out, n);
		*out_len = n;
		return ret;
	}

	if (mode == COMM_MACED) {
		const size_t mac_len = k3 ? EV1_MAC_8 : EV1_MAC_4;

		/* The command frame holds at most 51 B after its header and MAC. */
		if ((data_len > 48U) || ((hdr_len + data_len + mac_len) > cap)) {
			return -EMSGSIZE;
		}
		if (hdr_len > 0U) {
			(void)memcpy(out, hdr, hdr_len);
		}
		if (data_len > 0U) {
			(void)memcpy(&out[hdr_len], data, data_len);
		}
		if (k3) {
			/* 3K3DES: CMAC over cmd || header || data, chained. */
			buf[0] = cmd;
			if ((hdr_len + data_len) > 0U) {
				(void)memcpy(&buf[1], out, hdr_len + data_len);
			}
			ret = mimc_3k3des_cmac8(s->key, s->iv, buf, hdr_len + data_len + 1U, mac);
			if (ret == 0) {
				(void)memcpy(s->iv, mac, EV1_MAC_8);
			}
		} else {
			/* 2K3DES: CBC-MAC/4 over the command data only, IV 0. */
			ret = mimc_3des_cbc_mac4(s->key, data, data_len, mac);
			if (ret == 0) {
				(void)memset(s->iv, 0, sizeof(s->iv));
			}
		}
		if (ret == 0) {
			(void)memcpy(&out[hdr_len + data_len], mac, mac_len);
			*out_len = hdr_len + data_len + mac_len;
		}
		mimc_wipe(mac, sizeof(mac));
		mimc_wipe(buf, sizeof(buf));
		return ret;
	}

	/* COMM_FULL: only the data is enciphered; the header stays plain. */
	{
		const size_t crc_len = k3 ? EV1_CRC_32 : EV1_CRC_16;
		size_t total;

		if (data_len > 46U) {
			return -EMSGSIZE;
		}
		total = data_len + crc_len;
		total = ((total + (EV1_BLOCK - 1U)) / EV1_BLOCK) * EV1_BLOCK;
		if ((total > 48U) || ((hdr_len + total) > cap)) {
			return -EMSGSIZE;
		}
		if (hdr_len > 0U) {
			(void)memcpy(out, hdr, hdr_len);
		}
		if (data_len > 0U) {
			(void)memcpy(plain, data, data_len);
		}
		if (k3) {
			buf[0] = cmd;
			if (hdr_len > 0U) {
				(void)memcpy(&buf[1], hdr, hdr_len);
			}
			if (data_len > 0U) {
				(void)memcpy(&buf[1U + hdr_len], data, data_len);
			}
			const uint32_t crc = ev1_crc(s->type, buf, hdr_len + data_len + 1U);

			for (size_t i = 0U; i < crc_len; i++) {
				plain[data_len + i] = (uint8_t)(crc >> (8U * i));
			}
		} else {
			const uint32_t crc = ev1_crc(s->type, data, data_len);

			for (size_t i = 0U; i < crc_len; i++) {
				plain[data_len + i] = (uint8_t)(crc >> (8U * i));
			}
		}
		(void)memset(&plain[data_len + crc_len], 0, total - (data_len + crc_len));
		if (k3) {
			ret = mimc_3k3des_cbc_encrypt(s->key, s->iv, plain, &out[hdr_len], total);
			if (ret == 0) {
				(void)memcpy(s->iv, &out[hdr_len + total - EV1_BLOCK], EV1_BLOCK);
			}
		} else {
			const uint8_t zero_iv[EV1_BLOCK] = {0};

			ret = mimc_3des_cbc_encrypt_legacy(s->key, zero_iv, plain, &out[hdr_len],
							  total);
			(void)memset(s->iv, 0, sizeof(s->iv));
		}
		if (ret == 0) {
			*out_len = hdr_len + total;
		}
		mimc_wipe(plain, sizeof(plain));
		mimc_wipe(buf, sizeof(buf));
		return ret;
	}
}


static size_t ev1_crc_len(uint8_t type)
{
	return (type == MF_DESFIRE_KEY_EV1_3K3DES) ? EV1_CRC_32 : EV1_CRC_16;
}

/* The plaintext is data || SW2 || CRC || zero padding. Find the CRC position
 * from the end, as the card may pad with zeros or one 0x80. */
static int ev1_find_crc(uint8_t type, const uint8_t *pt, size_t len, uint8_t sw2, size_t *pos)
{
	const size_t crc_len = ev1_crc_len(type);
	uint8_t buf[MF_DESFIRE_EV1_SEC_MAX + 1U];
	size_t end = len;

	if ((pt == NULL) || (pos == NULL) || (len <= (crc_len + 1U))) {
		return -EBADMSG;
	}
	while ((end > 0U) && (pt[end - 1U] == 0U)) {
		end--;
	}
	if ((end > 0U) && (pt[end - 1U] == 0x80U)) {
		end--;
	}

	const size_t start = (end > (crc_len + 2U)) ? (end - (crc_len + 2U)) : 0U;
	for (size_t i = start; (i + 1U + crc_len) <= len; i++) {
		bool pad_ok = true;
		bool seen_80 = false;

		if (pt[i] != sw2) {
			continue;
		}
		for (size_t j = i + 1U + crc_len; j < len; j++) {
			if ((pt[j] == 0x80U) && !seen_80 && (j == (i + 1U + crc_len))) {
				seen_80 = true;
			} else if (pt[j] != 0U) {
				pad_ok = false;
				break;
			} else {
				/* zero padding */
			}
		}
		if (!pad_ok || ((i + 1U) > sizeof(buf))) {
			continue;
		}
		(void)memcpy(buf, pt, i);
		buf[i] = sw2;
		const uint32_t want = ev1_crc(type, buf, i + 1U);
		uint32_t got = 0U;

		for (size_t j = 0U; j < crc_len; j++) {
			got |= (uint32_t)pt[i + 1U + j] << (8U * j);
		}
		if (got == want) {
			*pos = i;
			return 0;
		}
	}
	return -EBADMSG;
}

int mf_desfire_ev1_rsp_open(struct mf_desfire_ev1 *s, uint8_t comm, const uint8_t *in, size_t len,
			    uint8_t sw2, uint8_t *out, size_t cap, size_t *out_len)
{
	uint8_t buf[MF_DESFIRE_EV1_SEC_MAX];
	uint8_t mac[EV1_MAC_8];
	const uint8_t mode = (uint8_t)(comm & 0x03U);
	size_t data_len;
	size_t pos;

	if ((s == NULL) || !s->valid || (in == NULL) || (out_len == NULL) ||
	    ((out == NULL) && (cap > 0U))) {
		return -EINVAL;
	}

	if (mode == COMM_FULL) {
		if ((len == 0U) || ((len % EV1_BLOCK) != 0U) || (len > sizeof(buf))) {
			return -EBADMSG;
		}
		if (s->type == MF_DESFIRE_KEY_EV1_3K3DES) {
			if (mimc_3k3des_cbc_decrypt(s->key, s->iv, in, buf, len) != 0) {
				return -EBADMSG;
			}
			(void)memcpy(s->iv, &in[len - EV1_BLOCK], EV1_BLOCK);
		} else {
			(void)memset(s->iv, 0, sizeof(s->iv));
			if (mimc_3des_cbc_decrypt(s->key, s->iv, in, buf, len) != 0) {
				return -EBADMSG;
			}
		}
		if (ev1_find_crc(s->type, buf, len, sw2, &pos) != 0) {
			return -EBADMSG;
		}
		if (pos > cap) {
			return -EMSGSIZE;
		}
		if (pos > 0U) {
			(void)memcpy(out, buf, pos);
		}
		*out_len = pos;
		mimc_wipe(buf, sizeof(buf));
		return 0;
	}

	data_len = mf_desfire_ev1_rsp_mac_len(s->type, mode);
	if (len < data_len) {
		return -EBADMSG;
	}
	if ((len - data_len) > cap) {
		return -EMSGSIZE;
	}

	if (data_len == EV1_MAC_8) {
		if ((len - data_len + 1U) > sizeof(buf)) {
			return -EBADMSG;
		}
		(void)memcpy(buf, in, len - data_len);
		buf[len - data_len] = sw2;
		if (mimc_3k3des_cmac8(s->key, s->iv, buf, len - data_len + 1U, mac) != 0) {
			return -EBADMSG;
		}
		if (!mimc_mem_equal_ct(mac, &in[len - data_len], EV1_MAC_8)) {
			return -EBADMSG;
		}
		(void)memcpy(s->iv, mac, EV1_MAC_8);
	} else if (data_len == EV1_MAC_4) {
		if ((len - data_len + 1U) > sizeof(buf)) {
			return -EBADMSG;
		}
		(void)memcpy(buf, in, len - data_len);
		buf[len - data_len] = sw2;
		if (mimc_3des_cbc_mac4(s->key, buf, len - data_len + 1U, mac) != 0) {
			return -EBADMSG;
		}
		if (!mimc_mem_equal_ct(mac, &in[len - data_len], EV1_MAC_4)) {
			return -EBADMSG;
		}
		(void)memset(s->iv, 0, sizeof(s->iv));
	} else {
		/* 2K3DES plain: no MAC and no chained IV */
		(void)memset(s->iv, 0, sizeof(s->iv));
	}

	if ((len - data_len) > 0U) {
		(void)memcpy(out, in, len - data_len);
	}
	*out_len = len - data_len;
	return 0;
}

int mf_desfire_ev1_rsp_build(struct mf_desfire_ev1 *s, uint8_t comm, const uint8_t *data,
			     size_t len, uint8_t sw2, uint8_t *out, size_t cap, size_t *out_len)
{
	const size_t crc_len = ev1_crc_len(s != NULL ? s->type : 0U);
	const uint8_t mode = (uint8_t)(comm & 0x03U);
	uint8_t mac[EV1_MAC_8];
	size_t total;

	if ((s == NULL) || !s->valid || ((data == NULL) && (len > 0U)) || (out == NULL) ||
	    (out_len == NULL) || (len > MF_DESFIRE_EV1_SEC_MAX)) {
		return -EINVAL;
	}

	if (mode == COMM_FULL) {
		total = len + 1U + crc_len;
		total = ((total + (EV1_BLOCK - 1U)) / EV1_BLOCK) * EV1_BLOCK;
		if (total > cap) {
			return -EMSGSIZE;
		}
		if (len > 0U) {
			(void)memcpy(out, data, len);
		}
		out[len] = sw2;
		const uint32_t crc = ev1_crc(s->type, out, len + 1U);

		for (size_t i = 0U; i < crc_len; i++) {
			out[len + 1U + i] = (uint8_t)(crc >> (8U * i));
		}
		(void)memset(&out[len + 1U + crc_len], 0, total - (len + 1U + crc_len));
		if (s->type == MF_DESFIRE_KEY_EV1_3K3DES) {
			if (mimc_3k3des_cbc_encrypt(s->key, s->iv, out, out, total) != 0) {
				return -EINVAL;
			}
			(void)memcpy(s->iv, &out[total - EV1_BLOCK], EV1_BLOCK);
		} else {
			(void)memset(s->iv, 0, sizeof(s->iv));
			if (mimc_3des_cbc_encrypt(s->key, s->iv, out, out, total) != 0) {
				return -EINVAL;
			}
		}
		*out_len = total;
		return 0;
	}

	const size_t mac_len = mf_desfire_ev1_rsp_mac_len(s->type, mode);

	if ((len + mac_len) > cap) {
		return -EMSGSIZE;
	}
	if (len > 0U) {
		(void)memcpy(out, data, len);
	}
	if (mac_len == 0U) {
		(void)memset(s->iv, 0, sizeof(s->iv)); /* 2K3DES plain */
		*out_len = len;
		return 0;
	}

	out[len] = sw2;
	if (mac_len == EV1_MAC_8) {
		if (mimc_3k3des_cmac8(s->key, s->iv, out, len + 1U, mac) != 0) {
			return -EINVAL;
		}
		(void)memcpy(s->iv, mac, EV1_MAC_8);
	} else {
		if (mimc_3des_cbc_mac4(s->key, out, len + 1U, mac) != 0) {
			return -EINVAL;
		}
		(void)memset(s->iv, 0, sizeof(s->iv));
	}
	(void)memcpy(&out[len], mac, mac_len);
	(void)memset(mac, 0, sizeof(mac));
	*out_len = len + mac_len;
	return 0;
}
