/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NTAG 424 DNA read on a zephyr-nfc-stack ISO-DEP target (ntag424_nfcs.h): the commands,
 * checks and partial-card rules of the reader, run straight through on one target over
 * mimc_nfcs_native(). A refused or failed authentication leaves a keyless read.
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
#include <mimc/protocols/ntag424.h>

#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "util/mimc_ev2.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs_i.h"

#define AUTH_REPLY   (2U * MIMC_EV2_RND_LEN)
#define SETTINGS_LEN 7U  /* the settings of every file: type, option, rights, size */
#define SETTINGS_MAX 34U /* with every optional SDM field (NT4H2421Gx Table 73) */
#define SDM_FIXED    10U /* with SDM: SDMOptions and SDMAccessRights after the 7 */
#define SDM_ON       0x40U /* FileOption bit 6: Secure Dynamic Messaging enabled */
#define SDM_UID      0x80U /* SDMOptions bit 7: UID mirrored */
#define SDM_CTR      0x40U /* SDMOptions bit 6: SDMReadCtr mirrored */
#define SDM_CTR_LIM  0x20U /* SDMOptions bit 5: SDMReadCtrLimit */
#define SDM_ENC      0x10U /* SDMOptions bit 4: SDMENCFileData */
#define AR_KEY_MAX   0x04U /* access right: application key 0..4 */
#define AR_FREE      0x0EU
#define AR_NEVER     0x0FU
#define UID_AT       14U /* the UID's place in the GET_VERSION reply */

/* mimc_nfcs_native(), an answer that is not a native one being a protocol error here. */
int n424_nfcs_native(const struct mimc_nfcs_io *io, uint8_t cmd, const uint8_t *args,
		     size_t len, uint8_t *dst, size_t cap, size_t *total, uint8_t *status,
		     bool one)
{
	const int ret = mimc_nfcs_native(io, cmd, args, len, dst, cap, total, status, one);

	return (ret == -ENOMSG) ? -EBADMSG : ret;
}

void n424_wipe(struct ntag424_nfcs *n)
{
	mimc_ev2_session_wipe(&n->session);
	mimc_wipe(n->rnd_a, sizeof(n->rnd_a));
	mimc_wipe(n->rnd_b, sizeof(n->rnd_b));
	n->cmd_ctr = 0U;
}

/* One native command and all its frames; a command answered other than OK ends the
 * session's keys, as the card does.
 */
int n424_native(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, uint8_t cmd,
		const uint8_t *args, size_t len, uint8_t *dst, size_t cap, size_t *total,
		uint8_t *status)
{
	const int ret = n424_nfcs_native(io, cmd, args, len, dst, cap, total, status, false);

	if ((ret == 0) && n->session.valid) {
		if (*status == RSP_OK) {
			n->cmd_ctr++;
		} else {
			n424_wipe(n);
		}
	}
	return ret;
}

const struct mimc_desfire_key *n424_auth_key(const struct ntag424_nfcs *n)
{
	static const uint8_t aid0[3U] = {0U, 0U, 0U};

	for (uint8_t i = 0U; i < n->key_count; i++) {
		const struct mimc_desfire_key *k = &n->keys[i];

		if ((k->key_no == 0U) && (k->type == MIMC_DESFIRE_KEY_TYPE_AES) &&
		    (k->len == MIMC_EV2_KEY_LEN) && (memcmp(k->aid, aid0, sizeof(aid0)) == 0)) {
			return k;
		}
	}
	return NULL;
}

/* RndA from the cryptographic random source. @return 0, or -ENODATA when it fails */
static int n424_draw_rnd_a(struct ntag424_nfcs *n)
{
	if (n->rnd_a_fill != NULL) {
		n->rnd_a_fill(n->rnd_a);
		return 0;
	}
	return (sys_csrand_get(n->rnd_a, sizeof(n->rnd_a)) == 0) ? 0 : -ENODATA;
}

/* AuthenticateEV2First part 2: E(Kx, RndA || rol1(RndB)) out, E(Kx, TI || rol1(RndA) ||
 * caps) back. @return 0 (session valid or not), or the exchange's error.
 */
static int n424_auth_second(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		       const struct mimc_desfire_key *k)
{
	uint8_t plain[AUTH_REPLY];
	uint8_t enc[AUTH_REPLY];
	uint8_t rot[MIMC_EV2_RND_LEN];
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	size_t total = 0U;
	uint8_t status = 0U;
	int ret;

	(void)memcpy(plain, n->rnd_a, MIMC_EV2_RND_LEN);
	for (size_t i = 0U; i < (MIMC_EV2_RND_LEN - 1U); i++) {
		plain[MIMC_EV2_RND_LEN + i] = n->rnd_b[i + 1U];
	}
	plain[sizeof(plain) - 1U] = n->rnd_b[0];
	ret = mimc_aes128_cbc_encrypt(&n->session.k_enc, iv, plain, enc, sizeof(enc));
	mimc_wipe(plain, sizeof(plain));
	if (ret != 0) {
		mimc_wipe(enc, sizeof(enc));
		n424_wipe(n);
		return 0;
	}
	ret = n424_nfcs_native(io, CMD_ADDITIONAL_FRAME, enc, sizeof(enc), n->rx, sizeof(n->rx),
			       &total, &status, true);
	mimc_wipe(enc, sizeof(enc));
	if ((ret != 0) || (status != RSP_OK) || (total != AUTH_REPLY)) {
		mimc_wipe(n->rx, AUTH_REPLY);
		n424_wipe(n);
		return ret;
	}
	(void)memset(iv, 0, sizeof(iv));
	ret = mimc_aes128_cbc_decrypt(&n->session.k_enc, iv, n->rx, plain, sizeof(plain));
	mimc_wipe(n->rx, AUTH_REPLY);
	for (size_t i = 0U; i < (MIMC_EV2_RND_LEN - 1U); i++) {
		rot[i] = n->rnd_a[i + 1U];
	}
	rot[MIMC_EV2_RND_LEN - 1U] = n->rnd_a[0];
	if ((ret == 0) && mimc_mem_equal_ct(&plain[MIMC_EV2_TI_LEN], rot, sizeof(rot))) {
		ret = mimc_ev2_keys_derive(&n->session, k->key, n->rnd_a, n->rnd_b);
		if (ret == 0) {
			mimc_ev2_session_set_ti(&n->session, plain);
			n->cmd_ctr = 0U;
		} else {
			n424_wipe(n);
		}
	} else {
		n424_wipe(n); /* the card did not prove the key */
	}
	mimc_wipe(plain, sizeof(plain));
	mimc_wipe(rot, sizeof(rot));
	return 0;
}

/* AuthenticateEV2First with key 0 (AN12196 section 3.3). A refusal or a failed proof leaves
 * no session: the read goes on keyless. @return 0, or the exchange's error.
 */
int n424_authenticate(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		      const struct mimc_desfire_key *k)
{
	static const uint8_t args[2] = {0x00U, 0x00U}; /* key 0, no PCD capabilities */
	uint8_t iv[MIMC_AES_BLOCK] = {0};
	size_t total = 0U;
	uint8_t status = 0U;
	int ret;

	if (n424_draw_rnd_a(n) != 0) {
		n424_wipe(n);
		return 0; /* no nonce: no handshake, the read goes on without a key */
	}
	ret = n424_nfcs_native(io, CMD_AUTH_FIRST, args, sizeof(args), n->rx, sizeof(n->rx),
			       &total, &status, true);
	if ((ret != 0) || (status != RSP_MORE) || (total != MIMC_EV2_RND_LEN)) {
		mimc_wipe(n->rx, MIMC_EV2_RND_LEN);
		n424_wipe(n);
		return ret;
	}
	mimc_aes128_init(&n->session.k_enc, k->key);
	ret = mimc_aes128_cbc_decrypt(&n->session.k_enc, iv, n->rx, n->rnd_b, sizeof(n->rnd_b));
	mimc_wipe(n->rx, MIMC_EV2_RND_LEN);
	if (ret != 0) {
		n424_wipe(n);
		return 0;
	}
	return n424_auth_second(io, n, k);
}

void n424_put_le3(uint8_t *b, uint32_t v)
{
	b[0] = (uint8_t)v;
	b[1] = (uint8_t)(v >> 8);
	b[2] = (uint8_t)(v >> 16);
}

/* One secure READ_DATA of @p want bytes at @p off (one reply frame). @p got 0: refused.
 * @return 0; -ENOTSUP a reply in more than one frame; -EBADMSG a MAC or padding that does
 *         not verify; the exchange's error
 */
int n424_secure_read(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, bool encrypted,
		     uint32_t off, uint32_t want, uint8_t *dst, size_t *got)
{
	uint8_t args[SEC_ARGS_MAX];
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t iv[MIMC_EV2_IV_LEN];
	const uint16_t ctr = n->cmd_ctr;
	size_t total = 0U;
	size_t raw = 0U;
	uint8_t status = 0U;
	int ret;

	*got = 0U;
	args[0] = NTAG424_FILE_ID;
	n424_put_le3(&args[1], off);
	n424_put_le3(&args[4], want);
	ret = mimc_ev2_cmd_mac(&n->session, ctr, CMD_READ_DATA, args, SEC_HDR_MAX, NULL, 0U, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, &args[SEC_HDR_MAX]);
	}
	mimc_wipe(mac, sizeof(mac));
	if (ret != 0) {
		return -EINVAL;
	}
	ret = n424_nfcs_native(io, CMD_READ_DATA, args, sizeof(args), n->rx, sizeof(n->rx), &total,
			       &status, true);
	if (ret != 0) {
		return ret;
	}
	if (status != RSP_OK) {
		n424_wipe(n);
		return (status == RSP_MORE) ? -ENOTSUP : 0;
	}
	if ((total < MAC_LEN) || (total > sizeof(n->rx))) {
		n424_wipe(n);
		return -EBADMSG;
	}
	raw = total - MAC_LEN;
	if (encrypted && ((raw % MIMC_AES_BLOCK) != 0U)) {
		n424_wipe(n);
		return -EBADMSG;
	}
	ret = mimc_ev2_rsp_mac(&n->session, ctr, status, n->rx, raw, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, args);
		ret = mimc_ev2_mac_verify(&n->rx[raw], args, MAC_LEN);
	}
	mimc_wipe(mac, sizeof(mac));
	if (ret != 0) {
		n424_wipe(n);
		return -EBADMSG;
	}
	n->cmd_ctr++;
	if (encrypted && (raw > 0U)) {
		size_t plain_len = 0U;

		ret = mimc_ev2_rsp_iv(&n->session, ctr, iv);
		if (ret == 0) {
			ret = mimc_aes128_cbc_decrypt(&n->session.k_enc, iv, n->rx, n->rx, raw);
		}
		mimc_wipe(iv, sizeof(iv));
		if (ret == 0) {
			ret = mimc_ev2_unpad(n->rx, raw, dst, want, &plain_len);
		}
		if (ret != 0) {
			n424_wipe(n);
			return -EBADMSG;
		}
		*got = plain_len;
	} else if (!encrypted) {
		if (raw > want) {
			n424_wipe(n);
			return -EBADMSG;
		}
		(void)memcpy(dst, n->rx, raw);
		*got = raw;
	} else {
		/* an empty Full reply: nothing read */
	}
	return 0;
}

/* The file through the session, one secure frame at a time. A refusal or an empty chunk
 * leaves no partial file in the model.
 */
static int n424_read_secure(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		       struct ntag424_data *d)
{
	const bool encrypted = (d->file_comm & COMM_MASK) == COMM_FULL;
	const uint32_t cap = encrypted ? SEC_FULL_MAX : SEC_MAC_MAX;
	const uint32_t size = d->file_size;
	uint32_t off = 0U;
	int ret = 0;

	while ((ret == 0) && (off < size)) {
		size_t got = 0U;

		ret = n424_secure_read(io, n, encrypted, off, MIN(size - off, cap), &d->file[off], &got);
		if ((ret == 0) && (got == 0U)) {
			off = 0U;
			break;
		}
		off += (uint32_t)got;
	}
	d->file_size = (ret == 0) ? (uint16_t)off : 0U;
	return ret;
}

static int n424_read_plain(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		      struct ntag424_data *d)
{
	uint8_t args[SEC_HDR_MAX];
	const uint32_t size = d->file_size;
	size_t total = 0U;
	uint8_t status = 0U;
	int ret = 0;

	if (size == 0U) {
		return 0; /* an empty file: no READ */
	}
	args[0] = NTAG424_FILE_ID;
	n424_put_le3(&args[1], 0U);
	n424_put_le3(&args[4], size);
	ret = n424_native(io, n, CMD_READ_DATA, args, sizeof(args), d->file, NTAG424_FILE_MAX, &total,
		     &status);
	if (ret != 0) {
		/* the exchange's error */
	} else if ((status == RSP_PERM) || (status == RSP_AUTH)) {
		ret = 0; /* keyed: a partial card */
	} else if ((status != RSP_OK) || (total != size)) {
		/* A reply with 8 more bytes after an authentication is a MAC this read does
		 * not verify: never stored as the file.
		 */
		ret = -EBADMSG;
	} else {
		return 0;
	}
	d->file_size = 0U;
	return ret;
}

/* The length of the settings @p b starts with (NT4H2421Gx Table 73): 7 bytes, and with SDM
 * the SDM options, the SDM access rights (LSB first) and the 3-byte offsets they enable.
 * @return the length; 0 when @p got is too short to tell
 */
static size_t n424_settings_len(const uint8_t *b, size_t got)
{
	size_t len = SETTINGS_LEN;

	if ((got >= SETTINGS_LEN) && ((b[1] & SDM_ON) != 0U)) {
		if (got < SDM_FIXED) {
			len = 0U;
		} else {
			const uint8_t opt = b[7];
			const uint8_t meta = (uint8_t)(b[9] >> 4);
			const uint8_t file_read = (uint8_t)(b[9] & 0x0FU);
			size_t offsets = 0U;

			if (meta == AR_FREE) {
				offsets += ((opt & SDM_UID) != 0U) ? 1U : 0U; /* UIDOffset */
				offsets += ((opt & SDM_CTR) != 0U) ? 1U : 0U; /* SDMReadCtrOffset */
			} else if (meta <= AR_KEY_MAX) {
				offsets += 1U; /* PICCDataOffset */
			} else {
				/* no PICCData mirrored */
			}
			if (file_read != AR_NEVER) {
				offsets += 2U; /* SDMMACInputOffset, SDMMACOffset */
				offsets += ((opt & SDM_ENC) != 0U) ? 2U : 0U; /* SDMENC offset, length */
			}
			offsets += ((opt & SDM_CTR_LIM) != 0U) ? 1U : 0U; /* SDMReadCtrLimit */
			len = SDM_FIXED + (LE3 * offsets);
		}
	}
	return len;
}

/* GetFileSettings of file 2 under the session (CommMode.MAC, NT4H2421Gx Table 22): file 2 and
 * the command MAC out, the settings and their MAC back, the MAC checked; the counter advances.
 * @return 0 (@p status the card's; @p got 0 unless OK); -EBADMSG a MAC that does not verify;
 *         the exchange's error
 */
static int n424_settings_mac(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, uint8_t *dst,
			     size_t cap, size_t *got, uint8_t *status)
{
	uint8_t args[1U + MAC_LEN];
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t want[MAC_LEN];
	const uint16_t ctr = n->cmd_ctr;
	size_t total = 0U;
	size_t raw;
	int ret;

	*got = 0U;
	args[0] = NTAG424_FILE_ID;
	ret = mimc_ev2_cmd_mac(&n->session, ctr, CMD_GET_FILE_SETTINGS, args, 1U, NULL, 0U, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, &args[1]);
	}
	mimc_wipe(mac, sizeof(mac));
	if (ret != 0) {
		return -EINVAL;
	}
	ret = n424_nfcs_native(io, CMD_GET_FILE_SETTINGS, args, sizeof(args), n->rx, sizeof(n->rx),
			       &total, status, false);
	if (ret != 0) {
		return ret;
	}
	if (*status != RSP_OK) {
		n424_wipe(n);
		return 0;
	}
	if ((total < MAC_LEN) || (total > sizeof(n->rx)) || ((total - MAC_LEN) > cap)) {
		n424_wipe(n);
		return -EBADMSG;
	}
	raw = total - MAC_LEN;
	ret = mimc_ev2_rsp_mac(&n->session, ctr, *status, n->rx, raw, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, want);
		ret = mimc_ev2_mac_verify(&n->rx[raw], want, MAC_LEN);
	}
	mimc_wipe(mac, sizeof(mac));
	mimc_wipe(want, sizeof(want));
	if (ret != 0) {
		n424_wipe(n);
		return -EBADMSG;
	}
	n->cmd_ctr++;
	(void)memcpy(dst, n->rx, raw);
	*got = raw;
	return 0;
}

/* GetFileSettings of file 2: its communication mode and size; MACed under a session.
 * @return 1 settings read; 0 refused (a partial card); -EBADMSG a MAC that does not verify, or a
 *         length the settings' own options do not give; the exchange's error.
 */
int n424_settings(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n, struct ntag424_data *d)
{
	static const uint8_t id[1] = {NTAG424_FILE_ID};
	uint8_t b[SETTINGS_MAX];
	size_t total = 0U;
	uint8_t status = 0U;
	int ret;

	if (n->session.valid) {
		ret = n424_settings_mac(io, n, b, sizeof(b), &total, &status);
	} else {
		ret = n424_native(io, n, CMD_GET_FILE_SETTINGS, id, sizeof(id), b, sizeof(b), &total,
				  &status);
	}
	if (ret != 0) {
		return ret;
	}
	if (status != RSP_OK) {
		return 0;
	}
	if ((total < SETTINGS_LEN) || (total > sizeof(b)) || (total != n424_settings_len(b, total))) {
		return -EBADMSG; /* never a size from settings of another shape */
	}
	d->file_comm = (uint8_t)(b[1] & COMM_MASK);
	d->file_size = (uint16_t)MIN((uint32_t)b[4] | ((uint32_t)b[5] << 8) |
					     ((uint32_t)b[6] << 16),
				     (uint32_t)NTAG424_FILE_MAX);
	return 1;
}

int ntag424_nfcs_read(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		      struct ntag424_data *d)
{
	const struct mimc_desfire_key *k = n424_auth_key(n);
	size_t total = 0U;
	uint8_t status = 0U;
	int ret;

	n424_wipe(n);
	ret = n424_native(io, n, CMD_GET_VERSION, NULL, 0U, d->version, NTAG424_VERSION_SIZE, &total,
		     &status);
	if ((ret != 0) || (status != RSP_OK) || (total != NTAG424_VERSION_SIZE)) {
		return ret; /* no 424 native version: a partial card */
	}
	d->has_version = true;
	(void)memcpy(d->uid, &d->version[UID_AT], NTAG424_UID_SIZE);
	d->uid_len = NTAG424_UID_SIZE;
	if (k != NULL) {
		ret = n424_authenticate(io, n, k);
	}
	if (ret == 0) {
		ret = n424_settings(io, n, d);
		if (ret == 1) {
			ret = (n->session.valid && ((d->file_comm & COMM_MASK) != 0U))
				      ? n424_read_secure(io, n, d)
				      : n424_read_plain(io, n, d);
		}
	}
	n424_wipe(n);
	return ret;
}

int ntag424_nfcs_read_card(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			   const struct mimc_l3_poll_creds *c)
{
	/* The session runner's: one read at a time. The session's credentials take no key for
	 * this family (@p c is unused): the file is read keyless.
	 */
	static struct ntag424_nfcs n;

	ARG_UNUSED(c);
	(void)memset(&n, 0, sizeof(n));
	return ntag424_nfcs_read(io, &n, &dev->data.ntag424);
}
