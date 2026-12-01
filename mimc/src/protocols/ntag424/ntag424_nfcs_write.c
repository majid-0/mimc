/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* NTAG 424 DNA write on a zephyr-nfc-stack ISO-DEP target (ntag424_nfcs.h): the source's
 * file 2 back to the same card with native 0x8D, plain or EV2 MAC/Full, then read back with
 * 0xAD and compared, run straight through on one target over mimc_nfcs_native(). A
 * transport error ends the target at once: a write is never resent, as the card may have
 * applied it, and the stack takes an ISO-DEP target that failed an exchange out of step.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/mimc_auth.h>
#include <mimc/mimc_write_types.h>
#include <mimc/protocols/ntag424.h>

#include "util/mimc_aes.h"
#include "util/mimc_buf.h"
#include "util/mimc_ev2.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/ntag424/ntag424_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs_i.h"

#define RSP_NO_KEY    0x40U /* no such key (the card has not the key the write needs) */
#define RSP_INTEGRITY 0x1EU
#define RSP_LEN       0x7EU
#define RSP_BOUNDARY  0xBEU
#define RSP_FNF       0xF0U
#define PLAIN_MAX     48U   /* plaintext of a plain frame */
#define UID_AT        14U   /* the UID's place in the GET_VERSION reply */

/* The write's error for an exchange that failed. A transport error is the card lost; an answer
 * that is not a native one is a frame that does not verify. The errors that end the session
 * (xfer.h) go back as they are.
 */
static int nw_xchg_fail(struct ntag424_nfcs_wr *w, int err)
{
	int ret = err;

	if ((err == -EIO) || (err == -ETIMEDOUT)) {
		w->reason = (uint8_t)MIMC_WRITE_R_CARD_LOST;
	} else if (err == -EBADMSG) {
		w->reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
	} else if (err == -ENOTSUP) {
		w->reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
	} else {
		/* as it is */
	}
	return ret;
}

/* A native status the card answered other than OK: the reason and the errno, the session over
 * (the card ends it with any error).
 */
static int nw_status_fail(struct ntag424_nfcs *n, struct ntag424_nfcs_wr *w, uint8_t status)
{
	int err = -ENOTSUP;
	uint8_t reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;

	switch (status) {
	case RSP_PERM:
		err = -EACCES;
		reason = (uint8_t)MIMC_WRITE_R_LOCKED;
		break;
	case RSP_AUTH:
		err = -EACCES;
		reason = (uint8_t)MIMC_WRITE_R_KEY_REJECTED;
		break;
	case RSP_NO_KEY:
		err = -EACCES;
		reason = (uint8_t)MIMC_WRITE_R_NO_KEY;
		break;
	case RSP_INTEGRITY:
		err = -EBADMSG;
		reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
		break;
	case RSP_LEN:
	case RSP_BOUNDARY:
		err = -EFBIG;
		reason = (uint8_t)MIMC_WRITE_R_TOO_LARGE;
		break;
	case RSP_FNF:
		err = -ENODEV;
		reason = (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH;
		break;
	default:
		break;
	}
	w->reason = reason;
	n424_wipe(n);
	return err;
}

/* Bytes of the next chunk at @p off in the target's file communication mode. */
static size_t nw_chunk(const struct ntag424_nfcs *n, const struct ntag424_data *card, size_t left)
{
	const uint8_t comm = (uint8_t)(card->file_comm & COMM_MASK);
	size_t cap = PLAIN_MAX;

	if (n->session.valid && (comm != 0U)) {
		cap = (comm == COMM_FULL) ? SEC_FULL_MAX : SEC_MAC_MAX;
	}
	return MIN(left, cap);
}

/* The version, the UID of the source against the target's, the authentication and the file
 * settings with what a write needs of them. @return 0, or the write's error (w->reason set)
 */
static int nw_open(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		   const struct ntag424_data *src, struct ntag424_data *card,
		   struct ntag424_nfcs_wr *w)
{
	const struct mimc_desfire_key *k = n424_auth_key(n);
	size_t total = 0U;
	uint8_t status = 0U;
	int ret = n424_native(io, n, CMD_GET_VERSION, NULL, 0U, card->version, NTAG424_VERSION_SIZE,
			      &total, &status);

	if (ret != 0) {
		return nw_xchg_fail(w, ret);
	}
	if ((status != RSP_OK) || (total != NTAG424_VERSION_SIZE)) {
		w->reason = (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH; /* no 424 native version */
		return -ENODEV;
	}
	card->has_version = true;
	(void)memcpy(card->uid, &card->version[UID_AT], NTAG424_UID_SIZE);
	card->uid_len = NTAG424_UID_SIZE;
	if (src->uid_len > 0U) {
		if ((src->uid_len != card->uid_len) ||
		    (memcmp(src->uid, card->uid, card->uid_len) != 0)) {
			w->reason = (uint8_t)MIMC_WRITE_R_UID_MISMATCH;
			return -EPERM;
		}
	} else {
		const struct iso14443_3a_data *a = &src->iso14443_4a.iso14443_3a;
		const struct iso14443_3a_data *b = &card->iso14443_4a.iso14443_3a;

		if ((a->uid_len > 0U) &&
		    ((a->uid_len != b->uid_len) || (memcmp(a->uid, b->uid, a->uid_len) != 0))) {
			w->reason = (uint8_t)MIMC_WRITE_R_UID_MISMATCH;
			return -EPERM;
		}
	}
	if (k != NULL) {
		ret = n424_authenticate(io, n, k);
		if (ret != 0) {
			return nw_xchg_fail(w, ret);
		}
	}
	ret = n424_settings(io, n, card);
	if (ret < 0) {
		return nw_xchg_fail(w, ret);
	}
	if (ret == 0) {
		w->reason = (uint8_t)MIMC_WRITE_R_LOCKED; /* the card does not tell its file */
		return -EACCES;
	}
	if (card->file_size < src->file_size) {
		w->reason = (uint8_t)MIMC_WRITE_R_TOO_LARGE;
		return -EFBIG;
	}
	if (((card->file_comm & COMM_MASK) != 0U) && !n->session.valid) {
		w->reason = (k != NULL) ? (uint8_t)MIMC_WRITE_R_KEY_REJECTED
					: (uint8_t)MIMC_WRITE_R_NO_KEY;
		return -EACCES;
	}
	return 0;
}

/* One secure 0x8D: the data padded and enciphered (Full), the command MAC over it, and the
 * response MAC checked; the counter advances. Never resent.
 * @return 0; the write's error (w->reason set)
 */
static __noinline int nw_write_secure(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
				      const struct ntag424_data *src, uint16_t off, size_t len,
				      bool full, struct ntag424_nfcs_wr *w)
{
	uint8_t *args = n->wr_args;
	uint8_t mac[MIMC_EV2_CMAC_LEN];
	uint8_t iv[MIMC_EV2_IV_LEN];
	uint8_t want[MAC_LEN];
	const uint16_t ctr = n->cmd_ctr;
	size_t ct_len = len;
	size_t total = 0U;
	uint8_t status = 0U;
	int ret = 0;

	args[0] = NTAG424_FILE_ID;
	n424_put_le3(&args[1], off);
	n424_put_le3(&args[4], (uint32_t)len);
	if (full) {
		ret = mimc_ev2_pad(&src->file[off], len, n->wr_pad, sizeof(n->wr_pad), &ct_len);
		if (ret == 0) {
			ret = mimc_ev2_cmd_iv(&n->session, ctr, iv);
		}
		if (ret == 0) {
			ret = mimc_aes128_cbc_encrypt(&n->session.k_enc, iv, n->wr_pad,
						      &args[SEC_HDR_MAX], ct_len);
		}
		mimc_wipe(iv, sizeof(iv));
		mimc_wipe(n->wr_pad, sizeof(n->wr_pad));
	} else {
		(void)memcpy(&args[SEC_HDR_MAX], &src->file[off], len);
	}
	if (ret == 0) {
		ret = mimc_ev2_cmd_mac(&n->session, ctr, CMD_WRITE_DATA, args, SEC_HDR_MAX,
				       &args[SEC_HDR_MAX], ct_len, mac);
	}
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, &args[SEC_HDR_MAX + ct_len]);
	}
	mimc_wipe(mac, sizeof(mac));
	if (ret != 0) {
		mimc_wipe(args, NTAG424_NFCS_WR_ARGS_MAX);
		w->reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
		return -EINVAL;
	}
	ret = n424_nfcs_native(io, CMD_WRITE_DATA, args, SEC_HDR_MAX + ct_len + MAC_LEN, n->rx,
			       sizeof(n->rx), &total, &status, true);
	mimc_wipe(args, NTAG424_NFCS_WR_ARGS_MAX);
	if (ret != 0) {
		return nw_xchg_fail(w, ret);
	}
	if (status != RSP_OK) {
		return nw_status_fail(n, w, status);
	}
	if (total != MAC_LEN) {
		n424_wipe(n);
		w->reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
		return -EBADMSG;
	}
	ret = mimc_ev2_rsp_mac(&n->session, ctr, status, NULL, 0U, mac);
	if (ret == 0) {
		mimc_ev2_mac_truncate_odd8(mac, want);
	}
	mimc_wipe(mac, sizeof(mac));
	if ((ret != 0) || !mimc_mem_equal_ct(n->rx, want, MAC_LEN)) {
		n424_wipe(n);
		w->reason = (uint8_t)MIMC_WRITE_R_INTEGRITY;
		return -EBADMSG;
	}
	n->cmd_ctr = (uint16_t)(ctr + 1U);
	return 0;
}

/* One plain 0x8D (the file's setting is plain, with a session or without). Never resent. */
static __noinline int nw_write_plain(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
				     const struct ntag424_data *src, uint16_t off, size_t len,
				     struct ntag424_nfcs_wr *w)
{
	uint8_t *args = n->wr_args;
	size_t total = 0U;
	uint8_t status = 0U;
	int ret;

	args[0] = NTAG424_FILE_ID;
	n424_put_le3(&args[1], off);
	n424_put_le3(&args[4], (uint32_t)len);
	(void)memcpy(&args[SEC_HDR_MAX], &src->file[off], len);
	ret = n424_nfcs_native(io, CMD_WRITE_DATA, args, SEC_HDR_MAX + len, n->rx, sizeof(n->rx),
			       &total, &status, true);
	mimc_wipe(args, NTAG424_NFCS_WR_ARGS_MAX);
	if (ret != 0) {
		return nw_xchg_fail(w, ret);
	}
	if (status != RSP_OK) {
		return nw_status_fail(n, w, status);
	}
	if (n->session.valid) {
		n->cmd_ctr++;
	}
	return 0;
}

/* Read back one chunk and compare it with the source. @return 0; the write's error */
static __noinline int nw_verify_chunk(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
				      const struct ntag424_data *src,
				      const struct ntag424_data *card, uint16_t off, size_t len,
				      struct ntag424_nfcs_wr *w)
{
	const uint8_t comm = (uint8_t)(card->file_comm & COMM_MASK);
	uint8_t b[SEC_MAC_MAX];
	size_t got = 0U;
	int ret;

	if (n->session.valid && (comm != 0U)) {
		ret = n424_secure_read(io, n, comm == COMM_FULL, off, (uint32_t)len, b, &got);
		if (ret != 0) {
			return nw_xchg_fail(w, ret);
		}
	} else {
		uint8_t hdr[SEC_HDR_MAX];
		size_t total = 0U;
		uint8_t status = 0U;

		hdr[0] = NTAG424_FILE_ID;
		n424_put_le3(&hdr[1], off);
		n424_put_le3(&hdr[4], (uint32_t)len);
		ret = n424_native(io, n, CMD_READ_DATA, hdr, sizeof(hdr), b, sizeof(b), &total,
				  &status);
		if (ret != 0) {
			return nw_xchg_fail(w, ret);
		}
		if (status != RSP_OK) {
			return nw_status_fail(n, w, status);
		}
		got = MIN(total, sizeof(b));
	}
	if ((got != len) || (memcmp(b, &src->file[off], len) != 0)) {
		w->reason = (uint8_t)MIMC_WRITE_R_VERIFY;
		return -EIO;
	}
	return 0;
}

static int nw_run(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		  const struct ntag424_data *src, struct ntag424_data *card,
		  struct ntag424_nfcs_wr *w)
{
	const uint16_t size = src->file_size;
	uint16_t off = 0U;
	size_t len;
	int ret = nw_open(io, n, src, card, w);
	/* the file's setting, read by nw_open */
	const uint8_t comm = (uint8_t)(card->file_comm & COMM_MASK);

	while ((ret == 0) && (off < size)) {
		len = nw_chunk(n, card, (size_t)size - off);
		w->at = off;
		if (n->session.valid && (comm != 0U)) {
			ret = nw_write_secure(io, n, src, off, len, comm == COMM_FULL, w);
		} else {
			ret = nw_write_plain(io, n, src, off, len, w);
		}
		if (ret == 0) {
			off = (uint16_t)(off + len);
			w->done = off;
			w->at = -1;
		}
	}
	off = 0U;
	while ((ret == 0) && (off < size)) {
		len = nw_chunk(n, card, (size_t)size - off);
		w->at = off;
		ret = nw_verify_chunk(io, n, src, card, off, len, w);
		if (ret == 0) {
			off = (uint16_t)(off + len);
		}
	}
	if (ret == 0) {
		w->verified = true;
		w->at = -1;
	}
	return ret;
}

int ntag424_nfcs_write(const struct mimc_nfcs_io *io, struct ntag424_nfcs *n,
		       const struct ntag424_data *src, struct ntag424_data *card,
		       struct ntag424_nfcs_wr *w)
{
	int ret;

	(void)memset(w, 0, sizeof(*w));
	w->at = -1;
	if ((src == NULL) || (src->file_size == 0U) || (src->file_size > NTAG424_FILE_MAX)) {
		w->reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
		return -ENODATA;
	}
	w->total = src->file_size;
	n424_wipe(n);
	ret = nw_run(io, n, src, card, w);
	n424_wipe(n);
	mimc_wipe(n->wr_args, sizeof(n->wr_args));
	return ret;
}
