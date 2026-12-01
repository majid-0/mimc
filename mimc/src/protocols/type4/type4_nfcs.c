/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Type 4 Tag detection, read and write on a zephyr-nfc-stack ISO-DEP target. The Type 4 commands
 * are mimc's own, sent through mimc_nfcs_apdu() (NFC Forum
 * T4T v2.0, mimc/src/protocols/type4/API.md): SELECT the NDEF application (v2, then v1), SELECT
 * and READ the capability container, SELECT the NDEF file by the CC's file id, READ NLEN and the
 * message in chunks bounded by MLe and by the target's limit; a write is UPDATE BINARY of NLEN 0,
 * the message in chunks bounded by MLc, NLEN last, then the message read back. The stack's own
 * Type 4 tag layer is not used.
 *
 * A stack session ends when the card leaves:
 * - no field cycle and no resume: a silent card is returned as -ETIMEDOUT (and a write says how
 *   far it got); there is no CARD_LOST or ANOTHER_CARD;
 * - a status word that is not 9000 where the step needs it is -EPROTO, not -EIO:
 *   on this path -EIO is the chip in FAULT and ends the session (mimc_nfcs_ends()).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>
#include <mimc/protocols/type4.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/type4/type4_priv.h"

#define CLA_ISO       0x00U
#define INS_SELECT    0xA4U
#define INS_READ      0xB0U
#define INS_UPDATE    0xD6U
#define P1_BY_NAME    0x04U
#define P2_NO_FCI     0x0CU
#define HEAD          4U /* CLA INS P1 P2 */
#define HEAD_LC       5U /* and Lc */
#define SW_LEN        2U
#define SW_OK         0x9000U
#define SW_SECURITY   0x6982U
#define SW_CONDITIONS 0x6985U
#define SW_NOT_FOUND  0x6A82U
#define NAME_LEN      7U
#define OFFSET_MAX    32767U /* P1 P2 hold 15 bits of offset (bit 8 of P1 = short EF id) */
#define LE_SHORT_MAX  256U   /* a longer Le needs the extended form */
#define CC_MAX        64U    /* at most this many bytes of CC are read */
#define NDEF_MAX      ((uint32_t)CONFIG_MIMC_TYPE4_NDEF_MAX)
#define RX_MAX        ((uint32_t)CONFIG_MIMC_ISO14443_4A_APDU_MAX)
#define TX_MAX        (HEAD_LC + (uint32_t)TYPE4_MLC_DEFAULT)

BUILD_ASSERT(TX_MAX >= (HEAD_LC + NAME_LEN + 1U), "a SELECT by name fits the command buffer");

static const uint8_t aid_v2[NAME_LEN] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};
static const uint8_t aid_v1[NAME_LEN] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x00};

/* The runner thread's, one family call at a time; off its stack. */
struct t4 {
	const struct mimc_nfcs_io *io;
	uint8_t tx[TX_MAX];
	uint8_t rx[RX_MAX];
	size_t n;    /* data bytes of the last answer, before its status word */
	uint16_t sw; /* its status word */
	uint8_t cc[CC_MAX];
	size_t cc_got;
	struct type4_cc_fields ccv; /* the card's CC, decoded */
};

/* Why the card could not be opened (open_card()). */
enum t4_open {
	T4_OPEN_OK,
	T4_OPEN_NOT_FOUND, /* 6A82 at a SELECT: no NDEF application or no CC file */
	T4_OPEN_REFUSED,   /* another status word, or an answer of the wrong size */
	T4_OPEN_BAD_CC,    /* a CC that T4TOP does not allow */
};

static uint16_t be16(const uint8_t *b)
{
	return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
}

/* Send the command of @p len bytes in t->tx. @return 0, t->sw and t->n set; -EMSGSIZE when the
 * command is over the target's limit (nothing is sent); the exchange's error.
 */
static int xchg(struct t4 *t, size_t len)
{
	size_t got = 0U;
	int ret = -EMSGSIZE;

	if ((t->io->max_xfer == 0U) || (len <= t->io->max_xfer)) {
		ret = mimc_nfcs_apdu(t->io, t->tx, len, t->rx, sizeof(t->rx), &got);
	}
	if (ret == 0) {
		t->sw = mimc_nfcs_sw(t->rx, got);
		t->n = got - SW_LEN;
	}
	return ret;
}

static size_t head(struct t4 *t, uint8_t ins, uint8_t p1, uint8_t p2)
{
	t->tx[0] = CLA_ISO;
	t->tx[1] = ins;
	t->tx[2] = p1;
	t->tx[3] = p2;
	return HEAD;
}

/* The target's room for the answer to a READ (Le bytes and their status word), and for the data
 * of an UPDATE (the command's header and Lc left out). A target that carries a SELECT by name
 * (13 bytes) leaves at least 8 bytes of data and 11 of answer, so neither is 0.
 */
static uint32_t le_bound(const struct t4 *t)
{
	const uint32_t room = (t->io->max_xfer != 0U) ? MIN((uint32_t)t->io->max_xfer, RX_MAX) : RX_MAX;

	return room - SW_LEN;
}

static uint32_t lc_bound(const struct t4 *t)
{
	const uint32_t room = (t->io->max_xfer != 0U) ? MIN((uint32_t)t->io->max_xfer, TX_MAX) : TX_MAX;

	return room - HEAD_LC;
}

static int select_app(struct t4 *t, bool v1)
{
	size_t n = head(t, INS_SELECT, P1_BY_NAME, 0x00U);

	t->tx[n] = (uint8_t)NAME_LEN;
	n += 1U;
	(void)memcpy(&t->tx[n], v1 ? aid_v1 : aid_v2, NAME_LEN);
	n += NAME_LEN;
	if (!v1) {
		t->tx[n] = 0x00U; /* the v2 name has Le 00, the v1 name none */
		n += 1U;
	}
	return xchg(t, n);
}

static int select_file(struct t4 *t, uint16_t id)
{
	const size_t n = head(t, INS_SELECT, 0x00U, P2_NO_FCI);

	t->tx[n] = 0x02U;
	t->tx[n + 1U] = (uint8_t)(id >> 8);
	t->tx[n + 2U] = (uint8_t)(id & 0xFFU);
	return xchg(t, n + 3U);
}

/* READ BINARY of @p le bytes at file offset @p off: short Le up to 256, extended above. */
static int read_binary(struct t4 *t, uint32_t off, uint32_t le)
{
	size_t n = head(t, INS_READ, (uint8_t)(off >> 8), (uint8_t)(off & 0xFFU));

	if (le <= LE_SHORT_MAX) {
		t->tx[n] = (uint8_t)le; /* 256 is 00 */
		n += 1U;
	} else {
		t->tx[n] = 0x00U;
		t->tx[n + 1U] = (uint8_t)(le >> 8);
		t->tx[n + 2U] = (uint8_t)(le & 0xFFU);
		n += 3U;
	}
	return xchg(t, n);
}

static int update_binary(struct t4 *t, uint32_t off, const uint8_t *d, size_t len)
{
	size_t n = head(t, INS_UPDATE, (uint8_t)(off >> 8), (uint8_t)(off & 0xFFU));

	t->tx[n] = (uint8_t)len;
	n += 1U;
	(void)memcpy(&t->tx[n], d, len);
	return xchg(t, n + len);
}

/* The last answer is 9000 and carries @p le bytes. */
static bool answered(const struct t4 *t, uint32_t le)
{
	return (t->sw == SW_OK) && (t->n == le);
}

/* The status word of a SELECT or of a READ the card must answer, as a reason. */
static enum t4_open verdict(const struct t4 *t)
{
	enum t4_open why = T4_OPEN_OK;

	if (t->sw == SW_NOT_FOUND) {
		why = T4_OPEN_NOT_FOUND;
	} else if (t->sw != SW_OK) {
		why = T4_OPEN_REFUSED;
	} else {
		/* 9000 */
	}
	return why;
}

/* READ the CC into t->cc: its length, then the first 15 bytes (the spec minimum, which every card
 * answers), then, while the NDEF File Control TLV is not inside what was read, the rest in
 * requests of at most the card's MLe, up to CCLEN and at most CC_MAX bytes. A file that ends
 * early, an MLe under the spec's 000Fh minimum or no TLV in the capped CC is a bad CC.
 */
static int read_cc(struct t4 *t, enum t4_open *why)
{
	uint32_t total = 0U;
	bool found = false;
	int ret = read_binary(t, 0U, TYPE4_NLEN_SIZE);

	t->cc_got = 0U;
	if (ret == 0) {
		*why = answered(t, TYPE4_NLEN_SIZE) ? T4_OPEN_OK : T4_OPEN_REFUSED;
	}
	if ((ret == 0) && (*why == T4_OPEN_OK)) {
		total = MIN((uint32_t)be16(t->rx), (uint32_t)CC_MAX);
		*why = (be16(t->rx) < TYPE4_CC_SIZE) ? T4_OPEN_BAD_CC : T4_OPEN_OK;
	}
	while ((ret == 0) && (*why == T4_OPEN_OK) && !found) {
		const uint32_t mle = (t->cc_got >= 5U) ? be16(&t->cc[3]) : (uint32_t)TYPE4_CC_SIZE;
		const uint32_t le = (t->cc_got == 0U) ? MIN(total, (uint32_t)TYPE4_CC_SIZE)
						       : MIN(total - t->cc_got, MAX(mle, 1U));

		ret = read_binary(t, (uint32_t)t->cc_got, le);
		if (ret != 0) {
			continue;
		}
		if ((t->sw != SW_OK) || (t->n > le)) {
			*why = (t->cc_got == 0U) ? T4_OPEN_REFUSED : T4_OPEN_BAD_CC;
		} else {
			(void)memcpy(&t->cc[t->cc_got], t->rx, t->n);
			t->cc_got += t->n;
			found = (type4_cc_decode(t->cc, t->cc_got, &t->ccv) == 0);
			if (!found && ((t->n < le) || (t->cc_got >= total) ||
				       (be16(&t->cc[3]) < TYPE4_CC_SIZE))) {
				*why = T4_OPEN_BAD_CC;
			}
		}
	}
	return ret;
}

/* SELECT the NDEF application (the v2 name, the v1 name when v2 is refused), SELECT the CC file
 * and read it. @return the exchange's error; else 0 and @p why, with t->ccv the card's CC.
 */
static int open_card(struct t4 *t, enum t4_open *why)
{
	int ret = select_app(t, false);

	*why = T4_OPEN_OK;
	if ((ret == 0) && (t->sw != SW_OK)) {
		ret = select_app(t, true);
	}
	if (ret == 0) {
		*why = verdict(t);
	}
	if ((ret == 0) && (*why == T4_OPEN_OK)) {
		ret = select_file(t, TYPE4_CC_FILE_ID);
		if (ret == 0) {
			*why = verdict(t);
		}
	}
	if ((ret == 0) && (*why == T4_OPEN_OK)) {
		ret = read_cc(t, why);
	}
	return ret;
}

/* SELECT the NDEF file the CC names. @return 0; -EPROTO a refusal; the exchange's error */
static int select_ndef(struct t4 *t)
{
	int ret = select_file(t, t->ccv.file_id);

	if ((ret == 0) && (t->sw != SW_OK)) {
		ret = -EPROTO;
	}
	return ret;
}

/* READ NLEN. @return 0, @p nlen; -EPROTO a refusal or an answer of the wrong size; the error */
static int read_nlen(struct t4 *t, uint16_t *nlen)
{
	int ret = read_binary(t, 0U, TYPE4_NLEN_SIZE);

	if (ret == 0) {
		if (answered(t, TYPE4_NLEN_SIZE)) {
			*nlen = be16(t->rx);
		} else {
			ret = -EPROTO;
		}
	}
	return ret;
}

int type4_nfcs_detect(const struct mimc_nfcs_io *io)
{
	/* The runner thread's, one probe at a time. */
	static struct t4 t;
	bool found = false;
	int ret;

	t.io = io;
	t.sw = 0U;
	ret = select_app(&t, false);
	if ((ret == 0) && (t.sw != SW_OK)) {
		ret = select_app(&t, true);
	}
	/* A DESFire EV2 answers any SELECT by name 9000: only a CC that parses proves the NDEF
	 * application.
	 */
	if ((ret == 0) && (t.sw == SW_OK)) {
		ret = select_file(&t, TYPE4_CC_FILE_ID);
	}
	if ((ret == 0) && (t.sw == SW_OK)) {
		ret = read_binary(&t, 0U, TYPE4_CC_SIZE);
	}
	if (ret == 0) {
		found = answered(&t, TYPE4_CC_SIZE);
		if (found) {
			found = (type4_cc_check(t.rx, t.n) == 0);
		}
	} else if (!mimc_nfcs_ends(ret)) {
		ret = 0; /* the card fell silent or answered badly: not Type 4 */
	} else {
		/* the session ends */
	}
	return (ret == 0) ? (found ? 1 : 0) : ret;
}

/* The message into the model in chunks of at most MLe and the target's room; a message over what
 * the model holds, or over the offset P1 P2 reach, leaves a partial card.
 */
static int read_message(struct t4 *t, struct type4_data *d)
{
	uint16_t nlen = 0U;
	uint32_t off = 0U;
	int ret = read_nlen(t, &nlen);

	if (ret == 0) {
		d->ndef_len = nlen;
		d->ndef_read = 0U;
		if ((uint32_t)nlen > ((uint32_t)d->ndef_max_len - TYPE4_NLEN_SIZE)) {
			/* more than the file holds: not a valid NDEF file (checked before NDEF_MAX caps
			 * the read, so that a real partial card passes)
			 */
			d->ndef_len = 0U;
			ret = -EBADMSG;
		}
	}
	while ((ret == 0) && (off < MIN((uint32_t)d->ndef_len, NDEF_MAX))) {
		const uint32_t target = MIN((uint32_t)d->ndef_len, NDEF_MAX);
		const uint32_t file_off = TYPE4_NLEN_SIZE + off;
		const uint32_t room = (file_off < OFFSET_MAX) ? (OFFSET_MAX - file_off) : 0U;
		const uint32_t le = MIN(MIN((uint32_t)d->mle, le_bound(t)), MIN(target - off, room));

		if (le == 0U) {
			break; /* the P1 P2 limit: a partial card, as at NDEF_MAX */
		}
		ret = read_binary(t, file_off, le);
		if ((ret == 0) && !answered(t, le)) {
			ret = -EPROTO;
		}
		if (ret == 0) {
			(void)memcpy(&d->ndef[off], t->rx, t->n);
			off += t->n;
			d->ndef_read = (uint16_t)off;
		}
	}
	return ret;
}

int type4_nfcs_read(const struct mimc_nfcs_io *io, struct mimc_card *dev)
{
	/* The runner thread's, one read at a time. */
	static struct t4 t;
	struct type4_data *d = &dev->data.type4;
	enum t4_open why = T4_OPEN_OK;
	int ret;

	t.io = io;
	ret = open_card(&t, &why);
	if (ret == 0) {
		if (why == T4_OPEN_BAD_CC) {
			ret = -EBADMSG;
		} else if (why != T4_OPEN_OK) {
			ret = -EPROTO;
		} else {
			/* the CC is usable */
		}
	}
	if (ret == 0) {
		(void)type4_cc_parse(d, t.cc, t.cc_got); /* the CC fields of the model: the same CC */
		ret = (t.ccv.read_lock != TYPE4_ACCESS_OPEN) ? -EACCES : 0;
	}
	if (ret == 0) {
		ret = select_ndef(&t);
	}
	if (ret == 0) {
		ret = read_message(&t, d);
	}
	return ret;
}

bool type4_nfcs_writable(const struct mimc_card *src)
{
	return (src != NULL) && (src->protocol == MIMC_PROTOCOL_TYPE4);
}

int type4_nfcs_write_check(const struct mimc_card *src, uint8_t *reason, uint16_t *detail)
{
	const struct type4_data *s = &src->data.type4;
	int ret = 0;

	if (s->ndef_read < s->ndef_len) {
		*reason = (uint8_t)MIMC_WRITE_R_PARTIAL_FILE;
		*detail = s->ndef_read;
		ret = -ENODATA;
	} else if (!type4_nfcs_writable(src)) {
		*reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
		ret = -ENOTSUP;
	} else {
		/* the message is whole */
	}
	return ret;
}

static int t4_refuse(struct mimc_protocol_write_view *rep, enum mimc_write_reason reason, int err)
{
	rep->reason = (uint8_t)reason;
	return err;
}

static bool t4_same_uid(const struct nfcs_target *target, const struct iso14443_3a_data *a)
{
	return (a->uid_len == target->id_len) && (a->uid_len <= sizeof(a->uid)) &&
	       (memcmp(a->uid, target->id, a->uid_len) == 0);
}

/* Index of the first byte of @p got (@p n) that differs from @p want, or @p n. */
static uint32_t t4_first_diff(const uint8_t *got, const uint8_t *want, uint32_t n)
{
	uint32_t i = 0U;

	while ((i < n) && (got[i] == want[i])) {
		i++;
	}
	return i;
}

/* The CC of the card for this write: write access open, read access open (the read-back needs
 * it), and a file that holds the message and its NLEN.
 */
static int w_check_cc(const struct t4 *t, const struct type4_data *s,
		      struct mimc_protocol_write_view *rep)
{
	const struct type4_cc_fields *f = &t->ccv;
	const uint32_t limit = MIN((uint32_t)f->max_len, OFFSET_MAX + 1U);
	int ret = 0;

	if (f->write_lock != TYPE4_ACCESS_OPEN) {
		rep->detail = f->write_lock;
		ret = t4_refuse(rep, MIMC_WRITE_R_READ_ONLY, -EROFS);
	} else if (f->read_lock != TYPE4_ACCESS_OPEN) {
		ret = t4_refuse(rep, MIMC_WRITE_R_LOCKED, -EACCES);
	} else if (((uint32_t)s->ndef_len + TYPE4_NLEN_SIZE) > limit) {
		rep->detail = (uint16_t)limit; /* the card's maximum, NLEN included */
		ret = t4_refuse(rep, MIMC_WRITE_R_TOO_LARGE, -EFBIG);
	} else {
		/* the file takes the message */
	}
	return ret;
}

/* Another card than the file's holds a message of the file's length: it must be the file's
 * message (a rerun of a write that went through but was not verified).
 */
static int w_blank(struct t4 *t, const struct type4_data *s, struct mimc_protocol_write_view *rep)
{
	uint32_t off = 0U;
	int ret = 0;

	while ((ret == 0) && (off < s->ndef_len)) {
		const uint32_t le = MIN(MIN((uint32_t)t->ccv.mle, le_bound(t)), s->ndef_len - off);

		ret = read_binary(t, TYPE4_NLEN_SIZE + off, le);
		if ((ret == 0) && !answered(t, le)) {
			rep->detail = (uint16_t)off; /* the card cannot show it */
			ret = t4_refuse(rep, MIMC_WRITE_R_UID_MISMATCH, -EPERM);
		} else if (ret == 0) {
			const uint32_t at = t4_first_diff(t->rx, &s->ndef[off], le);

			if (at < le) {
				rep->detail = (uint16_t)(off + at);
				ret = t4_refuse(rep, MIMC_WRITE_R_UID_MISMATCH, -EPERM);
			} else {
				off += le;
			}
		} else {
			/* the exchange's error */
		}
	}
	return ret;
}

/* The card is open and its CC suits the write: select the NDEF file and look at NLEN. A card of
 * another UID than the file's must hold no message, or exactly the file's.
 */
static int w_open(struct t4 *t, const struct type4_data *s, bool same_card,
		  struct mimc_protocol_write_view *rep)
{
	enum t4_open why = T4_OPEN_OK;
	uint16_t nlen = 0U;
	int ret = open_card(t, &why);

	if (ret == 0) {
		if (why == T4_OPEN_REFUSED) {
			ret = -EPROTO;
		} else if (why != T4_OPEN_OK) {
			ret = t4_refuse(rep, MIMC_WRITE_R_NOT_FORMATTED, -ENOTSUP);
		} else {
			ret = w_check_cc(t, s, rep);
		}
	}
	if (ret == 0) {
		ret = select_file(t, t->ccv.file_id);
		if (ret == 0) {
			why = verdict(t);
			if (why == T4_OPEN_NOT_FOUND) {
				ret = t4_refuse(rep, MIMC_WRITE_R_NOT_FORMATTED, -ENOTSUP);
			} else if (why != T4_OPEN_OK) {
				ret = -EPROTO;
			} else {
				/* selected */
			}
		}
	}
	if (ret == 0) {
		ret = read_nlen(t, &nlen);
	}
	if ((ret == 0) && !same_card && (nlen != 0U)) {
		ret = (nlen == s->ndef_len) ? w_blank(t, s, rep)
					    : t4_refuse(rep, MIMC_WRITE_R_UID_MISMATCH, -EPERM);
	}
	return ret;
}

/* The outcome of an UPDATE BINARY: 9000 is the only success. A security or conditions status is
 * the card refusing the write (LOCKED); any other status word is not a refusal of the file's lock.
 */
static int w_update(const struct t4 *t, int ret, struct mimc_protocol_write_view *rep)
{
	int r = ret;

	if (r == 0) {
		if ((t->sw == SW_SECURITY) || (t->sw == SW_CONDITIONS)) {
			r = t4_refuse(rep, MIMC_WRITE_R_LOCKED, -EACCES);
		} else if (t->sw != SW_OK) {
			r = -EPROTO;
		} else {
			/* acknowledged */
		}
	}
	return r;
}

/* NLEN 0, the message, NLEN: until the last UPDATE the card presents an empty, valid NDEF. */
static int w_message(struct t4 *t, const struct type4_data *s, struct mimc_protocol_write_view *rep)
{
	static const uint8_t zero[TYPE4_NLEN_SIZE] = {0x00U, 0x00U};
	const uint8_t nlen[TYPE4_NLEN_SIZE] = {(uint8_t)(s->ndef_len >> 8),
					       (uint8_t)(s->ndef_len & 0xFFU)};
	uint32_t done = 0U;
	int ret;

	rep->header_cleared = true; /* from the send on: it may have landed */
	ret = w_update(t, update_binary(t, 0U, zero, TYPE4_NLEN_SIZE), rep);
	if (ret == -EACCES) {
		rep->header_cleared = false; /* the card refused it: nothing was written */
	}
	while ((ret == 0) && (done < s->ndef_len)) {
		const uint32_t chunk = MIN(MIN((uint32_t)t->ccv.mlc, lc_bound(t)),
					   MIN(s->ndef_len - done, (uint32_t)TYPE4_MLC_DEFAULT));

		rep->at = (int32_t)done; /* from the send until its ACK */
		ret = w_update(t, update_binary(t, TYPE4_NLEN_SIZE + done, &s->ndef[done], chunk), rep);
		if (ret == 0) {
			done += chunk;
			rep->done = (uint16_t)done;
			rep->at = -1;
		}
	}
	if (ret == 0) {
		ret = w_update(t, update_binary(t, 0U, nlen, TYPE4_NLEN_SIZE), rep);
		rep->header_cleared = (ret != 0) && rep->header_cleared;
	}
	return ret;
}

/* Read NLEN and the message back and compare them with the file. */
static int w_verify(struct t4 *t, const struct type4_data *s, struct mimc_protocol_write_view *rep)
{
	uint32_t off = 0U;
	int ret = read_binary(t, 0U, TYPE4_NLEN_SIZE);

	if ((ret == 0) && (!answered(t, TYPE4_NLEN_SIZE) || (be16(t->rx) != s->ndef_len))) {
		rep->at = -1;
		ret = t4_refuse(rep, MIMC_WRITE_R_VERIFY, -EIO);
	}
	while ((ret == 0) && (off < s->ndef_len)) {
		const uint32_t le = MIN(MIN((uint32_t)t->ccv.mle, le_bound(t)), s->ndef_len - off);

		ret = read_binary(t, TYPE4_NLEN_SIZE + off, le);
		if ((ret == 0) && !answered(t, le)) {
			rep->at = (int32_t)off;
			ret = t4_refuse(rep, MIMC_WRITE_R_VERIFY, -EIO);
		} else if (ret == 0) {
			const uint32_t at = t4_first_diff(t->rx, &s->ndef[off], le);

			if (at < le) {
				const uint32_t differs_at = off + at;

				rep->at = (int32_t)differs_at;
				ret = t4_refuse(rep, MIMC_WRITE_R_VERIFY, -EIO);
			} else {
				off += le;
			}
		} else {
			/* the exchange's error */
		}
	}
	rep->verified = (ret == 0);
	return ret;
}

int type4_nfcs_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		     const struct mimc_card *src, struct mimc_protocol_write_view *rep)
{
	/* The runner thread's: one write at a time. */
	static struct t4 t;
	const struct type4_data *s = &src->data.type4;
	int ret = 0;

	rep->unit = (uint8_t)MIMC_PROTOCOL_WRITE_BYTE;
	rep->first = 0U;
	rep->last = (s->ndef_len > 0U) ? (uint16_t)(s->ndef_len - 1U) : 0U;
	rep->at = -1;
	rep->header_cleared = false;
	rep->uid_len = (uint8_t)MIN((size_t)target->id_len, sizeof(rep->uid));
	(void)memcpy(rep->uid, target->id, rep->uid_len);
	ret = type4_nfcs_write_check(src, &rep->reason, &rep->detail);
	if (ret != 0) {
		return ret;
	}
	if (target->protocol != NFCS_PROTO_ISO_DEP) {
		return t4_refuse(rep, MIMC_WRITE_R_TYPE_MISMATCH, -ENODEV);
	}
	t.io = io;
	ret = w_open(&t, s, t4_same_uid(target, &s->iso14443_4a.iso14443_3a), rep);
	if (ret == 0) {
		ret = w_message(&t, s, rep);
	}
	if (ret == 0) {
		ret = w_verify(&t, s, rep);
	}
	if (ret == 0) {
		rep->reason = (uint8_t)MIMC_WRITE_R_NONE;
	}
	return ret;
}
