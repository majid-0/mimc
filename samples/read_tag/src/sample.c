/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * read_tag: the read, and a small NDEF record walker. The library has no public
 * record walker yet (planned); this one handles short records (SR) of one
 * message and refuses everything else. On a Type 2 tag (Ultralight / NTAG) the
 * message is taken out of the page image the read returns (NFC Forum Type 2 Tag
 * 1.0 s2.3 and s2.3.4: capability container in page 3, TLV blocks from page 4).
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_svc.h>
#include <mimc/protocols/mf_ultralight.h>
#include <mimc/protocols/type4.h>

#include "sample.h"

/* NDEF record header flags (NFC Forum NDEF 1.0 s3.2). */
#define F_MB  0x80U
#define F_ME  0x40U
#define F_CF  0x20U
#define F_SR  0x10U
#define F_IL  0x08U
#define TNF_M 0x07U
#define TNF_WELL_KNOWN 0x01U

/* URI identifier codes 0x00..0x23 (NFC Forum URI RTD table 3). */
static const char *const uri_prefix[] = {
	"", "http://www.", "https://www.", "http://", "https://", "tel:", "mailto:",
	"ftp://anonymous:anonymous@", "ftp://ftp.", "ftps://", "sftp://", "smb://", "nfs://",
	"ftp://", "dav://", "news:", "telnet://", "imap:", "rtsp://", "urn:", "pop:", "sip:",
	"sips:", "tftp:", "btspp://", "btl2cap://", "btgoep://", "tcpobex://", "irdaobex://",
	"file://", "urn:epc:id:", "urn:epc:tag:", "urn:epc:pat:", "urn:epc:raw:", "urn:epc:",
	"urn:nfc:",
};

struct sink {
	char *buf;
	size_t cap;
	size_t pos;
	bool full;
};

static __printf_like(2, 3) void put(struct sink *s, const char *fmt, ...);

static void put(struct sink *s, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (s->full) {
		return;
	}
	va_start(ap, fmt);
	n = vsnprintf(&s->buf[s->pos], s->cap - s->pos, fmt, ap);
	va_end(ap);
	if ((n < 0) || ((size_t)n >= (s->cap - s->pos))) {
		s->full = true;
		s->buf[s->pos] = '\0';
	} else {
		s->pos += (size_t)n;
	}
}

/* Append @p n payload bytes as text; a byte that is not printable ASCII is '.'. */
static void put_text(struct sink *s, const uint8_t *p, size_t n)
{
	for (size_t i = 0U; i < n; i++) {
		put(s, "%c", ((p[i] >= 0x20U) && (p[i] < 0x7FU)) ? (char)p[i] : '.');
	}
}

/* Walk the message @p m of @p len bytes. 0, or -EBADMSG for anything not a well-formed
 * message of short records; every read is bounded by @p len before it happens.
 */
static int walk(struct sink *s, const uint8_t *m, size_t len)
{
	size_t pos = 0U;
	uint32_t n = 0U;
	bool last = false;

	while (!last) {
		uint8_t flags, tlen, tnf;
		size_t plen, ilen, need;
		const uint8_t *type, *pl;

		if ((len - pos) < 3U) {
			return -EBADMSG;
		}
		flags = m[pos];
		tnf = flags & TNF_M;
		if ((((flags & F_MB) != 0U) != (n == 0U)) || ((flags & (F_CF | F_SR)) != F_SR) ||
		    (tnf > 0x06U)) {
			return -EBADMSG;
		}
		tlen = m[pos + 1U];
		plen = m[pos + 2U];
		pos += 3U;
		ilen = 0U;
		if ((flags & F_IL) != 0U) {
			if ((len - pos) < 1U) {
				return -EBADMSG;
			}
			ilen = m[pos];
			pos++;
		}
		need = (size_t)tlen + ilen + plen;
		if ((len - pos) < need) {
			return -EBADMSG;
		}
		type = &m[pos];
		pl = &m[pos + tlen + ilen];
		pos += need;
		last = (flags & F_ME) != 0U;
		n++;
		if ((tnf == TNF_WELL_KNOWN) && (tlen == 1U) && (type[0] == (uint8_t)'T')) {
			const size_t lang = (plen > 0U) ? (size_t)(pl[0] & 0x3FU) : 0U;

			if ((plen == 0U) || ((1U + lang) > plen)) {
				return -EBADMSG;
			}
			put(s, "Record %u: T ", n);
			put_text(s, &pl[1U + lang], plen - 1U - lang);
			put(s, "\n");
		} else if ((tnf == TNF_WELL_KNOWN) && (tlen == 1U) && (type[0] == (uint8_t)'U')) {
			if ((plen == 0U) || (pl[0] >= ARRAY_SIZE(uri_prefix))) {
				return -EBADMSG;
			}
			put(s, "Record %u: U %s", n, uri_prefix[pl[0]]);
			put_text(s, &pl[1], plen - 1U);
			put(s, "\n");
		} else {
			put(s, "Record %u: TNF %u, %u payload bytes\n", n, tnf, (uint32_t)plen);
		}
	}
	/* Bytes after the ME record are not part of the message. */
	return (pos == len) ? 0 : -EBADMSG;
}

/* Type 2 Tag layout (NFC Forum Type 2 Tag 1.0 s2.3, s2.3.4). */
#define T2T_CC_PAGE    3U
#define T2T_CC_MAGIC   0xE1U
#define T2T_DATA_PAGE  4U
#define T2T_TLV_NULL   0x00U
#define T2T_TLV_NDEF   0x03U
#define T2T_TLV_TERM   0xFEU
#define T2T_LEN_3BYTE  0xFFU

/* Find the NDEF message TLV in the data area of the Ultralight page image @p d (only the
 * pages read count). 1 and @p msg/@p len set: a message (it may be empty); 0: no NDEF TLV
 * or no capability container; -EBADMSG: a TLV runs past the data read.
 */
static int t2t_ndef(const struct mf_ultralight_data *d, const uint8_t **msg, size_t *len)
{
	const uint8_t *cc = d->page[T2T_CC_PAGE];
	const uint8_t *area = d->page[T2T_DATA_PAGE];
	size_t size, pos = 0U;

	if ((d->pages_read <= T2T_DATA_PAGE) || (cc[0] != T2T_CC_MAGIC)) {
		return 0;
	}
	/* CC byte 2: data area size / 8; bounded by the pages read and the model. */
	size = (size_t)cc[2] * 8U;
	size = MIN(size, (size_t)(d->pages_read - T2T_DATA_PAGE) * MF_UL_PAGE_SIZE);
	while (pos < size) {
		const uint8_t t = area[pos];
		size_t l;

		pos++;
		if (t == T2T_TLV_NULL) {
			continue;
		}
		if (t == T2T_TLV_TERM) {
			return 0;
		}
		if (pos >= size) {
			return -EBADMSG;
		}
		l = area[pos];
		pos++;
		if (l == T2T_LEN_3BYTE) {
			if ((size - pos) < 2U) {
				return -EBADMSG;
			}
			l = ((size_t)area[pos] << 8) | (size_t)area[pos + 1U];
			pos += 2U;
		}
		if ((size - pos) < l) {
			return -EBADMSG;
		}
		if (t == T2T_TLV_NDEF) {
			*msg = &area[pos];
			*len = l;
			return 1;
		}
		pos += l;
	}
	return 0;
}

int sample_read_once(const struct device *radio, k_timeout_t timeout, char *out, size_t cap)
{
	static struct mimc_card dev;
	struct mimc_svc_card info;
	struct sink s = {.buf = out, .cap = cap};
	size_t uid_len = 0U;
	const uint8_t *uid;
	const struct type4_data *t4;
	const uint8_t *msg = NULL;
	size_t len = 0U;
	bool bad = false;
	size_t mark;
	int ret;

	if ((out == NULL) || (cap == 0U)) {
		return -EINVAL;
	}
	out[0] = '\0';
	ret = mimc_svc_clone(radio, &dev, NULL, timeout, &info);
	if (ret == -ETIMEDOUT) {
		put(&s, "No tag\n");
		return s.full ? -ENOSPC : -ETIMEDOUT;
	}
	if (info.n == 0U) {
		return ret;
	}
	uid = mimc_card_uid(&dev, &uid_len);
	put(&s, "Tag: %s UID", mimc_protocol_name(info.protocols[0]));
	for (size_t i = 0U; (uid != NULL) && (i < uid_len); i++) {
		put(&s, " %02X", uid[i]);
	}
	put(&s, "\n");
	if (ret != 0) {
		return s.full ? -ENOSPC : ret;
	}
	if (mimc_card_protocol(&dev) == MIMC_PROTOCOL_TYPE4) {
		t4 = &mimc_card_data(&dev)->type4;
		msg = t4->ndef;
		len = t4->ndef_len;
		bad = (t4->ndef_read < t4->ndef_len) || (t4->ndef_len > sizeof(t4->ndef));
	} else if (mimc_card_protocol(&dev) == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		const int found = t2t_ndef(&mimc_card_data(&dev)->mf_ultralight, &msg, &len);

		bad = found < 0;
	} else {
		put(&s, "NDEF not read for this protocol\n");
		return s.full ? -ENOSPC : 0;
	}
	mark = s.pos;
	if (!bad && (len == 0U)) {
		put(&s, "No NDEF message\n");
		return s.full ? -ENOSPC : 0;
	}
	if (!bad) {
		/* The length first, so it follows the Tag line however many records come. */
		put(&s, "NDEF message: %u bytes\n", (uint32_t)len);
	}
	if (bad || (walk(&s, msg, len) != 0)) {
		/* Fail closed: drop the records printed before the bad one. */
		s.pos = mark;
		s.full = false;
		out[mark] = '\0';
		put(&s, "Bad NDEF message\n");
		return s.full ? -ENOSPC : -EBADMSG;
	}
	return s.full ? -ENOSPC : 0;
}
