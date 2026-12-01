/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* loyalty_card: read the text record "stamps=<n>" of an NTAG, add one, write it back. */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_ndef_build.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_svc.h>
#include <mimc/mimc_writer.h>
#include <mimc/protocols/mf_ultralight.h>

#include "sample.h"

#define SAMPLE_FIRST_PAGE 4U

/* NTAG216 has user pages up to 225: the model must hold them (the default is 256). */
BUILD_ASSERT(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES >= 227,
	     "CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES must cover NTAG216 (page 226)");
#define SAMPLE_MAX_RESETS 3U
#define SAMPLE_TIMEOUT    K_SECONDS(10)
#define SAMPLE_MAX_RECS   8U
#define SAMPLE_STAMP_KEY  "stamps="
#define SAMPLE_KEY_LEN    7U
#define SAMPLE_DIGITS_MAX 4U
#define SAMPLE_REC_MAX    64U

/* NDEF record header bits. */
#define NDEF_MB  0x80U
#define NDEF_ME  0x40U
#define NDEF_CF  0x20U
#define NDEF_SR  0x10U
#define NDEF_IL  0x08U
#define NDEF_TNF 0x07U
#define TLV_NDEF 0x03U
#define TLV_END  0xFEU

/* One record of the tag's message: where its bytes are, and whether it is the counter. */
struct rec {
	size_t off;     /* start of the record in the message */
	size_t len;     /* record bytes */
	bool stamp;     /* the text record "stamps=<n>" */
};

struct write_wait {
	struct k_sem done;
	struct mimc_writer_event ev;
};

static struct mimc_card tag;       /* the tag as read, then as it is to be written */
static struct mimc_svc_card found;
static struct write_wait wait_ctx;
static uint8_t area[SAMPLE_MSG_MAX]; /* the tag's user pages, flat */
static uint8_t msg[SAMPLE_MSG_MAX];  /* the new message */
static uint8_t out[SAMPLE_MSG_MAX];  /* the new message as a TLV */
static uint8_t rec_buf[SAMPLE_REC_MAX];
static struct rec recs[SAMPLE_MAX_RECS];

static enum mimc_step writer_cb(const struct mimc_writer_event *ev, void *ctx)
{
	struct write_wait *w = ctx;

	w->ev = *ev;
	k_sem_give(&w->done);
	return MIMC_STEP_STOP;
}

static uint16_t last_user_page(const struct mimc_card *c)
{
	uint16_t last = 0U;

	if (c->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		switch (c->data.mf_ultralight.type) {
		case MF_UL_TYPE_NTAG213:
			last = 39U;
			break;
		case MF_UL_TYPE_NTAG215:
			last = 129U;
			break;
		case MF_UL_TYPE_NTAG216:
			last = 225U;
			break;
		default:
			last = 0U;
			break;
		}
	}
	return last;
}

/* The decimal counter in @p text (1..4 digits), or -EBADMSG. */
static int parse_count(const uint8_t *text, size_t n, uint32_t *value)
{
	uint32_t v = 0U;

	if ((n == 0U) || (n > SAMPLE_DIGITS_MAX)) {
		return -EBADMSG;
	}
	for (size_t i = 0U; i < n; i++) {
		if ((text[i] < (uint8_t)'0') || (text[i] > (uint8_t)'9')) {
			return -EBADMSG;
		}
		v = (v * 10U) + (uint32_t)(text[i] - (uint8_t)'0');
	}
	*value = v;
	return 0;
}

/* Is this record (type @p type, payload @p pay) the UTF-8 text record "stamps=<digits>"?
 * -EBADMSG when it is that record with a bad counter.
 */
static int stamp_record(uint8_t tnf, const uint8_t *type, size_t type_len, const uint8_t *pay,
			size_t pay_len, bool *is_stamp, uint32_t *value)
{
	size_t lang_len = 0U;

	*is_stamp = false;
	if ((tnf != 1U) || (type_len != 1U) || (type[0] != (uint8_t)'T') || (pay_len == 0U) ||
	    ((pay[0] & 0x80U) != 0U)) {
		return 0;
	}
	lang_len = (size_t)(pay[0] & 0x3FU);
	if (((1U + lang_len + SAMPLE_KEY_LEN) > pay_len) ||
	    (memcmp(&pay[1U + lang_len], SAMPLE_STAMP_KEY, SAMPLE_KEY_LEN) != 0)) {
		return 0;
	}
	*is_stamp = true;
	return parse_count(&pay[1U + lang_len + SAMPLE_KEY_LEN],
			   pay_len - (1U + lang_len + SAMPLE_KEY_LEN), value);
}

/* Walk the NDEF message m[0..n): fills recs[] and the counter. Anything it cannot follow
 * (chunked records, a bad flag or length, two counters, a bad counter) is -EBADMSG.
 */
static int parse_message(const uint8_t *m, size_t n, size_t *nrec, bool *have, uint32_t *value)
{
	size_t i = 0U;
	size_t k = 0U;

	*have = false;
	*value = 0U;
	while (i < n) {
		const uint8_t flags = m[i];
		size_t p = i + 1U;
		size_t type_len = 0U;
		size_t pay_len = 0U;
		size_t id_len = 0U;
		size_t end = 0U;
		bool is_stamp = false;
		int rc = 0;

		if ((k >= SAMPLE_MAX_RECS) || ((flags & NDEF_CF) != 0U) || (p >= n)) {
			return -EBADMSG;
		}
		type_len = m[p++];
		if ((flags & NDEF_SR) != 0U) {
			if (p >= n) {
				return -EBADMSG;
			}
			pay_len = m[p++];
		} else {
			if ((n - p) < 4U) {
				return -EBADMSG;
			}
			pay_len = ((size_t)m[p] << 24) | ((size_t)m[p + 1U] << 16) |
				  ((size_t)m[p + 2U] << 8) | (size_t)m[p + 3U];
			p += 4U;
		}
		if ((flags & NDEF_IL) != 0U) {
			if (p >= n) {
				return -EBADMSG;
			}
			id_len = m[p++];
		}
		if ((type_len > (n - p)) || (id_len > (n - p - type_len)) ||
		    (pay_len > (n - p - type_len - id_len))) {
			return -EBADMSG;
		}
		end = p + type_len + id_len + pay_len;
		if ((((flags & NDEF_MB) != 0U) != (k == 0U)) ||
		    (((flags & NDEF_ME) != 0U) != (end == n))) {
			return -EBADMSG;
		}
		rc = stamp_record(flags & NDEF_TNF, &m[p], type_len, &m[p + type_len + id_len],
				  pay_len, &is_stamp, value);
		if ((rc != 0) || (is_stamp && *have)) {
			return -EBADMSG;
		}
		*have = *have || is_stamp;
		recs[k].off = i;
		recs[k].len = end - i;
		recs[k].stamp = is_stamp;
		k++;
		i = end;
	}
	*nrec = k;
	return 0;
}

/* Decode the tag's user area (area[0..len)): blank (all zero) is no message; otherwise
 * one message TLV, its terminator, and nothing but zeros behind it. A torn write leaves
 * stale bytes behind an emptied header, so it fails here (-EBADMSG).
 */
static int decode_area(size_t len, const uint8_t **m, size_t *mlen, size_t *nrec, bool *have,
		       uint32_t *value)
{
	size_t i = 0U;
	size_t end = 0U;
	int rc = 0;

	*nrec = 0U;
	*have = false;
	*value = 0U;
	*m = area;
	*mlen = 0U;
	while ((i < len) && (area[i] == 0U)) {
		i++;
	}
	if (i == len) {
		return 0;
	}
	rc = mimc_ndef_tlv_message(area, len, m, mlen);
	if (rc != 0) {
		return -EBADMSG;
	}
	end = (size_t)(*m - area) + *mlen;
	if ((end >= len) || (area[end] != TLV_END)) {
		return -EBADMSG;
	}
	for (size_t j = end + 1U; j < len; j++) {
		if (area[j] != 0U) {
			return -EBADMSG;
		}
	}
	return parse_message(*m, *mlen, nrec, have, value);
}

/* msg = the old records with the counter record replaced by "stamps=<newval>" (or appended).
 * Returns the message length through @p mlen.
 */
static int build_message(const uint8_t *old, size_t nrec, bool have, uint32_t newval,
			 size_t *mlen)
{
	size_t start[SAMPLE_MAX_RECS + 1U];
	char txt[16];
	const uint8_t *r = NULL;
	size_t rl = 0U;
	size_t tn = 0U;
	size_t o = 0U;
	size_t total = nrec + (have ? 0U : 1U);
	int rc = 0;

	(void)snprintf(txt, sizeof(txt), SAMPLE_STAMP_KEY "%u", (unsigned int)newval);
	rc = mimc_ndef_build_text(txt, "en", rec_buf, sizeof(rec_buf), &tn);
	if (rc == 0) {
		rc = mimc_ndef_tlv_message(rec_buf, tn, &r, &rl);
	}
	if (rc != 0) {
		return rc;
	}
	for (size_t k = 0U; k < total; k++) {
		const bool fresh = (k == nrec) || ((k < nrec) && recs[k].stamp);
		const size_t n = fresh ? rl : recs[k].len;

		if ((o + n) > sizeof(msg)) {
			return -EMSGSIZE;
		}
		start[k] = o;
		(void)memcpy(&msg[o], fresh ? r : &old[recs[k].off], n);
		o += n;
	}
	for (size_t k = 0U; k < total; k++) {
		msg[start[k]] = (uint8_t)((msg[start[k]] & ~(NDEF_MB | NDEF_ME)) |
					  ((k == 0U) ? NDEF_MB : 0U) |
					  ((k == (total - 1U)) ? NDEF_ME : 0U));
	}
	*mlen = o;
	return 0;
}

static int write_tag(const struct device *radio)
{
	int rc = 0;
	int stop = 0;

	(void)k_sem_init(&wait_ctx.done, 0U, 1U);
	rc = mimc_writer_start(radio, &tag, NULL, 0U, SAMPLE_MAX_RESETS, writer_cb, &wait_ctx);
	if (rc != 0) {
		return rc;
	}
	rc = k_sem_take(&wait_ctx.done, SAMPLE_TIMEOUT);
	stop = mimc_writer_stop(radio);
	if ((rc != 0) || (stop != 0)) {
		return -EIO;
	}
	if (wait_ctx.ev.type == MIMC_WRITER_EV_WRITE_SUCCESS) {
		return wait_ctx.ev.report.verified ? 0 : -EIO;
	}
	if (wait_ctx.ev.type == MIMC_WRITER_EV_WRITE_FAILED) {
		/* -ETIMEDOUT is reserved for "no tag": the tag left mid-write is an I/O error. */
		return (wait_ctx.ev.err == -ETIMEDOUT) ? -EIO : wait_ctx.ev.err;
	}
	return -EIO;
}

int sample_stamp(const struct device *radio, uint32_t *count)
{
	const uint8_t *old = NULL;
	size_t old_len = 0U;
	size_t nrec = 0U;
	size_t mlen = 0U;
	size_t tlen = 0U;
	size_t hdr = 2U;
	size_t cap = 0U;
	uint32_t value = 0U;
	uint16_t last = 0U;
	bool have = false;
	int rc = 0;

	if ((radio == NULL) || (count == NULL)) {
		return -EINVAL;
	}
	rc = mimc_svc_clone(radio, &tag, NULL, SAMPLE_TIMEOUT, &found);
	if (rc != 0) {
		return rc;
	}
	last = last_user_page(&tag);
	/* The card's own size and the model array both bound the pages touched. */
	if ((last == 0U) || ((last + 1U) >= tag.data.mf_ultralight.pages_total) ||
	    ((last + 1U) >= CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) {
		return -ENOTSUP;
	}
	if (tag.data.mf_ultralight.pages_read <= last) {
		return -ENODATA;
	}
	cap = (size_t)(last - SAMPLE_FIRST_PAGE + 1U) * MF_UL_PAGE_SIZE;
	for (uint16_t p = SAMPLE_FIRST_PAGE; p <= last; p++) {
		(void)memcpy(&area[(size_t)(p - SAMPLE_FIRST_PAGE) * MF_UL_PAGE_SIZE],
			     tag.data.mf_ultralight.page[p], MF_UL_PAGE_SIZE);
	}

	/* Read: a bad or half-written message stops here, before anything is written. */
	rc = decode_area(cap, &old, &old_len, &nrec, &have, &value);
	if (rc != 0) {
		return rc;
	}
	if (value >= SAMPLE_COUNT_MAX) {
		return -ERANGE;
	}
	rc = build_message(old, nrec, have, value + 1U, &mlen);
	if (rc != 0) {
		return rc;
	}

	/* The message TLV: 03 len ... FE (long form 03 FF hi lo past 254 bytes). */
	out[0] = TLV_NDEF;
	if (mlen <= 0xFEU) {
		out[1] = (uint8_t)mlen;
	} else {
		out[1] = 0xFFU;
		out[2] = (uint8_t)(mlen >> 8);
		out[3] = (uint8_t)mlen;
		hdr = 4U;
	}
	tlen = hdr + mlen + 1U;
	if ((tlen > cap) || (tlen > sizeof(out))) {
		return -EMSGSIZE;
	}
	(void)memcpy(&out[hdr], msg, mlen);
	out[hdr + mlen] = TLV_END;

	/* The whole user area: the TLV, then zeros (no stale bytes behind it). */
	for (uint16_t p = SAMPLE_FIRST_PAGE; p <= last; p++) {
		(void)memset(tag.data.mf_ultralight.page[p], 0, MF_UL_PAGE_SIZE);
	}
	for (size_t i = 0U; i < tlen; i++) {
		tag.data.mf_ultralight.page[SAMPLE_FIRST_PAGE + (i / MF_UL_PAGE_SIZE)]
					   [i % MF_UL_PAGE_SIZE] = out[i];
	}

	rc = write_tag(radio);
	if (rc == 0) {
		*count = value + 1U;
	}
	return rc;
}

int sample_wait_removed(const struct device *radio, k_timeout_t timeout)
{
	const k_timepoint_t until = sys_timepoint_calc(timeout);

	do {
		if (mimc_svc_clone(radio, &tag, NULL, K_MSEC(500), &found) == -ETIMEDOUT) {
			return 0;
		}
		(void)k_msleep(200);
	} while (!sys_timepoint_expired(until));
	return -ETIMEDOUT;
}

static const char *errno_name(int err)
{
	const char *name = "ERROR";

	switch (-err) {
	case EACCES:
		name = "EACCES";
		break;
	case EROFS:
		name = "EROFS";
		break;
	case EFBIG:
		name = "EFBIG";
		break;
	case EMSGSIZE:
		name = "EMSGSIZE";
		break;
	case EIO:
		name = "EIO";
		break;
	case ENOTSUP:
		name = "ENOTSUP";
		break;
	case EBADMSG:
		name = "EBADMSG";
		break;
	case ERANGE:
		name = "ERANGE";
		break;
	case ENODEV:
		name = "ENODEV";
		break;
	case EBUSY:
		name = "EBUSY";
		break;
	case EINVAL:
		name = "EINVAL";
		break;
	case EPERM:
		name = "EPERM";
		break;
	case ENODATA:
		name = "ENODATA";
		break;
	default:
		break;
	}
	return name;
}

void sample_format_result(char *out_str, size_t cap, uint32_t count, int rc)
{
	int w = 0;

	if (rc == 0) {
		w = snprintf(out_str, cap, "Stamps: %u%s", (unsigned int)count,
			     ((count % 10U) == 0U) ? "\nReward" : "");
	} else if (rc == -ETIMEDOUT) {
		w = snprintf(out_str, cap, "No tag");
	} else {
		w = snprintf(out_str, cap, "Stamp not saved: %s", errno_name(rc));
	}
	(void)w;
}
