/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Key-settings and file-settings codecs shared by the reader (decode) and
 * the listener (encode). Behavioural reference: Flipper lib/nfc/protocols/
 * mf_desfire/mf_desfire_i.c:82-118 (key settings bit layout) and :164-293
 * (file settings). Differences: explicit byte arithmetic (no packed
 * overlays, no bit-fields); a reply that is too short for its type is
 * -EBADMSG before any byte is read. */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "protocols/mf_desfire/mf_desfire_cmd.h"
#include "util/mimc_buf.h"

#define KS_KC        0x01U
#define KS_FDL       0x02U
#define KS_FCD       0x04U
#define KS_CC        0x08U
#define NIBBLE       0x0FU
#define COMM_MASK    0x03U
#define COMM_MORE_AR 0x80U /* more access-right sets follow */
#define COMM_TMAC_CL 0x20U /* a transaction MAC file carries a counter limit */
#define TMAC_KOPT_AES 0x02U
#define HEADER       4U

static uint32_t le(const uint8_t *b, size_t n)
{
	uint32_t v = 0U;

	for (size_t i = n; i > 0U; i--) {
		v = (v << 8) | (uint32_t)b[i - 1U];
	}
	return v;
}

static void put_le(uint8_t *b, uint32_t v, size_t n)
{
	for (size_t i = 0U; i < n; i++) {
		b[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
	}
}

int32_t mf_desfire_s32_of(uint32_t v)
{
	int32_t s;

	if (v <= (uint32_t)INT32_MAX) {
		s = (int32_t)v;
	} else {
		/* v = 2^32 - m with 1 <= m <= 2^31: the value is -m = -(~v) - 1 */
		const uint32_t inv = ~v;
		const int32_t neg = (int32_t)inv; /* inv <= INT32_MAX */

		s = -neg - 1;
	}
	return s;
}

void mf_desfire_ks_encode(const struct mf_desfire_key_settings *ks, uint8_t out[2])
{
	uint8_t b0 = (uint8_t)((ks->change_key_id & NIBBLE) << 4);

	b0 |= ks->key_changeable ? KS_KC : 0U;
	b0 |= ks->free_directory_list ? KS_FDL : 0U;
	b0 |= ks->free_create_delete ? KS_FCD : 0U;
	b0 |= ks->config_changeable ? KS_CC : 0U;
	out[0] = b0;
	out[1] = (uint8_t)((ks->max_keys & NIBBLE) | (uint8_t)((ks->flags & NIBBLE) << 4));
}

void mf_desfire_ks_decode(const uint8_t in[2], struct mf_desfire_key_settings *ks)
{
	ks->key_changeable = ((in[0] & KS_KC) != 0U);
	ks->free_directory_list = ((in[0] & KS_FDL) != 0U);
	ks->free_create_delete = ((in[0] & KS_FCD) != 0U);
	ks->config_changeable = ((in[0] & KS_CC) != 0U);
	ks->change_key_id = (uint8_t)(in[0] >> 4);
	ks->max_keys = (uint8_t)(in[1] & NIBBLE);
	ks->flags = (uint8_t)(in[1] >> 4);
}

/* The settings of one file as the card sends them: no file data (a
 * struct mf_desfire_file is FILE_MAX bytes and never goes on a stack).
 */

/* Type fields at in[HEADER..]. @return their length, 0 if they do not fit,
 * SIZE_MAX for a type this build does not know */
static size_t decode_type(const uint8_t *in, size_t n, uint8_t comm_raw,
			  struct mf_desfire_file_info *s)
{
	const uint8_t *t = &in[HEADER];
	const size_t room = n - HEADER;
	size_t used = 0U;

	switch (s->type) {
	case MF_DESFIRE_FILE_STANDARD:
	case MF_DESFIRE_FILE_BACKUP:
		if (room >= 3U) {
			s->size = le(t, 3U);
			used = 3U;
		}
		break;
	case MF_DESFIRE_FILE_VALUE:
		if (room >= 13U) {
			s->lo_limit = mf_desfire_s32_of(le(t, 4U));
			s->hi_limit = mf_desfire_s32_of(le(&t[4], 4U));
			s->limited_credit = mf_desfire_s32_of(le(&t[8], 4U));
			s->limited_credit_enabled = (t[12] != 0U);
			used = 13U;
		}
		break;
	case MF_DESFIRE_FILE_LINEAR_REC:
	case MF_DESFIRE_FILE_CYCLIC_REC:
		if (room >= 9U) {
			s->rec_size = le(t, 3U);
			s->rec_max = le(&t[3], 3U);
			s->rec_cur = le(&t[6], 3U);
			used = 9U;
		}
		break;
	case MF_DESFIRE_FILE_TMAC:
		if (room >= 2U) {
			s->tmac_key_option = t[0];
			s->tmac_key_version = t[1];
			used = 2U;
			if ((comm_raw & COMM_TMAC_CL) != 0U) {
				/* big-endian, AES 4 B or LRP 2 B (Flipper :241-249) */
				const size_t cl = mf_desfire_tmac_limit_size(t[0]);

				used = (room >= (2U + cl)) ? (2U + cl) : 0U;
				for (size_t i = 0U; (used != 0U) && (i < cl); i++) {
					s->tmac_counter_limit = (s->tmac_counter_limit << 8) | t[2U + i];
				}
			}
		}
		break;
	default:
		used = SIZE_MAX; /* unknown: its fields' length is unknown too */
		break;
	}
	return used;
}

/* More access-right sets after the type fields (comm bit 7). */
static int decode_more_sets(const uint8_t *in, size_t n, size_t p, struct mf_desfire_file_info *s)
{
	const size_t more = (p < n) ? in[p] : 0U;
	int ret = ((p < n) && (more < MF_DESFIRE_ACCESS_RIGHTS_MAX) && (n == (p + 1U + (2U * more))))
			  ? 0
			  : -EBADMSG;

	for (size_t i = 0U; (ret == 0) && (i < more); i++) {
		s->access_rights[1U + i] = (uint16_t)le(&in[p + 1U + (2U * i)], 2U);
	}
	if (ret == 0) {
		s->access_rights_len = (uint8_t)(1U + more);
	}
	return ret;
}

/* The decoded settings into @p f (its data untouched). */
static void apply(const struct mf_desfire_file_info *s, struct mf_desfire_file *f)
{
	f->type = s->type;
	f->comm = s->comm;
	(void)memcpy(f->access_rights, s->access_rights, sizeof(f->access_rights));
	f->access_rights_len = s->access_rights_len;
	f->size = s->size;
	f->lo_limit = s->lo_limit;
	f->hi_limit = s->hi_limit;
	f->limited_credit = s->limited_credit;
	f->limited_credit_enabled = s->limited_credit_enabled;
	f->rec_size = s->rec_size;
	f->rec_max = s->rec_max;
	f->rec_cur = s->rec_cur;
	f->tmac_key_option = s->tmac_key_option;
	f->tmac_key_version = s->tmac_key_version;
	f->tmac_counter_limit = s->tmac_counter_limit;
}

int mf_desfire_settings_decode_info(const uint8_t *in, size_t n,
				    struct mf_desfire_file_info *info)
{
	struct mf_desfire_file_info s;
	size_t p = 0U;
	int ret = -EBADMSG;

	__ASSERT_NO_MSG((in != NULL) && (info != NULL));

	mimc_wipe(&s, sizeof(s));
	if (n >= HEADER) {
		s.type = in[0];
		s.comm = (uint8_t)(in[1] & COMM_MASK);
		s.access_rights[0] = (uint16_t)le(&in[2], 2U);
		s.access_rights_len = 1U;
		p = decode_type(in, n, in[1], &s);
	}
	if (p == SIZE_MAX) {
		ret = -ENOTSUP; /* kept with its header, skipped by the caller */
	} else if (p != 0U) {
		ret = ((in[1] & COMM_MORE_AR) != 0U) ? decode_more_sets(in, n, p + HEADER, &s) : 0;
	} else {
		/* too short for its type */
	}
	if ((ret == 0) || (ret == -ENOTSUP)) {
		*info = s;
	}
	return ret;
}

int mf_desfire_settings_decode(const uint8_t *in, size_t n, struct mf_desfire_file *f)
{
	struct mf_desfire_file_info s;
	const int ret = mf_desfire_settings_decode_info(in, n, &s);

	__ASSERT_NO_MSG(f != NULL);
	if ((ret == 0) || (ret == -ENOTSUP)) {
		apply(&s, f);
	}
	return ret;
}

size_t mf_desfire_tmac_limit_size(uint8_t key_option)
{
	return ((key_option & TMAC_KOPT_AES) != 0U) ? 4U : 2U;
}

size_t mf_desfire_settings_encode(const struct mf_desfire_file *f, uint8_t *out)
{
	uint8_t sets;
	size_t p = HEADER;
	uint8_t comm;

	__ASSERT_NO_MSG((f != NULL) && (out != NULL));

	sets = (uint8_t)CLAMP(f->access_rights_len, 1U, MF_DESFIRE_ACCESS_RIGHTS_MAX);
	comm = (uint8_t)(f->comm & COMM_MASK);
	comm |= (sets > 1U) ? COMM_MORE_AR : 0U;
	out[0] = f->type;
	put_le(&out[2], f->access_rights[0], 2U);
	switch (f->type) {
	case MF_DESFIRE_FILE_STANDARD:
	case MF_DESFIRE_FILE_BACKUP:
		put_le(&out[p], f->size, 3U);
		p += 3U;
		break;
	case MF_DESFIRE_FILE_VALUE:
		put_le(&out[p], (uint32_t)f->lo_limit, 4U);
		put_le(&out[p + 4U], (uint32_t)f->hi_limit, 4U);
		put_le(&out[p + 8U], (uint32_t)f->limited_credit, 4U);
		out[p + 12U] = f->limited_credit_enabled ? 1U : 0U;
		p += 13U;
		break;
	case MF_DESFIRE_FILE_LINEAR_REC:
	case MF_DESFIRE_FILE_CYCLIC_REC:
		put_le(&out[p], f->rec_size, 3U);
		put_le(&out[p + 3U], f->rec_max, 3U);
		put_le(&out[p + 6U], f->rec_cur, 3U);
		p += 9U;
		break;
	case MF_DESFIRE_FILE_TMAC:
		out[p] = f->tmac_key_option;
		out[p + 1U] = f->tmac_key_version;
		p += 2U;
		if (f->tmac_counter_limit != 0U) {
			const size_t cl = mf_desfire_tmac_limit_size(f->tmac_key_option);

			comm |= COMM_TMAC_CL;
			for (size_t i = 0U; i < cl; i++) {
				out[p + i] = (uint8_t)(f->tmac_counter_limit >> (8U * (cl - 1U - i)));
			}
			p += cl;
		}
		break;
	default:
		break;
	}
	out[1] = comm;
	if (sets > 1U) {
		out[p] = (uint8_t)(sets - 1U);
		p++;
		for (uint8_t i = 1U; i < sets; i++) {
			put_le(&out[p], f->access_rights[i], 2U);
			p += 2U;
		}
	}
	return p;
}

bool mf_desfire_file_readable(const struct mf_desfire_file *f)
{
	bool readable = false;
	const uint8_t sets = MIN(f->access_rights_len, (uint8_t)MF_DESFIRE_ACCESS_RIGHTS_MAX);

	for (uint8_t i = 0U; (i < sets) && !readable; i++) {
		readable = mf_desfire_file_free_read(f->access_rights[i]);
	}
	return readable;
}
