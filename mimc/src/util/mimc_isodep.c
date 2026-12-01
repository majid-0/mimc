/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* ISO-DEP block codec (ISO/IEC 14443-4:2018). Behavioural reference only:
 * Flipper lib/nfc/helpers/iso14443_4_layer.c:5-56 (PCB masks) and
 * lib/nfc/protocols/iso14443_4a/iso14443_4a.c:222-255 (FSCI table, FWT),
 * iso14443_4a_i.c:3-50 (ATS parse). Differences from Flipper: an absent TC(1)
 * means CID supported (the standard's default 02h), and FWT is in microseconds.
 */

#include "util/mimc_isodep.h"

#include <errno.h>

/* §7.1.1 PCB coding (the I-, R- and S-block figures). */
#define PCB_TYPE_MASK    0xC0U /* b8b7 */
#define PCB_TYPE_I       0x00U
#define PCB_TYPE_R       0x80U
#define PCB_TYPE_S       0xC0U
#define PCB_B6           0x20U
#define PCB_B5           0x10U /* I: chaining; R: NAK; S: with b6, WTX/DESELECT */
#define PCB_CID          0x08U /* b4 */
#define PCB_NAD          0x04U /* b3 (I); must be 0 in R and S */
#define PCB_B2           0x02U /* always 1 */
#define PCB_NUM          0x01U /* b1: block number (I/R); 0 in S */
#define PCB_S_FUNC_MASK  0x30U /* b6b5 */
#define PCB_S_DESELECT   0x00U
#define PCB_S_WTX        0x30U

#define CID_MASK 0x0FU
#define CID_MAX  14U  /* 15 is RFU (§7.1.1, CID field) */

#define ATS_TL_MAX   32U
#define ATS_T0_TA1   0x10U
#define ATS_T0_TB1   0x20U
#define ATS_T0_TC1   0x40U
#define ATS_TC1_CID  0x02U
#define ATS_T0_FSCI  0x0FU
#define ATS_FSCI_DEFAULT 2U
#define FWI_DEFAULT  4U
#define FWI_MAX      14U

/* §5.1 FSDI to FSD coding (FSCI in T0 uses the same), codes 0..12. */
static const uint16_t fsx_table[MIMC_ISODEP_FSXI_MAX + 1U] = {
	16U, 24U, 32U, 40U, 48U, 64U, 96U, 128U, 256U, 512U, 1024U, 2048U, 4096U,
};

uint16_t mimc_isodep_fsx(uint8_t fsxi)
{
	uint8_t i = fsxi;

	if (i > MIMC_ISODEP_FSXI_MAX) {
		i = MIMC_ISODEP_FSXI_MAX;
	}

	return fsx_table[i];
}

uint8_t mimc_isodep_fsxi_for(uint16_t bytes)
{
	uint8_t code = 0U;

	for (uint8_t i = 1U; i <= MIMC_ISODEP_FSXI_MAX; i++) {
		if (fsx_table[i] <= bytes) {
			code = i;
		}
	}

	return code;
}

uint32_t mimc_isodep_fwt_us(uint8_t fwi)
{
	uint8_t f = fwi;

	if (f > FWI_MAX) {
		f = FWI_DEFAULT;
	}

	/* us = fc_count · 10^6 / 13.56·10^6 = fc_count · 25 / 339; at FWI 14 the
	 * product is 67108864 · 25 = 1677721600, inside 32 bits. Rounded up.
	 */
	uint32_t fc = (uint32_t)4096U << f;

	return ((fc * 25U) + 338U) / 339U;
}

int mimc_isodep_ats_parse(const uint8_t *ats, size_t n, struct mimc_isodep_ats *out)
{
	int ret = 0;

	if ((ats == NULL) || (out == NULL)) {
		ret = -EINVAL;
	} else if ((n == 0U) || (n > ATS_TL_MAX) || ((size_t)ats[0] != n)) {
		ret = -EBADMSG;
	} else {
		struct mimc_isodep_ats a = { 0 };
		size_t pos = 1U;

		a.tl = ats[0];
		if (n > 1U) {
			a.t0 = ats[1];
			pos = 2U;
			a.has_ta1 = (a.t0 & ATS_T0_TA1) != 0U;
			a.has_tb1 = (a.t0 & ATS_T0_TB1) != 0U;
			a.has_tc1 = (a.t0 & ATS_T0_TC1) != 0U;
		}

		size_t ifb = (a.has_ta1 ? 1U : 0U) + (a.has_tb1 ? 1U : 0U) + (a.has_tc1 ? 1U : 0U);

		if ((pos + ifb) > n) {
			ret = -EBADMSG;
		} else {
			if (a.has_ta1) {
				a.ta1 = ats[pos];
				pos++;
			}
			if (a.has_tb1) {
				a.tb1 = ats[pos];
				pos++;
			}
			if (a.has_tc1) {
				a.tc1 = ats[pos];
				pos++;
			}
			a.hist_len = (uint8_t)(n - pos);
			a.hist = (a.hist_len > 0U) ? &ats[pos] : NULL;
			*out = a;
		}
	}

	return ret;
}

uint8_t mimc_isodep_ats_fsci(const struct mimc_isodep_ats *a)
{
	uint8_t fsci = ATS_FSCI_DEFAULT;

	if ((a != NULL) && (a->tl > 1U)) {
		fsci = (uint8_t)(a->t0 & ATS_T0_FSCI);
	}

	return fsci;
}

uint8_t mimc_isodep_ats_fwi(const struct mimc_isodep_ats *a)
{
	uint8_t fwi = FWI_DEFAULT;

	if ((a != NULL) && a->has_tb1) {
		fwi = (uint8_t)(a->tb1 >> 4U);
	}

	return fwi;
}

bool mimc_isodep_ats_cid(const struct mimc_isodep_ats *a)
{
	bool cid = true; /* default TC(1) = 02h */

	if ((a != NULL) && a->has_tc1) {
		cid = (a->tc1 & ATS_TC1_CID) != 0U;
	}

	return cid;
}

int mimc_isodep_rats_build(struct mimc_buf *tx, uint8_t fsdi, uint8_t cid)
{
	int ret;

	if ((tx == NULL) || (fsdi > MIMC_ISODEP_FSXI_MAX) || (cid > CID_MAX)) {
		ret = -EINVAL;
	} else {
		const uint8_t rats[2] = {MIMC_ISODEP_RATS, (uint8_t)((uint8_t)(fsdi << 4U) | cid)};

		mimc_buf_reset(tx);
		ret = mimc_buf_set(tx, rats, sizeof(rats));
	}

	return ret;
}

int mimc_isodep_rats_parse(const uint8_t *f, size_t n, uint8_t *fsdi, uint8_t *cid)
{
	int ret = 0;

	if ((f == NULL) || (fsdi == NULL) || (cid == NULL)) {
		ret = -EINVAL;
	} else if ((n != 2U) || (f[0] != MIMC_ISODEP_RATS) || ((f[1] & CID_MASK) > CID_MAX)) {
		ret = -EBADMSG;
	} else {
		*fsdi = (uint8_t)(f[1] >> 4U);
		*cid = (uint8_t)(f[1] & CID_MASK);
	}

	return ret;
}

int mimc_isodep_ats_build(struct mimc_buf *tx, const struct mimc_isodep_ats *a)
{
	int ret = 0;

	if ((tx == NULL) || (a == NULL) || ((a->hist_len > 0U) && (a->hist == NULL))) {
		ret = -EINVAL;
	} else {
		uint8_t out[ATS_TL_MAX];
		size_t pos = 1U;
		bool has_t0 = (a->tl > 1U) || a->has_ta1 || a->has_tb1 || a->has_tc1 ||
			      (a->hist_len > 0U);
		size_t len = 1U + (has_t0 ? 1U : 0U) + (a->has_ta1 ? 1U : 0U) +
			     (a->has_tb1 ? 1U : 0U) + (a->has_tc1 ? 1U : 0U) + (size_t)a->hist_len;

		mimc_buf_reset(tx);
		if ((len > ATS_TL_MAX) || (len > (size_t)tx->capacity)) {
			ret = -EMSGSIZE;
		} else {
			out[0] = (uint8_t)len;
			if (has_t0) {
				uint8_t t0 = (uint8_t)(mimc_isodep_ats_fsci(a) & ATS_T0_FSCI);

				t0 |= a->has_ta1 ? ATS_T0_TA1 : 0U;
				t0 |= a->has_tb1 ? ATS_T0_TB1 : 0U;
				t0 |= a->has_tc1 ? ATS_T0_TC1 : 0U;
				out[pos] = t0;
				pos++;
			}
			if (a->has_ta1) {
				out[pos] = a->ta1;
				pos++;
			}
			if (a->has_tb1) {
				out[pos] = a->tb1;
				pos++;
			}
			if (a->has_tc1) {
				out[pos] = a->tc1;
				pos++;
			}
			for (uint8_t i = 0U; i < a->hist_len; i++) {
				out[pos] = a->hist[i];
				pos++;
			}
			ret = mimc_buf_set(tx, out, pos);
		}
	}

	return ret;
}

/* Kind of a PCB from its fixed bits alone (§7.1.1); INVALID on any wrong bit. */
static enum mimc_isodep_kind pcb_kind(uint8_t pcb)
{
	enum mimc_isodep_kind kind = MIMC_ISODEP_INVALID;
	uint8_t type = pcb & PCB_TYPE_MASK;

	if ((pcb & PCB_B2) == 0U) {
		kind = MIMC_ISODEP_INVALID;
	} else if (type == PCB_TYPE_I) {
		/* b6 = 0; b3 = NAD, not supported */
		if ((pcb & (PCB_B6 | PCB_NAD)) == 0U) {
			kind = MIMC_ISODEP_I;
		}
	} else if (type == PCB_TYPE_R) {
		/* b6 = 1, b3 = 0 */
		if (((pcb & PCB_B6) != 0U) && ((pcb & PCB_NAD) == 0U)) {
			kind = ((pcb & PCB_B5) != 0U) ? MIMC_ISODEP_R_NAK : MIMC_ISODEP_R_ACK;
		}
	} else if (type == PCB_TYPE_S) {
		/* b3 = 0, b1 = 0; b6b5 00 DESELECT, 11 WTX (10 PARAMETERS, 01 RFU) */
		if ((pcb & (PCB_NAD | PCB_NUM)) == 0U) {
			uint8_t func = pcb & PCB_S_FUNC_MASK;

			if (func == PCB_S_DESELECT) {
				kind = MIMC_ISODEP_S_DESELECT;
			} else if (func == PCB_S_WTX) {
				kind = MIMC_ISODEP_S_WTX;
			} else {
				kind = MIMC_ISODEP_INVALID;
			}
		}
	} else {
		kind = MIMC_ISODEP_INVALID; /* b8b7 = 01 */
	}

	return kind;
}

/* INF length a kind allows: I any, S(WTX) exactly 1, R and S(DESELECT) none. */
static bool inf_len_ok(enum mimc_isodep_kind kind, size_t len)
{
	bool ok;

	if (kind == MIMC_ISODEP_I) {
		ok = len <= (size_t)UINT16_MAX;
	} else if (kind == MIMC_ISODEP_S_WTX) {
		ok = len == 1U;
	} else {
		ok = len == 0U;
	}

	return ok;
}

int mimc_isodep_decode(const uint8_t *frame, size_t n, struct mimc_isodep_block *out)
{
	int ret = 0;

	if ((frame == NULL) || (out == NULL)) {
		ret = -EINVAL;
	} else {
		struct mimc_isodep_block b = { .kind = MIMC_ISODEP_INVALID };

		if (n > 0U) {
			uint8_t pcb = frame[0];
			enum mimc_isodep_kind kind = pcb_kind(pcb);
			size_t pos = 1U;
			bool ok = kind != MIMC_ISODEP_INVALID;

			if (ok && ((pcb & PCB_CID) != 0U)) {
				if ((n < 2U) || ((frame[1] & CID_MASK) > CID_MAX)) {
					ok = false;
				} else {
					b.cid_present = true;
					b.cid = frame[1] & CID_MASK;
					pos = 2U;
				}
			}
			if (ok && inf_len_ok(kind, n - pos)) {
				b.kind = kind;
				b.block_num = ((kind == MIMC_ISODEP_S_WTX) ||
					       (kind == MIMC_ISODEP_S_DESELECT))
						      ? 0U
						      : (uint8_t)(pcb & PCB_NUM);
				b.chaining = (kind == MIMC_ISODEP_I) && ((pcb & PCB_B5) != 0U);
				b.inf_len = (uint16_t)(n - pos);
				b.inf = (b.inf_len > 0U) ? &frame[pos] : NULL;
			} else {
				b = (struct mimc_isodep_block){ .kind = MIMC_ISODEP_INVALID };
			}
		}
		*out = b;
	}

	return ret;
}

static bool block_valid(const struct mimc_isodep_block *b)
{
	bool is_i = b->kind == MIMC_ISODEP_I;
	bool is_s = (b->kind == MIMC_ISODEP_S_WTX) || (b->kind == MIMC_ISODEP_S_DESELECT);

	/* kind below INVALID: also rejects an out-of-range enum value */
	return ((uint32_t)b->kind < (uint32_t)MIMC_ISODEP_INVALID) &&
	       (b->block_num <= (is_s ? 0U : 1U)) && (!b->cid_present || (b->cid <= CID_MAX)) &&
	       (is_i || !b->chaining) && inf_len_ok(b->kind, b->inf_len) &&
	       ((b->inf_len == 0U) || (b->inf != NULL));
}

static uint8_t block_pcb(const struct mimc_isodep_block *b)
{
	uint8_t pcb = PCB_B2;

	switch (b->kind) {
	case MIMC_ISODEP_I:
		pcb |= (uint8_t)(PCB_TYPE_I | (b->chaining ? PCB_B5 : 0U) | b->block_num);
		break;
	case MIMC_ISODEP_R_ACK:
		pcb |= (uint8_t)(PCB_TYPE_R | PCB_B6 | b->block_num);
		break;
	case MIMC_ISODEP_R_NAK:
		pcb |= (uint8_t)(PCB_TYPE_R | PCB_B6 | PCB_B5 | b->block_num);
		break;
	case MIMC_ISODEP_S_WTX:
		pcb |= (uint8_t)(PCB_TYPE_S | PCB_S_WTX);
		break;
	default: /* MIMC_ISODEP_S_DESELECT; INVALID rejected by block_valid() */
		pcb |= (uint8_t)(PCB_TYPE_S | PCB_S_DESELECT);
		break;
	}
	if (b->cid_present) {
		pcb |= PCB_CID;
	}

	return pcb;
}

int mimc_isodep_encode(struct mimc_buf *tx, const struct mimc_isodep_block *b)
{
	int ret;

	if ((tx == NULL) || (b == NULL)) {
		ret = -EINVAL;
	} else if (!block_valid(b)) {
		ret = -EINVAL;
	} else {
		uint8_t hdr[2] = { block_pcb(b), b->cid };
		size_t hdr_len = b->cid_present ? 2U : 1U;

		mimc_buf_reset(tx);
		ret = mimc_buf_append(tx, hdr, hdr_len);
		if ((ret == 0) && (b->inf_len > 0U)) {
			ret = mimc_buf_append(tx, b->inf, b->inf_len);
		}
		if (ret != 0) {
			mimc_buf_reset(tx);
		}
	}

	return ret;
}
