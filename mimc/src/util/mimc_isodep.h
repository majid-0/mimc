/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_isodep.h
 *  ISO-DEP (ISO/IEC 14443-4:2018) block codec: I-, R- and S-blocks with CID,
 *  the FSDI/FSCI table, FWT arithmetic, RATS and ATS.
 *
 *  Pure and I/O-free: used by protocols/iso14443_4a.
 *  No NAD, no S(PARAMETERS), no PPS.
 *  Frames here carry no CRC_A: FSD/FSC count it, so callers map a link size
 *  that includes the CRC straight to an FSDI. Every function is
 *  thread: any (the caller owns every buffer).
 */

#ifndef MIMC_SRC_UTIL_NFC_ISODEP_H_
#define MIMC_SRC_UTIL_NFC_ISODEP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** RATS start byte (§5.1). */
#define MIMC_ISODEP_RATS 0xE0U
/** Largest FSDI/FSCI code with a defined size (§5.1 FSDI coding: 12 → 4096).
 *  A sender never emits a larger code; a receiver reads one as 4096. */
#define MIMC_ISODEP_FSXI_MAX 12U
/** Largest valid WTXM (§7.3: 1..59). */
#define MIMC_ISODEP_WTXM_MAX 59U

/** Get the FSD/FSC in bytes for an FSDI/FSCI code (§5.1, with RATS; T0's FSCI uses
 *  the same coding): 0..8 → 16, 24, 32, 40, 48, 64, 96, 128, 256; 9..12 →
 *  512, 1024, 2048, 4096; 13..15 (RFU) and above → 4096, a receive-side clamp.
 *  @param fsxi  FSDI or FSCI code
 *  @return the size in bytes, counting the CRC_A
 *  @note Thread: any.
 */
uint16_t mimc_isodep_fsx(uint8_t fsxi);

/** Get the largest FSDI/FSCI code whose size is <= @p bytes (at most MIMC_ISODEP_FSXI_MAX);
 *  @p bytes < 16 → 0.
 *  @param bytes  link size in bytes, including the CRC_A
 *  @return the code
 *  @note Thread: any.
 */
uint8_t mimc_isodep_fsxi_for(uint16_t bytes);

/** Get the frame waiting time in microseconds, rounded up (§7.2):
 *  (4096 · 2^FWI) / fc, fc = 13.56 MHz. @p fwi > 14 (RFU) reads as 4.
 *  @param fwi  frame waiting time integer
 *  @return the time in microseconds
 *  @note Thread: any.
 */
uint32_t mimc_isodep_fwt_us(uint8_t fwi);

/** Parsed ATS (§5.2). Views into the caller's ATS bytes. */
struct mimc_isodep_ats {
	uint8_t tl;  /**< length byte, counts itself */
	uint8_t t0;  /**< format byte; 0 when TL == 1 (no T0) */
	uint8_t ta1; /**< valid when has_ta1 */
	uint8_t tb1; /**< valid when has_tb1 */
	uint8_t tc1; /**< valid when has_tc1 */
	bool has_ta1; /**< TA(1) is present */
	bool has_tb1; /**< TB(1) is present */
	bool has_tc1; /**< TC(1) is present */
	const uint8_t *hist; /**< historical bytes T1..Tk; NULL when hist_len is 0 */
	uint8_t hist_len;    /**< bytes in hist */
};

/** Parse an ATS of @p n bytes (TL first, §5.2.2; no CRC).
 *  @param ats  borrowed; must outlive @p out (hist points into it)
 *  @param n    bytes in @p ats
 *  @param out  caller-owned, filled only on 0
 *  @return 0; -EBADMSG @p n != TL, TL outside 1..32 (the model limit, see API.md) or the
 *          interface bytes T0 announces do not fit; -EINVAL a NULL argument
 *  @note Thread: any.
 */
int mimc_isodep_ats_parse(const uint8_t *ats, size_t n, struct mimc_isodep_ats *out);

/** Get the FSCI of an ATS: T0 & 0x0F when tl > 1; 2 when there is no T0 (§5.2.3) or @p a is
 *  NULL.
 *  @param a  borrowed
 *  @return the FSCI code
 *  @note Thread: any.
 */
uint8_t mimc_isodep_ats_fsci(const struct mimc_isodep_ats *a);

/** Get the FWI of an ATS: TB(1) >> 4; 4 when there is no TB(1) (§5.2.5) or @p a is NULL.
 *  @param a  borrowed
 *  @return the FWI
 *  @note Thread: any.
 */
uint8_t mimc_isodep_ats_fwi(const struct mimc_isodep_ats *a);

/** Tell whether an ATS announces CID support: TC(1) & 0x02; true when there is no TC(1) (§5.2.6
 *  default TC(1) = 02h) or @p a is NULL.
 *  @param a  borrowed
 *  @return true if CID is supported
 *  @note Thread: any.
 */
bool mimc_isodep_ats_cid(const struct mimc_isodep_ats *a);

/** Reset @p tx and write an ATS from @p a. Encodes what it is given:
 *  TL is recomputed; T0 is written when tl > 1 or any interface or historical
 *  byte is present, with its Y bits from has_ta1/tb1/tc1 and FSCI from
 *  mimc_isodep_ats_fsci() (2 for a TL 1 source); then the TA(1), TB(1), TC(1)
 *  that are present, then hist. No policy: a caller clamps FSCI and rewrites
 *  TA(1) itself.
 *  @param tx  caller-owned, filled
 *  @param a   borrowed
 *  @return 0; -EMSGSIZE TL would exceed 32 or @p tx's capacity (tx left empty); -EINVAL a NULL
 *          argument, or hist NULL with hist_len > 0
 *  @note Thread: any.
 */
int mimc_isodep_ats_build(struct mimc_buf *tx, const struct mimc_isodep_ats *a);

/** Reset @p tx and write RATS: E0, (fsdi << 4) | cid (§5.1).
 *  @param tx    caller-owned, filled
 *  @param fsdi  0..MIMC_ISODEP_FSXI_MAX
 *  @param cid   0..14
 *  @return 0; -EINVAL @p fsdi > MIMC_ISODEP_FSXI_MAX (13..15 are RFU and never sent), @p cid > 14
 *          or @p tx NULL; -EMSGSIZE @p tx holds fewer than 2 bytes
 *  @note Thread: any.
 */
int mimc_isodep_rats_build(struct mimc_buf *tx, uint8_t fsdi, uint8_t cid);

/** Parse RATS (§5.1). FSDI is returned raw (13..15 included; pass it
 *  through mimc_isodep_fsx(), which reads RFU codes as 4096).
 *  @param f     borrowed, @p n bytes
 *  @param n     bytes in @p f
 *  @param fsdi  caller-owned, filled only on 0
 *  @param cid   caller-owned, filled only on 0
 *  @return 0; -EBADMSG unless @p n is 2 and f[0] is E0, or for CID 15 (RFU); -EINVAL a NULL
 *          argument
 *  @note Thread: any.
 */
int mimc_isodep_rats_parse(const uint8_t *f, size_t n, uint8_t *fsdi, uint8_t *cid);

/** Block kind (§7.1.1 PCB coding: the I-, R- and S-block figures). */
enum mimc_isodep_kind {
	MIMC_ISODEP_I,          /**< I-block */
	MIMC_ISODEP_R_ACK,      /**< R(ACK) */
	MIMC_ISODEP_R_NAK,      /**< R(NAK) */
	MIMC_ISODEP_S_WTX,      /**< S(WTX) */
	MIMC_ISODEP_S_DESELECT, /**< S(DESELECT) */
	MIMC_ISODEP_INVALID,    /**< not a valid block (decode result), or unusable for encode */
};

/** One decoded or to-be-encoded block (no CRC). */
struct mimc_isodep_block {
	enum mimc_isodep_kind kind; /**< block kind */
	uint8_t block_num; /**< I/R: 0 or 1; S: 0 */
	bool chaining;     /**< I only */
	bool cid_present;  /**< a CID byte follows the PCB */
	uint8_t cid;       /**< 0..14 when cid_present */
	const uint8_t *inf; /**< I: payload; S_WTX: one byte, inf[0] & 0x3F = WTXM */
	uint16_t inf_len;  /**< bytes in inf */
};

/** Decode a block (PCB per §7.1.1).
 *  @param frame  borrowed, @p n bytes; out->inf points into it
 *  @param n      bytes in @p frame
 *  @param out    caller-owned, filled
 *  @return 0, with out->kind MIMC_ISODEP_INVALID for an empty frame, a NAD bit, wrong fixed/RFU
 *          bits, a missing CID byte, CID 15, R- or S(DESELECT) with INF, S(WTX) without exactly one
 *          WTXM byte, S(PARAMETERS); -EINVAL a NULL argument
 *  @note Thread: any.
 */
int mimc_isodep_decode(const uint8_t *frame, size_t n, struct mimc_isodep_block *out);

/** Reset @p tx and write PCB (+ CID) + INF.
 *  @param tx  caller-owned, filled
 *  @param b   borrowed
 *  @return 0; -EINVAL kind INVALID, block_num > 1 (I/R) or != 0 (S), CID > 14, chaining on a non-I
 *          block, INF on an R-block or S(DESELECT), S(WTX) without exactly one INF byte, NULL INF
 *  with
 *          inf_len > 0, or a NULL argument; -EMSGSIZE the block does not fit @p tx (left empty)
 *  @note Thread: any.
 */
int mimc_isodep_encode(struct mimc_buf *tx, const struct mimc_isodep_block *b);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_ISODEP_H_ */
