/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file emv_priv.h
 *  Private helpers shared by the EMV model, file and reader: one BER-TLV
 *  header, and the GPO response store. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_EMV_EMV_PRIV_H_
#define MIMC_PROTOCOLS_EMV_EMV_PRIV_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/emv.h>

#ifdef __cplusplus
extern "C" {
#endif

/** EMV Book 3 §6.5.8.4: response message template format 1 / format 2. */
#define EMV_TAG_RSP_FMT1 0x80U
#define EMV_TAG_RSP_FMT2 0x77U

/** One decoded TLV header. */
struct emv_tlv {
	uint16_t tag;      /**< 1-byte tags as 00xx, 2-byte as the two bytes */
	bool constructed;  /**< b6 of the first tag byte */
	size_t val;        /**< offset of the value in the buffer */
	size_t len;        /**< value length; val + len <= the end given */
	size_t next;       /**< offset after the value */
};

/** Decode the TLV header at @p pos (Book 3 Annex B: 1- or 2-byte tag, length
 *  00..7F or 81 xx); the whole object must end at or before @p end.
 *  @return 0; -EBADMSG cut, a 3-byte tag, another length form, or a value
 *          past @p end
 *  @param b borrowed, at least @p end bytes  @param out caller-owned, filled on 0 */
int emv_tlv_head(const uint8_t *b, size_t end, size_t pos, struct emv_tlv *out);

/** Store a GPO response (data, no SW) into @p d: a format-2 template
 *  (77) is re-encoded without 9F26, 9F4B, 9F10, 9F36 and 9F27; a format-1
 *  (80) is kept. AIP/AFL come from 80 (AIP then AFL) or from 82/94; the AFL
 *  is kept to its first EMV_AFL_MAX bytes. When the result passes
 *  EMV_GPO_MAX it is stored as format 1 (80 L AIP AFL). The view is updated
 *  from what is stored.
 *  @return 0; -EBADMSG not 80/77, a malformed TLV, no AIP (2 B) or no AFL
 *          (a multiple of 4 B); @p d unchanged on error
 *  @param d caller-owned  @param rsp borrowed */
int emv_gpo_store(struct emv_data *d, const uint8_t *rsp, size_t n);

/** True for the tags never stored: 9F26, 9F4B, 9F10, 9F36, 9F27. */
bool emv_tag_is_cryptogram(uint16_t tag);

/** Fail-closed cryptogram check: true if a cryptogram tag appears at any depth of
 *  @p buf (00/FF padding skipped), or if @p buf is malformed (a value that
 *  cannot be walked might hide one). An empty buffer is false.
 *  @param buf borrowed */
bool emv_tlv_has_cryptogram(const uint8_t *buf, size_t n);

/** Append a READ RECORD response to the model and update the view.
 *  @return 0 stored; -ENOSPC the model holds CONFIG_MIMC_EMV_MAX_RECORDS;
 *          -EMSGSIZE @p n over CONFIG_MIMC_EMV_RECORD_MAX; -EBADMSG a
 *          cryptogram tag at any depth, or malformed; @p d
 *          unchanged on error
 *  @param d caller-owned  @param data borrowed */
int emv_record_store(struct emv_data *d, uint8_t sfi, uint8_t number, const uint8_t *data,
		     size_t n);

/** BER-TLV pre-order iterator (EMV Book 3 Annex B), the walk behind
 *  emv_tlv_find: no recursion, at most EMV_TLV_DEPTH_MAX constructed levels,
 *  00/FF padding skipped, every object inside its parent and the buffer. */
struct emv_tlv_iter {
	const uint8_t *buf;
	size_t ends[EMV_TLV_DEPTH_MAX + 1U];
	size_t depth;
	size_t pos;
	bool descend;     /**< the last object returned is constructed: walk it next */
	size_t sub_val;   /**< its value offset */
	size_t sub_end;   /**< its end offset */
};

/** Start walking @p buf[0..n). @param it caller-owned  @param buf borrowed */
void emv_tlv_iter_init(struct emv_tlv_iter *it, const uint8_t *buf, size_t n);

/** Next object in pre-order (offsets in @p out are into buf).
 *  @return 0; -ENOENT the walk is done; -EBADMSG malformed or too deep (the
 *          walk must stop) */
int emv_tlv_iter_next(struct emv_tlv_iter *it, struct emv_tlv *out);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_EMV_EMV_PRIV_H_ */
