/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file emv.h
 *  EMV contactless read model (child of ISO14443-4A, L2 data model, public):
 *  what any reader gets from a payment card (SELECT PPSE / SELECT AID
 *  responses, the GPO response, the records named by the AFL), stored as
 *  read, and a display view parsed from it. No cryptogram, no signature and
 *  no key is ever held or computed; the GPO response is stored without the
 *  cryptogram tags 9F26, 9F4B, 9F10, 9F36 and 9F27. Every function is thread
 *  any and the caller owns the struct. The ".nfc" loader, the reader and the
 *  card-emulation filter are private (mimc/src/protocols/emv/).
 *  See mimc/src/protocols/emv/API.md.
 */

#ifndef MIMC_PROTOCOLS_EMV_H_
#define MIMC_PROTOCOLS_EMV_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_4a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Field sizes of the model, in bytes.
 *  @ingroup nfc_proto_emv
 */
#define EMV_FCI_MAX    128U /**< stored FCI (SELECT response data, no SW) */
#define EMV_AID_MAX    16U  /**< ISO/IEC 7816-5: an AID is 5..16 bytes */
#define EMV_GPO_MAX    64U  /**< stored GPO response data (no SW) */
#define EMV_PDOL_MAX   64U  /**< largest PDOL data we send (sum of the PDOL lengths) */
#define EMV_AFL_MAX    16U  /**< four AFL entries of 4 bytes */
#define EMV_PAN_MAX    10U  /**< tag 5A: up to 19 digits, BCD */
#define EMV_TRACK2_MAX 19U  /**< tag 57: up to 37 nibbles */
#define EMV_NAME_MAX   26U  /**< tag 5F20: 2..26 characters */

/** Deepest TLV nesting emv_tlv_find walks (6F > A5 > BF0C > 61 > 4F is 5).
 *  @ingroup nfc_proto_emv
 */
#define EMV_TLV_DEPTH_MAX 8U

/** One record read with READ RECORD (EMV Book 3 §6.5.11), data without SW.
 *  @ingroup nfc_proto_emv
 */
struct emv_record {
	uint8_t sfi;    /**< short file identifier, 1..30 */
	uint8_t number; /**< record number, 1..255 */
	uint16_t len;   /**< bytes in data */
	uint8_t data[CONFIG_MIMC_EMV_RECORD_MAX]; /**< record data */
};

/** EMV card model. Caller-owned; no heap. Lengths are in bytes.
 *  @ingroup nfc_proto_emv
 */
struct emv_data {
	struct iso14443_4a_data iso14443_4a; /**< the 4A identity */
	uint8_t ppse_fci[EMV_FCI_MAX]; /**< SELECT 2PAY.SYS.DDF01 response data */
	uint8_t ppse_len;              /**< bytes in ppse_fci */
	uint8_t aid[EMV_AID_MAX];      /**< the first 4F of the PPSE FCI */
	uint8_t aid_len;               /**< bytes in aid */
	uint8_t app_fci[EMV_FCI_MAX];  /**< SELECT aid response data */
	uint8_t app_fci_len;           /**< bytes in app_fci */
	uint8_t gpo_data[EMV_PDOL_MAX + 2U]; /**< GPO command data sent: 83 L, then the PDOL data */
	uint8_t gpo_data_len;          /**< bytes in gpo_data */
	uint8_t gpo_rsp[EMV_GPO_MAX];  /**< GPO response data, cryptogram tags stripped */
	uint8_t gpo_rsp_len;           /**< bytes in gpo_rsp */
	uint8_t aip[2];                /**< application interchange profile, from gpo_rsp */
	uint8_t afl_data[EMV_AFL_MAX]; /**< AFL from gpo_rsp, whole 4-byte entries */
	uint8_t afl_len;               /**< bytes in afl_data */
	uint8_t record_count;          /**< valid entries of record[] */
	/** The read stopped at CONFIG_MIMC_EMV_MAX_RECORDS with records of the AFL left unread;
	 *  saved as "Records cut short: 1" only when set; not compared by emv_is_equal(). */
	bool records_cut;
	struct emv_record record[CONFIG_MIMC_EMV_MAX_RECORDS]; /**< records read */
	/* Parsed for display (from gpo_rsp and the records; not compared): */
	uint8_t pan[EMV_PAN_MAX]; /**< tag 5A, BCD */
	uint8_t pan_len;          /**< bytes in pan; 0 if absent */
	uint8_t expiry[3]; /**< 5F24, YY MM DD (BCD); zero if absent */
	uint8_t track2[EMV_TRACK2_MAX]; /**< tag 57 */
	uint8_t track2_len;             /**< bytes in track2; 0 if absent */
	char name[EMV_NAME_MAX + 1U]; /**< 5F20, NUL-terminated; "" if absent */
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_emv
 */
void emv_reset(struct emv_data *d);

/** Compare two card models: the 4A parts equal and every stored byte array
 *  equal (lengths and the bytes within them: FCIs, AID, GPO data and
 *  response, AIP, AFL, records with SFI and number). The parsed display view
 *  is not compared.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_emv
 */
bool emv_is_equal(const struct emv_data *a, const struct emv_data *b);

/** Find @p tag in a BER-TLV buffer (EMV Book 3 Annex B): 1- or 2-byte tags
 *  (a first byte with b5..b1 = 11111 takes one more byte, whose b8 must be
 *  0), lengths 00..7F or 81 xx; padding bytes 00 and FF between objects are
 *  skipped. Depth-first, in order: the value of a constructed object
 *  (b6 of the first tag byte set) is walked, at most EMV_TLV_DEPTH_MAX deep.
 *  Every object must end inside its parent and the buffer: nothing outside
 *  buf[0..n) is read. The first match wins (a constructed tag may match).
 *  @param buf  borrowed; @p n bytes
 *  @param n    length of @p buf in bytes
 *  @param tag  tag to find (1 or 2 bytes)
 *  @param val  caller-owned, filled on 0 with a pointer into @p buf
 *  @param len  caller-owned, filled on 0 with the value length in bytes
 *  @return 0 found; -ENOENT not found; -EBADMSG malformed before a match (a
 *          length past its parent, a 3-byte tag, a length form other than
 *          81, nesting over EMV_TLV_DEPTH_MAX); -EINVAL NULL @p buf, @p val
 *          or @p len
 *  @note Thread: any.
 *  @ingroup nfc_proto_emv
 */
int emv_tlv_find(const uint8_t *buf, size_t n, uint16_t tag, const uint8_t **val, size_t *len);

/** Update the display view from one TLV buffer (a record, or the GPO
 *  response): 5A to pan, 57 to track2, 5F24 to expiry (exactly 3 bytes),
 *  5F20 to name, each when present, non-empty and not longer than its field
 *  (otherwise ignored). A field that is not found keeps its value; a
 *  malformed buffer changes nothing it cannot parse.
 *  @param d    caller-owned, updated
 *  @param buf  borrowed; @p n bytes
 *  @param n    length of @p buf in bytes
 *  @note Thread: any.
 *  @ingroup nfc_proto_emv
 */
void emv_view_update(struct emv_data *d, const uint8_t *buf, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_EMV_H_ */
