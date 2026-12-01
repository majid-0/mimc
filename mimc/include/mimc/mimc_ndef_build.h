/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_ndef_build.h
 *  NDEF message builder (util layer, application API): URI, Text and Wi-Fi (WPA2-Personal)
 *  records, each wrapped in
 *  an NDEF Message TLV (tag 0x03, short or 0xFF-hi-lo long length, terminator 0xFE) as
 *  stored in a Type 2 tag data area. Behaviour follows Flipper PR 4372 (ndef_builder.c,
 *  reference only). The PR's length defects are fixed: its URI builder casts the payload length to
 *  uint8_t without a >255 guard (corrupt above 254 bytes) and every builder reserves a 4-byte TLV
 *  header in its capacity check even for the 2-byte short form.
 *
 *  Spec clauses: NFC Forum NDEF 1.0 s3.2 (record header, MB/ME/SR/TNF), s3.2.6 (payload
 *  length: 1 byte when SR=1, else 4 bytes); NFC Forum Type 2 Tag 1.0 s2.3 (TLV blocks);
 *  RTD-URI 1.0 s3.2.2 (identifier code table, 0x00 = none); RTD-Text 1.0 s3.2 (status
 *  byte: bit 7 encoding, bits 5..0 language-code length); Wi-Fi Simple Configuration
 *  2.0.x s7.1 / Wi-Fi Alliance handover, MIME type "application/vnd.wfa.wsc".
 *
 *  All functions: thread any; pure; no allocation. On any failure @p out and @p n are
 *  left unchanged and nothing is written (the size is checked before the first write).
 *
 *  @ingroup nfc_api_ndef
 */

#ifndef MIMC_NFC_NDEF_BUILD_H_
#define MIMC_NFC_NDEF_BUILD_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Longest accepted input string, bytes (a TLV message cannot exceed 0xFFFE).
 *  A URI or Text string over it is -EMSGSIZE.
 *  @ingroup nfc_api_ndef
 */
#define MIMC_NDEF_BUILD_STR_MAX 65000U

/** Build a URI record TLV.
 *
 *  The first matching prefix in code order (0x01..0x1D) is compressed; the table is ordered so the
 *  first match is the longest. Codes 0x1E..0x23 (urn:epc:*, urn:nfc:) are not compressed.
 *
 *  @param uri  borrowed, NUL-terminated
 *  @param out  caller-owned, filled on 0
 *  @param cap  bytes available at @p out
 *  @param n    caller-owned, filled on 0: bytes written
 *  @return 0; -EINVAL @p uri, @p out or @p n NULL, or @p uri empty; -EMSGSIZE the TLV does not fit
 *          @p cap or the 0xFFFE message limit, or @p uri is over MIMC_NDEF_BUILD_STR_MAX
 *  @note Thread: any.
 *  @ingroup nfc_api_ndef
 */
int mimc_ndef_build_uri(const char *uri, uint8_t *out, size_t cap, size_t *n);

/** Build a Text record TLV, UTF-8.
 *  @param text  borrowed, NUL-terminated
 *  @param lang  borrowed, NUL-terminated language code of 1..63 bytes; NULL means "en"
 *  @param out   caller-owned, filled on 0
 *  @param cap   bytes available at @p out
 *  @param n     caller-owned, filled on 0: bytes written
 *  @return 0; -EINVAL NULL or empty @p text, @p lang empty or over 63 bytes, @p out or @p n NULL;
 *          -EMSGSIZE the TLV does not fit @p cap or the 0xFFFE message limit, or @p text is over
 *          MIMC_NDEF_BUILD_STR_MAX
 *  @note Thread: any.
 *  @ingroup nfc_api_ndef
 */
int mimc_ndef_build_text(const char *text, const char *lang, uint8_t *out, size_t cap,
			size_t *n);

/** Locate the NDEF message inside the first Message TLV (0x03) of a TLV stream
 *  (NULL TLVs 0x00 and other non-terminator TLVs are skipped).
 *  @param tlv  borrowed, @p n bytes
 *  @param n    bytes in @p tlv
 *  @param msg  caller-owned, filled on 0 with a pointer into @p tlv (borrowed)
 *  @param len  caller-owned, filled on 0: bytes of the message
 *  @return 0; -EINVAL @p msg or @p len is NULL, or @p tlv is NULL with @p n > 0; -EBADMSG no 03 TLV
 *          before 0xFE or the end, or its length runs past @p n
 *  @note Thread: any.
 *  @ingroup nfc_api_ndef
 */
int mimc_ndef_tlv_message(const uint8_t *tlv, size_t n, const uint8_t **msg, size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_NDEF_BUILD_H_ */
