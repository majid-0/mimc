/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file aliro.h
 *  Aliro expedited-transaction read model: what a credential gives away to
 *  any reader (the SELECT response and the AUTH0 response to a fixed reader
 *  key) plus the ISO14443-4A identity (L2 data model, public). Pure data:
 *  every function is thread any and the caller owns the struct. The ".nfc"
 *  loader, the reader and the replaying card are private
 *  (mimc/src/protocols/aliro/). See mimc/src/protocols/aliro/API.md.
 *
 *  Boundary: the reader stops after AUTH0 and the card replays this model
 *  verbatim. No key agreement, signature, key derivation or cipher exists in
 *  this module; a real lock rejects the emulation at AUTH1.
 *
 *  Framing source: CSA Aliro 1.0, document 26-42802-001
 *  (ALIRO_FRAMING_SOURCE): AIDs Table 10-3, SELECT Tables 10-1/10-2, AUTH0
 *  Tables 8-3/8-4/8-5, requested in expedited-standard mode.
 */

#ifndef MIMC_PROTOCOLS_ALIRO_H_
#define MIMC_PROTOCOLS_ALIRO_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/iso14443_4a.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Length of an Aliro AID in bytes.
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_AID_LEN 9U
/** Largest stored SELECT response in bytes (the R-APDU, SW included). A
 *  longer one keeps its first FCI_MAX - 2 bytes and its status word.
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_FCI_MAX 128U
/** Largest stored AUTH0 command or response in bytes (the APDU as sent or
 *  received; a longer response keeps its first AUTH0_MAX - 2 bytes and its SW).
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_AUTH0_MAX 160U
/** Length of an uncompressed P-256 public key in bytes: 04 || X || Y.
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_PUB_KEY_LEN 65U
/** Length of the AUTH0 transaction_identifier (tag 4C, Table 8-4) in bytes;
 *  all zero in our reader.
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_TRANSACTION_ID_LEN 16U
/** Length of the AUTH0 reader_identifier (tag 4D, Table 8-4) in bytes; all
 *  zero in our reader.
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_READER_ID_LEN 32U

/** Where the AUTH0 framing and the AIDs come from; the shell prints this
 *  constant (never a literal copy of it).
 *  @ingroup nfc_proto_aliro
 */
#define ALIRO_FRAMING_SOURCE "CSA Aliro 1.0 (26-42802-001)"

/** Expedited-phase AID: A0 00 00 09 09 AC CE 55 01 (Aliro 1.0 Table 10-3).
 *  @ingroup nfc_proto_aliro
 */
extern const uint8_t aliro_expedited_aid[ALIRO_AID_LEN];
/** Step-up-phase AID: A0 00 00 09 09 AC CE 55 02 (Aliro 1.0 Table 10-3); our
 *  card answers it 6A 81.
 *  @ingroup nfc_proto_aliro
 */
extern const uint8_t aliro_stepup_aid[ALIRO_AID_LEN];
/** The reader's ephemeral key in AUTH0: 04 || the P-256 generator G (a valid
 *  public point whose private key is 1; a constant, never computed).
 *  @ingroup nfc_proto_aliro
 */
extern const uint8_t aliro_reader_ephemeral_pub[ALIRO_PUB_KEY_LEN];

/** Aliro card model. Caller-owned; no heap. Lengths are in bytes.
 *  @ingroup nfc_proto_aliro
 */
struct aliro_data {
	struct iso14443_4a_data iso14443_4a; /**< the 4A identity */
	uint8_t select_rsp[ALIRO_FCI_MAX]; /**< SELECT R-APDU as read (FCI and 90 00) */
	uint8_t select_len;                /**< bytes in select_rsp */
	uint8_t auth0_req[ALIRO_AUTH0_MAX]; /**< AUTH0 C-APDU as sent */
	uint8_t auth0_req_len;              /**< bytes in auth0_req */
	uint8_t auth0_rsp[ALIRO_AUTH0_MAX]; /**< AUTH0 R-APDU as read (86 ..., never 9D; 90 00) */
	uint8_t auth0_rsp_len;              /**< bytes in auth0_rsp */
	uint16_t transcript_len;            /**< bytes in transcript */
	/** select R-APDU || AUTH0 C-APDU || AUTH0 R-APDU, whole as exchanged,
	 *  capped at CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX (the rest dropped). */
	uint8_t transcript[CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX];
};

/** Zero every field.
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_aliro
 */
void aliro_reset(struct aliro_data *d);

/** Compare two card models: the 4A parts equal, and the same length and
 *  bytes of the select response, the AUTH0 command, the AUTH0 response and
 *  the transcript.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal; false otherwise, and for a length past its array
 *          (an invalid model is never equal)
 *  @note Thread: any.
 *  @ingroup nfc_proto_aliro
 */
bool aliro_is_equal(const struct aliro_data *a, const struct aliro_data *b);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_ALIRO_H_ */
