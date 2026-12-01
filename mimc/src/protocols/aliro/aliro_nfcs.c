/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The Aliro read on a zephyr-nfc-stack ISO-DEP target (aliro_nfcs.h): SELECT, then AUTH0, then
 * nothing, run straight through. The framing is CSA Aliro 1.0, document 26-42802-001 (API.md):
 *  - SELECT 00 A4 04 00 09 <A0 00 00 09 09 AC CE 55 01> 00 (Tables 10-1, 10-3), accepted only
 *    as 6F{84 09 <that AID> ..} 90 00 (Table 10-2);
 *  - AUTH0 80 80 00 00 81 || DER-TLV data (Tables 8-3, 8-4, §8.3.2.1, §8.3.2.4) || 00, in
 *    expedited-standard mode (41 = 00), with the fixed public reader key, transaction and reader
 *    identifiers of API.md;
 *  - the AUTH0 answer accepted only as 86 41 04 <x||y> and well-formed TLVs, never 9D, then 90 00.
 * Nothing after AUTH0 is ever sent.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <mimc/protocols/aliro.h>

#include "protocols/aliro/aliro_nfcs.h"
#include "protocols/aliro/aliro_rsp.h"
#include "protocols/mimc_nfcs_io.h"

#define CLA_ISO    0x00U
#define CLA_PROP   0x80U /* §8.3.2.1 */
#define INS_SELECT 0xA4U
#define INS_AUTH0  0x80U /* Table 8-3 */
#define P1_BY_NAME 0x04U
#define LE_ALL     0x00U /* short Le 00: up to 256 bytes */

#define SW_OK 0x9000U

/* Table 8-4 tags and our fixed values. */
#define TAG_CMD_PARAMS      0x41U
#define CMD_PARAMS_STANDARD 0x00U /* bit 0 = 0: expedited-standard phase */
#define TAG_AUTH_POLICY     0x42U
#define AUTH_POLICY_USER    0x01U /* Table 8-1: user device setting */
#define TAG_PROTO_VER       0x5CU
#define PROTO_VER_HI        0x01U /* 0x0100, §8.3.3.2.5 */
#define PROTO_VER_LO        0x00U
#define TAG_READER_EPUBK    0x87U
#define TAG_TRANS_ID        0x4CU
#define TAG_READER_ID       0x4DU

#define HEAD_LEN 5U   /* CLA INS P1 P2 Lc */
#define DATA_LEN 129U /* the AUTH0 data: 41 | 42 | 5C | 87 | 4C | 4D */
#define SW_LEN   ALIRO_SW_LEN

BUILD_ASSERT(DATA_LEN == ((3U * 2U) + 4U + (2U + ALIRO_PUB_KEY_LEN) + (2U + ALIRO_TRANSACTION_ID_LEN) +
			  (2U + ALIRO_READER_ID_LEN)),
	     "AUTH0 data: 41 | 42 | 5C | 87 | 4C | 4D (Table 8-4)");
BUILD_ASSERT(ALIRO_NFCS_TX_MAX == (HEAD_LEN + DATA_LEN + 1U), "AUTH0 C-APDU");
BUILD_ASSERT(ALIRO_NFCS_TX_MAX <= ALIRO_AUTH0_MAX, "auth0_req holds the C-APDU");

/* Put a TLV header at @p o; @return the offset after it. */
static size_t put_tlv_hdr(uint8_t *b, size_t o, uint8_t tag, uint8_t len)
{
	b[o] = tag;
	b[o + 1U] = len;
	return o + 2U;
}

/* SELECT of the expedited AID into n->tx; @return its length. */
static size_t build_select(uint8_t *tx)
{
	tx[0] = CLA_ISO;
	tx[1] = INS_SELECT;
	tx[2] = P1_BY_NAME;
	tx[3] = 0x00U;
	tx[4] = (uint8_t)ALIRO_AID_LEN;
	(void)memcpy(&tx[HEAD_LEN], aliro_expedited_aid, ALIRO_AID_LEN);
	tx[HEAD_LEN + ALIRO_AID_LEN] = LE_ALL;
	return HEAD_LEN + ALIRO_AID_LEN + 1U;
}

/* AUTH0 into n->tx (ALIRO_NFCS_TX_MAX bytes). The 4C and 4D values stay zero. */
static void build_auth0(uint8_t *tx)
{
	size_t o = HEAD_LEN;

	(void)memset(tx, 0, ALIRO_NFCS_TX_MAX);
	tx[0] = CLA_PROP;
	tx[1] = INS_AUTH0;
	tx[4] = (uint8_t)DATA_LEN;
	o = put_tlv_hdr(tx, o, TAG_CMD_PARAMS, 1U);
	tx[o] = CMD_PARAMS_STANDARD;
	o++;
	o = put_tlv_hdr(tx, o, TAG_AUTH_POLICY, 1U);
	tx[o] = AUTH_POLICY_USER;
	o++;
	o = put_tlv_hdr(tx, o, TAG_PROTO_VER, 2U);
	tx[o] = PROTO_VER_HI;
	tx[o + 1U] = PROTO_VER_LO;
	o += 2U;
	o = put_tlv_hdr(tx, o, TAG_READER_EPUBK, (uint8_t)ALIRO_PUB_KEY_LEN);
	(void)memcpy(&tx[o], aliro_reader_ephemeral_pub, ALIRO_PUB_KEY_LEN);
	o += ALIRO_PUB_KEY_LEN;
	o = put_tlv_hdr(tx, o, TAG_TRANS_ID, (uint8_t)ALIRO_TRANSACTION_ID_LEN);
	o += ALIRO_TRANSACTION_ID_LEN;
	o = put_tlv_hdr(tx, o, TAG_READER_ID, (uint8_t)ALIRO_READER_ID_LEN);
	o += ALIRO_READER_ID_LEN;
	/* the last byte is Le: LE_ALL, zero */
}

/* Send the command of @p tx_len bytes in @p tx; the response, status word included, is in @p rx
 * and its length in @p *len. A command over the target's limit is -EMSGSIZE, nothing sent. */
static int send(const struct mimc_nfcs_io *io, const uint8_t *tx, size_t tx_len, uint8_t *rx,
		size_t rx_cap, size_t *len)
{
	if ((io->max_xfer != 0U) && (tx_len > io->max_xfer)) {
		return -EMSGSIZE;
	}
	return mimc_nfcs_apdu(io, tx, tx_len, rx, rx_cap, len);
}

/* Store an R-APDU of @p n >= 2 bytes into @p dst of @p cap: whole, or its first cap - 2 bytes and
 * its status word (still an R-APDU). @return the stored length. */
static uint8_t store_rapdu(uint8_t *dst, size_t cap, const uint8_t *src, size_t n)
{
	size_t k = n;

	if (n <= cap) {
		(void)memcpy(dst, src, n);
	} else {
		(void)memcpy(dst, src, cap - SW_LEN);
		dst[cap - 2U] = src[n - 2U];
		dst[cap - 1U] = src[n - 1U];
		k = cap;
	}
	return (uint8_t)k;
}

/* Append @p n bytes to the transcript; past TRANSCRIPT_MAX they are dropped. */
static void transcript_add(struct aliro_data *d, const uint8_t *b, size_t n)
{
	const size_t room = (size_t)CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX - d->transcript_len;
	const size_t k = MIN(n, room);

	(void)memcpy(&d->transcript[d->transcript_len], b, k);
	d->transcript_len = (uint16_t)(d->transcript_len + k);
}

static int do_select(const struct mimc_nfcs_io *io, struct aliro_nfcs *n, struct aliro_data *d)
{
	size_t len = 0U;
	int ret = send(io, n->tx, build_select(n->tx), n->rx, sizeof(n->rx), &len);

	if (ret != 0) {
		return ret;
	}
	if (!aliro_select_rsp_ok(n->rx, len)) {
		return -ENODEV; /* 6A 82, or not an Aliro FCI */
	}
	d->select_len = store_rapdu(d->select_rsp, ALIRO_FCI_MAX, n->rx, len);
	transcript_add(d, n->rx, len);
	return 0;
}

static int do_auth0(const struct mimc_nfcs_io *io, struct aliro_nfcs *n, struct aliro_data *d)
{
	size_t len = 0U;
	int ret;

	build_auth0(n->tx);
	ret = send(io, n->tx, ALIRO_NFCS_TX_MAX, n->rx, sizeof(n->rx), &len);
	if (ret != 0) {
		return ret;
	}
	ret = aliro_auth0_rsp_check(n->rx, len, false);
	if (ret != 0) {
		return ret; /* nothing of AUTH0 is stored; the SELECT stays */
	}
	d->auth0_req_len = (uint8_t)ALIRO_NFCS_TX_MAX;
	(void)memcpy(d->auth0_req, n->tx, ALIRO_NFCS_TX_MAX);
	transcript_add(d, n->tx, ALIRO_NFCS_TX_MAX);
	d->auth0_rsp_len = store_rapdu(d->auth0_rsp, ALIRO_AUTH0_MAX, n->rx, len);
	transcript_add(d, n->rx, len);
	return 0;
}

int aliro_nfcs_read(const struct mimc_nfcs_io *io, struct aliro_nfcs *n, struct aliro_data *d)
{
	const struct iso14443_4a_data identity = d->iso14443_4a;
	int ret;

	aliro_reset(d);
	d->iso14443_4a = identity;
	ret = do_select(io, n, d);
	if (ret == 0) {
		/* The read ends after this. No AUTH1, no EXCHANGE. */
		ret = do_auth0(io, n, d);
	}
	return ret;
}

int aliro_nfcs_detect(const struct mimc_nfcs_io *io)
{
	/* The runner thread's, one probe at a time. */
	static struct aliro_nfcs n;
	size_t len = 0U;
	int ret = send(io, n.tx, build_select(n.tx), n.rx, sizeof(n.rx), &len);

	if (ret == 0) {
		ret = aliro_select_rsp_ok(n.rx, len) ? 1 : 0;
	} else if (!mimc_nfcs_ends(ret)) {
		ret = 0; /* the card fell silent or answered badly: not Aliro */
	} else {
		/* the session ends */
	}
	return ret;
}
