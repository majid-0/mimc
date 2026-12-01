/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Aliro read model: constant tables and pure data functions. The
 * AIDs are CSA Aliro 1.0 (26-42802-001) Table 10-3 (API.md).
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>

#include <mimc/protocols/aliro.h>
#include "protocols/mimc_protocols.h"

const uint8_t aliro_expedited_aid[ALIRO_AID_LEN] = {
	0xA0U, 0x00U, 0x00U, 0x09U, 0x09U, 0xACU, 0xCEU, 0x55U, 0x01U,
};

const uint8_t aliro_stepup_aid[ALIRO_AID_LEN] = {
	0xA0U, 0x00U, 0x00U, 0x09U, 0x09U, 0xACU, 0xCEU, 0x55U, 0x02U,
};

/* 04 || G of NIST P-256 (FIPS 186-4 D.1.2.3, SEC 2 v2 §2.4.2): a valid
 * public point (private key 1). A constant table: nothing is computed. */
const uint8_t aliro_reader_ephemeral_pub[ALIRO_PUB_KEY_LEN] = {
	0x04U,
	0x6BU, 0x17U, 0xD1U, 0xF2U, 0xE1U, 0x2CU, 0x42U, 0x47U,
	0xF8U, 0xBCU, 0xE6U, 0xE5U, 0x63U, 0xA4U, 0x40U, 0xF2U,
	0x77U, 0x03U, 0x7DU, 0x81U, 0x2DU, 0xEBU, 0x33U, 0xA0U,
	0xF4U, 0xA1U, 0x39U, 0x45U, 0xD8U, 0x98U, 0xC2U, 0x96U,
	0x4FU, 0xE3U, 0x42U, 0xE2U, 0xFEU, 0x1AU, 0x7FU, 0x9BU,
	0x8EU, 0xE7U, 0xEBU, 0x4AU, 0x7CU, 0x0FU, 0x9EU, 0x16U,
	0x2BU, 0xCEU, 0x33U, 0x57U, 0x6BU, 0x31U, 0x5EU, 0xCEU,
	0xCBU, 0xB6U, 0x40U, 0x68U, 0x37U, 0xBFU, 0x51U, 0xF5U,
};

void aliro_reset(struct aliro_data *d)
{
	__ASSERT_NO_MSG(d != NULL);
	(void)memset(d, 0, sizeof(*d));
}

/* Same length within @p cap and the same bytes. */
static bool part_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, size_t cap)
{
	return (a_len == b_len) && (a_len <= cap) && (memcmp(a, b, a_len) == 0);
}

bool aliro_is_equal(const struct aliro_data *a, const struct aliro_data *b)
{
	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	return iso14443_4a_is_equal(&a->iso14443_4a, &b->iso14443_4a) &&
	       part_equal(a->select_rsp, a->select_len, b->select_rsp, b->select_len,
			  ALIRO_FCI_MAX) &&
	       part_equal(a->auth0_req, a->auth0_req_len, b->auth0_req, b->auth0_req_len,
			  ALIRO_AUTH0_MAX) &&
	       part_equal(a->auth0_rsp, a->auth0_rsp_len, b->auth0_rsp, b->auth0_rsp_len,
			  ALIRO_AUTH0_MAX) &&
	       part_equal(a->transcript, a->transcript_len, b->transcript, b->transcript_len,
			  CONFIG_MIMC_ALIRO_TRANSCRIPT_MAX);
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *aliro_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->aliro.iso14443_4a.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool aliro_equal(const union mimc_protocol_data *a, const union mimc_protocol_data *b)
{
	return aliro_is_equal(&a->aliro, &b->aliro);
}

static void aliro_entry_reset(union mimc_protocol_data *d)
{
	aliro_reset(&d->aliro);
}

const struct mimc_protocol_entry aliro_entry = {
	.id = MIMC_PROTOCOL_ALIRO,
	.uid = aliro_uid,
	.is_equal = aliro_equal,
	.reset = aliro_entry_reset,
};
