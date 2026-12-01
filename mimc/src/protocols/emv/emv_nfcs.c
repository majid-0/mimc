/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The EMV read on a zephyr-nfc-stack ISO-DEP target (emv_nfcs.h): SELECT PPSE, SELECT AID, GPO
 * with zero PDOL data, READ RECORD per AFL entry (EMV Book B §3.3, Book 1 §11.3, Book 3 §5.4,
 * §6.5.8, §6.5.11, §10.2), run straight through. The instructions sent are A4, A8 and B2 and no
 * other.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <mimc/protocols/emv.h>

#include "protocols/emv/emv_nfcs.h"
#include "protocols/emv/emv_priv.h"
#include "protocols/mimc_nfcs_io.h"

#define CLA_ISO         0x00U
#define CLA_EMV         0x80U
#define INS_SELECT      0xA4U
#define INS_GPO         0xA8U
#define INS_READ_RECORD 0xB2U
#define P1_BY_NAME      0x04U
#define P2_SFI_REC      0x04U /* P2 b3..b1 = 100: P1 is a record number (7816-4 §7.3.3) */
#define LE_ALL          0x00U /* short Le 00: up to 256 bytes */
#define HEAD            5U    /* CLA INS P1 P2 Lc */

#define SW_OK 0x9000U

#define TAG_AID        0x4FU
#define TAG_FCI        0x6FU /* FCI template (Book B 3.3.2.5) */
#define TAG_PDOL       0x9F38U
#define TAG_CMD_DATA   0x83U /* GPO command template (Book 3 §6.5.8.3) */
#define TAG_MULTI_BYTE 0x1FU
#define TAG_MORE       0x80U

#define AID_MIN       5U
#define SFI_MAX       30U
#define AFL_ENTRY     4U
#define LEN_SHORT_MAX 0x7FU
#define SW_LEN        2U

#define PPSE_NAME_LEN 14U

static const uint8_t ppse_name[PPSE_NAME_LEN] = {'2', 'P', 'A', 'Y', '.', 'S', 'Y',
						 'S', '.', 'D', 'D', 'F', '0', '1'};

/* The AFL position of the read: entry and record. */
struct afl_pos {
	uint8_t entry;
	uint8_t rec;
};

/* Put a command with @p lc data bytes into @p tx: CLA INS P1 P2 [Lc data] Le.
 * @return its length */
static size_t command(uint8_t *tx, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
		      const uint8_t *data, size_t lc)
{
	size_t n = 4U;

	tx[0] = cla;
	tx[1] = ins;
	tx[2] = p1;
	tx[3] = p2;
	if (lc > 0U) {
		tx[n] = (uint8_t)lc;
		(void)memcpy(&tx[n + 1U], data, lc);
		n += 1U + lc;
	}
	tx[n] = LE_ALL;
	return n + 1U;
}

/* Send the command of @p tx_len bytes in n->tx; on 0, @p *sw and @p *dlen (the data bytes before the
 * status word, at n->rx) are set. A command over the target's limit is -EMSGSIZE, nothing sent. */
static int send(const struct mimc_nfcs_io *io, struct emv_nfcs *n, size_t tx_len, uint16_t *sw,
		size_t *dlen)
{
	size_t len = 0U;
	int ret;

	if ((io->max_xfer != 0U) && (tx_len > io->max_xfer)) {
		return -EMSGSIZE;
	}
	ret = mimc_nfcs_apdu(io, n->tx, tx_len, n->rx, sizeof(n->rx), &len);
	if (ret == 0) {
		*sw = mimc_nfcs_sw(n->rx, len);
		*dlen = len - SW_LEN;
	}
	return ret;
}

static int select_name(const struct mimc_nfcs_io *io, struct emv_nfcs *n, const uint8_t *name,
		       size_t name_len, uint16_t *sw, size_t *dlen)
{
	const size_t tx_len = command(n->tx, CLA_ISO, INS_SELECT, P1_BY_NAME, 0x00U, name, name_len);

	return send(io, n, tx_len, sw, dlen);
}

/* Keep an FCI: never half of one (over EMV_FCI_MAX), never one holding a cryptogram tag at any
 * depth or one that does not walk: then the length is 0 and the read goes on. */
static void store_fci(uint8_t *dst, uint8_t *dst_len, const uint8_t *src, size_t n)
{
	bool keep = (n <= EMV_FCI_MAX);

	if (keep) {
		keep = !emv_tlv_has_cryptogram(src, n);
	}
	if (keep) {
		(void)memcpy(dst, src, n);
		*dst_len = (uint8_t)n;
	} else {
		*dst_len = 0U;
	}
}

/* Is @p fci (@p n bytes before the status word) the PPSE answer of a payment card: a 6F template
 * holding a 4F application id of the length the read accepts (Book B 3.3.2.5)? */
static bool ppse_fci_ok(const uint8_t *fci, size_t n, const uint8_t **aid, size_t *aid_len)
{
	bool ok = (n > 0U) && (fci[0] == TAG_FCI);

	if (ok) {
		ok = (emv_tlv_find(fci, n, TAG_AID, aid, aid_len) == 0);
	}
	return ok && (*aid_len >= AID_MIN) && (*aid_len <= EMV_AID_MAX);
}

/* SELECT PPSE; the FCI and the first application id into @p d. */
static int read_ppse(const struct mimc_nfcs_io *io, struct emv_nfcs *n, struct emv_data *d)
{
	const uint8_t *aid = NULL;
	size_t aid_len = 0U;
	uint16_t sw = 0U;
	size_t len = 0U;
	int ret = select_name(io, n, ppse_name, sizeof(ppse_name), &sw, &len);

	if (ret != 0) {
		return ret;
	}
	if (sw != SW_OK) {
		return -ENODEV; /* no PPSE: not a contactless payment card */
	}
	store_fci(d->ppse_fci, &d->ppse_len, n->rx, len);
	/* The first 4F of the FCI: 6F > A5 > BF0C > 61 > 4F (Book B §3.3.2.5). */
	if (!ppse_fci_ok(n->rx, len, &aid, &aid_len)) {
		return -ENODEV;
	}
	(void)memcpy(d->aid, aid, aid_len);
	d->aid_len = (uint8_t)aid_len;
	return 0;
}

/* Sum of the lengths in a DOL (tag, length pairs; Book 3 §5.4).
 * @return the sum, or -EBADMSG for a malformed DOL. */
static int dol_total(const uint8_t *dol, size_t n)
{
	size_t i = 0U;
	uint32_t total = 0U;
	int ret = 0;

	while ((ret == 0) && (i < n)) {
		const bool two = ((dol[i] & TAG_MULTI_BYTE) == TAG_MULTI_BYTE);

		i += two ? 2U : 1U;
		if ((i >= n) || (two && ((dol[i - 1U] & TAG_MORE) != 0U)) ||
		    (dol[i] > LEN_SHORT_MAX)) {
			ret = -EBADMSG; /* cut, a 3-byte tag, a long length */
		} else {
			total += dol[i];
			i++;
		}
	}
	return (ret == 0) ? (int)total : ret;
}

/* SELECT of the application; its FCI, and the GPO data its PDOL asks for (all zero). */
static int read_aid(const struct mimc_nfcs_io *io, struct emv_nfcs *n, struct emv_data *d)
{
	const uint8_t *pdol = NULL;
	size_t pdol_len = 0U;
	uint16_t sw = 0U;
	size_t len = 0U;
	int total = 0;
	int ret = select_name(io, n, d->aid, d->aid_len, &sw, &len);

	if (ret != 0) {
		return ret;
	}
	if (sw != SW_OK) {
		return -ENODEV;
	}
	store_fci(d->app_fci, &d->app_fci_len, n->rx, len);
	if (emv_tlv_find(n->rx, len, TAG_PDOL, &pdol, &pdol_len) == 0) {
		total = dol_total(pdol, pdol_len);
	}
	if (total < 0) {
		return -EBADMSG; /* a malformed PDOL, as a malformed GPO response */
	}
	if ((uint32_t)total > EMV_PDOL_MAX) {
		return -EACCES; /* a terminal we cannot pretend to be */
	}
	/* 83 L <L zeros>: every terminal datum the card asks for left at zero */
	(void)memset(d->gpo_data, 0, sizeof(d->gpo_data));
	d->gpo_data[0] = TAG_CMD_DATA;
	d->gpo_data[1] = (uint8_t)total;
	d->gpo_data_len = (uint8_t)(2U + (uint32_t)total);
	return 0;
}

static int read_gpo(const struct mimc_nfcs_io *io, struct emv_nfcs *n, struct emv_data *d)
{
	const size_t tx_len =
		command(n->tx, CLA_EMV, INS_GPO, 0x00U, 0x00U, d->gpo_data, d->gpo_data_len);
	uint16_t sw = 0U;
	size_t len = 0U;
	int ret = send(io, n, tx_len, &sw, &len);

	if (ret != 0) {
		return ret;
	}
	if (sw != SW_OK) {
		return -EACCES; /* e.g. 69 85: the card wants another terminal */
	}
	if (emv_gpo_store(d, n->rx, len) != 0) {
		return -EBADMSG; /* no AIP/AFL */
	}
	return 0;
}

/* Point @p pos at the next record to read. AFL entry: SFI << 3, first, last, records for offline
 * authentication (Book 3 §10.2). Entries with SFI 0 or over 30, first 0, or first > last are
 * skipped. @return false when the AFL is done */
static bool next_record(const struct emv_data *d, struct afl_pos *pos)
{
	bool found = false;

	while (!found && (((uint32_t)pos->entry * AFL_ENTRY) < d->afl_len)) {
		const uint8_t *e = &d->afl_data[(uint32_t)pos->entry * AFL_ENTRY];
		const uint8_t sfi = (uint8_t)(e[0] >> 3U);

		if ((sfi == 0U) || (sfi > SFI_MAX) || (e[1] == 0U) || (e[1] > e[2])) {
			pos->entry++;
		} else if (pos->rec == 0U) {
			pos->rec = e[1];
			found = true;
		} else {
			found = true;
		}
	}
	return found;
}

/* After the record at @p pos: the next one of the entry, or the next entry. */
static void advance(const struct emv_data *d, struct afl_pos *pos, bool end_of_entry)
{
	const uint8_t last = d->afl_data[((uint32_t)pos->entry * AFL_ENTRY) + 2U];

	if (end_of_entry || (pos->rec >= last)) {
		pos->entry++;
		pos->rec = 0U;
	} else {
		pos->rec++;
	}
}

/* READ RECORD per AFL entry. Any status word but 90 00 ends the entry (Book 3 §10.2), and so does
 * the first skipped record (over EMV_RECORD_MAX, a cryptogram tag, or an answer over our buffer):
 * a hostile card cannot make the read spin through ~1000 records. */
static int read_records(const struct mimc_nfcs_io *io, struct emv_nfcs *n, struct emv_data *d)
{
	struct afl_pos pos = {0U, 0U};
	int ret = 0;

	while ((ret == 0) && (d->record_count < (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS)) {
		if (!next_record(d, &pos)) {
			break;
		}

		const uint8_t sfi = (uint8_t)(d->afl_data[(uint32_t)pos.entry * AFL_ENTRY] >> 3U);
		const size_t tx_len = command(n->tx, CLA_ISO, INS_READ_RECORD, pos.rec,
					      (uint8_t)(((uint32_t)sfi << 3U) | P2_SFI_REC), NULL, 0U);
		uint16_t sw = 0U;
		size_t len = 0U;
		bool end_of_entry;

		ret = send(io, n, tx_len, &sw, &len);
		if (ret == -EMSGSIZE) {
			/* longer than our buffer (the target stays usable): skipped, the entry ends */
			advance(d, &pos, true);
			ret = 0;
		} else if (ret == 0) {
			end_of_entry = (sw != SW_OK);
			if (!end_of_entry) {
				end_of_entry = (emv_record_store(d, sfi, pos.rec, n->rx, len) != 0);
			}
			advance(d, &pos, end_of_entry);
		} else {
			/* the exchange's error: what was read stays */
		}
	}
	if ((ret == 0) && (d->record_count >= (uint8_t)CONFIG_MIMC_EMV_MAX_RECORDS)) {
		const bool more = next_record(d, &pos);

		if (more) {
			d->records_cut = true; /* the AFL names more records than the model holds */
		}
	}
	return ret;
}

int emv_nfcs_read(const struct mimc_nfcs_io *io, struct emv_nfcs *n, struct emv_data *d)
{
	const struct iso14443_4a_data identity = d->iso14443_4a;
	int ret;

	emv_reset(d);
	d->iso14443_4a = identity;
	ret = read_ppse(io, n, d);
	if (ret == 0) {
		ret = read_aid(io, n, d);
	}
	if (ret == 0) {
		ret = read_gpo(io, n, d);
	}
	if (ret == 0) {
		ret = read_records(io, n, d);
	}
	return ret;
}

int emv_nfcs_detect(const struct mimc_nfcs_io *io)
{
	/* The runner thread's, one probe at a time. */
	static struct emv_nfcs n;
	const uint8_t *aid = NULL;
	size_t aid_len = 0U;
	uint16_t sw = 0U;
	size_t len = 0U;
	int ret = select_name(io, &n, ppse_name, sizeof(ppse_name), &sw, &len);

	if (ret == 0) {
		/* 6A 82: no PPSE; or a 90 00 that is no PPSE directory (a DESFire, an NDEF card
		 * that answers any SELECT): not a payment card */
		if (sw == SW_OK) {
			ret = ppse_fci_ok(n.rx, len, &aid, &aid_len) ? 1 : 0;
		}
	} else if (!mimc_nfcs_ends(ret)) {
		ret = 0; /* the card fell silent or answered badly: not EMV */
	} else {
		/* the session ends */
	}
	return ret;
}
