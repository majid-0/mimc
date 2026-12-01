/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* MIFARE Ultralight / NTAG21x on a zephyr-nfc-stack Type 2 target: the family's commands
 * (GET_VERSION, READ, READ_SIG, WRITE; mf_ultralight.h names them) sent one at a time
 * with nfcs_rw_exchange(). Activation, the CRC and the Type 2 retry and re-activation of a
 * READ or WRITE are the stack's (rw.h).
 *
 * PWD_AUTH with the saved password, the Ultralight C 3DES handshake with the saved key or the
 * Ultralight AES one with the saved DataProtKey (mf_ultralight_nfcs_auth.c) before the pages
 * are read (a refused one leaves the read at the first protected page), then the counters and
 * tearing flags. A READ the stack repeats after a re-activation runs without the
 * authentication: the pages from there on are a partial card.
 *
 * After the counters a card whose password the caller did not supply is sent the default
 * password once (the config pages read, AUTHLIM 0). The NTAG I2C types are read page by page in
 * the sector the page is in (SECTOR SELECT; the stack carries both packets). A write to pages the
 * card protects sends PWD_AUTH or the Ultralight AES handshake first, with the saved credential.
 *
 * Not on this path: lock and configuration page writes (MIMC_WRITE_F_CONFIG stays refused, see
 * mimc_writer.h).
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/xfer.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>
#include <mimc/protocols/mf_ultralight.h>

#include "util/mimc_buf.h"
#include "protocols/mf_ultralight/mf_ultralight_nfcs_auth.h"
#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_creds.h"
#include "protocols/mimc_protocol_nfcs.h"

#define UL_READ_REPLY   (MF_UL_READ_PAGES * MF_UL_PAGE_SIZE) /* 16 bytes */
#define UL_FIRST_USER   4U    /* pages 0..3: serial number, static lock, OTP */
#define UL_SECTOR_PAGES 256U  /* pages one READ address byte reaches without SECTOR SELECT */
#define UL_NDEF_TLV     0x03U /* Type 2 NDEF Message TLV tag */

static int ul_read4(const struct mimc_nfcs_io *io, uint16_t page, uint8_t out[UL_READ_REPLY])
{
	const uint8_t cmd[2] = {MF_UL_CMD_READ, (uint8_t)page};

	return mf_ul_nfcs_xchg_data(io, cmd, sizeof(cmd), out, UL_READ_REPLY);
}

static int ul_write1(const struct mimc_nfcs_io *io, uint16_t page,
		     const uint8_t data[MF_UL_PAGE_SIZE])
{
	uint8_t cmd[2U + MF_UL_PAGE_SIZE];

	cmd[0] = MF_UL_CMD_WRITE;
	cmd[1] = (uint8_t)page;
	(void)memcpy(&cmd[2], data, MF_UL_PAGE_SIZE);
	return mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), NULL, 0U);
}

/* An error that ends the session: the stack stopped, failed or refuses calls (errors.h). A
 * counter read that came back otherwise is the card's answer. */
static bool ul_fatal(int err)
{
	return mimc_nfcs_ends(err);
}

/* The Ultralight C handshake a type probe left open: its ek(RndB), for the key that finishes it. */
struct ul_ulc_open {
	uint8_t ek_rndb[MF_UL_NFCS_ULC_BLOCK];
	bool open;
	bool no_version; /* neither GET_VERSION nor the Ultralight C probe was answered */
};

/* A card that did not answer GET_VERSION: an Ultralight C (it answers "1A 00" with AF and a
 * block), an Ultralight without the command, or a lost answer. The stack re-activates the card
 * for a READ only (rw.h), so each step runs after a READ of page 0 has answered: the probe
 * "1A 00" first (an Ultralight C answers it), and, when it is none, GET_VERSION once more.
 * A card that refuses that too is taken for MF_UL_TYPE_ORIGIN, and @p ulc says so: its size and
 * a possible NTAG203 are the probes of ul_size_probe().
 */
static int ul_type_again(const struct mimc_nfcs_io *io, uint8_t version[MF_UL_VERSION_SIZE],
			 uint8_t *type, struct ul_ulc_open *ulc)
{
	static const uint8_t cmd[1] = {MF_UL_CMD_GET_VERSION};
	uint8_t rx[UL_READ_REPLY];
	int ret = ul_read4(io, 0U, rx);

	if (ret == 0) {
		ret = mf_ul_nfcs_ulc_probe(io, ulc->ek_rndb);
	}
	if (ret == 1) {
		ulc->open = true;
		(void)memset(version, 0, MF_UL_VERSION_SIZE);
		*type = MF_UL_TYPE_ULC;
		ret = 0;
	} else if (ret == 0) {
		ret = ul_read4(io, 0U, rx);
		if (ret == 0) {
			ret = mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), version, MF_UL_VERSION_SIZE);
			if (ret == 0) {
				*type = mf_ultralight_type_by_version(version);
			} else if (!ul_fatal(ret)) {
				(void)memset(version, 0, MF_UL_VERSION_SIZE);
				*type = MF_UL_TYPE_ORIGIN;
				ulc->no_version = true;
				ret = 0;
			} else {
				/* the session ends */
			}
		}
	} else {
		/* the session ends */
	}
	return ret;
}

/* GET_VERSION: the type. */
static int ul_type(const struct mimc_nfcs_io *io, uint8_t version[MF_UL_VERSION_SIZE],
		   uint8_t *type, struct ul_ulc_open *ulc)
{
	static const uint8_t cmd[1] = {MF_UL_CMD_GET_VERSION};
	int ret = mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), version, MF_UL_VERSION_SIZE);

	ulc->open = false;
	ulc->no_version = false;
	if (ret == 0) {
		*type = mf_ultralight_type_by_version(version);
	} else if (!ul_fatal(ret)) {
		ret = ul_type_again(io, version, type, ulc);
	} else {
		/* the session ends */
	}
	return ret;
}

/* ---- the size of a tag that answered neither GET_VERSION nor the Ultralight C probe ----
 *
 * Not given NTAG203's fixed 42 pages (bench finding F-T2-1, docs/hardware/HOWTO.md): READ 0 gives
 * the capability container (page 3); a valid one (E1, major version 1, data size n * 8 bytes) puts
 * the expected end at 4 + 2n pages, and READs from there on find the real end: the first page
 * that is NAKed, silent or that rolls over to pages 0..3, bounded by the model and the one-byte
 * page address. 42 pages is NTAG203, any other size the original Ultralight with that many pages.
 * A missing or invalid container, or one that claims more pages than answer, falls back to the
 * READ 41 probe. Nothing is written.
 */

#define UL_CC_PAGE       3U /* NFC Forum Type 2 capability container: E1, version, size, access */
#define UL_CC_MAGIC      0xE1U
#define UL_CC_MAJOR      1U
#define UL_CC_UNIT_PAGES 2U /* the data size is in units of 8 bytes: 2 pages */
#define UL_NTAG203_PAGES 42U
#define UL_PROBE_203     41U /* the last page of an NTAG203 but one: no other type has it */

/* The end of the pages @p head (pages 0..3) announces, found by READs. @p pages is the size, or 0:
 * none of the pages the container announces answered. @return 0, or an error that ends the
 * session
 */
static int ul_size_by_cc(const struct mimc_nfcs_io *io, const uint8_t head[UL_READ_REPLY],
			 uint16_t *pages)
{
	const uint8_t *cc = &head[UL_CC_PAGE * MF_UL_PAGE_SIZE];
	const uint32_t limit = MIN((uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES, UL_SECTOR_PAGES);
	uint32_t probe = MIN(UL_FIRST_USER + ((uint32_t)cc[2] * UL_CC_UNIT_PAGES), limit) - 1U;
	uint8_t rx[UL_READ_REPLY];
	bool found = false;
	bool more = true;
	int ret = 0;

	*pages = 0U;
	while (more && (ret == 0)) {
		ret = ul_read4(io, (uint16_t)probe, rx);
		if ((ret == 0) && (memcmp(rx, head, UL_READ_REPLY) != 0)) {
			found = true; /* the page exists */
			probe++;
			more = (probe < limit);
		} else {
			/* a NAK, silence or a roll-over to page 0: the end */
			more = false;
			ret = ul_fatal(ret) ? ret : 0;
		}
	}
	if ((ret == 0) && found) {
		*pages = (uint16_t)probe;
	}
	return ret;
}

/* @p sized is set to the size found by the container (0: the table's size stands). */
static int ul_size_probe(const struct mimc_nfcs_io *io, struct mf_ultralight_data *d,
			 uint16_t *sized)
{
	uint8_t head[UL_READ_REPLY];
	uint8_t rx[UL_READ_REPLY];
	int ret = ul_read4(io, 0U, head);

	*sized = 0U;
	if (ret == 0) {
		const uint8_t *cc = &head[UL_CC_PAGE * MF_UL_PAGE_SIZE];

		if ((cc[0] == UL_CC_MAGIC) && ((cc[1] >> 4U) == UL_CC_MAJOR) && (cc[2] != 0U)) {
			ret = ul_size_by_cc(io, head, sized);
		}
	} else if (!ul_fatal(ret)) {
		ret = 0; /* page 0 is not readable: the READ 41 probe decides */
	} else {
		/* the session ends */
	}
	if ((ret == 0) && (*sized != 0U)) {
		d->type = (*sized == UL_NTAG203_PAGES) ? MF_UL_TYPE_NTAG203 : MF_UL_TYPE_ORIGIN;
	} else if (ret == 0) {
		ret = ul_read4(io, UL_PROBE_203, rx);
		if (ret == 0) {
			d->type = MF_UL_TYPE_NTAG203;
		} else if (!ul_fatal(ret)) {
			d->type = MF_UL_TYPE_ORIGIN;
			ret = 0;
		} else {
			/* the session ends */
		}
	} else {
		/* the session ends */
	}
	return ret;
}

/* ---- password and counters (MF0ULx1 and NTAG213/215/216 data sheets) ---- */

#define UL_COUNTER_BYTES 3U
#define UL_ONE_COUNTER   2U /* NTAG21x: the NFC counter is counter 2 */

/* PWD_AUTH with the saved password. @return 1 accepted (PACK in @p pack), 0 refused, or an
 * error of the exchange
 */
static int ul_pwd_auth(const struct mimc_nfcs_io *io, const uint8_t pwd[MF_UL_PWD_SIZE],
		       uint8_t pack[MF_UL_PACK_SIZE])
{
	uint8_t cmd[1U + MF_UL_PWD_SIZE];
	int ret;

	cmd[0] = MF_UL_CMD_PWD_AUTH;
	(void)memcpy(&cmd[1], pwd, MF_UL_PWD_SIZE);
	ret = mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), pack, MF_UL_PACK_SIZE);
	mimc_wipe(cmd, sizeof(cmd));
	if (ret == 0) {
		ret = 1;
	} else if (ret == -EPROTO) {
		ret = 0; /* a NAK: the card counted a failed attempt */
	} else {
		/* the exchange's error */
	}
	return ret;
}

/* The counters (READ_CNT) and tearing flags (CHECK_TEARING_EVENT) of the type. NTAG21x has
 * one counter, the NFC counter (number 2). A refused counter stays 0 (it may need the
 * password); the session ends only on a fatal error.
 */
static int ul_counters(const struct mimc_nfcs_io *io, struct mf_ultralight_data *d)
{
	const uint32_t f = mf_ultralight_features(d->type);
	const uint8_t first = ((f & MF_UL_F_SINGLE_COUNTER) != 0U) ? UL_ONE_COUNTER : 0U;
	int ret = 0;

	for (uint8_t i = first; ((f & MF_UL_F_READ_COUNTER) != 0U) && (i < MF_UL_COUNTER_NUM) &&
				 (ret == 0);
	     i++) {
		const uint8_t cmd[2] = {MF_UL_CMD_READ_CNT, i};
		uint8_t b[UL_COUNTER_BYTES];

		ret = mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), b, sizeof(b));
		if (ret == 0) {
			d->counter[i] = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16);
		} else if (!ul_fatal(ret)) {
			d->counter[i] = 0U;
			ret = 0;
		} else {
			/* the session ends */
		}
	}
	for (uint8_t i = 0U; ((f & MF_UL_F_CHECK_TEARING) != 0U) && (i < MF_UL_TEARING_NUM) &&
			     (ret == 0);
	     i++) {
		const uint8_t cmd[2] = {MF_UL_CMD_CHECK_TEARING, i};

		ret = mf_ul_nfcs_xchg(io, cmd, sizeof(cmd), &d->tearing[i], 1U);
		if ((ret != 0) && !ul_fatal(ret)) {
			d->tearing[i] = 0U;
			ret = 0;
		}
	}
	return ret;
}

/* A password the card accepted: PWD and PACK read as zeros, so the model keeps them as the
 * card has them (CFG0 + 2 and CFG0 + 3), when those pages were read.
 */
static void ul_keep_pwd(struct mf_ultralight_data *d, const uint8_t pwd[MF_UL_PWD_SIZE],
			const uint8_t pack[MF_UL_PACK_SIZE])
{
	const int cfg = mf_ultralight_config_page(d->type);

	if ((cfg >= 0) && ((cfg + (int)MF_UL_CFG_PACK_OFFSET) < (int)d->pages_read)) {
		(void)memcpy(d->page[cfg + (int)MF_UL_CFG_PWD_OFFSET], pwd, MF_UL_PWD_SIZE);
		(void)memcpy(d->page[cfg + (int)MF_UL_CFG_PACK_OFFSET], pack, MF_UL_PACK_SIZE);
	}
}

/* The default password (Flipper Zero's, NTAG21x and Ultralight EV1 delivery state), tried once.
 * @p accepted is set when the card took it.
 */
static int ul_default_pwd(const struct mimc_nfcs_io *io, struct mf_ultralight_data *d,
			  bool *accepted)
{
	static const uint8_t def[MF_UL_PWD_SIZE] = {0xFFU, 0xFFU, 0xFFU, 0xFFU};
	const int cfg = mf_ultralight_config_page(d->type);
	uint8_t pack[MF_UL_PACK_SIZE];
	uint8_t rx[UL_READ_REPLY];
	int ret = 0;

	/* Only when the config pages were read: an unread AUTHLIM reads as 0, and a guess spends
	 * an attempt of a card that counts them.
	 */
	if (((mf_ultralight_features(d->type) & MF_UL_F_PWD_AUTH) != 0U) && (cfg >= 0) &&
	    ((int)d->pages_read > (cfg + 1)) && (mf_ultralight_authlim(d) == 0U)) {
		/* A refused page or counter left the card idle, and the stack activates a card again
		 * for a READ only: page 0 first. Its answer is not wanted.
		 */
		ret = ul_read4(io, 0U, rx);
		if (ret == 0) {
			ret = ul_pwd_auth(io, def, pack);
			if (ret == 1) {
				*accepted = true;
				ul_keep_pwd(d, def, pack);
			}
		}
		/* A guess that failed, or was not answered, is not an error of the read. */
		ret = ul_fatal(ret) ? ret : 0;
	}
	return ret;
}

/* ---- NTAG I2C: the sectors (NT3H1101, NT3H2111 and NT3H2211 data sheets) ---- */

#define UL_SECTOR_ALL           0xFFU /* SECTOR SELECT packet 1: C2 FF */
#define UL_SECTOR_PACKET2_MS    21    /* the silence that acknowledges packet 2 (rw.h) */
#define UL_SECTOR_UNKNOWN       0xFFU /* after a failed selection */
#define UL_I2C_SESSION_SECTOR   3U
#define UL_I2C_SESSION_TAG      0xF8U
#define UL_I2C_CONFIG_TAG       0xE8U
#define UL_I2C_PLUS_SES_TAG     0xECU
#define UL_I2C_1K_LAST_PAGE     226U /* pages 0..226 are tags 00..E2 of sector 0 */
#define UL_I2C_1K_CONFIG_PAGE   227U /* 227/228: the configuration registers E8/E9 */
#define UL_I2C_1K_SESSION       229U /* 229/230: the session registers, sector 3 */
#define UL_I2C_PLUS_LAST_PAGE   233U /* Plus 1K: pages 0..233 are tags 00..E9 */
#define UL_I2C_PLUS_SESSION     234U /* Plus 1K: 234/235 the session registers EC/ED */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
#define UL_I2C_2K_LAST_PAGE     255U /* 2K: pages 0..255 are sector 0 tags 00..FF */
#define UL_I2C_2K_LAST_MEM_PAGE 480U /* 2K: pages 256..480 are sector 1 tags 00..E0 */
#define UL_I2C_2K_CONFIG_PAGE   481U /* 2K: 481/482 the configuration registers, sector 1 E8/E9 */
#define UL_I2C_2K_SESSION       483U /* 2K: 483/484 the session registers, sector 3 */
#define UL_I2C_P2K_LAST_PAGE    233U /* Plus 2K: pages 0..233 are sector 0 tags 00..E9 */
#define UL_I2C_P2K_SESSION      234U /* Plus 2K: 234/235 the session registers EC/ED */
#define UL_I2C_P2K_FIRST        236U /* Plus 2K: pages 236..491 are sector 1 tags 00..FF */
#endif

/* The sector and the tag (the page byte of a READ) of model page @p page, in Flipper Zero's linear
 * page order. @return false: the page is not on the card
 */
static bool ul_i2c_tag(uint8_t type, uint16_t page, uint8_t *sector, uint8_t *tag)
{
	bool ok = true;

	*sector = 0U;
	*tag = (uint8_t)page;
	switch (type) {
	case MF_UL_TYPE_NTAG_I2C_1K:
		if (page <= UL_I2C_1K_LAST_PAGE) {
			/* memory: tag == page */
		} else if (page < UL_I2C_1K_SESSION) {
			*tag = (uint8_t)(UL_I2C_CONFIG_TAG + (page - UL_I2C_1K_CONFIG_PAGE));
		} else if (page < (UL_I2C_1K_SESSION + 2U)) {
			*sector = UL_I2C_SESSION_SECTOR;
			*tag = (uint8_t)(UL_I2C_SESSION_TAG + (page - UL_I2C_1K_SESSION));
		} else {
			ok = false;
		}
		break;
	case MF_UL_TYPE_NTAG_I2C_PLUS_1K:
		if (page <= UL_I2C_PLUS_LAST_PAGE) {
			/* memory and the configuration pages: tag == page */
		} else if (page < (UL_I2C_PLUS_SESSION + 2U)) {
			*tag = (uint8_t)(UL_I2C_PLUS_SES_TAG + (page - UL_I2C_PLUS_SESSION));
		} else {
			ok = false;
		}
		break;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	case MF_UL_TYPE_NTAG_I2C_2K:
		if (page <= UL_I2C_2K_LAST_PAGE) {
			/* sector 0 memory: tag == page */
		} else if (page <= UL_I2C_2K_LAST_MEM_PAGE) {
			*sector = 1U;
			*tag = (uint8_t)(page - (UL_I2C_2K_LAST_PAGE + 1U));
		} else if (page < UL_I2C_2K_SESSION) {
			*sector = 1U;
			*tag = (uint8_t)(UL_I2C_CONFIG_TAG + (page - UL_I2C_2K_CONFIG_PAGE));
		} else if (page < (UL_I2C_2K_SESSION + 2U)) {
			*sector = UL_I2C_SESSION_SECTOR;
			*tag = (uint8_t)(UL_I2C_SESSION_TAG + (page - UL_I2C_2K_SESSION));
		} else {
			ok = false;
		}
		break;
	case MF_UL_TYPE_NTAG_I2C_PLUS_2K:
		if (page <= UL_I2C_P2K_LAST_PAGE) {
			/* sector 0 memory and configuration pages: tag == page */
		} else if (page < (UL_I2C_P2K_SESSION + 2U)) {
			*tag = (uint8_t)(UL_I2C_PLUS_SES_TAG + (page - UL_I2C_P2K_SESSION));
		} else if (page < (UL_I2C_P2K_FIRST + 256U)) {
			*sector = 1U;
			*tag = (uint8_t)(page - UL_I2C_P2K_FIRST);
		} else {
			ok = false;
		}
		break;
#endif
	default:
		ok = false; /* no NTAG I2C page map for this type */
		break;
	}
	return ok;
}

/* SECTOR SELECT: packet 1 (C2 FF, a 4-bit ACK), then packet 2 (the sector and three zero bytes),
 * whose silence is the card's acknowledgement: the stack reports it as -ETIMEDOUT and an answer
 * as -EPROTO (rw.h). A NAK of packet 1 is -EPROTO too.
 */
static int ul_select_sector(const struct mimc_nfcs_io *io, uint8_t sector)
{
	static const uint8_t first[2] = {MF_UL_CMD_SECTOR_SELECT, UL_SECTOR_ALL};
	const uint8_t second[4] = {sector, 0U, 0U, 0U};
	uint8_t answer[1] = {0U};
	struct nfcs_xfer x = {
		.tx = second,
		.tx_len = sizeof(second),
		.rx = answer,
		.rx_cap = sizeof(answer),
		.timeout = K_MSEC(UL_SECTOR_PACKET2_MS),
	};
	int ret = mf_ul_nfcs_xchg(io, first, sizeof(first), NULL, 0U);

	if (ret == 0) {
		ret = io->xchg(io->ctx, &x);
		if (ret == -ETIMEDOUT) {
			ret = 0;
		} else if (ret == 0) {
			ret = -EPROTO; /* packet 2 got an answer: a refusal */
		} else {
			/* the exchange's error */
		}
	}
	return ret;
}

/* The page a READ left unanswered, with the card's first two pages (its serial number): the stack
 * re-activates a card for a READ only, so a retry of a lost READ happens on the card's next
 * activation, which reads from page 0 again. One silent page in a row is a lost answer; the same
 * page silent on the next activation of the same card is the end of what the card gives (a
 * partial read). Runner thread only; forgotten at a session's
 * start (mf_ultralight_nfcs_forget_silent()).
 */
static struct {
	bool set;
	uint16_t page;
	uint8_t id[2U * MF_UL_PAGE_SIZE];
} silent;

void mf_ultralight_nfcs_forget_silent(void)
{
	silent.set = false;
}

/* The READ of page @p p of a read from page 0 got no answer, with pages before it. @return 1 when
 * the same page of the same card was silent the activation before (the pages so far are what the
 * card gives), else -ETIMEDOUT (a transient failure: the next activation tries again).
 */
static int ul_silent_page(const struct mf_ultralight_data *d, uint16_t p)
{
	int ret = -ETIMEDOUT;

	if (silent.set && (silent.page == p) &&
	    (memcmp(silent.id, d->page[0], sizeof(silent.id)) == 0)) {
		silent.set = false;
		ret = 1;
	} else {
		silent.set = true;
		silent.page = p;
		(void)memcpy(silent.id, d->page[0], sizeof(silent.id));
	}
	return ret;
}

/* A READ of the pages @p p to p + 3 was answered: a silence at one of them is over. */
static void ul_answered(uint16_t p)
{
	if (silent.set && (silent.page >= p) && (silent.page < (p + MF_UL_READ_PAGES))) {
		silent.set = false;
	}
}

/* The pages of an NTAG I2C card, one READ each (the register tags are not contiguous), in the
 * sector each page is in, then sector 0 again, where the stack takes the card to be. A selection
 * the card refuses, or a page it NAKs, ends the read with the pages so far (a partial model).
 * Pages @p first to @p limit - 1.
 */
static int ul_read_sectors(const struct mimc_nfcs_io *io, struct mf_ultralight_data *d,
			   uint16_t first, uint16_t limit)
{
	uint8_t rx[UL_READ_REPLY];
	uint8_t sector = 0U;
	int ret = 0;

	for (uint16_t p = first; (p < limit) && (ret == 0); p++) {
		uint8_t want = 0U;
		uint8_t tag = 0U;

		if (!ul_i2c_tag(d->type, p, &want, &tag)) {
			ret = 1; /* no more pages on this card */
		} else {
			if (want != sector) {
				ret = ul_select_sector(io, want);
				sector = (ret == 0) ? want : UL_SECTOR_UNKNOWN;
			}
			if (ret == 0) {
				ret = ul_read4(io, tag, rx);
			}
			if (ret == 0) {
				(void)memcpy(d->page[p], rx, MF_UL_PAGE_SIZE);
				d->pages_read = p + 1U;
			}
		}
	}
	if ((ret == 1) || (((ret == -EPROTO) || (ret == -EBADMSG)) && (d->pages_read > first))) {
		ret = 0;
	}
	if ((ret == 0) && (sector != 0U)) {
		const int back = ul_select_sector(io, 0U);

		ret = ul_fatal(back) ? back : 0;
	}
	return ret;
}

/* The pages of the other types: READ four at a time, as far as one READ address byte reaches.
 * Pages @p first to @p limit - 1.
 */
static int ul_read_pages(const struct mimc_nfcs_io *io, struct mf_ultralight_data *d,
			 uint16_t first, uint16_t limit)
{
	uint8_t rx[UL_READ_REPLY];
	int ret = 0;

	for (uint16_t p = first; (p < limit) && (ret == 0); p += MF_UL_READ_PAGES) {
		ret = ul_read4(io, p, rx);
		if ((ret == -ETIMEDOUT) && (first == 0U) && (p > 0U)) {
			ret = ul_silent_page(d, p);
		} else if (ret == 0) {
			ul_answered(p);
		} else {
			/* the other errors are handled below */
		}
		if (ret == 0) {
			const uint16_t left = limit - p;
			const uint16_t n = (left < MF_UL_READ_PAGES) ? left : (uint16_t)MF_UL_READ_PAGES;

			(void)memcpy(d->page[p], rx, (size_t)n * MF_UL_PAGE_SIZE);
			d->pages_read = p + n;
		} else if ((p > first) && ((ret == -EPROTO) || (ret == -EBADMSG))) {
			ret = 1; /* refused from here on (protected pages): a partial card */
		} else {
			/* nothing read, or the card left: returned as it is */
		}
	}
	return (ret == 1) ? 0 : ret;
}

int mf_ultralight_nfcs_detect(const struct mimc_nfcs_io *io)
{
	uint8_t rx[UL_READ_REPLY];
	int ret = ul_read4(io, 0U, rx);

	if (ret == 0) {
		ret = 1;
	} else if (!ul_fatal(ret)) {
		ret = 0;
	} else {
		/* the session ends */
	}
	return ret;
}

/* What the card accepted before the pages are read. */
struct ul_authed {
	uint8_t pack[MF_UL_PACK_SIZE]; /* of the accepted password */
	bool pwd;                      /* PWD_AUTH */
	bool ulc;                      /* the Ultralight C key */
	bool aes;                      /* the Ultralight AES key */
};

static int ul_auth_pwd(const struct mimc_nfcs_io *io, const struct mf_ultralight_data *d,
		       struct mimc_l3_poll_creds *c, struct ul_authed *a)
{
	int ret = 0;

	if (c->have_pwd && ((mf_ultralight_features(d->type) & MF_UL_F_PWD_AUTH) != 0U)) {
		ret = ul_pwd_auth(io, c->pwd, a->pack);
		if (ret >= 0) {
			a->pwd = (ret == 1);
			if (!a->pwd) {
				/* Refused: the card counted an attempt (AUTHLIM). The session's copy
				 * drops the password, so it is not sent again to the next target.
				 */
				mimc_wipe(c->pwd, sizeof(c->pwd));
				c->have_pwd = false;
			}
			ret = 0;
		}
	}
	return ret;
}

/* The saved Ultralight C key (finishing the handshake the type probe opened) or the saved
 * Ultralight AES key. One attempt each. A refused AES key is dropped from the session's copy:
 * the card counts failed attempts (AUTH_LIM), so the next target is not sent it. The Ultralight
 * C card has no such counter: its key stays. A failed authentication is not an error of the
 * read, which goes on to the pages that need none.
 */
static int ul_auth_key(const struct mimc_nfcs_io *io, const struct mf_ultralight_data *d,
		       struct mimc_l3_poll_creds *c, const struct ul_ulc_open *ulc,
		       struct ul_authed *a)
{
	int ret = 0;

	if (ulc->open && (c != NULL) && c->have_key) {
		ret = mf_ul_nfcs_ulc_auth(io, c->key, ulc->ek_rndb);
		a->ulc = (ret == 0);
	} else if ((d->type == (uint8_t)MF_UL_TYPE_UL_AES) && (c != NULL) && c->have_ul_aes) {
		ret = mf_ul_nfcs_aes_auth(io, c->ul_aes);
		a->aes = (ret == 0);
		if ((ret != 0) && (ret != -ENODATA)) {
			mimc_wipe(c->ul_aes, sizeof(c->ul_aes));
			c->have_ul_aes = false;
		}
	} else {
		/* no key for this card */
	}
	if (ulc->open && !a->ulc && !ul_fatal(ret)) {
		/* The handshake the probe opened is still open (no key, or the nonce failed): the
		 * card answers the next command that is not AF with a NAK, which takes it back to
		 * idle, and a card at idle is activated again by the stack on the next READ (rw.h).
		 * Without that NAK the first READ of the pages gets it, and a backend that does
		 * not send a NAKed READ again ends the read with it. The answer is not wanted.
		 */
		uint8_t rx[UL_READ_REPLY];

		ret = ul_read4(io, 0U, rx);
	}
	return ul_fatal(ret) ? ret : 0;
}

/* An authenticated Ultralight C read ends at its key pages (never readable): the model holds
 * the key the card proved, as the Flipper Zero firmware's does.
 */
static void ul_keep_ulc_key(struct mf_ultralight_data *d, const uint8_t key[MF_UL_ULC_KEY_SIZE])
{
#if CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES >= (MF_UL_ULC_KEY_PAGE + 4)
	if ((d->type == (uint8_t)MF_UL_TYPE_ULC) &&
	    ((uint32_t)d->pages_read + 4U == d->pages_total)) {
		for (uint16_t i = 0U; i < (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE); i++) {
			(void)memcpy(d->page[MF_UL_ULC_KEY_PAGE + i], &key[i * MF_UL_PAGE_SIZE],
				     MF_UL_PAGE_SIZE);
		}
		d->pages_read = d->pages_total;
	}
#else
	ARG_UNUSED(d);
	ARG_UNUSED(key); /* the key pages do not fit the model */
#endif
}

/* The two conventions of the read model (Flipper Zero's, and the model's own). A card whose
 * configuration pages are in the model: a read that stopped short is partial, probably protected,
 * and the model records AUTH0 as the page it stopped at and PROT as set, which is how the card
 * would have it (not after an authentication that was accepted: a read the stack repeated after
 * a new activation runs without it, and that end is not the card's AUTH0). A read of every page
 * of a type with PWD_AUTH whose password is not known holds PWD and PACK as zeros: two pages less
 * were read, as far as the reader knows.
 */
static void ul_conventions(struct mf_ultralight_data *d, bool pwd_known, bool authenticated)
{
	const int cfg = mf_ultralight_config_page(d->type);

	if ((cfg > 0) && ((cfg + (int)MF_UL_CFG_PACK_OFFSET) < CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES) &&
	    ((uint32_t)d->pages_total <= (uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) {
		if (d->pages_read != d->pages_total) {
			if (!authenticated) {
				d->page[cfg][MF_UL_CFG0_AUTH0] = (uint8_t)d->pages_read;
				d->page[cfg + 1][MF_UL_CFG1_ACCESS] |= MF_UL_ACCESS_PROT;
			}
		} else if (((mf_ultralight_features(d->type) & MF_UL_F_PWD_AUTH) != 0U) && !pwd_known &&
			   (d->pages_read >= 2U)) {
			d->pages_read -= 2U;
		} else {
			/* every page read, the password known */
		}
	}
}

int mf_ultralight_nfcs_read_range(const struct mimc_nfcs_io *io, struct mimc_card *dev,
				  struct mimc_l3_poll_creds *c, uint16_t first, uint16_t last)
{
	struct mf_ultralight_data *d = &dev->data.mf_ultralight;
	struct ul_ulc_open ulc = {.open = false};
	struct ul_authed a = {.pwd = false, .ulc = false, .aes = false};
	bool guessed = false;
	/* Taken before the saved password is sent: a refused one drops it from the copy, and no
	 * guess follows a password the caller supplied.
	 */
	const bool supplied = (c != NULL) && c->have_pwd;
	uint16_t sized = 0U;
	uint32_t limit;
	bool whole;
	int ret = ul_type(io, d->version, &d->type, &ulc);

	if ((ret == 0) && ulc.no_version) {
		ret = ul_size_probe(io, d, &sized);
	}
	if ((ret == 0) && (c != NULL)) {
		ret = ul_auth_pwd(io, d, c, &a);
	}
	if (ret == 0) {
		ret = ul_auth_key(io, d, c, &ulc, &a);
	}
	if (ret != 0) {
		return ret;
	}
	d->pages_total = (sized != 0U) ? sized : mf_ultralight_pages_total(d->type);
	/* The read ends at the card, the caller's last page, the model and, without SECTOR SELECT,
	 * the one-byte page address, whichever is first.
	 */
	whole = (first == 0U) && (((uint32_t)last + 1U) >= (uint32_t)d->pages_total);
	limit = MIN(MIN((uint32_t)d->pages_total, (uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES),
		    (uint32_t)last + 1U);
	if ((mf_ultralight_features(d->type) & MF_UL_F_SECTOR_SELECT) == 0U) {
		limit = MIN(limit, UL_SECTOR_PAGES);
	}
	if ((uint32_t)first >= limit) {
		return -EINVAL; /* first page beyond the card */
	}
	if ((mf_ultralight_features(d->type) & MF_UL_F_SECTOR_SELECT) != 0U) {
		ret = ul_read_sectors(io, d, first, (uint16_t)limit); /* pages past 255: sector 1 */
	} else {
		ret = ul_read_pages(io, d, first, (uint16_t)limit);
	}
	if ((ret == 0) && ((mf_ultralight_features(d->type) & MF_UL_F_READ_SIGNATURE) != 0U)) {
		const uint8_t cmd[2] = {MF_UL_CMD_READ_SIG, 0x00U};
		const int sig = mf_ul_nfcs_xchg_data(io, cmd, sizeof(cmd), d->signature,
						     MF_UL_SIGNATURE_SIZE);

		if (ul_fatal(sig) || (sig == -EBADMSG)) {
			/* a reply of the wrong size ends the read */
			ret = sig;
		} else if (sig != 0) {
			(void)memset(d->signature, 0, sizeof(d->signature));
		} else {
			/* the signature is in the model */
		}
	}
	if (ret == 0) {
		ret = ul_counters(io, d);
	}
	/* What follows is for the whole card: a range has no default password, no key kept and none
	 * of the model's conventions.
	 */
	if ((ret == 0) && whole && !a.pwd && !supplied) {
		ret = ul_default_pwd(io, d, &guessed);
	}
	if ((ret == 0) && whole && a.pwd) {
		ul_keep_pwd(d, c->pwd, a.pack);
	}
	if ((ret == 0) && whole && a.ulc) {
		ul_keep_ulc_key(d, c->key);
	}
	if ((ret == 0) && whole) {
		ul_conventions(d, a.pwd || guessed, a.pwd || a.ulc || a.aes);
	}
	return ret;
}

int mf_ultralight_nfcs_read(const struct mimc_nfcs_io *io, struct mimc_card *dev,
			    struct mimc_l3_poll_creds *c)
{
	return mf_ultralight_nfcs_read_range(io, dev, c, 0U, UINT16_MAX);
}

/* Last page a write touches: never pages 0..3, never the dynamic lock or configuration
 * pages (their bits are OR-only or protect the card). -1: not writable on this path.
 */
static int ul_write_last(uint8_t type)
{
	const int cfg = mf_ultralight_config_page(type);
	int last = -1;

	switch (type) {
	case MF_UL_TYPE_ORIGIN:
		last = (int)mf_ultralight_pages_total(type) - 1;
		break;
	case MF_UL_TYPE_UL11:
		last = cfg - 1;
		break;
	case MF_UL_TYPE_UL21:
	case MF_UL_TYPE_UL_AES:
	case MF_UL_TYPE_NTAG213:
	case MF_UL_TYPE_NTAG215:
	case MF_UL_TYPE_NTAG216:
		last = cfg - 2;
		break;
	default:
		last = -1;
		break;
	}
	return ((last >= (int)UL_FIRST_USER) && (last < (int)UL_SECTOR_PAGES)) ? last : -1;
}

bool mf_ultralight_nfcs_writable(const struct mimc_card *src)
{
	bool ok = false;

	if ((src != NULL) && (src->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT)) {
		ok = ul_write_last(src->data.mf_ultralight.type) >= 0;
	}
	return ok;
}

/* The file holds every page up to @p last (the write reads none from the card). */
static bool ul_pages_whole(const struct mf_ultralight_data *s, uint16_t last)
{
	return s->pages_read > last;
}

int mf_ultralight_nfcs_write_check(const struct mimc_card *src, uint8_t *reason, uint16_t *detail)
{
	const struct mf_ultralight_data *s = &src->data.mf_ultralight;
	const int wlast = ul_write_last(s->type);
	int ret = 0;

	if (wlast < 0) {
		*reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
		ret = -ENOTSUP;
	} else if (!ul_pages_whole(s, (uint16_t)wlast)) {
		*reason = (uint8_t)MIMC_WRITE_R_PARTIAL_FILE;
		*detail = s->pages_read;
		ret = -ENODATA;
	} else {
		/* the file is whole */
	}
	return ret;
}

static int ul_refuse(struct mimc_protocol_write_view *rep, enum mimc_write_reason reason, int err)
{
	rep->reason = (uint8_t)reason;
	return err;
}

/* WRITE one page; a NAK is the card refusing it. */
static int ul_put(const struct mimc_nfcs_io *io, uint16_t page, const uint8_t *data,
		  struct mimc_protocol_write_view *rep)
{
	int ret;

	rep->at = (int32_t)page;
	ret = ul_write1(io, page, data);
	if (ret == 0) {
		rep->at = -1;
	} else if (ret == -EPROTO) {
		ret = ul_refuse(rep, MIMC_WRITE_R_LOCKED, -EACCES);
	} else {
		/* transient or fatal: returned as it is */
	}
	return ret;
}

/* What the write proved itself with: borrowed from the session's credentials (the write sends
 * it again after the stack activated the card again, which drops an authentication). At most
 * one is set.
 */
struct ul_wauth {
	const uint8_t *pwd;
	const uint8_t *aes;
};

static bool ul_authed(const struct ul_wauth *wa)
{
	return (wa->pwd != NULL) || (wa->aes != NULL);
}

/* Authenticate with @p wa. A READ of page 0 comes first: a refused READ left the card idle, and
 * the stack activates a card again for a READ only. @return 0 accepted, -EACCES refused, or an
 * error of the exchange
 */
static int ul_auth_again(const struct mimc_nfcs_io *io, const struct ul_wauth *wa)
{
	uint8_t rx[UL_READ_REPLY];
	uint8_t pack[MF_UL_PACK_SIZE];
	int ret = ul_read4(io, 0U, rx);

	if (ret == 0) {
		if (wa->pwd != NULL) {
			ret = ul_pwd_auth(io, wa->pwd, pack);
			ret = (ret == 1) ? 0 : ((ret == 0) ? -EACCES : ret);
		} else {
			ret = mf_ul_nfcs_aes_auth(io, wa->aes);
		}
	}
	return ret;
}

/* Whether the pages to write are protected (CFG0 read: AUTH0 at or below the last page, or a
 * NAK), and if so the saved credential sent before the first WRITE. A card that needs none gets
 * none. An Ultralight AES card takes its DataProtKey, a password type the password.
 * @return 0 (also with nothing to prove), -EACCES with the reason in @p rep, or an error
 */
static int ul_write_auth(const struct mimc_nfcs_io *io, uint8_t type, int wlast,
			 const struct mimc_l3_poll_creds *c, struct mimc_protocol_write_view *rep,
			 struct ul_wauth *wa)
{
	const int cfg = mf_ultralight_config_page(type);
	const bool pwd_type = (mf_ultralight_features(type) & MF_UL_F_PWD_AUTH) != 0U;
	uint8_t rx[UL_READ_REPLY];
	int ret = 0;

	if ((cfg >= 0) && (pwd_type || (type == (uint8_t)MF_UL_TYPE_UL_AES))) {
		ret = ul_read4(io, (uint16_t)cfg, rx);
		if ((ret == 0) || (ret == -EPROTO)) {
			const bool nak = (ret != 0);
			const uint16_t auth0 = nak ? 0U : rx[MF_UL_CFG0_AUTH0];

			if (nak || ((int)auth0 <= wlast)) {
				const bool have_pwd = pwd_type && (c != NULL) && c->have_pwd;
				const bool have_aes = (type == (uint8_t)MF_UL_TYPE_UL_AES) &&
						      (c != NULL) && c->have_ul_aes;

				wa->pwd = have_pwd ? c->pwd : NULL;
				wa->aes = have_aes ? c->ul_aes : NULL;
				if (!ul_authed(wa)) {
					rep->detail = auth0;
					ret = ul_refuse(rep, MIMC_WRITE_R_PASSWORD_NEEDED, -EACCES);
				} else {
					ret = ul_auth_again(io, wa);
					if (ret == -EACCES) {
						ret = ul_refuse(rep, MIMC_WRITE_R_PASSWORD_REJECTED,
								-EACCES);
					}
				}
			} else {
				ret = 0; /* the pages to write are free */
			}
		}
	}
	return ret;
}

/* ul_put(), and once more after a new authentication when the card refused a page it was
 * authenticated for: the stack's own repeat of a lost WRITE runs without it.
 */
static int ul_put_authed(const struct mimc_nfcs_io *io, uint16_t page, const uint8_t *data,
			 struct mimc_protocol_write_view *rep, const struct ul_wauth *wa)
{
	int ret = ul_put(io, page, data, rep);

	if ((ret == -EACCES) && ul_authed(wa)) {
		const int again = ul_auth_again(io, wa);

		if (again == 0) {
			ret = ul_put(io, page, data, rep);
		} else if (ul_fatal(again)) {
			ret = again;
		} else {
			/* refused again: the page stays LOCKED */
		}
	}
	return ret;
}

/* READ the range back and compare with the file. The last group is read from the last page minus
 * 3, never past the range: the pages after it (the lock and configuration pages) may be
 * unreadable to this reader. The first page that differs is named in `rep->at`.
 */
static int ul_verify(const struct mimc_nfcs_io *io, const struct mf_ultralight_data *s,
		     uint16_t first, uint16_t last, struct mimc_protocol_write_view *rep,
		     const struct ul_wauth *wa)
{
	uint8_t rx[UL_READ_REPLY];
	int ret = 0;

	for (uint16_t p = first; (p <= last) && (ret == 0); p += MF_UL_READ_PAGES) {
		const uint16_t at = MIN(p, (uint16_t)(last - (MF_UL_READ_PAGES - 1U)));

		ret = ul_read4(io, at, rx);
		if ((ret == -EPROTO) && ul_authed(wa)) {
			if (ul_auth_again(io, wa) == 0) {
				ret = ul_read4(io, at, rx); /* the stack's repeat ran without it */
			}
		}
		for (uint16_t i = 0U; (ret == 0) && (i < MF_UL_READ_PAGES); i++) {
			const uint16_t pg = (uint16_t)(at + i);

			if ((pg >= first) && (pg <= last) &&
			    (memcmp(&rx[i * MF_UL_PAGE_SIZE], s->page[pg], MF_UL_PAGE_SIZE) != 0)) {
				rep->at = (int32_t)pg;
				ret = ul_refuse(rep, MIMC_WRITE_R_VERIFY, -EIO);
			}
		}
	}
	rep->verified = (ret == 0);
	return ret;
}

/* A card of another UID is written only if it holds nothing the write would not put there: each
 * page of the range is zero, or (page 4) the empty NDEF TLV, or already the file's page (a rerun
 * after a torn write). READ p gives pages p..p+3. The scan ends at the first page that holds
 * something else, or at a READ the card NAKs (the pages cannot be shown blank): UID_MISMATCH,
 * -EPERM, `detail` the page. Nothing is written before it is through.
 */
static int ul_blank_scan(const struct mimc_nfcs_io *io, const struct mf_ultralight_data *s,
			 uint16_t first, uint16_t last, struct mimc_protocol_write_view *rep)
{
	static const uint8_t zero[MF_UL_PAGE_SIZE] = {0U};
	static const uint8_t empty_ndef[MF_UL_PAGE_SIZE] = {UL_NDEF_TLV, 0x00U, 0xFEU, 0x00U};
	uint8_t rx[UL_READ_REPLY];
	int ret = 0;

	for (uint16_t p = first; (p <= last) && (ret == 0); p += MF_UL_READ_PAGES) {
		ret = ul_read4(io, p, rx);
		if (ret == -EPROTO) {
			rep->detail = p;
			ret = ul_refuse(rep, MIMC_WRITE_R_UID_MISMATCH, -EPERM);
		}
		for (uint16_t i = 0U; (ret == 0) && (i < MF_UL_READ_PAGES) && ((p + i) <= last);
		     i++) {
			const uint16_t pg = (uint16_t)(p + i);
			const uint8_t *got = &rx[i * MF_UL_PAGE_SIZE];
			const bool blank =
				(memcmp(got, zero, MF_UL_PAGE_SIZE) == 0) ||
				((pg == UL_FIRST_USER) &&
				 (memcmp(got, empty_ndef, MF_UL_PAGE_SIZE) == 0)) ||
				(memcmp(got, s->page[pg], MF_UL_PAGE_SIZE) == 0);

			if (!blank) {
				rep->detail = pg;
				ret = ul_refuse(rep, MIMC_WRITE_R_UID_MISMATCH, -EPERM);
			}
		}
	}
	return ret;
}

/* What a report says before the first frame: the page range, the type of the file and the UID of
 * the target. */
static void ul_write_begin(const struct nfcs_target *target, const struct mf_ultralight_data *s,
			   struct mimc_protocol_write_view *rep, uint16_t first, uint16_t last)
{
	rep->unit = (uint8_t)MIMC_PROTOCOL_WRITE_PAGE;
	rep->first = first;
	rep->last = last;
	rep->at = -1;
	rep->card_type = s->type;
	rep->uid_len = (uint8_t)MIN((size_t)target->id_len, sizeof(rep->uid));
	(void)memcpy(rep->uid, target->id, rep->uid_len);
}

/* Pages @p first to @p last of the file @p src onto the card of @p target: the type is the file's,
 * the pages are protected or not, a card of another UID holds nothing but what the write puts there
 * (ul_blank_scan()), a header in page 4 is cleared first and written last, the range is read back.
 */
static int ul_write_pages(const struct mimc_nfcs_io *io, const struct mf_ultralight_data *s,
			  struct mimc_protocol_write_view *rep, const struct mimc_l3_poll_creds *c,
			  uint16_t first, uint16_t last)
{
	static const uint8_t empty_ndef[MF_UL_PAGE_SIZE] = {UL_NDEF_TLV, 0x00U, 0xFEU, 0x00U};
	uint8_t version[MF_UL_VERSION_SIZE];
	uint8_t type = MF_UL_TYPE_ORIGIN;
	struct ul_ulc_open ulc = {.open = false}; /* a write sends no key: the probe's handshake lapses */
	struct ul_wauth wa = {.pwd = NULL, .aes = NULL};
	bool other_uid;
	bool hdr_first;
	int ret;

	if (!ul_pages_whole(s, last)) {
		rep->detail = s->pages_read;
		return ul_refuse(rep, MIMC_WRITE_R_PARTIAL_FILE, -ENODATA);
	}
	ret = ul_type(io, version, &type, &ulc);
	if (ret != 0) {
		return ret;
	}
	if (type != s->type) {
		rep->card_type = type;
		return ul_refuse(rep, MIMC_WRITE_R_TYPE_MISMATCH, -ENODEV);
	}
	other_uid = (rep->uid_len != s->iso14443_3a.uid_len) ||
		    (memcmp(rep->uid, s->iso14443_3a.uid, rep->uid_len) != 0);
	ret = ul_write_auth(io, type, (int)last, c, rep, &wa);
	if ((ret == 0) && other_uid) {
		ret = ul_blank_scan(io, s, first, last, rep);
	}
	if (ret != 0) {
		return ret;
	}
	/* A message header (Type 2 NDEF TLV) is cleared first and written last, so a write
	 * torn in between leaves an empty NDEF message, never a header over half-old data.
	 */
	hdr_first = (first == UL_FIRST_USER) && (s->page[UL_FIRST_USER][0] == UL_NDEF_TLV);
	rep->done = 0U;
	if (hdr_first) {
		rep->header_cleared = true;
		ret = ul_put_authed(io, UL_FIRST_USER, empty_ndef, rep, &wa);
		if (ret == -EACCES) {
			rep->header_cleared = false; /* refused: nothing was written */
		}
	}
	for (uint16_t p = hdr_first ? (first + 1U) : first; (ret == 0) && (p <= last); p++) {
		ret = ul_put_authed(io, p, s->page[p], rep, &wa);
		rep->done = (ret == 0) ? (uint16_t)(rep->done + 1U) : rep->done;
	}
	if ((ret == 0) && hdr_first) {
		ret = ul_put_authed(io, UL_FIRST_USER, s->page[UL_FIRST_USER], rep, &wa);
		rep->header_cleared = (ret != 0);
		rep->done = (ret == 0) ? (uint16_t)(rep->done + 1U) : rep->done;
	}
	if (ret == 0) {
		ret = ul_verify(io, s, first, last, rep, &wa);
	}
	if (ret == 0) {
		rep->reason = (uint8_t)MIMC_WRITE_R_NONE;
	}
	return ret;
}

int mf_ultralight_nfcs_write_range(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
				   const struct mimc_card *src, struct mimc_protocol_write_view *rep,
				   const struct mimc_l3_poll_creds *c, uint16_t first, uint16_t last)
{
	const struct mf_ultralight_data *s = &src->data.mf_ultralight;
	const int wlast = ul_write_last(s->type);
	int ret = -EINVAL;

	/* Refused before any frame: pages 0..3, a page past the last user page of the type (or
	 * the model), a type without a range, a first page after the last.
	 */
	if ((wlast >= 0) && (first >= UL_FIRST_USER) && (first <= last) && ((int)last <= wlast) &&
	    (last < (uint16_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) {
		ul_write_begin(target, s, rep, first, last);
		ret = ul_write_pages(io, s, rep, c, first, last);
	}
	return ret;
}

int mf_ultralight_nfcs_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			     const struct mimc_card *src, struct mimc_protocol_write_view *rep,
			     const struct mimc_l3_poll_creds *c)
{
	const struct mf_ultralight_data *s = &src->data.mf_ultralight;
	const int wlast = ul_write_last(s->type);
	int ret;

	ul_write_begin(target, s, rep, UL_FIRST_USER, (wlast < 0) ? 0U : (uint16_t)wlast);
	ret = mf_ultralight_nfcs_write_check(src, &rep->reason, &rep->detail);
	if (ret == 0) {
		ret = ul_write_pages(io, s, rep, c, UL_FIRST_USER, (uint16_t)wlast);
	}
	return ret;
}
