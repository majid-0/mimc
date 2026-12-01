/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.c
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* Ultralight / NTAG21x card emulation. Logic derived from Flipper
 * lib/nfc/protocols/mf_ultralight/mf_ultralight_listener.c (command table,
 * handlers, post-processing) and mf_ultralight_listener_i.c (access rules,
 * static/dynamic lock bits, AUTHLIM, NFC counter), with these changes
 * (R2a §D.3, §F.7):
 * - no heap, no FuriString, no mbedtls: the context is caller-owned, replies
 *   are built directly in the 3A listener's tx buffer (no pages[64] on the
 *   stack), 3DES from util/mimc_des, RndB from sys_csrand_get;
 * - FAST_READ is capped at MF_UL_FAST_READ_MAX_PAGES (reply + CRC_A fit the
 *   3A tx buffer); a longer range is NAKed (the Flipper Zero firmware's 64 pages overflow);
 * - config bytes, lock bits and counters through byte accessors (no packed
 *   overlay, no uint16_t / uint32_t casts onto page memory);
 * - listen commands follow ISO 14443-3 / NTAG, not Flipper: after NAK,
 *   AUTH_NAK, silence or a bad frame the card is back to IDLE and the step
 *   returns RESET (listen restarted: the card answers REQA); after HLTA or
 *   field off it is halted and the step returns SLEEP (the session keeps
 *   waiting: only WUPA or a field cycle wakes it). Either way frames are
 *   ignored until the next ACTIVATED. Flipper returns Sleep for all of them,
 *   which on the ST25R is GOTO_SENSE (IDLE);
 * - off-by-one fixes: READ / WRITE of page pages_total is NAKed (Flipper
 *   accepts it); UL-C AUTH1 = 1 protects writes only (MF0ICU2; Flipper
 *   protects reads too); a wrong UL-C step 2 is NAKed (Flipper answers);
 *   INCR_CNT at the maximum with a zero increment is ACKed and an overflow
 *   NAKed (Flipper stays silent at the maximum); 1A with a non-zero argument
 *   or on a type without 3DES is NAKed;
 * - deferred: FAST_WRITE, VCSL and the ASCII mirror (no fixtures): those
 *   commands are unknown (silent, RESET). NTAG I2C SECTOR_SELECT is answered:
 *   C2 FF -> ACK, the 4-byte sector frame -> silence, the card stays ACTIVE;
 *   the tag of a frame maps to a model page through the selected 256-tag
 *   sector (phys_page).
 * The card model is marked dirty on every change: WRITE, COMP_WRITE,
 * INCR_CNT, AUTHLIM attempt count, NFC counter.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include "util/mimc_buf.h"
#include "util/mimc_des.h"
#include "protocols/mf_ultralight/mf_ultralight_listener.h"
#include "protocols/mimc_protocol_listen.h"

/* The log module of the family (CONFIG_MIMC_MF_ULTRALIGHT_LOG_LEVEL) is
 * registered here. Every line comes after the reply went out (never between a
 * frame and its reply) and holds the command byte, a length or a status only:
 * never a password, PACK, key or page data.
 */
LOG_MODULE_REGISTER(mimc_protocols_mf_ul, CONFIG_MIMC_MF_ULTRALIGHT_LOG_LEVEL);

BUILD_ASSERT(CONFIG_MIMC_ISO14443_3A_BUF_SIZE >= (MF_UL_SIGNATURE_SIZE + MIMC_CRC_A_SIZE),
	     "the 3A buffer must hold a READ_SIG reply and its CRC_A");
BUILD_ASSERT(MF_UL_FAST_READ_MAX_PAGES >= MF_UL_READ_PAGES, "FAST_READ cap below one READ");

/* Handler outcome (Flipper MfUltralightCommand). */
enum res {
	RES_REPLY,          /* l->iso.tx holds the reply */
	RES_ACK,            /* 4-bit ACK */
	RES_NAK,            /* 4-bit NAK, then IDLE */
	RES_AUTH_NAK,       /* 4-bit AUTH_NAK, then IDLE */
	RES_SILENT,         /* no reply, then IDLE (unknown / unsupported command) */
	RES_SILENT_ACTIVE   /* no reply, stay ACTIVE (C2 sector byte) */
};

/* Composite (two-frame) commands in progress. */
#define COMP_NONE          0U
#define COMP_WRITE         1U
#define COMP_ULC_AUTH      2U
#define COMP_SECTOR_SELECT 3U

#define RND            MIMC_DES_BLOCK
#define ULC_STEP2_LEN  (1U + (2U * RND)) /* AF + ek(RndA || RndB') */
#define COMP_DATA_LEN  16U               /* COMP_WRITE part 2 */
#define NIBBLE_BITS    4U
#define BITS(n)        ((uint16_t)((n) * 8U))

#define FIRST_WRITABLE_PAGE 2U  /* pages 0..1: serial number */
#define LOCK_PAGE           2U  /* static lock bytes 2..3 */
#define CC_PAGE             3U  /* capability container (OTP: OR-written) */
#define STATIC_LOCK_FIRST   3U  /* static lock bit n locks page n, n = 3..15 */
#define STATIC_LOCK_LAST    15U
#define STATIC_BL_OTP       0x0001U /* block-lock bits of the static lock word */
#define STATIC_BL_9_4       0x0002U
#define STATIC_BL_15_10     0x0004U
#define STATIC_L_OTP        0x0008U
#define STATIC_L_9_4        0x03F0U
#define STATIC_L_15_10      0xFC00U
#define DYN_FIRST_PAGE      16U
#define DYN_LOCK_MASK       0x00FFFFFFU
#define DYN_BL_FIRST_BIT    16U
#define DYN_BL_COUNT        8U
#define ULC_AUTH0_PAGE      42U /* AUTH0 = byte 0 */
#define ULC_AUTH1_PAGE      43U /* AUTH1 = byte 0 bit 0 */
#define ULC_AUTH0_MIN       0x03U
#define ULC_AUTH0_OFF       0x30U
#define ULC_AUTH1_WRITE     0x01U /* 1: only writes are protected */
#define ULC_PAGES           (MF_UL_ULC_KEY_PAGE + (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE))
/* The model holds the UL-C protection and key pages (42..47). Compile-time,
 * so a small MAX_PAGES build never indexes past page[]. */
#define ULC_FITS            (CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES >= ULC_PAGES)

struct cmd_entry {
	uint8_t cmd;
	uint16_t bits; /* exact frame length, as the Flipper Zero firmware's cmd_len_bits */
	enum res (*fn)(struct mf_ultralight_listener *l, const uint8_t *f);
	bool acked; /* the answer to an accepted command is an ACK: refused with no_ack */
};

static bool has(const struct mf_ultralight_listener *l, uint32_t features)
{
	return (l->features & features) != 0U;
}

/* CFG0 page if the type has one and CFG0..PACK lie inside the answered pages;
 * else -1. */
static int cfg_page(const struct mf_ultralight_listener *l)
{
	const int cfg = mf_ultralight_config_page(l->card->type);

	return ((cfg > 0) && ((cfg + (int)MF_UL_CFG_PACK_OFFSET) < (int)l->pages)) ? cfg : -1;
}

static uint8_t cfg_access(const struct mf_ultralight_listener *l)
{
	const int cfg = cfg_page(l);

	return (cfg < 0) ? 0U : l->card->page[cfg + 1][MF_UL_CFG1_ACCESS];
}

/* PWD and PACK always read as zeros (Flipper mf_ultralight_is_page_pwd_or_pack). */
static bool is_pwd_or_pack(const struct mf_ultralight_listener *l, uint16_t page)
{
	const int cfg = cfg_page(l);

	/* Compared as int: no cast of a composite expression (MISRA 10.8). */
	return (cfg >= 0) && has(l, MF_UL_F_PWD_AUTH) &&
	       (((int)page == (cfg + (int)MF_UL_CFG_PWD_OFFSET)) ||
		((int)page == (cfg + (int)MF_UL_CFG_PACK_OFFSET)));
}

/* NTAG21x / UL EV1 (Flipper mf_ultralight_common_check_access). */
static bool pwd_access(const struct mf_ultralight_listener *l, uint16_t page, bool write)
{
	const int cfg = cfg_page(l);
	bool ok = true;

	if (cfg >= 0) {
		const uint8_t access = l->card->page[cfg + 1][MF_UL_CFG1_ACCESS];
		const uint8_t auth0 = l->card->page[cfg][MF_UL_CFG0_AUTH0];

		if (!l->authenticated && (page >= auth0) &&
		    (((access & MF_UL_ACCESS_PROT) != 0U) || write)) {
			ok = false;
		} else if (((access & MF_UL_ACCESS_CFGLCK) != 0U) && write &&
			   (((int)page == cfg) || ((int)page == (cfg + 1)))) {
			ok = false;
		} else {
			/* allowed */
		}
	}
	return ok;
}

/* Ultralight C (Flipper mf_ultralight_c_check_access; AUTH1 per MF0ICU2):
 * the key pages are never accessible; AUTH0 in 03h..2Fh protects pages from
 * AUTH0 on, writes only if AUTH1 bit 0 is set. */
static bool ulc_access(const struct mf_ultralight_listener *l, uint16_t page, bool write)
{
	bool ok;
#if ULC_FITS
	const uint8_t auth0 = l->card->page[ULC_AUTH0_PAGE][0];
	const bool write_only = ((l->card->page[ULC_AUTH1_PAGE][0] & ULC_AUTH1_WRITE) != 0U);

	if (page >= MF_UL_ULC_KEY_PAGE) {
		ok = false;
	} else if ((auth0 < ULC_AUTH0_MIN) || (auth0 >= ULC_AUTH0_OFF) || l->authenticated) {
		ok = true;
	} else {
		ok = (page < auth0) || (write_only && !write);
	}
#else
	/* Pages 42..47 do not fit the model: begin refuses UL-C (OFF); deny. */
	ARG_UNUSED(l);
	ARG_UNUSED(page);
	ARG_UNUSED(write);
	ok = false;
#endif
	return ok;
}

static bool access_ok(const struct mf_ultralight_listener *l, uint16_t page, bool write)
{
	bool ok = true;

	if (has(l, MF_UL_F_AUTHENTICATE)) {
		ok = ulc_access(l, page, write);
	} else if (has(l, MF_UL_F_PWD_AUTH) || (l->card->type == (uint8_t)MF_UL_TYPE_UL_AES)) {
		/* Ultralight AES keeps AUTH0, PROT and CFGLCK where the PWD types do (MF0AES(H)20
		 * CFG0/CFG1); this card has no AES handshake, so it is never authenticated.
		 */
		ok = pwd_access(l, page, write);
	} else {
		/* no protection */
	}
	return ok;
}

/* Static lock word: page 2 bytes 2..3, little-endian. */
static uint16_t static_lock(const struct mf_ultralight_listener *l)
{
	return (uint16_t)((uint16_t)l->card->page[LOCK_PAGE][2] |
			  (uint16_t)((uint16_t)l->card->page[LOCK_PAGE][3] << 8U));
}

static bool static_locked(const struct mf_ultralight_listener *l, uint16_t page)
{
	return (page >= STATIC_LOCK_FIRST) && (page <= STATIC_LOCK_LAST) &&
	       (((static_lock(l) >> page) & 1U) != 0U);
}

/* Dynamic lock page (config page - 1) if the type has one in the answered
 * pages; else -1. */
static int dyn_lock_page(const struct mf_ultralight_listener *l)
{
	const int cfg = mf_ultralight_config_page(l->card->type);

	return (has(l, MF_UL_F_DYNAMIC_LOCK) && (cfg > 0) && (cfg <= (int)l->pages)) ? (cfg - 1)
										     : -1;
}

/* Pages per dynamic lock bit (Flipper mf_ultralight_dynamic_lock_granularity). */
static uint16_t dyn_granularity(uint8_t type)
{
	uint16_t g;

	switch (type) {
	case MF_UL_TYPE_UL21:
	case MF_UL_TYPE_NTAG213:
		g = 2U;
		break;
	case MF_UL_TYPE_NTAG215:
	case MF_UL_TYPE_NTAG216:
		g = 16U;
		break;
	default:
		g = 1U;
		break;
	}
	return g;
}

/* Pages 16..(lock page - 1) are covered by the dynamic lock bits (bytes 0..1). */
static bool dyn_locked(const struct mf_ultralight_listener *l, uint16_t page)
{
	const int lp = dyn_lock_page(l);
	bool locked = false;

	if ((lp > 0) && (page >= DYN_FIRST_PAGE) && (page < (uint16_t)lp)) {
		const uint8_t *b = l->card->page[lp];
		const uint32_t bits = (uint32_t)b[0] | ((uint32_t)b[1] << 8U);
		const uint32_t bit = ((uint32_t)page - DYN_FIRST_PAGE) /
				     (uint32_t)dyn_granularity(l->card->type);

		locked = (bit < 16U) && (((bits >> bit) & 1U) != 0U);
	}
	return locked;
}

/* Page 2 write: only the lock bytes, OR-ed, minus the bits whose block-lock
 * bit is set (Flipper mf_ultralight_static_lock_bytes_write). */
static void write_static_lock(struct mf_ultralight_listener *l, const uint8_t *d)
{
	const uint16_t cur = static_lock(l);
	uint16_t nb = (uint16_t)((uint16_t)d[2] | (uint16_t)((uint16_t)d[3] << 8U));

	if ((cur & STATIC_BL_OTP) != 0U) {
		nb &= (uint16_t)~STATIC_L_OTP;
	}
	if ((cur & STATIC_BL_9_4) != 0U) {
		nb &= (uint16_t)~STATIC_L_9_4;
	}
	if ((cur & STATIC_BL_15_10) != 0U) {
		nb &= (uint16_t)~STATIC_L_15_10;
	}
	nb |= cur;
	l->card->page[LOCK_PAGE][2] = (uint8_t)(nb & 0xFFU);
	l->card->page[LOCK_PAGE][3] = (uint8_t)(nb >> 8U);
}

/* Dynamic lock write: bytes 0..2, OR-ed, minus the pairs whose block-lock bit
 * (byte 2) is set (Flipper mf_ultralight_dynamic_lock_bytes_write). */
static void write_dyn_lock(struct mf_ultralight_listener *l, int lp, const uint8_t *d)
{
	uint8_t *b = l->card->page[lp];
	uint32_t cur = (uint32_t)b[0] | ((uint32_t)b[1] << 8U) | ((uint32_t)b[2] << 16U);
	uint32_t nb = ((uint32_t)d[0] | ((uint32_t)d[1] << 8U) | ((uint32_t)d[2] << 16U)) &
		      DYN_LOCK_MASK;

	for (uint32_t i = 0U; i < DYN_BL_COUNT; i++) {
		if (((cur >> (DYN_BL_FIRST_BIT + i)) & 1U) != 0U) {
			nb &= ~(3UL << (2U * i));
		}
	}
	cur |= nb;
	b[0] = (uint8_t)(cur & 0xFFU);
	b[1] = (uint8_t)((cur >> 8U) & 0xFFU);
	b[2] = (uint8_t)((cur >> 16U) & 0xFFU);
}

/* Store one page after the access and lock checks (Flipper
 * mf_ultralight_listener_perform_write). */
static enum res perform_write(struct mf_ultralight_listener *l, uint16_t page, const uint8_t *d)
{
	const int lp = dyn_lock_page(l);
	enum res r = RES_ACK;

	if (page < FIRST_WRITABLE_PAGE) {
		r = RES_NAK;
	} else if (page == LOCK_PAGE) {
		write_static_lock(l, d);
	} else if (page == CC_PAGE) {
		for (size_t i = 0U; i < MF_UL_PAGE_SIZE; i++) {
			l->card->page[CC_PAGE][i] |= d[i]; /* OTP: bits only set */
		}
	} else if ((lp > 0) && (page == (uint16_t)lp)) {
		write_dyn_lock(l, lp, d);
	} else {
		(void)memcpy(l->card->page[page], d, MF_UL_PAGE_SIZE);
	}
	if (r == RES_ACK) {
		l->dirty = true;
	}
	return r;
}

/* NTAG21x NFC counter: +1 on the first READ / FAST_READ of a field when
 * NFC_CNT_EN is set (Flipper mf_ultralight_single_counter_try_increase). */
static void mimc_counter(struct mf_ultralight_listener *l)
{
	uint32_t *cnt = &l->card->counter[MF_UL_COUNTER_NUM - 1U];

	if (has(l, MF_UL_F_SINGLE_COUNTER) && !l->mimc_cnt_done &&
	    ((cfg_access(l) & MF_UL_ACCESS_CNT_EN) != 0U)) {
		if (*cnt < MF_UL_COUNTER_MAX) {
			(*cnt)++;
			l->dirty = true;
		}
		l->mimc_cnt_done = true;
	}
}

#define I2C_1K_LAST_TAG      0xE2U /* 1K sector 0: last memory page */
#define I2C_1K_CONFIG_TAG    0xE8U /* 1K sector 0: configuration registers E8/E9 */
#define I2C_1K_CONFIG_PAGE   227U
#define I2C_1K_SESSION_PAGE  229U
#define I2C_PLUS_LAST_TAG    0xE9U /* Plus 1K sector 0: last page before the registers */
#define I2C_PLUS_SES_TAG     0xECU /* Plus 1K sector 0: session registers EC/ED */
#define I2C_PLUS_SES_PAGE    234U
#define I2C_SESSION_SECTOR   3U    /* the session registers' own sector, tags F8/F9 */
#define I2C_SESSION_TAG      0xF8U
#define I2C_SECTOR_FRAME_LEN 4U    /* SECTOR_SELECT part 2: sector, 0, 0, 0 */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
#define I2C_2K_LAST_MEM_TAG   0xE0U /* 2K sector 1: last memory page (tag) */
#define I2C_2K_CONFIG_PAGE    481U  /* 2K: configuration registers at sector 1 E8/E9 */
#define I2C_2K_SESSION_PAGE   483U  /* 2K: session registers at sector 3 F8/F9 */
#define I2C_PLUS_2K_FIRST_PAGE 236U /* Plus 2K: sector 1 tag 00 is page 236 */
#endif

static bool sector_select(const struct mf_ultralight_listener *l)
{
	return has(l, MF_UL_F_SECTOR_SELECT);
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
/* Page of tag @p tag in NTAG I2C sector 1; @p none if the tag has no page.
 * 2K: tags 00..E0 are pages 256..480, E8/E9 the configuration registers
 * (481/482); Plus 2K: tags 00..FF are pages 236..491.
 */
static uint16_t i2c_sector1_page(uint8_t type, uint16_t tag, uint16_t none)
{
	uint16_t lin = none;

	if (type == (uint8_t)MF_UL_TYPE_NTAG_I2C_2K) {
		if (tag <= I2C_2K_LAST_MEM_TAG) {
			lin = (uint16_t)(256U + tag);
		} else if ((tag >= I2C_1K_CONFIG_TAG) && (tag < (I2C_1K_CONFIG_TAG + 2U))) {
			lin = (uint16_t)(I2C_2K_CONFIG_PAGE + (tag - I2C_1K_CONFIG_TAG));
		} else {
			/* a reserved tag */
		}
	} else if (type == (uint8_t)MF_UL_TYPE_NTAG_I2C_PLUS_2K) {
		lin = (uint16_t)(I2C_PLUS_2K_FIRST_PAGE + tag);
	} else {
		/* no sector-1 pages for this type */
	}
	return lin;
}
#endif

/* The model page of @p tag (the page byte of a frame), l->pages if none.
 * NTAG I2C (NT3H1101/NT3H2111/NT3H2211) sectors are 256 tags. 1K: sector 0
 * tags 00..E2 are pages 0..226, E8/E9 the configuration registers (227/228);
 * sector 3 tags F8/F9 the session registers (229/230; Flipper answers 227/228
 * there). Plus 1K: sector 0 tags 00..E9 are pages 0..233, EC/ED the session
 * registers (234/235), as are sector 3 F8/F9. 2K: sector 0 tags 00..FF are
 * pages 0..255, sector 1 tags 00..E0 pages 256..480 and E8/E9 the
 * configuration registers (481/482), sector 3 F8/F9 the session registers
 * (483/484). Plus 2K: sector 0 tags 00..E9 pages 0..233, EC/ED the session
 * registers (234/235); sector 1 tags 00..FF pages 236..491. Other types: the
 * tag is the page.
 */
static uint16_t phys_page(const struct mf_ultralight_listener *l, uint16_t tag)
{
	uint16_t lin = l->pages;

	if (!sector_select(l)) {
		return tag;
	} else if (l->sector == 0U) {
		switch (l->card->type) {
		case MF_UL_TYPE_NTAG_I2C_1K:
			if (tag <= I2C_1K_LAST_TAG) {
				lin = tag;
			} else if ((tag >= I2C_1K_CONFIG_TAG) &&
				   (tag < (I2C_1K_CONFIG_TAG + 2U))) {
				lin = (uint16_t)(I2C_1K_CONFIG_PAGE + (tag - I2C_1K_CONFIG_TAG));
			} else {
				/* a reserved tag */
			}
			break;
		case MF_UL_TYPE_NTAG_I2C_PLUS_1K:
			if (tag <= I2C_PLUS_LAST_TAG) {
				lin = tag;
			} else if ((tag >= I2C_PLUS_SES_TAG) &&
				   (tag < (I2C_PLUS_SES_TAG + 2U))) {
				lin = (uint16_t)(I2C_PLUS_SES_PAGE + (tag - I2C_PLUS_SES_TAG));
			} else {
				/* a reserved tag */
			}
			break;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
		case MF_UL_TYPE_NTAG_I2C_2K:
			if (tag <= 0xFFU) {
				lin = tag; /* sector 0: all 256 tags are memory */
			}
			break;
		case MF_UL_TYPE_NTAG_I2C_PLUS_2K:
			if (tag <= I2C_PLUS_LAST_TAG) {
				lin = tag;
			} else if ((tag >= I2C_PLUS_SES_TAG) &&
				   (tag < (I2C_PLUS_SES_TAG + 2U))) {
				lin = (uint16_t)(I2C_PLUS_SES_PAGE + (tag - I2C_PLUS_SES_TAG));
			} else {
				/* a reserved tag */
			}
			break;
#endif
		default:
			break;
		}
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	} else if (l->sector == 1U) {
		lin = i2c_sector1_page(l->card->type, tag, l->pages);
#endif
	} else if (l->sector == I2C_SESSION_SECTOR) {
		if ((tag >= I2C_SESSION_TAG) && (tag < (I2C_SESSION_TAG + 2U))) {
			const uint16_t delta = (uint16_t)(tag - I2C_SESSION_TAG);

			if ((l->card->type == (uint8_t)MF_UL_TYPE_NTAG_I2C_PLUS_1K)
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
			    || (l->card->type == (uint8_t)MF_UL_TYPE_NTAG_I2C_PLUS_2K)
#endif
			) {
				lin = (uint16_t)(I2C_PLUS_SES_PAGE + delta);
			} else if (l->card->type == (uint8_t)MF_UL_TYPE_NTAG_I2C_1K) {
				lin = (uint16_t)(I2C_1K_SESSION_PAGE + delta);
			} else {
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
				lin = (uint16_t)(I2C_2K_SESSION_PAGE + delta);
#else
				/* no 2K session pages in this build */
#endif
			}
		} else {
			/* no other page in sector 3 */
		}
	} else {
		/* sector 2 has no pages */
	}
	return (lin < l->pages) ? lin : l->pages;
}

/* The page a WRITE/COMP_WRITE to @p tag writes, l->pages if none: NTAG I2C
 * writes only sector 0 memory (tag == page), never the registers (deferred).
 */
static uint16_t write_page(const struct mf_ultralight_listener *l, uint16_t tag)
{
	const uint16_t page = phys_page(l, tag);

	return (!sector_select(l) || (page == tag)) ? page : l->pages;
}

/* Page @p i of a READ that starts at @p start (a tag): a non-I2C card rolls
 * over at the card end; on an I2C card a tag that is no page of the sector
 * reads as zeros.
 */
static bool read_page(const struct mf_ultralight_listener *l, uint16_t start, uint16_t i,
		      uint16_t *page)
{
	bool ok = true;

	if (!sector_select(l)) {
		*page = (uint16_t)((start + i) % l->pages);
	} else {
		*page = phys_page(l, (uint16_t)(start + i));
		ok = (*page < l->pages);
	}
	return ok;
}

/* @p count pages from tag @p start into l->iso.tx: PWD/PACK as zeros, a page past
 * the card rolls over to page 0, a protected page after an accessible start
 * reads pages 0, 1, ... instead (Flipper perform_read). */
static enum res perform_read(struct mf_ultralight_listener *l, uint16_t start, uint16_t count)
{
	static const uint8_t zeros[MF_UL_PAGE_SIZE] = {0U};
	struct mimc_buf *tx = &l->iso.tx;
	uint16_t rollover = 0U;
	int ret = 0;

	mimc_buf_reset(tx);
	for (uint16_t i = 0U; (i < count) && (ret == 0); i++) {
		uint16_t page = 0U;
		const bool in_card = read_page(l, start, i, &page);
		const uint8_t *src = zeros;

		if (in_card && !is_pwd_or_pack(l, page)) {
			uint16_t from;

			if (access_ok(l, page, false)) {
				from = page;
			} else {
				from = (uint16_t)(rollover % l->pages);
				rollover++;
			}
			src = l->card->page[from];
		}
		ret = mimc_buf_append(tx, src, MF_UL_PAGE_SIZE);
	}
	mimc_counter(l);
	return (ret == 0) ? RES_REPLY : RES_NAK;
}

static enum res reply(struct mf_ultralight_listener *l, const uint8_t *b, size_t n)
{
	return (mimc_buf_set(&l->iso.tx, b, n) == 0) ? RES_REPLY : RES_NAK;
}

/* ---- command handlers (f: the frame, its length checked by the table) ---- */

static enum res h_read(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint16_t page = phys_page(l, f[1]);

	return ((page < l->pages) && access_ok(l, page, false))
		       ? perform_read(l, f[1], MF_UL_READ_PAGES)
		       : RES_NAK;
}

static enum res h_fast_read(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint16_t start = phys_page(l, f[1]);
	const uint16_t end = phys_page(l, f[2]);
	enum res r = RES_NAK;

	if (!has(l, MF_UL_F_FAST_READ)) {
		r = RES_SILENT;
	} else if ((start < l->pages) && (f[1] <= f[2]) &&
		   (sector_select(l) || (end < l->pages)) &&
		   (((uint32_t)f[2] - f[1] + 1U) <= MF_UL_FAST_READ_MAX_PAGES) &&
		   access_ok(l, start, false) && ((end >= l->pages) || access_ok(l, end, false))) {
		/* An NTAG I2C range may run past the sector's pages: those read
		 * zeros.
		 */
		r = perform_read(l, f[1], (uint16_t)(f[2] - f[1] + 1U));
	} else {
		/* past the card, reversed, over the cap, or protected: NAK */
	}
	return r;
}

/* Page @p page may be written: inside the card, access, static and dynamic
 * locks. */
static bool writable(const struct mf_ultralight_listener *l, uint16_t page)
{
	return (page < l->pages) && access_ok(l, page, true) && !static_locked(l, page) &&
	       !dyn_locked(l, page);
}

static enum res h_write(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint16_t page = write_page(l, f[1]);

	return writable(l, page) ? perform_write(l, page, &f[2]) : RES_NAK;
}

static enum res h_comp_write(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint16_t page = write_page(l, f[1]);
	enum res r = RES_NAK;
	bool can_write = false;

	if (!has(l, MF_UL_F_COMPAT_WRITE)) {
		r = RES_SILENT;
	} else {
		if (page >= FIRST_WRITABLE_PAGE) {
			can_write = writable(l, page);
		}
		if (can_write) {
			l->composite = COMP_WRITE;
			l->comp_page = page;
			r = RES_ACK;
		}
	}
	return r;
}

static enum res comp_write_part2(struct mf_ultralight_listener *l, const struct mimc_buf *rx)
{
	return (mimc_buf_size_bits(rx) == BITS(COMP_DATA_LEN))
		       ? perform_write(l, l->comp_page, mimc_buf_cdata(rx))
		       : RES_NAK;
}

static enum res h_get_version(struct mf_ultralight_listener *l, const uint8_t *f)
{
	ARG_UNUSED(f);
	return has(l, MF_UL_F_READ_VERSION) ? reply(l, l->card->version, MF_UL_VERSION_SIZE)
					    : RES_SILENT;
}

static enum res h_read_sig(struct mf_ultralight_listener *l, const uint8_t *f)
{
	ARG_UNUSED(f);
	return has(l, MF_UL_F_READ_SIGNATURE)
		       ? reply(l, l->card->signature, MF_UL_SIGNATURE_SIZE)
		       : RES_SILENT;
}

static enum res h_read_cnt(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint8_t num = f[1];
	const uint8_t acc = cfg_access(l);
	bool ok = has(l, MF_UL_F_READ_COUNTER) && (num < MF_UL_COUNTER_NUM);
	enum res r = RES_NAK;

	if (ok && has(l, MF_UL_F_SINGLE_COUNTER)) {
		/* NTAG21x: only the NFC counter, if enabled, and maybe PWD-protected. */
		ok = (cfg_page(l) >= 0) && ((acc & MF_UL_ACCESS_CNT_EN) != 0U) &&
		     (num == (MF_UL_COUNTER_NUM - 1U)) &&
		     (((acc & MF_UL_ACCESS_CNT_PWD) == 0U) || l->authenticated);
	}
	if (ok) {
		const uint32_t v = l->card->counter[num];
		const uint8_t b[MF_UL_COUNTER_SIZE] = {
			(uint8_t)(v & 0xFFU), (uint8_t)((v >> 8U) & 0xFFU),
			(uint8_t)((v >> 16U) & 0xFFU)}; /* 24-bit little-endian */

		r = reply(l, b, sizeof(b));
	}
	return r;
}

static enum res h_incr_cnt(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint8_t num = f[1];
	const uint32_t incr = (uint32_t)f[2] | ((uint32_t)f[3] << 8U) | ((uint32_t)f[4] << 16U);
	enum res r = RES_NAK;

	if (!has(l, MF_UL_F_INC_COUNTER)) {
		r = RES_SILENT;
	} else if ((num < MF_UL_COUNTER_NUM) && (l->card->counter[num] <= MF_UL_COUNTER_MAX) &&
		   (incr <= (MF_UL_COUNTER_MAX - l->card->counter[num]))) {
		if (incr != 0U) {
			l->card->counter[num] += incr;
			l->dirty = true; /* only a real change */
		}
		r = RES_ACK;
	} else {
		/* bad counter or overflow: NAK */
	}
	return r;
}

static enum res h_check_tearing(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const uint8_t num = f[1];
	const bool single = has(l, MF_UL_F_SINGLE_COUNTER);
	const bool ok = has(l, MF_UL_F_CHECK_TEARING | MF_UL_F_SINGLE_COUNTER) &&
			(num < MF_UL_TEARING_NUM) && (!single || (num == (MF_UL_TEARING_NUM - 1U)));

	return ok ? reply(l, &l->card->tearing[num], 1U) : RES_NAK;
}

/* AUTHLIM (Flipper mf_ultralight_auth_limit_check_and_update): a right
 * password clears the attempt count, a wrong one adds one. @return locked */
static bool auth_limit(struct mf_ultralight_listener *l, bool success)
{
	const uint32_t lim = mf_ultralight_authlim(l->card);
	struct mf_ultralight_data *d = l->card;
	bool locked = false;

	if (lim != 0U) {
		locked = (d->auth_attempts >= lim);
		if (!locked) {
			const uint32_t next = success ? 0U : (d->auth_attempts + 1U);

			if (next != d->auth_attempts) {
				d->auth_attempts = next;
				l->dirty = true;
			}
			locked = (d->auth_attempts >= lim);
		}
	}
	return locked;
}

/* The PWD and PACK pages were read from the real card (fail closed, audit
 * M1): `nfc read` without the password stops before them (pages_read <
 * PWD page), and the model then holds zeros, not the password. */
static bool pwd_known(const struct mf_ultralight_listener *l, int cfg)
{
	return (cfg + (int)MF_UL_CFG_PACK_OFFSET) < (int)l->card->pages_read;
}

/* An unknown password is NAKed without touching AUTHLIM: no attempt counted,
 * never authenticated. */
static enum res h_pwd_auth(struct mf_ultralight_listener *l, const uint8_t *f)
{
	const int cfg = cfg_page(l);
	enum res r = RES_NAK;

	if (has(l, MF_UL_F_PWD_AUTH) && (cfg >= 0) && pwd_known(l, cfg)) {
		/* Constant time: no per-byte timing oracle on the password. */
		const bool ok = mimc_mem_equal_ct(&f[1], l->card->page[cfg + (int)MF_UL_CFG_PWD_OFFSET],
						 MF_UL_PWD_SIZE);

		if (auth_limit(l, ok)) {
			r = RES_AUTH_NAK;
		} else if (ok) {
			l->authenticated = true;
			r = reply(l, l->card->page[cfg + (int)MF_UL_CFG_PACK_OFFSET], MF_UL_PACK_SIZE);
		} else {
			/* wrong password: NAK */
		}
	}
	return r;
}

/* The 3DES key (pages 44..47) is in the model (Flipper
 * mf_ultralight_3des_key_valid: the key pages were not left unread). */
static bool ulc_key_ok(const struct mf_ultralight_listener *l)
{
	return (l->pages >= (MF_UL_ULC_KEY_PAGE + (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE))) &&
	       ((uint32_t)l->card->pages_read + 4U != (uint32_t)l->card->pages_total);
}

static void ulc_key(const struct mf_ultralight_listener *l, uint8_t key[MF_UL_ULC_KEY_SIZE])
{
#if ULC_FITS
	for (size_t i = 0U; i < (MF_UL_ULC_KEY_SIZE / MF_UL_PAGE_SIZE); i++) {
		(void)memcpy(&key[i * MF_UL_PAGE_SIZE], l->card->page[MF_UL_ULC_KEY_PAGE + i],
			     MF_UL_PAGE_SIZE);
	}
#else
	ARG_UNUSED(l); /* unreachable: ulc_key_ok is false */
	mimc_wipe(key, MF_UL_ULC_KEY_SIZE);
#endif
}

static void rotl8(uint8_t b[RND])
{
	const uint8_t first = b[0];

	for (size_t i = 1U; i < RND; i++) {
		b[i - 1U] = b[i];
	}
	b[RND - 1U] = first;
}

/* UL-C step 1: 1A 00 -> AF + ek(RndB), IV 0 (MF0ICU2 §7.5.5). */
static enum res h_ulc_auth(struct mf_ultralight_listener *l, const uint8_t *f)
{
	static const uint8_t iv0[RND] = {0U};
	static const uint8_t af = MF_UL_CMD_AUTH_CONT;
	uint8_t key[MF_UL_ULC_KEY_SIZE];
	enum res r = RES_NAK;
	int ret;

	if (has(l, MF_UL_F_AUTHENTICATE) && (f[1] == 0x00U) && ulc_key_ok(l)) {
		ulc_key(l, key);
		/* No CSPRNG output: NAK (a predictable RndB would allow replay). */
		ret = sys_csrand_get(l->rndb, sizeof(l->rndb));
		if (ret == 0) {
			ret = mimc_3des_cbc_encrypt(key, iv0, l->rndb, l->encb, RND);
		}
		if (ret == 0) {
			ret = mimc_buf_set(&l->iso.tx, &af, 1U);
		}
		if (ret == 0) {
			ret = mimc_buf_append(&l->iso.tx, l->encb, RND);
		}
		if (ret == 0) {
			l->composite = COMP_ULC_AUTH;
			r = RES_REPLY;
		}
		mimc_wipe(key, sizeof(key));
	}
	return r;
}

/* UL-C step 2: AF + ek(RndA || RndB') with IV ek(RndB) -> 00 + ek(RndA') with
 * IV = the last block received. A wrong RndB' (wrong key) is NAKed. */
static enum res ulc_auth_part2(struct mf_ultralight_listener *l, const struct mimc_buf *rx)
{
	const uint8_t *f = mimc_buf_cdata(rx);
	uint8_t key[MF_UL_ULC_KEY_SIZE];
	uint8_t ab[2U * RND];
	uint8_t enc[RND];
	enum res r = RES_NAK;
	int ret = -EINVAL;

	if ((mimc_buf_size_bits(rx) == BITS(ULC_STEP2_LEN)) && (f[0] == MF_UL_CMD_AUTH_CONT) &&
	    ulc_key_ok(l)) {
		ulc_key(l, key);
		ret = mimc_3des_cbc_decrypt(key, l->encb, &f[1], ab, sizeof(ab));
		rotl8(l->rndb); /* RndB' */
		if ((ret == 0) && !mimc_mem_equal_ct(&ab[RND], l->rndb, RND)) {
			ret = -EACCES;
		}
		if (ret == 0) {
			rotl8(ab); /* RndA' */
			ret = mimc_3des_cbc_encrypt(key, &f[1U + RND], ab, enc, RND);
		}
		if (ret == 0) {
			ret = mimc_buf_set(&l->iso.tx, (const uint8_t[]){0x00U}, 1U);
		}
		if (ret == 0) {
			ret = mimc_buf_append(&l->iso.tx, enc, RND);
		}
		mimc_wipe(key, sizeof(key));
		mimc_wipe(ab, sizeof(ab));
	}
	mimc_wipe(l->rndb, sizeof(l->rndb));
	mimc_wipe(l->encb, sizeof(l->encb)); /* step 2 done either way */
	if (ret == 0) {
		l->authenticated = true;
		r = RES_REPLY;
	}
	return r;
}

/* NTAG I2C SECTOR_SELECT, first frame: C2 FF -> ACK. The second frame (the
 * sector number) is answered with silence, not a frame; the card stays ACTIVE
 * (mf_ultralight_listener.c header). */
static enum res h_sector_select(struct mf_ultralight_listener *l, const uint8_t *f)
{
	enum res r = RES_SILENT;

	if (has(l, MF_UL_F_SECTOR_SELECT) && (f[1] == 0xFFU)) {
		l->composite = COMP_SECTOR_SELECT;
		r = RES_ACK;
	}
	return r;
}

/* A selectable sector: 0 and 3 on every NTAG I2C; sector 1 on the 2K pair. */
static bool sector_allowed(const struct mf_ultralight_listener *l, uint8_t sector)
{
	bool ok = (sector == 0U) || (sector == I2C_SESSION_SECTOR);

#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	ok = ok || ((sector == 1U) && ((l->card->type == (uint8_t)MF_UL_TYPE_NTAG_I2C_2K) ||
				       (l->card->type == (uint8_t)MF_UL_TYPE_NTAG_I2C_PLUS_2K)));
#else
	ARG_UNUSED(l);
#endif
	return ok;
}

static enum res sector_select_part2(struct mf_ultralight_listener *l,
				    const struct mimc_buf *rx)
{
	const uint8_t *f = mimc_buf_cdata(rx);
	enum res r = RES_NAK;

	if ((mimc_buf_size_bits(rx) == BITS(I2C_SECTOR_FRAME_LEN)) &&
	    sector_allowed(l, f[0])) {
		l->sector = f[0];
		r = RES_SILENT_ACTIVE;
	}
	return r;
}

/* Flipper mf_ultralight_command[] minus FAST_WRITE and VCSL. */
static const struct cmd_entry cmd_table[] = {
	{MF_UL_CMD_READ, BITS(2U), h_read, false},
	{MF_UL_CMD_FAST_READ, BITS(3U), h_fast_read, false},
	{MF_UL_CMD_WRITE, BITS(6U), h_write, true},
	{MF_UL_CMD_GET_VERSION, BITS(1U), h_get_version, false},
	{MF_UL_CMD_READ_SIG, BITS(2U), h_read_sig, false},
	{MF_UL_CMD_READ_CNT, BITS(2U), h_read_cnt, false},
	{MF_UL_CMD_CHECK_TEARING, BITS(2U), h_check_tearing, false},
	{MF_UL_CMD_PWD_AUTH, BITS(5U), h_pwd_auth, false},
	{MF_UL_CMD_INCR_CNT, BITS(6U), h_incr_cnt, true},
	{MF_UL_CMD_COMP_WRITE, BITS(2U), h_comp_write, true},
	{MF_UL_CMD_AUTH, BITS(2U), h_ulc_auth, false},
	{MF_UL_CMD_SECTOR_SELECT, BITS(2U), h_sector_select, true},
};

/* Back to IDLE: forget the selection, the authentication and a half-done
 * composite command (Flipper mf_ultralight_reset_listener_state), and wipe
 * the UL-C RndB / ek(RndB) of an aborted handshake.
 */
static void go_idle(struct mf_ultralight_listener *l)
{
	l->state = MF_UL_LISTENER_IDLE;
	l->authenticated = false;
	l->composite = COMP_NONE;
	l->sector = 0U;
	mimc_wipe(l->rndb, sizeof(l->rndb));
	mimc_wipe(l->encb, sizeof(l->encb));
}

static int send_nibble(struct mf_ultralight_listener *l, uint8_t v)
{
	int ret = mimc_buf_set(&l->iso.tx, &v, 1U);

	if (ret == 0) {
		ret = mimc_buf_set_size_bits(&l->iso.tx, NIBBLE_BITS);
	}
	if (ret == 0) {
		ret = iso14443_3a_listener_send(&l->iso, &l->iso.tx);
	}
	return ret;
}

/* Flipper mf_ultralight_command_postprocess. NAK, AUTH_NAK and silence send
 * the card back to IDLE: RESET (ISO 14443-3; Flipper: Sleep). A failed send
 * (stop requested, or no room for the CRC_A) too: the reader times out and
 * re-selects it. A reply or ACK that missed its response window (send
 * -ETIMEDOUT: nothing went out) keeps the card ACTIVE (CONTINUE): the
 * reader retries the command as it is. */
static enum mimc_step finish(struct mf_ultralight_listener *l, enum res r)
{
	enum mimc_step cmd = MIMC_STEP_RESET;
	int ret = 0;

	switch (r) {
	case RES_REPLY:
		ret = iso14443_3a_listener_send(&l->iso, &l->iso.tx);
		cmd = MIMC_STEP_CONTINUE;
		break;
	case RES_ACK:
		ret = send_nibble(l, MF_UL_ACK);
		cmd = MIMC_STEP_CONTINUE;
		break;
	case RES_NAK:
		ret = send_nibble(l, MF_UL_NAK);
		break;
	case RES_AUTH_NAK:
		ret = send_nibble(l, MF_UL_AUTH_NAK);
		break;
	case RES_SILENT_ACTIVE:
		/* The sector-select second frame has no reply; the card is
		 * still selected and answers the next command. */
		cmd = MIMC_STEP_CONTINUE;
		break;
	default:
		/* RES_SILENT: no reply */
		break;
	}
	if (ret != 0) {
		LOG_WRN("card: reply (result %u) not sent: %d", (unsigned int)r, ret);
	}
	if ((ret == -ETIMEDOUT) && (cmd == MIMC_STEP_CONTINUE)) {
		/* The response window closed: nothing went out. The card
		 * stays ACTIVE and the reader retries; it never saw this reply,
		 * so a composite command starts over.
		 */
		l->composite = COMP_NONE;
	} else if ((ret != 0) || (cmd == MIMC_STEP_RESET)) {
		go_idle(l);
		cmd = MIMC_STEP_RESET;
	} else {
		/* sent; CONTINUE */
	}
	return cmd;
}

static enum mimc_step on_frame(struct mf_ultralight_listener *l, const struct mimc_buf *rx)
{
	const uint16_t bits = mimc_buf_size_bits(rx);
	const uint8_t *f = mimc_buf_cdata(rx);
	const uint8_t comp = l->composite;
	enum res r = RES_SILENT;

	l->composite = COMP_NONE; /* a composite command takes exactly the next frame */
	if (comp == COMP_WRITE) {
		r = comp_write_part2(l, rx);
	} else if (comp == COMP_ULC_AUTH) {
		r = ulc_auth_part2(l, rx);
	} else if (comp == COMP_SECTOR_SELECT) {
		r = sector_select_part2(l, rx);
	} else {
		for (size_t i = 0U; i < ARRAY_SIZE(cmd_table); i++) {
			if ((bits == cmd_table[i].bits) && (f[0] == cmd_table[i].cmd)) {
				/* A command the radio cannot acknowledge changes nothing: the
				 * reader is told nothing, so the card must not move. */
				r = (l->no_ack && cmd_table[i].acked) ? RES_NAK
								      : cmd_table[i].fn(l, f);
				break;
			}
		}
	}
	{
		const enum mimc_step cmd = finish(l, r);

		/* after the reply: the command byte and the result only */
		LOG_DBG("card: cmd 0x%02x, %u bits, composite %u: result %u", (unsigned int)f[0],
			(unsigned int)bits, (unsigned int)comp, (unsigned int)r);
		if ((comp == COMP_NONE) && (bits == BITS(5U)) && (f[0] == MF_UL_CMD_PWD_AUTH)) {
			if (r == RES_REPLY) {
				LOG_INF("card: PWD_AUTH accepted");
			} else {
				LOG_WRN("card: PWD_AUTH refused (result %u)", (unsigned int)r);
			}
		}
		return cmd;
	}
}

/* Every page that decides access lies inside the answered pages (fail-closed
 * check for begin): PWD types CFG0..PACK (cfg..cfg+3, which also covers
 * mf_ultralight_auth0/prot/authlim's cfg+1 < MAX_PAGES rule); UL-C pages
 * 42..47. */
static bool protection_fits(const struct mf_ultralight_listener *l)
{
	const int cfg = mf_ultralight_config_page(l->card->type);
	bool fits = true;

	if (has(l, MF_UL_F_AUTHENTICATE)) {
#if ULC_FITS
		fits = (l->pages >= ULC_PAGES);
#else
		fits = false;
#endif
	} else if (cfg > 0) {
		fits = ((cfg + (int)MF_UL_CFG_PACK_OFFSET) < (int)l->pages);
	} else {
		/* no protection pages */
	}
	return fits;
}

int mf_ultralight_listener_begin(struct mf_ultralight_listener *l, struct mf_ultralight_data *card,
				 uint8_t level, struct mimc_emul_params *params_out)
{
	int ret = 0;

	__ASSERT_NO_MSG((l != NULL) && (card != NULL) && (params_out != NULL));

	mimc_wipe(l, sizeof(*l));
	iso14443_3a_listener_begin(&l->iso, &card->iso14443_3a, level, params_out);
	l->card = card;
	l->features = mf_ultralight_features(card->type);
	l->pages = MIN(card->pages_total, (uint16_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES);
	l->composite = COMP_NONE;
	if (protection_fits(l)) {
		l->state = MF_UL_LISTENER_IDLE;
	} else {
		/* Fail closed: its protection would be unknown, so never serve it. */
		l->state = MF_UL_LISTENER_OFF;
		l->pages = 0U;
		ret = -ENOTSUP;
	}
	return ret;
}

enum mimc_step mf_ultralight_listener_step(struct mf_ultralight_listener *l,
					     const struct mimc_emul_event *ev)
{
	const struct mimc_buf *payload = NULL;
	enum mimc_step cmd = MIMC_STEP_CONTINUE;
	int r;

	__ASSERT_NO_MSG((l != NULL) && (ev != NULL) && (l->card != NULL));

	r = iso14443_3a_listener_rx(&l->iso, ev, &payload, &cmd);
	if (l->state == MF_UL_LISTENER_OFF) {
		cmd = MIMC_STEP_CONTINUE; /* refused by begin: never answers, never wakes */
	} else if (r == 1) {
		/* An IDLE or halted tag is silent until re-selected. */
		cmd = (l->state == MF_UL_LISTENER_ACTIVE) ? on_frame(l, payload)
							: MIMC_STEP_CONTINUE;
	} else if (r == 0) {
		if (ev->type == MIMC_EMUL_EV_ACTIVATED) {
			go_idle(l);
			l->state = MF_UL_LISTENER_ACTIVE;
		} else if (cmd == MIMC_STEP_SLEEP) {
			/* HLTA or field off: halted, SLEEP (no listen restart) */
			go_idle(l);
			if (ev->type == MIMC_EMUL_EV_FIELD_OFF) {
				l->mimc_cnt_done = false; /* the NFC counter counts per field */
			}
		} else if (ev->type == MIMC_EMUL_EV_ABORTED) {
			go_idle(l); /* session over: forget auth, wipe UL-C RndB / ek(RndB) */
		} else {
			/* FIELD_ON: nothing to do */
		}
	} else if (ev->type == MIMC_EMUL_EV_RX) {
		/* Bad CRC_A or oversize frame: back to IDLE, as a NAK (Flipper:
		 * ReceivedData -> reset, Sleep). */
		go_idle(l);
		cmd = MIMC_STEP_RESET;
	} else {
		cmd = MIMC_STEP_CONTINUE; /* not a listen event */
	}
	return cmd;
}

/* The listen hooks L3 reads through protocols/mimc_protocol_listen.h. */
static int mf_ultralight_listen_begin(void *ctx, struct mimc_card *dev, uint8_t level,
				      struct mimc_emul_params *params)
{
	return mf_ultralight_listener_begin(ctx, &dev->data.mf_ultralight, level, params);
}

static enum mimc_step mf_ultralight_listen_step(void *ctx, const struct mimc_emul_event *ev)
{
	return mf_ultralight_listener_step(ctx, ev);
}

static bool mf_ultralight_listen_dirty(const void *ctx)
{
	const struct mf_ultralight_listener *l = ctx;

	return l->dirty;
}

const struct mimc_protocol_listen_ops mf_ultralight_listen_ops = {
	.begin = mf_ultralight_listen_begin,
	.step = mf_ultralight_listen_step,
	.dirty = mf_ultralight_listen_dirty,
};
