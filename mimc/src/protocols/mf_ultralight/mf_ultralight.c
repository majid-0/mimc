/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/protocols/mf_ultralight/mf_ultralight.c
 * Modified by Majid Ahmed, 2026: rewritten for Zephyr and MIMC; the upstream table is kept.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* Ultralight / NTAG card model. Derived from Flipper
 * lib/nfc/protocols/mf_ultralight/mf_ultralight.c (feature table,
 * get_type_by_version, is_equal), with these changes (R2a §D.1):
 * - no packed bitfield overlay (MfUltralightConfigPages cast onto page
 *   memory): byte accessors on page[cfg] / page[cfg + 1];
 * - counters are plain uint32_t (no union); the 24-bit LE conversion is in
 *   the reader (mf_ultralight_nfcs.c);
 * - the model is a caller-owned struct with the 3A data by value (no heap);
 * - NTAG I2C 2K/Plus 2K are opt-in (CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K:
 *   their rows and GET_VERSION mapping exist only then); Plus 512 is
 *   deferred (its GET_VERSION gives Origin).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/protocols/mf_ultralight.h>
#include "protocols/mimc_protocols.h"
#include "protocols/mimc_protocols_test_support.h"

BUILD_ASSERT(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES <= MF_UL_MAX_PAGES_FILE,
	     "MAX_PAGES above the Flipper page limit");
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
/* The 2K rows must fit the model whole: a partial 2K read is the very
 * behavior the option exists to avoid.
 */
BUILD_ASSERT(CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES >= (int)MF_UL_PAGES_I2C_PLUS_2K,
	     "I2C 2K needs MIMC_MF_ULTRALIGHT_MAX_PAGES >= 492");
BUILD_ASSERT(MF_UL_PAGES_I2C_PLUS_2K <= MF_UL_MAX_PAGES_FILE, "492 above the file limit");
#endif

struct mf_ul_type_info {
	uint16_t pages_total;
	uint16_t config_page; /* 0: none */
	uint32_t features;
};

#define F_EV1 (MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE | MF_UL_F_READ_COUNTER | \
	       MF_UL_F_CHECK_TEARING | MF_UL_F_FAST_READ | MF_UL_F_INC_COUNTER |       \
	       MF_UL_F_COMPAT_WRITE | MF_UL_F_PWD_AUTH | MF_UL_F_VCSL)
#define F_NTAG21X (MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE | MF_UL_F_READ_COUNTER | \
		   MF_UL_F_FAST_READ | MF_UL_F_COMPAT_WRITE | MF_UL_F_PWD_AUTH |         \
		   MF_UL_F_SINGLE_COUNTER | MF_UL_F_ASCII_MIRROR | MF_UL_F_DYNAMIC_LOCK)

/* Flipper mf_ultralight_features[] (names: mf_ultralight_type_name()). */
static const struct mf_ul_type_info type_info[MF_UL_TYPE_COUNT] = {
	[MF_UL_TYPE_ORIGIN] = {16U, 0U, MF_UL_F_COMPAT_WRITE},
	[MF_UL_TYPE_NTAG203] = {42U, 0U, MF_UL_F_COMPAT_WRITE | MF_UL_F_COUNTER_IN_MEM},
	[MF_UL_TYPE_ULC] = {48U, 0U, MF_UL_F_COMPAT_WRITE | MF_UL_F_AUTHENTICATE},
	[MF_UL_TYPE_UL11] = {20U, 16U, F_EV1},
	[MF_UL_TYPE_UL21] = {41U, 37U, F_EV1 | MF_UL_F_DYNAMIC_LOCK},
	[MF_UL_TYPE_NTAG213] = {45U, 41U, F_NTAG21X},
	[MF_UL_TYPE_NTAG215] = {135U, 131U, F_NTAG21X},
	[MF_UL_TYPE_NTAG216] = {231U, 227U, F_NTAG21X},
	[MF_UL_TYPE_NANO] = {14U, 0U, MF_UL_F_COMPAT_WRITE | MF_UL_F_READ_VERSION},
	[MF_UL_TYPE_UL_AES] = {60U, 41U,
			       MF_UL_F_COMPAT_WRITE | MF_UL_F_READ_VERSION |
				       MF_UL_F_READ_SIGNATURE | MF_UL_F_READ_COUNTER |
				       MF_UL_F_FAST_READ | MF_UL_F_DYNAMIC_LOCK},
	[MF_UL_TYPE_NTAG210] = {20U, 16U,
				MF_UL_F_COMPAT_WRITE | MF_UL_F_PWD_AUTH | MF_UL_F_READ_VERSION |
					MF_UL_F_FAST_READ},
	[MF_UL_TYPE_NTAG212] = {41U, 37U,
				MF_UL_F_COMPAT_WRITE | MF_UL_F_PWD_AUTH | MF_UL_F_READ_VERSION |
					MF_UL_F_FAST_READ | MF_UL_F_DYNAMIC_LOCK},
	[MF_UL_TYPE_NTAG213F] = {45U, 41U, F_NTAG21X},
	[MF_UL_TYPE_NTAG215F] = {135U, 131U, F_NTAG21X},
	[MF_UL_TYPE_NTAG216F] = {231U, 227U, F_NTAG21X},
	[MF_UL_TYPE_NTAG_I2C_1K] = {231U, 0U,
				    MF_UL_F_READ_VERSION | MF_UL_F_FAST_READ |
					    MF_UL_F_SECTOR_SELECT | MF_UL_F_DYNAMIC_LOCK},
	[MF_UL_TYPE_NTAG_I2C_PLUS_1K] = {236U, 227U,
					 MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE |
						 MF_UL_F_FAST_READ | MF_UL_F_PWD_AUTH |
						 MF_UL_F_SECTOR_SELECT | MF_UL_F_FAST_WRITE |
						 MF_UL_F_DYNAMIC_LOCK},
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	[MF_UL_TYPE_NTAG_I2C_2K] = {MF_UL_PAGES_I2C_2K, 0U,
				    MF_UL_F_READ_VERSION | MF_UL_F_FAST_READ |
					    MF_UL_F_SECTOR_SELECT | MF_UL_F_DYNAMIC_LOCK},
	[MF_UL_TYPE_NTAG_I2C_PLUS_2K] = {MF_UL_PAGES_I2C_PLUS_2K, 227U,
					 MF_UL_F_READ_VERSION | MF_UL_F_READ_SIGNATURE |
						 MF_UL_F_FAST_READ | MF_UL_F_PWD_AUTH |
						 MF_UL_F_SECTOR_SELECT | MF_UL_F_FAST_WRITE |
						 MF_UL_F_DYNAMIC_LOCK},
#endif
};

const char *mf_ultralight_type_name(uint8_t type)
{
	/* Flipper device names (mf_ultralight_features[].device_name). Block
	 * scope: only this function reads the table (MISRA 8.9). */
	static const char *const type_names[MF_UL_TYPE_COUNT] = {
		[MF_UL_TYPE_ORIGIN] = "Mifare Ultralight",
		[MF_UL_TYPE_NTAG203] = "NTAG203",
		[MF_UL_TYPE_ULC] = "Mifare Ultralight C",
		[MF_UL_TYPE_UL11] = "Mifare Ultralight 11",
		[MF_UL_TYPE_UL21] = "Mifare Ultralight 21",
		[MF_UL_TYPE_NTAG213] = "NTAG213",
		[MF_UL_TYPE_NTAG215] = "NTAG215",
		[MF_UL_TYPE_NTAG216] = "NTAG216",
		[MF_UL_TYPE_NANO] = "Mifare Ultralight Nano",
		[MF_UL_TYPE_UL_AES] = "Mifare Ultralight AES",
		[MF_UL_TYPE_NTAG210] = "NTAG210",
		[MF_UL_TYPE_NTAG212] = "NTAG212",
		[MF_UL_TYPE_NTAG213F] = "NTAG213F",
		[MF_UL_TYPE_NTAG215F] = "NTAG215F",
		[MF_UL_TYPE_NTAG216F] = "NTAG216F",
		[MF_UL_TYPE_NTAG_I2C_1K] = "NTAG I2C 1K",
		[MF_UL_TYPE_NTAG_I2C_PLUS_1K] = "NTAG I2C Plus 1K",
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
		[MF_UL_TYPE_NTAG_I2C_2K] = "NTAG I2C 2K",
		[MF_UL_TYPE_NTAG_I2C_PLUS_2K] = "NTAG I2C Plus 2K",
#endif
	};

	return (type < (uint8_t)MF_UL_TYPE_COUNT) ? type_names[type] : NULL;
}

void mf_ultralight_reset(struct mf_ultralight_data *d)
{
	__ASSERT_NO_MSG(d != NULL);
	(void)memset(d, 0, sizeof(*d));
	d->type = (uint8_t)MF_UL_TYPE_ORIGIN;
}

bool mf_ultralight_is_equal(const struct mf_ultralight_data *a,
			    const struct mf_ultralight_data *b)
{
	bool eq;

	__ASSERT_NO_MSG((a != NULL) && (b != NULL));

	eq = iso14443_3a_is_equal(&a->iso14443_3a, &b->iso14443_3a) && (a->type == b->type) &&
	     (a->pages_read == b->pages_read) && (a->pages_total == b->pages_total) &&
	     (a->auth_attempts == b->auth_attempts) &&
	     (memcmp(a->version, b->version, sizeof(a->version)) == 0) &&
	     (memcmp(a->signature, b->signature, sizeof(a->signature)) == 0) &&
	     (memcmp(a->tearing, b->tearing, sizeof(a->tearing)) == 0) &&
	     (memcmp(a->page, b->page, sizeof(a->page)) == 0);
	for (size_t i = 0U; eq && (i < MF_UL_COUNTER_NUM); i++) {
		eq = (a->counter[i] == b->counter[i]);
	}
	return eq;
}

uint8_t mf_ultralight_type_by_version(const uint8_t version[MF_UL_VERSION_SIZE])
{
	enum mf_ultralight_type type = MF_UL_TYPE_ORIGIN;
	uint8_t storage;

	__ASSERT_NO_MSG(version != NULL);
	const uint8_t product = version[MF_UL_VER_PROD_TYPE];
	const uint8_t subtype = version[MF_UL_VER_PROD_SUBTYPE];
	const uint8_t major = version[MF_UL_VER_MAJOR];
	const uint8_t minor = version[MF_UL_VER_MINOR];

	storage = version[MF_UL_VER_STORAGE];

	if (product == 0x03U) {
		/* Ultralight family: the major version separates the generations. */
		if ((major == 0x02U) && ((subtype == 0x01U) || (subtype == 0x02U)) &&
		    (storage == 0x0BU)) {
			type = MF_UL_TYPE_NANO;
		} else if ((major == 0x04U) && ((subtype == 0x01U) || (subtype == 0x02U)) &&
			   (storage == 0x0FU)) {
			type = MF_UL_TYPE_UL_AES;
		} else if ((storage == 0x0BU) || (storage == 0x00U)) {
			type = MF_UL_TYPE_UL11;
		} else if (storage == 0x0EU) {
			type = MF_UL_TYPE_UL21;
		} else {
			/* unknown */
		}
	} else if (product == 0x04U) {
		if (subtype == 0x01U) {
			if (storage == 0x0BU) {
				type = MF_UL_TYPE_NTAG210;
			} else if (storage == 0x0EU) {
				type = MF_UL_TYPE_NTAG212;
			} else {
				/* unknown */
			}
		} else if (subtype == 0x02U) {
			if (storage == 0x0FU) {
				type = MF_UL_TYPE_NTAG213;
			} else if (storage == 0x11U) {
				type = MF_UL_TYPE_NTAG215;
			} else if (storage == 0x13U) {
				type = MF_UL_TYPE_NTAG216;
			} else {
				/* unknown */
			}
		} else if (subtype == 0x04U) {
			if (storage == 0x0FU) {
				type = MF_UL_TYPE_NTAG213F;
			} else if (storage == 0x11U) {
				type = MF_UL_TYPE_NTAG215F;
			} else if (storage == 0x13U) {
				type = MF_UL_TYPE_NTAG216F;
			} else {
				/* unknown */
			}
		} else if ((subtype == 0x05U) && (major == 0x02U)) {
			if ((minor == 0x01U) && (storage == 0x13U)) {
				type = MF_UL_TYPE_NTAG_I2C_1K;
			} else if ((minor == 0x02U) && (storage == 0x13U)) {
				type = MF_UL_TYPE_NTAG_I2C_PLUS_1K;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
			} else if ((minor == 0x01U) && (storage == 0x15U)) {
				type = MF_UL_TYPE_NTAG_I2C_2K;
			} else if ((minor == 0x02U) && (storage == 0x15U)) {
				type = MF_UL_TYPE_NTAG_I2C_PLUS_2K;
#endif
			} else {
				/* 512 (storage 0x12) and, without the 2K option,
				 * 2K: no verified page map in this build
				 */
			}
		} else {
			/* unknown */
		}
	} else if ((storage == 0x0BU) || (storage == 0x00U)) {
		type = MF_UL_TYPE_UL11;
	} else if (storage == 0x0EU) {
		type = MF_UL_TYPE_UL21;
	} else if (storage == 0x0FU) {
		type = MF_UL_TYPE_NTAG213;
	} else if (storage == 0x11U) {
		type = MF_UL_TYPE_NTAG215;
	} else if (storage == 0x13U) {
		type = MF_UL_TYPE_NTAG216;
	} else {
		/* unknown: Origin, as Flipper */
	}
	return (uint8_t)type;
}

uint16_t mf_ultralight_pages_total(uint8_t type)
{
	return (type < (uint8_t)MF_UL_TYPE_COUNT) ? type_info[type].pages_total : 0U;
}

uint32_t mf_ultralight_features(uint8_t type)
{
	return (type < (uint8_t)MF_UL_TYPE_COUNT) ? type_info[type].features : 0U;
}

int mf_ultralight_config_page(uint8_t type)
{
	int ret;

	if (type >= (uint8_t)MF_UL_TYPE_COUNT) {
		ret = -EINVAL;
	} else if (type_info[type].config_page == 0U) {
		ret = -ENOTSUP;
	} else {
		ret = (int)type_info[type].config_page;
	}
	return ret;
}

/* CFG0 page index if the type has one and CFG1 fits the model; else -1. */
static int cfg_in_model(const struct mf_ultralight_data *d)
{
	const int cfg = mf_ultralight_config_page(d->type);

	return ((cfg > 0) && ((cfg + 1) < CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) ? cfg : -1;
}

uint8_t mf_ultralight_auth0(const struct mf_ultralight_data *d)
{
	const int cfg = cfg_in_model(d);

	return (cfg < 0) ? 0xFFU : d->page[cfg][MF_UL_CFG0_AUTH0];
}

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)
bool mf_ultralight_prot(const struct mf_ultralight_data *d)
{
	const int cfg = cfg_in_model(d);

	return (cfg >= 0) && ((d->page[cfg + 1][MF_UL_CFG1_ACCESS] & MF_UL_ACCESS_PROT) != 0U);
}
#endif

uint8_t mf_ultralight_authlim(const struct mf_ultralight_data *d)
{
	const int cfg = cfg_in_model(d);
	uint8_t v = 0U;

	if (cfg >= 0) {
		if (d->type == (uint8_t)MF_UL_TYPE_UL_AES) {
			/* UL AES: AUTH_LIM is 10 bits in CFG1 bytes 2/3; the
			 * caller only tests it for zero, so 0xFF is "limited". */
			v = (uint8_t)(((uint16_t)d->page[cfg + 1][2] |
				       ((uint16_t)d->page[cfg + 1][3] << 8)) != 0U
					      ? 0xFFU
					      : 0U);
		} else {
			v = (uint8_t)(d->page[cfg + 1][MF_UL_CFG1_ACCESS] &
				      MF_UL_ACCESS_AUTHLIM);
		}
	}
	return v;
}

/* The protocol-table entry (protocols/mimc_protocols.h). */
static const uint8_t *mf_ultralight_uid(const union mimc_protocol_data *d, size_t *len)
{
	const struct iso14443_3a_data *base = &d->mf_ultralight.iso14443_3a;

	*len = base->uid_len;
	return base->uid;
}

static bool mf_ultralight_equal(const union mimc_protocol_data *a,
				const union mimc_protocol_data *b)
{
	return mf_ultralight_is_equal(&a->mf_ultralight, &b->mf_ultralight);
}

static void mf_ultralight_entry_reset(union mimc_protocol_data *d)
{
	mf_ultralight_reset(&d->mf_ultralight);
}

const struct mimc_protocol_entry mf_ultralight_entry = {
	.id = MIMC_PROTOCOL_MF_ULTRALIGHT,
	.uid = mf_ultralight_uid,
	.is_equal = mf_ultralight_equal,
	.reset = mf_ultralight_entry_reset,
};
