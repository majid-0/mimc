/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <errno.h>

#include <zephyr/ztest.h>

#include "util/mimc_kv.h"
#include "fixtures.h"
#include "protocols/mf_ultralight/mf_ultralight_file.h"

/* Real fixtures; the trailing 0 only terminates the array (not part of the text). */
static const char fx_ntag213_locked[] = {
#include "Ntag213_locked_nfc.inc"
	0x00
};
static const char fx_ntag215[] = {
#include "Ntag215_nfc.inc"
	0x00
};
static const char fx_ntag216[] = {
#include "Ntag216_nfc.inc"
	0x00
};
static const char fx_ul11[] = {
#include "Ultralight_11_nfc.inc"
	0x00
};
static const char fx_ul21[] = {
#include "Ultralight_21_nfc.inc"
	0x00
};
static const char fx_ulc[] = {
#include "Ultralight_C_nfc.inc"
	0x00
};
static const char fx_ul_aes[] = {
#include "MfUltralight_AES_nfc.inc"
	0x00
};
static const char fx_ul_i2c_1k[] = {
#include "MfUltralight_NTAG_I2C_1K_nfc.inc"
	0x00
};
static const char fx_ntag210[] = {
#include "MfUltralight_NTAG210_nfc.inc"
	0x00
};
static const char fx_ntag212[] = {
#include "MfUltralight_NTAG212_nfc.inc"
	0x00
};
static const char fx_nano[] = {
#include "MfUltralight_Nano_nfc.inc"
	0x00
};
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
static const char fx_ul_i2c_plus_2k[] = {
#include "MfUltralight_NTAG_I2C_Plus_2K_nfc.inc"
	0x00
};
#endif

#define FX(id, arr, nm) [id] = {.name = (nm), .text = (arr), .len = sizeof(arr) - 1U}

const struct fixture fixtures[FX_COUNT] = {
	FX(FX_NTAG213_LOCKED, fx_ntag213_locked, "Ntag213_locked"),
	FX(FX_NTAG215, fx_ntag215, "Ntag215"),
	FX(FX_NTAG216, fx_ntag216, "Ntag216"),
	FX(FX_UL11, fx_ul11, "Ultralight_11"),
	FX(FX_UL21, fx_ul21, "Ultralight_21"),
	FX(FX_ULC, fx_ulc, "Ultralight_C"),
	FX(FX_UL_AES, fx_ul_aes, "MfUltralight_AES"),
	FX(FX_UL_I2C_1K, fx_ul_i2c_1k, "MfUltralight_NTAG_I2C_1K"),
	FX(FX_NTAG210, fx_ntag210, "MfUltralight_NTAG210"),
	FX(FX_NTAG212, fx_ntag212, "MfUltralight_NTAG212"),
	FX(FX_NANO, fx_nano, "MfUltralight_Nano"),
#if defined(CONFIG_MIMC_MF_ULTRALIGHT_I2C_2K)
	FX(FX_UL_I2C_PLUS_2K, fx_ul_i2c_plus_2k, "MfUltralight_NTAG_I2C_Plus_2K"),
#endif
};

int fixture_load(enum fixture_id id, struct mf_ultralight_data *out)
{
	struct mimc_kv_reader r;
	struct mimc_kv_line l;
	uint32_t version = 0U;
	int ret;

	mf_ultralight_reset(out);
	mimc_kv_reader_init(&r, fixtures[id].text, fixtures[id].len);
	while ((ret = mimc_kv_next(&r, &l)) == 0) {
		if (mimc_kv_key_is(&l, "Version")) {
			ret = mimc_kv_u32(&l, &version);
		} else {
			ret = mf_ultralight_load_line(out, &l, version);
			if (ret == -ENOENT) {
				ret = 0; /* "Filetype" and other device-level keys */
			}
		}
		if (ret != 0) {
			TC_PRINT("%s: key '%.*s' gave %d\n", fixtures[id].name, (int)l.key_len,
				 l.key, ret);
			return ret;
		}
	}
	return (ret == -ENOENT) ? 0 : ret;
}
