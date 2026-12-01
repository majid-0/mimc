/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_util_test_support.h
 *  Util functions only the tests call (CONFIG_MIMC_UTIL_TEST_SUPPORT, which
 *  depends on ZTEST): not compiled into a product image. Private.
 */

#ifndef UTIL_NFC_UTIL_TEST_SUPPORT_H_
#define UTIL_NFC_UTIL_TEST_SUPPORT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(CONFIG_MIMC_UTIL_TEST_SUPPORT)

/** Build a Wi-Fi WPA2-Personal credential record TLV (MIME application/vnd.wfa.wsc).
 *  @param ssid  borrowed, NUL-terminated, 1..32 bytes
 *  @param pass  borrowed, NUL-terminated, 8..63 bytes
 *  @param out   caller-owned, filled on 0
 *  @param cap   bytes available at @p out
 *  @param n     caller-owned, filled on 0: bytes written
 *  @return 0; -EINVAL a NULL argument or a length out of range; -EMSGSIZE the TLV does not
 *          fit @p cap
 *  @note Thread: any.
 */
int mimc_ndef_build_wifi_wpa2(const char *ssid, const char *pass, uint8_t *out, size_t cap,
			     size_t *n);

#endif /* CONFIG_MIMC_UTIL_TEST_SUPPORT */

#ifdef __cplusplus
}
#endif

#endif /* UTIL_NFC_UTIL_TEST_SUPPORT_H_ */
