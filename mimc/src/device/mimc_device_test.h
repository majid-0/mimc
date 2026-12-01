/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_device_test.h
 *  Test-only stream seam (CONFIG_MIMC_DEVICE_TEST_STREAM):
 *  the reserved "Test stream" keys run the long-line hex streaming path of
 *  mimc_card_parse_part before any protocol has a streamable key. Empty
 *  unless that symbol is set (it depends on ZTEST: never in a product
 *  build). Private: the device module and its tests include it as
 *  "device/mimc_device_test.h". Thread: the test's; not locked. See
 *  mimc/src/device/API.md "Long lines".
 */

#ifndef MIMC_DEVICE_NFC_DEVICE_TEST_H_
#define MIMC_DEVICE_NFC_DEVICE_TEST_H_

#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The seam's key, and the prefix of every key it takes: "Test stream",
 *  "Test stream 2", ... (a test can pick a key of any length up to and past
 *  MIMC_DEVICE_KEY_MAX). */
#define MIMC_DEVICE_TEST_STREAM_KEY "Test stream"

/** Register the seam's buffers (NULL turns that side off).
 *  Load: a line whose key starts with "Test stream", in the body (any
 *  protocol, before the protocol's own keys), short or long, decodes into
 *  @p in[0..cap); more than @p cap bytes is -ENOTSUP. Save:
 *  mimc_card_serialize appends "Test stream" with @p out[0..n)
 *  (mimc_kv_write_hex_parts) after the protocol's lines.
 *  @param in borrowed until the next call  @param out borrowed likewise */
void mimc_device_test_stream(uint8_t *in, size_t cap, const uint8_t *out, size_t n);

/** @return the byte count of the last "Test stream" value loaded (stops at
 *  cap + 1); 0 if none since the last mimc_device_test_stream call.
 */
size_t mimc_device_test_stream_loaded(void);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_MIMC_DEVICE_TEST_STREAM */

#endif /* MIMC_DEVICE_NFC_DEVICE_TEST_H_ */
