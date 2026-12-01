/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_file.h
 *  Types shared by the ".nfc" text writer and the strict loader.
 *
 *  The line sink and the required-key progress. Included by <mimc/mimc_device.h>; the
 *  protocols' private file I/O uses it without the device. Plain types: usable from any
 *  thread. See mimc/src/device/API.md.
 *
 *  @ingroup nfc_api_device
 */

#ifndef MIMC_NFC_FILE_H_
#define MIMC_NFC_FILE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Longest ".nfc" line part, in bytes, without a line ending, and the longest line
 *  given whole. A longer line comes in parts (mimc_card_parse_part):
 *  a comment or an unknown key is skipped, a hex value may stream into the
 *  model, anything else is -EMSGSIZE.
 *  @ingroup nfc_api_device
 */
#define MIMC_DEVICE_LINE_MAX 255U

/** Longest key of a streamed long line, in bytes, e.g. DESFire's
 *  "Application 0a0b0c File 255" (27 B). A longer key that would stream is
 *  -EMSGSIZE; a long line of an unknown key of any length is skipped.
 *  @ingroup nfc_api_device
 */
#define MIMC_DEVICE_KEY_MAX 32U

/** Receives a ".nfc" line in one or more parts.
 *
 *  A line of at most MIMC_DEVICE_LINE_MAX bytes is one part with @p eol true; a longer
 *  line's first part is its first MIMC_DEVICE_LINE_MAX bytes.
 *
 *  @param ctx   the ctx given to the serializer or cat call
 *  @param part  borrowed; @p len bytes, no '\n' and no NUL terminator; valid during the call
 *               only
 *  @param len   bytes in @p part, at most MIMC_DEVICE_LINE_MAX
 *  @param eol   true on the last part of the line (the line ends after it)
 *  @return 0 to continue; a negative errno stops the save and is returned
 *          by the serializer unchanged
 *  @ingroup nfc_api_device
 */
typedef int (*mimc_line_sink)(void *ctx, const char *part, size_t len, bool eol);

/** Required-key progress of a strict load. Internal: the bits
 *  and counters are defined by the device's protocol; do not touch.
 *  @ingroup nfc_api_device
 */
struct mimc_file_req {
	uint32_t seen;        /**< required keys seen (protocol-defined bits) */
	uint32_t next_index;  /**< next indexed line expected (e.g. "Page n") */
	uint32_t format;      /**< protocol "Data format version"; 0 if absent */
};

#ifdef __cplusplus
}
#endif

#endif /* MIMC_NFC_FILE_H_ */
