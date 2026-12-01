/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocol_write.h
 *  What the writer needs from the protocol layer: which protocols have a write mode in this
 *  build, and the view of how far a write got and why it failed. The view is protocol-layer
 *  data: L3 builds struct mimc_write_report from it. A file of its own
 *  (mimc_protocol_write.c). Private to the protocol layer and L3. See API.md.
 */

#ifndef PROTOCOLS_NFC_PROTOCOL_WRITE_H_
#define PROTOCOLS_NFC_PROTOCOL_WRITE_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What one unit of a write is: the values of enum mimc_write_unit (l3/mimc_writer.c checks). */
enum mimc_protocol_write_unit {
	MIMC_PROTOCOL_WRITE_PAGE = 0,  /**< Ultralight page */
	MIMC_PROTOCOL_WRITE_BYTE = 1,  /**< Type 4 NDEF message byte */
	MIMC_PROTOCOL_WRITE_BLOCK = 2, /**< Classic block */
	MIMC_PROTOCOL_WRITE_FILE = 3   /**< DESFire file */
};

/** How far a write got: the fields of struct mimc_write_report that the protocol knows. */
struct mimc_protocol_write_view {
	uint8_t unit;          /**< enum mimc_protocol_write_unit */
	uint8_t reason;        /**< enum mimc_write_reason */
	bool verified;
	bool header_cleared;
	bool cleanup_incomplete;
	uint16_t first;
	uint16_t last;
	uint16_t done;
	uint16_t skipped;
	int32_t at;
	uint16_t detail;
	uint8_t card_type;
	uint8_t uid[10];
	uint8_t uid_len;
};

/** @param p  an MIMC_PROTOCOL_* id
 *  @return true when @p p has a write mode in this build: Ultralight, Type 4, Classic and
 *  DESFire, each when its Kconfig is on; false for any other id, also one out of range
 */
bool mimc_protocol_write_supported(uint8_t p);

#ifdef __cplusplus
}
#endif

#endif /* PROTOCOLS_NFC_PROTOCOL_WRITE_H_ */
