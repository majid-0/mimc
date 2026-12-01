/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file felica.h
 *  FeliCa card model (JIS X 6319-4, NFC Forum Type 3): IDm, PMm, a Lite block
 *  dump or the systems, areas, services and public blocks of a Standard card
 *  (L2 data model, public). Root protocol (tech F, no parent). Pure data:
 *  every function is thread any and the caller owns the struct. Read and
 *  replay only: no authentication, no MAC, no key (encrypted services are
 *  recorded as not read). Sized by CONFIG_MIMC_FELICA_*. The ".nfc" loader,
 *  frame builder, reader and listener are private (mimc/src/protocols/felica/).
 *  See mimc/src/protocols/felica/API.md.
 */

#ifndef MIMC_PROTOCOLS_FELICA_H_
#define MIMC_PROTOCOLS_FELICA_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Length constants and timing floors.
 *  @ingroup nfc_proto_felica
 */
#define FELICA_IDM_LEN           8U    /**< IDm length in bytes */
#define FELICA_PMM_LEN           8U    /**< PMm length in bytes */
#define FELICA_BLOCK_LEN         16U   /**< block data length in bytes */
#define FELICA_READ_BLOCKS_MAX   4U    /**< blocks in one READ command */
#define FELICA_FRAME_MAX         255U  /**< largest LEN byte (the frame is LEN + 2 CRC_F bytes) */
#define FELICA_FWT_FRAME_MS      5U    /**< floor of every reply wait, in ms */
#define FELICA_LISTEN_MRT_MIN_US 2400U /**< presented MRT floor, in us */

/** Command codes (the response code is the command code + 1).
 *  @ingroup nfc_proto_felica
 */
#define FELICA_CMD_POLL            0x00U /**< POLL (SENSF_REQ) */
#define FELICA_CMD_REQUEST_SERVICE 0x02U /**< Request Service */
#define FELICA_CMD_REQUEST_RESP    0x04U /**< Request Response */
#define FELICA_CMD_READ            0x06U /**< Read Without Encryption */
#define FELICA_CMD_WRITE           0x08U /**< Write Without Encryption */
#define FELICA_CMD_SEARCH_SERVICE  0x0AU /**< Search Service Code */
#define FELICA_CMD_REQUEST_SYSTEM  0x0CU /**< Request System Code */

/** Services of the Lite block dump.
 *  @ingroup nfc_proto_felica
 */
#define FELICA_SERVICE_LITE_RW 0x0009U /**< read/write service */
#define FELICA_SERVICE_LITE_RO 0x000BU /**< read-only service */
/** System code of a Lite card, and the wildcard system code.
 *  @ingroup nfc_proto_felica
 */
#define FELICA_SYSTEM_LITE     0x88B4U /**< Lite system code */
#define FELICA_SYSTEM_ANY      0xFFFFU /**< wildcard */
/** A key version the card did not report (the poller sends no Request Service).
 *  @ingroup nfc_proto_felica
 */
#define FELICA_KEY_VERSION_UNKNOWN 0xFFFFU

/** Service attribute bit 0 = 1: readable without authentication.
 *  @ingroup nfc_proto_felica
 */
#define FELICA_ATTR_PUBLIC 0x01U

/** felica_data.workflow values.
 *  @ingroup nfc_proto_felica
 */
#define FELICA_WORKFLOW_UNKNOWN  0U /**< not read (Plug, Link, unlisted IC) */
#define FELICA_WORKFLOW_LITE     1U /**< Lite / Lite-S block dump */
#define FELICA_WORKFLOW_STANDARD 2U /**< systems, areas, services, public blocks */

/** Blocks of a full Lite / Lite-S dump: 0x00..0x0E, 0x80..0x88, 0x90..0x92, 0xA0.
 *  @ingroup nfc_proto_felica
 */
#define FELICA_LITE_BLOCKS 28U

/** One block with the status flags of the READ that returned it.
 *  @ingroup nfc_proto_felica
 */
struct felica_block {
	uint8_t sf1; /**< status flag 1 of the READ; 00 00 (with sf2) = read */
	uint8_t sf2; /**< status flag 2 of the READ */
	uint8_t data[FELICA_BLOCK_LEN]; /**< block data */
};

/** One service of a system.
 *  @ingroup nfc_proto_felica
 */
struct felica_service {
	uint16_t code;        /**< service code */
	uint8_t attr;         /**< code & 0x3F */
	uint16_t key_version; /**< key version, or FELICA_KEY_VERSION_UNKNOWN */
};

/** One public block read from a service.
 *  @ingroup nfc_proto_felica
 */
struct felica_public_block {
	uint16_t service_code;     /**< service it was read from */
	uint8_t index;             /**< block number within the service */
	struct felica_block block; /**< the block */
};

/** One area of a system's directory tree.
 *  @ingroup nfc_proto_felica
 */
struct felica_area {
	uint16_t code, end, first, last, key_version;
};

/** One system of a Standard card.
 *  @ingroup nfc_proto_felica
 */
struct felica_system {
	uint16_t code, key_version;
	uint8_t area_count, service_count;
	uint16_t public_count; /**< this system's blocks in felica_data.pub */
	struct felica_area area[CONFIG_MIMC_FELICA_MAX_AREAS];          /**< areas */
	struct felica_service service[CONFIG_MIMC_FELICA_MAX_SERVICES]; /**< services */
};

/** FeliCa card model. Caller-owned; no heap. Read past a Kconfig ceiling is a
 *  partial card, not an error (see truncated).
 *  @ingroup nfc_proto_felica
 */
struct felica_data {
	uint8_t idm[FELICA_IDM_LEN], pmm[FELICA_PMM_LEN];
	uint8_t workflow; /**< FELICA_WORKFLOW_* */
	uint8_t blocks_total, blocks_read;
	struct felica_block lite[CONFIG_MIMC_FELICA_MAX_BLOCKS]; /**< Lite block dump */
	uint8_t system_count;        /**< valid entries of system[] */
	struct felica_system system[CONFIG_MIMC_FELICA_MAX_SYSTEMS]; /**< Standard systems */
	uint16_t public_count; /**< blocks in pub[]; systems own consecutive runs */
	/** public blocks read */
	struct felica_public_block pub[CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS];
	/** ceiling hits of the last read, saturating (not saved, not compared) */
	uint8_t truncated;
};

/** @var felica_area::code
 *  Area code (start).
 */
/** @var felica_area::end
 *  Area end code.
 */
/** @var felica_area::first
 *  Index in system.service[] of the first service listed after the area.
 */
/** @var felica_area::last
 *  Index in system.service[] of the last service listed under the area; 0
 *  if none.
 */
/** @var felica_area::key_version
 *  Key version, or FELICA_KEY_VERSION_UNKNOWN.
 */
/** @var felica_system::code
 *  System code.
 */
/** @var felica_system::key_version
 *  Key version, or FELICA_KEY_VERSION_UNKNOWN.
 */
/** @var felica_system::area_count
 *  Valid entries of area[].
 */
/** @var felica_system::service_count
 *  Valid entries of service[].
 */
/** @var felica_data::idm
 *  IDm of the card.
 */
/** @var felica_data::pmm
 *  PMm of the card.
 */
/** @var felica_data::blocks_total
 *  Lite: blocks the card has.
 */
/** @var felica_data::blocks_read
 *  Lite: blocks read into lite[].
 */

/** Set every field to zero (workflow UNKNOWN).
 *  @param d  caller-owned, filled
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
void felica_reset(struct felica_data *d);

/** Compare two card models in everything the ".nfc" file keeps: idm, pmm,
 *  workflow, blocks_total and blocks_read, the Lite blocks, the systems (code,
 *  key version, counts, areas, services) and the public blocks. truncated is
 *  not compared.
 *  @param a  borrowed
 *  @param b  borrowed
 *  @return true if equal
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
bool felica_is_equal(const struct felica_data *a, const struct felica_data *b);

/** Derive the workflow from the PMm IC byte (pmm[1]): 0xF0..0xF2 Lite,
 *  0x48 or below and 0xA2 Standard, else UNKNOWN.
 *  @param pmm  borrowed; FELICA_PMM_LEN bytes
 *  @return FELICA_WORKFLOW_*
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
uint8_t felica_workflow_by_pmm(const uint8_t pmm[FELICA_PMM_LEN]);

/** Name the IC from pmm[1] (and pmm[0] for 0xFF), as the Flipper Zero firmware's IC table does
 *  (display newlines replaced by blanks).
 *  @param d  borrowed
 *  @return a static string, never NULL; "Unknown IC" for an unlisted code
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
const char *felica_ic_name(const struct felica_data *d);

/** Compute the maximum response time of one command class:
 *  302.08 us * ((B + 1) + n * (A + 1)) * 4^E rounded up, with A = bits 0..2,
 *  B = bits 3..5 and E = bits 6..7 of @p mrt_byte (0x48, 1 gives 3625;
 *  0x00, 1 gives 605).
 *  @param mrt_byte  the PMm MRT byte of the command class
 *  @param n         number of units (blocks or services)
 *  @return the time in microseconds
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
uint32_t felica_mrt_us(uint8_t mrt_byte, uint8_t n);

/** Map a Lite block number to its lite[] index (0x00..0x0E to 0..14,
 *  0x80..0x88 to 15..23, 0x90..0x92 to 24..26, 0xA0 to 27).
 *  @param num  block number
 *  @return the index, or -1 if it is not a Lite block
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
int felica_lite_index(uint8_t num);

/** Map a lite[] index to its Lite block number.
 *  @param idx  index, below FELICA_LITE_BLOCKS
 *  @return the block number, or 0xFF if @p idx is out of range
 *  @note Thread: any.
 *  @ingroup nfc_proto_felica
 */
uint8_t felica_lite_number(uint8_t idx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_FELICA_H_ */
