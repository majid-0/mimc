/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocols.h
 *  Private protocol table (the protocol registry): per protocol its name, its
 *  parent and the radio levels/features it needs. L3 reads it to check a
 *  radio's caps before starting a session. Thread: any (const data).
 *  See API.md.
 */

#ifndef MIMC_PROTOCOLS_NFC_PROTOCOLS_H_
#define MIMC_PROTOCOLS_NFC_PROTOCOLS_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_protocol_list.h>
#include <mimc/mimc_types.h>

#include "protocols/mimc_protocol_list_names.h"
#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

struct mimc_protocol_info {
	const char *name;                       /**< Flipper protocol_name */
	uint8_t parent;                         /**< MIMC_PROTOCOL_*; INVALID for a root */
	uint8_t poll_levels[MIMC_TECH_COUNT];    /**< NFC_LEVEL_* the poller runs at */
	uint8_t listen_levels[MIMC_TECH_COUNT];  /**< NFC_LEVEL_* the listener runs at */
	uint32_t listen_features;               /**< MIMC_RADIO_F_* the listener needs */
	/** MIMC_RADIO_F_* the poller needs when its session runs at RAW. L3
	 *  drops RAW from the common poll levels without them, as it drops APDU
	 *  without SET_ATS. Only Classic sets it. Appended.
	 */
	uint32_t poll_raw_features;
};

/** The ".nfc" file hooks of one protocol: the protocol's own typed functions
 *  (<p>_file.h) behind adapters from the model union. Optional hooks are NULL
 *  or false.
 */
struct mimc_protocol_file_ops {
	/** One body line (@p version is the file's); 0, -ENOENT unknown key,
	 *  -ENOSPC, -EBADMSG.
	 */
	int (*load_line)(union mimc_protocol_data *d, const struct mimc_kv_line *l,
			 uint32_t version, struct mimc_file_req *req);
	/** A long hex value starts: 0 with *dst and *cap set, -ENOENT, -EMSGSIZE, -EBADMSG. */
	int (*load_hex_begin)(union mimc_protocol_data *d, const struct mimc_kv_line *key,
			      uint8_t **dst, size_t *cap, struct mimc_file_req *req);
	/** The long hex value of @p key ended after @p n bytes. */
	int (*load_hex_end)(union mimc_protocol_data *d, const struct mimc_kv_line *key, size_t n,
			    struct mimc_file_req *req);
	/** The file ended: are the required keys all there? */
	int (*load_check)(const struct mimc_file_req *req, union mimc_protocol_data *d);
	/** Write the protocol's section (the UID is written by the device header). */
	int (*save)(const union mimc_protocol_data *d, mimc_line_sink sink, void *ctx);
	/** A body line that is not "Key: value" (NULL: -EBADMSG). */
	int (*skip_line)(const struct mimc_file_req *req);
	/** The protocol's name in a Version 2 or 3 file (NULL: none). */
	const char *legacy_name;
	/** A Version 2 or 3 file with any other name is this protocol's (one protocol). */
	bool legacy_fallback;
	/** The file carries the protocol's own "Version" key in its body. */
	bool own_version_key;
};

/** What the card model of one protocol offers to the layers above, by
 *  protocol id. Each protocol defines its entry in its own directory (the
 *  symbol named in mimc_protocol_list.h); adapters turn the model union into the
 *  protocol's own type. Const data: any thread.
 */
struct mimc_protocol_entry {
	uint8_t id; /**< MIMC_PROTOCOL_*, the index of the entry */
	/** The UID of @p d and its length (3A UID, PUPI, IDm or 15693 UID). */
	const uint8_t *(*uid)(const union mimc_protocol_data *d, size_t *len);
	/** Same model contents (the protocol's is_equal). */
	bool (*is_equal)(const union mimc_protocol_data *a, const union mimc_protocol_data *b);
	/** Empty @p d as the protocol's own reset does. */
	void (*reset)(union mimc_protocol_data *d);
};

/* The entry and the file hooks of every protocol, each defined by its protocol. */
MIMC_PROTOCOL_DECLS

/** @return the entry of @p p (static, never freed); NULL if @p p is not a
 *  protocol of this build (out of range, INVALID, or its Kconfig is off)
 */
const struct mimc_protocol_entry *mimc_protocol_entry(uint8_t p);

/** @return the ".nfc" file hooks of @p p (static, never freed); NULL if @p p is not a
 *  protocol of this build. Kept apart from the entry: only an image that reads or
 *  writes ".nfc" files links the file code of every protocol.
 */
const struct mimc_protocol_file_ops *mimc_protocol_file_ops_of(uint8_t p);

/** @return the row of @p p (static, never freed); NULL if @p p is not a
 *  protocol of this build (out of range, INVALID, or its Kconfig is off) */
const struct mimc_protocol_info *mimc_protocol_info(uint8_t p);

/** The registry row of @p p whether or not its protocol is built: the
 *  rows of protocols whose Kconfig is off exist too. For tests and the integration
 *  code; users of a protocol call mimc_protocol_info().
 *  @return the row; NULL if @p p is out of range or MIMC_PROTOCOL_INVALID */
const struct mimc_protocol_info *mimc_protocol_row(uint8_t p);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_NFC_PROTOCOLS_H_ */
