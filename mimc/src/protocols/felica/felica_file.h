/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file felica_file.h
 *  Private ".nfc" text I/O for the FeliCa model (the model is
 *  public in <mimc/protocols/felica.h>, file parsing stays private). Flipper
 *  data format version 4 on save; versions 1..4 on load. The
 *  "Directory Tree" text is not written, and its continuation lines are
 *  skipped on load. Thread: any. See API.md.
 */

#ifndef MIMC_PROTOCOLS_FELICA_FELICA_FILE_H_
#define MIMC_PROTOCOLS_FELICA_FELICA_FILE_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_file.h>
#include <mimc/protocols/felica.h>

#include "util/mimc_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Data format version written. */
#define FELICA_FILE_VERSION 4U

/** Upper bound, in bytes (LF endings), of the protocol part of the ".nfc"
 *  file felica_save writes at the Kconfig ceilings (Lite dump or Standard
 *  card, the larger), without the device header: Filetype, Version, the
 *  types comment, Device type and UID add at most 320 B plus
 *  MIMC_PROTOCOL_TYPES_ISODEP_LEN and MIMC_PROTOCOL_TYPES_P5_LEN. A bound, not
 *  an exact length. */
#define FELICA_FILE_LITE_MAX                                                                    \
	((size_t)230U + ((size_t)CONFIG_MIMC_FELICA_MAX_BLOCKS * 67U))
#define FELICA_FILE_STANDARD_MAX                                                                \
	((size_t)230U +                                                                         \
	 ((size_t)CONFIG_MIMC_FELICA_MAX_SYSTEMS *                                            \
	  ((size_t)170U + ((size_t)CONFIG_MIMC_FELICA_MAX_AREAS * 95U) +                      \
	   ((size_t)CONFIG_MIMC_FELICA_MAX_SERVICES * 105U))) +                               \
	 ((size_t)CONFIG_MIMC_FELICA_MAX_PUBLIC_BLOCKS * 100U))
#define FELICA_FILE_TEXT_MAX                                                                    \
	(((size_t)320U) + ((FELICA_FILE_LITE_MAX > FELICA_FILE_STANDARD_MAX)                    \
				   ? FELICA_FILE_LITE_MAX                                       \
				   : FELICA_FILE_STANDARD_MAX))

/** Consume one ".nfc" line of the FeliCa section: "UID", "Data format
 *  version", "Manufacture id", "Manufacture parameter", "IC Type" (ignored),
 *  "Directory Tree" (ignored), Lite "Blocks total", "Blocks read", "Block n";
 *  Standard "System found", "System nn", "Area found", "Area nnn",
 *  "Service found", "Service nnn", "Public blocks read", "Block nnnn".
 *  Lines are in the order the save writes them. "Data format version" comes
 *  before "Manufacture parameter" (it decides the workflow: version 1 is all
 *  Lite). Items past a Kconfig ceiling are consumed and dropped.
 *  @return 0 consumed; -ENOENT not a FeliCa key; -EBADMSG a bad value, a key
 *          out of order or repeated; -ENOSPC "Blocks total" over the model
 *  @param d    caller-owned, filled (partial on error)
 *  @param l    borrowed
 *  @param req  caller-owned, updated on 0 */
int felica_load_line_req(struct felica_data *d, const struct mimc_kv_line *l, uint32_t version,
			 struct mimc_file_req *req);

/** A line without ':' (so no key). Skipped (0) only inside the value of a
 *  "Directory Tree" key, i.e. after that key and before the next key; else
 *  -EBADMSG. The device parser calls it for a line mimc_kv_parse_line refuses
 *  with -EBADMSG in the body.
 *  @return 0 skipped; -EBADMSG not a continuation line
 *  @param req borrowed */
int felica_load_skip_line(const struct mimc_file_req *req);

/** Required keys: Data format version, Manufacture id, Manufacture parameter;
 *  Lite also Blocks total, Blocks read and every Block n < total; Standard
 *  also System found and at least one System.
 *  @return 0, or -EBADMSG */
int felica_load_check(const struct mimc_file_req *req, const struct felica_data *d);

/** Long-line hooks (mimc_card_parse_part): no FeliCa line streams.
 *  begin: -EMSGSIZE for a FeliCa key, -ENOENT any other (skipped).
 *  end: never reached, -EBADMSG. */
int felica_load_hex_begin(struct felica_data *d, const struct mimc_kv_line *key, uint8_t **dst,
			  size_t *cap, struct mimc_file_req *req);
int felica_load_hex_end(struct felica_data *d, const struct mimc_kv_line *key, size_t n,
			struct mimc_file_req *req);

/** Write the FeliCa section (Flipper felica_save, data format version 4;
 *  no Directory Tree). An UNKNOWN workflow writes the header keys only.
 *  @return 0; -EFBIG blocks_total, system_count, a count or public_count over
 *          the model (nothing is written); the sink's error
 *  @param d borrowed */
int felica_save(const struct felica_data *d, mimc_line_sink sink, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_FELICA_FELICA_FILE_H_ */
