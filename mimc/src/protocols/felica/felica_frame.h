/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file felica_frame.h
 *  Private FeliCa frame helpers (JIS X 6319-4): LEN, command code, IDm,
 *  parameters, CRC_F. At RAW the CRC_F is ours; at FRAME (a chip radio)
 *  the chip adds and checks it, and the frame keeps its LEN. Thread: any.
 */

#ifndef MIMC_PROTOCOLS_FELICA_FELICA_FRAME_H_
#define MIMC_PROTOCOLS_FELICA_FELICA_FRAME_H_

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/felica.h>

#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Build [LEN][cmd][IDm if @p idm][params] + CRC_F into @p tx (replaced).
 *  LEN = 1 + 1 + (idm ? 8 : 0) + n, the byte count without the CRC_F.
 *  @return 0; -EMSGSIZE LEN would exceed FELICA_FRAME_MAX or the frame does
 *          not fit @p tx; -EINVAL NULL tx, or params NULL with n > 0
 *  @param tx caller-owned  @param idm 8 bytes or NULL  @param params borrowed */
int felica_frame_build(struct mimc_buf *tx, uint8_t cmd, const uint8_t *idm,
		       const uint8_t *params, size_t n);

/** Check a received frame: whole bytes, >= 4, LEN == bytes - 2, valid CRC_F.
 *  @return 0 with @p rsp_code, @p payload (bytes after the code, no CRC_F) and
 *          @p n set; -EIO otherwise
 *  @param rx borrowed; the payload points into it */
int felica_frame_parse(const struct mimc_buf *rx, uint8_t *rsp_code, const uint8_t **payload,
		       size_t *n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_FELICA_FELICA_FRAME_H_ */
