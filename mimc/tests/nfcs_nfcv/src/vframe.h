/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file vframe.h
 *  A request of ISO/IEC 15693-3 as the stack's frame handler gets it: without its CRC_V, the UID
 *  of an addressed request on the air in least significant byte first order.
 */

#ifndef MIMC_TESTS_NFCS_NFCV_VFRAME_H_
#define MIMC_TESTS_NFCS_NFCV_VFRAME_H_

#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/iso15693_3.h>

/** Build the request @p flags, @p cmd, [the UID], @p p into @p out and return its length.
 *  @p uid is in model order (E0 first) or NULL for a request that carries none. A custom
 *  command (@p cmd of A0h and up) takes its manufacturer code from @p p[0] and puts it before the
 *  UID, as the standard has it; the rest of @p p follows the UID.
 */
size_t vframe_build(uint8_t *out, uint8_t flags, uint8_t cmd, const uint8_t *uid, const uint8_t *p,
		    size_t n);

#endif /* MIMC_TESTS_NFCS_NFCV_VFRAME_H_ */
