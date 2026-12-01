/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_crc.h
 *  CRC helpers: ISO/IEC 14443-3 type A (CRC_A), type B / ISO/IEC 15693 (CRC_B,
 *  CRC-16/X-25), FeliCa (CRC_F, CRC-16/XMODEM) and the DESFire EV1 enciphered
 *  mode CRC-32 (reflected, init 0xFFFFFFFF, no final XOR).
 *
 *  CRC_A: init 0x6363, no final XOR. On air the low CRC byte is sent first
 *  (so is CRC_B); CRC_F is sent high byte first. The buffer
 *  helpers operate on byte-aligned struct mimc_buf frames only; a failing call
 *  returns a negative errno and leaves the buffer unchanged. Every function is
 *  thread: any (the caller owns the buffer).
 */

#ifndef MIMC_SRC_UTIL_NFC_CRC_H_
#define MIMC_SRC_UTIL_NFC_CRC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the CRC_A trailer in bytes. */
#define MIMC_CRC_A_SIZE 2U

/** CRC_A over @p len bytes. Thread: any.
 *  @return the CRC; byte 0 on air is the low byte. @p data may be NULL only if @p len is 0
 *  @param data  borrowed, @p len bytes
 *  @param len   bytes in @p data
 */
uint16_t mimc_crc_a(const uint8_t *data, size_t len);

/** Append CRC_A (low byte first) over the whole frame. Thread: any.
 *  @return 0, -EINVAL if not byte-aligned, -EMSGSIZE if there is no room for 2 more bytes
 *  @param b  caller-owned, filled */
int mimc_crc_a_append(struct mimc_buf *b);

/** Verify the trailing CRC_A of a received frame. Thread: any.
 *  @return true if the frame is byte-aligned, at least 3 bytes, and the CRC matches
 *  @param b  borrowed */
bool mimc_crc_a_check(const struct mimc_buf *b);

/** Drop the last 2 bytes (the CRC) without verifying them. Thread: any.
 *  @return 0, -EINVAL if not byte-aligned or fewer than 2 bytes
 *  @param b  caller-owned, filled */
int mimc_crc_a_trim(struct mimc_buf *b);

/** Size of the CRC_B trailer in bytes (also ISO/IEC 15693, low byte first on air). */
#define MIMC_CRC_B_SIZE 2U
/** Size of the CRC_F trailer in bytes (high byte first on air). */
#define MIMC_CRC_F_SIZE 2U

/** CRC_B (CRC-16/X-25: reflected poly 0x8408, init 0xFFFF, xorout 0xFFFF). Thread: any.
 *  @return the CRC; byte 0 on air is the low byte. @p data may be NULL only if @p len is 0
 *  @param data  borrowed, @p len bytes
 *  @param len   bytes in @p data
 */
uint16_t mimc_crc_b(const uint8_t *data, size_t len);

/** Append CRC_B (low byte first). Thread: any.
 *  @return 0, -EINVAL if not byte-aligned, -EMSGSIZE if no room (buffer unchanged)
 *  @param b  caller-owned, filled */
int mimc_crc_b_append(struct mimc_buf *b);

/** Verify the trailing CRC_B. Thread: any.
 *  @return true if byte-aligned, at least 3 bytes, and the CRC matches
 *  @param b  borrowed */
bool mimc_crc_b_check(const struct mimc_buf *b);

/** Verify then drop the trailing CRC_B. Thread: any.
 *  @return 0, -EINVAL if not byte-aligned or under 3 bytes, -EBADMSG on a bad CRC (b unchanged)
 *  @param b  caller-owned, filled */
int mimc_crc_b_trim(struct mimc_buf *b);

/** CRC_F (CRC-16/XMODEM: poly 0x1021, init 0x0000, no reflection, xorout 0). Thread: any.
 *  @return the CRC; byte 0 on air is the high byte. @p data may be NULL only if @p len is 0
 *  @param data  borrowed, @p len bytes
 *  @param len   bytes in @p data
 */
uint16_t mimc_crc_f(const uint8_t *data, size_t len);

/** CRC-32 (reflected poly 0xEDB88320, init 0xFFFFFFFF, no final XOR), the
 *  DESFire EV1 enciphered-mode checksum. Thread: any.
 *  @return the CRC; on air the four bytes are little-endian. @p data may be
 *          NULL only if @p len is 0
 *  @param data  borrowed, @p len bytes
 *  @param len   bytes in @p data
 */
uint32_t mimc_crc32(const uint8_t *data, size_t len);

/** Append CRC_F (high byte first). Thread: any.
 *  @return 0, -EINVAL if not byte-aligned, -EMSGSIZE if no room (buffer unchanged)
 *  @param b  caller-owned, filled */
int mimc_crc_f_append(struct mimc_buf *b);

/** Verify the trailing CRC_F. Thread: any.
 *  @return true if byte-aligned, at least 3 bytes, and the CRC matches
 *  @param b  borrowed */
bool mimc_crc_f_check(const struct mimc_buf *b);

/** Verify then drop the trailing CRC_F. Thread: any.
 *  @return 0, -EINVAL if not byte-aligned or under 3 bytes, -EBADMSG on a bad CRC (b unchanged)
 *  @param b  caller-owned, filled */
int mimc_crc_f_trim(struct mimc_buf *b);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_CRC_H_ */
