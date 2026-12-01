/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_buf.h
 *  Static bit/byte frame buffer shared by every mimc layer.
 *
 *  Storage is declared with MIMC_BUF_DEFINE; there is no heap. A buffer is
 *  exclusively owned by its caller, so every function is thread: any. A
 *  failing call returns a negative errno and leaves the buffer unchanged.
 */

#ifndef MIMC_SRC_UTIL_NFC_BUF_H_
#define MIMC_SRC_UTIL_NFC_BUF_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A bit/byte frame buffer: data bytes, one parity bit per byte, and a size in bits. */
struct mimc_buf {
	uint8_t *data;     /**< capacity bytes */
	uint8_t *parity;   /**< DIV_ROUND_UP(capacity, 8) bytes, one bit per data byte */
	uint16_t capacity; /**< bytes */
	uint16_t size_bits; /**< bits in use, at most capacity * 8 */
};

/** Largest capacity a buffer can have so that size_bits fits in 16 bits, bytes (8191). */
#define MIMC_BUF_CAPACITY_MAX (UINT16_MAX / 8U)

/** Token paste in its own macro: the name parameter of MIMC_BUF_DEFINE is never
 *  a ## operand itself (MISRA Rule 20.12). Not for direct use.
 */
#define MIMC_BUF_CAT_(a, b) a##b

/** Define static storage (data + parity) and a struct mimc_buf named @p name.
 *  File scope only. @p cap must be an integer constant expression in 1..MIMC_BUF_CAPACITY_MAX
 *  (build-asserted).
 *  @param name  identifier of the buffer
 *  @param cap   capacity in bytes
 */
#define MIMC_BUF_DEFINE(name, cap)                                                   \
	BUILD_ASSERT(((cap) > 0U) && ((cap) <= MIMC_BUF_CAPACITY_MAX),               \
		     "mimc_buf capacity out of range");                              \
	static uint8_t MIMC_BUF_CAT_(name, _data)[(cap)];                            \
	static uint8_t MIMC_BUF_CAT_(name, _parity)[DIV_ROUND_UP((cap), 8U)];        \
	static struct mimc_buf name = {                                              \
		.data = MIMC_BUF_CAT_(name, _data),                                  \
		.parity = MIMC_BUF_CAT_(name, _parity),                              \
		.capacity = (uint16_t)(cap),                                        \
		.size_bits = 0U,                                                    \
	}

/** Empty the buffer and clear all parity bits.
 *  @param b  caller-owned, filled
 *  @note Thread: any.
 */
void mimc_buf_reset(struct mimc_buf *b);

/** Replace the contents with @p len bytes; all parity bits are cleared.
 *  @param b    caller-owned, filled
 *  @param src  borrowed, @p len bytes
 *  @param len  bytes to copy
 *  @return 0; -EMSGSIZE @p len > capacity; -EINVAL @p src is NULL with @p len > 0
 *  @note Thread: any.
 */
int mimc_buf_set(struct mimc_buf *b, const uint8_t *src, size_t len);

/** Append @p len bytes to a byte-aligned buffer; the parity bits of the added bytes are cleared.
 *  @param b    caller-owned, filled
 *  @param src  borrowed, @p len bytes
 *  @param len  bytes to append
 *  @return 0; -EINVAL the size is not byte-aligned or @p src is NULL with @p len > 0;
 *          -EMSGSIZE the result would exceed capacity
 *  @note Thread: any.
 */
int mimc_buf_append(struct mimc_buf *b, const uint8_t *src, size_t len);

/** Append one byte to a byte-aligned buffer.
 *  @param b  caller-owned, filled
 *  @param v  the byte
 *  @return as mimc_buf_append(): 0; -EINVAL not byte-aligned; -EMSGSIZE full
 *  @note Thread: any.
 */
int mimc_buf_append_byte(struct mimc_buf *b, uint8_t v);

/** Copy size, data and parity of @p src into @p dst.
 *
 *  The parity of @p dst beyond the copied bytes is cleared; copying a buffer onto itself is a
 *  no-op returning 0.
 *
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @return 0; -EMSGSIZE @p src does not fit @p dst's capacity
 *  @note Thread: any.
 */
int mimc_buf_copy(struct mimc_buf *dst, const struct mimc_buf *src);

/** Set the size in bits (short frames, e.g. 7).
 *
 *  Writing into mimc_buf_data() does not change the size: call this afterwards.
 *
 *  @param b     caller-owned, filled
 *  @param bits  new size in bits
 *  @return 0; -EMSGSIZE @p bits exceeds capacity * 8
 *  @note Thread: any.
 */
int mimc_buf_set_size_bits(struct mimc_buf *b, uint16_t bits);

/** Get the size in bits.
 *  @param b  borrowed
 *  @return bits in use
 *  @note Thread: any.
 */
uint16_t mimc_buf_size_bits(const struct mimc_buf *b);

/** Get the size in bytes, rounded up from bits.
 *  @param b  borrowed
 *  @return DIV_ROUND_UP(size in bits, 8)
 *  @note Thread: any.
 */
uint16_t mimc_buf_size_bytes(const struct mimc_buf *b);

/** Get the mutable data pointer.
 *  @param b  borrowed
 *  @return pointer to capacity bytes
 *  @note Thread: any.
 */
uint8_t *mimc_buf_data(struct mimc_buf *b);

/** Get the read-only data pointer.
 *  @param b  borrowed
 *  @return pointer to capacity bytes
 *  @note Thread: any.
 */
const uint8_t *mimc_buf_cdata(const struct mimc_buf *b);

/** Get the parity bit of data byte @p byte_idx.
 *  @param b         borrowed
 *  @param byte_idx  index of the data byte
 *  @return the parity bit; false if @p byte_idx >= capacity
 *  @note Thread: any.
 */
bool mimc_buf_parity(const struct mimc_buf *b, uint16_t byte_idx);

/** Set the parity bit of data byte @p byte_idx.
 *  @param b         caller-owned, filled
 *  @param byte_idx  index of the data byte
 *  @param p         the parity bit
 *  @return 0; -EINVAL @p byte_idx >= capacity
 *  @note Thread: any.
 */
int mimc_buf_set_parity(struct mimc_buf *b, uint16_t byte_idx, bool p);

/** Compare @p n bytes in a time that depends on @p n only (no early exit):
 *  for secrets such as a PWD_AUTH password or the Ultralight C RndB'.
 *  @param a  borrowed, @p n bytes
 *  @param b  borrowed, @p n bytes
 *  @param n  bytes to compare
 *  @return true if equal (also for @p n == 0)
 *  @note Thread: any.
 */
bool mimc_mem_equal_ct(const uint8_t *a, const uint8_t *b, size_t n);

/** Zero @p n bytes with a volatile store so the compiler cannot elide it.
 *  @param p  caller-owned, @p n bytes
 *  @param n  number of bytes to zero
 *  @note Thread: any.
 */
void mimc_wipe(void *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_BUF_H_ */
