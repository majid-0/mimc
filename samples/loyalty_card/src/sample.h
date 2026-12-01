/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* loyalty_card: a stamp counter kept in an NDEF text record "stamps=<n>" on an NTAG. */

#ifndef LOYALTY_CARD_SAMPLE_H_
#define LOYALTY_CARD_SAMPLE_H_

#include <stddef.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Largest counter the record holds (four decimal digits). */
#define SAMPLE_COUNT_MAX 9999U

/** Largest NDEF message TLV the sample builds, bytes (the NTAG216 user area is 888). */
#define SAMPLE_MSG_MAX 900U

/**
 * Add one stamp to the tag on @p radio.
 *
 * Reads the tag whole and finds its text record "stamps=<n>" (no NDEF, or no such record:
 * start at 0). A counter that is not a decimal 0..9999, or a message that does not parse
 * (a half-written one, see README "Limits"), is refused with -EBADMSG and nothing is
 * written. Other records are kept. Then it writes the message with "stamps=<n+1>",
 * and the library reads every page back and compares it.
 *
 * @param radio  borrowed reader radio
 * @param count  filled with the new count on 0 only
 * @return 0; -ETIMEDOUT no tag; -EBADMSG the tag's message or counter is bad (nothing
 *         written); -ERANGE the counter is already 9999; -EMSGSIZE the new message does
 *         not fit the tag; -ENOTSUP not an NTAG the library writes; the writer's error
 *         (-EACCES locked, -EIO read-back differs or the tag left during the write)
 */
int sample_stamp(const struct device *radio, uint32_t *count);

/**
 * Wait until no tag answers on @p radio (the tag was taken away), for at most @p timeout.
 * @return 0 when the tag is gone; -ETIMEDOUT when it is still there
 */
int sample_wait_removed(const struct device *radio, k_timeout_t timeout);

/**
 * Format what main prints for @p rc and @p count: "Stamps: <n>" (and "\nReward" at every
 * multiple of 10), "No tag" or "Stamp not saved: <errno name>".
 */
void sample_format_result(char *out, size_t cap, uint32_t count, int rc);

#ifdef __cplusplus
}
#endif

#endif /* LOYALTY_CARD_SAMPLE_H_ */
