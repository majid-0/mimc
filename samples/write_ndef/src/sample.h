/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* write_ndef: write one URL or text record to an NTAG and confirm it. */

#ifndef WRITE_NDEF_SAMPLE_H_
#define WRITE_NDEF_SAMPLE_H_

#include <stddef.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The record the sample writes. */
enum sample_kind {
	SAMPLE_KIND_URL,  /**< one URI record */
	SAMPLE_KIND_TEXT  /**< one Text record, language "en" */
};

/** Largest NDEF message TLV the sample builds, bytes (the NTAG216 user area is 888). */
#define SAMPLE_MSG_MAX 900U

/**
 * Write one NDEF record to the tag on @p radio and confirm it.
 *
 * Builds the message first (nothing touches the radio if it does not fit), reads the tag
 * whole, replaces its user pages with the message (the rest zero), writes them back and
 * lets the library read every page back and compare it (the writer's verify step).
 * The tag is changed for good: the sample writes unprotected tags only.
 *
 * @param radio    borrowed reader radio
 * @param kind     URL or text
 * @param text     NUL-terminated URL or text, borrowed
 * @param timeout  for finding the tag, and again for the write
 * @return 0; -ETIMEDOUT no tag; -EMSGSIZE the message does not fit the buffer or the tag
 *         (nothing written); -ENOTSUP not an NTAG the library writes; the writer's error
 *         (-EACCES locked, -EFBIG, -EIO read-back differs or the tag left during the write)
 */
int sample_write_ndef(const struct device *radio, enum sample_kind kind, const char *text,
		      k_timeout_t timeout);

/**
 * Format the line main prints for @p rc: "Wrote <text>", "No tag" or
 * "Write failed: <errno name>".
 */
void sample_format_result(char *out, size_t cap, const char *text, int rc);

#ifdef __cplusplus
}
#endif

#endif /* WRITE_NDEF_SAMPLE_H_ */
