/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef SAMPLE_H_
#define SAMPLE_H_

#include <stddef.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

/** Wait up to @p timeout for a tag on @p radio, read it, and write what it holds
 *  to @p out as text (NUL-terminated, one line per "\n"):
 *    Tag: <protocol> UID <hex>
 *    Record <n>: <T|U> <text or URI>   (other types: the TNF and the payload length)
 *    No NDEF message | Bad NDEF message | No tag
 *
 *  @return 0 (also for a tag without NDEF); -ETIMEDOUT no tag (the text is "No tag");
 *          -EBADMSG a malformed message (the text ends with "Bad NDEF message");
 *          -ENOSPC @p out is too small; else the clone flow's error.
 */
int sample_read_once(const struct device *radio, k_timeout_t timeout, char *out, size_t cap);

#endif /* SAMPLE_H_ */
