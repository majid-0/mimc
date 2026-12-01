/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* emulate_tag: the sample's two calls, kept apart from main() so a test can drive them. */

#ifndef SAMPLE_EMULATE_TAG_SAMPLE_H_
#define SAMPLE_EMULATE_TAG_SAMPLE_H_

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/device.h>

/** Longest URI the sample serves, bytes (a short NDEF record). */
#define SAMPLE_URI_MAX 250U

/** The UID the emulated tag shows (7 bytes). */
#define SAMPLE_UID_LEN 7U

/** Emulate one URI record @p uri as a Type 4 Tag on @p radio.
 *  @return 0; -EINVAL NULL or empty argument; -EMSGSIZE @p uri over SAMPLE_URI_MAX, or the
 *          message does not fit the card model (nothing is emulated); -EBUSY already emulating;
 *          else mimc_listener_start()'s
 */
int sample_emulate_start(const struct device *radio, const char *uri);

/** True once a reader has selected the emulated tag since the last start. */
bool sample_emulate_was_read(void);

/** Stop emulating on @p radio.
 *  @param was_read  may be NULL; filled: a reader selected the tag since the start
 *  @return 0 (also when nothing was started); else mimc_listener_stop()'s
 */
int sample_emulate_stop(const struct device *radio, bool *was_read);

#endif /* SAMPLE_EMULATE_TAG_SAMPLE_H_ */
