/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* clone_replay: the three app services (clone, replay, verify) in one page.
 * Each step prints one line with printk: the protocols, the UID and the stage
 * that failed. Never a block, a page or a key.
 */

#ifndef SAMPLE_CLONE_REPLAY_H_
#define SAMPLE_CLONE_REPLAY_H_

#include <stdbool.h>

#include <zephyr/device.h>
#include <zephyr/kernel.h>

/* Time for scan and read together, of each clone and verify of main.c. */
#define SAMPLE_READ_TIMEOUT K_SECONDS(10)

/* Read the first card on @p reader and save it as @p name.
 * Prints "Cloned <name>: <protocols> <UID label> <uid>", or "No tag",
 * "Scan failed: <err>", "Keys file error: <err>", "Read failed: <err>",
 * "Save failed: <err>". Returns the service's code.
 */
int sample_clone(const struct device *reader, const char *name, k_timeout_t timeout);

/* Emulate the stored card @p name on @p card_radio. Prints "Replaying <name>"
 * or "Replay failed: <err>". A NULL @p card_radio (a board with one radio)
 * prints "One radio: replay skipped" and returns 0.
 */
int sample_replay(const struct device *card_radio, const char *name);

/* Stop the replay on @p card_radio; a card a reader changed is saved back.
 * Prints "Changed by the reader: saved", "Replay stopped" or
 * "Save back failed: <err>". A NULL @p card_radio: 0, nothing printed.
 * @p changed is set on every return.
 */
int sample_stop(const struct device *card_radio, bool *changed);

/* Read the card on @p reader and compare it with the stored card @p name.
 * Prints "Same card" or "Different card" (both return 0, @p equal set), or
 * "Load failed: <err>" and the clone's failure lines.
 */
int sample_verify(const struct device *reader, const char *name, bool *equal);

#endif /* SAMPLE_CLONE_REPLAY_H_ */
