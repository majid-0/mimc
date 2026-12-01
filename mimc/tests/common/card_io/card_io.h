/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file card_io.h
 *  Test-only card and file helpers shared by the suites that load a ".nfc" text
 *  into a card, seed a card file into the RAM storage, or clean up after
 *  themselves. Every helper asserts (test thread).
 */

#ifndef MIMC_TESTS_COMMON_CARD_IO_H_
#define MIMC_TESTS_COMMON_CARD_IO_H_

#include <stddef.h>

#include <mimc/mimc_device.h>

/** Load the ".nfc" @p text (@p len bytes) of the fixture @p name into @p dev through
 *  the push parser, in parts (a line over MIMC_DEVICE_LINE_MAX goes as several
 *  parts). Asserts that the load and the end of the card succeed.
 */
void card_io_load(struct mimc_card *dev, const char *name, const char *text, size_t len);

/** The ".nfc" @p text of the fixture @p fixture becomes the card file @p file in the
 *  RAM storage, as a file copied onto the board would be.
 */
void card_io_seed(const char *file, const char *fixture, const char *text, size_t len);

/** Remove the card file @p file; absent is fine. */
void card_io_remove(const char *file);

/** Empty the keys file (asserts it is empty after). */
void card_io_clear_keys(void);

#endif /* MIMC_TESTS_COMMON_CARD_IO_H_ */
