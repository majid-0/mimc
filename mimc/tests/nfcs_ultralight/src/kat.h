/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Known-answer nonces for the Ultralight C handshake (a hook on the Zephyr CSPRNG, which
 * main.c wraps: TEST_RULES T10). kat_begin() makes the next @p n requests of 8 bytes (the
 * Ultralight C RndB and RndA) answer first[i], first[i] + 1, ... first[i] + 7; the requests
 * after those, and every other length, take the generator the test has set up.
 */

#ifndef MIMC_TESTS_NFCS_ULTRALIGHT_KAT_H_
#define MIMC_TESTS_NFCS_ULTRALIGHT_KAT_H_

#include <stddef.h>
#include <stdint.h>

/** Give the next @p n 8-byte requests the sequences that start at @p first[0..n-1] (n <= 4). */
void kat_begin(const uint8_t *first, size_t n);

/** Back to the generator; also called after every case. */
void kat_reset(void);

/** The next requests of 16 bytes (the Ultralight AES RndA) answer @p rnd_a; NULL: the generator. */
void kat_aes_rnd_a(const uint8_t *rnd_a);

#endif /* MIMC_TESTS_NFCS_ULTRALIGHT_KAT_H_ */
