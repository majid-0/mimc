/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_keys_test.h
 *  Test-only raw-write seam (CONFIG_MIMC_KEYS_TEST_RAW): writes the keys
 *  file without validation, so a test can make a malformed file and drive
 *  the "bad line" paths that nfc keys add never lets through. Empty unless
 *  that symbol is set (it depends on ZTEST: never in a product build).
 *  Private: the keys module and the app tests include it as
 *  "keys/mimc_keys_test.h". Thread: not a worker (it takes the storage
 *  lock). See mimc/src/keys/API.md.
 */

#ifndef MIMC_KEYS_NFC_KEYS_TEST_H_
#define MIMC_KEYS_NFC_KEYS_TEST_H_

#if defined(CONFIG_MIMC_KEYS_TEST_RAW)

#ifdef __cplusplus
extern "C" {
#endif

/** Replace the whole keys file with the bytes of @p text: no validation, no
 *  newline added; "" leaves no file (an empty keys file is removed).
 *  Resets the error line and the reader state, as every keys call does.
 *  @return 0; -EINVAL @p text is NULL; -EDEADLK on a worker; else the
 *          storage error (the old file stays)
 */
int mimc_keys_test_put_raw(const char *text);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_MIMC_KEYS_TEST_RAW */

#endif /* MIMC_KEYS_NFC_KEYS_TEST_H_ */
