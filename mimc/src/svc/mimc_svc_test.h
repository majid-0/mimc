/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_svc_test.h
 *  Test-only seam: hold the module lock of mimc_svc_read_card() (mimc_svc_priv.h) from a test,
 *  so a missing lock is seen with the L3 poll claim free, see that the key buffer is wiped
 *  and that the rows of a replay are, and read a stop's result as a failed clean-up.
 *  Empty unless CONFIG_ZTEST: never in a product build. Private: svc tests include it as
 *  "svc/mimc_svc_test.h". See API.md.
 */

#ifndef MIMC_SVC_NFC_SVC_TEST_H_
#define MIMC_SVC_NFC_SVC_TEST_H_

#if defined(CONFIG_ZTEST)

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Try to take the module lock, as mimc_svc_read_card() does (never blocks).
 *  @return true: taken (give it back with mimc_svc_test_lock_give()); false: already held
 */
bool mimc_svc_test_lock_take(void);

/** Give back the module lock taken with mimc_svc_test_lock_take(). */
void mimc_svc_test_lock_give(void);

/** Read the stop after a scan, a read or a list that succeeded as @p err: the first @p skip such
 *  stops keep their own result, the next one is @p err, then the seam is off. @p err 0: off.
 *  It stands for a failed clean-up of the chip's stop: a bus fault of the emulated ST25R3916B on
 *  the power-down write did not make that stop fail, and no other hook was tried.
 */
void mimc_svc_test_fail_stop(uint32_t skip, int err);

/** @return true when every byte of the module's key buffer is zero */
bool mimc_svc_test_keys_wiped(void);

/** @return true when every byte of the replay's MIFARE Plus rows (mimc_svc_replay_start()) is
 *  zero; always true in a build without CONFIG_MIMC_MF_PLUS_EMULATION, which holds none. Reads
 *  and never writes, and prints and returns no key byte. Call it with no replay start running. */
bool mimc_svc_test_replay_rows_zero(void);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_ZTEST */

#endif /* MIMC_SVC_NFC_SVC_TEST_H_ */
