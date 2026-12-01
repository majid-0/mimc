/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_protocols_test_support.h
 *  Protocol functions only the tests call (CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT,
 *  which depends on ZTEST): the model copies of seven protocols, the
 *  Ultralight ACCESS.PROT reader and the SLIX listener's random-number hook.
 *  Not compiled into a product image. Private.
 */

#ifndef PROTOCOLS_NFC_PROTOCOLS_TEST_SUPPORT_H_
#define PROTOCOLS_NFC_PROTOCOLS_TEST_SUPPORT_H_

#include <stdbool.h>
#include <stdint.h>

/* The models and the SLIX listener are named by tag only: declared whether or not the
 * protocol is built, as the protocol's own file sees them.
 */
struct mf_classic_data;
struct iso14443_4b_data;
struct mf_plus_data;
struct iso14443_3b_data;
struct iso15693_3_data;
struct ntag424_data;
struct slix_data;
struct mf_ultralight_data;
struct slix_listener;

#ifdef __cplusplus
extern "C" {
#endif

#if defined(CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT)

/** Copy a card model (a copy onto itself does nothing).
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void mf_classic_copy(struct mf_classic_data *dst, const struct mf_classic_data *src);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void iso14443_4b_copy(struct iso14443_4b_data *dst, const struct iso14443_4b_data *src);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void mf_plus_copy(struct mf_plus_data *dst, const struct mf_plus_data *src);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void iso14443_3b_copy(struct iso14443_3b_data *dst, const struct iso14443_3b_data *src);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void iso15693_3_copy(struct iso15693_3_data *dst, const struct iso15693_3_data *src);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void ntag424_copy(struct ntag424_data *dst, const struct ntag424_data *src);

/** Copy a card model.
 *  @param dst  caller-owned, filled
 *  @param src  borrowed
 *  @note Thread: any.
 */
void slix_copy(struct slix_data *dst, const struct slix_data *src);

/** Read ACCESS.PROT (set: reads are protected too).
 *  @param d  borrowed
 *  @return true if set; false if clear or if there is no configuration page
 *  @note Thread: any.
 */
bool mf_ultralight_prot(const struct mf_ultralight_data *d);

/** Test hook: GET RANDOM NUMBER answers @p r from now on, and a SET PASSWORD
 *  or ENABLE PRIVACY may use it without asking first. Thread: any.
 */
void slix_listener_set_random(struct slix_listener *l, uint16_t r);

#endif /* CONFIG_MIMC_PROTOCOLS_TEST_SUPPORT */

#ifdef __cplusplus
}
#endif

#endif /* PROTOCOLS_NFC_PROTOCOLS_TEST_SUPPORT_H_ */
