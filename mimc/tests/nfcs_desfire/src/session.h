/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The DESFire card of the nfcs_desfire cases: mimc's DESFire listener serving a model, as the
 * logic of a card model of zephyr-nfc-stack (main.c), and the ".nfc" text helpers of the model
 * and file cases. Test-only; the models are static RAM (qemu mps2 has little).
 */

#ifndef MIMC_TESTS_NFCS_DESFIRE_SESSION_H_
#define MIMC_TESTS_NFCS_DESFIRE_SESSION_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/protocols/mf_desfire.h>

#include "protocols/mimc_emul.h"
#include "protocols/mf_desfire/mf_desfire_listener.h"

/** A card for the card host: its callback, context and listen params. */
struct test_card {
	mimc_emul_cb cb;
	void *ctx;
	struct mimc_emul_params *params;
};

/** The DESFire listener card serving @p model (begun at @p level). */
struct test_card desfire_card(struct mf_desfire_data *model, uint8_t level);

/** Models shared by the cases. */
extern struct mf_desfire_data model_a;
extern struct mf_desfire_data model_b;
extern struct mf_desfire_data model_c;

/** The listener behind desfire_card (inspect after a run). */
extern struct mf_desfire_listener test_listener;

/** Keys and RndB/TI fill used by the next desfire_card() (NULL: keyless, random RndB/TI). Set
 *  before the call; the cases clear them afterwards.
 */
extern const struct mimc_desfire_key *test_card_keys;
extern uint8_t test_card_key_count;
extern void (*test_card_rnd_b_fill)(uint8_t out[MF_DESFIRE_EV1_RND_MAX]);
extern void (*test_card_ti_fill)(uint8_t out[MIMC_EV2_TI_LEN]);

/* ---- ".nfc" text, as the device parser and serializer drive the hooks (text.c) ---- */

/** Load @p text into @p d (reset first), long lines streamed; @return 0 or the first error. */
int load_text(const char *text, size_t len, struct mf_desfire_data *d);

/** load_text of the embedded fixture @p name. */
int load_fixture(const char *name, struct mf_desfire_data *d);

/** Saved text of the last save_text, its length and the most parts any one line came in. */
extern char saved_text[];
extern size_t saved_len;
extern uint32_t saved_max_parts;

/** saved_text = @p prefix (plen bytes of header lines), then mf_desfire_save. */
int save_text(const struct mf_desfire_data *d, const char *prefix, size_t plen);

/** Bytes mf_desfire_save writes for @p d, kept nowhere. */
size_t count_text(const struct mf_desfire_data *d);

/** The non-comment lines of @p a and @p b from the line starting with @p from on are the same. */
bool same_text(const char *a, size_t an, const char *b, size_t bn, const char *from);

#endif /* MIMC_TESTS_NFCS_DESFIRE_SESSION_H_ */
