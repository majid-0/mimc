/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Scripted MIFARE Plus SL3 card (test-only): the real 4A listener filter on
 * radio_b, with the MFP GET_VERSION/auth/read replies built from the tree's
 * mimc_aes and the codec under test. The codec itself is pinned by its own
 * KAT; this card exercises the poller's state machine, counters and MACs. */

#ifndef MIMC_TESTS_COMMON_MF_PLUS_CARD_CARD_H_
#define MIMC_TESTS_COMMON_MF_PLUS_CARD_CARD_H_

#include <stdbool.h>
#include <stdint.h>

#include <mimc/protocols/mf_plus.h>

#include "protocols/mimc_emul.h"
#include "protocols/mf_plus/mf_plus_cmd.h"
#include "protocols/iso14443_4a/iso14443_4a_listener.h"

struct mf_plus_card {
	struct iso14443_4a_listener l;
	struct iso14443_4a_data id;
	struct mimc_emul_params params;
	const uint8_t *key; /**< 16 B; the sector key the card checks */
	uint16_t key_block;
	const uint8_t *key2; /**< optional second sector key */
	uint16_t key_block2;
	const uint8_t *cur_key; /**< key of the authentication in progress */
	uint16_t blocks_total;
	uint8_t version[MF_PLUS_VERSION_SIZE];
	uint8_t blocks[MF_PLUS_BLOCKS_4K][MF_PLUS_BLOCK_SIZE];
	/* authentication state */
	bool auth1;
	uint8_t rnd_b[16];
	uint8_t rnd_a[16];
	uint8_t ti[4];
	struct {
		uint8_t kx[176];
		uint8_t k_enc[176];
		uint8_t k_mac[176];
	} sess; /* opaque: only the card's codec touches it */
	uint16_t r_ctr;
	uint16_t w_ctr;
	uint8_t version_frames;
	bool authed;
	/* replies/config */
	bool refuse_version;
	bool bad_rnd_a;
	bool bad_read_mac;
	uint32_t deny_after; /**< after this many successful reads, answer 0x0C */
	uint32_t auth_ok;
	uint32_t auth_bad;
	uint32_t reads;
	uint32_t mac_bad;
	uint32_t writes;
	uint32_t write_mac_bad;
	uint32_t frames;
	bool bad_write_mac; /**< corrupt the 0xA1 response MAC */
	bool short_write_reply; /**< answer 0xA1 with the status only (no MAC) */
	bool corrupt_write; /**< store one bit flipped in the block */
};

/** Prepare @p c: @p key (16 B) opens @p key_block, @p blocks_total blocks
 *  (64/128/256). @p level is the listen level. The model is borrowed. */
void mf_plus_card_begin(struct mf_plus_card *c, const uint8_t key[16], uint16_t key_block,
			uint16_t blocks_total, uint8_t level);

/** Replace the presented ATS (e.g. Plus S/X historical bytes) before the card
 *  session starts. */
void mf_plus_card_ats(struct mf_plus_card *c, const uint8_t *ats, size_t n);

/** Accept a second sector key at @p block (a zero-copy pointer, like the
 *  first). Call after mf_plus_card_begin and before the card starts. */
void mf_plus_card_key2(struct mf_plus_card *c, const uint8_t key[16], uint16_t block);

/** LISTEN callback; ctx is the struct mf_plus_card. */
enum mimc_step mf_plus_card_cb(const struct mimc_emul_event *ev, void *ctx);

#endif /* MIMC_TESTS_COMMON_MF_PLUS_CARD_CARD_H_ */
