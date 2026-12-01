/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A Classic 1K test image: test keys and block patterns, not any real card's. */

#ifndef MIMC_TESTS_NFCS_CLASSIC_CARD_IMG_H_
#define MIMC_TESTS_NFCS_CLASSIC_CARD_IMG_H_

#include <mimc/protocols/mf_classic.h>

#define CARD_KEY_A {0xA1, 0x52, 0xC3, 0x14, 0xE5, 0x36}
#define CARD_KEY_B {0xB7, 0x48, 0xD9, 0x2A, 0xFB, 0x6C}

extern const uint8_t card_keys_a[1][6];
extern const uint8_t card_keys_b[1][6];
extern const uint8_t card_uid[4];

/** 1K, UID card_uid, SAK 08h, ATQA 04 00; every trailer key A | FF 07 80 69 | key B
 *  (transport access: data 000, trailer 001); data block b holds b in byte 0, then a
 *  pattern; every block known, both keys known. */
void card_img_1k(struct mf_classic_data *m);

/** A card of @p type (MF_CLASSIC_MINI, _1K, _2K, _4K) as card_img_1k() builds it, SAK of the
 *  type; the model holds as many blocks as CONFIG_MIMC_MF_CLASSIC_MAX_BLOCKS allows
 *  (blocks_total is the card's), and the keys of the sectors it holds whole. */
void card_img_type(struct mf_classic_data *m, uint8_t type);

/** The same as a Mini: 20 blocks, 5 sectors, SAK 09h. */
void card_img_mini(struct mf_classic_data *m);

/** The 1K with a 7-byte UID (04 5C 3A 91 07 B2 6E), ATQA 44 00, SAK 08h. */
void card_img_1k_7b(struct mf_classic_data *m);

/** Sector @p s whose data groups 1 and 2 only key B reads (access bits 1F 01 EE). */
void card_img_sector_key_b_reads(struct mf_classic_data *m, uint8_t s);

/** Sector @p s with access 011 for every group: data read and write by key B only. */
void card_img_sector_b_only(struct mf_classic_data *m, uint8_t s);

#endif /* MIMC_TESTS_NFCS_CLASSIC_CARD_IMG_H_ */
