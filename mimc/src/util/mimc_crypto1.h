/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/helpers/crypto1.h
 * and from crapto1 as in Proxmark3 (GPL-3.0-or-later), common/crapto1/crapto1.h:
 * Copyright (C) 2008-2014 bla <blapost@gmail.com>
 * Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/** @file mimc_crypto1.h
 *  The Crypto1 stream cipher of MIFARE Classic, cipher only.
 *
 *  Written from the published description: Garcia et al., "Dismantling MIFARE Classic"
 *  (ESORICS 2008) section 3 (48-bit LFSR, feedback taps, the two-layer filter fa/fb/fc,
 *  the 16-bit card PRNG x^16+x^14+x^13+x^11+1) and Nohl et al. (USENIX Security 2008).
 *  Checked against, never copied from, an independent reference; vectors come from
 *  scripts/tests/crypto1_ref.py.
 *
 *  There is no state recovery, no LFSR stepping backwards, no enumeration and no
 *  function that takes more than one nonce: this module only runs the cipher forwards.
 *  Only mf_classic and util/mimc_crypto1.c may include this header (checker R9).
 *
 *  Bit and byte order: bytes are in air order, bits least significant first. A 32-bit
 *  word is a frame viewed big-endian: its most significant byte is air byte 0 (so nt, nr,
 *  ar, at and the uid are plain numbers as printed on a card or in a trace). The state is
 *  8 bytes, caller-owned; there is no static state. Every function is thread: any. All
 *  pointer arguments must be non-NULL (the key is 6 bytes, a frame is a valid struct mimc_buf),
 *  except that the functions returning int check them and return -EINVAL.
 */

#ifndef MIMC_SRC_UTIL_NFC_CRYPTO1_H_
#define MIMC_SRC_UTIL_NFC_CRYPTO1_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The 48-bit LFSR split by position: x_i is the i-th bit shifted out (x_0 first, x_47 the
 *  newest). @c odd holds x_47, x_45 ... x_1 in bits 0..23; @c even holds x_46 ... x_0. */
struct mimc_crypto1 {
	uint32_t odd;  /**< x_47, x_45 ... x_1 in bits 0..23 */
	uint32_t even; /**< x_46 ... x_0 in bits 0..23 */
};

/** Load the key: x_i is bit (i % 8) of key[i / 8] (the label order, byte 0 first).
 *  @param c    caller-owned, filled
 *  @param key  borrowed, 6 bytes, byte 0 as printed on the card label */
void mimc_crypto1_init(struct mimc_crypto1 *c, const uint8_t key[6]);

/** Clock once: feed @p in into the LFSR (xor the keystream bit if @p is_encrypted, i.e. @p in is a
 *  ciphertext bit).
 *  @param c             caller-owned, advanced
 *  @param in            the input bit (0 or 1)
 *  @param is_encrypted  @p in is a ciphertext bit
 *  @return the keystream bit
 */
uint8_t mimc_crypto1_bit(struct mimc_crypto1 *c, uint8_t in, bool is_encrypted);

/** Eight clocks, bit 0 of @p in first.
 *  @param c             caller-owned, advanced
 *  @param in            the input byte
 *  @param is_encrypted  @p in is ciphertext
 *  @return the 8 keystream bits, bit 0 = the first
 */
uint8_t mimc_crypto1_byte(struct mimc_crypto1 *c, uint8_t in, bool is_encrypted);

/** Four bytes, the most significant byte first.
 *  @param c             caller-owned, advanced
 *  @param in            the input word
 *  @param is_encrypted  @p in is ciphertext
 *  @return the keystream, same arrangement
 */
uint32_t mimc_crypto1_word(struct mimc_crypto1 *c, uint32_t in, bool is_encrypted);

/** Get the next keystream bit, without clocking (the parity mask).
 *  @param c  borrowed
 *  @return the bit
 */
uint8_t mimc_crypto1_filter_peek(const struct mimc_crypto1 *c);

/** Apply suc^n of the card PRNG to a nonce held as a number (air byte 0 most significant).
 *  @param x  the nonce
 *  @param n  successor steps
 *  @return the nonce after @p n steps
 */
uint32_t mimc_crypto1_prng_successor(uint32_t x, uint32_t n);

/** Get the 4 bytes Crypto1 takes as the uid: UID[0..3] of a 4-byte uid, UID[3..6] of a 7-byte
 *  one (MF1S50 data sheet section 8.6).
 *  @param uid  borrowed, @p len bytes
 *  @param len  4 or 7
 *  @param out  caller-owned, filled on 0
 *  @return 0; -EINVAL a NULL pointer or a length other than 4 or 7
 */
int mimc_crypto1_cuid(const uint8_t *uid, size_t len, uint32_t *out);

/** Encrypt a frame: out = plain ^ keystream with no feed-in, the parity bit of byte i being
 *  odd_parity(plain[i]) xor the keystream bit that follows byte i. @p out is reset first; if @p n
 *  does
 *  not fit it is left empty and the cipher is not clocked.
 *  @param c      caller-owned, advanced
 *  @param plain  borrowed, @p n bytes
 *  @param n      bytes to encrypt
 *  @param out    caller-owned, filled
 *  @return 0; -EINVAL a NULL argument; -EMSGSIZE @p n does not fit @p out
 */
int mimc_crypto1_encrypt(struct mimc_crypto1 *c, const uint8_t *plain, size_t n,
			 struct mimc_buf *out);

/** Decrypt a frame: plain = in ^ keystream, no feed-in; parity bits are not checked. Decrypts the
 *  first min(@p n, size of @p in) bytes.
 *  @param c      caller-owned, advanced
 *  @param in     borrowed
 *  @param plain  caller-owned, @p n bytes
 *  @param n      room in @p plain
 */
void mimc_crypto1_decrypt(struct mimc_crypto1 *c, const struct mimc_buf *in, uint8_t *plain,
			  size_t n);

/** Encrypt or decrypt the 4-bit ACK/NAK, both directions.
 *  @param c    caller-owned, advanced
 *  @param nib  the nibble
 *  @return (nib & 0xF) ^ the next 4 keystream bits
 */
uint8_t mimc_crypto1_nibble(struct mimc_crypto1 *c, uint8_t nib);

/** Reader side of the authentication (ISO/IEC 14443-3 frames): init, feed uid ^ nt, feed nr
 *  (sent encrypted), then {ar} with ar = suc^64(nt). @p out_nr_ar gets 8 bytes with parity
 *  (reset first; left empty if it cannot hold 8 bytes).
 *  @param c          caller-owned, filled
 *  @param key        borrowed, 6 bytes
 *  @param uid        the card UID as mimc_crypto1_cuid() gives it
 *  @param nt         the card's nonce
 *  @param nr         the reader's nonce
 *  @param out_nr_ar  caller-owned, filled with {nr}{ar}
 *  @return 0; -EINVAL a NULL argument; -EMSGSIZE @p out_nr_ar too small
 */
int mimc_crypto1_reader_auth(struct mimc_crypto1 *c, const uint8_t key[6], uint32_t uid,
			     uint32_t nt, uint32_t nr, struct mimc_buf *out_nr_ar);

/** Check the card's answer on the reader side.
 *  @param c   caller-owned, advanced
 *  @param nt  the card's nonce
 *  @param at  borrowed
 *  @return true if @p at is 4 whole bytes decrypting to suc^96(nt)
 */
bool mimc_crypto1_reader_check_at(struct mimc_crypto1 *c, uint32_t nt, const struct mimc_buf *at);

/** Card side: init and feed uid ^ nt (the card sent nt in the clear).
 *  @param c    caller-owned, filled
 *  @param key  borrowed, 6 bytes
 *  @param uid  the card UID as mimc_crypto1_cuid() gives it
 *  @param nt   the card's nonce
 */
void mimc_crypto1_card_start(struct mimc_crypto1 *c, const uint8_t key[6], uint32_t uid,
			     uint32_t nt);

/** Card side: feed the received {nr}, then check {ar}.
 *  @param c      caller-owned, advanced
 *  @param nt     the card's nonce
 *  @param nr_ar  borrowed, exactly 8 whole bytes
 *  @return true if {ar} decrypts to suc^64(nt)
 */
bool mimc_crypto1_card_check_ar(struct mimc_crypto1 *c, uint32_t nt, const struct mimc_buf *nr_ar);

/** Card side: build {at}, at = suc^96(nt), 4 bytes with parity into @p out_at (reset first).
 *  @param c       caller-owned, advanced
 *  @param nt      the card's nonce
 *  @param out_at  caller-owned, filled
 *  @return 0; -EINVAL a NULL argument; -EMSGSIZE @p out_at too small
 */
int mimc_crypto1_card_at(struct mimc_crypto1 *c, uint32_t nt, struct mimc_buf *out_at);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_CRYPTO1_H_ */
