/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_desfire_ev1.h
 *  Private DESFire EV1 legacy secure messaging: 0x0A 2K3DES and 0x1A
 *  3K3DES authentication, the RndA/RndB session key, the 4-byte CBC-MAC /
 *  8-byte CMAC and the CRC16/CRC32 enciphered data. EV1 is not a mode of
 *  mimc_ev2; the codec lives here and the reader/listener own the exchanges.
 *  No heap, no mutable static; every function is thread: any. See API.md.
 *
 *  Key-store note: the EV1 key types are finite NFC_DESFIRE_KEY_TYPE_*
 *  values, so a keys-file `type=2k3des|3k3des` row reaches the reader and
 *  listener unchanged. The DES key-version bits (byte LSBs) are never
 *  masked: the DES permutation ignores them, as a card does.
 */

#ifndef MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_EV1_H_
#define MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_EV1_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mimc/mimc_auth.h>

#ifdef __cplusplus
extern "C" {
#endif

/* struct mimc_desfire_key.type values; the key store parses all three. */
#define MF_DESFIRE_KEY_EV1_2K3DES MIMC_DESFIRE_KEY_TYPE_2K3DES
#define MF_DESFIRE_KEY_EV1_3K3DES MIMC_DESFIRE_KEY_TYPE_3K3DES

/** Largest RndA/RndB (3K3DES), bytes. */
#define MF_DESFIRE_EV1_RND_MAX 16U

/** Largest command header (file, offset and length) and command data this
 *  codec builds; a plain command carries one full native frame. */
#define MF_DESFIRE_EV1_CMD_HDR_MAX  7U
#define MF_DESFIRE_EV1_CMD_DATA_MAX 59U

/** EV1 session material: session key, chained IV and key type. */
struct mf_desfire_ev1 {
	uint8_t key[MIMC_DESFIRE_KEY_MAX];
	uint8_t iv[8];
	uint8_t type; /**< MF_DESFIRE_KEY_EV1_* of the authentication key */
	bool valid;
};

/** Is @p k a fixed EV1 key row this codec can use (type and length)? */
bool mf_desfire_ev1_key_ok(const struct mimc_desfire_key *k);

/** Key version from the DES-key LSBs (bit 7 first), for GET_KEY_VERSION
 *  comparison; AES rows are refused by mf_desfire_ev1_key_ok() first. */
uint8_t mf_desfire_ev1_key_version(const struct mimc_desfire_key *k);

/** RndA/RndB bytes of @p type: 8 (2K3DES) or 16 (3K3DES). */
size_t mf_desfire_ev1_rnd_len(uint8_t type);

/** AUTHENTICATE command of @p type: 0x0A (legacy 2K3DES) or 0x1A. */
uint8_t mf_desfire_ev1_auth_cmd(uint8_t type);

/** Load the authentication key and start IV 0. A card is not touched. */
int mf_desfire_ev1_auth_begin(struct mf_desfire_ev1 *s, const struct mimc_desfire_key *k);

/** Decrypt the card's challenge with the current IV and chain to its last
 *  ciphertext block. 0x0A uses the plain CBC decrypt; 0x1A the same. */
int mf_desfire_ev1_auth_decrypt(struct mf_desfire_ev1 *s, const uint8_t *in, uint8_t *out,
				size_t len);

/** Create the reader's challenge response: 0x0A sends with the legacy
 *  D-primitive CBC, 0x1A with normal CBC. The IV chains on the ciphertext. */
int mf_desfire_ev1_auth_encrypt(struct mf_desfire_ev1 *s, const uint8_t *in, uint8_t *out,
				size_t len);

/** Derive the session key from RndA/RndB (simple concatenation), keep the
 *  authentication key type and reset the IV. No error after auth_begin. */
int mf_desfire_ev1_session_start(struct mf_desfire_ev1 *s, const uint8_t *rnd_a,
				 const uint8_t *rnd_b);

/** Zero the session key, IV and flag. A NULL pointer is ignored. */
void mf_desfire_ev1_wipe(struct mf_desfire_ev1 *s);

/** MAC bytes a response carries for communication setting @p comm (bits
 *  1:0): 8 for 3K3DES plain/MACed, 4 for 2K3DES MACed, 0 otherwise. */
size_t mf_desfire_ev1_rsp_mac_len(uint8_t type, uint8_t comm);

/** Chain the command into the session IV before the exchange: 3K3DES CMAC
 *  over cmd || args; 2K3DES resets the IV (legacy: zero per operation).
 *  @return 0; -EMSGSIZE @p len over one native frame; -EINVAL NULL args
 *          with a non-zero length or an invalid session */
int mf_desfire_ev1_cmd_update(struct mf_desfire_ev1 *s, uint8_t cmd, const uint8_t *args,
			      size_t len);

/** Build the bytes after the command byte for a command in communication
 *  setting @p comm, as a card-side reference does (nfcjlib
 *  DESFireEV1.preprocess): plain sends the data and chains the 3K3DES IV;
 *  MACed appends the 8-byte CMAC (3K3DES) or the 4-byte CBC-MAC (2K3DES,
 *  over @p data only, not @p hdr); Full encrypts @p data with its CRC and
 *  leaves @p hdr plain. The caller sends cmd || out. On success @p s's IV is
 *  the next chain value.
 *  @return 0; -EINVAL a bad session, communication setting or pointer;
 *          -EMSGSIZE @p cap too small or @p data_len over one command;
 *          -ENOTSUP communication setting 2
 *  @param s    caller-owned
 *  @param comm file communication setting (low two bits)
 *  @param hdr  borrowed, @p hdr_len bytes, sent plain
 *  @param data borrowed, @p data_len bytes (may be NULL when 0)
 *  @param out  caller-owned, filled
 *  @param cap  bytes available at @p out
 *  @param out_len filled on success */
int mf_desfire_ev1_cmd_build(struct mf_desfire_ev1 *s, uint8_t cmd, uint8_t comm,
			     const uint8_t *hdr, size_t hdr_len, const uint8_t *data,
			     size_t data_len, uint8_t *out, size_t cap, size_t *out_len);


/** Verify and open a response frame for communication setting @p comm.
 *  Plain/MACed: verify the 8-byte CMAC (3K3DES) or 4-byte CBC-MAC (2K3DES
 *  MACed) over data || SW2 and copy the data. Enciphered: decrypt with the
 *  current IV and find the CRC32 (3K3DES) or CRC16 (2K3DES) over
 *  data || SW2. On success @p s's IV is the next chain value.
 *  @return 0; -EBADMSG bad MAC/CRC/length (caller wipes the session);
 *          -EMSGSIZE @p cap too small
 *  @param s    caller-owned
 *  @param comm file communication setting (low two bits)
 *  @param in   borrowed, @p len bytes (the native frame data, no status)
 *  @param len  received bytes
 *  @param sw2  the status byte (0x00 on success)
 *  @param out  caller-owned, filled with @p out_len data bytes
 *  @param cap  bytes available at @p out
 *  @param out_len filled on success */
int mf_desfire_ev1_rsp_open(struct mf_desfire_ev1 *s, uint8_t comm, const uint8_t *in, size_t len,
			    uint8_t sw2, uint8_t *out, size_t cap, size_t *out_len);

/** Build a card response for communication setting @p comm into @p out:
 *  plain/MACed append the MAC, enciphered append SW2 and the CRC, zero-pad
 *  and encrypt. On success @p s's IV is the next chain value.
 *  @return 0; -EMSGSIZE @p cap too small; -EINVAL NULL
 *  @param s    caller-owned
 *  @param comm file communication setting (low two bits)
 *  @param data borrowed, @p len bytes
 *  @param len  data bytes
 *  @param sw2  status byte inside the protected stream (0x00)
 *  @param out  caller-owned, filled
 *  @param cap  bytes available at @p out
 *  @param out_len filled on success */
int mf_desfire_ev1_rsp_build(struct mf_desfire_ev1 *s, uint8_t comm, const uint8_t *data,
			     size_t len, uint8_t sw2, uint8_t *out, size_t cap, size_t *out_len);

/** Largest data a secured EV1 response may carry in this build's fixed
 *  scratch (a secure read is requested in chunks no larger than this). */
#define MF_DESFIRE_EV1_SEC_MAX 64U

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_DESFIRE_MF_DESFIRE_EV1_H_ */
