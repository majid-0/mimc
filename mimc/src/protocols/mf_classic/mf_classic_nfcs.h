/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mf_classic_nfcs.h
 *  MIFARE Classic on zephyr-nfc-stack radios: one reader/writer engine over a link, and
 *  the card emulation of a model. Private to protocols/mf_classic and the session files
 *  of mimc/src/l3.
 *
 *  Which link a radio gets is chosen from what the radio advertises, never from its
 *  name:
 *  - a radio that polls NFC-A at the RF tier with caller parity and lets a thread claim
 *    it (rf.h: NFCS_TIER_RF, NFCS_RF_FEAT_POLL_CALLER_PARITY, NFCS_RF_FEAT_DIRECT_CLAIM):
 *    the RF link, mimc's own Crypto1 (util/mimc_crypto1) over caller parity frames, and
 *    the NFC-A activation done here over the same frames;
 *  - a target the stack activated on the controller's chip-run Classic interface
 *    (NFCS_PROTO_VENDOR, nfcs_target_vendor() as MFC_NFCS_VENDOR_PROTOCOL /
 *    MFC_NFCS_VENDOR_INTF): the vendor link, the chip runs Crypto1, mimc gives keys and
 *    commands;
 *  - card emulation on a radio that listens with caller parity
 *    (NFCS_RF_FEAT_LISTEN_CALLER_PARITY): a raw NFC-A handler (ce.h) with mimc's Crypto1.
 *    The card answers READ, WRITE, HALT, an authentication inside a session and the value
 *    commands INCREMENT, DECREMENT, RESTORE and TRANSFER; a frame
 *    with wrong parity bits in a session is ignored.
 *
 *  Every authentication is a first, plain one right after a fresh activation
 *  (API.md "What this module never does"): no key list, no key
 *  recovery, no nonce kept, no key logged, no trailer, block 0 or value command written.
 */

#ifndef MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_NFCS_H_
#define MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_NFCS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/rf.h>
#include <nfc_stack/rw.h>
#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>

#include <mimc/protocols/mf_classic.h>

#include "protocols/mimc_nfcs_io.h"
#include "util/mimc_buf.h"
#include "util/mimc_crypto1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The chip-run Classic interface as an NCI controller reports it: RF Protocol and RF
 *  Interface 80h, the first values of NCI 2.0's proprietary range (Table 133), which the
 *  PN7160 user manual UM11495 gives its TAG-CMD interface (section 5.4.1 Table 15,
 *  section 5.4.4 Table 18).
 */
#define MFC_NFCS_VENDOR_PROTOCOL 0x80U
#define MFC_NFCS_VENDOR_INTF     0x80U

/** The interface's authenticate request (UM11495 section 7.1.9, Tables 55, 56): the op
 *  of nfcs_rw_vendor(), and its parameters: sector number, key selector, key. The key
 *  selector's bit 4 says the key follows in the request; bit 7 selects key B.
 */
#define MFC_NFCS_VENDOR_OP_AUTH    0x40U
#define MFC_NFCS_VENDOR_KEY_IN_CMD 0x10U
#define MFC_NFCS_VENDOR_KEY_B      0x80U

/** Longest command and answer of the engine: a block and its CRC_A. */
#define MFC_NFCS_FRAME_MAX 18U

/** One link: how the engine authenticates and sends a command in the session. */
struct mfc_link_ops {
	/** First authentication of @p block's sector with @p key, after a fresh activation.
	 *  @return 0; -EACCES refused (any answer but a good one, or silence); -ECANCELED,
	 *          -EIO the radio failed, -EBUSY the call was refused (the stack is in FAULT or
	 *          stopped; errors.h): the session ends (mimc_nfcs_ends())
	 */
	int (*auth)(void *ctx, uint16_t block, uint8_t key_type, const uint8_t key[6]);
	/** One command of @p n bytes in the session, CRC_A and cipher the link's. A 4-bit
	 *  answer is *nibble (0..15) with *len 0; otherwise *nibble is -1.
	 *  @return 0; -ETIMEDOUT silence; -EIO a bad answer; -EMSGSIZE over @p cap; -ECANCELED,
	 *          -EBUSY the session ends (mimc_nfcs_ends())
	 */
	int (*cmd)(void *ctx, const uint8_t *cmd, size_t n, uint8_t *rsp, size_t cap, size_t *len,
		   int *nibble);
	/** Close the session on the host side and wipe what it held. */
	void (*end)(void *ctx);
};

struct mfc_link {
	const struct mfc_link_ops *ops;
	void *ctx;
};

/** What a write did: the reason, the blocks done and skipped, where it failed. */
struct mfc_write_report {
	uint8_t reason;  /**< enum mimc_write_reason value; 0 when none */
	uint16_t done;   /**< data blocks written and read back equal */
	uint16_t skipped; /**< data blocks of the sectors held that were not written (no key, no
			   *   access, or not in the file); known when the run is done */
	int32_t at;      /**< block of the failure, or -1 */
	bool verified;   /**< every block written read back equal */
};

/** One read or write run, resumable across activations. Caller-owned. */
struct mfc_run {
	struct mf_classic_data *data;      /**< read: the model being filled */
	const struct mf_classic_data *src; /**< write: the file */
	const uint8_t (*keys)[6];          /**< borrowed: the user's saved keys */
	uint8_t key_count;
	uint8_t sectors;    /**< sectors to visit (the type's, capped by the model) */
	uint8_t sector;     /**< sector of the next authentication */
	uint8_t key_type;   /**< MF_CLASSIC_KEY_A, then MF_CLASSIC_KEY_B */
	uint8_t key_idx;    /**< index into keys of the next authentication */
	uint32_t auths;     /**< keyed authentications sent */
	uint32_t auth_max;  /**< bound: sectors x 2 x key_count */
	bool writing;
	uint16_t written;   /**< write: blocks of this sector done (bit = offset) */
	bool b_useful;      /**< write: key B could still write a block of this sector (true
			     *   while the access bits are not known) */
	struct mfc_write_report w;
};

#if defined(CONFIG_ZTEST)
/** Test accessor: true when the Classic run's copy of the caller's keys holds no byte but zero.
 *  It reads and never writes, and prints and returns no key byte. Thread: the runner's (asked from
 *  inside the session callback) or the test's after the stop has joined the runner; not while
 *  another thread runs a step. */
bool mf_classic_nfcs_test_keys_zero(void);
#endif

/** Card type from the SEL_RES of the last cascade level (MF1S50/MF1S70 data sheets; the
 *  NXP note on type identification lists 08h 1K, 09h Mini, 18h 4K, 19h 2K, 88h 1K), and
 *  38h as a phone's or a Flipper Zero's 4K emulation and 39h as an emulated 2K. Another SEL_RES is
 *  no Classic card here; where the chip itself said the card is a Classic (the vendor link),
 *  the session takes it for a 1K.
 *  @return 0 and *type; -ENODEV not a Classic SEL_RES
 */
int mfc_nfcs_type_of(uint8_t sak, uint8_t *type);

/** Start a read of the card whose 3A data and type @p data already holds (the rest is
 *  reset). @p key_count 0 reads the type and UID only. */
void mfc_nfcs_read_begin(struct mfc_run *r, struct mf_classic_data *data,
			 const uint8_t (*keys)[6], uint8_t key_count);

/** Start a write of @p src's data blocks (never block 0, never a trailer). */
void mfc_nfcs_write_begin(struct mfc_run *r, const struct mf_classic_data *src,
			  const uint8_t (*keys)[6], uint8_t key_count);

/** One activation's work: at most one authentication and what it opens.
 *  @return 0 the run is done (a read with unknown blocks is still 0; a write's result is
 *          in r->w); -EAGAIN activate the same card again and call again; -ECANCELED;
 *          -EBUSY the stack refused the call (FAULT, stopped: the runner's);
 *          -ETIMEDOUT a read whose card stopped answering inside a sector (a NAK is not this:
 *          the read goes on; what was read stays in r->data);
 *          -EIO the link failed; a write's refusal (-EACCES, -ETIMEDOUT) with r->w.reason
 */
int mfc_nfcs_step(struct mfc_run *r, const struct mfc_link *link);

/* ---- RF link: NFC-A activation and Crypto1 over caller parity frames ---- */

/** How the RF link reaches the air: nfcs_rf_transceive() and nfcs_rf_field() on a claimed
 *  radio (mfc_rf_open()), or a test's own air. */
struct mfc_rf_io {
	int (*xchg)(void *ctx, struct nfcs_rf_frame *frame);
	int (*field)(void *ctx, bool on);
	void *ctx;
};

struct mfc_rf_link {
	struct mfc_rf_io io;
	const struct nfcs_rf *rf; /**< the claimed radio of mfc_rf_open(); NULL with a test's air */
	uint32_t fwt_fc;
	uint32_t cuid;
	uint32_t fixed_nr; /**< tests: reader nonce; 0 draws one */
	bool authed;
	struct mimc_crypto1 c;
	struct mimc_buf tx, rx;
	uint8_t tx_data[MFC_NFCS_FRAME_MAX], tx_par[3];
	uint8_t rx_data[MFC_NFCS_FRAME_MAX], rx_par[3];
};

/** True when @p rf can carry the RF link (tiers and features, rf.h). */
bool mfc_rf_usable(const struct nfcs_rf *rf);

/** Set the claimed radio to poll NFC-A at 106 kbit/s and bind the link to it.
 *  @return 0 or the radio's error */
int mfc_rf_open(struct mfc_rf_link *l, const struct nfcs_rf *rf, struct mfc_link *out);

/** Bind the link to @p io (tests). */
void mfc_rf_open_io(struct mfc_rf_link *l, const struct mfc_rf_io *io, struct mfc_link *out);

/** Field off and on (a fresh start for the card), then WUPA, collision resolution and
 *  selection of the one card in the field (Digital 2.3 sections 6.6 to 6.8); @p id gets
 *  UID, SENS_RES and SEL_RES.
 *  @return 0; -ENODEV no card; -EBADMSG a collision or a damaged answer; -ECANCELED; -EIO;
 *          -EBUSY the radio refused the call (this caller does not hold it, no mode set; rf.h); -EAGAIN
 *          another device's field is present (rf.h, nfcs_rf_field())
 */
int mfc_rf_activate(struct mfc_rf_link *l, struct iso14443_3a_data *id);

/** Switch the field off. */
void mfc_rf_close(struct mfc_rf_link *l);

/* ---- vendor link: the controller's chip-run interface ---- */

struct mfc_vendor_link {
	struct nfcs_stack *stack;
	bool authed;
};

/** True when @p target was activated on the chip-run Classic interface. */
bool mfc_vendor_target(const struct nfcs_target *target);

/** Bind @p l to the active target of @p stack. */
void mfc_vendor_open(struct mfc_vendor_link *l, struct nfcs_stack *stack, struct mfc_link *out);

/* ---- card emulation ---- */

/** The card emulation state, one card at a time. */
struct mfc_card {
	struct mf_classic_data *model; /**< borrowed: the card; written blocks land here */
	uint32_t cuid;
	uint32_t nt;
	uint8_t state;
	uint8_t key_type;
	uint8_t sector;
	uint16_t wblock;   /**< WRITE, INCREMENT, DECREMENT, RESTORE: the block whose data is due */
	uint8_t vcmd;      /**< the value command whose operand is due */
	bool value_valid;  /**< the value register holds the result of an operand */
	uint32_t value_reg; /**< the value register: what TRANSFER writes */
	bool dirty;        /**< a reader wrote a block */
	uint32_t fixed_nt; /**< tests: card nonce; 0 draws one */
	struct mimc_crypto1 c;
};

/** Prepare @p card to emulate @p model and fill @p id from it.
 *  @return 0; -EINVAL a UID other than 4 or 7 bytes, or no known key in the model */
int mfc_card_begin(struct mfc_card *card, struct mf_classic_data *model,
		   struct nfcs_listen_a *id);

/** Forget any session: the reader activated the card anew or let it go. */
void mfc_card_reset(struct mfc_card *card);

/** The raw NFC-A handler (ce.h nfcs_ce_raw_fn); @p user is a struct mfc_card. */
enum nfcs_ce_action mfc_card_frame(void *user, const uint8_t *cmd, const uint8_t *cmd_par,
				   size_t cmd_bits, uint8_t *rsp, uint8_t *rsp_par, size_t rsp_cap,
				   size_t *rsp_bits);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_PROTOCOLS_MF_CLASSIC_MF_CLASSIC_NFCS_H_ */
