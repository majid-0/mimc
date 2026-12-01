/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/** @file mimc_isodep_link.h
 *  ISO-DEP block engine (ISO/IEC 14443-4:2018 s7.5): the PCD and PICC block rules, I/O free.
 *
 *  The engine itself never transmits or waits; @ref mimc_isodep_pcd_run drives it through the
 *  caller's transport callback. The caller sends the block the engine put in @c tx,
 *  receives the answer into its own buffer, strips and checks the CRC (CRC_A or CRC_B: the
 *  engine sees blocks without CRC, PCB first) and passes it back; NULL means silence or a bad
 *  CRC. Rules: chaining both ways, S(WTX)
 *  bounded in total by @c wtx_max_ms, R(NAK)/R(ACK) retransmission (PCD rules 4 and 5, 6; PICC
 *  rules 11 and 12, 13), S(DESELECT), an over-long reply drained to its end, a C-APDU over
 *  @c apdu_max answered 67 00. No NAD, no S(PARAMETERS).
 *
 *  Frame bytes stay in the caller's buffers: the engine holds counters and, for the PICC, a
 *  borrowed pointer to the R-APDU being sent. Contexts are caller-owned; every function is
 *  thread: any (the caller serialises). See API.md.
 */

#ifndef MIMC_SRC_UTIL_NFC_ISODEP_LINK_H_
#define MIMC_SRC_UTIL_NFC_ISODEP_LINK_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/mimc_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/** What the caller does next (a positive return of the engine calls). */
enum mimc_isodep_link_act {
	MIMC_ISODEP_LINK_SEND = 1,    /**< transmit @c tx (and, for the PCD, wait @c *wait_us) */
	MIMC_ISODEP_LINK_DONE,        /**< PCD: R-APDU complete; PICC: C-APDU complete */
	MIMC_ISODEP_LINK_DESELECTED,  /**< PICC: S(DESELECT) received, @c tx holds the answer */
};

/** Per-link parameters; the caller refreshes them before a call when they change. Field order
 *  packs the struct to 16 bytes (keeps the 4A contexts within their DEFAULTS.md budget).
 */
struct mimc_isodep_link_cfg {
	uint32_t fwt_us;     /**< PCD: the card's frame waiting time */
	uint32_t wtx_max_ms; /**< PCD: bound of the S(WTX) time per block exchange, and of one grant */
	uint16_t fsx;        /**< frame size to use, CRC included: the peer's FSC (PCD) or FSD (PICC), already clamped to our buffers and radio */
	uint16_t apdu_max;   /**< PICC: largest C-APDU / R-APDU; a longer chained C-APDU gets 67 00 */
	bool cid_present;    /**< blocks carry the CID field (the PICC follows the last block it accepted) */
	uint8_t cid;         /**< 0..14 */
	uint8_t retries;     /**< R(NAK)/R(ACK) repeats, and (PCD) rule-6 resends, per block exchange */
	bool cid_supported;  /**< PICC: the presented ATS / ATTRIB allows a CID; blocks for another CID are ignored */
};

/** PCD state (@c mimc_isodep_pcd.state). */
#define MIMC_ISODEP_PCD_IDLE 0U /**< no C-APDU in flight */
#define MIMC_ISODEP_PCD_TX   1U /**< an I-block of the C-APDU is out */
#define MIMC_ISODEP_PCD_RX   2U /**< collecting a chained reply */

/** The reader-side (PCD) block engine state; caller-owned. */
struct mimc_isodep_pcd {
	struct mimc_isodep_link_cfg cfg; /**< link parameters, refreshed by the caller */
	uint8_t block_num;     /**< 0 after init; persists across APDUs */
	uint8_t state;         /**< NFC_ISODEP_PCD_* */
	uint8_t retries_left;  /**< R(NAK)/R(ACK) repeats left in this exchange */
	uint8_t resends_left;  /**< rule-6 I-block repeats left in this exchange */
	uint32_t wtx_used_us;  /**< S(WTX) time granted in this exchange, in us (bounded) */
	uint16_t tx_off;       /**< C-APDU offset of the last I-block sent */
	uint16_t last_len;     /**< its INF length */
	uint16_t rx_len;       /**< R-APDU bytes collected */
	bool last_chain;       /**< the last I-block had the chaining bit */
	bool drain;            /**< the reply does not fit: ACK it to its end, then -EMSGSIZE */
};

/** Reset to block number 0 (ISO/IEC 14443-4 rule A, at activation).
 *  @param s    caller-owned, filled
 *  @param cfg  borrowed, copied
 */
void mimc_isodep_pcd_init(struct mimc_isodep_pcd *s, const struct mimc_isodep_link_cfg *cfg);

/** Start sending a C-APDU. @p capdu must stay valid and unchanged until DONE or an error.
 *  @param s        caller-owned, updated
 *  @param capdu    borrowed, @p n bytes
 *  @param n        bytes in @p capdu
 *  @param tx       caller-owned, filled
 *  @param wait_us  caller-owned, filled
 *  @return MIMC_ISODEP_LINK_SEND (@p tx = first I-block, @c *wait_us = fwt_us);
 *          -EINVAL @p n is 0 or a NULL argument; -EMSGSIZE a block does not fit @p tx
 */
int mimc_isodep_pcd_begin(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n, struct mimc_buf *tx,
			 uint32_t *wait_us);

/** The card's answer (or silence) to the last block sent.
 *  @return MIMC_ISODEP_LINK_SEND (send @p tx, wait @c *wait_us); MIMC_ISODEP_LINK_DONE
 *          (@c *len bytes of R-APDU in @p rapdu); -EMSGSIZE (reply drained, @c *len 0);
 *          -EBADMSG (WTXM 0 or > 59, wrong block number, an unexpected block, an invalid block
 *          after the retries);
 *          -ETIMEDOUT (silence after the retries, or the WTX budget spent); -EINVAL (idle)
 *  @param s        caller-owned, updated
 *  @param capdu    the same C-APDU as at begin, @p n bytes
 *  @param n        bytes in @p capdu
 *  @param rx       borrowed, CRC stripped; NULL for silence or a bad CRC
 *  @param tx       caller-owned, filled on SEND
 *  @param rapdu    caller-owned, @p cap bytes
 *  @param cap      room in @p rapdu
 *  @param len      caller-owned, filled on DONE
 *  @param wait_us  caller-owned, filled on SEND
 */
int mimc_isodep_pcd_on_rx(struct mimc_isodep_pcd *s, const uint8_t *capdu, size_t n, const struct mimc_buf *rx,
			 struct mimc_buf *tx, uint8_t *rapdu, size_t cap, size_t *len, uint32_t *wait_us);

/** Build S(DESELECT) into @p tx.
 *  @param s   caller-owned, updated
 *  @param tx  caller-owned, filled
 *  @return MIMC_ISODEP_LINK_SEND, or -EMSGSIZE / -EINVAL
 */
int mimc_isodep_pcd_deselect(struct mimc_isodep_pcd *s, struct mimc_buf *tx);

/** One block exchange of a PCD transport: send @p tx (the engine's block), wait up to @p wait_us
 *  for the answer into the transport's own buffer and strip its CRC.
 *  @return 0 with @c *rx the answer, or NULL after a recoverable lower-layer error with @c *soft
 *          that error code (see mimc_isodep_link_rx_soft); a negative errno for any other error
 *  @param ctx      the pointer given to mimc_isodep_pcd_run
 *  @param wait_us  frame waiting time to use
 *  @param rx       caller-owned, filled
 *  @param soft     caller-owned, filled
 */
typedef int (*mimc_isodep_pcd_xchg_fn)(void *ctx, uint32_t wait_us, const struct mimc_buf **rx,
				      int *soft);

/** Map a lower-layer result to the transport callback contract: 0 gives @c *rx = @p rx_buf;
 *  -EMSGSIZE becomes the soft error -EBADMSG; -ETIMEDOUT, -EBADMSG and -EIO are soft errors
 *  as they are (the engine recovers them as an invalid block, ISO/IEC 14443-4 s7.5.6).
 *  @return 0 for those results; any other @p ret as returned (with @c *rx NULL, @c *soft 0)
 *  @param ret     result of the lower layer's frame call
 *  @param rx_buf  borrowed, the answer buffer
 *  @param rx      caller-owned, filled
 *  @param soft    caller-owned, filled
 */
int mimc_isodep_link_rx_soft(int ret, const struct mimc_buf *rx_buf, const struct mimc_buf **rx,
			    int *soft);

/** Send one C-APDU and collect its R-APDU: the PCD loop over mimc_isodep_pcd_begin and
 *  mimc_isodep_pcd_on_rx, with @p xchg doing the I/O. The caller sets @c s->cfg first.
 *  @return 0 with @p rapdu holding the answer; -ETIMEDOUT, -EBADMSG, -EMSGSIZE, -EINVAL as the
 *          engine; the soft error code when the retries ran out on a lower-layer error; any
 *          other negative errno of @p xchg as returned
 *  @param s      caller-owned, updated; its cfg is set by the caller first
 *  @param capdu  borrowed
 *  @param rapdu  caller-owned, reset by the caller; filled
 *  @param tx     caller-owned scratch for the blocks the engine builds
 *  @param xchg   transport callback
 *  @param ctx    passed to @p xchg
 */
int mimc_isodep_pcd_run(struct mimc_isodep_pcd *s, const struct mimc_buf *capdu,
			struct mimc_buf *rapdu, struct mimc_buf *tx, mimc_isodep_pcd_xchg_fn xchg,
			void *ctx);

/** PICC "last block sent" (@c mimc_isodep_picc.state), for retransmission. */
#define MIMC_ISODEP_PICC_NONE 0U /**< nothing sent yet */
#define MIMC_ISODEP_PICC_I    1U /**< an I-block */
#define MIMC_ISODEP_PICC_RACK 2U /**< an R(ACK) */
#define MIMC_ISODEP_PICC_WTX  3U /**< an S(WTX) */

/** The card-side (PICC) block engine state; caller-owned. */
struct mimc_isodep_picc {
	struct mimc_isodep_link_cfg cfg; /**< link parameters, refreshed by the caller */
	const uint8_t *rsp;     /**< the R-APDU being sent: borrowed, must stay unchanged until the next C-APDU */
	uint16_t cap_len;       /**< C-APDU bytes assembled */
	uint16_t rsp_len;       /**< R-APDU length */
	uint16_t rsp_sent;      /**< R-APDU bytes sent so far */
	uint16_t last_len;      /**< INF length of the last I-block */
	uint8_t block_num;      /**< 1 after init (rule B, after RATS / ATTRIB) */
	uint8_t state;          /**< NFC_ISODEP_PICC_*: kind of the last block sent */
	uint8_t last_wtxm;      /**< WTXM of the last S(WTX) sent */
	bool overflow;          /**< a chained C-APDU over apdu_max: ACK to its end, then 67 00 */
	bool chain_open;        /**< the reader is chaining a C-APDU to us */
	bool wtx_pending;       /**< S(WTX) sent; the reader's S(WTX) answer re-delivers the C-APDU */
	bool last_chain;        /**< the last I-block had the chaining bit */
};

/** Reset: block number 1, nothing sent, nothing assembled.
 *  @param s    caller-owned, filled
 *  @param cfg  borrowed, copied
 */
void mimc_isodep_picc_init(struct mimc_isodep_picc *s, const struct mimc_isodep_link_cfg *cfg);

/** One block from the reader (CRC stripped).
 *  @return MIMC_ISODEP_LINK_DONE: a complete C-APDU in @c capdu[0..*len) for the child (also when
 *          the reader's S(WTX) answer re-delivers the pending one);
 *          MIMC_ISODEP_LINK_SEND: @p tx holds R(ACK), a retransmission, the next I-block of a
 *          chained R-APDU or 67 00; MIMC_ISODEP_LINK_DESELECTED: @p tx holds the answer;
 *          0: dropped (invalid block or not for us); -EMSGSIZE / -EINVAL as encode
 *  @param s      caller-owned, updated
 *  @param rx     borrowed
 *  @param capdu  caller-owned, @p cap bytes
 *  @param cap    room in @p capdu
 *  @param len    caller-owned, filled on DONE
 *  @param tx     caller-owned, filled on SEND / DESELECTED */
int mimc_isodep_picc_on_rx(struct mimc_isodep_picc *s, const struct mimc_buf *rx, uint8_t *capdu, size_t cap,
			  size_t *len, struct mimc_buf *tx);

/** The child's R-APDU: build the first I-block (chained when it exceeds the frame). The reader's
 *  R(ACK)s fetch the rest through mimc_isodep_picc_on_rx. @p rapdu must stay valid and unchanged.
 *  @param s      caller-owned, updated
 *  @param rapdu  borrowed, @p n bytes
 *  @param n      bytes in @p rapdu
 *  @param tx     caller-owned, filled
 *  @return MIMC_ISODEP_LINK_SEND; -EMSGSIZE @p n over apdu_max or a block over @p tx; -EINVAL */
int mimc_isodep_picc_send(struct mimc_isodep_picc *s, const uint8_t *rapdu, size_t n, struct mimc_buf *tx);

/** Ask the reader for time: S(WTX) with @p wtxm.
 *  @param s     caller-owned, updated
 *  @param wtxm  1..59
 *  @param tx    caller-owned, filled
 *  @return MIMC_ISODEP_LINK_SEND; -EINVAL @p wtxm 0 or > 59 */
int mimc_isodep_picc_wtx(struct mimc_isodep_picc *s, uint8_t wtxm, struct mimc_buf *tx);

/** The PCD's link parameters of one poller (4A or 4B): frames of at most
 *  MIN(@p fsc, @p radio_frame, @p block_size) bytes, CRC included.
 *  @param fsc          the card's FSC
 *  @param radio_frame  the session radio's largest frame (the link bound)
 *  @param block_size   our buffer size (the Kconfig BLOCK_SIZE)
 *  @param retries      R(NAK)/R(ACK) repeats per block exchange
 *  @param wtx_max_ms   bound of the S(WTX) time per block exchange
 *  @param fwt_us       the card's frame waiting time
 *  @return the config; @c apdu_max, the CID fields are 0 (PCD side)
 */
struct mimc_isodep_link_cfg mimc_isodep_pcd_cfg(uint16_t fsc, uint16_t radio_frame,
						uint16_t block_size, uint8_t retries,
						uint32_t wtx_max_ms, uint32_t fwt_us);

/** One block of a PICC listener (4A or 4B) through the engine: run mimc_isodep_picc_on_rx,
 *  and on DONE hand out the assembled C-APDU.
 *  @param s          caller-owned, updated
 *  @param rx         borrowed, the block
 *  @param capdu_data caller-owned, @p cap bytes, the C-APDU assembly
 *  @param cap        room in @p capdu_data
 *  @param capdu_buf  caller-owned, its data is @p capdu_data; sized on DONE
 *  @param capdu      caller-owned, set to @p capdu_buf on DONE
 *  @param tx         caller-owned, filled on SEND / DESELECTED
 *  @param act        caller-owned, the engine's result (enum mimc_isodep_link_act or <= 0)
 *  @return 1 on DONE with @c *capdu set; < 0 an error (also from the sizing); else @c *act (0
 *          ignored, < 0 dropped, or the SEND / DESELECTED value, which the caller replaces by
 *          the result of transmitting @p tx)
 */
int mimc_isodep_picc_block(struct mimc_isodep_picc *s, const struct mimc_buf *rx,
			  uint8_t *capdu_data, size_t cap, struct mimc_buf *capdu_buf,
			  const struct mimc_buf **capdu,
			  struct mimc_buf *tx, int *act);

/** The answer of a plain card (no application) to @p capdu: 6A 82 to SELECT, 6D 00 to any other
 *  command.
 *  @param sw      caller-owned, reset over @p data and @p parity, then holds the status word
 *  @param data    caller-owned, @p cap bytes (at least 2)
 *  @param parity  caller-owned, the parity bits of @p sw
 *  @param cap     room in @p data
 *  @param capdu   borrowed
 *  @return 0; < 0 as mimc_buf_set
 */
int mimc_isodep_plain_sw(struct mimc_buf *sw, uint8_t *data, uint8_t *parity, uint16_t cap,
			const struct mimc_buf *capdu);

#ifdef __cplusplus
}
#endif

#endif /* MIMC_SRC_UTIL_NFC_ISODEP_LINK_H_ */
