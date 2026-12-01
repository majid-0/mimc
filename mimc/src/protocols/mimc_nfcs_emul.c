/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A mimc listener as the logic of a card emulation profile of zephyr-nfc-stack
 * (mimc_nfcs_emul.h): what mimc/tests/common/nfcs_card/nfcs_card_host.c does for the card model
 * of the tests, for the product. The stack runs ISO-DEP (RATS, PPS, the blocks, chaining) and
 * gives the handler each whole command; the listener is begun at the APDU level, where the
 * chip (here the stack) does the blocks and a C-APDU passes through, and its 3A filter copies
 * its reply into a buffer of the host's (iso14443_3a_listener.capture) instead of sending it.
 * The listener works on a copy of the model; what a reader wrote goes back to the card model
 * when the reader lets go and when the session stops, on the runner thread.
 *
 * The frame-level type A cards, a bare 3A card and the Ultralight / NTAG family, are hosted the
 * same way as a second kind of profile (NFCS_CE_FRAME_A_DEFINE): their listeners are begun at the
 * frame level, the stack gives the handler each frame without its CRC_A, and a reply of 4 bits,
 * the ACK or NAK of an Ultralight command, goes out as it is (the ST25R3916 family sends it too,
 * see frame_kind()). The protocol picks the kind (frame_kind()).
 *
 * NFC-B, NFC-F and NFC-V cards (ISO 14443-3B, FeliCa, ISO 15693-3, SLIX) are the frame kind of
 * the stack (NFCS_CE_FRAME_B_DEFINE and the two after it, ce.h): the radio answers the detection
 * from the identity of the profile, and every frame after it comes here with its CRC removed and
 * its answer goes out with the CRC added. Those listeners work at RAW, where the CRC is theirs:
 * the host puts it back before the listener sees the frame and takes it off the reply, which the
 * listener gives into the capture its own send path has. The radio
 * answers the detection, so the first frame is the one after it: the 3B listener, which answers
 * ATTRIB only in the state its REQB puts it in, is taken there by the host (prime()).
 *
 * ISO 14443-4B is two profiles of one card, and the radio decides (struct mimc_nfcs_listen_opts,
 * iso_dep_b: an NCI controller whose caps state listen on NFC-B at APDU). On a controller it is
 * the stack's ISO-DEP card on NFC-B (NFCS_CE_APDU_B_DEFINE, ce.h "Controller"): the controller
 * answers ALLB_REQ, SENSB_REQ and ATTRIB and runs ISO-DEP, the 4B listener is begun at the APDU
 * level, each whole C-APDU reaches it as an RX event after the ACTIVATED of the controller's ATTRIB
 * and its R-APDU goes back whole, through the same handler as the type A cards (emul_apdu()). On
 * every other radio (a radio of rf.h answers -ENOTSUP for that kind) it is hosted at RAW: its
 * listener runs the block protocol (chaining, R(ACK), S(DESELECT)) itself on the 3B listener,
 * behind the frame kind of NFC-B. A 3B card is the frame kind only, on every radio: a controller
 * takes no frame kind and has no ISO-DEP profile for a 3B card. The identity of a 3B or 4B card
 * states the protocol info of its model besides the PUPI and the application data (rf.h, struct
 * nfcs_listen_b; protocol_info_take()): what the listener's ATQB holds, but for the bit rates above
 * 106 kbit/s, the frame size above what the stack's frame kind takes and the NAD and CID bits,
 * which the stack's card cannot keep. On a controller the NFCID0 and the application data are the
 * model's PUPI and application data and the controller takes of the three bytes the bit rate
 * byte, Protocol_Type b1, FWI, b3 of ADC and the DID bit of FO, and builds FSCI itself (ce.h). No
 * radio of the stack takes the frame kind of NFC-B today.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/logging/log.h>
#include <zephyr/sys/util.h>

#include <nfc_stack/ce.h>
#include <nfc_stack/stack.h>

#include <mimc/mimc_device.h>

#include "util/mimc_buf.h"
#include "util/mimc_crc.h"
#include "util/mimc_isodep.h"
#include "protocols/mimc_emul.h"
#include "protocols/mimc_nfcs_emul.h"
#include "protocols/mimc_protocol_nfcs.h"
#include "protocols/mimc_protocol_listen.h"
#include "protocols/mimc_protocol_listen_ctx.h"

/* The identities of B, F and V are built for the families that have a listener in this build
 * (the 4B card on a controller takes that of B), the frame handler for the frame kinds of the
 * build: NFC-B and NFC-V only with their emulation options.
 */
#if defined(CONFIG_MIMC_ISO14443_3B) || defined(CONFIG_MIMC_FELICA) || \
	defined(CONFIG_MIMC_ISO15693_3_EMULATION)
#define EMUL_BFV_KINDS 1
#endif
#if defined(CONFIG_MIMC_ISO14443_3B_EMULATION) || defined(CONFIG_MIMC_FELICA) || \
	defined(CONFIG_MIMC_ISO15693_3_EMULATION)
#define EMUL_BFV_FRAMES 1
#endif

/* The command and the reply of one exchange: what the stack's buffers hold, the APDU kind's or
 * the frame kind's, a frame of B, F or V with the CRC the host puts back (2 bytes).
 */
#if defined(CONFIG_NFC_STACK_CE_APDU)
#define EMUL_APDU_MAX CONFIG_NFC_STACK_CE_APDU_MAX
#else
#define EMUL_APDU_MAX 0
#endif
#define EMUL_BUF_MAX MAX(EMUL_APDU_MAX, (CONFIG_NFC_STACK_CE_FRAME_MAX + MIMC_CRC_B_SIZE))

/* The largest frame of B, F and V with its CRC (the bound the listeners are given); both operands
 * unsigned (MISRA 10.4).
 */
#define EMUL_FRAME_WITH_CRC                                                                        \
	((uint16_t)((uint32_t)CONFIG_NFC_STACK_CE_FRAME_MAX + (uint32_t)MIMC_CRC_B_SIZE))

LOG_MODULE_REGISTER(mimc_nfcs_emul, LOG_LEVEL_INF);

BUILD_ASSERT(MIMC_CRC_B_SIZE == MIMC_CRC_F_SIZE, "one CRC length for B, F and V");

#if defined(CONFIG_MIMC_FELICA) && defined(CONFIG_NFC_STACK_ST25R3916_LISTEN_F)
/* A FeliCa card a radio emulates answers a four-block READ with 77 bytes and a longer read with
 * more; the stack drops an answer longer than its frame buffer unsent. 256, the most the stack
 * allows, carries the largest answer of the listener.
 */
BUILD_ASSERT(CONFIG_NFC_STACK_CE_FRAME_MAX >= 256,
	     "FeliCa listen needs CONFIG_NFC_STACK_CE_FRAME_MAX=256");
#endif

#define SEL_RES_MASK 0x60U /* b7 and b6 of SEL_RES */
#define SEL_RES_4A   0x20U /* 01b: a Type 4A card (Digital 2.3 Table 20) */
#define SEL_RES_NONE 0x00U /* 00b: neither ISO-DEP nor NFC-DEP: a frame card (Table 20) */

#define REQB_AFI_ALL 0x00U /* the REQB the host stands in for: AFI 0, PARAM 0 (14443-3 7.9) */

/* The session (one listen claim). */
static struct {
	struct mimc_card model; /* the listener's copy of the card model */
	union mimc_l3_listen_ctx ctx;
	struct mimc_emul_params params;
	const struct mimc_protocol_listen_ops *ops;
	enum mimc_tech tech; /* of the profile: A (APDU or frame), or B, F, V (frame) */
	bool primed;         /* B: the listener was taken to its READY state since the activation */
	bool apdu_b;         /* a 4B card as the stack's ISO-DEP card on NFC-B (a controller serves it) */
	bool active; /* begun: the handler and the events reach the listener */
	bool idle_pending; /* frame kind A: the listener sent a NAK, the card goes idle next frame */
	struct mimc_buf rx;
	struct mimc_buf cap; /* the 3A filter's capture: the reply the listener gave */
	uint8_t rx_data[EMUL_BUF_MAX];
	uint8_t rx_parity[DIV_ROUND_UP(EMUL_BUF_MAX, 8U)];
	uint8_t cap_data[EMUL_BUF_MAX];
	uint8_t cap_parity[DIV_ROUND_UP(EMUL_BUF_MAX, 8U)];
} E;

static struct nfcs_listen_a emul_id;

#if defined(CONFIG_MIMC_ISO14443_4B)
/* The host reaches the 3B part of a 4B card through the first member of each level: the capture
 * of the listener (capture_set(): E.ctx.b3) and the model (identity_bfv(): data.iso14443_3b), as it
 * does for the 3B card itself. Each level of 4B starts with its 3B part.
 */
BUILD_ASSERT(offsetof(struct iso14443_4b_plain_listener, l) == 0U,
	     "the 4B listener is the first member of the plain 4B card");
BUILD_ASSERT(offsetof(struct iso14443_4b_listener, iso) == 0U,
	     "the 3B listener is the first member of the 4B listener");
BUILD_ASSERT(offsetof(struct iso14443_4b_data, iso14443_3b) == 0U,
	     "the 3B model is the first member of the 4B model");
#endif

/* Where the listener of the session puts a reply instead of sending it: the capture of its own
 * filter. A SLIX listener's first member is the 15693 listener, as every type A listener's is
 * the chain of its parents' down to the 3A filter, and a 4B listener's the 3B listener.
 */
static void capture_set(struct mimc_buf *cap)
{
	switch (E.tech) {
#if defined(CONFIG_MIMC_ISO14443_3B)
	case MIMC_TECH_B:
		E.ctx.b3.capture = cap;
		break;
#endif
#if defined(CONFIG_MIMC_FELICA)
	case MIMC_TECH_F:
		E.ctx.felica.capture = cap;
		break;
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	case MIMC_TECH_V:
		E.ctx.v.capture = cap;
		break;
#endif
	case MIMC_TECH_A:
	default:
		E.ctx.iso.capture = cap;
		break;
	}
}

/* The listener's answer to one event. Its reply, if any, is in E.cap. */
static enum mimc_step step(enum mimc_emul_event_type type, const struct mimc_buf *rx)
{
	const struct mimc_emul_event ev = {.type = type, .rx = rx, .tech = E.tech};

	mimc_buf_reset(&E.cap);
	capture_set(&E.cap);
	return E.ops->step(&E.ctx, &ev);
}

/* The frame the stack gave into E.rx: false when the card is not begun or the frame does not fit
 * (MISRA 13.5: the call stays out of the right operand of &&).
 */
static bool rx_accept(const uint8_t *cmd, size_t cmd_len)
{
	bool ok = false;

	if (E.active && (cmd_len <= sizeof(E.rx_data))) {
		ok = (mimc_buf_set(&E.rx, cmd, cmd_len) == 0);
	}
	return ok;
}

static enum nfcs_ce_action emul_apdu(void *user, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp,
				     size_t rsp_cap, size_t *rsp_len)
{
	enum nfcs_ce_action act = NFCS_CE_SILENT;
	size_t n;

	ARG_UNUSED(user);
	*rsp_len = 0U;
	if (!rx_accept(cmd, cmd_len)) {
		return act;
	}
	(void)step(MIMC_EMUL_EV_RX, &E.rx);
	n = mimc_buf_size_bytes(&E.cap);
	if ((mimc_buf_size_bits(&E.cap) != 0U) && (n <= rsp_cap)) {
		(void)memcpy(rsp, mimc_buf_cdata(&E.cap), n);
		*rsp_len = n;
		act = NFCS_CE_SEND;
	}
	return act;
}

/* The ATS the stack is given: TA(1), the historical bytes, the FSCI and TB(1) of the ATS the
 * listener presents (ats_take()), set before the start and kept for the session. The rest of T0
 * (Y(1)) and TC(1) are the stack's, and a radio raises the FWI of TB(1) to its own (ce.h, "Type 4
 * tag, activation and ISO-DEP"); on a controller T0 with its FSCI and TC(1) are the controller's,
 * which takes the FSCI and ignores it, and TB(1) goes to it as stated.
 */
static struct nfcs_ce_ats emul_ats;

NFCS_CE_APDU_A_ATS_DEFINE(mimc_nfcs_emul_ce, &emul_id, &emul_ats, emul_apdu, NULL);

/* The cards that answer frames, not APDUs: a bare 3A card (identity only) and the Ultralight / NTAG
 * family with its 4-bit ACK and NAK. Their listeners run at the frame level: the stack hands each
 * frame without its CRC_A and adds it to a reply of whole bytes; a reply of 4 bits goes out as it
 * is. The frame kind asks the radio for NFC-A collision resolution and a listen tier (and the RF
 * tier for the 4 bits), not for caller parity: the ST25R3916B serves it, the raw kind it does not
 * (ce.h, "Radio"). An NCI controller refuses it (ce.h, "Controller").
 * On a radio that sends no 4-bit frame as a card a reader gets no ACK and no NAK, and to it the
 * card is read-only; no radio of the pinned stack is one (the ST25R3916 family sends them since
 * stack 4cd7e91). The handler is not told that a reply was dropped, so the session states it
 * before the start (struct mimc_nfcs_listen_opts, no_ack): the listener then refuses every
 * command whose answer is an ACK, and the card keeps nothing a reader cannot know it wrote.
 */
static bool frame_kind(uint8_t protocol)
{
	return (protocol == MIMC_PROTOCOL_ISO14443_3A) ||
	       (protocol == MIMC_PROTOCOL_MF_ULTRALIGHT);
}

/* A frame handler of the stack's pump (nfcs_ce_frame_fn): the frame goes to the listener as an RX
 * event, its reply is what the 3A filter captured, in bits. No reply: the listener's RESET is the
 * card back to idle and its SLEEP a halt. A reply with RESET is a NAK: it goes out and the card
 * stays active in the stack, which has no action that sends and then goes idle (ce.h); the next
 * frame then sends it to idle, as the Classic card does, so that the radio and the listener, now
 * idle, do not stay apart.
 */
static enum nfcs_ce_action emul_frame(void *user, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp,
				      size_t rsp_cap, size_t *rsp_bits)
{
	enum nfcs_ce_action act = NFCS_CE_SILENT;
	enum mimc_step s;
	size_t n;
	uint16_t bits;

	ARG_UNUSED(user);
	*rsp_bits = 0U;
	if (!rx_accept(cmd, cmd_len)) {
		return act;
	}
	if (E.idle_pending) {
		E.idle_pending = false;
		return NFCS_CE_GO_IDLE;
	}
	s = step(MIMC_EMUL_EV_RX, &E.rx);
	bits = mimc_buf_size_bits(&E.cap);
	n = mimc_buf_size_bytes(&E.cap);
	if ((bits != 0U) && (n <= rsp_cap)) {
		(void)memcpy(rsp, mimc_buf_cdata(&E.cap), n);
		*rsp_bits = bits;
		E.idle_pending = (s == MIMC_STEP_RESET);
		act = NFCS_CE_SEND;
	} else if (s == MIMC_STEP_RESET) {
		act = NFCS_CE_GO_IDLE;
	} else if (s == MIMC_STEP_SLEEP) {
		act = NFCS_CE_GO_SLEEP;
	} else {
		/* a command with no reply, or one longer than the stack's frame buffer: silence */
	}
	return act;
}

NFCS_CE_FRAME_A_DEFINE(mimc_nfcs_emul_ce_frame, &emul_id, emul_frame, NULL);

#if defined(EMUL_BFV_KINDS)
/* The NFC-B, NFC-F and NFC-V identities the radio answers the detection from. */
static struct nfcs_listen_b emul_b;
static struct nfcs_listen_f emul_f;
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
static struct nfcs_listen_v emul_v;
#endif

#if defined(EMUL_BFV_FRAMES)
/* The REQB the radio answered: the listener, which answers ATTRIB only after its own REQB, is
 * brought to its READY state by one (AFI 0: every card; its ATQB is not sent, the radio sent
 * it). After a field that went away or a new activation the listener starts from IDLE first.
 */
static void prime(void)
{
	static const uint8_t reqb[] = {0x05U, REQB_AFI_ALL, 0x00U};

	if ((E.tech == MIMC_TECH_B) && !E.primed) {
		E.primed = true;
		(void)step(MIMC_EMUL_EV_FIELD_OFF, NULL);
		if (mimc_buf_set(&E.rx, reqb, sizeof(reqb)) == 0) {
			if (mimc_crc_b_append(&E.rx) == 0) {
				(void)step(MIMC_EMUL_EV_RX, &E.rx);
			}
		}
	}
}

/* The frame the stack gave, with the CRC of its technology put back (the listeners work at RAW,
 * where the CRC is theirs) into E.rx.
 */
static int rx_with_crc(const uint8_t *cmd, size_t cmd_len)
{
	int ret = mimc_buf_set(&E.rx, cmd, cmd_len);

	if (ret == 0) {
		ret = (E.tech == MIMC_TECH_F) ? mimc_crc_f_append(&E.rx) : mimc_crc_b_append(&E.rx);
	}
	return ret;
}

/* One frame of the reader after the detection on NFC-B, NFC-F or NFC-V, its CRC removed by the
 * stack: the listener's answer with its CRC taken off (the stack adds it), whole bytes. The
 * listener may halt itself (HLTB) in the answer that is sent: ce.h has no action to send and
 * sleep, and the listener's own state keeps it silent.
 */
static enum nfcs_ce_action emul_frame_bfv(void *user, const uint8_t *cmd, size_t cmd_len,
					  uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	enum nfcs_ce_action act = NFCS_CE_SILENT;
	enum mimc_step s;
	size_t n;

	ARG_UNUSED(user);
	*rsp_bits = 0U;
	if (!E.active || (cmd_len == 0U) ||
	    ((cmd_len + MIMC_CRC_B_SIZE) > sizeof(E.rx_data))) {
		return act;
	}
	prime();
	if (rx_with_crc(cmd, cmd_len) != 0) {
		return act;
	}
	s = step(MIMC_EMUL_EV_RX, &E.rx);
	n = mimc_buf_size_bytes(&E.cap);
	if (((mimc_buf_size_bits(&E.cap) % 8U) == 0U) && (n > MIMC_CRC_B_SIZE) &&
	    ((n - MIMC_CRC_B_SIZE) <= rsp_cap)) {
		(void)memcpy(rsp, mimc_buf_cdata(&E.cap), n - MIMC_CRC_B_SIZE);
		*rsp_bits = (n - MIMC_CRC_B_SIZE) * 8U;
		act = NFCS_CE_SEND;
	} else if (s == MIMC_STEP_RESET) {
		act = NFCS_CE_GO_IDLE;
	} else if (s == MIMC_STEP_SLEEP) {
		act = NFCS_CE_GO_SLEEP;
	} else {
		/* no reply: the reader's retry is its own */
	}
	return act;
}
#endif /* EMUL_BFV_FRAMES */
#endif /* EMUL_BFV_KINDS */

#if defined(CONFIG_MIMC_ISO14443_3B_EMULATION)
NFCS_CE_FRAME_B_DEFINE(mimc_nfcs_emul_ce_b, &emul_b, emul_frame_bfv, NULL);
#endif
#if defined(CONFIG_MIMC_FELICA)
NFCS_CE_FRAME_F_DEFINE(mimc_nfcs_emul_ce_f, &emul_f, emul_frame_bfv, NULL);
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
NFCS_CE_FRAME_V_DEFINE(mimc_nfcs_emul_ce_v, &emul_v, emul_frame_bfv, NULL);
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
/* The 4B card on a radio that serves the stack's ISO-DEP card on NFC-B (an NCI controller): the same
 * identity as the frame kind (emul_b), the whole C-APDUs to the handler of the type A cards.
 */
NFCS_CE_APDU_B_DEFINE(mimc_nfcs_emul_ce_b_apdu, &emul_b, emul_apdu, NULL);
#endif

/* The technology a family's card is presented on. */
static enum mimc_tech tech_of(uint8_t protocol)
{
	enum mimc_tech tech = MIMC_TECH_A;

	if ((protocol == MIMC_PROTOCOL_ISO14443_3B) || (protocol == MIMC_PROTOCOL_ISO14443_4B)) {
		tech = MIMC_TECH_B;
	} else if (protocol == MIMC_PROTOCOL_FELICA) {
		tech = MIMC_TECH_F;
	} else if ((protocol == MIMC_PROTOCOL_ISO15693_3) || (protocol == MIMC_PROTOCOL_SLIX)) {
		tech = MIMC_TECH_V;
	} else {
		/* a type A card: ISO-DEP or frame */
	}
	return tech;
}

/* The FSCI of T0 of the ATS the listener presents, as the stack takes it (struct nfcs_ce_ats,
 * fsci): the stored FSCI as the listener clamped it, when it is one a listener announces
 * (NFCS_CE_FSCI_MIN to NFCS_CE_FSCI_MAX, 2h to Ch); 0, not stated, for a card without an ATS (no T0:
 * TL 1) or an FSCI outside that range (0 and 1 are under the 32 bytes of a listener, and the stack
 * refuses 1 at its start), where the stack announces its own. Nothing is clamped here: the stack
 * announces the smaller of this and the frame its own card receives (ce.h, "Type 4 tag, activation
 * and ISO-DEP"). A controller keeps its own FSCI and ignores this one (ce.h, "Controller").
 */
static uint8_t ats_fsci(const struct mimc_isodep_ats *a)
{
	uint8_t fsci = 0U;

	if (a->tl > 1U) {
		const uint8_t code = mimc_isodep_ats_fsci(a);

		if ((code >= NFCS_CE_FSCI_MIN) && (code <= NFCS_CE_FSCI_MAX)) {
			fsci = code;
		}
	}
	return fsci;
}

/* Largest FWI and SFGI a listener states (FWI_T4AT,MAX and SFGI_T4AT,MAX, Digital 2.3 Table 114). */
#define ATS_TB1_NIBBLE_MAX 8U

/* The TB(1) of the ATS @p a for the stack: as the listener presents it, with an FWI or SFGI above 8
 * stated as 8. Card files hold FWI 9 to 14 (and 15, RFU), and the stack refuses a nibble above 8 at
 * its start (-EINVAL). A radio raises a lower FWI to its own, a controller takes it as stated. No
 * TB(1) gives 0, not stated: the stack's own. A nibble stated as 8 is logged once, at the start.
 */
static uint8_t ats_tb1(const struct mimc_isodep_ats *a)
{
	uint8_t tb1 = 0U;

	if (a->has_tb1) {
		uint8_t fwi = (uint8_t)(a->tb1 >> 4U);
		uint8_t sfgi = (uint8_t)(a->tb1 & 0x0FU);

		if ((fwi > ATS_TB1_NIBBLE_MAX) || (sfgi > ATS_TB1_NIBBLE_MAX)) {
			LOG_WRN("ATS TB(1) %02Xh: FWI %u, SFGI %u above %u are stated as %u",
				(unsigned int)a->tb1, (unsigned int)fwi, (unsigned int)sfgi,
				(unsigned int)ATS_TB1_NIBBLE_MAX, (unsigned int)ATS_TB1_NIBBLE_MAX);
		}
		if (fwi > ATS_TB1_NIBBLE_MAX) {
			fwi = ATS_TB1_NIBBLE_MAX;
		}
		if (sfgi > ATS_TB1_NIBBLE_MAX) {
			sfgi = ATS_TB1_NIBBLE_MAX;
		}
		tb1 = (uint8_t)((uint8_t)(fwi << 4U) | sfgi);
	}
	return tb1;
}

/* TA(1), the historical bytes, the FSCI and TB(1) the listener presents (its ATS holds TL T0 [TA(1)
 * TB(1) TC(1)] and the historical bytes), for the stack's APDU card. A card without a TA(1) gives
 * 00h, the stack's own. The historical bytes stay in the params, which outlive the session; the
 * stack refuses more than 15 of them at its start (-EINVAL).
 */
static int ats_take(const struct mimc_emul_params *p)
{
	struct mimc_isodep_ats a = {0};
	int ret = (mimc_isodep_ats_parse(p->ats, p->ats_len, &a) == 0) ? 0 : -EINVAL;

	if (ret == 0) {
		emul_ats = (struct nfcs_ce_ats){.ta1 = a.has_ta1 ? a.ta1 : 0U,
						.hist = a.hist,
						.hist_len = a.hist_len,
						.fsci = ats_fsci(&a),
						.tb1 = ats_tb1(&a)};
	}
	return ret;
}

/* What the stack can present as an NFC-A identity of an ISO-DEP card, or of a frame card (no
 * ISO-DEP bit in its SAK: its RATS would reach the frame handler, which answers none).
 */
static int identity_a(const struct mimc_emul_params *p, bool frame)
{
	int ret = 0;

	if ((p->tech != MIMC_TECH_A) || ((p->uid_len != 4U) && (p->uid_len != 7U) &&
					 (p->uid_len != 10U)) ||
	    ((p->sak & SEL_RES_MASK) != (frame ? SEL_RES_NONE : SEL_RES_4A))) {
		ret = -EINVAL;
	} else {
		(void)memset(&emul_id, 0, sizeof(emul_id));
		mimc_nfcs_sens_res(emul_id.sens_res, p->atqa, p->uid_len);
		emul_id.sel_res = p->sak;
		emul_id.nfcid1_len = p->uid_len;
		(void)memcpy(emul_id.nfcid1, p->uid, p->uid_len);
	}
	return ret;
}

#if defined(CONFIG_MIMC_ISO14443_3B)
#define PI_BIT_RATES_SAME 0x80U /* byte 1 b8: the one bit of it that promises no rate above 106 */
#define PI_FO_NAD_CID     0x03U /* byte 3 b2 and b1: the NAD and CID the 4B listener does not take */
#define PI_FSCI_SHIFT     4U    /* FSCI is the high nibble of byte 2 */
#define PI_FSCI_OTHER     0x0FU /* Protocol_Type: as stored */

/* The three bytes of protocol info of the card's ATQB (iso14443_3b_listener.c send_atqb()) that the
 * stack's frame kind presents (rf.h, struct nfcs_listen_b): what the listener keeps. The stack
 * presents them as given and its listener works at 106 kbit/s, takes no NAD or CID and takes frames
 * of CONFIG_NFC_STACK_CE_FRAME_MAX bytes and the CRC_B: so the bit rate byte keeps only its
 * same-rate flag, FSCI is at most that frame (the bound the 4B listener is given), and the NAD and
 * CID bits of FO are clear. Protocol_Type (whether ISO-DEP is offered), FWI and ADC are as stored:
 * the host derives no timing.
 */
static void protocol_info_take(const struct iso14443_3b_data *d)
{
	const uint8_t fsci_max = mimc_isodep_fsxi_for(EMUL_FRAME_WITH_CRC);
	const uint8_t fsci = MIN(iso14443_3b_fsci(d), fsci_max);

	BUILD_ASSERT(sizeof(emul_b.protocol_info) > ISO14443_3B_PROTO_INFO_LEN, "room for the model");
	emul_b.protocol_info[0] = (uint8_t)(d->proto_info[0] & PI_BIT_RATES_SAME);
	emul_b.protocol_info[1] =
		(uint8_t)((fsci << PI_FSCI_SHIFT) | (d->proto_info[1] & PI_FSCI_OTHER));
	emul_b.protocol_info[2] = (uint8_t)(d->proto_info[2] & ~PI_FO_NAD_CID);
	emul_b.protocol_info_len = ISO14443_3B_PROTO_INFO_LEN;
}
#endif

/* What the stack presents of the others. At RAW the listener's parameters carry the identity of a
 * FeliCa card only (the IDm, the PMm and the system code, which the stack takes in the order
 * of SENSF_RES); the PUPI, application data and protocol info of a type B card and the UID and
 * DSFID of an NFC-V card are the model's.
 */
static int identity_bfv(const struct mimc_emul_params *p)
{
	int ret = -EINVAL;

#if defined(CONFIG_MIMC_ISO14443_3B)
	if ((E.tech == MIMC_TECH_B) && (p->tech == MIMC_TECH_B)) {
		const struct iso14443_3b_data *d = &E.model.data.iso14443_3b;

		BUILD_ASSERT(sizeof(emul_b.nfcid0) == ISO14443_3B_PUPI_LEN, "NFCID0 is the PUPI");
		BUILD_ASSERT(sizeof(emul_b.application_data) == ISO14443_3B_APP_DATA_LEN,
			     "application data");
		(void)memcpy(emul_b.nfcid0, d->pupi, sizeof(emul_b.nfcid0));
		(void)memcpy(emul_b.application_data, d->app_data, sizeof(emul_b.application_data));
		protocol_info_take(d);
		ret = 0;
	}
#endif
#if defined(CONFIG_MIMC_FELICA)
	if ((E.tech == MIMC_TECH_F) && (p->tech == MIMC_TECH_F)) {
		BUILD_ASSERT(sizeof(emul_f.nfcid2) == MIMC_EMUL_FELICA_IDM_LEN, "NFCID2 is the IDm");
		BUILD_ASSERT(sizeof(emul_f.pad) == MIMC_EMUL_FELICA_PMM_LEN, "PAD is the PMm");
		emul_f.system_code[0] = (uint8_t)(p->system_code >> 8); /* most significant first */
		emul_f.system_code[1] = (uint8_t)(p->system_code & 0xFFU);
		(void)memcpy(emul_f.nfcid2, p->idm, sizeof(emul_f.nfcid2));
		(void)memcpy(emul_f.pad, p->pmm, sizeof(emul_f.pad));
		ret = 0;
	}
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	if ((E.tech == MIMC_TECH_V) && (p->tech == MIMC_TECH_V)) {
		const struct iso15693_3_data *d = &E.model.data.iso15693_3;

#if defined(CONFIG_MIMC_SLIX)
		if (E.model.protocol == MIMC_PROTOCOL_SLIX) {
			d = &E.model.data.slix.iso15693_3;
		}
#endif
		/* The model keeps the UID E0 first, INVENTORY_RES carries it LSB first. */
		for (size_t i = 0U; i < sizeof(emul_v.uid); i++) {
			emul_v.uid[i] = d->uid[sizeof(emul_v.uid) - 1U - i];
		}
		emul_v.dsfid = d->has_dsfid ? d->dsfid : 0U;
		ret = 0;
	}
#endif
	ARG_UNUSED(p);
	return ret;
}

/* The profile of a technology: B, F and V have one each, type A the APDU card or, for a frame
 * card, the frame kind.
 */
static const struct nfcs_ce_profile *profile_of(enum mimc_tech tech, bool frame)
{
	const struct nfcs_ce_profile *p = frame ? &mimc_nfcs_emul_ce_frame : &mimc_nfcs_emul_ce;

	switch (tech) {
#if defined(CONFIG_MIMC_ISO14443_3B)
	case MIMC_TECH_B:
#if defined(CONFIG_MIMC_ISO14443_3B_EMULATION)
		p = &mimc_nfcs_emul_ce_b;
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
		if (E.apdu_b) {
			p = &mimc_nfcs_emul_ce_b_apdu;
		}
#endif
		break;
#endif
#if defined(CONFIG_MIMC_FELICA)
	case MIMC_TECH_F:
		p = &mimc_nfcs_emul_ce_f;
		break;
#endif
#if defined(CONFIG_MIMC_ISO15693_3_EMULATION)
	case MIMC_TECH_V:
		p = &mimc_nfcs_emul_ce_v;
		break;
#endif
	case MIMC_TECH_A:
	default:
		break;
	}
	return p;
}

static int identity_take(const struct mimc_emul_params *p, bool frame)
{
	return (E.tech == MIMC_TECH_A) ? identity_a(p, frame) : identity_bfv(p);
}

/* What a reader wrote goes back to the card model (runner thread, or after the join). */
static void flush(struct mimc_card *dev)
{
	if (E.active && (E.ops->dirty != NULL)) {
		if (E.ops->dirty(&E.ctx)) {
			dev->data = E.model.data;
			dev->dirty = true;
		}
	}
}

/* Whether @p dev is the stack's ISO-DEP card on NFC-B: a 4B card, on a radio that serves it
 * (opts->iso_dep_b), in a build that has the kind. A 3B card never is (the controller has no ISO-DEP
 * profile for it).
 */
static bool apdu_b_of(const struct mimc_card *dev, const struct mimc_nfcs_listen_opts *opts)
{
	return IS_ENABLED(CONFIG_MIMC_ISO14443_4B) && IS_ENABLED(CONFIG_NFC_STACK_CE_APDU) &&
	       (dev->protocol == MIMC_PROTOCOL_ISO14443_4B) && (opts != NULL) && opts->iso_dep_b;
}

/* The listener of the session begun on the copy of the model. A type A card is begun at the APDU
 * level (the stack does the blocks) or, a frame card, at the frame level; the others at RAW, where
 * the listener has the CRC of its technology. MIFARE Plus is the one family whose listener takes
 * what a session lends: the rows of @p opts, begun in place of the table's unkeyed begin.
 */
static int begin_listener(const struct mimc_card *dev, const struct mimc_nfcs_listen_opts *opts,
			  bool frame)
{
	int ret;

#if defined(CONFIG_MIMC_MF_PLUS_EMULATION)
	if (dev->protocol == MIMC_PROTOCOL_MF_PLUS) {
		return mf_plus_listener_begin_auth(&E.ctx.mfp, &E.model.data.mf_plus,
						   (opts != NULL) ? opts->mfp_keys : NULL,
						   (opts != NULL) ? opts->mfp_key_count : 0U,
						   MIMC_LEVEL_APDU, &E.params);
	}
#endif
	ARG_UNUSED(opts);
	if (E.tech != MIMC_TECH_A) {
		/* A 4B card the radio serves as the stack's ISO-DEP card is begun at the APDU level (the
		 * controller runs the blocks); every other card of B, F and V at RAW.
		 */
		ret = E.ops->begin(&E.ctx, &E.model, E.apdu_b ? MIMC_LEVEL_APDU : MIMC_LEVEL_RAW,
				   &E.params);
	} else {
		ret = E.ops->begin(&E.ctx, &E.model, frame ? MIMC_LEVEL_FRAME : MIMC_LEVEL_APDU,
				   &E.params);
	}
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	if ((ret == 0) && (dev->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) && (opts != NULL)) {
		E.ctx.ul.no_ack = opts->no_ack; /* after the begin, which clears the context */
	}
#endif
	return ret;
}

int mimc_nfcs_emul_profile(const struct mimc_card *dev, const struct mimc_nfcs_listen_opts *opts,
			   const struct nfcs_ce_profile **out)
{
	const struct mimc_protocol_listen_ops *ops = mimc_protocol_listen_ops_of(dev->protocol);
	const bool frame = frame_kind(dev->protocol);
	const bool on_b = (tech_of(dev->protocol) == MIMC_TECH_B);
	const bool apdu_b = apdu_b_of(dev, opts);
	int ret = ((ops != NULL) && (ops->begin != NULL) && (ops->step != NULL)) ? 0 : -ENOTSUP;

	if ((ret == 0) && on_b && !apdu_b && !IS_ENABLED(CONFIG_MIMC_ISO14443_3B_EMULATION)) {
		ret = -ENOTSUP; /* no frame kind of NFC-B in this build: a 4B card on a controller only */
	}
	if (ret == 0) {
		mimc_wipe(&E.ctx, sizeof(E.ctx));
		E.active = false;
		E.idle_pending = false;
		E.ops = ops;
		E.tech = tech_of(dev->protocol);
		E.primed = false;
		E.apdu_b = apdu_b;
		E.model = *dev;
		E.rx = (struct mimc_buf){
			.data = E.rx_data, .parity = E.rx_parity, .capacity = sizeof(E.rx_data)};
		E.cap = (struct mimc_buf){
			.data = E.cap_data, .parity = E.cap_parity, .capacity = sizeof(E.cap_data)};
		ret = begin_listener(dev, opts, frame);
	}
#if defined(CONFIG_MIMC_TYPE4) && defined(CONFIG_NFC_STACK_CE_APDU)
	if ((ret == 0) && (dev->protocol == MIMC_PROTOCOL_TYPE4)) {
		/* The CC must not advertise a READ answer or an UPDATE the stack's buffers cannot carry
		 * (the handler would give none).
		 */
		struct type4_data *t4 = &E.model.data.type4;

		t4->mle = (uint16_t)MIN((uint32_t)t4->mle, (uint32_t)EMUL_APDU_MAX - 2U);
		t4->mlc = (uint16_t)MIN((uint32_t)t4->mlc, (uint32_t)EMUL_APDU_MAX - 5U);
	}
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
	if ((ret == 0) && (dev->protocol == MIMC_PROTOCOL_ISO14443_4B) && !E.apdu_b) {
		/* The 4B listener at RAW builds its blocks for the frame bound of its listen identity
		 * (its begin leaves it at CONFIG_MIMC_MAX_FRAME): the longest frame the stack's buffer
		 * carries, a frame of the handler's, CRC_B counted. A longer block would not fit
		 * the capture, and emul_frame_bfv() drops an answer longer than the buffer. At the
		 * APDU level the blocks are the controller's and there is no bound to set.
		 */
		E.params.caps.max_frame = EMUL_FRAME_WITH_CRC;
		E.params.caps_set = true;
	}
#endif
	if (ret == 0) {
		ret = identity_take(&E.params, frame);
	}
	if ((ret == 0) && (E.tech == MIMC_TECH_A) && !frame) {
		ret = ats_take(&E.params);
	}
	if (ret == 0) {
		E.active = true;
		*out = profile_of(E.tech, frame);
	} else if (ops != NULL) {
		mimc_wipe(&E.ctx, sizeof(E.ctx));
	} else {
		/* no listener: nothing was begun */
	}
	return ret;
}

void mimc_nfcs_emul_event(struct mimc_card *dev, const struct nfcs_event *ev)
{
	if (!E.active) {
		return;
	}
	switch (ev->type) {
	case NFCS_EVT_FIELD:
		E.primed = false;
		(void)step(ev->field_present ? MIMC_EMUL_EV_FIELD_ON : MIMC_EMUL_EV_FIELD_OFF, NULL);
		if (!ev->field_present) {
			flush(dev);
		}
		break;
	case NFCS_EVT_CE_ACTIVATED:
		E.primed = false;
		E.idle_pending = false;
		(void)step(MIMC_EMUL_EV_ACTIVATED, NULL);
		break;
	case NFCS_EVT_CE_DEACTIVATED:
		/* The reader let go: the next activation starts the listener afresh. */
		E.primed = false;
		E.idle_pending = false;
		flush(dev);
		break;
	default:
		break;
	}
}

void mimc_nfcs_emul_stopped(struct mimc_card *dev)
{
	flush(dev);
	if (E.active && (E.ops->wipe != NULL)) {
		E.ops->wipe(&E.ctx);
	}
	mimc_wipe(&E.ctx, sizeof(E.ctx));
	E.active = false;
}

#if defined(CONFIG_ZTEST)
const union mimc_l3_listen_ctx *mimc_nfcs_emul_test_ctx(void)
{
	return &E.ctx;
}
#endif
