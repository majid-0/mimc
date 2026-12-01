/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The card families on a zephyr-nfc-stack target (mimc_protocol_nfcs.h): which family a
 * target is, and the read and write of each family that runs on the stack. The target's
 * activation, ISO-DEP and the NFC Forum tag operations are the stack's.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/types.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_write_types.h>
#include <mimc/protocols/mf_plus.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/mimc_protocol_nfcs.h"
#if defined(CONFIG_NFC_STACK_CE)
#include "protocols/mimc_nfcs_emul.h"
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
#include <mimc/protocols/mf_desfire_admin.h>
#include "protocols/mf_desfire/mf_desfire_nfcs.h"
#endif
#if defined(CONFIG_MIMC_ISO14443_3B)
#include "protocols/iso14443_3b/iso14443_3b_nfcs.h"
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
#include "protocols/iso14443_4b/iso14443_4b_nfcs.h"
#endif
#if defined(CONFIG_MIMC_FELICA)
#include "protocols/felica/felica_nfcs.h"
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
#include "protocols/iso15693_3/iso15693_3_nfcs.h"
#endif
#if defined(CONFIG_MIMC_SLIX)
#include "protocols/slix/slix_nfcs.h"
#endif
#if defined(CONFIG_MIMC_EMV)
#include "protocols/emv/emv_nfcs.h"
#endif
#if defined(CONFIG_MIMC_ALIRO)
#include "protocols/aliro/aliro_nfcs.h"
#endif

bool mimc_nfcs_transient(int err)
{
	return (err == -ETIMEDOUT) || (err == -EBADMSG) || (err == -EPROTO) || (err == -ENOTCONN);
}

void mimc_nfcs_identity(const struct nfcs_target *target, struct iso14443_3a_data *d)
{
	const size_t n = MIN((size_t)target->id_len, sizeof(d->uid));
	const struct nfcs_nfca_params *a = nfcs_target_nfca(target);

	(void)memset(d, 0, sizeof(*d));
	(void)memcpy(d->uid, target->id, n);
	d->uid_len = (uint8_t)n;
	if (a != NULL) {
		d->atqa[0] = a->sens_res[0]; /* both in on-air order */
		d->atqa[1] = a->sens_res[1];
		d->sak = a->sel_res;
	}
}

size_t mimc_nfcs_uid(enum nfcs_tech tech, const uint8_t *id, uint8_t id_len, uint8_t *out,
		     size_t cap)
{
	const size_t n = MIN((size_t)id_len, cap);

	for (size_t i = 0U; i < n; i++) {
		/* The stack keeps an NFC-V identifier as INVENTORY_RES carries it, LSB first; the
		 * identifier of the model and of the detect event is E0 first.
		 */
		out[i] = (tech == NFCS_TECH_V) ? id[n - 1U - i] : id[i];
	}
	return n;
}

#if defined(CONFIG_MIMC_ISO14443_4A)
/* The ATS of an ISO-DEP target into @p d: mimc keeps TL in ats[0], the stack from T0 on. */
static void nfcs_ats(const struct nfcs_target *target, struct iso14443_4a_data *d)
{
	const struct nfcs_iso_dep_params *p = nfcs_target_iso_dep(target);

	d->ats_len = 0U;
	if ((p != NULL) && (((size_t)p->ats_len + 1U) <= sizeof(d->ats))) {
		d->ats[0] = (uint8_t)(p->ats_len + 1U);
		(void)memcpy(&d->ats[1], p->ats, p->ats_len);
		d->ats_len = d->ats[0];
	}
}
#endif

#if defined(CONFIG_MIMC_MF_PLUS)
/* A Type 2 target that may be a Plus at SL1: SAK 08h or 18h. */
static bool nfcs_sak_sl1(const struct nfcs_target *target)
{
	const struct nfcs_nfca_params *a = nfcs_target_nfca(target);

	return (target->protocol == NFCS_PROTO_T2T) && (a != NULL) &&
	       ((a->sel_res == 0x08U) || (a->sel_res == 0x18U));
}
#endif

#if defined(CONFIG_MIMC_MF_DESFIRE) || defined(CONFIG_MIMC_MF_PLUS) || defined(CONFIG_MIMC_TYPE4) || \
	defined(CONFIG_MIMC_EMV) || defined(CONFIG_MIMC_ALIRO)
/* One child's probe of an ISO-DEP target: its detect, the protocol it lists, and the rules of the
 * old scanner's table (mimc_protocol_scan.h): the rank is the order of the table; a Plus is not
 * asked after a DESFire (skip_after); a DESFire or Plus version is a verdict, so no PPSE or Aliro
 * SELECT follows it (neither card answers them, so sending them would not change the list).
 */
struct scan_probe {
	int (*detect)(const struct mimc_nfcs_io *io);
	uint8_t protocol;
	bool skip_after_desfire;
	bool skip_after_verdict;
	bool verdict;
};

static const struct scan_probe scan_probes[] = {
#if defined(CONFIG_MIMC_MF_DESFIRE)
	{mf_desfire_nfcs_detect, MIMC_PROTOCOL_MF_DESFIRE, false, false, true},
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	{mf_plus_nfcs_detect, MIMC_PROTOCOL_MF_PLUS, true, false, true},
#endif
#if defined(CONFIG_MIMC_TYPE4)
	{type4_nfcs_detect, MIMC_PROTOCOL_TYPE4, false, false, false},
#endif
#if defined(CONFIG_MIMC_EMV)
	{emv_nfcs_detect, MIMC_PROTOCOL_EMV, false, true, false},
#endif
#if defined(CONFIG_MIMC_ALIRO)
	{aliro_nfcs_detect, MIMC_PROTOCOL_ALIRO, false, true, false},
#endif
};

/* The exchange the probes of one scan go through: the target's own, and whether an exchange left
 * it out of step (xfer.h: -ETIMEDOUT, -EBADMSG or -EPROTO on an ISO-DEP target).
 */
struct scan_link {
	const struct mimc_nfcs_io *base;
	bool out_of_step;
};

static int scan_link_xchg(void *ctx, struct nfcs_xfer *xfer)
{
	struct scan_link *l = ctx;
	const int ret = l->base->xchg(l->base->ctx, xfer);

	if ((ret == -ETIMEDOUT) || (ret == -EBADMSG) || (ret == -EPROTO)) {
		l->out_of_step = true;
	}
	return ret;
}

/* Before a probe: bring the target back when the last probe left it out of step.
 * @return 0 (@p *more false: the target cannot be probed again, the probes end and what is listed
 *         stands); -ENOTCONN the card is gone; -ECANCELED, -EIO, -EBUSY the session ends
 */
static int scan_ready(struct scan_link *l, bool *more)
{
	int ret = 0;

	*more = true;
	if (l->out_of_step && (l->base->recover != NULL)) {
		ret = l->base->recover(l->base->ctx);
		if (ret == 0) {
			l->out_of_step = false;
		} else if (!mimc_nfcs_ends(ret) && (ret != -ENOTCONN)) {
			*more = false; /* -ENOTSUP: the backend cannot activate it again */
			ret = 0;
		} else {
			/* the scan ends with the error */
		}
	}
	return ret;
}

/* The ISO-DEP children found on @p io into @p out (@p cap entries), probed and listed in the old
 * scanner's rank order: DESFire (GET_VERSION, first: a DESFire EV2 answers it 91 0B once a SELECT
 * was sent), MIFARE Plus (its raw GET_VERSION, when DESFire did not answer), Type 4, EMV, Aliro.
 * A probe the card does not take (an ISO-DEP target out of step after a failed exchange, xfer.h)
 * must not hide the next one: a silent card leaves the stack's target out of step,
 * so the target is brought back (io->recover, nfcs_rw_reactivate()) before the next probe.
 * @return the number found (0: a plain ISO-DEP card), or an error that ends the session
 *         (mimc_nfcs_ends(), -ENOTCONN)
 */
static int scan_iso_dep(const struct mimc_nfcs_io *io, uint8_t *out, size_t cap)
{
	struct scan_link link = {.base = io, .out_of_step = false};
	const struct mimc_nfcs_io lio = {.xchg = scan_link_xchg, .ctx = &link, .max_xfer = io->max_xfer};
	bool desfire = false;
	bool verdict = false;
	bool more = true;
	size_t n = 0U;
	int ret = 0;

	for (size_t i = 0U; (i < ARRAY_SIZE(scan_probes)) && (ret == 0) && more && (n < cap); i++) {
		const struct scan_probe *p = &scan_probes[i];

		if ((p->skip_after_desfire && desfire) || (p->skip_after_verdict && verdict)) {
			continue;
		}
		ret = scan_ready(&link, &more);
		if ((ret == 0) && more) {
			ret = p->detect(&lio);
			if (ret == 1) {
				out[n] = p->protocol;
				n++;
				desfire = desfire || (p->protocol == MIMC_PROTOCOL_MF_DESFIRE);
				verdict = verdict || p->verdict;
				ret = 0;
			}
		}
	}
	return (ret == 0) ? (int)n : ret;
}
#else
static int scan_iso_dep(const struct mimc_nfcs_io *io, uint8_t *out, size_t cap)
{
	ARG_UNUSED(io);
	ARG_UNUSED(out);
	ARG_UNUSED(cap);
	return 0; /* no child of ISO-DEP is built */
}
#endif

/* The one protocol an NFC-B or NFC-F target speaks that mimc reads (the families have no
 * children to probe here): ISO 14443-4B for an ISO-DEP target when that family is built, else
 * 14443-3B; FeliCa for an NFC-F Type 3 target. 3A is the answer for a technology that no built
 * family reads, as the scan has always listed at least one protocol.
 */
static uint8_t scan_b_f(const struct nfcs_target *target)
{
	uint8_t protocol = MIMC_PROTOCOL_ISO14443_3A;

	if (target->tech == NFCS_TECH_B) {
		if (IS_ENABLED(CONFIG_MIMC_ISO14443_4B) && (target->protocol == NFCS_PROTO_ISO_DEP)) {
			protocol = MIMC_PROTOCOL_ISO14443_4B;
		} else if (IS_ENABLED(CONFIG_MIMC_ISO14443_3B)) {
			protocol = MIMC_PROTOCOL_ISO14443_3B;
		} else {
			/* no B family built */
		}
	} else if (IS_ENABLED(CONFIG_MIMC_FELICA) && (target->protocol == NFCS_PROTO_T3T)) {
		protocol = MIMC_PROTOCOL_FELICA;
	} else {
		/* no F family built, or an NFC-F target that is not Type 3 */
	}
	return protocol;
}

/* The one protocol an NFC-V target speaks that mimc reads: SLIX for an NXP SLIX UID (the child
 * supersedes its parent), else ISO 15693-3. The target's INVENTORY has given its UID; nothing is
 * sent. 3A is the answer when no V family is built.
 */
static uint8_t scan_v(const struct nfcs_target *target)
{
	uint8_t protocol = MIMC_PROTOCOL_ISO14443_3A;

#if defined(CONFIG_MIMC_ISO15693_3)
	protocol = MIMC_PROTOCOL_ISO15693_3;
#if defined(CONFIG_MIMC_SLIX)
	uint8_t uid[ISO15693_3_UID_LEN];

	if (iso15693_3_nfcs_uid(target, uid) == 0) {
		if (slix_type_of(uid) != SLIX_TYPE_UNKNOWN) {
			protocol = MIMC_PROTOCOL_SLIX;
		}
	}
#endif
#endif
	ARG_UNUSED(target);
	return protocol;
}

/* A type A target whose SEL_RES has bit 08 on a radio that reads Classic with the RF link: the
 * scan lists Classic from the SAK alone (the stack gives
 * an activated target no exchange with the caller's parity, so the old scanner's probe cannot be
 * sent).
 */
static bool classic_by_sak(const struct nfcs_target *target, bool classic)
{
#if defined(CONFIG_MIMC_MF_CLASSIC)
	const struct nfcs_nfca_params *a = nfcs_target_nfca(target);

	return classic && (target->tech == NFCS_TECH_A) && (a != NULL) && ((a->sel_res & 0x08U) != 0U);
#else
	ARG_UNUSED(target);
	ARG_UNUSED(classic);
	return false;
#endif
}

int mimc_nfcs_scan_classic(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			   bool classic, uint8_t *protocols, size_t cap)
{
	const bool by_sak = classic_by_sak(target, classic);
	int ret = 0;

	if (cap == 0U) {
		return -EINVAL;
	}
	if ((target->tech == NFCS_TECH_B) || (target->tech == NFCS_TECH_F)) {
		protocols[0] = scan_b_f(target);
		return 1;
	}
	if (target->tech == NFCS_TECH_V) {
		protocols[0] = scan_v(target);
		return 1;
	}
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
	if (mf_classic_nfcs_scan_vendor(target)) {
		/* The chip said it is a Classic: listed, nothing sent; the child supersedes 3A. */
		protocols[0] = MIMC_PROTOCOL_MF_CLASSIC;
		return 1;
	}
#endif
	/* A child protocol supersedes its parent, as the detect event lists them; the
	 * children of one parent in probe order.
	 */
	protocols[0] = MIMC_PROTOCOL_ISO14443_3A;
	if (by_sak && (target->protocol != NFCS_PROTO_ISO_DEP)) {
		/* As the old scanner's Classic branch: no Plus or Ultralight probe is sent, and
		 * Classic supersedes 3A, Plus at SL1 and Ultralight.
		 */
		protocols[0] = MIMC_PROTOCOL_MF_CLASSIC;
		return 1;
	}
	if (IS_ENABLED(CONFIG_MIMC_ISO14443_4A) && (target->protocol == NFCS_PROTO_ISO_DEP)) {
		ret = scan_iso_dep(io, protocols, cap);
		if (ret == 0) {
			protocols[0] = MIMC_PROTOCOL_ISO14443_4A;
		}
		if (by_sak && (ret >= 0)) {
			/* A SAK 28 card: Classic follows the ISO-DEP matches. */
			const size_t n = (ret == 0) ? 1U : (size_t)ret;

			if (n < cap) {
				protocols[n] = MIMC_PROTOCOL_MF_CLASSIC;
				return (int)n + 1;
			}
		}
	}
#if defined(CONFIG_MIMC_MF_PLUS)
	if (nfcs_sak_sl1(target)) {
		/* The runner thread's, one probe at a time. */
		static struct mf_plus_data sl1;

		mf_plus_reset(&sl1);
		ret = mf_plus_nfcs_read_sl1(io, &sl1);
		if (ret == 0) {
			protocols[0] = MIMC_PROTOCOL_MF_PLUS;
			return 1;
		}
		ret = (ret == -ENODEV) ? 0 : ret;
		if (ret != 0) {
			return ret;
		}
	}
#endif
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	if (target->protocol == NFCS_PROTO_T2T) {
		ret = mf_ultralight_nfcs_detect(io);
		if (ret == 1) {
			protocols[0] = MIMC_PROTOCOL_MF_ULTRALIGHT;
		}
		ret = (ret == 1) ? 0 : ret;
	}
#endif
	return (ret == 0) ? 1 : ret;
}

int mimc_nfcs_scan(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		   uint8_t *protocols, size_t cap)
{
	return mimc_nfcs_scan_classic(io, target, false, protocols, cap);
}

/* The technologies of the built families; @p all: whatever the digital backend's symbols say. */
static uint32_t poll_techs_of(bool all)
{
	uint32_t techs = (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_A);

	if (IS_ENABLED(CONFIG_MIMC_ISO14443_3B) && (all || IS_ENABLED(CONFIG_NFC_STACK_POLL_B))) {
		techs |= (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_B);
	}
	if (IS_ENABLED(CONFIG_MIMC_FELICA) && (all || IS_ENABLED(CONFIG_NFC_STACK_POLL_F))) {
		techs |= (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_F);
	}
	if (IS_ENABLED(CONFIG_MIMC_ISO15693_3) && (all || IS_ENABLED(CONFIG_NFC_STACK_POLL_V))) {
		techs |= (uint32_t)NFCS_TECH_BIT((uint32_t)NFCS_TECH_V);
	}
	return techs;
}

uint32_t mimc_nfcs_poll_techs(void)
{
	return poll_techs_of(false);
}

/* The NCI backend polls all four technologies and has no symbol for it (nci_backend.h). A radio
 * that has one (a digital backend) must not be asked for more than its symbols say: it would
 * refuse the start and the session would poll NFC-A alone.
 */
uint32_t mimc_nfcs_poll_techs_nci(void)
{
	return poll_techs_of(true);
}

bool mimc_nfcs_reads(uint8_t protocol)
{
	return (protocol == MIMC_PROTOCOL_ISO14443_3A) || (protocol == MIMC_PROTOCOL_ISO14443_4A) ||
	       (protocol == MIMC_PROTOCOL_TYPE4) || (protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) ||
	       ((protocol == MIMC_PROTOCOL_NTAG424) && IS_ENABLED(CONFIG_MIMC_NTAG424)) ||
	       ((protocol == MIMC_PROTOCOL_MF_DESFIRE) && IS_ENABLED(CONFIG_MIMC_MF_DESFIRE)) ||
	       ((protocol == MIMC_PROTOCOL_MF_PLUS) && IS_ENABLED(CONFIG_MIMC_MF_PLUS)) ||
	       ((protocol == MIMC_PROTOCOL_ISO14443_3B) && IS_ENABLED(CONFIG_MIMC_ISO14443_3B)) ||
	       ((protocol == MIMC_PROTOCOL_ISO14443_4B) && IS_ENABLED(CONFIG_MIMC_ISO14443_4B)) ||
	       ((protocol == MIMC_PROTOCOL_FELICA) && IS_ENABLED(CONFIG_MIMC_FELICA)) ||
	       ((protocol == MIMC_PROTOCOL_ISO15693_3) && IS_ENABLED(CONFIG_MIMC_ISO15693_3)) ||
	       ((protocol == MIMC_PROTOCOL_SLIX) && IS_ENABLED(CONFIG_MIMC_SLIX)) ||
	       ((protocol == MIMC_PROTOCOL_EMV) && IS_ENABLED(CONFIG_MIMC_EMV)) ||
	       ((protocol == MIMC_PROTOCOL_ALIRO) && IS_ENABLED(CONFIG_MIMC_ALIRO));
}

/* The ISO-DEP type A cards whose listener the stack hosts as an APDU profile
 * (mimc_nfcs_emul.c): a Type 4 tag too, whose NDEF Tag Application is mimc's listener, not the
 * stack's Type 4 profile (that profile takes an identity and a message only). MIFARE Plus is one
 * in a build with its emulation: its listener takes keys, which a caller lends through
 * mimc_nfcs_listen_profile_opts() (without rows the card has no profile, -ENOTSUP).
 */
static bool listen_hosted(uint8_t protocol)
{
	return IS_ENABLED(CONFIG_NFC_STACK_CE_APDU) &&
	       (((protocol == MIMC_PROTOCOL_ISO14443_4A) && IS_ENABLED(CONFIG_MIMC_ISO14443_4A)) ||
		((protocol == MIMC_PROTOCOL_TYPE4) && IS_ENABLED(CONFIG_MIMC_TYPE4)) ||
		((protocol == MIMC_PROTOCOL_MF_DESFIRE) && IS_ENABLED(CONFIG_MIMC_MF_DESFIRE)) ||
		((protocol == MIMC_PROTOCOL_MF_PLUS) && IS_ENABLED(CONFIG_MIMC_MF_PLUS_EMULATION)) ||
		((protocol == MIMC_PROTOCOL_EMV) && IS_ENABLED(CONFIG_MIMC_EMV)) ||
		((protocol == MIMC_PROTOCOL_ALIRO) && IS_ENABLED(CONFIG_MIMC_ALIRO)));
}

/* The NFC-B, NFC-F and NFC-V cards whose listener the stack hosts as a frame profile
 * (mimc_nfcs_emul.c): ISO 14443-3B, FeliCa, ISO 15693-3 and SLIX, and ISO 14443-4B. A 4B card is
 * the frame kind with mimc's own blocks (its listener runs the block protocol at RAW) except on a
 * radio that serves the stack's ISO-DEP card on NFC-B, an NCI controller (NFCS_CE_APDU_B_DEFINE;
 * mimc_nfcs_listen_opts, iso_dep_b), where its listener is begun at the APDU level; a radio of rf.h
 * answers -ENOTSUP for that kind. A 3B card is the frame kind on every radio. A radio of the stack
 * that takes the frame kind of B, F or V is the stack's: the ST25R3916B takes that of NFC-F with
 * CONFIG_NFC_STACK_ST25R3916_LISTEN_F, none takes that of B or V, so those two are built only with
 * their emulation options (CONFIG_MIMC_ISO14443_3B_EMULATION, CONFIG_MIMC_ISO15693_3_EMULATION);
 * without the first a 4B card has a profile on a controller only (mimc_nfcs_emul_profile()).
 */
static bool listen_framed(uint8_t protocol)
{
	return IS_ENABLED(CONFIG_NFC_STACK_CE) &&
	       (((protocol == MIMC_PROTOCOL_ISO14443_3B) &&
		 IS_ENABLED(CONFIG_MIMC_ISO14443_3B_EMULATION)) ||
		((protocol == MIMC_PROTOCOL_ISO14443_4B) && IS_ENABLED(CONFIG_MIMC_ISO14443_4B)) ||
		((protocol == MIMC_PROTOCOL_FELICA) && IS_ENABLED(CONFIG_MIMC_FELICA)) ||
		((protocol == MIMC_PROTOCOL_ISO15693_3) &&
		 IS_ENABLED(CONFIG_MIMC_ISO15693_3_EMULATION)) ||
		((protocol == MIMC_PROTOCOL_SLIX) && IS_ENABLED(CONFIG_MIMC_SLIX) &&
		 IS_ENABLED(CONFIG_MIMC_ISO15693_3_EMULATION)));
}

/* The frame-level type A cards whose listener the stack hosts as a frame profile
 * (mimc_nfcs_emul.c): a bare 3A card and the Ultralight / NTAG family, whose 4-bit ACK and NAK
 * the frame kind sends as they are. A radio that cannot listen at that kind (an NCI controller)
 * refuses the profile at its start; the stack's answer is passed on.
 */
static bool listen_frame_hosted(uint8_t protocol)
{
	return IS_ENABLED(CONFIG_NFC_STACK_CE) &&
	       (((protocol == MIMC_PROTOCOL_ISO14443_3A) && IS_ENABLED(CONFIG_MIMC_ISO14443_3A)) ||
		((protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) &&
		 IS_ENABLED(CONFIG_MIMC_MF_ULTRALIGHT)));
}

/* The protocols mimc_nfcs_listen_profile() has a row for (its #if conditions). */
bool mimc_nfcs_listens(uint8_t protocol)
{
	return ((protocol == MIMC_PROTOCOL_MF_CLASSIC) && IS_ENABLED(CONFIG_MIMC_MF_CLASSIC) &&
		IS_ENABLED(CONFIG_NFC_STACK_CE)) ||
	       ((protocol == MIMC_PROTOCOL_NTAG424) && IS_ENABLED(CONFIG_MIMC_NTAG424) &&
		IS_ENABLED(CONFIG_NFC_STACK_CE_APDU)) ||
	       listen_hosted(protocol) || listen_frame_hosted(protocol) || listen_framed(protocol);
}

/* The kind of target a protocol is read from on nfc-stack: its technology and activation
 * protocol. The families of NFC-A need an NFC-A target: an NFC-B or NFC-F target has no
 * SENS_RES or SEL_RES, so reading it as one would report an empty identity.
 */
bool mimc_nfcs_readable(uint8_t protocol, const struct nfcs_target *target)
{
	bool ok = false;

	if (!mimc_nfcs_reads(protocol)) {
		ok = false;
	} else if (protocol == MIMC_PROTOCOL_ISO14443_3B) {
		ok = target->tech == NFCS_TECH_B; /* the SENSB_RES, with or without ISO-DEP */
	} else if (protocol == MIMC_PROTOCOL_ISO14443_4B) {
		ok = (target->tech == NFCS_TECH_B) && (target->protocol == NFCS_PROTO_ISO_DEP);
	} else if (protocol == MIMC_PROTOCOL_FELICA) {
		ok = (target->tech == NFCS_TECH_F) && (target->protocol == NFCS_PROTO_T3T);
	} else if ((protocol == MIMC_PROTOCOL_ISO15693_3) || (protocol == MIMC_PROTOCOL_SLIX)) {
		ok = (target->tech == NFCS_TECH_V) && (target->protocol == NFCS_PROTO_T5T);
	} else if (target->tech != NFCS_TECH_A) {
		ok = false;
	} else if (protocol == MIMC_PROTOCOL_ISO14443_3A) {
		ok = true;
	} else if ((protocol == MIMC_PROTOCOL_ISO14443_4A) || (protocol == MIMC_PROTOCOL_TYPE4) ||
		   (protocol == MIMC_PROTOCOL_NTAG424) || (protocol == MIMC_PROTOCOL_MF_DESFIRE) ||
		   (protocol == MIMC_PROTOCOL_EMV) || (protocol == MIMC_PROTOCOL_ALIRO)) {
		ok = target->protocol == NFCS_PROTO_ISO_DEP;
	} else if (protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		ok = target->protocol == NFCS_PROTO_T2T;
#if defined(CONFIG_MIMC_MF_PLUS)
	} else if (protocol == MIMC_PROTOCOL_MF_PLUS) {
		const bool sl1 = nfcs_sak_sl1(target);

		ok = (target->protocol == NFCS_PROTO_ISO_DEP) || sl1;
#endif
	} else {
		ok = false;
	}
	return ok && (mimc_protocol_name(protocol) != NULL);
}

#if defined(CONFIG_MIMC_EMV)
static int nfcs_emv_read(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			 struct mimc_card *dev)
{
	/* The runner thread's, one read at a time (they do not fit its stack). */
	static struct emv_nfcs buffers;

	mimc_nfcs_identity(target, &dev->data.emv.iso14443_4a.iso14443_3a);
	nfcs_ats(target, &dev->data.emv.iso14443_4a);
	return emv_nfcs_read(io, &buffers, &dev->data.emv);
}
#endif

#if defined(CONFIG_MIMC_ALIRO)
static int nfcs_aliro_read(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			   struct mimc_card *dev)
{
	/* The runner thread's, one read at a time (they do not fit its stack). */
	static struct aliro_nfcs buffers;

	mimc_nfcs_identity(target, &dev->data.aliro.iso14443_4a.iso14443_3a);
	nfcs_ats(target, &dev->data.aliro.iso14443_4a);
	return aliro_nfcs_read(io, &buffers, &dev->data.aliro);
}
#endif

int mimc_nfcs_read(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		   uint8_t protocol, struct mimc_card *dev, struct mimc_l3_poll_creds *c)
{
	int ret = -ENOTSUP;

	mimc_card_reset(dev);
	dev->protocol = protocol;
	if (!mimc_nfcs_readable(protocol, target)) {
		return -ENOTSUP;
	}
	switch (protocol) {
#if defined(CONFIG_MIMC_ISO14443_3A)
	case MIMC_PROTOCOL_ISO14443_3A:
		mimc_nfcs_identity(target, &dev->data.iso14443_3a);
		ret = 0;
		break;
#endif
#if defined(CONFIG_MIMC_ISO14443_4A)
	case MIMC_PROTOCOL_ISO14443_4A:
		mimc_nfcs_identity(target, &dev->data.iso14443_4a.iso14443_3a);
		nfcs_ats(target, &dev->data.iso14443_4a);
		ret = 0;
		break;
#endif
#if defined(CONFIG_MIMC_TYPE4)
	case MIMC_PROTOCOL_TYPE4:
		mimc_nfcs_identity(target, &dev->data.type4.iso14443_4a.iso14443_3a);
		nfcs_ats(target, &dev->data.type4.iso14443_4a);
		ret = type4_nfcs_read(io, dev);
		break;
#endif
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	case MIMC_PROTOCOL_MF_ULTRALIGHT:
		mimc_nfcs_identity(target, &dev->data.mf_ultralight.iso14443_3a);
		ret = mf_ultralight_nfcs_read(io, dev, c);
		break;
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	case MIMC_PROTOCOL_MF_DESFIRE:
		mimc_nfcs_identity(target, &dev->data.mf_desfire.iso14443_4a.iso14443_3a);
		nfcs_ats(target, &dev->data.mf_desfire.iso14443_4a);
		ret = mf_desfire_nfcs_read_card(io, dev, c);
		break;
#endif
#if defined(CONFIG_MIMC_NTAG424)
	case MIMC_PROTOCOL_NTAG424:
		mimc_nfcs_identity(target, &dev->data.ntag424.iso14443_4a.iso14443_3a);
		nfcs_ats(target, &dev->data.ntag424.iso14443_4a);
		ret = ntag424_nfcs_read_card(io, dev, c);
		break;
#endif
#if defined(CONFIG_MIMC_ISO14443_3B)
	case MIMC_PROTOCOL_ISO14443_3B:
		ret = iso14443_3b_nfcs_read(target, &dev->data.iso14443_3b);
		break;
#endif
#if defined(CONFIG_MIMC_ISO14443_4B)
	case MIMC_PROTOCOL_ISO14443_4B:
		ret = iso14443_4b_nfcs_read(target, &dev->data.iso14443_4b);
		break;
#endif
#if defined(CONFIG_MIMC_FELICA)
	case MIMC_PROTOCOL_FELICA:
		ret = felica_nfcs_idm(target, dev->data.felica.idm);
		if (ret == 0) {
			ret = felica_nfcs_read(io, &dev->data.felica);
		}
		break;
#endif
#if defined(CONFIG_MIMC_ISO15693_3)
	case MIMC_PROTOCOL_ISO15693_3:
		ret = iso15693_3_nfcs_uid(target, dev->data.iso15693_3.uid);
		if (ret == 0) {
			ret = iso15693_3_nfcs_read(io, &dev->data.iso15693_3);
		}
		break;
#endif
#if defined(CONFIG_MIMC_SLIX)
	case MIMC_PROTOCOL_SLIX:
		slix_reset(&dev->data.slix);
		ret = iso15693_3_nfcs_uid(target, dev->data.slix.iso15693_3.uid);
		if (ret == 0) {
			ret = slix_nfcs_read(io, &dev->data.slix);
		}
		break;
#endif
#if defined(CONFIG_MIMC_EMV)
	case MIMC_PROTOCOL_EMV:
		ret = nfcs_emv_read(io, target, dev);
		break;
#endif
#if defined(CONFIG_MIMC_ALIRO)
	case MIMC_PROTOCOL_ALIRO:
		ret = nfcs_aliro_read(io, target, dev);
		break;
#endif
#if defined(CONFIG_MIMC_MF_PLUS)
	case MIMC_PROTOCOL_MF_PLUS:
		mf_plus_reset(&dev->data.mf_plus); /* type, size and sl unknown */
		mimc_nfcs_identity(target, &dev->data.mf_plus.iso14443_4a.iso14443_3a);
		if (target->protocol == NFCS_PROTO_ISO_DEP) {
			nfcs_ats(target, &dev->data.mf_plus.iso14443_4a);
			ret = mf_plus_nfcs_read_card(io, dev, c);
		} else {
			ret = mf_plus_nfcs_read_sl1(io, &dev->data.mf_plus);
		}
		break;
#endif
	default:
		ret = -ENOTSUP;
		break;
	}
	return ret;
}

bool mimc_nfcs_writable(const struct mimc_card *src)
{
	bool ok = false;

	if (src == NULL) {
		ok = false;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	} else if (src->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		ok = mf_ultralight_nfcs_writable(src);
#endif
#if defined(CONFIG_MIMC_TYPE4)
	} else if (src->protocol == MIMC_PROTOCOL_TYPE4) {
		ok = type4_nfcs_writable(src);
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	} else if (src->protocol == MIMC_PROTOCOL_MF_DESFIRE) {
		ok = mf_desfire_nfcs_writable(src);
#endif
	} else {
		ok = false;
	}
	return ok;
}

int mimc_nfcs_write_check(const struct mimc_card *src, const struct mimc_auth *auth, bool keys)
{
	uint8_t reason = 0U; /* the families give it for their report; no event is built here */
	uint16_t detail = 0U;
	int ret = -ENOTSUP;

	if (src == NULL) {
		ret = -EINVAL;
	} else if (mimc_nfcs_runs(src->protocol)) {
		ret = 0; /* Classic: a block the file lacks is skipped and counted, never refused */
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	} else if (src->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		ret = mf_ultralight_nfcs_write_check(src, &reason, &detail);
#endif
#if defined(CONFIG_MIMC_TYPE4)
	} else if (src->protocol == MIMC_PROTOCOL_TYPE4) {
		ret = type4_nfcs_write_check(src, &reason, &detail);
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	} else if (src->protocol == MIMC_PROTOCOL_MF_DESFIRE) {
		uint16_t total = 0U;

		ret = mf_desfire_nfcs_write_source_check(&src->data.mf_desfire, &total, &reason);
		if ((ret == 0) && keys) {
			const bool have = (auth != NULL);

			ret = mf_desfire_nfcs_write_keys_check(&src->data.mf_desfire,
							       have ? auth->desfire_keys : NULL,
							       have ? auth->desfire_key_count : 0U,
							       &reason);
		}
#endif
	} else {
		ret = mimc_nfcs_writable(src) ? 0 : -ENOTSUP; /* a family with no check of its own */
	}
	ARG_UNUSED(auth);
	ARG_UNUSED(keys);
	ARG_UNUSED(reason);
	ARG_UNUSED(detail);
	return ret;
}

void mimc_nfcs_session_begin(void)
{
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	mf_ultralight_nfcs_forget_silent();
#endif
}

void mimc_nfcs_write_range(const struct mimc_card *src, struct mimc_protocol_write_view *rep)
{
#if defined(CONFIG_MIMC_MF_DESFIRE)
	if ((src != NULL) && (src->protocol == MIMC_PROTOCOL_MF_DESFIRE)) {
		mf_desfire_nfcs_write_range(src, rep);
	}
#else
	ARG_UNUSED(src);
	ARG_UNUSED(rep);
#endif
}

#if defined(CONFIG_MIMC_MF_DESFIRE)
/* A DESFire write needs an ISO-DEP target; the target's identity is the card's. */
static int nfcs_mf_desfire_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
				 const struct mimc_card *src, struct mimc_protocol_write_view *rep,
				 const struct mimc_l3_poll_creds *c)
{
	struct iso14443_3a_data id = {0};

	rep->uid_len = (uint8_t)MIN((size_t)target->id_len, sizeof(rep->uid));
	(void)memcpy(rep->uid, target->id, rep->uid_len);
	if (target->protocol != NFCS_PROTO_ISO_DEP) {
		rep->reason = (uint8_t)MIMC_WRITE_R_TYPE_MISMATCH;
		return -ENODEV;
	}
	mimc_nfcs_identity(target, &id);
	return mf_desfire_nfcs_write_card(io, &id, src, rep, c);
}
#endif

#if defined(CONFIG_MIMC_MF_DESFIRE)
/* The runner thread's, one administration at a time. */
static struct mf_desfire_nfcs adm_n;
#if defined(CONFIG_ZTEST)
static void (*adm_rnd_a)(uint8_t *out);

void mimc_nfcs_desfire_admin_test_rnd_a(void (*fill)(uint8_t *out))
{
	adm_rnd_a = fill;
}
#endif

int mimc_nfcs_desfire_admin_check(const struct mf_desfire_data *src,
				  const struct mimc_desfire_admin_request *req, const uint8_t *uid,
				  uint8_t uid_len, const struct mimc_auth *auth)
{
	const struct mimc_desfire_key *keys = NULL;
	uint8_t count = 0U;

	if (auth != NULL) {
		keys = auth->desfire_keys;
		count = auth->desfire_key_count;
	}
	return mf_desfire_nfcs_admin_check(src, req, uid, uid_len, keys, count);
}

int mimc_nfcs_desfire_admin(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			    const struct mf_desfire_data *src,
			    const struct mimc_desfire_admin_request *req, const uint8_t *uid,
			    uint8_t uid_len, const struct mimc_l3_poll_creds *c,
			    struct mimc_desfire_admin_report *rep)
{
	struct iso14443_3a_data id = {0};
	size_t count = 0U;
	const struct mimc_desfire_key *keys = mimc_protocol_creds_desfire(c, &count);

	mimc_nfcs_identity(target, &id);
	(void)memset(&adm_n, 0, sizeof(adm_n));
	adm_n.keys = keys;
	adm_n.key_count = (uint8_t)count;
#if defined(CONFIG_ZTEST)
	adm_n.rnd_a_fill = adm_rnd_a;
#endif
	return mf_desfire_nfcs_admin(io, &adm_n, src, req, uid, uid_len, &id, rep);
}
#else
int mimc_nfcs_desfire_admin_check(const struct mf_desfire_data *src,
				  const struct mimc_desfire_admin_request *req, const uint8_t *uid,
				  uint8_t uid_len, const struct mimc_auth *auth)
{
	ARG_UNUSED(src);
	ARG_UNUSED(req);
	ARG_UNUSED(uid);
	ARG_UNUSED(uid_len);
	ARG_UNUSED(auth);
	return -ENOTSUP;
}

int mimc_nfcs_desfire_admin(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
			    const struct mf_desfire_data *src,
			    const struct mimc_desfire_admin_request *req, const uint8_t *uid,
			    uint8_t uid_len, const struct mimc_l3_poll_creds *c,
			    struct mimc_desfire_admin_report *rep)
{
	ARG_UNUSED(io);
	ARG_UNUSED(target);
	ARG_UNUSED(src);
	ARG_UNUSED(req);
	ARG_UNUSED(uid);
	ARG_UNUSED(uid_len);
	ARG_UNUSED(c);
	ARG_UNUSED(rep);
	return -ENOTSUP;
}
#endif /* CONFIG_MIMC_MF_DESFIRE */

int mimc_nfcs_write(const struct mimc_nfcs_io *io, const struct nfcs_target *target,
		    const struct mimc_card *src, struct mimc_protocol_write_view *rep,
		    const struct mimc_l3_poll_creds *c)
{
	int ret = -ENOTSUP;

	if (!mimc_nfcs_writable(src)) {
		rep->reason = (uint8_t)MIMC_WRITE_R_UNSUPPORTED;
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	} else if (src->protocol == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		ret = mf_ultralight_nfcs_write(io, target, src, rep, c);
#endif
#if defined(CONFIG_MIMC_TYPE4)
	} else if (src->protocol == MIMC_PROTOCOL_TYPE4) {
		ret = type4_nfcs_write(io, target, src, rep);
#endif
#if defined(CONFIG_MIMC_MF_DESFIRE)
	} else if (src->protocol == MIMC_PROTOCOL_MF_DESFIRE) {
		ret = nfcs_mf_desfire_write(io, target, src, rep, c);
#endif
	} else {
		ARG_UNUSED(io);
		ARG_UNUSED(target);
	}
	ARG_UNUSED(c);
	return ret;
}

int mimc_nfcs_listen_profile(const struct mimc_card *dev, const struct nfcs_ce_profile **out)
{
	return mimc_nfcs_listen_profile_opts(dev, NULL, out);
}

int mimc_nfcs_listen_profile_opts(const struct mimc_card *dev,
				  const struct mimc_nfcs_listen_opts *opts,
				  const struct nfcs_ce_profile **out)
{
	int ret = -ENOTSUP;

	if ((opts != NULL) && (opts->mfp_keys == NULL) && (opts->mfp_key_count != 0U)) {
		return -EINVAL; /* rows named and no array */
	}
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_CE)
	if (dev->protocol == MIMC_PROTOCOL_MF_CLASSIC) {
		ret = mf_classic_nfcs_listen_profile(dev, out);
	}
#endif
#if defined(CONFIG_MIMC_NTAG424) && defined(CONFIG_NFC_STACK_CE_APDU)
	if (dev->protocol == MIMC_PROTOCOL_NTAG424) {
		ret = ntag424_nfcs_listen_profile(dev, out);
	}
#endif
#if defined(CONFIG_NFC_STACK_CE)
	{
		bool refused = false;

#if defined(CONFIG_MIMC_SLIX)
		/* The radio answers INVENTORY from the profile's identity, so a card saved in
		 * privacy mode would be found and then refuse every standard command: it is not
		 * emulated, and no session is begun.
		 */
		if (dev->protocol == MIMC_PROTOCOL_SLIX) {
			refused = slix_nfcs_listen_refused(&dev->data.slix);
		}
#endif
		if (!refused && (listen_hosted(dev->protocol) || listen_frame_hosted(dev->protocol) ||
				 listen_framed(dev->protocol))) {
			ret = mimc_nfcs_emul_profile(dev, opts, out);
		}
	}
#endif
	ARG_UNUSED(dev);
	ARG_UNUSED(opts);
	ARG_UNUSED(out);
	return ret;
}

void mimc_nfcs_listen_stopped(struct mimc_card *dev)
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_CE)
	if (dev->protocol == MIMC_PROTOCOL_MF_CLASSIC) {
		mf_classic_nfcs_listen_flush(dev);
	}
#endif
#if defined(CONFIG_MIMC_NTAG424) && defined(CONFIG_NFC_STACK_CE_APDU)
	if (dev->protocol == MIMC_PROTOCOL_NTAG424) {
		ntag424_nfcs_listen_flush(dev);
	}
#endif
#if defined(CONFIG_NFC_STACK_CE)
	if (listen_hosted(dev->protocol) || listen_frame_hosted(dev->protocol) ||
	    listen_framed(dev->protocol)) {
		mimc_nfcs_emul_stopped(dev);
	}
#endif
	ARG_UNUSED(dev);
}

void mimc_nfcs_listen_event(struct mimc_card *dev, const struct nfcs_event *ev)
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_CE)
	if (dev->protocol == MIMC_PROTOCOL_MF_CLASSIC) {
		mf_classic_nfcs_listen_event(dev, ev);
	}
#endif
#if defined(CONFIG_MIMC_NTAG424) && defined(CONFIG_NFC_STACK_CE_APDU)
	if (dev->protocol == MIMC_PROTOCOL_NTAG424) {
		ntag424_nfcs_listen_event(dev, ev);
	}
#endif
#if defined(CONFIG_NFC_STACK_CE)
	if (listen_hosted(dev->protocol) || listen_frame_hosted(dev->protocol) ||
	    listen_framed(dev->protocol)) {
		mimc_nfcs_emul_event(dev, ev);
	}
#endif
	ARG_UNUSED(dev);
	ARG_UNUSED(ev);
}

/* ---- runs ---- */

#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
#define RUN_CLASSIC(p) ((p) == MIMC_PROTOCOL_MF_CLASSIC)
#else
#define RUN_CLASSIC(p) false
#endif

bool mimc_nfcs_runs(uint8_t protocol)
{
	return RUN_CLASSIC(protocol);
}

int mimc_nfcs_run_begin(uint8_t protocol, struct mimc_card *dev, const struct mimc_card *src,
			const struct mimc_auth *auth)
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
	if (RUN_CLASSIC(protocol)) {
		return mf_classic_nfcs_run_begin(dev, src, auth);
	}
#endif
	ARG_UNUSED(protocol);
	ARG_UNUSED(dev);
	ARG_UNUSED(src);
	ARG_UNUSED(auth);
	return -ENOTSUP;
}

bool mimc_nfcs_run_on_rf(uint8_t protocol, const struct nfcs_rf *rf)
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
	if (RUN_CLASSIC(protocol) && (rf != NULL)) {
		return mf_classic_nfcs_run_on_rf(rf);
	}
#endif
	ARG_UNUSED(protocol);
	ARG_UNUSED(rf);
	return false;
}

int mimc_nfcs_run_rf(uint8_t protocol, const struct nfcs_rf *rf,
		     struct mimc_protocol_write_view *rep, bool (*lost)(void), void (*found)(void))
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
	if (RUN_CLASSIC(protocol)) {
		return mf_classic_nfcs_run_rf(rf, rep, lost, found);
	}
#endif
	ARG_UNUSED(protocol);
	ARG_UNUSED(rf);
	ARG_UNUSED(rep);
	ARG_UNUSED(lost);
	ARG_UNUSED(found);
	return -ENOTSUP;
}

int mimc_nfcs_run_target(uint8_t protocol, struct nfcs_stack *stack,
			 const struct nfcs_target *target, struct mimc_protocol_write_view *rep)
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
	if (RUN_CLASSIC(protocol)) {
		return mf_classic_nfcs_run_target(stack, target, rep);
	}
#endif
	ARG_UNUSED(protocol);
	ARG_UNUSED(stack);
	ARG_UNUSED(target);
	ARG_UNUSED(rep);
	return -ENOTSUP;
}

void mimc_nfcs_run_end(uint8_t protocol)
{
#if defined(CONFIG_MIMC_MF_CLASSIC) && defined(CONFIG_NFC_STACK_RF) && defined(CONFIG_NFC_STACK_RW)
	if (RUN_CLASSIC(protocol)) {
		mf_classic_nfcs_run_end();
	}
#endif
	ARG_UNUSED(protocol);
}
