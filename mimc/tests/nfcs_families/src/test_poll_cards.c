/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The detect and poller sessions on the cards of NFC-B, NFC-F and NFC-V, on nfc-radio0 of
 * zephyr-nfc-stack's emulated chips with card models on its antenna. Two scenarios build this file:
 * - the emulated ST25R3916B (mimc.nfcs_families.runner): the NFC-F cards, the 4B poller;
 * - the emulated PN7160 (mimc.nfcs_families.supported_nci): all of it. The NFC-B cards (a frame
 *   card, an ISO-DEP card), the NFC-F cards and the NFC-V cards are read in a session on that radio,
 *   which is the proof of the poll caps mimc states for a radio the stack reaches through its NCI
 *   backend (nci_caps(), test_supported.c). The same cases of NFC-B and NFC-V run on the ST25R3916B
 *   in test_runner.c.
 * The NFC-F cards are the Lite and the Standard card of suite nfcs_nfcbf (fcard.h) as card models,
 * the NFC-V card the small ISO 15693 card of suite nfcs_nfcv (vcard.h).
 */

#include <errno.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>
#include <nfc_stack/test/card_model.h>
#include <nfc_stack/types.h>

#include <mimc/mimc_detect.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/protocols/felica.h>
#include <mimc/protocols/iso14443_3b.h>
#include <mimc/protocols/iso14443_4b.h>
#include <mimc/protocols/iso15693_3.h>
#include <mimc/protocols/slix.h>

#include "fcard.h"
#include "vcard.h"

#define WAIT_MS 5000

#define RADIO DT_ALIAS(nfc_radio0)
#define ON_PN7160 DT_NODE_HAS_COMPAT(RADIO, nxp_pn7160)

static const struct device *const radio = DEVICE_DT_GET(RADIO);

static struct {
	struct k_sem sem;
	atomic_t events;
	struct mimc_detect_event ev;
} pub;

static struct {
	struct k_sem sem;
	atomic_t events;
	enum mimc_poller_event_type type;
	int err;
} pol;

static struct mimc_card pol_dev;

static enum mimc_step detect_cb(const struct mimc_detect_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pub.ev = *ev;
	(void)atomic_inc(&pub.events);
	k_sem_give(&pub.sem);
	return MIMC_STEP_STOP;
}

static enum mimc_step poller_cb(const struct mimc_poller_event *ev, void *ctx)
{
	ARG_UNUSED(ctx);
	pol.type = ev->type;
	pol.err = ev->err;
	(void)atomic_inc(&pol.events);
	k_sem_give(&pol.sem);
	return MIMC_STEP_STOP;
}

static void *suite_setup(void)
{
	zassert_true(device_is_ready(radio));
	return NULL;
}

static void before(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)memset(&pub, 0, sizeof(pub));
	(void)memset(&pol, 0, sizeof(pol));
	(void)k_sem_init(&pub.sem, 0U, K_SEM_MAX_LIMIT);
	(void)k_sem_init(&pol.sem, 0U, K_SEM_MAX_LIMIT);
}

static void after(void *fixture)
{
	ARG_UNUSED(fixture);
	(void)mimc_poller_stop(radio);
	(void)mimc_detect_stop(radio);
	(void)nfcs_card_model_remove(radio);
}

ZTEST_SUITE(nfcs_poll_cards, NULL, suite_setup, before, after, NULL);

/* ---- NFC-F: the Lite and the Standard card of suite nfcs_nfcbf ---- */

static const uint8_t f_idm[FELICA_IDM_LEN] = {0x01, 0x2E, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

static struct fcard f_logic;
static struct nfcs_card_model f_card;

static void place_f(bool lite)
{
	struct nfcs_card_model_f id;

	if (lite) {
		fcard_make_lite(&f_logic, f_idm);
	} else {
		fcard_make_standard(&f_logic, f_idm, false);
	}
	fcard_identity(&f_logic, &id);
	zassert_ok(nfcs_card_model_init_f_frame(&f_card, &id, fcard_frame, &f_logic));
	zassert_ok(nfcs_card_model_place(radio, &f_card));
}

/* The session is stopped before the wait is judged, so that a card that is not found leaves no
 * session running for the next case.
 */
static void detect_one(void)
{
	int taken;

	zassert_equal(mimc_detect_start(radio, detect_cb, NULL), 0);
	taken = k_sem_take(&pub.sem, K_MSEC(WAIT_MS));
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(taken, 0, "the card was not found");
}

static void poll_one(uint8_t protocol)
{
	int taken;

	zassert_equal(mimc_poller_start(radio, protocol, &pol_dev, NULL, 0U, poller_cb, NULL), 0);
	taken = k_sem_take(&pol.sem, K_MSEC(WAIT_MS));
	zassert_equal(mimc_poller_stop(radio), 0);
	zassert_equal(taken, 0, "no event");
}

/* Fails if the runner polls no NFC-F (the card is never found), or the detect event of an NFC-F
 * target, a Lite or a Standard card, says tech A or another protocol than FeliCa, or its
 * identifier is not the IDm.
 */
ZTEST(nfcs_poll_cards, test_detect_finds_a_felica_card)
{
	static const bool lite[] = {true, false};

	for (size_t i = 0U; i < ARRAY_SIZE(lite); i++) {
		place_f(lite[i]);
		detect_one();
		zassert_equal(pub.ev.err, 0, "lite %d", (int)lite[i]);
		zassert_equal(pub.ev.tech, MIMC_TECH_F, "lite %d", (int)lite[i]);
		zassert_equal(pub.ev.n, 1U, "lite %d", (int)lite[i]);
		zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_FELICA, "lite %d", (int)lite[i]);
		zassert_equal(pub.ev.uid_len, FELICA_IDM_LEN, "lite %d", (int)lite[i]);
		zassert_mem_equal(pub.ev.uid, f_idm, FELICA_IDM_LEN, "lite %d", (int)lite[i]);
		/* the next card replaces this one in a fresh session */
		(void)nfcs_card_model_remove(radio);
		before(NULL);
	}
}

/* Fails if a poller session for FeliCa does not reach the FeliCa read on the runner's NFC-F target:
 * the IDm, the PMm, the Lite workflow and every block of the card.
 */
ZTEST(nfcs_poll_cards, test_poller_reads_a_felica_lite_card)
{
	place_f(true);
	poll_one(MIMC_PROTOCOL_FELICA);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_FELICA);
	zassert_mem_equal(pol_dev.data.felica.idm, f_idm, FELICA_IDM_LEN);
	zassert_mem_equal(pol_dev.data.felica.pmm, f_logic.pmm, FELICA_PMM_LEN);
	zassert_equal(pol_dev.data.felica.workflow, FELICA_WORKFLOW_LITE);
	zassert_equal(pol_dev.data.felica.blocks_total, FELICA_LITE_BLOCKS);
	zassert_equal(pol_dev.data.felica.blocks_read, FELICA_LITE_BLOCKS);
	for (size_t b = 0U; b < FELICA_LITE_BLOCKS; b++) {
		zassert_mem_equal(pol_dev.data.felica.lite[b].data, f_logic.blocks[b], 16U, "block %u",
				  (unsigned int)b);
	}
}

/* Fails if the poller session does not read a Standard card's system, tree and public blocks. */
ZTEST(nfcs_poll_cards, test_poller_reads_a_felica_standard_card)
{
	uint8_t want[16];

	place_f(false);
	poll_one(MIMC_PROTOCOL_FELICA);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_FELICA);
	zassert_mem_equal(pol_dev.data.felica.idm, f_idm, FELICA_IDM_LEN);
	zassert_equal(pol_dev.data.felica.workflow, FELICA_WORKFLOW_STANDARD);
	zassert_equal(pol_dev.data.felica.system_count, 1U);
	zassert_equal(pol_dev.data.felica.system[0].code, 0x0003U);
	zassert_equal(pol_dev.data.felica.system[0].service_count, 2U);
	zassert_equal(pol_dev.data.felica.public_count, FCARD_PUBLIC_BLK);
	for (size_t i = 0U; i < pol_dev.data.felica.public_count; i++) {
		fcard_block_data(0x0009U, pol_dev.data.felica.pub[i].index, want);
		zassert_mem_equal(pol_dev.data.felica.pub[i].block.data, want, 16U);
	}
}

/* ---- NFC-B: a frame card and an ISO-DEP card ---- */

static const struct nfcs_card_model_b b_id = {
	.nfcid0 = {0x11, 0x22, 0x33, 0x44},
	.app = {0xA1, 0xA2, 0xA3, 0xA4},
	.afi = 0x00,
	.slot = 1U,
	.fsci = 5U,
	.fwi = 7U,
};
static struct nfcs_card_model b_card;

/* A B card without ISO-DEP: it answers no frame. */
static enum nfcs_card_model_action b_silent(void *user, const uint8_t *cmd, size_t cmd_len,
					    uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits)
{
	ARG_UNUSED(user);
	ARG_UNUSED(cmd);
	ARG_UNUSED(cmd_len);
	ARG_UNUSED(rsp);
	ARG_UNUSED(rsp_cap);
	ARG_UNUSED(rsp_bits);
	return NFCS_CARD_MODEL_SILENT;
}

/* An ISO-DEP B card: it answers every command with 90 00. */
static enum nfcs_card_model_action b_ok(void *user, const uint8_t *cmd, size_t cmd_len,
					uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
	ARG_UNUSED(user);
	ARG_UNUSED(cmd);
	ARG_UNUSED(cmd_len);
	if (rsp_cap < 2U) {
		return NFCS_CARD_MODEL_SILENT;
	}
	rsp[0] = 0x90U;
	rsp[1] = 0x00U;
	*rsp_len = 2U;
	return NFCS_CARD_MODEL_SEND;
}

static void place_b(bool iso_dep)
{
	if (iso_dep) {
		zassert_ok(nfcs_card_model_init_b_apdu(&b_card, &b_id, b_ok, NULL));
	} else {
		zassert_ok(nfcs_card_model_init_b_frame(&b_card, &b_id, b_silent, NULL));
	}
	zassert_ok(nfcs_card_model_place(radio, &b_card));
}

/* Fails if an ISO-DEP B card is not read by a 4B poller session on the target the runner activated:
 * the model is the card's (PUPI, application data, the ISO-DEP flag, the frame size of its FSCI).
 */
ZTEST(nfcs_poll_cards, test_poller_reads_an_iso_dep_b_card)
{
	place_b(true);
	poll_one(MIMC_PROTOCOL_ISO14443_4B);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_ISO14443_4B);
	zassert_mem_equal(pol_dev.data.iso14443_4b.iso14443_3b.pupi, b_id.nfcid0, 4U);
	zassert_mem_equal(pol_dev.data.iso14443_4b.iso14443_3b.app_data, b_id.app, 4U);
	zassert_true(iso14443_3b_supports_iso_dep(&pol_dev.data.iso14443_4b.iso14443_3b));
	zassert_equal(iso14443_4b_fsc(&pol_dev.data.iso14443_4b), 64U, "FSCI 5");
}

#if ON_PN7160

/* The cards of the emulated ST25R3916B's runner scenario are read in test_runner.c; the emulated
 * PN7160 reads the same cards here, which is what the caps of nci_caps() state for NFC-B and NFC-V.
 */

/* Fails if the NCI backend's discovery does not find an NFC-B card (the caps state poll on NFC-B
 * for this radio), or the detect event of a B target says tech A or lists a 3A protocol.
 */
ZTEST(nfcs_poll_cards, test_detect_finds_an_nfc_b_card)
{
	place_b(false);
	detect_one();
	zassert_equal(pub.ev.err, 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_B);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO14443_3B);
	zassert_equal(pub.ev.uid_len, 4U);
	zassert_mem_equal(pub.ev.uid, b_id.nfcid0, 4U);
}

/* Fails if an ISO-DEP B card is not reported as ISO 14443-4B (the child supersedes 3B). */
ZTEST(nfcs_poll_cards, test_detect_lists_an_iso_dep_b_card_as_4b)
{
	place_b(true);
	detect_one();
	zassert_equal(pub.ev.tech, MIMC_TECH_B);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO14443_4B);
}

/* Fails if a poller session for 3B does not reach the 3B read on the controller's target. */
ZTEST(nfcs_poll_cards, test_poller_reads_an_nfc_b_card)
{
	place_b(false);
	poll_one(MIMC_PROTOCOL_ISO14443_3B);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_ISO14443_3B);
	zassert_mem_equal(pol_dev.data.iso14443_3b.pupi, b_id.nfcid0, 4U);
	zassert_mem_equal(pol_dev.data.iso14443_3b.app_data, b_id.app, 4U);
}

/* ---- NFC-V ---- */

#define V_BLOCKS 80U
#define V_BS     4U

/* Model order, E0 first: a plain ISO 15693 card and, in a build with SLIX, a SLIX2. */
static const uint8_t uid_v[ISO15693_3_UID_LEN] = {0xE0, 0x07, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04};
#if defined(CONFIG_MIMC_SLIX)
static const uint8_t uid_slix2[ISO15693_3_UID_LEN] = {0xE0, 0x04, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44};
#endif

static struct vcard v_logic;
static struct nfcs_card_model v_card;
static uint8_t v_mem[V_BLOCKS * V_BS];
static uint8_t v_sec[V_BLOCKS];

static void place_v(const uint8_t *uid)
{
	struct nfcs_card_model_v id = {0};

	for (size_t i = 0U; i < ISO15693_3_UID_LEN; i++) {
		id.uid[i] = uid[ISO15693_3_UID_LEN - 1U - i]; /* on the air: LSB first */
	}
	for (size_t i = 0U; i < sizeof(v_mem); i++) {
		v_mem[i] = (uint8_t)((i * 7U) + 3U);
	}
	vcard_init(&v_logic, uid, v_mem, v_sec, V_BLOCKS, V_BS);
	zassert_ok(nfcs_card_model_init_v_frame(&v_card, &id, vcard_frame, &v_logic));
	zassert_ok(nfcs_card_model_place(radio, &v_card));
}

/* Fails if the discovery does not find an NFC-V card (the caps state poll on NFC-V for this radio),
 * or the detect event of a V target says tech A, lists another protocol than ISO 15693-3, or carries
 * the UID LSB first (it is E0 first, as on mimc HAL radios).
 */
ZTEST(nfcs_poll_cards, test_detect_finds_an_iso15693_card)
{
	place_v(uid_v);
	detect_one();
	zassert_equal(pub.ev.err, 0);
	zassert_equal(pub.ev.tech, MIMC_TECH_V);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO15693_3);
	zassert_equal(pub.ev.uid_len, ISO15693_3_UID_LEN);
	zassert_mem_equal(pub.ev.uid, uid_v, ISO15693_3_UID_LEN);
}

/* Fails if the identifier a detect event gave does not choose the V card again (the runner's choice
 * compares the UID in the event's order).
 */
ZTEST(nfcs_poll_cards, test_start_uid_chooses_the_v_card_by_the_events_uid)
{
	int taken;

	place_v(uid_v);
	zassert_equal(mimc_detect_start_uid(radio, uid_v, ISO15693_3_UID_LEN, detect_cb, NULL), 0);
	taken = k_sem_take(&pub.sem, K_MSEC(WAIT_MS));
	zassert_equal(mimc_detect_stop(radio), 0);
	zassert_equal(taken, 0, "the V card was not chosen");
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_ISO15693_3);
}

/* Fails if a poller session for ISO 15693-3 does not reach the family's read (the blocks come from
 * it: the UID alone would leave blocks_read at 0).
 */
ZTEST(nfcs_poll_cards, test_poller_reads_an_iso15693_card)
{
	place_v(uid_v);
	poll_one(MIMC_PROTOCOL_ISO15693_3);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_ISO15693_3);
	zassert_mem_equal(pol_dev.data.iso15693_3.uid, uid_v, ISO15693_3_UID_LEN);
	zassert_equal(pol_dev.data.iso15693_3.block_count, V_BLOCKS);
	zassert_equal(pol_dev.data.iso15693_3.blocks_read, V_BLOCKS);
	zassert_mem_equal(pol_dev.data.iso15693_3.data, v_mem, sizeof(v_mem));
}

#if defined(CONFIG_MIMC_SLIX)
/* Fails if an NXP SLIX UID is not listed as SLIX (the child supersedes its parent). */
ZTEST(nfcs_poll_cards, test_detect_lists_a_slix_card_as_slix)
{
	place_v(uid_slix2);
	detect_one();
	zassert_equal(pub.ev.tech, MIMC_TECH_V);
	zassert_equal(pub.ev.n, 1U);
	zassert_equal(pub.ev.protocols[0], MIMC_PROTOCOL_SLIX);
}

/* Fails if a poller session for SLIX does not reach the SLIX read: the type comes from the UID and
 * the blocks from the ISO 15693-3 read it starts with.
 */
ZTEST(nfcs_poll_cards, test_poller_reads_a_slix_card)
{
	place_v(uid_slix2);
	poll_one(MIMC_PROTOCOL_SLIX);
	zassert_equal(pol.type, MIMC_POLLER_EV_READ_SUCCESS, "%d", pol.err);
	zassert_equal(pol_dev.protocol, MIMC_PROTOCOL_SLIX);
	zassert_equal(slix_data_type(&pol_dev.data.slix), SLIX_TYPE_SLIX2);
	zassert_equal(pol_dev.data.slix.iso15693_3.blocks_read, V_BLOCKS);
	zassert_mem_equal(pol_dev.data.slix.iso15693_3.data, v_mem, sizeof(v_mem));
}
#endif /* CONFIG_MIMC_SLIX */

static void place_v_plain(void)
{
	place_v(uid_v);
}

static void place_b_frame(void)
{
	place_b(false);
}

#endif /* ON_PN7160 */

static void place_f_lite(void)
{
	place_f(true);
}

/* Fails if a 3A poller reads a target of another technology (an NFC-F card; on the PN7160 also an
 * NFC-B and an NFC-V card): it would report an empty NFC-A identity.
 */
ZTEST(nfcs_poll_cards, test_a_3a_poller_reads_no_card_of_another_technology)
{
	static void (*const place[])(void) = {
		place_f_lite,
#if ON_PN7160
		place_b_frame,
		place_v_plain,
#endif
	};
	static const char *const what[] = {
		"an F card was read as 3A",
#if ON_PN7160
		"a B card was read as 3A",
		"a V card was read as 3A",
#endif
	};

	for (size_t i = 0U; i < ARRAY_SIZE(place); i++) {
		place[i]();
		zassert_equal(mimc_poller_start(radio, MIMC_PROTOCOL_ISO14443_3A, &pol_dev, NULL, 0U,
						poller_cb, NULL), 0);
		zassert_equal(k_sem_take(&pol.sem, K_MSEC(1500)), -EAGAIN, "%s", what[i]);
		zassert_equal(mimc_poller_stop(radio), 0);
		zassert_equal(pol.type, MIMC_POLLER_EV_ABORTED);
		(void)nfcs_card_model_remove(radio);
		before(NULL);
	}
}
