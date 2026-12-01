/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The cases of sess_listen_kinds.c that stand a reader on the antenna of the emulated ST25R3916B
 * (nfc-radio0): the chip layer's reader model of its listen side, which the stack's own
 * tests/integration/st25r_ce uses. It collision-resolves a card as a reader does, sends SENSF_REQ
 * and a FeliCa command, and gives back what the chip answered, so these cases prove what the start
 * of the kinds only suggests: a reader on the air finds the card mimc emulates, with its identity
 * and its data. Included by sess_listen_kinds.c (it uses its cards and its recorder); the reader
 * model is the chip layer's test interface, not a public nfc-stack header, as nfct_model.h is not.
 * What the reader model does not do is mimc's reader of a listening chip (a mimc_poller on
 * another radio): that is the part of the replay cases of tests/svc that waits.
 */

/* Wait up to @p n * 10 ms for @p cond (the runner thread of the session does the stack's part). */
#define AIR_WAIT(cond, n)                                                                          \
	do {                                                                                       \
		for (int air_i = 0; (air_i < (n)) && !(cond); air_i++) {                           \
			k_msleep(10);                                                              \
		}                                                                                  \
	} while (false)

/* The reader's field is on, and the session has taken the field event (the chip answers the
 * reader's collision resolution itself once it listens).
 */
static void field_on(void)
{
	st25r3916_emul_reader_field(EMUL_RA, true);
	k_msleep(100);
}

/* The reader's collision resolution finds the card the session emulates: the NFCID1 of its model
 * and the SEL_RES (SAK) it presents. Fails if the chip does not answer as that card, or the
 * session counted a violation of the datasheets on the bus.
 */
static void expect_found(const uint8_t *uid, uint8_t uid_len, uint8_t sak)
{
	uint8_t sel_res = 0xFFU;
	uint8_t nfcid1[10] = {0};
	uint8_t len = 0U;

	zassert_ok(st25r3916_emul_reader_activate(EMUL_RA, false, &sel_res, nfcid1, &len));
	zassert_equal(len, uid_len, "NFCID1 of %u bytes", len);
	zassert_mem_equal(nfcid1, uid, uid_len);
	zassert_equal(sel_res, sak, "SEL_RES %02x", sel_res);
}

/* Fails if a reader does not find the NTAG216 mimc emulates on the ST25R3916B (the stack's frame
 * kind): its 7-byte NFCID1 and a SEL_RES of 00h (neither ISO-DEP nor NFC-DEP).
 */
ZTEST(nfcs_sess_listen_kinds, test_a_reader_finds_the_frame_card_the_st25r_emulates)
{
	const struct iso14443_3a_data *a = &ul.tag.iso14443_3a;

	make_card(KIND_FRAME_A);
	zassert_ok(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr));
	field_on();
	expect_found(a->uid, a->uid_len, a->sak);
	zassert_equal(a->sak & 0x60U, 0U, "a frame card");
	zassert_equal(st25r3916_emul_violations(EMUL_RA), violations_before, "%s",
		      st25r3916_emul_violation_reason(EMUL_RA));
	zassert_ok(mimc_listener_stop(SESS_RA));
}

/* Fails if a reader does not find the ISO-DEP card mimc emulates on the ST25R3916B (the stack's
 * APDU card): its NFCID1 and a SEL_RES of 20h (ISO-DEP).
 */
ZTEST(nfcs_sess_listen_kinds, test_a_reader_finds_the_isodep_card_the_st25r_emulates)
{
	make_card(KIND_ISODEP_A);
	zassert_ok(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr));
	field_on();
	expect_found(uid7, (uint8_t)sizeof(uid7), 0x20U);
	zassert_equal(st25r3916_emul_violations(EMUL_RA), violations_before, "%s",
		      st25r3916_emul_violation_reason(EMUL_RA));
	zassert_ok(mimc_listener_stop(SESS_RA));
}

/* Fails if a card with a 7-byte UID stored with the ATQA of a 4-byte card (00 04 in a file) does
 * not start, answers SENS_REQ with the stored UID-size bits instead of the ones of 7 bytes, or the
 * session writes the model's ATQA.
 */
ZTEST(nfcs_sess_listen_kinds, test_a_reader_sees_the_uid_size_bits_of_the_uid)
{
	static const uint8_t sens_req = 0x26U; /* a frame of 7 bits (Digital 2.3 section 6.6.1) */
	static const uint8_t stored[2] = {0x04U, 0x00U};
	static const uint8_t on_air[2] = {0x44U, 0x00U};
	const struct iso14443_3a_data *a = &dev.data.iso14443_4a.iso14443_3a;
	uint8_t sens_res[2] = {0};
	size_t bits = 0U;

	make_card(KIND_ISODEP_A);
	(void)memcpy(dev.data.iso14443_4a.iso14443_3a.atqa, stored, sizeof(stored));
	zassert_ok(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr));
	field_on();
	zassert_ok(st25r3916_emul_reader_send(EMUL_RA, &sens_req, 7U, 0U, sens_res,
					      sizeof(sens_res), &bits));
	zassert_equal(bits, 16U, "SENS_RES of %zu bits", bits);
	zassert_mem_equal(sens_res, on_air, sizeof(on_air), "SENS_RES %02x %02x", sens_res[0],
			  sens_res[1]);
	zassert_mem_equal(a->atqa, stored, sizeof(stored), "the model, in the session");
	zassert_equal(st25r3916_emul_violations(EMUL_RA), violations_before, "%s",
		      st25r3916_emul_violation_reason(EMUL_RA));
	zassert_ok(mimc_listener_stop(SESS_RA));
	zassert_mem_equal(a->atqa, stored, sizeof(stored), "the model, after the session");
}

/* Send @p cmd with its CRC_A once the session listens again, and give the chip time to hand the
 * frame to the session.
 */
static void air_send_a(const uint8_t *cmd, size_t len)
{
	AIR_WAIT(st25r3916_emul_reader_rx_ready(EMUL_RA), 100);
	zassert_true(st25r3916_emul_reader_rx_ready(EMUL_RA), "the session never armed the receiver");
	zassert_ok(st25r3916_emul_reader_send(EMUL_RA, cmd, len * 8U, ST25R3916_EMUL_READER_CRC,
					      NULL, 0U, NULL));
	k_msleep(100);
}

/* Fails if a WRITE sent to the NTAG216 mimc emulates on the ST25R3916B gets no 4-bit ACK (0Ah, no
 * CRC_A), or its page is not in the model after the session: since stack 4cd7e91 and b930d92 the
 * chip sends the 4-bit frame once selected (its own test since ab7ee15). The READ before it shows
 * that the reader's frames reach the card.
 */
ZTEST(nfcs_sess_listen_kinds, test_a_write_to_the_st25r_frame_card_gets_its_ack_and_lands)
{
	static const uint8_t read[2] = {0x30U, 0x05U};
	static const uint8_t write[6] = {0xA2U, 0x05U, 0xCAU, 0xFEU, 0xBAU, 0xBEU};
	struct mf_ultralight_data *d = &dev.data.mf_ultralight;
	struct st25r3916_emul_reader_frame f;
	uint8_t sel_res = 0xFFU;
	uint8_t nfcid1[10] = {0};
	uint8_t len = 0U;
	uint32_t n;
	int cfg;

	make_card(KIND_FRAME_A);
	cfg = mf_ultralight_config_page(d->type);
	zassert_true(cfg > 0);
	d->page[2][2] = 0U; /* no static lock bit */
	d->page[2][3] = 0U;
	d->page[cfg - 1][0] = 0U; /* no dynamic lock bit */
	d->page[cfg - 1][1] = 0U;
	d->page[cfg][3] = 0xFFU; /* AUTH0: no page needs the password */
	zassert_ok(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr));
	field_on();
	zassert_ok(st25r3916_emul_reader_activate(EMUL_RA, false, &sel_res, nfcid1, &len));

	n = st25r3916_emul_reader_frame_count(EMUL_RA);
	air_send_a(read, sizeof(read));
	zassert_equal(st25r3916_emul_reader_frame_count(EMUL_RA), n + 1U, "the READ got no answer");

	air_send_a(write, sizeof(write));
	zassert_equal(st25r3916_emul_reader_frame_count(EMUL_RA), n + 2U, "the WRITE got no answer");
	zassert_ok(st25r3916_emul_reader_frame_get(EMUL_RA, n + 1U, &f));
	zassert_equal(f.bits, 4U, "%zu bits", f.bits);
	zassert_false(f.crc, "the ACK has no CRC_A");
	zassert_equal(f.data[0] & 0x0FU, 0x0AU, "answer %02x", f.data[0]);
	zassert_ok(mimc_listener_stop(SESS_RA));
	zassert_mem_equal(d->page[5], &write[2], MF_UL_PAGE_SIZE, "the WRITE did not land");
}

#if defined(CONFIG_NFC_STACK_ST25R3916_LISTEN_F)
/* Fails if a reader does not find the FeliCa Lite card mimc emulates on the ST25R3916B (the stack's
 * frame kind of NFC-F, scenario sessions.listen_f), or reads another card than the model's: the
 * chip answers SENSF_REQ with the model's IDm as the NFCID2, and a Read Without Encryption of block
 * 1 gets the block the model holds (the card's own answer goes through mimc's FeliCa listener).
 * Digital 2.3 sections 8.6.1 and 8.6.2 give the frames: SENSF_REQ is LEN 06h, 00h, System Code
 * FFFFh, RC 00h, TSN 00h; SENSF_RES is LEN 12h, 01h, NFCID2, PAD.
 */
ZTEST(nfcs_sess_listen_kinds, test_a_reader_finds_and_reads_the_felica_card_the_st25r_emulates)
{
	static const uint8_t sensf_req[6] = {0x06, 0x00, 0xFF, 0xFF, 0x00, 0x00};
	uint8_t read_req[16] = {0x10, 0x06};
	struct st25r3916_emul_reader_frame f;
	uint8_t res[24] = {0};
	size_t res_len = 0U;
	uint32_t n;

	if (mimc_protocol_name(MIMC_PROTOCOL_FELICA) == NULL) {
		ztest_test_skip();
	}
	make_card(KIND_FELICA);
	zassert_ok(mimc_listener_start(SESS_RA, &dev, sess_listener_cb, &lr));
	field_on();

	zassert_ok(st25r3916_emul_reader_send_f(EMUL_RA, sensf_req, sizeof(sensf_req),
						ST25R3916_EMUL_READER_CRC, res, sizeof(res),
						&res_len));
	zassert_equal(res_len, 18U, "SENSF_RES of %zu bytes", res_len);
	zassert_equal(res[0], 18U, "LEN %u", res[0]);
	zassert_equal(res[1], 0x01U, "response code %02x", res[1]);
	zassert_mem_equal(&res[2], felica_idm, sizeof(felica_idm), "the IDm of the model");

	/* Read Without Encryption: service 0009, block 1 (the Lite blocks of make_card()). */
	(void)memcpy(&read_req[2], felica_idm, sizeof(felica_idm));
	read_req[10] = 0x01U;
	read_req[11] = 0x09U;
	read_req[12] = 0x00U;
	read_req[13] = 0x01U;
	read_req[14] = 0x80U;
	read_req[15] = 0x01U;
	AIR_WAIT(st25r3916_emul_reader_rx_ready(EMUL_RA), 100);
	zassert_true(st25r3916_emul_reader_rx_ready(EMUL_RA), "the session never armed the receiver");
	n = st25r3916_emul_reader_frame_count(EMUL_RA);
	zassert_ok(st25r3916_emul_reader_send_f(EMUL_RA, read_req, sizeof(read_req),
						ST25R3916_EMUL_READER_CRC, NULL, 0U, NULL));
	AIR_WAIT(st25r3916_emul_reader_frame_count(EMUL_RA) != n, 100);
	zassert_equal(st25r3916_emul_reader_frame_count(EMUL_RA), n + 1U, "no answer");
	zassert_ok(st25r3916_emul_reader_frame_get(EMUL_RA, n, &f));
	/* LEN, the code plus one, the IDm, the two status flags (00h 00h), the block count, the block;
	 * the CRC_F follows (the host adds it, not the chip).
	 */
	zassert_equal(f.data[0], 29U, "LEN %u", f.data[0]);
	zassert_equal(f.data[1], 0x07U, "response code %02x", f.data[1]);
	zassert_mem_equal(&f.data[2], felica_idm, sizeof(felica_idm));
	zassert_equal(f.data[10], 0U, "status flag 1");
	zassert_equal(f.data[11], 0U, "status flag 2");
	zassert_equal(f.data[12], 1U, "one block");
	zassert_mem_equal(&f.data[13], dev.data.felica.lite[1].data, FELICA_BLOCK_LEN);
	zassert_equal(st25r3916_emul_violations(EMUL_RA), violations_before, "%s",
		      st25r3916_emul_violation_reason(EMUL_RA));
	zassert_ok(mimc_listener_stop(SESS_RA));
}
#endif /* CONFIG_NFC_STACK_ST25R3916_LISTEN_F */
