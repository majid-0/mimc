/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The NTAG 424 DNA read on the nfc-stack path (ntag424_nfcs_read()) against a scripted card:
 * every command the reader sends is compared with the bytes of AN12196 (GET_VERSION in three
 * frames, AuthenticateEV2First with the all-zero key 0, GetFileSettings, ReadData) and answered
 * from the script. Under the session GetFileSettings is MACed (NT4H2421Gx Table 22: CommMode.MAC);
 * its MACs here were computed apart from this code with the K1 session MAC key of AN12196
 * (Table 14, step 28). The scripted card can send what an emulated one never does: a plain file
 * read with 8 bytes more than its size, a settings reply whose MAC does not verify, a zero-size
 * file, the settings of a file with Secure Dynamic Messaging. A command that is not the next one
 * of the script is answered 6F00 and counted.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <nfc_stack/stack.h>

#include "protocols/mimc_nfcs_io.h"
#include "protocols/ntag424/ntag424_nfcs.h"
#include "protocols/ntag424/ntag424_nfcs_i.h"
#include "util/mimc_aes.h"
#include "util/mimc_ev2.h"

struct xchg {
	const uint8_t *c;
	size_t cn;
	const uint8_t *r;
	size_t rn;
};

#define B(...)  ((const uint8_t[]){__VA_ARGS__})
#define NB(...) sizeof((const uint8_t[]){__VA_ARGS__})
#define C(...)  .c = B(__VA_ARGS__), .cn = NB(__VA_ARGS__)
#define R(...)  .r = B(__VA_ARGS__), .rn = NB(__VA_ARGS__)

#define SCRIPT_MAX 8U

/* K1, AN12196: zero key, RndA/RndB and the two encrypted challenges. */
static const uint8_t k1_rnda[16] = {0x13, 0xC5, 0xDB, 0x8A, 0x59, 0x30, 0x43, 0x9F,
				    0xC3, 0xDE, 0xF9, 0xA4, 0xC6, 0x75, 0x36, 0x0F};
static const uint8_t k1_p1[16] = {0xA0, 0x4C, 0x12, 0x42, 0x13, 0xC1, 0x86, 0xF2,
				  0x23, 0x99, 0xD3, 0x3A, 0xC2, 0xA3, 0x02, 0x15};
static const uint8_t k1_p2[32] = {
	0x35, 0xC3, 0xE0, 0x5A, 0x75, 0x2E, 0x01, 0x44, 0xBA, 0xC0, 0xDE,
	0x51, 0xC1, 0xF2, 0x2C, 0x56, 0xB3, 0x44, 0x08, 0xA2, 0x3D, 0x8A,
	0xEA, 0x26, 0x6C, 0xAB, 0x94, 0x7E, 0xA8, 0xE0, 0x11, 0x8D};
static const uint8_t k1_resp[32] = {
	0x3F, 0xA6, 0x4D, 0xB5, 0x44, 0x6D, 0x1F, 0x34, 0xCD, 0x6E, 0xA3,
	0x11, 0x16, 0x7F, 0x5E, 0x49, 0x85, 0xB8, 0x96, 0x90, 0xC0, 0x4A,
	0x05, 0xF1, 0x7F, 0xA7, 0xAB, 0x2F, 0x08, 0x12, 0x06, 0x63};

static const struct mimc_desfire_key key0 = {
	.aid = {0, 0, 0}, .key_no = 0U, .type = MIMC_DESFIRE_KEY_TYPE_AES, .len = 16U};

static const uint8_t ndef_data[32] = {
	0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
	0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF};

static struct {
	const struct xchg *script;
	size_t n;
	size_t next;
	uint32_t errors;
} sc;

static struct ntag424_nfcs reader;
static struct ntag424_data model;

static uint8_t auth_p1[18];
static uint8_t auth_rsp[34];
static uint8_t cmd_p2[38];
static const uint8_t auth_cmd[8] = {0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};

static void rnd_a_fill(uint8_t out[MIMC_EV2_RND_LEN])
{
	(void)memcpy(out, k1_rnda, sizeof(k1_rnda));
}

static int script_xchg(void *ctx, struct nfcs_xfer *x)
{
	static const uint8_t err[] = {0x6F, 0x00};
	const uint8_t *r = err;
	size_t rn = sizeof(err);

	ARG_UNUSED(ctx);
	if ((sc.next < sc.n) && (x->tx_len == sc.script[sc.next].cn) &&
	    (memcmp(x->tx, sc.script[sc.next].c, x->tx_len) == 0)) {
		r = sc.script[sc.next].r;
		rn = sc.script[sc.next].rn;
		sc.next++;
	} else {
		sc.errors++;
		TC_PRINT("script broke at entry %u, command of %u bytes\n", (unsigned int)sc.next,
			 (unsigned int)x->tx_len);
	}
	zassert_true(rn <= x->rx_cap);
	(void)memcpy(x->rx, r, rn);
	x->rx_len = rn;
	x->rx_last_bits = 0U;
	return 0;
}

static const struct mimc_nfcs_io io = {.xchg = script_xchg, .max_xfer = 261U};

/* GET_VERSION in three frames, then the K1 authentication (file scope: the frames of the
 * compound literals must outlive the helper).
 */
static const struct xchg head[] = {
	{C(0x90, 0x60, 0x00, 0x00, 0x00), R(0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05, 0x91, 0xAF)},
	{C(0x90, 0xAF, 0x00, 0x00, 0x00), R(0x04, 0x04, 0x02, 0x01, 0x01, 0x11, 0x05, 0x91, 0xAF)},
	{C(0x90, 0xAF, 0x00, 0x00, 0x00),
	 R(0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05, 0, 0, 0, 0, 0, 0x19, 0x26, 0x91, 0x00)},
};

static size_t prefix(struct xchg *s)
{
	(void)memcpy(auth_p1, k1_p1, sizeof(k1_p1));
	auth_p1[16] = 0x91U;
	auth_p1[17] = 0xAFU;
	(void)memcpy(auth_rsp, k1_resp, sizeof(k1_resp));
	auth_rsp[32] = 0x91U;
	auth_rsp[33] = 0x00U;
	(void)memcpy(cmd_p2, (const uint8_t[]){0x90, 0xAF, 0x00, 0x00, 0x20}, 5U);
	(void)memcpy(&cmd_p2[5], k1_p2, sizeof(k1_p2));
	cmd_p2[37] = 0x00U;
	(void)memcpy(s, head, sizeof(head));
	s[3] = (struct xchg){.c = auth_cmd, .cn = sizeof(auth_cmd), .r = auth_p1, .rn = sizeof(auth_p1)};
	s[4] = (struct xchg){.c = cmd_p2, .cn = sizeof(cmd_p2), .r = auth_rsp, .rn = sizeof(auth_rsp)};
	return 5U;
}

/* The read of the scripted card with key 0. @return the read's result. */
static int run(const struct xchg *script, size_t n)
{
	sc.script = script;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	(void)memset(&reader, 0, sizeof(reader));
	reader.keys = &key0;
	reader.key_count = 1U;
	reader.rnd_a_fill = rnd_a_fill;
	ntag424_reset(&model);
	return ntag424_nfcs_read(&io, &reader, &model);
}

/* GetFileSettings of file 2 under the K1 session (command counter 0): file 2 || MACt, and the
 * settings of a plain 32-byte file || MACt.
 */
#define SETTINGS_CMD_K1                                                                           \
	C(0x90, 0xF5, 0x00, 0x00, 0x09, 0x02, 0x04, 0x6F, 0xD9, 0xC8, 0x0D, 0x11, 0xD1, 0x75, 0x00)

static const struct xchg settings_plain32 = {
	SETTINGS_CMD_K1, R(0x00, 0x00, 0xEE, 0xEE, 0x20, 0x00, 0x00, 0x1D, 0x98, 0x87, 0x0C, 0x35,
			   0x55, 0x60, 0x37, 0x91, 0x00)};

ZTEST(nfcs_ntag424_script, test_auth_and_plain_ndef_read)
{
	static uint8_t ndef_rsp[34];
	struct xchg script[SCRIPT_MAX];
	size_t n = prefix(script);

	(void)memcpy(ndef_rsp, ndef_data, sizeof(ndef_data));
	ndef_rsp[32] = 0x91U;
	ndef_rsp[33] = 0x00U;
	script[n++] = settings_plain32;
	script[n++] = (struct xchg){
		C(0x90, 0xAD, 0x00, 0x00, 0x07, 0x02, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00),
		.r = ndef_rsp, .rn = sizeof(ndef_rsp)};
	zassert_ok(run(script, n));
	zassert_equal(sc.errors, 0U);
	zassert_equal(sc.next, n);
	zassert_true(model.has_version);
	zassert_equal(model.uid_len, 7U);
	zassert_mem_equal(model.uid, B(0x04, 0x04, 0x08, 0x30, 0x00, 0x11, 0x05), 7U);
	zassert_equal(model.file_size, sizeof(ndef_data));
	zassert_mem_equal(model.file, ndef_data, sizeof(ndef_data));
	zassert_equal(model.file_comm, 0U);
}

/* A post-auth plain read that returns 8 extra bytes is a MAC this build does not verify:
 * refused, file_size 0, never stored as NDEF.
 */
ZTEST(nfcs_ntag424_script, test_post_auth_plain_extra_mac_refused)
{
	static uint8_t ndef_rsp[42];
	struct xchg script[SCRIPT_MAX];
	size_t n = prefix(script);

	(void)memcpy(ndef_rsp, ndef_data, sizeof(ndef_data));
	(void)memset(&ndef_rsp[32], 0x5A, 8U); /* a MAC that does not verify */
	ndef_rsp[40] = 0x91U;
	ndef_rsp[41] = 0x00U;
	script[n++] = settings_plain32;
	script[n++] = (struct xchg){
		C(0x90, 0xAD, 0x00, 0x00, 0x07, 0x02, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00),
		.r = ndef_rsp, .rn = sizeof(ndef_rsp)};
	zassert_equal(run(script, n), -EBADMSG);
	zassert_equal(sc.errors, 0U);
	zassert_equal(sc.next, n);
	zassert_equal(model.file_size, 0U);
}

/* A 0-byte post-auth plain file: no READ is sent, so an 8-byte MAC a card might append can
 * never become the file.
 */
ZTEST(nfcs_ntag424_script, test_post_auth_plain_zero_size_guard)
{
	static const uint8_t mac[8] = {0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A};
	struct xchg script[SCRIPT_MAX];
	size_t n = prefix(script);

	script[n++] = (struct xchg){SETTINGS_CMD_K1,
				    R(0x00, 0x00, 0xEE, 0xEE, 0x00, 0x00, 0x00, 0x26, 0x01, 0x47, 0x59,
				      0x6C, 0xC5, 0xE7, 0x6A, 0x91, 0x00)};
	script[n++] = (struct xchg){
		C(0x90, 0xAD, 0x00, 0x00, 0x07, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
		.r = mac, .rn = sizeof(mac)};
	zassert_ok(run(script, n));
	zassert_equal(sc.errors, 0U);
	zassert_equal(sc.next, n - 1U, "the reader read a 0-byte file");
	zassert_equal(model.file_size, 0U);
}

/* A session settings reply whose MAC does not verify: the file is refused instead of taking
 * its size field. The reply is a native one (91 00), so it is the MAC that is refused, not the
 * answer's shape.
 */
ZTEST(nfcs_ntag424_script, test_settings_extra_mac_refused)
{
	static const uint8_t set_mac[17] = {0x00, 0x00, 0xEE, 0xEE, 0x20, 0x00, 0x00, 0x5A, 0x5A,
					    0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x91, 0x00};
	struct xchg script[SCRIPT_MAX];
	size_t n = prefix(script);

	script[n++] = (struct xchg){SETTINGS_CMD_K1, .r = set_mac, .rn = sizeof(set_mac)};
	zassert_equal(run(script, n), -EBADMSG);
	zassert_equal(sc.errors, 0U);
	zassert_equal(sc.next, n, "no READ may follow a refused settings reply");
	zassert_equal(model.file_size, 0U);
}

/* One GetFileSettings of file 2 straight to the scripted card. @return its result. */
static int settings_only(const struct xchg *script, size_t n)
{
	sc.script = script;
	sc.n = n;
	sc.next = 0U;
	sc.errors = 0U;
	ntag424_reset(&model);
	return n424_settings(&io, &reader, &model);
}

/* AN12196 Table 7: GetFileSettings in CommMode.MAC with its session MAC key, TI and command
 * counter 0. The command must be the table's C-APDU byte for byte; its reply, the settings of a
 * 256-byte file with Secure Dynamic Messaging (25 bytes) and the table's MACt, is taken.
 */
ZTEST(nfcs_ntag424_script, test_settings_maced_an12196_table7)
{
	static const uint8_t kmac[16] = {0x82, 0x48, 0x13, 0x4A, 0x38, 0x6E, 0x86, 0xEB,
					 0x7F, 0xAF, 0x54, 0xA5, 0x2E, 0x53, 0x6C, 0xB6};
	static const uint8_t ti[4] = {0x7A, 0x21, 0x08, 0x5E};
	const struct xchg script[] = {
		{C(0x90, 0xF5, 0x00, 0x00, 0x09, 0x02, 0x65, 0x97, 0xA4, 0x57, 0xC8, 0xCD, 0x44, 0x2C,
		   0x00),
		 R(0x00, 0x40, 0xEE, 0xEE, 0x00, 0x01, 0x00, 0xD1, 0xFE, 0x00, 0x1F, 0x00, 0x00, 0x44,
		   0x00, 0x00, 0x44, 0x00, 0x00, 0x20, 0x00, 0x00, 0x6A, 0x00, 0x00, 0x2A, 0x47, 0x42,
		   0x82, 0xE7, 0xA4, 0x79, 0x86, 0x91, 0x00)},
	};

	(void)memset(&reader, 0, sizeof(reader));
	mimc_aes128_init(&reader.session.k_mac, kmac);
	mimc_ev2_session_set_ti(&reader.session, ti);
	reader.session.valid = true;
	zassert_equal(settings_only(script, ARRAY_SIZE(script)), 1);
	zassert_equal(sc.errors, 0U);
	zassert_equal(sc.next, 1U);
	zassert_equal(model.file_size, 256U);
	zassert_equal(model.file_comm, 0U);
	zassert_equal(reader.cmd_ctr, 1U, "the counter advances after a verified reply");
	zassert_true(reader.session.valid);
}

/* AN12196 Table 10: without a session the settings of a file with Secure Dynamic Messaging are
 * 19 bytes (SDM options, SDM access rights and three offsets after the 7 bytes of every file).
 */
ZTEST(nfcs_ntag424_script, test_settings_plain_sdm_an12196_table10)
{
	const struct xchg script[] = {
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x02, 0x00),
		 R(0x00, 0x43, 0x00, 0xE0, 0x00, 0x01, 0x00, 0xC1, 0xF1, 0x21, 0x20, 0x00, 0x00, 0x43,
		   0x00, 0x00, 0x43, 0x00, 0x00, 0x91, 0x00)},
	};

	(void)memset(&reader, 0, sizeof(reader));
	zassert_equal(settings_only(script, ARRAY_SIZE(script)), 1);
	zassert_equal(sc.errors, 0U);
	zassert_equal(model.file_size, 256U);
	zassert_equal(model.file_comm, 0x03U);
}

/* SDM settings one byte short of, or one byte past, what their options say: refused. */
ZTEST(nfcs_ntag424_script, test_settings_sdm_wrong_length_refused)
{
	const struct xchg short_by_one[] = {
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x02, 0x00),
		 R(0x00, 0x43, 0x00, 0xE0, 0x00, 0x01, 0x00, 0xC1, 0xF1, 0x21, 0x20, 0x00, 0x00, 0x43,
		   0x00, 0x00, 0x43, 0x00, 0x91, 0x00)},
	};
	const struct xchg long_by_one[] = {
		{C(0x90, 0xF5, 0x00, 0x00, 0x01, 0x02, 0x00),
		 R(0x00, 0x43, 0x00, 0xE0, 0x00, 0x01, 0x00, 0xC1, 0xF1, 0x21, 0x20, 0x00, 0x00, 0x43,
		   0x00, 0x00, 0x43, 0x00, 0x00, 0x00, 0x91, 0x00)},
	};

	(void)memset(&reader, 0, sizeof(reader));
	zassert_equal(settings_only(short_by_one, 1U), -EBADMSG);
	zassert_equal(model.file_size, 0U);
	zassert_equal(settings_only(long_by_one, 1U), -EBADMSG);
	zassert_equal(model.file_size, 0U);
}

ZTEST_SUITE(nfcs_ntag424_script, NULL, NULL, NULL, NULL, NULL);
