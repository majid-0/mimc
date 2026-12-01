/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* A small FeliCa card for the nfc-stack path: what the stack's exchange carries to an NFC-F
 * target (a command without its LEN byte and CRC_F, an answer the same). One logic, two ways to
 * reach it: behind a scripted exchange (fcard_handle(), for what a chip would not pass on), and
 * as the frame function of an NFC-F card model of the stack's test support
 * (fcard_identity() and fcard_frame()), which the emulated ST25R3916B and the emulated PN7160
 * present to their reader. It answers POLL, Request System Code, Search Service Code and Read
 * Without Encryption (JIS X 6319-4), and nothing else, and nothing to a frame that does not start
 * with one of those codes. As a card model the model's own SENSF_REQ answer is the POLL (from the
 * identity: IDm, PMm and one system code), so the card is one system there.
 */

#ifndef MIMC_TESTS_NFCS_NFCBF_FCARD_H_
#define MIMC_TESTS_NFCS_NFCBF_FCARD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <nfc_stack/test/card_model.h>

#define FCARD_BLOCKS     28U /* a Lite dump */
#define FCARD_SYSTEMS    3U
#define FCARD_NODES      4U
#define FCARD_PUBLIC_BLK 3U  /* blocks a public service of the Standard card holds */
#define FCARD_READS_MAX  16U /* READ commands recorded */

/* A reply the card garbles (JIS X 6319-4 gives the lengths): none, a Search Service Code reply
 * of one byte too many, a Request System Code count above its bytes, a READ reply of five bytes
 * too few or one too many.
 */
enum fcard_garble {
	FCARD_GARBLE_NONE,
	FCARD_GARBLE_SEARCH3,
	FCARD_GARBLE_SYSCOUNT,
	FCARD_GARBLE_READ_SHORT,
	FCARD_GARBLE_READ_ODD,
};

struct fcard_node {
	uint16_t code; /* service code, or area code */
	uint16_t end;  /* area end code; 0 for a service */
	bool area;
};

struct fcard {
	uint8_t idm[8];
	uint8_t pmm[8];
	bool lite;
	/* Lite */
	uint8_t blocks[FCARD_BLOCKS][16]; /* by lite index */
	bool refuse_multi;                /* a READ of more than one block is refused (SF 01 A2) */
	int refuse_index;                 /* a READ of this lite index is refused (SF 01 A8), or -1 */
	/* Standard */
	uint16_t sys[FCARD_SYSTEMS];
	uint8_t nsys;
	struct fcard_node node[FCARD_SYSTEMS][FCARD_NODES];
	uint8_t nnodes[FCARD_SYSTEMS];
	uint16_t public_blocks;           /* blocks a public service holds; 0: FCARD_PUBLIC_BLK */
	bool per_system_idm;              /* each system answers with its own IDm (sys_idm) */
	uint8_t sys_idm[FCARD_SYSTEMS][8];
	/* faults */
	bool silent;            /* no answer at all */
	uint8_t silent_cmd;     /* no answer to this command code (0xFF: none) */
	int silent_sys;         /* no answer to the POLL of this system, or -1 */
	enum fcard_garble garble;
	bool garble_single;     /* garble a READ of one block only */
	uint8_t cur;            /* the system a POLL selected */
	uint32_t calls;
	uint8_t last_cmd[16];   /* the last command the card was sent */
	size_t last_len;
	/* what the card was asked */
	uint32_t reads;                          /* READ commands seen */
	uint16_t read_service[FCARD_READS_MAX];  /* the first of them: service code */
	uint8_t read_blocks[FCARD_READS_MAX];    /* and block count */
	uint32_t other_cmds;                     /* commands other than POLL, 0C, 0A and READ */
};

/** The data of block @p num of service @p svc of the Standard card. */
void fcard_block_data(uint16_t svc, uint8_t num, uint8_t out[16]);

/** One command (no LEN, no CRC_F); the answer goes to @p rsp, its length is returned, 0 for
 *  no answer.
 */
size_t fcard_handle(struct fcard *c, const uint8_t *cmd, size_t n, uint8_t *rsp, size_t cap);

/** A Lite card of IDm @p idm: IC 0xF0, the 28 blocks of a pattern that tells every block and byte
 *  apart.
 */
void fcard_make_lite(struct fcard *c, const uint8_t idm[8]);

/** A Standard card of IDm @p idm: system 0003 (an area, a public service 0009, a keyed service
 *  0008) and, when @p two_systems, system 12FC (a public service 000B).
 */
void fcard_make_standard(struct fcard *c, const uint8_t idm[8], bool two_systems);

/** What the card asked of it so far, back to 0 (the card's data stays). */
void fcard_counters_clear(struct fcard *c);

/** The identity of @p c as an NFC-F card model: its IDm as NFCID2, its PMm as the pad bytes, and
 *  one system code (a Lite card's 88B4, a Standard card's first), in the time slot 0. A second
 *  system of a Standard card is not carried: the model answers SENSF_REQ for its one system code
 *  (and FFFF) only.
 */
void fcard_identity(const struct fcard *c, struct nfcs_card_model_f *id);

/** The frame function of the card model: LEN first both ways, CRC_F off (card_model.h). @p user
 *  is the struct fcard. The model answers SENSF_REQ itself, so no POLL reaches the card here.
 *  No assert inside: it runs under the emulator's lock.
 */
enum nfcs_card_model_action fcard_frame(void *user, const uint8_t *cmd, size_t cmd_len,
					uint8_t *rsp, size_t rsp_cap, size_t *rsp_bits);

#endif /* MIMC_TESTS_NFCS_NFCBF_FCARD_H_ */
