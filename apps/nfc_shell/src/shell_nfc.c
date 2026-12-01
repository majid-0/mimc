/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The `nfc` shell commands (L5, R2b §G.2).
 *
 * Only the public <mimc/...> API. Threading rule: a session callback (core
 * worker) only copies its event and gives a semaphore; every file and keys
 * call runs here on the shell thread, so none returns -EDEADLK. Blocking
 * commands (scan, read) wait with a timeout and then stop their session.
 * One app mutex serialises the handlers and the `put` bypass callback.
 * No heap: every buffer is static and bounded.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/app_version.h>
#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_desfire_admin.h>
#include <mimc/mimc_device.h>
#include <mimc/mimc_keys.h>
#include <mimc/mimc_listener.h>
#include <mimc/mimc_ndef_build.h>
#include <mimc/mimc_poller.h>
#include <mimc/mimc_protocol.h>
#include <mimc/mimc_radio.h>
#include <mimc/mimc_detect.h>
#include <mimc/mimc_svc.h>
#include <mimc/mimc_writer.h>
#include <mimc/mimc_types.h>

#include "shell_nfc.h"

#define TIMEOUT_DEFAULT_S 10U
#define TIMEOUT_MAX_S     3600U
#define WRITE_MAX_RESETS  3U
#define WRITE_MSG_SIZE    224U
#define NAME_SIZE         ((size_t)CONFIG_MIMC_STORAGE_NAME_MAX + 1U)
#define UID_TEXT_SIZE     31U  /* 10 bytes "XX " */
#define LEVELS_TEXT_SIZE  32U  /* "RAW|FRAME|APDU|CLASSIC" */
#define TECHS_TEXT_SIZE   (4U * (LEVELS_TEXT_SIZE + 4U))
#define PROTOS_TEXT_SIZE  96U /* "Type 4 Tag, Mifare DESFire, EMV, Aliro" */
#define EMU_TEXT_SIZE     96U /* "EMV, AID " + 32 digits; the Aliro source */
#define CHAR_CTRL_C       ((uint8_t)0x03U)
#define CHAR_CTRL_D       ((uint8_t)0x04U)
#define MIMC_CMD           "nfc "
#define MIMC_CMD_LEN       (sizeof(MIMC_CMD) - 1U)
#define PUT_CMD           "nfc put "
#define PUT_CMD_LEN       (sizeof(PUT_CMD) - 1U)
#define END_LINE          "END"
#define END_LINE_LEN      (sizeof(END_LINE) - 1U)
/* A pasted line is held whole up to MIMC_DEVICE_LINE_MAX bytes (the
 * parser takes a short line in one part); past that it streams in parts. */
#define PUT_LINE_SIZE     ((size_t)MIMC_DEVICE_LINE_MAX + 1U)

/* ---- state ---- */

static K_MUTEX_DEFINE(app_lock);

struct scan_result {
	struct k_sem done;
	bool have;                  /* written on the worker before the give */
	struct mimc_detect_event ev;
};

struct write_result {
	struct k_sem done;
	bool have;
	struct mimc_writer_event ev;
};

#if defined(CONFIG_MIMC_MF_DESFIRE)
struct admin_result {
	struct k_sem done;
	bool have;
	struct mimc_desfire_admin_event ev;
};
#endif

struct emu_state {
	bool active;
	const struct device *radio;
	char name[NAME_SIZE];
};

struct put_state {
	bool active;
	bool long_line;             /* the current line's first part went to the parser */
	int err;                    /* first error; 0 if none */
	uint32_t err_line;
	size_t len;
	char line[PUT_LINE_SIZE];
	char name[NAME_SIZE];
	struct mimc_card_parser parser;
};

static struct scan_result scan_res;
static struct write_result write_res;
#if defined(CONFIG_MIMC_MF_DESFIRE)
static struct admin_result admin_res;
#endif
/* The text of one write refusal or failure (the handlers run one at a time, under app_lock). */
static char write_msg[WRITE_MSG_SIZE];
static struct emu_state emu;
static struct put_state put;
/* The cards of the last `nfc scan` (the selection table) and the one `nfc select` chose; under
 * app_lock. Cleared by the next scan and by `nfc stop`.
 */
struct sel_state {
	const struct device *radio;
	struct mimc_detect_card cards[MIMC_DETECT_LIST_MAX];
	size_t n;
	size_t chosen;
	bool has_chosen;
};
static struct sel_state sel;
/* `nfc read` and `nfc put` share one device (never the emulated card). Both
 * use it under app_lock; a paste keeps it across bypass calls, so `nfc read`
 * is refused while a paste is pending (a second shell backend could run it). */
static struct mimc_card work_dev;
static struct mimc_card emu_dev;  /* `nfc emulate`, changed by the reader */
/* The reference of `nfc verify`: loaded by it only, under app_lock, never the emulated card
 * (emu_dev may be read only after the listener stops, so a verify during a replay needs it).
 */
static struct mimc_card ref_dev;

static int sems_init(void)
{
	(void)k_sem_init(&scan_res.done, 0U, 1U);
	(void)k_sem_init(&write_res.done, 0U, 1U);
#if defined(CONFIG_MIMC_MF_DESFIRE)
	(void)k_sem_init(&admin_res.done, 0U, 1U);
#endif
	return 0;
}

SYS_INIT(sems_init, APPLICATION, 0);

/* ---- text helpers ---- */

struct errno_name {
	int err;
	const char *name;
};

static const struct errno_name errno_names[] = {
	{EPERM, "EPERM"},       {ENOENT, "ENOENT"},       {EIO, "EIO"},
	{ENXIO, "ENXIO"},       {EAGAIN, "EAGAIN"},       {ENOMEM, "ENOMEM"},
	{EACCES, "EACCES"},     {EBUSY, "EBUSY"},         {EEXIST, "EEXIST"},
	{ENODEV, "ENODEV"},     {EINVAL, "EINVAL"},       {EFBIG, "EFBIG"},
	{E2BIG, "E2BIG"},       {ENOSPC, "ENOSPC"},       {ERANGE, "ERANGE"},
	{EDEADLK, "EDEADLK"},   {ENOTUNIQ, "ENOTUNIQ"},   {ENOTSUP, "ENOTSUP"},
	{EBADMSG, "EBADMSG"},   {EMSGSIZE, "EMSGSIZE"},
	{ETIMEDOUT, "ETIMEDOUT"}, {ECANCELED, "ECANCELED"}, {EALREADY, "EALREADY"},
	{EPROTO, "EPROTO"},     {ENOBUFS, "ENOBUFS"},     {ENAMETOOLONG, "ENAMETOOLONG"},
};

/** Name of a negative errno ("EACCES"), "?" if unknown. */
static const char *errno_name(int err)
{
	const char *name = "?";

	for (size_t i = 0U; i < ARRAY_SIZE(errno_names); i++) {
		if (-errno_names[i].err == err) {
			name = errno_names[i].name;
			break;
		}
	}
	return name;
}

static void print_fail(const struct shell *sh, const char *what, int err)
{
	shell_error(sh, "%s failed: %d (%s)", what, err, errno_name(err));
}

/** After a failed save: -ENOSPC names the options to raise (the per-board slot
 *  size is a board setting, so the shell does not pick one).
 */
static void save_hint(const struct shell *sh, int err)
{
	if (err == -ENOSPC) {
		if (IS_ENABLED(CONFIG_MIMC_STORAGE_RAM)) {
			shell_error(sh, "No room for the card: raise "
					"CONFIG_MIMC_STORAGE_RAM_SLOT_SIZE (text larger than a slot) "
					"or CONFIG_MIMC_STORAGE_RAM_SLOTS (every slot used)");
		} else {
			shell_error(sh, "No room: free space with nfc rm");
		}
	}
}

static void print_save_fail(const struct shell *sh, int err)
{
	print_fail(sh, "Save", err);
	save_hint(sh, err);
}

static void uid_text(const uint8_t *uid, size_t len, char out[UID_TEXT_SIZE])
{
	static const char hex[] = "0123456789ABCDEF";
	size_t pos = 0U;

	out[0] = '\0';
	for (size_t i = 0U; (i < len) && (i < 10U); i++) {
		if (i != 0U) {
			out[pos] = ' ';
			pos++;
		}
		out[pos] = hex[(uid[i] >> 4U) & 0x0FU];
		out[pos + 1U] = hex[uid[i] & 0x0FU];
		pos += 2U;
	}
	out[pos] = '\0';
}

/** Append the first @p n bytes of @p s to @p buf (bounded). */
static void append_n(char *buf, size_t size, const char *s, size_t n)
{
	const size_t used = strlen(buf);

	if ((used + 1U) < size) {
		(void)strncat(buf, s, MIN(n, size - used - 1U));
	}
}

/** Append @p s to @p buf (bounded, always NUL-terminated). */
static void append(char *buf, size_t size, const char *s)
{
	const size_t used = strlen(buf);

	if (used < size) {
		(void)strncat(buf, s, size - used - 1U);
	}
}

/** "RAW|FRAME|APDU" for a NFC_LEVEL_* mask. */
static void levels_text(uint8_t levels, char out[LEVELS_TEXT_SIZE])
{
	static const struct {
		uint8_t bit;
		const char *name;
	} lv[] = {
		{MIMC_LEVEL_RAW, "RAW"},
		{MIMC_LEVEL_FRAME, "FRAME"},
		{MIMC_LEVEL_APDU, "APDU"},
		{MIMC_LEVEL_CLASSIC_CMD, "CLASSIC"},
	};

	out[0] = '\0';
	for (size_t i = 0U; i < ARRAY_SIZE(lv); i++) {
		if ((levels & lv[i].bit) != 0U) {
			if (out[0] != '\0') {
				append(out, LEVELS_TEXT_SIZE, "|");
			}
			append(out, LEVELS_TEXT_SIZE, lv[i].name);
		}
	}
}

/** "A[RAW|FRAME] B[...]" for one role's per-tech masks; "-" if none. */
static void techs_text(const uint8_t levels[MIMC_TECH_COUNT], char out[TECHS_TEXT_SIZE])
{
	static const char *const tech_name[MIMC_TECH_COUNT] = {"A", "B", "F", "V"};
	char lv[LEVELS_TEXT_SIZE];

	out[0] = '\0';
	for (size_t t = 0U; t < (size_t)MIMC_TECH_COUNT; t++) {
		if (levels[t] != 0U) {
			if (out[0] != '\0') {
				append(out, TECHS_TEXT_SIZE, " ");
			}
			levels_text(levels[t], lv);
			append(out, TECHS_TEXT_SIZE, tech_name[t]);
			append(out, TECHS_TEXT_SIZE, "[");
			append(out, TECHS_TEXT_SIZE, lv);
			append(out, TECHS_TEXT_SIZE, "]");
		}
	}
	if (out[0] == '\0') {
		append(out, TECHS_TEXT_SIZE, "-");
	}
}

#if defined(CONFIG_MIMC_FELICA)
/** "FeliCa Lite-S" for the Lite cards (IC byte 0xF0, 0xF1), else the IC name. */
static const char *felica_type(const struct felica_data *d)
{
	const char *name = felica_ic_name(d);

	if (d->pmm[1] == 0xF0U) {
		name = "FeliCa Lite";
	} else if (d->pmm[1] == 0xF1U) {
		name = "FeliCa Lite-S";
	} else {
		/* the IC name as the library has it */
	}
	return name;
}
#endif

/** Card type for messages: the Ultralight, Classic, FeliCa or SLIX type
 *  ("NTAG215", "Mifare Classic 1K", "FeliCa Lite-S", "SLIX2") or the protocol
 *  name ("ISO14443-3A"). */
static const char *card_type(const struct mimc_card *dev)
{
	const uint8_t p = mimc_card_protocol(dev);
	const char *name = mimc_protocol_name(p);
	const char *t = NULL;

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	if (p == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		t = mf_ultralight_type_name(mimc_card_data(dev)->mf_ultralight.type);
	}
#endif
#if defined(CONFIG_MIMC_MF_CLASSIC)
	if (p == MIMC_PROTOCOL_MF_CLASSIC) {
		t = mf_classic_type_name(mimc_card_data(dev)->mf_classic.type);
	}
#endif
#if defined(CONFIG_MIMC_FELICA)
	if (p == MIMC_PROTOCOL_FELICA) {
		t = felica_type(&mimc_card_data(dev)->felica);
	}
#endif
#if defined(CONFIG_MIMC_SLIX)
	if (p == MIMC_PROTOCOL_SLIX) {
		t = slix_type_name(slix_data_type(&mimc_card_data(dev)->slix));
	}
#endif
	if (t != NULL) {
		name = t;
	}
	return (name != NULL) ? name : "?";
}

/** Block counts of a Classic card (blocks the model holds read / the type's
 *  total); false for other protocols. */
static bool card_blocks(const struct mimc_card *dev, uint32_t *read, uint32_t *total)
{
	bool ok = false;

#if defined(CONFIG_MIMC_MF_CLASSIC)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_MF_CLASSIC) {
		const struct mf_classic_data *m = &mimc_card_data(dev)->mf_classic;
		uint32_t n = 0U;

		for (uint16_t b = 0U; b < m->blocks_total; b++) {
			if (mf_classic_block_is_read(m, b)) {
				n++;
			}
		}
		*read = n;
		*total = m->blocks_total;
		ok = true;
	}
#else
	ARG_UNUSED(dev);
	ARG_UNUSED(read);
	ARG_UNUSED(total);
#endif
	return ok;
}

/** Page counts of an Ultralight card; false for other protocols. */
static bool card_pages(const struct mimc_card *dev, uint32_t *read, uint32_t *total)
{
	bool ok = false;

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_MF_ULTRALIGHT) {
		*read = mimc_card_data(dev)->mf_ultralight.pages_read;
		*total = mimc_card_data(dev)->mf_ultralight.pages_total;
		ok = true;
	}
#else
	ARG_UNUSED(dev);
	ARG_UNUSED(read);
	ARG_UNUSED(total);
#endif
	return ok;
}

/** Block counts of a 15693 or SLIX card (blocks read, blocks the card has); false for others.
 *  A read that stopped early (a tag that stopped answering, a card over the build's ceiling)
 *  shows as read < total. */
static bool card_vblocks(const struct mimc_card *dev, uint32_t *read, uint32_t *total)
{
	bool ok = false;

	ARG_UNUSED(dev);
	ARG_UNUSED(read);
	ARG_UNUSED(total);
#if defined(CONFIG_MIMC_ISO15693_3)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_ISO15693_3) {
		*read = mimc_card_data(dev)->iso15693_3.blocks_read;
		*total = mimc_card_data(dev)->iso15693_3.block_count;
		ok = true;
	}
#endif
#if defined(CONFIG_MIMC_SLIX)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_SLIX) {
		*read = mimc_card_data(dev)->slix.iso15693_3.blocks_read;
		*total = mimc_card_data(dev)->slix.iso15693_3.block_count;
		ok = true;
	}
#endif
	return ok;
}

void mimc_shell_protocols_text(const uint8_t *protocols, uint8_t n, char *out, size_t size)
{
	out[0] = '\0';
	if ((n > 0U) && ((protocols[0] == MIMC_PROTOCOL_ISO14443_3A) ||
			 (protocols[0] == MIMC_PROTOCOL_MF_ULTRALIGHT))) {
		/* Tech A root-down, as before the ISO-DEP protocols. */
		append(out, size, mimc_protocol_name(MIMC_PROTOCOL_ISO14443_3A));
		if (protocols[0] != MIMC_PROTOCOL_ISO14443_3A) {
			const char *name = mimc_protocol_name(protocols[0]);

			append(out, size, " / ");
			append(out, size, (name != NULL) ? name : "?");
		}
	} else {
		for (uint8_t i = 0U; i < n; i++) {
			const char *name = mimc_protocol_name(protocols[i]);

			if (name != NULL) {
				if (out[0] != '\0') {
					append(out, size, ", ");
				}
				append(out, size, name);
			}
		}
	}
}

/** What `nfc emulate` serves, for "Emulating <name> (<this>)": the card type,
 *  plus the DESFire type and application count, the EMV AID or the Aliro
 *  framing source. */
static void emulate_text(const struct mimc_card *dev, char *out, size_t size)
{
	out[0] = '\0';
	append(out, size, card_type(dev));
#if defined(CONFIG_MIMC_MF_DESFIRE)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_MF_DESFIRE) {
		const struct mf_desfire_data *d = &mimc_card_data(dev)->mf_desfire;
		static const char digits[] = "0123456789";
		const uint32_t apps = d->app_count;
		char num[3];

		out[0] = '\0';
		append(out, size, mf_desfire_type_name(d));
		append(out, size, ", ");
		num[0] = digits[(apps / 10U) % 10U];
		num[1] = digits[apps % 10U];
		num[2] = '\0';
		append(out, size, (apps >= 10U) ? num : &num[1]);
		append(out, size, (d->app_count == 1U) ? " app" : " apps");
	}
#endif
#if defined(CONFIG_MIMC_EMV)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_EMV) {
		static const char hex[] = "0123456789ABCDEF";
		const struct emv_data *d = &mimc_card_data(dev)->emv;
		char b[3] = {0, 0, 0};

		append(out, size, ", AID ");
		for (size_t i = 0U; (i < d->aid_len) && (i < EMV_AID_MAX); i++) {
			b[0] = hex[(d->aid[i] >> 4U) & 0x0FU];
			b[1] = hex[d->aid[i] & 0x0FU];
			append(out, size, b);
		}
	}
#endif
#if defined(CONFIG_MIMC_ALIRO)
	if (mimc_card_protocol(dev) == MIMC_PROTOCOL_ALIRO) {
		append(out, size, ", ");
		append(out, size, ALIRO_FRAMING_SOURCE);
	}
#endif
}

/* ---- argument parsing ---- */

/** Decimal 0..limit; false on anything else (sign, junk, overflow). */
static bool parse_u32(const char *s, uint32_t limit, uint32_t *out)
{
	uint32_t v = 0U;
	bool ok = (s[0] != '\0');

	for (size_t i = 0U; ok && (s[i] != '\0'); i++) {
		if ((s[i] < '0') || (s[i] > '9')) {
			ok = false;
		} else {
			const uint32_t d = (uint32_t)s[i] - (uint32_t)'0';

			/* d > limit first: (limit - d) must not wrap. */
			if ((d > limit) || (v > ((limit - d) / 10U))) {
				ok = false;
			} else {
				v = (v * 10U) + d;
			}
		}
	}
	if (ok) {
		*out = v;
	}
	return ok;
}

static bool all_digits(const char *s)
{
	bool ok = (s[0] != '\0');

	for (size_t i = 0U; ok && (s[i] != '\0'); i++) {
		ok = (s[i] >= '0') && (s[i] <= '9');
	}
	return ok;
}

/** Optional radio argument argv[pos]: an index 0..MIMC_RADIO_MAX-1 or a device
 *  name; radio 0 when absent. Prints the reason on failure.
 *  @return 0 (*radio, *index filled); -EINVAL an index out of range;
 *          -ENODEV no such radio */
static int radio_opt(const struct shell *sh, size_t argc, char **argv, size_t pos,
		     const struct device **radio, int *index)
{
	const char *arg = (argc > pos) ? argv[pos] : "0";
	uint32_t i = 0U;

	*radio = NULL;
	*index = 0;
	if (all_digits(arg)) {
		if (!parse_u32(arg, (uint32_t)MIMC_RADIO_MAX - 1U, &i)) {
			shell_error(sh, "Bad radio index %s (0..%d)", arg, MIMC_RADIO_MAX - 1);
			return -EINVAL;
		}
		*radio = mimc_radio_get((int)i);
		*index = (int)i;
	} else {
		for (int k = 0; k < MIMC_RADIO_MAX; k++) {
			const struct device *r = mimc_radio_get(k);

			if ((r != NULL) && (strcmp(r->name, arg) == 0)) {
				*radio = r;
				*index = k;
				break;
			}
		}
	}
	if (*radio == NULL) {
		shell_error(sh, "No radio %s", arg);
		return -ENODEV;
	}
	return 0;
}

/** The storage name rule (mimc_card_name_valid). Checked up front so a bad
 *  name fails before any radio work. Prints why on failure. */
static bool name_ok(const struct shell *sh, const char *name)
{
	const bool ok = mimc_card_name_valid(name);

	if (!ok) {
		shell_error(sh, "Bad name %s ([A-Za-z0-9_-], 1..%u chars, not \"keys\")", name,
			    (unsigned int)(NAME_SIZE - 1U));
	}
	return ok;
}

/** True (and a message) if @p name is the card being emulated. */
static bool is_emulated(const struct shell *sh, const char *name)
{
	const bool busy = emu.active && (strcmp(emu.name, name) == 0);

	if (busy) {
		shell_error(sh, "%s is being emulated; nfc stop first", name);
	}
	return busy;
}

/** Optional timeout argument argv[pos] in seconds (1..3600, default 10). */
static bool timeout_opt(const struct shell *sh, size_t argc, char **argv, size_t pos,
			uint32_t *secs)
{
	bool ok = true;

	*secs = TIMEOUT_DEFAULT_S;
	if (argc > pos) {
		ok = parse_u32(argv[pos], TIMEOUT_MAX_S, secs) && (*secs != 0U);
		if (!ok) {
			shell_error(sh, "Bad timeout %s", argv[pos]);
		}
	}
	return ok;
}

/* ---- session callbacks (worker: copy, signal, nothing else) ---- */

static enum mimc_step scan_cb(const struct mimc_detect_event *ev, void *ctx)
{
	struct scan_result *r = ctx;

	if (!r->have) {
		r->ev = *ev;
		r->have = true;
		k_sem_give(&r->done);
	}
	return MIMC_STEP_STOP;
}

/* ---- radios / info ---- */

static void features_text(uint32_t f, char *out, size_t size, const char *sep)
{
	out[0] = '\0';
	if ((f & MIMC_RADIO_F_LISTEN_SET_UID) != 0U) {
		append(out, size, sep);
		append(out, size, "SET_UID");
	}
	if ((f & MIMC_RADIO_F_LISTEN_HW_ANTICOLL) != 0U) {
		append(out, size, sep);
		append(out, size, "HW_ANTICOLL");
	}
}

static int cmd_radios(const struct shell *sh, size_t argc, char **argv)
{
	static char poll[TECHS_TEXT_SIZE];
	static char listen[TECHS_TEXT_SIZE];
	static char feat[32];
	int n = 0;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	shell_print(sh, "idx  name  ready  caps");
	for (int i = 0; i < MIMC_RADIO_MAX; i++) {
		const struct device *r = mimc_radio_get(i);
		struct mimc_radio_caps caps;

		if (r == NULL) {
			break;
		}
		n++;
		if (mimc_radio_caps(r, &caps) != 0) {
			shell_print(sh, "%d  %s  not-ready", i, r->name);
			continue;
		}
		techs_text(caps.poll, poll);
		techs_text(caps.listen, listen);
		features_text(caps.features, feat, sizeof(feat), "+");
		shell_print(sh, "%d  %s  ready  poll:%s  listen:%s%s", i, r->name, poll, listen,
			    feat);
	}
	(void)k_mutex_unlock(&app_lock);
	if (n == 0) {
		shell_error(sh, "No radios");
		return -ENODEV;
	}
	return 0;
}

/** The framing source after the Aliro row of `nfc info`; empty for the rest. */
static const char *info_note(uint8_t p)
{
	const char *note = "";

#if defined(CONFIG_MIMC_ALIRO)
	if (p == MIMC_PROTOCOL_ALIRO) {
		note = "  (" ALIRO_FRAMING_SOURCE ")";
	}
#else
	ARG_UNUSED(p);
#endif
	return note;
}

static int cmd_info(const struct shell *sh, size_t argc, char **argv)
{
	static char text[TECHS_TEXT_SIZE];
	struct mimc_radio_caps caps;
	int idx = 0;
	const struct device *r = NULL;
	int ret = radio_opt(sh, argc, argv, 1U, &r, &idx);

	if (ret != 0) {
		return ret;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = mimc_radio_caps(r, &caps);
	if (ret != 0) {
		shell_print(sh, "Radio %d: %s not-ready", idx, r->name);
	} else {
		shell_print(sh, "Radio %d: %s ready", idx, r->name);
		techs_text(caps.poll, text);
		shell_print(sh, "poll: %s", text);
		techs_text(caps.listen, text);
		shell_print(sh, "listen: %s", text);
		features_text(caps.features, text, sizeof(text), " ");
		shell_print(sh, "features:%s", (text[0] != '\0') ? text : " none");
		shell_print(sh, "max frame: %u", (unsigned int)caps.max_frame);
		for (uint8_t p = 0U; p < MIMC_PROTOCOL_COUNT; p++) {
			const char *name = mimc_protocol_name(p);

			if (name != NULL) {
				const bool poll = mimc_protocol_supported(r, p, MIMC_ROLE_POLL);
				const bool listen = mimc_protocol_supported(r, p, MIMC_ROLE_LISTEN);
				const bool writable = mimc_protocol_writable(p);

				shell_print(sh, "%s  read:%s  emulate:%s  write:%s%s", name,
					    poll ? "yes" : "no", listen ? "yes" : "no",
					    (poll && writable) ? "yes" : "no", info_note(p));
			}
		}
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- scan / read ---- */

/** Scan @p radio until a card or @p deadline. 0 with scan_res.ev filled;
 *  -ETIMEDOUT no card; else the start or session error (printed). */
static int scan_once(const struct shell *sh, const struct device *radio, k_timepoint_t deadline,
		     uint32_t secs)
{
	int ret;

	k_sem_reset(&scan_res.done);
	scan_res.have = false;
	ret = mimc_detect_start(radio, scan_cb, &scan_res);
	if (ret != 0) {
		print_fail(sh, "Scan", ret);
		return ret;
	}
	(void)k_sem_take(&scan_res.done, sys_timepoint_timeout(deadline));
	(void)mimc_detect_stop(radio); /* joins the worker: scan_res is stable */
	if (!scan_res.have) {
		shell_print(sh, "No card found (%u s)", (unsigned int)secs);
		return -ETIMEDOUT;
	}
	if (scan_res.ev.err < 0) {
		print_fail(sh, "Scan", scan_res.ev.err);
		return scan_res.ev.err;
	}
	return 0;
}

/** What the tech calls its identifier: the B card's PUPI, the F card's IDm,
 *  the UID of A and V. */
static const char *uid_label(enum mimc_tech tech)
{
	const char *label = "UID";

	if (tech == MIMC_TECH_B) {
		label = "PUPI";
	} else if (tech == MIMC_TECH_F) {
		label = "IDm";
	} else {
		/* A and V: UID */
	}
	return label;
}

/** "<pre><protocols> <UID label> <uid><post>": the scan line of a found card between @p pre and
 *  @p post ("" and "" for the scan line itself).
 */
static void print_found_text(const struct shell *sh, const char *pre, const uint8_t *protocols,
			     uint8_t n, const uint8_t *uid_bytes, size_t uid_len,
			     enum mimc_tech tech, const char *post)
{
	static char line[PROTOS_TEXT_SIZE];
	char uid[UID_TEXT_SIZE];

	mimc_shell_protocols_text(protocols, n, line, sizeof(line));
	uid_text(uid_bytes, uid_len, uid);
	shell_print(sh, "%s%s %s %s%s", pre, line, uid_label(tech), uid, post);
}

/** "<protocols> <UID label> <uid>" of a found card. */
static void print_found_line(const struct shell *sh, const uint8_t *protocols, uint8_t n,
			     const uint8_t *uid_bytes, size_t uid_len, enum mimc_tech tech)
{
	print_found_text(sh, "", protocols, n, uid_bytes, uid_len, tech, "");
}

/** "<protocols> <UID label> <uid>" of the scanned card (scan_res.ev). */
void mimc_shell_print_found(const struct shell *sh, const struct mimc_detect_event *ev)
{
	print_found_line(sh, ev->protocols, ev->n, ev->uid, ev->uid_len, ev->tech);
}

/** Forget the table of the last scan and the selection. */
static void sel_clear(void)
{
	(void)memset(&sel, 0, sizeof(sel));
}

/** "<pre>[<i>] <guess> <UID label> <uid>": card @p i of the table. */
static void sel_print(const struct shell *sh, const char *pre, size_t i)
{
	char head[24];
	const struct mimc_detect_card *c = &sel.cards[i];

	(void)snprintf(head, sizeof(head), "%s[%u] ", pre, (unsigned int)i);
	print_found_text(sh, head, &c->protocol, 1U, c->uid, c->uid_len, c->tech, "");
}

static int cmd_scan(const struct shell *sh, size_t argc, char **argv)
{
	size_t count = 0U;
	uint32_t secs = 0U;
	int idx = 0;
	const struct device *r = NULL;
	int ret = radio_opt(sh, argc, argv, 1U, &r, &idx);

	if (ret != 0) {
		return ret;
	}
	if (!timeout_opt(sh, argc, argv, 2U, &secs)) {
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	sel_clear(); /* a new scan replaces the table and drops the selection */
	ret = mimc_svc_list(r, K_SECONDS(secs), sel.cards, MIMC_DETECT_LIST_MAX, &count);
	if (ret == -ETIMEDOUT) {
		shell_print(sh, "No card found (%u s)", (unsigned int)secs);
	} else if (ret != 0) {
		print_fail(sh, "Scan", ret);
	} else {
		sel.radio = r;
		sel.n = (count < MIMC_DETECT_LIST_MAX) ? count : (size_t)MIMC_DETECT_LIST_MAX;
		for (size_t i = 0U; i < sel.n; i++) {
			sel_print(sh, "", i);
		}
		if (count > sel.n) {
			shell_print(sh, "(%u more not listed)", (unsigned int)(count - sel.n));
		}
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* `nfc select <index>`: choose a card of the last scan; `nfc read` then reads that card. */
static int cmd_select(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t i = 0U;
	int ret = 0;

	ARG_UNUSED(argc);
	if (!parse_u32(argv[1], UINT8_MAX, &i)) {
		shell_error(sh, "Bad index %s", argv[1]);
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	if (i >= sel.n) {
		shell_error(sh, "No card [%u]: run nfc scan first", (unsigned int)i);
		ret = -EINVAL;
	} else {
		sel.chosen = i;
		sel.has_chosen = true;
		sel_print(sh, "Selected ", i);
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* Zero @p n bytes with a volatile store so the wipe stays: the library's
 * mimc_wipe is private to mimc/src (an app includes only <mimc/...>). Used for the
 * admin request's new key; the keys of a card are wiped by mimc_keys_auth_wipe().
 */
static void wipe_bytes(void *p, size_t n)
{
	volatile uint8_t *v = p;

	for (size_t i = 0U; i < n; i++) {
		v[i] = 0U;
	}
}

/* The saved keys of the card being written or administered; the struct mimc_auth of that call
 * points into it and the writer or admin session copies them (wiped right after the start,
 * mimc_keys_auth_wipe). The keys module chooses them: mimc_keys_auth_for(),
 * mimc_keys_auth_for_write(). Write and admin run under app_lock; the read's keys live in the
 * service (mimc_svc_clone).
 */
static struct mimc_keys_auth_buf key_buf;

/** The lines `nfc read` prints before an error or the result: the scan line with every protocol,
 *  then, once the keys were found, how many saved keys the read was handed.
 */
static void print_clone_found(const struct shell *sh, const struct mimc_svc_card *card)
{
	if (card->n == 0U) {
		return;
	}
	print_found_line(sh, card->protocols, card->n, card->uid, card->uid_len, card->tech);
	if (card->stage < (uint8_t)MIMC_SVC_STAGE_READ) {
		return; /* the keys lookup failed: no read began */
	}
#if defined(CONFIG_MIMC_MF_CLASSIC)
	if (card->protocols[0] == MIMC_PROTOCOL_MF_CLASSIC) {
		const unsigned int nc = card->keys_tried;

		if (nc == 0U) {
#if defined(CONFIG_MIMC_KEYS_CLASSIC_FACTORY)
			shell_print(sh, "No saved Classic keys for this card: "
					"trying the factory default keys");
#else
			shell_print(sh,
				    "No saved Classic keys for this card: read type and UID only");
#endif
		} else {
			shell_print(sh, "Using %u saved Classic key%s", nc, (nc == 1U) ? "" : "s");
		}
	}
#endif
	if ((card->protocols[0] == MIMC_PROTOCOL_MF_DESFIRE) && (card->keys_tried != 0U)) {
		const unsigned int nd = card->keys_tried;

		shell_print(sh, "Using %u saved DESFire key%s", nd, (nd == 1U) ? "" : "s");
	}
}

/** The error line of a failed `nfc read`, by the step the service says failed. */
static void print_clone_fail(const struct shell *sh, int err, uint32_t secs,
			     const struct mimc_svc_card *card)
{
	uint32_t pr = 0U;
	uint32_t pt = 0U;

	if (card->n == 0U) {
		if (err == -ETIMEDOUT) {
			shell_print(sh, "No card found (%u s)", (unsigned int)secs);
		} else {
			print_fail(sh, "Scan", err);
		}
	} else if (card->stage == (uint8_t)MIMC_SVC_STAGE_KEYS) {
		if (err == -EBADMSG) {
			shell_error(sh, "Keys file bad line %u",
				    (unsigned int)mimc_keys_error_line());
		} else {
			print_fail(sh, "Keys", err);
		}
	} else if (card->stage == (uint8_t)MIMC_SVC_STAGE_SAVE) {
		print_save_fail(sh, err);
	} else if (card_pages(&work_dev, &pr, &pt)) {
		shell_error(sh, "Read failed: %d (%s), pages %u/%u", err, errno_name(err),
			    (unsigned int)pr, (unsigned int)pt);
	} else {
		print_fail(sh, "Read", err);
	}
}

/** The "Saved ..." line of the card now in work_dev. */
static void print_saved(const struct shell *sh, const char *name)
{
	char uid[UID_TEXT_SIZE];
	uint32_t pr = 0U;
	uint32_t pt = 0U;
	size_t uid_len = 0U;
	const uint8_t *u = mimc_card_uid(&work_dev, &uid_len);

	uid_text(u, (u != NULL) ? uid_len : 0U, uid);
	if (card_blocks(&work_dev, &pr, &pt)) {
		shell_print(sh, "Saved %s (%s, %u/%u blocks)", name, card_type(&work_dev),
			    (unsigned int)pr, (unsigned int)pt);
	} else if (card_pages(&work_dev, &pr, &pt)) {
		shell_print(sh, "Saved %s: %s UID %s pages %u/%u", name, card_type(&work_dev), uid,
			    (unsigned int)pr, (unsigned int)pt);
	} else if (card_vblocks(&work_dev, &pr, &pt)) {
		shell_print(sh, "Saved %s: %s UID %s blocks %u/%u%s", name, card_type(&work_dev),
			    uid, (unsigned int)pr, (unsigned int)pt, (pr < pt) ? " (partial)" : "");
	} else {
		shell_print(sh, "Saved %s: %s UID %s", name, card_type(&work_dev), uid);
	}
}

/* `nfc read` and `nfc clone` (the same handler): scan, read and save through the app service.
 * The lines that follow the scan (`Using N saved keys`, the scan line) are printed after the
 * call returns, from what the service found: a human at a terminal sees them when the read has
 * ended.
 */
static int cmd_read(const struct shell *sh, size_t argc, char **argv)
{
	struct mimc_svc_card card;
	uint32_t secs = 0U;
	int idx = 0;
	const struct device *r = NULL;
	int ret;

	if (!name_ok(sh, argv[1])) {
		return -EINVAL; /* before any radio work */
	}
	ret = radio_opt(sh, argc, argv, 2U, &r, &idx);
	if (ret != 0) {
		return ret;
	}
	if (!timeout_opt(sh, argc, argv, 3U, &secs)) {
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	if (is_emulated(sh, argv[1])) {
		ret = -EBUSY; /* the write-back on stop would overwrite the read */
	} else if (put.active) {
		shell_error(sh, "Paste of %s pending; finish it first", put.name);
		ret = -EBUSY; /* the paste parses into work_dev */
	} else {
		(void)memset(&card, 0, sizeof(card));
		if (sel.has_chosen && (sel.radio == r)) {
			ret = mimc_svc_clone_card(r, &sel.cards[sel.chosen], &work_dev, argv[1],
						  K_SECONDS(secs), &card);
		} else {
			ret = mimc_svc_clone(r, &work_dev, argv[1], K_SECONDS(secs), &card);
		}
		print_clone_found(sh, &card);
		if (ret != 0) {
			print_clone_fail(sh, ret, secs, &card);
		} else {
			print_saved(sh, argv[1]);
		}
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* `nfc verify`: load the stored card into ref_dev, read the card on the radio into work_dev
 * through the app service and compare them (strict). Loading the file is read-only, so a name
 * that is being emulated may be verified: the live emu_dev is never read.
 */
static int cmd_verify(const struct shell *sh, size_t argc, char **argv)
{
	char pre[NAME_SIZE + 24U]; /* "Verified <name>: different (" */
	struct mimc_svc_card card;
	uint32_t secs = 0U;
	int idx = 0;
	const struct device *r = NULL;
	bool eq = false;
	int ret;

	if (!name_ok(sh, argv[1])) {
		return -EINVAL; /* before any radio work */
	}
	ret = radio_opt(sh, argc, argv, 2U, &r, &idx);
	if (ret != 0) {
		return ret;
	}
	if (!timeout_opt(sh, argc, argv, 3U, &secs)) {
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	if (put.active) {
		shell_error(sh, "Paste of %s pending; finish it first", put.name);
		ret = -EBUSY; /* the paste parses into work_dev, the scratch */
	} else {
		ret = mimc_card_load(&ref_dev, argv[1]);
		if (ret != 0) {
			print_fail(sh, "Load", ret); /* the radio is untouched */
		}
	}
	if (ret == 0) {
		(void)memset(&card, 0, sizeof(card));
		ret = mimc_svc_verify(r, &ref_dev, &work_dev, K_SECONDS(secs), &card, &eq);
		if (ret != 0) {
			print_clone_found(sh, &card);
			print_clone_fail(sh, ret, secs, &card);
		} else if (eq) {
			shell_print(sh, "Verified %s: equal", argv[1]);
		} else {
			(void)snprintk(pre, sizeof(pre), "Verified %s: different (", argv[1]);
			print_found_text(sh, pre, card.protocols, card.n, card.uid, card.uid_len,
					 card.tech, ")");
		}
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- write ---- */

static enum mimc_step write_cb(const struct mimc_writer_event *ev, void *ctx)
{
	struct write_result *r = ctx;

	r->ev = *ev;
	r->have = true;
	k_sem_give(&r->done);
	return MIMC_STEP_STOP;
}

/** The file's message length (a Type 4 file), 0 for any other. */
static unsigned int file_ndef_len(void)
{
	unsigned int n = 0U;

#if defined(CONFIG_MIMC_TYPE4)
	if (mimc_card_protocol(&work_dev) == MIMC_PROTOCOL_TYPE4) {
		n = (unsigned int)mimc_card_data(&work_dev)->type4.ndef_len;
	}
#endif
	return n;
}

/** True for a Type 4 file in work_dev. */
static bool file_proto_is_t4(void)
{
	return mimc_card_protocol(&work_dev) == MIMC_PROTOCOL_TYPE4;
}

/** The valid bytes of a Type 4 file's message (0 for any other). */
static unsigned int file_ndef_read(void)
{
	unsigned int n = 0U;

#if defined(CONFIG_MIMC_TYPE4)
	if (file_proto_is_t4()) {
		n = (unsigned int)mimc_card_data(&work_dev)->type4.ndef_read;
	}
#endif
	return n;
}

/** "pages 5..57" or "no pages": the pages @p r says the card confirmed (a Type 4
 *  write: "512 of 900 NDEF bytes"). With the header cleared first the page count
 *  starts at page 5.
 */
static void written_text(const struct mimc_write_report *r, char *out, size_t size)
{
	const unsigned int from = (unsigned int)r->first + (r->header_cleared ? 1U : 0U);

	if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
		(void)snprintk(out, size, "%u of %u NDEF bytes", (unsigned int)r->done,
			       file_ndef_len());
	} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BLOCK) {
		(void)snprintk(out, size, "%u block%s", (unsigned int)r->done,
			       (r->done == 1U) ? "" : "s");
	} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
		(void)snprintk(out, size, "%u file%s", (unsigned int)r->done,
			       (r->done == 1U) ? "" : "s");
	} else if (r->done == 0U) {
		(void)snprintk(out, size, "no pages");
	} else {
		(void)snprintk(out, size, "pages %u..%u", from, from + (unsigned int)r->done - 1U);
	}
}

/** The card's UID as printed by `nfc scan`, from a report. */
static void report_uid_text(const struct mimc_write_report *r, char out[UID_TEXT_SIZE])
{
	uid_text(r->uid, MIN((size_t)r->uid_len, sizeof(r->uid)), out);
}

/** A refusal on the card, before anything was written (the card is unchanged). */
static void write_refused(const struct shell *sh, const struct mimc_write_report *r)
{
	char card[UID_TEXT_SIZE];
	char file[UID_TEXT_SIZE];
	size_t flen = 0U;
	const uint8_t *fu = mimc_card_uid(&work_dev, &flen);

	report_uid_text(r, card);
	uid_text(fu, (fu != NULL) ? flen : 0U, file);
	switch (r->reason) {
	case MIMC_WRITE_R_UID_MISMATCH:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BLOCK) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "card UID %s is not the file's UID %s (Classic: the same "
				       "card only)", card, file);
		} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "card UID %s is not the file's UID %s (DESFire: the same "
				       "card only)", card, file);
		} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "card UID %s is not the file's UID %s, and the "
				       "card's NDEF is not empty%s", card, file,
				       ((r->uid_len == 4U) && (r->uid[0] == 0x08U)) ?
					       " (the card has a random UID: only an empty "
					       "card can be written)" : "");
		} else {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "card UID %s is not the file's UID %s, and the "
				       "card is not blank (page %u holds data)",
				       card, file, (unsigned int)r->detail);
		}
		break;
	case MIMC_WRITE_R_READ_ONLY:
		(void)snprintk(write_msg, sizeof(write_msg), "the card's NDEF file is read-only");
		break;
	case MIMC_WRITE_R_TOO_LARGE:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the file does not fit the card");
			break;
		}
		/* detail is the card's NDEF file size, the 2 length bytes included */
		(void)snprintk(write_msg, sizeof(write_msg),
			       "NDEF %u B does not fit the card (max %u B)", file_ndef_len(),
			       (r->detail > 2U) ? ((unsigned int)r->detail - 2U) : 0U);
		break;
	case MIMC_WRITE_R_NOT_FORMATTED:
		(void)snprintk(write_msg, sizeof(write_msg),
			       "the card has no NDEF application");
		break;
	case MIMC_WRITE_R_TYPE_MISMATCH:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card is not a Type 4 Tag");
			break;
		}
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card's file is not the same type, size, communication "
				       "mode or access rights");
			break;
		}
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
		(void)snprintk(write_msg, sizeof(write_msg), "the card is %s, the file is %s",
			       mf_ultralight_type_name(r->card_type), card_type(&work_dev));
#else
		(void)snprintk(write_msg, sizeof(write_msg), "the card type is not the file's");
#endif
		break;
	case MIMC_WRITE_R_LOCKED:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card's access rights do not allow writing file %u",
				       (unsigned int)r->detail);
		} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card's NDEF file is locked");
		} else if (r->detail == 2U) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card has lock bits set (page 2)");
		} else {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card has lock bits set (dynamic lock "
				       "page %u)",
				       (unsigned int)r->detail);
		}
		break;
	case MIMC_WRITE_R_PASSWORD_NEEDED:
		if (r->detail == 0U) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card is password protected; ");
		} else {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card is password protected from page "
				       "%u; ",
				       (unsigned int)r->detail);
		}
		(void)strncat(write_msg, "add its password: nfc keys add ulpwd <8 hex> <uid hex>",
			      sizeof(write_msg) - strlen(write_msg) - 1U);
		break;
	case MIMC_WRITE_R_PASSWORD_REJECTED:
		(void)snprintk(write_msg, sizeof(write_msg),
			       "the card rejected the saved password (one "
			       "attempt used)");
		break;
	case MIMC_WRITE_R_NO_KEY:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "no saved DESFire key opens a file of this application; "
				       "add one: nfc keys add desfire <32 hex> app=<6 hex> key=<n> "
				       "type=aes");
		} else {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "no saved Classic key opens a sector of this card; add one: "
				       "nfc keys add classic <12 hex> <uid hex>");
		}
		break;
	case MIMC_WRITE_R_KEY_REJECTED:
		(void)snprintk(write_msg, sizeof(write_msg),
			       "the card refused the saved key (one attempt used)");
		break;
	case MIMC_WRITE_R_INTEGRITY:
		(void)snprintk(write_msg, sizeof(write_msg),
			       "a secure-messaging MAC did not verify");
		break;
	case MIMC_WRITE_R_COMMIT:
		(void)snprintk(write_msg, sizeof(write_msg),
			       "the card did not commit the transaction (status %u)",
			       (unsigned int)r->detail);
		if (r->cleanup_incomplete) {
			(void)strncat(write_msg, "; the transaction may still be pending",
				      sizeof(write_msg) - strlen(write_msg) - 1U);
		}
		break;
	case MIMC_WRITE_R_UNSUPPORTED:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the card's file already holds records, or a ring file is "
				       "not supported");
		} else {
			(void)snprintk(write_msg, sizeof(write_msg),
				       "the radio cannot run Classic commands at this level");
		}
		break;
	default:
		(void)snprintk(write_msg, sizeof(write_msg), "reason %u", (unsigned int)r->reason);
		break;
	}
	shell_error(sh, "Write refused: %s", write_msg);
}

/** The write got part way: what the card holds and how to go on. */
static void write_part_way(const struct shell *sh, const char *name, int err,
			   const struct mimc_write_report *r)
{
	char pages[40];
	size_t n;

	written_text(r, pages, sizeof(pages));
	if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BLOCK) {
		n = (size_t)snprintk(write_msg, sizeof(write_msg), "%d (%s)", err, errno_name(err));
		if (r->reason == (uint8_t)MIMC_WRITE_R_LOCKED) {
			/* a block was NAKed: its access bits forbid it, a rerun cannot help */
			n += (size_t)snprintk(&write_msg[n], sizeof(write_msg) - n,
					      " at block %d: %s written", (int)r->at, pages);
		} else {
			n += (size_t)snprintk(&write_msg[n], sizeof(write_msg) - n, ": %s written",
					      pages);
			if (r->at >= 0) {
				n += (size_t)snprintk(&write_msg[n], sizeof(write_msg) - n,
						      ", block %d not confirmed (may be torn)",
						      (int)r->at);
			}
			(void)snprintk(&write_msg[n], sizeof(write_msg) - n,
				       "; run nfc write %s again", name);
		}
	} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
		n = (size_t)snprintk(write_msg, sizeof(write_msg), "%d (%s): %s written", err,
				     errno_name(err), pages);
		if (r->header_cleared) {
			(void)snprintk(&write_msg[n], sizeof(write_msg) - n,
				       (r->done < file_ndef_len()) ?
					       ", NDEF length still 0 (the card reads as empty)" :
					       ", the final NDEF length is not confirmed (the card "
					       "may read as empty)");
			n = strlen(write_msg);
		}
		(void)snprintk(&write_msg[n], sizeof(write_msg) - n, "; run nfc write %s again",
			       name);
	} else if (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) {
		n = (size_t)snprintk(write_msg, sizeof(write_msg), "%d (%s): %s written", err,
				     errno_name(err), pages);
		if (r->at >= 0) {
			n += (size_t)snprintk(&write_msg[n], sizeof(write_msg) - n,
					      ", file %d not confirmed (may be torn)", (int)r->at);
		}
		(void)snprintk(&write_msg[n], sizeof(write_msg) - n, "; run nfc write %s again",
			       name);
		if (r->cleanup_incomplete) {
			n = strlen(write_msg);
			(void)snprintk(&write_msg[n], sizeof(write_msg) - n,
				       " (a transaction or a file created by this run may remain on the card)");
		}
	} else if (r->reason == (uint8_t)MIMC_WRITE_R_LOCKED) {
		/* a page was NAKed: the card is locked from there on, a rerun cannot help */
		n = (size_t)snprintk(write_msg, sizeof(write_msg),
				     "%d (%s) at page %d: %s written", err, errno_name(err),
				     (int)r->at, pages);
		if (r->header_cleared) {
			(void)snprintk(&write_msg[n], sizeof(write_msg) - n,
				       ", page 4 cleared (the card reads as empty NDEF)");
		}
	} else {
		n = (size_t)snprintk(write_msg, sizeof(write_msg), "%d (%s): %s written", err,
				     errno_name(err), pages);
		if (r->at >= 0) {
			n += (size_t)snprintk(&write_msg[n], sizeof(write_msg) - n,
					      ", page %d not confirmed (may "
					      "be torn)",
					      (int)r->at);
		}
		if (r->header_cleared) {
			n += (size_t)snprintk(&write_msg[n], sizeof(write_msg) - n,
					      ", page 4 cleared");
		}
		(void)snprintk(&write_msg[n], sizeof(write_msg) - n, "; run nfc write %s again",
			       name);
	}
	shell_error(sh, "Write failed part way: %s", write_msg);
}

/** Print the outcome of a finished session; @return its errno (0 on success). */
static int write_report(const struct shell *sh, const char *name, uint32_t secs)
{
	const struct mimc_writer_event *ev = &write_res.ev;
	const struct mimc_write_report *r = &ev->report;
	char uid[UID_TEXT_SIZE];
	char pages[40];
	int err = ev->err;

	report_uid_text(r, uid);
	if (!write_res.have) {
		shell_print(sh, "No card found (%u s)", (unsigned int)secs);
		return -ETIMEDOUT;
	}
	if ((ev->type == MIMC_WRITER_EV_WRITE_SUCCESS) &&
	    (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE)) {
		shell_print(sh, "Wrote %s to %s UID %s: NDEF %u B, verified", name,
			    card_type(&work_dev), uid, (unsigned int)r->done);
		return 0;
	}
	if ((ev->type == MIMC_WRITER_EV_WRITE_SUCCESS) &&
	    (r->unit == (uint8_t)MIMC_WRITE_UNIT_BLOCK)) {
		shell_print(sh, "Wrote %s to %s UID %s: %u blocks written, verified", name,
			    card_type(&work_dev), uid, (unsigned int)r->done);
		if (r->skipped != 0U) {
			shell_print(sh,
				    "Skipped blocks: %u (no write access with the saved keys, or "
				    "unknown in the file)", (unsigned int)r->skipped);
		}
		return 0;
	}
	if ((ev->type == MIMC_WRITER_EV_WRITE_SUCCESS) &&
	    (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE)) {
		shell_print(sh, "Wrote %s to %s UID %s: %u files written, verified", name,
			    card_type(&work_dev), uid, (unsigned int)r->done);
		return 0;
	}
	if (ev->type == MIMC_WRITER_EV_WRITE_SUCCESS) {
		shell_print(sh, "Wrote %s to %s UID %s: pages %u..%u, verified", name,
			    card_type(&work_dev), uid, (unsigned int)r->first,
			    (unsigned int)r->last);
		return 0;
	}
	if (ev->type == MIMC_WRITER_EV_ABORTED) {
		written_text(r, pages, sizeof(pages));
		err = -ECANCELED;
		if ((r->uid_len == 0U) && (r->done == 0U)) {
			shell_print(sh, "No card found (%u s)", (unsigned int)secs);
			return -ETIMEDOUT;
		}
		shell_error(sh, "Write aborted: %s written", pages);
		return err;
	}
	switch (r->reason) {
	case MIMC_WRITE_R_UID_MISMATCH:
	case MIMC_WRITE_R_TYPE_MISMATCH:
	case MIMC_WRITE_R_PASSWORD_NEEDED:
	case MIMC_WRITE_R_PASSWORD_REJECTED:
	case MIMC_WRITE_R_READ_ONLY:
	case MIMC_WRITE_R_TOO_LARGE:
	case MIMC_WRITE_R_NOT_FORMATTED:
	case MIMC_WRITE_R_NO_KEY:
	case MIMC_WRITE_R_KEY_REJECTED:
	case MIMC_WRITE_R_INTEGRITY:
	case MIMC_WRITE_R_COMMIT:
	case MIMC_WRITE_R_UNSUPPORTED:
		write_refused(sh, r);
		break;
	case MIMC_WRITE_R_LOCKED:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
			/* nothing sent yet: a refusal; else the card holds part of it */
			if (!r->header_cleared && (r->done == 0U)) {
				write_refused(sh, r);
			} else {
				write_part_way(sh, name, err, r);
			}
		} else if (r->at < 0) {
			write_refused(sh, r);
		} else {
			write_part_way(sh, name, err, r);
		}
		break;
	case MIMC_WRITE_R_ANOTHER_CARD:
		written_text(r, pages, sizeof(pages));
		(void)snprintk(write_msg, sizeof(write_msg),
			       "another card entered the field (%d %s): %s "
			       "written to the first card",
			       err, errno_name(err), pages);
		shell_error(sh, "Write failed: %s", write_msg);
		break;
	case MIMC_WRITE_R_VERIFY:
		if (r->unit == (uint8_t)MIMC_WRITE_UNIT_BYTE) {
			if (r->at >= 0) {
				(void)snprintk(write_msg, sizeof(write_msg),
					       "read-back differs at byte %d (%d %s)", (int)r->at,
					       err, errno_name(err));
			} else {
				(void)snprintk(write_msg, sizeof(write_msg),
					       "read-back of the NDEF length differs (%d %s)", err,
					       errno_name(err));
			}
		} else {
			const char *unit = (r->unit == (uint8_t)MIMC_WRITE_UNIT_BLOCK) ? "block" :
					   (r->unit == (uint8_t)MIMC_WRITE_UNIT_FILE) ? "file" : "page";

			(void)snprintk(write_msg, sizeof(write_msg),
				       "read-back differs at %s %d (%d %s)", unit, (int)r->at, err,
				       errno_name(err));
		}
		shell_error(sh, "Write failed: %s", write_msg);
		break;
	case MIMC_WRITE_R_CARD_LOST:
		if ((r->uid_len == 0U) && (r->done == 0U)) {
			shell_print(sh, "No card found (%u s)", (unsigned int)secs);
			err = -ETIMEDOUT;
		} else {
			write_part_way(sh, name, err, r);
		}
		break;
	default:
		write_part_way(sh, name, err, r);
		break;
	}
	return err;
}

/** mimc_writer_check / mimc_writer_start refused the file: say why. */
static void write_not_possible(const struct shell *sh, const char *name, int err)
{
	uint32_t pr = 0U;
	uint32_t pt = 0U;
	const bool is_t4 = file_proto_is_t4();
	const bool is_df = mimc_card_protocol(&work_dev) == MIMC_PROTOCOL_MF_DESFIRE;

	if ((err == -ENODATA) && is_t4) {
		shell_error(sh, "Cannot write %s: the file is a partial read (NDEF %u/%u B)", name,
			    file_ndef_read(), file_ndef_len());
	} else if ((err == -ENODATA) && is_df) {
		shell_error(sh,
			    "Cannot write %s: the file is a partial read (a DESFire file was "
			    "not read whole)",
			    name);
	} else if ((err == -EACCES) && is_df) {
		shell_error(sh,
			    "Cannot write %s: no saved DESFire key opens a file of this "
			    "application, or the application needs more than one key",
			    name);
	} else if ((err == -EFBIG) && is_df) {
		shell_error(sh,
			    "Cannot write %s: a backup file is larger than one DESFire write",
			    name);
	} else if (err == -ENODATA) {
		if (!card_pages(&work_dev, &pr, &pt)) {
			pr = 0U;
			pt = 0U;
		}
		shell_error(sh, "Cannot write %s: the file is a partial read (pages %u/%u)", name,
			    (unsigned int)pr, (unsigned int)pt);
	} else if (err == -ENOTSUP) {
		shell_error(sh, "Write not supported for %s", card_type(&work_dev));
	} else {
		print_fail(sh, "Write", err);
	}
}

/** Scan, look up the target's password, write @p name onto the card, say how it
 *  went. work_dev holds the file.
 */
static int write_card(const struct shell *sh, const char *name, const struct device *radio,
		      k_timepoint_t deadline, uint32_t secs)
{
	struct mimc_auth auth = {0};
	bool same = false;
	int ret = scan_once(sh, radio, deadline, secs);

	if (ret != 0) {
		return ret;
	}
	mimc_shell_print_found(sh, &scan_res.ev);
	const uint8_t file_proto = mimc_card_protocol(&work_dev);

	for (size_t i = 0U; i < scan_res.ev.n; i++) {
		if (scan_res.ev.protocols[i] == file_proto) {
			same = true;
		}
	}
	if (!same) {
		shell_error(sh, "Write refused: the card is %s, the file is %s",
			    mimc_protocol_name(scan_res.ev.protocols[0]),
			    mimc_protocol_name(mimc_card_protocol(&work_dev)));
		return -ENODEV;
	}
	/* The password or keys of the card in the field, by its own UID: a key saved for the
	 * file's UID is not the card's. Nothing is passed when none is saved. A DESFire file is
	 * looked up only when the card's first protocol is DESFire; otherwise no protocol is
	 * passed and no key is looked up (cannot occur with today's scanner, which lists DESFire
	 * first, so a DESFire file is only written to a card that does).
	 */
	const uint8_t key_proto = ((file_proto == MIMC_PROTOCOL_MF_DESFIRE) &&
				   (scan_res.ev.protocols[0] != MIMC_PROTOCOL_MF_DESFIRE))
					  ? MIMC_PROTOCOL_INVALID
					  : file_proto;

	const bool ul_aes = (work_dev.data.mf_ultralight.type == (uint8_t)MF_UL_TYPE_UL_AES);

	ret = mimc_keys_auth_for_write(scan_res.ev.uid, scan_res.ev.uid_len, key_proto, ul_aes,
				      &key_buf, &auth);
	if (ret == -EBADMSG) {
		shell_error(sh, "Keys file bad line %u", (unsigned int)mimc_keys_error_line());
		return ret;
	}
	if (ret != 0) {
		print_fail(sh, "Keys", ret);
		return ret;
	}
	if (auth.classic_key_count > 0U) {
		const unsigned int nc = auth.classic_key_count;

		shell_print(sh, "Using %u saved Classic key%s", nc, (nc == 1U) ? "" : "s");
	}
	if (auth.desfire_key_count != 0U) {
		const unsigned int nd = auth.desfire_key_count;

		shell_print(sh, "Using %u saved DESFire key%s", nd, (nd == 1U) ? "" : "s");
	}
	k_sem_reset(&write_res.done);
	write_res.have = false;
	(void)memset(&write_res.ev, 0, sizeof(write_res.ev));
	ret = mimc_writer_start(radio, &work_dev, &auth, 0U, WRITE_MAX_RESETS, write_cb,
			       &write_res);
	mimc_keys_auth_wipe(&key_buf); /* copied by the writer */
	if (ret != 0) {
		write_not_possible(sh, name, ret);
		return ret;
	}
	(void)k_sem_take(&write_res.done, sys_timepoint_timeout(deadline));
	(void)mimc_writer_stop(radio); /* joins the worker: write_res is stable */
	return write_report(sh, name, secs);
}

static int cmd_write(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t secs = 0U;
	int idx = 0;
	k_timepoint_t deadline;
	const struct device *r = NULL;
	int ret;

	if (!name_ok(sh, argv[1])) {
		return -EINVAL; /* before any radio work */
	}
	ret = radio_opt(sh, argc, argv, 2U, &r, &idx);
	if (ret != 0) {
		return ret;
	}
	if (!timeout_opt(sh, argc, argv, 3U, &secs)) {
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	deadline = sys_timepoint_calc(K_SECONDS(secs));
	if (is_emulated(sh, argv[1])) {
		ret = -EBUSY; /* its save-back on stop would overwrite the file */
	} else if (put.active) {
		shell_error(sh, "Paste of %s pending; finish it first", put.name);
		ret = -EBUSY; /* the paste parses into work_dev */
	} else {
		ret = mimc_card_load(&work_dev, argv[1]);
		if (ret != 0) {
			print_fail(sh, "Write", ret);
		}
	}
	if (ret == 0) {
		ret = mimc_writer_check(&work_dev);
		if (ret != 0) {
			write_not_possible(sh, argv[1], ret);
		}
	}
	if (ret == 0) {
		ret = write_card(sh, argv[1], r, deadline, secs);
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- destructive DESFire management ---- */

#if defined(CONFIG_MIMC_MF_DESFIRE)

#define ADMIN_MAX_RESETS 3U
#define ADMIN_TOKEN      "nfc admin yes <UID> <operation> <name> ..."

static int admin_hex(const char *s, uint8_t *out, size_t cap, size_t *n)
{
	const size_t len = strlen(s);

	if (((len % 2U) != 0U) || (len == 0U) || ((len / 2U) > cap)) {
		return -EINVAL;
	}
	for (size_t i = 0U; i < len; i += 2U) {
		uint8_t v = 0U;

		for (size_t k = 0U; k < 2U; k++) {
			const char c = s[i + k];

			v <<= 4U;
			if ((c >= '0') && (c <= '9')) {
				v |= (uint8_t)(c - '0');
			} else if ((c >= 'A') && (c <= 'F')) {
				v |= (uint8_t)(c - 'A' + 10);
			} else if ((c >= 'a') && (c <= 'f')) {
				v |= (uint8_t)(c - 'a' + 10);
			} else {
				return -EINVAL;
			}
		}
		out[i / 2U] = v;
	}
	*n = len / 2U;
	return 0;
}

static int admin_op_of(const char *s)
{
	if (strcmp(s, "change-key") == 0) {
		return (int)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY;
	}
	if (strcmp(s, "delete-file") == 0) {
		return (int)MIMC_DESFIRE_ADMIN_OP_DELETE_FILE;
	}
	if (strcmp(s, "delete-app") == 0) {
		return (int)MIMC_DESFIRE_ADMIN_OP_DELETE_APP;
	}
	if (strcmp(s, "format") == 0) {
		return (int)MIMC_DESFIRE_ADMIN_OP_FORMAT;
	}
	return -1;
}

static const char *admin_key_type_name(uint8_t type)
{
	switch (type) {
	case MIMC_DESFIRE_KEY_TYPE_AES:
		return "AES-128";
	case MIMC_DESFIRE_KEY_TYPE_2K3DES:
		return "2K3DES";
	case MIMC_DESFIRE_KEY_TYPE_3K3DES:
		return "3K3DES";
	default:
		return "?";
	}
}

static int admin_key_type_of(const char *s)
{
	if (strcmp(s, "aes") == 0) {
		return (int)MIMC_DESFIRE_KEY_TYPE_AES;
	}
	if (strcmp(s, "2k3des") == 0) {
		return (int)MIMC_DESFIRE_KEY_TYPE_2K3DES;
	}
	if (strcmp(s, "3k3des") == 0) {
		return (int)MIMC_DESFIRE_KEY_TYPE_3K3DES;
	}
	return -1;
}

static void admin_aid_text(const uint8_t aid[MF_DESFIRE_APP_ID_SIZE], char out[8])
{
	(void)snprintk(out, 8U, "%02X%02X%02X", aid[0], aid[1], aid[2]);
}

/** Why a management request was refused before any destructive command. */
static void admin_refused(const struct shell *sh, const char *name,
			  const struct mimc_desfire_admin_request *req, int err)
{
	char aid[8];

	admin_aid_text(req->aid, aid);
	switch (err) {
	case -EPERM:
		shell_error(sh, "Admin refused: confirmation %s, operation and UID must match",
			    ADMIN_TOKEN);
		break;
	case -ENODATA:
		shell_error(sh, "Admin refused: %s is a partial DESFire read", name);
		break;
	case -ENOENT:
		shell_error(sh, "Admin refused: %s holds no application %s or file %u", name, aid,
			    (unsigned int)req->file_id);
		break;
	case -ENODEV:
		shell_error(sh, "Admin refused: the typed UID is not the UID of %s", name);
		break;
	case -EACCES:
		shell_error(sh,
			    "Admin refused: no saved DESFire key for application %s key %u "
			    "(nfc keys add desfire ... app=%s key=%u type=...)",
			    aid, (unsigned int)req->key_no, aid, (unsigned int)req->key_no);
		break;
	case -ENOTSUP:
		shell_error(sh,
			    "Admin refused: the new key type does not fit application %s, or "
			    "this card/operation is not supported",
			    aid);
		break;
	default:
		print_fail(sh, "Admin", err);
		break;
	}
}

/** What the session reported: exactly what changed, and no undo claim. */
static void admin_report(const struct shell *sh, const char *name, uint32_t secs)
{
	const struct mimc_desfire_admin_event *ev = &admin_res.ev;
	const struct mimc_desfire_admin_report *r = &ev->report;
	char uid[UID_TEXT_SIZE];
	char aid[8];

	uid_text(r->uid, MIN((size_t)r->uid_len, sizeof(r->uid)), uid);
	admin_aid_text(r->aid, aid);
	if (!admin_res.have) {
		shell_print(sh, "No card found (%u s)", (unsigned int)secs);
		return;
	}
	if (ev->type == MIMC_DESFIRE_ADMIN_EV_SUCCESS) {
		switch (r->op) {
		case MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY:
			if (r->aid[0] | r->aid[1] | r->aid[2]) {
				shell_print(sh,
					    "Changed key %u of application %s to %s version %u "
					    "on UID %s",
					    (unsigned int)r->key_no, aid,
					    admin_key_type_name(r->new_key_type),
					    (unsigned int)r->new_key_version, uid);
			} else {
				shell_print(sh, "Changed PICC key %u to %s version %u on UID %s",
					    (unsigned int)r->key_no,
					    admin_key_type_name(r->new_key_type),
					    (unsigned int)r->new_key_version, uid);
			}
			break;
		case MIMC_DESFIRE_ADMIN_OP_DELETE_FILE:
			shell_print(sh, "Deleted file %u of application %s on UID %s",
				    (unsigned int)r->file_id, aid, uid);
			break;
		case MIMC_DESFIRE_ADMIN_OP_DELETE_APP:
			shell_print(sh, "Deleted application %s on UID %s", aid, uid);
			break;
		case MIMC_DESFIRE_ADMIN_OP_FORMAT:
			shell_print(sh,
				    "Formatted the card UID %s: all applications and files "
				    "deleted",
				    uid);
			break;
		default:
			shell_print(sh, "Admin operation done on UID %s", uid);
			break;
		}
		return;
	}
	if (ev->type == MIMC_DESFIRE_ADMIN_EV_ABORTED) {
		if (r->sent) {
			shell_error(sh,
				    "Admin aborted after the command was sent: the card state "
				    "is unknown%s",
				    (r->uid_len == 0U) ? "" : " (card seen)");
		} else {
			shell_print(sh, "Admin aborted before any destructive command");
		}
		return;
	}
	switch (r->reason) {
	case MIMC_DESFIRE_ADMIN_R_CARD_LOST:
		if (r->sent) {
			shell_error(sh,
				    "Admin failed: the command was sent but the card did not "
				    "answer; its state is unknown");
		} else {
			shell_print(sh, "No card found (%u s)", (unsigned int)secs);
		}
		break;
	case MIMC_DESFIRE_ADMIN_R_UID_MISMATCH:
		shell_error(sh, "Admin refused: another card entered the field (not UID %s)", uid);
		break;
	case MIMC_DESFIRE_ADMIN_R_SOURCE_MISMATCH:
		shell_error(sh,
			    "Admin refused: %s and the card in the field differ (application, "
			    "file, key settings or key version)",
			    name);
		break;
	case MIMC_DESFIRE_ADMIN_R_PARTIAL:
		shell_error(sh, "Admin refused: %s is a partial DESFire read", name);
		break;
	case MIMC_DESFIRE_ADMIN_R_NO_KEY:
		shell_error(sh, "Admin failed: no stored key for the operation");
		break;
	case MIMC_DESFIRE_ADMIN_R_KEY_REJECTED:
		shell_error(sh, "Admin failed: the card refused the stored key");
		break;
	case MIMC_DESFIRE_ADMIN_R_INTEGRITY:
		if (r->sent) {
			shell_error(sh,
				    "Admin failed: a secure-messaging check did not verify "
				    "after the command was sent; the card state is unknown");
		} else {
			shell_error(sh,
				    "Admin failed: a secure-messaging check did not verify");
		}
		break;
	case MIMC_DESFIRE_ADMIN_R_UNSUPPORTED:
		shell_error(sh, "Admin failed: the card or key type is not supported");
		break;
	default:
		shell_error(sh, "Admin failed: %d (%s), reason %u", ev->err, errno_name(ev->err),
			    (unsigned int)r->reason);
		break;
	}
}

static enum mimc_step admin_cb(const struct mimc_desfire_admin_event *ev, void *ctx)
{
	struct admin_result *r = ctx;

	r->ev = *ev;
	r->have = true;
	k_sem_give(&r->done);
	return MIMC_STEP_STOP;
}

/** `nfc admin`: no operation starts without the typed `yes <UID> <operation>`. */
static int cmd_admin(const struct shell *sh, size_t argc, char **argv)
{
	struct mimc_desfire_admin_request req = {0};
	struct mimc_desfire_admin_confirm confirm = {0};
	struct mimc_auth auth = {0};
	const struct device *r = NULL;
	k_timepoint_t deadline;
	size_t uid_len = 0U;
	size_t key_len = 0U;
	size_t n = 0U;
	size_t need = 0U;
	uint32_t secs = TIMEOUT_DEFAULT_S;
	uint32_t u32 = 0U;
	bool printed = false;
	int idx = 0;
	int op;
	int ret;

	if ((argc < 4U) || (strcmp(argv[1], "yes") != 0)) {
		shell_error(sh, "Confirmation required: %s (a destructive DESFire operation)",
			    ADMIN_TOKEN);
		return -EPERM;
	}
	ret = admin_hex(argv[2], confirm.uid, sizeof(confirm.uid), &uid_len);
	if ((ret != 0) || ((uid_len != 4U) && (uid_len != 7U) && (uid_len != 10U))) {
		shell_error(sh, "Bad UID %s: 8, 14 or 20 hex digits", argv[2]);
		return -EINVAL;
	}
	confirm.uid_len = (uint8_t)uid_len;
	op = admin_op_of(argv[3]);
	if (op < 0) {
		shell_error(sh, "Bad operation %s: change-key, delete-file, delete-app or format",
			    argv[3]);
		return -EINVAL;
	}
	confirm.op = (uint8_t)op;
	confirm.accepted = true;
	req.op = (uint8_t)op;

	if (op == (int)MIMC_DESFIRE_ADMIN_OP_CHANGE_KEY) {
		bool picc;
		bool app;

		if (argc < 6U) {
			shell_error(sh, "Usage: nfc admin yes <UID> change-key <name> "
				    "<picc|app> ...");
			return -EINVAL;
		}
		picc = (strcmp(argv[5], "picc") == 0);
		app = (strcmp(argv[5], "app") == 0);
		if (!picc && !app) {
			shell_error(sh, "Bad level %s: picc or app", argv[5]);
			return -EINVAL;
		}
		need = picc ? 10U : 11U;
		if ((argc != need) && (argc != (need + 1U))) {
			shell_error(sh,
				    "Usage: nfc admin yes <UID> change-key <name> "
				    "%s <key-no> <aes|2k3des|3k3des> <hex> <version> [radio]",
				    picc ? "picc" : "app <aid>");
			return -EINVAL;
		}
		if (app) {
			ret = admin_hex(argv[6], req.aid, sizeof(req.aid), &n);
			if ((ret != 0) || (n != MF_DESFIRE_APP_ID_SIZE)) {
				shell_error(sh, "Bad aid %s: 6 hex digits", argv[6]);
				return -EINVAL;
			}
		}
		if (!parse_u32(argv[picc ? 6U : 7U], MF_DESFIRE_MAX_KEYS - 1U, &u32)) {
			shell_error(sh, "Bad key number %s (0..13)", argv[picc ? 6U : 7U]);
			return -EINVAL;
		}
		req.key_no = (uint8_t)u32;
		op = admin_key_type_of(argv[picc ? 7U : 8U]);
		if (op < 0) {
			shell_error(sh, "Bad key type %s", argv[picc ? 7U : 8U]);
			return -EINVAL;
		}
		req.new_key_type = (uint8_t)op;
		ret = admin_hex(argv[picc ? 8U : 9U], req.new_key, sizeof(req.new_key), &key_len);
		if ((ret != 0) ||
		    (key_len != ((req.new_key_type == MIMC_DESFIRE_KEY_TYPE_3K3DES) ? 24U : 16U))) {
			shell_error(sh, "Bad key: 32 hex digits (48 for 3K3DES)");
			return -EINVAL;
		}
		req.new_key_len = (uint8_t)key_len;
		if (!parse_u32(argv[picc ? 9U : 10U], 255U, &u32)) {
			shell_error(sh, "Bad key version %s", argv[picc ? 9U : 10U]);
			return -EINVAL;
		}
		req.new_key_version = (uint8_t)u32;
	} else if (op == (int)MIMC_DESFIRE_ADMIN_OP_DELETE_FILE) {
		need = 7U;
		if ((argc != need) && (argc != (need + 1U))) {
			shell_error(sh, "Usage: nfc admin yes <UID> delete-file <name> <aid> "
				    "<file> [radio]");
			return -EINVAL;
		}
		ret = admin_hex(argv[5], req.aid, sizeof(req.aid), &n);
		if ((ret != 0) || (n != MF_DESFIRE_APP_ID_SIZE)) {
			shell_error(sh, "Bad aid %s: 6 hex digits", argv[5]);
			return -EINVAL;
		}
		if (!parse_u32(argv[6], 255U, &u32)) {
			shell_error(sh, "Bad file %s", argv[6]);
			return -EINVAL;
		}
		req.file_id = (uint8_t)u32;
	} else if (op == (int)MIMC_DESFIRE_ADMIN_OP_DELETE_APP) {
		need = 6U;
		if ((argc != need) && (argc != (need + 1U))) {
			shell_error(sh, "Usage: nfc admin yes <UID> delete-app <name> <aid> "
				    "[radio]");
			return -EINVAL;
		}
		ret = admin_hex(argv[5], req.aid, sizeof(req.aid), &n);
		if ((ret != 0) || (n != MF_DESFIRE_APP_ID_SIZE)) {
			shell_error(sh, "Bad aid %s: 6 hex digits", argv[5]);
			return -EINVAL;
		}
	} else {
		need = 5U;
		if ((argc != need) && (argc != (need + 1U))) {
			shell_error(sh, "Usage: nfc admin yes <UID> format <name> [radio]");
			return -EINVAL;
		}
	}

	/* The typed line names the target: the confirmation binds it. */
	(void)memcpy(confirm.aid, req.aid, sizeof(confirm.aid));
	confirm.file_id = req.file_id;
	confirm.key_no = req.key_no;
	if (!name_ok(sh, argv[4])) {
		return -EINVAL;
	}
	ret = radio_opt(sh, argc, argv, need, &r, &idx);
	if (ret != 0) {
		return ret;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	deadline = sys_timepoint_calc(K_SECONDS(secs));
	if (is_emulated(sh, argv[4])) {
		ret = -EBUSY;
	} else if (put.active) {
		shell_error(sh, "Paste of %s pending; finish it first", put.name);
		ret = -EBUSY;
		printed = true;
	} else {
		ret = mimc_card_load(&work_dev, argv[4]);
		if (ret != 0) {
			print_fail(sh, "Admin", ret);
			printed = true;
		}
	}
	if ((ret == 0) && (mimc_card_protocol(&work_dev) != MIMC_PROTOCOL_MF_DESFIRE)) {
		shell_error(sh, "Admin refused: %s is not a saved DESFire card", argv[4]);
		ret = -ENOTSUP;
		printed = true;
	}
	if (ret == 0) {
		/* the DESFire keys only (no password pass over the keys file) */
		ret = mimc_keys_auth_for_write(confirm.uid, confirm.uid_len,
					      MIMC_PROTOCOL_MF_DESFIRE, false, &key_buf, &auth);
		if (ret == -EBADMSG) {
			shell_error(sh, "Keys file bad line %u",
				    (unsigned int)mimc_keys_error_line());
			printed = true;
		} else if (ret != 0) {
			print_fail(sh, "Keys", ret);
			printed = true;
		} else if (auth.desfire_key_count == 0U) {
			admin_refused(sh, argv[4], &req, -EACCES);
			ret = -EACCES;
			printed = true;
		} else {
			/* the keys of the confirmed UID are in auth */
		}
	}
	if (ret == 0) {
		ret = mimc_desfire_admin_check(&work_dev.data.mf_desfire, &auth, &req, &confirm);
		if (ret != 0) {
			admin_refused(sh, argv[4], &req, ret);
			printed = true;
		}
	}
	if (ret == 0) {
		ret = scan_once(sh, r, deadline, secs);
		if (ret == 0) {
			mimc_shell_print_found(sh, &scan_res.ev);
		} else {
			printed = true;
		}
	}
	if (ret == 0) {
		const size_t n_uid = scan_res.ev.uid_len;

		if ((n_uid != confirm.uid_len) ||
		    (memcmp(scan_res.ev.uid, confirm.uid, n_uid) != 0)) {
			char card_uid[UID_TEXT_SIZE];
			char typed[UID_TEXT_SIZE];

			uid_text(scan_res.ev.uid, n_uid, card_uid);
			uid_text(confirm.uid, confirm.uid_len, typed);
			shell_error(sh,
				    "Admin refused: the card UID %s is not the confirmed UID %s",
				    card_uid, typed);
			ret = -EPERM;
			printed = true;
		} else if (scan_res.ev.protocols[0] != MIMC_PROTOCOL_MF_DESFIRE) {
			shell_error(sh, "Admin refused: the card is not a DESFire");
			ret = -ENODEV;
			printed = true;
		}
	}
	if (ret == 0) {
		k_sem_reset(&admin_res.done);
		admin_res.have = false;
		(void)memset(&admin_res.ev, 0, sizeof(admin_res.ev));
		ret = mimc_desfire_admin_start(r, &work_dev.data.mf_desfire, &auth, &req,
					      &confirm, ADMIN_MAX_RESETS, admin_cb, &admin_res);
	}
	wipe_bytes(req.new_key, sizeof(req.new_key));
	mimc_keys_auth_wipe(&key_buf);
	if (ret != 0) {
		if (!printed) {
			print_fail(sh, "Admin", ret);
		}
		(void)k_mutex_unlock(&app_lock);
		return ret;
	}
	(void)k_sem_take(&admin_res.done, sys_timepoint_timeout(deadline));
	(void)mimc_desfire_admin_stop(r); /* joins; wipes the copied key */
	admin_report(sh, argv[4], secs);
	(void)k_mutex_unlock(&app_lock);
	return (admin_res.ev.type == MIMC_DESFIRE_ADMIN_EV_SUCCESS) ? 0 : admin_res.ev.err;
}

#endif /* CONFIG_MIMC_MF_DESFIRE */

/* ---- emulate / stop ---- */

/* The replay start failed: name the UID size when that is why. */
static void print_emulate_fail(const struct shell *sh, const struct device *r, int idx, int err)
{
	struct mimc_radio_caps caps = {0};
	size_t uid_len = 0U;
	bool uid_refused = false;
	const uint8_t p = mimc_card_protocol(&emu_dev);
	const bool listens = mimc_protocol_supported(r, p, MIMC_ROLE_LISTEN);
	const bool cannot = (err == -ENOTSUP) && !listens;

	/* mimc_radio_caps writes caps: not the right operand of && (MISRA 13.5) */
	if (err == -ENOTSUP) {
		if (mimc_radio_caps(r, &caps) == 0) {
			const uint8_t *u = mimc_card_uid(&emu_dev, &uid_len);

			uid_refused = (u != NULL) && (uid_len <= UINT8_MAX) &&
				      mimc_radio_listen_uid_refused(&caps, (uint8_t)uid_len);
		}
	}
	if (uid_refused) {
		shell_error(sh, "Emulate failed: this radio cannot emulate a %u-byte UID",
			    (unsigned int)uid_len);
	} else if (cannot && (p == MIMC_PROTOCOL_MF_CLASSIC)) {
		/* Classic parity is the card's, not the chip's */
		shell_error(sh, "Emulate failed: radio %d cannot emulate %s (needs listen custom "
				"parity)", idx, mimc_protocol_name(p));
	} else if (cannot) {
		shell_error(sh, "Emulate failed: radio %d cannot emulate %s", idx,
			    mimc_protocol_name(p));
	} else {
		print_fail(sh, "Emulate", err);
	}
}

static int cmd_emulate(const struct shell *sh, size_t argc, char **argv)
{
	static char text[EMU_TEXT_SIZE];
	int idx = 0;
	const struct device *r = NULL;
	int ret = radio_opt(sh, argc, argv, 2U, &r, &idx);

	if (ret != 0) {
		return ret;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	if (emu.active) {
		shell_error(sh, "Already emulating %s; nfc stop first", emu.name);
		ret = -EBUSY;
	} else {
		/* emu is idle: emu_dev is free. Reset it so a failed load is told from a
		 * refused start by the protocol, whatever card it held before.
		 */
		mimc_card_reset(&emu_dev);
		ret = mimc_svc_replay_start(r, &emu_dev, argv[1]);
		if (ret != 0) {
			if (mimc_card_protocol(&emu_dev) == MIMC_PROTOCOL_INVALID) {
				print_fail(sh, "Load", ret);
			} else {
				print_emulate_fail(sh, r, idx, ret);
			}
		}
	}
	if (ret == 0) {
		/* the service accepted the name: it fits NAME_SIZE */
		(void)strncpy(emu.name, argv[1], NAME_SIZE - 1U);
		emu.name[NAME_SIZE - 1U] = '\0';
		emu.radio = r;
		emu.active = true;
		emulate_text(&emu_dev, text, sizeof(text));
		shell_print(sh, "Emulating %s (%s)", emu.name, text);
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* `nfc version`: one line, the application version and the source identity of the image. */
static int cmd_version(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	shell_print(sh, "mimc %s %s", APP_VERSION_STRING, MIMC_STACK_ID);
	return 0;
}

static int cmd_stop(const struct shell *sh, size_t argc, char **argv)
{
	int ret = 0;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	sel_clear();
	if (emu.active) {
		bool changed = false;

		/* The service stops the listener and saves the reader's changes back.
		 * changed covers page writes and counter/auth-attempt changes alike (a phone
		 * that only reads a NTAG21x with NFC_CNT_EN bumps counter 2), so say so.
		 */
		ret = mimc_svc_replay_stop(emu.radio, &changed);
		/* the service ended the replay: on 0, on -EIO (the radio's stop failed a
		 * clean-up step, the listener is stopped all the same) and whenever the card
		 * changed (a failed save-back still ends it)
		 */
		if ((ret == 0) || (ret == -EIO) || changed) {
			emu.active = false;
		}
		if (changed && (ret == 0)) {
			shell_print(sh, "%s updated by reader (pages or counters); saved",
				    emu.name);
		} else if (changed) {
			shell_error(sh,
				    "%s updated by reader (pages or counters); save failed: %d (%s)",
				    emu.name, ret, errno_name(ret));
			save_hint(sh, ret);
		} else if (ret != 0) {
			/* -EIO: the replay ended, the radio may not be idle; any other error:
			 * the listener could not be stopped, the replay goes on, stop again
			 */
			print_fail(sh, "Stop", ret);
		} else {
			/* nothing changed: no line */
		}
	}
	for (int i = 0; i < MIMC_RADIO_MAX; i++) {
		const struct device *r = mimc_radio_get(i);

		if (r != NULL) {
			/* Each is 0 when that role is idle on r. */
#if defined(CONFIG_MIMC_MF_DESFIRE)
			(void)mimc_desfire_admin_stop(r);
#endif
			(void)mimc_detect_stop(r);
			(void)mimc_poller_stop(r);
			(void)mimc_writer_stop(r);
			(void)mimc_listener_stop(r);
		}
	}
	shell_print(sh, "Stopped");
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- ls / cat / rm ---- */

struct ls_ctx {
	const struct shell *sh;
	uint32_t n;
};

/* Runs with the storage lock held: print only, no file calls. */
static int ls_cb(const char *name, size_t size, void *ctx)
{
	struct ls_ctx *c = ctx;

	shell_print(c->sh, "%s  %u", name, (unsigned int)size);
	c->n++;
	return 0;
}

static int cmd_ls(const struct shell *sh, size_t argc, char **argv)
{
	struct ls_ctx c = {.sh = sh, .n = 0U};
	int ret;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = mimc_card_list(ls_cb, &c);
	if (ret != 0) {
		print_fail(sh, "List", ret);
	} else {
		shell_print(sh, "%u files", (unsigned int)c.n);
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- cat: EMV card data masked ---- */

/* A hex line of an EMV file: the longest value (a record of up to 256 bytes)
 * as "XX " tokens, plus its key. */
#define CAT_LINE_MAX   800U
#define CAT_BYTES_MAX  ((CAT_LINE_MAX / 3U) + 1U)
#define CAT_TLV_DEPTH  8U
#define CAT_EMV_TYPE   "Device type: EMV"
#define PAN_KEEP_HEAD  3U /* bytes: the first 6 digits */
#define PAN_KEEP_TAIL  2U /* bytes: the last 4 digits (or 3 and the F filler) */
#define TRACK1_KEEP    7U /* bytes: the format code and the first 6 digits */

/* Mark the bytes of one primitive value that are hidden: the card number
 * (5A) keeps its first 6 and last 4 digits; the track data (57, 9F6B, 56)
 * keeps the first 6 digits; the cardholder name (5F20, 9F0B), the expiry
 * (5F24) and the discretionary data (9F1F, 9F20) are hidden whole. */
static void cat_mask_value(uint32_t tag, size_t at, size_t len, bool *hide)
{
	size_t from = len;
	size_t to = len;

	switch (tag) {
	case 0x5AU:
		if (len > (PAN_KEEP_HEAD + PAN_KEEP_TAIL)) {
			from = PAN_KEEP_HEAD;
			to = len - PAN_KEEP_TAIL;
		} else {
			from = 0U;
		}
		break;
	case 0x57U:
	case 0x9F6BU:
		from = MIN(PAN_KEEP_HEAD, len);
		break;
	case 0x56U:
		from = MIN(TRACK1_KEEP, len);
		break;
	case 0x5F20U:
	case 0x9F0BU:
	case 0x5F24U:
	case 0x9F1FU:
	case 0x9F20U:
		from = 0U;
		break;
	default:
		break;
	}
	for (size_t k = from; k < to; k++) {
		hide[at + k] = true;
	}
}

/* Walk BER-TLV @p b (EMV Book 3 Annex B) and mark what cat_mask_value hides,
 * descending into constructed tags. A truncated value is masked as far as it
 * goes; anything that does not parse ends the walk (nothing more is hidden,
 * nothing is printed unmasked that a card number tag covered). */
static void cat_mask_tlv(const uint8_t *b, size_t n, size_t base, bool *hide, uint32_t depth)
{
	size_t i = 0U;
	bool ok = true;

	while (ok && (i < n)) {
		const uint8_t first = b[i];
		uint32_t tag = first;
		size_t len;

		i++;
		if ((first == 0x00U) || (first == 0xFFU)) {
			continue; /* padding between objects */
		}
		if ((first & 0x1FU) == 0x1FU) {
			bool more = true;

			while (more && (i < n) && (tag <= 0xFFFFFFU)) {
				tag = (tag << 8) | b[i];
				more = (b[i] & 0x80U) != 0U;
				i++;
			}
			ok = !more;
		}
		ok = ok && (i < n);
		if (ok) {
			len = b[i];
			i++;
			if (len == 0x81U) {
				ok = i < n;
				len = ok ? b[i] : 0U;
				i++;
			} else if (len == 0x82U) {
				ok = (i + 1U) < n;
				len = ok ? (((size_t)b[i] << 8) | b[i + 1U]) : 0U;
				i += 2U;
			} else {
				ok = len < 0x80U;
			}
		}
		if (ok) {
			len = MIN(len, n - i);
			if (((first & 0x20U) != 0U) && (depth < CAT_TLV_DEPTH)) {
				cat_mask_tlv(&b[i], len, base + i, hide, depth + 1U);
			} else {
				cat_mask_value(tag, base + i, len, hide);
			}
			i += len;
		}
	}
}

static int cat_hex(char c)
{
	int v = -1;

	if ((c >= '0') && (c <= '9')) {
		v = c - '0';
	} else if ((c >= 'A') && (c <= 'F')) {
		v = (c - 'A') + 10;
	} else if ((c >= 'a') && (c <= 'f')) {
		v = (c - 'a') + 10;
	} else {
		/* not a hex digit */
	}
	return v;
}

/* The keys of an EMV file whose value is BER-TLV that can hold card data. */
static bool cat_emv_tlv_key(const char *key, size_t n)
{
	static const char *const fixed[] = {"PPSE FCI", "Application FCI", "GPO Response"};
	bool hit = false;

	for (size_t k = 0U; k < ARRAY_SIZE(fixed); k++) {
		hit = hit || ((strlen(fixed[k]) == n) && (strncmp(key, fixed[k], n) == 0));
	}
	if (!hit && (n > 7U) && (strncmp(key, "Record ", 7U) == 0)) {
		hit = true; /* "Record n", not "Record n SFI", "Record Count", ... */
		for (size_t k = 7U; k < n; k++) {
			hit = hit && (key[k] >= '0') && (key[k] <= '9');
		}
	}
	return hit;
}

void mimc_shell_emv_mask_line(char *line, size_t len)
{
	static uint8_t bytes[CAT_BYTES_MAX];
	static bool hide[CAT_BYTES_MAX];
	const char *colon = memchr(line, ':', len);
	size_t key_n;
	size_t at;
	size_t n = 0U;
	bool ok;

	if (colon == NULL) {
		return;
	}
	key_n = (size_t)(colon - line);
	at = key_n + 2U; /* ": " */
	ok = cat_emv_tlv_key(line, key_n) && (at < len) && (line[key_n + 1U] == ' ');
	while (ok && ((at + 2U) <= len) && (n < CAT_BYTES_MAX)) {
		const int hi = cat_hex(line[at]);
		const int lo = cat_hex(line[at + 1U]);

		ok = (hi >= 0) && (lo >= 0) && (((at + 2U) == len) || (line[at + 2U] == ' '));
		if (ok) {
			bytes[n] = (uint8_t)(((uint32_t)hi << 4) | (uint32_t)lo);
			hide[n] = false;
			n++;
			at += 3U;
		}
	}
	if (!ok || (n == 0U)) {
		return;
	}
	cat_mask_tlv(bytes, n, 0U, hide, 0U);
	for (size_t k = 0U; k < n; k++) {
		if (hide[k]) {
			line[key_n + 2U + (3U * k)] = '*';
			line[key_n + 3U + (3U * k)] = '*';
		}
	}
}

struct cat_ctx {
	const struct shell *sh;
	bool raw;     /* -r: the stored text as it is */
	bool emv;     /* "Device type: EMV" seen: lines are held until their end */
	bool over;    /* the held line did not fit */
	size_t len;   /* chars held of the current line */
	char line[CAT_LINE_MAX];
};

/* A part of a line as it comes (a line may be longer than any buffer); the
 * newline at its end. The stored text, like the Flipper Zero firmware's raw
 * storage read, so keys and passwords show here, except the card data of an
 * EMV file (mimc_shell_emv_mask_line) unless -r. An EMV line is held to its
 * end and masked; one longer than CAT_LINE_MAX (none of the EMV keys is) is
 * not printed. Lines before the device type pass as they come, and their
 * first characters are kept to find it. */
static int cat_sink(void *ctx, const char *part, size_t len, bool eol)
{
	struct cat_ctx *c = ctx;
	const size_t room = sizeof(c->line) - c->len;
	const size_t take = MIN(len, room);

	(void)memcpy(&c->line[c->len], part, take);
	c->len += take;
	c->over = c->over || (take < len);
	if (c->raw || !c->emv) {
		shell_fprintf_normal(c->sh, "%.*s%s", (int)len, part, eol ? "\n" : "");
	}
	if (eol) {
		if (!c->raw && c->emv) {
			if (c->over) {
				shell_fprintf_normal(c->sh, "(line too long, hidden; nfc cat -r shows it)\n");
			} else {
				mimc_shell_emv_mask_line(c->line, c->len);
				shell_fprintf_normal(c->sh, "%.*s\n", (int)c->len, c->line);
			}
		} else if ((c->len == (sizeof(CAT_EMV_TYPE) - 1U)) &&
			   (strncmp(c->line, CAT_EMV_TYPE, c->len) == 0)) {
			c->emv = true;
		} else {
			/* another line */
		}
		c->len = 0U;
		c->over = false;
	}
	return 0;
}

/* cat [-r] <name> */
static int cmd_cat(const struct shell *sh, size_t argc, char **argv)
{
	static struct cat_ctx c; /* app_lock held: one cat at a time */
	const char *name = argv[1];
	int ret = 0;

	(void)k_mutex_lock(&app_lock, K_FOREVER);
	(void)memset(&c, 0, sizeof(c));
	c.sh = sh;
	if (argc == 3U) {
		c.raw = strcmp(argv[1], "-r") == 0;
		name = argv[2];
		if (!c.raw) {
			shell_error(sh, "Usage: nfc cat [-r] <name>");
			ret = -EINVAL;
		}
	}
	if (ret == 0) {
		ret = mimc_card_cat(name, cat_sink, &c);
		if (ret != 0) {
			print_fail(sh, "Cat", ret);
		}
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

static int cmd_rm(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	ARG_UNUSED(argc);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	if (is_emulated(sh, argv[1])) {
		ret = -EBUSY; /* a write-back on stop would recreate it */
	} else {
		ret = mimc_card_remove(argv[1]);
		if (ret != 0) {
			print_fail(sh, "Remove", ret);
		} else {
			shell_print(sh, "Removed %s", argv[1]);
		}
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- put (bypass paste) ---- */

static void put_bypass(const struct shell *sh, uint8_t *data, size_t len, void *user_data);

static void put_end_bypass(const struct shell *sh)
{
	put.active = false;
	shell_set_bypass(sh, NULL, NULL);
}

static void put_abort(const struct shell *sh)
{
	shell_print(sh, "Put %s aborted", put.name);
	put_end_bypass(sh);
}

/** Can a paste for @p name (@p len bytes, not NUL-terminated) start?
 *  @return 0; -EINVAL bad name; -EBUSY the card is being emulated (its file
 *          must not change under the listener's write-back). Prints why. */
static int put_check(const struct shell *sh, const char *name, size_t len)
{
	char buf[NAME_SIZE];

	if (len >= NAME_SIZE) {
		shell_error(sh, "Bad name %.*s ([A-Za-z0-9_-], 1..%u chars, not \"keys\")", (int)len,
			    name, (unsigned int)(NAME_SIZE - 1U));
		return -EINVAL;
	}
	(void)memcpy(buf, name, len);
	buf[len] = '\0';
	if (!name_ok(sh, buf)) {
		return -EINVAL;
	}
	return is_emulated(sh, buf) ? -EBUSY : 0;
}

/** Enter paste mode for a name put_check() accepted. */
static int put_start(const struct shell *sh, const char *name, size_t len)
{
	(void)memset(&put, 0, sizeof(put));
	(void)memcpy(put.name, name, len);
	put.name[len] = '\0';
	mimc_card_parse_begin(&put.parser, &work_dev);
	put.active = true;
	shell_print(sh, "Paste the .nfc text, end with a line \"END\"");
	shell_set_bypass(sh, put_bypass, NULL);
	return 0;
}

static void put_finish(const struct shell *sh)
{
	uint32_t pr = 0U;
	uint32_t pt = 0U;
	int ret;

	if (put.err == 0) {
		ret = mimc_card_parse_end(&put.parser);
		if (ret != 0) {
			put.err = ret;
			put.err_line = mimc_card_parse_error_line(&put.parser);
		}
	}
	if (put.err != 0) {
		shell_error(sh, "Bad line %u: -%s", (unsigned int)put.err_line,
			    errno_name(put.err));
	} else {
		ret = mimc_card_save(&work_dev, put.name);
		if (ret != 0) {
			print_save_fail(sh, ret);
		} else if (card_blocks(&work_dev, &pr, &pt)) {
			shell_print(sh, "Saved %s (%s, %u/%u blocks)", put.name,
				    card_type(&work_dev), (unsigned int)pr, (unsigned int)pt);
		} else if (card_pages(&work_dev, &pr, &pt)) {
			shell_print(sh, "Saved %s (%s, %u pages)", put.name, card_type(&work_dev),
				    (unsigned int)pt);
		} else {
			shell_print(sh, "Saved %s (%s)", put.name, card_type(&work_dev));
		}
	}
	put_end_bypass(sh);
}

/** Feed a part of the current line to the parser (at most
 *  MIMC_DEVICE_LINE_MAX bytes: the parts contract). */
static void put_feed(const char *part, size_t len, bool eol)
{
	if (put.err == 0) {
		const int ret = mimc_card_parse_part(&put.parser, part, len, eol);

		if (ret != 0) {
			put.err = ret;
			put.err_line = mimc_card_parse_error_line(&put.parser);
		}
	}
}

static bool line_is(const char *s, size_t n)
{
	return (put.len >= n) && (strncmp(put.line, s, n) == 0);
}

/** The current line ended (no line ending). */
static void put_line_end(const struct shell *sh)
{
	if (put.long_line) {
		put_feed(put.line, put.len, true); /* the long line's last part */
	} else if ((put.len == END_LINE_LEN) && line_is(END_LINE, END_LINE_LEN)) {
		put_finish(sh);
	} else if ((put.len > PUT_CMD_LEN) && line_is(PUT_CMD, PUT_CMD_LEN)) {
		/* A new `nfc put` typed during the paste: drop this one. The
		 * name is copied out first: put_start clears put.line. */
		char name[NAME_SIZE];
		const size_t n = put.len - PUT_CMD_LEN;

		put_abort(sh);
		if (put_check(sh, &put.line[PUT_CMD_LEN], n) == 0) {
			(void)memcpy(name, &put.line[PUT_CMD_LEN], n);
			(void)put_start(sh, name, n);
		}
	} else if (line_is(MIMC_CMD, MIMC_CMD_LEN)) {
		/* Any other `nfc` command typed during the paste: the user has
		 * moved on. Abort (nothing saved) rather than feed it to the
		 * parser as a bad line and lose the command silently. */
		put_abort(sh);
	} else {
		put_feed(put.line, put.len, true); /* a short line, whole */
	}
	put.len = 0U;
	put.long_line = false;
}

/** One line byte. The line buffer full (MIMC_DEVICE_LINE_MAX + 1 bytes, no
 *  newline): the line is long; its first MIMC_DEVICE_LINE_MAX bytes go to the
 *  parser as the first part and the rest follows in parts.
 */
static void put_byte(char c)
{
	put.line[put.len] = c;
	put.len++;
	if (put.len == PUT_LINE_SIZE) {
		put_feed(put.line, MIMC_DEVICE_LINE_MAX, false);
		put.line[0] = put.line[MIMC_DEVICE_LINE_MAX];
		put.len = 1U;
		put.long_line = true;
	}
}

/* Shell thread (bypass mode): raw transport bytes. */
static void put_bypass(const struct shell *sh, uint8_t *data, size_t len, void *user_data)
{
	ARG_UNUSED(user_data);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	for (size_t i = 0U; (i < len) && put.active; i++) {
		const uint8_t c = data[i];

		if (c == CHAR_CTRL_C) {
			put_abort(sh);
		} else if (c == CHAR_CTRL_D) {
			if ((put.len != 0U) || put.long_line) {
				put_line_end(sh);
			}
			if (put.active) {
				put_finish(sh);
			}
		} else if (c == (uint8_t)'\r') {
			/* CRLF: the '\n' ends the line */
		} else if (c == (uint8_t)'\n') {
			put_line_end(sh);
		} else {
			put_byte((char)c);
		}
	}
	(void)k_mutex_unlock(&app_lock);
}

static int cmd_put(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	ARG_UNUSED(argc);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = put_check(sh, argv[1], strlen(argv[1])); /* refused: nothing changes */
	if (ret == 0) {
		if (put.active) {
			put_abort(sh);
		}
		ret = put_start(sh, argv[1], strlen(argv[1]));
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- ndef ---- */

#define NDEF_LANG_DEFAULT NULL /* "en" */

/* Fixed identity of the synthesised cards: NXP-style first UID byte 04, the
 * rest arbitrary but constant (a card made twice is the same card). */
static const uint8_t ndef_uid[7] = {0x04U, 0x7BU, 0x3EU, 0xC2U, 0x91U, 0x5AU, 0x80U};

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
#define UL_NTAG213 ((uint8_t)MF_UL_TYPE_NTAG213)
#define UL_NTAG215 ((uint8_t)MF_UL_TYPE_NTAG215)
#define UL_NTAG216 ((uint8_t)MF_UL_TYPE_NTAG216)
#else
#define UL_NTAG213 0U
#define UL_NTAG215 0U
#define UL_NTAG216 0U
#endif

enum ndef_card {
	NDEF_NTAG213,
	NDEF_NTAG215,
	NDEF_NTAG216,
	NDEF_T4T,
	NDEF_CARD_COUNT
};

struct ndef_card_info {
	const char *arg;      /* the command argument */
	uint8_t ul_type;      /* enum mf_ultralight_type; unused for Type 4 */
	uint8_t storage;      /* GET_VERSION byte 6 */
	uint16_t capacity;    /* NDEF bytes the CC advertises (CC byte 2 * 8) */
};

static const struct ndef_card_info ndef_cards[NDEF_CARD_COUNT] = {
	[NDEF_NTAG213] = {"ntag213", UL_NTAG213, 0x0FU, 144U},
	[NDEF_NTAG215] = {"ntag215", UL_NTAG215, 0x11U, 496U},
	[NDEF_NTAG216] = {"ntag216", UL_NTAG216, 0x13U, 872U},
	[NDEF_T4T] = {"t4t", 0U, 0U, 0U},
};

/** Build the TLV (Type 2: for NTAG) of a URI or Text record. */
static int ndef_build(bool is_uri, const char *value, uint8_t *out, size_t cap, size_t *n)
{
	return is_uri ? mimc_ndef_build_uri(value, out, cap, n)
		      : mimc_ndef_build_text(value, NDEF_LANG_DEFAULT, out, cap, n);
}

#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
/** Fill work_dev with a formatted NTAG21x holding the message, config pages at
 *  the factory defaults (behaviour of Flipper PR 4372 mf_ultralight_ndef, no
 *  code taken). 0; -EMSGSIZE the TLV does not fit; -ENOTSUP the build holds
 *  fewer pages. @p tlv_n out: TLV bytes. */
static int ndef_fill_ntag(const struct ndef_card_info *c, bool is_uri, const char *value,
			  size_t *tlv_n)
{
	struct mf_ultralight_data *u = &work_dev.data.mf_ultralight;
	const uint16_t total = mf_ultralight_pages_total(c->ul_type);
	const int cfg_i = mf_ultralight_config_page(c->ul_type);
	int ret = 0;

	if ((cfg_i < 0) || ((uint32_t)total > (uint32_t)CONFIG_MIMC_MF_ULTRALIGHT_MAX_PAGES)) {
		return -ENOTSUP;
	}
	{
		const size_t cfg = (size_t)cfg_i;
		const uint8_t *id = ndef_uid;

		work_dev.protocol = MIMC_PROTOCOL_MF_ULTRALIGHT;
		(void)memcpy(u->iso14443_3a.uid, id, sizeof(ndef_uid));
		u->iso14443_3a.uid_len = (uint8_t)sizeof(ndef_uid);
		u->iso14443_3a.atqa[0] = 0x44U;
		u->iso14443_3a.sak = 0x00U;
		u->type = c->ul_type;
		u->version[1] = 0x04U;
		u->version[2] = 0x04U;
		u->version[3] = 0x02U;
		u->version[4] = 0x01U;
		u->version[6] = c->storage;
		u->version[7] = 0x03U;
		u->pages_total = total;
		u->pages_read = total;
		u->page[0][0] = id[0];
		u->page[0][1] = id[1];
		u->page[0][2] = id[2];
		u->page[0][3] = (uint8_t)(0x88U ^ id[0] ^ id[1] ^ id[2]);
		(void)memcpy(u->page[1], &id[3], 4U);
		u->page[2][0] = (uint8_t)(id[3] ^ id[4] ^ id[5] ^ id[6]);
		u->page[2][1] = 0x48U; /* internal */
		u->page[3][0] = 0xE1U; /* CC: NDEF magic, v1.0, size / 8, read/write */
		u->page[3][1] = 0x10U;
		u->page[3][2] = (uint8_t)(c->capacity / 8U);
		ret = ndef_build(is_uri, value, &u->page[4][0], c->capacity, tlv_n);
		if (ret == 0) {
			u->page[cfg - 1U][3] = 0xBDU; /* dynamic lock bytes */
			u->page[cfg][0] = 0x04U;      /* MIRROR (datasheet default, as the Ntag216 fixture) */
			u->page[cfg][3] = 0xFFU;      /* AUTH0: no page needs the password */
			u->page[cfg + 1U][1] = 0x05U; /* VCTID */
			(void)memset(u->page[cfg + 2U], 0xFF, 4U); /* PWD; PACK stays 0 */
		}
	}
	return ret;
}
#endif /* CONFIG_MIMC_MF_ULTRALIGHT */

#if defined(CONFIG_MIMC_TYPE4)
/** Fill work_dev with a Type 4 card whose NDEF file holds the message (no
 *  TLV). 0; -EMSGSIZE the message does not fit CONFIG_MIMC_TYPE4_NDEF_MAX
 *  (the TLV is built in the same buffer, so the limit is a few bytes less).
 *  @p msg_n out: message bytes. */
static int ndef_fill_type4(bool is_uri, const char *value, size_t *msg_n)
{
	static const uint8_t ats[] = {0x05U, 0x77U, 0x80U, 0x70U, 0x02U};
	struct type4_data *t = &work_dev.data.type4;
	const uint8_t *msg = NULL;
	size_t tlv_n = 0U;
	size_t len = 0U;
	int ret = ndef_build(is_uri, value, t->ndef, sizeof(t->ndef), &tlv_n);

	if (ret == 0) {
		ret = mimc_ndef_tlv_message(t->ndef, tlv_n, &msg, &len);
	}
	if (ret == 0) {
		(void)memmove(t->ndef, msg, len); /* msg points into t->ndef */
		(void)memset(&t->ndef[len], 0, tlv_n - len);
		work_dev.protocol = MIMC_PROTOCOL_TYPE4;
		(void)memcpy(t->iso14443_4a.iso14443_3a.uid, ndef_uid, sizeof(ndef_uid));
		t->iso14443_4a.iso14443_3a.uid_len = (uint8_t)sizeof(ndef_uid);
		t->iso14443_4a.iso14443_3a.atqa[0] = 0x44U;
		t->iso14443_4a.iso14443_3a.sak = ISO14443_4A_SAK_ISO_DEP;
		(void)memcpy(t->iso14443_4a.ats, ats, sizeof(ats));
		t->iso14443_4a.ats_len = (uint8_t)sizeof(ats);
		t->t4t_version = TYPE4_VERSION_DEFAULT;
		t->mle = TYPE4_MLE_DEFAULT;
		t->mlc = TYPE4_MLC_DEFAULT;
		t->ndef_file_id = TYPE4_NDEF_FILE_ID_DEFAULT;
		t->ndef_max_len = TYPE4_NDEF_FILE_MAX;
		t->read_lock = TYPE4_ACCESS_OPEN;
		t->write_lock = TYPE4_ACCESS_OPEN;
		t->ndef_len = (uint16_t)len;
		t->ndef_read = (uint16_t)len;
		*msg_n = len;
	}
	return ret;
}
#endif /* CONFIG_MIMC_TYPE4 */

/** Index of @p arg in ndef_cards, or NDEF_CARD_COUNT. */
static enum ndef_card ndef_card_by_arg(const char *arg)
{
	enum ndef_card found = NDEF_CARD_COUNT;

	for (uint8_t i = 0U; i < (uint8_t)NDEF_CARD_COUNT; i++) {
		if (strcmp(ndef_cards[i].arg, arg) == 0) {
			found = (enum ndef_card)i;
			break;
		}
	}
	return found;
}

static int cmd_ndef(const struct shell *sh, size_t argc, char **argv)
{
	const bool is_uri = (strcmp(argv[2], "uri") == 0);
	const char *type_arg = (argc > 4U) ? argv[4] : "ntag215";
	const enum ndef_card card = ndef_card_by_arg(type_arg);
	size_t n = 0U;
	int ret = 0;

	if (!name_ok(sh, argv[1])) {
		return -EINVAL;
	}
	if (!is_uri && (strcmp(argv[2], "text") != 0)) {
		shell_error(sh, "Bad kind %s (uri|text)", argv[2]);
		return -EINVAL;
	}
	if (card == NDEF_CARD_COUNT) {
		shell_error(sh, "Bad type %s (ntag213|ntag215|ntag216|t4t)", type_arg);
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	if (is_emulated(sh, argv[1])) {
		ret = -EBUSY;
	} else if (put.active) {
		shell_error(sh, "Paste of %s pending; finish it first", put.name);
		ret = -EBUSY; /* the paste parses into work_dev */
	} else {
		mimc_card_reset(&work_dev);
		ret = -ENOTSUP;
#if defined(CONFIG_MIMC_TYPE4)
		if (card == NDEF_T4T) {
			ret = ndef_fill_type4(is_uri, argv[3], &n);
		}
#endif
#if defined(CONFIG_MIMC_MF_ULTRALIGHT)
		if (card != NDEF_T4T) {
			ret = ndef_fill_ntag(&ndef_cards[card], is_uri, argv[3], &n);
		}
#endif
		if (ret == -EMSGSIZE) {
			shell_error(sh, "NDEF too large for %s", type_arg);
		} else if (ret == -EINVAL) {
			shell_error(sh, "Bad NDEF value (empty)");
		} else if (ret != 0) {
			print_fail(sh, "Build", ret);
		} else {
			ret = mimc_card_save(&work_dev, argv[1]);
			if (ret != 0) {
				print_save_fail(sh, ret);
			}
		}
	}
	if (ret == 0) {
		shell_print(sh, "Saved %s (%s, NDEF %u B)", argv[1], card_type(&work_dev),
			    (unsigned int)n);
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

/* ---- keys ---- */

#define KEY_ATTRS_SIZE 64U /* the DESFire or MIFARE Plus attributes of one entry, joined */

/** `keys add desfire` and `keys add mfp`: join argv[3..] into the attribute text the
 *  keys module takes, so any order and spacing the file accepts works. @p add is
 *  mimc_keys_add_desfire or mimc_keys_add_mfp, @p what names the kind in an error. */
static int keys_add_attrs(const struct shell *sh, size_t argc, char **argv,
			  int (*add)(const char *hex, const char *attrs), const char *what)
{
	char attrs[KEY_ATTRS_SIZE];
	size_t used = 0U;
	int ret;

	attrs[0] = '\0';
	for (size_t i = 3U; i < argc; i++) {
		const size_t len = strlen(argv[i]);

		if ((used + len + 2U) > sizeof(attrs)) {
			shell_error(sh, "Bad %s attributes (too long)", what);
			return -EINVAL;
		}
		if (used != 0U) {
			attrs[used] = ' ';
			used++;
		}
		(void)memcpy(&attrs[used], argv[i], len);
		used += len;
		attrs[used] = '\0';
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = add(argv[2], attrs);
	(void)k_mutex_unlock(&app_lock);
	if (ret != 0) {
		print_fail(sh, "Key add", ret);
	} else {
		shell_print(sh, "Key added");
	}
	return ret;
}

static int cmd_keys_add(const struct shell *sh, size_t argc, char **argv)
{
	static const struct {
		const char *name;
		uint8_t kind;
	} kinds[] = {
		{"ulpwd", MIMC_KEY_KIND_ULPWD},
		{"ulc", MIMC_KEY_KIND_ULC},
		{"classic", MIMC_KEY_KIND_CLASSIC},
		{"ulaes", MIMC_KEY_KIND_UL_AES},
	};
	int ret = -EINVAL;

	if (strcmp(argv[1], "desfire") == 0) {
		return keys_add_attrs(sh, argc, argv, mimc_keys_add_desfire, "DESFire");
	}
	if (strcmp(argv[1], "mfp") == 0) {
		return keys_add_attrs(sh, argc, argv, mimc_keys_add_mfp, "MIFARE Plus");
	}
	if (argc > 4U) {
		shell_error(sh, "Bad key add: too many arguments");
		return ret;
	}
	for (size_t i = 0U; i < ARRAY_SIZE(kinds); i++) {
		if (strcmp(argv[1], kinds[i].name) == 0) {
			(void)k_mutex_lock(&app_lock, K_FOREVER);
			ret = mimc_keys_add(kinds[i].kind, argv[2], (argc > 3U) ? argv[3] : NULL);
			(void)k_mutex_unlock(&app_lock);
			if (ret != 0) {
				print_fail(sh, "Key add", ret);
			} else {
				shell_print(sh, "Key added");
			}
			return ret;
		}
	}
	shell_error(sh, "Unknown key kind %s (ulpwd, ulc, classic, ulaes, desfire, mfp)", argv[1]);
	return ret;
}

#define KEY_HEX_MAX 32U /* the longest key (Ultralight C) in hex digits */
#define KEYS_LINE_TEXT_SIZE 160U

struct keys_ctx {
	const struct shell *sh;
	uint32_t n;
};

/* Runs with the storage lock held: print only. */
static bool key_blank(char c)
{
	return (c == ' ') || (c == '\t');
}

/* Next token of *@p p (runs of space and tab separate, as the keys parser
 * does). @return its length, 0 when none is left. */
static size_t key_token(const char **p, const char **tok)
{
	const char *q = *p;
	size_t n = 0U;

	while (key_blank(*q)) {
		q++;
	}
	*tok = q;
	while ((q[n] != '\0') && !key_blank(q[n])) {
		n++;
	}
	*p = &q[n];
	return n;
}

void mimc_shell_keys_line(const char *line, char *out, size_t size)
{
	const char *p = line;
	const char *tok = NULL;
	size_t n = key_token(&p, &tok);
	size_t key_len;

	out[0] = '\0';
	append_n(out, size, tok, n);
	key_len = key_token(&p, &tok);
	if (key_len != 0U) {
		/* the second token is the key: one "*" per digit, never the digits */
		append(out, size, " ");
		for (size_t i = 0U; i < MIN(key_len, (size_t)KEY_HEX_MAX); i++) {
			append(out, size, "*");
		}
		for (n = key_token(&p, &tok); n != 0U; n = key_token(&p, &tok)) {
			append(out, size, " ");
			append_n(out, size, tok, n);
		}
	}
}

/* Runs with the storage lock held: print only. The entry is found by its
 * index. */
static int keys_ls_cb(uint32_t index, uint8_t kind, const char *line, void *ctx)
{
	struct keys_ctx *c = ctx;
	static char text[KEYS_LINE_TEXT_SIZE];

	ARG_UNUSED(kind);
	mimc_shell_keys_line(line, text, sizeof(text));
	shell_print(c->sh, "%u  %s", (unsigned int)index, text);
	c->n++;
	return 0;
}

static int cmd_keys_ls(const struct shell *sh, size_t argc, char **argv)
{
	struct keys_ctx c = {.sh = sh, .n = 0U};
	int ret;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = mimc_keys_list(keys_ls_cb, &c);
	if (ret == -EBADMSG) {
		shell_error(sh, "Keys file bad line %u", (unsigned int)mimc_keys_error_line());
	} else if (ret != 0) {
		print_fail(sh, "Keys", ret);
	} else {
		shell_print(sh, "%u keys", (unsigned int)c.n);
	}
	(void)k_mutex_unlock(&app_lock);
	return ret;
}

static int cmd_keys_rm(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t index = 0U;
	int ret;

	ARG_UNUSED(argc);
	if (!parse_u32(argv[1], UINT32_MAX, &index)) {
		shell_error(sh, "Bad index %s", argv[1]);
		return -EINVAL;
	}
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = mimc_keys_remove(index);
	(void)k_mutex_unlock(&app_lock);
	if (ret != 0) {
		print_fail(sh, "Key remove", ret);
	} else {
		shell_print(sh, "Key %u removed", (unsigned int)index);
	}
	return ret;
}

static int cmd_keys_clear(const struct shell *sh, size_t argc, char **argv)
{
	int ret;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	(void)k_mutex_lock(&app_lock, K_FOREVER);
	ret = mimc_keys_clear();
	mimc_keys_auth_wipe(&key_buf);
	(void)k_mutex_unlock(&app_lock);
	if (ret != 0) {
		print_fail(sh, "Keys clear", ret);
	} else {
		shell_print(sh, "Keys cleared");
	}
	return ret;
}

/* ---- command tree ---- */

SHELL_STATIC_SUBCMD_SET_CREATE(sub_keys,
	SHELL_CMD_ARG(add, NULL, "add <ulpwd|ulc|classic|ulaes> <hex> [uid hex]; add desfire <hex> "
		      "app=<6 hex> key=<0..13> type=aes [uid=<hex>]; add mfp <hex> block=<4 hex> "
		      "[uid=<hex>]", cmd_keys_add, 3, 4),
	SHELL_CMD_ARG(ls, NULL, "list the keys file", cmd_keys_ls, 1, 0),
	SHELL_CMD_ARG(rm, NULL, "rm <index>", cmd_keys_rm, 2, 0),
	SHELL_CMD_ARG(clear, NULL, "remove every line of the keys file", cmd_keys_clear, 1, 0),
	SHELL_SUBCMD_SET_END);

SHELL_STATIC_SUBCMD_SET_CREATE(sub_nfc,
	SHELL_CMD_ARG(radios, NULL, "list radios and their caps", cmd_radios, 1, 0),
	SHELL_CMD_ARG(info, NULL, "info [radio]: caps and the card table", cmd_info, 1, 1),
	SHELL_CMD_ARG(scan, NULL, "scan [radio] [timeout_s=10]: list the cards with an index",
		      cmd_scan, 1, 2),
	SHELL_CMD_ARG(select, NULL, "select <index>: choose a card of the last scan for read",
		      cmd_select, 2, 0),
	SHELL_CMD_ARG(read, NULL, "read <name> [radio] [timeout_s=10]: scan, read, save",
		      cmd_read, 2, 2),
	SHELL_CMD_ARG(clone, NULL, "clone <name> [radio] [timeout_s=10]: scan, read, save (same as "
		      "read)", cmd_read, 2, 2),
	SHELL_CMD_ARG(verify, NULL, "verify <name> [radio] [timeout_s=10]: read the card, compare "
		      "with the saved card", cmd_verify, 2, 2),
	SHELL_CMD_ARG(write, NULL, "write <name> [radio] [timeout_s=10]: write a saved card to the "
		      "same card or a blank one", cmd_write, 2, 2),
#if defined(CONFIG_MIMC_MF_DESFIRE)
	SHELL_CMD_ARG(admin, NULL, "admin yes <UID> <change-key|delete-file|delete-app|format> "
		      "<name> ...: destructive DESFire management", cmd_admin, 4, 9),
#endif
	SHELL_CMD_ARG(emulate, NULL, "emulate <name> [radio]", cmd_emulate, 2, 1),
	SHELL_CMD_ARG(replay, NULL, "replay <name> [radio] (same as emulate)", cmd_emulate, 2, 1),
	SHELL_CMD_ARG(stop, NULL, "stop all sessions; save an emulated card a reader changed "
		      "(a running command is not interrupted)",
		      cmd_stop, 1, 0),
	SHELL_CMD_ARG(version, NULL, "print the stack version and build id", cmd_version, 1, 0),
	SHELL_CMD_ARG(ls, NULL, "list saved cards", cmd_ls, 1, 0),
	SHELL_CMD_ARG(cat, NULL,
		      "cat [-r] <name>: print the .nfc text (EMV card data masked; -r: as stored)",
		      cmd_cat, 2, 1),
	SHELL_CMD_ARG(rm, NULL, "rm <name>", cmd_rm, 2, 0),
	SHELL_CMD_ARG(put, NULL, "put <name>: paste .nfc text, end with END", cmd_put, 2, 0),
	SHELL_CMD_ARG(ndef, NULL, "ndef <name> <uri|text> <value> [ntag213|ntag215|ntag216|t4t]: "
		      "build and save a card holding that NDEF (default ntag215)", cmd_ndef, 4, 1),
	SHELL_CMD(keys, &sub_keys, "keys add|ls|rm", NULL),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(nfc, &sub_nfc, "NFC: scan, read, write, admin, emulate, cards and keys",
		   NULL);

#if defined(CONFIG_ZTEST)
int shell_test_write_report(const struct shell *sh, const char *name,
			    const struct mimc_writer_event *ev, uint32_t secs)
{
	if (ev == NULL) {
		return -EINVAL;
	}
	if (mimc_card_load(&work_dev, name) != 0) {
		return -ENOENT;
	}
	write_res.have = true;
	write_res.ev = *ev;
	return write_report(sh, name, secs);
}

bool shell_test_keys_wiped(void)
{
	const uint8_t *b = (const uint8_t *)&key_buf;

	for (size_t i = 0U; i < sizeof(key_buf); i++) {
		if (b[i] != 0U) {
			return false;
		}
	}
	return true;
}
#endif
