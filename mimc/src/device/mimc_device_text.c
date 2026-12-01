/*
 * Derived from Flipper Zero firmware (GPL-3.0-only; its file has no copyright line):
 * lib/nfc/nfc_device.c
 * Modified by Majid Ahmed, 2026: ported to Zephyr and zephyr-nfc-stack.
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-only
 */

/* Flipper ".nfc" text for struct mimc_card (R2b §B). Port of Flipper
 * lib/nfc/mimc_device.c mimc_card_save() / mimc_card_load() as a line sink
 * (save) and a push parser (load), so storage, the shell and tests share one
 * code path and nothing needs the whole file in memory.
 *
 * Load: a header state machine (Filetype -> Version -> Device type), then
 * every line to the protocol's load_line_req, which also records the keys
 * Flipper requires; parse_end checks them. Any error resets the
 * device and is sticky. Save: Version 4, the UID in the device header, then
 * the protocol's save. Every protocol of this build has the same hooks
 * (load_line_req, load_hex_begin/_end, load_check, save); the switches below
 * route to them by dev->protocol. */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/__assert.h>
#include <zephyr/sys/util.h>

#include <mimc/mimc_device.h>
#include <mimc/mimc_protocol.h>

#include "protocols/mimc_protocols.h"
#include "util/mimc_kv.h"
#include "device/mimc_device_test.h"

#define FILE_HEADER "Flipper NFC device"   /* Flipper NFC_FILE_HEADER */
#define VERSION_MIN 2U                     /* NFC_MINIMUM_SUPPORTED_FORMAT_VERSION */
#define VERSION_CURRENT 4U                 /* NFC_CURRENT_FORMAT_VERSION */

#define KEY_FILETYPE "Filetype"
#define KEY_VERSION "Version"
#define KEY_DEVICE_TYPE "Device type"      /* NFC_DEVICE_TYPE_KEY */
#define KEY_UID "UID"                      /* NFC_DEVICE_UID_KEY */

/* Parser states (struct mimc_card_parser.state). */
#define ST_FILETYPE ((uint8_t)0U)
#define ST_VERSION  ((uint8_t)1U)
#define ST_TYPE     ((uint8_t)2U)
#define ST_BODY     ((uint8_t)3U)
#define ST_FAILED   ((uint8_t)4U)

/* A long line in parts (struct mimc_card_parser.part). */
#define PART_IDLE   ((uint8_t)0U)  /* no long line under way */
#define PART_SKIP   ((uint8_t)1U)  /* a comment or an unknown key: drop to eol */
#define PART_STREAM ((uint8_t)2U)  /* a long hex value streams into the model */
#define PART_FAILED ((uint8_t)3U)  /* the line failed: drop to eol */

/* Hex streamer (struct mimc_card_parser.hex): what may come next. */
#define HEX_START ((uint8_t)0U)    /* a blank or a byte's first digit */
#define HEX_HALF  ((uint8_t)1U)    /* a byte's second digit */
#define HEX_AFTER ((uint8_t)2U)    /* a blank or the end: a byte is two digits */

BUILD_ASSERT(MIMC_DEVICE_KEY_MAX <= UINT8_MAX, "key_len is a uint8_t");

#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
/* The test seam (mimc_device_test.h): test thread only. */
static struct {
	uint8_t *in;
	size_t cap;
	const uint8_t *out;
	size_t n;
	size_t loaded;
} test_stream;
#endif

/* "# Device type can be " + ", " and a name per protocol of this build. */
#define TYPE_PARTS (1U + (2U * (size_t)MIMC_PROTOCOL_COUNT))

BUILD_ASSERT(MIMC_DEVICE_LINE_MAX == MIMC_KV_LINE_MAX, "one line limit for reading and writing");

/* Record the first error, reset the device, refuse every later line. */
static int fail(struct mimc_card_parser *p, int err)
{
	if (p->error == 0) {
		p->error = err;
		p->error_line = p->line_no;
	}
	p->state = ST_FAILED;
	mimc_card_reset(p->dev);
	return p->error;
}

/* Length without the line ending ("\n" or "\r\n"). */
static size_t content_len(const char *line, size_t len)
{
	size_t n = len;

	if ((n > 0U) && (line[n - 1U] == '\n')) {
		n--;
	}
	if ((n > 0U) && (line[n - 1U] == '\r')) {
		n--;
	}
	return n;
}

static void use_protocol(struct mimc_card *dev, uint8_t protocol)
{
	const struct mimc_protocol_entry *entry = mimc_protocol_entry(protocol);

	mimc_card_reset(dev);
	dev->protocol = protocol;
	if (entry != NULL) { /* always: the header chose a protocol of this build */
		entry->reset(&dev->data);
	}
}

/* Version 4: the exact protocol name of a protocol of this build (Flipper
 * nfc_card_load_unified).
 */
static int device_type_unified(struct mimc_card_parser *p, const struct mimc_kv_line *l)
{
	int ret = -ENOTSUP;

	for (uint8_t pr = 0U; (ret != 0) && (pr < MIMC_PROTOCOL_COUNT); pr++) {
		const char *name = mimc_protocol_name(pr);

		if ((name != NULL) && mimc_kv_value_is(l, name)) {
			use_protocol(p->dev, pr);
			ret = 0;
		}
	}
	return ret;
}

/* Versions 2-3: the Flipper Zero firmware's per-protocol verify() on legacy names: "UID" is
 * 3A; an Ultralight device name ("NTAG215", ...) is Ultralight with that type
 * (the line goes to its loader, which sets the type). The names are the
 * protocols' own (their file hooks); a name no protocol knows goes to the
 * protocol that takes any other name.
 */
static int device_type_legacy(struct mimc_card_parser *p, const struct mimc_kv_line *l)
{
	int ret = -ENOTSUP;
	uint8_t fallback = MIMC_PROTOCOL_INVALID;

	for (uint8_t pr = 0U; (ret != 0) && (pr < MIMC_PROTOCOL_COUNT); pr++) {
		const struct mimc_protocol_file_ops *ops = mimc_protocol_file_ops_of(pr);

		if (ops == NULL) {
			continue;
		}
		if ((ops->legacy_name != NULL) &&
		    mimc_kv_value_is(l, ops->legacy_name)) {
			use_protocol(p->dev, pr);
			ret = 0;
		} else if (ops->legacy_fallback) {
			fallback = pr;
		} else {
			/* a protocol with no legacy name */
		}
	}
	if ((ret != 0) && (fallback != MIMC_PROTOCOL_INVALID) &&
	    !mimc_kv_value_is(l, mimc_protocol_name(fallback))) {
		use_protocol(p->dev, fallback);
		ret = mimc_protocol_file_ops_of(fallback)->load_line(&p->dev->data, l, p->version,
								    &p->req);
		ret = (ret == 0) ? 0 : -ENOTSUP;
	}
	return ret;
}

static int header_line(struct mimc_card_parser *p, const struct mimc_kv_line *l)
{
	uint32_t v = 0U;
	int ret = -EBADMSG;

	switch (p->state) {
	case ST_FILETYPE:
		if (mimc_kv_key_is(l, KEY_FILETYPE) && mimc_kv_value_is(l, FILE_HEADER)) {
			p->state = ST_VERSION;
			ret = 0;
		}
		break;
	case ST_VERSION:
		if (mimc_kv_key_is(l, KEY_VERSION)) {
			/* mimc_kv_u32 writes v: not the right operand of && (MISRA 13.5) */
			if (mimc_kv_u32(l, &v) == 0) {
				ret = ((v >= VERSION_MIN) && (v <= VERSION_CURRENT)) ? 0 : -ENOTSUP;
			}
		}
		if (ret == 0) {
			p->version = v;
			p->state = ST_TYPE;
		}
		break;
	default: /* ST_TYPE */
		if (mimc_kv_key_is(l, KEY_DEVICE_TYPE)) {
			ret = (p->version >= VERSION_CURRENT) ? device_type_unified(p, l)
							      : device_type_legacy(p, l);
		}
		if (ret == 0) {
			p->state = ST_BODY;
		}
		break;
	}
	return ret;
}

static int body_line(struct mimc_card_parser *p, const struct mimc_kv_line *l)
{
	struct mimc_card *dev = p->dev;
	const struct mimc_protocol_file_ops *ops = mimc_protocol_file_ops_of(dev->protocol);
	int ret;

	if (mimc_kv_key_is(l, KEY_FILETYPE) || mimc_kv_key_is(l, KEY_DEVICE_TYPE)) {
		ret = -EBADMSG; /* a header key again */
	} else if (mimc_kv_key_is(l, KEY_VERSION) &&
		   ((ops == NULL) || !ops->own_version_key)) {
		ret = -EBADMSG; /* a header key again */
	} else if (ops == NULL) {
		ret = -ENOTSUP; /* unreachable: the header chose a protocol of this build */
	} else {
		ret = ops->load_line(&dev->data, l, p->version, &p->req);
	}
	if (ret == -ENOENT) {
		ret = 0; /* unknown key: skipped, as Flipper */
	} else if (ret == -ENOSPC) {
		ret = -ENOTSUP; /* a page beyond this build's page array */
	} else {
		/* 0 or -EBADMSG */
	}
	return ret;
}

#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
/* The seam takes every key that starts with "Test stream". */
static bool is_test_key(const struct mimc_kv_line *l)
{
	static const char k[] = MIMC_DEVICE_TEST_STREAM_KEY;
	bool match = (l->key_len >= (sizeof(k) - 1U));

	for (size_t i = 0U; match && (i < (sizeof(k) - 1U)); i++) {
		match = (l->key[i] == k[i]);
	}
	return match;
}
#endif

/* The streamed key, as a line view with an empty value. */
static struct mimc_kv_line stream_key(const struct mimc_card_parser *p)
{
	struct mimc_kv_line l = {
		.key = p->key,
		.key_len = p->key_len,
		.value = &p->key[p->key_len],
		.value_len = 0U,
	};

	return l;
}

/* The protocol's load_hex_begin (the test seam's key first): 0 with *dst,
 * *cap set (dst NULL: consume, keep nothing); -ENOENT a key it does not know;
 * -EMSGSIZE a key of its that is never long; -EBADMSG. */
static int hex_begin(struct mimc_card_parser *p, const struct mimc_kv_line *key, uint8_t **dst,
		     size_t *cap)
{
	struct mimc_card *dev = p->dev;
	const struct mimc_protocol_file_ops *ops = mimc_protocol_file_ops_of(dev->protocol);
	int ret;

#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
	if (is_test_key(key)) {
		*dst = test_stream.in;
		*cap = test_stream.cap;
		return 0;
	}
#endif
	if (ops != NULL) {
		ret = ops->load_hex_begin(&dev->data, key, dst, cap, &p->req);
	} else {
		ret = -ENOENT; /* unreachable: the header chose a protocol of this build */
	}
	return ret;
}

static int hex_end(struct mimc_card_parser *p, const struct mimc_kv_line *key, size_t n)
{
	struct mimc_card *dev = p->dev;
	const struct mimc_protocol_file_ops *ops = mimc_protocol_file_ops_of(dev->protocol);
	int ret;

#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
	if (is_test_key(key)) {
		test_stream.loaded = n;
		return (n > test_stream.cap) ? -ENOTSUP : 0;
	}
#endif
	if (ops != NULL) {
		ret = ops->load_hex_end(&dev->data, key, n, &p->req);
	} else {
		ret = -EBADMSG;
	}
	return ret;
}

static bool is_blank(char c)
{
	return (c == ' ') || (c == '\t') || (c == '\r');
}

/* Decode streamed hex ("XX XX ..."): two digits a byte, blanks between,
 * a digit may be cut by a part (p->nibble). Bytes past p->cap are counted,
 * not stored (n stops at cap + 1: the value does not fit). */
static int stream_hex(struct mimc_card_parser *p, const char *s, size_t len)
{
	int ret = 0;

	for (size_t i = 0U; (ret == 0) && (i < len); i++) {
		const int v = mimc_kv_hex_digit(s[i]);

		if (is_blank(s[i]) && (p->hex != HEX_HALF)) {
			p->hex = HEX_START;
		} else if ((v < 0) || (p->hex == HEX_AFTER)) {
			ret = -EBADMSG; /* not hex, a lone digit, or three digits */
		} else if (p->hex == HEX_START) {
			p->nibble = (uint8_t)v;
			p->hex = HEX_HALF;
		} else {
			if (p->n < p->cap) {
				p->dst[p->n] = (uint8_t)(((uint32_t)p->nibble << 4U) | (uint32_t)v);
			}
			if (p->n <= p->cap) {
				p->n++;
			}
			p->hex = HEX_AFTER;
		}
	}
	return ret;
}

/* Copy the key of @p l, ask where its value goes and get ready to stream.
 * @return 0 streaming (p->part = PART_STREAM); 1 skip the line (unknown
 *         key); -EMSGSIZE / -EBADMSG / the protocol's error */
static int stream_open(struct mimc_card_parser *p, const struct mimc_kv_line *l)
{
	uint8_t *dst = NULL;
	size_t cap = 0U;
	int ret;

	if (mimc_kv_key_is(l, KEY_FILETYPE) || mimc_kv_key_is(l, KEY_VERSION) ||
	    mimc_kv_key_is(l, KEY_DEVICE_TYPE)) {
		ret = -EBADMSG; /* a header key again */
	} else {
		/* The protocol sees the key in the caller's part: an unknown key
		 * of any length is skipped (N1); only a streamed key is copied,
		 * and it must fit MIMC_DEVICE_KEY_MAX (hex_end needs it). */
		ret = hex_begin(p, l, &dst, &cap);
		if ((ret == 0) && (l->key_len > MIMC_DEVICE_KEY_MAX)) {
			ret = -EMSGSIZE;
		} else if (ret == 0) {
			(void)memcpy(p->key, l->key, l->key_len);
			p->key_len = (uint8_t)l->key_len;
		} else {
			/* -ENOENT, -EMSGSIZE, the protocol's error */
		}
	}
	if (ret == -ENOENT) {
		p->part = PART_SKIP; /* a key this protocol does not know */
		ret = 1;
	} else if (ret == 0) {
		p->dst = dst;
		p->cap = (dst != NULL) ? cap : 0U;
		p->n = 0U;
		p->hex = HEX_START;
		p->part = PART_STREAM;
	} else {
		/* -EMSGSIZE (never long), -EBADMSG, the protocol's error */
	}
	return ret;
}

static int stream_close(struct mimc_card_parser *p)
{
	const struct mimc_kv_line key = stream_key(p);
	int ret = -EBADMSG; /* a lone last digit */

	if (p->hex != HEX_HALF) {
		ret = hex_end(p, &key, p->n);
	}
	return ret;
}

/* A body line mimc_kv_parse_line refuses (no "Key:"): -EBADMSG, except the
 * text lines of a FeliCa "Directory Tree" value (felica_load_skip_line):
 * those are skipped. Any line that parses as a key ends the tree. */
static int body_continuation(const struct mimc_card_parser *p)
{
	int ret = -EBADMSG;

	if (p->state == ST_BODY) {
		const struct mimc_protocol_file_ops *ops =
			mimc_protocol_file_ops_of(p->dev->protocol);

		if ((ops != NULL) && (ops->skip_line != NULL)) {
			ret = ops->skip_line(&p->req);
		}
	}
	return ret;
}

/* One whole line (at most MIMC_DEVICE_LINE_MAX content bytes). */
static int parse_whole(struct mimc_card_parser *p, const char *line, size_t len)
{
	struct mimc_kv_line l;
	int ret;

	if (content_len(line, len) > MIMC_DEVICE_LINE_MAX) {
		ret = -EMSGSIZE;
	} else {
		ret = mimc_kv_parse_line(line, len, &l);
		if (ret == -ENODATA) {
			ret = 0; /* blank or comment */
		} else if (ret != 0) {
			ret = body_continuation(p);
		} else if (p->state != ST_BODY) {
			ret = header_line(p, &l);
		}
#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
		else if (is_test_key(&l)) {
			/* the seam's value, short: the same streamer */
			ret = stream_open(p, &l);
			if (ret == 0) {
				ret = stream_hex(p, l.value, l.value_len);
			}
			if (ret == 0) {
				ret = stream_close(p);
			}
			p->part = PART_IDLE;
		}
#endif
		else {
			ret = body_line(p, &l);
		}
	}
	return ret;
}

/* The first part of a long line: its first MIMC_DEVICE_LINE_MAX bytes. A
 * comment is skipped anywhere; before "Device type" the line is refused;
 * in the body the key decides (stream_open). */
static int long_line_start(struct mimc_card_parser *p, const char *part, size_t len)
{
	const char *colon = memchr(part, ':', len);
	struct mimc_kv_line l;
	size_t head = 0U;
	int ret = mimc_kv_parse_line(part, len, &l); /* a comment: -ENODATA */

	if (ret == -ENODATA) {
		p->part = PART_SKIP;
		ret = 0;
	} else if ((p->state != ST_BODY) || (colon == NULL)) {
		ret = -EMSGSIZE; /* a header line, or no "Key:" in the first part */
	} else {
		const ptrdiff_t d = colon - part; /* >= 0: colon is in part */

		head = (size_t)d + 1U;
		ret = mimc_kv_parse_line(part, head, &l);
		ret = (ret == 0) ? stream_open(p, &l) : -EBADMSG; /* empty key */
		if (ret == 1) {
			ret = 0; /* skipped */
		} else if (ret == 0) {
			ret = stream_hex(p, &part[head], len - head);
		} else {
			/* refused */
		}
	}
	return ret;
}

void mimc_card_parse_begin(struct mimc_card_parser *p, struct mimc_card *dev)
{
	__ASSERT_NO_MSG((p != NULL) && (dev != NULL));

	(void)memset(p, 0, sizeof(*p));
	p->dev = dev;
	p->state = ST_FILETYPE;
	mimc_card_reset(dev);
}

#if defined(CONFIG_ASSERT)
/* The parts contract: at most MIMC_DEVICE_LINE_MAX bytes, no '\n'. */
static bool part_ok(const char *part, size_t len)
{
	bool ok = (len <= MIMC_DEVICE_LINE_MAX);

	for (size_t i = 0U; ok && (i < len); i++) {
		ok = (part[i] != '\n');
	}
	return ok;
}
#endif

int mimc_card_parse_part(struct mimc_card_parser *p, const char *part, size_t len, bool eol)
{
	bool first;
	int ret;

	__ASSERT_NO_MSG((p != NULL) && (p->dev != NULL) && ((part != NULL) || (len == 0U)));
	first = (p->part == PART_IDLE);
	/* The parts contract: at most MIMC_DEVICE_LINE_MAX bytes and no
	 * '\n' in a part; only a whole line in one part may be longer (it is
	 * refused below) or end in its "\n". */
#if defined(CONFIG_ASSERT)
	{
		const bool contract = part_ok(part, len); /* not in the ||: MISRA 13.5 */

		__ASSERT((first && eol) || contract,
			 "a part over MIMC_DEVICE_LINE_MAX or holding a line ending");
	}
#endif

	if (first) {
		p->line_no++;
	}
	if (p->state == ST_FAILED) {
		ret = p->error;
	} else if (first && eol) {
		ret = parse_whole(p, part, len); /* a whole line, parsed in place */
	} else if (first) {
		ret = long_line_start(p, part, len);
	} else if (p->part == PART_STREAM) {
		ret = stream_hex(p, part, len);
	} else {
		ret = 0; /* PART_SKIP */
	}
	if ((ret == 0) && eol && (p->part == PART_STREAM)) {
		ret = stream_close(p);
	}
	if ((ret != 0) && (p->state != ST_FAILED)) {
		ret = fail(p, ret);
	}
	if (eol) {
		p->part = PART_IDLE;
	} else if (p->state == ST_FAILED) {
		p->part = PART_FAILED; /* drop the rest of this line */
	} else {
		/* streaming or skipping goes on */
	}
	return ret;
}

int mimc_card_parse_line(struct mimc_card_parser *p, const char *line, size_t len)
{
	return mimc_card_parse_part(p, line, len, true);
}

int mimc_card_parse_end(struct mimc_card_parser *p)
{
	int ret;

	__ASSERT_NO_MSG((p != NULL) && (p->dev != NULL));

	if (p->part != PART_IDLE) {
		(void)mimc_card_parse_part(p, "", 0U, true); /* a last part without eol */
	}
	if (p->state == ST_FAILED) {
		ret = p->error;
	} else if (p->state != ST_BODY) {
		ret = fail(p, -EBADMSG); /* header incomplete */
	} else {
		const struct mimc_protocol_file_ops *ops =
			mimc_protocol_file_ops_of(p->dev->protocol);

		if (ops != NULL) {
			ret = ops->load_check(&p->req, &p->dev->data);
		} else {
			ret = -EBADMSG;
		}
		if (ret != 0) {
			ret = fail(p, ret);
		}
	}
	return ret;
}

uint32_t mimc_card_parse_error_line(const struct mimc_card_parser *p)
{
	__ASSERT_NO_MSG(p != NULL);

	return p->error_line;
}

/* "# Device type can be <name>, <name>": this build's protocols, in
 * NFC_PROTOCOL_* order (Flipper lists its nfc_devices[]). */
static int save_types_comment(mimc_line_sink sink, void *ctx)
{
	const char *parts[TYPE_PARTS];
	size_t n = 0U;

	parts[n] = "Device type can be ";
	n++;
	for (uint8_t pr = 0U; pr < MIMC_PROTOCOL_COUNT; pr++) {
		const char *name = mimc_protocol_name(pr);

		if (name != NULL) {
			if (n > 1U) {
				parts[n] = ", ";
				n++;
			}
			parts[n] = name;
			n++;
		}
	}
	return mimc_kv_write_comment(sink, ctx, parts, n);
}

static int save_protocol(const struct mimc_card *dev, mimc_line_sink sink, void *ctx)
{
	const struct mimc_protocol_file_ops *ops = mimc_protocol_file_ops_of(dev->protocol);

	return (ops != NULL) ? ops->save(&dev->data, sink, ctx) : -EINVAL;
}

int mimc_card_serialize(const struct mimc_card *dev, mimc_line_sink sink, void *ctx)
{
	static const char *const uid_comment[1] = {KEY_UID " is common for all formats"};
	const char *name;
	const uint8_t *uid;
	size_t uid_len = 0U;
	int ret;

	__ASSERT_NO_MSG((dev != NULL) && (sink != NULL));

	name = mimc_protocol_name(dev->protocol);
	uid = mimc_card_uid(dev, &uid_len);
	if ((name == NULL) || (uid == NULL)) {
		ret = -EINVAL; /* empty, or not a protocol of this build */
	} else {
		ret = mimc_kv_write_str(sink, ctx, KEY_FILETYPE, FILE_HEADER);
	}
	if (ret == 0) {
		ret = mimc_kv_write_u32(sink, ctx, KEY_VERSION, MIMC_KV_NO_INDEX, VERSION_CURRENT);
	}
	if (ret == 0) {
		ret = save_types_comment(sink, ctx);
	}
	if (ret == 0) {
		ret = mimc_kv_write_str(sink, ctx, KEY_DEVICE_TYPE, name);
	}
	if (ret == 0) {
		ret = mimc_kv_write_comment(sink, ctx, uid_comment, ARRAY_SIZE(uid_comment));
	}
	if (ret == 0) {
		ret = mimc_kv_write_hex(sink, ctx, KEY_UID, MIMC_KV_NO_INDEX, uid, uid_len);
	}
	if (ret == 0) {
		ret = save_protocol(dev, sink, ctx);
	}
#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
	if ((ret == 0) && (test_stream.out != NULL)) {
		ret = mimc_kv_write_hex_parts(sink, ctx, MIMC_DEVICE_TEST_STREAM_KEY,
					      test_stream.out, test_stream.n);
	}
#endif
	return ret;
}

#if defined(CONFIG_MIMC_DEVICE_TEST_STREAM)
void mimc_device_test_stream(uint8_t *in, size_t cap, const uint8_t *out, size_t n)
{
	test_stream.in = in;
	test_stream.cap = (in != NULL) ? cap : 0U;
	test_stream.out = out;
	test_stream.n = (out != NULL) ? n : 0U;
	test_stream.loaded = 0U;
}

size_t mimc_device_test_stream_loaded(void)
{
	return test_stream.loaded;
}
#endif
