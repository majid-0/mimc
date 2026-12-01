/*
 * Copyright 2026 Majid Ahmed
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "util/mimc_ndef_build.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include "util/mimc_util_test_support.h"

#define TLV_NDEF 0x03U
#define TLV_NULL 0x00U
#define TLV_TERM 0xFEU
#define TLV_LONG 0xFFU

#define REC_MB   0x80U
#define REC_ME   0x40U
#define REC_SR   0x10U
#define TNF_WKT  0x01U
#define TNF_MIME 0x02U

#define MSG_MAX  0xFFFEU
#define SR_MAX   255U
#define LANG_MAX 63U /* RTD-Text status bits 5..0 */

#define SSID_MAX 32U
#define PASS_MIN 8U
#define PASS_MAX 63U

/* NFC Forum RTD-URI identifier codes 0x01..0x1D, in code order (PR 4372 order). */
static const char *const uri_prefix[] = {
	"http://www.", "https://www.", "http://", "https://", "tel:", "mailto:",
	"ftp://anonymous:anonymous@", "ftp://ftp.", "ftps://", "sftp://", "smb://",
	"nfs://", "ftp://", "dav://", "news:", "telnet://", "imap:", "rtsp://", "urn:",
	"pop:", "sip:", "sips:", "tftp:", "btspp://", "btl2cap://", "btgoep://",
	"tcpobex://", "irdaobex://", "file://",
};
#define URI_PREFIX_COUNT ((uint8_t)(sizeof(uri_prefix) / sizeof(uri_prefix[0])))

/* Bounded length: false if @p s is NULL or longer than @p max. */
static bool str_len(const char *s, size_t max, size_t *len)
{
	size_t i = 0U;

	if (s == NULL) {
		return false;
	}
	while (s[i] != '\0') {
		i++;
		if (i > max) {
			return false;
		}
	}
	*len = i;
	return true;
}

/* TLV header size for a message of @p msg_len bytes (0xFF is the long-form marker). */
static size_t tlv_hdr(size_t msg_len)
{
	return (msg_len < TLV_LONG) ? 2U : 4U;
}

/* Checks the whole TLV size against cap before any write, then writes the TLV header
 * and record header at out; *pos is the payload offset. */
static int begin(uint8_t *out, size_t cap, uint8_t tnf, const char *type, uint8_t tlen,
		 size_t plen, size_t *pos)
{
	const bool sr = (plen <= SR_MAX);
	const size_t hdr = sr ? 3U : 6U; /* flags, type len, payload len */
	const size_t rec = hdr + (size_t)tlen + plen;
	size_t p = 0U;

	if (out == NULL) {
		return -EINVAL;
	}
	/* Defensive: inputs are bounded by MIMC_NDEF_BUILD_STR_MAX so this cannot fire today. */
	if ((rec > MSG_MAX) || ((tlv_hdr(rec) + rec + 1U) > cap)) {
		return -EMSGSIZE;
	}

	out[p++] = (uint8_t)TLV_NDEF;
	if (rec < TLV_LONG) {
		out[p++] = (uint8_t)rec;
	} else {
		out[p++] = (uint8_t)TLV_LONG;
		out[p++] = (uint8_t)(rec >> 8);
		out[p++] = (uint8_t)(rec & 0xFFU);
	}
	out[p++] = (uint8_t)(REC_MB | REC_ME | (sr ? REC_SR : 0U) | tnf);
	out[p++] = tlen;
	if (sr) {
		out[p++] = (uint8_t)plen;
	} else {
		out[p++] = (uint8_t)(plen >> 24);
		out[p++] = (uint8_t)(plen >> 16);
		out[p++] = (uint8_t)(plen >> 8);
		out[p++] = (uint8_t)(plen & 0xFFU);
	}
	(void)memcpy(&out[p], type, tlen);
	p += tlen;
	*pos = p;
	return 0;
}

int mimc_ndef_build_uri(const char *uri, uint8_t *out, size_t cap, size_t *n)
{
	size_t len = 0U;
	size_t p = 0U;
	size_t skip = 0U;
	uint8_t code = 0U;
	int ret;

	if ((n == NULL) || (uri == NULL) || (uri[0] == '\0')) {
		return -EINVAL;
	}
	if (!str_len(uri, MIMC_NDEF_BUILD_STR_MAX, &len)) {
		return -EMSGSIZE;
	}
	for (uint8_t i = 0U; i < URI_PREFIX_COUNT; i++) {
		const size_t pfx = strlen(uri_prefix[i]);

		if ((pfx <= len) && (strncmp(uri, uri_prefix[i], pfx) == 0)) {
			code = (uint8_t)(i + 1U);
			skip = pfx;
			break;
		}
	}
	ret = begin(out, cap, TNF_WKT, "U", 1U, 1U + (len - skip), &p);
	if (ret != 0) {
		return ret;
	}
	out[p++] = code;
	(void)memcpy(&out[p], &uri[skip], len - skip);
	p += len - skip;
	out[p++] = (uint8_t)TLV_TERM;
	*n = p;
	return 0;
}

int mimc_ndef_build_text(const char *text, const char *lang, uint8_t *out, size_t cap,
			size_t *n)
{
	size_t len = 0U;
	size_t llen = 0U;
	size_t p = 0U;
	const char *lg = (lang != NULL) ? lang : "en";
	int ret;
	const bool lang_ok = str_len(lg, LANG_MAX, &llen);

	if ((n == NULL) || (text == NULL) || (text[0] == '\0') || !lang_ok || (llen == 0U)) {
		return -EINVAL;
	}
	if (!str_len(text, MIMC_NDEF_BUILD_STR_MAX, &len)) {
		return -EMSGSIZE;
	}
	ret = begin(out, cap, TNF_WKT, "T", 1U, 1U + llen + len, &p);
	if (ret != 0) {
		return ret;
	}
	out[p++] = (uint8_t)llen; /* bit 7 = 0: UTF-8 */
	(void)memcpy(&out[p], lg, llen);
	p += llen;
	(void)memcpy(&out[p], text, len);
	p += len;
	out[p++] = (uint8_t)TLV_TERM;
	*n = p;
	return 0;
}

#if defined(CONFIG_MIMC_UTIL_TEST_SUPPORT)
static const char wsc_mime[] = "application/vnd.wfa.wsc";
#define WSC_MIME_LEN ((uint8_t)(sizeof(wsc_mime) - 1U))

/* WSC attribute: id(2) len(2) value. Returns bytes written. */
static size_t put_attr(uint8_t *o, uint16_t id, const void *v, size_t vlen)
{
	o[0] = (uint8_t)(id >> 8);
	o[1] = (uint8_t)(id & 0xFFU);
	o[2] = (uint8_t)(vlen >> 8);
	o[3] = (uint8_t)(vlen & 0xFFU);
	if (vlen > 0U) {
		(void)memcpy(&o[4], v, vlen);
	}
	return 4U + vlen;
}

int mimc_ndef_build_wifi_wpa2(const char *ssid, const char *pass, uint8_t *out, size_t cap,
			     size_t *n)
{
	static const uint8_t idx[] = {0x01U};
	static const uint8_t auth[] = {0x00U, 0x20U}; /* WPA2-Personal */
	static const uint8_t enc[] = {0x00U, 0x08U};  /* AES */
	static const uint8_t mac[] = {0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU};
	size_t slen = 0U;
	size_t plen = 0U;
	size_t cred;
	size_t p = 0U;
	bool ssid_ok;
	bool pass_ok;
	int ret;

	if ((n == NULL) || (ssid == NULL) || (pass == NULL)) {
		return -EINVAL;
	}
	ssid_ok = str_len(ssid, SSID_MAX, &slen);
	pass_ok = str_len(pass, PASS_MAX, &plen);
	if (!ssid_ok || !pass_ok || (slen == 0U) || (plen < PASS_MIN)) {
		return -EINVAL;
	}
	/* Credential value: index 5 + auth 6 + enc 6 + mac 10 + ssid hdr 4 + key hdr 4
	 * = 35 fixed bytes, plus the two strings. */
	cred = 35U + slen + plen;
	ret = begin(out, cap, TNF_MIME, wsc_mime, WSC_MIME_LEN, 4U + cred, &p);
	if (ret != 0) {
		return ret;
	}
	out[p++] = 0x10U; /* Credential attribute 0x100E, length patched in */
	out[p++] = 0x0EU;
	out[p++] = (uint8_t)(cred >> 8);
	out[p++] = (uint8_t)(cred & 0xFFU);
	p += put_attr(&out[p], 0x1026U, idx, sizeof(idx));
	p += put_attr(&out[p], 0x1045U, ssid, slen);
	p += put_attr(&out[p], 0x1003U, auth, sizeof(auth));
	p += put_attr(&out[p], 0x100FU, enc, sizeof(enc));
	p += put_attr(&out[p], 0x1027U, pass, plen);
	p += put_attr(&out[p], 0x1020U, mac, sizeof(mac));
	out[p++] = (uint8_t)TLV_TERM;
	*n = p;
	return 0;
}
#endif

int mimc_ndef_tlv_message(const uint8_t *tlv, size_t n, const uint8_t **msg, size_t *len)
{
	size_t i = 0U;

	if (((tlv == NULL) && (n > 0U)) || (msg == NULL) || (len == NULL)) {
		return -EINVAL;
	}
	while (i < n) {
		const uint8_t tag = tlv[i];
		size_t vlen;
		size_t hdr;

		if (tag == TLV_NULL) {
			i++;
			continue;
		}
		if (tag == TLV_TERM) {
			break;
		}
		if ((i + 2U) > n) {
			return -EBADMSG;
		}
		if (tlv[i + 1U] == TLV_LONG) {
			if ((i + 4U) > n) {
				return -EBADMSG;
			}
			vlen = ((size_t)tlv[i + 2U] << 8) | tlv[i + 3U];
			hdr = 4U;
		} else {
			vlen = tlv[i + 1U];
			hdr = 2U;
		}
		if (vlen > (n - i - hdr)) {
			return -EBADMSG;
		}
		if (tag == TLV_NDEF) {
			*msg = &tlv[i + hdr];
			*len = vlen;
			return 0;
		}
		i += hdr + vlen;
	}
	return -EBADMSG;
}
