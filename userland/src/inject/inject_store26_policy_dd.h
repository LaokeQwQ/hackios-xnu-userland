// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

#ifndef INJECT_STORE26_POLICY_DD_H
#define INJECT_STORE26_POLICY_DD_H


/*
 * v58-wave11: Session-bound GUID (12-hex MAC or 40-hex iOS deviceGUID) parser,
 * winning buyProduct auth-header & structural body-key allowlists (zero PII).
 */
static inline bool
rw_dd_parse_hw_tail4_hex(const char *raw, uint8_t tail4_out[4], char clean_out[41], size_t *hex_len_out)
{
	static const char k_hex[] = "0123456789ABCDEF";
	uint8_t nibbles[40];
	size_t n = 0u;

	if (clean_out != NULL) {
		clean_out[0] = '\0';
	}
	if (hex_len_out != NULL) {
		*hex_len_out = 0u;
	}
	if (raw == NULL) {
		return false;
	}
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (i >= 64u) {
			return false;
		}
		if (c == ':' || c == '-') {
			continue;
		}
		int v = rw_dd_hex_nibble(c);
		if (v < 0 || n >= 40u) {
			return false;
		}
		nibbles[n++] = (uint8_t)v;
	}
	if (n != 12u && n != 24u && n != 32u && n != 40u) {
		return false;
	}
	size_t nbytes = n / 2u;
	for (size_t i = 0u; i < nbytes; i++) {
		uint8_t b = (uint8_t)((nibbles[i * 2u] << 4) | nibbles[i * 2u + 1u]);
		if (clean_out != NULL) {
			clean_out[i * 2u] = k_hex[b >> 4];
			clean_out[i * 2u + 1u] = k_hex[b & 0x0fu];
		}
		if (tail4_out != NULL && i >= (nbytes - 4u)) {
			tail4_out[i - (nbytes - 4u)] = b;
		}
	}
	if (clean_out != NULL) {
		clean_out[n] = '\0';
	}
	if (hex_len_out != NULL) {
		*hex_len_out = n;
	}
	return true;
}

static inline void
rw_dd_build_serial_bytes_tail4(const uint8_t tail4[4], uint8_t out9[9])
{
	static const uint8_t k_prefix[5] = { 0x54u, 0xc8u, 0xb0u, 0xa9u, 0x88u };
	if (tail4 == NULL || out9 == NULL) {
		return;
	}
	memcpy(out9, k_prefix, 5u);
	memcpy(out9 + 5u, tail4, 4u);
}

static inline bool
rw_dd_is_buy_product_path(const char *path)
{
	if (path == NULL) {
		return false;
	}
	return strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0 ||
	    strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0;
}

static inline __attribute__((unused)) bool
rw_dd_is_download_capture_path(const char *path)
{
	if (path == NULL || path[0] == '\0') {
		return false;
	}
	if (rw_dd_is_buy_product_path(path)) {
		return true;
	}
	return strcmp(path, "/WebObjects/MZFinance.woa/wa/redownloadProduct") == 0 ||
	    strcmp(path, "/WebObjects/MZBuy.woa/wa/redownloadProduct") == 0 ||
	    strcmp(path, "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct") == 0 ||
	    strcmp(path, "/WebObjects/MZBuy.woa/wa/volumeStoreDownloadProduct") == 0 ||
	    strcmp(path, "/WebObjects/DownloadDispatch.woa/wa/ent/download") == 0 ||
	    strcmp(path, "/contentRestore") == 0 ||
	    strcmp(path, "/r/redownload") == 0 ||
	    strcmp(path, "/up/updateProduct") == 0 ||
	    strstr(path, "contentRestore") != NULL ||
	    strstr(path, "redownload") != NULL ||
	    strstr(path, "downloadProduct") != NULL ||
	    strstr(path, "buyProduct") != NULL ||
	    strstr(path, "updateProduct") != NULL;
}

static inline bool
rw_dd_is_cloneable_auth_header(const char *name)
{
	static const char *const k_allowed[] = {
		"X-Token",
		"X-Dsid",
		"iCloud-DSID",
		"X-Apple-ADSID",
		"X-Apple-GS-Token",
		"X-Apple-GS-Token-Identifier",
		"X-Apple-Store-Front",
		"X-Apple-Tz",
		"X-Apple-Client-Versions",
		"X-Apple-Client-Application",
		"X-Apple-I-MD",
		"X-Apple-I-MD-M",
		"X-Apple-I-MD-RINFO",
		"X-Apple-I-MD-LU",
		"X-Apple-I-SRL-NO",
		"X-MMe-Client-Info",
		"X-Mme-Device-Id",
		"Accept-Language",
		"X-Apple-Requesting-Process",
		"X-Apple-Issuing-Process",
	};
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
		if (rw_dd_str_eq_ci(name, k_allowed[i])) {
			return true;
		}
	}
	return false;
}

static inline bool
rw_dd_is_safe_req_body_key(const char *key)
{
	static const char *const k_safe[] = {
		"salableAdamId", "pricingParameters", "productType", "needDiv",
		"guid", "kbsync", "sbsync", "serialNumber",
		"buyWithoutAuthorization", "hasDoneAgeCheck", "hasAskedToFulfillPreorder",
		"appExtVrsId", "externalVersionId", "creditDisplay", "price",
		"origPage", "origPageLocation", "mtEventTime", "isRedownload",
		"ageCheck", "deviceId", "machineName", "vid",
		"hasAppThinning", "clientCorrelationKey", "pg", "quantity",
		"bid", "bvrs", "appName", "offerName",
		"hasConfirmedDownload", "requestType", "isFree", "isUpdate", "isInApp",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_safe) / sizeof(k_safe[0]); i++) {
		if (strcmp(key, k_safe[i]) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * v58-wave12: 23G90 appstored thinning-header strip (X-Apple-TA-Device / X-Apple-TA-OS-Version),
 * full buyProduct header cloning filter, zero-PII key-name sanitizer, Mescal sign strategy,
 * and self-contained RFC 3174 SHA-1 (zero deprecated CommonCrypto warnings, zero PrivateFrameworks).
 */
typedef enum {
	RW_DD_SIGN_NONE = 0,
	RW_DD_SIGN_AMS_BAG = 1,
	RW_DD_SIGN_SHA1_20 = 2,
} rw_dd_sign_mode_t;

static inline bool
rw_dd_has_prefix_ci(const char *s, const char *pfx)
{
	if (s == NULL || pfx == NULL) {
		return false;
	}
	while (*pfx != '\0') {
		if (*s == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)*s) != rw_dd_ascii_tolower((unsigned char)*pfx)) {
			return false;
		}
		s++;
		pfx++;
	}
	return true;
}

static inline bool
rw_dd_is_thinning_header(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_dd_str_eq_ci(name, "X-Apple-TA-Device") ||
	    rw_dd_str_eq_ci(name, "X-Apple-TA-OS-Version") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-TA-") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-Thinning") ||
	    rw_dd_has_prefix_ci(name, "X-Apple-Asset-Thinning");
}

static inline bool
rw_dd_is_thinning_param_key(const char *key)
{
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	return rw_dd_str_eq_ci(key, "variant-id") ||
	    rw_dd_str_eq_ci(key, "variantId") ||
	    rw_dd_str_eq_ci(key, "variant_id") ||
	    rw_dd_str_eq_ci(key, "thinning-variant") ||
	    rw_dd_str_eq_ci(key, "thinningVariant") ||
	    rw_dd_str_eq_ci(key, "device-variant") ||
	    rw_dd_str_eq_ci(key, "deviceVariant") ||
	    rw_dd_str_eq_ci(key, "hasAppThinning") ||
	    rw_dd_str_eq_ci(key, "appThinning");
}

static inline const char *
rw_dd_choose_effective_guid(const char *kbsync_guid, const char *win_guid_raw,
    bool prefer_matched_kbsync)
{
	bool has_kb = (kbsync_guid != NULL && kbsync_guid[0] != '\0');
	bool has_win = (win_guid_raw != NULL && win_guid_raw[0] != '\0');
	if (prefer_matched_kbsync) {
		return has_kb ? kbsync_guid : (has_win ? win_guid_raw : "");
	}
	return has_win ? win_guid_raw : (has_kb ? kbsync_guid : "");
}

static inline bool
rw_dd_sanitize_key_name(const char *name, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (name == NULL || name[0] == '\0' || out == NULL || cap < 2u) {
		return false;
	}
	size_t len = 0u;
	while (name[len] != '\0') {
		unsigned char c = (unsigned char)name[len];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
		if (!ok || len >= 48u || len + 1u >= cap) {
			out[0] = '\0';
			return false;
		}
		out[len] = (char)c;
		len++;
	}
	out[len] = '\0';
	return len > 0u;
}

static inline bool
rw_dd_is_cloneable_buy_header(const char *name)
{
	static const char *const k_deny[] = {
		"Host", "Content-Length", "Content-Type", "Connection",
		"Keep-Alive", "Transfer-Encoding", "Proxy-Connection",
		"TE", "Trailer", "Upgrade", "Accept-Encoding",
		"Cookie", "User-Agent", "X-Apple-ActionSignature",
		"X-Apple-AMD", "X-Apple-AMD-M", "X-Apple-AMD-RINFO",
		"X-Apple-MD", "X-Apple-MD-M",
		"X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-RINFO", "X-Apple-I-MD-LU",
	};
	char clean[64];
	if (!rw_dd_sanitize_key_name(name, clean, sizeof(clean))) {
		return false;
	}
	if (rw_dd_is_thinning_header(clean)) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_deny) / sizeof(k_deny[0]); i++) {
		if (rw_dd_str_eq_ci(clean, k_deny[i])) {
			return false;
		}
	}
	return true;
}

static inline rw_dd_sign_mode_t
rw_dd_select_sign_mode(bool has_bag, int attempt)
{
	if (attempt <= 0) {
		return has_bag ? RW_DD_SIGN_AMS_BAG : RW_DD_SIGN_SHA1_20;
	}
	if (attempt == 1) {
		return has_bag ? RW_DD_SIGN_SHA1_20 : RW_DD_SIGN_NONE;
	}
	return RW_DD_SIGN_NONE;
}

/*
 * v58-w58l: Cold-restart & /contentRestore Stage 6 recovery invariants:
 * - Always enter Stage 6 when any live iOS identity/bag/cookie/body context exists
 *   (covers cold-restarted appstored resuming an interrupted AppInstallDownloadTask).
 * - Real iOS MZBuy.woa/wa/buyProduct requires Base64 <string> kbsync (kb_t=str) and
 *   omits Mac Configurator 9-byte serialNumber (sending <data> kbsync + Mac serial
 *   triggered Error 1004 on /contentRestore).
 * - Apple also places dpInfo inside songList[0].sinfs[i].dpInfo (23G90 0x10035b460).
 * - Never let downloaddispatch.itunes.apple.com overwrite a captured *-buy raw Cookie.
 */
static inline bool
rw_dd_should_run_stage6(bool has_win_body, bool has_ios_ua, bool has_cookie, bool has_bag)
{
	return has_win_body || has_ios_ua || has_cookie || has_bag;
}

static inline bool
rw_dd_ios_buy_kbsync_as_data(bool is_ios_mzbuy)
{
	return !is_ios_mzbuy;
}

static inline bool
rw_dd_ios_buy_include_mac_serial(bool is_ios_mzbuy)
{
	return !is_ios_mzbuy;
}

static inline size_t
rw_dd_combined_dp_len(size_t top_dp_len, size_t sinf_dp_len)
{
	return (top_dp_len > 0u) ? top_dp_len : sinf_dp_len;
}

static inline bool
rw_dd_should_overwrite_buy_cookie(bool is_buy_host, bool has_existing_buy_cookie)
{
	return is_buy_host || !has_existing_buy_cookie;
}

static inline uint32_t
rw_dd_rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static inline void
rw_dd_sha1_block(uint32_t state[5], const uint8_t blk[64])
{
	uint32_t w[80];
	for (unsigned i = 0u; i < 16u; i++) {
		w[i] = ((uint32_t)blk[i * 4u] << 24) |
		    ((uint32_t)blk[i * 4u + 1u] << 16) |
		    ((uint32_t)blk[i * 4u + 2u] << 8) |
		    (uint32_t)blk[i * 4u + 3u];
	}
	for (unsigned i = 16u; i < 80u; i++) {
		w[i] = rw_dd_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}
	uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
	for (unsigned i = 0u; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u) {
			f = (b & c) | ((~b) & d);
			k = 0x5A827999u;
		} else if (i < 40u) {
			f = b ^ c ^ d;
			k = 0x6ED9EBA1u;
		} else if (i < 60u) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8F1BBCDCu;
		} else {
			f = b ^ c ^ d;
			k = 0xCA62C1D6u;
		}
		uint32_t tmp = rw_dd_rotl32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = rw_dd_rotl32(b, 30u);
		b = a;
		a = tmp;
	}
	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
}

static inline void
rw_dd_sha1(const uint8_t *data, size_t len, uint8_t out20[20])
{
	uint32_t state[5] = {
		0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
	};
	if (out20 == NULL) {
		return;
	}
	if (data == NULL) {
		len = 0u;
	}
	size_t off = 0u;
	while (len - off >= 64u) {
		rw_dd_sha1_block(state, data + off);
		off += 64u;
	}
	uint8_t tail[128];
	memset(tail, 0, sizeof(tail));
	size_t rem = len - off;
	if (rem > 0u) {
		memcpy(tail, data + off, rem);
	}
	tail[rem] = 0x80u;
	size_t padded = (rem < 56u) ? 64u : 128u;
	uint64_t bitlen = (uint64_t)len * 8ULL;
	for (unsigned i = 0u; i < 8u; i++) {
		tail[padded - 1u - i] = (uint8_t)((bitlen >> (i * 8u)) & 0xffu);
	}
	rw_dd_sha1_block(state, tail);
	if (padded == 128u) {
		rw_dd_sha1_block(state, tail + 64u);
	}
	for (unsigned i = 0u; i < 5u; i++) {
		out20[i * 4u] = (uint8_t)((state[i] >> 24) & 0xffu);
		out20[i * 4u + 1u] = (uint8_t)((state[i] >> 16) & 0xffu);
		out20[i * 4u + 2u] = (uint8_t)((state[i] >> 8) & 0xffu);
		out20[i * 4u + 3u] = (uint8_t)(state[i] & 0xffu);
	}
}

/*
 * v58-wave16: Monotonic exponential backoff / circuit breaker (shared for loopback
 * sapd/anisetted recovery and native fairplayd negative-cache storm suppression) +
 * main-thread synchronous timeout cap.
 */
typedef struct {
	uint32_t fail_streak;
	int64_t  until_ms;
} rw_backoff_state_t;

static inline __attribute__((unused)) bool
rw_backoff_is_open(const rw_backoff_state_t *b, int64_t now_ms)
{
	if (b == NULL || b->fail_streak == 0u || b->until_ms <= 0LL) {
		return false;
	}
	return now_ms < b->until_ms;
}

static inline __attribute__((unused)) int64_t
rw_backoff_record_failure(rw_backoff_state_t *b, int64_t now_ms, int64_t base_ms, int64_t max_ms)
{
	if (b == NULL || base_ms <= 0LL || max_ms < base_ms) {
		return 0LL;
	}
	if (b->fail_streak < 16u) {
		b->fail_streak++;
	}
	int64_t delay = base_ms;
	for (uint32_t i = 1u; i < b->fail_streak; i++) {
		if (delay >= max_ms / 2LL) {
			delay = max_ms;
			break;
		}
		delay *= 2LL;
	}
	if (delay > max_ms) {
		delay = max_ms;
	}
	b->until_ms = (now_ms <= INT64_MAX - delay) ? (now_ms + delay) : INT64_MAX;
	return delay;
}

static inline __attribute__((unused)) void
rw_backoff_record_success(rw_backoff_state_t *b)
{
	if (b == NULL) {
		return;
	}
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}

static inline __attribute__((unused)) int64_t
rw_sync_effective_timeout_sec(int64_t requested_sec, bool is_main_thread)
{
	if (requested_sec <= 0LL) {
		return 0LL;
	}
	if (requested_sec > 60LL) {
		requested_sec = 60LL;
	}
	if (is_main_thread && requested_sec > 3LL) {
		return 3LL;
	}
	return requested_sec;
}

/*
 * v58-wave17: Startup console log coalescer, dyld add_image replay/filetype gate,
 * and routine-vs-error console verbosity decision helpers (zero heap, pure C).
 */
#define RW_STORE_MH_BUNDLE          8u
#define RW_STORE_IMG_ACT_NONE       0u
#define RW_STORE_IMG_ACT_PROBE_VFX  1u
#define RW_STORE_IMG_ACT_REHOOK     2u

typedef enum {
	RW_GRP_PAT = 0,
	RW_GRP_MESCAL,
	RW_GRP_SSV,
	RW_GRP_FP,
	RW_GRP_ACD,
	RW_GRP_ACD_AMS,
	RW_GRP_RP,
	RW_GRP_AMS,
	RW_GRP_ASD,
	RW_GRP_KC,
	RW_GRP_AK_APS,
	RW_GRP_AA,
	RW_GRP_AK_NAT,
	RW_GRP_AK_SVC,
	RW_GRP_AK_APC,
	RW_GRP_AK_REQ,
	RW_GRP_AMS_ANI,
	RW_GRP_AMS_KB,
	RW_GRP_IPA,
	RW_GRP_PASSD,
	RW_GRP_MAD,
	RW_GRP_VFX,
	RW_GRP_COUNT
} rw_store_hook_group_t;

typedef struct {
	uint16_t counts[RW_GRP_COUNT];
	uint32_t total_hooks;
} rw_store_boot_summary_t;

static inline __attribute__((unused)) bool
rw_store_verbose_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 || strcmp(env_val, "YES") == 0 ||
	       strcmp(env_val, "on") == 0 || strcmp(env_val, "ON") == 0;
}

static inline __attribute__((unused)) bool
rw_store_should_emit_routine_console(bool verbose, bool is_error)
{
	return is_error || verbose;
}

static inline __attribute__((unused)) uint32_t
rw_store_add_image_decide(bool in_register, bool is_passd, bool is_preferences,
    bool metal_vfx_hooked, uint32_t filetype, bool has_dylib_id, const char *base_name)
{
	if (in_register) {
		return RW_STORE_IMG_ACT_NONE;
	}
	uint32_t act = RW_STORE_IMG_ACT_NONE;
	if (!is_passd && !is_preferences && !metal_vfx_hooked && filetype == RW_STORE_MH_BUNDLE) {
		act |= RW_STORE_IMG_ACT_PROBE_VFX;
	}
	if (has_dylib_id && base_name != NULL &&
	    rw_image_base_wants_rehook(is_passd, is_preferences, base_name)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	return act;
}

static inline __attribute__((unused)) void
rw_store_boot_summary_init(rw_store_boot_summary_t *s)
{
	if (s != NULL) {
		memset(s, 0, sizeof(*s));
	}
}

static inline __attribute__((unused)) void
rw_store_boot_summary_record(rw_store_boot_summary_t *s, rw_store_hook_group_t grp, int cnt)
{
	if (s == NULL || cnt <= 0 || (unsigned)grp >= (unsigned)RW_GRP_COUNT) {
		return;
	}
	uint32_t add = (uint32_t)cnt;
	uint32_t cur = (uint32_t)s->counts[grp];
	if (cur + add > 65535u) {
		add = 65535u - cur;
	}
	s->counts[grp] = (uint16_t)(cur + add);
	if (s->total_hooks <= UINT32_MAX - add) {
		s->total_hooks += add;
	} else {
		s->total_hooks = UINT32_MAX;
	}
}

static inline __attribute__((unused)) size_t
rw_store_boot_summary_format(const rw_store_boot_summary_t *s, char *out, size_t cap)
{
	static const char *const k_names[RW_GRP_COUNT] = {
		"pat", "mescal", "ssv", "fp", "acd", "acd_ams", "rp", "ams", "asd", "kc",
		"ak_aps", "aa", "ak_nat", "ak_svc", "ak_apc", "ak_req", "ams_ani", "ams_kb",
		"ipa", "passd", "mad", "vfx"
	};
	if (out == NULL || cap == 0u) {
		return 0u;
	}
	out[0] = '\0';
	if (s == NULL || s->total_hooks == 0u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
			return 4u;
		}
		return 0u;
	}
	size_t pos = 0u;
	for (unsigned i = 0u; i < (unsigned)RW_GRP_COUNT; i++) {
		uint16_t c = s->counts[i];
		if (c == 0u) {
			continue;
		}
		const char *nm = k_names[i];
		size_t nlen = strlen(nm);
		char num[8];
		size_t dlen = 0u;
		uint16_t v = c;
		do {
			num[dlen++] = (char)('0' + (v % 10u));
			v = (uint16_t)(v / 10u);
		} while (v != 0u && dlen < sizeof(num));
		size_t need = (pos > 0u ? 1u : 0u) + nlen + 1u + dlen;
		if (pos + need >= cap) {
			break;
		}
		if (pos > 0u) {
			out[pos++] = ',';
		}
		memcpy(out + pos, nm, nlen);
		pos += nlen;
		out[pos++] = ':';
		while (dlen > 0u) {
			out[pos++] = num[--dlen];
		}
	}
	out[pos] = '\0';
	return pos;
}

/*
 * v58-wave20: Mach-O header bounds, quiet background boot banners, on-demand
 * storefront/VFX scoping, and skip-late-registration when daemon hooks are complete.
 */
#define RW_STORE_MH_MAGIC_64         0xfeedfacfu
#define RW_STORE_MAX_NCMDS           4096u
#define RW_STORE_MAX_SIZEOFCMDS      (4u * 1024u * 1024u)
#define RW_STORE_MIN_DYLIB_NAME_OFF  24u

static inline __attribute__((unused)) bool
rw_store_macho_header_valid(uint32_t magic, uint32_t ncmds, uint32_t sizeofcmds)
{
	if (magic != RW_STORE_MH_MAGIC_64) {
		return false;
	}
	if (ncmds == 0u || ncmds > RW_STORE_MAX_NCMDS) {
		return false;
	}
	if (sizeofcmds < 8u || sizeofcmds > RW_STORE_MAX_SIZEOFCMDS) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_store_dylib_name_offset_valid(uint32_t name_off, uint32_t cmdsize)
{
	return name_off >= RW_STORE_MIN_DYLIB_NAME_OFF && name_off < cmdsize;
}

static inline __attribute__((unused)) bool
rw_store_should_log_boot_banner(bool is_appstored, bool is_appstore, bool verbose)
{
	return is_appstored || is_appstore || verbose;
}

static inline __attribute__((unused)) bool
rw_store_should_log_fp_backoff(bool is_appstored, bool verbose)
{
	return is_appstored || verbose;
}

static inline __attribute__((unused)) bool
rw_store_proc_needs_storefront(bool is_store_proc)
{
	return is_store_proc;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_vfx(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Weather") == 0 ||
	       strcmp(proc, "WeatherWidget") == 0 ||
	       strcmp(proc, "weatherd") == 0 ||
	       strcmp(proc, "AppStore") == 0 ||
	       strcmp(proc, "WeatherPoster") == 0 ||
	       strcmp(proc, "SpringBoard") == 0;
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done)
{
	if (is_passd && passd_all_done) {
		return false;
	}
	if (is_preferences && pref_all_done) {
		return false;
	}
	if (is_akd && akd_all_done) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) uint32_t
rw_store_add_image_decide_v20(
    bool in_register,
    bool is_passd,
    bool is_preferences,
    bool wants_vfx,
    bool metal_vfx_hooked,
    bool hooks_complete,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	if (in_register) {
		return RW_STORE_IMG_ACT_NONE;
	}
	uint32_t act = RW_STORE_IMG_ACT_NONE;
	if (wants_vfx && !is_passd && !is_preferences && !metal_vfx_hooked &&
	    filetype == RW_STORE_MH_BUNDLE) {
		act |= RW_STORE_IMG_ACT_PROBE_VFX;
	}
	if (!hooks_complete && has_dylib_id && base_name != NULL &&
	    rw_image_base_wants_rehook(is_passd, is_preferences, base_name)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	return act;
}

/*
 * v58-wave21: Zero-IPC fairplayd daemon presence gate, narrow FairPlay XPC lookup
 * suppression (com.apple.fairplayd.{xpc,versioned,} only; never touches active
 * com.apple.fairplaydeviceidentityd), passd/itunescloudd FairPlay negative-cache
 * scoping, and AMSKeybag dsid==0 short-circuit when fairplayd is absent.
 */
static inline __attribute__((unused)) bool
rw_store_force_fp_probe_enabled(const char *env_val)
{
	return rw_store_verbose_enabled(env_val);
}

static inline __attribute__((unused)) bool
rw_fp_should_probe_native(bool daemon_files_present, bool force_probe, bool cb_open)
{
	if (!daemon_files_present && !force_probe) {
		return false;
	}
	return !cb_open;
}

static inline __attribute__((unused)) bool
rw_store_is_blocked_fairplay_xpc(bool fp_unavailable, const char *service_name)
{
	if (!fp_unavailable || service_name == NULL || service_name[0] == '\0') {
		return false;
	}
	return strcmp(service_name, "com.apple.fairplayd.xpc") == 0 ||
	       strcmp(service_name, "com.apple.fairplayd.versioned") == 0 ||
	       strcmp(service_name, "com.apple.fairplayd") == 0;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_fp_guard(bool is_store_proc, bool is_passd, bool is_itunescloudd)
{
	return is_store_proc || is_passd || is_itunescloudd;
}

static inline __attribute__((unused)) bool
rw_store_kb_should_call_orig(bool fp_can_probe)
{
	return fp_can_probe;
}

static inline __attribute__((unused)) bool
rw_store_image_wants_rehook_w21(
    bool is_passd,
    bool is_preferences,
    bool is_itunescloudd,
    const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	if (is_itunescloudd) {
		return strcmp(base, "AppleMediaServices") == 0 ||
		       strcmp(base, "StoreServices") == 0 ||
		       strcmp(base, "iTunesStore") == 0;
	}
	if (is_passd) {
		if (strcmp(base, "AppleMediaServices") == 0 ||
		    strcmp(base, "StoreServices") == 0 ||
		    strcmp(base, "PassKitCore") == 0) {
			return true;
		}
	}
	return rw_image_base_wants_rehook(is_passd, is_preferences, base);
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks_w21(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool is_itunescloudd,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done,
    bool itunescloudd_all_done)
{
	if (is_itunescloudd && itunescloudd_all_done) {
		return false;
	}
	return rw_store_should_register_late_hooks(
	    is_passd, is_preferences, is_akd,
	    passd_all_done, pref_all_done, akd_all_done);
}

/*
 * v58-wave22: LaunchDaemon-plist-only presence gate (stock APFS still retains
 * /usr/sbin/fairplayd* binaries even when LaunchDaemon plists are absent) +
 * C-level libxpc FairPlay IPC interception (bootstrap_look_up / bootstrap_look_up2 /
 * xpc_connection_create_mach_service) + expanded fp_guard_only process roster.
 */
#define RW_FP_BOOTSTRAP_UNKNOWN_SERVICE 1102

static inline __attribute__((unused)) bool
rw_proc_is_fp_guard_only(const char *proc)
{
	static const char *const k_procs[] = {
		"itunescloudd",
		"amsondevicestoraged",
		"adprivacyd",
		"promotedcontentd",
		"absd",
	};
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_procs) / sizeof(k_procs[0]); i++) {
		if (strcmp(proc, k_procs[i]) == 0) {
			return true;
		}
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_proc_wants_fp_guard_w22(bool is_store_proc, bool is_passd, bool is_fp_guard_only)
{
	return rw_store_proc_wants_fp_guard(is_store_proc, is_passd, is_fp_guard_only);
}

static inline __attribute__((unused)) bool
rw_store_should_install_fp_ipc_hooks(
    bool is_store_proc,
    bool is_passd,
    bool is_fp_guard_only,
    bool fp_plist_present,
    bool force_probe)
{
	if (!rw_store_proc_wants_fp_guard_w22(is_store_proc, is_passd, is_fp_guard_only)) {
		return false;
	}
	return !fp_plist_present && !force_probe;
}

static inline __attribute__((unused)) bool
rw_store_should_short_circuit_bootstrap(bool fp_unavailable, const char *service_name)
{
	if (!fp_unavailable || service_name == NULL || service_name[0] != 'c') {
		return false;
	}
	return rw_store_is_blocked_fairplay_xpc(true, service_name);
}

static inline __attribute__((unused)) bool
rw_store_image_wants_rehook_w22(
    bool is_passd,
    bool is_preferences,
    bool is_fp_guard_only,
    const char *base)
{
	return rw_store_image_wants_rehook_w21(is_passd, is_preferences, is_fp_guard_only, base);
}

static inline __attribute__((unused)) bool
rw_store_should_register_late_hooks_w22(
    bool is_passd,
    bool is_preferences,
    bool is_akd,
    bool is_fp_guard_only,
    bool passd_all_done,
    bool pref_all_done,
    bool akd_all_done,
    bool fp_guard_only_all_done)
{
	return rw_store_should_register_late_hooks_w21(
	    is_passd, is_preferences, is_akd, is_fp_guard_only,
	    passd_all_done, pref_all_done, akd_all_done, fp_guard_only_all_done);
}

/*
 * FairPlay Route 3 SINF propagation helpers (pure C, zero heap):
 * AppInstallDownloadTask mutates pkg->_propertyValues in memory only without persisting
 * the rewritten Variant B SINF back to storeSystem.db, so AppInstallInstallTask reloads
 * Variant A's stale SINF from SQLite. We propagate the rewritten SINF via a bounded
 * in-memory cache plus a 0600 atomic disk fallback under /private/var/tmp (or appstored's
 * Caches dir) to survive daemon restarts between download and install.
 */
#define RW_DD_SINF_MIN_BYTES         64u
#define RW_DD_SINF_MAX_BYTES         65536u
#define RW_DD_SINF_CACHE_MAX_ENTRIES 32u
#define RW_DD_SINF_FILE_MAX_AGE_SEC  3600LL
#define RW_DD_SINF_DIR_PRIMARY       "/private/var/tmp"
#define RW_DD_SINF_DIR_FALLBACK      "/private/var/mobile/Library/Caches/com.apple.appstored"

static inline __attribute__((unused)) bool
rw_dd_sinf_size_valid(size_t len)
{
	return len >= RW_DD_SINF_MIN_BYTES && len <= RW_DD_SINF_MAX_BYTES;
}

static inline __attribute__((unused)) bool
rw_dd_sinf_format_path(const char *dir, uint64_t item_id, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (dir == NULL || dir[0] != '/' || item_id == 0ULL || out == NULL || cap < 32u) {
		return false;
	}
	size_t dlen = strlen(dir);
	while (dlen > 1u && dir[dlen - 1u] == '/') {
		dlen--;
	}
	int n = snprintf(out, cap, "%.*s/rw_sinf_%llu.bin",
	    (int)dlen, dir, (unsigned long long)item_id);
	if (n <= 0 || (size_t)n >= cap) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_dd_sinf_file_fresh(int64_t file_mtime, int64_t now_sec, int64_t max_age_sec)
{
	if (max_age_sec <= 0 || now_sec <= 0 || file_mtime <= 0) {
		return true;
	}
	int64_t delta = (now_sec >= file_mtime) ? (now_sec - file_mtime) : (file_mtime - now_sec);
	return delta <= max_age_sec;
}

/*
 * App Store capability compatibility toggle helpers (pure C, host-testable):
 * When /private/var/hakios_sapd/store_compat_all.txt enables high-tier reporting,
 * AppStore and appstored see A19 Pro (0x8150) + full gaming/Metal/camera/sensor
 * capabilities without altering global loader device-tree chip-id (0x8015), which
 * Camera/ARKit calibration in inject_torch26.c relies on.
 */
#define RW_STORE_COMPAT_FLAG_PATH "/private/var/hakios/store_compat_all.txt"
#define RW_STORE_COMPAT_CHIP_ID   0x8150LL

static inline __attribute__((unused)) bool
rw_store_compat_parse_flag(const char *s, size_t len)
{
	if (s == NULL || len == 0u) {
		return false;
	}
	size_t i = 0u;
	while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
		i++;
	}
	size_t j = len;
	while (j > i && (s[j - 1u] == ' ' || s[j - 1u] == '\t' || s[j - 1u] == '\r' || s[j - 1u] == '\n' || s[j - 1u] == '\0')) {
		j--;
	}
	size_t n = j - i;
	if (n == 1u && s[i] == '1') {
		return true;
	}
	if (n == 2u && (s[i] == 'o' || s[i] == 'O') && (s[i + 1u] == 'n' || s[i + 1u] == 'N')) {
		return true;
	}
	if (n == 3u && (s[i] == 'y' || s[i] == 'Y') && (s[i + 1u] == 'e' || s[i + 1u] == 'E') && (s[i + 2u] == 's' || s[i + 2u] == 'S')) {
		return true;
	}
	if (n == 4u && (s[i] == 't' || s[i] == 'T') && (s[i + 1u] == 'r' || s[i + 1u] == 'R') && (s[i + 2u] == 'u' || s[i + 2u] == 'U') && (s[i + 3u] == 'e' || s[i + 3u] == 'E')) {
		return true;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_store_compat_bool_override(const char *key, bool *out_val)
{
	static const char *const kTrueCaps[] = {
		"iphone-performance-gaming-tier",
		"iphone-ipad-minimum-performance-a12",
		"DeviceSupportsRaytracing",
		"DeviceSupportsMeshShaders",
		"DeviceSupportsMetalFX",
		"DeviceSupports10BitHDR",
		"DeviceSupportsHDR",
		"arm64",
		"arm64e",
		"64-bit-arm",
		"metal",
		"opengles-1",
		"opengles-2",
		"opengles-3",
		"arkit",
		"gamekit",
		"gyroscope",
		"accelerometer",
		"magnetometer",
		"front-facing-camera",
		"rear-facing-camera",
		"still-camera",
		"auto-focus-camera",
		"video-camera",
		"camera-flash",
		"wifi",
		"bluetooth",
		"bluetooth-le",
		"location-services",
		"gps",
		"nfc",
		"healthkit",
		"telephony",
		"sms",
		"microphone",
		"speaker",
		"peer-peer",
	};
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(kTrueCaps) / sizeof(kTrueCaps[0]); i++) {
		if (strcmp(key, kTrueCaps[i]) == 0) {
			if (out_val != NULL) {
				*out_val = true;
			}
			return true;
		}
	}
	return false;
}

#endif /* INJECT_STORE26_POLICY_DD_H */
