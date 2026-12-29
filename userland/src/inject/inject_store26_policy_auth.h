// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

#ifndef INJECT_STORE26_POLICY_AUTH_H
#define INJECT_STORE26_POLICY_AUTH_H

/* BEGIN RW_V54_AUTH_LOGIC */
typedef enum {
	RW_APS_ACTION_PASSTHROUGH = 0,
	RW_APS_ACTION_FAST_NIL = 1,
} rw_aps_action_t;

typedef enum {
	RW_AA_PROV_PASSTHROUGH = 0,
	RW_AA_PROV_NIL_NO_DSID = 1,
	RW_AA_PROV_RELAY_DICT = 2,
} rw_aa_prov_action_t;

typedef enum {
	RW_AMS_ANI_PASSTHROUGH = 0,
	RW_AMS_ANI_TYPE1_MD = 1,
	RW_AMS_ANI_TYPE2_AMD = 2,
} rw_ams_ani_mode_t;

typedef enum {
	RW_AMS_MD_PASSTHROUGH = 0,
	RW_AMS_MD_RETURN_HEADERS = 1,
	RW_AMS_MD_RETURN_EMPTY = 2,
} rw_ams_md_http_action_t;

static inline rw_aps_action_t
rw_akd_aps_token_decide(bool in_probe, bool has_ivars, bool has_queue, bool has_conn, bool has_token)
{
	if (in_probe || !has_ivars || !has_queue) {
		return RW_APS_ACTION_PASSTHROUGH;
	}
	if (has_conn && has_token) {
		return RW_APS_ACTION_PASSTHROUGH;
	}
	return RW_APS_ACTION_FAST_NIL;
}

static inline rw_aa_prov_action_t
rw_aa_dev_prov_decide(bool anisette_enabled, bool has_dsid_ivar, bool dsid_nonnil,
    size_t mid_len, size_t otp_len)
{
	if (!anisette_enabled) {
		return RW_AA_PROV_PASSTHROUGH;
	}
	if (has_dsid_ivar && !dsid_nonnil) {
		return RW_AA_PROV_NIL_NO_DSID;
	}
	if (mid_len > 0 && otp_len > 0) {
		return RW_AA_PROV_RELAY_DICT;
	}
	return RW_AA_PROV_PASSTHROUGH;
}

static inline bool
rw_aa_should_skip_absinthe(bool anisette_enabled, bool has_completion)
{
	return anisette_enabled && has_completion;
}

static inline bool
rw_proc_wants_aa_hooks(const char *proc)
{
	if (proc == NULL) {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	    strcmp(proc, "appleaccountd") == 0 ||
	    strcmp(proc, "accountsd") == 0 ||
	    strcmp(proc, "ind") == 0 ||
	    strcmp(proc, "familycircled") == 0;
}

static inline bool
rw_proc_is_preferences_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "Preferences") == 0;
}

static inline bool
rw_proc_is_passd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "passd") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_is_itunescloudd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "itunescloudd") == 0;
}

static inline rw_ams_ani_mode_t
rw_ams_anisette_decide(bool anisette_enabled, long type)
{
	if (!anisette_enabled) {
		return RW_AMS_ANI_PASSTHROUGH;
	}
	if (type == 2L) {
		return RW_AMS_ANI_TYPE2_AMD;
	}
	if (type == 1L) {
		return RW_AMS_ANI_TYPE1_MD;
	}
	return RW_AMS_ANI_PASSTHROUGH;
}

static inline bool
rw_fp_should_accept_verify(bool is_stub)
{
	return is_stub;
}

static inline rw_ams_md_http_action_t
rw_ams_md_http_decide(long http_status, bool has_mid, bool has_otp)
{
	if (http_status == 200L && has_mid && has_otp) {
		return RW_AMS_MD_RETURN_HEADERS;
	}
	if (http_status == 404L) {
		return RW_AMS_MD_RETURN_EMPTY;
	}
	return RW_AMS_MD_PASSTHROUGH;
}

static inline bool
rw_ams_rp_rate_allow(int64_t last_ts, int64_t now_ts, int64_t window_sec)
{
	if (window_sec <= 0) {
		return true;
	}
	if (last_ts == 0) {
		return true;
	}
	if (now_ts < last_ts) {
		return true;
	}
	return (now_ts - last_ts) >= window_sec;
}

static inline bool
rw_ams_prov_task_should_relay(bool loopback_enabled, long type, uint64_t dsid, size_t data_len)
{
	if (!loopback_enabled || data_len == 0u) {
		return false;
	}
	if (type == 2L) {
		return true;
	}
	if (type == 1L && dsid > 0ULL && dsid != UINT64_MAX && dsid != (UINT64_MAX - 1ULL)) {
		return true;
	}
	return false;
}

typedef enum {
	RW_LOCAL_ACCT_PASSTHROUGH = 0,
	RW_LOCAL_ACCT_PROMISE_LOCAL = 1,
} rw_local_acct_action_t;

static inline rw_local_acct_action_t
rw_store_acct_for_media_decide(bool has_local_acct, bool has_promise_cls)
{
	return (has_local_acct && has_promise_cls)
	    ? RW_LOCAL_ACCT_PROMISE_LOCAL
	    : RW_LOCAL_ACCT_PASSTHROUGH;
}

static inline bool
rw_kbsync_sanitize_hw_guid(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap < 41u) {
		return false;
	}
	size_t n = 0u;
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		if (i >= 64u) {
			out[0] = '\0';
			return false;
		}
		unsigned char c = (unsigned char)raw[i];
		if (c == '-' || c == ':') {
			continue;
		}
		if (c >= '0' && c <= '9') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			if (n >= 40u) {
				out[0] = '\0';
				return false;
			}
			out[n++] = (char)(c + ('a' - 'A'));
		} else {
			out[0] = '\0';
			return false;
		}
	}
	if (n != 12u && n != 40u) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return true;
}

/*
 * passd CoreData financed XPC store redirect decision:
 * Strictly matches g_is_passd && store_type == "NSXPCStore" &&
 * xpc_service_name has prefix "com.apple.financed." (e.g. "com.apple.financed.service.coredatastore").
 * Never touches passd's own SQLite stores or any non-passd process.
 */
static inline bool
rw_passd_should_redirect_xpc_store(bool is_passd, const char *store_type, const char *xpc_service_name)
{
	static const char k_xpc_type[] = "NSXPCStore";
	static const char k_fin_prefix[] = "com.apple.financed.";
	if (!is_passd || store_type == NULL || xpc_service_name == NULL) {
		return false;
	}
	if (strcmp(store_type, k_xpc_type) != 0) {
		return false;
	}
	return strncmp(xpc_service_name, k_fin_prefix, sizeof(k_fin_prefix) - 1u) == 0;
}

/*
 * v58-wave4: Reverse Push (APSR) disable + synchronous NSBundle post-load rehook helpers.
 * - 23G90 -[AMSURLProtocolHandler shouldEnableReversePushForTask:] (0x1933ac410) checks
 *   +[AMSDefaults reversePushEnabled] == 2 (AMSDefaultsReversePushDisabled) and immediately
 *   returns [AMSPromise promiseWithResult:[AMSBoolean booleanWithBool:NO]], avoiding the
 *   35.34s Connection APSR timeout against unprovisioned apsd on buyProduct.
 * - On iOS 26.6.2 dyld4, _dyld_register_func_for_add_image fires for lazily dlopen'd
 *   AppleMediaServices BEFORE libobjc map_images registers its ObjC classes. Bumping an
 *   atomic image epoch in rw_image_added and re-running rw_install_all_objc_hooks()
 *   synchronously after NSBundle -load / -loadAndReturnError: / -principalClass guarantees
 *   accountsd hooks install before a single line of AMSAccountAuthenticationPlugin executes.
 */
#define RW_AMS_REVERSE_PUSH_DISABLED 2L

static inline bool
rw_ams_should_disable_reverse_push(bool is_store_proc)
{
	return is_store_proc;
}

static inline long
rw_ams_reverse_push_override(bool is_store_proc)
{
	return is_store_proc ? RW_AMS_REVERSE_PUSH_DISABLED : 0L;
}

static inline bool
rw_bundle_load_needs_rehook(bool load_ok, uint32_t epoch_before, uint32_t epoch_after)
{
	return load_ok && (epoch_before != epoch_after);
}

static inline bool
rw_image_base_wants_rehook(bool is_passd, bool is_preferences, const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	if (is_passd) {
		return strcmp(base, "CoreData") == 0 ||
		    strcmp(base, "FinanceKit") == 0 ||
		    strcmp(base, "FinanceDaemon") == 0;
	}
	if (is_preferences) {
		return strcmp(base, "AppleAccount") == 0 ||
		    strcmp(base, "AppleAccountUI") == 0 ||
		    strcmp(base, "AppleAccountSettingsUI") == 0 ||
		    strcmp(base, "AppleIDSSOAuthentication") == 0 ||
		    strcmp(base, "CommunicationsSetupUI") == 0 ||
		    strcmp(base, "IDS") == 0 ||
		    strcmp(base, "AuthKit") == 0;
	}
	return strcmp(base, "NetworkServiceProxy") == 0 ||
	    strcmp(base, "AppleMediaServices") == 0 ||
	    strcmp(base, "AMSAccountAuthenticationPlugin") == 0 ||
	    strcmp(base, "AMSAccountNotificationPlugin") == 0 ||
	    strcmp(base, "AppStoreDaemon") == 0 ||
	    strcmp(base, "AccountsDaemon") == 0 ||
	    strcmp(base, "AuthKit") == 0 ||
	    strcmp(base, "AuthKitDaemon") == 0 ||
	    strcmp(base, "AppleIDAuthSupport") == 0 ||
	    strcmp(base, "AppleAccount") == 0 ||
	    strcmp(base, "AppleAccountUI") == 0 ||
	    strcmp(base, "StoreServices") == 0 ||
	    strcmp(base, "iTunesStore") == 0;
}

/*
 * v58-wave6a: appstored DownloadDispatch plaintext IPA fallback helpers (Path B).
 * 23G90 iOS buyProduct returns FairPlay-wrapped dpInfo v1 ("hi32", 112B/512B encrypted
 * blocks) which cannot be decrypted without hardware FairPlay silicon. Querying
 * downloaddispatch.itunes.apple.com (Configurator/2.18 UA + paired kbsync/guid6/serial)
 * yields the exact same IPA without dpInfo so appstored skips DecryptDataConsumer and
 * StreamingUnzipService extracts cleanly via non-streamable ZIP passthrough.
 */
static inline int
rw_dd_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_dd_has_suffix_ci(const char *s, size_t slen, const char *suffix)
{
	size_t suflen;
	if (s == NULL || suffix == NULL) {
		return false;
	}
	suflen = strlen(suffix);
	if (slen < suflen) {
		return false;
	}
	for (size_t i = 0u; i < suflen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)s[slen - suflen + i]) !=
		    rw_dd_ascii_tolower((unsigned char)suffix[i])) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_str_eq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		if (rw_dd_ascii_tolower((unsigned char)*a) !=
		    rw_dd_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static inline int
rw_dd_hex_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9') return (int)(c - '0');
	if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
	if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
	return -1;
}

static inline bool
rw_dd_parse_guid6_hex(const char *raw, uint8_t hw6_out[6], char upper12_out[13])
{
	static const char k_hex[] = "0123456789ABCDEF";
	uint8_t nibbles[12];
	size_t n = 0u;

	if (upper12_out != NULL) {
		upper12_out[0] = '\0';
	}
	if (raw == NULL) {
		return false;
	}
	for (size_t i = 0u; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (i >= 32u) {
			return false;
		}
		if (c == ':' || c == '-') {
			continue;
		}
		int v = rw_dd_hex_nibble(c);
		if (v < 0 || n >= 12u) {
			return false;
		}
		nibbles[n++] = (uint8_t)v;
	}
	if (n != 12u) {
		return false;
	}
	for (size_t i = 0u; i < 6u; i++) {
		uint8_t b = (uint8_t)((nibbles[i * 2u] << 4) | nibbles[i * 2u + 1u]);
		if (hw6_out != NULL) {
			hw6_out[i] = b;
		}
		if (upper12_out != NULL) {
			upper12_out[i * 2u] = k_hex[b >> 4];
			upper12_out[i * 2u + 1u] = k_hex[b & 0x0fu];
		}
	}
	if (upper12_out != NULL) {
		upper12_out[12] = '\0';
	}
	return true;
}

static inline void
rw_dd_build_serial_bytes(const uint8_t hw6[6], uint8_t out9[9])
{
	static const uint8_t k_prefix[5] = { 0x54u, 0xc8u, 0xb0u, 0xa9u, 0x88u };
	if (hw6 == NULL || out9 == NULL) {
		return;
	}
	memcpy(out9, k_prefix, 5u);
	memcpy(out9 + 5u, hw6 + 2u, 4u);
}

static inline bool
rw_kbsync_select_hw_mode(const char *raw_guid, bool force_store_guid, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (force_store_guid) {
		return false;
	}
	return rw_kbsync_sanitize_hw_guid(raw_guid, out, cap);
}

static inline bool
rw_dd_should_rewrite_package(bool is_appstored, bool loopback_enabled,
    size_t dp_info_len, uint64_t item_id)
{
	return is_appstored && loopback_enabled && dp_info_len > 0u && item_id > 0ULL;
}

static inline bool
rw_dd_header_value_safe(const char *val, size_t max_len)
{
	size_t len = 0u;
	if (val == NULL || val[0] == '\0' || max_len == 0u) {
		return false;
	}
	for (; val[len] != '\0'; len++) {
		unsigned char c = (unsigned char)val[len];
		if (len >= max_len || c < 0x20u || c == 0x7fu) {
			return false;
		}
	}
	return len > 0u;
}

static inline bool
rw_dd_cookie_host_allowed(const char *host)
{
	size_t len;
	if (!rw_dd_header_value_safe(host, 255u)) {
		return false;
	}
	len = strlen(host);
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		if (c == ' ' || c == '@' || c == ':' || c == '/' || c == '?' || c == '#') {
			return false;
		}
	}
	if (rw_dd_str_eq_ci(host, "itunes.apple.com") ||
	    rw_dd_str_eq_ci(host, "apps.apple.com")) {
		return true;
	}
	return (len > 17u && rw_dd_has_suffix_ci(host, len, ".itunes.apple.com")) ||
	    (len > 15u && rw_dd_has_suffix_ci(host, len, ".apps.apple.com"));
}

static inline bool
rw_dd_is_buy_host(const char *host)
{
	size_t len;
	if (!rw_dd_cookie_host_allowed(host)) {
		return false;
	}
	len = strlen(host);
	if (rw_dd_str_eq_ci(host, "buy.itunes.apple.com")) {
		return true;
	}
	/* Allow pod-prefixed pXX-buy.itunes.apple.com (alnum prefix only) */
	if (len <= 21u || len > 64u || !rw_dd_has_suffix_ci(host, len, "-buy.itunes.apple.com")) {
		return false;
	}
	size_t pfx_len = len - 21u;
	for (size_t i = 0u; i < pfx_len; i++) {
		unsigned char c = (unsigned char)host[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9');
		if (!ok) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_validate_asset(const char *url, size_t dp_info_len, uint64_t file_size)
{
	size_t len;
	const char *host_start;
	const char *host_end;
	size_t host_len;

	(void)file_size;
	if (dp_info_len != 0u || url == NULL) {
		return false;
	}
	if (strncmp(url, "https://", 8u) != 0) {
		return false;
	}
	len = strlen(url);
	if (len <= 10u || len > 16384u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c < 0x20u || c == 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	host_start = url + 8u;
	host_end = host_start;
	while (*host_end != '\0' && *host_end != '/' && *host_end != '?') {
		unsigned char c = (unsigned char)*host_end;
		if (c == '@' || c == ':' || c == ' ' || c == '%') {
			return false;
		}
		host_end++;
	}
	host_len = (size_t)(host_end - host_start);
	if (host_len == 0u || host_len > 255u) {
		return false;
	}
	return (host_len > 10u && rw_dd_has_suffix_ci(host_start, host_len, ".apple.com")) ||
	    (host_len > 14u && rw_dd_has_suffix_ci(host_start, host_len, ".cdn-apple.com")) ||
	    (host_len > 12u && rw_dd_has_suffix_ci(host_start, host_len, ".mzstatic.com"));
}

/*
 * v58-wave13: Realistic disk_usage estimator (1.5x compressed IPA or Apple uncompressedSize,
 * preserving monotonicity against existing_disk_usage & overflow safety). Avoids 3x phantom
 * inflation (823.6 MB for a 274.5 MB IPA) triggering false "insufficient storage" on 5.5 GiB /var.
 */
static inline uint64_t
rw_dd_compute_disk_usage_ex(uint64_t existing_disk_usage, uint64_t file_size, uint64_t uncompressed_size)
{
	uint64_t half = file_size / 2ULL;
	uint64_t est = (file_size <= (UINT64_MAX - half)) ? (file_size + half) : UINT64_MAX;
	uint64_t need = (uncompressed_size > est) ? uncompressed_size : est;
	return existing_disk_usage > need ? existing_disk_usage : need;
}

static inline uint64_t
rw_dd_compute_disk_usage(uint64_t existing_disk_usage, uint64_t file_size)
{
	return rw_dd_compute_disk_usage_ex(existing_disk_usage, file_size, 0ULL);
}

#define RW_STORE_LOG_MAX_BYTES 65536u
#define RW_STORE_LOG_TAIL_KEEP_BYTES 32768u

typedef enum {
	RW_STORE_LOG_SKIP = 0,
	RW_STORE_LOG_APPEND = 1,
	RW_STORE_LOG_ROTATE_KEEP_TAIL = 2,
} rw_store_log_action_t;

static inline bool
rw_store_log_should_tee(bool is_appstored, size_t cur_size, size_t line_len, size_t max_bytes)
{
	return is_appstored && line_len > 0u && max_bytes > 0u &&
	    cur_size <= max_bytes && line_len <= (max_bytes - cur_size);
}

static inline __attribute__((unused)) rw_store_log_action_t
rw_store_log_plan_write(bool is_appstored, size_t cur_size, size_t line_len, size_t max_bytes)
{
	if (!is_appstored || line_len == 0u || max_bytes == 0u || line_len > max_bytes) {
		return RW_STORE_LOG_SKIP;
	}
	if (cur_size <= max_bytes && line_len <= (max_bytes - cur_size)) {
		return RW_STORE_LOG_APPEND;
	}
	return RW_STORE_LOG_ROTATE_KEEP_TAIL;
}

static inline __attribute__((unused)) size_t
rw_store_log_tail_offset(const uint8_t *buf, size_t len, size_t keep_max)
{
	if (buf == NULL || len == 0u || keep_max == 0u) {
		return len;
	}
	if (len <= keep_max) {
		return 0u;
	}
	size_t start = len - keep_max;
	for (size_t i = start; i < len; i++) {
		if (buf[i] == '\n') {
			return i + 1u;
		}
	}
	return start;
}

static inline bool
rw_store_log_should_reset_on_init(bool is_appstored, int64_t file_mtime, int64_t boot_sec,
    size_t file_size, size_t max_bytes)
{
	if (!is_appstored) {
		return false;
	}
	if (max_bytes == 0u || file_size >= max_bytes) {
		return true;
	}
	if (boot_sec <= 0 || file_mtime <= 0) {
		return true;
	}
	return file_mtime < boot_sec;
}

/*
 * v58-wave9: Pod host derivation, cookie domain matching, strict redirect allowlist,
 * and zero-PII diagnostic key/message sanitizers for appstored Path B plaintext IPA fallback.
 */
static inline bool
rw_dd_build_pod_buy_host(const char *pod_raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (pod_raw == NULL || out == NULL || cap < 26u) {
		return false;
	}
	while (*pod_raw == ' ' || *pod_raw == '\t') {
		pod_raw++;
	}
	if (*pod_raw == 'p' || *pod_raw == 'P') {
		pod_raw++;
	}
	char digits[6];
	size_t nd = 0u;
	while (*pod_raw >= '0' && *pod_raw <= '9') {
		if (nd >= 4u) {
			return false;
		}
		digits[nd++] = *pod_raw++;
	}
	while (*pod_raw == ' ' || *pod_raw == '\t') {
		pod_raw++;
	}
	if (nd == 0u || digits[0] == '0' || *pod_raw != '\0') {
		return false;
	}
	digits[nd] = '\0';
	static const char k_sfx[] = "-buy.itunes.apple.com";
	size_t need = 1u + nd + sizeof(k_sfx);
	if (need > cap) {
		return false;
	}
	out[0] = 'p';
	memcpy(out + 1u, digits, nd);
	memcpy(out + 1u + nd, k_sfx, sizeof(k_sfx));
	return rw_dd_is_buy_host(out);
}

static inline void
rw_dd_extract_pod_tag(const char *buy_host, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (buy_host == NULL || !rw_dd_is_buy_host(buy_host)) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	if (rw_dd_str_eq_ci(buy_host, "buy.itunes.apple.com")) {
		if (cap >= 4u) {
			memcpy(out, "buy", 4u);
		}
		return;
	}
	size_t len = strlen(buy_host);
	size_t pfx_len = (len > 21u) ? (len - 21u) : 0u;
	if (pfx_len == 0u || pfx_len >= cap || pfx_len > 12u) {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	for (size_t i = 0u; i < pfx_len; i++) {
		out[i] = (char)rw_dd_ascii_tolower((unsigned char)buy_host[i]);
	}
	out[pfx_len] = '\0';
}

static inline bool
rw_dd_cookie_domain_matches_host(const char *cookie_domain, const char *target_host)
{
	if (cookie_domain == NULL || target_host == NULL) {
		return false;
	}
	if (*cookie_domain == '.') {
		cookie_domain++;
	}
	if (!rw_dd_header_value_safe(cookie_domain, 255u) ||
	    !rw_dd_cookie_host_allowed(target_host)) {
		return false;
	}
	size_t dlen = strlen(cookie_domain);
	size_t hlen = strlen(target_host);
	/* Restrict cookie domains to apple.com / *.apple.com */
	bool is_apple = rw_dd_str_eq_ci(cookie_domain, "apple.com") ||
	    (dlen > 10u && rw_dd_has_suffix_ci(cookie_domain, dlen, ".apple.com"));
	if (!is_apple || hlen < dlen) {
		return false;
	}
	if (hlen == dlen) {
		return rw_dd_str_eq_ci(target_host, cookie_domain);
	}
	return target_host[hlen - dlen - 1u] == '.' &&
	    rw_dd_has_suffix_ci(target_host, hlen, cookie_domain);
}

static inline bool
rw_dd_redirect_url_allowed(const char *url, char *host_out, size_t host_cap)
{
	if (host_out != NULL && host_cap > 0u) {
		host_out[0] = '\0';
	}
	if (url == NULL || strncmp(url, "https://", 8u) != 0) {
		return false;
	}
	size_t len = strlen(url);
	if (len <= 12u || len > 2048u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20u || c == 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	const char *h0 = url + 8u;
	const char *h1 = h0;
	while (*h1 != '\0' && *h1 != '/' && *h1 != '?') {
		unsigned char c = (unsigned char)*h1;
		if (c == '@' || c == ':' || c == '%') {
			return false;
		}
		h1++;
	}
	size_t hlen = (size_t)(h1 - h0);
	if (hlen == 0u || hlen >= 256u || *h1 != '/') {
		return false;
	}
	char host[256];
	for (size_t i = 0u; i < hlen; i++) {
		host[i] = (char)rw_dd_ascii_tolower((unsigned char)h0[i]);
	}
	host[hlen] = '\0';

	const char *p0 = h1;
	const char *p1 = p0;
	while (*p1 != '\0' && *p1 != '?') {
		if (*p1 == '%') {
			return false;
		}
		p1++;
	}
	size_t plen = (size_t)(p1 - p0);
	if (plen == 0u || plen >= 256u) {
		return false;
	}
	char path[256];
	memcpy(path, p0, plen);
	path[plen] = '\0';

	bool ok = false;
	if (strcmp(host, "downloaddispatch.itunes.apple.com") == 0) {
		ok = strcmp(path, "/WebObjects/DownloadDispatch.woa/wa/ent/download") == 0 ||
		    strcmp(path, "/ent/download") == 0 ||
		    strcmp(path, "/r/redownload") == 0 ||
		    strcmp(path, "/up/updateProduct") == 0;
	} else if (rw_dd_is_buy_host(host)) {
		ok = strcmp(path, "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZFinance.woa/wa/redownloadProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZFinance.woa/wa/buyProduct") == 0 ||
		    strcmp(path, "/WebObjects/MZBuy.woa/wa/buyProduct") == 0;
	}
	if (ok && host_out != NULL && host_cap > hlen) {
		memcpy(host_out, host, hlen + 1u);
	}
	return ok;
}

static inline bool
rw_dd_is_mzat_cookie_name(const char *name)
{
	if (name == NULL) {
		return false;
	}
	size_t len = strlen(name);
	size_t dpos = 0u;
	if (len >= 8u &&
	    rw_dd_ascii_tolower((unsigned char)name[0]) == 'm' &&
	    rw_dd_ascii_tolower((unsigned char)name[1]) == 'z' &&
	    name[2] == '_' &&
	    rw_dd_ascii_tolower((unsigned char)name[3]) == 'a' &&
	    rw_dd_ascii_tolower((unsigned char)name[4]) == 't') {
		if (name[5] == '0' && name[6] == '-') {
			dpos = 7u;
		} else if (len >= 11u && name[5] == '_' &&
		    rw_dd_ascii_tolower((unsigned char)name[6]) == 's' &&
		    rw_dd_ascii_tolower((unsigned char)name[7]) == 's' &&
		    rw_dd_ascii_tolower((unsigned char)name[8]) == 'l' &&
		    name[9] == '-') {
			dpos = 10u;
		}
	}
	if (dpos == 0u || dpos >= len) {
		return false;
	}
	for (size_t i = dpos; i < len; i++) {
		if (name[i] < '0' || name[i] > '9') {
			return false;
		}
	}
	return true;
}

static inline bool
rw_dd_is_safe_diag_key(const char *key)
{
	static const char *const k_safe[] = {
		"failureType", "customerMessage", "status", "jingleDocType",
		"songList", "downloads", "dialog", "action", "metrics",
		"errorNumber", "cancel-purchase-batch", "pings",
		"is-purchased-redownload", "dsPersonId", "keybag",
		"m-allowed", "subscriptions", "page-data",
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

static inline void
rw_dd_sanitize_customer_msg(const char *raw, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (raw == NULL || raw[0] == '\0') {
		if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	size_t max_out = cap - 1u;
	if (max_out > 64u) {
		max_out = 64u;
	}
	size_t opos = 0u;
	bool saw_non_ascii = false;
	const char *p = raw;
	while (*p != '\0' && opos < max_out) {
		while (*p != '\0' && ((unsigned char)*p <= 0x20u || (unsigned char)*p >= 0x7fu)) {
			if ((unsigned char)*p >= 0x80u) {
				saw_non_ascii = true;
			}
			p++;
		}
		if (*p == '\0') {
			break;
		}
		const char *t0 = p;
		size_t digits = 0u;
		size_t letters = 0u;
		size_t tok_chars = 0u;
		bool redact = false;
		while (*p != '\0' && (unsigned char)*p > 0x20u && (unsigned char)*p < 0x7fu) {
			unsigned char c = (unsigned char)*p;
			if (c == '@' || c == '=' || c == ';' || c == '"' || c == '\'' || c == '\\') {
				redact = true;
			}
			if (c >= '0' && c <= '9') {
				digits++;
			} else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				letters++;
			}
			tok_chars++;
			p++;
		}
		size_t tlen = (size_t)(p - t0);
		if (tlen >= 3u) {
			for (size_t j = 0u; j + 2u < tlen; j++) {
				if (t0[j] == ':' && t0[j + 1u] == '/' && t0[j + 2u] == '/') {
					redact = true;
					break;
				}
			}
		}
		if (digits >= 8u || (tok_chars >= 20u && ((digits > 0u && letters > 0u) || tok_chars >= 24u))) {
			redact = true;
		}
		if (opos > 0u) {
			if (opos + 1u >= max_out) {
				break;
			}
			out[opos++] = ' ';
		}
		if (redact) {
			if (opos + 3u > max_out) {
				break;
			}
			out[opos++] = '<';
			out[opos++] = 'R';
			out[opos++] = '>';
		} else {
			for (size_t j = 0u; j < tlen && opos < max_out; j++) {
				unsigned char c = (unsigned char)t0[j];
				out[opos++] = (c >= 0x20u && c < 0x7fu) ? (char)c : '?';
			}
		}
	}
	if (opos == 0u) {
		if (saw_non_ascii && cap >= 10u) {
			memcpy(out, "non_ascii", 10u);
		} else if (cap >= 5u) {
			memcpy(out, "none", 5u);
		}
		return;
	}
	out[opos] = '\0';
}

#endif /* INJECT_STORE26_POLICY_AUTH_H */
