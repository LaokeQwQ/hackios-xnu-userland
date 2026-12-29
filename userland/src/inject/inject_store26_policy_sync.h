// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

#ifndef INJECT_STORE26_POLICY_SYNC_H
#define INJECT_STORE26_POLICY_SYNC_H


static inline __attribute__((unused)) bool
rw_apsd_should_override_identity(bool is_apsd, bool has_loaded_identity)
{
	return is_apsd && has_loaded_identity;
}

/*
 * GSA GsService2 identity alignment & Anisette reprovision helpers.
 * Strictly scopes Mac OS X provisioning Client-Info / Device-Id alignment to
 * https://gsa.apple.com/grandslam/... inside akd while keeping native iOS headers
 * intact for AppStore, appstored, and setup.icloud.com.
 */
static inline __attribute__((unused)) bool
rw_url_is_gsa_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_scheme[] = "https://";
	const size_t slen = sizeof(k_scheme) - 1u;
	if (len < slen + 13u) {
		return false;
	}
	for (size_t i = 0u; i < slen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_scheme[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	static const char *const k_hosts[] = { "gsa.apple.com", "gsas.apple.com", "idmsa.apple.com" };
	bool host_ok = false;
	for (size_t hi = 0u; hi < sizeof(k_hosts) / sizeof(k_hosts[0]); hi++) {
		size_t hlen = strlen(k_hosts[hi]);
		if (len < slen + hlen) {
			continue;
		}
		bool eq = true;
		for (size_t i = 0u; i < hlen; i++) {
			if (rw_dd_ascii_tolower((unsigned char)p[i]) != (unsigned char)k_hosts[hi][i]) {
				eq = false;
				break;
			}
		}
		if (eq) {
			const char *after = p + hlen;
			if (after[0] == ':' && after[1] == '4' && after[2] == '4' && after[3] == '3') {
				after += 4;
			}
			if (after[0] == '/' || after[0] == '?' || after[0] == '\0') {
				host_ok = true;
				break;
			}
		}
	}
	return host_ok;
}

static inline __attribute__((unused)) const char *
rw_gsa_safe_op_name(const char *op)
{
	if (op == NULL || op[0] == '\0') {
		return "none";
	}
	static const char *const k_ops[] = {
		"init", "complete", "apptokens", "fetch", "rc", "validate", "lookup", "teardown",
	};
	for (size_t i = 0u; i < sizeof(k_ops) / sizeof(k_ops[0]); i++) {
		if (strcmp(op, k_ops[i]) == 0) {
			return k_ops[i];
		}
	}
	return "other";
}

static inline __attribute__((unused)) void
rw_gsa_format_safe_path(const char *url, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (url == NULL || url[0] == '\0') {
		return;
	}
	const char *p = strstr(url, "://");
	p = (p != NULL) ? (p + 3) : url;
	/* Strip any RFC 3986 userinfo@ prefix (e.g. CoreDAV CDVURLWithUser) before logging. */
	const char *auth_at = NULL;
	for (const char *q = p; *q != '\0' && *q != '/' && *q != '?' && *q != '#'; q++) {
		if (*q == '@') {
			auth_at = q;
		}
	}
	if (auth_at != NULL) {
		p = auth_at + 1;
	}
	size_t n = 0u;
	size_t lim = cap - 1u;
	if (lim > 96u) {
		lim = 96u;
	}
	while (*p != '\0' && *p != '?' && *p != '#' && n < lim) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20u || c >= 0x7fu) {
			break;
		}
		out[n++] = (char)c;
		p++;
	}
	out[n] = '\0';
	/* Strip trailing altDSID path segment on /lookup/v2/<altDSID> to preserve zero-PII logs. */
	char *lv2 = strstr(out, "/lookup/v2/");
	if (lv2 != NULL) {
		lv2[10] = '\0';
		return;
	}
	/* Redact any path segment carrying an email, >=7-digit DSID, or UUID/long hex ID. */
	char *slash = strchr(out, '/');
	if (slash == NULL) {
		return;
	}
	char cleaned[104];
	size_t w = (size_t)(slash - out);
	if (w >= sizeof(cleaned) - 1u) {
		return;
	}
	memcpy(cleaned, out, w);
	const char *seg = slash;
	while (*seg != '\0' && w + 1u < sizeof(cleaned)) {
		if (*seg == '/') {
			cleaned[w++] = *seg++;
			continue;
		}
		const char *end = seg;
		bool has_at = false;
		size_t digs = 0u;
		size_t hex_chars = 0u;
		bool all_hex_dash = true;
		while (*end != '\0' && *end != '/') {
			unsigned char ch = (unsigned char)*end;
			if (ch == '@') {
				has_at = true;
			}
			if (ch >= '0' && ch <= '9') {
				digs++;
				hex_chars++;
			} else if ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				hex_chars++;
			} else if (ch != '-') {
				all_hex_dash = false;
			}
			end++;
		}
		size_t slen = (size_t)(end - seg);
		bool redact = has_at || digs >= 7u || (all_hex_dash && hex_chars >= 12u);
		if (redact) {
			if (w + 1u < sizeof(cleaned)) {
				cleaned[w++] = '*';
			}
		} else {
			for (size_t k = 0u; k < slen && w + 1u < sizeof(cleaned); k++) {
				cleaned[w++] = seg[k];
			}
		}
		seg = end;
	}
	cleaned[w] = '\0';
	size_t out_n = w < lim ? w : lim;
	memcpy(out, cleaned, out_n);
	out[out_n] = '\0';
}

static inline __attribute__((unused)) bool
rw_proc_wants_aa_login_delegates_align(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "Preferences") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_wants_icloud_identity_align(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "ind") == 0 ||
	       strcmp(proc, "familycircled") == 0 ||
	       strcmp(proc, "cloudd") == 0 ||
	       strcmp(proc, "com.apple.sbd") == 0 ||
	       strcmp(proc, "bird") == 0 ||
	       strcmp(proc, "cloudphotod") == 0 ||
	       strcmp(proc, "syncdefaultsd") == 0 ||
	       strcmp(proc, "dataaccessd") == 0 ||
	       strcmp(proc, "calaccessd") == 0 ||
	       strcmp(proc, "ProtectedCloudKeySyncing") == 0 ||
	       strcmp(proc, "cdpd") == 0 ||
	       strcmp(proc, "icloudmailagent") == 0 ||
	       strcmp(proc, "mstreamd") == 0;
}

static inline __attribute__((unused)) bool
rw_proc_is_dav_daemon(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "dataaccessd") == 0 ||
	       strcmp(proc, "calaccessd") == 0;
}

/*
 * Strict HTTPS-only matcher for *.icloud.com (and exact icloud.com).
 * Rejects non-HTTPS, credentials, control/whitespace, double dots, invalid DNS
 * labels, and lookalike suffixes like evilicloud.com or apple.com.
 */
static inline __attribute__((unused)) bool
rw_url_is_icloud_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	static const char k_https[] = "https://";
	const size_t slen = sizeof(k_https) - 1u;
	for (size_t i = 0u; i < slen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_https[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	size_t hlen = 0u;
	char host[128];
	while (p[hlen] != '\0' && p[hlen] != '/' && p[hlen] != '?' && p[hlen] != ':') {
		unsigned char c = (unsigned char)p[hlen];
		if (hlen + 1u >= sizeof(host)) {
			return false;
		}
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') || c == '.' || c == '-';
		if (!ok) {
			return false;
		}
		host[hlen++] = (char)rw_dd_ascii_tolower(c);
	}
	host[hlen] = '\0';
	if (hlen < 10u || host[0] == '.' || host[0] == '-' ||
	    host[hlen - 1u] == '.' || host[hlen - 1u] == '-') {
		return false;
	}
	for (size_t i = 1u; i < hlen; i++) {
		if (host[i] == '.' && host[i - 1u] == '.') {
			return false;
		}
	}
	const char *rest = p + hlen;
	if (rest[0] == ':') {
		if (strncmp(rest, ":443", 4u) != 0) {
			return false;
		}
		rest += 4;
	}
	if (rest[0] != '\0' && rest[0] != '/' && rest[0] != '?') {
		return false;
	}
	for (size_t i = 0u; rest[i] != '\0'; i++) {
		unsigned char c = (unsigned char)rest[i];
		if (i >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '#') {
			return false;
		}
	}
	if (strcmp(host, "icloud.com") == 0) {
		return true;
	}
	static const char k_suf[] = ".icloud.com";
	const size_t suflen = sizeof(k_suf) - 1u;
	return hlen > suflen && strcmp(host + (hlen - suflen), k_suf) == 0;
}

/*
 * Strict HTTPS-only *.icloud.com matcher for CoreDAV daemons (dataaccessd /
 * calaccessd), where -[CoreDAVTask performCoreDAVTask] rewrites URLs via
 * CDVURLWithUser: into https://<percent-encoded-user>@pXX-contacts.icloud.com:443/...
 * Allows at most one '@' in the authority with a password-free RFC 3986 userinfo
 * (explicitly rejecting ':', second '@', empty userinfo, and lookalike hosts).
 */
static inline __attribute__((unused)) bool
rw_url_is_icloud_dav_host(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	static const char k_https[] = "https://";
	const size_t slen = sizeof(k_https) - 1u;
	for (size_t i = 0u; i < slen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_https[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	const char *at = NULL;
	size_t auth_len = 0u;
	while (p[auth_len] != '\0' && p[auth_len] != '/' && p[auth_len] != '?') {
		unsigned char c = (unsigned char)p[auth_len];
		if (auth_len >= 384u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '#') {
			return false;
		}
		if (c == '@') {
			if (at != NULL) {
				return false;
			}
			at = p + auth_len;
		}
		auth_len++;
	}
	if (at == NULL) {
		return rw_url_is_icloud_host(url);
	}
	size_t ulen = (size_t)(at - p);
	if (ulen == 0u || ulen > 256u) {
		return false;
	}
	for (size_t i = 0u; i < ulen; i++) {
		unsigned char c = (unsigned char)p[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') || c == '.' || c == '-' ||
		          c == '_' || c == '~' || c == '%' || c == '+' ||
		          c == '!' || c == '$' || c == '&' || c == '\'' ||
		          c == '(' || c == ')' || c == '*' || c == ',' ||
		          c == ';' || c == '=';
		if (!ok) {
			return false;
		}
	}
	const char *after = at + 1;
	size_t after_len = strlen(after);
	if (after_len == 0u || after_len > 2040u) {
		return false;
	}
	char stripped[2064];
	memcpy(stripped, k_https, slen);
	memcpy(stripped + slen, after, after_len + 1u);
	return rw_url_is_icloud_host(stripped);
}

static inline __attribute__((unused)) bool
rw_url_is_icloud_host_for_proc(const char *proc, const char *url)
{
	if (rw_proc_is_dav_daemon(proc)) {
		return rw_url_is_icloud_dav_host(url);
	}
	return rw_url_is_icloud_host(url);
}

static inline __attribute__((unused)) bool
rw_url_is_aa_login_delegates(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 30u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/iosbuddy/loginDelegates";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_signin_login(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 22u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/signin/v2/login";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_login_or_create(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_pfx[] = "https://setup.icloud.com";
	const size_t plen = sizeof(k_pfx) - 1u;
	if (len < plen + 29u) {
		return false;
	}
	for (size_t i = 0u; i < plen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	const char *p = url + plen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	static const char k_path[] = "/setup/login_or_create_account";
	const size_t path_len = sizeof(k_path) - 1u;
	if (strncmp(p, k_path, path_len) != 0) {
		return false;
	}
	return p[path_len] == '\0' || p[path_len] == '?' || p[path_len] == '/';
}

static inline __attribute__((unused)) bool
rw_url_is_aa_token_exchange(const char *url)
{
	return rw_url_is_aa_login_delegates(url) ||
	       rw_url_is_aa_signin_login(url) ||
	       rw_url_is_aa_login_or_create(url);
}

static inline __attribute__((unused)) const char *
rw_aa_login_safe_endpoint(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return "none";
	}
	static const char k_pfx[] = "https://setup.icloud.com/";
	const size_t plen = sizeof(k_pfx) - 1u;
	for (size_t i = 0u; i < plen; i++) {
		if (url[i] == '\0' ||
		    rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_pfx[i]) {
			return "other";
		}
	}
	const char *path = url + plen;
	if (strncmp(path, "setup/signin/v2/login", 21u) == 0 &&
	    (path[21] == '\0' || path[21] == '?' || path[21] == '/')) {
		return "signin_v2_login";
	}
	if (strncmp(path, "setup/iosbuddy/loginDelegates", 29u) == 0 &&
	    (path[29] == '\0' || path[29] == '?' || path[29] == '/')) {
		return "loginDelegates";
	}
	if (strncmp(path, "setup/login_or_create_account", 29u) == 0 &&
	    (path[29] == '\0' || path[29] == '?' || path[29] == '/')) {
		return "login_or_create";
	}
	if (strncmp(path, "setup/register/", 15u) == 0) {
		return "register";
	}
	return "other";
}

/*
 * Strict zero-PII diagnostic text sanitizer for AppleAccount HTTP error bodies/messages.
 * Replaces any email-like token ('@'), long digit run (>=7 digits), or long opaque
 * alnum/hex/base64 token (>=20 chars) with '*', collapses whitespace, and caps output.
 */
static inline __attribute__((unused)) void
rw_aa_sanitize_diag_text(const char *in, size_t in_len, char *out, size_t cap)
{
	if (out == NULL || cap == 0u) {
		return;
	}
	out[0] = '\0';
	if (in == NULL || in_len == 0u || cap < 2u) {
		return;
	}
	size_t w = 0u;
	size_t i = 0u;
	bool prev_sp = true;
	while (i < in_len && w + 1u < cap) {
		unsigned char c = (unsigned char)in[i];
		if (c == '\0') {
			break;
		}
		if (c <= 0x20u || c >= 0x7fu) {
			if (!prev_sp && w + 1u < cap) {
				out[w++] = ' ';
				prev_sp = true;
			}
			i++;
			continue;
		}
		/* Scan contiguous non-whitespace word to check for email / long ID / token */
		size_t ws = i;
		bool has_at = false;
		size_t max_dig = 0u;
		size_t cur_dig = 0u;
		size_t max_tok = 0u;
		size_t cur_tok = 0u;
		while (i < in_len) {
			unsigned char ch = (unsigned char)in[i];
			if (ch <= 0x20u || ch >= 0x7fu) {
				break;
			}
			if (ch == '@') {
				has_at = true;
			}
			if (ch >= '0' && ch <= '9') {
				cur_dig++;
				if (cur_dig > max_dig) {
					max_dig = cur_dig;
				}
			} else {
				cur_dig = 0u;
			}
			bool is_tok = (ch >= '0' && ch <= '9') ||
			    (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			    ch == '+' || ch == '/' || ch == '=' || ch == '_' || ch == '-';
			if (is_tok) {
				cur_tok++;
				if (cur_tok > max_tok) {
					max_tok = cur_tok;
				}
			} else {
				cur_tok = 0u;
			}
			i++;
		}
		size_t wlen = i - ws;
		if (has_at || max_dig >= 7u || max_tok >= 20u) {
			if (w + 1u < cap) {
				out[w++] = '*';
				prev_sp = false;
			}
		} else {
			for (size_t k = 0u; k < wlen && w + 1u < cap; k++) {
				char ch = in[ws + k];
				if (ch == '<' || ch == '>' || ch == '"' || ch == '\'') {
					ch = ' ';
				}
				if (ch == ' ') {
					if (!prev_sp) {
						out[w++] = ' ';
						prev_sp = true;
					}
				} else {
					out[w++] = ch;
					prev_sp = false;
				}
			}
		}
	}
	while (w > 0u && out[w - 1u] == ' ') {
		w--;
	}
	out[w] = '\0';
}

/*
 * Irreversible 24-bit FNV-1a token fingerprint (6 hex chars) strictly for zero-PII
 * change/equality tracking across loginDelegates / signin/v2/login / cloudd / Quota.
 */
static inline __attribute__((unused)) uint32_t
rw_diag_fnv24(const char *s, size_t n)
{
	if (s == NULL || n == 0u) {
		return 0u;
	}
	uint32_t h = 2166136261u;
	for (size_t i = 0u; i < n; i++) {
		h ^= (uint8_t)s[i];
		h *= 16777619u;
	}
	h = (h ^ (h >> 24)) & 0x00ffffffu;
	return h == 0u ? 1u : h;
}

#define RW_AK_PUSH_CMD_LOGIN_CODE 100ULL /* 0x64: AKPushMessageCommandShowLoginCode -> ADIGenerateOTPCode */
#define RW_SELF_2FA_DISABLE_PATH  "/private/var/hakios/disable_self_2fa"

static inline __attribute__((unused)) bool
rw_ak_push_should_suppress_cmd_ex(bool anisette_enabled, bool self_2fa_enabled, uint64_t cmd)
{
	return anisette_enabled && !self_2fa_enabled && cmd == RW_AK_PUSH_CMD_LOGIN_CODE;
}

static inline __attribute__((unused)) bool
rw_ak_push_should_suppress_cmd(bool anisette_enabled, uint64_t cmd)
{
	return rw_ak_push_should_suppress_cmd_ex(anisette_enabled, false, cmd);
}

static inline __attribute__((unused)) bool
rw_ak_login_code_url_build(const char *base_url, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (base_url == NULL || out == NULL || cap < 32u) return false;
	if (strncmp(base_url, "http://", 7u) != 0) return false;
	const char *host = base_url + 7u;
	bool is_lb = false;
	if (strncmp(host, "127.0.0.1", 9u) == 0 &&
	    (host[9] == ':' || host[9] == '/' || host[9] == '\0')) {
		is_lb = true;
	} else if (strncmp(host, "localhost", 9u) == 0 &&
	    (host[9] == ':' || host[9] == '/' || host[9] == '\0')) {
		is_lb = true;
	} else if (strncmp(host, "[::1]", 5u) == 0 &&
	    (host[5] == ':' || host[5] == '/' || host[5] == '\0')) {
		is_lb = true;
	}
	if (!is_lb) return false;
	const char *path_start = strchr(host, '/');
	size_t prefix_len = path_start != NULL ? (size_t)(path_start - base_url) : strlen(base_url);
	static const char k_ep[] = "/login_code";
	const size_t ep_len = sizeof(k_ep) - 1u;
	if (prefix_len == 0u || prefix_len + ep_len + 1u > cap) return false;
	memcpy(out, base_url, prefix_len);
	memcpy(out + prefix_len, k_ep, ep_len + 1u);
	return true;
}

static inline __attribute__((unused)) bool
rw_ak_login_code_validate(int64_t raw_val, uint32_t *out_code)
{
	if (out_code != NULL) *out_code = 0u;
	if (raw_val < 0LL || raw_val > 999999LL) return false;
	if (out_code != NULL) *out_code = (uint32_t)raw_val;
	return true;
}

static inline __attribute__((unused)) bool
rw_url_is_gsa_grandslam(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	for (; url[len] != '\0'; len++) {
		unsigned char c = (unsigned char)url[len];
		if (len >= 2048u || c <= 0x20u || c >= 0x7fu || c == '\\' || c == '@' || c == '#') {
			return false;
		}
	}
	static const char k_scheme[] = "https://";
	static const char k_host[] = "gsa.apple.com";
	const size_t slen = sizeof(k_scheme) - 1u;
	const size_t hlen = sizeof(k_host) - 1u;
	if (len < slen + hlen + 10u) {
		return false;
	}
	for (size_t i = 0u; i < slen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)url[i]) != (unsigned char)k_scheme[i]) {
			return false;
		}
	}
	const char *p = url + slen;
	for (size_t i = 0u; i < hlen; i++) {
		if (rw_dd_ascii_tolower((unsigned char)p[i]) != (unsigned char)k_host[i]) {
			return false;
		}
	}
	p += hlen;
	if (p[0] == ':' && p[1] == '4' && p[2] == '4' && p[3] == '3') {
		p += 4;
	}
	if (strncmp(p, "/grandslam", 10u) != 0) {
		return false;
	}
	return p[10] == '/' || p[10] == '?' || p[10] == '\0';
}

static inline __attribute__((unused)) bool
rw_gsa_prov_headers_valid(const char *ci, const char *did)
{
	if (ci == NULL || did == NULL || ci[0] == '\0' || did[0] == '\0') {
		return false;
	}
	size_t ci_len = 0u;
	for (; ci[ci_len] != '\0'; ci_len++) {
		unsigned char c = (unsigned char)ci[ci_len];
		if (ci_len >= 256u || c < 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	if (strstr(ci, "<macOS;") != NULL) {
		return false;
	}
	size_t did_len = 0u;
	for (; did[did_len] != '\0'; did_len++) {
		unsigned char c = (unsigned char)did[did_len];
		if (did_len >= 128u || c <= 0x20u || c >= 0x7fu) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_hdr_is_redwood_internal(const char *key)
{
	static const char k_pfx[] = "x-redwood-";
	if (key == NULL) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_pfx) - 1u; i++) {
		if (key[i] == '\0' || rw_dd_ascii_tolower((unsigned char)key[i]) != (unsigned char)k_pfx[i]) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_anisette_reprov_cooldown_allow(int64_t now_ms, int64_t last_ms, int64_t cooldown_ms)
{
	if (cooldown_ms <= 0LL || last_ms <= 0LL || now_ms < last_ms) {
		return true;
	}
	return (now_ms - last_ms) >= cooldown_ms;
}

static inline __attribute__((unused)) bool
rw_proc_wants_signout_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0;
}

static inline __attribute__((unused)) bool
rw_acd_should_allow_remove_override(const char *acct_type, const char *err_domain, long err_code)
{
	if (acct_type == NULL || err_domain == NULL) {
		return false;
	}
	return strcmp(acct_type, "com.apple.account.AppleAccount") == 0 &&
	       strcmp(err_domain, "com.apple.accounts") == 0 &&
	       err_code == 17L;
}

static inline __attribute__((unused)) bool
rw_fp_should_auto_enroll(
    bool is_appstored,
    bool loopback,
    bool armed_marker_exists,
    uint64_t dsid,
    bool has_xtoken,
    uint64_t latched_done_dsid,
    uint64_t last_attempt_dsid,
    int64_t now_ms,
    int64_t last_attempt_ms)
{
	if (!is_appstored || !loopback || armed_marker_exists || dsid == 0ULL || !has_xtoken) {
		return false;
	}
	if (latched_done_dsid == dsid) {
		return false;
	}
	if (last_attempt_dsid == dsid && last_attempt_ms > 0LL &&
	    now_ms >= last_attempt_ms && (now_ms - last_attempt_ms) < 120000LL) {
		return false;
	}
	return true;
}
/* END RW_V54_AUTH_LOGIC */

#endif /* INJECT_STORE26_POLICY_SYNC_H */
