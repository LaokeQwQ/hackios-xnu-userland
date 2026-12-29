// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_anisette_util.h -- Pure-C11 helpers for opt-in Anisette-v3 HTTP relay
 * configuration, RFC 3174 SHA-1 SEP-free Self-2FA (GET /login_code), and HTTP/JSON
 * parsing.
 *
 * Shared by userland/src/inject/inject_store26.m, userland/src/services/annibale_accountctl.c,
 * userland/src/services/annibale_anisetted.mm, and host ASan+UBSan tests.
 */
#ifndef ANNIBALE_ANISETTE_UTIL_H
#define ANNIBALE_ANISETTE_UTIL_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ANNIBALE_HAKIOS_DIR              "/private/var/hakios"
#define RW_ANISETTE_URL_PATH             "/private/var/hakios/anisette_url.txt"
#define RW_ANISETTE_DEFAULT_RINFO        17106176ULL
#define RW_AUTH_NATIVE_MODE_PATH         "/private/var/hakios/auth_native_mode.txt"
#define RW_AUTH_NATIVE_MODE_MAX_BYTES    64
#define RW_AUTH_NATIVE_ITUNES_UA_STR     "iTunes/12.13 (Macintosh; OS X 14.5)"
#define ANNIBALE_DISABLE_SELF_2FA_PATH   "/private/var/hakios/disable_self_2fa"
#define ANNIBALE_STORE_COMPAT_ALL_PATH   "/private/var/hakios/store_compat_all.txt"
#define ANNIBALE_ADI_PLATFORM_PATH       "/private/var/hakios/adi_platform.txt"
#define ANNIBALE_APNS_TOKEN_PATH         "/private/var/hakios/apns_token.txt"

typedef enum {
	RW_AUTH_NATIVE_OFF       = 0,
	RW_AUTH_NATIVE_FAST      = 1,
	RW_AUTH_NATIVE_ITUNES_UA = 2,
} rw_auth_native_mode_t;

static inline bool
rw_anisette_sanitize_url(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (raw == NULL || out == NULL || cap < 16u) return false;

	const char *s = raw;
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	if (*s == '\0' || *s == '#') return false;

	size_t len = 0u;
	while (s[len] != '\0' && s[len] != '\r' && s[len] != '\n') len++;
	while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t')) len--;
	if (len == 0u || len >= cap) return false;

	if (len == 3u && (s[0] == 'o' || s[0] == 'O') &&
	    (s[1] == 'f' || s[1] == 'F') && (s[2] == 'f' || s[2] == 'F')) {
		return false;
	}

	bool is_http = (len >= 10u && strncmp(s, "http://", 7u) == 0);
	bool is_https = (len >= 11u && strncmp(s, "https://", 8u) == 0);
	if (!is_http && !is_https) return false;

	size_t host_off = is_https ? 8u : 7u;
	if (host_off >= len || s[host_off] == '/' || s[host_off] == ' ') return false;

	for (size_t i = 0u; i < len; i++) {
		unsigned char ch = (unsigned char)s[i];
		if (ch <= 0x20u || ch >= 0x7fu) return false;
	}

	memcpy(out, s, len);
	out[len] = '\0';
	return true;
}

static inline uint64_t
rw_anisette_parse_rinfo(const char *s)
{
	if (s == NULL || *s == '\0') return RW_ANISETTE_DEFAULT_RINFO;
	while (*s == ' ' || *s == '\t') s++;
	if (*s < '0' || *s > '9') return RW_ANISETTE_DEFAULT_RINFO;
	uint64_t val = 0ULL;
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return RW_ANISETTE_DEFAULT_RINFO;
		val = val * 10ULL + d;
		s++;
	}
	return val > 0ULL ? val : RW_ANISETTE_DEFAULT_RINFO;
}

/* Parse http://<host>[:<port>][/<path>] for direct POSIX TCP probing (https:// returns false). */
static inline bool
rw_anisette_parse_http_endpoint(const char *url, char *host_out, size_t host_cap,
    uint16_t *port_out, char *path_out, size_t path_cap)
{
	if (host_out != NULL && host_cap > 0u) host_out[0] = '\0';
	if (path_out != NULL && path_cap > 0u) path_out[0] = '\0';
	if (port_out != NULL) *port_out = 0u;
	if (url == NULL || host_out == NULL || host_cap < 4u || port_out == NULL ||
	    path_out == NULL || path_cap < 2u) {
		return false;
	}
	if (strncmp(url, "http://", 7u) != 0) return false;
	const char *p = url + 7u;
	if (*p == '\0' || *p == '/' || *p == ':' || *p == '[') return false;

	const char *slash = strchr(p, '/');
	const char *auth_end = slash != NULL ? slash : (p + strlen(p));
	const char *colon = NULL;
	for (const char *c = p; c < auth_end; c++) {
		unsigned char ch = (unsigned char)*c;
		if (ch <= 0x20u || ch >= 0x7fu || ch == '@') return false;
		if (*c == ':') {
			if (colon != NULL) return false;
			colon = c;
		}
	}

	const char *host_end = colon != NULL ? colon : auth_end;
	size_t hlen = (size_t)(host_end - p);
	if (hlen == 0u || hlen >= host_cap) return false;

	uint32_t port = 80u;
	if (colon != NULL) {
		const char *pp = colon + 1u;
		if (pp >= auth_end) return false;
		port = 0u;
		for (; pp < auth_end; pp++) {
			if (*pp < '0' || *pp > '9') return false;
			port = port * 10u + (uint32_t)(*pp - '0');
			if (port > 65535u) return false;
		}
		if (port == 0u) return false;
	}

	const char *path = slash != NULL ? slash : "/";
	size_t plen = strlen(path);
	if (plen == 0u || plen >= path_cap) return false;
	for (size_t i = 0u; i < plen; i++) {
		unsigned char ch = (unsigned char)path[i];
		if (ch <= 0x20u || ch >= 0x7fu) return false;
	}

	memcpy(host_out, p, hlen);
	host_out[hlen] = '\0';
	*port_out = (uint16_t)port;
	memcpy(path_out, path, plen + 1u);
	return true;
}

static inline bool
rw_anisette_find_json_value(const char *body, size_t body_len, const char *key,
    char *val_out, size_t val_cap)
{
	if (val_out != NULL && val_cap > 0u) val_out[0] = '\0';
	if (body == NULL || body_len == 0u || key == NULL || key[0] == '\0') return false;
	size_t klen = strlen(key);
	if (klen + 3u >= body_len) return false;

	for (size_t i = 0u; i + klen + 2u < body_len; i++) {
		if (body[i] != '"') continue;
		if (memcmp(body + i + 1u, key, klen) != 0) continue;
		if (body[i + 1u + klen] != '"') continue;

		size_t pos = i + 2u + klen;
		while (pos < body_len && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) pos++;
		if (pos >= body_len || body[pos] != ':') continue;
		pos++;
		while (pos < body_len && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n')) pos++;
		if (pos >= body_len) return false;

		if (body[pos] == '"') {
			pos++;
			size_t start = pos;
			while (pos < body_len && body[pos] != '"') {
				if (body[pos] == '\\' && pos + 1u < body_len) pos += 2u;
				else pos++;
			}
			if (pos >= body_len || pos == start) return false;
			size_t vlen = pos - start;
			if (val_out != NULL && val_cap > 1u) {
				size_t cp = vlen < val_cap - 1u ? vlen : val_cap - 1u;
				memcpy(val_out, body + start, cp);
				val_out[cp] = '\0';
			}
			return true;
		}
		if (body[pos] >= '0' && body[pos] <= '9') {
			size_t start = pos;
			while (pos < body_len && body[pos] >= '0' && body[pos] <= '9') pos++;
			size_t vlen = pos - start;
			if (val_out != NULL && val_cap > 1u) {
				size_t cp = vlen < val_cap - 1u ? vlen : val_cap - 1u;
				memcpy(val_out, body + start, cp);
				val_out[cp] = '\0';
			}
			return true;
		}
		return false;
	}
	return false;
}

static inline bool
rw_anisette_check_json_body(const char *body, size_t body_len,
    bool *has_mid_out, bool *has_otp_out, bool *has_lu_out, uint64_t *rinfo_out)
{
	char tmp[64];
	bool mid = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-M", tmp, sizeof(tmp));
	bool otp = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD", tmp, sizeof(tmp));
	bool lu = rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-LU", tmp, sizeof(tmp));
	uint64_t rinfo = RW_ANISETTE_DEFAULT_RINFO;
	if (rw_anisette_find_json_value(body, body_len, "X-Apple-I-MD-RINFO", tmp, sizeof(tmp))) {
		rinfo = rw_anisette_parse_rinfo(tmp);
	}
	if (has_mid_out != NULL) *has_mid_out = mid;
	if (has_otp_out != NULL) *has_otp_out = otp;
	if (has_lu_out != NULL) *has_lu_out = lu;
	if (rinfo_out != NULL) *rinfo_out = rinfo;
	return mid && otp;
}

static inline bool
rw_anisette_is_loopback_url(const char *url)
{
	if (url == NULL) return false;
	return (strncmp(url, "http://127.0.0.1:", 17u) == 0 ||
	        strncmp(url, "http://localhost:", 17u) == 0);
}

static inline bool
rw_anisette_parse_u64_strict(const char *s, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (s == NULL || *s < '0' || *s > '9') return false;
	uint64_t val = 0ULL;
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
		s++;
	}
	if (*s != '\0' || val == 0ULL) return false;
	if (out != NULL) *out = val;
	return true;
}

static inline bool
rw_anisette_check_store_json_body(const char *body, size_t body_len,
    bool *has_amd_m_out, bool *has_amd_out)
{
	char tmp[96];
	bool mid = rw_anisette_find_json_value(body, body_len, "X-Apple-AMD-M", tmp, sizeof(tmp));
	bool otp = rw_anisette_find_json_value(body, body_len, "X-Apple-AMD", tmp, sizeof(tmp));
	if (has_amd_m_out != NULL) *has_amd_m_out = mid;
	if (has_amd_out != NULL) *has_amd_out = otp;
	return mid && otp;
}

static inline bool
rw_anisette_check_kbsync_json_body(const char *body, size_t body_len,
    bool *has_kbsync_out, uint64_t *bytes_out)
{
	char kb[384], bstr[32];
	bool has_kb = rw_anisette_find_json_value(body, body_len, "kbsync", kb, sizeof(kb)) && strlen(kb) >= 64u;
	uint64_t nbytes = 0ULL;
	if (rw_anisette_find_json_value(body, body_len, "bytes", bstr, sizeof(bstr))) {
		(void)rw_anisette_parse_u64_strict(bstr, &nbytes);
	}
	if (has_kbsync_out != NULL) *has_kbsync_out = has_kb;
	if (bytes_out != NULL) *bytes_out = nbytes;
	return has_kb && nbytes >= 64ULL;
}

static inline int
rw_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static inline bool
rw_ascii_streq_ci(const char *a, const char *b)
{
	if (a == NULL || b == NULL) return false;
	while (*a != '\0' && *b != '\0') {
		if (rw_ascii_tolower((unsigned char)*a) != rw_ascii_tolower((unsigned char)*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

/* Parse auth_native_mode.txt content into explicit mode; unrecognized/malformed text fails closed to OFF. */
static inline rw_auth_native_mode_t
rw_auth_native_parse_mode(const char *raw, size_t len)
{
	char tok[24];
	size_t i = 0u, n = 0u;

	if (raw == NULL || len == 0u) return RW_AUTH_NATIVE_OFF;
	while (i < len && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')) {
		i++;
	}
	if (i >= len || raw[i] == '#') return RW_AUTH_NATIVE_OFF;
	while (i < len && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '\0') {
		if (n + 1u >= sizeof(tok)) return RW_AUTH_NATIVE_OFF;
		tok[n++] = raw[i++];
	}
	tok[n] = '\0';
	if (rw_ascii_streq_ci(tok, "fast")) return RW_AUTH_NATIVE_FAST;
	if (rw_ascii_streq_ci(tok, "itunes-ua")) return RW_AUTH_NATIVE_ITUNES_UA;
	return RW_AUTH_NATIVE_OFF;
}

static inline rw_auth_native_mode_t
rw_auth_native_should_rewrite(
    bool is_accountsd,
    bool anisette_enabled,
    rw_auth_native_mode_t mode,
    const char *http_method,
    const char *host,
    const char *path)
{
	if (!is_accountsd || !anisette_enabled) return RW_AUTH_NATIVE_OFF;
	if (mode != RW_AUTH_NATIVE_FAST && mode != RW_AUTH_NATIVE_ITUNES_UA) return RW_AUTH_NATIVE_OFF;
	if (!rw_ascii_streq_ci(http_method, "POST")) return RW_AUTH_NATIVE_OFF;
	if (!rw_ascii_streq_ci(host, "auth.itunes.apple.com")) return RW_AUTH_NATIVE_OFF;
	if (path == NULL || strcmp(path, "/auth/v1/native") != 0) return RW_AUTH_NATIVE_OFF;
	return mode;
}

#ifndef _WIN32
static inline bool
rw_auth_native_validate_stat(mode_t mode, uid_t uid, off_t size, uid_t expected_uid)
{
	if (!S_ISREG(mode)) return false;
	if (uid != expected_uid) return false;
	if ((mode & (mode_t)0022) != 0) return false;
	if (size <= 0 || size > (off_t)RW_AUTH_NATIVE_MODE_MAX_BYTES) return false;
	return true;
}

/*
 * Read auth_native_mode.txt with C1 security invariants:
 * - Missing file (ENOENT) -> default RW_AUTH_NATIVE_FAST (caller still gates on anisette_url active).
 * - Symlink (ELOOP), non-root, group/world-writable, FIFO, directory, oversized (>64 B), or I/O error
 *   -> fail-closed RW_AUTH_NATIVE_OFF.
 */
static inline rw_auth_native_mode_t
rw_auth_native_read_mode_uid(const char *path, uid_t expected_uid)
{
	char buf[RW_AUTH_NATIVE_MODE_MAX_BYTES + 1];
	struct stat st;
	int fd;
	size_t total = 0u;

	if (path == NULL || path[0] == '\0') return RW_AUTH_NATIVE_OFF;
	do {
		fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	} while (fd < 0 && errno == EINTR);
	if (fd < 0) {
		return (errno == ENOENT) ? RW_AUTH_NATIVE_FAST : RW_AUTH_NATIVE_OFF;
	}
	if (fstat(fd, &st) != 0 ||
	    !rw_auth_native_validate_stat(st.st_mode, st.st_uid, st.st_size, expected_uid)) {
		close(fd);
		return RW_AUTH_NATIVE_OFF;
	}
	while (total < (size_t)RW_AUTH_NATIVE_MODE_MAX_BYTES) {
		ssize_t r = read(fd, buf + total, (size_t)RW_AUTH_NATIVE_MODE_MAX_BYTES - total);
		if (r < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return RW_AUTH_NATIVE_OFF;
		}
		if (r == 0) break;
		total += (size_t)r;
	}
	close(fd);
	if (total == 0u) return RW_AUTH_NATIVE_OFF;
	buf[total] = '\0';
	return rw_auth_native_parse_mode(buf, total);
}
#endif /* !_WIN32 */

/* ============================================================================
 * Pure-C11 Anisette HTTP, Platform & RFC 3174 SHA-1 Self-2FA Helpers
 * (Shared with annibale_anisetted.mm and host ASan+UBSan tests)
 * ============================================================================ */

#define RW_ANI_PROV_CLIENT_INFO_MAC "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
#define RW_ANI_PROV_CLIENT_INFO_IOS "<iPhone18,2> <iPhone OS;26.6.2;23G90> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
#define RW_ANI_PROV_CLIENT_INFO     RW_ANI_PROV_CLIENT_INFO_MAC
#define RW_ANI_MAX_HDR_BYTES        4096u
#define RW_ANI_MAX_BODY_BYTES       16384u
#define RW_ANI_MAX_PROV_SESSIONS    16u
#define RW_ANI_PROV_SESSION_TTL_SEC 120LL
#define RW_ANI_MAX_MD_CACHE         16u
#define RW_ANI_PLATFORM_MAX_BYTES   64LL

typedef enum {
	RW_ANI_PLAT_MAC    = 1,
	RW_ANI_PLAT_IPHONE = 3,
} rw_ani_platform_t;

static inline bool
rw_ani_eq_ci(const char *s, size_t slen, const char *lit)
{
	size_t llen = strlen(lit);
	if (slen != llen) return false;
	for (size_t i = 0u; i < llen; i++) {
		if (rw_ascii_tolower((unsigned char)s[i]) != rw_ascii_tolower((unsigned char)lit[i])) {
			return false;
		}
	}
	return true;
}

static inline rw_ani_platform_t
rw_ani_parse_platform_flag(const char *raw, size_t len)
{
	if (raw == NULL || len == 0u) {
		return RW_ANI_PLAT_IPHONE;
	}
	size_t s = 0u;
	while (s < len && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) {
		s++;
	}
	if (s >= len || raw[s] == '#') {
		return RW_ANI_PLAT_IPHONE;
	}
	size_t e = s;
	while (e < len && raw[e] != '\r' && raw[e] != '\n' && raw[e] != ' ' && raw[e] != '\t') {
		e++;
	}
	size_t tlen = e - s;
	if (rw_ani_eq_ci(raw + s, tlen, "mac") || rw_ani_eq_ci(raw + s, tlen, "macos")) {
		return RW_ANI_PLAT_MAC;
	}
	if (rw_ani_eq_ci(raw + s, tlen, "iphone") || rw_ani_eq_ci(raw + s, tlen, "ios")) {
		return RW_ANI_PLAT_IPHONE;
	}
	return RW_ANI_PLAT_IPHONE;
}

static inline const char *
rw_ani_client_info_for_platform(rw_ani_platform_t plat)
{
	return (plat == RW_ANI_PLAT_IPHONE) ? RW_ANI_PROV_CLIENT_INFO_IOS : RW_ANI_PROV_CLIENT_INFO_MAC;
}

static inline const char *
rw_ani_platform_name(rw_ani_platform_t plat)
{
	return (plat == RW_ANI_PLAT_IPHONE) ? "iphone" : "mac";
}

static inline bool
rw_ani_serial_is_valid(const char *s, size_t len)
{
	if (s == NULL || len < 8u || len > 32u) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		          (c >= '0' && c <= '9') || c == '-';
		if (!ok) return false;
	}
	return true;
}

static inline bool
rw_ani_find_hdr_end(const char *buf, size_t len, size_t *hdr_end_out)
{
	if (hdr_end_out != NULL) *hdr_end_out = 0u;
	if (buf == NULL || len < 4u) return false;
	for (size_t i = 0u; i + 3u < len; i++) {
		if (buf[i] == '\r' && buf[i + 1u] == '\n' &&
		    buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
			if (hdr_end_out != NULL) *hdr_end_out = i + 4u;
			return true;
		}
	}
	return false;
}

static inline bool
rw_ani_prefix_ci(const char *s, size_t slen, const char *prefix, size_t plen)
{
	if (slen < plen) return false;
	for (size_t i = 0u; i < plen; i++) {
		if (rw_ascii_tolower((unsigned char)s[i]) != rw_ascii_tolower((unsigned char)prefix[i])) {
			return false;
		}
	}
	return true;
}

static inline bool
rw_ani_parse_content_length(const char *hdrs, size_t hdr_len, size_t *cl_out, int *err_status_out)
{
	if (cl_out != NULL) *cl_out = 0u;
	if (err_status_out != NULL) *err_status_out = 400;
	if (hdrs == NULL || hdr_len < 4u) return false;

	bool seen_cl = false;
	size_t cl_val = 0u;
	size_t pos = 0u;
	while (pos + 1u < hdr_len && !(hdrs[pos] == '\r' && hdrs[pos + 1u] == '\n')) {
		pos++;
	}
	if (pos + 1u >= hdr_len) return false;
	pos += 2u;

	while (pos < hdr_len) {
		size_t line_start = pos;
		while (pos + 1u < hdr_len && !(hdrs[pos] == '\r' && hdrs[pos + 1u] == '\n')) {
			pos++;
		}
		size_t line_len = pos - line_start;
		if (pos + 1u < hdr_len) pos += 2u;
		else break;
		if (line_len == 0u) break;

		const char *line = hdrs + line_start;
		if (rw_ani_prefix_ci(line, line_len, "transfer-encoding:", 18u)) {
			if (err_status_out != NULL) *err_status_out = 400;
			return false;
		}
		if (rw_ani_prefix_ci(line, line_len, "content-length:", 15u)) {
			size_t vpos = 15u;
			while (vpos < line_len && (line[vpos] == ' ' || line[vpos] == '\t')) vpos++;
			size_t vend = line_len;
			while (vend > vpos && (line[vend - 1u] == ' ' || line[vend - 1u] == '\t')) vend--;
			if (vend == vpos) {
				if (err_status_out != NULL) *err_status_out = 400;
				return false;
			}
			uint64_t val = 0ULL;
			for (size_t i = vpos; i < vend; i++) {
				if (line[i] < '0' || line[i] > '9') {
					if (err_status_out != NULL) *err_status_out = 400;
					return false;
				}
				uint64_t d = (uint64_t)(line[i] - '0');
				if (val > (UINT64_MAX - d) / 10ULL) {
					if (err_status_out != NULL) *err_status_out = 413;
					return false;
				}
				val = val * 10ULL + d;
			}
			if (val > (uint64_t)RW_ANI_MAX_BODY_BYTES) {
				if (err_status_out != NULL) *err_status_out = 413;
				return false;
			}
			if (seen_cl && cl_val != (size_t)val) {
				if (err_status_out != NULL) *err_status_out = 400;
				return false;
			}
			seen_cl = true;
			cl_val = (size_t)val;
		}
	}
	if (cl_out != NULL) *cl_out = cl_val;
	return true;
}

static inline bool
rw_ani_parse_positive_dsid(const char *s, size_t len, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (s == NULL || len == 0u || len > 20u) return false;
	uint64_t val = 0ULL;
	for (size_t i = 0u; i < len; i++) {
		if (s[i] < '0' || s[i] > '9') return false;
		uint64_t d = (uint64_t)(s[i] - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
	}
	if (val == 0ULL || val == UINT64_MAX || val == (UINT64_MAX - 1ULL)) {
		return false;
	}
	if (out != NULL) *out = val;
	return true;
}

static inline bool
rw_ani_parse_u32_nonzero(const char *s, size_t len, uint32_t *out)
{
	if (out != NULL) *out = 0u;
	if (s == NULL || len == 0u || len > 10u) return false;
	uint64_t val = 0ULL;
	for (size_t i = 0u; i < len; i++) {
		if (s[i] < '0' || s[i] > '9') return false;
		val = val * 10ULL + (uint64_t)(s[i] - '0');
		if (val > 0x7fffffffULL) return false;
	}
	if (val == 0ULL) return false;
	if (out != NULL) *out = (uint32_t)val;
	return true;
}

typedef struct {
	uint32_t session_id;
	uint64_t dsid;
	int64_t created_at;
	bool is_store_amd;
	bool active;
} rw_prov_slot_meta_t;

static inline bool
rw_prov_slot_is_expired(const rw_prov_slot_meta_t *m, int64_t now)
{
	if (m == NULL || !m->active) return false;
	return (now < m->created_at) || ((now - m->created_at) >= RW_ANI_PROV_SESSION_TTL_SEC);
}

static inline size_t
rw_prov_sweep_expired(rw_prov_slot_meta_t *slots, size_t cap, int64_t now)
{
	size_t evicted = 0u;
	if (slots == NULL) return 0u;
	for (size_t i = 0u; i < cap; i++) {
		if (rw_prov_slot_is_expired(&slots[i], now)) {
			slots[i].active = false;
			slots[i].session_id = 0u;
			slots[i].dsid = 0ULL;
			evicted++;
		}
	}
	return evicted;
}

static inline size_t
rw_prov_pick_slot(rw_prov_slot_meta_t *slots, size_t cap, int64_t now)
{
	(void)rw_prov_sweep_expired(slots, cap, now);
	for (size_t i = 0u; i < cap; i++) {
		if (!slots[i].active) return i;
	}
	size_t oldest = 0u;
	for (size_t i = 1u; i < cap; i++) {
		if (slots[i].created_at < slots[oldest].created_at) {
			oldest = i;
		}
	}
	return oldest;
}

static inline int
rw_prov_find_slot(const rw_prov_slot_meta_t *slots, size_t cap,
    uint32_t sid, uint64_t dsid, bool is_store_amd, int64_t now)
{
	if (slots == NULL || sid == 0u) return -1;
	for (size_t i = 0u; i < cap; i++) {
		if (!slots[i].active) continue;
		if (rw_prov_slot_is_expired(&slots[i], now)) continue;
		if (slots[i].session_id == sid &&
		    slots[i].is_store_amd == is_store_amd &&
		    (is_store_amd || slots[i].dsid == dsid)) {
			return (int)i;
		}
	}
	return -1;
}

static inline uint32_t
rw_prov_next_sid(uint32_t *counter)
{
	if (counter == NULL) return 1u;
	uint32_t v = *counter;
	if (v == 0u || v >= 0x7fffffffu) {
		v = 1u;
	}
	*counter = (v >= 0x7fffffffu) ? 1u : (v + 1u);
	return v;
}

static inline bool
rw_ani_parse_http_status_line(const char *buf, size_t len, long *code_out)
{
	if (code_out != NULL) *code_out = 0L;
	if (buf == NULL || len < 12u) return false;
	if (memcmp(buf, "HTTP/1.", 7u) != 0 || (buf[7] != '0' && buf[7] != '1') || buf[8] != ' ') {
		return false;
	}
	size_t i = 8u;
	while (i < len && buf[i] == ' ') i++;
	if (i + 3u > len) return false;
	long code = 0L;
	for (size_t k = 0u; k < 3u; k++) {
		char c = buf[i + k];
		if (c < '0' || c > '9') return false;
		code = code * 10L + (long)(c - '0');
	}
	if (i + 3u < len && buf[i + 3u] != ' ' && buf[i + 3u] != '\r' && buf[i + 3u] != '\n') {
		return false;
	}
	if (code < 100L || code > 599L) return false;
	if (code_out != NULL) *code_out = code;
	return true;
}

static inline bool
rw_ani_decode_chunked_bounds(const uint8_t *src, size_t src_len,
    uint8_t *dst, size_t dst_cap, size_t *out_len)
{
	if (out_len != NULL) *out_len = 0u;
	if (src == NULL || (dst == NULL && dst_cap > 0u)) return false;
	size_t pos = 0u;
	size_t out_pos = 0u;
	while (pos < src_len) {
		size_t crlf = pos;
		while (crlf + 1u < src_len && !(src[crlf] == '\r' && src[crlf + 1u] == '\n')) {
			crlf++;
		}
		if (crlf + 1u >= src_len) return false;
		size_t hex_end = pos;
		while (hex_end < crlf && src[hex_end] != ';' && src[hex_end] != ' ' && src[hex_end] != '\t') {
			hex_end++;
		}
		if (hex_end == pos || (hex_end - pos) > 8u) return false;
		uint64_t csz = 0ULL;
		for (size_t i = pos; i < hex_end; i++) {
			uint8_t c = src[i];
			uint64_t nib = 0ULL;
			if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
			else if (c >= 'a' && c <= 'f') nib = (uint64_t)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F') nib = (uint64_t)(c - 'A' + 10);
			else return false;
			if (csz > (UINT64_MAX >> 4)) return false;
			csz = (csz << 4) | nib;
		}
		pos = crlf + 2u;
		if (csz == 0ULL) {
			if (out_len != NULL) *out_len = out_pos;
			return true;
		}
		if (csz > (uint64_t)(src_len - pos) || csz > (uint64_t)(dst_cap - out_pos)) {
			return false;
		}
		if (dst != NULL) {
			memcpy(dst + out_pos, src + pos, (size_t)csz);
		}
		out_pos += (size_t)csz;
		pos += (size_t)csz;
		if (pos + 2u > src_len || src[pos] != '\r' || src[pos + 1u] != '\n') {
			return false;
		}
		pos += 2u;
	}
	return false;
}

static inline bool
rw_ani_skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t off, size_t *next_off_out)
{
	if (next_off_out != NULL) *next_off_out = off;
	if (pkt == NULL || off >= pkt_len) return false;
	for (unsigned steps = 0u; steps < 128u && off < pkt_len; steps++) {
		uint8_t tag = pkt[off];
		if (tag == 0u) {
			if (next_off_out != NULL) *next_off_out = off + 1u;
			return true;
		}
		if ((tag & 0xc0u) == 0xc0u) {
			if (off + 2u > pkt_len) return false;
			if (next_off_out != NULL) *next_off_out = off + 2u;
			return true;
		}
		if ((tag & 0xc0u) != 0u) {
			return false;
		}
		size_t adv = 1u + (size_t)tag;
		if (adv > pkt_len - off) return false;
		off += adv;
	}
	return false;
}

typedef struct {
	uint32_t fail_streak;
	int64_t  until_ms;
} rw_ani_backoff_t;

static inline void
rw_ani_backoff_init(rw_ani_backoff_t *b)
{
	if (b == NULL) return;
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}

static inline bool
rw_ani_backoff_is_open(const rw_ani_backoff_t *b, int64_t now_ms)
{
	if (b == NULL || b->fail_streak == 0u || b->until_ms <= 0LL) return false;
	return now_ms < b->until_ms;
}

static inline int64_t
rw_ani_backoff_on_failure(rw_ani_backoff_t *b, int64_t now_ms, int64_t base_ms, int64_t max_ms)
{
	if (b == NULL || base_ms <= 0LL || max_ms < base_ms) return 0LL;
	if (b->fail_streak < 16u) b->fail_streak++;
	int64_t delay = base_ms;
	for (uint32_t i = 1u; i < b->fail_streak; i++) {
		if (delay >= max_ms / 2LL) {
			delay = max_ms;
			break;
		}
		delay *= 2LL;
	}
	if (delay > max_ms) delay = max_ms;
	b->until_ms = (now_ms <= INT64_MAX - delay) ? (now_ms + delay) : INT64_MAX;
	return delay;
}

static inline void
rw_ani_backoff_on_success(rw_ani_backoff_t *b)
{
	if (b == NULL) return;
	b->fail_streak = 0u;
	b->until_ms = 0LL;
}

static inline uint32_t
rw_ani_rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static inline void
rw_ani_sha1_compress(uint32_t h[5], const uint8_t block[64])
{
	uint32_t w[80];
	for (size_t i = 0u; i < 16u; i++) {
		w[i] = ((uint32_t)block[i * 4u] << 24) |
		       ((uint32_t)block[i * 4u + 1u] << 16) |
		       ((uint32_t)block[i * 4u + 2u] << 8) |
		       ((uint32_t)block[i * 4u + 3u]);
	}
	for (size_t i = 16u; i < 80u; i++) {
		w[i] = rw_ani_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	}
	uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
	for (size_t i = 0u; i < 80u; i++) {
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
		uint32_t tmp = rw_ani_rotl32(a, 5u) + f + e + k + w[i];
		e = d;
		d = c;
		c = rw_ani_rotl32(b, 30u);
		b = a;
		a = tmp;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	h[4] += e;
	volatile uint32_t *vw = w;
	for (size_t i = 0u; i < 80u; i++) vw[i] = 0u;
}

/*
 * Clean-room Apple ADIGenerateOTPCode derivation verified bit-for-bit against macOS 27 (26A434) adid:
 *   digest = SHA-1(otp16 || mid60)    (76-byte input; platform-agnostic for Mac & iOS ADI)
 *   code   = be64(digest[0..7]) % 1000000   (unsigned 64-bit modulo -> 0..999999)
 */
static inline bool
rw_ani_derive_login_code(const uint8_t otp16[16], const uint8_t mid60[60], uint32_t *out_code)
{
	if (otp16 == NULL || mid60 == NULL || out_code == NULL) {
		return false;
	}
	uint8_t blk0[64];
	uint8_t blk1[64];
	memcpy(blk0, otp16, 16u);
	memcpy(blk0 + 16u, mid60, 48u);
	memset(blk1, 0, sizeof(blk1));
	memcpy(blk1, mid60 + 48u, 12u);
	blk1[12] = 0x80u;
	/* Bit length = 76 * 8 = 608 = 0x0260 in big-endian 64-bit trailer at bytes 56..63 */
	blk1[62] = 0x02u;
	blk1[63] = 0x60u;

	uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
	rw_ani_sha1_compress(h, blk0);
	rw_ani_sha1_compress(h, blk1);

	uint64_t v = ((uint64_t)h[0] << 32) | (uint64_t)h[1];
	*out_code = (uint32_t)(v % 1000000ULL);

	volatile uint8_t *v0 = blk0;
	volatile uint8_t *v1 = blk1;
	volatile uint32_t *vh = h;
	for (size_t i = 0u; i < 64u; i++) { v0[i] = 0u; v1[i] = 0u; }
	for (size_t i = 0u; i < 5u; i++) vh[i] = 0u;
	return true;
}

static inline uint32_t
rw_ani_login_code_ttl_sec(int64_t unix_sec)
{
	int64_t s = (unix_sec >= 0LL) ? unix_sec : 0LL;
	return (uint32_t)(30LL - (s % 30LL));
}

#endif /* ANNIBALE_ANISETTE_UTIL_H */
