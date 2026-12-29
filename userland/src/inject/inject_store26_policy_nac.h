// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

#ifndef INJECT_STORE26_POLICY_NAC_H
#define INJECT_STORE26_POLICY_NAC_H


static inline __attribute__((unused)) bool
rw_store_compat_i64_override(const char *key, int64_t *out_val)
{
	if (key == NULL || key[0] == '\0') {
		return false;
	}
	if (strcmp(key, "ChipID") == 0) {
		if (out_val != NULL) {
			*out_val = RW_STORE_COMPAT_CHIP_ID;
		}
		return true;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_arm64_is_branch_or_ret(uint32_t insn)
{
	if ((insn & 0xfc000000u) == 0x14000000u) {
		return true; /* B <imm26> */
	}
	if ((insn & 0xfffffc1fu) == 0xd61f0000u || (insn & 0xfffffc1fu) == 0xd65f0000u) {
		return true; /* BR / RET Xn */
	}
	if (insn == 0xd65f0fffu || insn == 0xd65f0bffu) {
		return true; /* RETAA / RETAB */
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_arm64_decode_b(uint64_t pc, uint32_t insn, uint64_t *out_target)
{
	if ((insn & 0xfc000000u) != 0x14000000u || out_target == NULL) {
		return false;
	}
	int32_t imm26 = (int32_t)(insn & 0x03ffffffu);
	if ((imm26 & 0x02000000) != 0) {
		imm26 |= (int32_t)0xfc000000u;
	}
	*out_target = pc + (uint64_t)((int64_t)imm26 << 2);
	return true;
}

static inline __attribute__((unused)) bool
rw_arm64_safe_for_mshook(const uint32_t *insns, size_t count)
{
	if (insns == NULL || count < 4u) {
		return false;
	}
	for (size_t i = 0u; i < 4u; i++) {
		if (rw_arm64_is_branch_or_ret(insns[i])) {
			return false;
		}
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_mg_pick_hook_pc(
    uint64_t sym_pc,
    const uint32_t *sym_insns,
    size_t sym_count,
    uint64_t *out_pc,
    bool *out_followed_thunk)
{
	if (out_followed_thunk != NULL) {
		*out_followed_thunk = false;
	}
	if (sym_pc == 0ULL || sym_insns == NULL || out_pc == NULL) {
		return false;
	}
	if (sym_count >= 4u && rw_arm64_safe_for_mshook(sym_insns, sym_count)) {
		*out_pc = sym_pc;
		return true;
	}
	/* MGCopyAnswer on iOS 26 is an 8-byte thunk: mov x1, #0; b <MGCopyAnswer_internal> */
	if (sym_count >= 2u && sym_insns[0] == 0xd2800001u &&
	    rw_arm64_decode_b(sym_pc + 4ULL, sym_insns[1], out_pc)) {
		if (out_followed_thunk != NULL) {
			*out_followed_thunk = true;
		}
		return true;
	}
	return false;
}

/*
 * Stage 1 non-SEP iCloud auth helpers:
 *   - Process scoping for BAA exclusion/fill (akd/Preferences/appleaccountd/accountsd)
 *     and AAAbsintheSigner diagnostics/bridge (Preferences/appleaccountd).
 *   - Strict APNs device token hex validator (64..128 even hex chars -> lowercase).
 *   - Optional loopback-only NAC signer config parser (/private/var/hakios_sapd/nac_signer.conf).
 */
#define RW_APNS_TOKEN_PATH            "/private/var/hakios/apns_token.txt"
#define RW_APNS_TOKEN_MIN_HEX         64u
#define RW_APNS_TOKEN_MAX_HEX         128u
#define RW_APNS_TOKEN_MAX_FILE_BYTES  256LL
#define RW_APNS_TOKEN_CACHE_TTL_MS    5000LL

#define RW_NAC_SIGNER_CONF_PATH       "/private/var/hakios/nac_signer.conf"
#define RW_NAC_SIGNER_CONF_MAX_BYTES  512LL
#define RW_NAC_SIGNER_CONF_CACHE_MS   5000LL
#define RW_NAC_SIGNER_MAX_BODY_BYTES  (1024u * 1024u)
#define RW_NAC_SIGNER_MAX_REPLY_BYTES 32768u
#define RW_NAC_SIGNER_NONCE_MIN_LEN   8u
#define RW_NAC_SIGNER_NONCE_MAX_LEN   128u

#define RW_POSIX_MODE_IFMT            0170000u
#define RW_POSIX_MODE_IFREG           0100000u
#define RW_POSIX_MODE_IWGRP           0000020u
#define RW_POSIX_MODE_IROTH           0000004u
#define RW_POSIX_MODE_IWOTH           0000002u

static inline __attribute__((unused)) bool
rw_proc_wants_baa_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "akd") == 0 ||
	       strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "ind") == 0 ||
	       strcmp(proc, "familycircled") == 0 ||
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
rw_proc_wants_nac_signer_hooks(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "Preferences") == 0 ||
	       strcmp(proc, "appleaccountd") == 0 ||
	       strcmp(proc, "accountsd") == 0 ||
	       strcmp(proc, "ind") == 0;
}

static inline __attribute__((unused)) bool
rw_baa_should_exclude(bool is_baa_proc, bool anisette_enabled)
{
	return is_baa_proc && anisette_enabled;
}

typedef enum {
	RW_BAA_HDRS_PASSTHROUGH = 0,
	RW_BAA_HDRS_USE_SNAPSHOT = 1,
	RW_BAA_HDRS_MERGE_SNAPSHOT = 2,
} rw_baa_hdrs_action_t;

static inline __attribute__((unused)) rw_baa_hdrs_action_t
rw_baa_all_headers_decide(
    bool anisette_enabled,
    bool orig_is_dict,
    bool orig_has_md,
    bool orig_has_mdm,
    bool orig_has_rinfo,
    bool has_snapshot)
{
	if (!anisette_enabled || !has_snapshot) {
		return RW_BAA_HDRS_PASSTHROUGH;
	}
	if (!orig_is_dict) {
		return RW_BAA_HDRS_USE_SNAPSHOT;
	}
	if (!orig_has_md || !orig_has_mdm || !orig_has_rinfo) {
		return RW_BAA_HDRS_MERGE_SNAPSHOT;
	}
	return RW_BAA_HDRS_PASSTHROUGH;
}

static inline __attribute__((unused)) bool
rw_aa_should_skip_absinthe_ex(bool anisette_enabled, bool has_completion, bool nac_bridge_active)
{
	if (nac_bridge_active) {
		return false;
	}
	return rw_aa_should_skip_absinthe(anisette_enabled, has_completion);
}

/*
 * 23G90 ind directly invokes -[AAAbsintheSigner signatureForData:completion:]
 * behind a semaphore (0x10001eba4..0x10001ed9c) instead of going through
 * AAURLSessionContext, and cleanly skips attaching an Absinthe header when
 * sig == nil (0x10001ed68: cbz x1, 0x10001ed9c). When no loopback NAC bridge
 * is active, short-circuiting local Absinthe in ind avoids in-process NAC
 * _KxmB0CKvgWt -42184 / AAError -4403 errors.
 */
static inline __attribute__((unused)) bool
rw_aa_absinthe_signer_should_skip_local(
    const char *proc,
    bool anisette_enabled,
    bool has_completion,
    bool nac_bridge_active)
{
	if (proc == NULL || strcmp(proc, "ind") != 0) {
		return false;
	}
	return rw_aa_should_skip_absinthe_ex(anisette_enabled, has_completion, nac_bridge_active);
}

static inline __attribute__((unused)) bool
rw_anisette_should_retry_connect(bool is_loopback, long status, int attempt)
{
	return is_loopback && status == 0L && attempt >= 0 && attempt < 2;
}

static inline __attribute__((unused)) bool
rw_cache_is_fresh(int64_t cached_at_ms, int64_t now_ms, int64_t ttl_ms)
{
	if (cached_at_ms <= 0LL || ttl_ms <= 0LL || now_ms < cached_at_ms) {
		return false;
	}
	return (now_ms - cached_at_ms) < ttl_ms;
}

static inline __attribute__((unused)) bool
rw_apns_token_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < (int64_t)RW_APNS_TOKEN_MIN_HEX || st_size > RW_APNS_TOKEN_MAX_FILE_BYTES) {
		return false;
	}
	return true;
}

/*
 * Strictly validate an APNs device token hex string:
 *   - 64..128 even hex characters, normalized to lowercase.
 *   - Rejects leading/embedded/trailing spaces/tabs, non-hex characters, odd lengths,
 *     multi-line payloads, or out-of-range lengths.
 *   - Allows at most a single trailing LF or CRLF line terminator (POSIX text file).
 */
static inline __attribute__((unused)) bool
rw_apns_parse_token_hex(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) {
		return false;
	}
	size_t n = 0u;
	size_t i = 0u;
	for (; raw[i] != '\0'; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c == '\r' || c == '\n') {
			if (c == '\r') {
				if (raw[i + 1u] != '\n' || raw[i + 2u] != '\0') {
					out[0] = '\0';
					return false;
				}
			} else if (raw[i + 1u] != '\0') {
				out[0] = '\0';
				return false;
			}
			break;
		}
		if (n >= RW_APNS_TOKEN_MAX_HEX) {
			out[0] = '\0';
			return false;
		}
		if (c >= '0' && c <= '9') {
			out[n++] = (char)c;
		} else if (c >= 'a' && c <= 'f') {
			out[n++] = (char)c;
		} else if (c >= 'A' && c <= 'F') {
			out[n++] = (char)(c + ('a' - 'A'));
		} else {
			out[0] = '\0';
			return false;
		}
	}
	if (n < RW_APNS_TOKEN_MIN_HEX || n > RW_APNS_TOKEN_MAX_HEX || (n & 1u) != 0u) {
		out[0] = '\0';
		return false;
	}
	out[n] = '\0';
	return true;
}

typedef struct {
	bool bridge_enabled;
	bool diag_enabled;
	uint16_t port;
	char nonce[RW_NAC_SIGNER_NONCE_MAX_LEN + 1u];
} rw_nac_signer_conf_t;

static inline __attribute__((unused)) bool
rw_nac_conf_validate_stat(uint32_t st_mode, uint32_t st_uid, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if (st_uid != 0u) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size <= 0LL || st_size > RW_NAC_SIGNER_CONF_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_parse_loopback_endpoint(const char *val, size_t len, uint16_t *port_out)
{
	static const char k_lo[] = "127.0.0.1:";
	const size_t k_lo_len = sizeof(k_lo) - 1u;
	if (port_out != NULL) {
		*port_out = 0u;
	}
	if (val == NULL || port_out == NULL || len <= k_lo_len || len > k_lo_len + 5u) {
		return false;
	}
	if (memcmp(val, k_lo, k_lo_len) != 0) {
		return false;
	}
	uint32_t port = 0u;
	for (size_t i = k_lo_len; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		if (c < '0' || c > '9') {
			return false;
		}
		port = port * 10u + (uint32_t)(c - '0');
		if (port > 65535u) {
			return false;
		}
	}
	if (port == 0u || port > 65535u) {
		return false;
	}
	*port_out = (uint16_t)port;
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_validate_nonce(const char *val, size_t len, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (val == NULL || out == NULL || cap <= RW_NAC_SIGNER_NONCE_MAX_LEN) {
		return false;
	}
	if (len < RW_NAC_SIGNER_NONCE_MIN_LEN || len > RW_NAC_SIGNER_NONCE_MAX_LEN) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		bool ok = (c >= '0' && c <= '9') ||
		    (c >= 'a' && c <= 'z') ||
		    (c >= 'A' && c <= 'Z') ||
		    c == '-' || c == '_' || c == '.';
		if (!ok) {
			out[0] = '\0';
			return false;
		}
		out[i] = (char)c;
	}
	out[len] = '\0';
	return true;
}

static inline __attribute__((unused)) bool
rw_nac_parse_bool_tok(const char *val, size_t len, bool *out_val)
{
	if (val == NULL || out_val == NULL || len == 0u || len > 5u) {
		return false;
	}
	if (len == 1u && val[0] == '1') {
		*out_val = true;
		return true;
	}
	if (len == 1u && val[0] == '0') {
		*out_val = false;
		return true;
	}
	char lo[8];
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)val[i];
		lo[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
	}
	lo[len] = '\0';
	if (strcmp(lo, "on") == 0 || strcmp(lo, "true") == 0 || strcmp(lo, "yes") == 0) {
		*out_val = true;
		return true;
	}
	if (strcmp(lo, "off") == 0 || strcmp(lo, "false") == 0 || strcmp(lo, "no") == 0) {
		*out_val = false;
		return true;
	}
	return false;
}

/*
 * Parse /private/var/hakios_sapd/nac_signer.conf:
 *   Supported key=value lines (comments start with '#', blank lines ignored):
 *     endpoint=127.0.0.1:<port>
 *     nonce=<8..128 safe ASCII token>
 *     diag=0|1|on|off|true|false
 *     enabled=0|1|on|off|true|false  (optional; defaults to enabled when endpoint+nonce present)
 *   Also accepts a single-line shorthand: "127.0.0.1:<port> <nonce>"
 *   Bridge activates ONLY when a valid 127.0.0.1:<port> AND a valid nonce are both configured
 *   and enabled is not explicitly false. Any malformed endpoint/nonce disables bridge safely.
 */
static inline __attribute__((unused)) bool
rw_nac_signer_parse_conf(const char *raw, size_t raw_len, rw_nac_signer_conf_t *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (raw == NULL || raw_len == 0u || raw_len > (size_t)RW_NAC_SIGNER_CONF_MAX_BYTES) {
		return false;
	}
	bool has_endpoint = false;
	bool has_nonce = false;
	bool explicitly_disabled = false;
	bool invalid_bridge_field = false;
	uint16_t parsed_port = 0u;
	char parsed_nonce[RW_NAC_SIGNER_NONCE_MAX_LEN + 1u];
	parsed_nonce[0] = '\0';

	size_t pos = 0u;
	while (pos < raw_len) {
		size_t line_start = pos;
		while (pos < raw_len && raw[pos] != '\n') {
			if (raw[pos] == '\0') {
				memset(out, 0, sizeof(*out));
				return false;
			}
			pos++;
		}
		size_t line_end = pos;
		if (pos < raw_len && raw[pos] == '\n') {
			pos++;
		}
		if (line_end > line_start && raw[line_end - 1u] == '\r') {
			line_end--;
		}
		while (line_start < line_end && (raw[line_start] == ' ' || raw[line_start] == '\t')) {
			line_start++;
		}
		while (line_end > line_start && (raw[line_end - 1u] == ' ' || raw[line_end - 1u] == '\t')) {
			line_end--;
		}
		if (line_start >= line_end || raw[line_start] == '#') {
			continue;
		}
		const char *line = raw + line_start;
		size_t llen = line_end - line_start;

		const char *eq = (const char *)memchr(line, '=', llen);
		if (eq != NULL) {
			size_t klen = (size_t)(eq - line);
			while (klen > 0u && (line[klen - 1u] == ' ' || line[klen - 1u] == '\t')) {
				klen--;
			}
			const char *val = eq + 1;
			size_t vlen = llen - (size_t)(val - line);
			while (vlen > 0u && (*val == ' ' || *val == '\t')) {
				val++;
				vlen--;
			}
			while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) {
				vlen--;
			}
			if (klen == 8u && memcmp(line, "endpoint", 8u) == 0) {
				if (rw_nac_parse_loopback_endpoint(val, vlen, &parsed_port)) {
					has_endpoint = true;
				} else {
					invalid_bridge_field = true;
				}
			} else if (klen == 5u && memcmp(line, "nonce", 5u) == 0) {
				if (rw_nac_validate_nonce(val, vlen, parsed_nonce, sizeof(parsed_nonce))) {
					has_nonce = true;
				} else {
					invalid_bridge_field = true;
				}
			} else if (klen == 4u && memcmp(line, "diag", 4u) == 0) {
				bool dv = false;
				if (rw_nac_parse_bool_tok(val, vlen, &dv)) {
					out->diag_enabled = dv;
				}
			} else if (klen == 7u && memcmp(line, "enabled", 7u) == 0) {
				bool ev = false;
				if (rw_nac_parse_bool_tok(val, vlen, &ev)) {
					if (!ev) {
						explicitly_disabled = true;
					}
				} else {
					invalid_bridge_field = true;
				}
			}
		} else {
			/* Shorthand: "127.0.0.1:<port> <nonce>" */
			size_t sp = 0u;
			while (sp < llen && line[sp] != ' ' && line[sp] != '\t') {
				sp++;
			}
			if (sp == 0u || sp >= llen) {
				bool ev = false;
				if (rw_nac_parse_bool_tok(line, llen, &ev) && !ev) {
					explicitly_disabled = true;
				} else {
					invalid_bridge_field = true;
				}
				continue;
			}
			size_t nstart = sp;
			while (nstart < llen && (line[nstart] == ' ' || line[nstart] == '\t')) {
				nstart++;
			}
			if (rw_nac_parse_loopback_endpoint(line, sp, &parsed_port) &&
			    rw_nac_validate_nonce(line + nstart, llen - nstart, parsed_nonce, sizeof(parsed_nonce))) {
				has_endpoint = true;
				has_nonce = true;
			} else {
				invalid_bridge_field = true;
			}
		}
	}

	if (!explicitly_disabled && !invalid_bridge_field && has_endpoint && has_nonce) {
		out->bridge_enabled = true;
		out->port = parsed_port;
		memcpy(out->nonce, parsed_nonce, strlen(parsed_nonce) + 1u);
	}
	return out->bridge_enabled || out->diag_enabled;
}

/*
 * Stage 1B cdpd non-SEP guard helpers (/private/var/hakios_sapd/cdpd_guard.txt).
 * Default ON when file is absent; writing "0"/"off"/"false"/"no" disables the guard
 * for 100% native passthrough. Never blocks sign-out, FollowUp clear, or non-interactive queries.
 */
#define RW_CDPD_GUARD_PATH            "/private/var/hakios/cdpd_guard.txt"
#define RW_CDPD_GUARD_MAX_BYTES       64LL
#define RW_CDPD_GUARD_CACHE_TTL_MS    5000LL

typedef enum {
	RW_CDPD_OP_HANDLE_STATE = 0,
	RW_CDPD_OP_REPAIR_CDP = 1,
	RW_CDPD_OP_REPAIR_PDP = 2,
	RW_CDPD_OP_SHOULD_REPAIR = 3,
	RW_CDPD_OP_SHOULD_AUTH_REPAIR = 4,
	RW_CDPD_OP_SHOULD_SILENT_ESCROW = 5,
	RW_CDPD_OP_POST_FOLLOWUP = 6,
	RW_CDPD_OP_ALLOW_ENROLLMENT = 7,
	RW_CDPD_OP_CLEAR_FOLLOWUP = 8,
	RW_CDPD_OP_SIGN_OUT_CLEANUP = 9,
} rw_cdpd_op_t;

static inline __attribute__((unused)) bool
rw_proc_is_cdpd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "cdpd") == 0;
}

/*
 * Stage 2B/2C Tier-1 non-ADP iCloud & PCS MasterKey daemons requiring ONLY
 * akpu->cku keychain compat (zero AppStore/Mescal/FairPlay/Anisette/VFX/rehook overhead).
 */
static inline __attribute__((unused)) bool
rw_proc_is_icloud_kc_only(const char *proc)
{
	if (proc == NULL || proc[0] == '\0') {
		return false;
	}
	return strcmp(proc, "cloudd") == 0 ||
	       strcmp(proc, "bird") == 0 ||
	       strcmp(proc, "cloudphotod") == 0 ||
	       strcmp(proc, "photolibraryd") == 0 ||
	       strcmp(proc, "dataaccessd") == 0 ||
	       strcmp(proc, "calaccessd") == 0 ||
	       strcmp(proc, "com.apple.sbd") == 0 ||
	       strcmp(proc, "ProtectedCloudKeySyncing") == 0 ||
	       strcmp(proc, "syncdefaultsd") == 0 ||
	       strcmp(proc, "icloudmailagent") == 0 ||
	       strcmp(proc, "mstreamd") == 0 ||
	       strcmp(proc, "gamed") == 0;
}

static inline __attribute__((unused)) bool
rw_cdpd_guard_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < 0LL || st_size > RW_CDPD_GUARD_MAX_BYTES) {
		return false;
	}
	return true;
}

/*
 * Parse /private/var/hakios_sapd/cdpd_guard.txt:
 *   - Default ON (true) when missing/empty/comment-only/unrecognized.
 *   - Explicit "0" / "off" / "false" / "no" (case-insensitive) -> OFF (false).
 *   - Explicit "1" / "on" / "true" / "yes" -> ON (true).
 */
static inline __attribute__((unused)) bool
rw_cdpd_guard_parse_flag(const char *raw, size_t len)
{
	if (raw == NULL || len == 0u) {
		return true;
	}
	size_t s = 0u;
	while (s < len && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) {
		s++;
	}
	if (s >= len || raw[s] == '#') {
		return true;
	}
	size_t e = s;
	while (e < len && raw[e] != '\r' && raw[e] != '\n' && raw[e] != ' ' && raw[e] != '\t') {
		e++;
	}
	bool val = true;
	if (rw_nac_parse_bool_tok(raw + s, e - s, &val)) {
		return val;
	}
	return true;
}

/*
 * Decide whether cdpd guard should short-circuit an operation:
 *   - Strictly limited to cdpd when guard_enabled == true.
 *   - Interactive state/repair ops (HANDLE_STATE, REPAIR_CDP, REPAIR_PDP) short-circuit
 *     ONLY when has_ui_provider == true; non-interactive (uiProvider == nil) ALWAYS pass through.
 *   - Repair-check / silent-escrow / post-followup / enrollment ops short-circuit to prevent
 *     Octagon interactive prompts and background repair storms.
 *   - Sign-out, cleanup, and clearFollowUp ops NEVER short-circuit.
 */
static inline __attribute__((unused)) bool
rw_cdpd_should_short_circuit(bool is_cdpd, bool guard_enabled, rw_cdpd_op_t op, bool has_ui_provider)
{
	if (!is_cdpd || !guard_enabled) {
		return false;
	}
	switch (op) {
	case RW_CDPD_OP_HANDLE_STATE:
	case RW_CDPD_OP_REPAIR_CDP:
	case RW_CDPD_OP_REPAIR_PDP:
		return has_ui_provider;
	case RW_CDPD_OP_SHOULD_REPAIR:
	case RW_CDPD_OP_SHOULD_AUTH_REPAIR:
	case RW_CDPD_OP_SHOULD_SILENT_ESCROW:
	case RW_CDPD_OP_POST_FOLLOWUP:
	case RW_CDPD_OP_ALLOW_ENROLLMENT:
		return true;
	case RW_CDPD_OP_CLEAR_FOLLOWUP:
	case RW_CDPD_OP_SIGN_OUT_CLEANUP:
	default:
		return false;
	}
}

/*
 * Stage 2D cloudd compatibility helpers (strictly scoped to cloudd only):
 *   1. Dual-persona normalization: maps libredwood26 legacy synthetic persona UUID
 *      (11111111-1111-4111-8111-000000000501) used by group-0 user apps to the real
 *      kernel Personal Persona (queried dynamically from launchPersona/currentPersona/
 *      UMUserPersonaAttributes, fallback FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5) so
 *      CKPersona / CKDAppContainerTuple / CKDAccountStore / _CKPersonasAreEquivalent
 *      never reject MobileNotes & third-party apps with "Invalid persona for container".
 *   2. C2 / CFNetwork HTTP/3 opt-out for icloud-content.com: forces HTTP/2 over TCP
 *      TLSv1.3 (which enjoys PPPoE TCP MSS clamping) on MMCS upload sessions so
 *      nsurlsessiond does not hit the IPv6 PPPoE 1492 B PMTU black hole over UDP/443 QUIC.
 */
#define RW_LEGACY_SYNTH_PERSONA_UUID        "11111111-1111-4111-8111-000000000501"
#define RW_REAL_PERSONAL_PERSONA_FALLBACK   "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5"

static inline __attribute__((unused)) bool
rw_proc_is_cloudd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "cloudd") == 0;
}

static inline __attribute__((unused)) bool
rw_cloudd_is_legacy_synth_persona(const char *persona_str)
{
	static const char k_legacy[] = RW_LEGACY_SYNTH_PERSONA_UUID;
	if (persona_str == NULL) {
		return false;
	}
	size_t n = strlen(persona_str);
	if (n != sizeof(k_legacy) - 1u) {
		return false;
	}
	return rw_dd_str_eq_ci(persona_str, k_legacy);
}

static inline __attribute__((unused)) bool
rw_cloudd_normalize_persona_str(
    const char *in_persona,
    const char *real_personal,
    char *out,
    size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (!rw_cloudd_is_legacy_synth_persona(in_persona) || out == NULL || cap == 0u) {
		return false;
	}
	const char *target = RW_REAL_PERSONAL_PERSONA_FALLBACK;
	if (real_personal != NULL && real_personal[0] != '\0' &&
	    !rw_cloudd_is_legacy_synth_persona(real_personal)) {
		target = real_personal;
	}
	size_t tlen = strlen(target);
	if (tlen == 0u || tlen >= cap) {
		out[0] = '\0';
		return false;
	}
	memcpy(out, target, tlen + 1u);
	return true;
}

static inline __attribute__((unused)) bool
rw_cloudd_host_should_disable_http3(const char *host)
{
	static const char k_suffix[] = "icloud-content.com";
	const size_t k_suf_len = sizeof(k_suffix) - 1u;
	if (host == NULL || host[0] == '\0') {
		return false;
	}
	size_t len = strlen(host);
	if (len > 255u) {
		return false;
	}
	/* Trim at most one trailing FQDN dot. */
	if (len > 0u && host[len - 1u] == '.') {
		len--;
	}
	if (len < k_suf_len) {
		return false;
	}
	/* Reject leading dot, double dots, or non-hostname delimiters. */
	if (host[0] == '.') {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)host[i];
		bool ok = (c >= 'a' && c <= 'z') ||
		          (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') ||
		          c == '-' || c == '.';
		if (!ok) {
			return false;
		}
		if (c == '.' && i + 1u < len && host[i + 1u] == '.') {
			return false;
		}
	}
	size_t off = len - k_suf_len;
	for (size_t i = 0u; i < k_suf_len; i++) {
		if (rw_dd_ascii_tolower((unsigned char)host[off + i]) != (unsigned char)k_suffix[i]) {
			return false;
		}
	}
	if (off == 0u) {
		return true;
	}
	return host[off - 1u] == '.';
}

/*
 * Parse C2RequestOptions sessionConfigurationName ("route=<host>:outOfProcess=T:...")
 * and match only the route host against icloud-content.com.
 */
static inline __attribute__((unused)) bool
rw_cloudd_c2_cfg_name_should_disable_http3(const char *cfg_name)
{
	if (cfg_name == NULL || cfg_name[0] == '\0') {
		return false;
	}
	const char *p = cfg_name;
	while (*p != '\0') {
		if ((p == cfg_name || p[-1] == ':' || p[-1] == ';') &&
		    rw_dd_has_prefix_ci(p, "route=")) {
			const char *h = p + 6;
			size_t hlen = 0u;
			while (h[hlen] != '\0' && h[hlen] != ':' && h[hlen] != ';') {
				if (hlen >= 255u) {
					return false;
				}
				hlen++;
			}
			if (hlen > 0u) {
				char host_buf[256];
				memcpy(host_buf, h, hlen);
				host_buf[hlen] = '\0';
				if (rw_cloudd_host_should_disable_http3(host_buf)) {
					return true;
				}
			}
			p = h + hlen;
			continue;
		}
		p++;
	}
	return false;
}

static inline __attribute__((unused)) bool
rw_cloudd_image_wants_rehook(const char *base)
{
	if (base == NULL || base[0] == '\0') {
		return false;
	}
	return strcmp(base, "CloudKit") == 0 ||
	       strcmp(base, "CloudKitDaemon") == 0 ||
	       strcmp(base, "C2") == 0 ||
	       strcmp(base, "UserManagement") == 0;
}

/*
 * Stage 3 native standalone apsd P12 client identity helpers (strictly apsd only).
 * Loads an on-device PKCS#12 push activation identity (cert + RSA private key) into
 * memory via SecPKCS12Import so 23G90 apsd connects directly to courier.push.apple.com:5223
 * without a VM forwarding daemon and without SEP/BAA hardware attestation.
 */
#define RW_APSD_IDENTITY_P12_PRIMARY   "/private/var/hakios/apns_identity.p12"
#define RW_APSD_IDENTITY_P12_FALLBACK  "/private/var/mobile/Library/ApplePushService/apns_identity.p12"
#define RW_APSD_IDENTITY_PASS_PRIMARY  "/private/var/hakios/apns_identity.pass"
#define RW_APSD_IDENTITY_PASS_FALLBACK "/private/var/mobile/Library/ApplePushService/apns_identity.pass"
#define RW_APSD_P12_MIN_BYTES          128LL
#define RW_APSD_P12_MAX_BYTES          65536LL
#define RW_APSD_PASS_MAX_BYTES         256LL
#define RW_APSD_RETRY_TTL_MS           5000LL

static inline __attribute__((unused)) bool
rw_proc_is_apsd_only(const char *proc)
{
	return proc != NULL && strcmp(proc, "apsd") == 0;
}

static inline __attribute__((unused)) bool
rw_apsd_p12_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	/* Reject group-writable, world-readable, or world-writable private-key P12 files. */
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IROTH | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < RW_APSD_P12_MIN_BYTES || st_size > RW_APSD_P12_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline __attribute__((unused)) bool
rw_apsd_pass_validate_stat(uint32_t st_mode, int64_t st_size)
{
	if ((st_mode & RW_POSIX_MODE_IFMT) != RW_POSIX_MODE_IFREG) {
		return false;
	}
	if ((st_mode & (RW_POSIX_MODE_IWGRP | RW_POSIX_MODE_IROTH | RW_POSIX_MODE_IWOTH)) != 0u) {
		return false;
	}
	if (st_size < 0LL || st_size > RW_APSD_PASS_MAX_BYTES) {
		return false;
	}
	return true;
}

/*
 * Parse optional single-line PKCS#12 passphrase file (empty passphrase allowed).
 * Strips at most one trailing LF or CRLF; rejects embedded NUL/CR/LF or overflow.
 */
static inline __attribute__((unused)) bool
rw_apsd_parse_passphrase(const char *raw, size_t len, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (out == NULL || cap == 0u) {
		return false;
	}
	if (raw == NULL || len == 0u) {
		return true;
	}
	size_t n = len;
	if (n > 0u && raw[n - 1u] == '\n') {
		n--;
		if (n > 0u && raw[n - 1u] == '\r') {
			n--;
		}
	}
	if (n >= cap) {
		out[0] = '\0';
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		if (raw[i] == '\0' || raw[i] == '\r' || raw[i] == '\n') {
			out[0] = '\0';
			return false;
		}
		out[i] = raw[i];
	}
	out[n] = '\0';
	return true;
}

#endif /* INJECT_STORE26_POLICY_NAC_H */
