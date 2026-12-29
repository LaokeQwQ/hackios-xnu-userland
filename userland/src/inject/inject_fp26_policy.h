// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

#ifndef INJECT_FP26_POLICY_H
#define INJECT_FP26_POLICY_H

#include <stdint.h>
#include <string.h>

/* ---- Pure host-testable logic helpers (shared by production dylib & ASan+UBSan host tests) ---- */

#define RW_FP_BIG_STACK_MIN (4u << 20)
#define RW_FP_BIG_STACK     (24u << 20)

typedef int (*rw_fp_kpersona_find_fn)(const char *name, uint32_t uid,
    uint32_t *id_out, size_t *idlen);
typedef int (*rw_fp_setenv_fn)(const char *name, const char *value, int overwrite, void *ctx);

static inline bool
rw_fp_is_target_prog(const char *progname)
{
	if (progname == NULL) {
		return false;
	}
	return strcmp(progname, "fileproviderd") == 0 ||
	    strcmp(progname, "LocalStorageFileProvider") == 0;
}

static inline bool
rw_fp_is_rb_prog(const char *progname)
{
	return progname != NULL && strcmp(progname, "runningboardd") == 0;
}

static inline bool
rw_fp_is_ui_service_prog(const char *progname)
{
	if (progname == NULL) {
		return false;
	}
	return strcmp(progname, "SharingUIService") == 0 ||
	    strcmp(progname, "SharingViewService") == 0 ||
	    strcmp(progname, "QuickLookUIExtension") == 0 ||
	    strcmp(progname, "Preview") == 0 ||
	    strcmp(progname, "com.apple.DocumentManager.Service") == 0;
}

static inline bool
rw_fp_is_voicememos_prog(const char *progname)
{
	return progname != NULL && strcmp(progname, "VoiceMemos") == 0;
}

static inline bool
rw_fp_is_mi_prog(const char *progname)
{
	if (progname == NULL) {
		return false;
	}
	return strcmp(progname, "com.apple.MobileInstallationHelperService") == 0 ||
	    strcmp(progname, "installd") == 0 ||
	    strcmp(progname, "installcoordinationd") == 0;
}

/* Spatial bypass is on unless HAKIOS_VM_SPATIAL is exactly "1". */
static inline bool
rw_fp_vm_bypass_enabled(const char *env_val)
{
	return env_val == NULL || strcmp(env_val, "1") != 0;
}

/* RCVoiceMemosChannelConfiguration: 0 = Mono, 1 = Stereo, 2 = SpatialAudioCapture. */
static inline long
rw_fp_vm_map_channel_config(long cfg)
{
	return cfg == 2L ? 0L : cfg;
}

static inline bool
rw_fp_should_boost_stack(const char *progname, size_t req_stack)
{
	return (rw_fp_is_ui_service_prog(progname) || rw_fp_is_voicememos_prog(progname)) &&
	    req_stack < RW_FP_BIG_STACK_MIN;
}

static inline bool
rw_fp_is_space(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/*
 * Parse whitespace-delimited caenv=NAME=VALUE tokens from kern.bootargs.
 * Strictly requires token boundary (rejects foo_caenv=...), non-empty NAME, and total
 * NAME=VALUE length < 160 bytes. Returns count of applied entries.
 */
static inline size_t
rw_fp_parse_caenv(const char *bootargs, rw_fp_setenv_fn setenv_fn, void *ctx)
{
	size_t applied = 0u;
	const char *p;

	if (bootargs == NULL || setenv_fn == NULL) {
		return 0u;
	}

	p = bootargs;
	while (*p != '\0') {
		const char *tok_start;
		size_t tok_len;

		while (*p != '\0' && rw_fp_is_space(*p)) {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		tok_start = p;
		while (*p != '\0' && !rw_fp_is_space(*p)) {
			p++;
		}
		tok_len = (size_t)(p - tok_start);
		if (tok_len > 6u && memcmp(tok_start, "caenv=", 6u) == 0) {
			const char *kv = tok_start + 6u;
			size_t kv_len = tok_len - 6u;
			char setting[160];
			char *eq;

			if (kv_len >= sizeof(setting)) {
				continue;
			}
			memcpy(setting, kv, kv_len);
			setting[kv_len] = '\0';
			eq = strchr(setting, '=');
			if (eq == NULL || eq == setting) {
				continue;
			}
			*eq = '\0';
			if (setenv_fn(setting, eq + 1, 1, ctx) == 0) {
				applied++;
			}
		}
	}
	return applied;
}

static inline void
rw_fp_append_bytes(char *buf, size_t cap, size_t *pos, const char *src, size_t n)
{
	size_t avail;

	if (buf == NULL || cap == 0u || pos == NULL || src == NULL || *pos + 1u >= cap) {
		return;
	}
	avail = cap - 1u - *pos;
	if (n > avail) {
		n = avail;
	}
	if (n > 0u) {
		memcpy(buf + *pos, src, n);
		*pos += n;
	}
	buf[*pos] = '\0';
}

static inline void
rw_fp_append_cstr(char *buf, size_t cap, size_t *pos, const char *s)
{
	if (s == NULL) {
		s = "(null)";
	}
	rw_fp_append_bytes(buf, cap, pos, s, strlen(s));
}

static inline void
rw_fp_append_dec(char *buf, size_t cap, size_t *pos, int val)
{
	char tmp[24];
	size_t idx = 0u;
	uint64_t u;

	if (val < 0) {
		rw_fp_append_bytes(buf, cap, pos, "-", 1u);
		u = (uint64_t)(-(int64_t)val);
	} else {
		u = (uint64_t)val;
	}
	if (u == 0u) {
		tmp[idx++] = '0';
	} else {
		while (u > 0u && idx < sizeof(tmp)) {
			tmp[idx++] = (char)('0' + (u % 10u));
			u /= 10u;
		}
	}
	while (idx > 0u) {
		idx--;
		rw_fp_append_bytes(buf, cap, pos, &tmp[idx], 1u);
	}
}

static inline void
rw_fp_append_hex64(char *buf, size_t cap, size_t *pos, uint64_t val)
{
	static const char hex[] = "0123456789abcdef";
	char out[18];

	out[0] = '0';
	out[1] = 'x';
	for (int i = 0; i < 16; i++) {
		unsigned shift = (unsigned)((15 - i) * 4);
		out[2 + i] = hex[(val >> shift) & 0xfu];
	}
	rw_fp_append_bytes(buf, cap, pos, out, sizeof(out));
}

/*
 * Async-signal-safe, allocation-free crash summary formatter.
 * Guarantees NUL termination whenever cap > 0 and returns written byte length (excluding NUL).
 */
static inline size_t
rw_fp_format_crash_line(char *buf, size_t cap, const char *prog, int pid, int sig,
    uintptr_t fault_addr)
{
	size_t pos = 0u;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	buf[0] = '\0';
	rw_fp_append_cstr(buf, cap, &pos, "[redwood26_fp] crash proc=");
	rw_fp_append_cstr(buf, cap, &pos, prog != NULL && prog[0] != '\0' ? prog : "unknown");
	rw_fp_append_cstr(buf, cap, &pos, " pid=");
	rw_fp_append_dec(buf, cap, &pos, pid);
	rw_fp_append_cstr(buf, cap, &pos, " sig=");
	rw_fp_append_dec(buf, cap, &pos, sig);
	rw_fp_append_cstr(buf, cap, &pos, " addr=");
	rw_fp_append_hex64(buf, cap, &pos, (uint64_t)fault_addr);
	rw_fp_append_bytes(buf, cap, &pos, "\n", 1u);
	return pos;
}

static inline bool
rw_fp_is_hfs_private_var(const char *fstype, const char *mnton)
{
	if (fstype == NULL || mnton == NULL) {
		return false;
	}
	if (strcmp(fstype, "hfs") != 0) {
		return false;
	}
	return strcmp(mnton, "/private/var") == 0 || strcmp(mnton, "/var") == 0;
}

static inline void
rw_fp_spoof_statfs_apfs(char *dst_fstype, size_t dst_cap)
{
	if (dst_fstype == NULL || dst_cap < 5u) {
		return;
	}
	memcpy(dst_fstype, "apfs", 5u);
}

static inline unsigned int
rw_fp_select_volume_role(const char *fstype, const char *mnton, unsigned int fallback_role)
{
	if (rw_fp_is_hfs_private_var(fstype, mnton)) {
		return 1u; /* Home volume role */
	}
	return fallback_role;
}

static inline bool
rw_fp_lookup_kernel_persona(const char *utf8, uint32_t *out_uid,
    rw_fp_kpersona_find_fn lookup_fn)
{
	uint32_t uid = (uint32_t)-1;
	size_t cnt = 1u;
	int rc;

	if (utf8 == NULL || utf8[0] == '\0' || lookup_fn == NULL) {
		return false;
	}
	rc = lookup_fn(utf8, (uint32_t)-1, &uid, &cnt);
	if (rc != 1 || cnt != 1u || uid == (uint32_t)-1) {
		return false;
	}
	if (out_uid != NULL) {
		*out_uid = uid;
	}
	return true;
}

/*
 * 23G90 InstalledContentLibrary -[MIFileManager copyVolumeInfo:forURL:error:] (0x1b39e9c3c):
 *   +0x000: uuid[16], +0x010: fs_type[16], +0x020: mount_point[1024] -> total 0x420 bytes.
 */
typedef struct rw_mi_volume_info {
	uint8_t uuid[16];
	char fs_type[16];
	char mount_point[1024];
} rw_mi_volume_info_t;

_Static_assert(sizeof(rw_mi_volume_info_t) == 0x420u,
    "23G90 MIFileManager copyVolumeInfo struct ABI must be 0x420 bytes");
_Static_assert(offsetof(rw_mi_volume_info_t, fs_type) == 0x10u,
    "rw_mi_volume_info_t.fs_type offset must be 0x10");
_Static_assert(offsetof(rw_mi_volume_info_t, mount_point) == 0x20u,
    "rw_mi_volume_info_t.mount_point offset must be 0x20");

static inline bool
rw_fp_mi_spoof_volume_info(rw_mi_volume_info_t *info)
{
	if (info == NULL) {
		return false;
	}
	if (memchr(info->fs_type, '\0', sizeof(info->fs_type)) == NULL ||
	    memchr(info->mount_point, '\0', sizeof(info->mount_point)) == NULL) {
		return false;
	}
	if (!rw_fp_is_hfs_private_var(info->fs_type, info->mount_point)) {
		return false;
	}
	rw_fp_spoof_statfs_apfs(info->fs_type, sizeof(info->fs_type));
	return true;
}

/*
 * 23G90 InstalledContentLibrary stagingMode:
 *   0 = move (stageURLByMoving:), 1 = copyfile (0x000c0008, HFS+ safe),
 *   2 = raw clonefile() (only falls back on EXDEV; fails ENOTSUP on HFS+),
 *   3 = link() (hardlink, HFS+ safe).
 */
static inline int
rw_fp_mi_map_staging_mode(int staging_mode)
{
	return staging_mode == 2 ? 1 : staging_mode;
}

/*
 * 23G90 InstalledContentLibrary HFSX DataProtection (ENOTSUP=45 under CONFIG_PROTECT=0)
 * and installd SINF FairPlay validation (MIInstallerErrorDomain 120=-42056, 174=-42057).
 */
#define RW_FP_POSIX_ENOTSUP         45L
#define RW_FP_MI_ERR_SINF_NOT_VALID 120L
#define RW_FP_MI_ERR_SINF_MISSING   174L

static inline bool
rw_fp_mi_is_private_var_path(const char *path)
{
	if (path == NULL || path[0] == '\0') {
		return false;
	}
	if (strcmp(path, "/private/var") == 0 || strncmp(path, "/private/var/", 13u) == 0) {
		return true;
	}
	if (strcmp(path, "/var") == 0 || strncmp(path, "/var/", 5u) == 0) {
		return true;
	}
	return false;
}

static inline bool
rw_fp_mi_should_ignore_dp_error(const char *path, const char *domain, long code)
{
	if (!rw_fp_mi_is_private_var_path(path)) {
		return false;
	}
	if (domain == NULL || strcmp(domain, "NSPOSIXErrorDomain") != 0) {
		return false;
	}
	return code == RW_FP_POSIX_ENOTSUP;
}

static inline bool
rw_fp_mi_should_ignore_sinf_error(const char *progname, const char *domain, long code)
{
	if (progname == NULL || strcmp(progname, "installd") != 0) {
		return false;
	}
	if (domain == NULL || strcmp(domain, "MIInstallerErrorDomain") != 0) {
		return false;
	}
	return code == RW_FP_MI_ERR_SINF_NOT_VALID || code == RW_FP_MI_ERR_SINF_MISSING;
}

/*
 * FairPlay install-animation sync helpers (strictly inside installd after
 * -[MIInstallableBundle finalizeInstallationWithError:], before LaunchServices
 * registration finishes the SpringBoard/AppStore install progress ring).
 */
#define RW_FP_APPS_ROOT_PRIV      "/private/var/containers/Bundle/Application"
#define RW_FP_APPS_ROOT_VAR       "/var/containers/Bundle/Application"
#define RW_FP_ARMED_MARKER_PATH   "/private/var/containers/Bundle/Application/.rw_fpdec_armed"

static inline bool
rw_fp_mi_has_app_suffix(const char *s, size_t len)
{
	if (s == NULL || len < 5u) {
		return false;
	}
	const char *suf = s + len - 4u;
	return suf[0] == '.' &&
	    (suf[1] == 'a' || suf[1] == 'A') &&
	    (suf[2] == 'p' || suf[2] == 'P') &&
	    (suf[3] == 'p' || suf[3] == 'P');
}

static inline bool
rw_fp_mi_normalize_app_bundle_path(const char *raw, char *out, size_t cap)
{
	static const char k_priv[] = RW_FP_APPS_ROOT_PRIV "/";
	static const char k_var[]  = RW_FP_APPS_ROOT_VAR "/";
	const char *rel = NULL;
	size_t rlen, rel_len, pos = 0u;

	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap < 64u) {
		return false;
	}
	rlen = strlen(raw);
	while (rlen > 1u && raw[rlen - 1u] == '/') {
		rlen--;
	}
	if (rlen >= 1024u) {
		return false;
	}
	for (size_t i = 0u; i < rlen; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20u || c == 0x7fu || c == '\\') {
			return false;
		}
	}
	if (rlen > sizeof(k_priv) - 1u && memcmp(raw, k_priv, sizeof(k_priv) - 1u) == 0) {
		rel = raw + (sizeof(k_priv) - 1u);
		rel_len = rlen - (sizeof(k_priv) - 1u);
	} else if (rlen > sizeof(k_var) - 1u && memcmp(raw, k_var, sizeof(k_var) - 1u) == 0) {
		rel = raw + (sizeof(k_var) - 1u);
		rel_len = rlen - (sizeof(k_var) - 1u);
	} else {
		return false;
	}
	if (rel_len < 5u || !rw_fp_mi_has_app_suffix(rel, rel_len)) {
		return false;
	}
	size_t seg_start = 0u;
	for (size_t i = 0u; i <= rel_len; i++) {
		if (i == rel_len || rel[i] == '/') {
			size_t slen = i - seg_start;
			if (slen == 0u) return false;
			if (slen == 1u && rel[seg_start] == '.') return false;
			if (slen == 2u && rel[seg_start] == '.' && rel[seg_start + 1u] == '.') return false;
			seg_start = i + 1u;
		}
	}
	if ((sizeof(k_priv) - 1u) + rel_len + 1u > cap) {
		return false;
	}
	rw_fp_append_bytes(out, cap, &pos, k_priv, sizeof(k_priv) - 1u);
	rw_fp_append_bytes(out, cap, &pos, rel, rel_len);
	return pos == (sizeof(k_priv) - 1u) + rel_len;
}

static inline bool
rw_fp_mi_format_req_paths(const char *apps_root, int pid, uint32_t seq,
    char *tmp_out, size_t tmp_cap, char *req_out, size_t req_cap)
{
	size_t p1 = 0u, p2 = 0u;
	if (tmp_out != NULL && tmp_cap > 0u) tmp_out[0] = '\0';
	if (req_out != NULL && req_cap > 0u) req_out[0] = '\0';
	if (apps_root == NULL || apps_root[0] != '/' || pid <= 0 ||
	    tmp_out == NULL || req_out == NULL || tmp_cap < 48u || req_cap < 48u) {
		return false;
	}
	size_t rlen = strlen(apps_root);
	while (rlen > 1u && apps_root[rlen - 1u] == '/') rlen--;
	if (rlen + 36u >= tmp_cap || rlen + 36u >= req_cap) {
		return false;
	}
	rw_fp_append_bytes(tmp_out, tmp_cap, &p1, apps_root, rlen);
	rw_fp_append_cstr(tmp_out, tmp_cap, &p1, "/.rw_fpdec_tmp_");
	rw_fp_append_dec(tmp_out, tmp_cap, &p1, pid);
	rw_fp_append_cstr(tmp_out, tmp_cap, &p1, "_");
	rw_fp_append_dec(tmp_out, tmp_cap, &p1, (int)(seq & 0x7fffffffu));

	rw_fp_append_bytes(req_out, req_cap, &p2, apps_root, rlen);
	rw_fp_append_cstr(req_out, req_cap, &p2, "/.rw_fpdec_req_");
	rw_fp_append_dec(req_out, req_cap, &p2, pid);
	rw_fp_append_cstr(req_out, req_cap, &p2, "_");
	rw_fp_append_dec(req_out, req_cap, &p2, (int)(seq & 0x7fffffffu));
	return p1 > rlen + 16u && p2 > rlen + 16u;
}

#define RW_FP_MH_BUNDLE 8u

static inline bool
rw_fp_verbose_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	    strcmp(env_val, "on") == 0 ||
	    strcmp(env_val, "ON") == 0 ||
	    strcmp(env_val, "true") == 0 ||
	    strcmp(env_val, "TRUE") == 0 ||
	    strcmp(env_val, "yes") == 0 ||
	    strcmp(env_val, "YES") == 0;
}

static inline bool
rw_fp_vm_image_wants_probe(bool in_register, bool all_hooked, uint32_t filetype,
    bool has_dylib_id, const char *base_name)
{
	if (in_register || all_hooked) {
		return false;
	}
	if (filetype == RW_FP_MH_BUNDLE) {
		return true;
	}
	if (!has_dylib_id || base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strstr(base_name, "VoiceMemos") != NULL ||
	    strstr(base_name, "Recording") != NULL;
}

static inline bool
rw_fp_mi_image_wants_probe(bool in_register, bool all_hooked, uint32_t filetype,
    bool has_dylib_id, const char *base_name)
{
	if (in_register || all_hooked) {
		return false;
	}
	if (filetype == RW_FP_MH_BUNDLE) {
		return true;
	}
	if (!has_dylib_id || base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strstr(base_name, "InstalledContent") != NULL ||
	    strstr(base_name, "MobileInstallation") != NULL ||
	    strcmp(base_name, "AppInstallCoordinator") == 0;
}


#endif /* INJECT_FP26_POLICY_H */
