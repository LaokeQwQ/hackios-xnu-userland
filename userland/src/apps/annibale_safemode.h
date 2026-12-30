/*
 * annibale_safemode.h - Two-layer Safe Mode, 19-process tweak denylist,
 * opt-in rootless /var/jb + tweak injection flag state, masked device info,
 * and sanitized .ips crash-log preview helpers for AnnibaleControl and
 * annibale-settingsd (Post-v0.3.6 P1B+P2).
 */
#ifndef ANNIBALE_SAFEMODE_H
#define ANNIBALE_SAFEMODE_H

#include "annibale_diag_export.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* CHRP NVRAM variable shared with xnuloader/loader_04b_nvram_bootargs.inc. */
#define ANN_SAFEMODE_NVRAM_KEY          "annibale-safemode"

/* SpringBoard crash-loop Safe Mode constants (design §4.1). */
#define ANN_SM_CRASH_WINDOW_SEC         60
#define ANN_SM_CRASH_THRESHOLD          2u
#define ANN_SM_STABLE_UPTIME_SEC        20

#define ANN_SM_STATE_FILE_DEFAULT       "/private/var/annibale-settings/sb-tweak-boot.state"
#define ANN_SM_ACTIVE_FILE_DEFAULT      "/private/var/annibale-settings/safemode.active"
#define ANN_SM_NOTIFY_TRIGGERED         "com.annibale.safemode.triggered"

/* Opt-in rootless /var/jb & tweak injection defaults (zero third-party binaries bundled). */
#define ANN_JB_STORE_DIR_DEFAULT        "/private/var/annibale-jb/procursus"
#define ANN_JB_ROOTHIDE_PARENT_DEFAULT  "/private/var/containers/Bundle/Application"
#define ANN_JB_LINK_DEFAULT             "/private/var/jb"
#define ANN_JB_FLAG_DEFAULT             "/private/var/annibale-settings/jb.enabled"
#define ANN_TWEAKS_FLAG_DEFAULT         "/private/var/annibale-settings/tweaks.enabled"
#define ANN_JB_INJECTOR_REL             "usr/lib/libellekit.dylib"
#define ANN_JB_TWEAKS_DIR_REL           "usr/lib/TweakInject"
#define ANN_JB_SUBSTRATE_DIR_REL        "Library/MobileSubstrate/DynamicLibraries"

#define ANN_CRASH_PREVIEW_MAX_BYTES     (32u * 1024u)
#define ANN_CRASH_LIST_LIMIT            32u

struct ann_sm_active_info {
	bool active;
	int64_t triggered_sec;
	uint32_t crash_count;
	char culprit[128];
	char candidates[512];
};

struct ann_jb_paths {
	char store_dir[512];
	char roothide_parent[512];
	char jb_link[512];
	char jb_flag[512];
	char tweaks_flag[512];
};

enum ann_jb_directory {
	ANN_JB_DIR_NONE, ANN_JB_DIR_EMPTY, ANN_JB_DIR_ARCHIVABLE, ANN_JB_DIR_SAVED
};

enum ann_jb_layout { ANN_JB_NONE, ANN_JB_SILEO, ANN_JB_ROOTLESS, ANN_JB_ROOTHIDE };

struct ann_jb_state {
	enum ann_jb_layout layout;
	bool jb_enabled;
	bool jb_present;
	bool jb_linked;
	bool jb_conflict;
	enum ann_jb_directory directory;
	bool injector_installed;
	bool tweaks_enabled;
	bool tweaks_effective;
	uint32_t tweak_count;
};

struct ann_crash_entry {
	char source;       /* 'm' = mobile, 'r' = root */
	char name[160];
	uint64_t size;
	int64_t mtime;
};

/* Parse kern.bootargs for exact annibale_safemode=1 and annibale_safe_gfx=1 tokens. */
void ann_sm_parse_bootargs(const char *bootargs, bool *out_safemode, bool *out_safe_gfx);

/* Returns true if proc_name is in the 21-process critical system denylist. */
bool ann_sm_is_process_denylisted(const char *proc_name);

/* SpringBoard crash-loop Safe Mode state machine (event-driven, zero polling). */
int  ann_sm_on_sb_boot(const char *state_path, const char *active_path,
    int64_t now_sec, int32_t pid, bool *out_tripped, struct ann_sm_active_info *out_active);
int  ann_sm_on_sb_loading(const char *state_path, const char *tweak_name);
int  ann_sm_on_sb_loaded_ok(const char *state_path);
int  ann_sm_on_sb_stable(const char *state_path, int64_t now_sec, int32_t pid);
bool ann_sm_read_active(const char *active_path, struct ann_sm_active_info *out);
int  ann_sm_clear_active(const char *active_path, const char *state_path);

/* Opt-in rootless /var/jb and separate tweaks_enabled management. */
void ann_jb_paths_init_default(struct ann_jb_paths *paths);
int  ann_jb_archive_directory(const struct ann_jb_paths *paths, bool restore);
int  ann_jb_remove_empty_directory(const struct ann_jb_paths *paths);
void ann_jb_query_state(const struct ann_jb_paths *paths, bool boot_safemode,
    bool crash_safemode, struct ann_jb_state *out);
int  ann_jb_reconcile_boot(const struct ann_jb_paths *paths, bool boot_safemode);
int  ann_jb_set_enabled(const struct ann_jb_paths *paths, bool enabled, bool boot_safemode);
int  ann_jb_set_tweaks_enabled(const struct ann_jb_paths *paths, bool enabled);
int  ann_jb_wipe(const struct ann_jb_paths *paths);
int  ann_roothide_repair_irisin_at(const struct ann_jb_paths *paths, const char *shim_src);
int  ann_roothide_repair_irisin_boot(const struct ann_jb_paths *paths);

/* Read-only masked SerialNumber formatter. */
void ann_device_mask_serial(const char *raw_serial, char *out, size_t cap);

/* Sanitized .ips / .crash listing and preview (reuses ann_diag_sanitize_text). */
bool ann_crash_filename_valid(const char *name);
int  ann_crash_list(const char *dir_mobile, const char *dir_root,
    struct ann_crash_entry *out_entries, size_t max_entries, size_t *out_count);
int  ann_crash_read_sanitized(const char *dir_mobile, const char *dir_root,
    char source, const char *filename,
    char *out_buf, size_t out_cap, struct ann_diag_redact_stats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_SAFEMODE_H */
