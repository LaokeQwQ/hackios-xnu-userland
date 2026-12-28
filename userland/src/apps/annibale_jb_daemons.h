/*
 * annibale_jb_daemons.h - Opt-in /var/jb/Library/LaunchDaemons discovery,
 * allowlist persistence, confined spawning, and clean teardown for
 * annibale-settingsd (Track #74).
 *
 * iOS 26 launchd reads only /System/Library/xpc/launchd.plist and ignores
 * /var/jb/Library/LaunchDaemons. Rather than mutating the system launchd
 * cache, annibale-settingsd starts only user-approved daemons whose executable
 * resides strictly inside the managed /var/jb prefix, and skips all third-party
 * daemons whenever Safe Mode is active or /var/jb is disabled.
 */
#ifndef ANNIBALE_JB_DAEMONS_H
#define ANNIBALE_JB_DAEMONS_H

#include "annibale_safemode.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANN_JBD_ALLOW_FILE_DEFAULT "/private/var/annibale-settings/jb-daemons.enabled"
#define ANN_JBD_DIR_REL            "Library/LaunchDaemons"
#define ANN_JBD_MAX_DAEMONS        32u
#define ANN_JBD_MAX_ARGS           32u

struct ann_jbd_entry {
	char label[128];
	char program[256];
	bool enabled;
	bool running;
	int32_t pid;
};

struct ann_jbd_tracked {
	char label[128];
	int32_t pid;
};

struct ann_jbd_ops {
	int (*spawn_proc)(void *opaque, const char *exec_path, char *const argv[], int32_t *out_pid);
	int (*signal_proc)(void *opaque, int32_t pid, int sig);
	/* Returns 1 if pid is still running, 0 if exited/gone. */
	int (*poll_alive)(void *opaque, int32_t pid);
	void *opaque;
};

struct ann_jbd_mgr {
	char allow_file[512];
	struct ann_jbd_tracked tracked[ANN_JBD_MAX_DAEMONS];
	size_t tracked_count;
	struct ann_jbd_ops ops;
};

void ann_jbd_mgr_init(struct ann_jbd_mgr *mgr);
bool ann_jbd_label_valid(const char *label);
bool ann_jbd_program_confined(const struct ann_jb_paths *paths, const char *program,
    char *resolved_out, size_t resolved_cap);

int  ann_jbd_list(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    struct ann_jbd_entry *out_entries, size_t max_entries, size_t *out_count);
int  ann_jbd_set_enabled(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label, bool enable, bool allow_start, int32_t *out_pid);
int  ann_jbd_boot_start(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, uint32_t *out_started);
void ann_jbd_stop_all(struct ann_jbd_mgr *mgr);

/* Trigger a clean SpringBoard reload (SIGTERM to UID 501 SpringBoard via sysctl KERN_PROC_ALL). */
int  ann_respring_springboard(void);

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_JB_DAEMONS_H */
