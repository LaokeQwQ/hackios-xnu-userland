#!/usr/bin/env python3
"""Host ASan+UBSan and real iPhoneOS arm64e tests for Post-v0.3.6 W6-B2:
  - One-shot CHRP NVRAM annibale-safemode clear on boot + boot_safemode skip
  - SpringBoard crash-loop Safe Mode state machine (>= 2 crashes in 60 s -> culprit
    breadcrumb + auto-suppress; reset after >= 20 s uptime)
  - 19-process critical system denylist (including AnnibaleControl & annibale-settingsd)
  - Opt-in rootless /var/jb + separate tweaks_enabled gating (zero third-party binaries)
  - Masked read-only Device Info & sanitized .ips crash-log preview
  - Real iPhoneOS arm64e -Wall -Wextra -Werror build of libannibale-tweaks.dylib
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
INJECT = ROOT / "userland/src/inject"

CORE_C = APPS / "annibale_settings_core.c"
DIAG_C = APPS / "annibale_diag_export.c"
BUILTIN_C = APPS / "annibale_builtin_app.c"
SAFEMODE_C = APPS / "annibale_safemode.c"
JBD_C = APPS / "annibale_jb_daemons.c"
TWEAKS_C = INJECT / "inject_tweaks.c"

HARNESS_C = r'''
#define ANN_SETTINGSD_NO_DARWIN_IO 1
#define ANN_SETTINGSD_NO_MAIN 1

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "annibale_settingsd.c"
#ifdef __APPLE__
#include <sys/xattr.h>
#endif

struct mock_env {
	char bootargs[512];
	char exec_inject[4096];
	char serial[64];
	int sysctl_set_calls;
	int exec_inject_set_calls;
	int respring_calls;
	int nvram_set_calls;
	int nvram_error;
	int bootargs_error;
	int package_rc;
	int installs;
	int removals;
	char last_nvram_key[64];
	char last_nvram_val[256];
	int notify_calls;
	char last_notify[128];
	int64_t fake_now;
};

static int m_get_str(void *op, const char *name, char *buf, size_t cap) {
	struct mock_env *m = (struct mock_env *)op;
	if (strcmp(name, "kern.bootargs") == 0) {
		if (m->bootargs_error) return m->bootargs_error;
		snprintf(buf, cap, "%s", m->bootargs);
		return 0;
	}
	if (strcmp(name, "kern.exec_inject") == 0) {
		snprintf(buf, cap, "%s", m->exec_inject);
		return 0;
	}
	if (strcmp(name, "hw.model") == 0) {
		snprintf(buf, cap, "V57AP");
		return 0;
	}
	if (strcmp(name, "kern.osversion") == 0) {
		snprintf(buf, cap, "23G90");
		return 0;
	}
	if (strcmp(name, "kern.version") == 0) {
		snprintf(buf, cap, "Darwin Kernel Version 25.6.0\nsecond line");
		return 0;
	}
	return ENOENT;
}

static int m_set_str(void *op, const char *name, const char *val) {
	struct mock_env *m = (struct mock_env *)op;
	if (strcmp(name, "kern.exec_inject") == 0) {
		snprintf(m->exec_inject, sizeof(m->exec_inject), "%s", val);
		m->exec_inject_set_calls++;
		return 0;
	}
	return ENOENT;
}

static int m_respring(void *op) {
	struct mock_env *m = (struct mock_env *)op;
	m->respring_calls++;
	return 0;
}

static int m_set_int(void *op, const char *name, int32_t val) {
	(void)name; (void)val;
	struct mock_env *m = (struct mock_env *)op;
	m->sysctl_set_calls++;
	return 0;
}

static int m_nvram_set(void *op, const char *key, const char *val) {
	struct mock_env *m = (struct mock_env *)op;
	m->nvram_set_calls++;
	snprintf(m->last_nvram_key, sizeof(m->last_nvram_key), "%s", key);
	snprintf(m->last_nvram_val, sizeof(m->last_nvram_val), "%s", val);
	return m->nvram_error;
}

static int m_notify(void *op, const char *name, uint64_t val) {
	(void)val;
	struct mock_env *m = (struct mock_env *)op;
	m->notify_calls++;
	snprintf(m->last_notify, sizeof(m->last_notify), "%s", name);
	return 0;
}

static int m_read_serial(void *op, char *buf, size_t cap) {
	struct mock_env *m = (struct mock_env *)op;
	snprintf(buf, cap, "%s", m->serial);
	return 0;
}

static int m_packages(void *op, const char *action) {
	struct mock_env *m = op;
	if (strcmp(action, "remove")) m->installs++;
	else m->removals++;
	return m->package_rc;
}

static int64_t m_now(void *op) {
	struct mock_env *m = (struct mock_env *)op;
	return m->fake_now;
}

static void write_file(const char *path, const char *body) {
	FILE *f = fopen(path, "wb");
	assert(f != NULL);
	fputs(body, f);
	fclose(f);
}

static void test_bootargs_and_denylist(void) {
	bool sm = false, gfx = false;
	ann_sm_parse_bootargs("pcie=10 annibale_safemode=1", &sm, &gfx);
	assert(sm && !gfx);
	ann_sm_parse_bootargs("pcie=10 annibale_safemode=1 annibale_safe_gfx=1", &sm, &gfx);
	assert(sm && gfx);
	ann_sm_parse_bootargs("xannibale_safemode=1 annibale_safemode=10", &sm, &gfx);
	assert(!sm && !gfx);
	ann_sm_parse_bootargs("annibale_safemode=1 annibale_safemode=0", &sm, &gfx);
	assert(!sm && !gfx);

	/* All 21 critical system processes must be denylisted. */
	const char *must_deny[] = {
		"launchd", "xpcproxy", "annibale-settingsd", "annibale-jpegd",
		"annibale-bootstrap", "trollstorehelper",
		"AnnibaleControl", "input26-service", "orientd", "annsh",
		"backboardd", "WindowServer", "CommCenter", "bluetoothd",
		"wifid", "securityd", "containermanagerd", "lsd", "installd",
		"mobileactivationd", "sapd",
		"/Applications/AnnibaleControl.app/AnnibaleControl",
		"/annibale/bin/annibale-jpegd",
		"/annibale/bin/annibale-bootstrap",
		NULL, "",
	};
	for (size_t i = 0; i < sizeof(must_deny) / sizeof(must_deny[0]); i++) {
		assert(ann_sm_is_process_denylisted(must_deny[i]));
	}
	assert(!ann_sm_is_process_denylisted("SpringBoard"));
	assert(!ann_sm_is_process_denylisted("MobileSafari"));

	/* Masked serial helper. */
	char masked[64];
	ann_device_mask_serial("C02ZK901ABCD", masked, sizeof(masked));
	assert(strcmp(masked, "C02****ABCD") == 0);
	ann_device_mask_serial("", masked, sizeof(masked));
	assert(strcmp(masked, "--") == 0);
	puts("  [PASS] bootargs token parser, 21-process denylist, and serial masking");
}

static void test_safemode_boot_and_rpc(const char *tmp) {
	struct mock_env env;
	memset(&env, 0, sizeof(env));
	env.fake_now = 1000000;
	snprintf(env.serial, sizeof(env.serial), "C02TEST9876");
	snprintf(env.exec_inject, sizeof(env.exec_inject),
	    "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences; /annibale/lib/libannibale-bb.dylib CommCenter");

	struct ann_daemon_ctx ctx;
	ann_daemon_ctx_init(&ctx);
	snprintf(ctx.plist_path, sizeof(ctx.plist_path), "%s/settings.plist", tmp);
	snprintf(ctx.mescal_flag_path, sizeof(ctx.mescal_flag_path), "%s/mescal.off", tmp);
	snprintf(ctx.sm_state_path, sizeof(ctx.sm_state_path), "%s/sb-tweak-boot.state", tmp);
	snprintf(ctx.sm_active_path, sizeof(ctx.sm_active_path), "%s/safemode.active", tmp);
	snprintf(ctx.jb_paths.store_dir, sizeof(ctx.jb_paths.store_dir), "%s/annibale-jb/procursus", tmp);
	snprintf(ctx.jb_paths.jb_link, sizeof(ctx.jb_paths.jb_link), "%s/jb", tmp);
	snprintf(ctx.jb_paths.jb_flag, sizeof(ctx.jb_paths.jb_flag), "%s/jb.enabled", tmp);
	snprintf(ctx.jb_paths.tweaks_flag, sizeof(ctx.jb_paths.tweaks_flag), "%s/tweaks.enabled", tmp);
	snprintf(ctx.crash_dir_mobile, sizeof(ctx.crash_dir_mobile), "%s/crashes_m", tmp);
	snprintf(ctx.crash_dir_root, sizeof(ctx.crash_dir_root), "%s/crashes_r", tmp);
	snprintf(ctx.exec_inject_opts.app_dir_0, sizeof(ctx.exec_inject_opts.app_dir_0), "%s/mock-apps", tmp);
	snprintf(ctx.exec_inject_opts.app_dir_1, sizeof(ctx.exec_inject_opts.app_dir_1), "%s/mock-sysapps", tmp);
	snprintf(ctx.exec_inject_opts.container_root, sizeof(ctx.exec_inject_opts.container_root), "%s/mock-containers", tmp);
	ctx.exec_inject_opts.cf_version = 2500.0;
	ctx.ops.sysctl_get_str = m_get_str;
	ctx.ops.sysctl_set_str = m_set_str;
	ctx.ops.sysctl_set_int = m_set_int;
	ctx.ops.nvram_set_str = m_nvram_set;
	ctx.ops.manage_packages = m_packages;
	ctx.ops.respring = m_respring;
	ctx.ops.notify_publish_u64 = m_notify;
	ctx.ops.read_serial = m_read_serial;
	ctx.ops.now_epoch_sec = m_now;
	ctx.ops.opaque = &env;

	/* Persist a custom runtime setting so we can confirm safe mode skips replaying it. */
	assert(ann_settings_set_value(&ctx.state, ANN_SET_FB_OVERLAY, 2));
	assert(ann_settings_save_plist(ctx.plist_path, &ctx.state) == 0);
	char resp[40960];
	env.package_rc = 12;
	ann_settingsd_handle_request(&ctx, "INSTALL_JB", resp, sizeof(resp));
	assert(strstr(resp, "package_install_failed stage=12") && env.installs == 1);
	env.package_rc = 0;
	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(strstr(resp, "jb_missing") != NULL);
	assert(access(ctx.jb_paths.jb_flag, F_OK) != 0);
	assert(symlink(tmp, ctx.jb_paths.jb_link) == 0);
	assert(ann_settingsd_load_and_apply_boot(&ctx) == 0);
	assert(access(ctx.jb_paths.jb_link, F_OK) == 0);
	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "jb_conflict=1") && strstr(resp, "jb_linked=0"));
	ann_settingsd_handle_request(&ctx, "INSTALL_JB", resp, sizeof(resp));
	assert(strstr(resp, "jb_conflict") && env.installs == 1);
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "jb_conflict") && env.removals == 0);

	/* Prepare fake procursus rootless tree + ElleKit + 1 user package + 1 tweak. */
	char dir[640], fpath[640];
	snprintf(dir, sizeof(dir), "%s/annibale-jb", tmp); mkdir(dir, 0755);
	mkdir(ctx.jb_paths.store_dir, 0755);
	snprintf(dir, sizeof(dir), "%s/Library", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/Library/dpkg", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(fpath, sizeof(fpath), "%s/Library/dpkg/status", ctx.jb_paths.store_dir);
	write_file(fpath, "Package: dpkg\nStatus: install ok installed\n");
	snprintf(dir, sizeof(dir), "%s/usr", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/usr/lib", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/usr/lib/TweakInject", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(fpath, sizeof(fpath), "%s/user-pkg.txt", ctx.jb_paths.store_dir);
	write_file(fpath, "preserve-me\n");

	/* The link may belong to a different installation. */
	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(strncmp(resp, "ERR ", 4) == 0);
	assert(ann_jb_set_enabled(&ctx.jb_paths, false, false) == 0);
	assert(access(ctx.jb_paths.jb_link, F_OK) == 0);
	assert(unlink(ctx.jb_paths.jb_link) == 0);
	/* A matching link target without the importer's marker is not ours to remove. */
	assert(symlink(ctx.jb_paths.store_dir, ctx.jb_paths.jb_link) == 0);
	assert(ann_jb_reconcile_boot(&ctx.jb_paths, true) == EEXIST);
	assert(access(ctx.jb_paths.jb_link, F_OK) == 0);
	assert(unlink(ctx.jb_paths.jb_link) == 0);
	snprintf(dir, sizeof(dir), "%s.new", ctx.jb_paths.store_dir);
	assert(mkdir(dir, 0700) == 0 && symlink(dir, ctx.jb_paths.jb_link) == 0);
	assert(ann_jb_reconcile_boot(&ctx.jb_paths, false) == EEXIST);
	assert(access(ctx.jb_paths.jb_link, F_OK) == 0);
	snprintf(fpath, sizeof(fpath), "%s.new/.annibale-bootstrap", ctx.jb_paths.store_dir);
	write_file(fpath, "1\n");
	assert(ann_jb_reconcile_boot(&ctx.jb_paths, false) == 0);
	assert(access(ctx.jb_paths.jb_link, F_OK) < 0 && access(fpath, F_OK) == 0);
	assert(unlink(fpath) == 0 && rmdir(dir) == 0);
	snprintf(fpath, sizeof(fpath), "%s/user-pkg.txt", ctx.jb_paths.store_dir);
	assert(ann_jb_wipe(&ctx.jb_paths) == EEXIST && access(fpath, F_OK) == 0);
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "jb_conflict") && env.removals == 0 && access(fpath, F_OK) == 0);
	snprintf(fpath, sizeof(fpath), "%s/.annibale-bootstrap", ctx.jb_paths.store_dir);
	write_file(fpath, "1\n");
	assert(mkdir(ctx.jb_paths.jb_flag, 0755) == 0);
	assert(ann_jb_set_enabled(&ctx.jb_paths, true, false) != 0);
	assert(access(ctx.jb_paths.jb_link, F_OK) != 0);
	assert(rmdir(ctx.jb_paths.jb_flag) == 0);
	int sockets[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	assert(route_package_request(&ctx, sockets[1], "INSTALL_JB"));
	assert(pthread_join(ctx.package_thread, NULL) == 0);
	ctx.package_joinable = false;
	ssize_t len = read(sockets[0], resp, sizeof(resp)-1);
	assert(len > 0);
	resp[len] = 0;
	assert(strstr(resp, "OK installed=1 jb_enabled=1") && env.installs == 2);
	assert(!ctx.package_busy);
	close(sockets[0]); close(sockets[1]);
	assert(ann_jb_set_enabled(&ctx.jb_paths, false, false) == 0);

	/* Layout selection controls both the prefix and Sileo's system command links. */
	char command_dir[640], target_dir[640];
	snprintf(command_dir, sizeof(command_dir), "%s/annibale-jb/sileo-bin", tmp);
	struct stat link_stat;
	assert(lstat(command_dir, &link_stat) < 0 && errno == ENOENT);
	for (int version = 2; version <= 3; ++version) {
		write_file(fpath, version == 2 ? "2\n" : "3\n");
		assert(ann_jb_set_enabled(&ctx.jb_paths, true, false) == 0);
		assert(ann_jb_reconcile_boot(&ctx.jb_paths, false) == 0);
		ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
		assert(strstr(resp, version == 2 ? "jb_layout=2" : "jb_layout=3"));
		assert(strstr(resp, version == 2 ? "jb_linked=1" : "jb_linked=0"));
		assert(strstr(resp, "jb_conflict=0") && strstr(resp, "jb_enabled=1"));
		assert(lstat(command_dir, &link_stat) < 0 && errno == ENOENT);
		assert(ann_jb_set_enabled(&ctx.jb_paths, false, false) == 0);
	}
	write_file(fpath, "1\n");

	/* 1. Normal boot: zero NVRAM clear, replays custom sysctl, jb defaults OFF. */
	snprintf(env.bootargs, sizeof(env.bootargs), "pcie=10 wifi_awdl=1");
	assert(ann_settingsd_load_and_apply_boot(&ctx) == 0);
	assert(!ctx.boot_safemode);
	assert(env.nvram_set_calls == 0);
	assert(env.sysctl_set_calls > 0);

	/* 2. SET_TWEAKS 1 must fail before jb_enabled=1 and before ElleKit exists. */
	ann_settingsd_handle_request(&ctx, "SET_TWEAKS 1", resp, sizeof(resp));
	assert(strstr(resp, "jb_not_enabled") != NULL);

	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(strstr(resp, "OK jb_enabled=1 jb_present=1 jb_linked=1") != NULL);
	ssize_t link_bytes = readlink(command_dir, target_dir, sizeof(target_dir));
	assert(link_bytes == (ssize_t)strlen("procursus/usr/bin"));
	assert(!memcmp(target_dir, "procursus/usr/bin", (size_t)link_bytes));

	ann_settingsd_handle_request(&ctx, "SET_TWEAKS 1", resp, sizeof(resp));
	assert(strstr(resp, "injector_missing") != NULL);

	/* Install mock libellekit.dylib + paired tweaks (TweakInject + DynamicLibraries) + bare helper. */
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/libellekit.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "mock-ellekit");
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/TweakInject/Demo.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "mock-tweak");
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/TweakInject/Demo.plist", ctx.jb_paths.store_dir);
	write_file(fpath,
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<plist version=\"1.0\"><dict><key>Filter</key><dict>"
	    "<key>Executables</key><array><string>akd</string><string>annibale-jpegd</string></array>"
	    "<key>Bundles</key><array><string>com.example.custom</string></array>"
	    "</dict></dict></plist>\n");
	/* Bare .dylib without companion .plist must not be counted. */
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/TweakInject/HelperOnly.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "helper-no-plist");
	/* Second non-symlink substrate directory with one paired tweak. */
	snprintf(dir, sizeof(dir), "%s/Library/MobileSubstrate", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/Library/MobileSubstrate/DynamicLibraries", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(fpath, sizeof(fpath), "%s/Library/MobileSubstrate/DynamicLibraries/SubTweak.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "sub-tweak");
	snprintf(fpath, sizeof(fpath), "%s/Library/MobileSubstrate/DynamicLibraries/SubTweak.plist", ctx.jb_paths.store_dir);
	write_file(fpath,
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<plist version=\"1.0\"><dict><key>Filter</key><dict>"
	    "<key>Executables</key><array><string>MobileSafari</string><string>AnnibaleControl</string></array>"
	    "</dict></dict></plist>\n");
	/* Mock container app for com.example.custom -> CustomAppExec. */
	mkdir(ctx.exec_inject_opts.container_root, 0755);
	snprintf(dir, sizeof(dir), "%s/UUID-1", ctx.exec_inject_opts.container_root); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/UUID-1/Custom.app", ctx.exec_inject_opts.container_root); mkdir(dir, 0755);
	snprintf(fpath, sizeof(fpath), "%s/UUID-1/Custom.app/Info.plist", ctx.exec_inject_opts.container_root);
	write_file(fpath,
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<plist version=\"1.0\"><dict>"
	    "<key>CFBundleIdentifier</key><string>com.example.custom</string>"
	    "<key>CFBundleExecutable</key><string>CustomAppExec</string>"
	    "</dict></plist>\n");

	ann_settingsd_handle_request(&ctx, "SET_TWEAKS 1", resp, sizeof(resp));
	assert(strstr(resp, "OK tweaks_enabled=1 tweaks_effective=1") != NULL);
	/* Dynamic kern.exec_inject must append sorted non-denylisted targets and preserve base clauses. */
	assert(strstr(env.exec_inject, "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences") != NULL);
	assert(strstr(env.exec_inject, "; /annibale/lib/libannibale-tweaks.dylib CustomAppExec MobileSafari akd") != NULL);
	assert(strstr(env.exec_inject, "annibale-jpegd") == NULL);
	assert(strstr(env.exec_inject, "AnnibaleControl") == NULL);

	/* 3. Safe-mode boot: clears annibale-safemode NVRAM, skips sysctl replay, unlinks /var/jb, preserves store_dir. */
	env.sysctl_set_calls = 0;
	env.nvram_set_calls = 0;
	env.bootargs_error = EIO;
	assert(ann_settingsd_load_and_apply_boot(&ctx) == EIO);
	assert(env.sysctl_set_calls == 0 && env.nvram_set_calls == 0);
	assert(ctx.last_boot.applied_err == 1);
	assert(access(ctx.jb_paths.jb_link, F_OK) != 0);
	env.bootargs_error = 0;
	snprintf(env.bootargs, sizeof(env.bootargs), "pcie=10 annibale_safemode=1 annibale_safe_gfx=1");
	assert(ann_settingsd_load_and_apply_boot(&ctx) == 0);
	assert(ctx.boot_safemode && ctx.boot_safe_gfx);
	assert(env.sysctl_set_calls == 0);
	assert(env.nvram_set_calls == 1);
	assert(strcmp(env.last_nvram_key, "annibale-safemode") == 0);
	assert(strcmp(env.last_nvram_val, "") == 0);
	struct stat lst;
	assert(lstat(ctx.jb_paths.jb_link, &lst) != 0 && errno == ENOENT);
	snprintf(fpath, sizeof(fpath), "%s/user-pkg.txt", ctx.jb_paths.store_dir);
	assert(access(fpath, F_OK) == 0); /* preserved! */

	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active=1") != NULL);
	assert(strstr(resp, "safemode_boot=1") != NULL);
	assert(strstr(resp, "safemode_gfx=1") != NULL);
	assert(strstr(resp, "tweaks_effective=0") != NULL);
	assert(strstr(resp, "tweak_count=2") != NULL);
	/* Boot safe mode must strip the dynamic tweaks clause while keeping base clauses. */
	assert(strstr(env.exec_inject, "libannibale-tweaks.dylib") == NULL);
	assert(strstr(env.exec_inject, "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences") != NULL);
	ann_settingsd_handle_request(&ctx, "INSTALL_JB", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active") && env.installs == 2);
	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active") != NULL);
	ann_settingsd_handle_request(&ctx, "SET_TWEAKS 1", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active") != NULL);
	env.nvram_error = EIO;
	assert(ann_settingsd_load_and_apply_boot(&ctx) == EIO);
	assert(ctx.last_boot.applied_err == 1 && ctx.boot_safemode);
	assert(env.sysctl_set_calls == 0);
	ann_settingsd_handle_request(&ctx, "SET_SAFEMODE 1", resp, sizeof(resp));
	assert(strstr(resp, "nvram_failed") != NULL);
	env.nvram_error = 0;

	/* 4. SET_SAFEMODE validation (0/1/2 valid; 3/-1 rejected). */
	ann_settingsd_handle_request(&ctx, "SET_SAFEMODE 2", resp, sizeof(resp));
	assert(strstr(resp, "OK safemode_next=2") != NULL);
	assert(strcmp(env.last_nvram_key, "annibale-safemode") == 0);
	assert(strcmp(env.last_nvram_val, "2") == 0);
	ann_settingsd_handle_request(&ctx, "SET_SAFEMODE 3", resp, sizeof(resp));
	assert(strncmp(resp, "ERR ", 4) == 0);

	/* 5. Back to normal boot: SpringBoard crash-loop Safe Mode state machine. */
	snprintf(env.bootargs, sizeof(env.bootargs), "pcie=10");
	assert(ann_settingsd_load_and_apply_boot(&ctx) == 0);
	assert(!ctx.boot_safemode);
	assert(lstat(ctx.jb_paths.jb_link, &lst) == 0 && S_ISLNK(lst.st_mode));
	assert(strstr(env.exec_inject, "; /annibale/lib/libannibale-tweaks.dylib CustomAppExec MobileSafari akd") != NULL);

	/* First SpringBoard boot loads GoodTweak, survives 25 s -> stable resets counter. */
	env.fake_now = 2000;
	ann_settingsd_handle_request(&ctx, "SM_SB_BOOT 101", resp, sizeof(resp));
	assert(strstr(resp, "active=0 tripped=0") != NULL);
	ann_settingsd_handle_request(&ctx, "SM_SB_LOADING GoodTweak.dylib", resp, sizeof(resp));
	ann_settingsd_handle_request(&ctx, "SM_SB_LOADED", resp, sizeof(resp));
	env.fake_now = 2010; /* too early (< 20 s) -> EAGAIN */
	ann_settingsd_handle_request(&ctx, "SM_SB_STABLE 101", resp, sizeof(resp));
	assert(strncmp(resp, "ERR ", 4) == 0);
	env.fake_now = 2025; /* >= 20 s -> stable! */
	ann_settingsd_handle_request(&ctx, "SM_SB_STABLE 101", resp, sizeof(resp));
	assert(strstr(resp, "OK stable=1") != NULL);

	/* Crash 1 while loading BadTweak.dylib at t=3000, relaunch at t=3010 (crash #1 counted). */
	env.notify_calls = 0;
	env.fake_now = 3000;
	ann_settingsd_handle_request(&ctx, "SM_SB_BOOT 201", resp, sizeof(resp));
	assert(strstr(resp, "tripped=0") != NULL);
	ann_settingsd_handle_request(&ctx, "SM_SB_LOADING BadTweak.dylib", resp, sizeof(resp));

	/* Crash 2 at t=3010 -> loads BadTweak.dylib again -> crashes -> relaunch at t=3025 trips Safe Mode! */
	env.fake_now = 3010;
	ann_settingsd_handle_request(&ctx, "SM_SB_BOOT 202", resp, sizeof(resp));
	assert(strstr(resp, "tripped=0") != NULL);
	ann_settingsd_handle_request(&ctx, "SM_SB_LOADING BadTweak.dylib", resp, sizeof(resp));

	env.fake_now = 3025;
	ann_settingsd_handle_request(&ctx, "SM_SB_BOOT 203", resp, sizeof(resp));
	assert(strstr(resp, "active=1 tripped=1 crashes=2 culprit=BadTweak.dylib") != NULL);
	assert(env.notify_calls == 1);
	assert(strcmp(env.last_notify, "com.annibale.safemode.triggered") == 0);
	/* Crash-loop Safe Mode trip must strip dynamic tweaks clause immediately. */
	assert(strstr(env.exec_inject, "libannibale-tweaks.dylib") == NULL);

	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active=1") != NULL);
	assert(strstr(resp, "safemode_crash=1") != NULL);
	assert(strstr(resp, "safemode_culprit=BadTweak.dylib") != NULL);
	assert(strstr(resp, "tweaks_effective=0") != NULL);

	/* Clear crash Safe Mode restores dynamic targets; RESPRING picks up newly installed tweaks. */
	int before_clear = env.nvram_set_calls;
	ann_settingsd_handle_request(&ctx, "CLEAR_SAFEMODE", resp, sizeof(resp));
	assert(strstr(resp, "OK cleared=1") != NULL);
	assert(env.nvram_set_calls == before_clear);
	assert(strstr(env.exec_inject, "; /annibale/lib/libannibale-tweaks.dylib CustomAppExec MobileSafari akd") != NULL);
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/TweakInject/LateTweak.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "late-tweak");
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/TweakInject/LateTweak.plist", ctx.jb_paths.store_dir);
	write_file(fpath,
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<plist version=\"1.0\"><dict><key>Filter</key><dict>"
	    "<key>Executables</key><array><string>AccountAuthenticationDialog</string></array>"
	    "</dict></dict></plist>\n");
	ann_settingsd_handle_request(&ctx, "RESPRING", resp, sizeof(resp));
	assert(strstr(resp, "OK respring=1") != NULL && env.respring_calls == 1);
	assert(strstr(env.exec_inject, "AccountAuthenticationDialog") != NULL);

	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active=0") != NULL);
	assert(strstr(resp, "tweaks_effective=1") != NULL);
	assert(strstr(resp, "tweak_count=3") != NULL);

	/* Disable /var/jb preserves user packages, disables tweaks, and strips dynamic targets. */
	ann_settingsd_handle_request(&ctx, "SET_JB 0", resp, sizeof(resp));
	assert(strstr(resp, "OK jb_enabled=0 jb_present=1 jb_linked=0 tweaks_enabled=0") != NULL);
	assert(lstat(command_dir, &link_stat) < 0 && errno == ENOENT);
	assert(strstr(env.exec_inject, "libannibale-tweaks.dylib") == NULL);
	snprintf(fpath, sizeof(fpath), "%s/user-pkg.txt", ctx.jb_paths.store_dir);
	assert(access(fpath, F_OK) == 0);

	assert(mkdir(ctx.jb_paths.tweaks_flag, 0755) == 0);
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "wipe_failed") != NULL);
	assert(access(fpath, F_OK) == 0);
	assert(rmdir(ctx.jb_paths.tweaks_flag) == 0);
	env.package_rc = 15;
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "package_remove_failed") && env.removals == 1);
	assert(access(fpath, F_OK) == 0);
	env.package_rc = 0;

	char parent[640], saved[640];
	snprintf(parent, sizeof(parent), "%s/annibale-jb", tmp);
	snprintf(saved, sizeof(saved), "%s/saved", tmp);
	assert(rename(parent, saved) == 0 && symlink(saved, parent) == 0);
	assert(ann_jb_wipe(&ctx.jb_paths) != 0 && access(fpath, F_OK) == 0);
	assert(unlink(parent) == 0 && rename(saved, parent) == 0);
	snprintf(fpath, sizeof(fpath), "%s/other", ctx.jb_paths.store_dir);
	assert(symlink(tmp, fpath) == 0);
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "OK wiped=1") != NULL);
	assert(access(ctx.jb_paths.store_dir, F_OK) != 0);
	assert(access(ctx.plist_path, F_OK) == 0);

	/* 6. Device Info + Sanitized .ips Crash Preview. */
	ann_settingsd_handle_request(&ctx, "GET_DEVICE_INFO", resp, sizeof(resp));
	assert(strstr(resp, "model=V57AP") != NULL);
	assert(strstr(resp, "osversion=23G90") != NULL);
	assert(strstr(resp, "serial_masked=C02****9876") != NULL);
	assert(strstr(resp, "serial_raw=C02TEST9876") != NULL);

	mkdir(ctx.crash_dir_mobile, 0755);
	mkdir(ctx.crash_dir_root, 0755);
	snprintf(fpath, sizeof(fpath), "%s/SpringBoard-2026-12-27.ips", ctx.crash_dir_mobile);
	write_file(fpath, "{\"app_name\":\"SpringBoard\",\"serial\":\"C02LEAK1234\",\"ip\":\"192.168.1.99\",\"path\":\"/Users/alice/secret\"}\n");
	snprintf(fpath, sizeof(fpath), "%s/evil-link.ips", ctx.crash_dir_mobile);
	assert(symlink("/etc/passwd", fpath) == 0);

	ann_settingsd_handle_request(&ctx, "LIST_CRASHES", resp, sizeof(resp));
	assert(strstr(resp, "SpringBoard-2026-12-27.ips") != NULL);
	assert(strstr(resp, "evil-link.ips") == NULL); /* symlinks filtered out */

	ann_settingsd_handle_request(&ctx, "READ_CRASH m SpringBoard-2026-12-27.ips", resp, sizeof(resp));
	assert(strncmp(resp, "OK redacted=", 12) == 0);
	assert(strstr(resp, "C02LEAK1234") == NULL);
	assert(strstr(resp, "192.168.1.99") == NULL);
	assert(strstr(resp, "/Users/alice") == NULL);
	assert(strstr(resp, "SpringBoard") != NULL);

	/* Traversal & symlink attacks rejected. */
	ann_settingsd_handle_request(&ctx, "READ_CRASH m ../settings.plist", resp, sizeof(resp));
	assert(strncmp(resp, "ERR ", 4) == 0);
	ann_settingsd_handle_request(&ctx, "READ_CRASH m evil-link.ips", resp, sizeof(resp));
	assert(strncmp(resp, "ERR ", 4) == 0);

	puts("  [PASS] Safe Mode boot/NVRAM/crash-loop, rootless /var/jb, device info & sanitized .ips RPC");
}

#ifdef __APPLE__
static void test_legacy_directory(const char *tmp) {
	struct ann_daemon_ctx ctx;
	struct mock_env env = { .package_rc = 12 };
	ann_daemon_ctx_init(&ctx);
	ctx.ops.opaque = &env;
	ctx.ops.manage_packages = m_packages;
	struct ann_jb_paths *paths = &ctx.jb_paths;
	snprintf(paths->store_dir, sizeof(paths->store_dir), "%s/preserve/procursus", tmp);
	snprintf(paths->jb_link, sizeof(paths->jb_link), "%s/old", tmp);
	snprintf(paths->jb_flag, sizeof(paths->jb_flag), "%s/old.enabled", tmp);
	snprintf(paths->tweaks_flag, sizeof(paths->tweaks_flag), "%s/old.tweaks", tmp);
	snprintf(ctx.sm_active_path, sizeof(ctx.sm_active_path), "%s/old.safe", tmp);
	char resp[4096], old[640], saved[640], file[680];
	snprintf(old, sizeof(old), "%s/old", tmp);
	snprintf(saved, sizeof(saved), "%s/preserve/previous", tmp);
	assert(mkdir(old, 0755) == 0);
	struct ann_jb_state state;
	ann_jb_query_state(paths, false, false, &state);
	assert(state.directory == ANN_JB_DIR_EMPTY && !state.jb_conflict);
	assert(setxattr(old, "org.test.keep", "1", 1, 0, 0) == 0);
	assert(ann_jb_remove_empty_directory(paths) != 0);
	assert(removexattr(old, "org.test.keep", 0) == 0);
	assert(ann_jb_reconcile_boot(paths, false) == 0 && access(old, F_OK) == 0);
	ctx.boot_safemode = true;
	ann_settingsd_handle_request(&ctx, "INSTALL_JB", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active") && !env.installs && access(old, F_OK) == 0);
	ctx.boot_safemode = false;
	ann_settingsd_handle_request(&ctx, "INSTALL_JB", resp, sizeof(resp));
	assert(strstr(resp, "stage=12") && env.installs == 1);
	assert(mkdir(old, 0755) == 0);
	snprintf(file, sizeof(file), "%s/document", old);
	write_file(file, "keep");
	assert(ann_jb_remove_empty_directory(paths) != 0 && access(file, F_OK) == 0);
	assert(ann_jb_archive_directory(paths, false) != 0 && unlink(file) == 0);
	const char *children[] = {"usr", "etc", "var"};
	for (unsigned i = 0; i < 3; i++) {
		snprintf(file, sizeof(file), "%s/%s", old, children[i]);
		assert(mkdir(file, 0755) == 0);
	}
	snprintf(file, sizeof(file), "%s/etc/apt", old);
	assert(mkdir(file, 0755) == 0);
	assert(ann_jb_archive_directory(paths, false) != 0 && rmdir(file) == 0);
	snprintf(file, sizeof(file), "%s/usr/kept", old);
	write_file(file, "unrelated item");
	struct stat original, moved;
	assert(lstat(file, &original) == 0);
	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "jb_directory=2") && strstr(resp, "jb_conflict=1"));
	ann_settingsd_handle_request(&ctx, "INSTALL_JB", resp, sizeof(resp));
	assert(strstr(resp, "jb_conflict") && env.installs == 1);
	ctx.boot_safemode = true;
	ann_settingsd_handle_request(&ctx, "ARCHIVE_JB", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active") && access(file, F_OK) == 0);
	ctx.boot_safemode = false;
	int pair[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	assert(route_package_request(&ctx, pair[1], "ARCHIVE_JB"));
	assert(pthread_join(ctx.package_thread, NULL) == 0);
	ctx.package_joinable = false;
	ssize_t n = read(pair[0], resp, sizeof(resp)-1);
	assert(n > 0); resp[n] = 0;
	assert(strstr(resp, "OK directory_saved=1") && !ctx.package_busy);
	close(pair[0]); close(pair[1]);
	assert(access(old, F_OK) < 0 && errno == ENOENT);
	ann_jb_query_state(paths, false, false, &state);
	assert(state.directory == ANN_JB_DIR_SAVED && !state.jb_conflict && !state.jb_enabled);
	assert(ann_jb_wipe(paths) == 0 && access(saved, F_OK) == 0);
	char stage[640];
	snprintf(stage, sizeof(stage), "%s/preserve/procursus.new", tmp);
	assert(mkdir(stage, 0700) == 0);
	ann_jb_query_state(paths, false, false, &state);
	assert(state.directory == ANN_JB_DIR_NONE && ann_jb_archive_directory(paths, true) == EBUSY);
	assert(rmdir(stage) == 0);
	assert(mkdir(old, 0755) == 0);
	assert(ann_jb_archive_directory(paths, true) != 0 && access(saved, F_OK) == 0);
	assert(rmdir(old) == 0);
	ann_settingsd_handle_request(&ctx, "RESTORE_JB", resp, sizeof(resp));
	assert(strstr(resp, "OK directory_saved=0"));
	assert(lstat(file, &moved) == 0 && original.st_ino == moved.st_ino && moved.st_size == original.st_size);
	assert(mkdir(saved, 0700) == 0);
	assert(ann_jb_archive_directory(paths, false) != 0 && access(file, F_OK) == 0);
	assert(ann_jb_archive_directory(paths, true) != 0);
	puts("  [PASS] preserve and restore an old directory without replacing either side");
}
#endif

static void test_roothide_managed_root(const char *tmp) {
	struct ann_daemon_ctx ctx;
	struct mock_env env;
	memset(&env, 0, sizeof(env));
	ann_daemon_ctx_init(&ctx);
	snprintf(ctx.plist_path, sizeof(ctx.plist_path), "%s/rh-settings.plist", tmp);
	snprintf(ctx.sm_state_path, sizeof(ctx.sm_state_path), "%s/rh-sb.state", tmp);
	snprintf(ctx.sm_active_path, sizeof(ctx.sm_active_path), "%s/rh-sm.active", tmp);
	snprintf(ctx.jb_paths.store_dir, sizeof(ctx.jb_paths.store_dir), "%s/rh-jb/procursus", tmp);
	snprintf(ctx.jb_paths.roothide_parent, sizeof(ctx.jb_paths.roothide_parent), "%s/rh-containers", tmp);
	snprintf(ctx.jb_paths.jb_link, sizeof(ctx.jb_paths.jb_link), "%s/rh-var-jb", tmp);
	snprintf(ctx.jb_paths.jb_flag, sizeof(ctx.jb_paths.jb_flag), "%s/rh-jb.enabled", tmp);
	snprintf(ctx.jb_paths.tweaks_flag, sizeof(ctx.jb_paths.tweaks_flag), "%s/rh-tweaks.enabled", tmp);
	snprintf(ctx.jbd.allow_file, sizeof(ctx.jbd.allow_file), "%s/rh-jbd.allow", tmp);
	ctx.ops.opaque = &env;
	ctx.ops.manage_packages = m_packages;

	char dir[640], rh[640], uuid_app[640], fpath[768], resp[1024];
	snprintf(dir, sizeof(dir), "%s/rh-jb", tmp); assert(mkdir(dir, 0755) == 0);
	assert(mkdir(ctx.jb_paths.roothide_parent, 0755) == 0);
	/* Unrelated UUID app container must never be treated as RootHide or wiped. */
	snprintf(uuid_app, sizeof(uuid_app), "%s/D1BE64F9-CCD1-415A-A55A-B693BEB15CFA", ctx.jb_paths.roothide_parent);
	assert(mkdir(uuid_app, 0755) == 0);
	snprintf(fpath, sizeof(fpath), "%s/keep.txt", uuid_app);
	write_file(fpath, "user app");

	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "jb_present=0") && strstr(resp, "jb_conflict=0") && strstr(resp, "jb_layout=0"));

	/* Unmanaged .jbroot-<16HEX> (no .annibale-bootstrap) must report conflict. */
	snprintf(rh, sizeof(rh), "%s/.jbroot-000114514191980C", ctx.jb_paths.roothide_parent);
	assert(mkdir(rh, 0755) == 0);
	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "jb_present=0") && strstr(resp, "jb_conflict=1"));

	/* Managed RootHide root (.annibale-bootstrap=3 + Library/dpkg/status). */
	snprintf(fpath, sizeof(fpath), "%s/.annibale-bootstrap", rh);
	write_file(fpath, "3\n");
	snprintf(dir, sizeof(dir), "%s/Library", rh); assert(mkdir(dir, 0755) == 0);
	snprintf(dir, sizeof(dir), "%s/Library/dpkg", rh); assert(mkdir(dir, 0755) == 0);
	snprintf(fpath, sizeof(fpath), "%s/Library/dpkg/status", rh);
	write_file(fpath, "Package: wiki.qaq.irisin\nStatus: install ok installed\n\n");

	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "jb_present=1") && strstr(resp, "jb_layout=3") && strstr(resp, "jb_linked=0") && strstr(resp, "jb_conflict=0"));
	assert(ann_jb_set_enabled(&ctx.jb_paths, true, false) == 0);
	assert(ann_jb_reconcile_boot(&ctx.jb_paths, false) == 0);
	assert(access(ctx.jb_paths.jb_link, F_OK) < 0 && errno == ENOENT);

	/* Both procursus and .jbroot- present simultaneously must report conflict. */
	assert(mkdir(ctx.jb_paths.store_dir, 0755) == 0);
	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "jb_conflict=1"));
	assert(rmdir(ctx.jb_paths.store_dir) == 0);

	/* WIPE_JB removes only the managed .jbroot- dir and preserves UUID app container. */
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "OK wiped=1") != NULL);
	assert(access(rh, F_OK) < 0 && errno == ENOENT);
	snprintf(fpath, sizeof(fpath), "%s/keep.txt", uuid_app);
	assert(access(fpath, F_OK) == 0);
	puts("  [PASS] managed RootHide .jbroot-<16HEX> lifecycle, conflict checks, and safe wipe");
}

int main(int argc, char **argv) {
	assert(argc == 2);
	(void)ann_settingsd_bind_socket;
	(void)ann_settingsd_serve_fd;
	test_bootargs_and_denylist();
	test_safemode_boot_and_rpc(argv[1]);
#ifdef __APPLE__
	test_legacy_directory(argv[1]);
#endif
	test_roothide_managed_root(argv[1]);
	return 0;
}
'''


def verify_tweaks_arm64e(tmpdir: Path) -> None:
    if sys.platform != "darwin":
        return
    sdk = subprocess.run(["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"], capture_output=True)
    if sdk.returncode != 0:
        return
    dylib = tmpdir / "libannibale-tweaks.dylib"
    subprocess.run(
        ["/usr/bin/xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64e",
         "-miphoneos-version-min=26.0", "-dynamiclib",
         "-install_name", "/annibale/lib/libannibale-tweaks.dylib",
         "-O1", "-DANN_SAFEMODE_MINIMAL=1", "-Wall", "-Wextra", "-Werror",
         f"-I{APPS}", f"-I{INJECT}",
         str(TWEAKS_C), str(SAFEMODE_C),
         "-framework", "CoreFoundation", "-lobjc", "-o", str(dylib)],
        check=True,
    )
    assert dylib.stat().st_size > 16384
    print(f"  [PASS] real iPhoneOS arm64e link: libannibale-tweaks.dylib ({dylib.stat().st_size} B), 0 warnings")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="annibale-safemode-test-") as td:
        tmpdir = Path(td)
        harness = tmpdir / "harness.c"
        binary = tmpdir / "harness"
        harness.write_text(HARNESS_C)
        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-pthread",
             f"-I{APPS}", str(CORE_C), str(DIAG_C), str(BUILTIN_C), str(SAFEMODE_C), str(JBD_C),
             str(harness), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary), str(tmpdir)], check=True)
        verify_tweaks_arm64e(tmpdir)
    print("PASS: all W6-B2 Safe Mode / rootless /var/jb / crash preview tests passed")


if __name__ == "__main__":
    main()
