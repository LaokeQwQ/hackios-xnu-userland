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

struct mock_env {
	char bootargs[512];
	char serial[64];
	int sysctl_set_calls;
	int nvram_set_calls;
	char last_nvram_key[64];
	char last_nvram_val[256];
	int notify_calls;
	char last_notify[128];
	int64_t fake_now;
};

static int m_get_str(void *op, const char *name, char *buf, size_t cap) {
	struct mock_env *m = (struct mock_env *)op;
	if (strcmp(name, "kern.bootargs") == 0) {
		snprintf(buf, cap, "%s", m->bootargs);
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
	return 0;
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

	/* All 19 critical system processes must be denylisted. */
	const char *must_deny[] = {
		"launchd", "xpcproxy", "annibale-settingsd", "trollstorehelper",
		"AnnibaleControl", "input26-service", "orientd", "annsh",
		"backboardd", "WindowServer", "CommCenter", "bluetoothd",
		"wifid", "securityd", "containermanagerd", "lsd", "installd",
		"mobileactivationd", "sapd",
		"/Applications/AnnibaleControl.app/AnnibaleControl",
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
	puts("  [PASS] bootargs token parser, 19-process denylist, and serial masking");
}

static void test_safemode_boot_and_rpc(const char *tmp) {
	struct mock_env env;
	memset(&env, 0, sizeof(env));
	env.fake_now = 1000000;
	snprintf(env.serial, sizeof(env.serial), "C02TEST9876");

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
	ctx.ops.sysctl_get_str = m_get_str;
	ctx.ops.sysctl_set_int = m_set_int;
	ctx.ops.nvram_set_str = m_nvram_set;
	ctx.ops.notify_publish_u64 = m_notify;
	ctx.ops.read_serial = m_read_serial;
	ctx.ops.now_epoch_sec = m_now;
	ctx.ops.opaque = &env;

	/* Persist a custom runtime setting so we can confirm safe mode skips replaying it. */
	assert(ann_settings_set_value(&ctx.state, ANN_SET_FB_OVERLAY, 2));
	assert(ann_settings_save_plist(ctx.plist_path, &ctx.state) == 0);

	/* Prepare fake procursus rootless tree + ElleKit + 1 user package + 1 tweak. */
	char dir[640], fpath[640];
	snprintf(dir, sizeof(dir), "%s/annibale-jb", tmp); mkdir(dir, 0755);
	mkdir(ctx.jb_paths.store_dir, 0755);
	snprintf(dir, sizeof(dir), "%s/usr", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/usr/lib", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(dir, sizeof(dir), "%s/usr/lib/TweakInject", ctx.jb_paths.store_dir); mkdir(dir, 0755);
	snprintf(fpath, sizeof(fpath), "%s/user-pkg.txt", ctx.jb_paths.store_dir);
	write_file(fpath, "preserve-me\n");

	char resp[40960];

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

	ann_settingsd_handle_request(&ctx, "SET_TWEAKS 1", resp, sizeof(resp));
	assert(strstr(resp, "injector_missing") != NULL);

	/* Install mock libellekit.dylib + one tweak -> now SET_TWEAKS 1 succeeds. */
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/libellekit.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "mock-ellekit");
	snprintf(fpath, sizeof(fpath), "%s/usr/lib/TweakInject/Demo.dylib", ctx.jb_paths.store_dir);
	write_file(fpath, "mock-tweak");
	ann_settingsd_handle_request(&ctx, "SET_TWEAKS 1", resp, sizeof(resp));
	assert(strstr(resp, "OK tweaks_enabled=1 tweaks_effective=1") != NULL);

	/* 3. Safe-mode boot: clears annibale-safemode NVRAM, skips sysctl replay, unlinks /var/jb, preserves store_dir. */
	env.sysctl_set_calls = 0;
	env.nvram_set_calls = 0;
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
	assert(strstr(resp, "tweak_count=1") != NULL);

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

	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active=1") != NULL);
	assert(strstr(resp, "safemode_crash=1") != NULL);
	assert(strstr(resp, "safemode_culprit=BadTweak.dylib") != NULL);
	assert(strstr(resp, "tweaks_effective=0") != NULL);

	/* Clear crash Safe Mode. */
	ann_settingsd_handle_request(&ctx, "CLEAR_SAFEMODE", resp, sizeof(resp));
	assert(strstr(resp, "OK cleared=1") != NULL);
	ann_settingsd_handle_request(&ctx, "GET_STATE", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active=0") != NULL);
	assert(strstr(resp, "tweaks_effective=1") != NULL);

	/* Disable /var/jb preserves user packages & disables tweaks; WIPE_JB deletes store_dir. */
	ann_settingsd_handle_request(&ctx, "SET_JB 0", resp, sizeof(resp));
	assert(strstr(resp, "OK jb_enabled=0 jb_present=1 jb_linked=0 tweaks_enabled=0") != NULL);
	snprintf(fpath, sizeof(fpath), "%s/user-pkg.txt", ctx.jb_paths.store_dir);
	assert(access(fpath, F_OK) == 0);

	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "OK wiped=1") != NULL);
	assert(access(ctx.jb_paths.store_dir, F_OK) != 0);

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

int main(int argc, char **argv) {
	assert(argc == 2);
	(void)ann_settingsd_bind_socket;
	(void)ann_settingsd_serve_fd;
	test_bootargs_and_denylist();
	test_safemode_boot_and_rpc(argv[1]);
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
             f"-I{APPS}", str(CORE_C), str(DIAG_C), str(BUILTIN_C), str(SAFEMODE_C),
             str(harness), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary), str(tmpdir)], check=True)
        verify_tweaks_arm64e(tmpdir)
    print("PASS: all W6-B2 Safe Mode / rootless /var/jb / crash preview tests passed")


if __name__ == "__main__":
    main()
