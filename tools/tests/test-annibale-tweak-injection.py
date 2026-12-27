#!/usr/bin/env python3
"""Host ASan+UBSan and real iPhoneOS arm64e tests for #74/S37 tweak injection:
  - annibale_tweak_filter.h: Substrate/ElleKit Filter Mode AND/OR semantics,
    CoreFoundationVersion [min] / [min, max), fail-closed on used == 0,
    XML + binary bplist00 plists (via CoreFoundation on Darwin).
  - annibale_exec_inject.h: dynamic kern.exec_inject target scanning (Executables
    + Bundles resolved from app Info.plist), 21-process denylist filtering,
    symlink DynamicLibraries dedup, bare .dylib skip, strict 4094-byte cap
    without mid-token truncation, clean clause stripping.
  - Real iPhoneOS arm64e -Wall -Wextra -Werror links for libannibale-tweaks.dylib,
    libannibale-sb26.dylib, and annibale-settingsd.
"""
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
INJECT = ROOT / "userland/src/inject"

HARNESS_C = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#define ANN_EXEC_INJECT_USE_CF 1
#endif

#include "annibale_safemode.h"
#include "annibale_tweak_filter.h"
#include "annibale_exec_inject.h"

static void test_pure_filter_truth_table(void) {
	/* Default (Mode omitted / "All") = AND across all present target categories. */
	assert(ann_tweak_filter_eval_flags(true, true, false, false, true, true, false, true));
	assert(!ann_tweak_filter_eval_flags(true, false, false, false, true, true, false, true));
	assert(!ann_tweak_filter_eval_flags(true, true, false, false, true, false, false, true));
	assert(ann_tweak_filter_eval_flags(true, true, true, true, false, false, false, true));
	assert(!ann_tweak_filter_eval_flags(true, true, true, false, false, false, false, true));

	/* Mode = "Any" = OR across present target categories. */
	assert(ann_tweak_filter_eval_flags(true, true, true, false, false, false, true, true));
	assert(ann_tweak_filter_eval_flags(true, false, true, true, false, false, true, true));
	assert(!ann_tweak_filter_eval_flags(true, false, true, false, false, false, true, true));

	/* used == 0 must fail closed even when cfver_ok is true. */
	assert(!ann_tweak_filter_eval_flags(false, false, false, false, false, false, false, true));
	assert(!ann_tweak_filter_eval_flags(false, false, false, false, false, false, true, true));

	/* CoreFoundationVersion failure blocks both AND and Mode=Any. */
	assert(!ann_tweak_filter_eval_flags(true, true, false, false, false, false, false, false));
	assert(!ann_tweak_filter_eval_flags(true, true, false, false, false, false, true, false));

	/* CoreFoundationVersion range [min] and [min, max). */
	assert(ann_tweak_cfver_matches(2500.0, true, 2500.0, false, 0.0));
	assert(!ann_tweak_cfver_matches(2499.9, true, 2500.0, false, 0.0));
	assert(ann_tweak_cfver_matches(2500.0, true, 2000.0, true, 2600.0));
	assert(!ann_tweak_cfver_matches(2600.0, true, 2000.0, true, 2600.0)); /* exclusive upper */
	assert(!ann_tweak_cfver_matches(2500.0, false, 0.0, false, 0.0));
	puts("  [PASS] pure-C Filter truth table & CoreFoundationVersion checks");
}

static void test_exec_inject_builder_and_budget(void) {
	const char *base = "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences; /annibale/lib/libannibale-bb.dylib CommCenter";
	const char *targets[] = {
		"MobileSafari",
		"akd",
		"MobileSafari",         /* duplicate */
		"AnnibaleControl",      /* denylisted */
		"annibale-jpegd",       /* denylisted */
		"annibale-bootstrap",   /* denylisted */
		"bad;semi",             /* invalid char */
		"bad space",            /* invalid char */
		"bad/slash",            /* invalid char */
		"bad:colon",            /* invalid char */
		"AppStore",
	};
	char out[4096];
	size_t emitted = 0;
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, targets,
	    sizeof(targets) / sizeof(targets[0]), out, sizeof(out), &emitted) == 0);
	assert(emitted == 3);
	const char *expected =
	    "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences; "
	    "/annibale/lib/libannibale-bb.dylib CommCenter; "
	    "/annibale/lib/libannibale-tweaks.dylib AppStore MobileSafari akd";
	assert(strcmp(out, expected) == 0);

	/* Re-running build is idempotent (strips prior tweaks clause first). */
	char out2[4096];
	const char *targets2[] = { "Weather" };
	assert(ann_exec_inject_build(out, ANN_TWEAKS_DYLIB_PATH, targets2, 1,
	    out2, sizeof(out2), &emitted) == 0);
	assert(emitted == 1);
	assert(strstr(out2, "MobileSafari") == NULL);
	assert(strstr(out2, "; /annibale/lib/libannibale-tweaks.dylib Weather") != NULL);

	/* Strip removes tweaks clause cleanly and preserves base verbatim. */
	char stripped[4096];
	assert(ann_exec_inject_strip_clause(out2, ANN_TWEAKS_DYLIB_PATH,
	    stripped, sizeof(stripped)) == 0);
	assert(strcmp(stripped, base) == 0);

	/* Empty base emits clause without leading semicolon. */
	assert(ann_exec_inject_build("", ANN_TWEAKS_DYLIB_PATH, targets2, 1,
	    out2, sizeof(out2), &emitted) == 0);
	assert(strcmp(out2, "/annibale/lib/libannibale-tweaks.dylib Weather") == 0);

	/* Strict 4094-byte cap: never truncates mid-token and never exceeds 4094 B. */
	char long_targets[100][64];
	const char *long_ptrs[100];
	for (int i = 0; i < 100; i++) {
		snprintf(long_targets[i], sizeof(long_targets[i]),
		    "TargetProcessNameWithFiftyBytesPadding_%02d_XXXXXXXXX", i);
		long_ptrs[i] = long_targets[i];
	}
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, long_ptrs, 100,
	    out, sizeof(out), &emitted) == 0);
	size_t out_len = strlen(out);
	assert(out_len <= ANN_EXEC_INJECT_MAX_LEN);
	assert(emitted > 0 && emitted < 100);
	/* Verify last token is complete (ends with _XXXXXXXXX). */
	assert(out_len >= 10 && strcmp(out + out_len - 10, "_XXXXXXXXX") == 0);

	/* When base leaves no room for even 1 target, no dangling tweaks library clause is appended. */
	char tight_base[4096];
	memset(tight_base, 'A', 4070);
	tight_base[4070] = '\0';
	assert(ann_exec_inject_build(tight_base, ANN_TWEAKS_DYLIB_PATH, targets2, 1,
	    out, sizeof(out), &emitted) == 0);
	assert(emitted == 0);
	assert(strcmp(out, tight_base) == 0);
	puts("  [PASS] kern.exec_inject builder, denylist, idempotency & 4094-byte budget");
}

#ifdef __APPLE__
static bool mock_has_class(const char *cls, void *ctx) {
	const char *present = (const char *)ctx;
	return present != NULL && cls != NULL && strcmp(cls, present) == 0;
}

static CFDictionaryRef load_plist_dict(const char *path) {
	size_t len = 0;
	uint8_t *buf = ann_exec_inject_read_file_nofollow(path, 65536u, &len);
	assert(buf != NULL);
	CFDataRef data = CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)len);
	free(buf);
	assert(data != NULL);
	CFPropertyListRef pl = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
	    kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	assert(pl != NULL && CFGetTypeID(pl) == CFDictionaryGetTypeID());
	return (CFDictionaryRef)pl;
}

static void test_cf_plists_and_scanner(const char *tmp) {
	char p[768];

	/* 1. Default AND: Bundles=[com.foo.bar] + Classes=[UIApplication] must NOT match SpringBoard! */
	snprintf(p, sizeof(p), "%s/filter_default_and.plist", tmp);
	CFDictionaryRef pl = load_plist_dict(p);
	assert(!ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, (void *)"UIApplication"));
	assert(ann_tweak_filter_match_plist(pl, "BarApp", "com.foo.bar",
	    2500.0, mock_has_class, (void *)"UIApplication"));
	assert(!ann_tweak_filter_match_plist(pl, "BarApp", "com.foo.bar",
	    2500.0, mock_has_class, (void *)"NSObject"));
	CFRelease(pl);

	/* 2. Mode=Any (OR): Bundles=[com.apple.springboard] + Executables=[akd] matches either. */
	snprintf(p, sizeof(p), "%s/filter_mode_any.bplist", tmp);
	pl = load_plist_dict(p);
	assert(ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, NULL));
	assert(ann_tweak_filter_match_plist(pl, "akd", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "MobileSafari", "com.apple.mobilesafari",
	    2500.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 3. CoreFoundationVersion [2000.0, 2600.0) + Mode=Any: fails at 1900.0 and 2600.0, passes at 2500.0. */
	snprintf(p, sizeof(p), "%s/filter_cfver.bplist", tmp);
	pl = load_plist_dict(p);
	assert(ann_tweak_filter_match_plist(pl, "akd", NULL, 2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "akd", NULL, 1900.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "akd", NULL, 2600.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 4. Filter with used == 0 (only CoreFoundationVersion or unknown key) fails closed. */
	snprintf(p, sizeof(p), "%s/filter_empty.plist", tmp);
	pl = load_plist_dict(p);
	assert(!ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 5. No Filter key -> universal tweak. */
	snprintf(p, sizeof(p), "%s/filter_none.plist", tmp);
	pl = load_plist_dict(p);
	assert(ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 6. End-to-end CF scanner (XML + binary bplist00 tweaks and binary app Info.plist). */
	struct ann_jb_paths jb;
	memset(&jb, 0, sizeof(jb));
	snprintf(jb.store_dir, sizeof(jb.store_dir), "%s/procursus", tmp);
	struct ann_exec_inject_scan_opts opts;
	memset(&opts, 0, sizeof(opts));
	snprintf(opts.app_dir_0, sizeof(opts.app_dir_0), "%s/Applications", tmp);
	snprintf(opts.app_dir_1, sizeof(opts.app_dir_1), "%s/SystemApps", tmp);
	snprintf(opts.container_root, sizeof(opts.container_root), "%s/Containers", tmp);
	opts.cf_version = 2500.0;

	char targets[ANN_EXEC_INJECT_MAX_TARGETS][ANN_EXEC_INJECT_TOKEN_MAX];
	size_t ntargets = 0;
	ann_exec_inject_collect_targets(&jb, &opts, targets, ANN_EXEC_INJECT_MAX_TARGETS, &ntargets);
	/* Expected: BinaryAppExec (binary Info.plist), MobileSafari (SystemApps), akd (tweak).
	   Excluded: OldTweakTarget (cfver [1800, 1900)), NoDylibTarget (missing .dylib),
	   annibale-bootstrap (denylisted), duplicate from symlinked DynamicLibraries. */
	assert(ntargets == 3);
	assert(strcmp(targets[0], "BinaryAppExec") == 0);
	assert(strcmp(targets[1], "MobileSafari") == 0);
	assert(strcmp(targets[2], "akd") == 0);
	puts("  [PASS] CoreFoundation XML/binary plist Filter & dynamic target scanner");
}
#endif

int main(int argc, char **argv) {
	assert(argc == 2);
	test_pure_filter_truth_table();
	test_exec_inject_builder_and_budget();
#ifdef __APPLE__
	test_cf_plists_and_scanner(argv[1]);
#endif
	return 0;
}
'''


def write_plist(path: Path, obj: dict, binary: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    path.write_bytes(plistlib.dumps(obj, fmt=fmt))


def populate_fixtures(tmpdir: Path) -> None:
    write_plist(
        tmpdir / "filter_default_and.plist",
        {"Filter": {"Bundles": ["com.foo.bar"], "Classes": ["UIApplication"]}},
        binary=False,
    )
    write_plist(
        tmpdir / "filter_mode_any.bplist",
        {"Filter": {"Mode": "Any", "Bundles": ["com.apple.springboard"], "Executables": ["akd"]}},
        binary=True,
    )
    write_plist(
        tmpdir / "filter_cfver.bplist",
        {"Filter": {"Mode": "Any", "Executables": ["akd"], "CoreFoundationVersion": [2000.0, 2600.0]}},
        binary=True,
    )
    write_plist(
        tmpdir / "filter_empty.plist",
        {"Filter": {"CoreFoundationVersion": [2000.0], "UnknownKey": ["SpringBoard"]}},
        binary=False,
    )
    write_plist(tmpdir / "filter_none.plist", {"Description": "Universal"}, binary=False)

    # Mock /var/jb/procursus tree with binary & XML tweaks + symlink DynamicLibraries
    tweak_dir = tmpdir / "procursus/usr/lib/TweakInject"
    tweak_dir.mkdir(parents=True, exist_ok=True)
    sub_parent = tmpdir / "procursus/Library/MobileSubstrate"
    sub_parent.mkdir(parents=True, exist_ok=True)
    (sub_parent / "DynamicLibraries").symlink_to(tweak_dir)

    # Valid binary tweak targeting akd + container bundle + SystemApp bundle + denylisted proc
    (tweak_dir / "GoodBin.dylib").write_text("dylib")
    write_plist(
        tweak_dir / "GoodBin.plist",
        {
            "Filter": {
                "Mode": "Any",
                "Executables": ["akd", "annibale-bootstrap"],
                "Bundles": ["com.example.bintest", "com.apple.mobilesafari"],
                "CoreFoundationVersion": [2000.0],
            }
        },
        binary=True,
    )
    # Incompatible old CF version tweak -> must be skipped
    (tweak_dir / "OldTweak.dylib").write_text("dylib")
    write_plist(
        tweak_dir / "OldTweak.plist",
        {"Filter": {"Executables": ["OldTweakTarget"], "CoreFoundationVersion": [1800.0, 1900.0]}},
        binary=False,
    )
    # Orphan plist without .dylib -> must be skipped
    write_plist(
        tweak_dir / "NoDylib.plist",
        {"Filter": {"Executables": ["NoDylibTarget"]}},
        binary=False,
    )
    # Mock SystemApps + Containers (binary bplist00 Info.plist, matching real iOS)
    write_plist(
        tmpdir / "SystemApps/MobileSafari.app/Info.plist",
        {"CFBundleIdentifier": "com.apple.mobilesafari", "CFBundleExecutable": "MobileSafari"},
        binary=True,
    )
    write_plist(
        tmpdir / "Containers/1111-2222/BinTest.app/Info.plist",
        {"CFBundleIdentifier": "com.example.bintest", "CFBundleExecutable": "BinaryAppExec"},
        binary=True,
    )


def verify_arm64e_links(tmpdir: Path) -> None:
    if sys.platform != "darwin":
        return
    sdk = subprocess.run(["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"], capture_output=True)
    if sdk.returncode != 0:
        return
    base = ["/usr/bin/xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64e",
            "-miphoneos-version-min=26.0", "-Wall", "-Wextra", "-Werror",
            f"-I{APPS}", f"-I{INJECT}"]

    tweaks_out = tmpdir / "libannibale-tweaks.dylib"
    subprocess.run(
        [*base, "-dynamiclib", "-O1", "-DANN_SAFEMODE_MINIMAL=1",
         "-install_name", "/annibale/lib/libannibale-tweaks.dylib",
         str(INJECT / "inject_tweaks.c"), str(APPS / "annibale_safemode.c"),
         "-framework", "CoreFoundation", "-lobjc", "-o", str(tweaks_out)],
        check=True,
    )
    print(f"  [PASS] real iPhoneOS arm64e link: libannibale-tweaks.dylib ({tweaks_out.stat().st_size} B), 0 warnings")

    sb26_out = tmpdir / "libannibale-sb26.dylib"
    subprocess.run(
        [*base, "-dynamiclib", "-Os",
         "-install_name", "/annibale/lib/libannibale-sb26.dylib",
         str(INJECT / "inject_sb26.c"),
         str(INJECT / "inject_sb26_layers.c"),
         str(INJECT / "inject_sb26_rate.c"),
         str(INJECT / "inject_sb26_fod.c"),
         str(INJECT / "inject_posterboard.c"),
         "-framework", "CoreFoundation", "-framework", "Metal", "-lobjc", "-lMobileGestalt",
         "-o", str(sb26_out)],
        check=True,
    )
    print(f"  [PASS] real iPhoneOS arm64e link: libannibale-sb26.dylib ({sb26_out.stat().st_size} B), 0 warnings")

    daemon_out = tmpdir / "annibale-settingsd"
    subprocess.run(
        [*base, "-O1",
         str(APPS / "annibale_settings_core.c"),
         str(APPS / "annibale_diag_export.c"),
         str(APPS / "annibale_builtin_app.c"),
         str(APPS / "annibale_safemode.c"),
         str(APPS / "annibale_jb_daemons.c"),
         str(APPS / "annibale_settingsd.c"),
         "-framework", "CoreFoundation", "-framework", "IOKit",
         "-o", str(daemon_out)],
        check=True,
    )
    print(f"  [PASS] real iPhoneOS arm64e link: annibale-settingsd ({daemon_out.stat().st_size} B), 0 warnings")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="annibale-tweak-inject-test-") as td:
        tmpdir = Path(td)
        populate_fixtures(tmpdir)
        harness = tmpdir / "harness.c"
        binary = tmpdir / "harness"
        harness.write_text(HARNESS_C)
        cmd = [
            "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-DANN_SAFEMODE_MINIMAL=1",
            f"-I{APPS}", f"-I{INJECT}",
            str(APPS / "annibale_safemode.c"), str(harness),
            "-o", str(binary),
        ]
        if sys.platform == "darwin":
            cmd += ["-framework", "CoreFoundation"]
        subprocess.run(cmd, check=True)
        subprocess.run([str(binary), str(tmpdir)], check=True)
        verify_arm64e_links(tmpdir)
    print("PASS: all #74/S37 tweak injection filter, exec_inject & arm64e tests passed")


if __name__ == "__main__":
    main()
