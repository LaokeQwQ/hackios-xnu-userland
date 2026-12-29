#!/usr/bin/env python3
"""Host ASan+UBSan & structural verification for decomposed inject_store26* and inject_fp26*."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INJECT_DIR = ROOT / "userland" / "src" / "inject"

STORE26_FILES = [
    "inject_store26_anisette_util.h",
    "inject_store26_policy_auth.h",
    "inject_store26_policy_dd.h",
    "inject_store26_policy_nac.h",
    "inject_store26_policy_sync.h",
    "inject_store26_common.h",
    "inject_store26_sapd.inc",
    "inject_store26_metal.inc",
    "inject_store26_catalog.inc",
    "inject_store26_keychain.inc",
    "inject_store26_anisette_akd.inc",
    "inject_store26_anisette_ams.inc",
    "inject_store26_keybag_gsa.inc",
    "inject_store26_self2fa_signout.inc",
    "inject_store26_icloud_sync.inc",
    "inject_store26_store_capture.inc",
    "inject_store26_store_plist.inc",
    "inject_store26_store_buy.inc",
    "inject_store26_store_sinf.inc",
    "inject_store26_daemons.inc",
    "inject_store26_cloudd.inc",
    "inject_store26_apsd.inc",
    "inject_store26.m",
]

FP26_FILES = [
    "inject_fp26_policy.h",
    "inject_fp26_installd.inc",
    "inject_fp26.c",
]


def check_structure() -> None:
    for fn in STORE26_FILES + FP26_FILES:
        p = INJECT_DIR / fn
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {fn}"
        txt = raw.decode("utf-8")
        lines = txt.splitlines()
        assert len(lines) <= 1200, f"{fn} exceeds 1200 lines ({len(lines)})"
        assert "SPDX-License-Identifier: GPL-3.0-or-later" in txt, f"Missing SPDX in {fn}"
        assert "/Users/" not in txt and "C:\\Users\\" not in txt, f"Local path leak in {fn}"
        assert '"/private/var/hakios_sapd/' not in txt, f"Split-brain /private/var/hakios_sapd path in {fn}"
    kc_txt = (INJECT_DIR / "inject_store26_keychain.inc").read_text(encoding="utf-8")
    assert "__DATA,__interpose" in kc_txt and "interpose_SecItemAdd" in kc_txt, "Missing dyld interpose SecItem fallback"
    sapd_txt = (INJECT_DIR / "inject_store26_sapd.inc").read_text(encoding="utf-8")
    assert "libellekit.dylib" in sapd_txt, "Missing ElleKit fallback in rw_resolve_mshook"
    print(f"PASS: structural checks ({len(STORE26_FILES)} store26 + {len(FP26_FILES)} fp26 files, all <=1200 lines, pure LF)")


STORE_TEST_C = r"""
#define RW_STORE_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "inject_store26_common.h"

int main(void) {
    /* 1. CoreDAV userinfo@*.icloud.com URL matching + 16-daemon list */
    const char *dav_procs[] = {
        "accountsd", "appleaccountd", "Preferences", "ind",
        "familycircled", "cloudd", "com.apple.sbd", "bird",
        "cloudphotod", "syncdefaultsd", "dataaccessd", "calaccessd",
        "ProtectedCloudKeySyncing", "cdpd", "icloudmailagent", "mstreamd"
    };
    for (size_t i = 0; i < sizeof(dav_procs) / sizeof(dav_procs[0]); i++) {
        assert(rw_proc_wants_icloud_identity_align(dav_procs[i]));
    }
    assert(!rw_proc_wants_icloud_identity_align("SpringBoard"));
    assert(rw_proc_is_dav_daemon("dataaccessd"));
    assert(rw_proc_is_dav_daemon("calaccessd"));
    assert(!rw_proc_is_dav_daemon("cloudd"));

    assert(rw_url_is_icloud_dav_host("https://user%40example.com@p42-contacts.icloud.com:443/123/principal/"));
    assert(rw_url_is_icloud_dav_host("https://alice@p12-caldav.icloud.com/"));
    assert(rw_url_is_icloud_host_for_proc("dataaccessd", "https://user%40example.com@p42-contacts.icloud.com:443/"));
    assert(rw_url_is_icloud_host_for_proc("calaccessd", "https://p42-caldav.icloud.com/"));
    assert(!rw_url_is_icloud_host("https://evil.example.com/"));
    assert(!rw_url_is_icloud_dav_host("https://user@evil.icloud.com.attacker.com/"));

    char safe_path[256];
    rw_gsa_format_safe_path("https://user%40example.com@p42-contacts.icloud.com:443/123/principal/", safe_path, sizeof(safe_path));
    assert(strstr(safe_path, "user%40example.com") == NULL);
    assert(strstr(safe_path, "p42-contacts.icloud.com") != NULL);

    /* 2. Self-2FA cmd=100 pass-through & disable_self_2fa kill-switch */
    assert(rw_ak_push_should_suppress_cmd_ex(true, false, RW_AK_PUSH_CMD_LOGIN_CODE));
    assert(!rw_ak_push_should_suppress_cmd_ex(true, true, RW_AK_PUSH_CMD_LOGIN_CODE));
    assert(!rw_ak_push_should_suppress_cmd_ex(true, false, 999ULL));
    assert(!rw_ak_push_should_suppress_cmd_ex(false, false, RW_AK_PUSH_CMD_LOGIN_CODE));

    char code_url[256];
    assert(rw_ak_login_code_url_build("http://127.0.0.1:6969", code_url, sizeof(code_url)));
    assert(strcmp(code_url, "http://127.0.0.1:6969/login_code") == 0);
    uint32_t code = 0;
    assert(rw_ak_login_code_validate(123456, &code) && code == 123456u);
    assert(!rw_ak_login_code_validate(1000000, &code));
    assert(!rw_ak_login_code_validate(-1, &code));

    /* 3. Variant B buy rewrite helpers & store_compat_all */
    assert(rw_dd_is_buy_product_path("/WebObjects/MZBuy.woa/wa/buyProduct"));
    assert(!rw_dd_is_buy_product_path("/WebObjects/MZFinance.woa/wa/login"));
    assert(rw_dd_should_run_stage6(true, true, true, true));
    assert(rw_dd_should_run_stage6(false, true, false, false));
    assert(!rw_dd_should_run_stage6(false, false, false, false));
    assert(rw_store_compat_parse_flag("1\n", 2));
    assert(!rw_store_compat_parse_flag("0\n", 2));

    /* 4. Anisette URL & JSON helpers */
    char out_url[128];
    assert(rw_anisette_sanitize_url("  http://127.0.0.1:6969  \n", out_url, sizeof(out_url)));
    assert(strcmp(out_url, "http://127.0.0.1:6969") == 0);
    assert(!rw_anisette_sanitize_url("off", out_url, sizeof(out_url)));
    assert(rw_anisette_is_loopback_url("http://127.0.0.1:6969"));
    assert(!rw_anisette_is_loopback_url("https://example.com:6969"));
    assert(rw_auth_native_parse_mode("fast\n", 5) == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_parse_mode("itunes-ua", 9) == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_parse_mode("bogus", 5) == RW_AUTH_NATIVE_OFF);

    /* 5. Sign-out & apsd helpers */
    assert(rw_proc_wants_signout_hooks("Preferences"));
    assert(rw_proc_wants_signout_hooks("appleaccountd"));
    assert(!rw_proc_wants_signout_hooks("SpringBoard"));
    assert(rw_acd_should_allow_remove_override("com.apple.account.AppleAccount", "com.apple.accounts", 17));
    assert(!rw_acd_should_allow_remove_override("com.apple.account.AppleAccount", "com.apple.accounts", 99));
    assert(rw_apsd_should_override_identity(true, true));
    assert(!rw_apsd_should_override_identity(false, true));

    printf("PASS: inject_store26 host ASan+UBSan C tests\n");
    return 0;
}
"""

FP_TEST_C = r"""
#define RW_FP26_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "inject_fp26.c"

struct caenv_rec {
    char key[64];
    char val[64];
    int count;
};

static int test_setenv_cb(const char *name, const char *value, int overwrite, void *ctx) {
    struct caenv_rec *r = (struct caenv_rec *)ctx;
    (void)overwrite;
    if (r->count < 4) {
        snprintf(r->key, sizeof(r->key), "%s", name);
        snprintf(r->val, sizeof(r->val), "%s", value);
    }
    r->count++;
    return 0;
}

static int test_kpersona_ok(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen) {
    (void)uid;
    if (strcmp(name, "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5") == 0) {
        *id_out = 1001u;
        *idlen = 1u;
        return 1;
    }
    return -1;
}

int main(void) {
    /* 1. caenv= parser including CA_DISABLE_FILTER_MERGING=1 */
    struct caenv_rec rec;
    memset(&rec, 0, sizeof(rec));
    size_t applied = rw_fp_parse_caenv(
        "debug=0x1 foo_caenv=BAD=1 caenv=CA_DISABLE_FILTER_MERGING=1 caenv==bad",
        test_setenv_cb, &rec);
    assert(applied == 1u);
    assert(rec.count == 1);
    assert(strcmp(rec.key, "CA_DISABLE_FILTER_MERGING") == 0);
    assert(strcmp(rec.val, "1") == 0);

    /* 2. DocumentManager.Service + 24 MiB stack guard */
    assert(rw_fp_is_ui_service_prog("com.apple.DocumentManager.Service"));
    assert(rw_fp_is_ui_service_prog("SharingUIService"));
    assert(rw_fp_should_boost_stack("com.apple.DocumentManager.Service", 512u << 10));
    assert(!rw_fp_should_boost_stack("com.apple.DocumentManager.Service", 8u << 20));
    assert(!rw_fp_should_boost_stack("SpringBoard", 512u << 10));

    /* 3. installd + MobileInstallation HFSX/SINF/bundle normalization */
    assert(rw_fp_is_mi_prog("installd"));
    assert(rw_fp_is_mi_prog("installcoordinationd"));
    assert(rw_fp_mi_should_ignore_sinf_error("installd", "MIInstallerErrorDomain", RW_FP_MI_ERR_SINF_NOT_VALID));
    assert(!rw_fp_mi_should_ignore_sinf_error("appstored", "MIInstallerErrorDomain", RW_FP_MI_ERR_SINF_NOT_VALID));
    assert(rw_fp_mi_map_staging_mode(2) == 1);
    assert(rw_fp_mi_map_staging_mode(3) == 3);

    char norm[256];
    assert(rw_fp_mi_normalize_app_bundle_path("/var/containers/Bundle/Application/UUID/Demo.app/", norm, sizeof(norm)));
    assert(strcmp(norm, "/private/var/containers/Bundle/Application/UUID/Demo.app") == 0);
    assert(!rw_fp_mi_normalize_app_bundle_path("/var/containers/Bundle/Application/../Evil.app", norm, sizeof(norm)));

    rw_mi_volume_info_t vi;
    memset(&vi, 0, sizeof(vi));
    memcpy(vi.fs_type, "hfs", 4);
    memcpy(vi.mount_point, "/private/var", 13);
    assert(rw_fp_mi_spoof_volume_info(&vi));
    assert(strcmp(vi.fs_type, "apfs") == 0);

    /* 4. RunningBoard kernel persona lookup */
    uint32_t uid = 0;
    assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &uid, test_kpersona_ok));
    assert(uid == 1001u);
    assert(!rw_fp_lookup_kernel_persona("11111111-1111-4111-8111-000000000501", &uid, test_kpersona_ok));

    printf("PASS: inject_fp26 host ASan+UBSan C tests\n");
    return 0;
}
"""


def win_to_wsl(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def run_wsl_c_test(cc: str, name: str, c_src: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        c_path = Path(td) / f"{name}.c"
        c_path.write_text(c_src, encoding="utf-8")
        if os.name == "nt":
            wsl_c = win_to_wsl(c_path)
            wsl_inc = win_to_wsl(INJECT_DIR)
            wsl_bin = f"/tmp/{name}_{cc}"
            cmd = (
                f"{cc} -std=c11 -D_GNU_SOURCE -O1 -g -Wall -Wextra -Werror "
                f"-fsanitize=address,undefined -fno-omit-frame-pointer "
                f"-I'{wsl_inc}' '{wsl_c}' -o '{wsl_bin}' && '{wsl_bin}' && rm -f '{wsl_bin}'"
            )
            res = subprocess.run(["wsl", "bash", "-c", cmd], text=True, errors="replace", capture_output=True)
        else:
            out_bin = Path(td) / f"{name}_{cc}"
            res = subprocess.run(
                [cc, "-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 f"-I{INJECT_DIR}", str(c_path), "-o", str(out_bin)],
                text=True, errors="replace", capture_output=True,
            )
            if res.returncode == 0:
                res = subprocess.run([str(out_bin)], text=True, errors="replace", capture_output=True)
        if res.returncode != 0:
            print(res.stdout)
            print(res.stderr, file=sys.stderr)
            raise RuntimeError(f"{name} failed under {cc} (rc={res.returncode})")
        print(f"[{cc}] {res.stdout.strip()}")


def main() -> int:
    check_structure()
    for cc in ("clang", "gcc"):
        run_wsl_c_test(cc, "test_store26_host", STORE_TEST_C)
        run_wsl_c_test(cc, "test_fp26_host", FP_TEST_C)
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
