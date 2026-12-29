#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
"""Host C11/C++20 regression tests for annibale Anisette, SEP-free Self-2FA,
FairPlay auto-enroll, and annibale_accountctl.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SERVICES = REPO / "userland" / "src" / "services"

OWNED_FILES = [
    REPO / "patches" / "apple-auth-store-v1-md.patch",
    REPO / "userland" / "scripts" / "build_nacd_deps.sh",
    SERVICES / "annibale_anisette_util.h",
    SERVICES / "annibale_fp_enroll.h",
    SERVICES / "annibale_fp_enroll_assets.h",
    SERVICES / "annibale_fp_enroll_crypto.inc",
    SERVICES / "annibale_fp_enroll.cpp",
    SERVICES / "annibale_anisetted_core.inc",
    SERVICES / "annibale_anisetted_http.inc",
    SERVICES / "annibale_anisetted_adi.inc",
    SERVICES / "annibale_anisetted_enroll.inc",
    SERVICES / "annibale_anisetted.mm",
    SERVICES / "com.annibale.anisetted.plist",
    SERVICES / "annibale_accountctl.c",
    Path(__file__).resolve(),
]

C_TEST_SRC = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "annibale_anisette_util.h"

int main(void) {
    assert(strcmp(ANNIBALE_STORE_COMPAT_ALL_PATH, "/private/var/hakios/store_compat_all.txt") == 0);
    assert(strcmp(RW_ANISETTE_URL_PATH, "/private/var/hakios/anisette_url.txt") == 0);
    assert(strcmp(ANNIBALE_APNS_TOKEN_PATH, "/private/var/hakios/apns_token.txt") == 0);

    /* 1. URL sanitizer & HTTP endpoint parser */
    char u[256];
    assert(rw_anisette_sanitize_url("  http://127.0.0.1:6969 \r\n", u, sizeof(u)) == true);
    assert(strcmp(u, "http://127.0.0.1:6969") == 0);
    assert(rw_anisette_is_loopback_url(u) == true);
    assert(rw_anisette_sanitize_url("https://ani.local/v3/get_headers\n", u, sizeof(u)) == true);
    assert(rw_anisette_is_loopback_url(u) == false);
    assert(rw_anisette_sanitize_url("off\n", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("OFF", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("# http://commented:6969", u, sizeof(u)) == false);

    char host[64], path[128];
    uint16_t port = 0u;
    assert(rw_anisette_parse_http_endpoint("http://127.0.0.1:6969/login_code",
        host, sizeof(host), &port, path, sizeof(path)) == true);
    assert(strcmp(host, "127.0.0.1") == 0);
    assert(port == 6969u);
    assert(strcmp(path, "/login_code") == 0);
    assert(rw_anisette_parse_http_endpoint("https://127.0.0.1:6969/",
        host, sizeof(host), &port, path, sizeof(path)) == false);

    /* 2. JSON & Store/kbsync body validators */
    const char *ani_json =
        "{\"X-Apple-I-MD-M\":\"AAAA\",\"X-Apple-I-MD\":\"BBBB\","
        "\"X-Apple-I-MD-LU\":\"CCCC\",\"X-Apple-I-MD-RINFO\":\"17106176\"}";
    bool mid = false, otp = false, lu = false;
    uint64_t rinfo = 0ULL;
    assert(rw_anisette_check_json_body(ani_json, strlen(ani_json), &mid, &otp, &lu, &rinfo) == true);
    assert(mid && otp && lu && rinfo == 17106176ULL);

    const char *store_json = "{\"X-Apple-AMD-M\":\"M1\",\"X-Apple-AMD\":\"O1\"}";
    bool am = false, ao = false;
    assert(rw_anisette_check_store_json_body(store_json, strlen(store_json), &am, &ao) == true);
    assert(am && ao);

    char kb_json[256];
    snprintf(kb_json, sizeof(kb_json),
        "{\"kbsync\":\"%064d\",\"bytes\":212}", 1);
    bool has_kb = false;
    uint64_t kb_bytes = 0ULL;
    assert(rw_anisette_check_kbsync_json_body(kb_json, strlen(kb_json), &has_kb, &kb_bytes) == true);
    assert(has_kb && kb_bytes == 212ULL);

    /* 3. Platform flag & HTTP parser helpers */
    assert(rw_ani_parse_platform_flag("  IOS \r\n", 8u) == RW_ANI_PLAT_IPHONE);
    assert(rw_ani_parse_platform_flag("mac\n", 4u) == RW_ANI_PLAT_MAC);
    assert(rw_ani_parse_platform_flag("  macOS \r\n", 10u) == RW_ANI_PLAT_MAC);
    assert(rw_ani_parse_platform_flag("unknown\n", 8u) == RW_ANI_PLAT_IPHONE);
    assert(strcmp(rw_ani_platform_name(RW_ANI_PLAT_IPHONE), "iphone") == 0);
    assert(strcmp(rw_ani_platform_name(RW_ANI_PLAT_MAC), "mac") == 0);
    assert(strstr(rw_ani_client_info_for_platform(RW_ANI_PLAT_IPHONE), "<iPhone18,2> <iPhone OS;26.6.2;23G90>") != NULL);
    assert(strstr(rw_ani_client_info_for_platform(RW_ANI_PLAT_MAC), "<MacBookPro13,3> <Mac OS X;26.6;25F84>") != NULL);

    assert(rw_ani_serial_is_valid("C2F4H7J9KM", 10u) == true);
    assert(rw_ani_serial_is_valid("BAD SERIAL!", 11u) == false);

    size_t cl = 0u;
    int err_st = 0;
    const char *req_ok = "POST /md/start HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 128\r\n\r\n";
    assert(rw_ani_parse_content_length(req_ok, strlen(req_ok), &cl, &err_st) == true);
    assert(cl == 128u);

    const char *req_te = "POST /md/start HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(rw_ani_parse_content_length(req_te, strlen(req_te), &cl, &err_st) == false);

    uint64_t dsid = 0ULL;
    assert(rw_ani_parse_positive_dsid("123456789", 9u, &dsid) == true && dsid == 123456789ULL);
    assert(rw_ani_parse_positive_dsid("0", 1u, &dsid) == false);

    /* 4. Self-2FA ADIGenerateOTPCode SHA-1(otp16 || mid60) % 1000000 golden vectors */
    static const uint8_t mid60[60] = {
        0xa9,0xc3,0x06,0x15,0x12,0x1f,0xfe,0xb6,0xa0,0x76,0xb9,0xd4,0x09,0x1e,0xdc,0x1c,
        0x0d,0xff,0xe2,0x10,0xc0,0xcc,0xf8,0x2f,0xa5,0x8c,0xfd,0x0c,0x75,0x1d,0xc3,0x4d,
        0xed,0x49,0x7f,0x5a,0x35,0x02,0x4e,0xf0,0x77,0xe1,0x13,0x0c,0x14,0x53,0xf9,0x44,
        0x75,0x55,0x83,0x0b,0x7b,0x01,0x78,0xbf,0x02,0x67,0x6d,0x27
    };
    static const struct { uint8_t otp[16]; uint32_t expected; } vecs[4] = {
        { {0xc3,0x69,0xb8,0x22,0x82,0x71,0xbb,0x28,0x39,0x5a,0x8b,0x7c,0xca,0x72,0xa7,0xad}, 948117u },
        { {0x38,0x8f,0xcd,0xba,0x7d,0x98,0x49,0xcf,0x5b,0xd5,0x8d,0xe9,0x41,0x80,0x20,0xb6}, 263118u },
        { {0x10,0x67,0x4f,0x93,0x4e,0x06,0xba,0xe6,0x16,0x1f,0x41,0x14,0xfe,0x95,0xdc,0xa7}, 684822u },
        { {0x94,0xd0,0xf6,0x56,0x75,0x7f,0x1d,0xc4,0x5e,0x9a,0x0f,0xee,0x60,0x85,0x2c,0xe6}, 857401u },
    };
    for (size_t i = 0u; i < 4u; i++) {
        uint32_t got = 0xffffffffu;
        assert(rw_ani_derive_login_code(vecs[i].otp, mid60, &got) == true);
        assert(got == vecs[i].expected);
        char zpad[8];
        snprintf(zpad, sizeof(zpad), "%06u", got);
        assert(strlen(zpad) == 6u);
    }
    /* Zero-pad check for small code < 100000 */
    {
        char zpad[8];
        snprintf(zpad, sizeof(zpad), "%06u", 42u);
        assert(strcmp(zpad, "000042") == 0);
    }
    uint32_t dummy = 0u;
    assert(rw_ani_derive_login_code(NULL, mid60, &dummy) == false);
    assert(rw_ani_derive_login_code(vecs[0].otp, NULL, &dummy) == false);
    assert(rw_ani_derive_login_code(vecs[0].otp, mid60, NULL) == false);
    assert(rw_ani_login_code_ttl_sec(0LL) == 30u);
    assert(rw_ani_login_code_ttl_sec(29LL) == 1u);
    assert(rw_ani_login_code_ttl_sec(30LL) == 30u);
    assert(rw_ani_login_code_ttl_sec(1766900000LL) == 10u);
    assert(rw_ani_login_code_ttl_sec(-5LL) == 30u);

    puts("HOST_ANISETTE_2FA_OK");
    return 0;
}
"""


def check_hygiene() -> None:
    print("[1/4] Checking <=1200 line limit, pure LF endings, and structural invariants...")
    for p in OWNED_FILES:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        lines = raw.decode("utf-8").splitlines()
        assert len(lines) <= 1200, f"File exceeds 1200 lines ({len(lines)}): {p}"
        print(f"  OK {p.name}: {len(lines)} lines, LF")

    plist = (SERVICES / "com.annibale.anisetted.plist").read_text(encoding="utf-8")
    assert "com.annibale.anisetted" in plist
    assert "/annibale/bin/annibale_anisetted" in plist
    assert "/private/var/hakios/anisette_url.txt" in plist
    assert "<key>EnablePressuredExit</key>" in plist and "<false/>" in plist
    assert "<key>JetsamPriority</key>" in plist and "<integer>100</integer>" in plist
    assert "<key>ThrottleInterval</key>" in plist and "<integer>1</integer>" in plist

    acct_txt = (SERVICES / "annibale_accountctl.c").read_text(encoding="utf-8")
    assert "http://127.0.0.1:19836" in acct_txt and "127.0.0.1:6970" not in acct_txt
    skel_txt = (REPO / "userland" / "var.skel.extra").read_text(encoding="utf-8")
    assert "/private/var/hakios/adi" in skel_txt

    http_inc = (SERVICES / "annibale_anisetted_http.inc").read_text(encoding="utf-8")
    assert '"/login_code"' in http_inc
    assert "405" in http_inc and "Cache-Control: no-store" in http_inc
    assert '"/v1/fairplay/auto_enroll"' in http_inc
    assert '"/v1/fairplay/enroll_status"' in http_inc

    adi_inc = (SERVICES / "annibale_anisetted_adi.inc").read_text(encoding="utf-8")
    assert "rw_ani_derive_login_code" in adi_inc
    assert "platform_of_profile" in adi_inc


def run_host_c_tests() -> None:
    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "No C compiler (clang/gcc) found on host"
    print(f"[2/4] Running C11 ASan+UBSan tests with {compilers}...")
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_ani_2fa.c"
        src.write_text(C_TEST_SRC, encoding="utf-8")
        for cc in compilers:
            exe = Path(td) / f"test_ani_2fa_{cc}"
            flags = ["-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}"]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            assert "HOST_ANISETTE_2FA_OK" in r.stdout
            print(f"  PASS ({cc}): Self-2FA golden vectors + util helpers")


def run_accountctl_compile_test() -> None:
    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    print(f"[3/4] Compiling & smoke-running annibale_accountctl.c with {compilers}...")
    ctl_c = SERVICES / "annibale_accountctl.c"
    with tempfile.TemporaryDirectory() as td:
        for cc in compilers:
            exe = Path(td) / f"annibale_accountctl_{cc}"
            flags = ["-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}"]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            subprocess.run([cc, *flags, str(ctl_c), "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True)
            assert r.returncode == 2 and "annibale_accountctl" in r.stdout
            print(f"  PASS ({cc}): annibale_accountctl compiles cleanly & prints usage")


def run_fp_enroll_check() -> None:
    cxxs = [c for c in ("clang++", "g++") if shutil.which(c)]
    print(f"[4/4] Checking annibale_fp_enroll C++20 headers/sources with {cxxs}...")
    with tempfile.TemporaryDirectory() as td:
        probe = Path(td) / "probe_fp.cpp"
        probe.write_text(
            '#include "annibale_fp_enroll.h"\n'
            '#include "annibale_fp_enroll_assets.h"\n'
            'int main() { return (int)rw_fp_enroll::kStoreKbsyncBytes - 212; }\n',
            encoding="utf-8",
        )
        for cxx in cxxs:
            exe = Path(td) / f"probe_fp_{cxx}"
            subprocess.run(
                [cxx, "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}", str(probe), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)
            print(f"  PASS ({cxx}): annibale_fp_enroll.h + assets compile cleanly")


def main() -> int:
    check_hygiene()
    run_host_c_tests()
    run_accountctl_compile_test()
    run_fp_enroll_check()
    print("ALL ANNIBALE ANISETTE + SELF-2FA + FP_ENROLL HOST CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
