#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
"""Host ASan+UBSan regression suite for annibale_apns_crypto.h, annibale_nacd*,
annibale_fp_f2.{h,c}, and annibale_fpdec.{h,c}.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SERVICES = REPO / "userland" / "src" / "services"

OWNED_FILES = [
    SERVICES / "annibale_apns_crypto.h",
    SERVICES / "annibale_nacd.mm",
    SERVICES / "annibale_nacd_apns.inc",
    SERVICES / "annibale_nacd_emu.inc",
    SERVICES / "annibale_nacd_http.inc",
    SERVICES / "com.annibale.nacd.plist",
    SERVICES / "annibale_fp_f2.h",
    SERVICES / "annibale_fp_f2.c",
    SERVICES / "annibale_fp_f2_tables.inc",
    SERVICES / "annibale_fpdec.h",
    SERVICES / "annibale_fpdec.c",
    SERVICES / "annibale_fpdec_cli.inc",
    SERVICES / "annibale_fpdec_crypto.inc",
    SERVICES / "annibale_fpdec_kernel.inc",
    SERVICES / "annibale_fpdec_macho.inc",
    Path(__file__).resolve(),
]

APNS_CPP_TEST = r"""
#include <cassert>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>
#include "annibale_apns_crypto.h"

int main() {
    using namespace annibale_apns;

    // 1. Base64 & PEM round-trip
    Bytes raw = {0x00, 0x01, 0x02, 0xfe, 0xff, 0x41, 0x42, 0x43, 0x44};
    std::string pem = pem_encode("CERTIFICATE REQUEST", raw);
    Bytes decoded;
    assert(pem_decode(pem, "CERTIFICATE REQUEST", decoded));
    assert(decoded == raw);
    assert(!pem_decode(pem, "CERTIFICATE", decoded));

    // 2. PKCS#10 CSR DER/PEM builder
    Bytes fake_pub(64, 0x5a);
    Bytes info = build_pkcs10_csr_info_der(fake_pub, "Client Push Certificate");
    assert(!info.empty() && info[0] == 0x30);
    Bytes fake_sig(128, 0xa5);
    std::string csr_pem = build_pkcs10_csr_pem(info, fake_sig);
    assert(csr_pem.find("-----BEGIN CERTIFICATE REQUEST-----") != std::string::npos);
    Bytes csr_der;
    assert(pem_decode(csr_pem, "CERTIFICATE REQUEST", csr_der));
    assert(csr_der.size() > info.size() + fake_sig.size());

    // 3. RFC 7292 legacy PKCS#12 (PBE-SHA1-3DES + SHA-1 HMAC) builder
    Bytes fake_cert = {0x30, 0x0a, 0x02, 0x01, 0x01, 0x05, 0x00, 0x02, 0x01, 0x02, 0x05, 0x00};
    Bytes fake_priv(128, 0x33);
    Bytes p12;
    assert(build_pkcs12_legacy_3des_sha1(fake_cert, fake_priv, "apns-pass", "Apple Push", p12));
    assert(p12.size() > 256 && p12[0] == 0x30);
    assert(!build_pkcs12_legacy_3des_sha1({}, fake_priv, "p", "n", p12));

    // 4. Minimal X.509 DER validity + issuer CN parser
    Bytes oid_cn = der_oid({0x55, 0x04, 0x03});
    Bytes issuer = der_seq({der_set({der_seq({oid_cn, der_utf8_string("Apple iPhone Certification Authority")})})});
    Bytes t_nb = der_tlv(0x17, Bytes({'2','6','0','1','0','1','0','0','0','0','0','0','Z'}));
    Bytes t_na = der_tlv(0x18, Bytes({'2','0','2','8','0','6','1','5','1','2','0','0','0','0','Z'}));
    Bytes validity = der_seq({t_nb, t_na});
    Bytes alg = der_seq({der_oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05}), der_null()});
    Bytes tbs = der_seq({der_tlv(0xa0, der_integer_u32(2)), der_integer_u32(42), alg, issuer, validity});
    Bytes cert = der_seq({tbs, alg, der_bit_string(Bytes(16, 0x11))});

    X509BasicInfo xinfo;
    assert(parse_x509_basic_info(cert.data(), cert.size(), xinfo));
    assert(xinfo.issuer_cn == "Apple iPhone Certification Authority");
    assert(xinfo.not_before > 1760000000 && xinfo.not_after > xinfo.not_before);
    assert(!cert_needs_renewal(xinfo.not_after, xinfo.not_before, 30));
    assert(cert_needs_renewal(xinfo.not_after, xinfo.not_after - 86400 * 10, 30));

    std::puts("HOST_APNS_CRYPTO_OK");
    return 0;
}
"""

FP_F2_C_TEST = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "annibale_fp_f2.h"

int main(void) {
    struct annibale_fp_f2_client c;
    annibale_fp_f2_init(&c, NULL, NULL);
    assert(c.initialized && !c.enabled);

    /* Reject Android stock path, accept isolated iOS path */
    assert(!annibale_fp_f2_validate_store_path("/data/vendor/goodix/0"));
    assert(!annibale_fp_f2_validate_store_path("/private/var/hakios/goodix/../escape"));
    assert(annibale_fp_f2_validate_store_path("/private/var/hakios/goodix/user0"));

    /* Disabled by default and SEP purposes unconditionally denied */
    assert(annibale_fp_f2_start_authenticate(&c, ANNIBALE_BIO_PURPOSE_APPLE_PAY, 1, 0) == ANNIBALE_FP_F2_ERR_SEP_REQUIRED);
    assert(annibale_fp_f2_start_authenticate(&c, ANNIBALE_BIO_PURPOSE_SEP_KEYCHAIN, 2, 0) == ANNIBALE_FP_F2_ERR_SEP_REQUIRED);
    assert(annibale_fp_f2_start_authenticate(&c, ANNIBALE_BIO_PURPOSE_APPSTORE_BUY, 3, 0) == ANNIBALE_FP_F2_ERR_SEP_REQUIRED);
    assert(c.sep_denied_count == 3u);

    /* Low-4GiB DMA boundary validation */
    assert(annibale_fp_f2_validate_dma_phys(0x80000000ULL, 4096u));
    assert(!annibale_fp_f2_validate_dma_phys(0x100000000ULL, 4096u));
    assert(!annibale_fp_f2_validate_dma_phys(0xFFFFF800ULL, 4096u));

    /* QTEE gate fails closed without explicit opt-in */
    struct annibale_fp_f2_qtee_gate gate;
    annibale_fp_f2_qtee_gate_init(&gate);
    struct annibale_fp_qtee_caps caps;
    memset(&caps, 0, sizeof(caps));
    caps.probed = 1u;
    caps.smcinvoke_avail = 1u;
    caps.shm_bridge_avail = 1u;
    caps.smcinvoke_call_id = ANNIBALE_FP_QCOM_SMC_SMCINVOKE;
    caps.shm_bridge_create_id = ANNIBALE_FP_QCOM_SMC_SHM_CREATE;
    caps.qseecompat_apploader_uid = ANNIBALE_FP_QTEE_APPLOADER_UID;
    caps.dma_max_phys_addr = ANNIBALE_FP_QTEE_DMA_MAX_PHYS;
    assert(annibale_fp_f2_qtee_gate_apply_caps(&gate, &caps, false) == ANNIBALE_FP_F2_ERR_DISABLED);
    assert(annibale_fp_f2_qtee_gate_apply_caps(&gate, &caps, true) == ANNIBALE_FP_F2_OK);
    annibale_fp_f2_qtee_gate_disarm(&gate);

    puts("HOST_FP_F2_OK");
    return 0;
}
"""

FPDEC_UNIT_TEST = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "annibale_fpdec.h"

int main(void) {
    /* 1. Standard crypto primitives: SHA-256(""), MD5("abc"), SHA-1("abc") */
    uint8_t h256[32], hmd5[16], hsha1[20];
    annibale_fpdec_sha256((const uint8_t *)"", 0, h256);
    static const uint8_t exp_sha256_empty[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    assert(memcmp(h256, exp_sha256_empty, 32) == 0);

    annibale_fpdec_md5((const uint8_t *)"abc", 3, hmd5);
    static const uint8_t exp_md5_abc[16] = {
        0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72
    };
    assert(memcmp(hmd5, exp_md5_abc, 16) == 0);

    annibale_fpdec_sha1((const uint8_t *)"abc", 3, hsha1);
    static const uint8_t exp_sha1_abc[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,
        0x9c,0xd0,0xd8,0x9d
    };
    assert(memcmp(hsha1, exp_sha1_abc, 20) == 0);

    /* 2. Credential parsers: raw 16-byte + 32-hex ASCII */
    annibale_fpdec_cred_t cred;
    const uint8_t raw16[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    assert(annibale_fpdec_parse_cred(raw16, sizeof(raw16), &cred) == ANNIBALE_FPDEC_OK);
    assert(cred.kind == ANNIBALE_FPDEC_CRED_RAW16);
    for (int i = 0; i < 16; i++) assert(cred.aes_key[i] == (uint8_t)(raw16[i] ^ 0x30u));

    const char *hex32 = "000102030405060708090a0b0c0d0e0f\n";
    assert(annibale_fpdec_parse_cred((const uint8_t *)hex32, strlen(hex32), &cred) == ANNIBALE_FPDEC_OK);
    assert(cred.kind == ANNIBALE_FPDEC_CRED_HEX32);

    /* 3. Path traversal & identifier validation */
    assert(annibale_fpdec_relpath_safe("Frameworks/Foo.framework/Foo"));
    assert(!annibale_fpdec_relpath_safe("../etc/passwd"));
    assert(!annibale_fpdec_relpath_safe("/abs/path"));
    assert(annibale_fpdec_ident_is_valid("com.example.App"));
    assert(!annibale_fpdec_ident_is_valid("-leading-dash"));
    assert(!annibale_fpdec_ident_is_valid("bad/slash"));
    assert(!annibale_fpdec_ident_is_valid("App.fpdec.12.1.tmp"));
    assert(!annibale_fpdec_ident_is_valid(".."));
    assert(annibale_fpdec_teamid_is_valid("AB12CD34EF"));
    assert(!annibale_fpdec_teamid_is_valid("bad team"));

    /* 4. Page key derivation determinism */
    uint8_t work16[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    uint8_t wrapped[16] = {0xaa,0xbb,0xcc,0xdd,1,2,3,4,5,6,7,8,9,10,11,12};
    uint8_t pk1[16], pk2[16];
    assert(annibale_fpdec_derive_page_key(wrapped, 0x4000u, work16, pk1) == 0);
    assert(annibale_fpdec_derive_page_key(wrapped, 0x4000u, work16, pk2) == 0);
    assert(memcmp(pk1, pk2, 16) == 0);

    puts("HOST_FPDEC_UNIT_OK");
    return 0;
}
"""


def check_hygiene() -> None:
    print("[1/4] Checking <=1200 line limit, pure LF endings, and plist invariants...")
    for p in OWNED_FILES:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF found in {p}"
        lines = raw.count(b"\n")
        assert lines <= 1200, f"{p.name} has {lines} lines (>1200)"
        print(f"  OK {p.name}: {lines} lines, LF")
    plist = (SERVICES / "com.annibale.nacd.plist").read_text(encoding="utf-8")
    assert "com.annibale.nacd" in plist
    assert "/annibale/bin/annibale_nacd" in plist
    assert "EnablePressuredExit" in plist


OPENSSL_STUBS = {
    "openssl/sha.h": r"""
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "annibale_fpdec.h"
static inline unsigned char *SHA1(const unsigned char *d, size_t n, unsigned char *md) {
    annibale_fpdec_sha1(d, n, md);
    return md;
}
""",
    "openssl/rand.h": r"""
#pragma once
#include <stdint.h>
static inline int RAND_bytes(unsigned char *buf, int num) {
    for (int i = 0; i < num; ++i) buf[i] = (unsigned char)(0xA5u ^ (unsigned)i);
    return 1;
}
""",
    "openssl/hmac.h": r"""
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "openssl/sha.h"
typedef void EVP_MD;
static inline const EVP_MD *EVP_sha1(void) { return NULL; }
static inline unsigned char *HMAC(const EVP_MD *evp, const void *key, int key_len,
                                  const unsigned char *d, size_t n,
                                  unsigned char *md, unsigned int *md_len) {
    (void)evp;
    unsigned char kblk[64];
    memset(kblk, 0, sizeof(kblk));
    if (key_len > 64) {
        SHA1((const unsigned char *)key, (size_t)key_len, kblk);
    } else if (key_len > 0) {
        memcpy(kblk, key, (size_t)key_len);
    }
    unsigned char ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = kblk[i] ^ 0x36u; opad[i] = kblk[i] ^ 0x5cu; }
    unsigned char *in1 = new unsigned char[64 + n];
    memcpy(in1, ipad, 64);
    if (n) memcpy(in1 + 64, d, n);
    unsigned char inner[20];
    SHA1(in1, 64 + n, inner);
    delete[] in1;
    unsigned char in2[84];
    memcpy(in2, opad, 64);
    memcpy(in2 + 64, inner, 20);
    SHA1(in2, 84, md);
    if (md_len) *md_len = 20;
    return md;
}
""",
    "openssl/evp.h": r"""
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef struct { uint8_t key[24]; uint8_t iv[8]; } EVP_CIPHER_CTX;
typedef void EVP_CIPHER;
static inline const EVP_CIPHER *EVP_des_ede3_cbc(void) { return NULL; }
static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) { return new EVP_CIPHER_CTX{}; }
static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *c) { delete c; }
static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *c, const EVP_CIPHER *type, void *impl,
                                     const unsigned char *key, const unsigned char *iv) {
    (void)type; (void)impl;
    memcpy(c->key, key, 24);
    memcpy(c->iv, iv, 8);
    return 1;
}
static inline int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *c, int pad) { (void)c; (void)pad; return 1; }
static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *c, unsigned char *out, int *outl,
                                    const unsigned char *in, int inl) {
    for (int i = 0; i < inl; ++i) out[i] = in[i] ^ c->key[i % 24] ^ c->iv[i % 8];
    *outl = inl;
    return 1;
}
static inline int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *c, unsigned char *out, int *outl) {
    (void)c; (void)out; *outl = 0; return 1;
}
""",
}


def run_apns_crypto_tests() -> None:
    cxxs = [c for c in ("clang++", "g++") if shutil.which(c)]
    assert cxxs, "No C++ compiler found"
    has_openssl = Path("/usr/include/openssl/evp.h").is_file()
    print(f"[2/4] Running annibale_apns_crypto.h C++17 ASan+UBSan tests with {cxxs} (openssl={'system' if has_openssl else 'host-stub'})...")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        src = root / "test_apns.cpp"
        src.write_text(APNS_CPP_TEST, encoding="utf-8")
        extra_flags = []
        extra_srcs = []
        link_flags = ["-lcrypto"]
        if not has_openssl:
            for rel, body in OPENSSL_STUBS.items():
                sp = root / "stubs" / rel
                sp.parent.mkdir(parents=True, exist_ok=True)
                sp.write_text(body, encoding="utf-8")
            extra_flags.append(f"-I{root / 'stubs'}")
            fpdec_lib = root / "fpdec_sha1.c"
            fpdec_lib.write_text(
                (SERVICES / "annibale_fpdec.c").read_text(encoding="utf-8").replace(
                    "\nmain(int argc, char **argv)", "\nannibale_fpdec_cli_main(int argc, char **argv)"
                ),
                encoding="utf-8",
            )
            extra_srcs.append(str(fpdec_lib))
            link_flags = []
        for cxx in cxxs:
            exe = root / f"test_apns_{cxx}"
            flags = ["-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}", *extra_flags]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            objs = []
            if extra_srcs:
                cc = "clang" if "clang" in cxx else "gcc"
                obj = root / f"fpdec_sha1_{cc}.o"
                c_flags = ["-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}"]
                if os.name != "nt":
                    c_flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
                subprocess.run([cc, *c_flags, "-c", extra_srcs[0], "-o", str(obj)], check=True)
                objs.append(str(obj))
            subprocess.run([cxx, *flags, str(src), *objs, *link_flags, "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            assert "HOST_APNS_CRYPTO_OK" in r.stdout
            print(f"  PASS ({cxx}): CSR + PKCS#12 + X.509 parser")


def run_fp_f2_tests() -> None:
    ccs = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert ccs, "No C compiler found"
    print(f"[3/4] Running annibale_fp_f2.c C11 ASan+UBSan tests with {ccs}...")
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_fp_f2.c"
        src.write_text(FP_F2_C_TEST, encoding="utf-8")
        for cc in ccs:
            exe = Path(td) / f"test_fp_f2_{cc}"
            flags = ["-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}"]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            subprocess.run([cc, *flags, str(src), str(SERVICES / "annibale_fp_f2.c"), "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            assert "HOST_FP_F2_OK" in r.stdout
            print(f"  PASS ({cc}): GF95xx F2 isolation, SEP boundary & QTEE gate")


def run_fpdec_tests() -> None:
    ccs = [c for c in ("clang", "gcc") if shutil.which(c)]
    print(f"[4/4] Running annibale_fpdec.c C11 ASan+UBSan CLI & unit tests with {ccs}...")
    fpdec_src = (SERVICES / "annibale_fpdec.c").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as td:
        unit_c = Path(td) / "test_fpdec_unit.c"
        lib_c = Path(td) / "annibale_fpdec_lib.c"
        lib_c.write_text(fpdec_src.replace("\nmain(int argc, char **argv)", "\nannibale_fpdec_cli_main(int argc, char **argv)"), encoding="utf-8")
        unit_c.write_text(FPDEC_UNIT_TEST, encoding="utf-8")
        for cc in ccs:
            flags = ["-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{SERVICES}"]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            cli_exe = Path(td) / f"annibale_fpdec_{cc}"
            subprocess.run([cc, *flags, str(SERVICES / "annibale_fpdec.c"), "-o", str(cli_exe)], check=True)
            r = subprocess.run([str(cli_exe), "--help"], capture_output=True, text=True)
            assert r.returncode in (0, 2) and "annibale_fpdec" in (r.stdout + r.stderr)
            unit_exe = Path(td) / f"test_fpdec_unit_{cc}"
            subprocess.run([cc, *flags, str(unit_c), str(lib_c), "-o", str(unit_exe)], check=True)
            r2 = subprocess.run([str(unit_exe)], capture_output=True, text=True)
            if r2.returncode != 0 or "HOST_FPDEC_UNIT_OK" not in r2.stdout:
                raise AssertionError(
                    f"fpdec unit test ({cc}) failed rc={r2.returncode}\n"
                    f"stdout:\n{r2.stdout}\nstderr:\n{r2.stderr}"
                )
            print(f"  PASS ({cc}): annibale_fpdec CLI + crypto/cred/path/page-key tests")


def main() -> int:
    check_hygiene()
    run_apns_crypto_tests()
    run_fp_f2_tests()
    run_fpdec_tests()
    print("ALL ANNIBALE NAC + APNS + FP_F2 + FPDEC HOST CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
