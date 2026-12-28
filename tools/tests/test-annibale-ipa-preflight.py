#!/usr/bin/env python3
"""Host ASan+UBSan regression suite for annibale_ipa_preflight.h.

Exercises pure-C ZIP/ZIP64 Central Directory auditing, bounded zlib streaming,
path/symlink boundary checks, Mach-O / Universal Fat parsing, and FairPlay
LC_ENCRYPTION_INFO(_64) detection across 12 synthetic .ipa fixtures.
"""
from pathlib import Path
import plistlib
import stat
import struct
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"

MH_MAGIC_32 = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM = 0x0000000C
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2
MH_EXECUTE = 2
LC_ENCRYPTION_INFO_64 = 0x2C


def make_macho64(cputype: int, subtype: int, cryptid: int | None = 0, pad: int = 0) -> bytes:
    cmds = b""
    ncmds = 0
    if cryptid is not None:
        # struct encryption_info_command_64 { cmd, cmdsize=24, cryptoff, cryptsize, cryptid, pad }
        cmds += struct.pack("<6I", LC_ENCRYPTION_INFO_64, 24, 0x4000, 0x1000, cryptid, 0)
        ncmds += 1
    hdr = struct.pack("<8I", MH_MAGIC_64, cputype, subtype, MH_EXECUTE, ncmds, len(cmds), 0, 0)
    return hdr + cmds + (b"\x00" * pad)


def make_macho32(cputype: int = CPU_TYPE_ARM, subtype: int = 9) -> bytes:
    return struct.pack("<7I", MH_MAGIC_32, cputype, subtype, MH_EXECUTE, 0, 0, 0) + b"\x00" * 32


def make_fat(slices: list[tuple[int, int, bytes]]) -> bytes:
    # Align each slice at 4096-byte boundary (tests non-zero stream offset skipping)
    out = bytearray(struct.pack(">2I", FAT_MAGIC, len(slices)))
    cur_off = 4096
    arch_headers = bytearray()
    bodies = bytearray()
    for cputype, subtype, data in slices:
        arch_headers += struct.pack(">5I", cputype, subtype, cur_off, len(data), 12)
        if len(bodies) + 4096 < cur_off:
            bodies += b"\x00" * (cur_off - (4096 + len(bodies)))
        bodies += data
        cur_off = ((cur_off + len(data) + 4095) // 4096) * 4096
    pad = 4096 - (len(out) + len(arch_headers))
    return bytes(out) + bytes(arch_headers) + (b"\x00" * pad) + bytes(bodies)


def make_plist(exec_name: str = "DemoApp") -> bytes:
    return plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.preflight",
            "CFBundleDisplayName": "PreflightDemo",
            "CFBundleShortVersionString": "1.2",
            "CFBundleVersion": "42",
            "MinimumOSVersion": "18.0",
            "CFBundleExecutable": exec_name,
        },
        fmt=plistlib.FMT_BINARY,
    )


def write_zip(path: Path, entries: list[tuple[str, bytes, int, int]]) -> None:
    """entries: [(arcname, data, compress_type, posix_mode)]"""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, comp, mode in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = comp
            zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, data)


HARNESS_C = r'''
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "annibale_ipa_preflight.h"

static void
run_case(const char *path, const char *exec_name,
    enum ann_ipa_status want_scan, enum ann_ipa_status want_macho,
    bool want_arm64, bool want_arm64e, bool want_enc, const char *want_archs)
{
	int fd = open(path, O_RDONLY);
	assert(fd >= 0);
	struct stat sb;
	assert(fstat(fd, &sb) == 0);

	struct ann_ipa_scan scan;
	uint8_t *pbuf = NULL;
	size_t plen = 0;
	enum ann_ipa_status st = ann_ipa_scan_zip(fd, (uint64_t)sb.st_size, &scan, &pbuf, &plen);
	if (st != want_scan) {
		fprintf(stderr, "FAIL scan %s: got=%d want=%d detail=%s\n", path, st, want_scan, scan.detail);
		abort();
	}
	if (want_scan != ANN_IPA_OK) {
		assert(pbuf == NULL);
		close(fd);
		return;
	}
	assert(pbuf != NULL && plen > 0);
	free(pbuf);

	struct ann_ipa_macho_report rep;
	enum ann_ipa_status mst = ann_ipa_inspect_executable(fd, (uint64_t)sb.st_size, &scan, exec_name, &rep);
	close(fd);
	if (mst != want_macho) {
		fprintf(stderr, "FAIL macho %s: got=%d want=%d detail=%s\n", path, mst, want_macho, rep.detail);
		abort();
	}
	assert(rep.has_arm64 == want_arm64);
	assert(rep.has_arm64e == want_arm64e);
	assert(rep.encrypted == want_enc);
	if (want_archs != NULL) {
		assert(strcmp(rep.archs, want_archs) == 0);
	}
}

int
main(int argc, char **argv)
{
	assert(argc == 2);
	char p[512];
	const char *dir = argv[1];

	/* 1. Valid unencrypted thin arm64 (DEFLATED) */
	snprintf(p, sizeof(p), "%s/valid_arm64.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_OK, true, false, false, "arm64");

	/* 2. Valid universal Fat x86_64 + arm64e at > 32 KiB offset (DEFLATED) */
	snprintf(p, sizeof(p), "%s/valid_fat_arm64e.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_OK, true, true, false, "x86_64, arm64e");

	/* 3. Valid unencrypted thin arm64 (STORED) + safe internal symlink */
	snprintf(p, sizeof(p), "%s/valid_safe_symlink.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_OK, true, false, false, "arm64");

	/* 4. FairPlay encrypted arm64 (cryptid=1) */
	snprintf(p, sizeof(p), "%s/encrypted_arm64.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_ERR_ENCRYPTED, true, false, true, "arm64");

	/* 5. x86_64-only Mach-O */
	snprintf(p, sizeof(p), "%s/x86_only.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_ERR_NO_ARM64, false, false, false, "x86_64");

	/* 6. 32-bit armv7-only Mach-O */
	snprintf(p, sizeof(p), "%s/armv7_only.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_ERR_NO_ARM64, false, false, false, "armv7");

	/* 7. Path traversal ('..') */
	snprintf(p, sizeof(p), "%s/traversal.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_ERR_UNSAFE_PATH, ANN_IPA_OK, false, false, false, NULL);

	/* 8. Escaping symlink outside Payload/Demo.app */
	snprintf(p, sizeof(p), "%s/escape_symlink.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_ERR_UNSAFE_PATH, ANN_IPA_OK, false, false, false, NULL);

	/* 9. NUL byte injected in ZIP CD/LFH filename */
	snprintf(p, sizeof(p), "%s/nul_name.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_ERR_UNSAFE_PATH, ANN_IPA_OK, false, false, false, NULL);

	/* 10. Truncated / corrupt ZIP */
	snprintf(p, sizeof(p), "%s/truncated.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_ERR_ZIP, ANN_IPA_OK, false, false, false, NULL);

	/* 11. Missing CFBundleExecutable */
	snprintf(p, sizeof(p), "%s/missing_exec.ipa", dir);
	run_case(p, "DemoApp", ANN_IPA_OK, ANN_IPA_ERR_MISSING_EXEC, false, false, false, NULL);

	/* 12. Malicious CFBundleExecutable with path traversal */
	snprintf(p, sizeof(p), "%s/valid_arm64.ipa", dir);
	run_case(p, "../evil", ANN_IPA_OK, ANN_IPA_ERR_UNSAFE_PATH, false, false, false, NULL);

	puts("PASS: annibale_ipa_preflight.h (12/12 scenarios, ASan+UBSan)");
	return 0;
}
'''


def main() -> None:
    reg = stat.S_IFREG | 0o644
    exe_mode = stat.S_IFREG | 0o755
    lnk_mode = stat.S_IFLNK | 0o777
    plist = make_plist("DemoApp")
    arm64_ok = make_macho64(CPU_TYPE_ARM64, 0, cryptid=0, pad=128)
    arm64e_ok = make_macho64(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, cryptid=0, pad=128)
    arm64_enc = make_macho64(CPU_TYPE_ARM64, 0, cryptid=1, pad=128)
    x86_big = make_macho64(CPU_TYPE_X86_64, 3, cryptid=0, pad=40000)
    fat_bin = make_fat([(CPU_TYPE_X86_64, 3, x86_big), (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, arm64e_ok)])
    armv7_bin = make_macho32(CPU_TYPE_ARM, 9)

    with tempfile.TemporaryDirectory(prefix="annibale-ipa-preflight-") as td:
        tmp = Path(td)

        # 1. Valid thin arm64 (DEFLATED)
        write_zip(tmp / "valid_arm64.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_DEFLATED, reg),
            ("Payload/Demo.app/DemoApp", arm64_ok, zipfile.ZIP_DEFLATED, exe_mode),
        ])

        # 2. Valid universal Fat x86_64 + arm64e (DEFLATED, arm64e past 40 KiB)
        write_zip(tmp / "valid_fat_arm64e.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_DEFLATED, reg),
            ("Payload/Demo.app/DemoApp", fat_bin, zipfile.ZIP_DEFLATED, exe_mode),
        ])

        # 3. Valid STORED + safe internal symlink staying inside Payload/Demo.app
        write_zip(tmp / "valid_safe_symlink.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_STORED, reg),
            ("Payload/Demo.app/DemoApp", arm64_ok, zipfile.ZIP_STORED, exe_mode),
            ("Payload/Demo.app/Frameworks/link_plist", b"../Info.plist", zipfile.ZIP_STORED, lnk_mode),
        ])

        # 4. FairPlay encrypted arm64
        write_zip(tmp / "encrypted_arm64.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_DEFLATED, reg),
            ("Payload/Demo.app/DemoApp", arm64_enc, zipfile.ZIP_DEFLATED, exe_mode),
        ])

        # 5. x86_64 only
        write_zip(tmp / "x86_only.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_DEFLATED, reg),
            ("Payload/Demo.app/DemoApp", make_macho64(CPU_TYPE_X86_64, 3, cryptid=0), zipfile.ZIP_DEFLATED, exe_mode),
        ])

        # 6. armv7 only
        write_zip(tmp / "armv7_only.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_DEFLATED, reg),
            ("Payload/Demo.app/DemoApp", armv7_bin, zipfile.ZIP_DEFLATED, exe_mode),
        ])

        # 7. Path traversal
        write_zip(tmp / "traversal.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_STORED, reg),
            ("Payload/Demo.app/../../evil.txt", b"boom", zipfile.ZIP_STORED, reg),
        ])

        # 8. Escaping symlink
        write_zip(tmp / "escape_symlink.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_STORED, reg),
            ("Payload/Demo.app/DemoApp", arm64_ok, zipfile.ZIP_STORED, exe_mode),
            ("Payload/Demo.app/escape", b"../../outside", zipfile.ZIP_STORED, lnk_mode),
        ])

        # 9. NUL byte injected directly into raw ZIP filename bytes
        raw_nul = bytearray((tmp / "valid_arm64.ipa").read_bytes())
        marker = b"Payload/Demo.app/Info.plist"
        replaced = b"Payload/Demo.app/Info\x00plist"
        assert len(marker) == len(replaced)
        assert raw_nul.count(marker) == 2
        (tmp / "nul_name.ipa").write_bytes(bytes(raw_nul).replace(marker, replaced))

        # 10. Truncated ZIP
        (tmp / "truncated.ipa").write_bytes((tmp / "valid_arm64.ipa").read_bytes()[:40])

        # 11. Missing executable
        write_zip(tmp / "missing_exec.ipa", [
            ("Payload/Demo.app/Info.plist", plist, zipfile.ZIP_DEFLATED, reg),
        ])

        src = tmp / "harness.c"
        exe = tmp / "harness"
        src.write_text(HARNESS_C)
        subprocess.run(
            [
                "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", f"-I{APPS}",
                str(src), "-lz", "-o", str(exe),
            ],
            check=True,
        )
        subprocess.run([str(exe), str(tmp)], check=True)


if __name__ == "__main__":
    main()
