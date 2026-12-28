#!/usr/bin/env python3
"""Real iPhoneOS arm64e compile, Info.plist section, and entitlements check for exthidtool."""
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

USERLAND_ROOT = Path(__file__).resolve().parents[2]
KERNEL_SYS = USERLAND_ROOT.parent / "hackios-xnu-kernel/xnu/files/bsd/sys"
SRC = USERLAND_ROOT / "userland/src/apps/exthidtool.c"
INFO_PLIST = USERLAND_ROOT / "userland/src/apps/exthidtool.plist"
ENTITLEMENTS = USERLAND_ROOT / "userland/src/apps/exthidtool.entitlements"
EXPECTED_BID = "com.annibale.exthidtool"


def verify_plists() -> None:
    info = plistlib.loads(INFO_PLIST.read_bytes())
    if info.get("CFBundleIdentifier") != EXPECTED_BID:
        raise AssertionError(f"unexpected CFBundleIdentifier: {info.get('CFBundleIdentifier')!r}")
    if info.get("_GCBypassUIKit") is not True:
        raise AssertionError(f"expected _GCBypassUIKit=True, got {info.get('_GCBypassUIKit')!r}")
    ent = plistlib.loads(ENTITLEMENTS.read_bytes())
    if ent.get("application-identifier") != EXPECTED_BID:
        raise AssertionError(f"unexpected application-identifier: {ent.get('application-identifier')!r}")
    if ent.get("platform-application") is not True:
        raise AssertionError(f"expected platform-application=True, got {ent.get('platform-application')!r}")


def main() -> int:
    verify_plists()
    if sys.platform != "darwin":
        print("NOTE: non-darwin host; plist checks passed, skipping iPhoneOS arm64e link test")
        return 0
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "exthidtool"
        cmd = [
            "/usr/bin/xcrun", "-sdk", "iphoneos", "clang",
            "-arch", "arm64e", "-miphoneos-version-min=26.0",
            "-O1", "-Wall", "-Wextra", "-Werror", "-Wshadow",
            "-I", str(KERNEL_SYS),
            "-I", str(USERLAND_ROOT / "userland/src/apps"),
            "-framework", "CoreFoundation",
            f"-Wl,-sectcreate,__TEXT,__info_plist,{INFO_PLIST}",
            str(SRC), "-o", str(out),
        ]
        subprocess.run(cmd, check=True)
        info = subprocess.run(["file", str(out)], check=True, capture_output=True, text=True)
        if "arm64e" not in info.stdout:
            print(f"FAIL: unexpected binary arch: {info.stdout}", file=sys.stderr)
            return 1
        sect = subprocess.run(
            ["/usr/bin/otool", "-s", "__TEXT", "__info_plist", str(out)],
            check=True,
            capture_output=True,
            text=True,
        )
        if "Contents of (__TEXT,__info_plist) section" not in sect.stdout:
            print("FAIL: missing __TEXT,__info_plist section in linked exthidtool", file=sys.stderr)
            return 1
        subprocess.run(
            ["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", str(ENTITLEMENTS), str(out)],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(out)], check=True)
        signed_ent = subprocess.run(
            ["/usr/bin/codesign", "-d", "--entitlements", ":-", str(out)],
            check=True,
            capture_output=True,
        )
        parsed_ent = plistlib.loads(signed_ent.stdout)
        if parsed_ent.get("application-identifier") != EXPECTED_BID:
            print(f"FAIL: signed entitlements missing {EXPECTED_BID}", file=sys.stderr)
            return 1
    print("PASS: exthidtool iPhoneOS arm64e compile, __TEXT,__info_plist, and entitlements (0 warnings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
