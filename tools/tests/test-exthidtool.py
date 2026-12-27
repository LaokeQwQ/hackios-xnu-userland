#!/usr/bin/env python3
"""Real iPhoneOS arm64e compile & link verification for exthidtool.c."""
from pathlib import Path
import subprocess
import sys
import tempfile

USERLAND_ROOT = Path(__file__).resolve().parents[2]
KERNEL_SYS = USERLAND_ROOT.parent / "hackios-xnu-kernel/xnu/files/bsd/sys"
SRC = USERLAND_ROOT / "userland/src/apps/exthidtool.c"


def main() -> int:
    if sys.platform != "darwin":
        print("NOTE: non-darwin host; skipping iPhoneOS arm64e link test")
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
            str(SRC), "-o", str(out),
        ]
        subprocess.run(cmd, check=True)
        info = subprocess.run(["file", str(out)], check=True, capture_output=True, text=True)
        if "arm64e" not in info.stdout:
            print(f"FAIL: unexpected binary arch: {info.stdout}", file=sys.stderr)
            return 1
    print("PASS: exthidtool iPhoneOS arm64e compile & link (0 warnings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
