#!/usr/bin/env python3
"""Build a temporary foreground camera check. The test is never part of the system image."""
import argparse
import hashlib
import plistlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
from control_ipa import _png_chunk

IDENTIFIER = "org.hackios.camera.recordtest"
EXECUTABLE = "CameraMovieTest"


def icon(size):
    pixels = bytearray()
    for y in range(size):
        pixels.append(0)
        for x in range(size):
            dx = abs((x + 0.5) / size - 0.5)
            dy = (y + 0.5) / size - 0.53
            r = dx * dx + dy * dy
            body = dx < 0.35 and abs(dy) < 0.23 or dx < 0.15 and -0.3 < dy < 0
            if r < 0.01:
                color = (60, 155, 248)
            elif r < 0.029:
                color = (15, 32, 55)
            elif body:
                color = (245, 246, 248)
            else:
                color = (25, 56, 92)
            pixels.extend(color)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) +
            _png_chunk(b"sRGB", b"\0") + _png_chunk(b"IDAT", zlib.compress(pixels, 9)) + _png_chunk(b"IEND", b""))


def build(stage, dest):
    app = stage / "Payload" / (EXECUTABLE + ".app")
    app.mkdir(parents=True)
    info = {
        "CFBundleName": EXECUTABLE, "CFBundleExecutable": EXECUTABLE,
        "CFBundleIdentifier": IDENTIFIER, "CFBundlePackageType": "APPL",
        "CFBundleDisplayName": "K90 录像验证", "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": "1", "CFBundleShortVersionString": "1.0",
        "MinimumOSVersion": "26.0", "UIDeviceFamily": [1], "UILaunchScreen": {},
        "LSRequiresIPhoneOS": True, "UISupportedInterfaceOrientations": ["UIInterfaceOrientationPortrait"],
        "NSCameraUsageDescription": "仅在点按录制按钮后使用后置相机验证 4 秒无声视频。检查后立即删除。",
        "CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon60x60"]}},
        "UIApplicationSceneManifest": {"UIApplicationSupportsMultipleScenes": False,
            "UISceneConfigurations": {"UIWindowSceneSessionRoleApplication": [
                {"UISceneConfigurationName": "Record", "UISceneDelegateClassName": "MovieScene"}]}}
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(info))
    for scale in (2, 3):
        (app / f"AppIcon60x60@{scale}x.png").write_bytes(icon(60 * scale))
    command = ["xcrun", "--sdk", "iphoneos", "clang", "-arch", "arm64e", "-miphoneos-version-min=26.0",
               "-fobjc-arc", "-O2", "-Wall", "-Wextra", "-Werror", "Record.m", "Report.m"]
    for name in ("Foundation", "UIKit", "AVFoundation", "CoreMedia", "CoreVideo"):
        command.extend(["-framework", name])
    subprocess.run(command + ["-o", str(app / EXECUTABLE)], cwd=HERE, check=True)
    ent = stage / "identity.plist"
    ent.write_bytes(plistlib.dumps({"application-identifier": IDENTIFIER}))
    subprocess.run(["codesign", "--force", "-s", "-", "--entitlements", ent, app], check=True)
    subprocess.run(["codesign", "--verify", "--strict", app], check=True)
    with zipfile.ZipFile(dest, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for file in sorted(app.rglob("*")):
            if file.is_file():
                archive.write(file, file.relative_to(stage))
    with dest.open("rb") as f:
        print(dest, hashlib.file_digest(f, "sha256").hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipa", type=Path, help="new IPA file")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="camera-movie-") as td:
        build(Path(td), args.ipa)
