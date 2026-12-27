#!/usr/bin/env python3
"""Build the standalone foreground test for inline video and scrolling comments.

Run with a new IPA path. Launch org.hackios.display.inlinetest in portrait.
The local movie starts in the top half. Tap (25%, 43%) to scroll for 35 seconds,
or (75%, 43%) to toggle full-screen playback. Positions use the whole window.
"""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parents[2]))
from control_ipa import _png_chunk

APP = "InlineMovieTest"
IDENTIFIER = "org.hackios.display.inlinetest"
SECONDS = 50


def icon(side):
    pixels = bytearray()
    for y in range(side):
        pixels.append(0)
        for x in range(side):
            u, v = x / side, y / side
            if 0.35 <= u <= 0.73 and abs(v - 0.4) <= (0.73 - u) * 0.59:
                color = (26, 223, 201)
            elif 0.22 <= u <= 0.78 and 0.73 <= v <= 0.81:
                color = (252, 77, 121)
            else:
                color = (16, 32, 52)
            pixels.extend(color)
    return (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)) +
            _png_chunk(b"sRGB", b"\0") + _png_chunk(b"IDAT", zlib.compress(pixels, 9)) + _png_chunk(b"IEND", b""))


def movie(path):
    # Keep the moving rectangle inside the centre crop of the half-height layer.
    graph = ("[0:v]lutyuv=y='min(val,170)'[base];"
             "[1:v]drawbox=x=10:y=10:w=140:h=80:color=0x0b2237:t=10[box];"
             "[base][box]overlay=x='460+408*sin(2*PI*t/5)':y='910+270*cos(2*PI*t/5)':shortest=1")
    subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-xerror", "-f", "lavfi", "-i",
                    f"testsrc2=s=1080x1920:r=30:d={SECONDS}", "-f", "lavfi", "-i",
                    f"color=c=0x18deb9:s=160x100:r=30:d={SECONDS}", "-filter_complex", graph,
                    "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "high", "-level:v", "4.0",
                    # Parallel x264 frame decisions with VBV changed the movie between identical builds.
                    "-threads", "1", "-preset", "veryfast", "-crf", "21", "-maxrate", "6M", "-bufsize", "12M",
                    "-g", "30", "-bf", "0", "-sc_threshold", "0", "-movflags", "+faststart", path], check=True)
    streams = json.loads(subprocess.check_output([
        "ffprobe", "-v", "error", "-count_frames", "-show_entries",
        "stream=codec_name,width,height,avg_frame_rate,nb_read_frames,pix_fmt", "-of", "json", path]))["streams"]
    if streams != [dict(codec_name="h264", width=1080, height=1920, avg_frame_rate="30/1",
                        nb_read_frames=str(SECONDS * 30), pix_fmt="yuv420p")]:
        raise ValueError(f"unexpected movie: {streams}")


def build(stage, dest):
    app = stage / "Payload" / (APP + ".app")
    app.mkdir(parents=True)
    info = {
        "CFBundleName": APP, "CFBundleExecutable": APP, "CFBundleIdentifier": IDENTIFIER,
        "CFBundlePackageType": "APPL", "CFBundleDisplayName": "K90 半屏验证",
        "CFBundleSupportedPlatforms": ["iPhoneOS"], "MinimumOSVersion": "26.0", "UIDeviceFamily": [1],
        "CFBundleVersion": "1", "CFBundleShortVersionString": "1.0", "LSRequiresIPhoneOS": True,
        "UILaunchScreen": {}, "UIUserInterfaceStyle": "Dark",
        "UISupportedInterfaceOrientations": ["UIInterfaceOrientationPortrait"],
        "CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon60x60"]}},
        "UIApplicationSceneManifest": {"UIApplicationSupportsMultipleScenes": False,
            "UISceneConfigurations": {"UIWindowSceneSessionRoleApplication": [
                {"UISceneConfigurationName": "Inline", "UISceneDelegateClassName": "InlineScene"}]}}
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(info))
    for scale in (2, 3):
        (app / f"AppIcon60x60@{scale}x.png").write_bytes(icon(60 * scale))
    command = ["xcrun", "--sdk", "iphoneos", "clang", "-arch", "arm64e", "-miphoneos-version-min=26.0",
               "-fobjc-arc", "-O2", "-Wall", "-Wextra", "-Werror", "Inline.m"]
    for framework in ("Foundation", "UIKit", "AVFoundation", "QuartzCore", "CoreGraphics"):
        command.extend(["-framework", framework])
    subprocess.run(command + ["-o", app / APP], cwd=HERE, check=True)
    movie(app / "Pattern.mp4")
    identity = {"application-identifier": IDENTIFIER}
    ent = stage / "identity.plist"
    ent.write_bytes(plistlib.dumps(identity))
    subprocess.run(["codesign", "--force", "-s", "-", "--entitlements", ent, app], check=True)
    subprocess.run(["codesign", "--verify", "--strict", app], check=True)
    signed = subprocess.check_output(["codesign", "-d", "--entitlements", "-", "--xml", app])
    if plistlib.loads(signed) != identity:
        raise ValueError("unexpected entitlements")
    with zipfile.ZipFile(dest, "x") as archive:
        for file in sorted(app.rglob("*")):
            if file.is_file():
                entry = zipfile.ZipInfo(file.relative_to(stage).as_posix())
                entry.external_attr = (0o100755 if file == app / APP else 0o100644) << 16
                entry.compress_type = zipfile.ZIP_STORED if file.suffix == ".mp4" else zipfile.ZIP_DEFLATED
                with file.open("rb") as source, archive.open(entry, "w") as output:
                    shutil.copyfileobj(source, output)
    with dest.open("rb") as stream:
        print(dest, hashlib.file_digest(stream, "sha256").hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipa", type=Path, help="new IPA path")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="inline-movie-") as work:
        build(Path(work), args.ipa)
