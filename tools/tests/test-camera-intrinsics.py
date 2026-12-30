#!/usr/bin/env python3
"""Host ASan+UBSan test for ARKit/Measure CameraIntrinsicMatrix geometry and property contracts."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SVC_DIR = ROOT / "userland/src/services"


def extract_intrinsics_fn(src: str) -> str:
    m = re.search(r"static CFDataRef\ncamera_intrinsic_matrix_data\(.*?\n\}", src, re.S)
    assert m is not None, "camera_intrinsic_matrix_data not found in camera_formats_ios26.inc"
    return m.group(0)


def main() -> int:
    fmt_src = (SVC_DIR / "camera_formats_ios26.inc").read_text(encoding="utf-8")
    prop_src = (SVC_DIR / "camera_device_properties.inc").read_text(encoding="utf-8")
    dev_src = (SVC_DIR / "camera_device.c").read_text(encoding="utf-8")
    stream_src = (SVC_DIR / "camera_device_stream.inc").read_text(encoding="utf-8")

    assert fmt_src.count("CameraIntrinsicMatrixDeliverySupported") >= 3
    assert "CameraIntrinsicMatrixDeliveryEnabled" in prop_src
    assert "MultipleOutputSupportEnabled" in dev_src
    assert "CameraIntrinsicMatrixDeliveryEnabled" in dev_src
    assert 'CFSTR("CameraIntrinsicMatrix")' in stream_src

    fn = extract_intrinsics_fn(fmt_src)
    harness = r"""
#include <assert.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t UInt8;
typedef long CFIndex;
typedef struct { float vals[12]; size_t len; } *CFDataRef;

static CFDataRef CFDataCreate(void *alloc, const UInt8 *bytes, CFIndex len) {
    (void)alloc;
    assert(len == 48);
    CFDataRef d = (CFDataRef)calloc(1, sizeof(*d));
    assert(d != NULL);
    memcpy(d->vals, bytes, (size_t)len);
    d->len = (size_t)len;
    return d;
}
""" + fn + r"""
int main(void) {
    assert(camera_intrinsic_matrix_data(0, 1080, 69.4) == NULL);
    assert(camera_intrinsic_matrix_data(1920, 0, 69.4) == NULL);

    /* 1920x1080 @ 69.4 deg HFOV -> fx=fy=960/tan(34.7 deg) ~= 1386.67, cx=960, cy=540 */
    CFDataRef d = camera_intrinsic_matrix_data(1920, 1080, 69.4);
    assert(d != NULL && d->len == 48);
    assert(fabsf(d->vals[0] - 1386.67f) < 1.0f);
    assert(d->vals[1] == 0.0f && d->vals[2] == 0.0f && d->vals[3] == 0.0f);
    assert(d->vals[4] == 0.0f && fabsf(d->vals[5] - d->vals[0]) < 1e-4f);
    assert(d->vals[6] == 0.0f && d->vals[7] == 0.0f);
    assert(d->vals[8] == 960.0f && d->vals[9] == 540.0f && d->vals[10] == 1.0f && d->vals[11] == 0.0f);
    free(d);

    /* Invalid FOV falls back cleanly to 69.4 deg */
    CFDataRef fb = camera_intrinsic_matrix_data(1280, 720, 0.0);
    assert(fb != NULL && fb->vals[0] > 800.0f && fb->vals[8] == 640.0f && fb->vals[9] == 360.0f);
    free(fb);

    puts("test-camera-intrinsics: PASS (ASan+UBSan)");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="camera-intrinsics-") as td:
        c = Path(td) / "test.c"
        exe = Path(td) / "test"
        c.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(c), "-lm", "-o", str(exe)],
            check=True,
        )
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        subprocess.run([str(exe)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
