#!/usr/bin/env python3
"""Host unit tests for same-frame multi-output picture reuse in camera_device_stream.inc."""

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SERVICES_DIR = ROOT / "userland/src/services"
TESTS_DIR = Path(__file__).resolve().parent

HARNESS = r"""
#include <assert.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <IOSurface/IOSurfaceRef.h>
#include "annibale_camera.h"
#include "camera_isp.h"

static _Atomic unsigned g_nv12_calls;
static _Atomic unsigned g_still_calls;
static _Atomic unsigned g_bgra_calls;
static _Atomic bool g_last_nv12_bt709;
static _Atomic bool g_last_nv12_vr;

static void counted_render_nv12_color(const struct isp *isp, const struct annibale_camera_frame *f, const uint8_t *raw,
    uint8_t *y, size_t ys, uint8_t *uv, size_t uvs, uint32_t w, uint32_t h, uint32_t first, uint32_t end,
    bool video_range, bool bt709) {
    (void)isp; (void)f; (void)raw; (void)h;
    atomic_fetch_add(&g_nv12_calls, 1);
    atomic_store(&g_last_nv12_bt709, bt709);
    atomic_store(&g_last_nv12_vr, video_range);
    uint8_t bias = video_range ? 16 : 0;
    for (uint32_t r = first; r < end; r++) {
        for (uint32_t c = 0; c < w; c++) {
            y[(size_t)r * ys + c] = (uint8_t)((bias + r * 3 + c * 5) & 0xff);
        }
    }
    for (uint32_t r = first / 2; r < end / 2; r++) {
        for (uint32_t c = 0; c < w; c++) {
            uv[(size_t)r * uvs + c] = (uint8_t)((0x40 + bias + r * 7 + c * 11) & 0xff);
        }
    }
}

static void counted_render_still_nv12_color(const struct isp *isp, const struct annibale_camera_frame *f, const uint8_t *raw,
    uint8_t *y, size_t ys, uint8_t *uv, size_t uvs, uint32_t w, uint32_t h, uint32_t first, uint32_t end,
    bool video_range, bool bt709) {
    (void)isp; (void)f; (void)raw; (void)video_range; (void)bt709; (void)h;
    atomic_fetch_add(&g_still_calls, 1);
    for (uint32_t r = first; r < end; r++) {
        memset(y + (size_t)r * ys, 0xaa, w);
    }
    for (uint32_t r = first / 2; r < end / 2; r++) {
        memset(uv + (size_t)r * uvs, 0x55, w);
    }
}

static void counted_render_bgra(const struct isp *isp, const struct annibale_camera_frame *f, const uint8_t *raw,
    uint8_t *bgra, size_t stride, uint32_t w, uint32_t h, uint32_t first, uint32_t end) {
    (void)isp; (void)f; (void)raw; (void)h;
    atomic_fetch_add(&g_bgra_calls, 1);
    for (uint32_t r = first; r < end; r++) {
        for (uint32_t c = 0; c < w * 4; c++) {
            bgra[(size_t)r * stride + c] = (uint8_t)((0x20 + r * 13 + c) & 0xff);
        }
    }
}

#define isp_render_nv12_color counted_render_nv12_color
#define isp_render_still_nv12_color counted_render_still_nv12_color
#define isp_render_bgra counted_render_bgra
#include "camera_device.c"
#undef isp_render_nv12_color
#undef isp_render_still_nv12_color
#undef isp_render_bgra

static CVPixelBufferPoolRef make_pool(uint32_t pf, uint32_t w, uint32_t h) {
    CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFNumberRef n_pf = CFNumberCreate(NULL, kCFNumberSInt32Type, &pf);
    CFNumberRef n_w = CFNumberCreate(NULL, kCFNumberSInt32Type, &w);
    CFNumberRef n_h = CFNumberCreate(NULL, kCFNumberSInt32Type, &h);
    CFDictionarySetValue(attrs, kCVPixelBufferPixelFormatTypeKey, n_pf);
    CFDictionarySetValue(attrs, kCVPixelBufferWidthKey, n_w);
    CFDictionarySetValue(attrs, kCVPixelBufferHeightKey, n_h);
    CFRelease(n_pf);
    CFRelease(n_w);
    CFRelease(n_h);
    CVPixelBufferPoolRef pool = NULL;
    assert(CVPixelBufferPoolCreate(NULL, NULL, attrs, &pool) == kCVReturnSuccess && pool != NULL);
    CFRelease(attrs);
    return pool;
}

static CFDictionaryRef make_output_config(CVPixelBufferPoolRef pool) {
    CFMutableDictionaryRef cfg = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(cfg, CFSTR("BufferPool"), pool);
    return cfg;
}

static void assert_nv12_equal(CVPixelBufferRef a, CVPixelBufferRef b, uint32_t w, uint32_t h) {
    assert(CVPixelBufferLockBaseAddress(a, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess);
    assert(CVPixelBufferLockBaseAddress(b, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess);
    const uint8_t *ay = CVPixelBufferGetBaseAddressOfPlane(a, 0);
    const uint8_t *by = CVPixelBufferGetBaseAddressOfPlane(b, 0);
    size_t ays = CVPixelBufferGetBytesPerRowOfPlane(a, 0);
    size_t bys = CVPixelBufferGetBytesPerRowOfPlane(b, 0);
    for (uint32_t r = 0; r < h; r++) {
        assert(memcmp(ay + (size_t)r * ays, by + (size_t)r * bys, w) == 0);
    }
    const uint8_t *au = CVPixelBufferGetBaseAddressOfPlane(a, 1);
    const uint8_t *bu = CVPixelBufferGetBaseAddressOfPlane(b, 1);
    size_t aus = CVPixelBufferGetBytesPerRowOfPlane(a, 1);
    size_t bus = CVPixelBufferGetBytesPerRowOfPlane(b, 1);
    for (uint32_t r = 0; r < h / 2; r++) {
        assert(memcmp(au + (size_t)r * aus, bu + (size_t)r * bus, w) == 0);
    }
    CVPixelBufferUnlockBaseAddress(b, kCVPixelBufferLock_ReadOnly);
    CVPixelBufferUnlockBaseAddress(a, kCVPixelBufferLock_ReadOnly);
}

static void assert_bgra_equal(CVPixelBufferRef a, CVPixelBufferRef b, uint32_t w, uint32_t h) {
    assert(CVPixelBufferLockBaseAddress(a, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess);
    assert(CVPixelBufferLockBaseAddress(b, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess);
    const uint8_t *ab = CVPixelBufferGetBaseAddress(a);
    const uint8_t *bb = CVPixelBufferGetBaseAddress(b);
    size_t as = CVPixelBufferGetBytesPerRow(a);
    size_t bs = CVPixelBufferGetBytesPerRow(b);
    for (uint32_t r = 0; r < h; r++) {
        assert(memcmp(ab + (size_t)r * as, bb + (size_t)r * bs, (size_t)w * 4) == 0);
    }
    CVPixelBufferUnlockBaseAddress(b, kCVPixelBufferLock_ReadOnly);
    CVPixelBufferUnlockBaseAddress(a, kCVPixelBufferLock_ReadOnly);
}

int main(void) {
    struct camera cam = { .sensor = 1 };
    struct stream s = { 0 };
    s.camera = &cam;
    s.torch = -1;
    struct isp isp;
    isp_init(&isp);
    struct annibale_camera_frame frame = { .width = 128, .height = 96, .time = 1000 };
    uint8_t raw[64] = { 0 };

    /* 0. Verify IntermediateTap is a first-class registered YCbCr output in camera_device.c */
    assert(OUTPUTS == 7);
    assert(PICTURE_OUTPUTS == 5);
    assert(output_index(CFSTR("PrimaryScaler")) == 0);
    assert(output_index(CFSTR("SecondaryScaler")) == 1);
    assert(output_index(CFSTR("IntermediateTap")) == 2);
    assert(output_index(CFSTR("StillImage")) == 3);
    assert(output_index(CFSTR("StillImageQuadra")) == 4);
    assert(output_index(CFSTR("StillImageRaw")) == 5);
    assert(output_index(CFSTR("Depth")) == 6);
    assert(output_index(CFSTR("UnknownTap")) == -1);

    /* 1. Three moving outputs with identical (PF_420V, 128x96): only 1 demosaic pass runs */
    CVPixelBufferPoolRef p0 = make_pool(PF_420V, 128, 96);
    CVPixelBufferPoolRef p1 = make_pool(PF_420V, 128, 96);
    CVPixelBufferPoolRef p2 = make_pool(PF_420V, 128, 96);
    CVPixelBufferPoolRef p_full = make_pool(PF_420F, 128, 96);
    CVPixelBufferPoolRef p_small = make_pool(PF_420V, 64, 48);
    CVPixelBufferPoolRef p_bgra0 = make_pool(PF_BGRA, 64, 48);
    CVPixelBufferPoolRef p_bgra1 = make_pool(PF_BGRA, 64, 48);
    CVPixelBufferPoolRef p_still = make_pool(PF_420V, 128, 96);

    CVPixelBufferRef got[8] = { 0 };
    CVPixelBufferRef *got_ptr = got;
    struct output outs[8] = {
        { .name = "PrimaryScaler", .config = make_output_config(p0) },
        { .name = "SecondaryScaler", .config = make_output_config(p1) },
        { .name = "IntermediateTap", .config = make_output_config(p2) },
        { .name = "SecondaryScaler", .config = make_output_config(p_full) },
        { .name = "SecondaryScaler", .config = make_output_config(p_small) },
        { .name = "PrimaryScaler", .config = make_output_config(p_bgra0) },
        { .name = "SecondaryScaler", .config = make_output_config(p_bgra1) },
        { .name = "StillImage", .config = make_output_config(p_still) },
    };
    for (int i = 0; i < 8; i++) {
        int idx = i;
        pixel_buffer_handler h = ^(CVPixelBufferRef pb, CMTime pts) {
            (void)pts;
            got_ptr[idx] = CVPixelBufferRetain(pb);
        };
        outs[i].handler = Block_copy(h);
    }

    struct frame_picture rendered[OUTPUTS];
    unsigned rendered_count = 0;

    /* Same-frame identical 420v 128x96 across 3 outputs -> 24 slices (1 render), not 72 */
    atomic_store(&g_nv12_calls, 0);
    deliver(&s, &outs[0], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    unsigned single_render_slices = atomic_load(&g_nv12_calls);
    assert(single_render_slices == 24 && rendered_count == 1);

    deliver(&s, &outs[1], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    deliver(&s, &outs[2], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    assert(atomic_load(&g_nv12_calls) == single_render_slices);
    assert(rendered_count == 1);
    assert_nv12_equal(got[0], got[1], 128, 96);
    assert_nv12_equal(got[0], got[2], 128, 96);

    /* Different pixel format (420f vs 420v) must NOT alias cached 420v buffer */
    deliver(&s, &outs[3], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    assert(atomic_load(&g_nv12_calls) == 2 * single_render_slices && rendered_count == 2);
    CVPixelBufferLockBaseAddress(got[0], kCVPixelBufferLock_ReadOnly);
    CVPixelBufferLockBaseAddress(got[3], kCVPixelBufferLock_ReadOnly);
    assert(((const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(got[0], 0))[0] == 16);
    assert(((const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(got[3], 0))[0] == 0);
    CVPixelBufferUnlockBaseAddress(got[3], kCVPixelBufferLock_ReadOnly);
    CVPixelBufferUnlockBaseAddress(got[0], kCVPixelBufferLock_ReadOnly);

    /* Different size (64x48 420v) renders independently */
    deliver(&s, &outs[4], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    assert(atomic_load(&g_nv12_calls) == 3 * single_render_slices && rendered_count == 3);

    /* BGRA 64x48 renders once and reuses cleanly for the second BGRA 64x48 output */
    atomic_store(&g_bgra_calls, 0);
    deliver(&s, &outs[5], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    unsigned single_bgra_slices = atomic_load(&g_bgra_calls);
    assert(single_bgra_slices == 24 && rendered_count == 4);
    deliver(&s, &outs[6], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    assert(atomic_load(&g_bgra_calls) == single_bgra_slices && rendered_count == 4);
    assert_bgra_equal(got[5], got[6], 64, 48);

    /* StillImage never reuses moving-picture cache and never overwrites it */
    atomic_store(&g_still_calls, 0);
    deliver(&s, &outs[7], &isp, &frame, raw, NULL, NULL, rendered, &rendered_count);
    assert(atomic_load(&g_still_calls) > 0 && rendered_count == 4);
    CVPixelBufferLockBaseAddress(got[7], kCVPixelBufferLock_ReadOnly);
    assert(((const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(got[7], 0))[0] == 0xaa);
    CVPixelBufferUnlockBaseAddress(got[7], kCVPixelBufferLock_ReadOnly);

    /* SD 128x96 420v must use BT.601 matrix; HD 1920x1080 420v must use BT.709 matrix and bt709 ISP render;
     * HD 1920x1080 420f must stay BT.601 (matching 23G90 BWVideoCompressorNode & BWVideoFormat). */
    CFTypeRef sd_mat = CVBufferCopyAttachment(got[0], kCVImageBufferYCbCrMatrixKey, NULL);
    assert(sd_mat != NULL && CFEqual(sd_mat, kCVImageBufferYCbCrMatrix_ITU_R_601_4));
    CFRelease(sd_mat);

    CVPixelBufferPoolRef p_hd_v = make_pool(PF_420V, 1920, 1080);
    CVPixelBufferPoolRef p_hd_f = make_pool(PF_420F, 1920, 1080);
    CVPixelBufferRef got_hd_v = NULL, got_hd_f = NULL;
    CVPixelBufferRef *got_hd_v_p = &got_hd_v, *got_hd_f_p = &got_hd_f;
    struct output out_hd_v = { .name = "PrimaryScaler", .config = make_output_config(p_hd_v) };
    struct output out_hd_f = { .name = "SecondaryScaler", .config = make_output_config(p_hd_f) };
    out_hd_v.handler = Block_copy(^(CVPixelBufferRef pb, CMTime pts) { (void)pts; *got_hd_v_p = CVPixelBufferRetain(pb); });
    out_hd_f.handler = Block_copy(^(CVPixelBufferRef pb, CMTime pts) { (void)pts; *got_hd_f_p = CVPixelBufferRetain(pb); });
    struct frame_picture hd_rendered[OUTPUTS];
    unsigned hd_count = 0;

    deliver(&s, &out_hd_v, &isp, &frame, raw, NULL, NULL, hd_rendered, &hd_count);
    assert(atomic_load(&g_last_nv12_vr) && atomic_load(&g_last_nv12_bt709));
    assert(out_hd_v.last_w == 1920 && out_hd_v.last_h == 1080 && out_hd_v.last_pf == PF_420V);
    CFTypeRef hd_v_mat = CVBufferCopyAttachment(got_hd_v, kCVImageBufferYCbCrMatrixKey, NULL);
    CFTypeRef hd_v_pri = CVBufferCopyAttachment(got_hd_v, kCVImageBufferColorPrimariesKey, NULL);
    CFTypeRef hd_v_trc = CVBufferCopyAttachment(got_hd_v, kCVImageBufferTransferFunctionKey, NULL);
    assert(hd_v_mat != NULL && CFEqual(hd_v_mat, kCVImageBufferYCbCrMatrix_ITU_R_709_2));
    assert(hd_v_pri != NULL && CFEqual(hd_v_pri, kCVImageBufferColorPrimaries_ITU_R_709_2));
    assert(hd_v_trc != NULL && CFEqual(hd_v_trc, kCVImageBufferTransferFunction_ITU_R_709_2));
    CFRelease(hd_v_mat); CFRelease(hd_v_pri); CFRelease(hd_v_trc);

    deliver(&s, &out_hd_f, &isp, &frame, raw, NULL, NULL, hd_rendered, &hd_count);
    assert(!atomic_load(&g_last_nv12_vr) && !atomic_load(&g_last_nv12_bt709));
    CFTypeRef hd_f_mat = CVBufferCopyAttachment(got_hd_f, kCVImageBufferYCbCrMatrixKey, NULL);
    assert(hd_f_mat != NULL && CFEqual(hd_f_mat, kCVImageBufferYCbCrMatrix_ITU_R_601_4));
    CFRelease(hd_f_mat);

    /* Per-output config geometry extraction falls back cleanly to BufferPool attributes. */
    uint32_t g_pf = 0, g_w = 0, g_h = 0;
    output_config_geometry(out_hd_v.config, &g_pf, &g_w, &g_h);
    assert(g_pf == PF_420V && g_w == 1920 && g_h == 1080);
    CFDictionaryRef att_p3_709 = colour_attachments_for(1, g_pf, g_w, g_h);
    assert(CFEqual(CFDictionaryGetValue(att_p3_709, kCVImageBufferColorPrimariesKey), kCVImageBufferColorPrimaries_P3_D65));
    assert(CFEqual(CFDictionaryGetValue(att_p3_709, kCVImageBufferYCbCrMatrixKey), kCVImageBufferYCbCrMatrix_ITU_R_709_2));
    CFDictionaryRef att_p3_601 = colour_attachments_for(1, PF_420F, 1920, 1080);
    assert(CFEqual(CFDictionaryGetValue(att_p3_601, kCVImageBufferColorPrimariesKey), kCVImageBufferColorPrimaries_P3_D65));
    assert(CFEqual(CFDictionaryGetValue(att_p3_601, kCVImageBufferYCbCrMatrixKey), kCVImageBufferYCbCrMatrix_ITU_R_601_4));

    for (unsigned k = 0; k < hd_count; k++) {
        CVPixelBufferRelease(hd_rendered[k].pb);
    }
    let_go(&out_hd_v); let_go(&out_hd_f);
    Block_release(out_hd_v.handler); Block_release(out_hd_f.handler);
    CFRelease(out_hd_v.config); CFRelease(out_hd_f.config);
    CVPixelBufferRelease(got_hd_v); CVPixelBufferRelease(got_hd_f);
    CFRelease(p_hd_v); CFRelease(p_hd_f);

    for (unsigned k = 0; k < rendered_count; k++) {
        CVPixelBufferRelease(rendered[k].pb);
    }
    for (int i = 0; i < 8; i++) {
        let_go(&outs[i]);
        Block_release(outs[i].handler);
        CFRelease(outs[i].config);
        CVPixelBufferRelease(got[i]);
    }
    CFRelease(p0); CFRelease(p1); CFRelease(p2); CFRelease(p_full);
    CFRelease(p_small); CFRelease(p_bgra0); CFRelease(p_bgra1); CFRelease(p_still);
    isp_destroy(&isp);
    return 0;
}
"""


class CameraMultiOutputReuseTest(unittest.TestCase):
    def test_same_frame_multi_output_reuse(self):
        with tempfile.TemporaryDirectory(prefix="cam-multi-out-") as tmp:
            c_path = Path(tmp) / "harness.c"
            exe = Path(tmp) / "harness"
            c_path.write_text(HARNESS, encoding="utf-8")
            subprocess.run(
                [
                    "clang",
                    "-O1",
                    "-g",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fblocks",
                    "-fsanitize=address,undefined",
                    f"-I{SERVICES_DIR}",
                    f"-I{TESTS_DIR}",
                    str(c_path),
                    str(SERVICES_DIR / "camera_isp.c"),
                    "-framework", "CoreFoundation",
                    "-framework", "CoreMedia",
                    "-framework", "CoreVideo",
                    "-framework", "IOSurface",
                    "-o", str(exe),
                ],
                check=True,
            )
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
