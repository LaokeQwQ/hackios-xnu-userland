#!/usr/bin/env python3
"""Host ASan+UBSan unit test for camera AWB D50 seeding, neutral gate, and Frame-1 convergence.

Compiles the real AWB/metering/tuning functions from camera_isp.c + camera_isp_tuning.inc
(independent of ARM NEON renderers) and verifies:
  1. isp_load_tuning() seeds isp.wb from the D50 reference (ref[3]) and initializes CCM/LSC.
  2. isp_measure()'s (0.75, 1.33) neutral gate accepts pre-balanced neutral gray cells under D50
     (instead of rejecting them when wb was left at untuned unity {1, 1, 1}).
  3. Frame-1 / sensor-switch AWB converges immediately (alpha = 1.0) on warm/cool scenes without
     greenish lag, and dark Frame-1 safely restores the D50 seed.
  4. Steady-state Frame-2+ AWB uses smooth 0.9 / 0.1 EMA.
  5. Untuned Frame-1 (tuning == NULL, wb == {1, 1, 1}) snaps immediately instead of crawling.
  6. camera_device_worker.inc runs load_tuning() before isp_measure() and isp_awb().
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ROOT / "userland/src/services"
ISP_C = SERVICES / "camera_isp.c"
WORKER_INC = SERVICES / "camera_device_worker.inc"


def extract_non_neon_isp(src: str) -> str:
    # Extract everything from isp_init() through isp_set_ccm() (before NEON renderers)
    # plus lsc_at() helper and camera_isp_tuning.inc.
    start = src.index("#define WHITE")
    end = src.index("/* the part of the sensor's cells")
    core = src[start:end]
    m_ccm = re.search(r"(void\s+isp_set_ccm\b[^{;]*\{.*?^}\s*)", src, re.S | re.M)
    m_lsc = re.search(r"(static inline void\s+lsc_at\b[^{;]*\{.*?^}\s*)", src, re.S | re.M)
    if not m_ccm or not m_lsc:
        raise RuntimeError("Could not extract isp_set_ccm / lsc_at from camera_isp.c")
    return core + "\n" + m_ccm.group(1) + "\n" + m_lsc.group(1) + '\n#include "camera_isp_tuning.inc"\n'


HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <fcntl.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "camera_isp.h"

__ISP_BODY__

static void pack_raw10_uniform(uint8_t *raw, uint32_t w, uint32_t h, uint32_t stride,
    uint32_t black, uint32_t r_val, uint32_t g_val, uint32_t b_val) {
    /* RGGB (bayer = 0): even rows R,G,R,G; odd rows G,B,G,B */
    uint32_t vals[2][4] = {
        { r_val + black, g_val + black, r_val + black, g_val + black },
        { g_val + black, b_val + black, g_val + black, b_val + black },
    };
    for (uint32_t y = 0; y < h; y++) {
        uint8_t *row = raw + (size_t)y * stride;
        const uint32_t *v = vals[y & 1];
        for (uint32_t x = 0; x < w; x += 4) {
            uint8_t *g = row + (x / 4) * 5;
            g[0] = (uint8_t)(v[0] >> 2);
            g[1] = (uint8_t)(v[1] >> 2);
            g[2] = (uint8_t)(v[2] >> 2);
            g[3] = (uint8_t)(v[3] >> 2);
            g[4] = (uint8_t)((v[0] & 3) | ((v[1] & 3) << 2) | ((v[2] & 3) << 4) | ((v[3] & 3) << 6));
        }
    }
}

static void write_test_tuning(const char *path, float d50_rg, float d50_bg) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    assert(fd >= 0);
    const float ccm[9] = { 1.4f, -0.3f, -0.1f, -0.2f, 1.3f, -0.1f, -0.1f, -0.4f, 1.5f };
    float lsc[4 * LSC_W * LSC_H];
    for (size_t i = 0; i < sizeof(lsc) / sizeof(lsc[0]); i++) lsc[i] = 1.0f;
    /* 10-point reference line matching tools/camtuning.py (index 3 = D50 5000K) */
    const float refs[10][3] = {
        { d50_rg * 0.72f, d50_bg * 1.36f, 10000.0f },
        { d50_rg * 0.80f, d50_bg * 1.24f,  7500.0f },
        { d50_rg * 0.88f, d50_bg * 1.13f,  6500.0f },
        { d50_rg,         d50_bg,          5000.0f },
        { d50_rg * 1.10f, d50_bg * 0.89f,  4150.0f },
        { d50_rg * 1.15f, d50_bg * 0.85f,  4000.0f },
        { d50_rg * 1.20f, d50_bg * 0.81f,  3800.0f },
        { d50_rg * 1.35f, d50_bg * 0.68f,  2850.0f },
        { d50_rg * 1.50f, d50_bg * 0.56f,  2300.0f },
        { d50_rg * 1.65f, d50_bg * 0.46f,  1900.0f },
    };
    const uint32_t one = 1, nrefs = 10;
    const float lux[2] = { 0.0f, 1000.0f }, cct[2] = { 1500.0f, 12000.0f };
    assert(write(fd, "RWCISP02", 8) == 8);
    assert(write(fd, &one, 4) == 4 && write(fd, lux, 8) == 8 && write(fd, &one, 4) == 4);
    assert(write(fd, cct, 8) == 8 && write(fd, ccm, sizeof(ccm)) == sizeof(ccm));
    assert(write(fd, &one, 4) == 4 && write(fd, lux, 8) == 8 && write(fd, &one, 4) == 4);
    assert(write(fd, cct, 8) == 8 && write(fd, lsc, sizeof(lsc)) == sizeof(lsc));
    assert(write(fd, &nrefs, 4) == 4 && write(fd, refs, sizeof(refs)) == sizeof(refs));
    close(fd);
}

static void run_first_frame_awb(struct isp *isp, const struct annibale_camera_frame *f,
    const uint8_t *raw, struct isp_stats *st) {
    isp_measure(isp, f, raw, st);
    float seed_r = isp->wb[0], seed_b = isp->wb[2];
    isp->wb[0] = 0.0f;
    isp->wb[2] = 0.0f;
    isp_awb(isp, st);
    if (isp->wb[0] <= 0.0f || isp->wb[2] <= 0.0f) {
        isp->wb[0] = seed_r;
        isp->wb[2] = seed_b;
    }
}

int main(void) {
    const uint32_t W = 64, H = 64, STRIDE = (W / 4) * 5;
    uint8_t *raw = calloc(1, STRIDE * H);
    assert(raw != NULL);
    struct annibale_camera_frame f = { .width = W, .height = H, .stride = STRIDE, .bayer = 0, .black = 64 };
    char path1[] = "/tmp/awb-test-s1-XXXXXX";
    char path2[] = "/tmp/awb-test-s2-XXXXXX";
    int fd1 = mkstemp(path1), fd2 = mkstemp(path2);
    assert(fd1 >= 0 && fd2 >= 0);
    close(fd1); close(fd2);
    write_test_tuning(path1, 0.48f, 0.54f);
    write_test_tuning(path2, 0.56f, 0.62f);

    /* 1. D50 seeding + neutral gate acceptance */
    struct isp isp;
    struct isp_stats st;
    isp_init(&isp);
    /* Typical Bayer gray under D50: G=400, R=192 (0.48*G), B=216 (0.54*G) */
    pack_raw10_uniform(raw, W, H, STRIDE, f.black, 192, 400, 216);
    /* Before tuning (legacy wb={1,1,1}), neutral gate rejects all neutral gray cells */
    isp_measure(&isp, &f, raw, &st);
    assert(st.grey_cells > 0 && st.neutral_cells == 0);

    /* After isp_load_tuning(): wb seeded from D50 ref[3] and LSC/CCM active; neutral gate accepts 100% */
    assert(isp_load_tuning(&isp, path1));
    assert(fabsf(isp.wb[0] - (1.0f / 0.48f)) < 1e-4f);
    assert(isp.wb[1] == 1.0f);
    assert(fabsf(isp.wb[2] - (1.0f / 0.54f)) < 1e-4f);
    assert(isp.lsc.on);
    isp_measure(&isp, &f, raw, &st);
    assert(st.neutral_cells == st.grey_cells && st.neutral_cells > 0);

    /* 2. Frame-1 immediate convergence (alpha=1.0) on warm 2850K scene (R/G=0.648, B/G=0.3672) */
    pack_raw10_uniform(raw, W, H, STRIDE, f.black, 259, 400, 147);
    run_first_frame_awb(&isp, &f, raw, &st);
    float target_r_warm = 1.0f / (0.48f * 1.35f);
    float target_b_warm = 1.0f / (0.54f * 0.68f);
    assert(fabsf(isp.wb[0] - target_r_warm) < 0.03f);
    assert(fabsf(isp.wb[2] - target_b_warm) < 0.05f);

    /* 3. Steady-state Frame-2+ uses smooth 0.9/0.1 EMA toward D50 (does NOT jump) */
    float prev_r = isp.wb[0], prev_b = isp.wb[2];
    pack_raw10_uniform(raw, W, H, STRIDE, f.black, 192, 400, 216);
    isp_measure(&isp, &f, raw, &st);
    isp_awb(&isp, &st);
    assert(fabsf(isp.wb[0] - (prev_r * 0.9f + (1.0f / 0.48f) * 0.1f)) < 0.02f);
    assert(fabsf(isp.wb[2] - (prev_b * 0.9f + (1.0f / 0.54f) * 0.1f)) < 0.02f);

    /* 4. Sensor switch re-seeds D50 and converges on Frame 1 of sensor 2; dark frame keeps seed */
    assert(isp_load_tuning(&isp, path2));
    assert(fabsf(isp.wb[0] - (1.0f / 0.56f)) < 1e-4f);
    assert(fabsf(isp.wb[2] - (1.0f / 0.62f)) < 1e-4f);
    pack_raw10_uniform(raw, W, H, STRIDE, f.black, 0, 0, 0);
    run_first_frame_awb(&isp, &f, raw, &st);
    assert(fabsf(isp.wb[0] - (1.0f / 0.56f)) < 1e-4f);
    assert(fabsf(isp.wb[2] - (1.0f / 0.62f)) < 1e-4f);

    /* 5. Untuned Frame-1 (tuning == NULL, wb == {1,1,1}) snaps immediately */
    isp_destroy(&isp);
    isp_init(&isp);
    pack_raw10_uniform(raw, W, H, STRIDE, f.black, 200, 400, 250);
    isp_measure(&isp, &f, raw, &st);
    isp_awb(&isp, &st);
    assert(fabsf(isp.wb[0] - 2.0f) < 1e-3f);
    assert(fabsf(isp.wb[2] - 1.6f) < 1e-3f);

    unlink(path1);
    unlink(path2);
    free(raw);
    puts("Camera ISP AWB D50 seeding, neutral gate & Frame-1 convergence tests: PASS (5/5)");
    return 0;
}
'''


def main() -> int:
    worker = WORKER_INC.read_text(encoding="utf-8")
    idx_load = worker.find("load_tuning(&isp, f->sensor);")
    idx_meas = worker.find("isp_measure(&isp, f, raw, &st);")
    idx_awb = worker.find("isp_awb(&isp, &st);")
    if not (0 <= idx_load < idx_meas < idx_awb):
        raise RuntimeError(
            f"camera_device_worker.inc ordering broken: load={idx_load}, measure={idx_meas}, awb={idx_awb}"
        )

    isp_body = extract_non_neon_isp(ISP_C.read_text(encoding="utf-8"))
    code = HARNESS.replace("__ISP_BODY__", isp_body)
    with tempfile.TemporaryDirectory(prefix="camera-awb-test-") as td:
        src = Path(td) / "test_awb.c"
        exe = Path(td) / "test_awb"
        if sys.platform != "darwin":
            inc_sys = Path(td) / "sys"
            inc_sys.mkdir(parents=True, exist_ok=True)
            (inc_sys / "ioccom.h").write_text(
                "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
                "#define _IOC(a,b,c,d) (0)\n#define _IO(g,n) (0)\n"
                "#define _IOR(g,n,t) (0)\n#define _IOW(g,n,t) (0)\n#define _IOWR(g,n,t) (0)\n"
                "#endif\n",
                encoding="utf-8",
            )
        src.write_text(code, encoding="utf-8")
        subprocess.run(
            [
                "clang",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                "-I",
                str(td),
                "-I",
                str(SERVICES),
                str(src),
                "-lm",
                "-o",
                str(exe),
            ],
            check=True,
        )
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        subprocess.run([str(exe)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
