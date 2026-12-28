#!/usr/bin/env python3
"""Measure detail, sampling phase and colour in 1080p video rendered from synthetic K90 RAW10."""

from pathlib import Path
import subprocess
import tempfile


SERVICES = Path(__file__).resolve().parents[2] / "userland/src/services"
HARNESS = r"""
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "camera_isp.h"

enum { W = 1920, H = 1080, BLACK = 64, SPAN = 1023 - BLACK };
static uint8_t y[H][W], uv[H/2][W];
static const double omega = 2 * M_PI * 3 / 8;

static double wave(double p)
{
    return 0.44 + 0.24 * cos(omega * p);
}

static double srgb(double v)
{
    return v <= 0.0031308 ? 12.92 * v : 1.055 * pow(v, 1.0 / 2.4) - 0.055;
}

/* Project each sensor site into the centred 16:9 field of view. The rear crop
 * starts at RAW row 240, the front uses all rows. Each site samples the chart
 * independently, including both greens in a Bayer cell. */
static uint8_t *chart(const struct annibale_camera_frame *f)
{
    uint8_t *raw = calloc(f->height, f->stride);
    if (!raw) abort();
    double scale = (double)W / f->width;
    for (unsigned r = 0; r < f->height; r++) {
        double v = H/2 + (r + 0.5 - f->height/2) * scale;
        for (unsigned c = 0; c < f->width; c++) {
            double u = (c + 0.5) * scale;
            double intensity;
            if (v < 810) {
                intensity = wave(u < W/2 ? u : v);
            } else if (u < W/2) {
                intensity = u / (W/2);
            } else {
                int channel = (c & 1) + (r & 1);  /* Rear RGGB, front BGGR. */
                if (f->sensor == 2) channel = 2 - channel;
                intensity = channel == (int)((u - W/2) / 320);
            }
            unsigned code = BLACK + lround(SPAN * intensity);
            uint8_t *group = raw + r * f->stride + c/4 * 5;
            group[c%4] = code >> 2;
            group[4] |= (code & 3) << (2 * (c%4));
        }
    }
    return raw;
}

static int check_detail(const struct annibale_camera_frame *f, bool turned, bool video)
{
    /* 3/8 cycles/pixel is below output Nyquist but above both half-width Bayer
     * grids. Their aliases land at 7/24 and 3/10. A 720-pixel window contains
     * whole periods of all three, even when separating odd and even samples. */
    double folded = 2 * M_PI * (f->width / (2.0 * W)) - omega;
    int failed = 0;
    for (int axis = 0; axis < 2; axis++) {
        for (int phase = 0; phase < 2; phase++) {
            double a = 0, b = 0, alias_a = 0, alias_b = 0, ideal = 0;
            for (int i = 48 + phase; i < 768; i += 2) {
                int x = axis ? 1300 : i, r = axis ? i : 320;
                double value = y[turned ? H-1-r : r][turned ? W-1-x : x];
                double p = i + 0.5;
                a += value * cos(omega * p);
                b += value * sin(omega * p);
                alias_a += value * cos(folded * p);
                alias_b += value * sin(folded * p);
                ideal += (video ? 219 : 255) * srgb(wave(p)) * cos(omega * p);
            }
            double response = a / ideal, alias = hypot(alias_a, alias_b) / ideal;
            double shift = atan2(b, a) / omega;
            printf("  %c%d response=%.3f alias=%.3f shift=%.3f px\n", "xy"[axis], phase, response, alias, shift);
            /* Require a dominant in-phase signal with at least a third of the
             * ideal contrast and less than a quarter pixel of displacement. */
            failed |= response < 1.0 / 3 || response <= alias || fabs(shift) >= 0.25;
        }
    }
    return failed;
}

static int check_colour(bool turned, bool video)
{
    /* BT.709 limited-range and BT.601 full-range NV12 primary patches. */
    static const int primaries[2][3][3] = {
        {{76, 85, 255}, {150, 44, 21}, {29, 255, 107}},
        {{63, 102, 240}, {173, 42, 26}, {32, 240, 118}},
    };
    int r = turned ? H-1-920 : 920;
    int gray_error = 0, chroma_error = 0, patch_error = 0;
    for (int i = 16; i < W/2-16; i++) {
        int x = turned ? W-1-i : i;
        double gray = srgb((i + 0.5) / (W/2));
        int expected = video ? 16 + lround(219 * gray) : lround(255 * gray);
        int dy = abs(y[r][x] - expected), dc = abs(uv[r/2][x] - 128);
        if (dy > gray_error) gray_error = dy;
        if (dc > chroma_error) chroma_error = dc;
    }
    for (int i = 0; i < 3; i++) {
        int x = W/2 + 320 * i + 160;
        if (turned) x = W-1-x;
        int sample[] = { y[r][x], uv[r/2][x & ~1], uv[r/2][x | 1] };
        for (int c = 0; c < 3; c++) {
            int error = abs(sample[c] - primaries[video][i][c]);
            if (error > patch_error) patch_error = error;
        }
    }
    printf("  max errors: gray Y=%d UV=%d primaries=%d\n", gray_error, chroma_error, patch_error);
    return gray_error > 2 || chroma_error > 2 || patch_error > 1;
}

static int check_edge_chroma(const struct annibale_camera_frame *f)
{
    uint8_t *raw = calloc(f->height, f->stride);
    if (!raw) abort();
    struct isp isp;
    isp_init(&isp);
    int max_err = 0;
    for (int axis = 0; axis < 2; axis++) {
        for (int off = 0; off < 3; off++) {
            memset(raw, 0, (size_t)f->height * f->stride);
            for (unsigned r = 0; r < f->height; r++) {
                for (unsigned c = 0; c < f->width; c++) {
                    unsigned code = (((axis ? c : r) + (unsigned)off) % 3) ? 180u : 720u;
                    uint8_t *g = raw + (size_t)r * f->stride + (c / 4) * 5;
                    g[c % 4] = code >> 2;
                    g[4] |= (code & 3) << (2 * (c % 4));
                }
            }
            isp_render_nv12_color(&isp, f, raw, y[0], W, uv[0], W, W, H, 0, H, true, true);
            for (unsigned r = 0; r < H / 2; r++) {
                for (unsigned c = 0; c < W; c++) {
                    int e = abs((int)uv[r][c] - 128);
                    if (e > max_err) max_err = e;
                }
            }
        }
    }
    /* Pure saturated red/black edge along the outermost columns/rows must keep pure red chroma. */
    memset(raw, 0, (size_t)f->height * f->stride);
    for (unsigned r = 0; r < f->height; r++) {
        for (unsigned c = 0; c < f->width; c++) {
            int ch = (c & 1) + (r & 1);
            if (f->sensor == 2) ch = 2 - ch;
            unsigned code = BLACK + ((r < f->height / 2 && ch == 0) ? SPAN : 0);
            uint8_t *g = raw + (size_t)r * f->stride + (c / 4) * 5;
            g[c % 4] = code >> 2;
            g[4] |= (code & 3) << (2 * (c % 4));
        }
    }
    isp_render_nv12_color(&isp, f, raw, y[0], W, uv[0], W, W, H, 0, H, true, true);
    int red_edge_err = 0;
    for (int col = 0; col < 2; col++) {
        int x = col ? W - 2 : 0;
        int e_y = abs((int)y[0][x] - 63);
        int e_u = abs((int)uv[0][x] - 102);
        int e_v = abs((int)uv[0][x + 1] - 240);
        if (e_y > red_edge_err) red_edge_err = e_y;
        if (e_u > red_edge_err) red_edge_err = e_u;
        if (e_v > red_edge_err) red_edge_err = e_v;
    }
    printf("  edge chroma max=%d saturated-red-edge max=%d\n", max_err, red_edge_err);
    isp_destroy(&isp);
    free(raw);
    return max_err > 0 || red_edge_err > 2;
}

int main(void)
{
    /* OV50E40 mode 24 and OV20B40 mode 4, including 16-byte RDI stride alignment. */
    const struct annibale_camera_frame sensors[] = {
        {.width=2560, .height=1920, .stride=3200, .format=1, .bayer=0, .black=BLACK, .sensor=1},
        {.width=2592, .height=1458, .stride=3248, .format=1, .bayer=3, .black=BLACK, .sensor=2},
    };
    int failed = 0;
    for (unsigned i = 0; i < 2; i++) {
        const struct annibale_camera_frame *f = &sensors[i];
        uint8_t *raw = chart(f);
        struct isp isp;
        isp_init(&isp);
        for (int turned = 0; turned < 2; turned++) {
            isp.turned = turned;
            for (int video = 0; video < 2; video++) {
                printf("%s %ux%u -> 1080p 420%c turned=%d\n", i ? "front" : "rear",
                       f->width, f->height, video ? 'v' : 'f', turned);
                /* Match the 24 even-aligned slices in camera_device_stream.inc. */
                for (int piece = 0; piece < 24; piece++) {
                    int first = (piece * H / 24) & ~1, end = ((piece + 1) * H / 24) & ~1;
                    isp_render_nv12_color(&isp, f, raw, y[0], W, uv[0], W, W, H, first, end, video, video);
                }
                failed |= check_detail(f, turned, video);
                failed |= check_colour(turned, video);
            }
        }
        failed |= check_edge_chroma(f);
        isp_destroy(&isp);
        free(raw);
    }
    return failed;
}
"""

OOM_HARNESS = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *fail_malloc(size_t n) { (void)n; return NULL; }
#define malloc(n) fail_malloc(n)
#include "camera_isp.c"
#undef malloc

static uint8_t raw_buf[1920 * 3200];
static uint8_t y_out[1080][1920], uv_out[540][1920], bgra_out[1080][1920][4];

int main(void)
{
    struct annibale_camera_frame f = {
        .width = 2560, .height = 1920, .stride = 3200, .format = 1, .bayer = 0, .black = 64, .sensor = 1
    };
    for (unsigned r = 0; r < f.height; r++) {
        for (unsigned c = 0; c < f.width; c++) {
            unsigned code = 512u;
            uint8_t *g = raw_buf + (size_t)r * f.stride + (c / 4) * 5;
            g[c % 4] = code >> 2;
            g[4] |= (code & 3) << (2 * (c % 4));
        }
    }
    struct isp isp;
    isp_init(&isp);
    memset(y_out, 0xab, sizeof(y_out));
    memset(uv_out, 0xab, sizeof(uv_out));
    memset(bgra_out, 0xab, sizeof(bgra_out));
    isp_render_nv12_color(&isp, &f, raw_buf, y_out[0], 1920, uv_out[0], 1920, 1920, 1080, 0, 1080, true, true);
    isp_render_bgra(&isp, &f, raw_buf, bgra_out[0][0], 1920 * 4, 1920, 1080, 0, 1080);
    for (unsigned r = 0; r < 1080; r++) {
        for (unsigned c = 0; c < 1920; c++) {
            assert(y_out[r][c] != 0xab);
            assert(bgra_out[r][c][3] == 255);
        }
    }
    for (unsigned r = 0; r < 540; r++) {
        for (unsigned c = 0; c < 1920; c++) {
            assert(uv_out[r][c] == 128);
        }
    }
    isp_destroy(&isp);
    puts("PASS: OOM cell-path fallback writes complete valid NV12 and BGRA frames");
    return 0;
}
"""


def main():
    with tempfile.TemporaryDirectory(prefix="camera-isp-res-") as directory:
        source = Path(directory) / "resolution.c"
        binary = Path(directory) / "resolution"
        source.write_text(HARNESS)
        subprocess.run(["xcrun", "--sdk", "macosx", "clang", "-O2", "-Wall", "-Wextra", "-Werror", "-fblocks",
                        "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-I", str(SERVICES),
                        str(source), str(SERVICES / "camera_isp.c"), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        oom_src = Path(directory) / "oom.c"
        oom_bin = Path(directory) / "oom"
        oom_src.write_text(OOM_HARNESS)
        subprocess.run(["xcrun", "--sdk", "macosx", "clang", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                        "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-I", str(SERVICES),
                        str(oom_src), "-o", str(oom_bin)], check=True)
        subprocess.run([str(oom_bin)], check=True)


if __name__ == "__main__":
    main()
