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
        isp_destroy(&isp);
        free(raw);
    }
    return failed;
}
"""


def main():
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "resolution.c"
        binary = Path(directory) / "resolution"
        source.write_text(HARNESS)
        subprocess.run(["xcrun", "--sdk", "macosx", "clang", "-O2", "-Wall", "-Wextra", "-Werror", "-fblocks",
                        "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-I", str(SERVICES),
                        str(source), str(SERVICES / "camera_isp.c"), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()
