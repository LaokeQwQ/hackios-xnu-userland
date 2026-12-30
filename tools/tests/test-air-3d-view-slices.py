#!/usr/bin/env python3
"""Host ASan+UBSan test for rwa_texture_set_view_slices() 3D depth-plane 2D views."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TEX_INC = ROOT / "tools/mesa/air/air_metal_texture.inc"


def extract_set_view_slices(src: str) -> str:
    m = re.search(r"void\nrwa_texture_set_view_slices\(.*?\n\}", src, re.S)
    assert m is not None, "rwa_texture_set_view_slices not found in air_metal_texture.inc"
    return m.group(0)


def main() -> int:
    src = TEX_INC.read_text(encoding="utf-8")
    fn = extract_set_view_slices(src)
    harness = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX2(a, b) ((a) > (b) ? (a) : (b))
#define PIPE_TEXTURE_2D 2
#define PIPE_TEXTURE_2D_ARRAY 5
#define PIPE_TEXTURE_3D 3

#define RWA_TYPE_1D_ARRAY 1u
#define RWA_TYPE_2D 2u
#define RWA_TYPE_2D_ARRAY 3u
#define RWA_TYPE_CUBE_ARRAY 6u
#define RWA_TYPE_3D 7u

struct pipe_resource {
    unsigned target;
    unsigned depth0;
    unsigned array_size;
};

struct rwa_texture_shape {
    unsigned type;
    unsigned depth;
    unsigned array_length;
};

struct rwa_texture {
    void *device;
    struct pipe_resource *res;
    void *view;
    struct rwa_texture_shape shape;
    unsigned first_level;
    unsigned first_layer;
    unsigned layers;
};

static pthread_mutex_t rwa_lock = PTHREAD_MUTEX_INITIALIZER;
static void rwa_deferred_drain_locked(void *d) { (void)d; }
static void pipe_sampler_view_reference(void **v, void *n) { *v = n; }
static void rwa_deferred_defer_texture(void *d, void *r, void *v) { (void)d; (void)r; (void)v; }
""" + fn + r"""

int main(void) {
    /* 1. 2D view of a 3D volume texture at depthPlane=5 (mip 0, depth0=16). */
    struct pipe_resource res3d = { .target = PIPE_TEXTURE_3D, .depth0 = 16u, .array_size = 1u };
    struct rwa_texture t = {
        .device = NULL,
        .res = &res3d,
        .view = NULL,
        .shape = { .type = RWA_TYPE_3D, .depth = 16u, .array_length = 1u },
        .first_level = 0u,
        .first_layer = 0u,
        .layers = 16u,
    };
    rwa_texture_set_view_slices(&t, RWA_TYPE_2D, 5u, 1u);
    assert(t.shape.type == RWA_TYPE_2D);
    assert(t.first_layer == 5u && t.layers == 1u);
    assert(t.shape.depth == 1u && t.shape.array_length == 1u);

    /* 2. Mip 1 of depth0=16 has 8 slices: plane 7 valid, plane 8 ignored. */
    struct rwa_texture m = {
        .device = NULL,
        .res = &res3d,
        .view = NULL,
        .shape = { .type = RWA_TYPE_3D, .depth = 8u, .array_length = 1u },
        .first_level = 1u,
        .first_layer = 0u,
        .layers = 8u,
    };
    rwa_texture_set_view_slices(&m, RWA_TYPE_2D, 7u, 1u);
    assert(m.first_layer == 7u && m.layers == 1u && m.shape.depth == 1u);

    struct rwa_texture oob = {
        .device = NULL,
        .res = &res3d,
        .view = NULL,
        .shape = { .type = RWA_TYPE_3D, .depth = 8u, .array_length = 1u },
        .first_level = 1u,
        .first_layer = 0u,
        .layers = 8u,
    };
    rwa_texture_set_view_slices(&oob, RWA_TYPE_2D, 8u, 1u);
    assert(oob.first_layer == 0u && oob.shape.type == RWA_TYPE_3D);

    /* 3. 2DArray slice view still bounds by array_size. */
    struct pipe_resource res2da = { .target = PIPE_TEXTURE_2D_ARRAY, .depth0 = 1u, .array_size = 6u };
    struct rwa_texture a = {
        .device = NULL,
        .res = &res2da,
        .view = NULL,
        .shape = { .type = RWA_TYPE_2D_ARRAY, .depth = 1u, .array_length = 6u },
        .first_level = 0u,
        .first_layer = 0u,
        .layers = 6u,
    };
    rwa_texture_set_view_slices(&a, RWA_TYPE_2D, 3u, 1u);
    assert(a.first_layer == 3u && a.layers == 1u && a.shape.array_length == 1u);

    puts("test-air-3d-view-slices: PASS (ASan+UBSan)");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="air-3d-view-") as td:
        c = Path(td) / "test.c"
        exe = Path(td) / "test"
        c.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(c), "-o", str(exe)],
            check=True,
        )
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        subprocess.run([str(exe)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
