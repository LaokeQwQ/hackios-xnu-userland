#!/usr/bin/env python3
"""Host ASan+UBSan test for M13 same-command-buffer IOSurface copy-wrapper alias sync."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TEX_INC = ROOT / "mesa/air/air_metal_texture.inc"


def cut_func(text: str, marker: str) -> str:
    start = text.index(marker)
    opening = text.index("{", start)
    tokens = re.finditer(
        r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',
        text[opening:], re.S,
    )
    depth = 0
    for tok in tokens:
        if tok.group() == "{":
            depth += 1
        elif tok.group() == "}":
            depth -= 1
            if depth == 0:
                return text[start:opening + tok.end()]
    raise ValueError(marker)


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
/* This harness has exactly three fixed test surfaces. Restrict emulated
 * mirror reads to them; leave validation of Mach VM to the Darwin run. */
typedef uintptr_t vm_address_t;
typedef size_t vm_size_t;
#define mach_task_self() 0
#define KERN_SUCCESS 0
static uint8_t surface_a[256], surface_b[256], surface_c[256];
static int vm_read_overwrite(int task, vm_address_t src, vm_size_t size,
                             vm_address_t dst, vm_size_t *done) {
    assert(task == 0);
    const vm_address_t bases[] = { (uintptr_t)surface_a, (uintptr_t)surface_b, (uintptr_t)surface_c };
    *done = 0;
    for (unsigned i = 0; i < sizeof(bases) / sizeof(bases[0]); ++i) {
        if (size <= sizeof(surface_a) && src >= bases[i] && src - bases[i] <= sizeof(surface_a) - size) {
            memcpy((void *)dst, (const void *)src, size);
            *done = size;
            return KERN_SUCCESS;
        }
    }
    return -1;
}
#else
#include <mach/mach.h>
#endif

#define MIN2(a, b) ((a) < (b) ? (a) : (b))
#define DIV_ROUND_UP(a, b) (((a) + (b) - 1) / (b))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define RWA_LOCKED
#define RWA_BTEX_LOCKED
#define PIPE_MAP_READ 1u

#define PIPE_MAP_WRITE 2u
enum { PIPE_TEXTURE_2D, PIPE_TEXTURE_1D, PIPE_TEXTURE_1D_ARRAY, PIPE_TEXTURE_3D };
struct pipe_box { int x, y, z, width, height, depth; };
struct pipe_resource {
    unsigned width0, height0, format, target, depth0, last_level, nr_samples;
    uint8_t *pixels;
};
struct pipe_context {
    void (*texture_subdata)(struct pipe_context *, struct pipe_resource *, unsigned, unsigned,
                            const struct pipe_box *, const void *, size_t, size_t);
};
struct pipe_transfer { int dummy; };
static unsigned pixel_size(const struct pipe_resource *r) { return r->format ? r->format : 4u; }
static unsigned util_format_get_stride(unsigned format, unsigned width) { return width * (format ? format : 4u); }
/* The formats here are in texels: a row of blocks is a row of texels. */
static unsigned util_format_get_nblocksy(unsigned format, unsigned height) { (void)format; return height; }
struct rwa_buffer_texture;
struct rwa_device {
    struct pipe_context *pipe;
    struct rwa_buffer_texture *buffer_textures;
    unsigned written_buffer_textures, buffer_textures_count;
};
struct rwa_buffer {
    unsigned references;
    struct rwa_device *device;
    struct pipe_resource *res;
    struct pipe_transfer *xfer;
    void *map, *mirror;
    size_t size;
    uint64_t mirror_hash;
    bool mirror_hashed;
};
struct rwa_texture {
    unsigned references;
    struct rwa_device *device;
    struct pipe_resource *res;
    struct rwa_texture *storage_owner, *chroma;
    struct { unsigned pixel_format; } shape;
    unsigned first_layer, layers, write_seq;
    void *view;
    struct rwa_buffer_texture *backing;
    bool copy_retry, alias_pending;
    uint8_t *pixels;
    const char *format_name;
    bool imported;
};
struct rwa_buffer_texture {
    struct rwa_buffer_texture *next;
    struct rwa_texture *texture;
    struct rwa_buffer *source;
    size_t offset;
    unsigned row_bytes;
    unsigned refs;
    uint64_t hash;
    bool unlinked, hashed, written;
};
struct rwa_btex_pin {
    struct rwa_buffer_texture *b;
    struct rwa_texture *tex;
    struct rwa_buffer *src;
};
static void rwa_texture_destroy(struct rwa_texture *t) {
    if (t) __atomic_sub_fetch(&t->references, 1u, __ATOMIC_ACQ_REL);
}
static void rwa_buffer_destroy(struct rwa_buffer *b) {
    if (b) __atomic_sub_fetch(&b->references, 1u, __ATOMIC_ACQ_REL);
}

static unsigned g_uploads, g_downloads;
static bool refuse_map, refuse_write, refuse_read;
static size_t last_offset, last_span;
static unsigned mapped, unmapped;
static struct pipe_transfer token;
static struct { unsigned refreshes, uploads, unchanged; } upload_count;
static void say(char *why, size_t n, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vsnprintf(why, n, fmt, ap); va_end(ap);
}
static void *pipe_buffer_map_range(struct pipe_context *p, struct pipe_resource *r,
                                   size_t off, size_t len, unsigned fl, struct pipe_transfer **t) {
    (void)p;
    assert(r && fl == PIPE_MAP_READ && *t == NULL);
    last_offset = off;
    last_span = len;
    if (refuse_map) return NULL;
    ++mapped;
    *t = &token;
    return &token;
}
static void pipe_buffer_unmap(struct pipe_context *p, struct pipe_transfer *t) {
    (void)p;
    assert(t == &token && unmapped < mapped);
    ++unmapped;
}
/* Use the real region validator, texture upload and owner bookkeeping. Only
 * the Gallium storage and unsupported formats are stubbed for this 2D test. */
#define resource_level(t, level, why, n) (*(level) == 0)
#define u_minify(v, level) ((v) >> (level))
#define write_zero_region(...) ((void)0)
#define state_invalidate_view(...) abort()
#define rgb2p_format(f) false
#define pvrtc_format(f) false
#define pvrtc_texture_write(...) (abort(), -1)
#define format_is_depth_stencil(f) false
#define texture_require_backing(...) (!refuse_write)
#define rwa_write_record_entry(...) ((void)0)
void rwa_texture_write_caller(const void *p, const void *ret, const void *self) {
    (void)p; (void)ret; (void)self; abort();
}
void rwa_texture_write_guard(const void *p, const void *res) { (void)p; (void)res; abort(); }
static void subdata(struct pipe_context *p, struct pipe_resource *r, unsigned level, unsigned flags,
                    const struct pipe_box *box, const void *src, size_t row, size_t slice) {
    assert(p && flags == PIPE_MAP_WRITE && !level && !box->z && box->depth == 1);
    assert(row * box->height == slice);
    ++g_uploads;
    for (int y = 0; y < box->height; ++y)
        memcpy(r->pixels + ((box->y + y) * r->width0 + box->x) * pixel_size(r),
               (const uint8_t *)src + y * row, box->width * pixel_size(r));
}
static struct pipe_context cpu = { .texture_subdata = subdata };
static int buffer_texture_sync_aliases(struct rwa_texture *, char *, size_t);
static int rwa_texture_read(struct rwa_texture *t, unsigned a, unsigned b, const void *c, const void *d,
                            void *dst, unsigned row, char *why, size_t n) {
    (void)a; (void)b; (void)c; (void)d;
    /* Real readback enters the same alias synchronizer in air_metal_texels.inc. */
    if (refuse_read || buffer_texture_sync_aliases(t, why, n) != 0) return -1;
    g_downloads++;
    for (unsigned y = 0; y < t->res->height0; y++)
        memcpy((uint8_t *)dst + y * row, t->pixels + y * t->res->width0 * pixel_size(t->res), t->res->width0 * pixel_size(t->res));
    return 0;
}
static inline void buffer_texture_clear_written(struct rwa_device *d, struct rwa_buffer_texture *b) {
    if (b && b->written) {
        b->written = false;
        __atomic_fetch_sub(&d->written_buffer_textures, 1u, __ATOMIC_RELEASE);
    }
}
__WRITE_FUNCS__
#define mark_written texture_written

static size_t buffer_texture_span(const struct rwa_buffer_texture *b);
__AIR_FUNCS__

static struct rwa_buffer_texture *make_wrapper(struct rwa_device *dev, struct rwa_buffer *buf,
                                               void *mirror, size_t buf_sz, size_t off, unsigned row,
                                               unsigned w, unsigned h, struct rwa_texture *tex,
                                               struct pipe_resource *res) {
    static struct pipe_transfer fake_xfer;
    *buf = (struct rwa_buffer){
        .references = 1, .device = dev, .xfer = &fake_xfer,
        .map = calloc(1, buf_sz), .size = buf_sz,
    };
    if (mirror) {
        memcpy(buf->map, mirror, buf_sz);
        rwa_buffer_set_mirror(buf, mirror);
    }
    dev->pipe = &cpu;
    *res = (struct pipe_resource){ .width0 = w, .height0 = h, .pixels = calloc(w * h, 4u) };
    *tex = (struct rwa_texture){ .references = 1, .device = dev, .res = res, .layers = 1,
                                 .pixels = res->pixels, .format_name = "BGRA8" };
    struct rwa_buffer_texture *bt = calloc(1, sizeof(*bt));
    *bt = (struct rwa_buffer_texture){
        .next = dev->buffer_textures, .texture = tex, .source = buf, .offset = off, .row_bytes = row, .refs = 1,
    };
    dev->buffer_textures = bt;
    tex->backing = bt;
    dev->buffer_textures_count++;
    char why[128] = {0};
    assert(buffer_texture_upload(bt, why, sizeof(why)) == 0);
    return bt;
}

__ROWS__

static struct rwa_buffer_texture *make_host_wrapper(struct rwa_device *dev, struct rwa_buffer *buf,
                                                    void *host_bytes, size_t buf_sz, size_t off,
                                                    unsigned row, unsigned w, unsigned h,
                                                    struct rwa_texture *tex,
                                                    struct pipe_resource *res) {
    /* Mirrors rwa_buffer_from_memory: xfer == NULL, mirror == NULL, map == host_bytes. */
    *buf = (struct rwa_buffer){
        .references = 1, .device = dev, .xfer = NULL,
        .map = host_bytes, .mirror = NULL, .size = buf_sz,
    };
    dev->pipe = &cpu;
    *res = (struct pipe_resource){ .width0 = w, .height0 = h, .pixels = calloc(w * h, 4u) };
    *tex = (struct rwa_texture){ .references = 1, .device = dev, .res = res, .layers = 1,
                                 .pixels = res->pixels, .format_name = "BGRA8" };
    struct rwa_buffer_texture *bt = calloc(1, sizeof(*bt));
    *bt = (struct rwa_buffer_texture){
        .next = dev->buffer_textures, .texture = tex, .source = buf, .offset = off, .row_bytes = row, .refs = 1,
    };
    dev->buffer_textures = bt;
    tex->backing = bt;
    dev->buffer_textures_count++;
    char why[128] = {0};
    assert(buffer_texture_upload(bt, why, sizeof(why)) == 0);
    return bt;
}

int main(void) {
    check_view_alias();
    check_map_retry();
    check_three_wrappers();
    check_padded_rows();
    check_coverage_update(224, false);
    check_coverage_update(416, true);

    struct rwa_device dev = { 0 };
#ifndef __linux__
    uint8_t surface_a[256], surface_b[256], surface_c[256];
#endif
    memset(surface_a, 0x11, sizeof(surface_a));
    memset(surface_b, 0x22, sizeof(surface_b));

    struct rwa_buffer b1, b2, b3;
    struct rwa_texture t1, t2, t3;
    struct pipe_resource r1, r2, r3;
    struct rwa_buffer_texture *bt1 = make_wrapper(&dev, &b1, surface_a, 256, 0, 32, 4, 4, &t1, &r1);
    struct rwa_buffer_texture *bt2 = make_wrapper(&dev, &b2, surface_a, 256, 0, 32, 4, 4, &t2, &r2);
    struct rwa_buffer_texture *bt3 = make_wrapper(&dev, &b3, surface_b, 256, 0, 32, 4, 4, &t3, &r3);
    char why[128] = {0};

    /* 1. Read-only fast path: zero downloads/uploads when nothing is written. */
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&t2, why, sizeof(why)) == 0);
    assert(g_uploads == 0 && g_downloads == 0);

    /* 2. Same-CB write-then-read across two copy wrappers sharing surface_a mirror. */
    memset(t1.pixels, 0x7a, 64);
    mark_written(&t1);
    g_uploads = g_downloads = 0;
    /* Unrelated surface_b wrapper must NOT trigger sync. */
    assert(buffer_texture_sync_aliases(&t3, why, sizeof(why)) == 0);
    assert(g_uploads == 0 && g_downloads == 0 && bt1->written);
    /* Aliased surface_a wrapper t2 MUST sync t1 -> mirror -> t2. */
    assert(buffer_texture_sync_aliases(&t2, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 1u && !bt1->written && dev.written_buffer_textures == 0);
    assert(t2.pixels[0] == 0x7a && t2.pixels[63] == 0x7a && surface_a[0] == 0x7a);

    /* 3. rwa_buffer_textures_refresh list-order independence (t2 precedes t1 in list). */
    memset(t1.pixels, 0x9c, 64);
    mark_written(&t1);
    rwa_buffer_textures_refresh(&dev);
    assert(!bt1->written && t2.pixels[0] == 0x9c && t2.pixels[63] == 0x9c && surface_a[0] == 0x9c);

    /* 4. Same rwa_buffer (no mirror) overlapping slices sync; non-overlapping do not. */
    struct rwa_buffer shared_buf = { .references = 1, .device = &dev, .map = calloc(1, 512), .size = 512 };
    struct pipe_resource sr1 = r1, sr2 = r2, sr3 = r3;
    sr1.pixels = calloc(64, 1); sr2.pixels = calloc(64, 1); sr3.pixels = calloc(64, 1);
    struct rwa_texture s1 = { .references = 1, .device = &dev, .res = &sr1, .layers = 1, .pixels = sr1.pixels, .format_name = "BGRA8" };
    struct rwa_texture s2 = { .references = 1, .device = &dev, .res = &sr2, .layers = 1, .pixels = sr2.pixels, .format_name = "BGRA8" };
    struct rwa_texture s3 = { .references = 1, .device = &dev, .res = &sr3, .layers = 1, .pixels = sr3.pixels, .format_name = "BGRA8" };
    struct rwa_buffer_texture bs1 = { .next = dev.buffer_textures, .texture = &s1, .source = &shared_buf, .offset = 0, .row_bytes = 32, .refs = 1 };
    struct rwa_buffer_texture bs2 = { .next = &bs1, .texture = &s2, .source = &shared_buf, .offset = 64, .row_bytes = 32, .refs = 1 };
    struct rwa_buffer_texture bs3 = { .next = &bs2, .texture = &s3, .source = &shared_buf, .offset = 256, .row_bytes = 32, .refs = 1 };
    dev.buffer_textures_count += 3;
    dev.buffer_textures = &bs3; s1.backing = &bs1; s2.backing = &bs2; s3.backing = &bs3;
    memset(s1.pixels, 0x55, 64); mark_written(&s1);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&s3, why, sizeof(why)) == 0 && g_downloads == 0 && bs1.written);
    assert(buffer_texture_sync_aliases(&s2, why, sizeof(why)) == 0 && g_downloads == 1u && g_uploads == 1u && !bs1.written);
    assert(s2.pixels[0] == 0x55);

    /* 5. Texture views (storage_owner != NULL, backing == NULL) must resolve owner backing. */
    struct rwa_texture v2 = {
        .references = 1, .device = &dev, .res = &r2, .storage_owner = &t2,
        .backing = NULL, .pixels = t2.pixels, .format_name = "BGRA8_sRGB",
    };
    memset(t1.pixels, 0xab, 64);
    mark_written(&t1);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&v2, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 1u && !bt1->written && dev.written_buffer_textures == 0);
    assert(t2.pixels[0] == 0xab && t2.pixels[63] == 0xab && surface_a[0] == 0xab);

    struct rwa_texture sv2 = {
        .references = 1, .device = &dev, .res = &sr2, .storage_owner = &s2,
        .backing = NULL, .pixels = s2.pixels, .format_name = "BGRA8_sRGB",
    };
    memset(s1.pixels, 0xcd, 64);
    mark_written(&s1);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&sv2, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 1u && !bs1.written && dev.written_buffer_textures == 0);
    assert(s2.pixels[0] == 0xcd && s2.pixels[31] == 0xcd && s2.pixels[32] == 0x00);

    /* 6. gpu_coherent=1 rwa_buffer_from_memory (mirror == NULL, xfer == NULL, map == host_bytes):
     * two distinct wrappers over the same IOSurface allocation_base must alias and sync. */
    memset(surface_c, 0x00, sizeof(surface_c));
    struct rwa_buffer hc1, hc2, mc1;
    struct rwa_texture th1, th2, tm1;
    struct pipe_resource rh1, rh2, rm1;
    struct rwa_buffer_texture *bth1 = make_host_wrapper(&dev, &hc1, surface_c, 256, 0, 32, 4, 4, &th1, &rh1);
    struct rwa_buffer_texture *bth2 = make_host_wrapper(&dev, &hc2, surface_c, 256, 0, 32, 4, 4, &th2, &rh2);
    struct rwa_buffer_texture *btm1 = make_wrapper(&dev, &mc1, surface_c, 256, 0, 32, 4, 4, &tm1, &rm1);

    memset(th1.pixels, 0x6e, 64);
    mark_written(&th1);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&th2, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 1u && !bth1->written && dev.written_buffer_textures == 0);
    assert(th2.pixels[0] == 0x6e && th2.pixels[63] == 0x6e && surface_c[0] == 0x6e);

    /* 7. Mixed host_bytes (rwa_buffer_from_memory) <-> mirror copy-buffer alias both directions. */
    memset(th2.pixels, 0x4b, 64);
    mark_written(&th2);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&tm1, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 1u && !bth2->written && dev.written_buffer_textures == 0);
    assert(tm1.pixels[0] == 0x4b && tm1.pixels[63] == 0x4b && surface_c[0] == 0x4b);

    memset(tm1.pixels, 0x83, 64);
    mark_written(&tm1);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&th1, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 1u && !btm1->written && dev.written_buffer_textures == 0);
    assert(th1.pixels[0] == 0x83 && th1.pixels[63] == 0x83 && surface_c[0] == 0x83);

    /* 8. Direct IOSurface import (imported == true, backing == NULL) flushes written host-backed
     * copy wrappers, while non-imported GPU-private textures skip the flush. */
    struct rwa_texture direct_io = {
        .references = 1, .device = &dev, .res = &rh1, .backing = NULL, .imported = true,
        .format_name = "BGRA8",
    };
    struct rwa_texture private_tex = {
        .references = 1, .device = &dev, .res = &rh1, .backing = NULL, .imported = false,
        .format_name = "BGRA8",
    };
    memset(th1.pixels, 0xd4, 64);
    mark_written(&th1);
    g_uploads = g_downloads = 0;
    assert(buffer_texture_sync_aliases(&private_tex, why, sizeof(why)) == 0);
    assert(g_downloads == 0 && bth1->written);
    refuse_read = true;
    assert(buffer_texture_sync_aliases(&direct_io, why, sizeof(why)) != 0);
    assert(g_downloads == 0 && bth1->written && dev.written_buffer_textures == 1);
    assert(bth1->refs == 1 && hc1.references == 1 && th1.references == 1);
    refuse_read = false;
    assert(buffer_texture_sync_aliases(&direct_io, why, sizeof(why)) == 0);
    assert(g_downloads == 1u && g_uploads == 0 && !bth1->written && dev.written_buffer_textures == 0);
    /* row_bytes = 32, width = 4 (16 B/row) -> rows sit at offsets 0, 32, 64, 96. */
    assert(surface_c[0] == 0xd4 && surface_c[15] == 0xd4 && surface_c[96] == 0xd4 && surface_c[111] == 0xd4);

    /* The direct import consumed the only writer. Both overlapping readers
     * still need its latest rows, including the view whose first map fails. */
    struct pipe_resource host_bo = { .width0 = 256, .height0 = 1 };
    struct rwa_texture host_view = { .device = &dev, .storage_owner = &th2 };
    hc2.res = &host_bo;
    refuse_map = true;
    assert(buffer_texture_sync_aliases(&host_view, why, sizeof(why)) != 0);
    assert(g_uploads == 0 && th2.pixels[0] == 0x4b && hc2.references == 1);
    refuse_map = false;
    assert(buffer_texture_sync_aliases(&tm1, why, sizeof(why)) == 0);
    assert(tm1.pixels[0] == 0xd4 && tm1.pixels[63] == 0xd4 && g_uploads == 1);
    assert(buffer_texture_sync_aliases(&host_view, why, sizeof(why)) == 0);
    assert(th2.pixels[0] == 0xd4 && th2.pixels[63] == 0xd4 && g_uploads == 2);
    assert(buffer_texture_sync_aliases(&th2, why, sizeof(why)) == 0);
    assert(g_downloads == 1 && g_uploads == 2 && mapped == unmapped);
    assert(hc2.references == 1 && mc1.references == 1 && bth2->refs == 1 && btm1->refs == 1);

    /* 9. Staging buffer (xfer != NULL, mirror == NULL) must not falsely alias another buffer. */
    struct pipe_transfer st_xfer = { 0 };
    struct rwa_buffer st_buf = { .references = 1, .device = &dev, .xfer = &st_xfer, .map = surface_c, .size = 256 };
    struct rwa_texture st_tex = { .references = 1, .device = &dev, .res = &rh1, .pixels = calloc(64, 1), .format_name = "BGRA8" };
    struct rwa_buffer_texture bst = { .next = dev.buffer_textures, .texture = &st_tex, .source = &st_buf, .offset = 0, .row_bytes = 32, .refs = 1 };
    st_tex.backing = &bst;
    assert(!buffer_textures_alias(&bst, bth1));
    free(st_tex.pixels);

    free(b1.map); free(b2.map); free(b3.map); free(mc1.map); free(shared_buf.map);
    free(t1.pixels); free(t2.pixels); free(t3.pixels);
    free(th1.pixels); free(th2.pixels); free(tm1.pixels);
    free(s1.pixels); free(s2.pixels); free(s3.pixels);
    free(bt1); free(bt2); free(bt3); free(bth1); free(bth2); free(btm1);
    puts("PASS: M13 IOSurface copy-wrapper same-CB alias sync & refresh order (ASan+UBSan)");
    puts("PASS: A8/R8 partial updates preserve coverage at 224/416-byte pitch");
    return 0;
}
"""


def main() -> None:
    text = TEX_INC.read_text()
    funcs = "\n".join(cut_func(text, m) for m in (
        "static bool\nmirror_read(",
        "static void\nbuffer_mirror_pull(",
        "void\nrwa_buffer_set_mirror(",
        "static char *\nbuffer_texture_bytes(",
        "static uint64_t\nrows_hash(",
        "static int\nbuffer_texture_upload(",
        "static size_t\nbuffer_texture_span(",
        "static uintptr_t\nbuffer_host_memory(",
        "static bool\nbuffer_textures_alias(",
        "static void\nbuffer_texture_invalidate_peers(",
        "static int\nbuffer_texture_download(",
        "static bool\nrwa_try_retain_u(",
        "static unsigned\nbuffer_textures_collect(",
        "static void\nbuffer_textures_release(",
        "static int\nbuffer_texture_sync_aliases(",
        "void\nrwa_buffer_textures_refresh(",
        "void\nrwa_buffer_textures_writeback(",
    ))
    rows = Path(__file__).with_name("air-surface-rows.inc").read_text()
    texels = TEX_INC.with_name("air_metal_texels.inc").read_text()
    private = TEX_INC.with_name("air_metal_resource_private.h").read_text()
    writes = "\n".join((
        cut_func(private, "static void\ntexture_written("),
        cut_func(texels, "static bool\ntexture_box("),
        cut_func(texels, "static bool\ncaller_stride("),
        cut_func(texels, "static void\ntexture_write_landed("),
        cut_func(texels, "int\nrwa_texture_write("),
    ))
    code = HARNESS.replace("__AIR_FUNCS__", funcs).replace("__WRITE_FUNCS__", writes).replace("__ROWS__", rows)
    with tempfile.TemporaryDirectory(prefix="air-surface-alias-") as d:
        src = Path(d) / "test.c"
        exe = Path(d) / "test"
        src.write_text(code)
        subprocess.run([
            "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-fsanitize=address,undefined", str(src), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
