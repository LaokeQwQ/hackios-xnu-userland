#!/usr/bin/env python3
"""Host ASan+UBSan test for MTLTextureUsageUnknown (usage == 0) probing in air_metal_allocation.inc."""
from pathlib import Path
import subprocess
import tempfile

AIR = Path(__file__).resolve().parents[1] / "air"
ALLOCATION_INC = AIR / "air_metal_allocation.inc"


def cut_func(text, marker):
    start = text.index(marker)
    opening = text.index("{", start)
    depth = 0
    for pos in range(opening, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return text[start:pos + 1]
    raise ValueError(marker)


HARNESS = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX2(a, b) ((a) > (b) ? (a) : (b))
#define MAX3(a, b, c) MAX2(MAX2(a, b), c)
#define UNREACHABLE(msg) abort()
#define RWA_LOCKED ((void)0)

enum {
   RWA_TYPE_1D = 0, RWA_TYPE_1D_ARRAY = 1,
   RWA_TYPE_2D = 2, RWA_TYPE_2D_ARRAY = 3, RWA_TYPE_2D_MULTISAMPLE = 4,
   RWA_TYPE_CUBE = 5, RWA_TYPE_CUBE_ARRAY = 6,
   RWA_TYPE_3D = 7, RWA_TYPE_2D_MULTISAMPLE_ARRAY = 8, RWA_TYPE_TEXTURE_BUFFER = 9,
};

enum {
   RWA_USAGE_SHADER_READ = 1u << 0,
   RWA_USAGE_SHADER_WRITE = 1u << 1,
   RWA_USAGE_RENDER_TARGET = 1u << 2,
   RWA_USAGE_PIXEL_FORMAT_VIEW = 1u << 4,
   RWA_PURGEABLE_NON_VOLATILE = 2u,
};

enum pipe_texture_target {
   PIPE_TEXTURE_1D = 1, PIPE_TEXTURE_2D = 2, PIPE_TEXTURE_3D = 3, PIPE_TEXTURE_CUBE = 4,
   PIPE_TEXTURE_1D_ARRAY = 6, PIPE_TEXTURE_2D_ARRAY = 7, PIPE_TEXTURE_CUBE_ARRAY = 8,
};

#define PIPE_BIND_DEPTH_STENCIL (1u << 0)
#define PIPE_BIND_RENDER_TARGET (1u << 1)
#define PIPE_BIND_SAMPLER_VIEW  (1u << 3)
#define PIPE_BIND_SHADER_IMAGE  (1u << 13)
#define PIPE_USAGE_DEFAULT 0
#define PIPE_HANDLE_USAGE_FRAMEBUFFER_WRITE 1
#define WINSYS_HANDLE_TYPE_FD 0
#define WINSYS_HANDLE_TYPE_KMS 1
#define DRM_FORMAT_MOD_LINEAR 0

enum pipe_format {
   PIPE_FORMAT_NONE = 0,
   PIPE_FORMAT_A8_UNORM,
   PIPE_FORMAT_R8_UNORM,
   PIPE_FORMAT_R5G6B5_UNORM,
   PIPE_FORMAT_A4R4G4B4_UNORM,
   PIPE_FORMAT_B5G5R5A1_UNORM,
   PIPE_FORMAT_R8G8B8A8_UNORM,
   PIPE_FORMAT_R9G9B9E5_FLOAT,
   PIPE_FORMAT_R16G16B16A16_SNORM,
   PIPE_FORMAT_S8_UINT,
   PIPE_FORMAT_Z32_FLOAT,
   PIPE_FORMAT_Z32_FLOAT_S8X24_UINT,
   PIPE_FORMAT_ASTC_4x4_SRGB,
};

struct rwa_texture_shape {
   unsigned pixel_format, type, width, height, depth, array_length, mip_levels, sample_count, usage;
};
struct rwa_surface_import {
   int id;
   unsigned kms_handle, offset, row_bytes;
   bool padded;
};
#define PIPE_RESOURCE_FLAG_FD_PADDED_IOSURFACE (1u << 23)
struct rwa_pixel_format {
   enum pipe_format pipe;
   const char *name;
};
struct pipe_resource {
   enum pipe_texture_target target;
   enum pipe_format format;
   unsigned width0, height0, depth0, array_size, last_level, nr_samples, bind, usage;
   unsigned refs, flags;
};
struct winsys_handle {
   unsigned type, handle, stride, offset;
   uint64_t modifier;
};
struct pipe_screen {
   bool (*is_format_supported)(struct pipe_screen *, enum pipe_format, enum pipe_texture_target,
                               unsigned, unsigned, unsigned);
   struct pipe_resource *(*resource_create)(struct pipe_screen *, const struct pipe_resource *);
   struct pipe_resource *(*resource_from_handle)(struct pipe_screen *, const struct pipe_resource *,
                                                 struct winsys_handle *, unsigned);
};
struct pipe_context { bool clear_texture, clear; };
struct rwa_device {
   struct pipe_screen *screen;
   bool software;
   struct pipe_context *pipe;
};
struct rwa_texture {
   struct rwa_device *device;
   unsigned references;
   struct rwa_texture_shape shape;
   const char *format_name;
   unsigned layers;
   bool shader_read, shader_write, imported, pending_zero, trace_zero;
   struct pipe_resource res_templ;
   bool has_res_templ;
   unsigned purgeable_state;
   struct pipe_resource *res;
};

static void say(char *buf, size_t cap, const char *fmt, ...) {
   if (!buf || !cap) return;
   va_list ap;
   va_start(ap, fmt);
   vsnprintf(buf, cap, fmt, ap);
   va_end(ap);
}
static const char *rwa_device_name(struct rwa_device *d) { (void)d; return "mock-a6xx"; }
static bool rgb2p_format(unsigned f) { (void)f; return false; }
static bool pvrtc_format(unsigned f) { (void)f; return false; }
static bool pvrtc_shape_fits(const struct rwa_texture_shape *s, const char *t, const char *f, char *w, size_t n) {
   (void)s; (void)t; (void)f; (void)w; (void)n; return true;
}
static bool format_is_depth_stencil(enum pipe_format f) {
   return f == PIPE_FORMAT_S8_UINT || f == PIPE_FORMAT_Z32_FLOAT || f == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT;
}
static bool util_format_is_compressed(enum pipe_format f) { return f == PIPE_FORMAT_ASTC_4x4_SRGB; }
static unsigned util_format_get_nr_components(enum pipe_format f) {
   return f == PIPE_FORMAT_R8G8B8A8_UNORM ? 4 : 1;
}
static uint64_t device_us(void) { return 42; }
static unsigned util_format_get_blocksize(enum pipe_format f) {
   switch (f) {
   case PIPE_FORMAT_A8_UNORM:
   case PIPE_FORMAT_R8_UNORM: return 1;
   case PIPE_FORMAT_R5G6B5_UNORM:
   case PIPE_FORMAT_A4R4G4B4_UNORM:
   case PIPE_FORMAT_B5G5R5A1_UNORM: return 2;
   case PIPE_FORMAT_R16G16B16A16_SNORM: return 8;
   default: return 4;
   }
}
static bool util_is_power_of_two_or_zero(unsigned v) { return (v & (v - 1u)) == 0; }
static unsigned util_next_power_of_two(unsigned v) {
   unsigned p = 1;
   while (p < v) p <<= 1;
   return p;
}
static const struct rwa_pixel_format *pixel_format(unsigned mtl) {
   static const struct rwa_pixel_format table[] = {
      { PIPE_FORMAT_A8_UNORM, "A8Unorm" },
      { PIPE_FORMAT_R8_UNORM, "R8Unorm" },
      { PIPE_FORMAT_R5G6B5_UNORM, "B5G6R5Unorm" },
      { PIPE_FORMAT_A4R4G4B4_UNORM, "ABGR4Unorm" },
      { PIPE_FORMAT_B5G5R5A1_UNORM, "BGR5A1Unorm" },
      { PIPE_FORMAT_R8G8B8A8_UNORM, "RGBA8Unorm" },
      { PIPE_FORMAT_R9G9B9E5_FLOAT, "RGB9E5Float" },
      { PIPE_FORMAT_R16G16B16A16_SNORM, "RGBA16Snorm" },
      { PIPE_FORMAT_S8_UINT, "Stencil8" },
      { PIPE_FORMAT_Z32_FLOAT, "Depth32Float" },
      { PIPE_FORMAT_ASTC_4x4_SRGB, "ASTC_4x4_sRGB" },
   };
   switch (mtl) {
   case 1: return &table[0];
   case 10: return &table[1];
   case 40: return &table[2];
   case 42: return &table[3];
   case 43: return &table[4];
   case 70: return &table[5];
   case 93: return &table[6];
   case 112: return &table[7];
   case 253: return &table[8];
   case 252: return &table[9];
   case 186: return &table[10];
   default: return NULL;
   }
}
static const char *pixel_format_refusal(unsigned f) { (void)f; return "unsupported"; }
static unsigned g_initializations;
static struct rwa_texture *texture_start_zeroed(struct rwa_device *d, struct rwa_texture *t) {
   assert(d && t->res && !t->imported);
   g_initializations++;
   return t;
}

/* Matches Freedreno a6xx fd6_screen_is_format_supported rules for alpha, 16-bit >2ch, MSAA, and compressed. */
static bool mock_is_format_supported(struct pipe_screen *s, enum pipe_format fmt,
                                     enum pipe_texture_target target,
                                     unsigned sample_count, unsigned storage_sample_count,
                                     unsigned bind) {
   (void)s; (void)target; (void)storage_sample_count;
   if (sample_count > 4) return false;
   if (sample_count > 0 && (bind & PIPE_BIND_SHADER_IMAGE)) return false;
   if (fmt == PIPE_FORMAT_ASTC_4x4_SRGB) {
      return (bind & (PIPE_BIND_RENDER_TARGET | PIPE_BIND_SHADER_IMAGE | PIPE_BIND_DEPTH_STENCIL)) == 0;
   }
   if (fmt == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT) {
      return (bind & (PIPE_BIND_RENDER_TARGET | PIPE_BIND_SHADER_IMAGE)) == 0;
   }
   if (fmt == PIPE_FORMAT_R9G9B9E5_FLOAT) {
      /* Sample-only format: neither render target nor shader image. */
      return (bind & (PIPE_BIND_RENDER_TARGET | PIPE_BIND_SHADER_IMAGE | PIPE_BIND_DEPTH_STENCIL)) == 0;
   }
   if (fmt == PIPE_FORMAT_R16G16B16A16_SNORM) {
      /* Example format supporting sampler + shader image, without render target. */
      return (bind & (PIPE_BIND_RENDER_TARGET | PIPE_BIND_DEPTH_STENCIL)) == 0;
   }
   if (fmt == PIPE_FORMAT_A8_UNORM) {
      /* fd6_screen.cc: util_format_is_alpha declines PIPE_BIND_SHADER_IMAGE. */
      if (bind & PIPE_BIND_SHADER_IMAGE) return false;
      return (bind & PIPE_BIND_DEPTH_STENCIL) == 0;
   }
   if (fmt == PIPE_FORMAT_R5G6B5_UNORM || fmt == PIPE_FORMAT_A4R4G4B4_UNORM || fmt == PIPE_FORMAT_B5G5R5A1_UNORM) {
      /* fd6_screen.cc: 16-bit >2-channel formats decline PIPE_BIND_SHADER_IMAGE. */
      if (bind & PIPE_BIND_SHADER_IMAGE) return false;
      return (bind & PIPE_BIND_DEPTH_STENCIL) == 0;
   }
   return (bind & PIPE_BIND_DEPTH_STENCIL) == 0;
}

static struct pipe_resource *mock_resource_create(struct pipe_screen *s, const struct pipe_resource *templ) {
   (void)s;
   struct pipe_resource *r = calloc(1, sizeof(*r));
   *r = *templ;
   r->refs = 1;
   return r;
}

static struct pipe_resource *mock_resource_from_handle(struct pipe_screen *s, const struct pipe_resource *templ,
                                                       struct winsys_handle *wh, unsigned usage) {
   (void)wh; (void)usage;
   return mock_resource_create(s, templ);
}

static const char *texture_type_name(unsigned type) {
   switch (type) {
   case RWA_TYPE_1D: return "MTLTextureType1D";
   case RWA_TYPE_1D_ARRAY: return "MTLTextureType1DArray";
   case RWA_TYPE_2D: return "MTLTextureType2D";
   case RWA_TYPE_2D_ARRAY: return "MTLTextureType2DArray";
   case RWA_TYPE_2D_MULTISAMPLE: return "MTLTextureType2DMultisample";
   case RWA_TYPE_CUBE: return "MTLTextureTypeCube";
   case RWA_TYPE_CUBE_ARRAY: return "MTLTextureTypeCubeArray";
   case RWA_TYPE_3D: return "MTLTextureType3D";
   case RWA_TYPE_2D_MULTISAMPLE_ARRAY: return "MTLTextureType2DMultisampleArray";
   case RWA_TYPE_TEXTURE_BUFFER: return "MTLTextureTypeTextureBuffer";
   default: return NULL;
   }
}

static struct rwa_texture *
texture_make(struct rwa_device *device, const struct rwa_texture_shape *shape,
             const struct rwa_surface_import *import, char *why, size_t why_size);

@ALLOC_FUNCS@

static struct rwa_texture *make_tex(struct rwa_device *dev, unsigned mtl_fmt, unsigned usage,
                                    unsigned type, unsigned samples, char *why, size_t why_sz) {
   struct rwa_texture_shape shape = {
      .pixel_format = mtl_fmt, .type = type, .width = 64, .height = 64, .depth = 1,
      .array_length = 1, .mip_levels = 1, .sample_count = samples, .usage = usage,
   };
   return rwa_texture_create(dev, &shape, why, why_sz);
}

static void free_tex(struct rwa_texture *t) {
   if (!t) return;
   free(t->res);
   free(t);
}

int main(void) {
   struct pipe_screen screen = {
      .is_format_supported = mock_is_format_supported,
      .resource_create = mock_resource_create,
      .resource_from_handle = mock_resource_from_handle,
   };
   struct pipe_context pipe = { .clear = true, .clear_texture = true };
   struct rwa_device dev = { .screen = &screen, .software = false, .pipe = &pipe };
   char why[256] = {0};

   /* 1. usage == 0 on alpha and 16-bit >2-channel formats must succeed without SHADER_IMAGE. */
   const unsigned dropped_img_fmts[] = { 1 /* A8Unorm */, 40 /* B5G6R5Unorm */, 42 /* ABGR4Unorm */, 43 /* BGR5A1Unorm */ };
   for (unsigned i = 0; i < sizeof(dropped_img_fmts) / sizeof(dropped_img_fmts[0]); i++) {
      struct rwa_texture *t = make_tex(&dev, dropped_img_fmts[i], 0, RWA_TYPE_2D, 1, why, sizeof(why));
      assert(t != NULL);
      assert(t->shader_read && !t->shader_write);
      assert((t->res->bind & (PIPE_BIND_SAMPLER_VIEW | PIPE_BIND_RENDER_TARGET)) ==
             (PIPE_BIND_SAMPLER_VIEW | PIPE_BIND_RENDER_TARGET));
      assert((t->res->bind & PIPE_BIND_SHADER_IMAGE) == 0);
      free_tex(t);
   }

   /* 2. Explicit MTLTextureUsageShaderWrite on A8Unorm/B5G6R5Unorm must still fail strictly. */
   for (unsigned i = 0; i < sizeof(dropped_img_fmts) / sizeof(dropped_img_fmts[0]); i++) {
      why[0] = '\0';
      struct rwa_texture *t = make_tex(&dev, dropped_img_fmts[i], RWA_USAGE_SHADER_READ | RWA_USAGE_SHADER_WRITE,
                                       RWA_TYPE_2D, 1, why, sizeof(why));
      assert(t == NULL && why[0] != '\0');
   }

   /* 3. Formats supporting SHADER_IMAGE (R8Unorm, RGBA8Unorm) with usage == 0 retain all 3 bindings. */
   struct rwa_texture *r8 = make_tex(&dev, 10, 0, RWA_TYPE_2D, 1, why, sizeof(why));
   assert(r8 != NULL && r8->shader_read && r8->shader_write);
   assert((r8->res->bind & (PIPE_BIND_SAMPLER_VIEW | PIPE_BIND_SHADER_IMAGE | PIPE_BIND_RENDER_TARGET)) ==
          (PIPE_BIND_SAMPLER_VIEW | PIPE_BIND_SHADER_IMAGE | PIPE_BIND_RENDER_TARGET));
   free_tex(r8);

   /* 4. Format supporting SHADER_IMAGE without RENDER_TARGET (RGBA16Snorm) with usage == 0 keeps SHADER_IMAGE. */
   struct rwa_texture *sn16 = make_tex(&dev, 112, 0, RWA_TYPE_2D, 1, why, sizeof(why));
   assert(sn16 != NULL && sn16->shader_read && sn16->shader_write);
   assert(sn16->res->bind == (PIPE_BIND_SAMPLER_VIEW | PIPE_BIND_SHADER_IMAGE));
   free_tex(sn16);

   /* 5. Sample-only format (RGB9E5Float) with usage == 0 falls back to SAMPLER_VIEW only. */
   struct rwa_texture *e5 = make_tex(&dev, 93, 0, RWA_TYPE_2D, 1, why, sizeof(why));
   assert(e5 != NULL && e5->shader_read && !e5->shader_write);
   assert(e5->res->bind == PIPE_BIND_SAMPLER_VIEW);
   free_tex(e5);

   /* 6. Depth/stencil (Depth32Float) and compressed (ASTC) with usage == 0 still work via existing rules. */
   struct rwa_texture *d32 = make_tex(&dev, 252, 0, RWA_TYPE_2D, 1, why, sizeof(why));
   assert(d32 != NULL && !d32->shader_write && (d32->res->bind & PIPE_BIND_DEPTH_STENCIL));
   free_tex(d32);
   struct rwa_texture *astc = make_tex(&dev, 186, 0, RWA_TYPE_2D, 1, why, sizeof(why));
   assert(astc != NULL && astc->shader_read && !astc->shader_write && astc->res->bind == PIPE_BIND_SAMPLER_VIEW);
   free_tex(astc);

   /* 7. Unsupported MSAA sample count (8x) with usage == 0 still fails. */
   assert(make_tex(&dev, 70, 0, RWA_TYPE_2D_MULTISAMPLE, 8, why, sizeof(why)) == NULL);

   /* 8. Imported IOSurface of A8Unorm with usage == 0 and 64-byte pitch succeeds. */
   struct rwa_texture_shape a8_shape = {
      .pixel_format = 1, .type = RWA_TYPE_2D, .width = 64, .height = 64, .depth = 1,
      .array_length = 1, .mip_levels = 1, .sample_count = 1, .usage = 0,
   };
   g_initializations = 0;
   struct rwa_texture *imp = rwa_texture_from_surface(&dev, &a8_shape, 42, 0, 64, why, sizeof(why));
   assert(imp != NULL && imp->shader_read && !imp->shader_write);
   assert(!imp->pending_zero && g_initializations == 0);
   assert(!imp->res->flags);
   free_tex(imp);

   struct rwa_texture_shape padded = a8_shape;
   padded.pixel_format = 70;
   padded.width = 1206;
   padded.height = 2622;
   padded.usage = RWA_USAGE_RENDER_TARGET;
   imp = rwa_texture_from_padded_surface(&dev, &padded, 42, 0, 4864, why, sizeof(why));
   assert(imp && imp->res->flags == PIPE_RESOURCE_FLAG_FD_PADDED_IOSURFACE);
   free_tex(imp);
   imp = rwa_texture_from_surface(&dev, &padded, 42, 0, 4864, why, sizeof(why));
   assert(imp && !imp->res->flags);
   free_tex(imp);

   struct rwa_texture_shape scratch = a8_shape;
   scratch.pixel_format = 70;
   scratch.usage = RWA_USAGE_SHADER_READ | RWA_USAGE_RENDER_TARGET;
   unsetenv("RWA_MEMORYLESS_TRACE");
   struct rwa_texture *t = rwa_texture_create(&dev, &scratch, why, sizeof(why));
   assert(t && !t->pending_zero && g_initializations == 1);
   free_tex(t);
   t = rwa_texture_create_memoryless(&dev, &scratch, why, sizeof(why));
   assert(t && t->pending_zero && !t->trace_zero && g_initializations == 1);
   free_tex(t);
   assert(setenv("RWA_MEMORYLESS_TRACE", "eager", 1) == 0);
   t = rwa_texture_create_memoryless(&dev, &scratch, why, sizeof(why));
   assert(t && !t->pending_zero && g_initializations == 2);
   free_tex(t);
   assert(setenv("RWA_MEMORYLESS_TRACE", "1", 1) == 0);
   scratch.usage = RWA_USAGE_RENDER_TARGET;
   t = rwa_texture_create_memoryless(&dev, &scratch, why, sizeof(why));
   assert(t && t->pending_zero && t->trace_zero && g_initializations == 2);
   free_tex(t);
   for (unsigned n = 0; n < 7; n++) {
      struct rwa_texture_shape unsupported = scratch;
      switch (n) {
      case 0: unsupported.mip_levels = 2; break;
      case 1: unsupported.usage |= RWA_USAGE_SHADER_WRITE; break;
      case 2: unsupported.pixel_format = 252; break;
      case 3: unsupported.pixel_format = 10; break;
      case 4: unsupported.type = RWA_TYPE_2D_MULTISAMPLE; unsupported.sample_count = 4; break;
      case 5: dev.software = true; break;
      case 6: dev.software = false; pipe.clear = false; break;
      }
      t = rwa_texture_create_memoryless(&dev, &unsupported, why, sizeof(why));
      assert(t && !t->pending_zero && g_initializations == 3 + n);
      free_tex(t);
   }
   assert(!rwa_texture_create_memoryless(&dev, NULL, why, sizeof(why)));

   puts("air_metal_allocation usage==0 probe: PASS");
   return 0;
}
"""


def main():
    text = ALLOCATION_INC.read_text()
    funcs = "\n\n".join((
        cut_func(text, "static void\ntexture_shape_summary"),
        cut_func(text, "static struct rwa_texture *\ntexture_allocate"),
        cut_func(text, "static struct rwa_texture *\ntexture_of_shape"),
        cut_func(text, "static struct rwa_texture *\ntexture_make(struct rwa_device *device, const struct rwa_texture_shape *shape,\n             const struct rwa_surface_import *import, char *why, size_t why_size)\n{"),
        cut_func(text, "struct rwa_texture *\nrwa_texture_create"),
        text[text.index("enum memoryless_event"):text.index("struct rwa_texture *\nrwa_texture_from_surface")],
        cut_func(text, "struct rwa_texture *\nrwa_texture_from_surface"),
        cut_func(text, "struct rwa_texture *\nrwa_texture_from_padded_surface"),
    ))
    source = HARNESS.replace("@ALLOC_FUNCS@", funcs)
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "usage.c"
        exe = Path(tmp) / "usage"
        src.write_text(source)
        subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
