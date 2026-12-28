#!/usr/bin/env python3
"""Host ASan+UBSan unit test for single-aspect depth/stencil masking in
air_metal_depth_stencil.inc and air_metal_alpha.inc.

Verifies that when Stencil8 (253) or Depth32Float (252) is backed by combined
PIPE_FORMAT_Z32_FLOAT_S8X24_UINT storage (or when Depth32Float_Stencil8 is bound
to only one aspect of a render pipeline), alpha_state_for_draw() disables the
absent aspect's test and write masks instead of testing against the companion
channel.
"""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import tempfile

AIR_DIR = Path(__file__).resolve().parents[1] / "air"
DS_INC = AIR_DIR / "air_metal_depth_stencil.inc"
ALPHA_INC = AIR_DIR / "air_metal_alpha.inc"
RENDER_CREATE_INC = AIR_DIR / "air_metal_render_create.inc"


def cut_block(text: str, marker: str) -> str:
    start = text.index(marker)
    opening = text.index("{", start)
    depth = 0
    for tok in re.finditer(
        r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',
        text[opening:], re.S,
    ):
        if tok.group() == "{":
            depth += 1
        elif tok.group() == "}":
            depth -= 1
            if depth == 0:
                end = opening + tok.end()
                if end < len(text) and text[end] == ";":
                    end += 1
                return text[start:end]
    raise ValueError(marker)


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define RWA_LOCKED ((void)0)

enum pipe_compare_func {
   PIPE_FUNC_NEVER = 0,
   PIPE_FUNC_LESS = 1,
   PIPE_FUNC_EQUAL = 2,
   PIPE_FUNC_LEQUAL = 3,
   PIPE_FUNC_GREATER = 4,
   PIPE_FUNC_NOTEQUAL = 5,
   PIPE_FUNC_GEQUAL = 6,
   PIPE_FUNC_ALWAYS = 7,
};

enum pipe_stencil_op {
   PIPE_STENCIL_OP_KEEP = 0,
   PIPE_STENCIL_OP_ZERO = 1,
   PIPE_STENCIL_OP_REPLACE = 2,
   PIPE_STENCIL_OP_INCR = 3,
   PIPE_STENCIL_OP_DECR = 4,
   PIPE_STENCIL_OP_INCR_WRAP = 5,
   PIPE_STENCIL_OP_DECR_WRAP = 6,
   PIPE_STENCIL_OP_INVERT = 7,
};

struct pipe_stencil_state {
   unsigned enabled : 1;
   unsigned func : 3;
   unsigned fail_op : 3;
   unsigned zpass_op : 3;
   unsigned zfail_op : 3;
   uint8_t valuemask;
   uint8_t writemask;
};

struct pipe_depth_stencil_alpha_state {
   unsigned depth_enabled : 1;
   unsigned depth_writemask : 1;
   unsigned depth_func : 3;
   unsigned alpha_enabled : 1;
   unsigned alpha_func : 3;
   float alpha_ref_value;
   struct pipe_stencil_state stencil[2];
};

struct rwa_stencil_face {
   unsigned compare_function;
   unsigned stencil_fail_operation;
   unsigned depth_fail_operation;
   unsigned depth_stencil_pass_operation;
   unsigned read_mask;
   unsigned write_mask;
};

struct rwa_depth_stencil_state {
   unsigned depth_compare_function;
   unsigned depth_write_enabled;
   struct rwa_stencil_face front;
   struct rwa_stencil_face back;
};

struct mock_cso {
   struct pipe_depth_stencil_alpha_state state;
   bool alive;
};

static unsigned g_cso_created;
static unsigned g_cso_deleted;
static unsigned g_state_forgets;

enum pipe_format {
   PIPE_FORMAT_Z16_UNORM = 1,
   PIPE_FORMAT_Z32_FLOAT = 2,
   PIPE_FORMAT_S8_UINT = 3,
   PIPE_FORMAT_Z32_FLOAT_S8X24_UINT = 4,
   PIPE_FORMAT_X24S8_UINT = 5,
};

enum pipe_texture_target {
   PIPE_TEXTURE_2D = 2,
};

#define PIPE_BIND_DEPTH_STENCIL (1u << 1)

struct pipe_screen {
   bool (*is_format_supported)(struct pipe_screen *, enum pipe_format,
                               enum pipe_texture_target, unsigned, unsigned, unsigned);
};

struct pipe_context {
   void *(*create_depth_stencil_alpha_state)(struct pipe_context *,
                                             const struct pipe_depth_stencil_alpha_state *);
   void (*bind_depth_stencil_alpha_state)(struct pipe_context *, void *);
   void (*delete_depth_stencil_alpha_state)(struct pipe_context *, void *);
};

struct rwa_device {
   struct pipe_screen *screen;
   struct pipe_context *pipe;
   bool software;
};

static enum pipe_format g_last_queried_format;
static unsigned g_format_queries;

/* Adreno 830 (freedreno fd6_pipe2depth) supports Z16 and Z32_FLOAT_S8X24_UINT
 * with PIPE_BIND_DEPTH_STENCIL, and rejects standalone PIPE_FORMAT_S8_UINT. */
static bool mock_a830_is_format_supported(struct pipe_screen *screen,
                                          enum pipe_format fmt,
                                          enum pipe_texture_target target,
                                          unsigned samples, unsigned storage_samples,
                                          unsigned bind) {
   (void)screen;
   assert(target == PIPE_TEXTURE_2D);
   assert(samples == storage_samples);
   assert(bind == PIPE_BIND_DEPTH_STENCIL);
   g_last_queried_format = fmt;
   g_format_queries++;
   return fmt == PIPE_FORMAT_Z16_UNORM || fmt == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT;
}

struct rwa_alpha_state_entry {
   uint64_t source_serial;
   uint64_t tick;
   uint32_t ref_bits;
   uint8_t aspect_mask;
   bool no_write;
   void *cso;
};

struct rwa_render_shape {
   unsigned depth_format;
   unsigned stencil_format;
   unsigned depth_stencil_write_disabled;
   unsigned alpha_test_enabled;
};

struct rwa_render {
   struct rwa_device *device;
   struct rwa_render_shape shape;
   struct pipe_depth_stencil_alpha_state dsa_state;
   void *dsa;
   unsigned alpha_func;
   uint64_t alpha_tick;
   struct rwa_alpha_state_entry alpha_states[8];
};

struct rwa_depth_stencil;
struct rwa_texture { int dummy; };

struct rwa_draw {
   struct rwa_texture *depth;
   const struct rwa_depth_stencil *depth_stencil;
   float alpha_test_reference;
};

static void say(char *why, size_t sz, const char *fmt, ...) {
   if (!why || !sz) return;
   va_list ap; va_start(ap, fmt); vsnprintf(why, sz, fmt, ap); va_end(ap);
}
static const char *rwa_device_name(struct rwa_device *d) { (void)d; return "mock"; }
static void state_forget(struct rwa_device *d) { (void)d; g_state_forgets++; }

static void *mock_create_dsa(struct pipe_context *p,
                             const struct pipe_depth_stencil_alpha_state *st) {
   (void)p;
   struct mock_cso *c = calloc(1, sizeof(*c));
   assert(c != NULL);
   c->state = *st;
   c->alive = true;
   g_cso_created++;
   return c;
}
static void mock_bind_dsa(struct pipe_context *p, void *cso) { (void)p; (void)cso; }
static void mock_delete_dsa(struct pipe_context *p, void *cso) {
   (void)p;
   struct mock_cso *c = (struct mock_cso *)cso;
   assert(c != NULL && c->alive);
   c->alive = false;
   free(c);
   g_cso_deleted++;
}

__PROD_CODE__

int main(void) {
   struct pipe_context pipe = {
      .create_depth_stencil_alpha_state = mock_create_dsa,
      .bind_depth_stencil_alpha_state = mock_bind_dsa,
      .delete_depth_stencil_alpha_state = mock_delete_dsa,
   };
   struct pipe_screen a830_screen = {
      .is_format_supported = mock_a830_is_format_supported,
   };
   struct rwa_device dev = { .screen = &a830_screen, .pipe = &pipe, .software = false };
   char why[256] = { 0 };

   /* 0. Pipeline depth/stencil format validation must query the substituted storage
    * format (Z32_FLOAT_S8X24_UINT) so Adreno 830 accepts Stencil8 (253) and
    * Depth32Float (252) while still rejecting genuinely unsupported formats. */
   assert(depth_stencil_storage_format(PIPE_FORMAT_S8_UINT) == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT);
   assert(depth_stencil_storage_format(PIPE_FORMAT_Z32_FLOAT) == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT);
   assert(depth_stencil_storage_format(PIPE_FORMAT_Z16_UNORM) == PIPE_FORMAT_Z16_UNORM);
   assert(depth_stencil_attachment_supported(&dev, PIPE_FORMAT_S8_UINT, 0));
   assert(g_last_queried_format == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT);
   assert(depth_stencil_attachment_supported(&dev, PIPE_FORMAT_Z32_FLOAT, 4));
   assert(g_last_queried_format == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT);
   assert(depth_stencil_attachment_supported(&dev, PIPE_FORMAT_Z16_UNORM, 0));
   assert(g_last_queried_format == PIPE_FORMAT_Z16_UNORM);
   assert(!depth_stencil_attachment_supported(&dev, PIPE_FORMAT_X24S8_UINT, 0));
   assert(g_last_queried_format == PIPE_FORMAT_X24S8_UINT);
   dev.software = true;
   assert(depth_stencil_attachment_supported(&dev, PIPE_FORMAT_S8_UINT, 0));
   assert(g_last_queried_format == PIPE_FORMAT_Z32_FLOAT_S8X24_UINT);
   assert(g_format_queries == 5);
   dev.software = false;

   /* State with depth Less + write AND stencil Equal + Replace. */
   struct rwa_depth_stencil_state desc = {
      .depth_compare_function = 1, /* MTLCompareFunctionLess */
      .depth_write_enabled = 1,
      .front = {
         .compare_function = 2, /* MTLCompareFunctionEqual */
         .stencil_fail_operation = 0,
         .depth_fail_operation = 0,
         .depth_stencil_pass_operation = 2, /* Replace */
         .read_mask = 0xff,
         .write_mask = 0xff,
      },
   };
   desc.back = desc.front;

   struct rwa_depth_stencil *ds = rwa_depth_stencil_create(&dev, &desc, why, sizeof(why));
   assert(ds != NULL);
   assert(g_cso_created == 6); /* cso + cso_no_write + depth_only[2] + stencil_only[2] */

   struct rwa_texture zs_tex = { 0 };
   struct mock_cso *base_dsa = mock_create_dsa(&pipe, &(struct pipe_depth_stencil_alpha_state){ 0 });

   /* 1. Stencil8-only pass (depth_format == 0, stencil_format == 253):
    * depth test & write MUST be disabled, stencil test & write preserved, zero draw-time alloc. */
   struct rwa_render stencil_only = {
      .device = &dev,
      .shape = { .depth_format = 0, .stencil_format = 253 },
      .dsa = base_dsa,
   };
   struct rwa_draw draw = { .depth = &zs_tex, .depth_stencil = ds };
   unsigned before = g_cso_created;
   struct mock_cso *got = alpha_state_for_draw(&stencil_only, &draw, why, sizeof(why));
   assert(got != NULL && got != ds->cso);
   assert(g_cso_created == before);
   assert(got->state.depth_enabled == 0);
   assert(got->state.depth_func == PIPE_FUNC_ALWAYS);
   assert(got->state.depth_writemask == 0);
   assert(got->state.stencil[0].enabled == 1);
   assert(got->state.stencil[0].func == PIPE_FUNC_EQUAL);
   assert(got->state.stencil[0].zpass_op == PIPE_STENCIL_OP_REPLACE);
   assert(got->state.stencil[0].writemask == 0xff);
   assert(alpha_state_for_draw(&stencil_only, &draw, why, sizeof(why)) == got);
   assert(g_cso_created == before);

   /* 2. Stencil8-only pass with depth_stencil_write_disabled: stencil writemask == 0. */
   stencil_only.shape.depth_stencil_write_disabled = 1;
   struct mock_cso *got_nw = alpha_state_for_draw(&stencil_only, &draw, why, sizeof(why));
   assert(got_nw != NULL && got_nw != got);
   assert(got_nw->state.depth_enabled == 0 && got_nw->state.depth_writemask == 0);
   assert(got_nw->state.stencil[0].enabled == 1 && got_nw->state.stencil[0].writemask == 0);

   /* 3. Depth32Float-only pass (depth_format == 252, stencil_format == 0):
    * stencil test & write MUST be disabled, depth test & write preserved. */
   struct rwa_render depth_only = {
      .device = &dev,
      .shape = { .depth_format = 252, .stencil_format = 0 },
      .dsa = base_dsa,
   };
   struct mock_cso *got_d = alpha_state_for_draw(&depth_only, &draw, why, sizeof(why));
   assert(got_d != NULL && got_d != ds->cso);
   assert(got_d->state.depth_enabled == 1 && got_d->state.depth_func == PIPE_FUNC_LESS);
   assert(got_d->state.depth_writemask == 1);
   assert(got_d->state.stencil[0].enabled == 0 && got_d->state.stencil[1].enabled == 0);
   assert(got_d->state.stencil[0].writemask == 0 && got_d->state.stencil[1].writemask == 0);

   /* 4. Combined Depth32Float_Stencil8 pass: reuses ds->cso directly with both aspects on. */
   struct rwa_render combined = {
      .device = &dev,
      .shape = { .depth_format = 260, .stencil_format = 260 },
      .dsa = base_dsa,
   };
   struct mock_cso *got_both = alpha_state_for_draw(&combined, &draw, why, sizeof(why));
   assert(got_both == ds->cso);
   assert(got_both->state.depth_enabled == 1 && got_both->state.stencil[0].enabled == 1);

   /* 5. Alpha test merged over stencil-only vs combined must cache separately and keep mask. */
   stencil_only.shape.depth_stencil_write_disabled = 0;
   stencil_only.shape.alpha_test_enabled = 1;
   stencil_only.alpha_func = PIPE_FUNC_GREATER;
   draw.alpha_test_reference = 0.5f;
   struct mock_cso *got_as = alpha_state_for_draw(&stencil_only, &draw, why, sizeof(why));
   assert(got_as != NULL);
   assert(got_as->state.alpha_enabled == 1 && got_as->state.alpha_func == PIPE_FUNC_GREATER);
   assert(got_as->state.depth_enabled == 0 && got_as->state.stencil[0].enabled == 1);

   /* Same render switched to depth-only must miss the stencil-only alpha cache entry. */
   stencil_only.shape.depth_format = 252;
   stencil_only.shape.stencil_format = 0;
   struct mock_cso *got_ad = alpha_state_for_draw(&stencil_only, &draw, why, sizeof(why));
   assert(got_ad != NULL && got_ad != got_as);
   assert(got_ad->state.alpha_enabled == 1);
   assert(got_ad->state.depth_enabled == 1 && got_ad->state.stencil[0].enabled == 0);

   /* 6. Depth-only descriptor (no stencil active) skips cso_depth_only allocation and
    * reuses ds->cso directly on a Depth32Float-only pass while still masking depth on Stencil8. */
   struct rwa_depth_stencil_state depth_desc = {
      .depth_compare_function = 1, /* MTLCompareFunctionLess */
      .depth_write_enabled = 1,
      .front = { .compare_function = 7 }, /* Always + Keep => stencil disabled */
      .back = { .compare_function = 7 },
   };
   unsigned before_depth_desc = g_cso_created;
   struct rwa_depth_stencil *ds_d = rwa_depth_stencil_create(&dev, &depth_desc, why, sizeof(why));
   assert(ds_d != NULL);
   assert(g_cso_created - before_depth_desc == 4); /* cso + no_write + stencil_only[2] */
   struct rwa_draw draw_d = { .depth = &zs_tex, .depth_stencil = ds_d };
   assert(alpha_state_for_draw(&depth_only, &draw_d, why, sizeof(why)) == ds_d->cso);
   struct rwa_render s8_only = {
      .device = &dev,
      .shape = { .depth_format = 0, .stencil_format = 253 },
      .dsa = base_dsa,
   };
   struct mock_cso *got_ds_on_s8 = alpha_state_for_draw(&s8_only, &draw_d, why, sizeof(why));
   assert(got_ds_on_s8 != NULL && got_ds_on_s8 != ds_d->cso);
   assert(got_ds_on_s8->state.depth_enabled == 0 && got_ds_on_s8->state.depth_writemask == 0);
   assert(got_ds_on_s8->state.stencil[0].enabled == 0);

   /* 7. Clean destruction frees all single-aspect CSOs without leaks. */
   for (unsigned i = 0; i < ARRAY_SIZE(stencil_only.alpha_states); i++) {
      if (stencil_only.alpha_states[i].cso)
         mock_delete_dsa(&pipe, stencil_only.alpha_states[i].cso);
   }
   mock_delete_dsa(&pipe, base_dsa);
   rwa_depth_stencil_destroy(ds_d);
   rwa_depth_stencil_destroy(ds);
   assert(g_cso_created == g_cso_deleted);

   puts("PASS: single-aspect depth/stencil masking & alpha cache keying (ASan+UBSan)");
   return 0;
}
"""


def main() -> int:
    ds_text = DS_INC.read_text()
    alpha_text = ALPHA_INC.read_text()
    rc_text = RENDER_CREATE_INC.read_text()
    # Confirm rwa_render_create_linked routes PIPE_BIND_DEPTH_STENCIL validation through
    # depth_stencil_attachment_supported() instead of raw fmt->pipe.
    rcreate_block = cut_block(rc_text, "struct rwa_render *\nrwa_render_create_linked(")
    assert "depth_stencil_attachment_supported(device, fmt->pipe, q)" in rcreate_block
    assert "PIPE_BIND_DEPTH_STENCIL" not in rcreate_block
    prod = "\n\n".join((
        cut_block(rc_text, "static enum pipe_format\ndepth_stencil_storage_format("),
        cut_block(rc_text, "static bool\ndepth_stencil_attachment_supported("),
        cut_block(ds_text, "struct rwa_depth_stencil {"),
        cut_block(ds_text, "static void\ndepth_stencil_mask_aspects("),
        cut_block(ds_text, "static void *\ndepth_stencil_cso_for_aspects("),
        cut_block(ds_text, "static const char *\ncompare_function_name("),
        cut_block(ds_text, "static bool\ncompare_function_from_metal("),
        cut_block(ds_text, "static bool\nstencil_op_from_metal("),
        cut_block(ds_text, "static bool\nstencil_face_does_anything("),
        cut_block(ds_text, "static bool\nstencil_face_from_metal("),
        cut_block(ds_text, "struct rwa_depth_stencil *\nrwa_depth_stencil_create("),
        cut_block(ds_text, "void\nrwa_depth_stencil_destroy("),
        "#define RWA_ALPHA_STATE_CACHE 8",
        cut_block(alpha_text, "static uint8_t\nalpha_ref_quant("),
        cut_block(alpha_text, "static void\nalpha_delete_cso("),
        cut_block(alpha_text, "static void *\nalpha_state_for_draw("),
    ))
    with tempfile.TemporaryDirectory(prefix="air-ds-aspects-") as td:
        src = Path(td) / "test.c"
        exe = Path(td) / "test"
        src.write_text(HARNESS.replace("__PROD_CODE__", prod))
        subprocess.run([
            "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-fsanitize=address,undefined",
            str(src), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
