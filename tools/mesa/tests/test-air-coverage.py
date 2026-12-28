#!/usr/bin/env python3
"""Only a complete draw with unconditional colour output may omit an attachment load."""
from air_replay import run_shader_test

METAL = r"""
#include <metal_stdlib>
using namespace metal;
vertex float4 screen(uint id [[vertex_id]]) {
   float2 uv = float2((id << 1u) & 2u, id & 2u);
   return float4(uv * 2.0f - 1.0f, 0, 1);
}
vertex float4 small(uint id [[vertex_id]]) {
   return float4(float(id & 1u), float(id >> 1u), 0, 1);
}
vertex float4 dynamic(uint id [[vertex_id]], constant float4 *p [[buffer(0)]]) { return p[id]; }
fragment float4 solid() { return float4(0.25f,0.5f,0.75f,1.0f); }
fragment float4 hole(float4 p [[position]]) {
   if (p.x < 32) discard_fragment();
   return float4(1.0f);
}
fragment float4 feedback(float4 last [[color(0)]]) { return last * 0.5f; }
"""

HARNESS = r"""
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nir.h"
#include "nir_air.h"
#include "air_metal.h"
#include "air_metal_coverage.inc"

#define CHECK(e) do { if (!(e)) { fprintf(stderr, "failed: %s at %d\n", #e, __LINE__); abort(); } } while (0)

static unsigned slots(const struct glsl_type *type, bool bindless) {
   return glsl_count_attribute_slots(type, false);
}

int main(int argc, char **argv) {
   glsl_type_singleton_init_or_ref();
   void *ctx = ralloc_context(NULL);
   FILE *f = fopen(argv[1], "rb");
   CHECK(f && !fseek(f, 0, SEEK_END));
   long len = ftell(f);
   CHECK(len > 0 && len < 1024*1024 && !fseek(f, 0, SEEK_SET));
   uint8_t *buf = ralloc_size(ctx, len);
   CHECK(fread(buf, len, 1, f) == 1);
   fclose(f);
   struct air_metallib lib = {0};
   const char *error = NULL;
   CHECK(air_metallib_parse(ctx, buf, len, &lib, &error) && lib.num_functions == 6);
   unsigned full = 0, replace = 0;
   for (unsigned i = 0; i < lib.num_functions; i++) {
      const struct air_metallib_function *fn = &lib.functions[i];
      struct air_shader_info info = {0};
      static const nir_shader_compiler_options options = {0};
      nir_shader *n = air_to_nir(ctx, fn->bitcode, fn->bitcode_size, fn->name, NULL, &options, &info, &error);
      CHECK(n);
      nir_lower_system_values(n);
      nir_lower_io(n, nir_var_shader_in | nir_var_shader_out, slots, nir_lower_io_use_interpolated_input_intrinsics);
      if (info.stage == MESA_SHADER_VERTEX) {
         bool ok = coverage_triangle(n);
         CHECK(ok == (strcmp(fn->name, "screen") == 0));
         full += ok;
      } else {
         struct rwa_render_shape sh = {.color_count=1};
         bool ok = coverage_replaces_color(&sh, n, info.fbfetch_targets);
         CHECK(ok == (strcmp(fn->name, "solid") == 0));
         replace += ok;
         sh.color_blend_count = 1;
         sh.color_blend[0].write_mask = 7;
         CHECK(!coverage_replaces_color(&sh, n, 0));
         sh.color_blend[0].write_mask = 15;
         sh.color_blend[0].blending_enabled = 1;
         CHECK(!coverage_replaces_color(&sh, n, 0));
      }
   }
   CHECK(full == 1 && replace == 1);
   unsigned scissor[4] = {0,0,1206,2622};
   struct rwa_draw draw = {.primitive=3, .vertex_count=3, .scissor=scissor};
   CHECK(coverage_full_draw(&draw,1206,2622));
   scissor[2]--;
   CHECK(!coverage_full_draw(&draw,1206,2622));
   draw.scissor = NULL;
   draw.vertex_start = 1;
   CHECK(!coverage_full_draw(&draw,1206,2622));
   draw.vertex_start = 0;
   draw.cull_mode = 1;
   CHECK(!coverage_full_draw(&draw,1206,2622));
   ralloc_free(ctx);
   glsl_type_singleton_decref();
   puts("full-screen load: Metal -> AIR -> NIR coverage and exclusions passed");
}
"""

if __name__ == "__main__":
    run_shader_test(METAL, HARNESS)
