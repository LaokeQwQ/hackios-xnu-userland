#!/usr/bin/env python3
"""Host ASan+UBSan unit test for 32-slot varying packing, name linking,
compute [[stage_in]] rejection, and discardcheck.py (ss) regex matching.

Verifies:
  1. <= 32 varyings keep declaration-order 1-slot-per-varying behavior (component=0).
  2. > 32 varyings (40-varying tori::one and 55-varying tori::three shapes) pack into
     <= 32 vec4 slots with shared driver_location per slot and disjoint component ranges.
  3. Incompatible interpolation qualifiers (flat, no_perspective, centroid, sample,
     integer vs float, 16-bit vs 32-bit) never share a vec4 slot.
  4. Exceeding 32 packed vec4 slots returns an explicit error rather than overflowing
     past VARYING_SLOT_VAR31 into VARYING_SLOT_PATCH0.
  5. link_fragment_inputs_by_name() links packed VS outputs to shuffled/subset FS inputs
     (including asymmetric VS-packed + FS-unpacked and unmatched FS inputs), updates
     both location and location_frac, and reassigns compact per-location driver_locations.
  6. air_interface.inc rejects active compute [[stage_in]], air_metal_nircache.inc
     serializes air_varying.component with NIRC_VERSION >= 6, and discardcheck.py
     recognizes Adreno A830 (ss)/(sy)-prefixed kill/demote instructions.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
AIR_DIR = ROOT / "tools" / "mesa" / "air"
DISCARDCHECK = ROOT / "tools" / "air" / "discardcheck.py"


def extract_c_block(src: str, start_marker: str, end_marker: str) -> str:
    i = src.index(start_marker)
    j = src.index(end_marker, i)
    return src[i:j]


def build_c_harness(iface_src: str, create_src: str) -> str:
    packer_code = extract_c_block(
        iface_src,
        "#define AIR_MAX_VARYING_SLOTS 32u",
        "/* The two sides spell one semantic two ways:",
    )
    linker_code = extract_c_block(
        create_src,
        "static uint8_t\nvarying_link_interp_key(",
        "\nstatic bool\nrender_create_gallium_states(",
    )
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VARYING_SLOT_POS 0u
#define VARYING_SLOT_VAR0 32u
#define VARYING_SLOT_VAR31 63u
#define NUM_TOTAL_VARYING_SLOTS 96u
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BITFIELD64_BIT(b) (1ULL << (b))

struct air_md {{
   unsigned flags;
}};

struct air_type {{
   bool is_float;
   unsigned bits;
}};

struct air_ctx {{
   char error[256];
}};

struct air_varying {{
   const char *name;
   unsigned slot;
   unsigned component;
   unsigned components;
   bool flat, centroid, sample, no_perspective;
}};

struct air_shader_info {{
   unsigned num_varyings;
   struct air_varying *varyings;
}};

struct nir_variable_data {{
   unsigned location;
   unsigned location_frac;
   unsigned driver_location;
}};

enum glsl_base_type {{
   GLSL_TYPE_FLOAT = 0,
   GLSL_TYPE_FLOAT16 = 1,
   GLSL_TYPE_INT = 2,
   GLSL_TYPE_INT16 = 3,
}};

struct glsl_type {{
   enum glsl_base_type base_type;
}};

static inline enum glsl_base_type glsl_get_base_type(const struct glsl_type *t) {{
   return t ? t->base_type : GLSL_TYPE_FLOAT;
}}
static inline bool glsl_base_type_is_float(enum glsl_base_type bt) {{
   return bt == GLSL_TYPE_FLOAT || bt == GLSL_TYPE_FLOAT16;
}}
static inline bool glsl_base_type_is_16bit(enum glsl_base_type bt) {{
   return bt == GLSL_TYPE_FLOAT16 || bt == GLSL_TYPE_INT16;
}}

typedef struct nir_variable {{
   const struct glsl_type *type;
   struct nir_variable_data data;
   struct nir_variable *next;
}} nir_variable;

typedef struct nir_shader {{
   nir_variable *in_vars;
   unsigned num_inputs;
   struct {{
      uint64_t inputs_read;
   }} info;
}} nir_shader;

#define nir_foreach_shader_in_variable(var, sh) \\
   for (nir_variable *var = (sh)->in_vars; var != NULL; var = var->next)

static int md_key(const struct air_md *node, const char *key) {{
   if (!strcmp(key, "air.flat")) return (node->flags & 1u) ? 1 : -1;
   if (!strcmp(key, "air.no_perspective")) return (node->flags & 2u) ? 1 : -1;
   if (!strcmp(key, "air.centroid")) return (node->flags & 4u) ? 1 : -1;
   if (!strcmp(key, "air.sample")) return (node->flags & 8u) ? 1 : -1;
   return -1;
}}

static const struct air_type *air_type_scalar(const struct air_type *t) {{ return t; }}
static bool air_type_is_float(const struct air_type *t) {{ return t->is_float; }}
static unsigned air_nir_bit_size(struct air_ctx *c, const struct air_type *t) {{
   (void)c;
   return t->bits;
}}

static bool air_error(struct air_ctx *c, const char *fmt, ...) {{
   snprintf(c->error, sizeof(c->error), "%s", fmt);
   return false;
}}

{packer_code}

{linker_code}

static void test_unpacked_under_32(void) {{
   struct air_ctx c = {{ 0 }};
   struct air_varying_packer p = {{ .pack = false }};
   unsigned num_io = 1; /* slot 0 taken by VARYING_SLOT_POS */
   for (unsigned i = 0; i < 32; i++) {{
      unsigned slot = 0, comp = 99, drv = 99;
      assert(alloc_varying_slot(&c, &p, 1, 0, &num_io, &slot, &comp, &drv));
      assert(slot == VARYING_SLOT_VAR0 + i);
      assert(comp == 0);
      assert(drv == 1 + i);
   }}
   assert(num_io == 33);
   /* 33rd varying when pack=false must fail cleanly rather than overflow VAR31 */
   unsigned slot = 0, comp = 0, drv = 0;
   assert(!alloc_varying_slot(&c, &p, 1, 0, &num_io, &slot, &comp, &drv));
   assert(c.error[0] != '\\0');
}}

static void test_tori_packing_shapes(void) {{
   /* tori::one shape: 4 x vec3 + 36 x float = 40 varyings -> 12 vec4 slots */
   struct air_ctx c = {{ 0 }};
   struct air_varying_packer p = {{ .pack = true }};
   unsigned num_io = 1;
   uint8_t occ[32] = {{ 0 }};
   for (unsigned i = 0; i < 40; i++) {{
      unsigned comps = i < 4 ? 3 : 1;
      unsigned slot = 0, comp = 0, drv = 0;
      assert(alloc_varying_slot(&c, &p, comps, 0, &num_io, &slot, &comp, &drv));
      assert(slot >= VARYING_SLOT_VAR0 && slot <= VARYING_SLOT_VAR31);
      assert(comp + comps <= 4);
      unsigned s = slot - VARYING_SLOT_VAR0;
      uint8_t mask = (uint8_t)(((1u << comps) - 1u) << comp);
      assert((occ[s] & mask) == 0);
      occ[s] |= mask;
      assert(drv == 1 + s);
   }}
   assert(p.num_slots == 12);
   assert(num_io == 13);

   /* tori::three shape: 4 x vec3 + 51 x float = 55 varyings -> 16 vec4 slots */
   struct air_varying_packer p3 = {{ .pack = true }};
   unsigned num_io3 = 1;
   memset(occ, 0, sizeof(occ));
   for (unsigned i = 0; i < 55; i++) {{
      unsigned comps = i < 4 ? 3 : 1;
      unsigned slot = 0, comp = 0, drv = 0;
      assert(alloc_varying_slot(&c, &p3, comps, 0, &num_io3, &slot, &comp, &drv));
      assert(slot >= VARYING_SLOT_VAR0 && slot <= VARYING_SLOT_VAR31);
      unsigned s = slot - VARYING_SLOT_VAR0;
      uint8_t mask = (uint8_t)(((1u << comps) - 1u) << comp);
      assert((occ[s] & mask) == 0);
      occ[s] |= mask;
      assert(drv == 1 + s);
   }}
   assert(p3.num_slots == 16);
   assert(num_io3 == 17);
}}

static void test_interp_and_width_isolation(void) {{
   struct air_ctx c = {{ 0 }};
   struct air_varying_packer p = {{ .pack = true }};
   unsigned num_io = 0;
   struct air_md smooth_md = {{ 0 }}, flat_md = {{ 1 }}, nopersp_md = {{ 2 }}, cent_md = {{ 4 }};
   struct air_type f32 = {{ true, 32 }}, f16 = {{ true, 16 }}, i32 = {{ false, 32 }};

   uint8_t keys[] = {{
      varying_interp_key(&c, &smooth_md, &f32),
      varying_interp_key(&c, &flat_md, &f32),
      varying_interp_key(&c, &nopersp_md, &f32),
      varying_interp_key(&c, &cent_md, &f32),
      varying_interp_key(&c, &smooth_md, &f16),
      varying_interp_key(&c, &flat_md, &i32),
   }};
   unsigned slots[ARRAY_SIZE(keys)];
   for (unsigned i = 0; i < ARRAY_SIZE(keys); i++) {{
      unsigned comp = 99, drv = 99;
      assert(alloc_varying_slot(&c, &p, 1, keys[i], &num_io, &slots[i], &comp, &drv));
      assert(comp == 0);
      for (unsigned j = 0; j < i; j++)
         assert(slots[i] != slots[j]);
   }}
   assert(p.num_slots == ARRAY_SIZE(keys));

   /* Second smooth f16 must pack into the existing smooth f16 slot at component 1 */
   unsigned s2 = 0, c2 = 0, d2 = 0;
   assert(alloc_varying_slot(&c, &p, 1, keys[4], &num_io, &s2, &c2, &d2));
   assert(s2 == slots[4] && c2 == 1 && d2 == 4);
   assert(num_io == ARRAY_SIZE(keys));
}}

static void test_overflow_rejected(void) {{
   struct air_ctx c = {{ 0 }};
   struct air_varying_packer p = {{ .pack = true }};
   unsigned num_io = 0;
   for (unsigned i = 0; i < 32; i++) {{
      unsigned slot = 0, comp = 0, drv = 0;
      assert(alloc_varying_slot(&c, &p, 4, 0, &num_io, &slot, &comp, &drv));
   }}
   unsigned slot = 0, comp = 0, drv = 0;
   assert(!alloc_varying_slot(&c, &p, 1, 0, &num_io, &slot, &comp, &drv));
   assert(c.error[0] != '\\0');
}}

static void test_link_packed_asymmetric(void) {{
   /* VS packed 40 varyings (4 vec3 + 36 floats) into 12 slots (VAR0..VAR11).
    * FS reads 5 of them in shuffled order + 1 unmatched float + 1 flat float. */
   struct air_varying vs_vars[40];
   char vs_names[40][16];
   struct air_ctx c = {{ 0 }};
   struct air_varying_packer vp = {{ .pack = true }};
   unsigned v_io = 1;
   for (unsigned i = 0; i < 40; i++) {{
      snprintf(vs_names[i], sizeof(vs_names[i]), "v%u", i);
      unsigned comps = i < 4 ? 3 : 1;
      unsigned slot = 0, comp = 0, drv = 0;
      assert(alloc_varying_slot(&c, &vp, comps, 0, &v_io, &slot, &comp, &drv));
      vs_vars[i] = (struct air_varying) {{
         .name = vs_names[i], .slot = slot, .component = comp, .components = comps,
      }};
   }}
   struct air_shader_info vinfo = {{ .num_varyings = 40, .varyings = vs_vars }};

   /* FS is unpacked (7 <= 32 varyings): v39, v4 (shares VAR0.w with v0!), v0,
    * v5 (shares VAR1.w with v1!), v12, unmatched_smooth, unmatched_flat. */
   struct air_varying fs_vars[7] = {{
      {{ .name = "v39", .slot = VARYING_SLOT_VAR0 + 0, .component = 0, .components = 1 }},
      {{ .name = "v4",  .slot = VARYING_SLOT_VAR0 + 1, .component = 0, .components = 1 }},
      {{ .name = "v0",  .slot = VARYING_SLOT_VAR0 + 2, .component = 0, .components = 3 }},
      {{ .name = "v5",  .slot = VARYING_SLOT_VAR0 + 3, .component = 0, .components = 1 }},
      {{ .name = "v12", .slot = VARYING_SLOT_VAR0 + 4, .component = 0, .components = 1 }},
      {{ .name = "missing_s", .slot = VARYING_SLOT_VAR0 + 5, .component = 0, .components = 1 }},
      {{ .name = "missing_f", .slot = VARYING_SLOT_VAR0 + 6, .component = 0, .components = 1, .flat = true }},
   }};
   static const struct glsl_type t_f32 = {{ GLSL_TYPE_FLOAT }};
   nir_variable nodes[7];
   for (unsigned i = 0; i < 7; i++) {{
      nodes[i].type = &t_f32;
      nodes[i].data.location = fs_vars[i].slot;
      nodes[i].data.location_frac = fs_vars[i].component;
      nodes[i].data.driver_location = i;
      nodes[i].next = (i + 1 < 7) ? &nodes[i + 1] : NULL;
   }}
   nir_shader fs = {{ .in_vars = &nodes[0], .num_inputs = 7 }};
   struct air_shader_info finfo = {{ .num_varyings = 7, .varyings = fs_vars }};

   link_fragment_inputs_by_name(&fs, &finfo, &vinfo);

   /* v0 (VAR0.xyz) and v4 (VAR0.w) MUST land on the SAME slot & SAME driver_location */
   assert(nodes[2].data.location == vs_vars[0].slot && nodes[2].data.location_frac == vs_vars[0].component);
   assert(nodes[1].data.location == vs_vars[4].slot && nodes[1].data.location_frac == vs_vars[4].component);
   assert(nodes[2].data.location == nodes[1].data.location);
   assert(nodes[2].data.driver_location == nodes[1].data.driver_location);
   assert(nodes[1].data.location_frac == 3 && nodes[2].data.location_frac == 0);

   /* v39, v5, v12 must match VS exact (slot, component) */
   assert(nodes[0].data.location == vs_vars[39].slot && nodes[0].data.location_frac == vs_vars[39].component);
   assert(nodes[3].data.location == vs_vars[5].slot && nodes[3].data.location_frac == vs_vars[5].component);
   assert(nodes[4].data.location == vs_vars[12].slot && nodes[4].data.location_frac == vs_vars[12].component);

   /* missing_s and missing_f must not overlap any matched varying or mix flat/smooth */
   assert(nodes[6].data.location != nodes[5].data.location);
   assert(nodes[6].data.location != nodes[2].data.location);
   assert(fs.num_inputs < 7); /* v0 + v4 share one driver_location */
   assert((fs.info.inputs_read & BITFIELD64_BIT(nodes[0].data.location)) != 0);
   assert((fs.info.inputs_read & BITFIELD64_BIT(nodes[2].data.location)) != 0);
}}

static void test_link_unmatched_prefers_empty_and_isolates_16bit(void) {{
   static const struct glsl_type t_f32 = {{ GLSL_TYPE_FLOAT }};
   static const struct glsl_type t_f16 = {{ GLSL_TYPE_FLOAT16 }};

   /* Case 1: matched half2 at VAR0.xy + unmatched float2 with empty slots available.
    * Unmatched float2 MUST get a fresh empty slot (VAR1), NOT VAR0.zw. */
   struct air_varying vs1[1] = {{
      {{ .name = "h", .slot = VARYING_SLOT_VAR0, .component = 0, .components = 2 }},
   }};
   struct air_varying fs1[2] = {{
      {{ .name = "unmatched_f2", .slot = VARYING_SLOT_VAR0, .component = 0, .components = 2 }},
      {{ .name = "h", .slot = VARYING_SLOT_VAR0 + 1, .component = 0, .components = 2 }},
   }};
   nir_variable n1[2] = {{
      {{ .type = &t_f32, .data = {{ VARYING_SLOT_VAR0, 0, 0 }}, .next = &n1[1] }},
      {{ .type = &t_f16, .data = {{ VARYING_SLOT_VAR0 + 1, 0, 1 }}, .next = NULL }},
   }};
   nir_shader sh1 = {{ .in_vars = &n1[0], .num_inputs = 2 }};
   struct air_shader_info vi1 = {{ 1, vs1 }}, fi1 = {{ 2, fs1 }};
   link_fragment_inputs_by_name(&sh1, &fi1, &vi1);
   assert(n1[1].data.location == VARYING_SLOT_VAR0 && n1[1].data.location_frac == 0);
   assert(n1[0].data.location == VARYING_SLOT_VAR0 + 1 && n1[0].data.location_frac == 0);
   assert(n1[0].data.driver_location != n1[1].data.driver_location);

   /* Case 2: all 32 slots occupied by matched half2 (VAR0..VAR31 .xy).
    * Unmatched half2 packs into VAR0.zw; unmatched float2 must NOT pack into a half2 slot. */
   struct air_varying vs2[32];
   char names2[32][16];
   for (unsigned i = 0; i < 32; i++) {{
      snprintf(names2[i], sizeof(names2[i]), "h%u", i);
      vs2[i] = (struct air_varying){{
         .name = names2[i], .slot = VARYING_SLOT_VAR0 + i, .component = 0, .components = 2
      }};
   }}
   struct air_varying fs2[34];
   nir_variable n2[34];
   for (unsigned i = 0; i < 32; i++) {{
      fs2[i] = (struct air_varying){{
         .name = names2[31 - i], .slot = VARYING_SLOT_VAR0 + i, .component = 0, .components = 2
      }};
      n2[i] = (nir_variable){{ .type = &t_f16, .data = {{ VARYING_SLOT_VAR0 + i, 0, i }}, .next = &n2[i + 1] }};
   }}
   fs2[32] = (struct air_varying){{ .name = "extra_h2", .slot = VARYING_SLOT_VAR0, .component = 2, .components = 2 }};
   n2[32] = (nir_variable){{ .type = &t_f16, .data = {{ VARYING_SLOT_VAR0, 2, 0 }}, .next = &n2[33] }};
   fs2[33] = (struct air_varying){{ .name = "extra_f2", .slot = VARYING_SLOT_VAR0 + 1, .component = 2, .components = 2 }};
   n2[33] = (nir_variable){{ .type = &t_f32, .data = {{ VARYING_SLOT_VAR0 + 1, 2, 1 }}, .next = NULL }};

   nir_shader sh2 = {{ .in_vars = &n2[0], .num_inputs = 32 }};
   struct air_shader_info vi2 = {{ 32, vs2 }}, fi2 = {{ 34, fs2 }};
   link_fragment_inputs_by_name(&sh2, &fi2, &vi2);
   /* extra_h2 packs cleanly into VAR0.zw */
   assert(n2[32].data.location == VARYING_SLOT_VAR0 && n2[32].data.location_frac == 2);
   /* extra_f2 refused from sharing any half2 slot -> stays untouched */
   assert(fs2[33].slot == VARYING_SLOT_VAR0 + 1 && fs2[33].component == 2);
   assert(n2[33].data.location == VARYING_SLOT_VAR0 + 1 && n2[33].data.location_frac == 2);
}}

int main(void) {{
   test_unpacked_under_32();
   test_tori_packing_shapes();
   test_interp_and_width_isolation();
   test_overflow_rejected();
   test_link_packed_asymmetric();
   test_link_unmatched_prefers_empty_and_isolates_16bit();
   puts("test-air-varying-pack: all C harness tests PASS");
   return 0;
}}
"""


def main() -> int:
    iface_src = (AIR_DIR / "air_interface.inc").read_text()
    create_src = (AIR_DIR / "air_metal_render_create.inc").read_text()
    nircache_src = (AIR_DIR / "air_metal_nircache.inc").read_text()
    discard_src = DISCARDCHECK.read_text()

    # 1. Compile and execute ASan+UBSan C harness
    harness = build_c_harness(iface_src, create_src)
    with tempfile.TemporaryDirectory(prefix="air-varying-pack.") as td:
        c_path = pathlib.Path(td) / "harness.c"
        exe_path = pathlib.Path(td) / "harness"
        c_path.write_text(harness)
        subprocess.run(
            [
                "clang",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                str(c_path),
                "-o",
                str(exe_path),
            ],
            check=True,
        )
        subprocess.run([str(exe_path)], check=True)

    # 2. Verify compute [[stage_in]] rejection contract in air_interface.inc
    assert "c->nir->info.stage != MESA_SHADER_FRAGMENT" in iface_src
    assert 'air_error(c, "interface: %s in a %s shader"' in iface_src

    # 3. Verify NIRC_VERSION >= 6 and component serialization in air_metal_nircache.inc
    m = re.search(r"#define\s+NIRC_VERSION\s+(\d+)u", nircache_src)
    assert m and int(m.group(1)) >= 6, "NIRC_VERSION must be >= 6 for air_varying.component"
    assert "blob_write_uint32(blob, v->component);" in nircache_src
    assert "v->component = blob_read_uint32(blob);" in nircache_src

    # 4. Verify discardcheck.py regex matches A830 (ss)/(sy) prefixed kill & demote
    sample_a830 = "  (ss)kill p0.x\n  (sy)(ss)demote p0.x\n  kill p0.y\n  demote p0.z\n"
    m_kill = re.search(r'kills = len\(re\.findall\(r"([^"]+)"', discard_src)
    m_dem = re.search(r'demotes = len\(re\.findall\(r"([^"]+)"', discard_src)
    assert m_kill and m_dem, "discardcheck.py kill/demote regexes not found"
    assert len(re.findall(m_kill.group(1), sample_a830, re.M)) == 2
    assert len(re.findall(m_dem.group(1), sample_a830, re.M)) == 2

    print("test-air-varying-pack: all checks PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
