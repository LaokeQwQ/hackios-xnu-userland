/* Multisample resolve orientation test, included into air_metal_test.c. */

#define RES_TEX 4
#define RES_SAMPLES 4

/* Print the probe coordinate each destination row holds, one column per pixel. */
static void
resolve_print_rows(const char *what, const float *pixels)
{
   printf("air_metal_test: resolve-yinvert: %s source rows:", what);
   for (unsigned y = 0; y < RES_TEX; y++) {
      printf("%s\nair_metal_test:   row %u:", y ? "" : " (one column per pixel)", y);
      for (unsigned x = 0; x < RES_TEX; x++) {
         const float *p = pixels + (y * RES_TEX + x) * 4;
         printf(" %.1f,%.1f", (double)p[0], (double)p[1]);
      }
   }
   printf("\n");
}

/* Every sample of one pixel receives the same centred position, so the multisample
 * resolve averages copies of one exact value. The half-pixel centres and 0/1 are exact
 * in binary floating point, which keeps this an equality test rather than a tolerance. */
static bool
resolve_matches(const float *pixels, bool inverted)
{
   bool ok = true;
   for (unsigned y = 0; y < RES_TEX; y++) {
      for (unsigned x = 0; x < RES_TEX; x++) {
         const float *p = pixels + (y * RES_TEX + x) * 4;
         /* Metal's viewport maps clip y = +1 towards memory row 0. The probe scales
          * the interpolated clip coordinate into texel units, so an ordinary resolve
          * holds H-y-0.5 in row y. A y-inverted resolve reads the source rows in the
          * opposite order and holds y+0.5 there.
          */
         const float want[4] = { x + 0.5f,
                                 inverted ? y + 0.5f : RES_TEX - y - 0.5f,
                                 0.0f, 1.0f };
         if (memcmp(p, want, sizeof(want)) != 0) {
            if (ok)
               printf("air_metal_test: resolve-yinvert: first mismatch at (%u,%u): "
                      "%.9g %.9g %.9g %.9g, want %.9g %.9g %.9g %.9g\n", x, y,
                      (double)p[0], (double)p[1], (double)p[2], (double)p[3],
                      (double)want[0], (double)want[1], (double)want[2], (double)want[3]);
            ok = false;
         }
      }
   }
   return ok;
}

/*
 * Fill a four-sample texture with an interpolated clip-space coordinate probe and
 * resolve it twice: once in Metal's ordinary row order and once with resolve_yinvert_mask
 * set. The probe modules are tools/air/resolve_probe_vertex.ll and
 * tools/air/resolve_probe_fragment.ll. Because the encoded y coordinate decreases down
 * memory rows in an ordinary render, a flipped resolve is visible as the row sequence
 * reversing. The normal resolve is the control: an implementation that never resolves,
 * always flips, or loses the coordinates fails both halves in different ways.
 *
 * softpipe cannot run this measurement because it refuses every multisample format.
 * llvmpipe is the host rasterizer here; the negative-height box and the blitter shader
 * coordinates it tests are Gallium's shared path, which is also the path freedreno
 * takes when its MSAA source cannot use the direct 2D blit.
 *
 *   air_metal_test --draw-resolve-yinvert VERTEX.bc FRAGMENT.bc
 */
static int
run_resolve_yinvert(const char *vpath, const char *fpath)
{
   struct metallib vlib = { 0 }, flib = { 0 };
   struct rwa_device *device = NULL;
   struct rwa_render *render = NULL, *single_render = NULL, *depth_render = NULL;
   struct rwa_texture *ms = NULL, *normal = NULL, *inverted = NULL;
   struct rwa_texture *single_color = NULL, *single_resolve = NULL, *single_alias = NULL;
   struct rwa_texture *partial_color = NULL, *depth_color = NULL, *depth_tex = NULL;
   struct rwa_texture *mrt0 = NULL, *mrt1 = NULL;
   struct rwa_render *mrt_render = NULL;
   struct rwa_depth_stencil *less_depth = NULL;
   int result = 1;

   if (!load_metallib(vpath, &vlib) || !load_metallib(fpath, &flib))
      goto out;
   char vname[256], fname[256];
   const uint8_t *vbitcode = NULL, *fbitcode = NULL;
   size_t vbitcode_size = 0, fbitcode_size = 0;
   if (!find_function(&vlib, "resolveProbeVertex", vname, sizeof(vname), &vbitcode,
                      &vbitcode_size) ||
       !find_function(&flib, "resolveProbeFragment", fname, sizeof(fname), &fbitcode,
                      &fbitcode_size))
      goto out;

   setenv("GALLIUM_DRIVER", "llvmpipe", 1);
   setenv("RWA_SOFTWARE", "1", 0);
   char why[WHY] = "";
   device = rwa_device_open(why, sizeof(why));
   if (!device) {
      printf("air_metal_test: resolve-yinvert: rwa_device_open: %s\n", why);
      goto out;
   }

   struct rwa_render_shape shape = {
      .color_count = 1, .sample_count = RES_SAMPLES,
   };
   shape.color_format[0] = MTL_RGBA32_FLOAT;
   struct rwa_render_info info = { 0 };
   render = rwa_render_create(device, vbitcode, vbitcode_size, "resolveProbeVertex",
                              fbitcode, fbitcode_size, "resolveProbeFragment",
                              &shape, &info, why, sizeof(why));
   if (!render) {
      printf("air_metal_test: resolve-yinvert: rwa_render_create: %s\n", why);
      goto out;
   }

   const struct rwa_texture_shape mts = {
      .pixel_format = MTL_RGBA32_FLOAT, .type = MTL_TEXTURE_TYPE_2D_MULTISAMPLE,
      .width = RES_TEX, .height = RES_TEX, .depth = 1, .array_length = 1,
      .mip_levels = 1, .sample_count = RES_SAMPLES,
      .usage = MTL_USAGE_SHADER_READ | MTL_USAGE_RENDER_TARGET,
   };
   ms = rwa_texture_create(device, &mts, why, sizeof(why));
   if (!ms) {
      printf("air_metal_test: resolve-yinvert: multisample texture: %s\n", why);
      goto out;
   }

   const struct rwa_texture_shape dts = {
      .pixel_format = MTL_RGBA32_FLOAT, .type = MTL_TEXTURE_TYPE_2D,
      .width = RES_TEX, .height = RES_TEX, .depth = 1, .array_length = 1,
      .mip_levels = 1, .sample_count = 1,
      .usage = MTL_USAGE_SHADER_READ | MTL_USAGE_RENDER_TARGET,
   };
   normal = rwa_texture_create(device, &dts, why, sizeof(why));
   inverted = rwa_texture_create(device, &dts, why, sizeof(why));
   single_color = rwa_texture_create(device, &dts, why, sizeof(why));
   single_resolve = rwa_texture_create(device, &dts, why, sizeof(why));
   single_alias = rwa_texture_create(device, &dts, why, sizeof(why));
   partial_color = rwa_texture_create(device, &dts, why, sizeof(why));
   depth_color = rwa_texture_create(device, &dts, why, sizeof(why));
   mrt0 = rwa_texture_create(device, &dts, why, sizeof(why));
   mrt1 = rwa_texture_create(device, &dts, why, sizeof(why));
   const struct rwa_texture_shape zts = {
      .pixel_format = MTL_DEPTH32_FLOAT, .type = MTL_TEXTURE_TYPE_2D,
      .width = RES_TEX, .height = RES_TEX, .depth = 1, .array_length = 1,
      .mip_levels = 1, .sample_count = 1, .usage = MTL_USAGE_RENDER_TARGET,
   };
   depth_tex = rwa_texture_create(device, &zts, why, sizeof(why));
   if (!normal || !inverted || !single_color || !single_resolve || !single_alias ||
       !partial_color || !depth_color || !depth_tex || !mrt0 || !mrt1) {
      printf("air_metal_test: resolve-yinvert: resolve texture: %s\n", why);
      goto out;
   }

   struct rwa_render_shape single_shape = {
      .color_count = 1, .sample_count = 1,
   };
   single_shape.color_format[0] = MTL_RGBA32_FLOAT;
   struct rwa_render_info single_info = { 0 };
   single_render = rwa_render_create(device, vbitcode, vbitcode_size, "resolveProbeVertex",
                                     fbitcode, fbitcode_size, "resolveProbeFragment",
                                     &single_shape, &single_info, why, sizeof(why));
   if (!single_render) {
      printf("air_metal_test: resolve-yinvert: single-sample render: %s\n", why);
      goto out;
   }
   struct rwa_render_shape depth_shape = single_shape;
   depth_shape.depth_format = MTL_DEPTH32_FLOAT;
   struct rwa_render_info depth_info = { 0 };
   depth_render = rwa_render_create(device, vbitcode, vbitcode_size, "resolveProbeVertex",
                                    fbitcode, fbitcode_size, "resolveProbeFragment",
                                    &depth_shape, &depth_info, why, sizeof(why));
   if (!depth_render) {
      printf("air_metal_test: resolve-yinvert: depth render: %s\n", why);
      goto out;
   }
   struct rwa_render_shape mrt_shape = single_shape;
   mrt_shape.color_count = 2;
   mrt_shape.color_format[1] = MTL_RGBA32_FLOAT;
   struct rwa_render_info mrt_info = { 0 };
   mrt_render = rwa_render_create(device, vbitcode, vbitcode_size, "resolveProbeVertex",
                                  fbitcode, fbitcode_size, "resolveProbeFragment",
                                  &mrt_shape, &mrt_info, why, sizeof(why));
   if (!mrt_render) {
      printf("air_metal_test: resolve-yinvert: mrt render: %s\n", why);
      goto out;
   }
   const struct rwa_depth_stencil_state ds_state = {
      .depth_compare_function = 1 /* MTLCompareFunctionLess */, .depth_write_enabled = 1,
      .front = { .compare_function = 7, .read_mask = 0xffffffff, .write_mask = 0xffffffff },
      .back  = { .compare_function = 7, .read_mask = 0xffffffff, .write_mask = 0xffffffff },
   };
   less_depth = rwa_depth_stencil_create(device, &ds_state, why, sizeof(why));
   if (!less_depth) {
      printf("air_metal_test: resolve-yinvert: depth state: %s\n", why);
      goto out;
   }

   const float clear[4] = { 0, 0, 0, 0 };
   struct rwa_texture *color[1] = { ms };
   struct rwa_texture *normal_resolve[1] = { normal };
   struct rwa_texture *inverted_resolve[1] = { inverted };
   struct rwa_draw draw = {
      .color = color, .color_count = 1, .clear_color = clear,
      .resolve = normal_resolve,
      .primitive = 4, .vertex_start = 0, .vertex_count = 4,
   };
   if (rwa_render_draw(render, &draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: normal draw: %s\n", why);
      goto out;
   }
   draw.resolve = inverted_resolve;
   draw.resolve_yinvert_mask = 1;
   if (rwa_render_draw(render, &draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: inverted draw: %s\n", why);
      goto out;
   }

   struct rwa_texture *single_source[1] = { single_color };
   struct rwa_texture *single_target[1] = { single_resolve };
   struct rwa_draw single_draw = {
      .color = single_source, .color_count = 1, .clear_color = clear,
      .resolve = single_target,
      .resolve_yinvert_mask = 1,
      .primitive = 4, .vertex_start = 0, .vertex_count = 4,
   };
   if (rwa_render_draw(single_render, &single_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: single-sample draw: %s\n", why);
      goto out;
   }
   struct rwa_texture *alias_target[1] = { single_alias };
   single_draw.color = alias_target;
   single_draw.resolve = alias_target;
   if (rwa_render_draw(single_render, &single_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: alias draw: %s\n", why);
      goto out;
   }

   /* A scissored y-inverted draw: loading the target reversed is what leaves the rows the
    * scissor does not cover holding their previous pixels. The first draw lays down the
    * normal full-screen probe; the second draws its logical top half with output yinvert,
    * which stores into the two bottom memory rows. */
   struct rwa_texture *partial_target[1] = { partial_color };
   struct rwa_draw partial_draw = {
      .color = partial_target, .color_count = 1,
      .primitive = 4, .vertex_start = 0, .vertex_count = 4,
   };
   if (rwa_render_draw(single_render, &partial_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: partial normal draw: %s\n", why);
      goto out;
   }
   const unsigned scissor[4] = { 0, 0, RES_TEX, RES_TEX / 2 };
   partial_draw.scissor = scissor;
   partial_draw.output_yinvert_mask = 1;
   if (rwa_render_draw(single_render, &partial_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: partial y-inverted draw: %s\n", why);
      goto out;
   }

   /* A y-inverted draw in a pass with a depth attachment: only the colour goes through
    * the scratch, depth belongs to this texture and keeps its rows. The first draw clears
    * depth to 1 and writes 0; the second asks for output yinvert with a Less test, so
    * every fragment is rejected and the colour must keep the first draw's rows. */
   const float one = 1.0f;
   const float depth_range[2] = { 0.25f, 0.75f };
   struct rwa_texture *depth_target[1] = { depth_color };
   struct rwa_draw depth_draw = {
      .color = depth_target, .color_count = 1, .depth = depth_tex,
      .clear_depth = &one, .depth_stencil = less_depth,
      .depth_range = depth_range,
      .primitive = 4, .vertex_start = 0, .vertex_count = 4,
   };
   if (rwa_render_draw(depth_render, &depth_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: depth draw: %s\n", why);
      goto out;
   }
   depth_draw.clear_depth = NULL;
   depth_draw.scissor = scissor;
   depth_draw.output_yinvert_mask = 1;
   if (rwa_render_draw(depth_render, &depth_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: rejected y-inverted depth draw: %s\n", why);
      goto out;
   }

   /* Two colour attachments, both marked output yInvert: attachment 0 receives the probe's
    * rows reversed, and attachment 1 -- which the fragment shader never writes -- keeps its
    * cleared value through the reversed load and store. */
   struct rwa_texture *mrt_targets[2] = { mrt0, mrt1 };
   const float mrt_clear[8] = { 1.0f, 0.0f, 0.0f, 1.0f, 0.25f, 0.5f, 0.75f, 1.0f };
   struct rwa_draw mrt_draw = {
      .color = mrt_targets, .color_count = 2,
      .clear_color = mrt_clear, .discard = 0x300u,
      .primitive = 4, .vertex_start = 0, .vertex_count = 4,
   };
   if (rwa_render_draw(mrt_render, &mrt_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: mrt clear draw: %s\n", why);
      goto out;
   }
   mrt_draw.clear_color = NULL;
   mrt_draw.discard = 0;
   mrt_draw.output_yinvert_mask = 3;
   if (rwa_render_draw(mrt_render, &mrt_draw, why, sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: mrt y-inverted draw: %s\n", why);
      goto out;
   }

   const unsigned origin[3] = { 0, 0, 0 }, extent[3] = { RES_TEX, RES_TEX, 1 };
   float normal_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float inverted_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float single_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float alias_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float partial_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float depth_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float mrt0_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   float mrt1_pixels[RES_TEX * RES_TEX * 4] = { 0 };
   if (rwa_texture_read(normal, 0, 0, origin, extent, normal_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(inverted, 0, 0, origin, extent, inverted_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(single_resolve, 0, 0, origin, extent, single_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(single_alias, 0, 0, origin, extent, alias_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(partial_color, 0, 0, origin, extent, partial_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(depth_color, 0, 0, origin, extent, depth_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(mrt0, 0, 0, origin, extent, mrt0_pixels, 0, why,
                        sizeof(why)) != 0 ||
       rwa_texture_read(mrt1, 0, 0, origin, extent, mrt1_pixels, 0, why,
                        sizeof(why)) != 0) {
      printf("air_metal_test: resolve-yinvert: readback: %s\n", why);
      goto out;
   }

   resolve_print_rows("normal resolve", normal_pixels);
   resolve_print_rows("y-inverted resolve", inverted_pixels);
   resolve_print_rows("single-sample y-inverted resolve", single_pixels);
   resolve_print_rows("single-sample alias y-inverted resolve", alias_pixels);
   resolve_print_rows("scissored output y-inverted draw", partial_pixels);
   resolve_print_rows("output y-inverted draw behind a rejected depth test", depth_pixels);
   resolve_print_rows("mrt attachment 0 with output yInvert", mrt0_pixels);
   resolve_print_rows("mrt attachment 1 untouched by the shader", mrt1_pixels);
   bool partial_ok = true;
   for (unsigned y = 0; y < RES_TEX; y++) {
      const float want_y = y < RES_TEX / 2 ? RES_TEX - y - 0.5f : y + 0.5f;
      for (unsigned x = 0; x < RES_TEX; x++) {
         const float *p = partial_pixels + (y * RES_TEX + x) * 4;
         const float want[4] = { x + 0.5f, want_y, 0.0f, 1.0f };
         if (memcmp(p, want, sizeof(want)) != 0) {
            if (partial_ok)
               printf("air_metal_test: resolve-yinvert: partial mismatch at (%u,%u): "
                      "%.9g %.9g, want %.9g %.9g\n", x, y, (double)p[0], (double)p[1],
                      (double)want[0], (double)want[1]);
            partial_ok = false;
         }
      }
   }
   bool ok = resolve_matches(normal_pixels, false) &&
             resolve_matches(inverted_pixels, true) &&
             resolve_matches(single_pixels, true) &&
             resolve_matches(alias_pixels, true) &&
             partial_ok &&
             resolve_matches(depth_pixels, false) &&
             resolve_matches(mrt0_pixels, true);
   const float mrt_want[4] = { 0.25f, 0.5f, 0.75f, 1.0f };
   for (unsigned i = 0; i < RES_TEX * RES_TEX; i++)
      ok = ok && memcmp(mrt1_pixels + i * 4, mrt_want, sizeof(mrt_want)) == 0;
   printf("air_metal_test: resolve-yinvert: %s\n", ok ? "PASS" : "FAIL");
   result = ok ? 0 : 1;

out:
   if (mrt_render)
      rwa_render_destroy(mrt_render);
   if (mrt1)
      rwa_texture_destroy(mrt1);
   if (mrt0)
      rwa_texture_destroy(mrt0);
   if (less_depth)
      rwa_depth_stencil_destroy(less_depth);
   if (depth_tex)
      rwa_texture_destroy(depth_tex);
   if (depth_color)
      rwa_texture_destroy(depth_color);
   if (partial_color)
      rwa_texture_destroy(partial_color);
   if (single_alias)
      rwa_texture_destroy(single_alias);
   if (single_resolve)
      rwa_texture_destroy(single_resolve);
   if (single_color)
      rwa_texture_destroy(single_color);
   if (inverted)
      rwa_texture_destroy(inverted);
   if (normal)
      rwa_texture_destroy(normal);
   if (ms)
      rwa_texture_destroy(ms);
   if (single_render)
      rwa_render_destroy(single_render);
   if (depth_render)
      rwa_render_destroy(depth_render);
   if (render)
      rwa_render_destroy(render);
   if (device)
      rwa_device_close(device);
   free(flib.bytes);
   free(vlib.bytes);
   return result;
}
