/* SPDX-License-Identifier: MIT
 * Prove coverage at pipeline creation. A full scissor alone says nothing
 * about the vertices. Restrict clip positions to exact, small integers
 * computed from vertex_id, independent of buffers and dynamic parameters.
 */
static bool
coverage_scalar(nir_scalar s, unsigned id, unsigned *budget, nir_const_value *out)
{
   if (!*budget)
      return false;
   --*budget;
   s = nir_scalar_chase_movs(s);
   if (nir_scalar_is_const(s)) {
      out->u32 = (uint32_t)nir_scalar_as_uint(s);
      return true;
   }
   if (nir_scalar_is_intrinsic(s) && nir_scalar_intrinsic_op(s) == nir_intrinsic_load_vertex_id) {
      out->u32 = id;
      return true;
   }
   if (!nir_scalar_is_alu(s))
      return false;
   nir_op op = nir_scalar_alu_op(s);
   switch (op) {
   case nir_op_ishl: case nir_op_ushr: case nir_op_iand:
   case nir_op_u2f32: case nir_op_u2u32: case nir_op_ieq:
   case nir_op_fadd: case nir_op_fmul: case nir_op_bcsel:
      break;
   default:
      return false;
   }
   nir_scalar a = nir_scalar_chase_alu_src(s, 0);
   nir_const_value x, y;
   if (!coverage_scalar(a, id, budget, &x))
      return false;
   if (op == nir_op_bcsel)
      return coverage_scalar(nir_scalar_chase_alu_src(s, x.u32 ? 1 : 2), id, budget, out);
   if (op == nir_op_u2u32 && a.def->bit_size >= 32) {
      out->u32 = x.u32;
      return true;
   }
   if (a.def->bit_size != 32)
      return false;
   if (op == nir_op_u2f32 && x.u32 <= 4) {
      out->f32 = (float)x.u32;
      return true;
   }
   if (nir_op_infos[op].num_inputs != 2)
      return false;
   nir_scalar b = nir_scalar_chase_alu_src(s, 1);
   if (b.def->bit_size != 32 || !coverage_scalar(b, id, budget, &y))
      return false;
   switch (op) {
   case nir_op_ieq: out->u32 = x.u32 == y.u32; return true;
   case nir_op_iand: out->u32 = x.u32 & y.u32; return true;
   case nir_op_ishl: out->u32 = x.u32 << (y.u32 & 31); return true;
   case nir_op_ushr: out->u32 = x.u32 >> (y.u32 & 31); return true;
   case nir_op_fadd: case nir_op_fmul:
      if (!(fabsf(x.f32) <= 4 && fabsf(y.f32) <= 4) ||
          truncf(x.f32) != x.f32 || truncf(y.f32) != y.f32)
         return false;
      out->f32 = op == nir_op_fadd ? x.f32 + y.f32 : x.f32 * y.f32;
      return true;
   default: return false;
   }
}

/* The regular hardware stages have already passed nir_lower_io. Reject
 * conditional writes, kill/demote, sample masks and additional outputs. */
static nir_def *
coverage_output(nir_shader *shader, unsigned location)
{
   nir_function_impl *impl = nir_shader_get_entrypoint(shader);
   if (nir_start_block(impl) != nir_impl_last_block(impl))
      return NULL;
   nir_def *out = NULL;
   nir_foreach_instr(instr, nir_start_block(impl)) {
      if (instr->type == nir_instr_type_call || instr->type == nir_instr_type_jump)
         return NULL;
      if (instr->type != nir_instr_type_intrinsic)
         continue;
      nir_intrinsic_instr *in = nir_instr_as_intrinsic(instr);
      if (in->intrinsic == nir_intrinsic_store_output) {
         nir_io_semantics io = nir_intrinsic_io_semantics(in);
         if (io.location != location) {
            if (shader->info.stage == MESA_SHADER_VERTEX && io.location >= VARYING_SLOT_VAR0)
               continue;
            return NULL;
         }
         if (out || io.dual_source_blend_index || nir_intrinsic_component(in) ||
             nir_intrinsic_write_mask(in) != 0xf || !nir_src_is_const(in->src[1]) ||
             nir_src_as_uint(in->src[1]) != 0)
            return NULL;
         out = in->src[0].ssa;
      } else if (in->intrinsic != nir_intrinsic_nop &&
                 (in->intrinsic == nir_intrinsic_load_output ||
                  !(nir_intrinsic_infos[in->intrinsic].flags & NIR_INTRINSIC_CAN_ELIMINATE))) {
         return NULL;
      }
   }
   return out;
}

static bool
coverage_triangle(nir_shader *vs)
{
   nir_def *pos = coverage_output(vs, VARYING_SLOT_POS);
   if (!pos || pos->bit_size != 32 || pos->num_components != 4)
      return false;
   /* The three vertices must be (-1,-1), (3,-1), (-1,3), in any order. */
   unsigned mask = 0, budget = 192;
   for (unsigned v = 0; v < 3; v++) {
      nir_const_value p[4];
      for (unsigned c = 0; c < 4; c++)
         if (!coverage_scalar(nir_get_scalar(pos, c), v, &budget, &p[c]))
            return false;
      if (p[3].f32 != 1 || p[2].f32 != 0)
         return false;
      if (p[0].f32 == -1 && p[1].f32 == -1) mask |= 1;
      if (p[0].f32 ==  3 && p[1].f32 == -1) mask |= 2;
      if (p[0].f32 == -1 && p[1].f32 ==  3) mask |= 4;
   }
   return mask == 7;
}

static bool
coverage_replaces_color(const struct rwa_render_shape *shape, nir_shader *fs, unsigned fetch)
{
   return shape->color_count && !shape->depth_format && !shape->stencil_format &&
          shape->sample_count <= 1 && !shape->rasterization_disabled && !shape->opengl_mode_enabled &&
          !shape->clip_distance_enable_mask && !shape->alpha_test_enabled && !shape->logic_operation_enabled &&
          !shape->alpha_to_coverage_enabled && !fetch &&
          (!shape->color_blend_count || (!shape->color_blend[0].blending_enabled &&
                                         shape->color_blend[0].write_mask == 15)) &&
          coverage_output(fs, FRAG_RESULT_DATA0) != NULL;
}

static bool
coverage_full_draw(const struct rwa_draw *draw, unsigned w, unsigned h)
{
   const float *v = draw->viewport;
   const unsigned *s = draw->scissor;
   return draw->primitive == 3 && draw->vertex_start == 0 && draw->vertex_count == 3 &&
          !draw->index_buffer && draw->instance_count <= 1 && !draw->depth_stencil &&
          !draw->pass_opengl_mode_enabled && !draw->viewport_transform_disabled &&
          !draw->cull_mode && !draw->triangle_fill_mode &&
          (!draw->depth_range || (draw->depth_range[0] == 0 && draw->depth_range[1] == 1)) &&
          (!v || (v[0] == 0 && v[1] == 0 && v[2] == w && v[3] == h)) &&
          (!s || (s[0] == 0 && s[1] == 0 && s[2] == w && s[3] == h));
}
