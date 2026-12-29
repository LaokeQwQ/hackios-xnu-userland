#include <stdio.h>

#include "air_clear_plan.h"

/* A recording pipe checks the production clear entry point without a GPU or shaders. */
#include <assert.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include "air_metal.h"
#define RWA_LOCKED
#define PIPE_MAX_COLOR_BUFS 8
#define PIPE_CLEAR_COLOR0 4u
#define PIPE_CLEAR_DEPTH 1u
#define PIPE_CLEAR_STENCIL 2u
#define PIPE_BIND_RENDER_TARGET 1u
#define PIPE_BIND_DEPTH_STENCIL 2u
#define PIPE_BIND_SAMPLER_VIEW 4u
#define PIPE_TEXTURE_2D 2u
#define PIPE_USAGE_DEFAULT 0u
#define MIN2(a,b) ((a) < (b) ? (a) : (b))
union pipe_color_union { float f[4]; unsigned ui[4]; };
struct pipe_resource {
 unsigned target, nr_samples, bind, format, refs, width0, height0, depth0, array_size, usage;
 bool heap_owned;
 float pixel[4];
 double depth;
 unsigned stencil;
};
struct pipe_surface { struct pipe_resource *texture; unsigned format, level, layer; };
struct pipe_framebuffer_state {
 unsigned nr_cbufs, width, height, samples;
 struct pipe_surface cbufs[8], zsbuf;
};
enum pipe_format {
 PIPE_FORMAT_NONE = 0,
 PIPE_FORMAT_R8G8B8A8_UNORM = 70,
 PIPE_FORMAT_R8G8B8A8_SRGB = 71,
 PIPE_FORMAT_B8G8R8A8_UNORM = 80,
 PIPE_FORMAT_B8G8R8A8_SRGB = 81,
 PIPE_FORMAT_Z32_FLOAT_S8X24_UINT = 260,
};
enum { PIPE_MASK_RGBA = 15, PIPE_MASK_S = 32, PIPE_TEX_FILTER_NEAREST = 0 };
struct pipe_blit_info {
 struct {
  struct pipe_resource *resource;
  unsigned level, format;
  struct { int x, y, z, width, height, depth; } box;
 } src, dst;
 unsigned mask, filter;
};
struct pipe_screen {
 struct pipe_resource *(*resource_create)(struct pipe_screen *, const struct pipe_resource *);
};
struct pipe_context {
 void (*blit)(struct pipe_context *, const struct pipe_blit_info *);
 void (*clear)(struct pipe_context *, unsigned, unsigned, unsigned, const void *,
               const union pipe_color_union *, double, unsigned);
 struct pipe_framebuffer_state fb;
 unsigned calls, blits;
 int last_blit_src_y, last_blit_src_h;
};
struct rwa_device { struct pipe_screen *screen; struct pipe_context *pipe; };
struct rwa_texture {
 struct rwa_device *device;
 struct pipe_resource *res;
 struct rwa_texture_shape shape;
 const char *format_name;
 unsigned first_level, first_layer, written;
 bool rgb2p_pass_open, pending_zero;
};
static void say(char *why, size_t n, const char *fmt, ...) {
 va_list ap; va_start(ap, fmt); vsnprintf(why, n, fmt, ap); va_end(ap);
}
/* This fixture exercises ordinary render targets; RGB2P has its own render tests. */
static bool rgb2p_full(unsigned format) { assert(format == 80 || format == 260); return false; }
static bool rgb2p_format(unsigned format) { assert(format == 80 || format == 260); return false; }
static unsigned rgb2p_clear_code(unsigned format, float value) {
 (void)format; (void)value; assert(false); return 0;
}
static bool texture_check_backing(const struct rwa_texture *t, const char *op, char *why, size_t n) {
 (void)op; (void)why; (void)n; return t->res != NULL;
}
enum { ML_PASS };
static unsigned folded, standalone;
static void memoryless_trace(struct rwa_texture *t, unsigned event) {
 assert(!t->pending_zero && event == ML_PASS);
 folded++;
}
static void texture_finish_zero(struct rwa_texture *t) {
 if (!t->pending_zero) return;
 memset(t->res->pixel, 0, sizeof(t->res->pixel));
 t->pending_zero = false;
 standalone++;
}
static bool texture_require_backing(struct rwa_texture *t, const char *op, char *why, size_t n) {
 if (!texture_check_backing(t, op, why, n)) return false;
 texture_finish_zero(t);
 return true;
}
static void rwa_deferred_drain_locked(struct rwa_device *d) { assert(d->pipe); }
static bool format_has_depth(unsigned f) { return f == 260; }
static bool format_has_stencil(unsigned f) { return f == 260; }
static bool attachment_shape_fits(const struct rwa_texture *t, unsigned samples,
 const char *name, char *why, size_t size) {
 (void)name; (void)why; (void)size; return t->shape.type == (samples > 1 ? 4 : 2);
}
static void pipe_surface_init(struct pipe_context *p, struct pipe_surface *s,
 struct pipe_resource *r, unsigned level, unsigned layer) {
 (void)p; s->level = level; s->layer = layer; s->texture = r; r->refs++;
}
static enum pipe_format texture_format(struct rwa_texture *t) { return (enum pipe_format)t->res->format; }
static void texture_written(struct rwa_texture *t) { t->written++; }
static unsigned g_alias_sync_calls;
static int buffer_texture_sync_aliases(struct rwa_texture *t, char *why, size_t n) {
 (void)t; (void)why; (void)n; g_alias_sync_calls++; return 0;
}
static void pipe_resource_reference(struct pipe_resource **p, struct pipe_resource *r) {
 if (r) r->refs++;
 if (*p) {
  assert((*p)->refs);
  if (--(*p)->refs == 0 && (*p)->heap_owned) free(*p);
 }
 *p = r;
}
static void state_framebuffer(struct rwa_device *d, struct pipe_framebuffer_state *fb) {
 for (unsigned i = 0; i < 8; i++) {
  pipe_resource_reference(&d->pipe->fb.cbufs[i].texture, fb->cbufs[i].texture);
 }
 pipe_resource_reference(&d->pipe->fb.zsbuf.texture, fb->zsbuf.texture);
 d->pipe->fb = *fb;
}
static void record_clear(struct pipe_context *p, unsigned mask, unsigned channels,
 unsigned stencil_mask, const void *scissor, const union pipe_color_union *c,
 double depth, unsigned stencil) {
 assert(scissor == NULL);
 if (mask & PIPE_CLEAR_DEPTH) p->fb.zsbuf.texture->depth = depth;
 if (mask & PIPE_CLEAR_STENCIL) {
  unsigned *old = &p->fb.zsbuf.texture->stencil;
  *old = (*old & ~stencil_mask) | (stencil & stencil_mask);
 }
 p->calls++;
 for (unsigned i = 0; i < 8; i++) if (mask & (PIPE_CLEAR_COLOR0 << i)) {
  assert(p->fb.cbufs[i].texture);
  for (unsigned k = 0; k < 4; k++) if (channels & (1u << (i * 4 + k)))
   p->fb.cbufs[i].texture->pixel[k] = c->f[k];
 }
}
#include "air_metal_clear.inc"

static struct pipe_resource scratch;
static bool fail_scratch;
static struct pipe_resource *create_scratch(struct pipe_screen *screen, const struct pipe_resource *t) {
 assert(screen && !scratch.refs && t->target == PIPE_TEXTURE_2D);
 assert(t->format == 80 && t->width0 == 3 && t->height0 == 5 && t->depth0 == 1 && t->array_size == 1);
 assert(t->bind == (PIPE_BIND_RENDER_TARGET | PIPE_BIND_SAMPLER_VIEW) && t->usage == PIPE_USAGE_DEFAULT);
 if (fail_scratch) return NULL;
 scratch = *t;
 scratch.refs = 1;
 return &scratch;
}
static void record_flip(struct pipe_context *p, const struct pipe_blit_info *info) {
 assert(info->src.resource != info->dst.resource && info->mask == PIPE_MASK_RGBA);
 assert(info->dst.box.height == 5 && info->src.box.width == 3 && info->dst.box.width == 3);
 if (!p->calls++) {
  assert(info->dst.resource == &scratch && info->src.box.y == 0 && info->src.box.height == 5);
 } else {
  assert(p->calls == 2 && info->src.resource == &scratch);
  assert(info->src.box.y == 5 && info->src.box.height == -5);
 }
}
static void test_in_place_y_invert(void) {
 struct pipe_context pipe = { .blit = record_flip };
 struct pipe_screen screen = { .resource_create = create_scratch };
 struct rwa_device device = { .pipe = &pipe, .screen = &screen };
 struct pipe_resource original = { .nr_samples = 1, .refs = 1, .format = 80 };
 struct rwa_texture image = { .device = &device, .res = &original,
  .shape = { .pixel_format = 80, .type = 2, .width = 3, .height = 5 } };
 struct rwa_texture *colors[] = { &image };
 struct rwa_draw pass = { .color = colors, .resolve = colors, .color_count = 1, .resolve_yinvert_mask = 1 };
 char why[160] = {0};
 fail_scratch = true;
 assert(resolve_color_attachments(&pipe, &pass, 0, why, sizeof(why)) == -1);
 assert(!pipe.calls && !image.written && !scratch.refs);
 fail_scratch = false;
 assert(!resolve_color_attachments(&pipe, &pass, 0, why, sizeof(why)));
 assert(pipe.calls == 2 && image.written == 1 && original.refs == 1 && !scratch.refs);
 assert(!resolve_color_attachments(&pipe, &pass, 1, why, sizeof(why)));
 assert(pipe.calls == 2 && image.written == 2 && !scratch.refs);
}

static void test_pass_without_draw(void) {
 struct pipe_context pipe = { .clear = record_clear };
 struct rwa_device device = { .pipe = &pipe };
 struct pipe_resource resources[2] = {
  { .nr_samples = 1, .refs = 1, .bind = PIPE_BIND_RENDER_TARGET, .pixel = {9,9,9,9} },
  { .nr_samples = 1, .refs = 1, .bind = PIPE_BIND_RENDER_TARGET, .pixel = {9,9,9,9} }
 };
 struct rwa_texture textures[2]; struct rwa_texture *colors[2];
 for (unsigned i = 0; i < 2; i++) {
  textures[i] = (struct rwa_texture){ .device = &device, .res = &resources[i],
   .shape = { .pixel_format = 80, .type = 2, .width = 4, .height = 4 } }; colors[i] = &textures[i];
 }
 float rgba[8] = {0,0,0,1, 1,0.5f,0.25f,0.75f};
 struct rwa_draw pass = {.color=colors, .color_count=2, .clear_color=rgba, .discard=3u<<8};
 char why[128];
 g_alias_sync_calls = 0;
 textures[1].pending_zero = true;
 folded = standalone = 0;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == 0);
 assert(!textures[1].pending_zero && folded == 1 && !standalone);
 assert(g_alias_sync_calls == 2);
 assert(pipe.calls == 2 && !memcmp(resources[0].pixel, rgba, 4*sizeof(float)));
 assert(!memcmp(resources[1].pixel, rgba+4, 4*sizeof(float)));
 rgba[0] = 0.75f; pass.discard = 1u << 8;
 g_alias_sync_calls = 0;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == 0);
 assert(g_alias_sync_calls == 2);
 assert(resources[0].pixel[0] == 0.75f && resources[1].pixel[0] == 1);
 unsigned calls = pipe.calls, written = textures[0].written; pass.clear_color = NULL;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == 0 && pipe.calls == calls);
 assert(textures[0].written == written);
 resources[1].nr_samples = 4; textures[1].shape.type = 4;
 textures[0].pending_zero = true;
 pass.clear_color = rgba;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == -1 && pipe.calls == calls);
 assert(textures[0].pending_zero && folded == 1 && !standalone);
 resources[1].nr_samples = 1; textures[1].shape.type = 2;
 struct rwa_device foreign = { .pipe = &pipe };
 textures[1].device = &foreign;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == -1 && pipe.calls == calls);
 textures[1].device = &device;
 pass.color_count = 9;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == -1 && pipe.calls == calls);
}

static void test_depth_view_and_references(void) {
 struct pipe_context pipe = { .clear = record_clear };
 struct rwa_device device = { .pipe = &pipe };
 struct pipe_resource resource = { .nr_samples = 1, .refs = 1,
  .bind = PIPE_BIND_DEPTH_STENCIL, .format = 260, .depth = 0.75, .stencil = 42 };
 struct rwa_texture tex = { .device = &device, .res = &resource,
  .shape = { .pixel_format = 260, .type = 2, .width = 2, .height = 2 }, .first_level = 3 };
 float depth = 0.25f; unsigned stencil = 17;
 const unsigned scissor[4] = { 1, 1, 1, 1 };
 struct rwa_draw pass = { .depth = &tex, .clear_depth = &depth, .scissor = scissor };
 char why[128];
 g_alias_sync_calls = 0;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == 0);
 assert(g_alias_sync_calls == 0);
 assert(resource.depth == 0.25 && resource.stencil == 42);
 assert(pipe.fb.zsbuf.level == 3 && pipe.fb.zsbuf.layer == 0);
 assert(pipe.fb.width == 2 && pipe.fb.height == 2 && resource.refs == 2);
 pass.clear_depth = NULL; pass.clear_stencil = &stencil;
 g_alias_sync_calls = 0;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == 0);
 assert(g_alias_sync_calls == 0);
 assert(resource.depth == 0.25 && resource.stencil == 17 && resource.refs == 2);
 state_framebuffer(&device, &(struct pipe_framebuffer_state){0});
 assert(resource.refs == 1);
}

static int
check(int condition, const char *name)
{
	if (!condition) {
		fprintf(stderr, "FAIL: %s\n", name);
		return 1;
	}
	return 0;
}

static struct pipe_resource *
stub_resource_create(struct pipe_screen *screen, const struct pipe_resource *tmpl)
{
 (void)screen;
 struct pipe_resource *r = calloc(1, sizeof(*r));
 assert(r);
 *r = *tmpl;
 r->refs = 1;
 r->heap_owned = true;
 return r;
}

static void
record_blit(struct pipe_context *p, const struct pipe_blit_info *info)
{
 p->blits++;
 p->last_blit_src_y = info->src.box.y;
 p->last_blit_src_h = info->src.box.height;
}

static void
test_inplace_yinvert_resolve(void)
{
 struct pipe_screen screen = { .resource_create = stub_resource_create };
 struct pipe_context pipe = { .clear = record_clear, .blit = record_blit };
 struct rwa_device device = { .screen = &screen, .pipe = &pipe };
 struct pipe_resource res = { .nr_samples = 1, .refs = 1, .bind = PIPE_BIND_RENDER_TARGET, .format = 80 };
 struct rwa_texture tex = { .device = &device, .res = &res,
  .shape = { .pixel_format = 80, .type = 2, .width = 4, .height = 6 } };
 struct rwa_texture *colors[1] = { &tex };
 struct rwa_texture *resolves[1] = { &tex };
 float rgba[4] = { 0.25f, 0.5f, 0.75f, 1.0f };
 struct rwa_draw pass = {
  .color = colors, .resolve = resolves, .color_count = 1,
  .clear_color = rgba, .discard = 1u << 8, .resolve_yinvert_mask = 1u,
 };
 char why[128];
 g_alias_sync_calls = 0;
 assert(rwa_render_clear(&device, &pass, why, sizeof(why)) == 0);
 assert(g_alias_sync_calls == 1);
 assert(pipe.blits == 2 && pipe.last_blit_src_y == 6 && pipe.last_blit_src_h == -6);
 state_framebuffer(&device, &(struct pipe_framebuffer_state){0});
 assert(res.refs == 1);
}

static void
test_fbfetch_dontcare_zero_clear(void)
{
 struct pipe_context pipe = { .clear = record_clear };
 struct rwa_device device = { .pipe = &pipe };
 struct pipe_resource res[2] = {
  { .nr_samples = 1, .refs = 1, .bind = PIPE_BIND_RENDER_TARGET, .format = PIPE_FORMAT_B8G8R8A8_UNORM, .pixel = {9,8,7,6} },
  { .nr_samples = 1, .refs = 1, .bind = PIPE_BIND_RENDER_TARGET, .format = PIPE_FORMAT_B8G8R8A8_UNORM, .pixel = {5,4,3,2} },
 };
 struct rwa_texture tex[2] = {
  { .device = &device, .res = &res[0], .shape = { .pixel_format = 80, .type = 2, .width = 4, .height = 4 } },
  { .device = &device, .res = &res[1], .shape = { .pixel_format = 80, .type = 2, .width = 4, .height = 4 } },
 };
 struct rwa_texture *colors[2] = { &tex[0], &tex[1] };
 struct pipe_framebuffer_state fb = { .samples = 1, .nr_cbufs = 2, .width = 4, .height = 4 };
 pipe_surface_init(&pipe, &fb.cbufs[0], &res[0], 0, 0);
 pipe_surface_init(&pipe, &fb.cbufs[1], &res[1], 0, 0);
 state_framebuffer(&device, &fb);
 pipe_resource_reference(&fb.cbufs[0].texture, NULL);
 pipe_resource_reference(&fb.cbufs[1].texture, NULL);
 struct rwa_draw pass = { .color = colors, .color_count = 2, .discard = 3 };
 folded = standalone = 0;
 tex[1].pending_zero = true;
 assert(!prepare_memoryless_color(&pass, 0, 4, 4, 0xf, 0));
 assert(!prepare_memoryless_color(&pass, 1, 4, 4, 0xf, 0));
 assert(!prepare_memoryless_color(&pass, 1, 3, 4, 0xf, 0));
 assert(tex[1].pending_zero && !standalone);
 assert(prepare_memoryless_color(&pass, 1, 4, 4, 0xf, 2) == 2);
 unsigned initial = prepare_memoryless_color(&pass, 1, 4, 4, 0xf0, 0);
 assert(initial == 2 && tex[1].pending_zero);
 clear_fbfetch_dontcare_attachments(&pipe, &pass,
   initial | rwa_fbfetch_dontcare_mask(2, pass.discard, false, 2));
 assert(pipe.calls == 1 && folded == 1 && !standalone && !tex[1].pending_zero);
 assert(res[0].pixel[0] == 9.0f && res[0].pixel[3] == 6.0f);
 assert(res[1].pixel[0] == 0.0f && res[1].pixel[1] == 0.0f &&
        res[1].pixel[2] == 0.0f && res[1].pixel[3] == 0.0f);
 /* A continuation after a batch split must see the previous draw. */
 pass.discard = 0;
 res[1].pixel[0] = 0.75f;
 assert(!prepare_memoryless_color(&pass, 1, 4, 4, 0xf0, 0));
 assert(!standalone && res[1].pixel[0] == 0.75f);
 /* An initial Load, a smaller framebuffer and a flipped pass require backing. */
 tex[1].pending_zero = true;
 assert(!prepare_memoryless_color(&pass, 1, 4, 4, 0xf0, 0));
 assert(standalone == 1 && res[1].pixel[0] == 0);
 tex[1].pending_zero = true;
 pass.discard = 2;
 assert(!prepare_memoryless_color(&pass, 1, 3, 4, 0xf0, 0) && standalone == 2);
 tex[1].pending_zero = true;
 pass.output_yinvert_mask = 2;
 assert(!prepare_memoryless_color(&pass, 1, 4, 4, 0, 0) && standalone == 3);
 struct rwa_texture *resolves[] = { NULL, &tex[0] };
 pass.output_yinvert_mask = 0;
 pass.resolve = resolves;
 tex[0].pending_zero = tex[1].pending_zero = true;
 assert(!prepare_memoryless_color(&pass, 1, 4, 4, 0, 0) && standalone == 4);
 char why[128];
 assert(!resolve_color_attachments(&pipe, &pass, 0, why, sizeof(why)) && standalone == 5);
 state_framebuffer(&device, &(struct pipe_framebuffer_state){0});
 assert(res[0].refs == 1 && res[1].refs == 1);
}

int
main(void)
{
	test_in_place_y_invert();
	test_pass_without_draw();
	test_depth_view_and_references();
	test_inplace_yinvert_resolve();
	test_fbfetch_dontcare_zero_clear();
	const float colors[8][4] = {
		{ 0.1f, 0.2f, 0.3f, 0.4f },
		{ 0.8f, 0.7f, 0.6f, 0.5f },
	};
	struct rwa_color_clear calls[RWA_MAX_COLOR_ATTACHMENTS];
	int failed = 0;
	unsigned count = rwa_color_clear_plan(2, 3u << 8, &colors[0][0], calls);
	failed |= check(count == 2, "two clear attachments produce two calls");
	failed |= check(calls[0].attachment == 0 && calls[0].write_mask == 0xfu,
			"first attachment mask");
	failed |= check(calls[1].attachment == 1 && calls[1].write_mask == 0xf0u,
			"second attachment mask");
	failed |= check(calls[0].rgba[0] == 0.1f && calls[0].rgba[3] == 0.4f,
			"first attachment color");
	failed |= check(calls[1].rgba[0] == 0.8f && calls[1].rgba[3] == 0.5f,
			"second attachment color");

	count = rwa_color_clear_plan(2, 2u << 8, &colors[0][0], calls);
	failed |= check(count == 1 && calls[0].attachment == 1 && calls[0].rgba[0] == 0.8f,
			"partial clear preserves attachment index and color");

	count = rwa_color_clear_plan(2, 0, &colors[0][0], calls);
	failed |= check(count == 1 && calls[0].attachment == 0 && calls[0].rgba[0] == 0.1f,
			"legacy single-color clear targets attachment zero");

	count = rwa_color_clear_plan(2, 3u << 8, NULL, calls);
	failed |= check(count == 0, "load pass creates no color clear calls");
	const float opaque_black[8][4] = {
		{ 0, 0, 0, 1 }, { 0, 0, 0, 1 }, { 0, 0, 0, 1 }, { 0, 0, 0, 1 },
		{ 0, 0, 0, 1 }, { 0, 0, 0, 1 }, { 0, 0, 0, 1 }, { 0, 0, 0, 1 },
	};
	count = rwa_color_clear_plan(8, 0xff00u, &opaque_black[0][0], calls);
	failed |= check(count == 8, "all eight clear attachments are retained");
	for (unsigned i = 0; i < count; i++) {
		failed |= check(calls[i].attachment == i && calls[i].write_mask == (0xfu << (4 * i)),
				"each attachment has its own write mask");
		failed |= check(calls[i].rgba[3] == 1.0f, "opaque black alpha remains opaque");
	}
	count = rwa_color_clear_plan(8, 0x8000u, &opaque_black[0][0], calls);
	failed |= check(count == 1 && calls[0].attachment == 7 && calls[0].write_mask == 0xf0000000u,
			"sparse last attachment clear");
	count = rwa_color_clear_plan(2, 0x8000u, &colors[0][0], calls);
	failed |= check(count == 0, "clear mask outside the active attachments is ignored");
	count = rwa_color_clear_plan(0, 0xff00u, &colors[0][0], calls);
	failed |= check(count == 0, "no color attachments produce no clears");
	count = rwa_color_clear_plan(1, 1u, NULL, calls);
	failed |= check(count == 0, "DontCare without Clear produces no clear operation");

	/* rwa_fbfetch_dontcare_mask(): zero-clear ONLY DontCare attachments read by fbfetch */
	failed |= check(rwa_fbfetch_dontcare_mask(3, 0x6u, 0, 0x0u) == 0u,
			"unread DontCare attachments stay out of GMEM clear mask");
	failed |= check(rwa_fbfetch_dontcare_mask(3, 0x6u, 0, 0x7u) == 0x6u,
			"DontCare attachments read via fbfetch are promoted to zero-clear");
	failed |= check(rwa_fbfetch_dontcare_mask(3, 0x6u, 0, 0x2u) == 0x2u,
			"only fbfetch-read DontCare attachment is cleared, unread neighbor stays excluded");
	failed |= check(rwa_fbfetch_dontcare_mask(3, 0x6u | (0x2u << 8), 1, 0x7u) == 0x4u,
			"already-cleared attachment is not double-cleared");
	failed |= check(rwa_fbfetch_dontcare_mask(3, 0x1u, 1, 0x1u) == 0u,
			"legacy single-color Clear on attachment 0 suppresses fbfetch DontCare clear");
	failed |= check(rwa_fbfetch_dontcare_mask(3, 0x0u, 0, 0x7u) == 0u,
			"Load attachments are never zero-cleared");
	failed |= check(rwa_fbfetch_dontcare_mask(2, 0xffu, 0, 0xffu) == 0x3u,
			"mask is clamped to bound color_count");
	failed |= check(rwa_fbfetch_dontcare_mask(0, 0xffu, 0, 0xffu) == 0u,
			"zero color_count yields empty mask");
	if (!failed) {
		puts("air clear plan tests passed");
	}
	return failed ? 1 : 0;
}
