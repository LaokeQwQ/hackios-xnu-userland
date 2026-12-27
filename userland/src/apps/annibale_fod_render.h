/*
 * annibale_fod_render.h - Shared CoreGraphics / CoreAnimation visual style geometry
 * and palette helpers for the under-display indicator styles:
 *   0: Classic Fingerprint Glyph (K90 ultrasonic wave ring + 7 concentric ridges)
 *   1: Minimal Ring / Liquid Glass (iOS 26 specular frosted glass ring + inner hairline)
 *   2: Soft Halo Dot (ambient core dot + dual feathered radial halo rings)
 *   3: Hidden / Off (visual layers hidden; biometric sensor target remains active)
 *   4: Liquid Glass (translucent lens with directional highlights)
 *
 * The control app and the lock-screen indicator share the lens pixels.
 */
#ifndef ANNIBALE_FOD_RENDER_H
#define ANNIBALE_FOD_RENDER_H

#include "annibale_settings_core.h"

#include <CoreGraphics/CoreGraphics.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define ANN_FOD_BASE_BOX_PT     88.0
#define ANN_FOD_BASE_CENTER_PT  44.0

struct ann_fod_rgba {
	double r, g, b, a;
};

struct ann_fod_palette {
	struct ann_fod_rgba accent;       /* primary stroke / glyph */
	struct ann_fod_rgba highlight;    /* pressed / bright specular rim */
	struct ann_fod_rgba shadow;       /* subtle glow shadow */
};

static inline struct ann_fod_palette
ann_fod_palette_for(uint32_t preset)
{
	switch (preset) {
	case ANN_FOD_COLOR_WHITE:
	default:
		return (struct ann_fod_palette){
			.accent    = { 0.94, 0.96, 0.99, 1.0 },
			.highlight = { 1.00, 1.00, 1.00, 1.0 },
			.shadow    = { 0.72, 0.78, 0.88, 1.0 },
		};
	case ANN_FOD_COLOR_BLUE:
		return (struct ann_fod_palette){
			.accent    = { 0.16, 0.56, 1.00, 1.0 },
			.highlight = { 0.48, 0.78, 1.00, 1.0 },
			.shadow    = { 0.05, 0.25, 0.65, 1.0 },
		};
	case ANN_FOD_COLOR_EMERALD:
		return (struct ann_fod_palette){
			.accent    = { 0.18, 0.84, 0.54, 1.0 },
			.highlight = { 0.48, 0.96, 0.72, 1.0 },
			.shadow    = { 0.04, 0.42, 0.24, 1.0 },
		};
	case ANN_FOD_COLOR_AMBER:
		return (struct ann_fod_palette){
			.accent    = { 0.98, 0.72, 0.20, 1.0 },
			.highlight = { 1.00, 0.86, 0.50, 1.0 },
			.shadow    = { 0.52, 0.30, 0.02, 1.0 },
		};
	case ANN_FOD_COLOR_CYAN:
		return (struct ann_fod_palette){
			.accent    = { 0.05, 0.65, 0.91, 1.0 },
			.highlight = { 0.49, 0.83, 0.99, 1.0 },
			.shadow    = { 0.01, 0.35, 0.55, 1.0 },
		};
	}
}

static inline void
ann_fod_add_arc(CGMutablePathRef path, double cx, double cy, double rx, double ry, double a0, double a1)
{
	const int steps = 24;
	for (int i = 0; i <= steps; i++) {
		double t = a0 + (a1 - a0) * ((double)i / (double)steps);
		double px = cx + rx * cos(t);
		double py = cy + ry * sin(t);
		if (i == 0) {
			CGPathMoveToPoint(path, NULL, (CGFloat)px, (CGFloat)py);
		} else {
			CGPathAddLineToPoint(path, NULL, (CGFloat)px, (CGFloat)py);
		}
	}
}

/* Style 0: Classic concentric ultrasonic fingerprint ridge arches (matches inject_sb26_fod.c). */
static inline CGPathRef
ann_fod_create_classic_ridges_path(void)
{
	CGMutablePathRef p = CGPathCreateMutable();
	if (p == NULL) {
		return NULL;
	}
	const double cx = ANN_FOD_BASE_CENTER_PT;
	const double cy = ANN_FOD_BASE_CENTER_PT + 2.5;
	ann_fod_add_arc(p, cx, cy + 1.0,  3.2,  4.8, -1.08 * M_PI,  0.08 * M_PI);
	ann_fod_add_arc(p, cx, cy + 0.5,  6.8,  8.6, -1.10 * M_PI,  0.10 * M_PI);
	ann_fod_add_arc(p, cx, cy,       10.5, 12.4, -1.08 * M_PI, -0.18 * M_PI);
	ann_fod_add_arc(p, cx, cy,       10.5, 12.4, -0.04 * M_PI,  0.16 * M_PI);
	ann_fod_add_arc(p, cx, cy - 0.5, 14.2, 16.0, -0.92 * M_PI, -0.08 * M_PI);
	ann_fod_add_arc(p, cx, cy - 6.5, 11.5, 11.0,  0.22 * M_PI,  0.78 * M_PI);
	ann_fod_add_arc(p, cx, cy - 1.0, 17.8, 19.4, -0.78 * M_PI, -0.22 * M_PI);
	return p;
}

/* Style 1: Minimal Ring / Liquid Glass inner accent ring + top specular arc. */
static inline CGPathRef
ann_fod_create_glass_inner_path(void)
{
	CGMutablePathRef p = CGPathCreateMutable();
	if (p == NULL) {
		return NULL;
	}
	const double c = ANN_FOD_BASE_CENTER_PT;
	/* Crisp inner glass ring (r=21 pt) + subtle top-left specular crescent (r=25.5 pt). */
	CGPathAddEllipseInRect(p, NULL, CGRectMake(c - 21.0, c - 21.0, 42.0, 42.0));
	ann_fod_add_arc(p, c, c, 25.5, 25.5, -0.82 * M_PI, -0.18 * M_PI);
	return p;
}

/* Style 2: Soft Halo Dot luminous center disc (r=7.5 pt) + mid feathered ring (r=17 pt). */
static inline CGPathRef
ann_fod_create_halo_core_path(void)
{
	const double c = ANN_FOD_BASE_CENTER_PT;
	return CGPathCreateWithEllipseInRect(CGRectMake(c - 7.5, c - 7.5, 15.0, 15.0), NULL);
}

static inline CGPathRef
ann_fod_create_disc_path(double radius)
{
	const double c = ANN_FOD_BASE_CENTER_PT;
	return CGPathCreateWithEllipseInRect(CGRectMake(c - radius, c - radius, radius * 2.0, radius * 2.0), NULL);
}

#define ANN_FOD_GLASS_PX 264

static inline float
ann_fod_glass_band(float distance, float width)
{
	float u = distance / width;
	float weight = fmaxf(0.0f, 1.0f - u * u);
	return weight * weight;
}

/* Top-down premultiplied RGBA. Shade the rim in points so the preview and the
 * lock screen share the same optical center and highlight widths. */
static inline void
ann_fod_draw_liquid_glass(uint8_t *rgba, uint32_t preset, bool pressed)
{
	const struct ann_fod_palette pal = ann_fod_palette_for(preset);
	const float tint[3] = { (float)pal.accent.r, (float)pal.accent.g, (float)pal.accent.b };
	const float depth[3] = { (float)pal.shadow.r, (float)pal.shadow.g, (float)pal.shadow.b };
	const float radius = 28.0f;
	memset(rgba, 0, ANN_FOD_GLASS_PX * ANN_FOD_GLASS_PX * 4);
	for (int y = 0; y < ANN_FOD_GLASS_PX; y++) {
		float dy = (y + 0.5f) / 3.0f - ANN_FOD_BASE_CENTER_PT;
		for (int x = 0; x < ANN_FOD_GLASS_PX; x++) {
			float dx = (x + 0.5f) / 3.0f - ANN_FOD_BASE_CENTER_PT;
			float r2 = dx * dx + dy * dy;
			if (r2 > 35.0f * 35.0f) continue;
			float edge = radius - sqrtf(r2);
			float inside = fminf(1.0f, fmaxf(0.0f, 0.5f + 3.0f * edge));
			float light = (-0.6f * dx - 0.8f * dy) / radius;
			float key = fmaxf(0.0f, light);
			float bounce = fmaxf(0.0f, (0.32f * dx + 0.94f * dy) / radius);
			float shine = key * key * key * key;
			float glint = bounce * bounce * bounce * bounce;

			float shade = 0.14f * ann_fod_glass_band(edge + 0.7f - 1.6f * light, 4.7f)
			            + (0.28f + 0.17f * shine) * ann_fod_glass_band(edge + 0.13f, 0.66f);
			float body = inside * ((pressed ? 0.080f : 0.028f) + 0.09f * key * key
			           + (pressed ? 0.49f : 0.29f) * ann_fod_glass_band(edge - 1.2f, 2.0f + 3.5f * glint));
			float dark = inside * (0.13f + 0.45f * shine) * ann_fod_glass_band(edge - 2.0f, 2.8f);
			float rim = (0.22f + 0.94f * shine + 0.62f * glint)
			          * ann_fod_glass_band(edge - 0.43f - 0.24f * shine, 0.43f + 0.88f * shine);
			float inner = (0.045f + 0.95f * glint) * ann_fod_glass_band(edge - 1.2f - 2.7f * glint, 0.57f + 0.95f * glint);
			float arc = (-0.25f * dx - dy - 0.017f * dx * dx) / radius;
			float gleam = inside * key * key * ann_fod_glass_band(edge - 3.1f, 1.0f) * 0.36f;
			gleam += inside * (pressed ? 0.16f : 0.085f) * ann_fod_glass_band(arc - 0.72f, 0.57f);
			/* The reflected highlight shifts toward the center under pressure. */
			float caustic = ann_fod_glass_band(dx - (pressed ? 2.0f : 8.0f), 8.0f);
			gleam += inside * caustic * glint * ann_fod_glass_band(edge - 4.7f + 0.03f * dx, 2.5f) * 0.65f;
			gleam += inside * shine * shine * ann_fod_glass_band(edge - 1.4f, 1.5f) * 0.38f;
			float white = fminf(1.0f, (rim + inner + gleam) * (pressed ? 1.24f : 1.0f));
			float color = (1.0f - white) * (1.0f - dark) * body;
			float shadow = (1.0f - white) * (dark + (1.0f - dark) * (1.0f - body) * shade);
			uint8_t *p = rgba + 4 * (y * ANN_FOD_GLASS_PX + x);
			for (int i = 0; i < 3; i++) {
				float component = white + tint[i] * color + depth[i] * 0.16f * shadow;
				p[i] = (uint8_t)(component * 255.0f + 0.5f);
			}
			p[3] = (uint8_t)((white + color + shadow) * 255.0f + 0.5f);
		}
	}
}

static inline CGImageRef
ann_fod_create_liquid_glass(uint32_t preset, bool pressed)
{
	CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
	if (!space) return NULL;
	CGContextRef context = CGBitmapContextCreate(NULL, ANN_FOD_GLASS_PX, ANN_FOD_GLASS_PX,
	    8, ANN_FOD_GLASS_PX * 4, space, kCGBitmapByteOrder32Big | kCGImageAlphaPremultipliedLast);
	CGColorSpaceRelease(space);
	if (!context) return NULL;
	ann_fod_draw_liquid_glass((uint8_t *)CGBitmapContextGetData(context), preset, pressed);
	CGImageRef image = CGBitmapContextCreateImage(context);
	CGContextRelease(context);
	return image;
}

static inline const char *
ann_fod_style_title(uint32_t style)
{
	switch (style) {
	case ANN_FOD_STYLE_CLASSIC:      return "经典指纹纹路";
	case ANN_FOD_STYLE_MINIMAL_RING: return "极简液态玻璃环";
	case ANN_FOD_STYLE_SOFT_HALO:    return "柔光定位点";
	case ANN_FOD_STYLE_HIDDEN:       return "隐藏图标";
	default:
	case ANN_FOD_STYLE_LIQUID_GLASS: return "液态玻璃";
	}
}

static inline const char *
ann_fod_style_subtitle(uint32_t style)
{
	switch (style) {
	case ANN_FOD_STYLE_CLASSIC:      return "同心指纹脊线与超声波扩散脉冲";
	case ANN_FOD_STYLE_MINIMAL_RING: return "通透磨砂光环配细微高光描边";
	case ANN_FOD_STYLE_SOFT_HALO:    return "柔和中心光点与双层羽化外晕";
	case ANN_FOD_STYLE_HIDDEN:       return "不显示界面图标，指纹解锁仍保持可用";
	default:
	case ANN_FOD_STYLE_LIQUID_GLASS: return "通透中心与细薄亮边，按压时高光增强";
	}
}

static inline const char *
ann_fod_color_title(uint32_t preset)
{
	switch (preset) {
	case ANN_FOD_COLOR_CYAN:    return "超声波青";
	default:
	case ANN_FOD_COLOR_WHITE:   return "纯白";
	case ANN_FOD_COLOR_BLUE:    return "系统蓝";
	case ANN_FOD_COLOR_EMERALD: return "翠绿";
	case ANN_FOD_COLOR_AMBER:   return "琥珀";
	}
}

#endif /* ANNIBALE_FOD_RENDER_H */
