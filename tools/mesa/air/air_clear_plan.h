#ifndef AIR_CLEAR_PLAN_H
#define AIR_CLEAR_PLAN_H

#define RWA_MAX_COLOR_ATTACHMENTS 8

struct rwa_color_clear {
	unsigned attachment;
	unsigned write_mask;
	float rgba[4];
};

/* Legacy single-target callers supply a colour without setting a discard bit. */
static inline unsigned
rwa_explicit_clear_mask(unsigned discard, int has_clear_color)
{
	unsigned mask = (discard >> 8) & 0xffu;
	return has_clear_color ? (mask ? mask : 1u) : 0u;
}

static inline unsigned
rwa_color_clear_plan(unsigned color_count, unsigned discard, const float *clear_colors,
		     struct rwa_color_clear out[RWA_MAX_COLOR_ATTACHMENTS])
{
	if (clear_colors == 0 || out == 0 || color_count == 0) {
		return 0;
	}
	if (color_count > RWA_MAX_COLOR_ATTACHMENTS) {
		color_count = RWA_MAX_COLOR_ATTACHMENTS;
	}

	unsigned mask = rwa_explicit_clear_mask(discard, clear_colors != 0);

	unsigned count = 0;
	for (unsigned i = 0; i < color_count; i++) {
		if ((mask & (1u << i)) == 0) {
			continue;
		}
		out[count].attachment = i;
		out[count].write_mask = 0xfu << (i * 4);
		for (unsigned c = 0; c < 4; c++) {
			out[count].rgba[c] = clear_colors[i * 4 + c];
		}
		count++;
	}
	return count;
}

/*
 * Color attachments marked MTLLoadActionDontCare (discard bits 0..7) that a fragment shader
 * reads in place via framebuffer fetch ([[color(n)]], fbfetch_targets) must read zero rather
 * than stale GMEM/SYSMEM contents. Attachments already explicitly cleared are excluded so they
 * are not cleared twice; unread DontCare attachments are excluded so unused scratch targets
 * remain out of GMEM allocation.
 */
static inline unsigned
rwa_fbfetch_dontcare_mask(unsigned color_count, unsigned discard, int has_clear_color,
			  unsigned fbfetch_targets)
{
	if (color_count == 0 || fbfetch_targets == 0) {
		return 0;
	}
	if (color_count > RWA_MAX_COLOR_ATTACHMENTS) {
		color_count = RWA_MAX_COLOR_ATTACHMENTS;
	}
	unsigned bound = color_count == RWA_MAX_COLOR_ATTACHMENTS ? 0xffu : ((1u << color_count) - 1u);
	unsigned dontcare = discard & bound;
	unsigned explicit_clear = rwa_explicit_clear_mask(discard, has_clear_color);
	return dontcare & fbfetch_targets & ~explicit_clear;
}

#endif
