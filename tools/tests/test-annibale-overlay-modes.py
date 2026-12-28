#!/usr/bin/env python3
"""Host-only settings checks for the four HUD modes and island preview advice."""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


APPS = Path(__file__).resolve().parents[2] / "userland/src/apps"
HARNESS = r"""
#include <assert.h>
#include <string.h>
#include "annibale_settings_core.h"

static void modes(void)
{
    struct ann_settings_state st, loaded;
    ann_settings_init_defaults(&st);
    int id = ANN_SET_FB_OVERLAY;
    const struct ann_setting_desc *desc = ann_settings_find("fb_overlay");
    assert(desc && desc->id == ANN_SET_FB_OVERLAY && desc->default_val == 0);
    assert(!ann_setting_value_valid(desc, -1) && !ann_setting_value_valid(desc, 4));
    assert(ann_overlay_items(1, 0) == 255 && ann_overlay_items(2, 0) == 225);

    assert(ann_settings_set_value(&st, ANN_SET_FB_OVERLAY_ITEMS, 5));
    for (int mode = 0; mode < 4; mode++) {
        assert(ann_settings_set_value(&st, ANN_SET_FB_OVERLAY, mode));
        char xml[16384];
        assert(ann_settings_serialize_plist(&st, xml, sizeof(xml)) > 0);
        assert(ann_settings_parse_plist(xml, strlen(xml), &loaded));
        assert(loaded.values[id] == mode && loaded.values[ANN_SET_FB_OVERLAY_ITEMS] == 5);
    }
}

static void preview(void)
{
    struct ann_settings_state st;
    ann_settings_init_defaults(&st);
    struct ann_island_rect normal;
    ann_settings_get_island(&st, &normal);
    assert(normal.enabled && normal.x == 415 && normal.y == 44);
    assert(normal.w == 376 && normal.h == 107 && normal.r == 54);
    assert(!ann_island_mask_outside_default(&normal));

    struct ann_island_rect c = normal;
    c.y = 31; /* #85: user-selected position, above the resting outline. */
    assert(ann_island_rect_valid(&c) && ann_island_mask_outside_default(&c));
    assert(ann_settings_set_island(&st, &c));
    ann_settings_get_island(&st, &c);
    assert(c.y == 31); /* Advice does not clamp a valid custom position. */
    c.enabled = 0;
    assert(!ann_island_mask_outside_default(&c));
    c = normal; c.y++;
    assert(ann_island_mask_outside_default(&c));
    c = normal; c.x--;
    assert(ann_island_mask_outside_default(&c));
    c = normal; c.r--;
    assert(ann_island_mask_outside_default(&c)); /* 53 instead of 53.5 */
    c = normal; c.h -= 2; c.w -= 2; c.x++; c.y++; c.r--;
    assert(!ann_island_mask_outside_default(&c));
    c.r = 0;
    assert(ann_island_mask_outside_default(&c)); /* corners outside; bounds inside */
    c.x += 70; c.w -= 140;
    assert(!ann_island_mask_outside_default(&c));
    assert(!ann_island_mask_outside_default(NULL));
    c.x = INT32_MAX;
    assert(!ann_island_mask_outside_default(&c));
}

int main(void)
{
    modes();
    preview();
    return 0;
}
"""


def main():
    with tempfile.TemporaryDirectory(prefix="overlay-modes-") as td:
        src = Path(td) / "overlay.c"
        src.write_text(HARNESS, encoding="utf-8")
        exe = Path(td) / "overlay"
        cc = shlex.split(os.environ.get("CC", "clang"))
        # The plist file loader uses Darwin's EFTYPE; no on-disk I/O is needed here.
        platform = ["-DEFTYPE=EINVAL"] if sys.platform.startswith("linux") else []
        subprocess.run([*cc, *platform, "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        f"-I{APPS}", str(APPS / "annibale_settings_core.c"), str(src),
                        "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
    print("PASS: four overlay modes round-trip; island preview advice preserves custom values")


if __name__ == "__main__":
    main()
