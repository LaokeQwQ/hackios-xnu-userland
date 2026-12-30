#!/usr/bin/env python3
"""Host ASan+UBSan regression & real iPhoneOS arm64e compilation suite for
AnnibaleControl / annibale-settingsd (annibale_settings_core.{h,c},
annibale_settingsd.c, annibale_fod_render.h, control_app_*.m).

Verifies:
  1. Catalog integrity (unique keys, valid defaults/ranges, zero forbidden boot-arg keys).
  2. Strict validation & bounds enforcement (negative/overflow/unknown keys, zero-or-range).
  3. Dynamic Island geometry invariants (K90 factory default 415,44,376,107,54, cross-field
     clamping inside 1206x500 top zone and < 2 MiB FBD_IOVA_ISLAND, rect format/parse).
  4. Touch ID FOD 64-bit notifyd pack/unpack across all styles, colors, scale/opacity,
     and uninitialized 0 -> factory default fallback.
  5. Pure-C Apple XML 1.0 plist serialization & atomic save/load, cross-checked with Python
     stdlib plistlib.loads(), plus corruption/truncation self-heal.
  6. Allowlisted NVRAM annibale-boot-args composer & sanitizer (hard denylist rejects rd,
     rootdev, ufs_native, usb_handoff, boot_defaults, cpus, shell chars, duplicates, OOR).
  7. Live AF_UNIX SOCK_STREAM RPC server end-to-end (PING, GET_ALL, SET, SET_ISLAND,
     SET_FOD, RESET_GROUP, RESET_ALL, reset rollback, STATUS, boot-apply ENOENT/ENOTSUP tolerance,
     runtime-only battery_only non-persistence, malformed/oversized request rejection).
  8. Real iPhoneOS arm64e SDK compilation (-Wall -Wextra -Werror) of annibale-settingsd
     and AnnibaleControl.app binaries + plist XML lint.
"""
from pathlib import Path
import plistlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
USERLAND = ROOT / "userland"

CORE_H = APPS / "annibale_settings_core.h"
CORE_C = APPS / "annibale_settings_core.c"
DIAG_C = APPS / "annibale_diag_export.c"
BUILTIN_C = APPS / "annibale_builtin_app.c"
SAFEMODE_C = APPS / "annibale_safemode.c"
JBD_C = APPS / "annibale_jb_daemons.c"
DAEMON_C = APPS / "annibale_settingsd.c"
FOD_H = APPS / "annibale_fod_render.h"
CLIENT_M = APPS / "control_app_client.m"
FOD_VC_M = APPS / "control_app_fod_vc.m"
ISLAND_VC_M = APPS / "control_app_island_vc.m"
DIAG_VC_M = APPS / "control_app_diag_vc.m"
SYSTEM_VC_M = APPS / "control_app_system_vc.m"
JB_VC_M = APPS / "control_app_jb_vc.m"
USB_VC_M = APPS / "control_app_usb_vc.m"
IPA_VC_M = APPS / "control_app_ipa_vc.m"
MAIN_M = APPS / "control_app_main.m"

HOST_HARNESS_C = r'''
#define ANN_SETTINGSD_NO_DARWIN_IO 1
#define ANN_SETTINGSD_NO_MAIN 1

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "annibale_settings_core.h"
#include "annibale_settingsd.c"

struct mock_state {
    int sysctl_int_calls;
    int sysctl_str_calls;
    int notify_calls;
    int nvram_calls;
    int mescal_calls;
    char last_sysctl_name[128];
    int32_t last_sysctl_int;
    char last_sysctl_str[128];
    uint64_t last_fod_packed;
    char last_nvram_key[64];
    char last_nvram_val[512];
    int simulate_missing_island;
    int fail_notify_rc;
    int fail_nvram_rc;
    int fail_sysctl_rc;
    char fail_sysctl_name[128];
    int32_t live_battery_only;
    int32_t live_overlay;
    int32_t live_overlay_items;
    int fb_pcc_writes;
    int32_t last_fb_pcc;
    int launch_boost_writes;
    int32_t last_launch_boost;
    int framephase_writes;
    int governor_writes;
};

static int mock_get_bootargs(void *opaque, const char *name, char *buf, size_t cap) {
    (void)opaque;
    if (strcmp(name, "kern.exec_inject") == 0) {
        return ENOENT;
    }
    assert(strcmp(name, "kern.bootargs") == 0 && cap > 0);
    buf[0] = 0;
    return 0;
}

static int mock_sysctl_get_int(void *opaque, const char *name, int32_t *out_val) {
    struct mock_state *m = (struct mock_state *)opaque;
    if (strcmp(name, "kern.annibale.battery_only") == 0) {
        *out_val = m->live_battery_only;
        return 0;
    }
    return ENOENT;
}

static int mock_sysctl_set_int(void *opaque, const char *name, int32_t val) {
    struct mock_state *m = (struct mock_state *)opaque;
    m->sysctl_int_calls++;
    snprintf(m->last_sysctl_name, sizeof(m->last_sysctl_name), "%s", name);
    m->last_sysctl_int = val;
    if (m->fail_sysctl_rc != 0 &&
        (m->fail_sysctl_name[0] == '\0' || strcmp(m->fail_sysctl_name, name) == 0)) {
        return m->fail_sysctl_rc;
    }
    if (strcmp(name, "kern.annibale.battery_only") == 0) {
        m->live_battery_only = val;
    } else if (strcmp(name, "kern.annibale.fb_overlay") == 0) {
        m->live_overlay = val;
    } else if (strcmp(name, "kern.annibale.fb_overlay_items") == 0) {
        m->live_overlay_items = val;
    } else if (strcmp(name, "kern.annibale.fb_pcc") == 0) {
        m->fb_pcc_writes++;
        m->last_fb_pcc = val;
    } else if (strcmp(name, "kern.annibale.launch_boost") == 0) {
        m->launch_boost_writes++;
        m->last_launch_boost = val;
    } else if (strcmp(name, "kern.annibale.fb_framephase") == 0) {
        m->framephase_writes++;
    } else if (strcmp(name, "kern.annibale.adreno8_governor") == 0) {
        m->governor_writes++;
    }
    if (m->simulate_missing_island && strcmp(name, "kern.annibale.fb_island") == 0) {
        return ENOENT;
    }
    return 0;
}

static int mock_sysctl_set_str(void *opaque, const char *name, const char *val) {
    struct mock_state *m = (struct mock_state *)opaque;
    m->sysctl_str_calls++;
    snprintf(m->last_sysctl_name, sizeof(m->last_sysctl_name), "%s", name);
    snprintf(m->last_sysctl_str, sizeof(m->last_sysctl_str), "%s", val);
    if (m->simulate_missing_island && strcmp(name, "kern.annibale.fb_island_rect") == 0) {
        return ENOENT;
    }
    return 0;
}

static int mock_notify_publish(void *opaque, const char *name, uint64_t val) {
    struct mock_state *m = (struct mock_state *)opaque;
    assert(strcmp(name, ANN_SETTINGS_FOD_STYLE_NOTIFY) == 0);
    m->notify_calls++;
    if (m->fail_notify_rc != 0) {
        return m->fail_notify_rc;
    }
    m->last_fod_packed = val;
    return 0;
}

static int mock_nvram_set(void *opaque, const char *key, const char *val) {
    struct mock_state *m = (struct mock_state *)opaque;
    m->nvram_calls++;
    if (m->fail_nvram_rc != 0) {
        return m->fail_nvram_rc;
    }
    snprintf(m->last_nvram_key, sizeof(m->last_nvram_key), "%s", key);
    snprintf(m->last_nvram_val, sizeof(m->last_nvram_val), "%s", val);
    return 0;
}

static void test_catalog_and_validation(void) {
    size_t n = ann_settings_count();
    assert(n == ANN_SET_COUNT && n == 44);

    for (size_t i = 0; i < n; i++) {
        const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)i);
        assert(d != NULL && d->id == (enum ann_setting_id)i);
        assert(d->key != NULL && d->key[0] != '\0');
        assert(d->title != NULL && d->title[0] != '\0');
        assert(ann_settings_find(d->key) == d);
        assert(ann_setting_value_valid(d, d->default_val));
        for (size_t j = 0; j < i; j++) {
            assert(strcmp(d->key, ann_settings_desc((enum ann_setting_id)j)->key) != 0);
        }
        if (d->delivery == ANN_DELIV_BOOT_ARG) {
            assert(!ann_bootarg_key_forbidden(d->target_name));
        }
    }

    assert(ann_group_has_bootargs(ANN_GROUP_COUNT));
    assert(ann_group_has_bootargs(ANN_GROUP_DEVELOPER));
    assert(ann_group_has_bootargs(ANN_GROUP_GENERAL));
    assert(ann_group_has_bootargs(ANN_GROUP_PERFORMANCE));
    assert(!ann_group_has_bootargs(ANN_GROUP_OVERLAY));
    assert(!ann_group_has_bootargs(ANN_GROUP_DISPLAY_ISLAND));
    assert(ann_settings_find("fb_pcc")->group == ANN_GROUP_DISPLAY_ISLAND);
    assert(ann_settings_find("fb_frameinfo")->group == ANN_GROUP_PERFORMANCE);
    assert(ann_settings_find("fb_frameinfo_hold")->group == ANN_GROUP_PERFORMANCE);
    assert(ann_settings_find("cpufreq_mhz")->group == ANN_GROUP_PERFORMANCE);
    assert(ann_settings_find("cpufreq_boost")->group == ANN_GROUP_PERFORMANCE);
    assert(ann_settings_find("cpufreq_park")->group == ANN_GROUP_PERFORMANCE);
    assert(ann_settings_find("battery_only")->group == ANN_GROUP_POWER_HUD);
    assert(ann_settings_find("fb_overlay")->group == ANN_GROUP_OVERLAY);
    const struct ann_setting_desc *items = ann_settings_find("fb_overlay_items");
    assert(items && items->group == ANN_GROUP_OVERLAY && items->default_val == 0);
    assert(!ann_setting_value_valid(items, -1) && ann_setting_value_valid(items, 255));
    assert(!ann_setting_value_valid(items, 256));
    assert(ann_overlay_items(1, 0) == 255 && ann_overlay_items(2, 0) == 225);
    assert(ann_overlay_items(1, 5) == 5 && ann_overlay_items(2, 5) == 5);

    const struct ann_setting_desc *boost = ann_settings_find("cpufreq_boost");
    assert(boost != NULL);
    assert(!ann_setting_value_valid(boost, 0));
    assert(!ann_setting_value_valid(boost, 599));
    assert(ann_setting_value_valid(boost, 600));
    assert(ann_setting_value_valid(boost, 3000));
    assert(!ann_setting_value_valid(boost, 3001));

    const struct ann_setting_desc *cap = ann_settings_find("cpufreq_mhz");
    assert(cap != NULL);
    assert(ann_setting_value_valid(cap, 0));
    assert(!ann_setting_value_valid(cap, 500));
    assert(!ann_setting_value_valid(cap, 1199));
    assert(ann_setting_value_valid(cap, 1200));
    assert(ann_setting_value_valid(cap, 4320));
    assert(!ann_setting_value_valid(cap, 4321));

    /* Strict int32 parsing */
    int32_t out = 0;
    assert(ann_parse_int32("0", &out) && out == 0);
    assert(ann_parse_int32("415", &out) && out == 415);
    assert(ann_parse_int32("-1", &out) && out == -1);
    assert(!ann_parse_int32("", &out));
    assert(!ann_parse_int32(" 1", &out));
    assert(!ann_parse_int32("1 ", &out));
    assert(!ann_parse_int32("1;rm -rf /", &out));
    assert(!ann_parse_int32("999999999999999", &out));
    puts("  [PASS] catalog integrity & strict validation");
}

static void test_island_geometry(void) {
    struct ann_settings_state st;
    struct ann_island_rect r;
    char text[64];

    ann_settings_init_defaults(&st);
    ann_settings_get_island(&st, &r);
    assert(r.enabled == 1 && r.x == 415 && r.y == 44 && r.w == 376 && r.h == 107 && r.r == 54);
    assert(ann_island_rect_valid(&r));
    assert(ann_island_format_rect(&r, text, sizeof(text)) > 0);
    assert(strcmp(text, "415,44,376,107,54") == 0);

    /* Reject out-of-bounds, screen-covering, and oversized-IOVA rects */
    struct ann_island_rect bad = r;
    bad.x = 1000; assert(!ann_island_rect_valid(&bad)); /* 1000+376 > 1206 */
    bad = r; bad.y = 400; assert(!ann_island_rect_valid(&bad)); /* > 360 and 400+107 > 500 */
    bad = r; bad.y = 300; bad.h = 220; assert(!ann_island_rect_valid(&bad)); /* 300+220 > 500 */
    bad = r; bad.w = 721; assert(!ann_island_rect_valid(&bad));
    bad = r; bad.h = 241; assert(!ann_island_rect_valid(&bad));
    bad = r; bad.r = 55; assert(!ann_island_rect_valid(&bad)); /* > (107+1)/2 */
    bad = r; bad.enabled = 2; assert(!ann_island_rect_valid(&bad));

    /* Normalization clamps safely */
    struct ann_island_rect norm = { 1, 9999, 9999, 900, 300, 999 };
    ann_island_rect_normalize(&norm);
    assert(ann_island_rect_valid(&norm));
    assert(norm.w == 720 && norm.h == 240 && norm.x == 1206 - 720 && norm.y == 500 - 240 && norm.r == 120);

    /* Parse default & custom & reject garbage */
    struct ann_island_rect parsed = { .enabled = 1 };
    assert(ann_island_parse_rect("default", &parsed));
    assert(parsed.x == 415 && parsed.y == 44 && parsed.w == 376 && parsed.h == 107 && parsed.r == 54);
    assert(ann_island_parse_rect("300,50,400,100,25", &parsed));
    assert(parsed.x == 300 && parsed.y == 50 && parsed.w == 400 && parsed.h == 100 && parsed.r == 25);
    assert(!ann_island_parse_rect("300,50,400,100", &parsed));
    assert(!ann_island_parse_rect("300,50,400,100,25,1", &parsed));
    assert(!ann_island_parse_rect("300,50,400,100,99", &parsed));
    puts("  [PASS] Dynamic Island geometry invariants & clamping");
}

static void test_fod_packing(void) {
    _Static_assert(ANN_FOD_STYLE_CLASSIC == 0 && ANN_FOD_STYLE_MINIMAL_RING == 1 &&
                   ANN_FOD_STYLE_SOFT_HALO == 2 && ANN_FOD_STYLE_HIDDEN == 3 &&
                   ANN_FOD_STYLE_LIQUID_GLASS == 4, "preserve stored FOD style identifiers");
    const struct ann_setting_desc *style = ann_settings_desc(ANN_SET_FOD_STYLE);
    assert(style->min_val == 0 && style->max_val == 4 && style->default_val == ANN_FOD_STYLE_LIQUID_GLASS);
    struct ann_settings_state settings = {0};
    assert(ann_settings_set_value(&settings, ANN_SET_FOD_STYLE, 4));
    assert(!ann_settings_set_value(&settings, ANN_SET_FOD_STYLE, 5));
    assert(settings.values[ANN_SET_FOD_STYLE] == 4);
    struct ann_fod_config out;
    struct ann_fod_config invalid = { ANN_FOD_STYLE_COUNT, 100, 100, ANN_FOD_COLOR_COUNT };
    uint64_t words[] = { 0, 0xdeadbeef0ULL, 0x0f6464f5ULL, 0x01646455ULL, ann_fod_pack(NULL), ann_fod_pack(&invalid) };
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
        ann_fod_unpack(words[i], &out);
        assert(out.style == ANN_FOD_STYLE_LIQUID_GLASS && out.color_preset == ANN_FOD_COLOR_WHITE);
        assert(out.scale_pct == 100 && out.opacity_pct == 100);
    }

    /* Round-trip every style x color x boundary scale/opacity */
    for (uint32_t st = 0; st < ANN_FOD_STYLE_COUNT; st++) {
        for (uint32_t col = 0; col < ANN_FOD_COLOR_COUNT; col++) {
            uint32_t scales[3] = { ANN_FOD_SCALE_MIN, 100, ANN_FOD_SCALE_MAX };
            uint32_t opacs[3] = { ANN_FOD_OPACITY_MIN, 65, ANN_FOD_OPACITY_MAX };
            for (int k = 0; k < 3; k++) {
                struct ann_fod_config in = { st, scales[k], opacs[k], col };
                uint64_t packed = ann_fod_pack(&in);
                assert((packed & 0xfULL) == ANN_FOD_NOTIFY_MAGIC);
                ann_fod_unpack(packed, &out);
                assert(out.style == in.style && out.scale_pct == in.scale_pct &&
                       out.opacity_pct == in.opacity_pct && out.color_preset == in.color_preset);
            }
        }
    }
    puts("  [PASS] Touch ID FOD 64-bit style ABI");
}

static void test_bootargs_allowlist_and_denylist(void) {
    struct ann_settings_state st;
    char ba[ANN_BOOTARGS_MAX_LEN + 1];

    /* Factory defaults emit empty annibale-boot-args (zero boot-line delta) */
    ann_settings_init_defaults(&st);
    assert(ann_settings_build_bootargs(&st, ba, sizeof(ba)) == 0);
    assert(ba[0] == '\0');

    /* Non-default allowlisted keys emit deterministically (nfc defaults to 1, fb_relbuf defaults to 1) */
    assert(st.values[ANN_SET_NFC_ENABLED] == 1);
    assert(st.values[ANN_SET_FB_RELBUF] == 1);
    assert(ann_settings_set_value(&st, ANN_SET_SYSSLEEP, 1));
    assert(ann_settings_set_value(&st, ANN_SET_FB_RELBUF, 0));
    assert(ann_settings_set_value(&st, ANN_SET_TORCH_MAX_S, 300));
    assert(ann_settings_set_value(&st, ANN_SET_NFC_ENABLED, 0));
    int n = ann_settings_build_bootargs(&st, ba, sizeof(ba));
    assert(n > 0 && n <= (int)ANN_BOOTARGS_MAX_LEN);
    assert(strstr(ba, "torch_max_s=300") != NULL);
    assert(strstr(ba, "nfc=0") != NULL);
    assert(strstr(ba, "syssleep=1") != NULL);
    assert(strstr(ba, "fb_relbuf=0") != NULL);

    /* Hard denylist refuses every boot-critical key */
    const char *forbidden[] = {
        "rd", "rootdev", "root_apfs", "ufs", "ufs_native", "boot_defaults",
        "usb_handoff", "cpus", "bootcpu", "physbase", "memsize", "lowdma",
        "debug", "serial", "autounlock", "annibale_nvram_args"
    };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        assert(ann_bootarg_key_forbidden(forbidden[i]));
        assert(!ann_bootarg_token_allowed(forbidden[i], 1));
        assert(!ann_bootarg_token_allowed(forbidden[i], 0));
    }

    /* Sanitizer strips forbidden, malformed, duplicate, OOR, and shell injection tokens */
    char clean[ANN_BOOTARGS_MAX_LEN + 1];
    const char *dirty =
        "rd=md0 usb_handoff=stop-test boot_defaults=0 syssleep=1 syssleep=1 "
        "torch_max_s=99999 torch_max_s=600 cpufreq_mhz=200 cpufreq_mhz=2400 "
        "evil=$(reboot) fb_dim_dcs=1 pmic_adc5=5 pmic_adc5=1";
    int cn = ann_bootargs_sanitize(dirty, clean, sizeof(clean));
    assert(cn > 0);
    assert(strcmp(clean, "syssleep=1 torch_max_s=600 cpufreq_mhz=2400 fb_dim_dcs=1 pmic_adc5=1") == 0);
    puts("  [PASS] NVRAM annibale-boot-args allowlist & denylist guardrails");
}

static void test_plist_persistence(const char *tmpdir) {
    char ppath[512];
    snprintf(ppath, sizeof(ppath), "%s/sub/settings.plist", tmpdir);

    struct ann_settings_state st, loaded;
    const char *partial = "<dict><key>fod_scale_pct</key><integer>120</integer>"
                          "<key>fod_color_preset</key><integer>99</integer></dict>";
    assert(ann_settings_parse_plist(partial, strlen(partial), &loaded));
    assert(loaded.values[ANN_SET_FOD_STYLE] == ANN_FOD_STYLE_LIQUID_GLASS);
    assert(loaded.values[ANN_SET_FOD_COLOR_PRESET] == ANN_FOD_COLOR_WHITE);
    assert(loaded.values[ANN_SET_FB_OVERLAY_ITEMS] == 0);
    assert(loaded.values[ANN_SET_LAUNCH_BOOST] == 1);
    assert(loaded.values[ANN_SET_FB_FRAMEPHASE] == 1);
    assert(loaded.values[ANN_SET_FB_PCC] == 1);
    assert(loaded.values[ANN_SET_ADRENO8_GOVERNOR] == 1);
    assert(loaded.values[ANN_SET_FB_RELBUF] == 1);
    assert(loaded.values[ANN_SET_FOD_SCALE_PCT] == 120);
    /* An explicit choice from the previous release survives a default change. */
    const char *ring = "<dict><key>fod_style</key><integer>1</integer></dict>";
    assert(ann_settings_parse_plist(ring, strlen(ring), &loaded));
    assert(loaded.values[ANN_SET_FOD_STYLE] == ANN_FOD_STYLE_MINIMAL_RING);

    /* Sparse v3 defaults-only serialization emits only schema_version=3 and parses cleanly. */
    ann_settings_init_defaults(&st);
    char def_xml[2048];
    int def_len = ann_settings_serialize_plist(&st, def_xml, sizeof(def_xml));
    assert(def_len > 0);
    assert(strstr(def_xml, "<key>schema_version</key>\n\t<integer>3</integer>") != NULL);
    assert(strstr(def_xml, "<key>fb_pcc</key>") == NULL);
    assert(strstr(def_xml, "<key>fb_overlay</key>") == NULL);
    int32_t parsed_ver = 0;
    assert(ann_settings_parse_plist_version(def_xml, (size_t)def_len, &loaded, &parsed_ver));
    assert(parsed_ver == 3);
    assert(loaded.values[ANN_SET_FB_PCC] == 1);

    ann_settings_init_defaults(&st);
    assert(st.values[ANN_SET_FOD_STYLE] == ANN_FOD_STYLE_LIQUID_GLASS);
    assert(ann_settings_set_value(&st, ANN_SET_FB_OVERLAY, 2));
    assert(ann_settings_set_value(&st, ANN_SET_FB_OVERLAY_ITEMS, 5));
    assert(ann_settings_set_value(&st, ANN_SET_LAUNCH_BOOST, 0));
    assert(ann_settings_set_value(&st, ANN_SET_FB_FRAMEPHASE, 0));
    assert(ann_settings_set_value(&st, ANN_SET_FB_PCC, 0));
    assert(ann_settings_set_value(&st, ANN_SET_FOD_STYLE, ANN_FOD_STYLE_CLASSIC));
    assert(ann_settings_set_value(&st, ANN_SET_FOD_COLOR_PRESET, ANN_FOD_COLOR_CYAN));
    assert(ann_settings_set_value(&st, ANN_SET_FOD_SCALE_PCT, 120));
    assert(ann_settings_set_value(&st, ANN_SET_FOD_OPACITY_PCT, 80));
    assert(ann_settings_set_value(&st, ANN_SET_FB_ISLAND_W, 420));
    assert(ann_settings_set_value(&st, ANN_SET_BATTERY_ONLY, 1)); /* runtime-only, must NOT persist */
    assert(ann_settings_set_value(&st, ANN_SET_DDR_SLEEP_MODE, 1)); /* runtime-only, must NOT persist */
    assert(ann_settings_set_value(&st, ANN_SET_MESCAL_ENABLED, 0));
    assert(ann_settings_set_value(&st, ANN_SET_SYSSLEEP, 1));

    assert(ann_settings_save_plist(ppath, &st) == 0);
    assert(ann_settings_load_plist_version(ppath, &loaded, &parsed_ver) == 0);
    assert(parsed_ver == 3);
    assert(loaded.values[ANN_SET_FB_OVERLAY] == 2);
    assert(loaded.values[ANN_SET_FB_OVERLAY_ITEMS] == 5);
    assert(loaded.values[ANN_SET_LAUNCH_BOOST] == 0);
    assert(loaded.values[ANN_SET_FB_FRAMEPHASE] == 0);
    assert(loaded.values[ANN_SET_FB_PCC] == 0);
    assert(loaded.values[ANN_SET_FOD_STYLE] == ANN_FOD_STYLE_CLASSIC);
    assert(loaded.values[ANN_SET_FOD_COLOR_PRESET] == ANN_FOD_COLOR_CYAN);
    assert(loaded.values[ANN_SET_FOD_SCALE_PCT] == 120);
    assert(loaded.values[ANN_SET_FOD_OPACITY_PCT] == 80);
    assert(loaded.values[ANN_SET_FB_ISLAND_W] == 420);
    assert(loaded.values[ANN_SET_BATTERY_ONLY] == 0); /* never persisted! */
    assert(loaded.values[ANN_SET_DDR_SLEEP_MODE] == 0); /* never persisted! */
    assert(loaded.values[ANN_SET_MESCAL_ENABLED] == 0);
    assert(loaded.values[ANN_SET_SYSSLEEP] == 1);
    /* Verify exact kernel-aligned defaults survived round-trip */
    assert(loaded.values[ANN_SET_FB_STILL] == 2);
    assert(loaded.values[ANN_SET_FB_FRAMEINFO_HOLD] == 1);
    assert(loaded.values[ANN_SET_ADRENO8_GOVERNOR] == 1);
    assert(loaded.values[ANN_SET_FB_RELBUF] == 1);
    assert(loaded.values[ANN_SET_GPU_TARGET] == 600);
    assert(loaded.values[ANN_SET_CPU_IDLE_DEPTH] == 3);
    assert(loaded.values[ANN_SET_UFS_NATIVE_SPIN] == 250);

    /* Legacy schema_version=1 upgrade migration (including schema_version placed after keys). */
    char v1path[512];
    snprintf(v1path, sizeof(v1path), "%s/legacy-v1.plist", tmpdir);
    FILE *v1f = fopen(v1path, "w");
    assert(v1f != NULL);
    fputs("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
          "<plist version=\"1.0\"><dict>\n"
          "\t<key>fb_pcc</key><false/>\n"
          "\t<key>adreno8_governor</key><integer>0</integer>\n"
          "\t<key>fb_relbuf</key><false/>\n"
          "\t<key>fb_framephase</key><false/>\n"
          "\t<key>launch_boost</key><false/>\n"
          "\t<key>fb_overlay</key><integer>1</integer>\n"
          "\t<key>fb_overlay_items</key><integer>225</integer>\n"
          "\t<key>annibale_usb</key><true/>\n"
          "\t<key>fod_style</key><integer>1</integer>\n"
          "\t<key>mescal_enabled</key><false/>\n"
          "\t<key>schema_version</key><integer>1</integer>\n"
          "</dict></plist>\n", v1f);
    fclose(v1f);

    struct mock_state mig_mock;
    memset(&mig_mock, 0, sizeof(mig_mock));
    struct ann_daemon_ctx mig_ctx;
    ann_daemon_ctx_init(&mig_ctx);
    snprintf(mig_ctx.plist_path, sizeof(mig_ctx.plist_path), "%s", v1path);
    snprintf(mig_ctx.mescal_flag_path, sizeof(mig_ctx.mescal_flag_path), "%s/mig-mescal.off", tmpdir);
    snprintf(mig_ctx.jb_paths.store_dir, sizeof(mig_ctx.jb_paths.store_dir), "%s/mig-jb/procursus", tmpdir);
    snprintf(mig_ctx.jb_paths.jb_link, sizeof(mig_ctx.jb_paths.jb_link), "%s/mig-jb-link", tmpdir);
    snprintf(mig_ctx.jb_paths.jb_flag, sizeof(mig_ctx.jb_paths.jb_flag), "%s/mig-jb.en", tmpdir);
    snprintf(mig_ctx.jb_paths.tweaks_flag, sizeof(mig_ctx.jb_paths.tweaks_flag), "%s/mig-tw.en", tmpdir);
    snprintf(mig_ctx.sm_active_path, sizeof(mig_ctx.sm_active_path), "%s/mig-sm.act", tmpdir);
    mig_ctx.ops.sysctl_get_str = mock_get_bootargs;
    mig_ctx.ops.sysctl_get_int = mock_sysctl_get_int;
    mig_ctx.ops.sysctl_set_int = mock_sysctl_set_int;
    mig_ctx.ops.sysctl_set_str = mock_sysctl_set_str;
    mig_ctx.ops.notify_publish_u64 = mock_notify_publish;
    mig_ctx.ops.nvram_set_str = mock_nvram_set;
    mig_ctx.ops.opaque = &mig_mock;

    assert(ann_settingsd_load_and_apply_boot(&mig_ctx) == 0);
    /* All 5 stale v1 defaults promoted to 1 without clobbering kernel sysctls. */
    assert(mig_ctx.state.values[ANN_SET_FB_PCC] == 1);
    assert(mig_ctx.state.values[ANN_SET_ADRENO8_GOVERNOR] == 1);
    assert(mig_ctx.state.values[ANN_SET_FB_RELBUF] == 1);
    assert(mig_ctx.state.values[ANN_SET_FB_FRAMEPHASE] == 1);
    assert(mig_ctx.state.values[ANN_SET_LAUNCH_BOOST] == 1);
    assert(mig_mock.fb_pcc_writes == 0);
    assert(mig_mock.launch_boost_writes == 0);
    assert(mig_mock.framephase_writes == 0);
    assert(mig_mock.governor_writes == 0);
    /* Genuine user overrides preserved and applied. */
    assert(mig_ctx.state.values[ANN_SET_FB_OVERLAY] == 1 && mig_mock.live_overlay == 1);
    assert(mig_ctx.state.values[ANN_SET_FB_OVERLAY_ITEMS] == 225 && mig_mock.live_overlay_items == 225);
    assert(mig_ctx.state.values[ANN_SET_ANNIBALE_USB] == 1);
    assert(mig_ctx.state.values[ANN_SET_FOD_STYLE] == ANN_FOD_STYLE_MINIMAL_RING);
    assert(mig_ctx.state.values[ANN_SET_MESCAL_ENABLED] == 0);
    /* On-disk file was atomically migrated to sparse schema_version=3. */
    assert(ann_settings_load_plist_version(v1path, &loaded, &parsed_ver) == 0);
    assert(parsed_ver == 3);
    assert(loaded.values[ANN_SET_FB_PCC] == 1);
    assert(loaded.values[ANN_SET_FB_OVERLAY] == 1);
    assert(loaded.values[ANN_SET_ANNIBALE_USB] == 1);

    /* Legacy schema_version=2 plist with stale adreno8_governor=0 promotes to 1 while keeping other v2 opt-outs. */
    char v2path[512];
    snprintf(v2path, sizeof(v2path), "%s/legacy-v2.plist", tmpdir);
    FILE *v2f = fopen(v2path, "w");
    assert(v2f != NULL);
    fputs("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
          "<plist version=\"1.0\"><dict>\n"
          "\t<key>schema_version</key><integer>2</integer>\n"
          "\t<key>adreno8_governor</key><integer>0</integer>\n"
          "\t<key>fb_pcc</key><false/>\n"
          "</dict></plist>\n", v2f);
    fclose(v2f);
    snprintf(mig_ctx.plist_path, sizeof(mig_ctx.plist_path), "%s", v2path);
    memset(&mig_mock, 0, sizeof(mig_mock));
    assert(ann_settingsd_load_and_apply_boot(&mig_ctx) == 0);
    assert(mig_ctx.state.values[ANN_SET_ADRENO8_GOVERNOR] == 1);
    assert(mig_mock.governor_writes == 0);
    assert(mig_ctx.state.values[ANN_SET_FB_PCC] == 0);
    assert(mig_mock.fb_pcc_writes == 1 && mig_mock.last_fb_pcc == 0);
    assert(ann_settings_load_plist_version(v2path, &loaded, &parsed_ver) == 0);
    assert(parsed_ver == 3 && loaded.values[ANN_SET_ADRENO8_GOVERNOR] == 1 && loaded.values[ANN_SET_FB_PCC] == 0);
    snprintf(mig_ctx.plist_path, sizeof(mig_ctx.plist_path), "%s", v1path);

    /* Explicit schema_version=3 opt-out (fb_pcc=0, launch_boost=0, adreno8_governor=0) survives reboot and IS applied. */
    assert(ann_settings_set_value(&mig_ctx.state, ANN_SET_FB_PCC, 0));
    assert(ann_settings_set_value(&mig_ctx.state, ANN_SET_LAUNCH_BOOST, 0));
    assert(ann_settings_set_value(&mig_ctx.state, ANN_SET_ADRENO8_GOVERNOR, 0));
    assert(ann_settings_save_plist(v1path, &mig_ctx.state) == 0);
    memset(&mig_mock, 0, sizeof(mig_mock));
    assert(ann_settingsd_load_and_apply_boot(&mig_ctx) == 0);
    assert(mig_ctx.state.values[ANN_SET_FB_PCC] == 0);
    assert(mig_ctx.state.values[ANN_SET_LAUNCH_BOOST] == 0);
    assert(mig_ctx.state.values[ANN_SET_ADRENO8_GOVERNOR] == 0);
    assert(mig_mock.fb_pcc_writes == 1 && mig_mock.last_fb_pcc == 0);
    assert(mig_mock.launch_boost_writes == 1 && mig_mock.last_launch_boost == 0);
    assert(mig_mock.governor_writes == 1);

    /* Corrupt/truncated plist heals back to factory defaults */
    char badpath[512];
    snprintf(badpath, sizeof(badpath), "%s/corrupt.plist", tmpdir);
    FILE *fp = fopen(badpath, "w");
    assert(fp != NULL);
    fputs("<plist><dict><key>fb_overlay</key><integer>broken", fp);
    fclose(fp);
    assert(ann_settings_load_plist(badpath, &loaded) == EFTYPE);
    assert(loaded.values[ANN_SET_FB_OVERLAY] == 0);
    assert(loaded.values[ANN_SET_FB_ISLAND_W] == ANN_ISLAND_DEF_W);
    puts("  [PASS] atomic Apple XML plist v2 sparse persistence, v1->v2 migration & corruption self-heal");
}

struct server_thread_arg {
    struct ann_daemon_ctx *ctx;
    int sfd;
};

static void *server_thread(void *arg) {
    struct server_thread_arg *sa = (struct server_thread_arg *)arg;
    (void)ann_settingsd_serve_fd(sa->ctx, sa->sfd);
    return NULL;
}

static void rpc_call(const char *sock_path, const char *req, char *resp, size_t resp_cap) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
#ifdef __APPLE__
    addr.sun_len = (unsigned char)sizeof(addr);
#endif
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    size_t len = strlen(req);
    assert(write(fd, req, len) == (ssize_t)len);
    size_t off = 0;
    while (off + 1 < resp_cap) {
        ssize_t r = read(fd, resp + off, resp_cap - 1 - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    resp[off] = '\0';
    close(fd);
}

static void assert_reset_rollback(const struct ann_daemon_ctx *ctx, const struct mock_state *mock,
                                  const char *request, int expected_error) {
    const struct ann_settings_state before = ctx->state;
    const uint64_t fod = mock->last_fod_packed;
    char resp[512];
    int error = 0;
    rpc_call(ctx->sock_path, request, resp, sizeof(resp));
    assert(sscanf(resp, "ERR %d", &error) == 1 && error == expected_error);

    /* GET_ALL refreshes runtime-only settings and could hide stale in-memory values. */
    struct ann_settings_state disk;
    assert(ann_settings_load_plist(ctx->plist_path, &disk) == 0);
    for (int i = 0; i < ANN_SET_COUNT; i++) {
        assert(ctx->state.values[i] == before.values[i]);
        if (ann_settings_desc((enum ann_setting_id)i)->flags & ANN_FLAG_PERSIST) {
            assert(disk.values[i] == before.values[i]);
        }
    }
    assert(mock->last_fod_packed == fod);
    assert(mock->live_battery_only == before.values[ANN_SET_BATTERY_ONLY]);
    assert(mock->live_overlay == before.values[ANN_SET_FB_OVERLAY]);
    assert(mock->live_overlay_items == before.values[ANN_SET_FB_OVERLAY_ITEMS]);
    assert(strcmp(mock->last_nvram_val, "syssleep=1") == 0);
}

static void test_daemon_socket_rpc(const char *tmpdir, const char *sockdir) {
    struct ann_daemon_ctx ctx;
    struct mock_state mock;
    volatile sig_atomic_t stop = 0;

    memset(&mock, 0, sizeof(mock));
    mock.simulate_missing_island = 1; /* simulate Wave 2 kernel without fb_island yet */

    ann_daemon_ctx_init(&ctx);
    snprintf(ctx.plist_path, sizeof(ctx.plist_path), "%s/daemon_settings.plist", tmpdir);
    snprintf(ctx.mescal_flag_path, sizeof(ctx.mescal_flag_path), "%s/mescal.disabled", tmpdir);
    snprintf(ctx.sock_path, sizeof(ctx.sock_path), "%s/s.sock", sockdir);
    ctx.extra_allowed_uid = geteuid();
    ctx.enforce_peercred = true;
    ctx.stop_flag = &stop;
    ctx.ops.opaque = &mock;
    ctx.ops.sysctl_get_int = mock_sysctl_get_int;
    ctx.ops.sysctl_get_str = mock_get_bootargs;
    snprintf(ctx.jb_paths.jb_link, sizeof(ctx.jb_paths.jb_link), "%s/jb", tmpdir);
    snprintf(ctx.jb_paths.jb_flag, sizeof(ctx.jb_paths.jb_flag), "%s/jb.enabled", tmpdir);
    ctx.ops.sysctl_set_int = mock_sysctl_set_int;
    ctx.ops.sysctl_set_str = mock_sysctl_set_str;
    ctx.ops.notify_publish_u64 = mock_notify_publish;
    ctx.ops.nvram_set_str = mock_nvram_set;

    /* Fresh boot makes ZERO sysctl writes and ZERO NVRAM writes (only in-memory notifyd + MESCAL check) */
    (void)ann_settingsd_load_and_apply_boot(&ctx);
    assert(ctx.last_boot.applied_ok == 2); /* notifyd FOD + MESCAL reconcile */
    assert(mock.last_fod_packed == 0x01646445ULL);
    assert(ctx.last_boot.applied_skipped == 0);
    assert(ctx.last_boot.applied_err == 0);
    assert(mock.sysctl_int_calls == 0);
    assert(mock.sysctl_str_calls == 0);
    assert(mock.nvram_calls == 0);

    /* Non-NVRAM RESET_GROUP (touchid_ui) does not trigger an unnecessary NVRAM write */
    int nvram_before = mock.nvram_calls;
    char pre_resp[512];
    ann_settingsd_handle_request(&ctx, "RESET_GROUP touchid_ui", pre_resp, sizeof(pre_resp));
    assert(strncmp(pre_resp, "OK ", 3) == 0);
    assert(mock.nvram_calls == nvram_before);

    /* Boot apply with customized island tolerates missing fb_island ENOENT cleanly */
    assert(ann_settings_set_value(&ctx.state, ANN_SET_FB_ISLAND_W, 400));
    assert(ann_settings_save_plist(ctx.plist_path, &ctx.state) == 0);
    (void)ann_settingsd_load_and_apply_boot(&ctx);
    assert(ctx.last_boot.applied_skipped == 1);
    assert(ctx.last_boot.applied_err == 0);
    assert(mock.nvram_calls == 0);
    /* Restore factory state for socket tests */
    ann_settings_init_defaults(&ctx.state);
    assert(ann_settings_save_plist(ctx.plist_path, &ctx.state) == 0);

    int sfd = ann_settingsd_bind_socket(ctx.sock_path);
    assert(sfd >= 0);

    pthread_t th;
    struct server_thread_arg arg = { &ctx, sfd };
    assert(pthread_create(&th, NULL, server_thread, &arg) == 0);

    char resp[8192];
    rpc_call(ctx.sock_path, "PING\n", resp, sizeof(resp));
    assert(strcmp(resp, "OK PONG\n") == 0);

    /* SET valid runtime key */
    rpc_call(ctx.sock_path, "SET fb_overlay 2\n", resp, sizeof(resp));
    assert(strstr(resp, "OK fb_overlay=2 applied=1 reboot=0 rc=0") != NULL);

    /* SET runtime-only battery_only */
    rpc_call(ctx.sock_path, "SET battery_only 1\n", resp, sizeof(resp));
    assert(strstr(resp, "OK battery_only=1 applied=1 reboot=0 rc=0") != NULL);
    assert(mock.live_battery_only == 1);

    /* SET_ISLAND persists cleanly even when old kernel returns ENOENT */
    rpc_call(ctx.sock_path, "SET_ISLAND 1 350 48 400 100 45\n", resp, sizeof(resp));
    assert(strstr(resp, "OK island=1,350,48,400,100,45 applied=0 rc=2") != NULL);

    /* SET_ISLAND rejects out-of-bounds rect */
    rpc_call(ctx.sock_path, "SET_ISLAND 1 1100 48 400 100 45\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 22", 6) == 0);

    /* SET_FOD publishes packed state word immediately */
    rpc_call(ctx.sock_path, "SET_FOD 0 115 85 2\n", resp, sizeof(resp));
    assert(strstr(resp, "OK fod=0,115,85,2 ") != NULL);
    struct ann_fod_config unpacked;
    ann_fod_unpack(mock.last_fod_packed, &unpacked);
    assert(unpacked.style == ANN_FOD_STYLE_CLASSIC && unpacked.scale_pct == 115 &&
           unpacked.opacity_pct == 85 && unpacked.color_preset == 2);

    /* SET MESCAL=0 creates flag file; MESCAL=1 removes it */
    struct stat stbuf;
    rpc_call(ctx.sock_path, "SET mescal_enabled 0\n", resp, sizeof(resp));
    assert(strstr(resp, "OK mescal_enabled=0 applied=1") != NULL);
    assert(stat(ctx.mescal_flag_path, &stbuf) == 0);
    rpc_call(ctx.sock_path, "SET mescal_enabled 1\n", resp, sizeof(resp));
    assert(stat(ctx.mescal_flag_path, &stbuf) != 0 && errno == ENOENT);

    /* SET allowlisted boot-arg updates NVRAM annibale-boot-args */
    rpc_call(ctx.sock_path, "SET syssleep 1\n", resp, sizeof(resp));
    assert(strstr(resp, "OK syssleep=1 applied=1 reboot=1 rc=0") != NULL);
    assert(strcmp(mock.last_nvram_key, ANN_SETTINGS_NVRAM_KEY) == 0);
    assert(strcmp(mock.last_nvram_val, "syssleep=1") == 0);

    /* Reject forbidden / unknown / out-of-range / oversized requests */
    rpc_call(ctx.sock_path, "SET rd 0\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 2", 5) == 0);
    rpc_call(ctx.sock_path, "SET usb_handoff 1\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 2", 5) == 0);
    rpc_call(ctx.sock_path, "SET fb_overlay 9\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 22", 6) == 0);
    rpc_call(ctx.sock_path, "EXEC rm -rf /\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 22", 6) == 0);

    char giant[ANN_RPC_MAX_LINE + 32];
    memset(giant, 'A', sizeof(giant) - 2);
    giant[sizeof(giant) - 2] = '\n';
    giant[sizeof(giant) - 1] = '\0';
    rpc_call(ctx.sock_path, giant, resp, sizeof(resp));
    assert(strncmp(resp, "ERR 22", 6) == 0);

    /* GET_ALL reflects current values & staged bootargs */
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET fb_overlay=2\n") != NULL);
    assert(strstr(resp, "SET fb_island_x=350\n") != NULL);
    assert(strstr(resp, "SET fod_style=0\n") != NULL);
    assert(strstr(resp, "BOOTARGS syssleep=1\nEND\n") != NULL);

    /* Select the new style through the same request used by the preview. */
    rpc_call(ctx.sock_path, "SET_FOD 4 115 85 2\n", resp, sizeof(resp));
    assert(strstr(resp, "OK fod=4,115,85,2 ") != NULL);
    struct ann_settings_state saved;
    assert(ann_settings_load_plist(ctx.plist_path, &saved) == 0);
    ann_settings_get_fod(&saved, &unpacked);
    assert(unpacked.style == ANN_FOD_STYLE_LIQUID_GLASS && unpacked.scale_pct == 115 &&
           unpacked.opacity_pct == 85 && unpacked.color_preset == ANN_FOD_COLOR_BLUE);
    assert(mock.last_fod_packed == ann_fod_pack(&unpacked));

    mock.fail_notify_rc = EIO;
    assert_reset_rollback(&ctx, &mock, "RESET_GROUP touchid_ui\n", EIO);
    mock.fail_notify_rc = 0;

    /* RESET_GROUP touchid_ui MUST ONLY touch touchid_ui (never battery_only, overlay, island, or NVRAM) */
    int sc_int_before = mock.sysctl_int_calls;
    int sc_str_before = mock.sysctl_str_calls;
    int nv_before = mock.nvram_calls;
    int not_before = mock.notify_calls;
    rpc_call(ctx.sock_path, "RESET_GROUP touchid_ui\n", resp, sizeof(resp));
    assert(strncmp(resp, "OK group=touchid_ui ", 20) == 0);
    assert(mock.sysctl_int_calls == sc_int_before);
    assert(mock.sysctl_str_calls == sc_str_before);
    assert(mock.nvram_calls == nv_before);
    assert(mock.notify_calls == not_before + 1);
    assert(mock.last_fod_packed == 0x01646445ULL);
    assert(mock.live_battery_only == 1);
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET fod_style=4\n") != NULL);
    assert(strstr(resp, "SET fod_color_preset=1\n") != NULL);
    assert(strstr(resp, "SET fb_overlay=2\n") != NULL);
    assert(strstr(resp, "SET battery_only=1\n") != NULL);
    assert(strstr(resp, "BOOTARGS syssleep=1\nEND\n") != NULL);

    /* Performance resets must retain developer boot arguments and the selected overlay. */
    rpc_call(ctx.sock_path, "SET fb_overlay_items 5\n", resp, sizeof(resp));
    assert(strstr(resp, "OK fb_overlay_items=5 applied=1 reboot=0 rc=0"));
    assert(strcmp(mock.last_sysctl_name, "kern.annibale.fb_overlay_items") == 0);
    rpc_call(ctx.sock_path, "SET launch_boost 0\n", resp, sizeof(resp));
    assert(strstr(resp, "OK launch_boost=0 applied=1 reboot=0 rc=0"));
    assert(strcmp(mock.last_sysctl_name, "kern.annibale.launch_boost") == 0);
    rpc_call(ctx.sock_path, "SET fb_framephase 0\n", resp, sizeof(resp));
    assert(strstr(resp, "OK fb_framephase=0 applied=1 reboot=0 rc=0"));
    assert(strcmp(mock.last_sysctl_name, "kern.annibale.fb_framephase") == 0);
    rpc_call(ctx.sock_path, "SET fb_pcc 0\n", resp, sizeof(resp));
    assert(strstr(resp, "OK fb_pcc=0 applied=1 reboot=0 rc=0"));
    assert(strcmp(mock.last_sysctl_name, "kern.annibale.fb_pcc") == 0);
    rpc_call(ctx.sock_path, "SET cpufreq_mhz 2400\n", resp, sizeof(resp));
    assert(strstr(mock.last_nvram_val, "cpufreq_mhz=2400"));
    rpc_call(ctx.sock_path, "RESET_GROUP performance\n", resp, sizeof(resp));
    assert(strstr(resp, "OK group=performance "));
    assert(strcmp(mock.last_nvram_val, "syssleep=1") == 0);
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET launch_boost=1\n") && strstr(resp, "SET fb_framephase=1\n"));
    assert(strstr(resp, "SET fb_pcc=0\n") && strstr(resp, "SET fb_overlay_items=5\n"));
    rpc_call(ctx.sock_path, "SET fb_overlay_items 0\n", resp, sizeof(resp));
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET fb_overlay=2\n") && strstr(resp, "SET fb_overlay_items=0\n"));
    assert(mock.live_battery_only == 1);

    /* NVRAM write failure returns ERR and rolls back state + plist (never silent false-OK) */
    mock.fail_nvram_rc = EIO;
    rpc_call(ctx.sock_path, "SET gpu_log 1\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 5 apply_failed", 18) == 0);
    mock.fail_nvram_rc = 0;
    struct ann_settings_state check_disk;
    assert(ann_settings_load_plist(ctx.plist_path, &check_disk) == 0);
    assert(check_disk.values[ANN_SET_GPU_LOG] == 0);
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET gpu_log=0\n") != NULL);

    /* Runtime-only sysctl failure returns ERR and rolls back live state */
    mock.fail_sysctl_rc = EPERM;
    snprintf(mock.fail_sysctl_name, sizeof(mock.fail_sysctl_name), "kern.annibale.battery_only");
    rpc_call(ctx.sock_path, "SET battery_only 0\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 1 apply_failed", 18) == 0);
    assert(mock.live_battery_only == 1);

    /* Persisted sysctl real failure (EPERM) returns ERR and does not persist */
    snprintf(mock.fail_sysctl_name, sizeof(mock.fail_sysctl_name), "kern.annibale.fb_overlay");
    rpc_call(ctx.sock_path, "SET fb_overlay 1\n", resp, sizeof(resp));
    assert(strncmp(resp, "ERR 1 apply_failed", 18) == 0);
    mock.fail_sysctl_rc = 0;
    mock.fail_sysctl_name[0] = '\0';
    assert(ann_settings_load_plist(ctx.plist_path, &check_disk) == 0);
    assert(check_disk.values[ANN_SET_FB_OVERLAY] == 2);

    rpc_call(ctx.sock_path, "SET_FOD 0 100 100 0\n", resp, sizeof(resp));
    assert(mock.last_fod_packed == 0x00646405ULL);
    rpc_call(ctx.sock_path, "SET fb_overlay_items 5\n", resp, sizeof(resp));
    assert(strncmp(resp, "OK ", 3) == 0 && mock.live_overlay_items == 5);
    assert(mock.live_overlay == 2 && mock.live_battery_only == 1);
    snprintf(mock.fail_sysctl_name, sizeof(mock.fail_sysctl_name), "kern.annibale.fb_overlay_items");
    mock.fail_sysctl_rc = EPERM;
    assert_reset_rollback(&ctx, &mock, "RESET_ALL\n", EPERM);
    mock.fail_sysctl_rc = 0;

    /* The old kernel still returns ENOENT for the island controls. */
    rpc_call(ctx.sock_path, "RESET_ALL\n", resp, sizeof(resp));
    assert(strncmp(resp, "OK ", 3) == 0);
    assert(strcmp(mock.last_nvram_val, "") == 0);
    assert(mock.live_overlay == 0 && mock.live_overlay_items == 0 && mock.live_battery_only == 0);
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET fb_overlay=0\n") != NULL);
    assert(strstr(resp, "SET fb_pcc=1\n") != NULL);
    assert(strstr(resp, "SET annibale_usb=0\n") != NULL);
    assert(strstr(resp, "SET fb_island_x=415\n") != NULL);
    assert(strstr(resp, "SET fod_style=4\n") != NULL);
    assert(strstr(resp, "SET fod_color_preset=1\n") != NULL);
    assert(mock.last_fod_packed == 0x01646445ULL);
    assert(strstr(resp, "BOOTARGS \nEND\n") != NULL);

    /* Explicit S8 Stage D4 annibale_usb NVRAM round-trip via SET + GET_ALL */
    rpc_call(ctx.sock_path, "SET annibale_usb 1\n", resp, sizeof(resp));
    assert(strncmp(resp, "OK annibale_usb=1 applied=1 reboot=1 rc=0", 41) == 0);
    assert(strcmp(mock.last_nvram_val, "annibale_usb=1") == 0);
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET annibale_usb=1\n") != NULL);
    assert(strstr(resp, "BOOTARGS annibale_usb=1\nEND\n") != NULL);
    rpc_call(ctx.sock_path, "SET annibale_usb 0\n", resp, sizeof(resp));
    assert(strncmp(resp, "OK annibale_usb=0 applied=1 reboot=1 rc=0", 41) == 0);
    assert(strcmp(mock.last_nvram_val, "") == 0);
    rpc_call(ctx.sock_path, "GET_ALL\n", resp, sizeof(resp));
    assert(strstr(resp, "SET annibale_usb=0\n") != NULL);
    assert(strstr(resp, "BOOTARGS \nEND\n") != NULL);

    /* Stop server cleanly without racing server exit against accept() */
    stop = 1;
    int wake_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (wake_fd >= 0) {
        struct sockaddr_un waddr;
        memset(&waddr, 0, sizeof(waddr));
        waddr.sun_family = AF_UNIX;
        snprintf(waddr.sun_path, sizeof(waddr.sun_path), "%s", ctx.sock_path);
#ifdef __APPLE__
        waddr.sun_len = (unsigned char)sizeof(waddr);
#endif
        (void)connect(wake_fd, (struct sockaddr *)&waddr, sizeof(waddr));
        close(wake_fd);
    }
    pthread_join(th, NULL);
    close(sfd);
    unlink(ctx.sock_path);
    puts("  [PASS] UNIX socket daemon RPC, LOCAL_PEERCRED, boot-apply & RESET_ALL");
}

int main(int argc, char **argv) {
    assert(argc == 3);
    signal(SIGPIPE, SIG_IGN);
    test_catalog_and_validation();
    test_island_geometry();
    test_fod_packing();
    test_bootargs_allowlist_and_denylist();
    test_plist_persistence(argv[1]);
    test_daemon_socket_rpc(argv[1], argv[2]);
    return 0;
}
'''


def verify_plist_with_python(plist_path: Path) -> None:
    data = plistlib.loads(plist_path.read_bytes())
    assert data["schema_version"] == 3
    assert data["fb_overlay"] == 2
    assert data["fb_overlay_items"] == 5
    assert data["launch_boost"] is False
    assert data["fb_framephase"] is False
    assert data["fb_pcc"] is False
    assert data["fod_style"] == 0 and data["fod_color_preset"] == 0
    assert data["fod_scale_pct"] == 120
    assert data["fod_opacity_pct"] == 80
    assert data["fb_island_w"] == 420
    assert data["mescal_enabled"] is False
    assert data["syssleep"] is True
    # Sparse overrides: unmodified factory defaults must NOT be written to schema_version=2 plist.
    for omitted in ("fb_still", "gpu_target", "cpu_idle_depth", "adreno8_governor", "fb_relbuf", "fb_island_x"):
        assert omitted not in data, f"unmodified default {omitted} must be omitted from v2 sparse plist"
    assert "battery_only" not in data, "runtime-only battery_only must not be written to plist"
    assert "battery_unplugged" not in data, "runtime-only battery_unplugged must not be written to plist"
    assert "ddr_sleep_mode" not in data, "runtime-only ddr_sleep_mode must not be written to plist"
    print("  [PASS] Python plistlib.loads() verified sparse Apple XML 1.0 schema_version=2")


def verify_manifest_plists() -> None:
    for p in (
        APPS / "control_app.plist",
        APPS / "control_app.entitlements",
        USERLAND / "com.annibale.settingsd.plist",
    ):
        obj = plistlib.loads(p.read_bytes())
        assert isinstance(obj, dict) and len(obj) > 0, f"invalid plist {p}"
    ent = plistlib.loads((APPS / "control_app.entitlements").read_bytes())
    assert ent["application-identifier"] == "com.annibale.control"
    assert ent["platform-application"] is True
    assert ent["com.apple.private.security.no-container"] is True
    info = plistlib.loads((APPS / "control_app.plist").read_bytes())
    icon_files = info["CFBundleIcons"]["CFBundlePrimaryIcon"]["CFBundleIconFiles"]
    assert "AppIcon60x60" in icon_files, f"missing AppIcon60x60 in CFBundleIcons: {icon_files}"
    assert info["CFBundleSignature"] == "????"
    assert info["CFBundleSupportedPlatforms"] == ["iPhoneOS"]
    print("  [PASS] App Info.plist (with CFBundleIcons), entitlements & LaunchDaemon plist verified")


def verify_iphoneos_arm64e_compile(tmpdir: Path) -> None:
    if sys.platform != "darwin":
        print("  [SKIP] iPhoneOS arm64e compile check (non-Darwin host)")
        return
    sdk_check = subprocess.run(
        ["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        capture_output=True, text=True,
    )
    if sdk_check.returncode != 0:
        print("  [SKIP] iPhoneOS SDK unavailable")
        return

    clang = ["/usr/bin/xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64e",
             "-miphoneos-version-min=26.0", "-O1", "-Wall", "-Wextra", "-Werror",
             f"-I{APPS}"]

    # 1. Compile & link real arm64e root daemon annibale-settingsd
    daemon_bin = tmpdir / "annibale-settingsd"
    subprocess.run(
        clang + ["-framework", "CoreFoundation", "-framework", "IOKit",
                 str(CORE_C), str(DIAG_C), str(BUILTIN_C), str(SAFEMODE_C), str(JBD_C), str(DAEMON_C), "-o", str(daemon_bin)],
        check=True,
    )
    assert daemon_bin.stat().st_size > 16384

    # 2. Compile & link real arm64e AnnibaleControl UIKit app binary
    app_bin = tmpdir / "AnnibaleControl"
    subprocess.run(
        clang + ["-fobjc-arc", "-lz", "-framework", "UIKit", "-framework", "CoreGraphics",
                 "-framework", "QuartzCore", "-framework", "UniformTypeIdentifiers",
                 str(CORE_C), str(CLIENT_M), str(FOD_VC_M), str(ISLAND_VC_M),
                 str(DIAG_VC_M), str(SYSTEM_VC_M), str(JB_VC_M), str(USB_VC_M),
                 str(IPA_VC_M), str(MAIN_M),
                 "-o", str(app_bin)],
        check=True,
    )
    assert app_bin.stat().st_size > 32768
    print(f"  [PASS] real iPhoneOS arm64e link: annibale-settingsd ({daemon_bin.stat().st_size} B) "
          f"& AnnibaleControl ({app_bin.stat().st_size} B), 0 warnings")


def main() -> None:
    verify_manifest_plists()
    with tempfile.TemporaryDirectory(prefix="annibale-settings-test-") as td, \
         tempfile.TemporaryDirectory(dir="/tmp", prefix="as-") as sd:
        tmpdir = Path(td)
        harness = tmpdir / "harness.c"
        binary = tmpdir / "harness"
        harness.write_text(HOST_HARNESS_C)

        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-pthread",
             f"-I{APPS}", str(CORE_C), str(DIAG_C), str(BUILTIN_C), str(SAFEMODE_C), str(JBD_C), str(harness), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary), str(tmpdir), sd], check=True)
        verify_plist_with_python(tmpdir / "sub/settings.plist")
        verify_iphoneos_arm64e_compile(tmpdir)

    print("PASS: all AnnibaleControl / annibale-settingsd host & arm64e tests passed")


if __name__ == "__main__":
    main()
