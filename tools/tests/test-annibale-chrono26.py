#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for userland/src/inject/inject_chrono26.c."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INJECT_DIR = ROOT / "userland/src/inject"

TEST_C = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal CoreFoundation stub for Linux/host ASan+UBSan testing of Swift string bridging */
typedef unsigned long CFTypeID;
typedef struct fake_cf {
    CFTypeID type_id;
    int refcnt;
    char text[64];
} fake_cf_t;
typedef fake_cf_t *CFStringRef;

static int g_cf_live = 0;
static inline CFTypeID CFStringGetTypeID(void) { return 42UL; }
static inline CFTypeID CFGetTypeID(const void *p) { return ((const fake_cf_t *)p)->type_id; }
static inline void CFRelease(const void *p) {
    fake_cf_t *o = (fake_cf_t *)p;
    assert(o != NULL && o->refcnt > 0);
    o->refcnt--;
    if (o->refcnt == 0) {
        g_cf_live--;
        free(o);
    }
}
static inline bool CFEqual(const void *a, const void *b) {
    const fake_cf_t *fa = (const fake_cf_t *)a;
    const fake_cf_t *fb = (const fake_cf_t *)b;
    return fa->type_id == fb->type_id && strcmp(fa->text, fb->text) == 0;
}
static fake_cf_t g_lit_heic  = { 42UL, 9999, "public.heic" };
static fake_cf_t g_lit_heics = { 42UL, 9999, "public.heics" };
#define CFSTR(s) (strcmp((s), "public.heic") == 0 ? &g_lit_heic : &g_lit_heics)

#define CHRONO26_HOST_TEST 1
#include "inject_chrono26.c"

static CFStringRef fake_bridge(uint64_t w0, uint64_t w1) {
    (void)w1;
    fake_cf_t *o = (fake_cf_t *)calloc(1u, sizeof(*o));
    assert(o != NULL);
    o->type_id = (w0 == 99ULL) ? 7UL : 42UL;
    o->refcnt = 1;
    if (w0 == 1ULL) strcpy(o->text, "public.heic");
    else if (w0 == 2ULL) strcpy(o->text, "public.heics");
    else if (w0 == 3ULL) strcpy(o->text, "public.png");
    else if (w0 == 4ULL) strcpy(o->text, "public.jpeg");
    else strcpy(o->text, "not-a-string");
    g_cf_live++;
    return o;
}

int main(void) {
    /* 1. Swift small-string public.heic / public.heics -> public.png */
    uint64_t w0 = SWIFT_SMALL_HEIC_W0, w1 = SWIFT_SMALL_HEIC_W1;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, NULL) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1);

    w0 = SWIFT_SMALL_HEICS_W0; w1 = SWIFT_SMALL_HEICS_W1;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, NULL) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1);

    /* 2. Small-string public.png is unchanged and never calls bridge */
    w0 = SWIFT_SMALL_PNG_W0; w1 = SWIFT_SMALL_PNG_W1;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, fake_bridge) == false);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1);
    assert(g_cf_live == 0);

    /* 3. Heap/bridged Swift strings */
    w0 = 1ULL; w1 = 0x8000000000000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, fake_bridge) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1);
    assert(g_cf_live == 0);

    w0 = 2ULL; w1 = 0x8000000000000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, fake_bridge) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1);
    assert(g_cf_live == 0);

    w0 = 4ULL; w1 = 0x8000000000000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, fake_bridge) == false);
    assert(w0 == 4ULL && w1 == 0x8000000000000000ULL);
    assert(g_cf_live == 0);

    /* Non-CFString bridged object safely released without crash */
    w0 = 99ULL; w1 = 0x8000000000000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, fake_bridge) == false);
    assert(g_cf_live == 0);

    /* 4. Watchdog widget blocklist & opt-out flags */
    assert(rw_chrono_match_blocked_widget_bundle_id_v57(NULL, false, false) == NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Home.HomeWidget", false, false) != NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Home.HomeWidget", true, false) == NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Health.Sleep.SleepWidgetExtension", false, false) != NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Health.HealthBalanceWidgetExtension", false, false) != NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Passbook.PassbookWidgets", false, false) != NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Health.Sleep.SleepWidgetExtension", false, true) == NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Passbook.PassbookWidgets", false, true) == NULL);
    /* Benign widgets remain 100% untouched */
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.weather.widget", false, false) == NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.mobiletimer.WorldClockWidget", false, false) == NULL);
    assert(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Home.HomeWidget.Interactive", false, false) == NULL);
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Passbook.PassbookWidgets", false) == true);
    assert(rw_chrono_should_block_widget_bundle_id("com.apple.Passbook.PassbookWidgets", true) == false);

    /* 5. Dyld image gating & verbosity / log throttle */
    assert(rw_chrono_image_action(true, false, false, true, "ChronoServices") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, true, true, true, "ChronoServices") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, false, false, false, "ChronoServices") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, false, false, true, "ChronoServices") == RW_CHRONO_IMG_HOOK_CS);
    assert(rw_chrono_image_action(false, true, false, true, "ChronoServices") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, false, false, true, "ExtensionFoundation") == RW_CHRONO_IMG_HOOK_EX);
    assert(rw_chrono_image_action(false, false, false, true, "UIKitCore") == RW_CHRONO_IMG_NONE);

    assert(rw_chrono_verbose_enabled(NULL) == false);
    assert(rw_chrono_verbose_enabled("0") == false);
    assert(rw_chrono_verbose_enabled("1") == true);
    assert(rw_chrono_verbose_enabled("YES") == true);
    assert(rw_chrono_should_log_init(false) == false);
    assert(rw_chrono_should_log_init(true) == true);
    assert(rw_chrono_should_log_widget_block(0u, false) == false);
    assert(rw_chrono_should_log_widget_block(1u, false) == true);
    assert(rw_chrono_should_log_widget_block(2u, false) == true);
    assert(rw_chrono_should_log_widget_block(3u, false) == false);
    assert(rw_chrono_should_log_widget_block(100u, false) == true);
    assert(rw_chrono_should_log_widget_block(25u, true) == true);

    printf("PASS: test-annibale-chrono26 host ASan+UBSan assertions passed\n");
    return 0;
}
'''


def main() -> int:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        print("SKIP: no host C compiler found", file=sys.stderr)
        return 0
    with tempfile.TemporaryDirectory(prefix="chrono26-test-") as td:
        src = Path(td) / "test_chrono26.c"
        exe = Path(td) / "test_chrono26"
        src.write_text(TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{INJECT_DIR}",
            str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
