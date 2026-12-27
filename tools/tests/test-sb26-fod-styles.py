#!/usr/bin/env python3
"""Host ASan+UBSan & real iPhoneOS arm64e regression tests for SpringBoard's
Touch ID indicator (userland/src/inject/inject_sb26_fod.c).

Verifies:
  1. Style unpacking matches ann_fod_pack() across all styles and colors.
  2. Liquid Glass (4) matches the preview and clears its bitmap on return to a vector style.
  3. Hidden style (3) hides fod_root AND removes animations while STILL keeping
     fod_cur_state active and publishing kern.annibale.fp_lock_target = 1 on lock screen
     (and 0 behind passcode keypad or when hud state == 0).
  4. Real iPhoneOS arm64e compilation (-Os -Wall -Wextra -Werror -fsyntax-only) of
     inject_sb26_fod.c and inject_mescal.m.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INJECT = ROOT / "userland/src/inject"
APPS = ROOT / "userland/src/apps"

HARNESS_M = r'''
#import <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <notify.h>
#include <sys/sysctl.h>
#include "annibale_fod_render.h"

/* Mock state captured from inject_sb26_fod.c */
static int g_fp_target_val = -1;
static int g_fp_target_calls = 0;
static BOOL g_lock_ui_locked = YES;
static BOOL g_lock_screen_visible = YES;
static BOOL g_passcode_visible = NO;

static uint64_t g_notify_hud_state = 0;
static uint64_t g_notify_style_state = 0;
static int g_last_root_hidden = -1;
static float g_last_root_opacity = -1.0f;
static double g_last_root_scale = -1.0;
static int g_wave_anim_count = 0;
static int g_wave_remove_count = 0;

/* Minimal mock ObjC classes standing in for UIWindow/CALayer/CAShapeLayer/SBLockScreenManager */
@interface MockLayer : NSObject
@property (nonatomic, assign) CGRect bounds;
@property (nonatomic, assign) CGPoint position;
@property (nonatomic, assign) BOOL hidden;
@property (nonatomic, assign) float opacity;
@property (nonatomic, weak) MockLayer *superlayer;
@property (nonatomic, strong) NSMutableArray *subs;
@property (nonatomic, assign) double lastScale;
@property (nonatomic, assign) double lineWidth;
@property (nonatomic, strong) id contents;
@property (nonatomic, assign) BOOL hasPath;
@property (nonatomic, assign) double strokeAlpha;
@property (nonatomic, assign) int anims;
- (void)addSublayer:(MockLayer *)l;
- (void)removeFromSuperlayer;
- (void)removeAllAnimations;
- (void)addAnimation:(id)anim forKey:(NSString *)key;
- (void)setPath:(void *)p;
- (void)setFillColor:(void *)c;
- (void)setStrokeColor:(void *)c;
- (void)setLineCap:(id)v;
- (void)setLineJoin:(id)v;
- (void)setShadowColor:(void *)c;
- (void)setShadowOpacity:(float)v;
- (void)setShadowRadius:(double)v;
- (void)setShadowOffset:(CGSize)v;
@end

@implementation MockLayer
- (instancetype)init {
    self = [super init];
    if (self) { _subs = [NSMutableArray array]; _opacity = 1.0f; _lastScale = 1.0; }
    return self;
}
- (void)addSublayer:(MockLayer *)l { l.superlayer = self; [_subs addObject:l]; }
- (void)removeFromSuperlayer { [_superlayer.subs removeObject:self]; _superlayer = nil; }
- (void)setHidden:(BOOL)h { _hidden = h; if (_subs.count == 3) g_last_root_hidden = h ? 1 : 0; }
- (void)setOpacity:(float)o { _opacity = o; if (_subs.count == 3) g_last_root_opacity = o; }
- (void)setValue:(id)v forKeyPath:(NSString *)kp {
    if ([kp isEqualToString:@"transform.scale"] && [v respondsToSelector:@selector(doubleValue)]) {
        _lastScale = [v doubleValue];
        if (_subs.count == 3) g_last_root_scale = _lastScale;
    }
}
- (void)removeAllAnimations { _anims = 0; g_wave_remove_count++; }
- (void)addAnimation:(id)anim forKey:(NSString *)key { (void)anim; (void)key; _anims++; g_wave_anim_count++; }
- (void)setPath:(void *)p { _hasPath = p != NULL; }
- (void)setFillColor:(void *)c { (void)c; }
- (void)setStrokeColor:(void *)c { _strokeAlpha = c ? CGColorGetAlpha(c) : 0; }
- (void)setLineCap:(id)v { (void)v; }
- (void)setLineJoin:(id)v { (void)v; }
- (void)setShadowColor:(void *)c { (void)c; }
- (void)setShadowOpacity:(float)v { (void)v; }
- (void)setShadowRadius:(double)v { (void)v; }
- (void)setShadowOffset:(CGSize)v { (void)v; }
@end

@interface SBStatusBarWindow : NSObject
@property (nonatomic, strong) MockLayer *layer;
@end
@implementation SBStatusBarWindow
@end

@interface SBLockScreenManager : NSObject
+ (instancetype)sharedInstance;
- (BOOL)isUILocked;
- (BOOL)isLockScreenVisible;
- (BOOL)isPasscodeEntryVisible;
@end
@implementation SBLockScreenManager
+ (instancetype)sharedInstance {
    static SBLockScreenManager *m;
    if (!m) m = [SBLockScreenManager new];
    return m;
}
- (BOOL)isUILocked { return g_lock_ui_locked; }
- (BOOL)isLockScreenVisible { return g_lock_screen_visible; }
- (BOOL)isPasscodeEntryVisible { return g_passcode_visible; }
@end

@interface UIWindow : NSObject
+ (NSArray *)allWindowsIncludingInternalWindows:(BOOL)a onlyVisibleWindows:(BOOL)b;
@end
@implementation UIWindow
+ (NSArray *)allWindowsIncludingInternalWindows:(BOOL)a onlyVisibleWindows:(BOOL)b {
    (void)a; (void)b;
    static SBStatusBarWindow *w;
    if (!w) {
        w = [SBStatusBarWindow new];
        w.layer = [MockLayer new];
        w.layer.bounds = CGRectMake(0, 0, 402, 874);
    }
    return @[w];
}
@end

@interface MockAnim : NSObject
+ (instancetype)animationWithKeyPath:(NSString *)kp;
- (void)setFromValue:(id)v;
- (void)setToValue:(id)v;
- (void)setDuration:(double)d;
- (void)setRepeatCount:(float)r;
- (void)setRemovedOnCompletion:(BOOL)b;
@end
@implementation MockAnim
+ (instancetype)animationWithKeyPath:(NSString *)kp { (void)kp; return [MockAnim new]; }
- (void)setFromValue:(id)v { (void)v; }
- (void)setToValue:(id)v { (void)v; }
- (void)setDuration:(double)d { (void)d; }
- (void)setRepeatCount:(float)r { (void)r; }
- (void)setRemovedOnCompletion:(BOOL)b { (void)b; }
@end

/* Intercept notify_get_state, sysctlbyname, objc_getClass, and dlopen/dlsym */
static int mock_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    (void)oldp; (void)oldlenp;
    if (strcmp(name, "kern.annibale.fp_lock_target") == 0 && newp && newlen == sizeof(int)) {
        g_fp_target_val = *(int *)newp;
        g_fp_target_calls++;
        return 0;
    }
    return -1;
}
static uint32_t mock_notify_get_state(int tok, uint64_t *state) {
    if (tok == 101) { *state = g_notify_hud_state; return NOTIFY_STATUS_OK; }
    if (tok == 102) { *state = g_notify_style_state; return NOTIFY_STATUS_OK; }
    return NOTIFY_STATUS_INVALID_TOKEN;
}
static Class mock_objc_getClass(const char *name) {
    if (strcmp(name, "CALayer") == 0 || strcmp(name, "CAShapeLayer") == 0) return [MockLayer class];
    if (strcmp(name, "CABasicAnimation") == 0) return [MockAnim class];
    if (strcmp(name, "CATransaction") == 0) return Nil;
    return objc_getClass(name);
}
static void *mock_cg_color(double r, double g, double b, double a) {
    return CGColorCreateSRGB(r, g, b, a);
}
static void *mock_cg_path_ellipse(struct { struct { double x, y; } o; struct { double w, h; } s; } r, const void *m) {
    (void)r; (void)m;
    return (void *)CFRetain(CFSTR("ell"));
}
static void *mock_cg_path_mutable(void) { return (void *)CFRetain(CFSTR("mut")); }
static void mock_cg_path_move(void *p, const void *m, double x, double y) { (void)p;(void)m;(void)x;(void)y; }
static void mock_cg_path_line(void *p, const void *m, double x, double y) { (void)p;(void)m;(void)x;(void)y; }
static void mock_cg_path_add_ell(void *p, const void *m, struct { struct { double x, y; } o; struct { double w, h; } s; } r) {
    (void)p;(void)m;(void)r;
}
static void *mock_dlopen(const char *p, int m) { (void)p; (void)m; return (void *)0x1; }
static void *mock_dlsym(void *h, const char *s) {
    (void)h;
    if (strcmp(s, "CGColorSpaceCreateDeviceRGB") == 0) return (void *)CGColorSpaceCreateDeviceRGB;
    if (strcmp(s, "CGBitmapContextCreate") == 0) return (void *)CGBitmapContextCreate;
    if (strcmp(s, "CGBitmapContextGetData") == 0) return (void *)CGBitmapContextGetData;
    if (strcmp(s, "CGBitmapContextCreateImage") == 0) return (void *)CGBitmapContextCreateImage;
    if (strcmp(s, "CGColorCreateSRGB") == 0) return (void *)mock_cg_color;
    if (strcmp(s, "CGPathCreateWithEllipseInRect") == 0) return (void *)mock_cg_path_ellipse;
    if (strcmp(s, "CGPathCreateMutable") == 0) return (void *)mock_cg_path_mutable;
    if (strcmp(s, "CGPathMoveToPoint") == 0) return (void *)mock_cg_path_move;
    if (strcmp(s, "CGPathAddLineToPoint") == 0) return (void *)mock_cg_path_line;
    if (strcmp(s, "CGPathAddEllipseInRect") == 0) return (void *)mock_cg_path_add_ell;
    return NULL;
}

#define sysctlbyname mock_sysctlbyname
#define notify_get_state mock_notify_get_state
#define objc_getClass mock_objc_getClass
#define dlopen mock_dlopen
#define dlsym mock_dlsym

#include "inject_sb26_fod.c"

enum { SIDE = 88 * 3, PIXELS = SIDE * SIDE };
struct pixel { uint8_t r, g, b, a; };

static NSData *glass_pixels(CGImageRef image) {
    assert(image && CGImageGetWidth(image) == SIDE && CGImageGetHeight(image) == SIDE);
    assert(CGImageGetBytesPerRow(image) == SIDE * 4 && CGImageGetBitsPerComponent(image) == 8);
    assert(CGImageGetAlphaInfo(image) == kCGImageAlphaPremultipliedLast);
    NSData *rgba = CFBridgingRelease(CGDataProviderCopyData(CGImageGetDataProvider(image)));
    assert(rgba.length == PIXELS * sizeof(struct pixel));
    return rgba;
}

static void check_glass_contrast(NSData *rgba) {
    const struct pixel *pixels = rgba.bytes;
    assert(pixels[(SIDE / 2) * SIDE + SIDE / 2].a < 32);
    unsigned on_dark = 0, on_light = 0, asymmetric = 0;
    for (int i = 0; i < PIXELS; i++) {
        struct pixel p = pixels[i], opposite = pixels[PIXELS - 1 - i];
        assert(p.r <= p.a && p.g <= p.a && p.b <= p.a);
        if (i % SIDE == 0 || i % SIDE == SIDE - 1 || i < SIDE || i >= PIXELS - SIDE) assert(p.a == 0);
        /* Premultiplied luminance differs from black by Y and from white by alpha - Y. */
        int y = (p.r + 2 * p.g + p.b) / 4;
        on_dark += y >= 48;
        on_light += p.a - y >= 32;
        asymmetric += abs(y - (opposite.r + 2 * opposite.g + opposite.b) / 4) >= 32;
    }
    assert(on_dark > SIDE && on_light > SIDE && asymmetric > SIDE);
}

static void check_liquid_glass(void) {
    assert(!strcmp(ann_fod_style_title(ANN_FOD_STYLE_LIQUID_GLASS), "液态玻璃"));
    assert(strcmp(ann_fod_style_title(ANN_FOD_STYLE_LIQUID_GLASS), ann_fod_style_title(ANN_FOD_STYLE_MINIMAL_RING)));
    MockLayer *root = fod_root, *wave = fod_wave, *halo = fod_halo, *detail = fod_detail;
    assert(!root.contents && halo.hasPath && detail.hasPath);
    NSData *images[2][ANN_FOD_COLOR_COUNT];
    for (uint32_t preset = 0; preset < ANN_FOD_COLOR_COUNT; preset++) {
        struct ann_fod_config cfg = { ANN_FOD_STYLE_LIQUID_GLASS, 120, 80, preset };
        g_notify_style_state = ann_fod_pack(&cfg);
        fod_sync_style_from_notify();
        for (int pressed = 0; pressed <= 1; pressed++) {
            fod_apply_state_internal(pressed ? 2 : 1, false);
            assert(fod_built_style == ANN_FOD_STYLE_LIQUID_GLASS && !root.hidden);
            assert(fabs(root.lastScale - 1.2) < 0.01 && fabs(root.opacity - 0.8) < 0.01);
            assert(wave.hasPath && !halo.hasPath && !detail.hasPath);
            assert(fabs(wave.lineWidth - 0.8) < 0.01 && fabs(wave.strokeAlpha - (pressed ? 0.48 : 0.22)) < 0.01);
            NSData *pixels = glass_pixels((__bridge CGImageRef)root.contents);
            id frame = root.contents;
            fod_apply_state_internal(pressed ? 2 : 1, false);
            assert(root.contents == frame);
            CGImageRef preview = ann_fod_create_liquid_glass(preset, pressed);
            assert([pixels isEqualToData:glass_pixels(preview)]);
            CGImageRelease(preview);
            check_glass_contrast(pixels);
            for (uint32_t other = 0; other < preset; other++) {
                assert(![pixels isEqualToData:images[pressed][other]]);
            }
            if (pressed) assert(![pixels isEqualToData:images[0][preset]]);
            images[pressed][preset] = pixels;
        }
    }
    g_notify_style_state = ann_fod_pack(NULL);
    fod_sync_style_from_notify();
    assert(fod_built_style == ANN_FOD_STYLE_LIQUID_GLASS && root.contents);
    struct ann_fod_config ring = { ANN_FOD_STYLE_MINIMAL_RING, 100, 100, ANN_FOD_COLOR_WHITE };
    g_notify_style_state = ann_fod_pack(&ring);
    fod_sync_style_from_notify();
    assert(fod_built_style == ANN_FOD_STYLE_MINIMAL_RING && !root.contents);
    assert(halo.hasPath && detail.hasPath);
}

int main(void) {
    @autoreleasepool {
        fod_notify_tok = 101;
        fod_style_tok = 102;

        assert(fod_cfg.style == ANN_FOD_STYLE_LIQUID_GLASS && fod_cfg.color_preset == ANN_FOD_COLOR_WHITE);
        g_notify_style_state = 0;
        g_notify_hud_state = 1;   /* ready */
        fod_sync_style_from_notify();
        fod_sync_from_notify();
        assert(fod_built_style == ANN_FOD_STYLE_LIQUID_GLASS && fod_cfg.color_preset == ANN_FOD_COLOR_WHITE);
        struct ann_fod_palette preview = ann_fod_palette_for(ANN_FOD_COLOR_WHITE);
        struct fod_palette lock = fod_palette_for(fod_cfg.color_preset);
        assert(preview.accent.r == lock.accent.r && preview.accent.g == lock.accent.g && preview.accent.b == lock.accent.b);
        assert(strcmp(ann_fod_style_title(UINT32_MAX), "液态玻璃") == 0);
        assert(strcmp(ann_fod_style_subtitle(UINT32_MAX), ann_fod_style_subtitle(ANN_FOD_STYLE_LIQUID_GLASS)) == 0);
        assert(strcmp(ann_fod_color_title(UINT32_MAX), ann_fod_color_title(ANN_FOD_COLOR_WHITE)) == 0);
        assert(g_last_root_hidden == 0);
        assert(g_fp_target_val == 1);
        assert(g_wave_anim_count >= 2);

        g_notify_style_state = 0x00646405ULL;
        fod_sync_style_from_notify();
        assert(fod_built_style == ANN_FOD_STYLE_CLASSIC && fod_cfg.color_preset == ANN_FOD_COLOR_CYAN);
        g_notify_style_state = 0x0f6464f5ULL;
        fod_sync_style_from_notify();
        assert(fod_built_style == ANN_FOD_STYLE_LIQUID_GLASS && fod_cfg.color_preset == ANN_FOD_COLOR_WHITE);

        /* 2. Switch live to Minimal Ring (1) at 120% scale, 80% opacity, Blue (2) */
        struct ann_fod_config cfg = { ANN_FOD_STYLE_MINIMAL_RING, 120, 80, ANN_FOD_COLOR_BLUE };
        g_notify_style_state = ann_fod_pack(&cfg);
        fod_sync_style_from_notify();
        assert(fod_cfg.style == ANN_FOD_STYLE_MINIMAL_RING);
        assert(fod_built_style == ANN_FOD_STYLE_MINIMAL_RING);
        assert(g_last_root_hidden == 0);
        assert(fabs(g_last_root_scale - 1.20) < 0.01);
        assert(fabsf(g_last_root_opacity - 0.80f) < 0.01f);
        assert(g_fp_target_val == 1);

        check_liquid_glass();

        /* 3. Switch live to Soft Halo (2) + Pressed state (2) */
        cfg.style = ANN_FOD_STYLE_SOFT_HALO;
        cfg.color_preset = ANN_FOD_COLOR_AMBER;
        g_notify_style_state = ann_fod_pack(&cfg);
        g_notify_hud_state = 2; /* pressed */
        fod_sync_style_from_notify();
        fod_sync_from_notify();
        assert(fod_built_style == ANN_FOD_STYLE_SOFT_HALO);
        assert(g_last_root_hidden == 0);
        assert(g_fp_target_val == 1);

        /* 4. Switch to Hidden (3): visual hidden, animations cleared, fp_lock_target STILL 1! */
        cfg.style = ANN_FOD_STYLE_HIDDEN;
        g_notify_style_state = ann_fod_pack(&cfg);
        fod_sync_style_from_notify();
        assert(fod_cfg.style == ANN_FOD_STYLE_HIDDEN);
        assert(g_last_root_hidden == 1);
        assert(fod_cur_state == 2u);
        assert(g_fp_target_val == 1);

        /* 5. Hidden mode from cold boot (fod_root == nil): fp_lock_target STILL 1 on lock screen! */
        fod_root = nil;
        g_notify_hud_state = 1;
        fod_sync_from_notify();
        assert(fod_root == nil);
        assert(fod_cur_state == 1u);
        assert(g_fp_target_val == 1);

        /* 6. Passcode keypad visible -> fp_lock_target drops to 0 */
        g_passcode_visible = YES;
        sb26_refresh_fod_target();
        assert(g_fp_target_val == 0);

        /* 7. Keypad dismissed -> fp_lock_target returns to 1; HUD off -> 0 */
        g_passcode_visible = NO;
        sb26_refresh_fod_target();
        assert(g_fp_target_val == 1);
        g_notify_hud_state = 0;
        fod_sync_from_notify();
        assert(g_fp_target_val == 0);
    }
    puts("  [PASS] SpringBoard FOD style switching and visibility");
    return 0;
}
'''


def verify_arm64e_syntax() -> None:
    if sys.platform != "darwin":
        return
    sdk = subprocess.run(["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                         capture_output=True, text=True)
    if sdk.returncode != 0:
        return
    base = ["/usr/bin/xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64e",
            "-miphoneos-version-min=26.0", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{INJECT}", f"-I{APPS}", "-fsyntax-only"]
    subprocess.run(base + [str(INJECT / "inject_sb26_fod.c")], check=True)
    subprocess.run(base + ["-fno-objc-arc", str(INJECT / "inject_mescal.m")], check=True)
    print("  [PASS] real iPhoneOS arm64e syntax: inject_sb26_fod.c & inject_mescal.m (0 warnings)")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="sb26-fod-styles-") as td:
        tmpdir = Path(td)
        mfile = tmpdir / "test.m"
        binary = tmpdir / "test"
        mfile.write_text(HARNESS_M)
        subprocess.run(
            ["clang", "-O1", "-g", "-fobjc-arc", "-Wall", "-Wextra",
             "-fsanitize=address,undefined",
             f"-I{INJECT}", f"-I{APPS}",
             "-framework", "Foundation", "-framework", "CoreGraphics",
             str(APPS / "annibale_settings_core.c"), str(mfile), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary)], check=True)
    verify_arm64e_syntax()
    print("PASS: SpringBoard FOD styles")


if __name__ == "__main__":
    main()
