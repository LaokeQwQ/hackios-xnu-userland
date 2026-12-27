#!/usr/bin/env python3
"""Run the production scene dump against Objective-C objects with measured and invalid ABIs."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HARNESS = r'''
#import <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <errno.h>
static const char *query_text, *program = "SpringBoard";
static int query_failed;
static int query_read(void *unused, char *buf, int size)
{
    (void)unused;
    if (query_failed && !*query_text) { errno = EIO; return -1; }
    int n = MIN((int)strlen(query_text), size);
    memcpy(buf, query_text, n);
    query_text += n;
    return n;
}
static FILE *query_open(const char *path, const char *mode)
{
    if (!strstr(path, "/layers-query.txt") || strcmp(mode, "r")) abort();
    return query_text ? funopen(NULL, query_read, NULL, NULL, NULL) : NULL;
}
static Class mock_sdf_class;
static id test_objc_getClass(const char *name)
{
    if (!strcmp(name, "BSSettings")) return objc_getClass("TestPortalSettings");
    if (mock_sdf_class && !strcmp(name, "CASDFElementLayer")) return (id)mock_sdf_class;
    return objc_getClass(name);
}
#define objc_getClass test_objc_getClass
#define fopen query_open
#define getprogname() program
#include SCENE_SOURCE
#undef getprogname
#undef fopen

int sb26_boot_arg_present(const char *wanted) {
    (void)wanted;
    return 0;
}
#undef objc_getClass

static id scene_value, process_value, settings_value, identifier_value, layers_value;
static int bad_calls, failures, context_reads;
static BOOL flags_enabled = YES;

static id object_value(id self, SEL selector)
{
    (void)self;
    const char *name = sel_getName(selector);
    if (!strcmp(name, "scene")) return scene_value;
    if (!strcmp(name, "clientProcess")) return process_value;
    if (!strcmp(name, "settings")) return settings_value;
    if (!strcmp(name, "identifier")) return identifier_value;
    if (!strcmp(name, "layerManager")) return scene_value;
    if (!strcmp(name, "layers")) return layers_value;
    if (!strcmp(name, "mode") || !strcmp(name, "operation")) return @"mock";
    return nil;
}

static BOOL flag_value(id self, SEL selector)
{
    (void)self;
    const char *name = sel_getName(selector);
    return flags_enabled && strcmp(name, "isActive") && strcmp(name, "isPendingExit");
}

static long long signed_value(id self, SEL selector)
{
    (void)self;
    if (!strcmp(sel_getName(selector), "versionedPID")) return (1LL << 40) + 7;
    if (!strcmp(sel_getName(selector), "contentState")) return 2;
    return 4;
}

static unsigned long long count_value(id self, SEL selector)
{
    (void)self; (void)selector;
    return 3;
}

static signed char activity_value(id self, SEL selector)
{
    (void)self; (void)selector;
    return -50;
}

static double double_value(id self, SEL selector)
{
    (void)self; (void)selector;
    return 0.25;
}

static int bad_value(id self, SEL selector)
{
    (void)self; (void)selector;
    bad_calls++;
    return 0;
}

static id forbidden_value(id self, SEL selector)
{
    (void)self; (void)selector;
    abort();
}

static long long bad_argument(id self, SEL selector, id argument)
{
    (void)self; (void)selector; (void)argument;
    bad_calls++;
    return 0;
}

static Class new_class(const char *name, Class superclass)
{
    Class cls = objc_allocateClassPair(superclass, name, 0);
    if (!cls) abort();
    return cls;
}

static void add(Class cls, const char *name, IMP implementation, const char *type)
{
    if (!class_addMethod(cls, sel_registerName(name), implementation, type)) abort();
}

static id instance(Class cls)
{
    objc_registerClassPair(cls);
    return [[cls alloc] init];
}

static void expect(const char *label, BOOL condition)
{
    printf("%s %s\n", condition ? "PASS" : "FAIL", label);
    failures += !condition;
}

static char *capture(id view, BOOL sdf)
{
    FILE *output = tmpfile();
    int saved = dup(STDERR_FILENO);
    if (!output || saved < 0 || dup2(fileno(output), STDERR_FILENO) < 0) abort();
    lines = 0;
    if (!view) dump_from_query_file();
    else if (sdf) describe_sdf(view, 2);
    else describe_scene(view, 2);
    fflush(stderr);
    if (dup2(saved, STDERR_FILENO) < 0) abort();
    close(saved);
    long size = ftell(output);
    rewind(output);
    char *text = calloc((size_t)size + 1, 1);
    if (!text || fread(text, 1, (size_t)size, output) != (size_t)size) abort();
    fclose(output);
    return text;
}

@interface UIViewController : NSObject
@property (assign) id parentViewController;
@end
@implementation UIViewController
- (id)nextResponder { abort(); }
@end
@interface CSPosterSwitcherViewController : UIViewController
@property (assign) id existing;
@end
@implementation CSPosterSwitcherViewController
- (id)_sceneIfExists { return self.existing; }
- (id)scene { abort(); }
- (BOOL)hasEverAppeared { return YES; }
- (BOOL)handledInitialTransition { return YES; }
- (BOOL)hasCommittedInContentReadyState { return NO; }
- (BOOL)hasTransferredInitialTouches { return NO; }
@end

@interface TestPortalSettings : NSObject @end
@implementation TestPortalSettings
- (id)objectForSetting:(unsigned long long)key {
    switch (key) {
    case 0x63db: case 0x63dd: return @(1ULL << 35);
    case 0x63dc: return @123456789;
    case 0x63de: return @(1ULL << 32);
    case 0x63df: return @"wrong type";
    default: abort();
    }
}
@end
@interface HostSettings : NSObject { @public id _legacyOtherSettings; } @end
@implementation HostSettings
- (id)otherSettings { abort(); }
- (BOOL)isForeground { return YES; }
@end
@interface UIScenePresentationContext : NSObject @end
@implementation UIScenePresentationContext
- (unsigned long long)renderingMode { return 1; }
@end

@interface _UISceneLayerHostContainerView : NSObject {
@public
    id _hostedLayers, _hostViews, _presentationContext, _hiddenLayers;
}
@property (assign) id nextResponder;
@end
@implementation _UISceneLayerHostContainerView
- (id)scene { return scene_value; }
- (long long)renderingMode { abort(); }
- (id)_presentationContext { return _presentationContext; }
- (id)valueForKey:(NSString *)key { (void)key; abort(); }
- (NSString *)description { abort(); }
@end
@interface Other_UISceneLayerHostContainerView : NSObject @end
@implementation Other_UISceneLayerHostContainerView
- (id)scene { abort(); }
@end

@interface TestLayer : NSObject
@property (assign) id delegate, superlayer;
@property (assign) NSArray *sublayers;
@property BOOL isHidden;
@property float opacity;
@end
@implementation TestLayer
- (struct rect)bounds { return (struct rect){0, 0, 300, 600}; }
- (id)contents { abort(); }
- (id)filters { abort(); }
- (id)backgroundColor { abort(); }
@end

static TestLayer *root;
@interface UIWindow : NSObject @end
@implementation UIWindow
+ (NSArray *)allWindowsIncludingInternalWindows:(BOOL)internal onlyVisibleWindows:(BOOL)visible
{
    if (!internal || visible) abort();
    return @[[self new]];
}
- (TestLayer *)layer { return root; }
- (unsigned)_contextId { context_reads++; return 0; }
@end

static void run_query(const char *scenario)
{
    query_text = "filter=_UISceneLayerHostContainerView below=0 full=0";
    root = [TestLayer new];
    root.opacity = 1;
    root.delegate = [Other_UISceneLayerHostContainerView new];
    TestLayer *child = [TestLayer new];
    child.opacity = 0.001f;
    child.superlayer = root;
    _UISceneLayerHostContainerView *view = [_UISceneLayerHostContainerView new];
    CSPosterSwitcherViewController *switcher = [CSPosterSwitcherViewController new];
    switcher.existing = scene_value;
    view.nextResponder = switcher;
    if (!strcmp(scenario, "query-nested") || !strcmp(scenario, "query-different") ||
        !strcmp(scenario, "query-no-existing")) {
        UIViewController *intermediate = [UIViewController new];
        intermediate.parentViewController = switcher;
        view.nextResponder = intermediate;
        if (!strcmp(scenario, "query-different")) switcher.existing = [NSObject new];
        if (!strcmp(scenario, "query-no-existing")) switcher.existing = nil;
    }
    if (strcmp(scenario, "query-unknown")) {
        HostSettings *host = [HostSettings new];
        host->_legacyOtherSettings = [TestPortalSettings new];
        settings_value = host;
    }
    view->_hostedLayers = @[@1];
    view->_hostViews = @[];
    view->_hiddenLayers = [NSObject new];
    view->_presentationContext = [UIScenePresentationContext new];
    child.delegate = view;
    root.sublayers = @[child];
    if (!strcmp(scenario, "query-missing")) query_text = NULL;
    if (!strcmp(scenario, "query-blank")) query_text = " \n\t\r ";
    if (!strcmp(scenario, "query-read-error")) { query_text = "all"; query_failed = 1; }
    if (!strcmp(scenario, "query-remote")) program = "NonSpringBoard";
    if (!strcmp(scenario, "query-other")) query_text = "NoMatch depth=0";
    if (!strcmp(scenario, "query-unknown")) {
        view.nextResponder = nil;
        child.superlayer = nil;
        view->_presentationContext = [NSObject new];
    }
    if (!strcmp(scenario, "query-wallpaper")) {
        view.nextResponder = [UIViewController new];
        root.isHidden = YES;
        child.opacity = 0;
        scene_value = nil;
    }
    if (!strcmp(scenario, "query-cap")) {
        NSMutableArray *many = [NSMutableArray array];
        for (unsigned n = 0; n < 40; n++) [many addObject:child];
        root.sublayers = many;
    }
    char *text = capture(nil, NO);
    if (!strcmp(scenario, "query-host") || !strcmp(scenario, "query-nested")) {
        expect("exact filtered output", !strcmp(text, "sb26 hosts begin\n"
            "sb26 host depth=1 switcher=1 scene=1 valid=1 active=0 foreground=1 content=2 layers=3"
            " mode=1 hosted=1 views=0 excluded=-1 presentation=1 area=1 hidden=0 transparent=0 ancestorBlocked=0\n"
            "sb26 switcher appeared=1 handled=1 committed=0 transferred=0 overlaySource=1 contentSource=0 floatingSource=-1\n"
            "sb26 hosts end lines=1\n"));
    } else if (!strcmp(scenario, "query-different") || !strcmp(scenario, "query-no-existing")) {
        int missing = !strcmp(scenario, "query-no-existing");
        expect("only an existing identical scene confirms ownership", lines == 1 && !strstr(text, "sb26 switcher ") &&
               strstr(text, missing ? "switcher=-1 scene=1" : "switcher=0 scene=1"));
    } else if (!strcmp(scenario, "query-wallpaper")) {
        expect("unconfirmed owner stays unknown", lines == 1 && strstr(text, "switcher=-1 scene=0 valid=-1 active=-1 foreground=-1 content=-1 layers=-1"));
        expect("self and ancestor visibility", strstr(text, "hidden=0 transparent=1 ancestorBlocked=1") != NULL);
    } else if (!strcmp(scenario, "query-unknown")) {
        expect("unreadable fields stay unknown", lines == 1 && strstr(text, "switcher=-1 scene=1 valid=-1 active=-1 foreground=-1 content=-1 layers=-1") &&
               strstr(text, "ancestorBlocked=-1") && strstr(text, "mode=-1"));
    } else if (!strcmp(scenario, "query-cap")) {
        expect("bounded output", lines == 32 && strstr(text, "sb26 hosts end lines=32 (cut)\n"));
    } else if (!strcmp(scenario, "query-other")) {
        expect("legacy filter and depth", strstr(text, "filter=NoMatch below=0 full=0 windows=1") != NULL);
    } else expect("no fallback output", !text[0]);
    expect("no unapproved field reads", !bad_calls && context_reads == !strcmp(scenario, "query-other"));
    free(text);
}

int main(int argc, const char **argv)
{
    @autoreleasepool {
        if (argc != 2) return 2;
        const char *scenario = argv[1];
        BOOL query = !strncmp(scenario, "query-", 6);
        BOOL missing = !strcmp(scenario, "missing-scalars");
        BOOL wrong = !strcmp(scenario, "wrong-scalars") || !strcmp(scenario, "query-unknown");
        BOOL wrong_objects = !strcmp(scenario, "wrong-objects");
        BOOL wrong_arguments = !strcmp(scenario, "wrong-arguments");
        flags_enabled = strcmp(scenario, "false-flags") != 0;
        Class base = [NSObject class];
        Class process = new_class("SceneTestProcess", base);
        Class settings = new_class("SceneTestSettings", base);
        Class scene = new_class("SceneTestScene", base);
        Class layers = new_class("SceneTestLayers", base);
        Class view = new_class("SceneTestView", base);
        if (!missing) {
            const char *flags[] = {"isValid", "isActive", "finishedLaunching", "isPendingExit", "isForeground"};
            Class owners[] = {scene, scene, process, process, settings};
            for (unsigned i = 0; i < 5; i++)
                add(owners[i], flags[i], wrong ? (IMP)bad_value : (IMP)flag_value,
                    wrong ? "i16@0:8" : "B16@0:8");
            const char *numbers[] = {"contentState", "taskState", "versionedPID"};
            Class owners_number[] = {scene, process, process};
            for (unsigned i = 0; i < 3; i++)
                add(owners_number[i], numbers[i], wrong ? (IMP)bad_value : wrong_arguments ? (IMP)bad_argument : (IMP)signed_value,
                    wrong ? "i16@0:8" : wrong_arguments ? "q24@0:8@16" : "q16@0:8");
            add(settings, "activityMode", wrong ? (IMP)bad_value : (IMP)activity_value,
                wrong ? "i16@0:8" : "c16@0:8");
            add(layers, "count", wrong ? (IMP)bad_value : (IMP)count_value,
                wrong ? "i16@0:8" : "Q16@0:8");
        }
        const char *objects[] = {"clientProcess", "settings", "identifier", "layerManager", "layers"};
        for (unsigned i = 0; i < 5; i++) {
            BOOL forbidden = query && (!strcmp(objects[i], "clientProcess") || !strcmp(objects[i], "identifier"));
            add(scene, objects[i], forbidden ? (IMP)forbidden_value : wrong_objects ? (IMP)bad_value : (IMP)object_value,
                wrong_objects ? "i16@0:8" : "@16@0:8");
        }
        if (query) {
            add(scene, "clientSettings", (IMP)forbidden_value, "@16@0:8");
            add(scene, "description", (IMP)forbidden_value, "@16@0:8");
        }
        if (strcmp(scenario, "missing-scene"))
            add(view, "scene", !strcmp(scenario, "wrong-scene") ? (IMP)bad_value : (IMP)object_value,
                !strcmp(scenario, "wrong-scene") ? "i16@0:8" : "@16@0:8");
        process_value = instance(process);
        settings_value = instance(settings);
        layers_value = instance(layers);
        scene_value = instance(scene);
        if (query) {
            run_query(scenario);
            return failures ? 1 : 0;
        }
        if (!strcmp(scenario, "inherited"))
            scene_value = instance(new_class("SceneTestDerived", scene));
        identifier_value = @"scene-test\nidentifier";
        if (!strcmp(scenario, "nil-children")) process_value = settings_value = identifier_value = nil;
        if (!strcmp(scenario, "no-scene")) scene_value = nil;
        id object = instance(view);
        BOOL sdf = !strcmp(scenario, "sdf");
        if (sdf) {
            Class cls = new_class("SceneTestSDFElement", base);
            add(cls, "mode", (IMP)object_value, "@16@0:8");
            add(cls, "operation", (IMP)object_value, "@16@0:8");
            add(cls, "contentsZeroValueDistance", (IMP)double_value, "d16@0:8");
            add(cls, "hitTestsAsFill", (IMP)flag_value, "B16@0:8");
            object = instance(cls);
            mock_sdf_class = cls;
        }
        char *text = capture(object, sdf);
        if (sdf) {
            expect("SDF string and double ABI preserved", strstr(text, "mode=mock operation=mock zeroDistance=0.25") != NULL);
            expect("SDF BOOL ABI preserved", strstr(text, "hitTestsAsFill=1") != NULL);
        } else if (!strcmp(scenario, "no-scene") || !strcmp(scenario, "missing-scene") || !strcmp(scenario, "wrong-scene")) {
            expect("no hosted scene has no output", !text[0] && lines == 0);
        } else {
            expect("one scene line", lines == 1);
            expect("unavailable boolean never becomes 255", !strstr(text, "valid 255") && !strstr(text, "active 255"));
            if (missing || wrong) {
                expect("unknown scene values", strstr(text, "valid -1 active -1 content -1 layers -1") != NULL);
                expect("unknown process values", strstr(text, "finishedLaunching -1 isPendingExit -1 taskState -1 versionedPID -1") != NULL);
                expect("unknown settings values", strstr(text, "isForeground -1 activityMode -1") != NULL);
            } else {
                expect("scene booleans", strstr(text, flags_enabled ? "valid 1 active 0" : "valid 0 active 0") != NULL);
                if (wrong_arguments) {
                    expect("unexpected argument ABI rejected", strstr(text, "content -1") && strstr(text, "taskState -1 versionedPID -1"));
                } else if (!wrong_objects && strcmp(scenario, "nil-children")) {
                    expect("64 bit values retained", strstr(text, "taskState 4 versionedPID 1099511627783") != NULL);
                    expect("signed activity mode retained", strstr(text, "activityMode -50") != NULL);
                    expect("process booleans", strstr(text, flags_enabled ? "finishedLaunching 1 isPendingExit 0" : "finishedLaunching 0 isPendingExit 0") != NULL);
                    expect("settings boolean", strstr(text, flags_enabled ? "isForeground 1" : "isForeground 0") != NULL);
                }
                if (wrong_objects || !strcmp(scenario, "nil-children")) {
                    expect("unavailable scene ID", strstr(text, "sceneID unavailable") != NULL);
                    expect("unavailable process and settings", strstr(text, "finishedLaunching -1 isPendingExit -1 taskState -1 versionedPID -1 isForeground -1 activityMode -1") != NULL);
                }
            }
            if (!wrong_objects && strcmp(scenario, "nil-children"))
                expect("identifier stays on one line", strstr(text, "sceneID scene-test identifier") != NULL);
        }
        expect("mismatched getters were not called", bad_calls == 0);
        free(text);
        return failures ? 1 : 0;
    }
}
'''


class SceneDiagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="sb-scene-")
        base = Path(cls.tmp.name)
        source = ROOT / "userland/src/inject/inject_sb26_layers.c"
        harness = base / "scene-diagnostics.m"
        harness.write_text(HARNESS)
        cls.binary = base / "scene-diagnostics"
        result = subprocess.run(["xcrun", "clang", "-fblocks", "-Wall", "-Wextra", "-Werror",
                                 "-framework", "Foundation", "-framework", "CoreFoundation",
                                 f'-DSCENE_SOURCE="{source}"', str(harness), "-o", str(cls.binary)],
                                capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_runtime_contract(self):
        for scenario in ("valid", "false-flags", "inherited", "missing-scalars", "wrong-scalars",
                         "wrong-objects", "wrong-arguments", "nil-children", "no-scene",
                         "missing-scene", "wrong-scene", "sdf", "query-host", "query-wallpaper", "query-unknown",
                         "query-nested", "query-different", "query-no-existing",
                         "query-missing", "query-blank", "query-read-error", "query-remote", "query-cap", "query-other"):
            with self.subTest(scenario=scenario):
                result = subprocess.run([str(self.binary), scenario], capture_output=True, text=True, timeout=10)
                print(f"{scenario}:\n{result.stdout}", end="")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, default=ROOT)
    args, remaining = parser.parse_known_args()
    ROOT = args.source_root.resolve()
    unittest.main(argv=[sys.argv[0], *remaining])
