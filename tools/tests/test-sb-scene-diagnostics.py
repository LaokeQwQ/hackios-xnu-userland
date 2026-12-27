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
    if (!strcmp(name, "CALayer")) return objc_getClass("PosterTestLayer");
    if (!strcmp(name, "CALayerHost")) return objc_getClass("TestRemoteLayer");
    if (!strcmp(name, "_TtC11PosterBoard34LockScreenPosterCollectionViewCell")) return objc_getClass("TestPosterCell");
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

static char *capture_pres(id layer, id view)
{
    FILE *output = tmpfile();
    int saved = dup(STDERR_FILENO);
    if (!output || saved < 0 || dup2(fileno(output), STDERR_FILENO) < 0) abort();
    lines = 0;
    describe_presentation_view(layer, view, 2);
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

@interface PresTestLayer : NSObject
@property double zPosition;
@end
@implementation PresTestLayer @end

@interface PresTestPresenter : NSObject
@property (retain) id identifier;
@property BOOL activeFlag, hostingFlag, invalidFlag;
@end
@implementation PresTestPresenter
- (BOOL)isActive { return self.activeFlag; }
- (BOOL)isHosting { return self.hostingFlag; }
- (BOOL)isInvalidated { return self.invalidFlag; }
@end

@interface PresTestSettings : NSObject
@property BOOL fgFlag;
@property double level;
@end
@implementation PresTestSettings
- (BOOL)isForeground { return self.fgFlag; }
@end

@interface _UIScenePresentationView : NSObject {
@public
    id _presenter;
    id _scene;
    id _currentPresentationContext;
    id _hostContainerView;
    id _backgroundView;
    BOOL _invalidated;
}
@end
@implementation _UIScenePresentationView
- (id)presenter { return _presenter; }
@end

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
@interface UIScenePresentationContext : NSObject
@property BOOL standard;
@end
@implementation UIScenePresentationContext
- (unsigned long long)renderingMode { return self.standard ? 0 : 1; }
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
@property (assign) id presentationLayer;
@property (assign) NSArray *sublayers;
@property BOOL isHidden, masksToBounds;
@property double offsetX;
@property double zPosition, cornerRadius;
@property float opacity;
@end
@implementation TestLayer
- (struct rect)bounds { return (struct rect){0, 0, 300, 600}; }
- (struct rect)convertRect:(struct rect)rect toLayer:(id)layer {
    if (layer != self.superlayer) abort();
    rect.x += self.offsetX;
    return rect;
}
- (id)contents { abort(); }
- (id)filters { abort(); }
- (id)backgroundColor { abort(); }
@end

@interface TestRemoteLayer : TestLayer
@property unsigned contextId;
@end
@implementation TestRemoteLayer @end
@interface TestSceneLayer : NSObject
@property unsigned contextID;
@end
@implementation TestSceneLayer @end

static TestLayer *root;
static NSArray *poster_windows;
@interface UIWindow : NSObject @end
@implementation UIWindow
+ (NSArray *)allWindowsIncludingInternalWindows:(BOOL)internal onlyVisibleWindows:(BOOL)visible
{
    if (!internal || visible) abort();
    return poster_windows ?: @[[self new]];
}
- (TestLayer *)layer { return root; }
- (unsigned)_contextId { context_reads++; return 0; }
@end

@interface PBFPosterSwitcherSceneDelegate : NSObject @end
@implementation PBFPosterSwitcherSceneDelegate @end
@interface PosterTestWindow : NSObject
@property (assign) id delegate;
@end
@implementation PosterTestWindow
- (id)windowScene { return self; }
- (id)layer {
    if (![self.delegate isKindOfClass:[PBFPosterSwitcherSceneDelegate class]]) abort();
    return root;
}
- (unsigned)_contextId { abort(); }
@end
@interface UIImageView : NSObject @end
@implementation UIImageView
- (id)image { abort(); }
@end
@interface _UIPortalView : NSObject @end
@implementation _UIPortalView @end
@interface TestPosterCell : NSObject
@end
@implementation TestPosterCell
- (id)lockPosterSnapshotView { abort(); }
- (id)liveContentView { abort(); }
- (id)liveFloatingView { abort(); }
- (id)lockPosterSnapshotImage { abort(); }
@end
@interface PosterTestLayer : TestLayer
@property BOOL solid, backed;
@end
@implementation PosterTestLayer
- (id)layer { return self; }
- (id)filters { return nil; }
- (struct rect)convertRect:(struct rect)rect fromLayer:(id)layer {
    if (layer != root) abort();
    rect.x -= self.offsetX;
    return rect;
}
- (id)contents { return self.backed ? self : nil; }
- (id)backgroundColor { return self.solid ? self : nil; }
- (id)image { abort(); }
- (NSString *)description { abort(); }
@end

static size_t mock_color_count(const void *color) { (void)color; return 2; }
static const double *mock_color_components(const void *color) {
    static const double values[2] = {0, 1};
    (void)color;
    return values;
}

static void run_poster(const char *scenario)
{
    program = "PosterBoard";
    query_text = "filter=_UISceneLayerHostContainerView below=0 full=0\n";
    if (!strcmp(scenario, "poster-missing")) query_text = NULL;
    if (!strcmp(scenario, "poster-full")) query_text = "filter=_UISceneLayerHostContainerView below=0 full=1";
    if (!strcmp(scenario, "poster-all")) query_text = "filter=all below=0 full=0";
    PosterTestWindow *window = [PosterTestWindow new], *other = [PosterTestWindow new];
    window.delegate = [PBFPosterSwitcherSceneDelegate new];
    other.delegate = [NSObject new];
    poster_windows = !strcmp(scenario, "poster-other") ? @[other] : @[other, window];
    color_count = mock_color_count;
    color_components = mock_color_components;
    root = [TestLayer new];
    TestLayer *card = [TestLayer new];
    PosterTestLayer *snapshot = [PosterTestLayer new], *live = [PosterTestLayer new], *cover = [PosterTestLayer new];
    root.opacity = card.opacity = snapshot.opacity = live.opacity = cover.opacity = 1;
    card.superlayer = cover.superlayer = root;
    snapshot.superlayer = live.superlayer = card;
    card.sublayers = @[snapshot, live];
    TestPosterCell *cell = [TestPosterCell new];
    snapshot.delegate = [UIImageView new];
    live.delegate = [_UIPortalView new];
    card.delegate = cell;
    cover.solid = YES;
    snapshot.backed = YES;
    BOOL covered = !strcmp(scenario, "poster-covered");
    if (covered) {
        snapshot.backed = NO;
        live.offsetX = 400;
    }
    root.sublayers = covered ? @[card, cover] : @[cover, card];
    BOOL partial = !strcmp(scenario, "poster-partial");
    if (partial) {
        card.offsetX = 215;
        live.isHidden = YES;
        cover.superlayer = card;
        card.sublayers = @[snapshot, live, cover];
        root.sublayers = @[card];
    }
    char *text = capture(nil, NO);
    if (covered) expect("clipped live layer and later opaque cover", !strcmp(text,
        "sb26 poster card=1 center=1 images=1 imageVisible=1 imageBacked=0 portals=1 portalVisible=0"
        " blocked=0 clipped=1 backed=0 centerBacked=0 cover=0\n"
        "sb26 poster window=1 cards=1 visible=1 cover=1 cut=0\n"));
    else if (partial) expect("visible at edge, hidden portal and card cover", !strcmp(text,
        "sb26 poster card=1 center=0 images=1 imageVisible=1 imageBacked=1 portals=1 portalVisible=0"
        " blocked=1 clipped=0 backed=1 centerBacked=0 cover=1\n"
        "sb26 poster window=1 cards=1 visible=1 cover=0 cut=0\n"));
    else if (!strcmp(scenario, "poster-window")) expect("visible card over opaque background", !strcmp(text,
        "sb26 poster card=1 center=1 images=1 imageVisible=1 imageBacked=1 portals=1 portalVisible=1"
        " blocked=0 clipped=0 backed=1 centerBacked=1 cover=0\n"
        "sb26 poster window=1 cards=1 visible=1 cover=0 cut=0\n"));
    else expect("other windows, missing and non-anonymous requests skipped", !text[0]);
    free(text);
}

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
    BOOL remote = !strncmp(scenario, "query-remote-", 13);
    if (remote) {
        ((UIScenePresentationContext *)view->_presentationContext).standard = YES;
        TestRemoteLayer *host = [TestRemoteLayer new];
        TestSceneLayer *item = [TestSceneLayer new];
        host.contextId = item.contextID = 987654321;
        layers_value = @[item];
        child.sublayers = @[host];
        host.superlayer = child;
        host.opacity = 1;
        TestLayer *shown = [TestLayer new], *window = [TestLayer new];
        shown.opacity = window.opacity = 1;
        shown.superlayer = window;
        host.presentationLayer = shown;
        root.presentationLayer = window;
        if (!strncmp(scenario, "query-remote-cover-", 19)) {
            color_count = mock_color_count;
            color_components = mock_color_components;
            PosterTestLayer *leaf = [PosterTestLayer new];
            leaf.opacity = 1;
            leaf.solid = YES;
            leaf.superlayer = root;
            root.sublayers = @[child, leaf];
            if (!strcmp(scenario, "query-remote-cover-behind")) root.sublayers = @[leaf, child];
            if (!strcmp(scenario, "query-remote-cover-alpha")) leaf.opacity = 0.5f;
            if (!strcmp(scenario, "query-remote-cover-lower")) leaf.zPosition = -1;
            if (!strcmp(scenario, "query-remote-cover-inset")) leaf.offsetX = 1;
        }
        if (!strcmp(scenario, "query-remote-clipped")) {
            child.masksToBounds = YES;
            host.offsetX = 301;
            shown.opacity = 0;
            item.contextID++;
        } else if (!strcmp(scenario, "query-remote-missing")) {
            child.sublayers = nil;
        } else if (!strcmp(scenario, "query-remote-ambiguous")) {
            child.sublayers = @[host, [TestRemoteLayer new]];
        } else if (!strcmp(scenario, "query-remote-zero")) {
            host.contextId = 0;
            host.presentationLayer = nil;
        }
    }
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
    if (remote) {
        expect("no context numbers", !strstr(text, "98765432"));
        if (!strncmp(scenario, "query-remote-cover-", 19))
            expect("later full-window black sibling only", strstr(text, !strcmp(scenario, "query-remote-cover-top") ?
                   "blackSibling=1" : "blackSibling=0") != NULL);
        if (!strcmp(scenario, "query-remote-clipped"))
            expect("different contexts, model clipping, presentation opacity",
                   strstr(text, "sb26 remote host=1 context=1 expected=1 match=0 area=1 blocked=0 clipped=1 shownArea=1 shownBlocked=1 shownClipped=0") != NULL);
        else if (!strcmp(scenario, "query-remote-zero"))
            expect("zero context and unknown presentation", strstr(text, "host=1 context=0 expected=1 match=-1") &&
                   strstr(text, "shownArea=-1 shownBlocked=-1 shownClipped=-1"));
        else if (!strcmp(scenario, "query-remote-missing") || !strcmp(scenario, "query-remote-ambiguous"))
            expect("missing and ambiguous hosts", strstr(text, !strcmp(scenario, "query-remote-missing") ?
                   "sb26 remote host=0 context=-1" : "sb26 remote host=-1 context=-1") != NULL);
        else
            expect("context and geometry match", strstr(text,
                   "sb26 remote host=1 context=1 expected=1 match=1 area=1 blocked=0 clipped=0 shownArea=1 shownBlocked=0 shownClipped=0") != NULL);
    } else if (!strcmp(scenario, "query-host") || !strcmp(scenario, "query-nested")) {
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
        if (!strncmp(scenario, "poster-", 7)) {
            run_poster(scenario);
            return failures ? 1 : 0;
        }
        if (!strcmp(scenario, "pres-view")) {
            Class pscene = new_class("PresTestScene", [NSObject class]);
            add(pscene, "isValid", (IMP)flag_value, "B16@0:8");
            add(pscene, "isActive", (IMP)flag_value, "B16@0:8");
            add(pscene, "contentState", (IMP)signed_value, "q16@0:8");
            add(pscene, "identifier", (IMP)object_value, "@16@0:8");
            add(pscene, "clientProcess", (IMP)object_value, "@16@0:8");
            add(pscene, "settings", (IMP)object_value, "@16@0:8");
            add(pscene, "layerManager", (IMP)object_value, "@16@0:8");
            add(pscene, "layers", (IMP)object_value, "@16@0:8");
            Class players = new_class("PresTestLayers", [NSObject class]);
            add(players, "count", (IMP)count_value, "Q16@0:8");

            PresTestSettings *ps = [[PresTestSettings alloc] init];
            ps.fgFlag = YES;
            ps.level = 1050.5;
            settings_value = ps;
            process_value = @"com.apple.PosterBoard";
            identifier_value = @"sceneID:pres-test";
            layers_value = instance(players);
            scene_value = instance(pscene);

            PresTestPresenter *pr = [[PresTestPresenter alloc] init];
            pr.identifier = @"root-binder";
            pr.activeFlag = YES;
            pr.hostingFlag = YES;
            pr.invalidFlag = NO;

            _UIScenePresentationView *pv = [[_UIScenePresentationView alloc] init];
            pv->_presenter = pr;
            pv->_scene = scene_value;
            pv->_currentPresentationContext = @"BGColorWhileHosting=black";
            pv->_hostContainerView = nil;
            pv->_backgroundView = nil;
            pv->_invalidated = YES;

            PresTestLayer *pl = [[PresTestLayer alloc] init];
            pl.zPosition = 12.5;

            char *text = capture_pres(pl, pv);
            expect("pres-view emits one line", lines == 1);
            expect("pres-view prints zPosition and empty hostContainer",
                strstr(text, "pres-view _UIScenePresentationView z=12.5 hostContainer=0 bgView=none") != NULL);
            expect("pres-view prints presenter state",
                strstr(text, "presenter=PresTestPresenter[root-binder] pActive=1 pHosting=1 pInvalid=0") != NULL);
            expect("pres-view prints scene id, level, proc, ctx",
                strstr(text, "sceneID=sceneID:pres-test valid=1 active=0 content=2 layers=3 fg=1 level=1050") != NULL &&
                strstr(text, "proc=com.apple.PosterBoard ctx=BGColorWhileHosting=black") != NULL);
            expect("ivar_object ignores non-object BOOL ivar", ivar_object(pv, "_invalidated") == nil);
            free(text);

            char *non_pv = capture_pres(pl, pr);
            expect("non presentation view emits nothing", !non_pv[0] && lines == 0);
            free(non_pv);
            return failures ? 1 : 0;
        }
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
                         "query-remote-host", "query-remote-clipped", "query-remote-zero", "query-remote-missing", "query-remote-ambiguous",
                         "query-remote-cover-top", "query-remote-cover-behind", "query-remote-cover-alpha",
                         "query-remote-cover-lower", "query-remote-cover-inset",
                         "poster-window", "poster-covered", "poster-partial", "poster-other", "poster-missing", "poster-full", "poster-all",
                         "query-missing", "query-blank", "query-read-error", "query-remote", "query-cap", "query-other",
                         "pres-view"):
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
