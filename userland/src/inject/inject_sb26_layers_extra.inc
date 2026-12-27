/* Extra per-layer diagnostics included by inject_sb26_layers.c. */

static int
host_kind(id object, Class expected)
{
    for (Class cls = object_getClass(object); cls; cls = class_getSuperclass(cls)) {
        if (cls == expected) return 1;
    }
    return 0;
}

/* An embedded host controller can sit between the scene view and the switcher. */
static id
switcher_ancestor(id view)
{
    Class controller = objc_getClass("UIViewController");
    Class switcher = objc_getClass("CSPosterSwitcherViewController");
    if (!controller || !switcher) return nil;
    int in_controller = 0;
    for (unsigned n = 0; view && n < LAYER_DEPTH; n++) {
        view = checked_object(view, in_controller ? "parentViewController" : "nextResponder");
        if (host_kind(view, switcher)) return view;
        if (host_kind(view, controller)) in_controller = 1;
    }
    return nil;
}

/* Limit inspection to object ivars. KVC can invoke arbitrary getters or throw. */
static int
host_ivar_present(id view, const char *key, int collection)
{
    Ivar ivar = class_getInstanceVariable(object_getClass(view), key);
    const char *type = ivar ? ivar_getTypeEncoding(ivar) : NULL;
    if (!type || type[0] != '@') return -1;
    id value = object_getIvar(view, ivar);
    if (!collection || !value) return value != nil;
    long long count = number_of(value, "count", "Q16@0:8");
    return count < 0 ? -1 : count > 0;
}

static int
ancestor_blocked(id layer, unsigned depth)
{
    while (depth--) {
        layer = checked_object(layer, "superlayer");
        if (!layer) return -1;
        if (((BOOL (*)(id, SEL))objc_msgSend)(layer, sel_registerName("isHidden")) ||
            ((float (*)(id, SEL))objc_msgSend)(layer, sel_registerName("opacity")) == 0) return 1;
    }
    return 0;
}

/* 23G90 FBSSettings.otherSettings can allocate on a mutable instance. Inspect
 * only the map that already exists. Each render key precedes its context key. */
static int
portal_source(id settings, unsigned long long key)
{
    Ivar ivar = settings ? class_getInstanceVariable(object_getClass(settings), "_legacyOtherSettings") : NULL;
    const char *type = ivar ? ivar_getTypeEncoding(ivar) : NULL;
    if (!type || type[0] != '@') return -1;
    id map = object_getIvar(settings, ivar);
    if (!host_kind(map, objc_getClass("BSSettings"))) return -1;
    SEL read = checked_getter(map, "objectForSetting:", "@24@0:8Q16");
    if (!read) return -1;
    for (unsigned i = 0; i < 2; i++) {
        id value = ((id (*)(id, SEL, unsigned long long))objc_msgSend)(map, read, key + i);
        if (!value) return 0;
        if (!host_kind(value, objc_getClass("NSNumber"))) return -1;
        SEL number = checked_getter(value, "unsignedLongLongValue", "Q16@0:8");
        if (!number) return -1;
        unsigned long long n = ((unsigned long long (*)(id, SEL))objc_msgSend)(value, number);
        if (i ? (unsigned)n == 0 : n == 0) return 0;
    }
    return 1;
}

static void
describe_host(id layer, id view, unsigned depth)
{
    SEL getter = checked_getter(view, "scene", "@16@0:8");
    id scene = getter ? ((id (*)(id, SEL))objc_msgSend)(view, getter) : nil;
    id switcher = scene ? switcher_ancestor(view) : nil;
    id existing = checked_object(switcher, "_sceneIfExists");
    int owner = existing ? existing == scene : -1;
    id settings = checked_object(scene, "settings");
    id layers = checked_object(checked_object(scene, "layerManager"), "layers");
    long long content = number_of(scene, "contentState", "q16@0:8");
    long long mode = number_of(checked_object(view, "_presentationContext"), "renderingMode", "Q16@0:8");
    struct rect bounds = ((struct rect (*)(id, SEL))objc_msgSend)(layer, sel_registerName("bounds"));
    BOOL hidden = ((BOOL (*)(id, SEL))objc_msgSend)(layer, sel_registerName("isHidden"));
    float opacity = ((float (*)(id, SEL))objc_msgSend)(layer, sel_registerName("opacity"));
    out("sb26 host depth=%u switcher=%d scene=%d valid=%d active=%d foreground=%d content=%lld layers=%lld"
        " mode=%lld hosted=%d views=%d excluded=%d presentation=%d area=%d hidden=%d transparent=%d ancestorBlocked=%d\n",
        depth, owner, getter ? (scene != nil) : -1,
        checked_flag(scene, "isValid"), checked_flag(scene, "isActive"), checked_flag(settings, "isForeground"),
        content >= 0 && content <= 2 ? content : -1, number_of(layers, "count", "Q16@0:8"),
        mode == 0 || mode == 1 ? mode : -1, host_ivar_present(view, "_hostedLayers", 1),
        host_ivar_present(view, "_hostViews", 1), host_ivar_present(view, "_hiddenLayers", 1),
        host_ivar_present(view, "_presentationContext", 0), bounds.w > 0 && bounds.h > 0, hidden,
        opacity == 0, ancestor_blocked(layer, depth));
    if (owner == 1) {
        out("sb26 switcher appeared=%d handled=%d committed=%d transferred=%d"
            " overlaySource=%d contentSource=%d floatingSource=%d\n",
            checked_flag(switcher, "hasEverAppeared"), checked_flag(switcher, "handledInitialTransition"),
            checked_flag(switcher, "hasCommittedInContentReadyState"),
            checked_flag(switcher, "hasTransferredInitialTouches"),
            portal_source(settings, 0x63db), portal_source(settings, 0x63dd), portal_source(settings, 0x63df));
    }
    lines++;
}

/* An unavailable SDF value is printed as nan or -1. */
static double
sdf_number(id object, const char *name)
{
    SEL selector = checked_getter(object, name, "d16@0:8");
    return selector ? ((double (*)(id, SEL))objc_msgSend)(object, selector) : NAN;
}

static const char *
sdf_string(id object, const char *name, char *buffer, size_t size)
{
    SEL selector = checked_getter(object, name, "@16@0:8");
    id value = selector ? ((id (*)(id, SEL))objc_msgSend)(object, selector) : nil;
    if (!value || CFGetTypeID((CFTypeRef)value) != CFStringGetTypeID() ||
        !CFStringGetCString((CFStringRef)value, buffer, size, kCFStringEncodingUTF8))
        snprintf(buffer, size, "unavailable");
    return buffer;
}

static void
describe_sdf(id layer, unsigned depth)
{
    BOOL sdf = NO, element = NO;
    Class sdf_class = objc_getClass("CASDFLayer"), element_class = objc_getClass("CASDFElementLayer");
    for (Class cls = object_getClass(layer); cls; cls = class_getSuperclass(cls)) {
        sdf |= cls == sdf_class;
        element |= cls == element_class;
    }
    if (sdf) {
        SEL selector = checked_getter(layer, "effect", "@16@0:8");
        id effect = selector ? ((id (*)(id, SEL))objc_msgSend)(layer, selector) : nil;
        char color[32] = "unavailable";
        selector = checked_getter(effect, "color", "^{CGColor=}16@0:8");
        if (selector) describe_color(((id (*)(id, SEL))objc_msgSend)(effect, selector), color, sizeof(color));
        out("sb26 layer %2u sdf effect=%.96s offset=%.6g smoothness=%.6g gaussian=%.6g merge=%d color=%s height=%.6g angle=%.6g curvature=%.6g amount=%.6g spread=%.6g maskOffset=%.6g global=%d\n",
            depth, name_of(effect), sdf_number(layer, "effectOffset"), sdf_number(layer, "smoothness"),
            sdf_number(layer, "gaussianRadius"), checked_flag(layer, "mergeElements"), color,
            sdf_number(effect, "height"), sdf_number(effect, "angle"), sdf_number(effect, "curvature"),
            sdf_number(effect, "amount"), sdf_number(effect, "spread"), sdf_number(effect, "maskOffset"),
            checked_flag(effect, "global"));
        lines++;
    } else if (element) {
        char mode[48], operation[48];
        out("sb26 layer %2u sdf-element mode=%s operation=%s zeroDistance=%.6g oneDistance=%.6g ovalization=%.6g hitTestsAsFill=%d\n",
            depth, sdf_string(layer, "mode", mode, sizeof(mode)),
            sdf_string(layer, "operation", operation, sizeof(operation)),
            sdf_number(layer, "contentsZeroValueDistance"), sdf_number(layer, "contentsOneValueDistance"),
            sdf_number(layer, "gradientOvalization"), checked_flag(layer, "hitTestsAsFill"));
        lines++;
    }
}

static void
describe_gradient(id layer, unsigned depth)
{
    Class gcls = objc_getClass("CAGradientLayer");
    Class cls = object_getClass(layer), sup = class_getSuperclass(cls);
    BOOL match = strstr(name_of(layer), "GradientLayer") != NULL;
    for (Class c = cls; c && !match; c = class_getSuperclass(c))
        match = (c == gcls);
    if (!match) return;
    id type = send(layer, "type"), colors = send(layer, "colors"), locs = send(layer, "locations");
    const char *ts = (type && CFGetTypeID((CFTypeRef)type) == CFStringGetTypeID())
        ? ((const char *(*)(id, SEL))objc_msgSend)(type, sel_registerName("UTF8String")) : "-";
    struct point sp = { NAN, NAN }, ep = { NAN, NAN };
    SEL sp_s = sel_registerName("startPoint"), ep_s = sel_registerName("endPoint");
    if (class_respondsToSelector(cls, sp_s))
        sp = ((struct point (*)(id, SEL))objc_msgSend)(layer, sp_s);
    if (class_respondsToSelector(cls, ep_s))
        ep = ((struct point (*)(id, SEL))objc_msgSend)(layer, ep_s);
    SEL cnt = sel_registerName("count"), idx = sel_registerName("objectAtIndex:");
    unsigned long nc = colors ? ((unsigned long (*)(id, SEL))objc_msgSend)(colors, cnt) : 0;
    unsigned long nl = locs ? ((unsigned long (*)(id, SEL))objc_msgSend)(locs, cnt) : 0;
    char cb[160] = "", lb[96] = "", one[24];
    for (unsigned long i = 0, a = 0; i < nc && i < 6 && a < sizeof(cb); i++) {
        describe_color(((id (*)(id, SEL, unsigned long))objc_msgSend)(colors, idx, i), one, sizeof(one));
        a += (size_t)snprintf(cb + a, sizeof(cb) - a, "%s%s", i ? "," : "", one);
    }
    for (unsigned long i = 0, a = 0; i < nl && i < 6 && a < sizeof(lb); i++) {
        id n = ((id (*)(id, SEL, unsigned long))objc_msgSend)(locs, idx, i);
        double v = n ? ((double (*)(id, SEL))objc_msgSend)(n, sel_registerName("doubleValue")) : NAN;
        a += (size_t)snprintf(lb + a, sizeof(lb) - a, "%s%.3g", i ? "," : "", v);
    }
    out("sb26 layer %2u gradient super=%s type=%s start=%.2f,%.2f end=%.2f,%.2f colors=%lu[%s] locs=%lu[%s]\n",
        depth, sup ? class_getName(sup) : "-", ts ? ts : "-", sp.x, sp.y, ep.x, ep.y, nc, cb, nl, lb);
    lines++;
}
