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

/* The scene container's bounds and opacity do not describe the remote layer
 * inside it. Stop at a host boundary and require an unambiguous match. */
static int
find_remote_host(id layer, Class cls, unsigned depth, unsigned *left, id *found)
{
    if (depth > LAYER_DEPTH || !*left) return 0;
    (*left)--;
    if (host_kind(layer, cls)) {
        if (*found) return 0;
        *found = layer;
        return 1;
    }
    id children = send(layer, "sublayers");
    long long count = children ? number_of(children, "count", "Q16@0:8") : 0;
    if (count < 0 || count > *left) return 0;
    for (long long i = 0; i < count; i++) {
        id child = ((id (*)(id, SEL, unsigned long))objc_msgSend)(children, sel_registerName("objectAtIndex:"), i);
        if (!find_remote_host(child, cls, depth + 1, left, found)) return 0;
    }
    return 1;
}

static long long
layer_context_id(id layer, const char *getter)
{
    SEL sel = checked_getter(layer, getter, "I16@0:8");
    if (!sel) return -1;
    return ((unsigned (*)(id, SEL))objc_msgSend)(layer, sel);
}

struct remote_visibility { int area, blocked, clipped, covers, center; };

/* Compare geometry only within one tree. Presentation layers can disappear
 * between commits. A nonempty bounding box does not rule out sibling occlusion. */
static struct remote_visibility
remote_visibility(id host, id window)
{
    struct remote_visibility result = { -1, -1, -1, -1, -1 };
    if (!host) return result;
    SEL bounds = sel_registerName("bounds");
    struct rect rect = ((struct rect (*)(id, SEL))objc_msgSend)(host, bounds);
    result.area = rect.w > 0 && rect.h > 0;
    int blocked = 0, clipped = 0, opaque = 1;
    for (unsigned i = 0; host && i <= LAYER_DEPTH; i++) {
        float opacity = ((float (*)(id, SEL))objc_msgSend)(host, sel_registerName("opacity"));
        if (((BOOL (*)(id, SEL))objc_msgSend)(host, sel_registerName("isHidden")) || opacity == 0) blocked = 1;
        if (opacity < 1) opaque = 0;
        if (host == window) {
            struct rect b = ((struct rect (*)(id, SEL))objc_msgSend)(window, bounds);
            int covers = opaque && !blocked && !clipped && rect.w >= b.w && rect.h >= b.h;
            double x = b.x + b.w / 2, y = b.y + b.h / 2;
            int center = x >= rect.x && x < rect.x + rect.w && y >= rect.y && y < rect.y + rect.h;
            return (struct remote_visibility){ result.area, blocked, clipped, covers, center };
        }
        id parent = checked_object(host, "superlayer");
        if (!parent) break;
        rect = ((struct rect (*)(id, SEL, struct rect, id))objc_msgSend)(host,
            sel_registerName("convertRect:toLayer:"), rect, parent);
        if (parent == window || ((BOOL (*)(id, SEL))objc_msgSend)(parent, sel_registerName("masksToBounds"))) {
            struct rect b = ((struct rect (*)(id, SEL))objc_msgSend)(parent, bounds);
            double right = fmin(rect.x + rect.w, b.x + b.w), bottom = fmin(rect.y + rect.h, b.y + b.h);
            rect.x = fmax(rect.x, b.x);
            rect.y = fmax(rect.y, b.y);
            rect.w = fmax(0, right - rect.x);
            rect.h = fmax(0, bottom - rect.y);
            if (!rect.w || !rect.h) clipped = 1;
        }
        host = parent;
    }
    return result;
}

static int
poster_visible(struct remote_visibility v)
{
    return v.area == 1 && v.blocked == 0 && v.clipped == 0;
}

struct poster_summary {
    id window;
    Class cell, image, portal, portal_layer, host;
    unsigned budget, cards, visible;
    int cover, cut;
};

/* Swift storage may have no Objective-C type encoding. Inspect mounted
 * layers only. Count backing presence without reading any image or text. */
struct poster_card {
    id layer;
    int images, image_visible, image_backed, portals, portal_visible;
    int blocked, clipped, backed, center_backed, cover;
};

/* In normal sublayer order, an opaque, full-window leaf after a visible
 * card is a cover candidate. Filters and custom z-order need separate tests. */
static void
poster_layers(id layer, unsigned depth, struct poster_summary *s, struct poster_card *card)
{
    if (depth > LAYER_DEPTH || !s->budget) { s->cut = 1; return; }
    s->budget--;
    id view = send(layer, "delegate");
    struct poster_card local = { .layer = layer };
    int center = 0;
    int above_content = card ? card->image_visible || card->portal_visible || card->backed : s->visible > 0;
    if (!card && host_kind(view, s->cell)) {
        s->cards++;
        struct remote_visibility v = remote_visibility(layer, s->window);
        if (!poster_visible(v)) return;
        if (s->visible >= HOST_LINES) { s->cut = 1; return; }
        s->visible++;
        s->cover = 0;
        center = v.center;
        card = &local;
    } else if (card) {
        struct remote_visibility v = remote_visibility(layer, s->window);
        int visible = poster_visible(v);
        int image = host_kind(view, s->image);
        int portal = host_kind(view, s->portal) || host_kind(layer, s->portal_layer) || host_kind(layer, s->host);
        int backed = visible && checked_object(layer, "contents") != nil;
        card->images += image;
        card->image_visible += image && visible;
        card->image_backed += image && backed;
        card->portals += portal;
        card->portal_visible += portal && visible;
        card->blocked += v.blocked == 1;
        card->clipped += v.clipped == 1 || !v.area;
        card->backed += backed;
        card->center_backed += backed && v.center;
    }
    id sublayers = send(layer, "sublayers");
    long long count = sublayers ? number_of(sublayers, "count", "Q16@0:8") : 0;
    if (count < 0) { s->cut = 1; return; }
    if (above_content && !count && card != &local && color_count && color_components) {
        id color = send(layer, "backgroundColor");
        size_t n = color ? color_count(color) : 0;
        const double *c = n == 2 || n == 4 ? color_components(color) : NULL;
        if (c && c[n - 1] == 1 && !checked_object(layer, "mask") && !checked_object(layer, "contents")) {
            if (!card && remote_visibility(layer, s->window).covers == 1) s->cover = 1;
            if (card && remote_visibility(layer, card->layer).covers == 1) card->cover = 1;
        }
    }
    for (long long i = 0; i < count && !s->cut; ++i) {
        id child = ((id (*)(id, SEL, unsigned long))objc_msgSend)(sublayers, sel_registerName("objectAtIndex:"), i);
        poster_layers(child, depth + 1, s, card);
    }
    if (card == &local) {
        out("sb26 poster card=%u center=%d images=%d imageVisible=%d imageBacked=%d portals=%d portalVisible=%d"
            " blocked=%d clipped=%d backed=%d centerBacked=%d cover=%d\n",
            s->visible, center, local.images, local.image_visible, local.image_backed,
            local.portals, local.portal_visible, local.blocked, local.clipped, local.backed, local.center_backed,
            color_count && color_components ? local.cover : -1);
    }
}

static void
describe_poster_windows(id windows, unsigned long count)
{
    Class owner = objc_getClass("PBFPosterSwitcherSceneDelegate");
    Class cell = objc_getClass("_TtC11PosterBoard34LockScreenPosterCollectionViewCell");
    if (!owner) return;
    for (unsigned long i = 0; i < count && i < HOST_LINES; i++) {
        id window = ((id (*)(id, SEL, unsigned long))objc_msgSend)(windows, sel_registerName("objectAtIndex:"), i);
        if (!host_kind(checked_object(checked_object(window, "windowScene"), "delegate"), owner)) continue;
        id layer = checked_object(window, "layer");
        if (!layer) continue;
        struct poster_summary s = { .window = layer, .cell = cell, .budget = 2048,
                                    .image = objc_getClass("UIImageView"), .portal = objc_getClass("_UIPortalView"),
                                    .portal_layer = objc_getClass("CAPortalLayer"), .host = objc_getClass("CALayerHost") };
        if (cell) poster_layers(layer, 0, &s, NULL);
        out("sb26 poster window=%d cards=%d visible=%d cover=%d cut=%d\n",
            poster_visible(remote_visibility(layer, layer)), cell ? (int)s.cards : -1, cell ? (int)s.visible : -1,
            s.visible && color_count && color_components ? s.cover : -1, s.cut);
    }
}

/* For ordinary layer ordering compare each direct sibling with the branch
 * containing the host. Map the whole window back into the candidate's bounds
 * so a rotated leaf's bounding box alone cannot qualify it. */
static int
black_sibling(id host, id window)
{
    Class plain = objc_getClass("CALayer");
    if (!plain || !window || !host || !color_count || !color_components) return -1;
    SEL bounds = sel_registerName("bounds"), z = sel_registerName("zPosition");
    struct rect screen = ((struct rect (*)(id, SEL))objc_msgSend)(window, bounds);
    unsigned budget = 512;
    while (host != window) {
        id parent = checked_object(host, "superlayer");
        id siblings = checked_object(parent, "sublayers");
        long long count = number_of(siblings, "count", "Q16@0:8");
        if (count <= 0 || count > budget) return -1;
        budget -= (unsigned)count;
        double level = ((double (*)(id, SEL))objc_msgSend)(host, z);
        int after = 0;
        for (long long i = 0; i < count; i++) {
            id leaf = ((id (*)(id, SEL, unsigned long))objc_msgSend)(siblings, sel_registerName("objectAtIndex:"), i);
            if (leaf == host) { after = 1; continue; }
            if (object_getClass(leaf) != plain) continue;
            double rank = ((double (*)(id, SEL))objc_msgSend)(leaf, z);
            if (rank < level || (rank == level && !after)) continue;
            id children = checked_object(leaf, "sublayers");
            if (children && number_of(children, "count", "Q16@0:8") != 0) continue;
            id color = send(leaf, "backgroundColor");
            size_t n = color ? color_count(color) : 0;
            const double *c = n == 2 || n == 4 ? color_components(color) : NULL;
            if (!c || c[n - 1] != 1 || c[0] != 0 || (n == 4 && (c[1] != 0 || c[2] != 0))) continue;
            if (remote_visibility(leaf, window).covers != 1 || checked_object(leaf, "mask") ||
                checked_object(leaf, "contents") || checked_object(leaf, "filters") ||
                checked_object(leaf, "compositingFilter") ||
                ((double (*)(id, SEL))objc_msgSend)(leaf, sel_registerName("cornerRadius")) != 0) continue;
            struct rect b = ((struct rect (*)(id, SEL))objc_msgSend)(leaf, bounds);
            struct rect r = ((struct rect (*)(id, SEL, struct rect, id))objc_msgSend)(leaf,
                sel_registerName("convertRect:fromLayer:"), screen, window);
            if (r.w > 0 && r.h > 0 && r.x >= b.x && r.y >= b.y &&
                r.x + r.w <= b.x + b.w && r.y + r.h <= b.y + b.h) return 1;
        }
        if (!after) return -1;
        host = parent;
    }
    return 0;
}

static void
describe_remote(id layer, unsigned depth, id layers)
{
    unsigned left = LAYER_DEPTH;
    Class cls = objc_getClass("CALayerHost");
    id host = nil;
    int complete = cls && find_remote_host(layer, cls, depth, &left, &host);
    if (!complete) host = nil;
    long long actual = layer_context_id(host, "contextId"), expected = -1;
    if (host && number_of(layers, "count", "Q16@0:8") == 1) {
        id item = checked_object(layers, "firstObject");
        if (!item) item = checked_object(layers, "anyObject");
        expected = layer_context_id(item, "contextID");
    }
    id window = layer;
    for (unsigned n = 0; host && window && n < depth; n++) window = checked_object(window, "superlayer");
    struct remote_visibility model = remote_visibility(host, window);
    struct remote_visibility shown = remote_visibility(checked_object(host, "presentationLayer"),
        host ? checked_object(window, "presentationLayer") : nil);
    out("sb26 remote host=%d context=%d expected=%d match=%d area=%d blocked=%d clipped=%d"
        " shownArea=%d shownBlocked=%d shownClipped=%d blackSibling=%d\n",
        complete ? host != nil : -1, actual < 0 ? -1 : actual != 0, expected < 0 ? -1 : expected != 0,
        actual > 0 && expected > 0 ? actual == expected : -1, model.area, model.blocked, model.clipped,
        shown.area, shown.blocked, shown.clipped, black_sibling(host, window));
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
        if (mode == 0) describe_remote(layer, depth, layers);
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

static id
ivar_object(id object, const char *name)
{
    if (!object || !name) return nil;
    Ivar ivar = class_getInstanceVariable(object_getClass(object), name);
    const char *enc = ivar ? ivar_getTypeEncoding(ivar) : NULL;
    if (!enc || enc[0] != '@') return nil;
    return object_getIvar(object, ivar);
}

static void
describe_presentation_view(id layer, id view, unsigned depth)
{
    if (!view) return;
    const char *vname = name_of(view);
    if (strcmp(vname, "_UIScenePresentationView") != 0 &&
        strcmp(vname, "_UISceneWindowLayerPresentationView") != 0)
        return;

    double zpos = NAN, level = NAN;
    SEL z_sel = checked_getter(layer, "zPosition", "d16@0:8");
    if (z_sel) zpos = ((double (*)(id, SEL))objc_msgSend)(layer, z_sel);

    /* _presenter is __weak on 23G90 _UIScenePresentationView; read it only via the ObjC getter. */
    id presenter = checked_object(view, "presenter");
    id scene = checked_object(view, "scene");
    if (!scene && presenter) scene = checked_object(presenter, "scene");
    if (!scene) scene = ivar_object(view, "_scene");
    id pctx = checked_object(view, "presentationContext");
    if (!pctx) pctx = ivar_object(view, "_currentPresentationContext");
    id host_container = checked_object(view, "hostContainerView");
    if (!host_container) host_container = ivar_object(view, "_hostContainerView");
    id bg_view = checked_object(view, "backgroundView");
    if (!bg_view) bg_view = ivar_object(view, "_backgroundView");

    id pid = checked_object(presenter, "identifier");
    id sid = checked_object(scene, "identifier");
    id settings = checked_object(scene, "settings");
    id proc = checked_object(scene, "clientProcess");
    id layers = checked_object(checked_object(scene, "layerManager"), "layers");
    SEL lvl_sel = checked_getter(settings, "level", "d16@0:8");
    if (lvl_sel) level = ((double (*)(id, SEL))objc_msgSend)(settings, lvl_sel);

    char pid_s[160], sid_s[256], proc_s[256], ctx_s[512];
    out("sb26 layer %2u pres-view %s z=%.4g hostContainer=%d bgView=%s presenter=%s[%s]"
        " pActive=%d pHosting=%d pInvalid=%d sceneID=%s valid=%d active=%d content=%lld"
        " layers=%lld fg=%d level=%.4g proc=%s ctx=%s\n",
        depth, vname, zpos, host_container != nil, bg_view ? name_of(bg_view) : "none",
        presenter ? name_of(presenter) : "none",
        pid ? text_of(pid, pid_s, sizeof(pid_s)) : "-",
        checked_flag(presenter, "isActive"), checked_flag(presenter, "isHosting"),
        checked_flag(presenter, "isInvalidated"),
        sid ? text_of(sid, sid_s, sizeof(sid_s)) : "unavailable",
        checked_flag(scene, "isValid"), checked_flag(scene, "isActive"),
        number_of(scene, "contentState", "q16@0:8"),
        number_of(layers, "count", "Q16@0:8"),
        checked_flag(settings, "isForeground"), level,
        proc ? text_of(proc, proc_s, sizeof(proc_s)) : "-",
        pctx ? text_of(pctx, ctx_s, sizeof(ctx_s)) : "nil");
    lines++;
}
