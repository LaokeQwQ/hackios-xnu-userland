/* Guard AirDrop initialization while awdl0 is unavailable. */

#include <objc/message.h>
#include <objc/runtime.h>
#include <net/if.h>
#include <stdio.h>

static id (*orig_airdrop_init)(id self, SEL cmd);

static id
sb26_airdrop_init(id self, SEL cmd)
{
    /*
     * If the Apple Wireless Direct Link (awdl0) network interface is missing,
     * sharingd enters a deadlock/spin loop waiting for awdl0, causing
     * SFOperationCreate to block the SpringBoard main runloop on mutex [x19, #0x40].
     * Intercept -init to return an offline singleton without invoking SFOperationCreate.
     */
    if (if_nametoindex("awdl0") == 0) {
        static int logged_offline = 0;
        if (!logged_offline) {
            fprintf(stderr, "sb26: awdl0 absent, returning offline SFAirDropDiscoveryController\n");
            logged_offline = 1;
        }
        Class cls = object_getClass(self);
        Class super_cls = cls ? class_getSuperclass(cls) : NULL;
        if (super_cls) {
            struct objc_super sup;
            sup.receiver = self;
            sup.super_class = super_cls;
            id ret = ((id (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, cmd);
            return ret ? ret : self;
        }
        return self;
    }
    if (orig_airdrop_init) {
        return orig_airdrop_init(self, cmd);
    }
    return self;
}

static const char *const kAirDropModeFile = "/private/var/mobile/Library/Preferences/com.annibale.airdrop.mode";
static long long g_airdrop_mode = -1;

static long long
sb26_airdrop_load_mode(void)
{
    if (g_airdrop_mode >= 0 && g_airdrop_mode <= 2) {
        return g_airdrop_mode;
    }
    FILE *f = fopen(kAirDropModeFile, "r");
    if (f) {
        long long v = 2;
        if (fscanf(f, "%lld", &v) == 1 && v >= 0 && v <= 2) {
            g_airdrop_mode = v;
        }
        fclose(f);
    }
    if (g_airdrop_mode < 0 || g_airdrop_mode > 2) {
        g_airdrop_mode = 2;
    }
    return g_airdrop_mode;
}

static void
sb26_airdrop_save_mode(long long mode)
{
    if (mode < 0 || mode > 2) mode = 2;
    g_airdrop_mode = mode;
    FILE *f = fopen(kAirDropModeFile, "w");
    if (f) {
        fprintf(f, "%lld\n", mode);
        fclose(f);
    }
}

static BOOL
sb26_airdrop_is_available(id self, SEL cmd)
{
    (void)self;
    (void)cmd;
	/* The offline controller must not advertise a transport that is absent. */
	return if_nametoindex("awdl0") != 0;
}

static void
sb26_airdrop_set_discoverable_mode(id self, SEL cmd, long long mode)
{
    (void)cmd;
    sb26_airdrop_save_mode(mode);
    SEL sel_del = sel_registerName("delegate");
    if (self && class_respondsToSelector(object_getClass(self), sel_del)) {
        id del = ((id (*)(id, SEL))objc_msgSend)(self, sel_del);
        SEL sel_chg = sel_registerName("discoveryControllerSettingsDidChange:");
        if (del && class_respondsToSelector(object_getClass(del), sel_chg)) {
            ((void (*)(id, SEL, id))objc_msgSend)(del, sel_chg, self);
        }
        SEL sel_vis = sel_registerName("discoveryControllerVisibilityDidChange:");
        if (del && class_respondsToSelector(object_getClass(del), sel_vis)) {
            ((void (*)(id, SEL, id))objc_msgSend)(del, sel_vis, self);
        }
    }
}

static long long
sb26_airdrop_discoverable_mode(id self, SEL cmd)
{
    (void)self;
    (void)cmd;
    return sb26_airdrop_load_mode();
}

static BOOL
sb26_airdrop_is_action_disabled(id self, SEL cmd)
{
    (void)self;
    (void)cmd;
	return if_nametoindex("awdl0") == 0;
}

static void
install_airdrop_hooks(Class cls)
{
    static int airdrop_done;
    if (airdrop_done || !cls) return;

    Method m_init = class_getInstanceMethod(cls, sel_registerName("init"));
    if (m_init) {
        orig_airdrop_init = (id (*)(id, SEL))method_getImplementation(m_init);
        method_setImplementation(m_init, (IMP)sb26_airdrop_init);
    }
    /* The interface can appear after SpringBoard loads Sharing. Keep the
     * early init guard, but let sharingd own visibility on AWDL boots. */
    if (sb26_boot_arg_present("wifi_awdl=1")) {
        airdrop_done = 1;
        return;
    }
    Method m_avail = class_getInstanceMethod(cls, sel_registerName("isAirDropAvailable"));
    if (m_avail) {
        method_setImplementation(m_avail, (IMP)sb26_airdrop_is_available);
    }
    Method m_set_mode = class_getInstanceMethod(cls, sel_registerName("setDiscoverableMode:"));
    if (m_set_mode) {
        method_setImplementation(m_set_mode, (IMP)sb26_airdrop_set_discoverable_mode);
    }
    Method m_get_mode = class_getInstanceMethod(cls, sel_registerName("discoverableMode"));
    if (m_get_mode) {
        method_setImplementation(m_get_mode, (IMP)sb26_airdrop_discoverable_mode);
    }
    Method m_disabled = class_getInstanceMethod(cls, sel_registerName("isActionDisabled"));
    if (m_disabled) {
        method_setImplementation(m_disabled, (IMP)sb26_airdrop_is_action_disabled);
    }

    airdrop_done = 1;
    fprintf(stderr, "sb26: SFAirDropDiscoveryController offline interception installed\n");
}
