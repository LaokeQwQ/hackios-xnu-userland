// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 3: akd protection-class compatibility (akpu/SecAccessControl -> cku)
 * ============================================================================ */

static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static pthread_mutex_t g_kc_hook_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int t_in_sec_item = 0;

static CFDictionaryRef
rw_adjust_kc_dict(CFDictionaryRef dict)
{
	if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	CFTypeRef ac = CFDictionaryGetValue(dict, kSecAttrAccessControl);
	CFTypeRef acc = CFDictionaryGetValue(dict, kSecAttrAccessible);
	if (ac != NULL) {
		CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
		if (copy != NULL) {
			CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
			CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		}
		return copy;
	}
	if (acc != NULL && CFGetTypeID(acc) == CFStringGetTypeID() &&
	    CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
		CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(NULL, 0, dict);
		if (copy != NULL) {
			CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
		}
		return copy;
	}
	return NULL;
}

static OSStatus
hook_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result)
{
	OSStatus (*fn)(CFDictionaryRef, CFTypeRef *) = __atomic_load_n(&orig_SecItemAdd, __ATOMIC_ACQUIRE);
	if (fn == NULL) {
		return errSecUnimplemented;
	}
	if (t_in_sec_item > 0) {
		return fn(attrs, result);
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st;
	if (adj != NULL) {
		st = fn(adj, result);
		CFRelease(adj);
	} else {
		st = fn(attrs, result);
	}
	t_in_sec_item--;
	return st;
}

static OSStatus
hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs)
{
	OSStatus (*fn)(CFDictionaryRef, CFDictionaryRef) = __atomic_load_n(&orig_SecItemUpdate, __ATOMIC_ACQUIRE);
	if (fn == NULL) {
		return errSecUnimplemented;
	}
	if (t_in_sec_item > 0) {
		return fn(query, attrs);
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st;
	if (adj != NULL) {
		st = fn(query, adj);
		CFRelease(adj);
	} else {
		st = fn(query, attrs);
	}
	t_in_sec_item--;
	return st;
}

static volatile int g_kc_mshook_installed = 0;

static void
install_akd_kc_hooks(void)
{
	static bool kc_done = false;
	if (!g_needs_kc_compat) {
		return;
	}
	pthread_mutex_lock(&g_kc_hook_mu);
	if (kc_done) {
		pthread_mutex_unlock(&g_kc_hook_mu);
		return;
	}
	kc_done = true;
	rw_mshook_fn_t mshook = rw_resolve_mshook();
	if (mshook == NULL) {
		pthread_mutex_unlock(&g_kc_hook_mu);
		rw_record_boot_hooks(RW_GRP_KC, 2);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: MSHookFunction absent, relying on dyld __interpose SecItem hooks\n", g_proc);
		}
		return;
	}
	mshook((void *)SecItemAdd, (void *)hook_SecItemAdd, (void **)&orig_SecItemAdd);
	mshook((void *)SecItemUpdate, (void *)hook_SecItemUpdate, (void **)&orig_SecItemUpdate);
	__atomic_store_n(&g_kc_mshook_installed, 1, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_kc_hook_mu);
	rw_record_boot_hooks(RW_GRP_KC, 2);
	if (g_store_verbose) {
		rw_log("redwood_store[%s]: installed SecItemAdd/SecItemUpdate protection-class mapping\n", g_proc);
	}
}

#if defined(__APPLE__) && !defined(RW_STORE26_HOST_TEST)
static OSStatus
interpose_SecItemAdd(CFDictionaryRef attrs, CFTypeRef *result)
{
	if (!g_needs_kc_compat ||
	    __atomic_load_n(&g_kc_mshook_installed, __ATOMIC_ACQUIRE) != 0 ||
	    t_in_sec_item > 0) {
		return SecItemAdd(attrs, result);
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st = (adj != NULL) ? SecItemAdd(adj, result) : SecItemAdd(attrs, result);
	if (adj != NULL) {
		CFRelease(adj);
	}
	t_in_sec_item--;
	return st;
}

static OSStatus
interpose_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs)
{
	if (!g_needs_kc_compat ||
	    __atomic_load_n(&g_kc_mshook_installed, __ATOMIC_ACQUIRE) != 0 ||
	    t_in_sec_item > 0) {
		return SecItemUpdate(query, attrs);
	}
	t_in_sec_item++;
	CFDictionaryRef adj = rw_adjust_kc_dict(attrs);
	OSStatus st = (adj != NULL) ? SecItemUpdate(query, adj) : SecItemUpdate(query, attrs);
	if (adj != NULL) {
		CFRelease(adj);
	}
	t_in_sec_item--;
	return st;
}

__attribute__((used, section("__DATA,__interpose")))
static const struct {
	const void *replacement;
	const void *replacee;
} k_rw_kc_interpose[] = {
	{ (const void *)interpose_SecItemAdd, (const void *)SecItemAdd },
	{ (const void *)interpose_SecItemUpdate, (const void *)SecItemUpdate },
};
#endif

static pthread_mutex_t g_store_compat_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_store_compat_last_check_ns = -1;
static bool g_store_compat_cached_on = false;
static bool g_store_compat_mg_done = false;

static bool
rw_store_compat_enabled(void)
{
	struct timespec ts;
	int64_t now_ns = 0;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
	}
	pthread_mutex_lock(&g_store_compat_mu);
	if (g_store_compat_last_check_ns >= 0 && now_ns > 0 &&
	    (now_ns - g_store_compat_last_check_ns) < 3000000000LL) {
		bool cached = g_store_compat_cached_on;
		pthread_mutex_unlock(&g_store_compat_mu);
		return cached;
	}
	bool enabled = false;
	int fd = rw_open_retry(RW_STORE_COMPAT_FLAG_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
			char buf[32];
			ssize_t n;
			do {
				n = read(fd, buf, sizeof(buf) - 1u);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				buf[n] = '\0';
				enabled = rw_store_compat_parse_flag(buf, (size_t)n);
			}
		}
		close(fd);
	}
	g_store_compat_cached_on = enabled;
	g_store_compat_last_check_ns = now_ns;
	pthread_mutex_unlock(&g_store_compat_mu);
	return enabled;
}

static bool
rw_cfstring_to_cstr(CFStringRef key, char *buf, size_t cap)
{
	if (key == NULL || buf == NULL || cap == 0u) {
		return false;
	}
	if (CFGetTypeID(key) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString(key, buf, (CFIndex)cap, kCFStringEncodingUTF8) ? true : false;
}

static CFTypeRef (*orig_MGCopyAnswer)(CFStringRef, CFDictionaryRef);
static CFTypeRef
hook_MGCopyAnswer(CFStringRef key, CFDictionaryRef options)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
			int64_t i64v = 0;
			if (rw_store_compat_i64_override(kbuf, &i64v)) {
				return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &i64v);
			}
			bool bval = false;
			if (rw_store_compat_bool_override(kbuf, &bval)) {
				CFBooleanRef ref = bval ? kCFBooleanTrue : kCFBooleanFalse;
				CFRetain(ref);
				return ref;
			}
		}
	}
	return orig_MGCopyAnswer != NULL ? orig_MGCopyAnswer(key, options) : NULL;
}

static CFTypeRef (*orig_MGCopyAnswerWithError)(CFStringRef, CFDictionaryRef, int *);
static CFTypeRef
hook_MGCopyAnswerWithError(CFStringRef key, CFDictionaryRef options, int *outError)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf))) {
			int64_t i64v = 0;
			if (rw_store_compat_i64_override(kbuf, &i64v)) {
				if (outError != NULL) {
					*outError = 0;
				}
				return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &i64v);
			}
			bool bval = false;
			if (rw_store_compat_bool_override(kbuf, &bval)) {
				if (outError != NULL) {
					*outError = 0;
				}
				CFBooleanRef ref = bval ? kCFBooleanTrue : kCFBooleanFalse;
				CFRetain(ref);
				return ref;
			}
		}
	}
	return orig_MGCopyAnswerWithError != NULL ? orig_MGCopyAnswerWithError(key, options, outError) : NULL;
}

static Boolean (*orig_MGGetBoolAnswer)(CFStringRef);
static Boolean
hook_MGGetBoolAnswer(CFStringRef key)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		bool bval = false;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_bool_override(kbuf, &bval)) {
			return bval ? true : false;
		}
	}
	return orig_MGGetBoolAnswer != NULL ? orig_MGGetBoolAnswer(key) : false;
}

static SInt32 (*orig_MGGetSInt32Answer)(CFStringRef, SInt32);
static SInt32
hook_MGGetSInt32Answer(CFStringRef key, SInt32 defaultVal)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		int64_t i64v = 0;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_i64_override(kbuf, &i64v)) {
			return (SInt32)i64v;
		}
	}
	return orig_MGGetSInt32Answer != NULL ? orig_MGGetSInt32Answer(key, defaultVal) : defaultVal;
}

static SInt64 (*orig_MGGetSInt64Answer)(CFStringRef, SInt64);
static SInt64
hook_MGGetSInt64Answer(CFStringRef key, SInt64 defaultVal)
{
	if (rw_store_compat_enabled()) {
		char kbuf[128];
		int64_t i64v = 0;
		if (rw_cfstring_to_cstr(key, kbuf, sizeof(kbuf)) &&
		    rw_store_compat_i64_override(kbuf, &i64v)) {
			return (SInt64)i64v;
		}
	}
	return orig_MGGetSInt64Answer != NULL ? orig_MGGetSInt64Answer(key, defaultVal) : defaultVal;
}

static void *
rw_mg_safe_hook_ptr(void *fn)
{
	if (fn == NULL) {
		return NULL;
	}
	uint64_t raw_pc = (uint64_t)(uintptr_t)ptrauth_strip(fn, ptrauth_key_function_pointer);
	const uint32_t *insns = (const uint32_t *)(uintptr_t)raw_pc;
	uint64_t target_pc = 0ULL;
	bool followed = false;
	if (!rw_mg_pick_hook_pc(raw_pc, insns, 4u, &target_pc, &followed)) {
		return NULL;
	}
	if (followed) {
		const uint32_t *tinsns = (const uint32_t *)(uintptr_t)target_pc;
		if (!rw_arm64_safe_for_mshook(tinsns, 4u)) {
			return NULL;
		}
		return ptrauth_sign_unauthenticated((void *)(uintptr_t)target_pc,
		    ptrauth_key_function_pointer, 0);
	}
	return fn;
}

static CFDictionaryRef (*orig_MICheckCapabilitiesMatch)(CFTypeRef, CFDictionaryRef);
static CFDictionaryRef
hook_MICheckCapabilitiesMatch(CFTypeRef caps, CFDictionaryRef options)
{
	if (rw_store_compat_enabled()) {
		CFStringRef k = CFSTR("CapabilitiesMatch");
		CFBooleanRef v = kCFBooleanTrue;
		return CFDictionaryCreate(kCFAllocatorDefault,
		    (const void **)&k, (const void **)&v, 1,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	}
	return orig_MICheckCapabilitiesMatch != NULL ? orig_MICheckCapabilitiesMatch(caps, options) : NULL;
}

static id (*orig_mi_check_caps)(id, SEL, id, id, NSError *__autoreleasing *);
static id
hook_mi_check_caps(id self, SEL _cmd, id caps, id options, NSError *__autoreleasing *error)
{
	if (rw_store_compat_enabled()) {
		if (error != NULL) {
			*error = nil;
		}
		return @{ @"CapabilitiesMatch": @YES };
	}
	return orig_mi_check_caps != NULL ? orig_mi_check_caps(self, _cmd, caps, options, error) : nil;
}

static void
install_store_compat_mg_hooks(void)
{
	if (!g_is_appstore && !g_is_appstored && !g_is_installd) {
		return;
	}
	pthread_mutex_lock(&g_store_compat_mu);
	if (g_store_compat_mg_done) {
		pthread_mutex_unlock(&g_store_compat_mu);
		return;
	}
	g_store_compat_mg_done = true;
	pthread_mutex_unlock(&g_store_compat_mu);

	int hooked = 0;
	int mi_hooked = 0;
	rw_mshook_fn_t mshook = rw_resolve_mshook();
	if (mshook != NULL) {
		void *mg = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_LOCAL);
		if (mg != NULL) {
			void *fn_copy = rw_mg_safe_hook_ptr(dlsym(mg, "MGCopyAnswer"));
			if (fn_copy != NULL) {
				mshook(fn_copy, (void *)hook_MGCopyAnswer, (void **)&orig_MGCopyAnswer);
				hooked++;
			}
			void *fn_copy_err = rw_mg_safe_hook_ptr(dlsym(mg, "MGCopyAnswerWithError"));
			if (fn_copy_err != NULL) {
				mshook(fn_copy_err, (void *)hook_MGCopyAnswerWithError, (void **)&orig_MGCopyAnswerWithError);
				hooked++;
			}
			void *fn_bool = rw_mg_safe_hook_ptr(dlsym(mg, "MGGetBoolAnswer"));
			if (fn_bool != NULL) {
				mshook(fn_bool, (void *)hook_MGGetBoolAnswer, (void **)&orig_MGGetBoolAnswer);
				hooked++;
			}
			void *fn_i32 = rw_mg_safe_hook_ptr(dlsym(mg, "MGGetSInt32Answer"));
			if (fn_i32 != NULL) {
				mshook(fn_i32, (void *)hook_MGGetSInt32Answer, (void **)&orig_MGGetSInt32Answer);
				hooked++;
			}
			void *fn_i64 = rw_mg_safe_hook_ptr(dlsym(mg, "MGGetSInt64Answer"));
			if (fn_i64 != NULL) {
				mshook(fn_i64, (void *)hook_MGGetSInt64Answer, (void **)&orig_MGGetSInt64Answer);
				hooked++;
			}
		} else {
			rw_log("redwood_store[%s]: dlopen libMobileGestalt failed\n", g_proc);
		}
		void *mi = dlopen("/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation",
		    RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
		if (mi != NULL) {
			void *fn_mi = rw_mg_safe_hook_ptr(dlsym(mi, "MobileInstallationCheckCapabilitiesMatch"));
			if (fn_mi != NULL) {
				mshook(fn_mi, (void *)hook_MICheckCapabilitiesMatch, (void **)&orig_MICheckCapabilitiesMatch);
				mi_hooked++;
			}
		}
	} else {
		rw_log("redwood_store[%s]: libsubstrate not present, skipping store_compat MG hooks\n", g_proc);
	}
	if (g_is_installd && objc_getClass("MICapabilitiesManager") != Nil) {
		if (rw_hook_method("MICapabilitiesManager", "checkCapabilities:withOptions:error:",
		    false, (IMP)hook_mi_check_caps, (IMP *)&orig_mi_check_caps)) {
			mi_hooked++;
		}
	}
	bool active = rw_store_compat_enabled();
	rw_log("redwood_store[%s]: store_compat_all mg=%d mi=%d active=%d (chip=0x%llx)\n",
	    g_proc, hooked, mi_hooked, active ? 1 : 0, (unsigned long long)RW_STORE_COMPAT_CHIP_ID);
}

/* ============================================================================
 * PART 3B: mobileactivationd local activation state (strictly scoped to mad)
 * ============================================================================ */

static BOOL (*orig_mad_should_hactivate)(id, SEL);
static BOOL
hook_mad_should_hactivate(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	static int logged = 0;
	if (g_store_verbose && __atomic_exchange_n(&logged, 1, __ATOMIC_ACQ_REL) == 0) {
		rw_log("redwood_store[mobileactivationd]: -[DeviceType should_hactivate] -> YES\n");
	}
	return YES;
}

static void (*orig_mad_get_state)(id, SEL, void (^)(id, id));
static void
hook_mad_get_state(id self, SEL _cmd, void (^completion)(id, id))
{
	if (orig_mad_get_state == NULL) {
		if (completion != nil) {
			completion(@"Activated", nil);
		}
		return;
	}
	if (completion == nil) {
		orig_mad_get_state(self, _cmd, completion);
		return;
	}
	void (^cb)(id, id) = [completion copy];
	void (^wrapped)(id, id) = ^(id state, id err) {
		if ([state isKindOfClass:[NSDictionary class]]) {
			NSDictionary *d = (NSDictionary *)state;
			id cur = d[@"ActivationState"];
			if ([cur isKindOfClass:[NSString class]] && [(NSString *)cur isEqualToString:@"Activated"] && err == nil) {
				cb(state, nil);
				return;
			}
			NSMutableDictionary *md = [d mutableCopy];
			md[@"ActivationState"] = @"Activated";
			cb(md, nil);
			return;
		}
		if ([state isKindOfClass:[NSString class]]) {
			cb(@"Activated", nil);
			return;
		}
		cb(state != nil ? state : @"Activated", state != nil ? err : nil);
	};
	orig_mad_get_state(self, _cmd, wrapped);
}

static void
install_mad_hooks(void)
{
	if (!g_is_mad) {
		return;
	}
	int cnt = 0;
	cnt += rw_hook_method("DeviceType", "should_hactivate", false,
	    (IMP)hook_mad_should_hactivate, (IMP *)&orig_mad_should_hactivate) ? 1 : 0;
	cnt += rw_hook_method("MobileActivationDaemon", "getActivationStateWithCompletionBlock:", false,
	    (IMP)hook_mad_get_state, (IMP *)&orig_mad_get_state) ? 1 : 0;
	rw_record_boot_hooks(RW_GRP_MAD, cnt);
	if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
		rw_log("redwood_store[mobileactivationd]: loaded (mad=1 hooks=mad:%d)\n", cnt);
	}
}

