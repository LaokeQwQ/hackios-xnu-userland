// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 1B: RedwoodMetal NBFunction.functionConstantsDictionary -> MTLFunctionConstant
 * Fixes Swift VFX.framework Dictionary._unconditionallyBridgeFromObjectiveC
 * (swift_dynamicCastFailure because NBFunctionConstant inherits from NSObject).
 * ============================================================================ */
static id (*orig_nb_func_consts)(id, SEL);
static volatile int g_metal_vfx_hooked = 0;
static pthread_mutex_t g_metal_vfx_mu = PTHREAD_MUTEX_INITIALIZER;

static id
hook_nb_func_consts(id self, SEL _cmd)
{
	if (orig_nb_func_consts == NULL) {
		return nil;
	}
	static char kRwNbFuncConstsKey;
	id cached = objc_getAssociatedObject(self, &kRwNbFuncConstsKey);
	if (cached != nil) {
		if (cached == (id)kCFBooleanFalse) {
			return orig_nb_func_consts(self, _cmd);
		}
		return cached;
	}
	id raw = orig_nb_func_consts(self, _cmd);
	if (raw == nil || ![raw isKindOfClass:[NSDictionary class]]) {
		return raw;
	}
	NSDictionary *dict = (NSDictionary *)raw;
	if (dict.count == 0) {
		objc_setAssociatedObject(self, &kRwNbFuncConstsKey, (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
		return dict;
	}
	static Class s_mtlBaseCls = Nil;
	static Class s_mtlIntCls = Nil;
	static SEL s_initSel = NULL;
	static SEL s_nameSel = NULL;
	static SEL s_typeSel = NULL;
	static SEL s_indexSel = NULL;
	static SEL s_isReqSel = NULL;
	static SEL s_reqSel = NULL;
	static BOOL s_canInit = NO;
	static dispatch_once_t s_mtlOnce;
	dispatch_once(&s_mtlOnce, ^{
		s_mtlBaseCls = objc_getClass("MTLFunctionConstant");
		s_mtlIntCls = objc_getClass("MTLFunctionConstantInternal");
		s_initSel = sel_registerName("initWithName:type:index:required:");
		s_nameSel = sel_registerName("name");
		s_typeSel = sel_registerName("type");
		s_indexSel = sel_registerName("index");
		s_isReqSel = sel_registerName("isRequired");
		s_reqSel = sel_registerName("required");
		s_canInit = (s_mtlBaseCls != Nil && s_mtlIntCls != Nil &&
		    [s_mtlIntCls instancesRespondToSelector:s_initSel]);
	});
	if (!s_canInit) {
		return dict;
	}
	typedef id (*mtl_fc_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSString *, NSUInteger,
	    NSUInteger, BOOL) __attribute__((ns_returns_retained));
	BOOL needsWrap = NO;
	for (id k in dict) {
		id v = dict[k];
		if (![v isKindOfClass:s_mtlBaseCls]) {
			needsWrap = YES;
			break;
		}
	}
	if (!needsWrap) {
		objc_setAssociatedObject(self, &kRwNbFuncConstsKey, (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
		return dict;
	}
	NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:dict.count];
	for (id k in dict) {
		id v = dict[k];
		if ([v isKindOfClass:s_mtlBaseCls]) {
			out[k] = v;
			continue;
		}
		NSString *cname = nil;
		if ([v respondsToSelector:s_nameSel]) {
			cname = ((NSString *(*)(id, SEL))objc_msgSend)(v, s_nameSel);
		}
		if (cname == nil && [k isKindOfClass:[NSString class]]) {
			cname = (NSString *)k;
		}
		if (cname == nil) {
			continue;
		}
		NSUInteger ctype = 0;
		if ([v respondsToSelector:s_typeSel]) {
			ctype = ((NSUInteger (*)(id, SEL))objc_msgSend)(v, s_typeSel);
		}
		NSUInteger cindex = 0;
		if ([v respondsToSelector:s_indexSel]) {
			cindex = ((NSUInteger (*)(id, SEL))objc_msgSend)(v, s_indexSel);
		}
		BOOL creq = NO;
		if ([v respondsToSelector:s_isReqSel]) {
			creq = ((BOOL (*)(id, SEL))objc_msgSend)(v, s_isReqSel);
		} else if ([v respondsToSelector:s_reqSel]) {
			creq = ((BOOL (*)(id, SEL))objc_msgSend)(v, s_reqSel);
		}
		id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)s_mtlIntCls, sel_registerName("alloc"));
		id realFc = allocObj != nil
		    ? ((mtl_fc_init_fn_t)objc_msgSend)(allocObj, s_initSel, cname, ctype, cindex, creq)
		    : nil;
		if (realFc != nil) {
			out[k] = realFc;
		}
	}
	NSDictionary *immutable = [out copy];
	if (immutable != nil) {
		objc_setAssociatedObject(self, &kRwNbFuncConstsKey, immutable, OBJC_ASSOCIATION_RETAIN);
		return immutable;
	}
	return out;
}

static void
try_hook_metal_vfx(void)
{
	if (__atomic_load_n(&g_metal_vfx_hooked, __ATOMIC_ACQUIRE)) {
		return;
	}
	pthread_mutex_lock(&g_metal_vfx_mu);
	if (!__atomic_load_n(&g_metal_vfx_hooked, __ATOMIC_RELAXED) &&
	    objc_getClass("NBFunction") != Nil &&
	    rw_hook_method("NBFunction", "functionConstantsDictionary", false,
	        (IMP)hook_nb_func_consts, (IMP *)&orig_nb_func_consts)) {
		__atomic_store_n(&g_metal_vfx_hooked, 1, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&g_metal_vfx_mu);
		rw_record_boot_hooks(RW_GRP_VFX, 1);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: hooked NBFunction.functionConstantsDictionary -> MTLFunctionConstantInternal\n",
			    g_proc);
		}
		return;
	}
	pthread_mutex_unlock(&g_metal_vfx_mu);
}

/* NSPPrivateAccessTokenFetcher fast error (eliminates 30s timeout stall) */
static void (*orig_pat_fetch)(id, SEL, dispatch_queue_t, id);
static volatile int g_pat_hooked = 0;

static void
hook_pat_fetch(id self, SEL _cmd, dispatch_queue_t queue, id handler)
{
	(void)self;
	(void)_cmd;
	if (handler == nil) {
		return;
	}
	static int logged = 0;
	if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 2) {
		rw_log("redwood_store[%s]: PAT unavailable -> immediate fallback\n", g_proc);
	}
	void (^done)(NSData *, NSError *) = [(void (^)(NSData *, NSError *))handler copy];
	NSError *err = [NSError errorWithDomain:@"NSPErrorDomain"
	                                   code:1
	                               userInfo:@{ NSLocalizedDescriptionKey: @"PAT unavailable on device" }];
	dispatch_queue_t q = queue != nil ? queue : dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	dispatch_async(q, ^{
		done(nil, err);
	});
}

static void
try_hook_pat(void)
{
	if (g_pat_hooked) {
		return;
	}
	if (rw_hook_method("NSPPrivateAccessTokenFetcher", "fetchTokenWithQueue:completionHandler:",
	        false, (IMP)hook_pat_fetch, (IMP *)&orig_pat_fetch)) {
		g_pat_hooked = 1;
		rw_record_boot_hooks(RW_GRP_PAT, 1);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: hooked NSPPrivateAccessTokenFetcher\n", g_proc);
		}
	}
}

static void
install_mescal_hooks(void)
{
	static int done_ams = 0;
	static int done_ssv = 0;
	if (!done_ams &&
	    (objc_getClass("AMSMescalSession") != Nil ||
	     objc_getClass("AMSMescal") != Nil ||
	     objc_getClass("AMSMescalFairPlay") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AMSMescalSession", "signData:bag:error:", false,
		    (IMP)hook_mescal_session_signErr, (IMP *)&orig_mescal_session_signErr) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalSession", "signData:bag:", false,
		    (IMP)hook_mescal_session_signBag, (IMP *)&orig_mescal_session_signBag) ? 1 : 0;
		cnt += rw_hook_method("AMSMescal", "signaturePromiseFromData:type:bag:", true,
		    (IMP)hook_mescal_sigPromise, (IMP *)&orig_mescal_sigPromise) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "signData:error:", false,
		    (IMP)hook_fp_signData, (IMP *)&orig_fp_signData) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "initWithMescalType:logKey:error:", false,
		    (IMP)hook_fp_initType, (IMP *)&orig_fp_initType) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "exchangeData:error:", false,
		    (IMP)hook_fp_exchangeData, (IMP *)&orig_fp_exchangeData) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "isComplete", false,
		    (IMP)hook_fp_isComplete, (IMP *)&orig_fp_isComplete) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "verifySignature:forData:error:", false,
		    (IMP)hook_fp_verifySig, (IMP *)&orig_fp_verifySig) ? 1 : 0;
		cnt += rw_hook_method("AMSMescalFairPlay", "verifyPrimeSignature:error:", false,
		    (IMP)hook_fp_verifyPrime, (IMP *)&orig_fp_verifyPrime) ? 1 : 0;
		if (cnt > 0) {
			done_ams = 1;
			rw_record_boot_hooks(RW_GRP_MESCAL, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: mescal hooks installed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_ssv && g_is_store_proc && objc_getClass("SSVFairPlaySAPSession") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "signatureWithData:error:", false,
		    (IMP)hook_ssv_sig_err, (IMP *)&orig_ssv_sig_err) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "_signData:error:", false,
		    (IMP)hook_ssv_isign_err, (IMP *)&orig_ssv_isign_err) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "signData:completionBlock:", false,
		    (IMP)hook_ssv_sign_comp, (IMP *)&orig_ssv_sign_comp) ? 1 : 0;
		cnt += rw_hook_method("SSVFairPlaySAPSession", "primed", false,
		    (IMP)hook_ssv_primed, (IMP *)&orig_ssv_primed) ? 1 : 0;
		if (cnt > 0) {
			done_ssv = 1;
			rw_record_boot_hooks(RW_GRP_SSV, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: SSVFairPlaySAPSession hooks installed (%d)\n", g_proc, cnt);
			}
		}
	}
	install_fp_guard_hooks();
}

