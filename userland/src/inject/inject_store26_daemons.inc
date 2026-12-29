// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 5: passd FinanceKit SIGTRAP & CloudStore 4097 guard (strictly g_is_passd)
 * ============================================================================ */

static id
hook_passd_fk_make_tx_proc(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

/* ARC-safe init ABI: consumes +1 self from alloc and returns nil (+1 retained). */
__attribute__((ns_returns_retained))
static id
hook_passd_fk_tx_proc_init(__attribute__((ns_consumed)) id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static void
hook_passd_void_noop(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
}

static void
hook_passd_void_noop1(id self, SEL _cmd, id a1)
{
	(void)self;
	(void)_cmd;
	(void)a1;
}

static void
hook_passd_void_noop2(id self, SEL _cmd, id a1, id a2)
{
	(void)self;
	(void)_cmd;
	(void)a1;
	(void)a2;
}

static id
hook_passd_nil2(id self, SEL _cmd, id a1, id a2)
{
	(void)self;
	(void)_cmd;
	(void)a1;
	(void)a2;
	return nil;
}

/* 23G90 FinanceDaemon 0x22c3ff314: processMessagesWithCompletionHandler: takes 0-arg void (^)(void). */
static void
hook_passd_fd_process_msgs(id self, SEL _cmd, id handler)
{
	(void)self;
	(void)_cmd;
	if (handler != nil) {
		void (^cb)(void) = (void (^)(void))handler;
		cb();
	}
}

static BOOL
hook_passd_bool_yes_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	(void)self;
	(void)_cmd;
	if (error != NULL) {
		*error = nil;
	}
	return YES;
}

static BOOL
hook_passd_bool_yes_arg_err(id self, SEL _cmd, id arg, NSError *__autoreleasing *error)
{
	(void)self;
	(void)_cmd;
	(void)arg;
	if (error != NULL) {
		*error = nil;
	}
	return YES;
}

static BOOL
hook_passd_bool_no(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

/*
 * Universal CoreData safety net inside passd (eliminates ALL FinanceKit/CoreDataProvider.swift:29
 * shared & :34 background try! SIGTRAP(5) crashes against disabled com.apple.financed without
 * linking CoreData.framework):
 * Redirects any NSXPCStore targeting com.apple.financed.* to Apple CoreData's in-memory SQLite
 * store (type="SQLite", URL="file:///dev/null") with XPC/remote-change/CloudKit options cleared.
 */
static void (*orig_passd_psc_add_desc)(id, SEL, id, id);
static void
hook_passd_psc_add_desc(id self, SEL _cmd, id desc, id completionHandler)
{
	if (g_is_passd && desc != nil) {
		SEL typeSel = sel_registerName("type");
		SEL optsSel = sel_registerName("options");
		id typeObj = [desc respondsToSelector:typeSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, typeSel) : nil;
		id optsObj = [desc respondsToSelector:optsSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, optsSel) : nil;
		NSString *typeStr = [typeObj isKindOfClass:[NSString class]] ? (NSString *)typeObj : nil;
		NSString *svcStr = nil;
		if ([optsObj isKindOfClass:[NSDictionary class]]) {
			id v = [(NSDictionary *)optsObj objectForKey:@"NSXPCStoreServiceName"];
			if ([v isKindOfClass:[NSString class]]) {
				svcStr = (NSString *)v;
			}
		}
		if (rw_passd_should_redirect_xpc_store(g_is_passd,
		        typeStr != nil ? typeStr.UTF8String : NULL,
		        svcStr != nil ? svcStr.UTF8String : NULL)) {
			id copyDesc = [desc copy];
			if (copyDesc != nil) {
				SEL setTypeSel = sel_registerName("setType:");
				SEL setURLSel = sel_registerName("setURL:");
				SEL setOptSel = sel_registerName("setOption:forKey:");
				SEL setCKSel = sel_registerName("setCloudKitContainerOptions:");
				if ([copyDesc respondsToSelector:setTypeSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setTypeSel, @"SQLite");
				}
				if ([copyDesc respondsToSelector:setURLSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setURLSel,
					    [NSURL fileURLWithPath:@"/dev/null"]);
				}
				if ([copyDesc respondsToSelector:setOptSel]) {
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil, @"NSXPCStoreServiceName");
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil, @"NSXPCStoreDaemonize");
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    copyDesc, setOptSel, nil,
					    @"NSPersistentStoreRemoteChangeNotificationOptionKey");
				}
				if ([copyDesc respondsToSelector:setCKSel]) {
					((void (*)(id, SEL, id))objc_msgSend)(copyDesc, setCKSel, nil);
				}
				static int redirect_logged = 0;
				if (__atomic_fetch_add(&redirect_logged, 1, __ATOMIC_RELAXED) < 4) {
					rw_log("redwood_store[passd]: redirected CoreData NSXPCStore(%s) -> SQLite(/dev/null)\n",
					    svcStr.UTF8String);
				}
				void (*psc_desc_orig)(id, SEL, id, id) =
				    __atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE);
				if (psc_desc_orig != NULL) {
					psc_desc_orig(self, _cmd, copyDesc, completionHandler);
				}
				return;
			}
		}
	}
	void (*psc_desc_orig)(id, SEL, id, id) =
	    __atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE);
	if (psc_desc_orig != NULL) {
		psc_desc_orig(self, _cmd, desc, completionHandler);
	}
}

static id (*orig_passd_psc_add_type)(id, SEL, id, id, id, id, NSError *__autoreleasing *);
static id
hook_passd_psc_add_type(id self, SEL _cmd, id storeType, id configuration, id storeURL,
    id options, NSError *__autoreleasing *error)
{
	if (g_is_passd) {
		NSString *typeStr = [storeType isKindOfClass:[NSString class]] ? (NSString *)storeType : nil;
		NSString *svcStr = nil;
		if ([options isKindOfClass:[NSDictionary class]]) {
			id v = [(NSDictionary *)options objectForKey:@"NSXPCStoreServiceName"];
			if ([v isKindOfClass:[NSString class]]) {
				svcStr = (NSString *)v;
			}
		}
		if (rw_passd_should_redirect_xpc_store(g_is_passd,
		        typeStr != nil ? typeStr.UTF8String : NULL,
		        svcStr != nil ? svcStr.UTF8String : NULL)) {
			NSMutableDictionary *cleanOpts = [options isKindOfClass:[NSDictionary class]]
			    ? [(NSDictionary *)options mutableCopy]
			    : [NSMutableDictionary dictionary];
			[cleanOpts removeObjectForKey:@"NSXPCStoreServiceName"];
			[cleanOpts removeObjectForKey:@"NSXPCStoreDaemonize"];
			[cleanOpts removeObjectForKey:@"NSPersistentStoreRemoteChangeNotificationOptionKey"];
			static int type_redirect_logged = 0;
			if (__atomic_fetch_add(&type_redirect_logged, 1, __ATOMIC_RELAXED) < 4) {
				rw_log("redwood_store[passd]: redirected CoreData sync NSXPCStore(%s) -> SQLite(/dev/null)\n",
				    svcStr.UTF8String);
			}
			id (*psc_type_orig)(id, SEL, id, id, id, id, NSError *__autoreleasing *) =
			    __atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE);
			if (psc_type_orig != NULL) {
				return psc_type_orig(self, _cmd, @"SQLite", configuration,
				    [NSURL fileURLWithPath:@"/dev/null"], cleanOpts, error);
			}
			return nil;
		}
	}
	id (*psc_type_orig)(id, SEL, id, id, id, id, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE);
	if (psc_type_orig != NULL) {
		return psc_type_orig(self, _cmd, storeType, configuration, storeURL, options, error);
	}
	return nil;
}

static void
install_passd_hooks(void)
{
	if (!g_is_passd) {
		return;
	}
	static bool done_cd = false;
	static bool done_fk = false;
	static bool done_mt = false;
	static bool done_pt = false;
	static bool done_fd = false;
	static bool done_fs = false;
	static bool done_cs = false;

	/* 0. Universal CoreData safety net: redirect any NSXPCStore(com.apple.financed.*) to in-memory
	 *    SQLite(/dev/null) so CoreDataProvider.swift:29 (shared) & :34 (background) NEVER try!-trap. */
	if (!done_cd && objc_getClass("NSPersistentStoreCoordinator") != Nil) {
		done_cd = true;
		int cnt = 0;
		cnt += rw_hook_method("NSPersistentStoreCoordinator",
		    "addPersistentStoreWithDescription:completionHandler:",
		    false, (IMP)hook_passd_psc_add_desc, (IMP *)&orig_passd_psc_add_desc) ? 1 : 0;
		cnt += rw_hook_method("NSPersistentStoreCoordinator",
		    "addPersistentStoreWithType:configuration:URL:options:error:",
		    false, (IMP)hook_passd_psc_add_type, (IMP *)&orig_passd_psc_add_type) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: CoreData financed NSXPCStore guard armed (%d)\n", cnt);
		}
	}
	/* 1. Primary boot SIGTRAP(5) fix: PDServer -> +[FKPaymentTransactionProcessor makeTransactionProcessor]
	 *    -> FinanceKit/CoreDataProvider.swift:34 try! against disabled com.apple.financed. */
	if (!done_fk && objc_getClass("FKPaymentTransactionProcessor") != Nil) {
		done_fk = true;
		int cnt = 0;
		cnt += rw_hook_method("FKPaymentTransactionProcessor", "makeTransactionProcessor",
		    true, (IMP)hook_passd_fk_make_tx_proc, NULL) ? 1 : 0;
		cnt += rw_hook_method("FKPaymentTransactionProcessor", "init",
		    false, (IMP)hook_passd_fk_tx_proc_init, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: FKPaymentTransactionProcessor guard armed (%d)\n", cnt);
		}
	}
	/* 2. Secondary CoreDataProvider.background traps: all 5 direct callers in passd live in
	 *    PDMerchantTokenMetadataCache (setup/refresh/delete/update/upcoming-payment notifications). */
	if (!done_mt && objc_getClass("PDMerchantTokenMetadataCache") != Nil) {
		done_mt = true;
		int cnt = 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache", "startRefreshingMetadata",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache", "enqueueResetRequestIfNecessary",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "performScheduledActivityWithIdentifier:activityCriteria:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "updateMetadataInFinanceWithMerchantTokens:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteMetadataInFinanceForMerchantTokenWithIdentifier:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteAllMetadataInFinanceWithError:",
		    false, (IMP)hook_passd_bool_yes_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "deleteUsageMetadataInFinanceWithError:",
		    false, (IMP)hook_passd_bool_yes_err, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDMerchantTokenMetadataCache",
		    "scheduleUpcomingPaymentNotificationsAtDate:error:",
		    false, (IMP)hook_passd_bool_yes_arg_err, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDMerchantTokenMetadataCache guard armed (%d)\n", cnt);
		}
	}
	/* 2b. Suppress PDPredictedTransactionNotificationCoordinator background FinanceStore queries. */
	if (!done_pt && objc_getClass("PDPredictedTransactionNotificationCoordinator") != Nil) {
		done_pt = true;
		int cnt = 0;
		cnt += rw_hook_method("PDPredictedTransactionNotificationCoordinator", "scheduleActivity",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPredictedTransactionNotificationCoordinator",
		    "performScheduledActivityWithIdentifier:activityCriteria:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDPredictedTransactionNotificationCoordinator guard armed (%d)\n", cnt);
		}
	}
	/* 2c. Suppress FinanceDaemon WalletMessagingProvider & AccountNotificationHandler entry points. */
	if (!done_fd &&
	    (objc_getClass("FDWalletMessagingProvider") != Nil ||
	     objc_getClass("FDAccountNotificationHandler") != Nil)) {
		done_fd = true;
		int cnt = 0;
		cnt += rw_hook_method("FDWalletMessagingProvider", "processMessagesWithCompletionHandler:",
		    false, (IMP)hook_passd_fd_process_msgs, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider", "connectApplicationMessageSink:",
		    false, (IMP)hook_passd_void_noop1, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:createContentForMessageWithRegistration:",
		    false, (IMP)hook_passd_nil2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:removedMessageWithRegistration:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDWalletMessagingProvider",
		    "applicationMessageSink:tappedMessageWithRegistration:",
		    false, (IMP)hook_passd_void_noop2, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDAccountNotificationHandler", "primaryAppleAccountWasAdded",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("FDAccountNotificationHandler", "primaryAppleAccountWasDeleted",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: FinanceDaemon guard armed (%d)\n", cnt);
		}
	}
	/* 3. Suppress PDFinanceSyncManager 8x XPC retry & retryTimer spin against disabled financed. */
	if (!done_fs && objc_getClass("PDFinanceSyncManager") != Nil) {
		done_fs = true;
		int cnt = 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "setNeedsSync",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "syncIfNeeded",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDFinanceSyncManager", "sync",
		    false, (IMP)hook_passd_void_noop, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDFinanceSyncManager guard armed (%d)\n", cnt);
		}
	}
	/* 4. Suppress CKError 4097 CloudKit init storms across all 4 PDCloudStoreContainer classes
	 *    (including PDPassSyncCloudStoreContainer / SyncSecure override at 0x1000a6ee4). */
	if (!done_cs && objc_getClass("PDCloudStoreContainer") != Nil) {
		done_cs = true;
		int cnt = 0;
		cnt += rw_hook_method("PDCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPassCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDPassSyncCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		cnt += rw_hook_method("PDApplePayCloudStoreContainer", "_queue_canInitializeContainer",
		    false, (IMP)hook_passd_bool_no, NULL) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_PASSD, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[passd]: PDCloudStoreContainer guard armed (%d)\n", cnt);
		}
	}
	if (done_cd && done_fk && done_mt && done_pt && done_fd && done_fs && done_cs) {
		__atomic_store_n(&g_passd_all_done, 1, __ATOMIC_RELEASE);
	}
}

/* ============================================================================
 * PART 4D: cdpd non-SEP interactive CDP/Octagon guard (strictly g_is_cdpd only)
 *
 * Verified against 23G90 live CoreCDP/CoreCDPInternal CDPDaemonProtocol:
 *   - Short-circuits interactive UI prompts during iCloud sign-in/repair so
 *     Settings never deadlocks on "enter other device passcode / approve iPhone".
 *   - Preserves ALL non-interactive queries (uiProvider == nil), sign-out,
 *     local cleanup, and clearFollowUpWithContext:completion: 100% untouched.
 *   - Default ON; write "0" to /private/var/hakios_sapd/cdpd_guard.txt for
 *     instant 100% native passthrough without reboot.
 * ============================================================================ */

static pthread_mutex_t g_cdpd_guard_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cdpd_guard_cached_at_ms = 0LL;
static bool g_cdpd_guard_cached_val = true;
static uint32_t g_cdpd_log_cnt = 0;

static bool
rw_cdpd_guard_is_enabled(void)
{
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_cdpd_guard_mu);
	if (rw_cache_is_fresh(g_cdpd_guard_cached_at_ms, now_ms, RW_CDPD_GUARD_CACHE_TTL_MS)) {
		bool val = g_cdpd_guard_cached_val;
		pthread_mutex_unlock(&g_cdpd_guard_mu);
		return val;
	}
	pthread_mutex_unlock(&g_cdpd_guard_mu);

	bool enabled = true;
	int fd = rw_open_retry(RW_CDPD_GUARD_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_cdpd_guard_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)) {
			char raw[RW_CDPD_GUARD_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_CDPD_GUARD_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				enabled = rw_cdpd_guard_parse_flag(raw, (size_t)n);
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_cdpd_guard_mu);
	g_cdpd_guard_cached_at_ms = now_ms;
	g_cdpd_guard_cached_val = enabled;
	pthread_mutex_unlock(&g_cdpd_guard_mu);
	return enabled;
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?BB@"NSError">32 */
static void (*orig_cdpd_handle_state)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *));
static void
hook_cdpd_handle_state(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_HANDLE_STATE, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: handleCloudDataProtectionState interactive -> short-circuit (complete=1, cdp=0)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_handle_state, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?B@"NSError">32 */
static void (*orig_cdpd_repair_cdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_cdp(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_REPAIR_CDP, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: repairCloudDataProtectionState interactive -> short-circuit (ok=1)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_repair_cdp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v40@0:8@"CDPContext"16@"<CDPStateUIProviderInternal>"24@?<v@?B@"NSError">32 */
static void (*orig_cdpd_repair_pdp)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_repair_pdp(id self, SEL _cmd, id ctx, id uiProvider,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_REPAIR_PDP, uiProvider != nil)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: repairPDPState interactive -> short-circuit (ok=1)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_repair_pdp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, uiProvider, completion);
	}
}

/* CDPDClientHandler: v36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_repair(id self, SEL _cmd, id ctx, BOOL forceFetch,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_REPAIR, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_repair, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, forceFetch, completion);
	}
}

/* CDPDClientHandler: v36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_auth_repair)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_auth_repair(id self, SEL _cmd, id ctx, BOOL forceFetch,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_AUTH_REPAIR, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_auth_repair, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, forceFetch, completion);
	}
}

/* CDPDClientHandler: Vv36@0:8@"CDPContext"16B24@?<v@?B@"NSError">28 */
static void (*orig_cdpd_should_silent_escrow)(id, SEL, id, BOOL, void (^)(BOOL, NSError *));
static void
hook_cdpd_should_silent_escrow(id self, SEL _cmd, id ctx, BOOL usingCache,
    void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_SHOULD_SILENT_ESCROW, false)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(NO, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, BOOL, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_should_silent_escrow, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ctx, usingCache, completion);
	}
}

/* CDPDClientHandler: v32@0:8@"CDPFollowUpContext"16@?<v@?B@"NSError">24 */
static void (*orig_cdpd_post_followup)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_cdpd_post_followup(id self, SEL _cmd, id fctx, void (^completion)(BOOL, NSError *))
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_POST_FOLLOWUP, false)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: postFollowUpWithContext suppressed (clearFollowUp untouched)\n");
		}
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_cdpd_post_followup, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, fctx, completion);
	}
}

/* CDPDFollowUpController: B32@0:8@"CDPFollowUpContext"16^@"NSError"24 */
static BOOL (*orig_cdpd_fu_post_item)(id, SEL, id, NSError **);
static BOOL
hook_cdpd_fu_post_item(id self, SEL _cmd, id fctx, NSError **error)
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_POST_FOLLOWUP, false)) {
		if (__atomic_fetch_add(&g_cdpd_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
			rw_log("redwood_store[cdpd]: CDPDFollowUpController postFollowUpItemForContext suppressed (clearFollowUp untouched)\n");
		}
		if (error != NULL) {
			*error = nil;
		}
		return YES;
	}
	BOOL (*orig_fn)(id, SEL, id, NSError **) =
	    __atomic_load_n(&orig_cdpd_fu_post_item, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, fctx, error) : NO;
}

/* CDPDStateMachine: B16@0:8 */
static BOOL (*orig_cdpd_allow_enroll)(id, SEL);
static BOOL
hook_cdpd_allow_enroll(id self, SEL _cmd)
{
	if (rw_cdpd_should_short_circuit(g_is_cdpd, rw_cdpd_guard_is_enabled(),
	        RW_CDPD_OP_ALLOW_ENROLLMENT, false)) {
		return NO;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_cdpd_allow_enroll, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void
install_cdpd_hooks(void)
{
	if (!g_is_cdpd) {
		return;
	}
	int cnt = 0;
	if (objc_getClass("CDPDClientHandler") != Nil) {
		cnt += rw_hook_method("CDPDClientHandler",
		    "handleCloudDataProtectionStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_handle_state, (IMP *)&orig_cdpd_handle_state) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "repairCloudDataProtectionStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_repair_cdp, (IMP *)&orig_cdpd_repair_cdp) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "repairPDPStateWithContext:uiProvider:completion:",
		    false, (IMP)hook_cdpd_repair_pdp, (IMP *)&orig_cdpd_repair_pdp) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformRepairForContext:forceFetch:completion:",
		    false, (IMP)hook_cdpd_should_repair, (IMP *)&orig_cdpd_should_repair) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:",
		    false, (IMP)hook_cdpd_should_auth_repair, (IMP *)&orig_cdpd_should_auth_repair) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:",
		    false, (IMP)hook_cdpd_should_silent_escrow, (IMP *)&orig_cdpd_should_silent_escrow) ? 1 : 0;
		cnt += rw_hook_method("CDPDClientHandler",
		    "postFollowUpWithContext:completion:",
		    false, (IMP)hook_cdpd_post_followup, (IMP *)&orig_cdpd_post_followup) ? 1 : 0;
	}
	if (objc_getClass("CDPDFollowUpController") != Nil) {
		cnt += rw_hook_method("CDPDFollowUpController",
		    "postFollowUpItemForContext:error:",
		    false, (IMP)hook_cdpd_fu_post_item, (IMP *)&orig_cdpd_fu_post_item) ? 1 : 0;
	}
	if (objc_getClass("CDPDStateMachine") != Nil) {
		cnt += rw_hook_method("CDPDStateMachine",
		    "shouldAllowCDPEnrollment",
		    false, (IMP)hook_cdpd_allow_enroll, (IMP *)&orig_cdpd_allow_enroll) ? 1 : 0;
	}
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

