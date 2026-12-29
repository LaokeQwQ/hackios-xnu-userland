// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 2: App Store catalog / accountsd / icon / network compatibility
 * ============================================================================ */

static pthread_mutex_t g_token_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_token_cv = PTHREAD_COND_INITIALIZER;
static char g_api_token[1536] = "";

static void
rw_capture_api_token(NSData *data)
{
	if (data == nil || data.length < 40 || data.length > 65536) {
		return;
	}
	NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
	if (str == nil) {
		return;
	}
	const char *body = str.UTF8String;
	if (body == NULL) {
		return;
	}
	char best[1536] = "";
	size_t best_len = 0;
	for (const char *p = body; *p != '\0'; p++) {
		if (*p == '"') {
			const char *end = strchr(p + 1, '"');
			if (end == NULL) {
				break;
			}
			size_t len = (size_t)(end - p - 1);
			if (len > best_len && len < sizeof(best)) {
				best_len = len;
				memcpy(best, p + 1, len);
				best[len] = '\0';
			}
			p = end;
		}
	}
	if (best_len > 40) {
		pthread_mutex_lock(&g_token_mu);
		bool changed = (strcmp(g_api_token, best) != 0);
		if (changed) {
			strlcpy(g_api_token, best, sizeof(g_api_token));
			pthread_cond_broadcast(&g_token_cv);
		}
		pthread_mutex_unlock(&g_token_mu);
		if (changed) {
			rw_log("redwood_store[%s]: captured storefront apiToken (%zu chars)\n", g_proc, best_len);
		}
	}
}

static id
rw_make_media_token(void)
{
	Class tokCls = objc_getClass("AMSMediaToken");
	if (tokCls == Nil) {
		return nil;
	}
	char buf[1536] = "";
	pthread_mutex_lock(&g_token_mu);
	strlcpy(buf, g_api_token, sizeof(buf));
	pthread_mutex_unlock(&g_token_mu);

	NSString *tokStr = buf[0] != '\0' ? [NSString stringWithUTF8String:buf] : @"redwood-media-token";
	NSDate *exp = [NSDate dateWithTimeIntervalSinceNow:36000.0];
	typedef id (*rw_media_tok_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, double, BOOL)
	    __attribute__((ns_returns_retained));
	id alloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)tokCls, sel_registerName("alloc"));
	if (alloc == nil) {
		return nil;
	}
	return ((rw_media_tok_init_fn_t)objc_msgSend)(
	    alloc, sel_registerName("initWithString:expirationDate:lifetime:valid:"),
	    tokStr, exp, 36000.0, YES);
}

/* accountsd: initialize iTunes Store account type once on daemon queue */
static id (*orig_acd_moc)(id, SEL);
static id
hook_acd_moc(id self, SEL _cmd)
{
	static int ran = 0;
	id ctx = orig_acd_moc != NULL ? orig_acd_moc(self, _cmd) : nil;
	if (__atomic_exchange_n(&ran, 1, __ATOMIC_ACQ_REL) == 0) {
		Class initCls = objc_getClass("ACDDatabaseInitializer");
		if (initCls != Nil) {
			id alloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)initCls, sel_registerName("alloc"));
			id initr = alloc != nil ? ((rw_objc_init1_fn_t)objc_msgSend)(
			    alloc, sel_registerName("initWithDatabaseConnection:"), self) : nil;
			if (initr != nil) {
				((void (*)(id, SEL))objc_msgSend)(initr, sel_registerName("_addiTunesStoreAccountType"));
				NSError *err = nil;
				BOOL ok = ((BOOL (*)(id, SEL, NSError *__autoreleasing *))objc_msgSend)(
				    self, sel_registerName("saveWithError:"), &err);
				if (rw_store_should_emit_routine_console(g_store_verbose, !ok || err != nil)) {
					rw_log("redwood_store[accountsd]: _addiTunesStoreAccountType saved=%d err=%s\n",
					    ok ? 1 : 0, err ? err.localizedDescription.UTF8String : "none");
				}
			}
		}
	}
	return ctx;
}

/* Storefront getters */
static id (*orig_ams_storefront)(id, SEL);
static id
hook_ams_storefront(id self, SEL _cmd)
{
	id was = orig_ams_storefront != NULL ? orig_ams_storefront(self, _cmd) : nil;
	return was != nil ? was : g_storefront;
}

static id (*orig_ams_storefront_media)(id, SEL, id);
static id
hook_ams_storefront_media(id self, SEL _cmd, id mediaType)
{
	id was = orig_ams_storefront_media != NULL ? orig_ams_storefront_media(self, _cmd, mediaType) : nil;
	return was != nil ? was : g_storefront;
}

static id (*orig_cached_storefront)(id, SEL);
static id
hook_cached_storefront(id self, SEL _cmd)
{
	id was = orig_cached_storefront != NULL ? orig_cached_storefront(self, _cmd) : nil;
	return was != nil ? was : g_storefront;
}

static id (*orig_bag_storefront_fixed)(id, SEL, id);
static id
hook_bag_storefront_fixed(id self, SEL _cmd, id mediaType)
{
	id was = orig_bag_storefront_fixed != NULL ? orig_bag_storefront_fixed(self, _cmd, mediaType) : nil;
	return was != nil ? was : g_storefront;
}

static id (*orig_bag_storefront_active)(id, SEL, id);
static id
hook_bag_storefront_active(id self, SEL _cmd, id mediaType)
{
	id was = orig_bag_storefront_active != NULL ? orig_bag_storefront_active(self, _cmd, mediaType) : nil;
	return was != nil ? was : g_storefront;
}

/* Deadlock & compatibility guards */
static id (*orig_fp_devtype)(id, SEL);
static id
hook_fp_devtype(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return @"REDWOOD-STORE-CLIENT";
}

/*
 * accountsd-specific -[AMSUserAgent _sharedComponentFairPlayDeviceType]:
 * 23G90 AppleMediaServices (0x1932ea7a0) formats "dt:%lu" or returns nil when
 * AMSFairPlayGetDeviceType fails (-42184). Returning nil directly suppresses the
 * -42184 FairPlay error while keeping the authentic Accounts/113 iOS/26.6.2 UA intact.
 */
static id (*orig_fp_devtype_acd)(id, SEL);
static id
hook_fp_devtype_accountsd(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return nil;
}

static id
rw_account_continue_block(id self, SEL _cmd, id block)
{
	(void)_cmd;
	if (block != nil) {
		void (^cb)(id, id) = (void (^)(id, id))block;
		cb(self, nil);
	}
	Class promiseCls = objc_getClass("AMSPromise");
	return promiseCls != Nil ? ((id (*)(id, SEL, id))objc_msgSend)(
	    (id)promiseCls, sel_registerName("promiseWithResult:"), nil) : nil;
}

static void
rw_teach_account_promise(void)
{
	static int done = 0;
	if (__atomic_load_n(&done, __ATOMIC_ACQUIRE)) {
		return;
	}
	Class acctCls = objc_getClass("ACAccount");
	if (acctCls == Nil) {
		return;
	}
	if (__atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	if (class_getInstanceMethod(acctCls, sel_registerName("continueWithBlock:")) == NULL) {
		class_addMethod(acctCls, sel_registerName("continueWithBlock:"), (IMP)rw_account_continue_block, "@@:@?");
	}
	if (class_getInstanceMethod(acctCls, sel_registerName("thenWithBlock:")) == NULL) {
		class_addMethod(acctCls, sel_registerName("thenWithBlock:"), (IMP)rw_account_continue_block, "@@:@?");
	}
}

static id (*orig_acct_for_media)(id, SEL, id, BOOL);
static id
hook_acct_for_media(id self, SEL _cmd, id mediaType, BOOL updateSf)
{
	rw_teach_account_promise();
	id local = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("ams_localiTunesAccount"));
	Class promiseCls = objc_getClass("AMSPromise");
	if (rw_store_acct_for_media_decide(local != nil, promiseCls != Nil) == RW_LOCAL_ACCT_PROMISE_LOCAL) {
		return ((id (*)(id, SEL, id))objc_msgSend)((id)promiseCls, sel_registerName("promiseWithResult:"), local);
	}
	if (orig_acct_for_media != NULL) {
		return orig_acct_for_media(self, _cmd, mediaType, updateSf);
	}
	return nil;
}

static id (*orig_update_sf)(id, SEL, id);
static id
hook_update_sf(id self, SEL _cmd, id account)
{
	Class bpCls = objc_getClass("AMSBinaryPromise");
	if (bpCls != Nil) {
		return ((id (*)(id, SEL))objc_msgSend)((id)bpCls, sel_registerName("promiseWithSuccess"));
	}
	if (orig_update_sf != NULL) {
		return orig_update_sf(self, _cmd, account);
	}
	return nil;
}

static void (*orig_asd_start_purchase)(id, SEL, id, id);
static void
hook_asd_start_purchase(id self, SEL _cmd, id purchase, id handler)
{
	long long item_id = 0;
	NSString *bidStr = nil;
	if (purchase != nil) {
		SEL itemSel = sel_registerName("itemID");
		if ([purchase respondsToSelector:itemSel]) {
			id num = ((id (*)(id, SEL))objc_msgSend)(purchase, itemSel);
			if ([num isKindOfClass:[NSNumber class]]) {
				item_id = [(NSNumber *)num longLongValue];
			}
		}
		SEL bidSel = sel_registerName("bundleID");
		if ([purchase respondsToSelector:bidSel]) {
			id bid = ((id (*)(id, SEL))objc_msgSend)(purchase, bidSel);
			if ([bid isKindOfClass:[NSString class]]) {
				bidStr = (NSString *)bid;
			}
		}
	}
	const char *bundle = (bidStr != nil && bidStr.UTF8String != NULL && bidStr.UTF8String[0] != '\0')
	    ? bidStr.UTF8String : "nil";
	rw_log("redwood_store[%s]: ASDPurchaseManager startPurchase item=%lld bundle=%s\n",
	    g_proc, item_id, bundle);
	if (orig_asd_start_purchase != NULL) {
		orig_asd_start_purchase(self, _cmd, purchase, handler);
	}
}

static NSString *rw_anisette_configured_url(void);
static void rw_dd_capture_purchase_bag(id bag);

static id (*orig_ams_encode_purchase)(id, SEL);
static id
hook_ams_encode_purchase(id self, SEL _cmd)
{
	int has_acct = 0;
	int is_free = -1;
	int has_bp = 0;
	int stripped_thin = 0;
	SEL bagSel = sel_registerName("bag");
	if (g_is_appstored && self != nil && [self respondsToSelector:bagSel]) {
		id bag = ((id (*)(id, SEL))objc_msgSend)(self, bagSel);
		if (bag != nil) {
			rw_dd_capture_purchase_bag(bag);
		}
	}
	SEL infoSel = sel_registerName("purchaseInfo");
	id info = (self != nil && [self respondsToSelector:infoSel])
	    ? ((id (*)(id, SEL))objc_msgSend)(self, infoSel) : nil;
	if (info != nil) {
		SEL acctSel = sel_registerName("account");
		if ([info respondsToSelector:acctSel]) {
			has_acct = (((id (*)(id, SEL))objc_msgSend)(info, acctSel) != nil) ? 1 : 0;
		}
		SEL freeSel = sel_registerName("isFree");
		if ([info respondsToSelector:freeSel]) {
			is_free = ((BOOL (*)(id, SEL))objc_msgSend)(info, freeSel) ? 1 : 0;
		}
		SEL bpSel = sel_registerName("buyParams");
		if ([info respondsToSelector:bpSel]) {
			has_bp = (((id (*)(id, SEL))objc_msgSend)(info, bpSel) != nil) ? 1 : 0;
		}
		/* v58-wave12: Mirror 23G90 appstored universal-variant path ("Requesting universal variant,
		 * not adding thinning headers") BEFORE AMSMescal signs the native buyProduct request. */
		NSString *baseStr = g_is_appstored ? rw_anisette_configured_url() : nil;
		bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
		SEL ahSel = sel_registerName("additionalHeaders");
		SEL setAhSel = sel_registerName("setAdditionalHeaders:");
		if (loopback && [info respondsToSelector:ahSel] && [info respondsToSelector:setAhSel]) {
			id ahObj = ((id (*)(id, SEL))objc_msgSend)(info, ahSel);
			if ([ahObj isKindOfClass:[NSDictionary class]] && [(NSDictionary *)ahObj count] > 0) {
				NSDictionary *ah = (NSDictionary *)ahObj;
				NSMutableDictionary *cleanAh = [NSMutableDictionary dictionaryWithCapacity:ah.count];
				char strippedNames[128] = "";
				size_t spos = 0u;
				for (id k in ah) {
					if ([k isKindOfClass:[NSString class]] &&
					    rw_dd_is_thinning_header([(NSString *)k UTF8String])) {
						char kn[64];
						if (rw_dd_sanitize_key_name([(NSString *)k UTF8String], kn, sizeof(kn))) {
							size_t kl = strlen(kn);
							if (spos + kl + 2u < sizeof(strippedNames)) {
								if (spos > 0u) strippedNames[spos++] = ',';
								memcpy(strippedNames + spos, kn, kl);
								spos += kl;
								strippedNames[spos] = '\0';
							}
						}
						stripped_thin++;
						continue;
					}
					cleanAh[k] = ah[k];
				}
				if (stripped_thin > 0) {
					((void (*)(id, SEL, id))objc_msgSend)(info, setAhSel, cleanAh);
					rw_log("redwood_store[%s]: AMSPurchaseRequestEncoder stripped thinning headers (%d: %s)\n",
					    g_proc, stripped_thin, strippedNames[0] ? strippedNames : "unknown");
				}
			}
		}
	}
	rw_log("redwood_store[%s]: AMSPurchaseRequestEncoder encodeRequest acct=%d free=%d bp=%d thin_strip=%d\n",
	    g_proc, has_acct, is_free, has_bp, stripped_thin);
	return orig_ams_encode_purchase != NULL ? orig_ams_encode_purchase(self, _cmd) : nil;
}

/*
 * v58-w58i: Strip X-Apple-TA-* thinning headers on AMSURLRequestEncoder for appstored
 * buy/redownload/update/restore requests BEFORE AMSMescal signs them, matching
 * AMSPurchaseRequestEncoder so redownloads & retries receive plaintext universal IPAs
 * instead of FairPlay dp_info packages that fail with AMSErrorDomain/505.
 */
static id (*orig_ams_url_encode_req)(id, SEL, id, id);
static _Thread_local int t_in_ams_url_encode = 0;

static id
hook_ams_url_encode_req(id self, SEL _cmd, id req, id params)
{
	if (!g_is_appstored || t_in_ams_url_encode > 0 || self == nil || req == nil) {
		return orig_ams_url_encode_req != NULL ? orig_ams_url_encode_req(self, _cmd, req, params) : nil;
	}
	id effReq = req;
	id effParams = params;
	t_in_ams_url_encode++;
	@autoreleasepool {
		NSURL *u = [req respondsToSelector:@selector(URL)]
		    ? ((NSURL *(*)(id, SEL))objc_msgSend)(req, @selector(URL)) : nil;
		NSString *host = u.host;
		NSString *path = u.path;
		bool isBuyOrDdHost = (host != nil &&
		    (rw_dd_is_buy_host(host.UTF8String) ||
		     rw_dd_str_eq_ci(host.UTF8String, "downloaddispatch.itunes.apple.com")));
		bool isDlPath = (path != nil && rw_dd_is_download_capture_path(path.UTF8String));
		NSString *baseStr = rw_anisette_configured_url();
		bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));

		if (loopback && (isBuyOrDdHost || isDlPath)) {
			int has_bag = 0;
			SEL bagSel = sel_registerName("bag");
			if ([self respondsToSelector:bagSel]) {
				id bag = ((id (*)(id, SEL))objc_msgSend)(self, bagSel);
				if (bag != nil) {
					rw_dd_capture_purchase_bag(bag);
					has_bag = 1;
				}
			}
			int stripped_thin = 0;
			int stripped_pthin = 0;
			if ([req isKindOfClass:[NSURLRequest class]]) {
				NSDictionary<NSString *, NSString *> *hdrs = ((NSURLRequest *)req).allHTTPHeaderFields;
				bool foundThin = false;
				for (id k in hdrs) {
					if ([k isKindOfClass:[NSString class]] &&
					    rw_dd_is_thinning_header([(NSString *)k UTF8String])) {
						foundThin = true;
						break;
					}
				}
				if (foundThin) {
					NSMutableURLRequest *mreq = [req isKindOfClass:[NSMutableURLRequest class]]
					    ? (NSMutableURLRequest *)req
					    : [(NSURLRequest *)req mutableCopy];
					if (mreq != nil) {
						for (id k in [hdrs allKeys]) {
							if ([k isKindOfClass:[NSString class]] &&
							    rw_dd_is_thinning_header([(NSString *)k UTF8String])) {
								[mreq setValue:nil forHTTPHeaderField:(NSString *)k];
								stripped_thin++;
							}
						}
						effReq = mreq;
					}
				}
			}
			SEL ahSel = sel_registerName("additionalHeaders");
			SEL setAhSel = sel_registerName("setAdditionalHeaders:");
			if ([self respondsToSelector:ahSel] && [self respondsToSelector:setAhSel]) {
				id ahObj = ((id (*)(id, SEL))objc_msgSend)(self, ahSel);
				if ([ahObj isKindOfClass:[NSDictionary class]] && [(NSDictionary *)ahObj count] > 0) {
					NSDictionary *ah = (NSDictionary *)ahObj;
					NSMutableDictionary *cleanAh = nil;
					for (id k in ah) {
						if ([k isKindOfClass:[NSString class]] &&
						    rw_dd_is_thinning_header([(NSString *)k UTF8String])) {
							if (cleanAh == nil) {
								cleanAh = [ah mutableCopy];
							}
							[cleanAh removeObjectForKey:k];
							stripped_thin++;
						}
					}
					if (cleanAh != nil) {
						((void (*)(id, SEL, id))objc_msgSend)(self, setAhSel, cleanAh);
					}
				}
			}
			NSString *pkeys = nil;
			NSString *ikeys = nil;
			if ([params isKindOfClass:[NSDictionary class]]) {
				NSDictionary *pd = (NSDictionary *)params;
				NSMutableDictionary *cleanPd = nil;
				NSMutableString *ks = [NSMutableString string];
				for (id pk in [pd allKeys]) {
					if ([pk isKindOfClass:[NSString class]]) {
						const char *pks = [(NSString *)pk UTF8String];
						char clean[64];
						if (rw_dd_sanitize_key_name(pks, clean, sizeof(clean))) {
							if (ks.length > 0) [ks appendString:@","];
							[ks appendFormat:@"%s", clean];
						}
						if (isDlPath && rw_dd_is_thinning_param_key(pks)) {
							if (cleanPd == nil) {
								cleanPd = [pd mutableCopy];
							}
							[cleanPd removeObjectForKey:pk];
							stripped_pthin++;
						}
					}
				}
				pkeys = ks;
				id itemsObj = pd[@"items"];
				if (isDlPath && [itemsObj isKindOfClass:[NSArray class]] && [(NSArray *)itemsObj count] > 0) {
					NSArray *itemsArr = (NSArray *)itemsObj;
					NSMutableArray *cleanItems = nil;
					for (NSUInteger idx = 0; idx < itemsArr.count; idx++) {
						id elem = itemsArr[idx];
						if (![elem isKindOfClass:[NSDictionary class]]) {
							continue;
						}
						NSDictionary *ed = (NSDictionary *)elem;
						if (idx == 0) {
							NSMutableString *iks = [NSMutableString string];
							for (id ik in [ed allKeys]) {
								if ([ik isKindOfClass:[NSString class]]) {
									char clean[64];
									if (rw_dd_sanitize_key_name([(NSString *)ik UTF8String], clean, sizeof(clean))) {
										if (iks.length > 0) [iks appendString:@","];
										[iks appendFormat:@"%s", clean];
									}
								}
							}
							ikeys = iks;
						}
						NSMutableDictionary *cleanEd = nil;
						for (id ik in [ed allKeys]) {
							if ([ik isKindOfClass:[NSString class]] &&
							    rw_dd_is_thinning_param_key([(NSString *)ik UTF8String])) {
								if (cleanEd == nil) {
									cleanEd = [ed mutableCopy];
								}
								[cleanEd removeObjectForKey:ik];
								stripped_pthin++;
							}
						}
						if (cleanEd != nil) {
							if (cleanItems == nil) {
								cleanItems = [itemsArr mutableCopy];
							}
							cleanItems[idx] = cleanEd;
						}
					}
					if (cleanItems != nil) {
						if (cleanPd == nil) {
							cleanPd = [pd mutableCopy];
						}
						cleanPd[@"items"] = cleanItems;
					}
				}
				if (cleanPd != nil) {
					effParams = cleanPd;
				}
			}
			rw_log("redwood_store[appstored]: AMSURLRequestEncoder buy/dl host=%.48s path=%.64s thin_strip=%d pthin_strip=%d bag=%d pkeys=%.96s ikeys=%.96s\n",
			    host != nil ? host.UTF8String : "none",
			    path != nil ? path.UTF8String : "none",
			    stripped_thin, stripped_pthin, has_bag,
			    (pkeys != nil && pkeys.length > 0) ? pkeys.UTF8String : "none",
			    (ikeys != nil && ikeys.length > 0) ? ikeys.UTF8String : "none");
		}
	}
	id res = orig_ams_url_encode_req != NULL ? orig_ams_url_encode_req(self, _cmd, effReq, effParams) : nil;
	t_in_ams_url_encode--;
	return res;
}

static void (*orig_add_cookies4)(id, SEL, id, id, id, BOOL);
static void
hook_add_cookies4(id self, SEL _cmd, id account, id client, id bag, BOOL cleanup)
{
	/* Only skip anonymous/local catalog account to avoid accountsd deadlock; pass real signed-in Apple IDs through! */
	if (account == nil) {
		return;
	}
	SEL localSel = sel_registerName("ams_isLocalAccount");
	if ([account respondsToSelector:localSel] &&
	    ((BOOL (*)(id, SEL))objc_msgSend)(account, localSel)) {
		return;
	}
	if (orig_add_cookies4 != NULL) {
		orig_add_cookies4(self, _cmd, account, client, bag, cleanup);
	}
}

static BOOL
hook_no_remote_signing(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

/* Network request hooks: disable AppSSO & disable HTTP/3 on amp-api/mzstatic */
static void
rw_apply_request_flags(id req, NSURL *url)
{
	if (req == nil) {
		return;
	}
	SEL ssoSel = sel_registerName("set_preventsAppSSO:");
	if ([req respondsToSelector:ssoSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(req, ssoSel, YES);
	}
	NSString *host = url.host;
	if (host != nil && ([host containsString:@"amp-api"] || [host containsString:@"mzstatic.com"])) {
		SEL h3Sel = sel_registerName("setAssumesHTTP3Capable:");
		if ([req respondsToSelector:h3Sel]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(req, h3Sel, NO);
		}
	}
}

/* ARC-safe init ABI: consumes +1 self and returns +1 retained without autorelease churn */
typedef id (*rw_mreq_init_fn_t)(__attribute__((ns_consumed)) id, SEL, NSURL *,
    NSURLRequestCachePolicy, NSTimeInterval) __attribute__((ns_returns_retained));
static rw_mreq_init_fn_t orig_mreq_initURL;
__attribute__((ns_returns_retained))
static id
hook_mreq_initURL(__attribute__((ns_consumed)) id self, SEL _cmd, NSURL *url,
    NSURLRequestCachePolicy policy, NSTimeInterval timeout)
{
	id r = orig_mreq_initURL != NULL ? orig_mreq_initURL(self, _cmd, url, policy, timeout) : nil;
	rw_apply_request_flags(r, url);
	return r;
}

static void (*orig_mreq_setURL)(id, SEL, NSURL *);
static void
hook_mreq_setURL(id self, SEL _cmd, NSURL *url)
{
	if (orig_mreq_setURL != NULL) {
		orig_mreq_setURL(self, _cmd, url);
	}
	rw_apply_request_flags(self, url);
}

static NSString *rw_anisette_configured_url(void);

/*
 * accountsd MZAuth legacy SAP v200 compatibility rewrite:
 * Strictly scoped to g_is_accountsd + active anisette_url + POST https://auth.itunes.apple.com/auth/v1/native.
 * Preserves all AMSURLRequestEncoder headers (X-Apple-AMD*, X-Apple-ActionSignature, X-Apple-GS-Token,
 * x-apple-age-area-compliance-id), cookies, and HTTP body verbatim on a mutableCopy.
 */
static volatile int g_auth_native_log_cnt = 0;

static id
rw_rewrite_accountsd_auth_request(id req)
{
	if (!g_is_accountsd || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return req;
	}
	NSURLRequest *urlReq = (NSURLRequest *)req;
	NSURL *url = urlReq.URL;
	NSString *method = urlReq.HTTPMethod;
	NSString *host = url.host;
	NSString *path = url.path;
	if (url == nil || method == nil || host == nil || path == nil) {
		return req;
	}
	/* Fast-path non-target requests without touching filesystem */
	if (rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
	        method.UTF8String, host.UTF8String, path.UTF8String) == RW_AUTH_NATIVE_OFF) {
		return req;
	}
	if (rw_anisette_configured_url() == nil) {
		return req;
	}
	rw_auth_native_mode_t rawMode = rw_auth_native_read_mode_uid(RW_AUTH_NATIVE_MODE_PATH, (uid_t)0);
	rw_auth_native_mode_t effMode = rw_auth_native_should_rewrite(
	    g_is_accountsd, true, rawMode, method.UTF8String, host.UTF8String, path.UTF8String);
	if (effMode == RW_AUTH_NATIVE_FAST) {
		NSURLComponents *comps = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
		if (comps == nil) {
			return req;
		}
		comps.path = @"/auth/v1/native/fast";
		NSURL *newURL = comps.URL;
		if (newURL == nil) {
			return req;
		}
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		mreq.URL = newURL;
		if (__atomic_load_n(&g_auth_native_log_cnt, __ATOMIC_RELAXED) < 4 &&
		    __atomic_fetch_add(&g_auth_native_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[accountsd]: auth_native mode=fast path=/auth/v1/native -> /auth/v1/native/fast\n");
		}
		return mreq;
	}
	if (effMode == RW_AUTH_NATIVE_ITUNES_UA) {
		NSMutableURLRequest *mreq = [urlReq mutableCopy];
		if (mreq == nil) {
			return req;
		}
		[mreq setValue:@RW_AUTH_NATIVE_ITUNES_UA_STR forHTTPHeaderField:@"User-Agent"];
		if (__atomic_load_n(&g_auth_native_log_cnt, __ATOMIC_RELAXED) < 4 &&
		    __atomic_fetch_add(&g_auth_native_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[accountsd]: auth_native mode=itunes-ua path=/auth/v1/native ua=iTunes/12.13\n");
		}
		return mreq;
	}
	return req;
}

static void rw_dd_capture_request_headers(id req);
static void rw_dd_capture_response_cookies(id result);

/* Capture storefront apiToken (non-accountsd) or rewrite accountsd /auth/v1/native on AMSURLSession */
static _Thread_local int t_in_sess_create = 0;
static void (*orig_sess_create)(id, SEL, id, unsigned long long, id, id, id);
static void (*orig_sess_create4)(id, SEL, id, id, id, id);

static void
hook_sess_create(id self, SEL _cmd, id req, unsigned long long sp, id activity, id h1, id h2)
{
	if (t_in_sess_create > 0) {
		if (orig_sess_create != NULL) {
			orig_sess_create(self, _cmd, req, sp, activity, h1, h2);
		}
		return;
	}
	if (g_is_accountsd) {
		id effReq = rw_rewrite_accountsd_auth_request(req);
		if (orig_sess_create != NULL) {
			t_in_sess_create++;
			orig_sess_create(self, _cmd, effReq, sp, activity, h1, h2);
			t_in_sess_create--;
		}
		return;
	}
	NSURL *u = [req respondsToSelector:@selector(URL)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(req, @selector(URL)) : nil;
	NSString *us = u.absoluteString;
	bool want_api_tok = (us != nil && [us containsString:@"apiToken"]);
	bool want_dd_cap = false;
	if (g_is_appstored) {
		rw_dd_capture_request_headers(req);
		NSString *host = u.host;
		if (host != nil && rw_dd_cookie_host_allowed(host.UTF8String)) {
			want_dd_cap = true;
		}
	}
	if ((want_api_tok || want_dd_cap) && h2 != nil) {
		void (^origDone)(id, id) = [(void (^)(id, id))h2 copy];
		void (^wrapped)(id, id) = ^(id result, id error) {
			if (want_api_tok && result != nil && [result respondsToSelector:sel_registerName("data")]) {
				NSData *d = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
				rw_capture_api_token(d);
			}
			if (want_dd_cap && result != nil) {
				rw_dd_capture_response_cookies(result);
			}
			origDone(result, error);
		};
		if (orig_sess_create != NULL) {
			t_in_sess_create++;
			orig_sess_create(self, _cmd, req, sp, activity, h1, wrapped);
			t_in_sess_create--;
		}
		return;
	}
	if (orig_sess_create != NULL) {
		t_in_sess_create++;
		orig_sess_create(self, _cmd, req, sp, activity, h1, h2);
		t_in_sess_create--;
	}
}

static void
hook_sess_create4(id self, SEL _cmd, id req, id activity, id h1, id h2)
{
	if (t_in_sess_create > 0) {
		if (orig_sess_create4 != NULL) {
			orig_sess_create4(self, _cmd, req, activity, h1, h2);
		}
		return;
	}
	if (g_is_accountsd) {
		id effReq = rw_rewrite_accountsd_auth_request(req);
		if (orig_sess_create4 != NULL) {
			t_in_sess_create++;
			orig_sess_create4(self, _cmd, effReq, activity, h1, h2);
			t_in_sess_create--;
		}
		return;
	}
	NSURL *u = [req respondsToSelector:@selector(URL)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(req, @selector(URL)) : nil;
	NSString *us = u.absoluteString;
	bool want_api_tok = (us != nil && [us containsString:@"apiToken"]);
	bool want_dd_cap = false;
	if (g_is_appstored) {
		rw_dd_capture_request_headers(req);
		NSString *host = u.host;
		if (host != nil && rw_dd_cookie_host_allowed(host.UTF8String)) {
			want_dd_cap = true;
		}
	}
	if ((want_api_tok || want_dd_cap) && h2 != nil) {
		void (^origDone)(id, id) = [(void (^)(id, id))h2 copy];
		void (^wrapped)(id, id) = ^(id result, id error) {
			if (want_api_tok && result != nil && [result respondsToSelector:sel_registerName("data")]) {
				NSData *d = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
				rw_capture_api_token(d);
			}
			if (want_dd_cap && result != nil) {
				rw_dd_capture_response_cookies(result);
			}
			origDone(result, error);
		};
		if (orig_sess_create4 != NULL) {
			t_in_sess_create++;
			orig_sess_create4(self, _cmd, req, activity, h1, wrapped);
			t_in_sess_create--;
		}
		return;
	}
	if (orig_sess_create4 != NULL) {
		t_in_sess_create++;
		orig_sess_create4(self, _cmd, req, activity, h1, h2);
		t_in_sess_create--;
	}
}

/* AppStore fetchMediaToken: wait cleanly on condvar for real token or storefront apiToken */
static id (*orig_fetch_media_token)(id, SEL);
static id
hook_fetch_media_token(id self, SEL _cmd)
{
	if (orig_fetch_media_token == NULL) {
		return nil;
	}
	if (!g_is_appstore) {
		return orig_fetch_media_token(self, _cmd);
	}
	Class mutCls = objc_getClass("AMSMutablePromise");
	id ours = mutCls != Nil ? [[mutCls alloc] init] : nil;
	id real = orig_fetch_media_token(self, _cmd);
	if (ours == nil || real == nil || ![real respondsToSelector:sel_registerName("addFinishBlock:")]) {
		return real;
	}
	void (^finishBlock)(id, id) = ^(id result, id error) {
		if (((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
			return;
		}
		if (result != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), result);
		} else {
			/* Wait up to 12s on condvar (monotonic relative on Apple) for storefront apiToken */
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
				int64_t end_ms = rw_monotonic_ms() + 12000LL;
				pthread_mutex_lock(&g_token_mu);
				while (g_api_token[0] == '\0') {
					int64_t rem_ms = end_ms - rw_monotonic_ms();
					if (rem_ms <= 0LL) {
						break;
					}
#ifdef __APPLE__
					struct timespec rel;
					rel.tv_sec = (time_t)(rem_ms / 1000LL);
					rel.tv_nsec = (long)((rem_ms % 1000LL) * 1000000LL);
					if (pthread_cond_timedwait_relative_np(&g_token_cv, &g_token_mu, &rel) != 0) {
						break;
					}
#else
					struct timespec ts;
					struct timeval tv;
					gettimeofday(&tv, NULL);
					ts.tv_sec = tv.tv_sec + (time_t)(rem_ms / 1000LL);
					ts.tv_nsec = tv.tv_usec * 1000L + (long)((rem_ms % 1000LL) * 1000000LL);
					if (ts.tv_nsec >= 1000000000L) {
						ts.tv_sec++;
						ts.tv_nsec -= 1000000000L;
					}
					if (pthread_cond_timedwait(&g_token_cv, &g_token_mu, &ts) != 0) {
						break;
					}
#endif
				}
				pthread_mutex_unlock(&g_token_mu);

				if (!((BOOL (*)(id, SEL))objc_msgSend)(ours, sel_registerName("isFinished"))) {
					id made = rw_make_media_token();
					if (made != nil) {
						((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithResult:"), made);
					} else if ([ours respondsToSelector:sel_registerName("finishWithError:")]) {
						NSError *ferr = [error isKindOfClass:[NSError class]]
						    ? (NSError *)error
						    : [NSError errorWithDomain:@"AMSErrorDomain"
						                          code:301
						                      userInfo:@{ NSLocalizedDescriptionKey: @"media token unavailable" }];
						((void (*)(id, SEL, id))objc_msgSend)(ours, sel_registerName("finishWithError:"), ferr);
					}
				}
			});
		}
	};
	((void (*)(id, SEL, id))objc_msgSend)(real, sel_registerName("addFinishBlock:"), finishBlock);
	return ours;
}

/* Fix Placeholder.mill iconArtwork URLs -> sibling real artwork URL */
static int
rw_fix_icons_walk(id obj, int depth)
{
	if (obj == nil || depth >= 32) {
		return 0;
	}
	int changed = 0;
	if ([obj isKindOfClass:[NSDictionary class]]) {
		static NSString *const iconKeys[4] = {
			@"iconArtwork", @"customIconArtwork", @"circularIconArtwork", @"ovalIconArtwork"
		};
		static NSString *const artKeys[4] = {
			@"artwork", @"customArtwork", @"circularArtwork", @"ovalArtwork"
		};
		NSDictionary *dict = (NSDictionary *)obj;
		for (int i = 0; i < 4; i++) {
			id ia = dict[iconKeys[i]];
			id aw = dict[artKeys[i]];
			if ([ia isKindOfClass:[NSMutableDictionary class]] && [aw isKindOfClass:[NSDictionary class]]) {
				id iau = ((NSDictionary *)ia)[@"url"];
				id awu = ((NSDictionary *)aw)[@"url"];
				if ([iau isKindOfClass:[NSString class]] && [awu isKindOfClass:[NSString class]] &&
				    [(NSString *)iau containsString:@"Placeholder.mill"] &&
				    ![(NSString *)awu containsString:@"Placeholder.mill"]) {
					((NSMutableDictionary *)ia)[@"url"] = awu;
					changed++;
				}
			}
		}
		for (id val in dict.allValues) {
			changed += rw_fix_icons_walk(val, depth + 1);
		}
	} else if ([obj isKindOfClass:[NSArray class]]) {
		for (id item in (NSArray *)obj) {
			changed += rw_fix_icons_walk(item, depth + 1);
		}
	}
	return changed;
}

static id (*orig_result_data)(id, SEL);
static id
hook_result_data(id self, SEL _cmd)
{
	if (orig_result_data == NULL) {
		return nil;
	}
	NSData *data = orig_result_data(self, _cmd);
	if (!g_is_appstore || data == nil) {
		return data;
	}
	static char kIconCacheKey;
	id cached = objc_getAssociatedObject(self, &kIconCacheKey);
	if (cached != nil) {
		return cached == (id)kCFBooleanFalse ? data : cached;
	}
	id resp = [self respondsToSelector:@selector(response)] ? ((id (*)(id, SEL))objc_msgSend)(self, @selector(response)) : nil;
	NSURL *u = [resp respondsToSelector:@selector(URL)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(resp, @selector(URL)) : nil;
	NSString *us = u.absoluteString;
	NSData *patched = nil;
	if (us != nil && [us containsString:@"amp-api"] &&
	    data.length >= 16u && data.length <= 4u * 1024u * 1024u &&
	    memmem(data.bytes, data.length, "Placeholder.mill", 16u) != NULL) {
		NSError *err = nil;
		id root = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:&err];
		if (root != nil && rw_fix_icons_walk(root, 0) > 0) {
			patched = [NSJSONSerialization dataWithJSONObject:root options:0 error:&err];
		}
	}
	objc_setAssociatedObject(self, &kIconCacheKey, patched != nil ? (id)patched : (id)kCFBooleanFalse, OBJC_ASSOCIATION_RETAIN);
	return patched != nil ? patched : data;
}

/* ISAMSBagShim absinthe-requests fallback */
static NSArray *
rw_absinthe_array(void)
{
	static NSArray *arr = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSData *d = [NSData dataWithBytes:kAbsintheRequestsJSON length:strlen(kAbsintheRequestsJSON)];
		id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
		if ([obj isKindOfClass:[NSArray class]]) {
			arr = (NSArray *)obj;
		}
	});
	return arr;
}

static id (*orig_shim_arrayForKey)(id, SEL, id);
static id
hook_shim_arrayForKey(id self, SEL _cmd, id key)
{
	id r = orig_shim_arrayForKey != NULL ? orig_shim_arrayForKey(self, _cmd, key) : nil;
	if (r == nil && [key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"absinthe-requests"]) {
		return rw_absinthe_array();
	}
	return r;
}

static id (*orig_shim_bagVal)(id, SEL, id, NSInteger);
static id
hook_shim_bagVal(id self, SEL _cmd, id key, NSInteger valType)
{
	id r = orig_shim_bagVal != NULL ? orig_shim_bagVal(self, _cmd, key, valType) : nil;
	if (r == nil && [key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"absinthe-requests"]) {
		return rw_absinthe_array();
	}
	return r;
}

static NSInteger (*orig_ams_reverse_push_enabled)(id, SEL);
static NSInteger
hook_ams_reverse_push_enabled(id self, SEL _cmd)
{
	if (rw_ams_should_disable_reverse_push(g_is_store_proc)) {
		return (NSInteger)rw_ams_reverse_push_override(g_is_store_proc);
	}
	return orig_ams_reverse_push_enabled != NULL ? orig_ams_reverse_push_enabled(self, _cmd) : 0;
}

static id (*orig_ams_should_enable_rp)(id, SEL, id);
static uint32_t g_rp_disable_log_cnt = 0;
static id
hook_ams_should_enable_rp(id self, SEL _cmd, id task)
{
	if (rw_ams_should_disable_reverse_push(g_is_store_proc)) {
		Class promiseCls = objc_getClass("AMSPromise");
		Class boolCls = objc_getClass("AMSBoolean");
		if (promiseCls != Nil && boolCls != Nil) {
			id noObj = ((id (*)(id, SEL, BOOL))objc_msgSend)(
			    (id)boolCls, sel_registerName("booleanWithBool:"), NO);
			id p = noObj != nil ? ((id (*)(id, SEL, id))objc_msgSend)(
			    (id)promiseCls, sel_registerName("promiseWithResult:"), noObj) : nil;
			if (p != nil) {
				if (g_store_verbose &&
				    __atomic_fetch_add(&g_rp_disable_log_cnt, 1u, __ATOMIC_RELAXED) < 1u) {
					rw_log("redwood_store[%s]: Reverse push disabled -> direct HTTPS (skip 35s APSR hang)\n",
					    g_proc);
				}
				return p;
			}
		}
	}
	return orig_ams_should_enable_rp != NULL ? orig_ams_should_enable_rp(self, _cmd, task) : nil;
}

static void
install_store_hooks(void)
{
	if (!g_is_store_proc) {
		return;
	}
	static bool done_acd = false;
	static bool done_acd_ams = false;
	static bool done_ams = false;
	static bool done_rp = false;
	static bool done_asd = false;
	static bool done_req = false;
	static bool done_shim = false;

	if (g_is_accountsd && !done_acd) {
		if (rw_hook_method("ACDDatabaseConnection", "managedObjectContext", false,
		        (IMP)hook_acd_moc, (IMP *)&orig_acd_moc)) {
			done_acd = true;
			rw_record_boot_hooks(RW_GRP_ACD, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[accountsd]: hooked ACDDatabaseConnection\n");
			}
		}
	}
	if (g_is_accountsd && !done_acd_ams && objc_getClass("AMSURLSession") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSURLSession",
		    "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
		    false, (IMP)hook_sess_create, (IMP *)&orig_sess_create) ? 1 : 0;
		cnt += rw_hook_method("AMSURLSession",
		    "createDataTaskWithRequest:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:",
		    false, (IMP)hook_sess_create4, (IMP *)&orig_sess_create4) ? 1 : 0;
		cnt += rw_hook_method("AMSDefaults", "enableRemoteSecuritySigning", true,
		    (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false,
		    (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false,
		    (IMP)hook_fp_devtype_accountsd, (IMP *)&orig_fp_devtype_acd) ? 1 : 0;
		if (cnt > 0) {
			done_acd_ams = true;
			rw_record_boot_hooks(RW_GRP_ACD_AMS, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[accountsd]: auth_native/AMS hooks installed (%d)\n", cnt);
			}
		}
	}
	if (!done_rp &&
	    (objc_getClass("AMSDefaults") != Nil || objc_getClass("AMSURLProtocolHandler") != Nil)) {
		int cnt = 0;
		cnt += rw_hook_method("AMSDefaults", "reversePushEnabled", true,
		    (IMP)hook_ams_reverse_push_enabled, (IMP *)&orig_ams_reverse_push_enabled) ? 1 : 0;
		cnt += rw_hook_method("AMSURLProtocolHandler", "shouldEnableReversePushForTask:", false,
		    (IMP)hook_ams_should_enable_rp, (IMP *)&orig_ams_should_enable_rp) ? 1 : 0;
		if (cnt > 0) {
			done_rp = true;
			rw_record_boot_hooks(RW_GRP_RP, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: AMS Reverse Push disabled (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_req) {
		if (rw_hook_method("NSMutableURLRequest", "initWithURL:cachePolicy:timeoutInterval:", false,
		        (IMP)hook_mreq_initURL, (IMP *)&orig_mreq_initURL)) {
			rw_hook_method("NSMutableURLRequest", "setURL:", false,
			    (IMP)hook_mreq_setURL, (IMP *)&orig_mreq_setURL);
			done_req = true;
		}
	}
	if (!g_is_accountsd && !done_ams && objc_getClass("AMSBagNetworkDataSource") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("ACAccount", "ams_storefront", false, (IMP)hook_ams_storefront, (IMP *)&orig_ams_storefront) ? 1 : 0;
		cnt += rw_hook_method("ACAccount", "ams_storefrontForMediaType:", false, (IMP)hook_ams_storefront_media, (IMP *)&orig_ams_storefront_media) ? 1 : 0;
		cnt += rw_hook_method("AMSBagNetworkDataSource", "cachedStorefront", false, (IMP)hook_cached_storefront, (IMP *)&orig_cached_storefront) ? 1 : 0;
		cnt += rw_hook_method("AMSBagFixedAccountProvider", "bagStorefrontForAccountMediaType:", false, (IMP)hook_bag_storefront_fixed, (IMP *)&orig_bag_storefront_fixed) ? 1 : 0;
		cnt += rw_hook_method("AMSBagActiveAccountProvider", "bagStorefrontForAccountMediaType:", false, (IMP)hook_bag_storefront_active, (IMP *)&orig_bag_storefront_active) ? 1 : 0;
		cnt += rw_hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false, (IMP)hook_fp_devtype, (IMP *)&orig_fp_devtype) ? 1 : 0;
		cnt += rw_hook_method("ACAccountStore", "_ams_localiTunesAccountForAccountMediaType:updateStorefront:", false, (IMP)hook_acct_for_media, (IMP *)&orig_acct_for_media) ? 1 : 0;
		cnt += rw_hook_method("ACAccountStore", "_updateStorefrontInLocalAccount:", false, (IMP)hook_update_sf, (IMP *)&orig_update_sf) ? 1 : 0;
		cnt += rw_hook_method("NSMutableURLRequest", "ams_addCookiesForAccount:clientInfo:bag:cleanupGlobalCookies:", false, (IMP)hook_add_cookies4, (IMP *)&orig_add_cookies4) ? 1 : 0;
		cnt += rw_hook_method("AMSDefaults", "enableRemoteSecuritySigning", true, (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		cnt += rw_hook_method("AMSURLRequestEncoder", "enableRemoteSecuritySigning", false, (IMP)hook_no_remote_signing, NULL) ? 1 : 0;
		if (g_is_appstored) {
			cnt += rw_hook_method("AMSURLRequestEncoder", "requestByEncodingRequest:parameters:", false,
			    (IMP)hook_ams_url_encode_req, (IMP *)&orig_ams_url_encode_req) ? 1 : 0;
		}
		cnt += rw_hook_method("AMSURLSession", "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false,
		    (IMP)hook_sess_create, (IMP *)&orig_sess_create) ? 1 : 0;
		cnt += rw_hook_method("AMSURLSession", "createDataTaskWithRequest:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false,
		    (IMP)hook_sess_create4, (IMP *)&orig_sess_create4) ? 1 : 0;
		cnt += rw_hook_method("AMSMediaTokenService", "fetchMediaToken", false, (IMP)hook_fetch_media_token, (IMP *)&orig_fetch_media_token) ? 1 : 0;
		cnt += rw_hook_method("AMSURLResult", "data", false, (IMP)hook_result_data, (IMP *)&orig_result_data) ? 1 : 0;
		cnt += rw_hook_method("AMSPurchaseRequestEncoder", "encodeRequest", false, (IMP)hook_ams_encode_purchase, (IMP *)&orig_ams_encode_purchase) ? 1 : 0;
		if (cnt > 0) {
			done_ams = true;
			rw_record_boot_hooks(RW_GRP_AMS, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: store AMS hooks installed (%d, sf=%s)\n", g_proc, cnt, g_storefront.UTF8String);
			}
		}
	}
	if (!g_is_accountsd && !done_asd && objc_getClass("ASDPurchaseManager") != Nil) {
		if (rw_hook_method("ASDPurchaseManager", "startPurchase:withResultHandler:", false,
		        (IMP)hook_asd_start_purchase, (IMP *)&orig_asd_start_purchase)) {
			done_asd = true;
			rw_record_boot_hooks(RW_GRP_ASD, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: ASDPurchaseManager purchase trace armed\n", g_proc);
			}
		}
	}
	if (!done_shim && objc_getClass("ISAMSBagShim") != Nil) {
		done_shim = true;
		rw_hook_method("ISAMSBagShim", "arrayForKey:", false, (IMP)hook_shim_arrayForKey, (IMP *)&orig_shim_arrayForKey);
		rw_hook_method("ISAMSBagShim", "_bagValueForKey:valueType:", false, (IMP)hook_shim_bagVal, (IMP *)&orig_shim_bagVal);
	}
}

