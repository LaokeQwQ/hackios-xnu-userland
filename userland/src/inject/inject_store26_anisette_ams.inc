// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* AKAnisetteProvisioningController hooks (client-side AuthKit.framework) */
static id (*orig_apc_data_err)(id, SEL, NSError *__autoreleasing *);
static id
hook_apc_data_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_data_err != NULL ? orig_apc_data_err(self, _cmd, error) : nil;
}

static void (*orig_apc_data_comp)(id, SEL, void (^)(id, NSError *));
static void
hook_apc_data_comp(id self, SEL _cmd, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_data_comp != NULL) {
				orig_apc_data_comp(self, _cmd, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_data_comp != NULL) {
		orig_apc_data_comp(self, _cmd, completion);
	}
}

static id (*orig_apc_req_err)(id, SEL, id, NSError *__autoreleasing *);
static id
hook_apc_req_err(id self, SEL _cmd, id req, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_req_err != NULL ? orig_apc_req_err(self, _cmd, req, error) : nil;
}

static void (*orig_apc_req_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_req_comp(id self, SEL _cmd, id req, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_req_comp != NULL) {
				orig_apc_req_comp(self, _cmd, req, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_req_comp != NULL) {
		orig_apc_req_comp(self, _cmd, req, completion);
	}
}

static id (*orig_apc_fetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_fetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_fetch_err != NULL ? orig_apc_fetch_err(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_fetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_fetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_fetch_comp != NULL) {
				orig_apc_fetch_comp(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_fetch_comp != NULL) {
		orig_apc_fetch_comp(self, _cmd, prov, completion);
	}
}

static id (*orig_apc_ifetch_err)(id, SEL, BOOL, NSError *__autoreleasing *);
static id
hook_apc_ifetch_err(id self, SEL _cmd, BOOL prov, NSError *__autoreleasing *error)
{
	if (rw_anisette_configured_url() != nil) {
		id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
		if (akd != nil) {
			if (error != NULL) *error = nil;
			return akd;
		}
	}
	return orig_apc_ifetch_err != NULL ? orig_apc_ifetch_err(self, _cmd, prov, error) : nil;
}

static void (*orig_apc_ifetch_comp)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_apc_ifetch_comp(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_ifetch_comp != NULL) {
				orig_apc_ifetch_comp(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_ifetch_comp != NULL) {
		orig_apc_ifetch_comp(self, _cmd, prov, completion);
	}
}

static void (*orig_apc_legacy_comp)(id, SEL, id, void (^)(id, NSError *));
static void
hook_apc_legacy_comp(id self, SEL _cmd, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_apc_legacy_comp != NULL) {
				orig_apc_legacy_comp(self, _cmd, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_apc_legacy_comp != NULL) {
		orig_apc_legacy_comp(self, _cmd, dsid, completion);
	}
}

static void (*orig_apc_sync_comp)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_apc_sync_comp(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_sync_comp != NULL) {
				orig_apc_sync_comp(self, _cmd, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_sync_comp != NULL) {
		orig_apc_sync_comp(self, _cmd, simData, completion);
	}
}

static void (*orig_apc_erase_comp)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_apc_erase_comp(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("apc_erase")) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_erase_comp != NULL) {
				orig_apc_erase_comp(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_erase_comp != NULL) {
		orig_apc_erase_comp(self, _cmd, completion);
	}
}

static void (*orig_apc_reset_id)(id, SEL, void (^)(NSError *));
static void
hook_apc_reset_id(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("apc_reset_id")) {
				cb(nil);
				return;
			}
			if (orig_apc_reset_id != NULL) {
				orig_apc_reset_id(self, _cmd, cb);
			} else {
				cb(nil);
			}
		});
		return;
	}
	if (orig_apc_reset_id != NULL) {
		orig_apc_reset_id(self, _cmd, completion);
	}
}

/* 23G90 AKAnisetteProvisioningController client-side block signature is void (^)(NSError *) */
static void (*orig_apc_set_time_adj)(id, SEL, id, void (^)(NSError *));
static void
hook_apc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_apc_set_time_adj != NULL) {
		orig_apc_set_time_adj(self, _cmd, serverTime, completion);
	}
}

static void (*orig_apc_refresh_baa)(id, SEL, void (^)(NSError *));
static void
hook_apc_refresh_baa(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_apc_refresh_baa != NULL) {
		orig_apc_refresh_baa(self, _cmd, completion);
	}
}

static void (*orig_apc_prov_comp)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_apc_prov_comp(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_apc_prov_comp != NULL) {
				orig_apc_prov_comp(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_apc_prov_comp != NULL) {
		orig_apc_prov_comp(self, _cmd, completion);
	}
}

static NSDictionary *
rw_fetch_store_amd_headers(void)
{
	if (t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil) {
		return nil;
	}
	/* Only hit /store on local redwood_anisetted loopback; fallback cleanly for remote servers */
	if (![baseStr hasPrefix:@"http://127.0.0.1:"] && ![baseStr hasPrefix:@"http://localhost:"]) {
		return rw_fetch_anisette_headers();
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:@"/store"]];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	bool is_loopback = rw_anisette_is_loopback_url(baseStr.UTF8String);
	long status = 0;
	NSData *respData = nil;
	for (int attempt = 0; ; attempt++) {
		status = 0;
		respData = rw_sync_http_request(rw_sapd_session(), req, 18, 65536u, &status, NULL);
		if (!rw_anisette_should_retry_connect(is_loopback, status, attempt)) {
			break;
		}
		usleep(150000);
	}
	t_in_anisette_fetch--;

	if (status == 0 || status == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
		return nil;
	}
	rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	if (status != 200 || respData == nil) {
		return nil;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *dict = (NSDictionary *)parsed;
	id otp = dict[@"X-Apple-AMD"];
	id mid = dict[@"X-Apple-AMD-M"];
	if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
	    ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0) {
		return nil;
	}
	/* Stock 23G90 AMSAnisette +_headersForRequest:account:type: (type == 2) emits ONLY X-Apple-AMD and X-Apple-AMD-M. */
	return @{
		@"X-Apple-AMD": otp,
		@"X-Apple-AMD-M": mid,
	};
}

/* AMSAnisette + AMSAnisetteProvisionTask hooks:
 * - Stock 23G90 +[AMSAnisette headersForRequest:account:type:bag:] (0x193402844) checks BOTH
 *   md-domains (type=1) and amd-domains (type=2), calls +_headersForRequest:account:type:, and merges both.
 *   Do NOT short-circuit headersForRequest:account:type:bag:; hook ONLY +_headersForRequest:account:type:
 *   so buyProduct receives both X-Apple-AMD* (type=2, dsid=-1) and per-DSID Store V1 X-Apple-MD* (type=1).
 * - Hook AMSAnisetteProvisionTask's two CoreADI leaves (_startProvisioningWithOutputSessionID:error: and
 *   _processFinishProvisioningResult:sessionID:error:) so stock AMS executes md-finish-provisioning /
 *   amd-finish-provisioning with genuine account tokens, cookies, guid, kbsync, and keybag import. */

static uint64_t
rw_account_extract_dsid(id account)
{
	if (account == nil) {
		return 0ULL;
	}
	SEL dsidSel = sel_registerName("ams_DSID");
	if (![account respondsToSelector:dsidSel]) {
		return 0ULL;
	}
	id d = ((id (*)(id, SEL))objc_msgSend)(account, dsidSel);
	if ([d isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)d unsignedLongLongValue];
	}
	if ([d isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)d UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

static NSData *
rw_anisette_loopback_req(NSString *method, NSString *pathSuffix, NSString *contentType,
    NSData *reqBody, long *statusOut)
{
	if (statusOut != NULL) {
		*statusOut = 0;
	}
	if (t_in_anisette_fetch > 0 || method == nil || pathSuffix == nil) {
		return nil;
	}
	if (rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb) && [method isEqualToString:@"GET"]) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return nil;
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:pathSuffix]];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = method;
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
	if (contentType != nil) {
		[req setValue:contentType forHTTPHeaderField:@"Content-Type"];
	}
	if (reqBody != nil) {
		req.HTTPBody = reqBody;
	}

	long respStatus = 0;
	NSData *respData = rw_sync_http_request(rw_sapd_session(), req, 18, 65536u, &respStatus, NULL);
	t_in_anisette_fetch--;

	if (respStatus == 0 || respStatus == 503) {
		rw_cb_fail(&g_ani_cb_mu, &g_ani_cb, 2000LL, 16000LL);
	} else {
		rw_cb_ok(&g_ani_cb_mu, &g_ani_cb);
	}
	if (statusOut != NULL) {
		*statusOut = respStatus;
	}
	return respData;
}

static uint32_t g_md_unprov_log_cnt = 0;

static NSDictionary *
rw_ams_anisette_headers_for_type(long type, id account)
{
	NSString *baseStr = rw_anisette_configured_url();
	rw_ams_ani_mode_t mode = rw_ams_anisette_decide(baseStr != nil, type);
	if (mode == RW_AMS_ANI_TYPE2_AMD) {
		return rw_fetch_store_amd_headers();
	}
	if (mode == RW_AMS_ANI_TYPE1_MD && baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		uint64_t dsid = rw_account_extract_dsid(account);
		if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) {
			return @{};
		}
		long st = 0;
		NSString *suffix = [NSString stringWithFormat:@"/md?dsid=%llu", (unsigned long long)dsid];
		NSData *resp = rw_anisette_loopback_req(@"GET", suffix, nil, nil, &st);
		id otp = nil, mid = nil;
		if (st == 200 && resp.length > 0) {
			id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
			if ([parsed isKindOfClass:[NSDictionary class]]) {
				otp = ((NSDictionary *)parsed)[@"X-Apple-MD"];
				mid = ((NSDictionary *)parsed)[@"X-Apple-MD-M"];
			}
		}
		bool hasOtp = [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
		bool hasMid = [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0;
		rw_ams_md_http_action_t act = rw_ams_md_http_decide(st, hasMid, hasOtp);
		if (act == RW_AMS_MD_RETURN_HEADERS) {
			/* Stock 23G90 +[AMSAnisette _headersForRequest:account:type:] (0x1938bb24c..0x1938bb2e0, type == 1)
			 * emits ONLY X-Apple-MD and X-Apple-MD-M (24B Store V4 OTP envelope for account.ams_DSID). */
			return @{
				@"X-Apple-MD": otp,
				@"X-Apple-MD-M": mid,
			};
		}
		if (act == RW_AMS_MD_RETURN_EMPTY) {
			if (__atomic_fetch_add(&g_md_unprov_log_cnt, 1, __ATOMIC_RELAXED) < 6) {
				rw_log("redwood_store[%s]: AMSAnisette type=1 dsid=%llu unprovisioned (404) -> empty dict (await SP)\n",
				    g_proc, (unsigned long long)dsid);
			}
			return @{};
		}
	}
	return nil;
}

static id (*orig_ams_anisette_ihdrs)(id, SEL, id, id, long);
static id
hook_ams_anisette_ihdrs(id self, SEL _cmd, id req, id account, long type)
{
	NSDictionary *hdrs = rw_ams_anisette_headers_for_type(type, account);
	if (hdrs != nil) {
		return hdrs;
	}
	return orig_ams_anisette_ihdrs != NULL ? orig_ams_anisette_ihdrs(self, _cmd, req, account, type) : nil;
}

static id (*orig_ams_ani_handle_action)(id, SEL, id, id, id, long, id);
static uint32_t g_ams_act_log_cnt = 0;
static id
hook_ams_ani_handle_action(id self, SEL _cmd, id actionName, id actionData, id account, long type, id bag)
{
	if (__atomic_fetch_add(&g_ams_act_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
		const char *an = [actionName isKindOfClass:[NSString class]] ? [(NSString *)actionName UTF8String] : "(nil)";
		unsigned long dlen = [actionData isKindOfClass:[NSData class]] ? (unsigned long)[(NSData *)actionData length] : 0UL;
		uint64_t dsid = rw_account_extract_dsid(account);
		rw_log("redwood_store[%s]: AMSAnisette _handleActionName=%s type=%ld data=%lu B dsid=%llu\n",
		    g_proc, an ? an : "(nil)", type, dlen, (unsigned long long)dsid);
	}
	return orig_ams_ani_handle_action != NULL
	    ? orig_ams_ani_handle_action(self, _cmd, actionName, actionData, account, type, bag) : nil;
}

static pthread_mutex_t g_reprov_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_last_reprov[4] = { 0, 0, 0, 0 };

static bool
rw_trigger_local_erase(long type, id account, bool *rate_limited_out)
{
	if (rate_limited_out != NULL) {
		*rate_limited_out = false;
	}
	if (t_in_anisette_fetch > 0 || (type != 1 && type != 2)) {
		return false;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return false;
	}
	uint64_t dsid = (type == 1) ? rw_account_extract_dsid(account) : 0ULL;
	if (type == 1 && (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL))) {
		return false;
	}
	int64_t now = (int64_t)time(NULL);
	pthread_mutex_lock(&g_reprov_mu);
	if (!rw_ams_rp_rate_allow(g_last_reprov[type], now, 15LL)) {
		pthread_mutex_unlock(&g_reprov_mu);
		if (rate_limited_out != NULL) {
			*rate_limited_out = true;
		}
		return false;
	}
	g_last_reprov[type] = now;
	pthread_mutex_unlock(&g_reprov_mu);

	NSString *suffix = (type == 2)
	    ? @"/store/erase"
	    : [NSString stringWithFormat:@"/md/erase?dsid=%llu", (unsigned long long)dsid];
	long st = 0;
	(void)rw_anisette_loopback_req(@"POST", suffix, nil, nil, &st);
	if (st == 200) {
		rw_log("redwood_store[%s]: AMSAnisette local erase OK (type=%ld dsid=%llu)\n",
		    g_proc, type, (unsigned long long)dsid);
		return true;
	}
	return false;
}

static id (*orig_ams_ani_erase)(id, SEL, long, id);
static id
hook_ams_ani_erase(id self, SEL _cmd, long type, id account)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String) && (type == 1 || type == 2)) {
		bool limited = false;
		if (rw_trigger_local_erase(type, account, &limited)) {
			Class actCls = objc_getClass("AMSURLAction");
			if (actCls != Nil) {
				id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
				if (retry != nil) {
					return retry;
				}
			}
		}
		if (limited) {
			rw_log("redwood_store[%s]: AMSAnisette RP rate-limited (type=%ld) -> stop retry loop\n", g_proc, type);
			return nil;
		}
	}
	return orig_ams_ani_erase != NULL ? orig_ams_ani_erase(self, _cmd, type, account) : nil;
}

static id (*orig_ams_ani_sync)(id, SEL, id, long, id, id);
static id
hook_ams_ani_sync(id self, SEL _cmd, id actionData, long type, id account, id bag)
{
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String) && (type == 1 || type == 2)) {
		bool limited = false;
		if (rw_trigger_local_erase(type, account, &limited)) {
			Class actCls = objc_getClass("AMSURLAction");
			if (actCls != Nil) {
				id retry = ((id (*)(id, SEL))objc_msgSend)((id)actCls, sel_registerName("retryAction"));
				if (retry != nil) {
					return retry;
				}
			}
		}
		if (limited) {
			rw_log("redwood_store[%s]: AMSAnisette SM rate-limited (type=%ld) -> stop retry loop\n", g_proc, type);
			return nil;
		}
	}
	return orig_ams_ani_sync != NULL ? orig_ams_ani_sync(self, _cmd, actionData, type, account, bag) : nil;
}

/*
 * AMSAnisetteProvisionTask CoreADI leaves (23G90 0x1938bc920 & 0x1938bc484):
 * Stock AMSAnisetteProvisionTask performs POST md-finish-provisioning / amd-finish-provisioning
 * with real account tokens, cookies, guid, kbsync and dsId; we bridge ONLY the two CoreADI leaves
 * to redwood_anisetted (/md/start + /md/finish for type=1, /store/start + /store/finish for type=2).
 */
static NSData *(*orig_ams_prov_start)(id, SEL, uint32_t *, NSError *__autoreleasing *);
static NSData *
hook_ams_prov_start(id self, SEL _cmd, uint32_t *outSessionID, NSError *__autoreleasing *error)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	long type = [self respondsToSelector:sel_registerName("type")]
	    ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
	id account = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	id dataObj = [self respondsToSelector:sel_registerName("data")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("data")) : nil;
	NSData *spim = [dataObj isKindOfClass:[NSData class]] ? (NSData *)dataObj : nil;
	uint64_t dsid = (type == 1L) ? rw_account_extract_dsid(account) : 0ULL;

	if (!rw_ams_prov_task_should_relay(loopback, type, dsid, spim != nil ? (size_t)spim.length : 0u)) {
		return orig_ams_prov_start != NULL ? orig_ams_prov_start(self, _cmd, outSessionID, error) : nil;
	}

	NSString *suffix = (type == 2L)
	    ? @"/store/start"
	    : [NSString stringWithFormat:@"/md/start?dsid=%llu", (unsigned long long)dsid];
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"POST", suffix, @"application/octet-stream", spim, &st);
	if (st == 200 && resp.length > 0) {
		id parsed = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
		if ([parsed isKindOfClass:[NSDictionary class]]) {
			id sidObj = ((NSDictionary *)parsed)[@"session_id"];
			id cpimB64 = ((NSDictionary *)parsed)[@"cpim"];
			uint32_t sid = [sidObj isKindOfClass:[NSNumber class]] ? [(NSNumber *)sidObj unsignedIntValue] : 0u;
			NSData *cpim = [cpimB64 isKindOfClass:[NSString class]]
			    ? [[NSData alloc] initWithBase64EncodedString:(NSString *)cpimB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
			if (sid > 0u && cpim.length > 0) {
				if (outSessionID != NULL) *outSessionID = sid;
				if (error != NULL) *error = nil;
				rw_log("redwood_store[%s]: AMSAnisetteProvisionTask start OK (type=%ld dsid=%llu sid=%u spim=%lu -> cpim=%lu B)\n",
				    g_proc, type, (unsigned long long)dsid, sid, (unsigned long)spim.length, (unsigned long)cpim.length);
				return cpim;
			}
		}
	}
	NSString *detail = resp.length > 0 ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
	rw_log("redwood_store[%s]: AMSAnisetteProvisionTask start FAIL (type=%ld dsid=%llu http=%ld %.120s)\n",
	    g_proc, type, (unsigned long long)dsid, st, detail.UTF8String ? detail.UTF8String : "");
	if (error != NULL) {
		*error = [NSError errorWithDomain:@"AMSErrorDomain"
		                             code:307
		                         userInfo:@{ NSLocalizedDescriptionKey: @"redwood_anisetted start provisioning failed" }];
	}
	return nil;
}

static BOOL (*orig_ams_prov_finish)(id, SEL, id, uint32_t, NSError *__autoreleasing *);
static BOOL
hook_ams_prov_finish(id self, SEL _cmd, id result, uint32_t sessionID, NSError *__autoreleasing *error)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	long type = [self respondsToSelector:sel_registerName("type")]
	    ? ((long (*)(id, SEL))objc_msgSend)(self, sel_registerName("type")) : 0L;
	id account = [self respondsToSelector:sel_registerName("account")]
	    ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("account")) : nil;
	uint64_t dsid = (type == 1L) ? rw_account_extract_dsid(account) : 0ULL;

	if (!rw_ams_prov_task_should_relay(loopback, type, dsid, sessionID > 0u ? 1u : 0u)) {
		return orig_ams_prov_finish != NULL ? orig_ams_prov_finish(self, _cmd, result, sessionID, error) : NO;
	}

	id obj = (result != nil && [result respondsToSelector:sel_registerName("object")])
	    ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("object")) : nil;
	NSDictionary *dict = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
	id si = dict[@"settingInfo"];
	id tk = dict[@"transportKey"];
	id kb = dict[@"keybag"];

	/* Exact match to 23G90 0x1938bc5f8..0x1938bc638: import optional keybag into AMSKeybag */
	NSData *kbData = nil;
	if ([kb isKindOfClass:[NSData class]] && [(NSData *)kb length] > 0) {
		kbData = (NSData *)kb;
	} else if ([kb isKindOfClass:[NSString class]] && [(NSString *)kb length] > 0) {
		kbData = [[NSData alloc] initWithBase64EncodedString:(NSString *)kb options:NSDataBase64DecodingIgnoreUnknownCharacters];
	}
	if (kbData.length > 0) {
		Class kbCls = objc_getClass("AMSKeybag");
		if (kbCls != Nil) {
			id kbInst = ((id (*)(id, SEL))objc_msgSend)((id)kbCls, sel_registerName("sharedInstance"));
			if (kbInst != nil && [kbInst respondsToSelector:sel_registerName("importKeybagWithData:error:")]) {
				NSError *kbErr = nil;
				BOOL kbOk = ((BOOL (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
				    kbInst, sel_registerName("importKeybagWithData:error:"), kbData, &kbErr);
				if (!kbOk) {
					rw_log("redwood_store[%s]: AMSAnisetteProvisionTask importKeybag failed\n", g_proc);
					if (error != NULL) *error = kbErr;
					return NO;
				}
			}
		}
	}

	NSString *siStr = [si isKindOfClass:[NSString class]] ? (NSString *)si
	    : ([si isKindOfClass:[NSData class]] ? [(NSData *)si base64EncodedStringWithOptions:0] : nil);
	NSString *tkStr = [tk isKindOfClass:[NSString class]] ? (NSString *)tk
	    : ([tk isKindOfClass:[NSData class]] ? [(NSData *)tk base64EncodedStringWithOptions:0] : nil);
	if (siStr.length == 0 || tkStr.length == 0) {
		rw_log("redwood_store[%s]: AMSAnisetteProvisionTask finish missing settingInfo/transportKey (type=%ld dsid=%llu)\n",
		    g_proc, type, (unsigned long long)dsid);
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:307
			                         userInfo:@{ NSLocalizedDescriptionKey: @"finish provisioning response missing settingInfo/transportKey" }];
		}
		return NO;
	}

	NSDictionary *payload = @{ @"settingInfo": siStr, @"transportKey": tkStr };
	NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
	NSString *suffix = (type == 2L)
	    ? [NSString stringWithFormat:@"/store/finish?session_id=%u", sessionID]
	    : [NSString stringWithFormat:@"/md/finish?dsid=%llu&session_id=%u", (unsigned long long)dsid, sessionID];
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"POST", suffix, @"application/json", jsonBody, &st);
	if (st == 200) {
		if (error != NULL) *error = nil;
		rw_log("redwood_store[%s]: AMSAnisetteProvisionTask finish OK (type=%ld dsid=%llu sid=%u)\n",
		    g_proc, type, (unsigned long long)dsid, sessionID);
		return YES;
	}
	NSString *detail = resp.length > 0 ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
	rw_log("redwood_store[%s]: AMSAnisetteProvisionTask finish FAIL (type=%ld dsid=%llu sid=%u http=%ld %.140s)\n",
	    g_proc, type, (unsigned long long)dsid, sessionID, st, detail.UTF8String ? detail.UTF8String : "");
	if (error != NULL) {
		*error = [NSError errorWithDomain:@"AMSErrorDomain"
		                             code:307
		                         userInfo:@{ NSLocalizedDescriptionKey: @"redwood_anisetted finish provisioning failed" }];
	}
	return NO;
}

