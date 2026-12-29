// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 4: Opt-in Anisette-v3 HTTP Relay (AKNativeAnisetteService /
 *         AKAnisetteProvisioningController / AMSAnisette)
 *
 * Default OFF (when /private/var/hakios_sapd/anisette_url.txt is absent or
 * "off", 100% passthrough to Apple's original implementation).
 * ============================================================================ */

static _Thread_local int t_in_anisette_fetch = 0;

static NSString *
rw_anisette_configured_url(void)
{
	char raw[320] = "";
	char clean[320] = "";
	int fd = rw_open_retry(RW_ANISETTE_URL_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd < 0) {
		return nil;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return nil;
	}
	ssize_t n;
	do {
		n = read(fd, raw, sizeof(raw) - 1u);
	} while (n < 0 && errno == EINTR);
	close(fd);
	if (n <= 0) {
		return nil;
	}
	raw[n] = '\0';
	if (!rw_anisette_sanitize_url(raw, clean, sizeof(clean))) {
		return nil;
	}
	return [NSString stringWithUTF8String:clean];
}

static NSDictionary *
rw_fetch_anisette_headers_ex(bool include_gsa_meta)
{
	if (t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *urlStr = rw_anisette_configured_url();
	if (urlStr == nil) {
		return nil;
	}
	NSURL *url = [NSURL URLWithString:urlStr];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	bool is_loopback = rw_anisette_is_loopback_url(urlStr.UTF8String);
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
	id otp = dict[@"X-Apple-I-MD"];
	id mid = dict[@"X-Apple-I-MD-M"];
	if (![otp isKindOfClass:[NSString class]] || [(NSString *)otp length] == 0 ||
	    ![mid isKindOfClass:[NSString class]] || [(NSString *)mid length] == 0) {
		return nil;
	}

	NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:12];
	static NSString *const kCopyKeys[] = {
		@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
		@"X-Apple-I-MD-LU", @"X-Apple-I-SRL-NO",
		@"X-Apple-I-Client-Time", @"X-Apple-I-TimeZone", @"X-Apple-Locale",
	};
	for (size_t i = 0; i < sizeof(kCopyKeys) / sizeof(kCopyKeys[0]); i++) {
		id v = dict[kCopyKeys[i]];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			out[kCopyKeys[i]] = v;
		} else if ([v isKindOfClass:[NSNumber class]]) {
			out[kCopyKeys[i]] = [(NSNumber *)v stringValue];
		}
	}
	/* Only propagate X-MMe-Client-Info when paired with X-Mme-Device-Id and free of edge-blocked "macOS;" */
	id ci = dict[@"X-MMe-Client-Info"];
	id devId = dict[@"X-Mme-Device-Id"];
	if ([ci isKindOfClass:[NSString class]] && [(NSString *)ci length] > 0 &&
	    [devId isKindOfClass:[NSString class]] && [(NSString *)devId length] > 0 &&
	    ![(NSString *)ci containsString:@"<macOS;"]) {
		out[@"X-MMe-Client-Info"] = ci;
		out[@"X-Mme-Device-Id"] = devId;
	}
	/* Opt-in internal GSA provisioning identity metadata (never returned to generic callers) */
	if (include_gsa_meta) {
		id gsaCi = dict[@"X-Redwood-GSA-Client-Info"];
		id gsaDevId = dict[@"X-Redwood-GSA-Device-Id"];
		if ([gsaCi isKindOfClass:[NSString class]] && [gsaDevId isKindOfClass:[NSString class]] &&
		    rw_gsa_prov_headers_valid([(NSString *)gsaCi UTF8String], [(NSString *)gsaDevId UTF8String])) {
			out[@"X-Redwood-GSA-Client-Info"] = gsaCi;
			out[@"X-Redwood-GSA-Device-Id"] = gsaDevId;
		}
	}
	if (out[@"X-Apple-I-MD-RINFO"] == nil) {
		out[@"X-Apple-I-MD-RINFO"] = [NSString stringWithFormat:@"%llu", (unsigned long long)RW_ANISETTE_DEFAULT_RINFO];
	}
	return out;
}

static NSDictionary *
rw_fetch_anisette_headers(void)
{
	return rw_fetch_anisette_headers_ex(false);
}

static id
rw_build_ak_anisette_data(NSDictionary *hdrs)
{
	if (hdrs == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKAnisetteData");
	if (cls == Nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	id data = allocObj != nil ? ((rw_objc_init_fn_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
	if (data == nil) {
		return nil;
	}
	NSString *mid = hdrs[@"X-Apple-I-MD-M"];
	NSString *otp = hdrs[@"X-Apple-I-MD"];
	NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
	uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);

	((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setMachineID:"), mid);
	((void (*)(id, SEL, id))objc_msgSend)(data, sel_registerName("setOneTimePassword:"), otp);
	((void (*)(id, SEL, uint64_t))objc_msgSend)(data, sel_registerName("setRoutingInfo:"), rinfo);
	return data;
}

static id
rw_build_ak_attestation_data(NSDictionary *hdrs)
{
	if (hdrs == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKAttestationData");
	if (cls == Nil) {
		return nil;
	}
	NSMutableDictionary *attDict = [NSMutableDictionary dictionaryWithCapacity:4];
	static NSString *const kAttKeys[] = {
		@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU"
	};
	for (size_t i = 0; i < sizeof(kAttKeys) / sizeof(kAttKeys[0]); i++) {
		id v = hdrs[kAttKeys[i]];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
			attDict[kAttKeys[i]] = v;
		}
	}
	if (attDict[@"X-Apple-I-MD"] == nil || attDict[@"X-Apple-I-MD-M"] == nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	return allocObj != nil
	    ? ((rw_objc_init1_fn_t)objc_msgSend)(allocObj, sel_registerName("initWithDictionary:"), attDict)
	    : nil;
}

static id
rw_build_ak_baa_attestation_data(NSDictionary *hdrs)
{
	id akd = rw_build_ak_anisette_data(hdrs);
	if (akd == nil) {
		return nil;
	}
	Class cls = objc_getClass("AKBAAAttestationData");
	if (cls == Nil) {
		return nil;
	}
	id allocObj = ((rw_objc_alloc_fn_t)objc_msgSend)((id)cls, sel_registerName("alloc"));
	id baa = allocObj != nil ? ((rw_objc_init_fn_t)objc_msgSend)(allocObj, sel_registerName("init")) : nil;
	if (baa == nil) {
		return nil;
	}
	SEL updSel = sel_registerName("updateFromAnisetteData:");
	if ([baa respondsToSelector:updSel]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, updSel, akd);
	} else {
		NSString *mid = hdrs[@"X-Apple-I-MD-M"];
		NSString *otp = hdrs[@"X-Apple-I-MD"];
		NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"];
		uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);
		((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setMachineID:"), mid);
		((void (*)(id, SEL, id))objc_msgSend)(baa, sel_registerName("setOneTimePassword:"), otp);
		((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, sel_registerName("setRoutingInfo:"), rinfo);
	}
	SEL exclSel = sel_registerName("setClientOrHostExcludesBAA:");
	if ([baa respondsToSelector:exclSel]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(baa, exclSel, YES);
	}
	return baa;
}

_Static_assert(RW_POSIX_MODE_IFMT == (uint32_t)S_IFMT &&
    RW_POSIX_MODE_IFREG == (uint32_t)S_IFREG &&
    RW_POSIX_MODE_IWGRP == (uint32_t)S_IWGRP &&
    RW_POSIX_MODE_IWOTH == (uint32_t)S_IWOTH,
    "POSIX stat mode bit constants mismatch");

/*
 * Stage 1 non-SEP iCloud auth BAA exclusion & AKBAAAttestationData population hooks.
 * Strictly scoped to akd / Preferences / appleaccountd / accountsd when Anisette relay is enabled.
 */
static _Thread_local int t_in_baa_hook = 0;
static uint32_t g_baa_log_cnt = 0;

static bool
rw_baa_has_mid_otp(id obj)
{
	if (obj == nil) {
		return false;
	}
	SEL midSel = sel_registerName("machineID");
	SEL otpSel = sel_registerName("oneTimePassword");
	if (![obj respondsToSelector:midSel] || ![obj respondsToSelector:otpSel]) {
		return false;
	}
	id mid = ((id (*)(id, SEL))objc_msgSend)(obj, midSel);
	id otp = ((id (*)(id, SEL))objc_msgSend)(obj, otpSel);
	return [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0 &&
	       [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0;
}

static void
rw_baa_fill_from_hdrs(id baa, NSDictionary *hdrs)
{
	if (baa == nil || hdrs == nil) {
		return;
	}
	id midObj = hdrs[@"X-Apple-I-MD-M"];
	id otpObj = hdrs[@"X-Apple-I-MD"];
	if (![midObj isKindOfClass:[NSString class]] || [(NSString *)midObj length] == 0 ||
	    ![otpObj isKindOfClass:[NSString class]] || [(NSString *)otpObj length] == 0) {
		return;
	}
	NSString *rinfoStr = [hdrs[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]]
	    ? (NSString *)hdrs[@"X-Apple-I-MD-RINFO"] : nil;
	uint64_t rinfo = rw_anisette_parse_rinfo(rinfoStr != nil ? rinfoStr.UTF8String : NULL);

	SEL setMid = sel_registerName("setMachineID:");
	SEL setOtp = sel_registerName("setOneTimePassword:");
	SEL setRi = sel_registerName("setRoutingInfo:");
	SEL setExcl = sel_registerName("setClientOrHostExcludesBAA:");
	if ([baa respondsToSelector:setMid]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, setMid, midObj);
	}
	if ([baa respondsToSelector:setOtp]) {
		((void (*)(id, SEL, id))objc_msgSend)(baa, setOtp, otpObj);
	}
	if ([baa respondsToSelector:setRi]) {
		((void (*)(id, SEL, uint64_t))objc_msgSend)(baa, setRi, rinfo);
	}
	if ([baa respondsToSelector:setExcl]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(baa, setExcl, YES);
	}
}

static BOOL (*orig_ak_device_strong_id)(id, SEL);
static BOOL
hook_ak_device_strong_id(id self, SEL _cmd)
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKDevice.isStrongDeviceIdentitySupported -> NO\n", g_proc);
		}
		return NO;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_ak_device_strong_id, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void (*orig_ak_should_exclude_baa)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_ak_should_exclude_baa(id self, SEL _cmd, id procName, id hostName, void (^completion)(BOOL, NSError *))
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (completion != nil) {
			void (^cb)(BOOL, NSError *) = [completion copy];
			dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
				cb(YES, nil);
			});
		}
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKStrongDeviceIdentitySigner _shouldExcludeBAA -> YES\n", g_proc);
		}
		return;
	}
	void (*orig_fn)(id, SEL, id, id, void (^)(BOOL, NSError *)) =
	    __atomic_load_n(&orig_ak_should_exclude_baa, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, procName, hostName, completion);
	}
}

static BOOL (*orig_nat_vm_baa_exempt)(id, SEL);
static BOOL
hook_nat_vm_baa_exempt(id self, SEL _cmd)
{
	if (rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil)) {
		if (g_store_verbose && __atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKNativeAnisetteService._isProcessExemptedFromVMBAA -> YES\n", g_proc);
		}
		return YES;
	}
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_nat_vm_baa_exempt, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : NO;
}

static void (*orig_baa_update_from_anisette)(id, SEL, id);
static void
hook_baa_update_from_anisette(id self, SEL _cmd, id anisetteData)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_baa_update_from_anisette, __ATOMIC_ACQUIRE);
	if (t_in_baa_hook > 0 || !rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc),
	        rw_anisette_configured_url() != nil)) {
		if (orig_fn != NULL) {
			orig_fn(self, _cmd, anisetteData);
		}
		return;
	}
	t_in_baa_hook++;
	NSDictionary *hdrs = nil;
	id useData = anisetteData;
	if (!rw_baa_has_mid_otp(useData)) {
		hdrs = rw_fetch_anisette_headers();
		id made = rw_build_ak_anisette_data(hdrs);
		if (made != nil) {
			useData = made;
		}
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, useData);
	}
	if (!rw_baa_has_mid_otp(self)) {
		if (hdrs == nil) {
			hdrs = rw_fetch_anisette_headers();
		}
		rw_baa_fill_from_hdrs(self, hdrs);
	}
	t_in_baa_hook--;
}

static void (*orig_baa_encode_with_coder)(id, SEL, id);
static void
hook_baa_encode_with_coder(id self, SEL _cmd, id coder)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_baa_encode_with_coder, __ATOMIC_ACQUIRE);
	if (t_in_baa_hook == 0 && rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc),
	        rw_anisette_configured_url() != nil)) {
		t_in_baa_hook++;
		if (!rw_baa_has_mid_otp(self)) {
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			if (hdrs != nil) {
				rw_baa_fill_from_hdrs(self, hdrs);
				if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
					rw_log("redwood_store[%s]: AKBAAAttestationData encodeWithCoder filled from Anisette snapshot\n",
					    g_proc);
				}
			}
		}
		t_in_baa_hook--;
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, coder);
	}
}

static NSDictionary *(*orig_baa_all_headers)(id, SEL);
static NSDictionary *
hook_baa_all_headers(id self, SEL _cmd)
{
	NSDictionary *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_baa_all_headers, __ATOMIC_ACQUIRE);
	bool active = (t_in_baa_hook == 0) &&
	    rw_baa_should_exclude(rw_proc_wants_baa_hooks(g_proc), rw_anisette_configured_url() != nil);
	if (!active) {
		return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	}
	t_in_baa_hook++;
	NSDictionary *hdrs = nil;
	if (!rw_baa_has_mid_otp(self)) {
		hdrs = rw_fetch_anisette_headers();
		rw_baa_fill_from_hdrs(self, hdrs);
	}
	NSDictionary *origDict = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	bool origIsDict = [origDict isKindOfClass:[NSDictionary class]];
	bool origHasMd = origIsDict &&
	    [origDict[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] &&
	    [(NSString *)origDict[@"X-Apple-I-MD"] length] > 0;
	bool origHasMdm = origIsDict &&
	    [origDict[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] &&
	    [(NSString *)origDict[@"X-Apple-I-MD-M"] length] > 0;
	bool origHasRinfo = origIsDict &&
	    (([origDict[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]] &&
	      [(NSString *)origDict[@"X-Apple-I-MD-RINFO"] length] > 0) ||
	     [origDict[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSNumber class]]);

	if ((!origIsDict || !origHasMd || !origHasMdm || !origHasRinfo) && hdrs == nil) {
		hdrs = rw_fetch_anisette_headers();
	}
	rw_baa_hdrs_action_t act = rw_baa_all_headers_decide(
	    true, origIsDict, origHasMd, origHasMdm, origHasRinfo, hdrs != nil);
	NSDictionary *result = origDict;
	if (act == RW_BAA_HDRS_USE_SNAPSHOT) {
		if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKBAAAttestationData allHeaders orig=nil -> snapshot fallback\n", g_proc);
		}
		NSMutableDictionary *pub = [NSMutableDictionary dictionaryWithCapacity:hdrs.count];
		for (NSString *k in hdrs) {
			if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
				continue;
			}
			id v = hdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				pub[k] = v;
			}
		}
		result = [pub copy];
	} else if (act == RW_BAA_HDRS_MERGE_SNAPSHOT) {
		NSMutableDictionary *merged = [NSMutableDictionary dictionaryWithDictionary:origDict];
		for (NSString *k in hdrs) {
			if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
				continue;
			}
			id v = hdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				merged[k] = v;
			}
		}
		if (__atomic_fetch_add(&g_baa_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AKBAAAttestationData allHeaders merged missing Anisette keys\n", g_proc);
		}
		result = [merged copy];
	}
	t_in_baa_hook--;
	return result;
}

static NSData *rw_anisette_loopback_req(NSString *method, NSString *pathSuffix,
    NSString *contentType, NSData *reqBody, long *statusOut);

static int64_t g_gsa_id_cache_ts_ms = 0LL;
static int64_t g_ani_reprov_last_ms = 0LL;
static uint32_t g_ani_reprov_log_cnt = 0;

static bool
rw_trigger_anisette_reprovision(const char *reason)
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t last_ms = __atomic_load_n(&g_ani_reprov_last_ms, __ATOMIC_ACQUIRE);
	if (!rw_anisette_reprov_cooldown_allow(now_ms, last_ms, 15000LL)) {
		return rw_fetch_anisette_headers() != nil;
	}
	if (!__atomic_compare_exchange_n(&g_ani_reprov_last_ms, &last_ms, now_ms,
	        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
		return rw_fetch_anisette_headers() != nil;
	}
	long st = 0;
	NSData *resp = rw_anisette_loopback_req(@"GET", @"/reprovision", nil, nil, &st);
	bool ok = (st == 200 && resp != nil && resp.length > 0);
	__atomic_store_n(&g_gsa_id_cache_ts_ms, 0LL, __ATOMIC_RELEASE);
	if (__atomic_fetch_add(&g_ani_reprov_log_cnt, 1, __ATOMIC_RELAXED) < 12) {
		rw_log("redwood_store[%s]: Anisette /reprovision (%s) -> status=%ld ok=%d\n",
		    g_proc, reason != NULL ? reason : "sync", st, ok ? 1 : 0);
	}
	return ok || (rw_fetch_anisette_headers() != nil);
}

/* AKNativeAnisetteService hooks (inside akd) */
static void (*orig_nat_fetch)(id, SEL, BOOL, void (^)(id, NSError *));
static void
hook_nat_fetch(id self, SEL _cmd, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				id riObj = hdrs[@"X-Apple-I-MD-RINFO"];
				const char *ris = ([riObj isKindOfClass:[NSString class]] && [(NSString *)riObj UTF8String] != NULL)
				    ? [(NSString *)riObj UTF8String] : "none";
				rw_log("redwood_store[%s]: AKNativeAnisetteService relay OK (rinfo=%s)\n",
				    g_proc, ris);
				cb(akd, nil);
				return;
			}
			if (orig_nat_fetch != NULL) {
				orig_nat_fetch(self, _cmd, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_fetch != NULL) {
		orig_nat_fetch(self, _cmd, prov, completion);
	}
}

/* AKAnisetteProvisioningService XPC delegate hooks (inside akd) */
static void (*orig_svc_fetch)(id, SEL, id, BOOL, void (^)(id, NSError *));
static void
hook_svc_fetch(id self, SEL _cmd, id ctx, BOOL prov, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				id riObj = hdrs[@"X-Apple-I-MD-RINFO"];
				const char *ris = ([riObj isKindOfClass:[NSString class]] && [(NSString *)riObj UTF8String] != NULL)
				    ? [(NSString *)riObj UTF8String] : "none";
				rw_log("redwood_store[%s]: AKAnisetteProvisioningService XPC relay OK (rinfo=%s)\n",
				    g_proc, ris);
				cb(akd, nil);
				return;
			}
			if (orig_svc_fetch != NULL) {
				orig_svc_fetch(self, _cmd, ctx, prov, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_fetch != NULL) {
		orig_svc_fetch(self, _cmd, ctx, prov, completion);
	}
}

static void (*orig_svc_prov)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov(id self, SEL _cmd, id ctx, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_prov != NULL) {
				orig_svc_prov(self, _cmd, ctx, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_prov != NULL) {
		orig_svc_prov(self, _cmd, ctx, completion);
	}
}

static void (*orig_svc_sync)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync(id self, SEL _cmd, id ctx, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_sync != NULL) {
				orig_svc_sync(self, _cmd, ctx, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_sync != NULL) {
		orig_svc_sync(self, _cmd, ctx, simData, completion);
	}
}

static void (*orig_nat_prov)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_prov(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_prov != NULL) {
				orig_nat_prov(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_prov != NULL) {
		orig_nat_prov(self, _cmd, completion);
	}
}

static void (*orig_nat_sync)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_nat_sync(id self, SEL _cmd, id simData, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_sync != NULL) {
				orig_nat_sync(self, _cmd, simData, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_sync != NULL) {
		orig_nat_sync(self, _cmd, simData, completion);
	}
}

static void (*orig_nat_erase)(id, SEL, void (^)(BOOL, NSError *));
static void
hook_nat_erase(id self, SEL _cmd, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("nat_erase")) {
				cb(YES, nil);
				return;
			}
			if (orig_nat_erase != NULL) {
				orig_nat_erase(self, _cmd, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_nat_erase != NULL) {
		orig_nat_erase(self, _cmd, completion);
	}
}

static void (*orig_nat_legacy)(id, SEL, id, void (^)(id, NSError *));
static void
hook_nat_legacy(id self, SEL _cmd, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_nat_legacy != NULL) {
				orig_nat_legacy(self, _cmd, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_legacy != NULL) {
		orig_nat_legacy(self, _cmd, dsid, completion);
	}
}

static void (*orig_nat_att_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_nat_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				cb(baa, nil);
				return;
			}
			if (orig_nat_att_req != NULL) {
				orig_nat_att_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_nat_att_req != NULL) {
		orig_nat_att_req(self, _cmd, reqData, completion);
	}
}

/* iOS 26 AKAnisetteProvisioningDaemonProtocol XPC hooks on AKAnisetteProvisioningService */
static void (*orig_svc_fetch_dev)(id, SEL, BOOL, id, void (^)(id, NSError *));
static void
hook_svc_fetch_dev(id self, SEL _cmd, BOOL prov, id device, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			NSDictionary *hdrs = rw_fetch_anisette_headers();
			id akd = rw_build_ak_anisette_data(hdrs);
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_fetch_dev != NULL) {
				orig_svc_fetch_dev(self, _cmd, prov, device, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_fetch_dev != NULL) {
		orig_svc_fetch_dev(self, _cmd, prov, device, completion);
	}
}

static void (*orig_svc_prov_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_prov_dev(id self, SEL _cmd, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_prov_dev != NULL) {
				orig_svc_prov_dev(self, _cmd, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_prov_dev != NULL) {
		orig_svc_prov_dev(self, _cmd, device, completion);
	}
}

static void (*orig_svc_sync_dev)(id, SEL, id, id, void (^)(BOOL, NSError *));
static void
hook_svc_sync_dev(id self, SEL _cmd, id simData, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_fetch_anisette_headers() != nil) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_sync_dev != NULL) {
				orig_svc_sync_dev(self, _cmd, simData, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_sync_dev != NULL) {
		orig_svc_sync_dev(self, _cmd, simData, device, completion);
	}
}

static void (*orig_svc_erase_dev)(id, SEL, id, void (^)(BOOL, NSError *));
static void
hook_svc_erase_dev(id self, SEL _cmd, id device, void (^completion)(BOOL, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(BOOL, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("svc_erase_dev")) {
				cb(YES, nil);
				return;
			}
			if (orig_svc_erase_dev != NULL) {
				orig_svc_erase_dev(self, _cmd, device, cb);
			} else {
				cb(NO, nil);
			}
		});
		return;
	}
	if (orig_svc_erase_dev != NULL) {
		orig_svc_erase_dev(self, _cmd, device, completion);
	}
}

static void (*orig_svc_reset_id)(id, SEL, void (^)(NSError *));
static void
hook_svc_reset_id(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			if (rw_trigger_anisette_reprovision("svc_reset_id")) {
				cb(nil);
				return;
			}
			if (orig_svc_reset_id != NULL) {
				orig_svc_reset_id(self, _cmd, cb);
			} else {
				cb(nil);
			}
		});
		return;
	}
	if (orig_svc_reset_id != NULL) {
		orig_svc_reset_id(self, _cmd, completion);
	}
}

/* 23G90 AKAnisetteProvisioningDaemonProtocol: block signature is void (^)(uint64_t, NSError *) */
static void (*orig_svc_set_time_adj)(id, SEL, id, void (^)(uint64_t, NSError *));
static void
hook_svc_set_time_adj(id self, SEL _cmd, id serverTime, void (^completion)(uint64_t, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(uint64_t, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(1ULL, nil);
		});
		return;
	}
	if (orig_svc_set_time_adj != NULL) {
		orig_svc_set_time_adj(self, _cmd, serverTime, completion);
	}
}

static void (*orig_svc_refresh_baa)(id, SEL, void (^)(NSError *));
static void
hook_svc_refresh_baa(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil);
		});
		return;
	}
	if (orig_svc_refresh_baa != NULL) {
		orig_svc_refresh_baa(self, _cmd, completion);
	}
}

static void (*orig_svc_legacy_dev)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_legacy_dev(id self, SEL _cmd, id dsid, id device, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_legacy_dev != NULL) {
				orig_svc_legacy_dev(self, _cmd, dsid, device, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_legacy_dev != NULL) {
		orig_svc_legacy_dev(self, _cmd, dsid, device, completion);
	}
}

static void (*orig_svc_legacy_ctx)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_legacy_ctx(id self, SEL _cmd, id ctx, id dsid, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id akd = rw_build_ak_anisette_data(rw_fetch_anisette_headers());
			if (akd != nil) {
				cb(akd, nil);
				return;
			}
			if (orig_svc_legacy_ctx != NULL) {
				orig_svc_legacy_ctx(self, _cmd, ctx, dsid, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_legacy_ctx != NULL) {
		orig_svc_legacy_ctx(self, _cmd, ctx, dsid, completion);
	}
}

static void (*orig_svc_att_req)(id, SEL, id, void (^)(id, NSError *));
static void
hook_svc_att_req(id self, SEL _cmd, id reqData, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id baa = rw_build_ak_baa_attestation_data(rw_fetch_anisette_headers());
			if (baa != nil) {
				cb(baa, nil);
				return;
			}
			if (orig_svc_att_req != NULL) {
				orig_svc_att_req(self, _cmd, reqData, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_att_req != NULL) {
		orig_svc_att_req(self, _cmd, reqData, completion);
	}
}

static void (*orig_svc_att_dev)(id, SEL, id, id, void (^)(id, NSError *));
static void
hook_svc_att_dev(id self, SEL _cmd, id device, id req, void (^completion)(id, NSError *))
{
	if (completion != nil && rw_anisette_configured_url() != nil) {
		void (^cb)(id, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			id att = rw_build_ak_attestation_data(rw_fetch_anisette_headers());
			if (att != nil) {
				cb(att, nil);
				return;
			}
			if (orig_svc_att_dev != NULL) {
				orig_svc_att_dev(self, _cmd, device, req, cb);
			} else {
				cb(nil, nil);
			}
		});
		return;
	}
	if (orig_svc_att_dev != NULL) {
		orig_svc_att_dev(self, _cmd, device, req, completion);
	}
}

