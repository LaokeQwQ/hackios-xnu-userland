// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/*
 * Verified 23G90 ABI (0x1b950e41c / 0x1b950e67c):
 * -[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:completionHandler:]
 * completionHandler is void (^)(BOOL shouldRetry, NSDictionary *headers).
 */
static void (*orig_aa_ctx_appleid_hdrs)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *));
static void
hook_aa_ctx_appleid_hdrs(id self, SEL _cmd, id session, id task, id response,
    void (^completionHandler)(BOOL, NSDictionary *))
{
	void (*orig_fn)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *)) =
	    __atomic_load_n(&orig_aa_ctx_appleid_hdrs, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (completionHandler != nil) {
			completionHandler(NO, nil);
		}
		return;
	}
	NSString *taskUrlStr = nil;
	bool hasClientUdid = false;
	int reqHasAuth = 0;
	int reqHasMd = 0;
	unsigned long reqBodyLen = 0UL;
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && completionHandler != nil && task != nil) {
		id req = nil;
		if ([task respondsToSelector:@selector(currentRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(currentRequest));
		}
		if (req == nil && [task respondsToSelector:@selector(originalRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(originalRequest));
		}
		if ([req isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *ureq = (NSURLRequest *)req;
			taskUrlStr = ureq.URL.absoluteString;
			hasClientUdid = ([ureq valueForHTTPHeaderField:@"X-Client-UDID"] != nil);
			NSString *authHdr = [ureq valueForHTTPHeaderField:@"Authorization"];
			reqHasAuth = (authHdr != nil && authHdr.length > 0) ? 1 : 0;
			NSString *mdHdr = [ureq valueForHTTPHeaderField:@"X-Apple-MD"];
			reqHasMd = (mdHdr != nil && mdHdr.length > 0) ? 1 : 0;
			reqBodyLen = (unsigned long)ureq.HTTPBody.length;
		}
	}
	if (taskUrlStr == nil || !rw_url_is_icloud_host_for_proc(g_proc, taskUrlStr.UTF8String)) {
		orig_fn(self, _cmd, session, task, response, completionHandler);
		return;
	}
	void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
	NSString *urlCopy = [taskUrlStr copy];
	orig_fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
		if (shouldRetry) {
			NSString *gsaCi = nil;
			NSString *gsaDevId = nil;
			NSString *gsaLu = nil;
			if (rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu) &&
			    gsaCi.length > 0 && gsaDevId.length > 0) {
				NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]]
				    ? [hdrsIn mutableCopy]
				    : [NSMutableDictionary dictionaryWithCapacity:10];
				int hadDevId = (rw_dict_get_key_ci(m, @"X-Apple-Device-Id") != nil) ? 1 : 0;
				id srlObj = rw_dict_get_key_ci(m, @"X-Apple-I-SRL-NO");
				unsigned long srlLen = [srlObj isKindOfClass:[NSString class]]
				    ? (unsigned long)[(NSString *)srlObj length] : 0UL;
				int hasNas = (rw_dict_get_key_ci(m, @"X-MMe-Nas-Qualify") != nil) ? 1 : 0;
				int hasNasE = (rw_dict_get_key_ci(m, @"X-MMe-Nas-E") != nil) ? 1 : 0;
				int hasImd = (rw_dict_get_key_ci(m, @"X-Apple-I-MD") != nil &&
				    rw_dict_get_key_ci(m, @"X-Apple-I-MD-M") != nil) ? 1 : 0;
				int hasRinfo = (rw_dict_get_key_ci(m, @"X-Apple-I-MD-RINFO") != nil) ? 1 : 0;

				rw_dict_set_key_ci(m, @"X-MMe-Client-Info", gsaCi);
				rw_dict_set_key_ci(m, @"X-Mme-Device-Id", gsaDevId);
				rw_dict_set_key_ci(m, @"Device-UDID", gsaDevId);
				rw_dict_set_key_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
				if (hadDevId || rw_url_is_icloud_host_for_proc(g_proc, urlCopy.UTF8String)) {
					rw_dict_set_key_ci(m, @"X-Apple-Device-Id", gsaDevId);
				}
				if (hasClientUdid) {
					rw_dict_set_key_ci(m, @"X-Client-UDID", gsaDevId);
				}
				if (gsaLu.length > 0) {
					rw_dict_set_key_ci(m, @"X-Apple-I-MD-LU", gsaLu);
				}
				if (rw_url_is_aa_token_exchange(urlCopy.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("AAURLSessionCtx", urlCopy.UTF8String, NULL, 0, 1);
				}
				if (rw_url_is_aa_signin_login(urlCopy.UTF8String) ||
				    rw_url_is_aa_login_or_create(urlCopy.UTF8String)) {
					char wbuf[224];
					snprintf(wbuf, sizeof(wbuf),
					    "ep=%s auth=%d md=%d imd=%d rinfo=%d nas=%d nas_e=%d had_devid=%d srl_len=%lu body=%lu",
					    rw_aa_login_safe_endpoint(urlCopy.UTF8String),
					    reqHasAuth, reqHasMd, hasImd, hasRinfo,
					    hasNas, hasNasE, hadDevId, srlLen, reqBodyLen);
					rw_aa_raw_diag_append("AATokenExchWire", wbuf);
				}
				cb(shouldRetry, [m copy]);
				return;
			}
			rw_gsa_diag_append("AAURLSessionCtx", urlCopy.UTF8String, NULL, 0, 0);
		}
		cb(shouldRetry, hdrsIn);
	});
}

/*
 * Align AKAppleIDSession header dictionaries strictly for HTTPS *.icloud.com requests
 * in rw_proc_wants_icloud_identity_align() daemons (e.g. com.apple.sbd LakituRequest ->
 * p158-escrowproxy.icloud.com). Ensures X-MMe-Client-Info / Device-Id / X-Apple-I-MD*
 * match the redwood_anisetted identity bound to mmeAuthToken so escrowproxy stops
 * returning 401 unauthorized and triggering account renewal storms.
 */
static NSDictionary *
rw_align_appleid_headers_dict(NSDictionary *hdrsIn, NSString *urlCopy, const char *hookTag)
{
	if (!rw_proc_wants_icloud_identity_align(g_proc) || urlCopy == nil ||
	    !rw_url_is_icloud_host_for_proc(g_proc, urlCopy.UTF8String) || rw_anisette_configured_url() == nil) {
		return hdrsIn;
	}
	bool hasMd = ([hdrsIn isKindOfClass:[NSDictionary class]] &&
	    rw_dict_get_key_ci(hdrsIn, @"X-Apple-I-MD") != nil &&
	    rw_dict_get_key_ci(hdrsIn, @"X-Apple-I-MD-M") != nil);
	NSString *gsaCi = nil;
	NSString *gsaDevId = nil;
	NSString *gsaLu = nil;
	NSDictionary *freshAni = nil;
	if (!hasMd) {
		freshAni = rw_fetch_anisette_headers_ex(true);
		if ([freshAni isKindOfClass:[NSDictionary class]]) {
			id ciObj = freshAni[@"X-Redwood-GSA-Client-Info"];
			id didObj = freshAni[@"X-Redwood-GSA-Device-Id"];
			id luObj = freshAni[@"X-Apple-I-MD-LU"];
			if ([ciObj isKindOfClass:[NSString class]] && [(NSString *)ciObj length] > 0) {
				gsaCi = (NSString *)ciObj;
			}
			if ([didObj isKindOfClass:[NSString class]] && [(NSString *)didObj length] > 0) {
				gsaDevId = (NSString *)didObj;
			}
			if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) {
				gsaLu = (NSString *)luObj;
			}
		}
	}
	if (gsaCi == nil || gsaDevId == nil) {
		(void)rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu);
	}
	if (gsaCi.length == 0 || gsaDevId.length == 0) {
		return hdrsIn;
	}
	NSMutableDictionary *m = [hdrsIn isKindOfClass:[NSDictionary class]]
	    ? [hdrsIn mutableCopy]
	    : [NSMutableDictionary dictionaryWithCapacity:10];
	bool hasClientUdid = (rw_dict_get_key_ci(m, @"X-Client-UDID") != nil);
	rw_dict_set_key_ci(m, @"X-MMe-Client-Info", gsaCi);
	rw_dict_set_key_ci(m, @"X-Mme-Device-Id", gsaDevId);
	rw_dict_set_key_ci(m, @"Device-UDID", gsaDevId);
	rw_dict_set_key_ci(m, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
	rw_dict_set_key_ci(m, @"X-Apple-Device-Id", gsaDevId);
	if (hasClientUdid) {
		rw_dict_set_key_ci(m, @"X-Client-UDID", gsaDevId);
	}
	if (gsaLu.length > 0) {
		rw_dict_set_key_ci(m, @"X-Apple-I-MD-LU", gsaLu);
	}
	if (!hasMd && [freshAni isKindOfClass:[NSDictionary class]]) {
		static NSString *const kAniKeys[] = {
			@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO",
		};
		for (size_t i = 0; i < sizeof(kAniKeys) / sizeof(kAniKeys[0]); i++) {
			id v = freshAni[kAniKeys[i]];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dict_set_key_ci(m, kAniKeys[i], (NSString *)v);
			}
		}
	}
	if (__atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
		rw_gsa_diag_append(hookTag, urlCopy.UTF8String, NULL, 0, 1);
	}
	return [m copy];
}

static NSDictionary *(*orig_ak_sess_appleid_hdrs_sync)(id, SEL, id);
static NSDictionary *
hook_ak_sess_appleid_hdrs_sync(id self, SEL _cmd, id req)
{
	NSDictionary *(*orig_fn)(id, SEL, id) =
	    __atomic_load_n(&orig_ak_sess_appleid_hdrs_sync, __ATOMIC_ACQUIRE);
	NSDictionary *hdrs = orig_fn != NULL ? orig_fn(self, _cmd, req) : nil;
	if ([req isKindOfClass:[NSURLRequest class]]) {
		NSString *u = [(NSURLRequest *)req URL].absoluteString;
		if (u != nil && rw_proc_wants_icloud_identity_align(g_proc) &&
		    rw_url_is_icloud_host_for_proc(g_proc, u.UTF8String)) {
			return rw_align_appleid_headers_dict(hdrs, u, "AKSessSync");
		}
	}
	return hdrs;
}

static void (*orig_ak_sess_appleid_hdrs_async)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *));
static void
hook_ak_sess_appleid_hdrs_async(id self, SEL _cmd, id session, id task, id response,
    void (^completionHandler)(BOOL, NSDictionary *))
{
	void (*orig_fn)(id, SEL, id, id, id, void (^)(BOOL, NSDictionary *)) =
	    __atomic_load_n(&orig_ak_sess_appleid_hdrs_async, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		if (completionHandler != nil) {
			completionHandler(NO, nil);
		}
		return;
	}
	NSString *taskUrlStr = nil;
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && completionHandler != nil && task != nil) {
		id req = nil;
		if ([task respondsToSelector:@selector(currentRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(currentRequest));
		}
		if (req == nil && [task respondsToSelector:@selector(originalRequest)]) {
			req = ((id (*)(id, SEL))objc_msgSend)(task, @selector(originalRequest));
		}
		if ([req isKindOfClass:[NSURLRequest class]]) {
			taskUrlStr = [(NSURLRequest *)req URL].absoluteString;
		}
	}
	if (taskUrlStr == nil || !rw_url_is_icloud_host_for_proc(g_proc, taskUrlStr.UTF8String)) {
		orig_fn(self, _cmd, session, task, response, completionHandler);
		return;
	}
	void (^cb)(BOOL, NSDictionary *) = [completionHandler copy];
	NSString *urlCopy = [taskUrlStr copy];
	orig_fn(self, _cmd, session, task, response, ^(BOOL shouldRetry, NSDictionary *hdrsIn) {
		if (shouldRetry || [hdrsIn isKindOfClass:[NSDictionary class]]) {
			NSDictionary *aligned = rw_align_appleid_headers_dict(hdrsIn, urlCopy, "AKSessCtx");
			cb(shouldRetry, aligned);
			return;
		}
		cb(shouldRetry, hdrsIn);
	});
}

/*
 * Extract strictly zero-PII com.apple.mobileme sub-status & token lengths/FNV24 fingerprints
 * from AALoginDelegatesResponse / AALoginAccountResponse responseDictionary.
 */
static void
rw_aa_extract_mm_token_diag(NSDictionary *rd, long *mmStOut,
    unsigned long *mmLenOut, uint32_t *mmH6Out,
    unsigned long *ckLenOut, uint32_t *ckH6Out)
{
	*mmStOut = -9999L;
	*mmLenOut = 0UL;
	*mmH6Out = 0u;
	*ckLenOut = 0UL;
	*ckH6Out = 0u;
	if (![rd isKindOfClass:[NSDictionary class]]) {
		return;
	}
	id dels = rd[@"delegates"];
	id mmObj = [dels isKindOfClass:[NSDictionary class]]
	    ? ((NSDictionary *)dels)[@"com.apple.mobileme"] : nil;
	if (![mmObj isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *mm = (NSDictionary *)mmObj;
	id stObj = mm[@"status"];
	if ([stObj respondsToSelector:@selector(integerValue)]) {
		*mmStOut = (long)[stObj integerValue];
	}
	id sdObj = mm[@"service-data"];
	id tokObj = [sdObj isKindOfClass:[NSDictionary class]]
	    ? ((NSDictionary *)sdObj)[@"tokens"] : nil;
	if (![tokObj isKindOfClass:[NSDictionary class]]) {
		tokObj = mm[@"tokens"];
	}
	if (![tokObj isKindOfClass:[NSDictionary class]]) {
		return;
	}
	NSDictionary *toks = (NSDictionary *)tokObj;
	id mmeTok = toks[@"mmeAuthToken"];
	if ([mmeTok isKindOfClass:[NSString class]] && [(NSString *)mmeTok UTF8String] != NULL) {
		const char *s = [(NSString *)mmeTok UTF8String];
		size_t n = strlen(s);
		*mmLenOut = (unsigned long)n;
		*mmH6Out = rw_diag_fnv24(s, n);
	}
	id ckTok = toks[@"cloudKitToken"];
	if ([ckTok isKindOfClass:[NSString class]] && [(NSString *)ckTok UTF8String] != NULL) {
		const char *s = [(NSString *)ckTok UTF8String];
		size_t n = strlen(s);
		*ckLenOut = (unsigned long)n;
		*ckH6Out = rw_diag_fnv24(s, n);
	}
}

static void (*orig_aa_set_auth_token)(id, SEL, id);
static uint32_t g_aa_set_tok_cnt = 0u;
static void
hook_aa_set_auth_token(id self, SEL _cmd, id token)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_aa_set_auth_token, __ATOMIC_ACQUIRE);
	if (rw_proc_wants_aa_login_delegates_align(g_proc) &&
	    __atomic_fetch_add(&g_aa_set_tok_cnt, 1u, __ATOMIC_RELAXED) < 48u) {
		unsigned long tlen = 0UL;
		uint32_t th6 = 0u;
		if ([token isKindOfClass:[NSString class]] && [(NSString *)token UTF8String] != NULL) {
			const char *s = [(NSString *)token UTF8String];
			size_t n = strlen(s);
			tlen = (unsigned long)n;
			th6 = rw_diag_fnv24(s, n);
		}
		char buf[96];
		snprintf(buf, sizeof(buf), "len=%lu h6=%06x", tlen, th6);
		rw_aa_raw_diag_append("AASetAuthToken", buf);
	}
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, token);
	}
}

static id (*orig_aa_get_auth_token)(id, SEL);
static uint64_t g_aa_get_tok_last = UINT64_MAX;
static id
hook_aa_get_auth_token(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_get_auth_token, __ATOMIC_ACQUIRE);
	id ret = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (rw_proc_wants_aa_login_delegates_align(g_proc)) {
		unsigned long tlen = 0UL;
		uint32_t th6 = 0u;
		if ([ret isKindOfClass:[NSString class]] && [(NSString *)ret UTF8String] != NULL) {
			const char *s = [(NSString *)ret UTF8String];
			size_t n = strlen(s);
			tlen = (unsigned long)n;
			th6 = rw_diag_fnv24(s, n);
		}
		uint64_t sig = (((uint64_t)tlen) << 24) | (uint64_t)th6;
		if (__atomic_exchange_n(&g_aa_get_tok_last, sig, __ATOMIC_RELAXED) != sig) {
			char buf[96];
			snprintf(buf, sizeof(buf), "len=%lu h6=%06x", tlen, th6);
			rw_aa_raw_diag_append("AAGetAuthToken", buf);
		}
	}
	return ret;
}

static uint32_t g_aa_http401_cnt = 0u;
static uint32_t g_aa_http200_cnt = 0u;

/*
 * ARC-safe zero-PII observer for 23G90 -[AAResponse initWithHTTPResponse:data:mediaType:]
 * (0x1b951bdb8): records ONLY HTTP status, numeric plist status, safe plist key names,
 * irreversible 24-bit token fingerprints, and strictly sanitized error text.
 */
typedef id (*rw_aa_resp_init_media_fn_t)(__attribute__((ns_consumed)) id, SEL, id, id, id)
    __attribute__((ns_returns_retained));
static rw_aa_resp_init_media_fn_t orig_aa_resp_init_media = NULL;

__attribute__((ns_returns_retained))
static id
hook_aa_resp_init_media(__attribute__((ns_consumed)) id self, SEL _cmd,
    id httpResponse, id data, id mediaType)
{
	rw_aa_resp_init_media_fn_t orig_fn =
	    __atomic_load_n(&orig_aa_resp_init_media, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return nil;
	}
	id ret = orig_fn(self, _cmd, httpResponse, data, mediaType);
	if (ret != nil && rw_proc_wants_aa_login_delegates_align(g_proc) &&
	    [httpResponse isKindOfClass:[NSHTTPURLResponse class]]) {
		NSHTTPURLResponse *hr = (NSHTTPURLResponse *)httpResponse;
		NSString *u = hr.URL.absoluteString;
		SEL rdSel = sel_registerName("responseDictionary");
		id rdObj = [ret respondsToSelector:rdSel]
		    ? ((id (*)(id, SEL))objc_msgSend)(ret, rdSel) : nil;
		if (u != nil && rw_url_is_aa_login_delegates(u.UTF8String)) {
			long httpSt = (long)hr.statusCode;
			long plistSt = -9999L;
			int mmOk = -1;
			SEL stSel = sel_registerName("status");
			if ([ret respondsToSelector:stSel]) {
				id stObj = ((id (*)(id, SEL))objc_msgSend)(ret, stSel);
				if ([stObj respondsToSelector:@selector(integerValue)]) {
					plistSt = (long)[stObj integerValue];
				}
			}
			SEL rpSel = sel_registerName("responseParametersForServiceIdentifier:");
			if ([ret respondsToSelector:rpSel]) {
				id mmDict = ((id (*)(id, SEL, id))objc_msgSend)(ret, rpSel, @"com.apple.mobileme");
				if ([mmDict isKindOfClass:[NSDictionary class]]) {
					id mmSt = [(NSDictionary *)mmDict objectForKey:@"status"];
					if ([mmSt respondsToSelector:@selector(integerValue)]) {
						mmOk = ([(id)mmSt integerValue] == 0) ? 1 : 0;
					}
				}
			}
			rw_aa_delegates_diag_append(httpSt, plistSt, mmOk);
			long mmSt2 = -9999L;
			unsigned long mmLen = 0UL, ckLen = 0UL;
			uint32_t mmH6 = 0u, ckH6 = 0u;
			rw_aa_extract_mm_token_diag([rdObj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rdObj : nil,
			    &mmSt2, &mmLen, &mmH6, &ckLen, &ckH6);
			char tbuf[160];
			snprintf(tbuf, sizeof(tbuf), "ep=loginDelegates mm_st=%ld mm_len=%lu mm_h6=%06x ck_len=%lu ck_h6=%06x",
			    mmSt2, mmLen, mmH6, ckLen, ckH6);
			rw_aa_raw_diag_append("AATokenExchTokens", tbuf);
		} else if (u != nil && (rw_url_is_aa_signin_login(u.UTF8String) ||
		    rw_url_is_aa_login_or_create(u.UTF8String))) {
			long httpSt = (long)hr.statusCode;
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			char ctBuf[40] = "none";
			NSString *ctStr = [hr valueForHTTPHeaderField:@"Content-Type"];
			if ([ctStr isKindOfClass:[NSString class]] && ctStr.UTF8String != NULL) {
				const char *cs = ctStr.UTF8String;
				size_t cl = strcspn(cs, "; \t\r\n");
				rw_aa_sanitize_diag_text(cs, cl, ctBuf, sizeof(ctBuf));
			}
			char keysBuf[96] = "none";
			char msgBuf[112] = "none";
			if ([rdObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *rd = (NSDictionary *)rdObj;
				size_t kp = 0u;
				keysBuf[0] = '\0';
				for (id k in rd) {
					if (![k isKindOfClass:[NSString class]]) {
						continue;
					}
					const char *ks = [(NSString *)k UTF8String];
					if (ks == NULL) {
						continue;
					}
					char sk[32];
					rw_aa_sanitize_diag_text(ks, strlen(ks), sk, sizeof(sk));
					if (sk[0] == '\0') {
						continue;
					}
					int wn = snprintf(keysBuf + kp, sizeof(keysBuf) - kp, "%s%s",
					    kp > 0u ? "," : "", sk);
					if (wn <= 0 || kp + (size_t)wn >= sizeof(keysBuf) - 1u) {
						break;
					}
					kp += (size_t)wn;
				}
				if (keysBuf[0] == '\0') {
					strlcpy(keysBuf, "empty", sizeof(keysBuf));
				}
				static NSString *const kMsgKeys[] = {
					@"status-message", @"localizedError", @"errorMessage",
					@"message", @"error", @"title",
				};
				for (size_t mi = 0u; mi < sizeof(kMsgKeys) / sizeof(kMsgKeys[0]); mi++) {
					id mv = rd[kMsgKeys[mi]];
					if ([mv isKindOfClass:[NSString class]] && [(NSString *)mv UTF8String] != NULL) {
						const char *ms = [(NSString *)mv UTF8String];
						rw_aa_sanitize_diag_text(ms, strlen(ms), msgBuf, sizeof(msgBuf));
						if (msgBuf[0] != '\0') {
							break;
						}
					}
				}
			}
			if (strcmp(msgBuf, "none") == 0 && httpSt != 200L &&
			    [data isKindOfClass:[NSData class]] && dlen > 0UL) {
				NSData *nd = (NSData *)data;
				size_t scanLen = (size_t)(dlen > 512UL ? 512UL : dlen);
				rw_aa_sanitize_diag_text((const char *)nd.bytes, scanLen, msgBuf, sizeof(msgBuf));
				if (msgBuf[0] == '\0') {
					strlcpy(msgBuf, "binary", sizeof(msgBuf));
				}
			}
			long mmSt2 = -9999L;
			unsigned long mmLen = 0UL, ckLen = 0UL;
			uint32_t mmH6 = 0u, ckH6 = 0u;
			rw_aa_extract_mm_token_diag([rdObj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)rdObj : nil,
			    &mmSt2, &mmLen, &mmH6, &ckLen, &ckH6);
			char rbuf[352];
			snprintf(rbuf, sizeof(rbuf),
			    "ep=%s http=%ld bytes=%lu ct=%s keys=%s mm_st=%ld mm_len=%lu mm_h6=%06x ck_len=%lu ck_h6=%06x msg=%s",
			    rw_aa_login_safe_endpoint(u.UTF8String),
			    httpSt, dlen, ctBuf, keysBuf, mmSt2, mmLen, mmH6, ckLen, ckH6, msgBuf);
			rw_aa_raw_diag_append("AATokenExchResp", rbuf);
		} else if (u != nil && (long)hr.statusCode == 401L &&
		    strstr(u.UTF8String, "icloud.com") != NULL &&
		    __atomic_fetch_add(&g_aa_http401_cnt, 1u, __ATOMIC_RELAXED) < 24u) {
			char safePath[96] = "other";
			rw_gsa_format_safe_path(u.UTF8String, safePath, sizeof(safePath));
			char msgBuf[96] = "none";
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			if ([rdObj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *rd = (NSDictionary *)rdObj;
				id mv = rd[@"status-message"] ?: rd[@"localizedError"] ?: rd[@"errorMessage"] ?: rd[@"error"];
				if ([mv isKindOfClass:[NSString class]] && [(NSString *)mv UTF8String] != NULL) {
					rw_aa_sanitize_diag_text([(NSString *)mv UTF8String],
					    strlen([(NSString *)mv UTF8String]), msgBuf, sizeof(msgBuf));
				}
			}
			char ebuf[256];
			snprintf(ebuf, sizeof(ebuf), "path=%s bytes=%lu msg=%s", safePath, dlen, msgBuf);
			rw_aa_raw_diag_append("AAHttp401", ebuf);
		} else if (u != nil && (long)hr.statusCode == 200L &&
		    rw_url_is_icloud_host(u.UTF8String) &&
		    __atomic_fetch_add(&g_aa_http200_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
			char safePath[96] = "other";
			rw_gsa_format_safe_path(u.UTF8String, safePath, sizeof(safePath));
			unsigned long dlen = [data isKindOfClass:[NSData class]]
			    ? (unsigned long)[(NSData *)data length] : 0UL;
			char ebuf[192];
			snprintf(ebuf, sizeof(ebuf), "path=%s bytes=%lu", safePath, dlen);
			rw_aa_raw_diag_append("AAHttp200", ebuf);
		}
	}
	return ret;
}

static volatile int g_passd_all_done = 0;
static volatile int g_pref_all_done = 0;
static volatile int g_akd_all_done = 0;
static bool g_wants_vfx = false;

static void
rw_aa_followup_diag_log(const char *method_tag, id ident)
{
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char sid[96];
	sid[0] = '\0';
	if ([ident isKindOfClass:[NSString class]]) {
		const char *raw = [(NSString *)ident UTF8String];
		if (raw != NULL) {
			rw_aa_sanitize_diag_text(raw, strlen(raw), sid, sizeof(sid));
		}
	}
	char line[224];
	int n = snprintf(line, sizeof(line), "[%s] %s id=%s\n",
	    g_proc, method_tag != NULL ? method_tag : "AAFollowUpPost",
	    sid[0] != '\0' ? sid : "none");
	if (n > 0) {
		size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
		rw_gsa_diag_write_line(line, wlen);
	}
}

static void (*orig_aa_fu_post_comp)(id, SEL, id, id, id);
static void
hook_aa_fu_post_comp(id self, SEL _cmd, id ident, id userInfo, id completion)
{
	rw_aa_followup_diag_log("AAFollowUpPost", ident);
	void (*orig_fn)(id, SEL, id, id, id) =
	    __atomic_load_n(&orig_aa_fu_post_comp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ident, userInfo, completion);
	}
}

static BOOL (*orig_aa_fu_post_err)(id, SEL, id, id, NSError **);
static BOOL
hook_aa_fu_post_err(id self, SEL _cmd, id ident, id userInfo, NSError **error)
{
	rw_aa_followup_diag_log("AAFollowUpPostSync", ident);
	BOOL (*orig_fn)(id, SEL, id, id, NSError **) =
	    __atomic_load_n(&orig_aa_fu_post_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, ident, userInfo, error) : NO;
}

static void (*orig_aa_fu_post_acct_comp)(id, SEL, id, id, id, id);
static void
hook_aa_fu_post_acct_comp(id self, SEL _cmd, id ident, id account, id userInfo, id completion)
{
	rw_aa_followup_diag_log("AAFollowUpPostAcct", ident);
	void (*orig_fn)(id, SEL, id, id, id, id) =
	    __atomic_load_n(&orig_aa_fu_post_acct_comp, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, ident, account, userInfo, completion);
	}
}

static void (*orig_acd_renew_creds)(id, SEL, id, id, id);
static void
hook_acd_renew_creds(id self, SEL _cmd, id account, id options, id completion)
{
	if (g_is_accountsd &&
	    __atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) < RW_AKD_GSA_DIAG_MAX_LINES) {
		char stype[64];
		stype[0] = '\0';
		char sclient[64];
		sclient[0] = '\0';
		if (account != nil && [account respondsToSelector:@selector(accountType)]) {
			id at = ((id (*)(id, SEL))objc_msgSend)(account, @selector(accountType));
			if (at != nil && [at respondsToSelector:@selector(identifier)]) {
				id tid = ((id (*)(id, SEL))objc_msgSend)(at, @selector(identifier));
				if ([tid isKindOfClass:[NSString class]]) {
					const char *raw = [(NSString *)tid UTF8String];
					if (raw != NULL) {
						rw_aa_sanitize_diag_text(raw, strlen(raw), stype, sizeof(stype));
					}
				}
			}
		}
		if ([self respondsToSelector:@selector(client)]) {
			id cli = ((id (*)(id, SEL))objc_msgSend)(self, @selector(client));
			if (cli != nil && [cli respondsToSelector:@selector(bundleID)]) {
				id bid = ((id (*)(id, SEL))objc_msgSend)(cli, @selector(bundleID));
				if ([bid isKindOfClass:[NSString class]]) {
					const char *raw = [(NSString *)bid UTF8String];
					if (raw != NULL) {
						rw_aa_sanitize_diag_text(raw, strlen(raw), sclient, sizeof(sclient));
					}
				}
			}
		}
		int force = 0;
		if ([options isKindOfClass:[NSDictionary class]]) {
			id fv = [(NSDictionary *)options objectForKey:@"ACRenewCredentialsShouldForceKey"];
			if ([fv respondsToSelector:@selector(boolValue)]) {
				force = [(id)fv boolValue] ? 1 : 0;
			}
		}
		char line[256];
		int n = snprintf(line, sizeof(line), "[accountsd] ACRenewCreds client=%s type=%s force=%d\n",
		    sclient[0] != '\0' ? sclient : "unknown",
		    stype[0] != '\0' ? stype : "unknown", force);
		if (n > 0) {
			size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
			rw_gsa_diag_write_line(line, wlen);
		}
	}
	void (*orig_fn)(id, SEL, id, id, id) =
	    __atomic_load_n(&orig_acd_renew_creds, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, account, options, completion);
	}
}

static void
install_anisette_hooks(void)
{
	static bool done_nat = false;
	static bool done_svc = false;
	static bool done_apc = false;
	static bool done_ams_ani = false;
	static bool done_ams_kb = false;
	static bool done_req_ani = false;
	static bool done_aias = false;
	static bool done_akd_aps = false;
	static bool done_ak_aps_str = false;
	static bool done_baa_dev = false;
	static bool done_baa_signer = false;
	static bool done_baa_data = false;
	static bool done_aa_prov = false;
	static bool done_aa_abs = false;
	static bool done_aa_nac = false;
	static bool done_aa_login_diag = false;
	static bool done_aa_ld_req = false;
	static bool done_aa_la_req = false;
	static bool done_aa_ctx_hdr = false;
	static bool done_aa_resp_diag = false;
	static bool done_aa_set_tok = false;
	static bool done_aa_get_tok = false;
	static bool done_aa_base_req = false;
	static bool done_aa_add_devid = false;
	static bool done_ak_sess = false;
	static bool done_lakitu_req = false;
	static bool done_aa_so_ctrl = false;
	static bool done_aaui_so_del = false;
	static bool done_aaui_conv_del = false;
	static bool done_aaui_dls = false;
	static bool done_aa_ff = false;
	static bool done_aaui_ff = false;
	static bool done_aaui_so_ui = false;
	static bool done_ids_signin = false;
	static bool done_acd_can_rm = false;
	static bool done_acd_renew_diag = false;
	static bool done_aa_fu_diag = false;

	static bool done_akd_codegen = false;

	if (g_is_akd && !done_akd_codegen && objc_getClass("AKAppleIDCodeGenerator") != Nil) {
		done_akd_codegen = true;
		if (rw_hook_method("AKAppleIDCodeGenerator", "generateLoginCode:",
		        true, (IMP)hook_ak_generate_login_code, (IMP *)&orig_ak_generate_login_code)) {
			rw_record_boot_hooks(RW_GRP_AK_APS, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[akd]: +[AKAppleIDCodeGenerator generateLoginCode:] self-2FA hook armed\n");
			}
		}
	}
	if (g_is_akd && !done_akd_aps && objc_getClass("AKAppleIDPushHelperService") != Nil) {
		done_akd_aps = true;
		int pcnt = 0;
		if (rw_hook_method("AKAppleIDPushHelperService", "_publicAPSToken",
		        false, (IMP)hook_ak_public_aps_token, (IMP *)&orig_ak_public_aps_token)) {
			pcnt++;
		}
		if (rw_hook_method("AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:",
		        false, (IMP)hook_ak_should_process_push, (IMP *)&orig_ak_should_process_push)) {
			pcnt++;
		}
		if (pcnt > 0) {
			rw_record_boot_hooks(RW_GRP_AK_APS, pcnt);
			if (g_store_verbose) {
				rw_log("redwood_store[akd]: AKAppleIDPushHelperService hooks armed (%d)\n", pcnt);
			}
		}
	}
	if (rw_proc_wants_baa_hooks(g_proc)) {
		if (!g_is_icloud_kc_only && !g_is_cdpd && !done_ak_aps_str && objc_getClass("AKAppleIDPushHelperService") != Nil) {
			done_ak_aps_str = true;
			if (rw_hook_method("AKAppleIDPushHelperService", "publicAPSTokenString",
			        false, (IMP)hook_ak_public_aps_token_string, (IMP *)&orig_ak_public_aps_token_string)) {
				rw_record_boot_hooks(RW_GRP_AK_APS, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AKAppleIDPushHelperService publicAPSTokenString token-file hook armed\n",
					    g_proc);
				}
			}
		}
		if (!done_baa_dev && objc_getClass("AKDevice") != Nil) {
			done_baa_dev = true;
			if (rw_hook_method("AKDevice", "isStrongDeviceIdentitySupported",
			        false, (IMP)hook_ak_device_strong_id, (IMP *)&orig_ak_device_strong_id)) {
				rw_record_boot_hooks(RW_GRP_AK_NAT, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AKDevice isStrongDeviceIdentitySupported->NO armed\n", g_proc);
				}
			}
		}
		if (!done_baa_signer && objc_getClass("AKStrongDeviceIdentitySigner") != Nil) {
			done_baa_signer = true;
			if (rw_hook_method("AKStrongDeviceIdentitySigner",
			        "_shouldExcludeBAAForProcessName:requestHostName:completion:",
			        false, (IMP)hook_ak_should_exclude_baa, (IMP *)&orig_ak_should_exclude_baa)) {
				rw_record_boot_hooks(RW_GRP_AK_NAT, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AKStrongDeviceIdentitySigner _shouldExcludeBAA->YES armed\n", g_proc);
				}
			}
		}
		if (!done_baa_data && objc_getClass("AKBAAAttestationData") != Nil) {
			done_baa_data = true;
			int bcnt = 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "updateFromAnisetteData:",
			    false, (IMP)hook_baa_update_from_anisette, (IMP *)&orig_baa_update_from_anisette) ? 1 : 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "encodeWithCoder:",
			    false, (IMP)hook_baa_encode_with_coder, (IMP *)&orig_baa_encode_with_coder) ? 1 : 0;
			bcnt += rw_hook_method("AKBAAAttestationData", "allHeaders",
			    false, (IMP)hook_baa_all_headers, (IMP *)&orig_baa_all_headers) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AK_NAT, bcnt);
			if (g_store_verbose && bcnt > 0) {
				rw_log("redwood_store[%s]: AKBAAAttestationData Anisette fill/fallback hooks armed (%d)\n",
				    g_proc, bcnt);
			}
		}
	}
	if (rw_proc_wants_aa_hooks(g_proc)) {
		if (!done_aa_prov && objc_getClass("AADeviceProvisioningSession") != Nil) {
			done_aa_prov = true;
			if (rw_hook_method("AADeviceProvisioningSession", "deviceProvisioningInfo",
			        false, (IMP)hook_aa_dev_prov_info, (IMP *)&orig_aa_dev_prov_info)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AADeviceProvisioningSession opt-in relay armed\n", g_proc);
				}
			}
		}
		if (!done_aa_abs && objc_getClass("AAURLSessionContext") != Nil) {
			done_aa_abs = true;
			if (rw_hook_method("AAURLSessionContext", "_additionalAbsintheHeadersForData:withFlowID:completion:",
			        false, (IMP)hook_aa_absinthe_hdrs, (IMP *)&orig_aa_absinthe_hdrs)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AAURLSessionContext opt-in Absinthe skip armed\n", g_proc);
				}
			}
		}
		if (!done_aa_fu_diag && objc_getClass("AAFollowUpController") != Nil) {
			done_aa_fu_diag = true;
			int fcnt = 0;
			fcnt += rw_hook_method("AAFollowUpController", "postFollowUpWithIdentifier:userInfo:completion:",
			    false, (IMP)hook_aa_fu_post_comp, (IMP *)&orig_aa_fu_post_comp) ? 1 : 0;
			fcnt += rw_hook_method("AAFollowUpController", "postFollowUpWithIdentifier:userInfo:error:",
			    false, (IMP)hook_aa_fu_post_err, (IMP *)&orig_aa_fu_post_err) ? 1 : 0;
			fcnt += rw_hook_method("AAFollowUpController", "postFollowUpWithIdentifier:forAccount:userInfo:completion:",
			    false, (IMP)hook_aa_fu_post_acct_comp, (IMP *)&orig_aa_fu_post_acct_comp) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AA, fcnt);
		}
	}
	if (rw_proc_wants_nac_signer_hooks(g_proc)) {
		if (!done_aa_nac && objc_getClass("AAAbsintheSigner") != Nil) {
			done_aa_nac = true;
			if (rw_hook_method("AAAbsintheSigner", "signatureForData:completion:",
			        false, (IMP)hook_aa_absinthe_signer_sig, (IMP *)&orig_aa_absinthe_signer_sig)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
				if (g_store_verbose) {
					rw_log("redwood_store[%s]: AAAbsintheSigner diag+optional loopback bridge armed\n", g_proc);
				}
			}
		}
		if (!done_aa_login_diag && objc_getClass("AALoginAccountResponse") != Nil) {
			done_aa_login_diag = true;
			if (rw_hook_method("AALoginAccountResponse", "_parseResponse:responseBody:",
			        false, (IMP)hook_aa_login_acct_parse, (IMP *)&orig_aa_login_acct_parse)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}
	if (rw_proc_wants_signout_hooks(g_proc)) {
		if (!done_aa_so_ctrl && objc_getClass("AASignOutFlowController") != Nil) {
			done_aa_so_ctrl = true;
			if (rw_hook_method("AASignOutFlowController", "signOutAppleAccount:completion:",
			        false, (IMP)hook_aa_so_start, (IMP *)&orig_aa_so_start)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aaui_so_del && objc_getClass("AAUISignOutFlowControllerDelegate") != Nil) {
			done_aaui_so_del = true;
			if (rw_hook_method("AAUISignOutFlowControllerDelegate", "_completedRestoreFromiCloud:",
			        false, (IMP)hook_aaui_completed_restore, (IMP *)&orig_aaui_completed_restore)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aaui_conv_del && objc_getClass("AAUIAccountConversionSignOutFlowControllerDelegate") != Nil) {
			done_aaui_conv_del = true;
			if (rw_hook_method("AAUIAccountConversionSignOutFlowControllerDelegate", "_completedRestoreFromiCloud:",
			        false, (IMP)hook_aaui_conv_completed_restore, (IMP *)&orig_aaui_conv_completed_restore)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aaui_dls && objc_getClass("AAUIDeviceLocatorService") != Nil) {
			done_aaui_dls = true;
			int dcnt = 0;
			dcnt += rw_hook_method("AAUIDeviceLocatorService", "isStateKnown",
			    false, (IMP)hook_aaui_dls_state_known, (IMP *)&orig_aaui_dls_state_known) ? 1 : 0;
			dcnt += rw_hook_method("AAUIDeviceLocatorService", "isEnabled",
			    false, (IMP)hook_aaui_dls_enabled, (IMP *)&orig_aaui_dls_enabled) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AA, dcnt);
		}
		if (!done_aa_ff && objc_getClass("AAFeatureFlags") != Nil) {
			done_aa_ff = true;
			if (rw_hook_method("AAFeatureFlags", "isBetterSignOutEnabled",
			        true, (IMP)hook_aa_better_signout, (IMP *)&orig_aa_better_signout)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aaui_ff && objc_getClass("AAUIFeatureFlags") != Nil) {
			done_aaui_ff = true;
			if (rw_hook_method("AAUIFeatureFlags", "isSignOutRedesignEnabled",
			        true, (IMP)hook_aaui_signout_redesign, (IMP *)&orig_aaui_signout_redesign)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aaui_so_ui && objc_getClass("AAUISignOutController") != Nil) {
			done_aaui_so_ui = true;
			if (rw_hook_method("AAUISignOutController", "_dataclassOptions",
			        false, (IMP)hook_aaui_so_dataclass_opts, (IMP *)&orig_aaui_so_dataclass_opts)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (g_is_preferences && !done_ids_signin && objc_getClass("IDSSignInController") != Nil) {
			done_ids_signin = true;
			int icnt = 0;
			icnt += rw_hook_method("IDSSignInController", "signInTimeout",
			    false, (IMP)hook_ids_signin_timeout, (IMP *)&orig_ids_signin_timeout) ? 1 : 0;
			icnt += rw_hook_method("IDSSignInController",
			    "signInUsername:withProvidedCredential:onService:waitUntilRegistered:completion:",
			    false, (IMP)hook_ids_signin_cred, (IMP *)&orig_ids_signin_cred) ? 1 : 0;
			icnt += rw_hook_method("IDSSignInController",
			    "signInUsername:onService:waitUntilRegistered:withCompletion:",
			    false, (IMP)hook_ids_signin_user, (IMP *)&orig_ids_signin_user) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AA, icnt);
		}
	}
	if (g_is_accountsd && !done_acd_can_rm && objc_getClass("ACDAccountNotifier") != Nil) {
		done_acd_can_rm = true;
		if (rw_hook_method("ACDAccountNotifier", "canRemoveAccount:inStore:error:",
		        false, (IMP)hook_acd_can_remove, (IMP *)&orig_acd_can_remove)) {
			rw_record_boot_hooks(RW_GRP_AA, 1);
		}
	}
	if (g_is_accountsd && !done_acd_renew_diag && objc_getClass("ACDAccountStore") != Nil) {
		done_acd_renew_diag = true;
		if (rw_hook_method("ACDAccountStore", "renewCredentialsForAccount:options:completion:",
		        false, (IMP)hook_acd_renew_creds, (IMP *)&orig_acd_renew_creds)) {
			rw_record_boot_hooks(RW_GRP_AA, 1);
		}
	}
	if (rw_proc_wants_icloud_identity_align(g_proc) && !g_is_cloudd) {
		if (!done_aa_base_req && objc_getClass("AARequest") != Nil) {
			done_aa_base_req = true;
			if (rw_hook_method("AARequest", "urlRequest",
			        false, (IMP)hook_aa_base_req_url_req, (IMP *)&orig_aa_base_req_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_add_devid && objc_getClass("NSMutableURLRequest") != Nil) {
			if (rw_hook_method("NSMutableURLRequest", "aa_addDeviceIDHeader",
			        false, (IMP)hook_aa_add_devid_hdr, (IMP *)&orig_aa_add_devid_hdr)) {
				done_aa_add_devid = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_ctx_hdr && objc_getClass("AAURLSessionContext") != Nil) {
			done_aa_ctx_hdr = true;
			if (rw_hook_method("AAURLSessionContext",
			        "URLSession:task:getAppleIDHeadersForResponse:completionHandler:",
			        false, (IMP)hook_aa_ctx_appleid_hdrs, (IMP *)&orig_aa_ctx_appleid_hdrs)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_ak_sess && objc_getClass("AKAppleIDSession") != Nil) {
			done_ak_sess = true;
			int scnt = 0;
			scnt += rw_hook_method("AKAppleIDSession", "appleIDHeadersForRequest:",
			    false, (IMP)hook_ak_sess_appleid_hdrs_sync, (IMP *)&orig_ak_sess_appleid_hdrs_sync) ? 1 : 0;
			scnt += rw_hook_method("AKAppleIDSession",
			    "URLSession:task:getAppleIDHeadersForResponse:completionHandler:",
			    false, (IMP)hook_ak_sess_appleid_hdrs_async, (IMP *)&orig_ak_sess_appleid_hdrs_async) ? 1 : 0;
			rw_record_boot_hooks(RW_GRP_AK_REQ, scnt);
		}
		if (g_is_sbd && !done_lakitu_req && objc_getClass("LakituRequest") != Nil) {
			done_lakitu_req = true;
			if (rw_hook_method("LakituRequest", "urlRequest",
			        false, (IMP)hook_lakitu_url_req, (IMP *)&orig_lakitu_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}
	if (rw_proc_wants_aa_login_delegates_align(g_proc)) {
		if (!done_aa_ld_req && objc_getClass("AALoginDelegatesRequest") != Nil) {
			done_aa_ld_req = true;
			if (rw_hook_method("AALoginDelegatesRequest", "urlRequest",
			        false, (IMP)hook_aa_login_delegates_url_req, (IMP *)&orig_aa_login_delegates_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_la_req && objc_getClass("AALoginAccountRequest") != Nil) {
			done_aa_la_req = true;
			if (rw_hook_method("AALoginAccountRequest", "urlRequest",
			        false, (IMP)hook_aa_login_acct_url_req, (IMP *)&orig_aa_login_acct_url_req)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_resp_diag && objc_getClass("AAResponse") != Nil) {
			done_aa_resp_diag = true;
			if (rw_hook_method("AAResponse", "initWithHTTPResponse:data:mediaType:",
			        false, (IMP)hook_aa_resp_init_media, (IMP *)&orig_aa_resp_init_media)) {
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_set_tok && objc_getClass("ACAccount") != Nil) {
			if (rw_hook_method("ACAccount", "aa_setAuthToken:",
			        false, (IMP)hook_aa_set_auth_token, (IMP *)&orig_aa_set_auth_token)) {
				done_aa_set_tok = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
		if (!done_aa_get_tok && objc_getClass("ACAccount") != Nil) {
			if (rw_hook_method("ACAccount", "aa_authToken",
			        false, (IMP)hook_aa_get_auth_token, (IMP *)&orig_aa_get_auth_token)) {
				done_aa_get_tok = true;
				rw_record_boot_hooks(RW_GRP_AA, 1);
			}
		}
	}

	if (!done_nat && objc_getClass("AKNativeAnisetteService") != Nil) {
		done_nat = true;
		int cnt = 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_nat_fetch, (IMP *)&orig_nat_fetch) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "provisionAnisetteWithCompletion:",
		    false, (IMP)hook_nat_prov, (IMP *)&orig_nat_prov) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "syncAnisetteWithSIMData:completion:",
		    false, (IMP)hook_nat_sync, (IMP *)&orig_nat_sync) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "eraseAnisetteWithCompletion:",
		    false, (IMP)hook_nat_erase, (IMP *)&orig_nat_erase) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "legacyAnisetteDataForDSID:withCompletion:",
		    false, (IMP)hook_nat_legacy, (IMP *)&orig_nat_legacy) ? 1 : 0;
		cnt += rw_hook_method("AKNativeAnisetteService", "fetchAttestationDataForRequestData:completion:",
		    false, (IMP)hook_nat_att_req, (IMP *)&orig_nat_att_req) ? 1 : 0;
		if (rw_proc_wants_baa_hooks(g_proc)) {
			cnt += rw_hook_method("AKNativeAnisetteService", "_isProcessExemptedFromVMBAA",
			    false, (IMP)hook_nat_vm_baa_exempt, (IMP *)&orig_nat_vm_baa_exempt) ? 1 : 0;
		}
		rw_record_boot_hooks(RW_GRP_AK_NAT, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: AKNativeAnisetteService opt-in relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_svc && objc_getClass("AKAnisetteProvisioningService") != Nil) {
		done_svc = true;
		int cnt = 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "fetchAnisetteDataForContext:provisionIfNecessary:withCompletion:",
		    false, (IMP)hook_svc_fetch, (IMP *)&orig_svc_fetch) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "provisionAnisetteForContext:withCompletion:",
		    false, (IMP)hook_svc_prov, (IMP *)&orig_svc_prov) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "syncAnisetteForContext:withSIMData:completion:",
		    false, (IMP)hook_svc_sync, (IMP *)&orig_svc_sync) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "fetchAnisetteDataAndProvisionIfNecessary:device:completion:",
		    false, (IMP)hook_svc_fetch_dev, (IMP *)&orig_svc_fetch_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "provisionAnisetteForDevice:completion:",
		    false, (IMP)hook_svc_prov_dev, (IMP *)&orig_svc_prov_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "syncAnisetteWithSIMData:device:completion:",
		    false, (IMP)hook_svc_sync_dev, (IMP *)&orig_svc_sync_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "eraseAnisetteForDevice:completion:",
		    false, (IMP)hook_svc_erase_dev, (IMP *)&orig_svc_erase_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "resetDeviceIdentityWithCompletion:",
		    false, (IMP)hook_svc_reset_id, (IMP *)&orig_svc_reset_id) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "setTimeAdjustmentWithServerTime:completion:",
		    false, (IMP)hook_svc_set_time_adj, (IMP *)&orig_svc_set_time_adj) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "refreshBAADeviceTokenWithCompletion:",
		    false, (IMP)hook_svc_refresh_baa, (IMP *)&orig_svc_refresh_baa) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "legacyAnisetteDataForDSID:device:completion:",
		    false, (IMP)hook_svc_legacy_dev, (IMP *)&orig_svc_legacy_dev) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "legacyAnisetteDataForContext:DSID:withCompletion:",
		    false, (IMP)hook_svc_legacy_ctx, (IMP *)&orig_svc_legacy_ctx) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "attestationDataForRequestData:completion:",
		    false, (IMP)hook_svc_att_req, (IMP *)&orig_svc_att_req) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningService", "attestationDataForDevice:withRequest:completion:",
		    false, (IMP)hook_svc_att_dev, (IMP *)&orig_svc_att_dev) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_AK_SVC, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: AKAnisetteProvisioningService XPC relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_apc && objc_getClass("AKAnisetteProvisioningController") != Nil) {
		done_apc = true;
		int cnt = 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataWithError:",
		    false, (IMP)hook_apc_data_err, (IMP *)&orig_apc_data_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataWithCompletion:",
		    false, (IMP)hook_apc_data_comp, (IMP *)&orig_apc_data_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:error:",
		    false, (IMP)hook_apc_req_err, (IMP *)&orig_apc_req_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "anisetteDataForURLRequest:completion:",
		    false, (IMP)hook_apc_req_comp, (IMP *)&orig_apc_req_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:error:",
		    false, (IMP)hook_apc_fetch_err, (IMP *)&orig_apc_fetch_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_apc_fetch_comp, (IMP *)&orig_apc_fetch_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:error:",
		    false, (IMP)hook_apc_ifetch_err, (IMP *)&orig_apc_ifetch_err) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
		    false, (IMP)hook_apc_ifetch_comp, (IMP *)&orig_apc_ifetch_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "legacyAnisetteDataForDSID:withCompletion:",
		    false, (IMP)hook_apc_legacy_comp, (IMP *)&orig_apc_legacy_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "syncWithSIMData:completion:",
		    false, (IMP)hook_apc_sync_comp, (IMP *)&orig_apc_sync_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "eraseWithCompletion:",
		    false, (IMP)hook_apc_erase_comp, (IMP *)&orig_apc_erase_comp) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "resetDeviceIdentityWithCompletion:",
		    false, (IMP)hook_apc_reset_id, (IMP *)&orig_apc_reset_id) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "setTimeAdjustmentWithServerTime:completion:",
		    false, (IMP)hook_apc_set_time_adj, (IMP *)&orig_apc_set_time_adj) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "refreshBAADeviceTokenWithCompletion:",
		    false, (IMP)hook_apc_refresh_baa, (IMP *)&orig_apc_refresh_baa) ? 1 : 0;
		cnt += rw_hook_method("AKAnisetteProvisioningController", "provisionWithCompletion:",
		    false, (IMP)hook_apc_prov_comp, (IMP *)&orig_apc_prov_comp) ? 1 : 0;
		rw_record_boot_hooks(RW_GRP_AK_APC, cnt);
		if (g_store_verbose) {
			rw_log("redwood_store[%s]: AKAnisetteProvisioningController opt-in relay armed (%d)\n", g_proc, cnt);
		}
	}
	if (!done_req_ani && objc_getClass("AKAnisetteData") != Nil) {
		int rcnt = 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addAnisetteHeaders",
		    false, (IMP)hook_ak_add_anisette_hdrs, (IMP *)&orig_ak_add_anisette_hdrs) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addAttestationDataHeaders",
		    false, (IMP)hook_ak_add_attest_hdrs, (IMP *)&orig_ak_add_attest_hdrs) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addClientInfoHeader",
		    false, (IMP)hook_ak_add_client_info_hdr, (IMP *)&orig_ak_add_client_info_hdr) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addDeviceUDIDHeader",
		    false, (IMP)hook_ak_add_device_udid_hdr, (IMP *)&orig_ak_add_device_udid_hdr) ? 1 : 0;
		rcnt += rw_hook_method("NSMutableURLRequest", "ak_addProvisioningUDIDHeader",
		    false, (IMP)hook_ak_add_prov_udid_hdr, (IMP *)&orig_ak_add_prov_udid_hdr) ? 1 : 0;
		if (rcnt > 0) {
			done_req_ani = true;
			rw_record_boot_hooks(RW_GRP_AK_REQ, rcnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: NSMutableURLRequest AuthKit GSA header hooks armed (%d)\n",
				    g_proc, rcnt);
			}
		}
	}
	if (g_is_akd && !done_aias && objc_getClass("AIASSession") != Nil) {
		if (rw_hook_method("AIASSession",
		        "requestWithURL:data:clientInfo:proxiedClientInfo:companionClientInfo:appleITeamId:appleIClientId:additionalHeaders:",
		        false, (IMP)hook_aias_request_with_url, (IMP *)&orig_aias_req_with_url)) {
			done_aias = true;
			rw_record_boot_hooks(RW_GRP_AK_REQ, 1);
			if (g_store_verbose) {
				rw_log("redwood_store[akd]: AIASSession GSA identity alignment hook armed\n");
			}
		}
	}
	if (!done_ams_ani && !g_is_preferences && !g_is_icloud_kc_only && !g_is_cdpd && objc_getClass("AMSAnisette") != Nil) {
		int cnt = 0;
		/* Do NOT short-circuit +headersForRequest:account:type:bag: so stock AMS merges both V1 MD & V1.5 AMD */
		cnt += rw_hook_method("AMSAnisette", "_headersForRequest:account:type:",
		    true, (IMP)hook_ams_anisette_ihdrs, (IMP *)&orig_ams_anisette_ihdrs) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_handleActionName:actionData:account:type:bag:",
		    true, (IMP)hook_ams_ani_handle_action, (IMP *)&orig_ams_ani_handle_action) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_eraseProvisioningForType:account:",
		    true, (IMP)hook_ams_ani_erase, (IMP *)&orig_ams_ani_erase) ? 1 : 0;
		cnt += rw_hook_method("AMSAnisette", "_syncMachineWithActionData:type:account:bag:",
		    true, (IMP)hook_ams_ani_sync, (IMP *)&orig_ams_ani_sync) ? 1 : 0;
		if (objc_getClass("AMSAnisetteProvisionTask") != Nil) {
			cnt += rw_hook_method("AMSAnisetteProvisionTask", "_startProvisioningWithOutputSessionID:error:",
			    false, (IMP)hook_ams_prov_start, (IMP *)&orig_ams_prov_start) ? 1 : 0;
			cnt += rw_hook_method("AMSAnisetteProvisionTask", "_processFinishProvisioningResult:sessionID:error:",
			    false, (IMP)hook_ams_prov_finish, (IMP *)&orig_ams_prov_finish) ? 1 : 0;
		}
		if (cnt > 0) {
			done_ams_ani = true;
			rw_record_boot_hooks(RW_GRP_AMS_ANI, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: AMSAnisette V1+V1.5 & ProvisionTask opt-in relay armed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (!done_ams_kb && g_is_store_proc && objc_getClass("AMSKeybag") != Nil) {
		int cnt = 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncDataWithAccountID:transactionType:error:",
		    false, (IMP)hook_kb_sync_acct, (IMP *)&orig_kb_sync_acct) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncData:transactionType:outError:",
		    false, (IMP)hook_kb_sync_legacy, (IMP *)&orig_kb_sync_legacy) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "keybagSyncDataWithAccountID:transactionType:errorForSwift:",
		    false, (IMP)hook_kb_sync_swift, (IMP *)&orig_kb_sync_swift) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importKeybagWithData:error:",
		    false, (IMP)hook_kb_import, (IMP *)&orig_kb_import) ? 1 : 0;
		cnt += rw_hook_method("AMSKeybag", "importKeybagData:outError:",
		    false, (IMP)hook_kb_import_legacy, (IMP *)&orig_kb_import_legacy) ? 1 : 0;
		if (cnt > 0) {
			done_ams_kb = true;
			rw_record_boot_hooks(RW_GRP_AMS_KB, cnt);
			if (g_store_verbose) {
				rw_log("redwood_store[%s]: AMSKeybag opt-in kbsync fallback armed (%d)\n", g_proc, cnt);
			}
		}
	}
	if (g_is_preferences && done_aa_prov && done_aa_abs && done_aa_nac && done_aa_login_diag &&
	    done_aa_ld_req && done_aa_la_req && done_aa_ctx_hdr && done_aa_resp_diag &&
	    done_baa_dev && done_apc && done_req_ani &&
	    done_aa_so_ctrl && done_aaui_so_del && done_aaui_dls &&
	    done_aa_ff && done_aaui_ff && done_aaui_so_ui && done_ids_signin) {
		__atomic_store_n(&g_pref_all_done, 1, __ATOMIC_RELEASE);
	}
	if (g_is_akd && done_akd_aps && done_ak_aps_str && done_baa_dev && done_baa_signer && done_baa_data &&
	    done_nat && done_svc && done_apc && done_req_ani && done_aias) {
		__atomic_store_n(&g_akd_all_done, 1, __ATOMIC_RELEASE);
	}
}

