// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * Stage 2D: cloudd-only Dual-Persona Normalization & C2 HTTP/3 Opt-Out
 *   - Strictly scoped to g_is_cloudd (zero impact on other daemons/apps).
 *   - Fix 1: Normalize libredwood26 legacy synthetic persona UUID
 *     ("11111111-1111-4111-8111-000000000501") -> real kernel Personal Persona
 *     (dynamically queried, fallback "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5")
 *     at CKPersona / UMUserPersonaAttributes / CKDAccountStore entry points.
 *   - Fix 2: Disable HTTP/3 + QUIC on C2RequestOptions sessions/requests/tasks
 *     targeting *.icloud-content.com (set_allowsHTTP3:NO writes _allowsHTTP3Internal=2
 *     which NSURLSessionConfiguration encodeWithCoder: serializes over XPC to
 *     nsurlsessiond, bypassing the IPv6 PPPoE 1492 B UDP PMTU black hole).
 * ============================================================================ */

static pthread_mutex_t g_cloudd_compat_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_cloudd_real_persona_buf[64] = "";
static NSUInteger g_cloudd_real_persona_type = 0u;
static bool g_cloudd_real_persona_resolved = false;
static volatile int g_cloudd_persona_log_cnt = 0;
static volatile int g_cloudd_http3_log_cnt = 0;
static volatile int g_cloudd_in_add_image_reg = 0;
static volatile int g_cloudd_all_hooks_done = 0;
static _Thread_local int t_in_cloudd_persona_resolve = 0;

static NSString *
rw_cloudd_resolve_real_personal_persona(NSUInteger *type_out)
{
	char cached[64];
	NSUInteger cached_type = 0u;
	bool ready = false;

	pthread_mutex_lock(&g_cloudd_compat_mu);
	if (g_cloudd_real_persona_resolved && g_cloudd_real_persona_buf[0] != '\0') {
		strlcpy(cached, g_cloudd_real_persona_buf, sizeof(cached));
		cached_type = g_cloudd_real_persona_type;
		ready = true;
	}
	pthread_mutex_unlock(&g_cloudd_compat_mu);

	if (ready) {
		if (type_out != NULL) {
			*type_out = cached_type;
		}
		return [NSString stringWithUTF8String:cached];
	}

	if (t_in_cloudd_persona_resolve > 0) {
		if (type_out != NULL) {
			*type_out = 1u;
		}
		return @RW_REAL_PERSONAL_PERSONA_FALLBACK;
	}

	t_in_cloudd_persona_resolve++;
	NSString *found = nil;
	NSUInteger found_type = 0u;

	/* 1. Prefer CKPersona launchPersona / currentPersona (zero extra XPC in cloudd). */
	Class ckpCls = objc_getClass("CKPersona");
	if (ckpCls != Nil) {
		SEL sels[2] = { sel_registerName("launchPersona"), sel_registerName("currentPersona") };
		SEL idSel = sel_registerName("identifier");
		SEL typeSel = sel_registerName("type");
		SEL dsSel = sel_registerName("isDataSeparated");
		for (size_t i = 0u; i < 2u && found == nil; i++) {
			if (![ckpCls respondsToSelector:sels[i]]) {
				continue;
			}
			id p = ((id (*)(id, SEL))objc_msgSend)(ckpCls, sels[i]);
			if (p == nil || ![p respondsToSelector:idSel]) {
				continue;
			}
			if ([p respondsToSelector:dsSel]) {
				NSInteger ds = ((NSInteger (*)(id, SEL))objc_msgSend)(p, dsSel);
				if (ds == 1) {
					continue;
				}
			}
			id pid = ((id (*)(id, SEL))objc_msgSend)(p, idSel);
			if (pid != nil && [pid isKindOfClass:[NSString class]]) {
				const char *u = ((NSString *)pid).UTF8String;
				if (u != NULL && u[0] != '\0' && !rw_cloudd_is_legacy_synth_persona(u)) {
					found = (NSString *)pid;
					if ([p respondsToSelector:typeSel]) {
						found_type = ((NSUInteger (*)(id, SEL))objc_msgSend)(p, typeSel);
					}
				}
			}
		}
	}

	/* 2. Secondary lookup via UMUserPersonaAttributes personal persona (type 0). */
	if (found == nil) {
		Class umAttrCls = objc_getClass("UMUserPersonaAttributes");
		SEL attrSel = sel_registerName("personaAttributesForPersonaType:");
		SEL uniqSel = sel_registerName("userPersonaUniqueString");
		if (umAttrCls != Nil && [umAttrCls respondsToSelector:attrSel]) {
			id attrs = ((id (*)(id, SEL, NSUInteger))objc_msgSend)(umAttrCls, attrSel, 0u);
			if (attrs != nil && [attrs respondsToSelector:uniqSel]) {
				id pid = ((id (*)(id, SEL))objc_msgSend)(attrs, uniqSel);
				if (pid != nil && [pid isKindOfClass:[NSString class]]) {
					const char *u = ((NSString *)pid).UTF8String;
					if (u != NULL && u[0] != '\0' && !rw_cloudd_is_legacy_synth_persona(u)) {
						found = (NSString *)pid;
					}
				}
			}
		}
	}
	t_in_cloudd_persona_resolve--;

	const char *final_utf8 = RW_REAL_PERSONAL_PERSONA_FALLBACK;
	if (found != nil && found.UTF8String != NULL && found.UTF8String[0] != '\0' &&
	    !rw_cloudd_is_legacy_synth_persona(found.UTF8String)) {
		final_utf8 = found.UTF8String;
	}
	if (found_type == 0u) {
		found_type = 1u;
	}

	pthread_mutex_lock(&g_cloudd_compat_mu);
	if (!g_cloudd_real_persona_resolved) {
		strlcpy(g_cloudd_real_persona_buf, final_utf8, sizeof(g_cloudd_real_persona_buf));
		g_cloudd_real_persona_type = found_type;
		g_cloudd_real_persona_resolved = true;
	}
	strlcpy(cached, g_cloudd_real_persona_buf, sizeof(cached));
	cached_type = g_cloudd_real_persona_type;
	pthread_mutex_unlock(&g_cloudd_compat_mu);

	if (type_out != NULL) {
		*type_out = cached_type;
	}
	return [NSString stringWithUTF8String:cached];
}

static NSString *
rw_cloudd_maybe_normalize_persona_ns(id maybe_str, NSUInteger *type_out, const char *site)
{
	if (!g_is_cloudd || maybe_str == nil || ![maybe_str isKindOfClass:[NSString class]]) {
		return maybe_str;
	}
	NSString *s = (NSString *)maybe_str;
	const char *u = s.UTF8String;
	if (!rw_cloudd_is_legacy_synth_persona(u)) {
		return s;
	}
	NSUInteger real_type = 0u;
	NSString *real_ns = rw_cloudd_resolve_real_personal_persona(&real_type);
	char norm_buf[64];
	if (!rw_cloudd_normalize_persona_str(u, real_ns != nil ? real_ns.UTF8String : NULL,
	        norm_buf, sizeof(norm_buf))) {
		return s;
	}
	if (type_out != NULL) {
		*type_out = real_type;
	}
	int nlog = __atomic_fetch_add(&g_cloudd_persona_log_cnt, 1, __ATOMIC_RELAXED);
	if (nlog < 8 || g_store_verbose) {
		rw_log("redwood_store[cloudd]: normalized legacy persona -> real personal via %s (n=%d)\n",
		    site != NULL ? site : "unknown", nlog + 1);
	}
	return [NSString stringWithUTF8String:norm_buf];
}

/* Hook 1: +[CKPersona personaWithIdentifier:error:] (23G90 CloudKit 0x188b5440c) */
static id (*orig_ckp_with_id_err)(id, SEL, NSString *, NSError *__autoreleasing *);
static id
hook_ckp_with_id_err(id self, SEL _cmd, NSString *identifier, NSError *__autoreleasing *error)
{
	NSString *eff_id = rw_cloudd_maybe_normalize_persona_ns(identifier, NULL, "CKPersona.withIdErr");
	id (*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff_id, error) : nil;
}

/* Hook 2: -[CKPersona initWithIdentifier:type:] (23G90 CloudKit 0x188ad56d8, ARC init ABI) */
typedef id (*rw_ckp_init_id_type_fn_t)(__attribute__((ns_consumed)) id, SEL, NSString *,
    NSUInteger) __attribute__((ns_returns_retained));
static rw_ckp_init_id_type_fn_t orig_ckp_init_id_type;
__attribute__((ns_returns_retained))
static id
hook_ckp_init_id_type(__attribute__((ns_consumed)) id self, SEL _cmd, NSString *identifier, NSUInteger type)
{
	NSUInteger eff_type = type;
	NSUInteger resolved_type = 0u;
	NSString *eff_id = rw_cloudd_maybe_normalize_persona_ns(identifier, &resolved_type, "CKPersona.initIdType");
	if (eff_id != identifier && eff_type == 0u && resolved_type != 0u) {
		eff_type = resolved_type;
	}
	rw_ckp_init_id_type_fn_t orig_fn = __atomic_load_n(&orig_ckp_init_id_type, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff_id, eff_type) : nil;
}

/* Hook 3: +[UMUserPersonaAttributes personaAttributesForPersonaUniqueString:] */
static id (*orig_um_attr_for_str)(id, SEL, NSString *);
static id
hook_um_attr_for_str(id self, SEL _cmd, NSString *uniqueStr)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(uniqueStr, NULL, "UMAttr.str");
	id (*orig_fn)(id, SEL, NSString *) = __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff) : nil;
}

/* Hook 4: +[UMUserPersonaAttributes personaAttributesForPersonaUniqueString:withError:] */
static id (*orig_um_attr_for_str_err)(id, SEL, NSString *, NSError *__autoreleasing *);
static id
hook_um_attr_for_str_err(id self, SEL _cmd, NSString *uniqueStr, NSError *__autoreleasing *error)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(uniqueStr, NULL, "UMAttr.strErr");
	id (*orig_fn)(id, SEL, NSString *, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff, error) : nil;
}

/* Hook 5: -[CKDAccountStore primaryAccountWithPersonaIdentifier:] */
static id (*orig_ckd_acct_primary_for_persona)(id, SEL, NSString *);
static id
hook_ckd_acct_primary_for_persona(id self, SEL _cmd, NSString *personaID)
{
	NSString *eff = rw_cloudd_maybe_normalize_persona_ns(personaID, NULL, "CKDAccountStore.primary");
	id (*orig_fn)(id, SEL, NSString *) =
	    __atomic_load_n(&orig_ckd_acct_primary_for_persona, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, eff) : nil;
}

/* Fix 2 helpers: check C2RequestOptions / URL / NSURLRequest / NSURLSessionTask for icloud-content.com */
static bool
rw_cloudd_url_should_disable_http3(id maybe_url)
{
	if (maybe_url == nil || ![maybe_url isKindOfClass:[NSURL class]]) {
		return false;
	}
	NSString *host = ((NSURL *)maybe_url).host;
	return host != nil && rw_cloudd_host_should_disable_http3(host.UTF8String);
}

static bool
rw_cloudd_c2_opts_should_disable_http3(id c2_opts, NSString *cfg_name)
{
	if (cfg_name != nil && [cfg_name isKindOfClass:[NSString class]] &&
	    rw_cloudd_c2_cfg_name_should_disable_http3(cfg_name.UTF8String)) {
		return true;
	}
	if (c2_opts == nil) {
		return false;
	}
	SEL origHostSel = sel_registerName("originalHost");
	if ([c2_opts respondsToSelector:origHostSel]) {
		id h = ((id (*)(id, SEL))objc_msgSend)(c2_opts, origHostSel);
		if (h != nil && [h isKindOfClass:[NSString class]] &&
		    rw_cloudd_host_should_disable_http3(((NSString *)h).UTF8String)) {
			return true;
		}
	}
	SEL invUrlSel = sel_registerName("invokedURL");
	if ([c2_opts respondsToSelector:invUrlSel]) {
		id u = ((id (*)(id, SEL))objc_msgSend)(c2_opts, invUrlSel);
		if (rw_cloudd_url_should_disable_http3(u)) {
			return true;
		}
	}
	return false;
}

static void
rw_cloudd_log_http3_optout(const char *site)
{
	int nlog = __atomic_fetch_add(&g_cloudd_http3_log_cnt, 1, __ATOMIC_RELAXED);
	if (nlog < 8 || g_store_verbose) {
		rw_log("redwood_store[cloudd]: disabled HTTP/3+QUIC for icloud-content.com via %s (n=%d)\n",
		    site != NULL ? site : "unknown", nlog + 1);
	}
}

static void
rw_cloudd_apply_task_http3_optout(id task)
{
	if (task == nil) {
		return;
	}
	SEL setH3 = sel_registerName("set_assumesHTTP3Capable:");
	if ([task respondsToSelector:setH3]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(task, setH3, NO);
	}
	SEL setQuic = sel_registerName("set_allowsQUIC:");
	if ([task respondsToSelector:setQuic]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(task, setQuic, NO);
	}
}

/* Hook 6: -[C2RequestOptions sessionConfigurationWithName:] (23G90 C2 0x2490d572c) */
static id (*orig_c2_session_cfg_name)(id, SEL, NSString *);
static id
hook_c2_session_cfg_name(id self, SEL _cmd, NSString *name)
{
	id (*orig_fn)(id, SEL, NSString *) = __atomic_load_n(&orig_c2_session_cfg_name, __ATOMIC_ACQUIRE);
	id cfg = orig_fn != NULL ? orig_fn(self, _cmd, name) : nil;
	if (g_is_cloudd && cfg != nil && rw_cloudd_c2_opts_should_disable_http3(self, name)) {
		/*
		 * 23G90 CFNetwork -[NSURLSessionConfiguration set_allowsHTTP3:NO] (0x198bed6d8)
		 * stores _allowsHTTP3Internal=2 (explicit disable), which encodeWithCoder:
		 * (0x198a20f7c) serializes across XPC to nsurlsessiond.
		 */
		SEL setAllowsH3 = sel_registerName("set_allowsHTTP3:");
		if ([cfg respondsToSelector:setAllowsH3]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setAllowsH3, NO);
			rw_cloudd_log_http3_optout("C2.sessionConfig");
		}
	}
	return cfg;
}

/* Hook 7: -[C2RequestOptions copyAndDecorateRequest:] (23G90 C2 0x2490d42e8) */
static uint64_t g_ck_out_tok_last = UINT64_MAX;
typedef id (*rw_c2_copy_decorate_fn_t)(id, SEL, id) __attribute__((ns_returns_retained));
static rw_c2_copy_decorate_fn_t orig_c2_copy_decorate_req = NULL;
__attribute__((ns_returns_retained))
static id
hook_c2_copy_decorate_req(id self, SEL _cmd, id req)
{
	rw_c2_copy_decorate_fn_t orig_fn = __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE);
	id decorated = orig_fn != NULL ? orig_fn(self, _cmd, req) : nil;
	if (g_is_cloudd && decorated != nil) {
		if ([decorated isKindOfClass:[NSURLRequest class]]) {
			NSURLRequest *ureq = (NSURLRequest *)decorated;
			NSString *uStr = ureq.URL.absoluteString;
			int alignedCk = 0;
			int hadCkDid = ([ureq valueForHTTPHeaderField:@"X-CloudKit-DeviceID"] != nil) ? 1 : 0;
			if (uStr != nil && rw_url_is_icloud_host(uStr.UTF8String) &&
			    rw_anisette_configured_url() != nil &&
			    [decorated isKindOfClass:[NSMutableURLRequest class]]) {
				NSString *gsaCi = nil;
				NSString *gsaDevId = nil;
				if (rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, NULL) &&
				    gsaCi.length > 0 && gsaDevId.length > 0) {
					NSMutableURLRequest *mreq = (NSMutableURLRequest *)decorated;
					[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
					if (hadCkDid) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-CloudKit-DeviceID"];
					}
					if ([mreq valueForHTTPHeaderField:@"X-Mme-Device-Id"] != nil) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
					}
					if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
						[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
					}
					alignedCk = 1;
				}
			}
			NSString *ckTok = [ureq valueForHTTPHeaderField:@"X-CloudKit-AuthToken"];
			if ([ckTok isKindOfClass:[NSString class]] && ckTok.UTF8String != NULL && ckTok.length > 0) {
				const char *ts = ckTok.UTF8String;
				size_t tn = strlen(ts);
				uint32_t th6 = rw_diag_fnv24(ts, tn);
				int hasMd = ([ureq valueForHTTPHeaderField:@"X-Apple-I-MD"] != nil) ? 1 : 0;
				uint64_t sig = (((uint64_t)tn) << 27) | (((uint64_t)alignedCk) << 26) |
				    (((uint64_t)hadCkDid) << 25) | (((uint64_t)hasMd) << 24) | (uint64_t)th6;
				if (__atomic_exchange_n(&g_ck_out_tok_last, sig, __ATOMIC_RELAXED) != sig &&
				    __atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) < RW_AKD_GSA_DIAG_MAX_LINES) {
					char hbuf[64] = "none";
					NSString *h = ureq.URL.host;
					if ([h isKindOfClass:[NSString class]] && h.UTF8String != NULL) {
						rw_aa_sanitize_diag_text(h.UTF8String, strlen(h.UTF8String), hbuf, sizeof(hbuf));
					}
					char line[256];
					int ln = snprintf(line, sizeof(line),
					    "[cloudd] CKOutToken len=%zu h6=%06x md=%d aligned=%d ckd_did=%d host=%s\n",
					    tn, th6, hasMd, alignedCk, hadCkDid, hbuf);
					if (ln > 0) {
						size_t wlen = (size_t)ln >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)ln;
						rw_gsa_diag_write_line(line, wlen);
					}
				}
			}
		}
		bool match = rw_cloudd_c2_opts_should_disable_http3(self, nil);
		if (!match && [decorated isKindOfClass:[NSURLRequest class]]) {
			match = rw_cloudd_url_should_disable_http3(((NSURLRequest *)decorated).URL);
		}
		if (match) {
			SEL setAssumesH3 = sel_registerName("setAssumesHTTP3Capable:");
			if ([decorated respondsToSelector:setAssumesH3]) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(decorated, setAssumesH3, NO);
				rw_cloudd_log_http3_optout("C2.decorateReq");
			}
		}
	}
	return decorated;
}

/* Hook 8: -[C2RequestOptions decorateTask:] (23G90 C2 0x2490d7454) */
static id (*orig_c2_decorate_task)(id, SEL, id);
static id
hook_c2_decorate_task(id self, SEL _cmd, id task)
{
	id (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_c2_decorate_task, __ATOMIC_ACQUIRE);
	id ret = orig_fn != NULL ? orig_fn(self, _cmd, task) : nil;
	if (g_is_cloudd && (task != nil || ret != nil)) {
		bool match = rw_cloudd_c2_opts_should_disable_http3(self, nil);
		id probe = task != nil ? task : ret;
		if (!match && probe != nil && [probe isKindOfClass:[NSURLSessionTask class]]) {
			NSURLSessionTask *st = (NSURLSessionTask *)probe;
			match = rw_cloudd_url_should_disable_http3(st.originalRequest.URL) ||
			        rw_cloudd_url_should_disable_http3(st.currentRequest.URL);
		}
		if (match) {
			rw_cloudd_apply_task_http3_optout(task);
			if (ret != nil && ret != task) {
				rw_cloudd_apply_task_http3_optout(ret);
			}
			rw_cloudd_log_http3_optout("C2.decorateTask");
		}
	}
	return ret;
}

static bool
rw_cloudd_hooks_complete(void)
{
	return __atomic_load_n(&orig_ckp_with_id_err, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_ckp_init_id_type, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_um_attr_for_str, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_um_attr_for_str_err, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_ckd_acct_primary_for_persona, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_session_cfg_name, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_copy_decorate_req, __ATOMIC_ACQUIRE) != NULL &&
	       __atomic_load_n(&orig_c2_decorate_task, __ATOMIC_ACQUIRE) != NULL;
}

static void
install_cloudd_compat_hooks(void)
{
	if (!g_is_cloudd) {
		return;
	}
	pthread_mutex_lock(&g_cloudd_compat_mu);
	int cnt = 0;
	if (objc_getClass("CKPersona") != Nil) {
		cnt += rw_hook_method("CKPersona", "personaWithIdentifier:error:", true,
		    (IMP)hook_ckp_with_id_err, (IMP *)&orig_ckp_with_id_err) ? 1 : 0;
		cnt += rw_hook_method("CKPersona", "initWithIdentifier:type:", false,
		    (IMP)hook_ckp_init_id_type, (IMP *)&orig_ckp_init_id_type) ? 1 : 0;
	}
	if (objc_getClass("UMUserPersonaAttributes") != Nil) {
		cnt += rw_hook_method("UMUserPersonaAttributes",
		    "personaAttributesForPersonaUniqueString:", true,
		    (IMP)hook_um_attr_for_str, (IMP *)&orig_um_attr_for_str) ? 1 : 0;
		cnt += rw_hook_method("UMUserPersonaAttributes",
		    "personaAttributesForPersonaUniqueString:withError:", true,
		    (IMP)hook_um_attr_for_str_err, (IMP *)&orig_um_attr_for_str_err) ? 1 : 0;
	}
	if (objc_getClass("CKDAccountStore") != Nil) {
		cnt += rw_hook_method("CKDAccountStore",
		    "primaryAccountWithPersonaIdentifier:", false,
		    (IMP)hook_ckd_acct_primary_for_persona,
		    (IMP *)&orig_ckd_acct_primary_for_persona) ? 1 : 0;
	}
	if (objc_getClass("C2RequestOptions") != Nil) {
		cnt += rw_hook_method("C2RequestOptions",
		    "sessionConfigurationWithName:", false,
		    (IMP)hook_c2_session_cfg_name, (IMP *)&orig_c2_session_cfg_name) ? 1 : 0;
		cnt += rw_hook_method("C2RequestOptions",
		    "copyAndDecorateRequest:", false,
		    (IMP)hook_c2_copy_decorate_req, (IMP *)&orig_c2_copy_decorate_req) ? 1 : 0;
		cnt += rw_hook_method("C2RequestOptions",
		    "decorateTask:", false,
		    (IMP)hook_c2_decorate_task, (IMP *)&orig_c2_decorate_task) ? 1 : 0;
	}
	if (rw_cloudd_hooks_complete()) {
		__atomic_store_n(&g_cloudd_all_hooks_done, 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&g_cloudd_compat_mu);
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

static void
rw_cloudd_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)slide;
	if (!g_is_cloudd ||
	    __atomic_load_n(&g_cloudd_in_add_image_reg, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *hdr64 = (const struct mach_header_64 *)hdr;
	if (!rw_store_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	const uint8_t *cmds_base = (const uint8_t *)(hdr64 + 1);
	uint32_t cmds_size = hdr64->sizeofcmds;
	uint32_t off = 0u;
	const char *name = NULL;
	for (uint32_t i = 0; i < hdr64->ncmds && off <= cmds_size; i++) {
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		const struct load_command *cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_store_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	if (name == NULL) {
		return;
	}
	const char *base = strrchr(name, '/');
	base = base != NULL ? base + 1 : name;
	if (rw_cloudd_image_wants_rehook(base)) {
		install_cloudd_compat_hooks();
	}
}

static void
rw_cloudd_register_add_image_if_needed(void)
{
	if (!g_is_cloudd || __atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	__atomic_store_n(&g_cloudd_in_add_image_reg, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_cloudd_image_added);
	__atomic_store_n(&g_cloudd_in_add_image_reg, 0, __ATOMIC_RELEASE);
	if (__atomic_load_n(&g_cloudd_all_hooks_done, __ATOMIC_ACQUIRE) == 0) {
		install_cloudd_compat_hooks();
	}
}

