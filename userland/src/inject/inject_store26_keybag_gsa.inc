// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 4B: Opt-in AMSKeybag (kbsync / importKeybag) loopback fallback
 * Only activates when local loopback redwood_anisetted is enabled AND native
 * FairPlay keybag fails (AMSErrorDomain/505 on non-FairPlay silicon).
 * ============================================================================ */

static _Thread_local int t_in_kb_sync = 0;
static _Thread_local int t_in_kb_import = 0;

static NSData *
rw_fetch_local_kbsync_for_hw(uint64_t dsid, NSString *explicitHw, bool force_store_guid,
    char *guid_out, size_t guid_cap)
{
	if (guid_out != NULL && guid_cap > 0u) {
		guid_out[0] = '\0';
	}
	if (dsid == 0ULL || t_in_anisette_fetch > 0 || rw_cb_is_open(&g_ani_cb_mu, &g_ani_cb)) {
		return nil;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || !rw_anisette_is_loopback_url(baseStr.UTF8String)) {
		return nil;
	}
	NSString *trimmed = [baseStr hasSuffix:@"/"] ? [baseStr substringToIndex:baseStr.length - 1] : baseStr;
	char hw_buf[41] = "";
	if (!force_store_guid && [explicitHw isKindOfClass:[NSString class]] && explicitHw.length > 0) {
		(void)rw_kbsync_select_hw_mode(explicitHw.UTF8String, false, hw_buf, sizeof(hw_buf));
	}
	if (!force_store_guid && hw_buf[0] == '\0') {
		Class devCls = objc_getClass("AMSDevice");
		SEL guidSel = sel_registerName("deviceGUID");
		if (devCls != Nil && [(id)devCls respondsToSelector:guidSel]) {
			id guidObj = ((id (*)(id, SEL))objc_msgSend)((id)devCls, guidSel);
			if ([guidObj isKindOfClass:[NSString class]]) {
				(void)rw_kbsync_select_hw_mode([(NSString *)guidObj UTF8String],
				    false, hw_buf, sizeof(hw_buf));
			}
		}
	}
	NSString *full = (hw_buf[0] != '\0')
	    ? [NSString stringWithFormat:@"%@/kbsync?dsid=%llu&hw=%s", trimmed, (unsigned long long)dsid, hw_buf]
	    : [NSString stringWithFormat:@"%@/kbsync?dsid=%llu", trimmed, (unsigned long long)dsid];
	NSURL *url = [NSURL URLWithString:full];
	if (url == nil) {
		return nil;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	long status = 0;
	NSData *respData = rw_sync_http_request(rw_sapd_session(), req, 4, 16384u, &status, NULL);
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
	id b64 = dict[@"kbsync"];
	if (![b64 isKindOfClass:[NSString class]] || [(NSString *)b64 length] < 64) {
		return nil;
	}
	NSData *pkt = [[NSData alloc] initWithBase64EncodedString:(NSString *)b64 options:0];
	if (pkt.length < 64) {
		return nil;
	}
	if (guid_out != NULL && guid_cap > 0u) {
		id g = dict[@"guid"];
		if ([g isKindOfClass:[NSString class]] && [(NSString *)g UTF8String] != NULL) {
			strlcpy(guid_out, [(NSString *)g UTF8String], guid_cap);
		}
	}
	return pkt;
}

static NSData *
rw_fetch_local_kbsync_ex(uint64_t dsid, bool force_store_guid, char *guid_out, size_t guid_cap)
{
	return rw_fetch_local_kbsync_for_hw(dsid, nil, force_store_guid, guid_out, guid_cap);
}

static NSData *
rw_fetch_local_kbsync(uint64_t dsid)
{
	return rw_fetch_local_kbsync_ex(dsid, false, NULL, 0u);
}

static uint64_t
rw_extract_dsid(id accountID)
{
	if ([accountID isKindOfClass:[NSNumber class]]) {
		return [(NSNumber *)accountID unsignedLongLongValue];
	}
	if ([accountID isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)accountID UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

typedef id (*rw_kb_sync_fn_t)(id, SEL, id, unsigned int, NSError *__autoreleasing *);
static rw_kb_sync_fn_t orig_kb_sync_acct = NULL;
static rw_kb_sync_fn_t orig_kb_sync_legacy = NULL;
static rw_kb_sync_fn_t orig_kb_sync_swift = NULL;

static id
rw_kb_sync_common(rw_kb_sync_fn_t orig_fn, id self, SEL _cmd, id accountID,
    unsigned int txType, NSError *__autoreleasing *error)
{
	if (orig_fn == NULL) {
		return nil;
	}
	if (t_in_kb_sync > 0) {
		return orig_fn(self, _cmd, accountID, txType, error);
	}
	NSError *origErr = nil;
	uint64_t dsid = rw_extract_dsid(accountID);
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool can_probe = rw_fp_can_probe_native();
	if (!rw_store_kb_should_call_orig(can_probe)) {
		if (loopback && dsid != 0ULL) {
			NSData *pkt = rw_fetch_local_kbsync(dsid);
			if (pkt.length > 0) {
				rw_log("redwood_store[%s]: AMSKeybag kbsync fallback OK (dsid=%llu tx=%u -> %lu B)\n",
				    g_proc, (unsigned long long)dsid, txType, (unsigned long)pkt.length);
				if (error != NULL) *error = nil;
				return pkt;
			}
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay keybag unavailable" }];
		}
		return nil;
	}
	t_in_kb_sync++;
	id res = orig_fn(self, _cmd, accountID, txType, &origErr);
	t_in_kb_sync--;
	if (res != nil && [res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
		if (error != NULL) *error = origErr;
		return res;
	}
	rw_fp_cb_record_fail();
	if (dsid != 0ULL) {
		NSData *pkt = rw_fetch_local_kbsync(dsid);
		if (pkt.length > 0) {
			rw_log("redwood_store[%s]: AMSKeybag kbsync fallback OK (dsid=%llu tx=%u -> %lu B)\n",
			    g_proc, (unsigned long long)dsid, txType, (unsigned long)pkt.length);
			if (error != NULL) *error = nil;
			return pkt;
		}
	}
	if (error != NULL) *error = origErr;
	return res;
}

static id hook_kb_sync_acct(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_acct, self, _cmd, accountID, txType, error);
}
static id hook_kb_sync_legacy(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_legacy, self, _cmd, accountID, txType, error);
}
static id hook_kb_sync_swift(id self, SEL _cmd, id accountID, unsigned int txType, NSError *__autoreleasing *error) {
	return rw_kb_sync_common(orig_kb_sync_swift, self, _cmd, accountID, txType, error);
}

typedef BOOL (*rw_kb_import_fn_t)(id, SEL, id, NSError *__autoreleasing *);
static rw_kb_import_fn_t orig_kb_import = NULL;
static rw_kb_import_fn_t orig_kb_import_legacy = NULL;

static BOOL
rw_kb_import_common(rw_kb_import_fn_t orig_fn, id self, SEL _cmd, id data, NSError *__autoreleasing *error)
{
	if (orig_fn == NULL) {
		return NO;
	}
	if (t_in_kb_import > 0) {
		return orig_fn(self, _cmd, data, error);
	}
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool can_probe = rw_fp_can_probe_native();
	if (!rw_store_kb_should_call_orig(can_probe)) {
		if (loopback &&
		    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
			if (error != NULL) *error = nil;
			return YES;
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"AMSErrorDomain"
			                             code:505
			                         userInfo:@{ NSLocalizedDescriptionKey: @"FairPlay keybag unavailable" }];
		}
		return NO;
	}
	NSError *origErr = nil;
	t_in_kb_import++;
	BOOL ok = orig_fn(self, _cmd, data, &origErr);
	t_in_kb_import--;
	if (ok) {
		rw_cb_ok(&g_fp_cb_mu, &g_fp_native_cb);
		if (error != NULL) *error = origErr;
		return YES;
	}
	rw_fp_cb_record_fail();
	if (loopback &&
	    [data isKindOfClass:[NSData class]] && [(NSData *)data length] > 0) {
		static int logged = 0;
		if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AMSKeybag importKeybag accepted (%lu B)\n",
			    g_proc, (unsigned long)[(NSData *)data length]);
		}
		if (error != NULL) *error = nil;
		return YES;
	}
	if (error != NULL) *error = origErr;
	return NO;
}

static BOOL hook_kb_import(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
	return rw_kb_import_common(orig_kb_import, self, _cmd, data, error);
}
static BOOL hook_kb_import_legacy(id self, SEL _cmd, id data, NSError *__autoreleasing *error) {
	return rw_kb_import_common(orig_kb_import_legacy, self, _cmd, data, error);
}

#define RW_AKD_GSA_DIAG_LOG_PATH "/private/var/tmp/akd_gsa_diag.log"
#define RW_AKD_GSA_DIAG_MAX_BYTES 131072LL
#define RW_AKD_GSA_DIAG_MAX_LINES 1024u

static pthread_mutex_t g_gsa_id_mu = PTHREAD_MUTEX_INITIALIZER;
static NSString *g_gsa_cached_ci = nil;
static NSString *g_gsa_cached_did = nil;
static NSString *g_gsa_cached_lu = nil;
static pthread_mutex_t g_gsa_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_gsa_diag_lines = 0;

static void
rw_gsa_diag_write_line(const char *line, size_t wlen)
{
	if (line == NULL || wlen == 0u) {
		return;
	}
	pthread_mutex_lock(&g_gsa_diag_mu);
	int fd = rw_open_retry(RW_AKD_GSA_DIAG_LOG_PATH,
	    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
			/* Ensure root daemons (e.g. com.apple.sbd) creating the log first don't lock out mobile (501). */
			if (geteuid() == 0 && st.st_uid == 0) {
				(void)fchown(fd, 501, 501);
			}
			if (st.st_size < RW_AKD_GSA_DIAG_MAX_BYTES) {
				ssize_t wr = write(fd, line, wlen);
				(void)wr;
			}
		}
		close(fd);
	}
	pthread_mutex_unlock(&g_gsa_diag_mu);
}

static void
rw_gsa_diag_append(const char *hook_name, const char *url_cstr, const char *op_cstr,
    int has_cpd, int aligned)
{
	if (!(g_is_akd || rw_proc_wants_icloud_identity_align(g_proc))) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char spath[104];
	rw_gsa_format_safe_path(url_cstr, spath, sizeof(spath));
	char line[256];
	int n = snprintf(line, sizeof(line), "[%s] %s path=%s op=%s cpd=%d aligned=%d\n",
	    g_proc, hook_name != NULL ? hook_name : "gsa",
	    spath[0] != '\0' ? spath : "none",
	    rw_gsa_safe_op_name(op_cstr), has_cpd, aligned);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_login_diag_append(const char *tag, const char *ep, long http_st, long plist_st, int nac_flag)
{
	if (!rw_proc_wants_nac_signer_hooks(g_proc)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[256];
	int n = snprintf(line, sizeof(line), "[%s] %s ep=%s http=%ld status=%ld nac=%d\n",
	    g_proc, tag != NULL ? tag : "aa_login",
	    ep != NULL ? ep : "none", http_st, plist_st, nac_flag);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_delegates_diag_append(long http_st, long plist_st, int mobileme_ok)
{
	if (!rw_proc_wants_aa_login_delegates_align(g_proc)) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[256];
	int n = snprintf(line, sizeof(line),
	    "[%s] AALoginDelegatesResp ep=loginDelegates http=%ld status=%ld mobileme_ok=%d\n",
	    g_proc, http_st, plist_st, mobileme_ok);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static void
rw_aa_raw_diag_append(const char *tag, const char *body)
{
	if (!rw_proc_wants_aa_login_delegates_align(g_proc) || body == NULL) {
		return;
	}
	if (__atomic_fetch_add(&g_gsa_diag_lines, 1, __ATOMIC_RELAXED) >= RW_AKD_GSA_DIAG_MAX_LINES) {
		return;
	}
	char line[384];
	int n = snprintf(line, sizeof(line), "[%s] %s %s\n",
	    g_proc, tag != NULL ? tag : "AADiag", body);
	if (n <= 0) {
		return;
	}
	size_t wlen = (size_t)n >= sizeof(line) ? (sizeof(line) - 1u) : (size_t)n;
	rw_gsa_diag_write_line(line, wlen);
}

static bool
rw_get_cached_gsa_identity(NSString *__autoreleasing *ciOut, NSString *__autoreleasing *didOut,
    NSString *__autoreleasing *luOut)
{
	int64_t now_ms = rw_monotonic_ms();
	int64_t cached_ts = __atomic_load_n(&g_gsa_id_cache_ts_ms, __ATOMIC_ACQUIRE);
	if (cached_ts > 0LL && (now_ms - cached_ts) >= 0LL && (now_ms - cached_ts) < 60000LL) {
		pthread_mutex_lock(&g_gsa_id_mu);
		NSString *ci = g_gsa_cached_ci;
		NSString *did = g_gsa_cached_did;
		NSString *lu = g_gsa_cached_lu;
		pthread_mutex_unlock(&g_gsa_id_mu);
		if (ci.length > 0 && did.length > 0) {
			if (ciOut != NULL) *ciOut = ci;
			if (didOut != NULL) *didOut = did;
			if (luOut != NULL) *luOut = lu;
			return true;
		}
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
	id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
	id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
	id luObj = hdrs[@"X-Apple-I-MD-LU"];
	if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
	    ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0) {
		return false;
	}
	NSString *ciStr = [(NSString *)ciObj copy];
	NSString *didStr = [(NSString *)didObj copy];
	NSString *luStr = ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0)
	    ? [(NSString *)luObj copy] : nil;
	pthread_mutex_lock(&g_gsa_id_mu);
	g_gsa_cached_ci = ciStr;
	g_gsa_cached_did = didStr;
	g_gsa_cached_lu = luStr;
	pthread_mutex_unlock(&g_gsa_id_mu);
	__atomic_store_n(&g_gsa_id_cache_ts_ms, now_ms, __ATOMIC_RELEASE);
	if (ciOut != NULL) *ciOut = ciStr;
	if (didOut != NULL) *didOut = didStr;
	if (luOut != NULL) *luOut = luStr;
	return true;
}

static bool
rw_url_wants_aligned_identity(const char *url)
{
	if (url == NULL || url[0] == '\0') {
		return false;
	}
	if (rw_url_is_gsa_host(url)) {
		return true;
	}
	return rw_proc_wants_icloud_identity_align(g_proc) &&
	       rw_url_is_icloud_host_for_proc(g_proc, url);
}

static uint32_t g_icloud_align_log_cnt = 0u;

static void
rw_apply_gsa_identity_to_mreq(NSMutableURLRequest *mreq, NSDictionary *hdrs, const char *hook_name)
{
	if (mreq == nil) {
		return;
	}
	NSString *reqUrlStr = mreq.URL.absoluteString;
	if (reqUrlStr == nil || !rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
		return;
	}
	bool isIcloud = rw_url_is_icloud_host_for_proc(g_proc, reqUrlStr.UTF8String);
	NSString *gsaCi = nil;
	NSString *gsaDevId = nil;
	NSString *gsaLu = nil;
	if (hdrs != nil) {
		id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
		id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
		id luObj = hdrs[@"X-Apple-I-MD-LU"];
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
	if (gsaCi == nil || gsaDevId == nil) {
		(void)rw_get_cached_gsa_identity(&gsaCi, &gsaDevId, &gsaLu);
	}
	if (gsaCi.length > 0 && gsaDevId.length > 0) {
		[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
		[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Mme-Device-Id"];
		[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
		if (isIcloud) {
			[mreq setValue:gsaDevId forHTTPHeaderField:@"Device-UDID"];
			[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-Device-Id"];
			if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
				[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Client-UDID"];
			}
			if ([mreq valueForHTTPHeaderField:@"X-Apple-Client-Info"] != nil) {
				[mreq setValue:gsaCi forHTTPHeaderField:@"X-Apple-Client-Info"];
			}
		}
		if (gsaLu.length > 0) {
			[mreq setValue:gsaLu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
		}
		if (!isIcloud || __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
			rw_gsa_diag_append(hook_name, reqUrlStr.UTF8String, NULL, 0, 1);
		}
	}
}

/* NSMutableURLRequest (AuthKit) -ak_addAnisetteHeaders: injects paired MD/MD-M/RINFO/LU/SRL/Client-Info */
static void (*orig_ak_add_anisette_hdrs)(id, SEL);
static void
hook_ak_add_anisette_hdrs(id self, SEL _cmd)
{
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		bool wantAlign = (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String));
		NSDictionary *hdrs = rw_fetch_anisette_headers_ex(wantAlign);
		if (hdrs != nil) {
			for (NSString *k in hdrs) {
				if (![k isKindOfClass:[NSString class]] || rw_hdr_is_redwood_internal(k.UTF8String)) {
					continue;
				}
				id v = hdrs[k];
				if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
					[mreq setValue:(NSString *)v forHTTPHeaderField:k];
				}
			}
			if (wantAlign) {
				rw_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAnisette");
			}
			return;
		}
	}
	if (orig_ak_add_anisette_hdrs != NULL) {
		orig_ak_add_anisette_hdrs(self, _cmd);
	}
}

/*
 * NSMutableURLRequest (AuthKit) GSA/iCloud identity alignment hooks for
 * AKAppleIDServerResourceLoadDelegate & iCloudQuota (p158-quota.icloud.com).
 * Strictly no-op on AppStore / appstored / non-iCloud hosts.
 */
static void (*orig_ak_add_attest_hdrs)(id, SEL);
static void
hook_ak_add_attest_hdrs(id self, SEL _cmd)
{
	if (orig_ak_add_attest_hdrs != NULL) {
		orig_ak_add_attest_hdrs(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
			if (hdrs != nil) {
				static NSString *const kAttAniKeys[] = {
					@"X-Apple-I-MD", @"X-Apple-I-MD-M",
					@"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
				};
				for (size_t i = 0; i < sizeof(kAttAniKeys) / sizeof(kAttAniKeys[0]); i++) {
					id v = hdrs[kAttAniKeys[i]];
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
						[mreq setValue:(NSString *)v forHTTPHeaderField:kAttAniKeys[i]];
					}
				}
				rw_apply_gsa_identity_to_mreq(mreq, hdrs, "ak_addAttest");
			}
		}
	}
}

static void (*orig_ak_add_client_info_hdr)(id, SEL);
static void
hook_ak_add_client_info_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_client_info_hdr != NULL) {
		orig_ak_add_client_info_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSString *gsaCi = nil;
			if (rw_get_cached_gsa_identity(&gsaCi, NULL, NULL) && gsaCi.length > 0) {
				bool isIcloud = rw_url_is_icloud_host_for_proc(g_proc, reqUrlStr.UTF8String);
				[mreq setValue:gsaCi forHTTPHeaderField:@"X-MMe-Client-Info"];
				if (isIcloud && [mreq valueForHTTPHeaderField:@"X-Apple-Client-Info"] != nil) {
					[mreq setValue:gsaCi forHTTPHeaderField:@"X-Apple-Client-Info"];
				}
				if (!isIcloud ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("ak_addClientInfo", reqUrlStr.UTF8String, NULL, 0, 1);
				}
			}
		}
	}
}

static void (*orig_ak_add_device_udid_hdr)(id, SEL);
static void
hook_ak_add_device_udid_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_device_udid_hdr != NULL) {
		orig_ak_add_device_udid_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			rw_apply_gsa_identity_to_mreq(mreq, nil, "ak_addDeviceUDID");
		}
	}
}

static void (*orig_ak_add_prov_udid_hdr)(id, SEL);
static void
hook_ak_add_prov_udid_hdr(id self, SEL _cmd)
{
	if (orig_ak_add_prov_udid_hdr != NULL) {
		orig_ak_add_prov_udid_hdr(self, _cmd);
	}
	if (rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		NSMutableURLRequest *mreq = (NSMutableURLRequest *)self;
		NSString *reqUrlStr = mreq.URL.absoluteString;
		if (reqUrlStr != nil && rw_url_wants_aligned_identity(reqUrlStr.UTF8String)) {
			NSString *gsaDevId = nil;
			if (rw_get_cached_gsa_identity(NULL, &gsaDevId, NULL) && gsaDevId.length > 0) {
				[mreq setValue:gsaDevId forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
				if (!rw_url_is_icloud_host_for_proc(g_proc, reqUrlStr.UTF8String) ||
				    __atomic_fetch_add(&g_icloud_align_log_cnt, 1u, __ATOMIC_RELAXED) < 20u) {
					rw_gsa_diag_append("ak_addProvUDID", reqUrlStr.UTF8String, NULL, 0, 1);
				}
			}
		}
	}
}

static void
rw_dict_set_key_ci(NSMutableDictionary *dict, NSString *key, id val)
{
	if (dict == nil || key == nil) {
		return;
	}
	NSMutableArray<NSString *> *dups = nil;
	for (id ek in dict) {
		if ([ek isKindOfClass:[NSString class]] &&
		    [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame &&
		    ![(NSString *)ek isEqualToString:key]) {
			if (dups == nil) {
				dups = [NSMutableArray arrayWithCapacity:2];
			}
			[dups addObject:(NSString *)ek];
		}
	}
	for (NSString *dk in dups) {
		[dict removeObjectForKey:dk];
	}
	if (val != nil) {
		dict[key] = val;
	}
}

/*
 * AppleIDAuthSupport.framework AIASSession GsService2 identity alignment (strictly akd-only).
 * 23G90 akd sends SRP init/complete requests through -[AIASSession requestWithURL:data:clientInfo:...]
 * to https://gsa.apple.com/grandslam/GsService2. Apple GSA enforces that both HTTP headers
 * (X-MMe-Client-Info, X-Mme-Device-Id) and Request.cpd match the ADI provisioning identity from
 * redwood_anisetted (otherwise returning ec=-22410 or ec=-80044). Scoped strictly to g_is_akd +
 * gsa.apple.com/grandslam/... so AppStore/appstored/setup.icloud.com preserve native iOS headers.
 */
static id (*orig_aias_req_with_url)(id, SEL, id, id, id, id, id, id, id, id);
static _Thread_local int t_in_aias_hook = 0;
static uint32_t g_aias_gsa_log_cnt = 0;

static id
hook_aias_request_with_url(id self, SEL _cmd, id url, id data, id clientInfo,
    id proxiedClientInfo, id companionClientInfo, id teamId, id clientId, id additionalHeaders)
{
	id (*orig_fn)(id, SEL, id, id, id, id, id, id, id, id) =
	    __atomic_load_n(&orig_aias_req_with_url, __ATOMIC_ACQUIRE);
	id effData = data;
	id effClientInfo = clientInfo;
	id effAddHdrs = additionalHeaders;

	if (t_in_aias_hook == 0 && g_is_akd && rw_anisette_configured_url() != nil &&
	    [url isKindOfClass:[NSURL class]]) {
		NSString *urlStr = [(NSURL *)url absoluteString];
		if (urlStr != nil && rw_url_is_gsa_host(urlStr.UTF8String)) {
			t_in_aias_hook++;
			NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
			id gsaCi = hdrs[@"X-Redwood-GSA-Client-Info"];
			id gsaDevId = hdrs[@"X-Redwood-GSA-Device-Id"];
			const char *opCstr = NULL;
			if ([data isKindOfClass:[NSDictionary class]]) {
				id oObj = [(NSDictionary *)data objectForKey:@"o"];
				if ([oObj isKindOfClass:[NSString class]]) {
					opCstr = [(NSString *)oObj UTF8String];
				}
			}
			if ([gsaCi isKindOfClass:[NSString class]] && [(NSString *)gsaCi length] > 0 &&
			    [gsaDevId isKindOfClass:[NSString class]] && [(NSString *)gsaDevId length] > 0) {
				effClientInfo = gsaCi;

				NSMutableDictionary *mHdrs = [additionalHeaders isKindOfClass:[NSDictionary class]]
				    ? [(NSDictionary *)additionalHeaders mutableCopy]
				    : [NSMutableDictionary dictionaryWithCapacity:8];
				rw_dict_set_key_ci(mHdrs, @"X-MMe-Client-Info", gsaCi);
				rw_dict_set_key_ci(mHdrs, @"X-Mme-Device-Id", gsaDevId);
				if (mHdrs[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
					rw_dict_set_key_ci(mHdrs, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
				}
				static NSString *const kGsaAniKeys[] = {
					@"X-Apple-I-MD", @"X-Apple-I-MD-M",
					@"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
				};
				for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
					id v = hdrs[kGsaAniKeys[i]];
					if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
						rw_dict_set_key_ci(mHdrs, kGsaAniKeys[i], v);
					}
				}
				effAddHdrs = [mHdrs copy];

				bool hasCpd = false;
				if ([data isKindOfClass:[NSDictionary class]]) {
					NSDictionary *dataDict = (NSDictionary *)data;
					id cpdObj = dataDict[@"cpd"];
					if ([cpdObj isKindOfClass:[NSDictionary class]]) {
						hasCpd = true;
						NSMutableDictionary *mData = [dataDict mutableCopy];
						NSMutableDictionary *mCpd = [(NSDictionary *)cpdObj mutableCopy];
						rw_dict_set_key_ci(mCpd, @"X-Mme-Device-Id", gsaDevId);
						if (mCpd[@"X-MMe-Client-Info"] != nil) {
							rw_dict_set_key_ci(mCpd, @"X-MMe-Client-Info", gsaCi);
						}
						if (mCpd[@"X-Apple-I-Provisioning-Device-Id"] != nil) {
							rw_dict_set_key_ci(mCpd, @"X-Apple-I-Provisioning-Device-Id", gsaDevId);
						}
						for (size_t i = 0; i < sizeof(kGsaAniKeys) / sizeof(kGsaAniKeys[0]); i++) {
							NSString *k = kGsaAniKeys[i];
							id v = hdrs[k];
							if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] == 0) {
								continue;
							}
							if ([k isEqualToString:@"X-Apple-I-MD-RINFO"] &&
							    [mCpd[k] isKindOfClass:[NSNumber class]]) {
								uint64_t rv = rw_anisette_parse_rinfo([(NSString *)v UTF8String]);
								rw_dict_set_key_ci(mCpd, k, @(rv));
							} else {
								rw_dict_set_key_ci(mCpd, k, v);
							}
						}
						mData[@"cpd"] = [mCpd copy];
						effData = [mData copy];
					}
				}
				rw_gsa_diag_append("AIASSession", urlStr.UTF8String, opCstr, hasCpd ? 1 : 0, 1);
				if (__atomic_fetch_add(&g_aias_gsa_log_cnt, 1, __ATOMIC_RELAXED) < 8) {
					rw_log("redwood_store[%s]: AIASSession aligned GSA identity (has_cpd=%d)\n",
					    g_proc, hasCpd ? 1 : 0);
				}
			} else {
				rw_gsa_diag_append("AIASSession", urlStr.UTF8String, opCstr, 0, 0);
			}
			t_in_aias_hook--;
		}
	}
	return orig_fn != NULL
	    ? orig_fn(self, _cmd, url, effData, effClientInfo, proxiedClientInfo,
	          companionClientInfo, teamId, clientId, effAddHdrs)
	    : nil;
}

/*
 * akd: -[AKAppleIDPushHelperService _publicAPSToken] fast-nil guard.
 * 23G90 akd (0x100195ea4 / sub_1001964d8) calls dispatch_sync(_pushServiceQueue, ...) and
 * waits up to AKTimeout (30s) on _apsTokenSemaphore whenever _apsConnection != nil and
 * [_apsConnection publicToken] == nil. Probe [_apsConnection publicToken] on _pushServiceQueue:
 * if non-nil, pass through 100% to orig (zero regression if APNs works); if nil, return nil
 * immediately (identical return value to post-30s timeout without touching AKTimeout).
 */
static NSData *(*orig_ak_public_aps_token)(id, SEL);
static _Thread_local int t_in_ak_aps_probe = 0;
static uint32_t g_ak_aps_skip_log_cnt = 0;

static NSData *
hook_ak_public_aps_token(id self, SEL _cmd)
{
	if (t_in_ak_aps_probe > 0 || self == nil) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	Class cls = object_getClass(self);
	Ivar q_ivar = cls != Nil ? class_getInstanceVariable(cls, "_pushServiceQueue") : NULL;
	Ivar conn_ivar = cls != Nil ? class_getInstanceVariable(cls, "_apsConnection") : NULL;
	bool has_ivars = (q_ivar != NULL && conn_ivar != NULL &&
	    ivar_getOffset(q_ivar) > 0 && ivar_getOffset(conn_ivar) > 0);
	if (!has_ivars) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	id q_obj = object_getIvar(self, q_ivar);
	if (q_obj == nil) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	dispatch_queue_t q = (dispatch_queue_t)q_obj;
	__block bool has_conn = false;
	__block bool has_tok = false;
	SEL pub_sel = sel_registerName("publicToken");

	t_in_ak_aps_probe++;
	const char *cur_lbl = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
	const char *q_lbl = dispatch_queue_get_label(q);
	if (cur_lbl != NULL && q_lbl != NULL && q_lbl[0] != '\0' && strcmp(cur_lbl, q_lbl) == 0) {
		id conn = object_getIvar(self, conn_ivar);
		has_conn = (conn != nil);
		if (conn != nil && [conn respondsToSelector:pub_sel]) {
			NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
			has_tok = (tok != nil);
		}
	} else {
		dispatch_sync(q, ^{
			id conn = object_getIvar(self, conn_ivar);
			has_conn = (conn != nil);
			if (conn != nil && [conn respondsToSelector:pub_sel]) {
				NSData *tok = ((NSData *(*)(id, SEL))objc_msgSend)(conn, pub_sel);
				has_tok = (tok != nil);
			}
		});
	}
	t_in_ak_aps_probe--;

	if (rw_akd_aps_token_decide(false, true, true, has_conn, has_tok) == RW_APS_ACTION_PASSTHROUGH) {
		return orig_ak_public_aps_token != NULL ? orig_ak_public_aps_token(self, _cmd) : nil;
	}
	if (__atomic_fetch_add(&g_ak_aps_skip_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
		rw_log("redwood_store[akd]: _publicAPSToken fast-nil (conn=%d, skip 30s APSTokenPopulate wait)\n",
		    has_conn ? 1 : 0);
	}
	return nil;
}

