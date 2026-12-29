// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 4C: appstored Plaintext .ipa DownloadDispatch Compat (Path B, Wave 9+11)
 * Strictly scoped to g_is_appstored + active loopback redwood_anisetted.
 * When iOS buyProduct returns FairPlay dp_info ("hi32"), transparently fetches
 * a non-dpInfo plaintext universal .ipa using session-bound GUID (matching
 * appstored's winning buyProduct / AMSDevice.deviceGUID), full allowlisted
 * winning auth headers (X-Token, X-Dsid, iCloud-DSID, X-Apple-ADSID,
 * X-Apple-GS-Token*, Store AMD, general ADI X-Apple-I-MD*), and unpolluted
 * winning buyProduct Cookie header across a 6-stage upstream waterfall:
 *   1. DownloadDispatch ent/download (Configurator/2.21 + paired kbsync/tail4 serial)
 *   2. volumeStoreDownloadProduct on account's exact pod (pXX-buy.itunes.apple.com)
 *   3. DownloadDispatch /r/redownload (appExtVrsId)
 *   4. DownloadDispatch /up/updateProduct (appExtVrsId, when evid > 0)
 *   5. ConfiguratorBuy MZFinance.woa/wa/buyProduct (STDRDL + sapd ActionSignature)
 *   6. ClonedAppStoreBuy (appstored's exact winning buyProduct URL/UA/auth/cookie + needDiv=0)
 * Updates AppPackage->_propertyValues so stock appstored skips DecryptDataConsumer
 * and StreamingUnzipService extracts natively via non-streamable ZIP passthrough.
 * ============================================================================ */

#define RW_DD_CONFIGURATOR_UA \
	"Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
#define RW_DD_DOWNLOAD_DISPATCH_URL \
	"https://downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download"
#define RW_DD_VOLUME_STORE_PATH \
	"/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
#define RW_DD_REDOWNLOAD_URL \
	"https://downloaddispatch.itunes.apple.com/r/redownload"
#define RW_DD_UPDATE_PRODUCT_URL \
	"https://downloaddispatch.itunes.apple.com/up/updateProduct"
#define RW_DD_FINANCE_BUY_PRODUCT_PATH \
	"/WebObjects/MZFinance.woa/wa/buyProduct"
#define RW_DD_BUY_PRODUCT_PATH \
	"/WebObjects/MZBuy.woa/wa/buyProduct"
#define RW_DD_DEFAULT_BUY_HOST "p25-buy.itunes.apple.com"

@interface RWDDNoRedirectDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation RWDDNoRedirectDelegate
- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler
{
	(void)session;
	(void)task;
	(void)response;
	(void)request;
	if (completionHandler != nil) {
		completionHandler(nil);
	}
}
@end

static pthread_mutex_t g_dd_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSString *, NSString *> *g_dd_cookies = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_buy_cookies = nil;
static NSString *g_dd_xtoken = nil;
static NSString *g_dd_buy_xtoken = nil;
static NSString *g_dd_adsid = nil;
static NSString *g_dd_storefront = nil;
static uint64_t g_dd_dsid = 0ULL;
static NSString *g_dd_buy_host = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_win_buy_hdrs = nil;
static NSMutableDictionary<NSString *, NSString *> *g_dd_win_buy_all_hdrs = nil;
static NSDictionary *g_dd_win_buy_body = nil;
static id g_dd_win_buy_bag = nil;
static NSString *g_dd_win_buy_cookie_raw = nil;
static NSString *g_dd_win_buy_ua = nil;
static NSString *g_dd_win_buy_url = nil;
static NSString *g_dd_win_buy_guid = nil;
static NSString *g_dd_win_buy_guid_raw = nil;
static NSString *g_dd_win_buy_hdr_names = nil;
static NSString *g_dd_win_buy_body_keys = nil;
static NSString *g_dd_win_buy_thin_hdrs = nil;
static NSString *g_dd_win_buy_resp_summary = nil;
static _Thread_local int t_in_dd_fetch = 0;

static void
rw_dd_capture_purchase_bag(id bag)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || bag == nil) {
		return;
	}
	pthread_mutex_lock(&g_dd_cache_mu);
	g_dd_win_buy_bag = bag;
	pthread_mutex_unlock(&g_dd_cache_mu);
}

static bool
rw_dd_cookie_name_valid(const char *s)
{
	if (!rw_dd_header_value_safe(s, 256u)) {
		return false;
	}
	for (size_t i = 0u; s[i] != '\0'; i++) {
		char c = s[i];
		if (c == '=' || c == ';' || c == ',' || c == ' ' || c == '\t') {
			return false;
		}
	}
	return true;
}

static bool
rw_dd_cookie_val_valid(const char *s)
{
	if (s == NULL) {
		return false;
	}
	size_t len = 0u;
	for (; s[len] != '\0'; len++) {
		unsigned char c = (unsigned char)s[len];
		if (len >= 8192u || c < 0x20u || c == 0x7fu || c == ';') {
			return false;
		}
	}
	return true;
}

static void
rw_dd_store_cookie_pair(NSMutableDictionary<NSString *, NSString *> *dst, NSString *name, NSString *val)
{
	if (dst == nil || name == nil || val == nil) {
		return;
	}
	if (dst.count >= 128 && dst[name] == nil) {
		return;
	}
	const char *ns = name.UTF8String;
	const char *vs = val.UTF8String;
	if (!rw_dd_cookie_name_valid(ns) || !rw_dd_cookie_val_valid(vs)) {
		return;
	}
	dst[name] = val;
}

static void
rw_dd_merge_cookie_header(NSMutableDictionary<NSString *, NSString *> *dst, NSString *hdr)
{
	if (dst == nil || ![hdr isKindOfClass:[NSString class]] || hdr.length == 0 || hdr.length > 65536) {
		return;
	}
	NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
	NSArray<NSString *> *parts = [hdr componentsSeparatedByString:@";"];
	for (NSString *part in parts) {
		NSString *trimmed = [part stringByTrimmingCharactersInSet:ws];
		NSRange eq = [trimmed rangeOfString:@"="];
		if (eq.location == NSNotFound || eq.location == 0) {
			continue;
		}
		NSString *k = [[trimmed substringToIndex:eq.location] stringByTrimmingCharactersInSet:ws];
		NSString *v = [[trimmed substringFromIndex:eq.location + 1] stringByTrimmingCharactersInSet:ws];
		rw_dd_store_cookie_pair(dst, k, v);
	}
}

static bool
rw_dd_cookie_not_expired(NSHTTPCookie *c, NSDate *now)
{
	if (c == nil) {
		return false;
	}
	NSDate *exp = c.expiresDate;
	if (exp != nil && [exp compare:now] != NSOrderedDescending) {
		return false;
	}
	return true;
}

static void
rw_dd_merge_cookie_collection(NSMutableDictionary<NSString *, NSString *> *dst, id obj,
    const char *filterTargetHost)
{
	if (dst == nil || obj == nil) {
		return;
	}
	NSDate *now = [NSDate date];
	if ([obj isKindOfClass:[NSArray class]]) {
		for (id elem in (NSArray *)obj) {
			if ([elem isKindOfClass:[NSHTTPCookie class]]) {
				NSHTTPCookie *c = (NSHTTPCookie *)elem;
				if (!rw_dd_cookie_not_expired(c, now)) {
					continue;
				}
				if (filterTargetHost != NULL &&
				    !rw_dd_cookie_domain_matches_host(c.domain.UTF8String, filterTargetHost)) {
					continue;
				}
				rw_dd_store_cookie_pair(dst, c.name, c.value);
			}
		}
	} else if ([obj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = (NSDictionary *)obj;
		for (id k in d) {
			id v = d[k];
			if ([v isKindOfClass:[NSHTTPCookie class]]) {
				NSHTTPCookie *c = (NSHTTPCookie *)v;
				if (!rw_dd_cookie_not_expired(c, now)) {
					continue;
				}
				if (filterTargetHost != NULL &&
				    !rw_dd_cookie_domain_matches_host(c.domain.UTF8String, filterTargetHost)) {
					continue;
				}
				rw_dd_store_cookie_pair(dst, c.name, c.value);
			} else if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
				rw_dd_store_cookie_pair(dst, (NSString *)k, (NSString *)v);
			}
		}
	}
}

static void
rw_dd_set_header_ci(NSMutableDictionary<NSString *, NSString *> *dict, NSString *key, NSString *val)
{
	if (dict == nil || key == nil) {
		return;
	}
	NSMutableArray<NSString *> *dups = nil;
	for (NSString *ek in dict) {
		if ([ek caseInsensitiveCompare:key] == NSOrderedSame && ![ek isEqualToString:key]) {
			if (dups == nil) {
				dups = [NSMutableArray arrayWithCapacity:2];
			}
			[dups addObject:ek];
		}
	}
	for (NSString *dk in dups) {
		[dict removeObjectForKey:dk];
	}
	if (val != nil && val.length > 0) {
		dict[key] = val;
	} else {
		[dict removeObjectForKey:key];
	}
}

static NSString *
rw_dd_collect_safe_key_csv(NSArray *keys, bool (*filter_fn)(const char *))
{
	if (keys.count == 0) {
		return nil;
	}
	NSArray *sorted = [keys sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
		NSString *sa = [a isKindOfClass:[NSString class]] ? (NSString *)a : @"";
		NSString *sb = [b isKindOfClass:[NSString class]] ? (NSString *)b : @"";
		return [sa caseInsensitiveCompare:sb];
	}];
	char buf[320] = "";
	size_t pos = 0u;
	size_t skipped = 0u;
	for (id k in sorted) {
		if (![k isKindOfClass:[NSString class]]) {
			skipped++;
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		char clean[64];
		if (ks == NULL || !rw_dd_sanitize_key_name(ks, clean, sizeof(clean))) {
			skipped++;
			continue;
		}
		if (filter_fn != NULL && !filter_fn(clean)) {
			continue;
		}
		size_t kl = strlen(clean);
		if (pos + kl + 2u < sizeof(buf) - 12u) {
			if (pos > 0u) {
				buf[pos++] = ',';
			}
			memcpy(buf + pos, clean, kl);
			pos += kl;
			buf[pos] = '\0';
		} else {
			skipped++;
		}
	}
	if (skipped > 0u && pos < sizeof(buf) - 10u) {
		snprintf(buf + pos, sizeof(buf) - pos, "%s+%zu", pos > 0u ? "," : "", skipped);
	}
	return (buf[0] != '\0') ? [NSString stringWithUTF8String:buf] : nil;
}

static void rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus);
static void rw_fp_maybe_trigger_auto_enroll(uint64_t dsid, NSString *xToken, NSString *buyHost, NSString *storefront);

static void
rw_dd_capture_request_headers(id req)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || req == nil || ![req isKindOfClass:[NSURLRequest class]]) {
		return;
	}
	NSURLRequest *urlReq = (NSURLRequest *)req;
	NSURL *reqURL = urlReq.URL;
	NSString *host = reqURL.host;
	if (host == nil || !rw_dd_cookie_host_allowed(host.UTF8String)) {
		return;
	}
	bool isBuyHost = rw_dd_is_buy_host(host.UTF8String);
	bool isDdHost = rw_dd_str_eq_ci(host.UTF8String, "downloaddispatch.itunes.apple.com");
	NSString *path = reqURL.path;
	bool isBuyProduct = isBuyHost && path != nil && rw_dd_is_buy_product_path(path.UTF8String);
	bool isBuyOrDl = (isBuyHost || isDdHost) && path != nil && rw_dd_is_download_capture_path(path.UTF8String);
	NSDictionary<NSString *, NSString *> *hdrs = urlReq.allHTTPHeaderFields;

	NSString *parsedWinURL = nil;
	NSString *parsedWinGuid = nil;
	NSString *parsedWinGuidRaw = nil;
	NSString *parsedWinHdrNames = nil;
	NSString *parsedWinThinNames = nil;
	NSString *parsedWinBodyKeys = nil;
	NSDictionary *parsedWinBody = nil;
	if (isBuyOrDl) {
		if (isBuyProduct) {
			NSString *candURL = [NSString stringWithFormat:@"https://%@%@", [host lowercaseString], path];
			if (rw_dd_redirect_url_allowed(candURL.UTF8String, NULL, 0u)) {
				parsedWinURL = candURL;
			}
		}
		NSURLComponents *comps = [NSURLComponents componentsWithURL:reqURL resolvingAgainstBaseURL:NO];
		for (NSURLQueryItem *qi in comps.queryItems) {
			if ([qi.name isKindOfClass:[NSString class]] &&
			    [qi.name caseInsensitiveCompare:@"guid"] == NSOrderedSame &&
			    [qi.value isKindOfClass:[NSString class]]) {
				if (rw_dd_header_value_safe(qi.value.UTF8String, 64u)) {
					parsedWinGuidRaw = [qi.value copy];
				}
				char cleanG[41] = "";
				if (rw_dd_parse_hw_tail4_hex(qi.value.UTF8String, NULL, cleanG, NULL)) {
					parsedWinGuid = [NSString stringWithUTF8String:cleanG];
				}
				break;
			}
		}
		if (hdrs.count > 0) {
			parsedWinHdrNames = rw_dd_collect_safe_key_csv([hdrs allKeys], NULL);
			parsedWinThinNames = rw_dd_collect_safe_key_csv([hdrs allKeys], rw_dd_is_thinning_header);
		}
		NSData *body = urlReq.HTTPBody;
		if (body.length > 0 && body.length <= 262144) {
			id pl = [NSPropertyListSerialization propertyListWithData:body
			                                                  options:NSPropertyListImmutable
			                                                   format:NULL
			                                                    error:nil];
			if ([pl isKindOfClass:[NSDictionary class]]) {
				NSDictionary *bd = (NSDictionary *)pl;
				if (bd.count <= 64) {
					parsedWinBody = [bd copy];
				}
				parsedWinBodyKeys = rw_dd_collect_safe_key_csv([bd allKeys], NULL);
				if ([bd[@"guid"] isKindOfClass:[NSString class]]) {
					NSString *bg = (NSString *)bd[@"guid"];
					if (parsedWinGuidRaw == nil && rw_dd_header_value_safe(bg.UTF8String, 64u)) {
						parsedWinGuidRaw = [bg copy];
					}
					if (parsedWinGuid == nil) {
						char cleanG[41] = "";
						if (rw_dd_parse_hw_tail4_hex(bg.UTF8String, NULL, cleanG, NULL)) {
							parsedWinGuid = [NSString stringWithUTF8String:cleanG];
						}
					}
				}
			}
		}
	}

	pthread_mutex_lock(&g_dd_cache_mu);
	if (g_dd_cookies == nil) {
		g_dd_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_buy_cookies == nil) {
		g_dd_buy_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_win_buy_hdrs == nil) {
		g_dd_win_buy_hdrs = [NSMutableDictionary dictionaryWithCapacity:16];
	}
	if (g_dd_win_buy_all_hdrs == nil) {
		g_dd_win_buy_all_hdrs = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (isBuyHost) {
		g_dd_buy_host = [host lowercaseString];
	}
	if (isBuyOrDl) {
		if (parsedWinURL.length > 0) {
			g_dd_win_buy_url = parsedWinURL;
		}
		if (parsedWinGuid.length > 0) {
			g_dd_win_buy_guid = parsedWinGuid;
		}
		if (parsedWinGuidRaw.length > 0) {
			g_dd_win_buy_guid_raw = parsedWinGuidRaw;
		}
		if (parsedWinHdrNames.length > 0 &&
		    (g_dd_win_buy_hdr_names == nil || parsedWinHdrNames.length >= g_dd_win_buy_hdr_names.length)) {
			g_dd_win_buy_hdr_names = parsedWinHdrNames;
		}
		if (parsedWinThinNames.length > 0) {
			g_dd_win_buy_thin_hdrs = parsedWinThinNames;
		}
		if (parsedWinBody.count > 0 && (isBuyProduct || parsedWinBody[@"salableAdamId"] != nil)) {
			g_dd_win_buy_body = parsedWinBody;
			if (parsedWinBodyKeys.length > 0) {
				g_dd_win_buy_body_keys = parsedWinBodyKeys;
			}
		}
	}
	int sawRawCk = 0, sawGsTok = 0;
	for (NSString *k in hdrs) {
		id vo = hdrs[k];
		if (![k isKindOfClass:[NSString class]] || ![vo isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *v = (NSString *)vo;
		if ([k caseInsensitiveCompare:@"Cookie"] == NSOrderedSame) {
			rw_dd_merge_cookie_header(g_dd_cookies, v);
			if (isBuyHost || isDdHost) {
				rw_dd_merge_cookie_header(g_dd_buy_cookies, v);
				if (isBuyOrDl && rw_dd_header_value_safe(v.UTF8String, 65536u) &&
				    rw_dd_should_overwrite_buy_cookie(isBuyHost, g_dd_win_buy_cookie_raw.length > 0)) {
					g_dd_win_buy_cookie_raw = [v copy];
					sawRawCk = 1;
				}
			}
		} else if ([k caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame) {
			if (isBuyOrDl && rw_dd_header_value_safe(v.UTF8String, 512u)) {
				g_dd_win_buy_ua = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Token"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				g_dd_xtoken = [v copy];
				if (isBuyHost || isDdHost) {
					g_dd_buy_xtoken = [v copy];
				}
			}
		} else if ([k caseInsensitiveCompare:@"X-Apple-ADSID"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 128u)) {
				g_dd_adsid = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Apple-Store-Front"] == NSOrderedSame) {
			if (rw_dd_header_value_safe(v.UTF8String, 64u)) {
				g_dd_storefront = [v copy];
			}
		} else if ([k caseInsensitiveCompare:@"X-Dsid"] == NSOrderedSame ||
		           [k caseInsensitiveCompare:@"iCloud-DSID"] == NSOrderedSame) {
			uint64_t parsed = 0ULL;
			if (rw_anisette_parse_u64_strict(v.UTF8String, &parsed)) {
				if (g_dd_dsid != 0ULL && parsed != g_dd_dsid) {
					[g_dd_cookies removeAllObjects];
					[g_dd_buy_cookies removeAllObjects];
					[g_dd_win_buy_hdrs removeAllObjects];
					[g_dd_win_buy_all_hdrs removeAllObjects];
					g_dd_win_buy_body = nil;
					g_dd_xtoken = nil;
					g_dd_buy_xtoken = nil;
					g_dd_win_buy_cookie_raw = nil;
				}
				g_dd_dsid = parsed;
			}
		}
		if ([k caseInsensitiveCompare:@"X-Apple-GS-Token"] == NSOrderedSame && v.length > 0) {
			sawGsTok = 1;
		}
		if (isBuyOrDl && rw_dd_is_cloneable_auth_header(k.UTF8String) &&
		    rw_dd_header_value_safe(v.UTF8String, 4096u) &&
		    (g_dd_win_buy_hdrs.count < 128 || g_dd_win_buy_hdrs[k] != nil)) {
			rw_dd_set_header_ci(g_dd_win_buy_hdrs, k, [v copy]);
		}
		if (isBuyOrDl && rw_dd_is_cloneable_buy_header(k.UTF8String) &&
		    rw_dd_header_value_safe(v.UTF8String, 4096u) &&
		    (g_dd_win_buy_all_hdrs.count < 128 || g_dd_win_buy_all_hdrs[k] != nil)) {
			rw_dd_set_header_ci(g_dd_win_buy_all_hdrs, k, [v copy]);
		}
	}
	uint64_t snapEnrollDsid = g_dd_dsid;
	NSString *snapEnrollTok = (g_dd_buy_xtoken.length > 0) ? g_dd_buy_xtoken : g_dd_xtoken;
	NSString *snapEnrollHost = g_dd_buy_host;
	NSString *snapEnrollSf = g_dd_storefront;
	pthread_mutex_unlock(&g_dd_cache_mu);
	if (isBuyHost && snapEnrollDsid > 0ULL && snapEnrollTok.length > 0) {
		rw_fp_maybe_trigger_auto_enroll(snapEnrollDsid, snapEnrollTok, snapEnrollHost, snapEnrollSf);
	}
	if (isBuyHost || isDdHost) {
		rw_log("redwood_store[appstored]: captured req host=%.48s path=%.64s is_dl=%d ck=%d gs=%d hdrs=%lu body_keys=%.80s\n",
		    host.UTF8String,
		    path != nil ? path.UTF8String : "none",
		    isBuyOrDl ? 1 : 0, sawRawCk, sawGsTok,
		    (unsigned long)hdrs.count,
		    parsedWinBodyKeys != nil ? parsedWinBodyKeys.UTF8String : "none");
	}
}

static pthread_mutex_t g_fp_enroll_trig_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_fp_enroll_done_dsid = 0ULL;
static uint64_t g_fp_enroll_last_dsid = 0ULL;
static int64_t  g_fp_enroll_last_ms = 0LL;

static void
rw_fp_maybe_trigger_auto_enroll(uint64_t dsid, NSString *xToken, NSString *buyHost, NSString *storefront)
{
	NSString *baseStr = rw_anisette_configured_url();
	bool loopback = (baseStr != nil && rw_anisette_is_loopback_url(baseStr.UTF8String));
	bool armed = (access("/private/var/containers/Bundle/Application/.rw_fpdec_armed", F_OK) == 0);
	bool has_tok = (xToken != nil && xToken.length > 0 && xToken.length <= 4096);
	int64_t now_ms = rw_monotonic_ms();

	pthread_mutex_lock(&g_fp_enroll_trig_mu);
	bool go = rw_fp_should_auto_enroll(
	    g_is_appstored, loopback, armed, dsid, has_tok,
	    g_fp_enroll_done_dsid, g_fp_enroll_last_dsid, now_ms, g_fp_enroll_last_ms);
	if (go) {
		g_fp_enroll_last_dsid = dsid;
		g_fp_enroll_last_ms = now_ms;
	}
	pthread_mutex_unlock(&g_fp_enroll_trig_mu);
	if (!go) {
		return;
	}

	NSString *baseCopy = [baseStr copy];
	NSString *tokCopy = [xToken copy];
	NSString *sfCopy = (storefront != nil && storefront.length > 0) ? [storefront copy] : nil;
	char podBuf[16] = "";
	if (buyHost != nil && buyHost.UTF8String != NULL) {
		rw_dd_extract_pod_tag(buyHost.UTF8String, podBuf, sizeof(podBuf));
	}
	NSString *podCopy = (podBuf[0] != '\0' && strcmp(podBuf, "none") != 0)
	    ? [NSString stringWithUTF8String:podBuf] : nil;

	dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
		@autoreleasepool {
			NSString *trimmed = [baseCopy stringByTrimmingCharactersInSet:
			    [NSCharacterSet characterSetWithCharactersInString:@"/"]];
			NSURL *url = [NSURL URLWithString:[trimmed stringByAppendingString:@"/v1/fairplay/auto_enroll"]];
			if (url == nil) return;

			NSMutableDictionary *payload = [@{
				@"dsid": @(dsid),
				@"x_token": tokCopy,
			} mutableCopy];
			if (podCopy.length > 0) payload[@"pod"] = podCopy;
			if (sfCopy.length > 0) payload[@"storefront"] = sfCopy;
			NSData *body = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
			if (body.length == 0) return;

			NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
			req.HTTPMethod = @"POST";
			req.HTTPBody = body;
			[req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
			[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

			long status = 0;
			NSData *resp = rw_sync_http_request(rw_sapd_session(), req, 28, 16384u, &status, NULL);
			if (status == 200 || status == 409) {
				pthread_mutex_lock(&g_fp_enroll_trig_mu);
				g_fp_enroll_done_dsid = dsid;
				pthread_mutex_unlock(&g_fp_enroll_trig_mu);
			}
			rw_log("redwood_store[appstored]: zero-VM fp auto_enroll dsid=%llu pod=%.12s http=%ld bytes=%lu\n",
			    (unsigned long long)dsid,
			    podCopy != nil ? podCopy.UTF8String : "default",
			    status, (unsigned long)resp.length);
		}
	});
}

static void
rw_dd_capture_response_cookies(id result)
{
	if (!g_is_appstored || t_in_dd_fetch > 0 || result == nil) {
		return;
	}
	/* Capture final wire headers added by AMSURLSession _prepareRequest:logUUID: */
	if ([result respondsToSelector:@selector(task)]) {
		id taskObj = ((id (*)(id, SEL))objc_msgSend)(result, @selector(task));
		if (taskObj != nil) {
			if ([taskObj respondsToSelector:@selector(originalRequest)]) {
				rw_dd_capture_request_headers(
				    ((id (*)(id, SEL))objc_msgSend)(taskObj, @selector(originalRequest)));
			}
			if ([taskObj respondsToSelector:@selector(currentRequest)]) {
				rw_dd_capture_request_headers(
				    ((id (*)(id, SEL))objc_msgSend)(taskObj, @selector(currentRequest)));
			}
		}
	}
	if (![result respondsToSelector:@selector(response)]) {
		return;
	}
	id respObj = ((id (*)(id, SEL))objc_msgSend)(result, @selector(response));
	if (![respObj isKindOfClass:[NSHTTPURLResponse class]]) {
		return;
	}
	NSHTTPURLResponse *httpResp = (NSHTTPURLResponse *)respObj;
	NSURL *u = httpResp.URL;
	if (u == nil || u.host == nil || !rw_dd_cookie_host_allowed(u.host.UTF8String)) {
		return;
	}
	bool isBuyHost = rw_dd_is_buy_host(u.host.UTF8String);
	NSDictionary *fields = httpResp.allHeaderFields;
	if (![fields isKindOfClass:[NSDictionary class]] || fields.count == 0) {
		return;
	}
	NSArray<NSHTTPCookie *> *cookies = [NSHTTPCookie cookiesWithResponseHeaderFields:fields forURL:u];
	NSString *podHost = nil;
	NSString *respSf = nil;
	for (id rk in fields) {
		if (![rk isKindOfClass:[NSString class]]) {
			continue;
		}
		NSString *ks = (NSString *)rk;
		id rv = fields[rk];
		if (![rv isKindOfClass:[NSString class]]) {
			continue;
		}
		if ([ks caseInsensitiveCompare:@"pod"] == NSOrderedSame) {
			char pbuf[64] = "";
			if (rw_dd_build_pod_buy_host([(NSString *)rv UTF8String], pbuf, sizeof(pbuf))) {
				podHost = [NSString stringWithUTF8String:pbuf];
			}
		} else if ([ks caseInsensitiveCompare:@"X-Set-Apple-Store-Front"] == NSOrderedSame) {
			if (rw_dd_header_value_safe([(NSString *)rv UTF8String], 64u)) {
				respSf = [(NSString *)rv copy];
			}
		}
	}

	pthread_mutex_lock(&g_dd_cache_mu);
	if (g_dd_cookies == nil) {
		g_dd_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (g_dd_buy_cookies == nil) {
		g_dd_buy_cookies = [NSMutableDictionary dictionaryWithCapacity:24];
	}
	if (cookies.count > 0) {
		rw_dd_merge_cookie_collection(g_dd_cookies, cookies, NULL);
		if (isBuyHost) {
			rw_dd_merge_cookie_collection(g_dd_buy_cookies, cookies, NULL);
		}
	}
	if (podHost != nil) {
		g_dd_buy_host = podHost;
	} else if (isBuyHost) {
		g_dd_buy_host = [u.host lowercaseString];
	}
	if (respSf != nil) {
		g_dd_storefront = respSf;
	}
	pthread_mutex_unlock(&g_dd_cache_mu);
	if (isBuyHost && u.path != nil && rw_dd_is_buy_product_path(u.path.UTF8String) &&
	    [result respondsToSelector:sel_registerName("data")]) {
		NSData *respBody = ((NSData *(*)(id, SEL))objc_msgSend)(result, sel_registerName("data"));
		if ([respBody isKindOfClass:[NSData class]] && respBody.length > 0 && respBody.length <= 2 * 1024 * 1024) {
			rw_dd_capture_buy_resp_diag(respBody, httpResp.statusCode);
		}
	}
}

static NSURLSession *
rw_dd_session(void)
{
	static NSURLSession *session = nil;
	static RWDDNoRedirectDelegate *delegate = nil;
	static dispatch_once_t onceToken;

	dispatch_once(&onceToken, ^{
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.timeoutIntervalForRequest = 10.0;
		cfg.timeoutIntervalForResource = 12.0;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.HTTPShouldSetCookies = NO;
		cfg.HTTPCookieStorage = nil;
		cfg.URLCredentialStorage = nil;
		cfg.URLCache = nil;
		cfg.HTTPShouldUsePipelining = NO;
		cfg.HTTPMaximumConnectionsPerHost = 4;
		delegate = [[RWDDNoRedirectDelegate alloc] init];
		session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
	});
	return session;
}

static id
rw_get_ivar_obj(id obj, const char *ivar_name)
{
	if (obj == nil || ivar_name == NULL) {
		return nil;
	}
	Class cls = object_getClass(obj);
	Ivar iv = (cls != Nil) ? class_getInstanceVariable(cls, ivar_name) : NULL;
	if (iv == NULL || ivar_getOffset(iv) <= 0) {
		return nil;
	}
	return object_getIvar(obj, iv);
}

static uint64_t
rw_obj_to_u64(id obj)
{
	if ([obj isKindOfClass:[NSNumber class]]) {
		long long sv = [(NSNumber *)obj longLongValue];
		return (sv > 0) ? (uint64_t)sv : 0ULL;
	}
	if ([obj isKindOfClass:[NSString class]]) {
		uint64_t v = 0ULL;
		if (rw_anisette_parse_u64_strict([(NSString *)obj UTF8String], &v)) {
			return v;
		}
	}
	return 0ULL;
}

static id
rw_dd_find_itunes_account(uint64_t dsid)
{
	Class storeCls = objc_getClass("ACAccountStore");
	if (storeCls == Nil) {
		return nil;
	}
	SEL sharedSel = sel_registerName("ams_sharedAccountStore");
	if (![(id)storeCls respondsToSelector:sharedSel]) {
		return nil;
	}
	id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
	if (store == nil) {
		return nil;
	}
	if (dsid > 0ULL) {
		SEL byDsidSel = sel_registerName("ams_iTunesAccountWithDSID:");
		if ([store respondsToSelector:byDsidSel]) {
			id acct = ((id (*)(id, SEL, id))objc_msgSend)(store, byDsidSel, @(dsid));
			if (acct != nil) {
				return acct;
			}
		}
	}
	SEL activeSel = sel_registerName("ams_activeiTunesAccount");
	if ([store respondsToSelector:activeSel]) {
		return ((id (*)(id, SEL))objc_msgSend)(store, activeSel);
	}
	return nil;
}

/*
 * Resolve genuine Store X-Token (passwordToken) matching 23G90
 * -[NSMutableURLRequest(AppleMediaServices) ams_addXTokenHeaderWithAccount:] (0x193ab2a68):
 *   1. Wire-captured X-Token from appstored's own *-buy.itunes.apple.com request
 *   2. -[ACAccount ams_secureToken] (Keychain secure token, NEVER raw account password!)
 *   3. -[ACAccountStore ams_secureTokenForAccount:]
 *   4. Any wire-captured *.itunes.apple.com X-Token
 */
static NSString *
rw_dd_resolve_secure_token(id acct, NSString *buyXtok, NSString *anyXtok, const char **srcOut)
{
	if (srcOut != NULL) {
		*srcOut = "none";
	}
	if (buyXtok.length > 0 && rw_dd_header_value_safe(buyXtok.UTF8String, 4096u)) {
		if (srcOut != NULL) *srcOut = "buy_hdr";
		return buyXtok;
	}
	if (acct != nil) {
		SEL secSel = sel_registerName("ams_secureToken");
		if ([acct respondsToSelector:secSel]) {
			id tok = ((id (*)(id, SEL))objc_msgSend)(acct, secSel);
			if ([tok isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)tok UTF8String], 4096u)) {
				if (srcOut != NULL) *srcOut = "sec_tok";
				return (NSString *)tok;
			}
		}
		Class storeCls = objc_getClass("ACAccountStore");
		SEL sharedSel = sel_registerName("ams_sharedAccountStore");
		SEL storeSecSel = sel_registerName("ams_secureTokenForAccount:");
		if (storeCls != Nil && [(id)storeCls respondsToSelector:sharedSel]) {
			id store = ((id (*)(id, SEL))objc_msgSend)((id)storeCls, sharedSel);
			if (store != nil && [store respondsToSelector:storeSecSel]) {
				id tok = ((id (*)(id, SEL, id))objc_msgSend)(store, storeSecSel, acct);
				if ([tok isKindOfClass:[NSString class]] &&
				    rw_dd_header_value_safe([(NSString *)tok UTF8String], 4096u)) {
					if (srcOut != NULL) *srcOut = "store_sec";
					return (NSString *)tok;
				}
			}
		}
	}
	if (anyXtok.length > 0 && rw_dd_header_value_safe(anyXtok.UTF8String, 4096u)) {
		if (srcOut != NULL) *srcOut = "any_hdr";
		return anyXtok;
	}
	return nil;
}

static NSString *
rw_dd_build_cookie_header_for_host(id acct, NSString *targetHost,
    NSDictionary<NSString *, NSString *> *genCookies,
    NSDictionary<NSString *, NSString *> *buyCookies,
    NSMutableDictionary<NSString *, NSString *> *outMap,
    size_t *countOut, bool *hasMzAtOut)
{
	NSMutableDictionary<NSString *, NSString *> *m = (outMap != nil)
	    ? outMap : [NSMutableDictionary dictionaryWithCapacity:24];
	[m removeAllObjects];
	const char *hostC = (targetHost != nil) ? targetHost.UTF8String : "downloaddispatch.itunes.apple.com";
	NSURL *targetURL = [NSURL URLWithString:[NSString stringWithFormat:@"https://%s/", hostC]];
	NSURL *buyRootURL = [NSURL URLWithString:@"https://buy.itunes.apple.com/"];

	NSHTTPCookieStorage *cs = [NSHTTPCookieStorage sharedHTTPCookieStorage];
	if (cs != nil) {
		if (buyRootURL != nil) {
			rw_dd_merge_cookie_collection(m, [cs cookiesForURL:buyRootURL], hostC);
		}
		if (targetURL != nil) {
			rw_dd_merge_cookie_collection(m, [cs cookiesForURL:targetURL], hostC);
		}
	}
	if (acct != nil) {
		SEL cAllSel = sel_registerName("ams_cookies");
		if ([acct respondsToSelector:cAllSel]) {
			rw_dd_merge_cookie_collection(m, ((id (*)(id, SEL))objc_msgSend)(acct, cAllSel), hostC);
		}
		SEL cUrlSel = sel_registerName("ams_cookiesForURL:");
		if ([acct respondsToSelector:cUrlSel]) {
			if (buyRootURL != nil) {
				rw_dd_merge_cookie_collection(m,
				    ((id (*)(id, SEL, id))objc_msgSend)(acct, cUrlSel, buyRootURL), hostC);
			}
			if (targetURL != nil) {
				rw_dd_merge_cookie_collection(m,
				    ((id (*)(id, SEL, id))objc_msgSend)(acct, cUrlSel, targetURL), hostC);
			}
		}
	}
	if (genCookies != nil) {
		for (NSString *k in genCookies) {
			rw_dd_store_cookie_pair(m, k, genCookies[k]);
		}
	}
	if (buyCookies != nil) {
		for (NSString *k in buyCookies) {
			rw_dd_store_cookie_pair(m, k, buyCookies[k]);
		}
	}

	bool hasMzAt = false;
	NSMutableString *hdr = [NSMutableString stringWithCapacity:512];
	for (NSString *k in m) {
		if (rw_dd_is_mzat_cookie_name(k.UTF8String)) {
			hasMzAt = true;
		}
		if (hdr.length > 0) {
			[hdr appendString:@"; "];
		}
		[hdr appendFormat:@"%@=%@", k, m[k]];
	}
	if (countOut != NULL) *countOut = (size_t)m.count;
	if (hasMzAtOut != NULL) *hasMzAtOut = hasMzAt;
	return hdr;
}

static NSString *
rw_dd_sign_request(NSMutableURLRequest *req, NSData *xmlBody, id bag,
    rw_dd_sign_mode_t mode, const char **sigUsedOut)
{
	if (sigUsedOut != NULL) {
		*sigUsedOut = "none";
	}
	if (mode == RW_DD_SIGN_NONE || req == nil || xmlBody.length == 0) {
		return nil;
	}
	const char *amsMissTag = NULL;
	if (mode == RW_DD_SIGN_AMS_BAG && bag != nil) {
		Class mescalCls = objc_getClass("AMSMescal");
		SEL reqSigSel = sel_registerName("signaturePromiseFromRequest:type:bag:");
		if (mescalCls == Nil || ![(id)mescalCls respondsToSelector:reqSigSel]) {
			amsMissTag = "sha1_20(nosel)";
		} else {
			id prom = ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
			    (id)mescalCls, reqSigSel, req, (NSInteger)1, bag);
			if (prom != nil && [prom respondsToSelector:sel_registerName("addFinishBlock:")]) {
				__block NSString *sigStr = nil;
				__block long errCode = 0;
				__block bool sawErr = false;
				__block bool timedOut = false;
				dispatch_semaphore_t sem = dispatch_semaphore_create(0);
				void (^fin)(id, id) = ^(id res, id err) {
					NSString *cand = nil;
					if ([res isKindOfClass:[NSString class]] && [(NSString *)res length] > 0 &&
					    rw_dd_header_value_safe([(NSString *)res UTF8String], 4096u)) {
						cand = [(NSString *)res copy];
					} else if ([res isKindOfClass:[NSData class]] && [(NSData *)res length] > 0) {
						cand = [(NSData *)res base64EncodedStringWithOptions:0];
					}
					long ec = 0;
					bool hasE = false;
					if ([err isKindOfClass:[NSError class]]) {
						ec = (long)[(NSError *)err code];
						hasE = true;
					}
					pthread_mutex_lock(&g_sync_http_mu);
					if (!timedOut) {
						sigStr = cand;
						errCode = ec;
						sawErr = hasE;
					}
					pthread_mutex_unlock(&g_sync_http_mu);
					dispatch_semaphore_signal(sem);
				};
				((void (*)(id, SEL, id))objc_msgSend)(prom, sel_registerName("addFinishBlock:"), fin);
				long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC));
				NSString *outSig = nil;
				bool didErr = false;
				long outErrCode = 0;
				pthread_mutex_lock(&g_sync_http_mu);
				if (waited != 0) {
					timedOut = true;
				} else {
					outSig = sigStr;
					didErr = sawErr;
					outErrCode = errCode;
				}
				pthread_mutex_unlock(&g_sync_http_mu);
				if (outSig.length > 0) {
					if (sigUsedOut != NULL) {
						*sigUsedOut = "ams_bag";
					}
					return outSig;
				}
				if (waited != 0) {
					amsMissTag = "sha1_20(to)";
				} else if (didErr) {
					rw_log("redwood_store[appstored]: AMSMescal signaturePromiseFromRequest err=%ld\n", outErrCode);
					amsMissTag = "sha1_20(err)";
				} else {
					amsMissTag = "sha1_20(empty)";
				}
			} else {
				amsMissTag = "sha1_20(noprom)";
			}
		}
	}
	/* Fallback (or explicit SHA1_20): sign 20-byte SHA-1 of XML body (matches AMSMescal Type 1) */
	uint8_t sha20[20];
	rw_dd_sha1((const uint8_t *)xmlBody.bytes, (size_t)xmlBody.length, sha20);
	NSData *sig = rw_sapd_sign([NSData dataWithBytes:sha20 length:sizeof(sha20)]);
	if (sig.length > 0) {
		NSString *sigB64 = [sig base64EncodedStringWithOptions:0];
		if (sigB64.length > 0) {
			if (sigUsedOut != NULL) {
				*sigUsedOut = (amsMissTag != NULL) ? amsMissTag : "sha1_20";
			}
			return sigB64;
		}
	}
	return nil;
}

static NSData *
rw_dd_post_plist_signed(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, rw_dd_sign_mode_t signMode, id bag,
    const char **sigUsedOut, long *httpStatusOut)
{
	if (httpStatusOut != NULL) {
		*httpStatusOut = 0;
	}
	if (sigUsedOut != NULL) {
		*sigUsedOut = "none";
	}
	if (urlStr == nil || bodyDict == nil) {
		return nil;
	}
	NSError *serErr = nil;
	NSData *xmlBody = [NSPropertyListSerialization dataWithPropertyList:bodyDict
	                                                             format:NSPropertyListXMLFormat_v1_0
	                                                            options:0
	                                                              error:&serErr];
	if (xmlBody.length == 0) {
		return nil;
	}

	NSURL *curURL = [NSURL URLWithString:urlStr];
	if (curURL == nil) {
		return nil;
	}
	NSMutableDictionary<NSString *, NSString *> *effHdrs = (headers != nil)
	    ? [headers mutableCopy] : [NSMutableDictionary dictionary];
	if (signMode != RW_DD_SIGN_NONE) {
		NSMutableURLRequest *signReq = [NSMutableURLRequest requestWithURL:curURL];
		signReq.HTTPMethod = @"POST";
		signReq.HTTPBody = xmlBody;
		for (NSString *k in effHdrs) {
			NSString *v = effHdrs[k];
			if ([v isKindOfClass:[NSString class]] && v.length > 0) {
				[signReq setValue:v forHTTPHeaderField:k];
			}
		}
		NSString *sigHdr = rw_dd_sign_request(signReq, xmlBody, bag, signMode, sigUsedOut);
		if (sigHdr.length > 0) {
			rw_dd_set_header_ci(effHdrs, @"X-Apple-ActionSignature", sigHdr);
		}
	}
	NSString *origHost = curURL.host.lowercaseString;
	NSData *finalResp = nil;
	long finalStatus = 0;

	int maxHops = allowAppleRedirects ? 4 : 1;
	for (int hop = 0; hop < maxHops; hop++) {
		NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:curURL];
		req.HTTPMethod = @"POST";
		req.HTTPBody = xmlBody;
		for (NSString *k in effHdrs) {
			NSString *v = effHdrs[k];
			if ([v isKindOfClass:[NSString class]] && v.length > 0) {
				[req setValue:v forHTTPHeaderField:k];
			}
		}

		t_in_dd_fetch++;
		long status = 0;
		NSString *redirLoc = nil;
		NSData *respData = rw_sync_http_request(rw_dd_session(), req, 12, 2u * 1024u * 1024u, &status, &redirLoc);
		t_in_dd_fetch--;

		finalStatus = status;
		finalResp = respData;
		if (!allowAppleRedirects || redirLoc.length == 0 || hop + 1 >= maxHops) {
			break;
		}
		NSURL *nextURL = [NSURL URLWithString:redirLoc relativeToURL:curURL].absoluteURL;
		char nextHost[256] = "";
		if (nextURL == nil || !rw_dd_redirect_url_allowed(nextURL.absoluteString.UTF8String, nextHost, sizeof(nextHost))) {
			break;
		}
		/* Never forward X-Token or X-Apple-GS-Token across host boundary on redirect */
		if (origHost != nil && !rw_dd_str_eq_ci(origHost.UTF8String, nextHost)) {
			rw_dd_set_header_ci(effHdrs, @"X-Token", nil);
			rw_dd_set_header_ci(effHdrs, @"X-Apple-GS-Token", nil);
			rw_dd_set_header_ci(effHdrs, @"X-Apple-GS-Token-Identifier", nil);
		}
		curURL = nextURL;
	}

	if (httpStatusOut != NULL) {
		*httpStatusOut = finalStatus;
	}
	return finalResp;
}

static NSData *
rw_dd_post_plist_ex(NSString *urlStr, NSDictionary<NSString *, NSString *> *headers,
    NSDictionary *bodyDict, bool allowAppleRedirects, bool signMescal, long *httpStatusOut)
{
	return rw_dd_post_plist_signed(urlStr, headers, bodyDict, allowAppleRedirects,
	    signMescal ? RW_DD_SIGN_SHA1_20 : RW_DD_SIGN_NONE, nil, NULL, httpStatusOut);
}

typedef struct {
	char fail[32];
	long plist_status;
	size_t songs_count;
	size_t dp_len;
	uint64_t uncompressed_size;
	char keys[128];
	char msg[72];
} rw_dd_diag_t;

static void
