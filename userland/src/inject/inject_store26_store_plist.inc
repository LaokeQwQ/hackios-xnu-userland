// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

rw_dd_diag_init(rw_dd_diag_t *d)
{
	if (d == NULL) {
		return;
	}
	memset(d, 0, sizeof(*d));
	strlcpy(d->fail, "none", sizeof(d->fail));
	d->plist_status = -1;
	strlcpy(d->keys, "none", sizeof(d->keys));
	strlcpy(d->msg, "none", sizeof(d->msg));
}

static void
rw_dd_collect_diag_from_root(NSDictionary *root, rw_dd_diag_t *diag)
{
	if (root == nil || diag == NULL) {
		return;
	}
	/* Collect strictly allowlisted structural top-level key names only */
	char kbuf[128] = "";
	size_t kpos = 0u;
	size_t other_cnt = 0u;
	NSArray *sortedKeys = [[root allKeys] sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
		NSString *sa = [a isKindOfClass:[NSString class]] ? (NSString *)a : @"";
		NSString *sb = [b isKindOfClass:[NSString class]] ? (NSString *)b : @"";
		return [sa compare:sb];
	}];
	for (id k in sortedKeys) {
		if (![k isKindOfClass:[NSString class]]) {
			other_cnt++;
			continue;
		}
		const char *ks = [(NSString *)k UTF8String];
		if (!rw_dd_is_safe_diag_key(ks)) {
			other_cnt++;
			continue;
		}
		size_t kl = strlen(ks);
		if (kpos + kl + 2u < sizeof(kbuf) - 12u) {
			if (kpos > 0u) {
				kbuf[kpos++] = ',';
			}
			memcpy(kbuf + kpos, ks, kl);
			kpos += kl;
			kbuf[kpos] = '\0';
		}
	}
	if (other_cnt > 0u) {
		snprintf(kbuf + kpos, sizeof(kbuf) - kpos, "%s+%zu", kpos > 0u ? "," : "", other_cnt);
	}
	strlcpy(diag->keys, kbuf[0] != '\0' ? kbuf : "empty", sizeof(diag->keys));

	id cm = root[@"customerMessage"];
	if ([cm isKindOfClass:[NSString class]] && [(NSString *)cm length] > 0) {
		rw_dd_sanitize_customer_msg([(NSString *)cm UTF8String], diag->msg, sizeof(diag->msg));
	}
	id stObj = root[@"status"];
	if ([stObj isKindOfClass:[NSNumber class]]) {
		diag->plist_status = (long)[(NSNumber *)stObj integerValue];
	}
	id songsObj = root[@"songList"];
	if ([songsObj isKindOfClass:[NSArray class]]) {
		diag->songs_count = (size_t)[(NSArray *)songsObj count];
	}
}

static bool
rw_dd_parse_asset_plist(NSData *respData, const char *sourceTag,
    NSString *__autoreleasing *outURL, uint64_t *outFileSize,
    NSArray<NSString *> *__autoreleasing *outChunkHashes, uint32_t *outChunkSize,
    NSData *__autoreleasing *outSinf, const char **outSourceTag,
    rw_dd_diag_t *diagOut)
{
	rw_dd_diag_t localDiag;
	rw_dd_diag_t *diag = (diagOut != NULL) ? diagOut : &localDiag;
	rw_dd_diag_init(diag);

	if (respData.length == 0) {
		strlcpy(diag->fail, "empty_body", sizeof(diag->fail));
		return false;
	}
	id plist = [NSPropertyListSerialization propertyListWithData:respData
	                                                     options:NSPropertyListImmutable
	                                                      format:NULL
	                                                       error:nil];
	if (![plist isKindOfClass:[NSDictionary class]]) {
		strlcpy(diag->fail, "not_plist", sizeof(diag->fail));
		return false;
	}
	NSDictionary *root = (NSDictionary *)plist;
	rw_dd_collect_diag_from_root(root, diag);

	id ft = root[@"failureType"];
	if ([ft isKindOfClass:[NSString class]] && [(NSString *)ft length] > 0) {
		char sft[24];
		rw_dd_sanitize_customer_msg([(NSString *)ft UTF8String], sft, sizeof(sft));
		for (size_t i = 0u; sft[i] != '\0'; i++) {
			if (sft[i] == ' ') sft[i] = '_';
		}
		strlcpy(diag->fail, sft[0] != '\0' ? sft : "fail", sizeof(diag->fail));
		return false;
	}
	if ([ft isKindOfClass:[NSNumber class]] && [(NSNumber *)ft longLongValue] != 0) {
		snprintf(diag->fail, sizeof(diag->fail), "%lld", [(NSNumber *)ft longLongValue]);
		return false;
	}
	id metricsObj = root[@"metrics"];
	if ([metricsObj isKindOfClass:[NSDictionary class]]) {
		id mc = ((NSDictionary *)metricsObj)[@"messageCode"];
		if ([mc isKindOfClass:[NSNumber class]] && [(NSNumber *)mc longLongValue] != 0) {
			snprintf(diag->fail, sizeof(diag->fail), "mc=%lld", [(NSNumber *)mc longLongValue]);
		} else if ([mc isKindOfClass:[NSString class]] && [(NSString *)mc length] > 0 &&
		           ![(NSString *)mc isEqualToString:@"0"]) {
			char smc[20];
			rw_dd_sanitize_customer_msg([(NSString *)mc UTF8String], smc, sizeof(smc));
			for (size_t i = 0u; smc[i] != '\0'; i++) {
				if (smc[i] == ' ') smc[i] = '_';
			}
			snprintf(diag->fail, sizeof(diag->fail), "mc=%s", smc[0] != '\0' ? smc : "err");
		}
	}
	id stObj = root[@"status"];
	if ([stObj isKindOfClass:[NSNumber class]] && [(NSNumber *)stObj integerValue] != 0) {
		if (strcmp(diag->fail, "none") == 0) {
			snprintf(diag->fail, sizeof(diag->fail), "st=%ld", (long)[(NSNumber *)stObj integerValue]);
		}
		return false;
	}
	id songsObj = root[@"songList"];
	if (![songsObj isKindOfClass:[NSArray class]] || [(NSArray *)songsObj count] == 0) {
		if (strcmp(diag->fail, "none") == 0) {
			strlcpy(diag->fail, "no_songs", sizeof(diag->fail));
		}
		return false;
	}
	id firstObj = [(NSArray *)songsObj objectAtIndex:0];
	if (![firstObj isKindOfClass:[NSDictionary class]]) {
		strlcpy(diag->fail, "bad_item", sizeof(diag->fail));
		return false;
	}
	NSDictionary *item = (NSDictionary *)firstObj;
	id urlObj = item[@"URL"];
	if (![urlObj isKindOfClass:[NSString class]]) {
		strlcpy(diag->fail, "no_url", sizeof(diag->fail));
		return false;
	}
	NSString *urlStr = (NSString *)urlObj;
	id dpObj = item[@"dpInfo"] != nil ? item[@"dpInfo"] : item[@"dp-info"];
	size_t topDpLen = 0u;
	if ([dpObj isKindOfClass:[NSData class]]) {
		topDpLen = (size_t)[(NSData *)dpObj length];
	} else if ([dpObj isKindOfClass:[NSString class]]) {
		topDpLen = (size_t)[(NSString *)dpObj length];
	}
	NSData *sinfData = nil;
	size_t sinfDpLen = 0u;
	id sinfsObj = item[@"sinfs"];
	if ([sinfsObj isKindOfClass:[NSArray class]]) {
		for (id sEntry in (NSArray *)sinfsObj) {
			if ([sEntry isKindOfClass:[NSDictionary class]]) {
				NSDictionary *se = (NSDictionary *)sEntry;
				if (sinfData == nil) {
					id sd = se[@"sinf"];
					if ([sd isKindOfClass:[NSData class]] && [(NSData *)sd length] > 0) {
						sinfData = (NSData *)sd;
					}
				}
				if (sinfDpLen == 0u) {
					id sdp = se[@"dpInfo"] != nil ? se[@"dpInfo"] : se[@"dp-info"];
					if ([sdp isKindOfClass:[NSData class]]) {
						sinfDpLen = (size_t)[(NSData *)sdp length];
					} else if ([sdp isKindOfClass:[NSString class]]) {
						sinfDpLen = (size_t)[(NSString *)sdp length];
					}
				}
			}
		}
	}
	size_t dpLen = rw_dd_combined_dp_len(topDpLen, sinfDpLen);
	diag->dp_len = dpLen;

	uint64_t fileSize = 0ULL;
	uint64_t uncompressedSize = 0ULL;
	id assetInfo = item[@"asset-info"];
	if ([assetInfo isKindOfClass:[NSDictionary class]]) {
		NSDictionary *ai = (NSDictionary *)assetInfo;
		fileSize = rw_obj_to_u64(ai[@"file-size"]);
		uncompressedSize = rw_obj_to_u64(ai[@"uncompressedSize"]);
		if (uncompressedSize == 0ULL) {
			uncompressedSize = rw_obj_to_u64(ai[@"uncompressed-size"]);
		}
	}
	if (uncompressedSize == 0ULL) {
		uncompressedSize = rw_obj_to_u64(item[@"uncompressedSize"]);
	}
	if (uncompressedSize == 0ULL) {
		uncompressedSize = rw_obj_to_u64(item[@"uncompressed-size"]);
	}
	id metaObj = item[@"metadata"];
	if (uncompressedSize == 0ULL && [metaObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *md = (NSDictionary *)metaObj;
		uncompressedSize = rw_obj_to_u64(md[@"uncompressedSize"]);
		if (uncompressedSize == 0ULL) {
			uncompressedSize = rw_obj_to_u64(md[@"uncompressed-size"]);
		}
	}
	diag->uncompressed_size = uncompressedSize;
	if (!rw_dd_validate_asset(urlStr.UTF8String, dpLen, fileSize)) {
		strlcpy(diag->fail, dpLen > 0u ? "has_dpinfo" : "bad_url", sizeof(diag->fail));
		return false;
	}

	NSArray<NSString *> *chunkHashes = nil;
	uint32_t chunkSize = 0u;
	id chunksObj = item[@"chunks"];
	if ([chunksObj isKindOfClass:[NSDictionary class]]) {
		NSDictionary *cd = (NSDictionary *)chunksObj;
		uint64_t csz = rw_obj_to_u64(cd[@"chunkSize"]);
		id hObj = cd[@"hashes"];
		if (csz > 0ULL && csz <= (uint64_t)UINT32_MAX &&
		    [hObj isKindOfClass:[NSArray class]] && [(NSArray *)hObj count] > 0) {
			BOOL allStr = YES;
			for (id h in (NSArray *)hObj) {
				if (![h isKindOfClass:[NSString class]] || [(NSString *)h length] < 32) {
					allStr = NO;
					break;
				}
			}
			if (allStr) {
				chunkHashes = (NSArray<NSString *> *)hObj;
				chunkSize = (uint32_t)csz;
			}
		}
	}

	if (outURL == NULL) {
		return false;
	}
	*outURL = urlStr;
	if (outFileSize != NULL) *outFileSize = fileSize;
	if (outChunkHashes != NULL) *outChunkHashes = chunkHashes;
	if (outChunkSize != NULL) *outChunkSize = chunkSize;
	if (outSinf != NULL) *outSinf = sinfData;
	if (outSourceTag != NULL) *outSourceTag = sourceTag;
	return true;
}

static void
rw_dd_capture_buy_resp_diag(NSData *data, long httpStatus)
{
	if (data.length == 0) {
		return;
	}
	rw_dd_diag_t d;
	(void)rw_dd_parse_asset_plist(data, "NativeBuy",
	    NULL, NULL, NULL, NULL, NULL, NULL, &d);
	NSString *sum = [NSString stringWithFormat:@"http=%ld,fail=%.16s,songs=%zu,dp=%zu,keys=%.64s",
	    httpStatus, d.fail, d.songs_count, d.dp_len, d.keys];
	pthread_mutex_lock(&g_dd_cache_mu);
	g_dd_win_buy_resp_summary = sum;
	pthread_mutex_unlock(&g_dd_cache_mu);
}

static void
rw_dd_set_header_ci_if_missing(NSMutableDictionary<NSString *, NSString *> *dict,
    NSString *key, NSString *val)
{
	if (dict == nil || key == nil || val.length == 0) {
		return;
	}
	for (NSString *ek in dict) {
		if ([ek caseInsensitiveCompare:key] == NSOrderedSame && dict[ek].length > 0) {
			return;
		}
	}
	dict[key] = val;
}

#define RW_DD_FALLBACK_IOS_UA \
	"appstored/1.0 iOS/26.6.2 model/iPhone17,1 hwp/t8140 build/23G90 (6; dt:320)"

static id
rw_dd_resolve_live_bag(id cachedBag, const char **bagSrcOut)
{
	if (bagSrcOut != NULL) {
		*bagSrcOut = "none";
	}
	if (cachedBag != nil) {
		if (bagSrcOut != NULL) *bagSrcOut = "cached";
		return cachedBag;
	}
	/* 23G90 appstored 0x10039c940: [[BagService appstoredService] lastBagNoAsyncBlocking].amsBag */
	Class bsCls = objc_getClass("BagService");
	SEL svcSel = sel_registerName("appstoredService");
	SEL lastSel = sel_registerName("lastBagNoAsyncBlocking");
	SEL amsBagSel = sel_registerName("amsBag");
	if (bsCls != Nil && [(id)bsCls respondsToSelector:svcSel]) {
		id svc = ((id (*)(id, SEL))objc_msgSend)((id)bsCls, svcSel);
		if (svc != nil && [svc respondsToSelector:lastSel]) {
			id recent = ((id (*)(id, SEL))objc_msgSend)(svc, lastSel);
			if (recent != nil && [recent respondsToSelector:amsBagSel]) {
				id bag = ((id (*)(id, SEL))objc_msgSend)(recent, amsBagSel);
				if (bag != nil) {
					if (bagSrcOut != NULL) *bagSrcOut = "bag_svc";
					return bag;
				}
			}
		}
	}
	Class amsBagCls = objc_getClass("AMSBag");
	SEL profSel = sel_registerName("bagForProfile:profileVersion:");
	if (amsBagCls != Nil && [(id)amsBagCls respondsToSelector:profSel]) {
		id bag = ((id (*)(id, SEL, id, id))objc_msgSend)(
		    (id)amsBagCls, profSel, @"AppStore", @"1");
		if (bag != nil) {
			if (bagSrcOut != NULL) *bagSrcOut = "ams_bag";
			return bag;
		}
	}
	return nil;
}

static NSString *
rw_dd_resolve_live_ios_ua(NSString *cachedUA, const char **uaSrcOut)
{
	if (uaSrcOut != NULL) {
		*uaSrcOut = "none";
	}
	if (cachedUA.length > 0 && rw_dd_header_value_safe(cachedUA.UTF8String, 512u)) {
		if (uaSrcOut != NULL) *uaSrcOut = "cached";
		return cachedUA;
	}
	Class procCls = objc_getClass("AMSProcessInfo");
	Class uaCls = objc_getClass("AMSUserAgent");
	SEL curSel = sel_registerName("currentProcess");
	SEL uaSel = sel_registerName("userAgentForProcessInfo:");
	if (procCls != Nil && uaCls != Nil &&
	    [(id)procCls respondsToSelector:curSel] && [(id)uaCls respondsToSelector:uaSel]) {
		id pi = ((id (*)(id, SEL))objc_msgSend)((id)procCls, curSel);
		if (pi != nil) {
			id uaObj = ((id (*)(id, SEL, id))objc_msgSend)((id)uaCls, uaSel, pi);
			if ([uaObj isKindOfClass:[NSString class]] &&
			    rw_dd_header_value_safe([(NSString *)uaObj UTF8String], 512u)) {
				if (uaSrcOut != NULL) *uaSrcOut = "ams_ua";
				return (NSString *)uaObj;
			}
		}
	}
	if (uaSrcOut != NULL) *uaSrcOut = "fallback_ua";
	return @RW_DD_FALLBACK_IOS_UA;
}

static NSString *
rw_dd_resolve_live_device_guid(NSString *cachedGuidRaw)
{
	if (cachedGuidRaw.length > 0 && rw_dd_header_value_safe(cachedGuidRaw.UTF8String, 64u)) {
		return cachedGuidRaw;
	}
	Class devCls = objc_getClass("AMSDevice");
	SEL guidSel = sel_registerName("deviceGUID");
	if (devCls != Nil && [(id)devCls respondsToSelector:guidSel]) {
		id g = ((id (*)(id, SEL))objc_msgSend)((id)devCls, guidSel);
		if ([g isKindOfClass:[NSString class]] &&
		    rw_dd_header_value_safe([(NSString *)g UTF8String], 64u)) {
			return (NSString *)g;
		}
	}
	return nil;
}

/*
 * Encode a genuine iOS MZBuy.woa/wa/buyProduct POST via AppleMediaServices' own
 * AMSURLRequestEncoder (attaches AMSCookieDatabase cookies, Keychain X-Token,
 * AMSUserAgent, Store Anisette AMD/MD, Client-Versions & AMSMescal even on a
 * cold-restarted appstored or after /contentRestore), strips any X-Apple-TA-*
 * thinning headers, ensures X-Apple-ActionSignature, and POSTs cleanly.
 */
static NSData *
rw_dd_post_plist_via_ams_encoder(NSString *urlStr, id acct, id bag,
    NSDictionary<NSString *, NSString *> *fallbackHdrs, NSDictionary *bodyDict,
    const char **sigUsedOut, long *httpStatusOut, int *encOkOut)
{
	if (httpStatusOut != NULL) *httpStatusOut = 0;
	if (sigUsedOut != NULL) *sigUsedOut = "none";
	if (encOkOut != NULL) *encOkOut = 0;
	if (urlStr.length == 0 || bodyDict == nil || bag == nil) {
		return nil;
	}
	Class encCls = objc_getClass("AMSURLRequestEncoder");
	SEL initBagSel = sel_registerName("initWithBag:");
	SEL encodeSel = sel_registerName("requestByEncodingRequest:parameters:");
	if (encCls == Nil || ![encCls instancesRespondToSelector:initBagSel] ||
	    ![encCls instancesRespondToSelector:encodeSel]) {
		return nil;
	}
	NSURL *u = [NSURL URLWithString:urlStr];
	if (u == nil) {
		return nil;
	}
	NSData *xmlBody = [NSPropertyListSerialization dataWithPropertyList:bodyDict
	                                                             format:NSPropertyListXMLFormat_v1_0
	                                                            options:0
	                                                              error:nil];
	if (xmlBody.length == 0) {
		return nil;
	}
	id encAlloc = ((rw_objc_alloc_fn_t)objc_msgSend)((id)encCls, sel_registerName("alloc"));
	id enc = (encAlloc != nil)
	    ? ((rw_objc_init1_fn_t)objc_msgSend)(encAlloc, initBagSel, bag) : nil;
	if (enc == nil) {
		return nil;
	}
	if (acct != nil && [enc respondsToSelector:sel_registerName("setAccount:")]) {
		((void (*)(id, SEL, id))objc_msgSend)(enc, sel_registerName("setAccount:"), acct);
	}
	Class procCls = objc_getClass("AMSProcessInfo");
	if (procCls != Nil && [(id)procCls respondsToSelector:sel_registerName("currentProcess")] &&
	    [enc respondsToSelector:sel_registerName("setClientInfo:")]) {
		id pi = ((id (*)(id, SEL))objc_msgSend)((id)procCls, sel_registerName("currentProcess"));
		if (pi != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(enc, sel_registerName("setClientInfo:"), pi);
		}
	}
	if ([enc respondsToSelector:sel_registerName("setUrlKnownToBeTrusted:")]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(enc, sel_registerName("setUrlKnownToBeTrusted:"), YES);
	}
	if ([enc respondsToSelector:sel_registerName("setIncludeClientVersions:")]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(enc, sel_registerName("setIncludeClientVersions:"), YES);
	}
	if ([enc respondsToSelector:sel_registerName("setMescalType:")]) {
		((void (*)(id, SEL, NSInteger))objc_msgSend)(enc, sel_registerName("setMescalType:"), (NSInteger)1);
	}

	NSMutableURLRequest *baseReq = [NSMutableURLRequest requestWithURL:u];
	baseReq.HTTPMethod = @"POST";
	baseReq.HTTPBody = xmlBody;
	[baseReq setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];

	t_in_dd_fetch++;
	id prom = ((id (*)(id, SEL, id, id))objc_msgSend)(enc, encodeSel, baseReq, nil);
	t_in_dd_fetch--;
	if (prom == nil || ![prom respondsToSelector:sel_registerName("addFinishBlock:")]) {
		return nil;
	}

	__block NSURLRequest *encReq = nil;
	__block bool timedOut = false;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	void (^fin)(id, id) = ^(id res, id err) {
		(void)err;
		NSURLRequest *cand = [res isKindOfClass:[NSURLRequest class]] ? [(NSURLRequest *)res copy] : nil;
		pthread_mutex_lock(&g_sync_http_mu);
		if (!timedOut) {
			encReq = cand;
		}
		pthread_mutex_unlock(&g_sync_http_mu);
		dispatch_semaphore_signal(sem);
	};
	((void (*)(id, SEL, id))objc_msgSend)(prom, sel_registerName("addFinishBlock:"), fin);
	long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC));
	NSURLRequest *resolved = nil;
	pthread_mutex_lock(&g_sync_http_mu);
	if (waited != 0) {
		timedOut = true;
	} else {
		resolved = encReq;
	}
	pthread_mutex_unlock(&g_sync_http_mu);
	if (resolved == nil) {
		return nil;
	}
	if (encOkOut != NULL) *encOkOut = 1;

	NSMutableURLRequest *finalReq = [resolved mutableCopy];
	finalReq.HTTPMethod = @"POST";
	if (finalReq.HTTPBody.length == 0) {
		finalReq.HTTPBody = xmlBody;
	}
	NSDictionary<NSString *, NSString *> *encHdrs = finalReq.allHTTPHeaderFields;
	for (NSString *k in [encHdrs allKeys]) {
		if (rw_dd_is_thinning_header(k.UTF8String)) {
			[finalReq setValue:nil forHTTPHeaderField:k];
		}
	}
	[finalReq setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
	/* Backfill only headers absent from AMSURLRequestEncoder output (never clobber fresh Cookie/X-Token/UA) */
	if (fallbackHdrs != nil) {
		NSDictionary<NSString *, NSString *> *curHdrs = finalReq.allHTTPHeaderFields;
		for (NSString *fk in fallbackHdrs) {
			NSString *fv = fallbackHdrs[fk];
			if (![fv isKindOfClass:[NSString class]] || fv.length == 0) {
				continue;
			}
			if (rw_dd_is_thinning_header(fk.UTF8String) ||
			    [fk caseInsensitiveCompare:@"X-Apple-ActionSignature"] == NSOrderedSame ||
			    [fk caseInsensitiveCompare:@"Content-Type"] == NSOrderedSame) {
				continue;
			}
			BOOL present = NO;
			for (NSString *ck in curHdrs) {
				if ([ck caseInsensitiveCompare:fk] == NSOrderedSame && curHdrs[ck].length > 0) {
					present = YES;
					break;
				}
			}
			if (!present) {
				[finalReq setValue:fv forHTTPHeaderField:fk];
			}
		}
	}
	NSString *existingSig = nil;
	for (NSString *ck in finalReq.allHTTPHeaderFields) {
		if ([ck caseInsensitiveCompare:@"X-Apple-ActionSignature"] == NSOrderedSame) {
			existingSig = finalReq.allHTTPHeaderFields[ck];
			break;
		}
	}
	if (existingSig.length > 0) {
		if (sigUsedOut != NULL) *sigUsedOut = "ams_enc";
	} else {
		NSData *bodyToSign = (finalReq.HTTPBody.length > 0) ? finalReq.HTTPBody : xmlBody;
		const char *fbSigTag = "none";
		NSString *sigHdr = rw_dd_sign_request(finalReq, bodyToSign, nil, RW_DD_SIGN_SHA1_20, &fbSigTag);
		if (sigHdr.length > 0) {
			[finalReq setValue:sigHdr forHTTPHeaderField:@"X-Apple-ActionSignature"];
			if (sigUsedOut != NULL) *sigUsedOut = "enc+sha1_20";
		}
	}

	t_in_dd_fetch++;
	long status = 0;
	NSData *respData = rw_sync_http_request(rw_dd_session(), finalReq, 12, 2u * 1024u * 1024u, &status, NULL);
	t_in_dd_fetch--;
	if (httpStatusOut != NULL) *httpStatusOut = status;
	return respData;
}

static NSMutableDictionary *
rw_dd_build_cloned_body(NSDictionary *winBuyBody, NSString *itemStr, NSString *evidStr,
    NSString *effGuid, NSData *kbsyncData, NSString *kbsyncB64, NSString *serialB64,
    bool kbsyncAsData, bool includeMacSerial, bool includeEvid,
    NSString *pricingParamOverride, NSString *corrSuffix)
{
	NSMutableDictionary *b = nil;
	id kbVal = (kbsyncAsData && kbsyncData.length > 0) ? (id)kbsyncData : (id)(kbsyncB64 ?: @"");
	if (winBuyBody.count > 0) {
		b = [winBuyBody mutableCopy];
		if (b[@"salableAdamId"] == nil && itemStr.length > 0) {
			b[@"salableAdamId"] = itemStr;
		}
		if (b[@"guid"] == nil && effGuid.length > 0) {
			b[@"guid"] = effGuid;
		}
		if (b[@"kbsync"] == nil && (kbsyncData.length > 0 || kbsyncB64.length > 0)) {
			b[@"kbsync"] = kbVal;
		}
		if (pricingParamOverride.length > 0) {
			b[@"pricingParameters"] = pricingParamOverride;
		}
		b[@"needDiv"] = @"0";
		if (includeEvid && evidStr.length > 0 && b[@"appExtVrsId"] == nil && b[@"externalVersionId"] == nil) {
			b[@"appExtVrsId"] = evidStr;
		}
		/* Refresh mtEventTime & clientCorrelationKey to avoid duplicate-tx Error 1004 replay */
		if (b[@"mtEventTime"] != nil) {
			struct timeval tv;
			gettimeofday(&tv, NULL);
			unsigned long long nowMs = (unsigned long long)tv.tv_sec * 1000ULL +
			    (unsigned long long)(tv.tv_usec / 1000);
			if ([b[@"mtEventTime"] isKindOfClass:[NSNumber class]]) {
				b[@"mtEventTime"] = @(nowMs);
			} else {
				b[@"mtEventTime"] = [NSString stringWithFormat:@"%llu", nowMs];
			}
		}
		if (corrSuffix.length > 0 && [b[@"clientCorrelationKey"] isKindOfClass:[NSString class]]) {
			NSString *origCk = (NSString *)b[@"clientCorrelationKey"];
			if (origCk.length > 0 && origCk.length + corrSuffix.length <= 128) {
				b[@"clientCorrelationKey"] = [origCk stringByAppendingString:corrSuffix];
			}
		}
	} else {
		b = [NSMutableDictionary dictionaryWithDictionary:@{
			@"appAdamId": itemStr ?: @"",
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": effGuid ?: @"",
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbVal,
			@"needDiv": @"0",
			@"pg": @"default",
			@"price": @"0",
			@"pricingParameters": pricingParamOverride.length > 0 ? pricingParamOverride : @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": itemStr ?: @"",
		}];
		if (includeMacSerial && serialB64.length > 0) {
			b[@"serialNumber"] = serialB64;
		}
		if (includeEvid && evidStr.length > 0) {
			b[@"appExtVrsId"] = evidStr;
		}
	}
	return b;
}

static bool
