// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

rw_dd_fetch_plaintext_asset(uint64_t itemId, uint64_t evid, uint64_t dsidHint,
    NSString *storefrontHint,
    NSString *__autoreleasing *outURL, uint64_t *outFileSize, uint64_t *outUncompressedSize,
    NSArray<NSString *> *__autoreleasing *outChunkHashes, uint32_t *outChunkSize,
    NSData *__autoreleasing *outSinf, const char **outSourceTag)
{
	if (outUncompressedSize != NULL) {
		*outUncompressedSize = 0ULL;
	}
	if (itemId == 0ULL || outURL == NULL) {
		return false;
	}
	int64_t t0_ms = rw_monotonic_ms();

	id acct = rw_dd_find_itunes_account(dsidHint);
	uint64_t dsid = dsidHint;
	if (dsid == 0ULL && acct != nil) {
		dsid = rw_account_extract_dsid(acct);
	}

	NSString *cachedSf = nil;
	NSString *cachedAnyXtok = nil;
	NSString *cachedBuyXtok = nil;
	NSString *cachedAdsid = nil;
	NSString *cachedBuyHost = nil;
	NSDictionary<NSString *, NSString *> *snapGenCookies = nil;
	NSDictionary<NSString *, NSString *> *snapBuyCookies = nil;
	NSDictionary<NSString *, NSString *> *winBuyHdrs = nil;
	NSDictionary<NSString *, NSString *> *winBuyAllHdrs = nil;
	NSDictionary *winBuyBody = nil;
	id winBuyBag = nil;
	NSString *winBuyCookieRaw = nil;
	NSString *winBuyUA = nil;
	NSString *winBuyURL = nil;
	NSString *winBuyGuid = nil;
	NSString *winBuyGuidRaw = nil;
	NSString *winHdrNames = nil;
	NSString *winBodyKeys = nil;
	NSString *winThinHdrs = nil;
	NSString *winRespSummary = nil;

	pthread_mutex_lock(&g_dd_cache_mu);
	if (dsid == 0ULL) {
		dsid = g_dd_dsid;
	}
	cachedSf = g_dd_storefront;
	cachedAnyXtok = g_dd_xtoken;
	cachedBuyXtok = g_dd_buy_xtoken;
	cachedAdsid = g_dd_adsid;
	cachedBuyHost = g_dd_buy_host;
	snapGenCookies = (g_dd_cookies != nil) ? [g_dd_cookies copy] : nil;
	snapBuyCookies = (g_dd_buy_cookies != nil) ? [g_dd_buy_cookies copy] : nil;
	winBuyHdrs = (g_dd_win_buy_hdrs != nil) ? [g_dd_win_buy_hdrs copy] : nil;
	winBuyAllHdrs = (g_dd_win_buy_all_hdrs != nil) ? [g_dd_win_buy_all_hdrs copy] : nil;
	winBuyBody = g_dd_win_buy_body;
	winBuyBag = g_dd_win_buy_bag;
	winBuyCookieRaw = g_dd_win_buy_cookie_raw;
	winBuyUA = g_dd_win_buy_ua;
	winBuyURL = g_dd_win_buy_url;
	winBuyGuid = g_dd_win_buy_guid;
	winBuyGuidRaw = g_dd_win_buy_guid_raw;
	winHdrNames = g_dd_win_buy_hdr_names;
	winBodyKeys = g_dd_win_buy_body_keys;
	winThinHdrs = g_dd_win_buy_thin_hdrs;
	winRespSummary = g_dd_win_buy_resp_summary;
	pthread_mutex_unlock(&g_dd_cache_mu);

	if (dsid == 0ULL) {
		rw_log("redwood_store[appstored]: DownloadDispatch skip item=%llu (no dsid)\n",
		    (unsigned long long)itemId);
		return false;
	}

	/* Obtain session-bound GUID & paired kbsync:
	 *   1. Exact winning buyProduct GUID (12/24/32/40-hex, matches X-Token & mz_at0 session binding!)
	 *   2. AMSDevice.deviceGUID
	 *   3. Fallback store_guid (12-hex) only if device GUID unavailable
	 */
	char rawGuid[48] = "";
	const char *guidSrc = "none";
	NSData *kbsyncData = nil;
	if (winBuyGuid.length > 0) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, winBuyGuid, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "win_buy";
		}
	}
	if (kbsyncData.length < 64) {
		kbsyncData = rw_fetch_local_kbsync_for_hw(dsid, nil, false, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "dev_guid";
		}
	}
	if (kbsyncData.length < 64) {
		kbsyncData = rw_fetch_local_kbsync_ex(dsid, true, rawGuid, sizeof(rawGuid));
		if (kbsyncData.length >= 64) {
			guidSrc = "store_guid";
		}
	}
	uint8_t tail4[4] = { 0u, 0u, 0u, 0u };
	char cleanGuid[41] = "";
	size_t guidHexLen = 0u;
	if (kbsyncData.length < 64 || !rw_dd_parse_hw_tail4_hex(rawGuid, tail4, cleanGuid, &guidHexLen)) {
		rw_log("redwood_store[appstored]: DownloadDispatch skip item=%llu (kbsync/guid unavailable)\n",
		    (unsigned long long)itemId);
		return false;
	}
	uint8_t serial9[9];
	rw_dd_build_serial_bytes_tail4(tail4, serial9);
	NSString *serialB64 = [[NSData dataWithBytes:serial9 length:sizeof(serial9)] base64EncodedStringWithOptions:0];
	NSString *kbsyncB64 = [kbsyncData base64EncodedStringWithOptions:0];
	NSString *guidStr = [NSString stringWithUTF8String:cleanGuid];
	NSString *liveGuidRaw = rw_dd_resolve_live_device_guid(winBuyGuidRaw);
	const char *matchedGuidC = rw_dd_choose_effective_guid(
	    guidStr.UTF8String, liveGuidRaw.UTF8String, true);
	const char *winGuidC = rw_dd_choose_effective_guid(
	    guidStr.UTF8String, liveGuidRaw.UTF8String, false);
	NSString *matchedGuid = [NSString stringWithUTF8String:matchedGuidC];
	NSString *effGuid = [NSString stringWithUTF8String:winGuidC];
	NSString *dsidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)dsid];
	NSString *itemStr = [NSString stringWithFormat:@"%llu", (unsigned long long)itemId];
	NSString *evidStr = (evid > 0ULL) ? [NSString stringWithFormat:@"%llu", (unsigned long long)evid] : nil;

	NSString *storefront = nil;
	if ([storefrontHint isKindOfClass:[NSString class]] && rw_dd_header_value_safe(storefrontHint.UTF8String, 64u)) {
		storefront = storefrontHint;
	} else if (acct != nil && [acct respondsToSelector:sel_registerName("ams_storefront")]) {
		id asf = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_storefront"));
		if ([asf isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)asf UTF8String], 64u)) {
			storefront = (NSString *)asf;
		}
	}
	if (storefront == nil) {
		storefront = (cachedSf.length > 0) ? cachedSf : (g_storefront != nil ? g_storefront : @DEFAULT_STOREFRONT);
	}

	const char *xtokSrc = "none";
	NSString *secToken = rw_dd_resolve_secure_token(acct, cachedBuyXtok, cachedAnyXtok, &xtokSrc);
	if (secToken.length > 0 && dsid > 0ULL) {
		rw_fp_maybe_trigger_auto_enroll(dsid, secToken, cachedBuyHost, storefront);
	}

	NSString *adsid = cachedAdsid;
	if (adsid.length == 0 && acct != nil && [acct respondsToSelector:sel_registerName("ams_altDSID")]) {
		id ad = ((id (*)(id, SEL))objc_msgSend)(acct, sel_registerName("ams_altDSID"));
		if ([ad isKindOfClass:[NSString class]] && rw_dd_header_value_safe([(NSString *)ad UTF8String], 128u)) {
			adsid = (NSString *)ad;
		}
	}

	NSMutableDictionary<NSString *, NSString *> *ddCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t ddCkCount = 0u;
	bool ddHasMzAt = false;
	NSString *ddCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, @"downloaddispatch.itunes.apple.com", snapGenCookies, snapBuyCookies,
	    ddCookieMap, &ddCkCount, &ddHasMzAt);

	NSString *buyHost = nil;
	if (cachedBuyHost.length > 0 && rw_dd_is_buy_host(cachedBuyHost.UTF8String)) {
		buyHost = cachedBuyHost;
	} else {
		NSString *itspodVal = ddCookieMap[@"itspod"];
		if (itspodVal.length > 0) {
			char pbuf[64] = "";
			if (rw_dd_build_pod_buy_host(itspodVal.UTF8String, pbuf, sizeof(pbuf))) {
				buyHost = [NSString stringWithUTF8String:pbuf];
			}
		}
	}
	if (buyHost == nil) {
		buyHost = @RW_DD_DEFAULT_BUY_HOST;
	}
	char podTag[16] = "none";
	rw_dd_extract_pod_tag(buyHost.UTF8String, podTag, sizeof(podTag));

	NSMutableDictionary<NSString *, NSString *> *buyCookieMap = [NSMutableDictionary dictionaryWithCapacity:24];
	size_t buyCkCount = 0u;
	bool buyHasMzAt = false;
	NSDictionary<NSString *, NSString *> *buyGenFallback =
	    (snapBuyCookies.count > 0) ? nil : snapGenCookies;
	NSString *buyCookieHdr = rw_dd_build_cookie_header_for_host(
	    acct, buyHost, buyGenFallback, snapBuyCookies,
	    buyCookieMap, &buyCkCount, &buyHasMzAt);

	int hasRawCk = (winBuyCookieRaw.length > 0 &&
	    rw_dd_header_value_safe(winBuyCookieRaw.UTF8String, 65536u)) ? 1 : 0;
	NSString *effBuyCookie = (hasRawCk != 0) ? winBuyCookieRaw : buyCookieHdr;
	NSString *effDdCookie = (hasRawCk != 0) ? winBuyCookieRaw : ddCookieHdr;

	/* Attach all 3 Anisette channels: Store AMD (type=2), Store V1 MD (type=1),
	 * and persistent general GSA ADI (X-Apple-I-MD* via GET /) so md=0 never starves. */
	NSDictionary *amdHdrs = rw_fetch_store_amd_headers();
	NSDictionary *mdHdrs = (acct != nil) ? rw_ams_anisette_headers_for_type(1L, acct) : nil;
	NSDictionary *imdHdrs = rw_fetch_anisette_headers();
	int hasAmd = (amdHdrs != nil && amdHdrs[@"X-Apple-AMD"] != nil && amdHdrs[@"X-Apple-AMD-M"] != nil) ? 1 : 0;
	int hasMd = (mdHdrs != nil && mdHdrs[@"X-Apple-MD"] != nil && mdHdrs[@"X-Apple-MD-M"] != nil) ? 1 : 0;
	int hasImd = (imdHdrs != nil && imdHdrs[@"X-Apple-I-MD"] != nil && imdHdrs[@"X-Apple-I-MD-M"] != nil) ? 1 : 0;
	const char *bagSrc = "none";
	id effBag = rw_dd_resolve_live_bag(winBuyBag, &bagSrc);
	int hasBag = (effBag != nil) ? 1 : 0;
	const char *uaSrc = "none";
	NSString *effIosUA = rw_dd_resolve_live_ios_ua(winBuyUA, &uaSrc);

	/* Configurator base headers for Stages 1..5 */
	NSMutableDictionary<NSString *, NSString *> *baseHdrs = [NSMutableDictionary dictionaryWithCapacity:24];
	if (winBuyHdrs != nil) {
		for (NSString *k in winBuyHdrs) {
			if (!rw_dd_is_cloneable_auth_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(baseHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci(baseHdrs, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
	rw_dd_set_header_ci(baseHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(baseHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci(baseHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci(baseHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(baseHdrs, @"X-Apple-Tz", @"0");
	rw_dd_set_header_ci(baseHdrs, @"X-Guid", matchedGuid);
	if (secToken.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci(baseHdrs, @"X-Apple-ADSID", adsid);
	}
	if (imdHdrs != nil) {
		for (NSString *k in imdHdrs) {
			id v = imdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (NSString *k in amdHdrs) {
			id v = amdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (NSString *k in mdHdrs) {
			id v = mdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(baseHdrs, k, (NSString *)v);
			}
		}
	}

	/* Full cloned headers for Stage 6 (preserves exact winning buyProduct headers minus thinning/hop-by-hop) */
	NSMutableDictionary<NSString *, NSString *> *cloneHdrs = [NSMutableDictionary dictionaryWithCapacity:28];
	if (winBuyAllHdrs != nil) {
		for (NSString *k in winBuyAllHdrs) {
			if (!rw_dd_is_cloneable_buy_header(k.UTF8String)) {
				continue;
			}
			NSString *v = winBuyAllHdrs[k];
			if ([v isKindOfClass:[NSString class]] && rw_dd_header_value_safe(v.UTF8String, 4096u)) {
				rw_dd_set_header_ci(cloneHdrs, k, v);
			}
		}
	}
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"Accept", @"*/*");
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"Accept-Language", @"en-US");
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Dsid", dsidStr);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"iCloud-DSID", dsidStr);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Store-Front", storefront);
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Tz", @"0");
	if (secToken.length > 0) {
		rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Token", secToken);
	}
	if (adsid.length > 0) {
		rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-ADSID", adsid);
	}
	if (effIosUA.length > 0) {
		rw_dd_set_header_ci(cloneHdrs, @"User-Agent", effIosUA);
	}
	rw_dd_set_header_ci_if_missing(cloneHdrs, @"X-Apple-Client-Application", @"Software");
	rw_dd_set_header_ci(cloneHdrs, @"Content-Type", @"application/x-apple-plist");
	if (effBuyCookie.length > 0) {
		rw_dd_set_header_ci(cloneHdrs, @"Cookie", effBuyCookie);
	}
	if (imdHdrs != nil) {
		for (NSString *k in imdHdrs) {
			id v = imdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}
	if (amdHdrs != nil) {
		for (NSString *k in amdHdrs) {
			id v = amdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}
	if (mdHdrs != nil) {
		for (NSString *k in mdHdrs) {
			id v = mdHdrs[k];
			if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
				rw_dd_set_header_ci(cloneHdrs, k, (NSString *)v);
			}
		}
	}

	int hasGs = 0;
	for (NSString *k in cloneHdrs) {
		if ([k caseInsensitiveCompare:@"X-Apple-GS-Token"] == NSOrderedSame && cloneHdrs[k].length > 0) {
			hasGs = 1;
			break;
		}
	}

	const char *kbType = "none";
	if (winBuyBody[@"kbsync"] != nil) {
		kbType = [winBuyBody[@"kbsync"] isKindOfClass:[NSData class]] ? "data"
		    : ([winBuyBody[@"kbsync"] isKindOfClass:[NSString class]] ? "str" : "other");
	}
	const char *hdrNamesC = (winHdrNames.length > 0) ? winHdrNames.UTF8String : "none";
	const char *bodyKeysC = (winBodyKeys.length > 0) ? winBodyKeys.UTF8String : "none";
	const char *thinHdrsC = (winThinHdrs.length > 0) ? winThinHdrs.UTF8String : "none";
	const char *respSumC = (winRespSummary.length > 0) ? winRespSummary.UTF8String : "none";
	rw_log("redwood_store[appstored]: DownloadDispatch ctx item=%llu pod=%s guid_len=%zu guid_src=%s xtok=%s gs=%d amd=%d md=%d imd=%d raw_ck=%d win_hdrs=%.240s win_body=%.240s bag=%d(%s) ua=%s guid_raw=%zu kb_t=%s win_thin=%.80s win_resp=%.120s\n",
	    (unsigned long long)itemId, podTag, guidHexLen, guidSrc, xtokSrc,
	    hasGs, hasAmd, hasMd, hasImd, hasRawCk, hdrNamesC, bodyKeysC,
	    hasBag, bagSrc, uaSrc, (size_t)liveGuidRaw.length, kbType, thinHdrsC, respSumC);

	rw_dd_diag_t diag;

	/* Stage 6 FIRST (v58-wave12 + w58l):
	 * - Warm buyProduct (winBuyBody != nil): Deep-cloned winning buyProduct with exact plist
	 *   types, preserved headers (zero thinning), refreshed correlation/timestamp & Mescal sign.
	 * - Cold restart (Path A) / desktop /contentRestore (Path B) (winBuyBody == nil): Genuine
	 *   iOS MZBuy.woa/wa/buyProduct via AMSURLRequestEncoder (with live BagService/AMSUserAgent/
	 *   AMSDevice bootstrap, Base64 <string> kbsync, 25-char iOS UDID, no Mac 9B serialNumber). */
	if (rw_dd_should_run_stage6(winBuyBody.count > 0, effIosUA.length > 0, effBuyCookie.length > 0, effBag != nil)) {
		NSString *baseBuyURL = (winBuyURL.length > 0)
		    ? winBuyURL
		    : [NSString stringWithFormat:@"https://%@%s", buyHost, RW_DD_BUY_PRODUCT_PATH];
		bool sawDpOnClone = false;
		bool warmBody = (winBuyBody.count > 0);

		/* Stage 6a: Warm deep-clone OR cold/contentRestore AMSURLRequestEncoder iOS MZBuy (STDRDL + needDiv=0) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary *b6a = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncData, kbsyncB64, serialB64,
			    rw_dd_ios_buy_kbsync_as_data(true), rw_dd_ios_buy_include_mac_serial(true),
			    warmBody, @"STDRDL", @".r1");
			const char *sigUsed = "none";
			long st6a = 0;
			int encOk = 0;
			NSData *r6a = nil;
			if (!warmBody && effBag != nil) {
				r6a = rw_dd_post_plist_via_ams_encoder(
				    baseBuyURL, acct, effBag, cloneHdrs, b6a, &sigUsed, &st6a, &encOk);
			}
			if (r6a == nil && st6a == 0) {
				r6a = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6a, false,
				    rw_dd_select_sign_mode(hasBag != 0, 0), effBag, &sigUsed, &st6a);
			}
			if (st6a == 200 && rw_dd_parse_asset_plist(r6a, warmBody ? "ClonedAppStoreBuy" : "AMSEncodedBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6a != 200) {
				(void)rw_dd_parse_asset_plist(r6a, warmBody ? "ClonedAppStoreBuy" : "AMSEncodedBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			if (diag.songs_count > 0 && diag.dp_len > 0) {
				sawDpOnClone = true;
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6a(deep) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s enc=%d warm=%d xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6a, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, encOk, warmBody ? 1 : 0,
			    xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}

		/* Stage 6b: Warm native alt-sign OR cold/contentRestore iOS MZBuy with appExtVrsId (or STDQ if no evid) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSString *p6b = warmBody ? nil : (evidStr.length > 0 ? @"STDRDL" : @"STDQ");
			NSMutableDictionary *b6b = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, effGuid, kbsyncData, kbsyncB64, serialB64,
			    rw_dd_ios_buy_kbsync_as_data(true), rw_dd_ios_buy_include_mac_serial(true),
			    true, p6b, @".r2");
			const char *sigUsed = "none";
			long st6b = 0;
			int encOk = 0;
			NSData *r6b = nil;
			if (!warmBody && effBag != nil) {
				r6b = rw_dd_post_plist_via_ams_encoder(
				    baseBuyURL, acct, effBag, cloneHdrs, b6b, &sigUsed, &st6b, &encOk);
			}
			if (r6b == nil && st6b == 0) {
				r6b = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6b, false,
				    rw_dd_select_sign_mode(hasBag != 0, 1), effBag, &sigUsed, &st6b);
			}
			if (st6b == 200 && rw_dd_parse_asset_plist(r6b, warmBody ? "ClonedAppStoreBuy" : "AMSEncodedBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6b != 200) {
				(void)rw_dd_parse_asset_plist(r6b, warmBody ? "ClonedAppStoreBuy" : "AMSEncodedBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			if (diag.songs_count > 0 && diag.dp_len > 0) {
				sawDpOnClone = true;
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6b(native) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s enc=%d warm=%d xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6b, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, encOk, warmBody ? 1 : 0,
			    xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}

		/* Stage 6b2 (cold/contentRestore only): Direct iOS MZBuy STDQ fallback (e.g. interrupted initial free buy) */
		if (!warmBody && evidStr.length > 0 && (rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary *b6b2 = rw_dd_build_cloned_body(
			    nil, itemStr, evidStr, effGuid, kbsyncData, kbsyncB64, serialB64,
			    rw_dd_ios_buy_kbsync_as_data(true), rw_dd_ios_buy_include_mac_serial(true),
			    true, @"STDQ", @".r2b");
			const char *sigUsed = "none";
			long st6b2 = 0;
			int encOk = 0;
			NSData *r6b2 = nil;
			if (effBag != nil) {
				r6b2 = rw_dd_post_plist_via_ams_encoder(
				    baseBuyURL, acct, effBag, cloneHdrs, b6b2, &sigUsed, &st6b2, &encOk);
			}
			if (r6b2 == nil && st6b2 == 0) {
				r6b2 = rw_dd_post_plist_signed(baseBuyURL, cloneHdrs, b6b2, false,
				    RW_DD_SIGN_SHA1_20, effBag, &sigUsed, &st6b2);
			}
			if (st6b2 == 200 && rw_dd_parse_asset_plist(r6b2, "AMSEncodedBuySTDQ",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6b2 != 200) {
				(void)rw_dd_parse_asset_plist(r6b2, "AMSEncodedBuySTDQ",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6b2(stdq) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s enc=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6b2, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, encOk, diag.keys, diag.msg);
		}

		/* Stage 6c: Deep-clone on MZFinance.woa/wa/buyProduct (matched guid + kbsync<string> + STDRDL + needDiv=0) */
		if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
			NSMutableDictionary<NSString *, NSString *> *h6c = [cloneHdrs mutableCopy];
			if (sawDpOnClone) {
				rw_dd_set_header_ci(h6c, @"User-Agent", @RW_DD_CONFIGURATOR_UA);
			}
			if (matchedGuid.length > 0) {
				rw_dd_set_header_ci(h6c, @"X-Guid", matchedGuid);
			}
			NSMutableDictionary *b6c = rw_dd_build_cloned_body(
			    winBuyBody, itemStr, evidStr, matchedGuid, kbsyncData, kbsyncB64, serialB64,
			    false, rw_dd_ios_buy_include_mac_serial(false), true, @"STDRDL", @".r3");
			NSString *u6c = [NSString stringWithFormat:@"https://%@%s?guid=%@",
			    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, matchedGuid];
			const char *sigUsed = "none";
			long st6c = 0;
			NSData *r6c = rw_dd_post_plist_signed(u6c, h6c, b6c, false,
			    rw_dd_select_sign_mode(hasBag != 0, 0), effBag, &sigUsed, &st6c);
			if (st6c == 200 && rw_dd_parse_asset_plist(r6c, "ClonedAppStoreBuy",
			        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
				if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
				return true;
			}
			if (st6c != 200) {
				(void)rw_dd_parse_asset_plist(r6c, "ClonedAppStoreBuy",
				    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
			}
			rw_log("redwood_store[appstored]: DownloadDispatch stage6c(fin) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu sig=%s xtok=%s gs=%d amd=%d imd=%d raw_ck=%d keys=%.80s msg=\"%.48s\"\n",
			    (unsigned long long)itemId, podTag, st6c, diag.fail, diag.plist_status,
			    diag.songs_count, diag.dp_len, sigUsed, xtokSrc, hasGs, hasAmd, hasImd, hasRawCk, diag.keys, diag.msg);
		}
	}

	/* Stage 1: DownloadDispatch ent/download (Configurator/2.21 + session GUID + kbsync + AMD/ADI) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h1 = [baseHdrs mutableCopy];
		h1[@"Content-Type"] = @"application/x-www-form-urlencoded; charset=utf-8";
		if (effDdCookie.length > 0) {
			h1[@"Cookie"] = effDdCookie;
		}
		NSMutableDictionary *b1 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": matchedGuid,
			@"salableAdamId": itemStr,
			@"serialNumber": serialB64,
			@"kbsync": kbsyncB64,
		}];
		if (evidStr != nil) {
			b1[@"externalVersionId"] = evidStr;
		}
		NSString *u1 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_DOWNLOAD_DISPATCH_URL, matchedGuid];
		long st1 = 0;
		NSData *r1 = rw_dd_post_plist_ex(u1, h1, b1, false, false, &st1);
		if (st1 == 200 && rw_dd_parse_asset_plist(r1, "DownloadDispatch",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st1 != 200) {
			(void)rw_dd_parse_asset_plist(r1, "DownloadDispatch",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage1 miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d md=%d imd=%d gs=%d cookies=%zu mzat=%d evid=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st1, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasMd, hasImd, hasGs,
		    ddCkCount, ddHasMzAt ? 1 : 0, evid > 0ULL ? 1 : 0, diag.keys, diag.msg);
	}

	/* Stage 2: volumeStoreDownloadProduct on account pod (canonical ipatool & Asspp primary) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h2 = [baseHdrs mutableCopy];
		h2[@"Content-Type"] = @"application/x-apple-plist";
		if (effBuyCookie.length > 0) {
			h2[@"Cookie"] = effBuyCookie;
		}
		NSMutableDictionary *b2 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
		}];
		if (evidStr != nil) {
			b2[@"externalVersionId"] = evidStr;
		}
		NSString *u2 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_VOLUME_STORE_PATH, effGuid];
		long st2 = 0;
		NSData *r2 = rw_dd_post_plist_ex(u2, h2, b2, true, false, &st2);
		if (st2 == 200 && rw_dd_parse_asset_plist(r2, "VolumeStore",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st2 != 200) {
			(void)rw_dd_parse_asset_plist(r2, "VolumeStore",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage2(vol) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d md=%d imd=%d gs=%d cookies=%zu mzat=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st2, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasMd, hasImd, hasGs,
		    buyCkCount, buyHasMzAt ? 1 : 0, diag.keys, diag.msg);
	}

	/* Stage 3: DownloadDispatch /r/redownload (canonical ipatool & Asspp fallback; appExtVrsId) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h3 = [baseHdrs mutableCopy];
		h3[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h3[@"Cookie"] = effDdCookie;
		}
		NSMutableDictionary *b3 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
		}];
		if (evidStr != nil) {
			b3[@"appExtVrsId"] = evidStr;
		}
		NSString *u3 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_REDOWNLOAD_URL, effGuid];
		long st3 = 0;
		NSData *r3 = rw_dd_post_plist_ex(u3, h3, b3, true, false, &st3);
		if (st3 == 200 && rw_dd_parse_asset_plist(r3, "Redownload",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st3 != 200) {
			(void)rw_dd_parse_asset_plist(r3, "Redownload",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage3(rdl) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d imd=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st3, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasImd, diag.keys, diag.msg);
	}

	/* Stage 4: DownloadDispatch /up/updateProduct (when evid is known) */
	if (evidStr != nil && (rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h4 = [baseHdrs mutableCopy];
		h4[@"Content-Type"] = @"application/x-apple-plist";
		if (effDdCookie.length > 0) {
			h4[@"Cookie"] = effDdCookie;
		}
		NSDictionary *b4 = @{
			@"creditDisplay": @"",
			@"guid": effGuid,
			@"salableAdamId": @(itemId),
			@"serialNumber": @"0",
			@"appExtVrsId": evidStr,
		};
		NSString *u4 = [NSString stringWithFormat:@"%s?guid=%@", RW_DD_UPDATE_PRODUCT_URL, effGuid];
		long st4 = 0;
		NSData *r4 = rw_dd_post_plist_ex(u4, h4, b4, true, false, &st4);
		if (st4 == 200 && rw_dd_parse_asset_plist(r4, "UpdateProduct",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st4 != 200) {
			(void)rw_dd_parse_asset_plist(r4, "UpdateProduct",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage4(upd) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st4, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, diag.keys, diag.msg);
	}

	/* Stage 5: ConfiguratorBuy on MZFinance.woa/wa/buyProduct (STDRDL + SHA-1 Mescal signature) */
	if ((rw_monotonic_ms() - t0_ms) < 24000LL) {
		NSMutableDictionary<NSString *, NSString *> *h5 = [baseHdrs mutableCopy];
		h5[@"Content-Type"] = @"application/x-apple-plist";
		if (effBuyCookie.length > 0) {
			h5[@"Cookie"] = effBuyCookie;
		}
		NSMutableDictionary *b5 = [NSMutableDictionary dictionaryWithDictionary:@{
			@"buyWithoutAuthorization": @"true",
			@"creditDisplay": @"",
			@"guid": matchedGuid,
			@"hasAskedToFulfillPreorder": @"true",
			@"hasDoneAgeCheck": @"true",
			@"kbsync": kbsyncB64,
			@"needDiv": @"0",
			@"pricingParameters": @"STDRDL",
			@"productType": @"C",
			@"salableAdamId": @(itemId),
			@"serialNumber": serialB64,
		}];
		if (evidStr != nil) {
			b5[@"appExtVrsId"] = evidStr;
		}
		NSString *u5 = [NSString stringWithFormat:@"https://%@%s?guid=%@",
		    buyHost, RW_DD_FINANCE_BUY_PRODUCT_PATH, matchedGuid];
		long st5 = 0;
		NSData *r5 = rw_dd_post_plist_ex(u5, h5, b5, false, true, &st5);
		if (st5 == 200 && rw_dd_parse_asset_plist(r5, "ConfiguratorBuy",
		        outURL, outFileSize, outChunkHashes, outChunkSize, outSinf, outSourceTag, &diag)) {
			if (outUncompressedSize != NULL) *outUncompressedSize = diag.uncompressed_size;
			return true;
		}
		if (st5 != 200) {
			(void)rw_dd_parse_asset_plist(r5, "ConfiguratorBuy",
			    NULL, NULL, NULL, NULL, NULL, NULL, &diag);
		}
		rw_log("redwood_store[appstored]: DownloadDispatch stage5(buy) miss item=%llu pod=%s http=%ld fail=%.24s st=%ld songs=%zu dp=%zu xtok=%s amd=%d imd=%d gs=%d keys=%.80s msg=\"%.48s\"\n",
		    (unsigned long long)itemId, podTag, st5, diag.fail, diag.plist_status,
		    diag.songs_count, diag.dp_len, xtokSrc, hasAmd, hasImd, hasGs, diag.keys, diag.msg);
	}
	return false;
}

static pthread_mutex_t g_dd_sinf_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSNumber *, NSData *> *g_dd_sinf_by_item = nil;
static NSMutableArray<NSNumber *> *g_dd_sinf_item_lru = nil;
static NSMutableDictionary<NSString *, NSData *> *g_dd_sinf_by_bundle = nil;
static NSMutableArray<NSString *> *g_dd_sinf_bundle_lru = nil;
static volatile uint32_t g_dd_sinf_tmp_seq = 0u;

static bool
