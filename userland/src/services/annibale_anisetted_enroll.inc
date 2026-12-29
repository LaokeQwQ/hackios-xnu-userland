// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Zero-VM On-Device FairPlay Machine Authorization & Credential Enrollment
// for annibale_anisetted.mm.

struct FairPlayAutoEnroll {
	pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
	std::vector<uint64_t> limit_reached_dsids;
	uint64_t last_dsid = 0ULL;
	uint32_t last_user_id = 0u;
	size_t last_keys_written = 0u;
	int64_t last_attempt_ts = 0LL;
	int64_t backoff_until_ms = 0LL;
	std::string last_status = "idle";
	std::string last_error;

	std::string state_path(void) const {
		return g_state.state_dir + "/fp_enroll_state.json";
	}

	bool is_limit_reached_locked(uint64_t dsid) const {
		for (uint64_t d : limit_reached_dsids) {
			if (d == dsid) return true;
		}
		return false;
	}

	void mark_limit_reached_locked(uint64_t dsid) {
		if (dsid == 0ULL || is_limit_reached_locked(dsid)) return;
		if (limit_reached_dsids.size() >= 32u) {
			limit_reached_dsids.erase(limit_reached_dsids.begin());
		}
		limit_reached_dsids.push_back(dsid);
	}

	void load_state(void) {
		pthread_mutex_lock(&mu);
		std::vector<uint8_t> raw;
		if (read_whole_file(state_path(), raw, 16384u)) {
			id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:raw.data() length:raw.size()] options:0 error:nil];
			if ([obj isKindOfClass:[NSDictionary class]]) {
				NSDictionary *d = (NSDictionary *)obj;
				id lds = d[@"limit_reached_dsids"];
				if ([lds isKindOfClass:[NSArray class]]) {
					limit_reached_dsids.clear();
					for (id it in (NSArray *)lds) {
						uint64_t dv = 0ULL;
						if ([it isKindOfClass:[NSNumber class]]) {
							dv = [(NSNumber *)it unsignedLongLongValue];
						} else if ([it isKindOfClass:[NSString class]]) {
							NSString *s = (NSString *)it;
							(void)rw_ani_parse_positive_dsid(s.UTF8String, strlen(s.UTF8String), &dv);
						}
						if (dv > 0ULL) mark_limit_reached_locked(dv);
					}
				}
				if ([d[@"last_dsid"] isKindOfClass:[NSNumber class]]) {
					last_dsid = [(NSNumber *)d[@"last_dsid"] unsignedLongLongValue];
				}
				if ([d[@"last_user_id"] isKindOfClass:[NSNumber class]]) {
					last_user_id = [(NSNumber *)d[@"last_user_id"] unsignedIntValue];
				}
				if ([d[@"last_keys_written"] isKindOfClass:[NSNumber class]]) {
					last_keys_written = (size_t)[(NSNumber *)d[@"last_keys_written"] unsignedLongLongValue];
				}
				if ([d[@"last_attempt_ts"] isKindOfClass:[NSNumber class]]) {
					last_attempt_ts = [(NSNumber *)d[@"last_attempt_ts"] longLongValue];
				}
				if ([d[@"last_status"] isKindOfClass:[NSString class]]) {
					last_status = [(NSString *)d[@"last_status"] UTF8String];
				}
				if ([d[@"last_error"] isKindOfClass:[NSString class]]) {
					last_error = [(NSString *)d[@"last_error"] UTF8String];
				}
			}
		}
		pthread_mutex_unlock(&mu);
	}

	void save_state_locked(void) const {
		NSMutableArray *lds = [NSMutableArray arrayWithCapacity:limit_reached_dsids.size()];
		for (uint64_t d : limit_reached_dsids) {
			[lds addObject:[NSString stringWithFormat:@"%llu", (unsigned long long)d]];
		}
		NSDictionary *obj = @{
			@"limit_reached_dsids": lds,
			@"last_dsid": @(last_dsid),
			@"last_user_id": @(last_user_id),
			@"last_keys_written": @((unsigned long long)last_keys_written),
			@"last_attempt_ts": @(last_attempt_ts),
			@"last_status": rw_safe_nsstr(last_status.c_str(), @"idle"),
			@"last_error": rw_safe_nsstr(last_error.c_str(), @""),
		};
		NSData *json = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
		if (json.length > 0) {
			(void)mkdir(RW_ANI_HAKIOS_DIR, 0755);
			(void)mkdir(g_state.state_dir.c_str(), 0700);
			(void)atomic_write_file(state_path(), json.bytes, json.length, 0600);
		}
	}

	std::string build_status_json(void) {
		std::vector<std::string> sels;
		size_t cred_cnt = g_fpdec.list_credentials(sels);

		std::string sg_pfx;
		pthread_mutex_lock(&g_state.mu);
		if (g_state.store_guid.size() >= 6u) {
			sg_pfx = g_state.store_guid.substr(0, 6) + "******";
		}
		pthread_mutex_unlock(&g_state.mu);

		pthread_mutex_lock(&mu);
		uint64_t ldsid = last_dsid;
		uint32_t luid = last_user_id;
		size_t lkw = last_keys_written;
		int64_t lts = last_attempt_ts;
		size_t lim_cnt = limit_reached_dsids.size();
		bool in_bo = (rw_ani_monotonic_ms() < backoff_until_ms);
		std::string lst = last_status;
		std::string lerr = last_error;
		pthread_mutex_unlock(&mu);

		NSMutableArray *selArr = [NSMutableArray arrayWithCapacity:sels.size()];
		for (const auto &s : sels) {
			[selArr addObject:rw_safe_nsstr(s.c_str(), @"")];
		}
		NSDictionary *d = @{
			@"status": @"ok",
			@"zero_vm_enroll": @YES,
			@"has_creds": @(cred_cnt > 0u),
			@"cred_count": @((unsigned long long)cred_cnt),
			@"selectors": selArr,
			@"last_dsid": @(ldsid),
			@"last_user_id": [NSString stringWithFormat:@"%08x", luid],
			@"last_keys_written": @((unsigned long long)lkw),
			@"last_attempt_ts": @(lts),
			@"last_status": rw_safe_nsstr(lst.c_str(), @"idle"),
			@"last_error": rw_safe_nsstr(lerr.c_str(), @""),
			@"limit_reached_count": @((unsigned long long)lim_cnt),
			@"in_cooldown": @(in_bo),
			@"store_guid_hint": rw_safe_nsstr(sg_pfx.c_str(), @""),
		};
		NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
		return json.length ? std::string((const char *)json.bytes, json.length) : "{\"status\":\"ok\"}";
	}

	int enroll_sync(const std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		if (req_body.empty()) {
			out_json = "{\"status\":\"error\",\"error\":\"empty_body\"}";
			return 400;
		}
		NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
		id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) {
			out_json = "{\"status\":\"error\",\"error\":\"invalid_json\"}";
			return 400;
		}
		NSDictionary *req = (NSDictionary *)obj;

		uint64_t dsid = 0ULL;
		id dsidObj = req[@"dsid"];
		if ([dsidObj isKindOfClass:[NSNumber class]]) {
			dsid = [(NSNumber *)dsidObj unsignedLongLongValue];
		} else if ([dsidObj isKindOfClass:[NSString class]]) {
			NSString *ds = (NSString *)dsidObj;
			(void)rw_ani_parse_positive_dsid(ds.UTF8String, strlen(ds.UTF8String), &dsid);
		}
		NSString *xtokNs = [req[@"x_token"] isKindOfClass:[NSString class]] ? (NSString *)req[@"x_token"] : nil;
		NSString *podNs = [req[@"pod"] isKindOfClass:[NSString class]] ? (NSString *)req[@"pod"] : nil;
		NSString *sfNs = [req[@"storefront"] isKindOfClass:[NSString class]] ? (NSString *)req[@"storefront"] : nil;
		NSString *urlNs = [req[@"authorize_url"] isKindOfClass:[NSString class]] ? (NSString *)req[@"authorize_url"] : nil;
		NSString *mnameNs = [req[@"machine_name"] isKindOfClass:[NSString class]] ? (NSString *)req[@"machine_name"] : nil;
		bool force = [req[@"force"] isKindOfClass:[NSNumber class]] && [(NSNumber *)req[@"force"] boolValue];

		if (dsid == 0ULL || xtokNs == nil || xtokNs.length == 0 || xtokNs.length > 4096) {
			out_json = "{\"status\":\"error\",\"error\":\"missing_dsid_or_x_token\"}";
			return 400;
		}

		char target_url[256] = "";
		if (urlNs.length > 0 && rw_fp_enroll_valid_apple_url(urlNs.UTF8String)) {
			snprintf(target_url, sizeof(target_url), "%s", urlNs.UTF8String);
		} else if (podNs.length > 0 && rw_fp_enroll_build_pod_url(podNs.UTF8String, target_url, sizeof(target_url))) {
			/* resolved from pod */
		} else {
			snprintf(target_url, sizeof(target_url), "https://buy.itunes.apple.com/commerce/machine/authorize");
		}

		pthread_mutex_lock(&mu);
		std::vector<std::string> existing_sels;
		size_t existing_cnt = g_fpdec.list_credentials(existing_sels);
		bool lim = is_limit_reached_locked(dsid);
		int64_t now_ms = rw_ani_monotonic_ms();
		bool in_bo = (now_ms < backoff_until_ms);
		rw_fp_enroll_gate_t gate = rw_fp_enroll_decide_gate(existing_cnt, force, lim, in_bo);
		if (gate == RW_FP_ENROLL_SKIP_LIMIT) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"status\":\"limit_reached\",\"error\":\"max_5_computers\"}";
			return 409;
		}
		if (gate == RW_FP_ENROLL_SKIP_EXISTS) {
			pthread_mutex_unlock(&mu);
			NSMutableArray *arr = [NSMutableArray arrayWithCapacity:existing_sels.size()];
			for (const auto &s : existing_sels) [arr addObject:rw_safe_nsstr(s.c_str(), @"")];
			NSDictionary *d = @{
				@"status": @"already_enrolled",
				@"cred_count": @((unsigned long long)existing_cnt),
				@"selectors": arr,
			};
			NSData *j = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			out_json = j.length ? std::string((const char *)j.bytes, j.length) : "{\"status\":\"already_enrolled\"}";
			return 200;
		}
		if (gate == RW_FP_ENROLL_SKIP_BACKOFF) {
			int64_t rem = (backoff_until_ms - now_ms + 999LL) / 1000LL;
			pthread_mutex_unlock(&mu);
			char buf[128];
			snprintf(buf, sizeof(buf), "{\"status\":\"cooldown\",\"retry_after_sec\":%lld}", (long long)rem);
			out_json = buf;
			return 429;
		}

		last_dsid = dsid;
		last_attempt_ts = (int64_t)time(NULL);
		last_status = "enrolling";
		last_error.clear();

		uint8_t hw6[rw_fp_enroll::kHardwareBytes] = {};
		std::string guid_upper;
		std::string dev_id_snap;
		std::string lu_snap;
		std::string rinfo_snap;
		std::string md_otp, md_mid, amd_otp, amd_mid;
		bool gsa_ok = false, store_ok = false;

		pthread_mutex_lock(&g_state.mu);
		bool had_guid = !g_state.store_guid.empty();
		g_state.ensure_identity_locked();
		if (!had_guid) {
			(void)mkdir(RW_ANI_HAKIOS_DIR, 0755);
			(void)mkdir(g_state.state_dir.c_str(), 0700);
			(void)g_state.save_meta_locked();
		}
		guid_upper = g_state.store_guid;
		dev_id_snap = g_state.device_id;
		lu_snap = g_state.local_user_hash;
		rinfo_snap = g_state.routing_info;
		gsa_ok = g_state.provision_locked(false);
		if (gsa_ok && g_state.profile) {
			try {
				md_mid = g_state.profile->machine_id_header();
				md_otp = g_state.profile->otp_header(apple_auth::time_counter(time(NULL)));
			} catch (...) { gsa_ok = false; }
		}
		store_ok = g_state.provision_store_locked(false);
		if (store_ok && g_state.store_profile) {
			try {
				amd_mid = g_state.store_profile->machine_id_header();
				amd_otp = g_state.store_profile->otp_header(apple_auth::time_counter(time(NULL)));
			} catch (...) { store_ok = false; }
		}
		pthread_mutex_unlock(&g_state.mu);

		if (guid_upper.size() != 12u || !hex_to_bytes(guid_upper.c_str(), hw6, 6u)) {
			last_status = "error";
			last_error = "invalid_store_guid";
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			out_json = "{\"status\":\"error\",\"error\":\"invalid_store_guid\"}";
			return 500;
		}
		for (char &ch : guid_upper) {
			if (ch >= 'a' && ch <= 'f') ch = (char)(ch - ('a' - 'A'));
		}

		std::string machine_name = "AnnibaleMac";
		if (mnameNs.length > 0 && mnameNs.length <= 48) {
			std::string clean;
			const char *ms = mnameNs.UTF8String;
			for (size_t i = 0u; ms[i] != '\0'; i++) {
				unsigned char c = (unsigned char)ms[i];
				if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
				    (c >= '0' && c <= '9') || c == '-' || c == '_') {
					clean.push_back((char)c);
				}
			}
			if (!clean.empty()) machine_name = clean;
		} else if (guid_upper.size() >= 4u) {
			machine_name = "AnnibaleMac-" + guid_upper.substr(8, 4);
		}

		uint8_t kbsync[rw_fp_enroll::kStoreKbsyncBytes] = {};
		uint8_t payload[rw_fp_enroll::kSessionPayloadBytes] = {};
		std::string kberr;
		if (!rw_fp_enroll::derive_machine_authorize(hw6, dsid, kbsync, payload, &kberr)) {
			rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
			last_status = "error";
			last_error = kberr.empty() ? "kbsync_derive_failed" : kberr;
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			out_json = "{\"status\":\"error\",\"error\":\"kbsync_derive_failed\"}";
			return 500;
		}
		NSString *kbB64 = [[NSData dataWithBytes:kbsync length:sizeof(kbsync)] base64EncodedStringWithOptions:0];
		rw_fp_enroll::secure_zero(kbsync, sizeof(kbsync));

		NSDictionary *plistDict = @{
			@"kbsync": kbB64 ?: @"",
			@"guid": rw_safe_nsstr(guid_upper.c_str(), @""),
			@"machineName": rw_safe_nsstr(machine_name.c_str(), @"AnnibaleMac"),
			@"ownerDsid": @(dsid),
			@"needDiv": @"1",
			@"xToken": xtokNs,
			@"reason": @"refetchApps",
		};
		NSError *plErr = nil;
		NSData *plistBody = [NSPropertyListSerialization dataWithPropertyList:plistDict
		                                                              format:NSPropertyListXMLFormat_v1_0
		                                                             options:0
		                                                               error:&plErr];
		if (!plistBody.length) {
			rw_fp_enroll::secure_zero(payload, sizeof(payload));
			rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
			last_status = "error";
			last_error = "plist_encode_failed";
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			out_json = "{\"status\":\"error\",\"error\":\"plist_encode_failed\"}";
			return 500;
		}

		NSString *dsidStr = [NSString stringWithFormat:@"%llu", (unsigned long long)dsid];
		NSMutableDictionary *hdrs = [@{
			@"User-Agent": @RW_ANI_STORE_USER_AGENT,
			@"Content-Type": @"application/x-apple-plist",
			@"Accept-Language": @"en-US",
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-FM-Dsid": dsidStr,
			@"X-Dsid": dsidStr,
			@"ICloud-DSID": dsidStr,
			@"X-Token": xtokNs,
			@"X-Apple-I-Client-Time": rw_safe_nsstr(iso_utc_now().c_str(), @""),
			@"X-Apple-Locale": @"en_US",
			@"X-Apple-I-TimeZone": @"UTC",
		} mutableCopy];
		if (!dev_id_snap.empty()) hdrs[@"X-Mme-Device-Id"] = rw_safe_nsstr(dev_id_snap.c_str(), @"");
		if (!lu_snap.empty()) hdrs[@"X-Apple-I-MD-LU"] = rw_safe_nsstr(lu_snap.c_str(), @"");
		if (!rinfo_snap.empty()) hdrs[@"X-Apple-I-MD-RINFO"] = rw_safe_nsstr(rinfo_snap.c_str(), @RW_ANI_DEFAULT_RINFO);
		if (gsa_ok && !md_otp.empty() && !md_mid.empty()) {
			hdrs[@"X-Apple-I-MD"] = rw_safe_nsstr(md_otp.c_str(), @"");
			hdrs[@"X-Apple-I-MD-M"] = rw_safe_nsstr(md_mid.c_str(), @"");
		}
		if (store_ok && !amd_otp.empty() && !amd_mid.empty()) {
			hdrs[@"X-Apple-AMD"] = rw_safe_nsstr(amd_otp.c_str(), @"");
			hdrs[@"X-Apple-AMD-M"] = rw_safe_nsstr(amd_mid.c_str(), @"");
		}
		if (sfNs.length > 0 && sfNs.length <= 64) {
			hdrs[@"X-Apple-Store-Front"] = sfNs;
		}

		fprintf(stderr, "[annibale_anisetted] fp_enroll POST %s dsid=%llu gsa=%d amd=%d guid=%s...\n",
		    target_url, (unsigned long long)dsid, gsa_ok ? 1 : 0, store_ok ? 1 : 0,
		    guid_upper.substr(0, 6).c_str());

		long http_st = 0;
		NSData *respData = https_apple_ipv4(@"POST", rw_safe_nsstr(target_url, @""), hdrs, plistBody, &http_st);
		if (http_st == 0 || !respData.length) {
			rw_fp_enroll::secure_zero(payload, sizeof(payload));
			rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
			last_status = "network_error";
			last_error = "apple_connect_failed";
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			out_json = "{\"status\":\"error\",\"error\":\"apple_connect_failed\"}";
			return 502;
		}

		id respPl = [NSPropertyListSerialization propertyListWithData:respData options:0 format:NULL error:nil];
		NSDictionary *fields = [respPl isKindOfClass:[NSDictionary class]] ? (NSDictionary *)respPl : nil;

		std::string ft_str;
		std::string msg_str;
		if (fields != nil) {
			id ftObj = fields[@"failureType"];
			if ([ftObj isKindOfClass:[NSString class]]) ft_str = [(NSString *)ftObj UTF8String];
			else if ([ftObj isKindOfClass:[NSNumber class]]) ft_str = [[(NSNumber *)ftObj stringValue] UTF8String];
			if ([fields[@"customerMessage"] isKindOfClass:[NSString class]]) {
				msg_str += [(NSString *)fields[@"customerMessage"] UTF8String];
			}
			id dlg = fields[@"dialog"];
			if ([dlg isKindOfClass:[NSDictionary class]]) {
				NSDictionary *dd = (NSDictionary *)dlg;
				if ([dd[@"message"] isKindOfClass:[NSString class]]) {
					msg_str += " ";
					msg_str += [(NSString *)dd[@"message"] UTF8String];
				}
				if ([dd[@"explanation"] isKindOfClass:[NSString class]]) {
					msg_str += " ";
					msg_str += [(NSString *)dd[@"explanation"] UTF8String];
				}
			}
		}

		if (rw_fp_enroll_is_limit_failure(ft_str.c_str(), msg_str.c_str())) {
			rw_fp_enroll::secure_zero(payload, sizeof(payload));
			rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
			mark_limit_reached_locked(dsid);
			last_status = "limit_reached";
			last_error = ft_str.empty() ? "max_5_computers" : ("failureType_" + ft_str);
			save_state_locked();
			pthread_mutex_unlock(&mu);
			fprintf(stderr, "[annibale_anisetted] fp_enroll LIMIT REACHED (5 computers) dsid=%llu ft=%s\n",
			    (unsigned long long)dsid, ft_str.c_str());
			out_json = "{\"status\":\"limit_reached\",\"error\":\"max_5_computers\"}";
			return 409;
		}

		if (rw_fp_enroll_is_auth_expired(http_st, ft_str.c_str())) {
			rw_fp_enroll::secure_zero(payload, sizeof(payload));
			rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
			last_status = "session_expired";
			last_error = ft_str.empty() ? ("http_" + std::to_string(http_st)) : ("failureType_" + ft_str);
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			fprintf(stderr, "[annibale_anisetted] fp_enroll session expired http=%ld ft=%s\n",
			    http_st, ft_str.c_str());
			out_json = "{\"status\":\"session_expired\",\"error\":\"auth_expired\"}";
			return 401;
		}

		NSData *kbData = (fields != nil && [fields[@"keybag"] isKindOfClass:[NSData class]])
		    ? (NSData *)fields[@"keybag"] : nil;
		if (http_st != 200 || !ft_str.empty() || kbData.length == 0) {
			rw_fp_enroll::secure_zero(payload, sizeof(payload));
			rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
			char ebuf[128];
			snprintf(ebuf, sizeof(ebuf), "http_%ld_ft_%s_kb_%lu",
			    http_st, ft_str.empty() ? "none" : ft_str.c_str(), (unsigned long)kbData.length);
			last_status = "rejected";
			last_error = ebuf;
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			fprintf(stderr, "[annibale_anisetted] fp_enroll rejected: %s\n", ebuf);
			NSDictionary *ed = @{
				@"status": @"error",
				@"error": @"authorize_rejected",
				@"http_status": @(http_st),
				@"failure_type": rw_safe_nsstr(ft_str.c_str(), @""),
			};
			NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
			out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"status\":\"error\"}";
			return 502;
		}

		rw_fp_enroll::EnrollResult eres;
		std::string uerr;
		bool unwrapped = rw_fp_enroll::unwrap_keybag_to_keys(
		    (const uint8_t *)kbData.bytes, kbData.length, payload, hw6, dsid, eres, &uerr);
		rw_fp_enroll::secure_zero(payload, sizeof(payload));
		rw_fp_enroll::secure_zero(hw6, sizeof(hw6));
		if (!unwrapped || eres.keys.empty()) {
			eres.clear();
			last_status = "unwrap_failed";
			last_error = uerr.empty() ? "keybag_unwrap_failed" : uerr;
			backoff_until_ms = rw_ani_monotonic_ms() + 60000LL;
			save_state_locked();
			pthread_mutex_unlock(&mu);
			fprintf(stderr, "[annibale_anisetted] fp_enroll unwrap failed: %s\n", last_error.c_str());
			NSDictionary *ed = @{
				@"status": @"error",
				@"error": @"unwrap_failed",
				@"detail": rw_safe_nsstr(uerr.c_str(), @"unwrap_failed"),
			};
			NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
			out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"status\":\"error\"}";
			return 500;
		}

		g_fpdec.ensure_cred_dir();
		size_t written = 0u;
		NSMutableArray *writtenSels = [NSMutableArray arrayWithCapacity:eres.keys.size()];
		for (const auto &ak : eres.keys) {
			char fn[32] = "";
			if (!rw_fp_enroll_format_cred_name(eres.user_id, ak.key_id, fn)) continue;
			std::string full = g_fpdec.cred_dir + "/" + fn;
			if (atomic_write_file(full, ak.credential, rw_fp_enroll::kModelKeyBytes, 0600)) {
				written++;
				char sel[24];
				snprintf(sel, sizeof(sel), "%08x_%08x", eres.user_id, ak.key_id);
				[writtenSels addObject:[NSString stringWithUTF8String:sel]];
			}
		}
		uint32_t uid_done = eres.user_id;
		eres.clear();

		last_user_id = uid_done;
		last_keys_written = written;
		last_status = (written > 0u) ? "enrolled" : "write_failed";
		last_error = (written > 0u) ? "" : "cred_write_failed";
		backoff_until_ms = 0LL;
		save_state_locked();
		pthread_mutex_unlock(&mu);

		fprintf(stderr, "[annibale_anisetted] fp_enroll OK user=%08x keys_written=%zu (zero-VM)\n",
		    uid_done, written);

		std::string scan_json = g_fpdec.run_scan_sync("auto_enroll");
		NSDictionary *okd = @{
			@"status": @"ok",
			@"user_id": [NSString stringWithFormat:@"%08x", uid_done],
			@"keys_written": @((unsigned long long)written),
			@"selectors": writtenSels,
		};
		NSData *okj = [NSJSONSerialization dataWithJSONObject:okd options:0 error:nil];
		out_json = okj.length ? std::string((const char *)okj.bytes, okj.length) : "{\"status\":\"ok\"}";
		(void)scan_json;
		return (written > 0u) ? 200 : 500;
	}
};

static FairPlayAutoEnroll g_fpenroll;
