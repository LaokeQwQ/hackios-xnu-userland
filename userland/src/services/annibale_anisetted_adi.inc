// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Persistent Clean-Room ADI State Manager (iOS platform=3 + Mac platform=1
// auto-detect, Store V1 /md*, Store V1.5 /store*, /kbsync, and Self-2FA
// /login_code) for annibale_anisetted.mm.

struct AnisetteState {
	pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
	std::string state_dir = RW_ANI_DEFAULT_STATE_DIR;
	apple_auth::HardwareId hw{};
	std::string device_id;
	std::string local_user_hash;
	std::string serial_number;
	std::string store_guid;
	std::string routing_info = RW_ANI_DEFAULT_RINFO;
	std::unique_ptr<apple_auth::Profile> profile;
	std::unique_ptr<apple_auth::Profile> store_profile;
	std::unordered_map<uint64_t, std::unique_ptr<apple_auth::Profile>> md_profiles;
	rw_prov_slot_meta_t prov_meta[RW_ANI_MAX_PROV_SESSIONS] = {};
	std::unique_ptr<apple_auth::ProvisioningSession> prov_sessions[RW_ANI_MAX_PROV_SESSIONS];
	uint32_t next_prov_sid = 1u;
	rw_ani_backoff_t gsa_backoff = { 0u, 0LL };
	rw_ani_backoff_t store_backoff = { 0u, 0LL };

	std::string meta_path(void) const { return state_dir + "/state.json"; }
	std::string prof_path(void) const { return state_dir + "/profile.bin"; }
	std::string store_prof_path(void) const { return state_dir + "/store_profile.bin"; }
	std::string md_prof_path(uint64_t dsid) const {
		char buf[128];
		snprintf(buf, sizeof(buf), "/md_%llu.bin", (unsigned long long)dsid);
		return state_dir + std::string(buf);
	}

	void sweep_prov_locked(int64_t now) {
		for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
			if (rw_prov_slot_is_expired(&prov_meta[i], now)) {
				prov_meta[i].active = false;
				prov_meta[i].session_id = 0u;
				prov_meta[i].dsid = 0ULL;
				prov_sessions[i].reset();
			}
		}
	}

	static rw_ani_platform_t configured_platform(void) {
		int fd = open(RW_ANI_PLATFORM_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0) {
			return RW_ANI_PLAT_IPHONE;
		}
		rw_ani_platform_t plat = RW_ANI_PLAT_IPHONE;
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
		    (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
		    st.st_size >= 0 && st.st_size <= RW_ANI_PLATFORM_MAX_BYTES) {
			char raw[RW_ANI_PLATFORM_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_ANI_PLATFORM_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				plat = rw_ani_parse_platform_flag(raw, (size_t)n);
			}
		}
		close(fd);
		return plat;
	}

	static rw_ani_platform_t platform_of_profile(const apple_auth::Profile &p) {
		return (p.platform() == apple_auth::ProfilePlatform::iphone)
		    ? RW_ANI_PLAT_IPHONE
		    : RW_ANI_PLAT_MAC;
	}

	static std::string generate_synthetic_serial(void) {
		static const char kAlpha[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
		uint8_t rnd[10];
		arc4random_buf(rnd, sizeof(rnd));
		std::string s;
		s.reserve(10u);
		for (size_t i = 0u; i < sizeof(rnd); i++) {
			s.push_back(kAlpha[rnd[i] & 31u]);
		}
		return s;
	}

	void ensure_identity_locked(void) {
		if (device_id.empty() || local_user_hash.empty()) {
			arc4random_buf(hw.data(), hw.size());
			device_id = [[[NSUUID UUID] UUIDString] UTF8String];
			NSData *didBytes = [NSData dataWithBytes:device_id.data() length:device_id.size()];
			NSString *b64 = [didBytes base64EncodedStringWithOptions:0];
			if (b64.length > 0) {
				local_user_hash = b64.UTF8String;
			} else {
				uint8_t lu_raw[32];
				arc4random_buf(lu_raw, sizeof(lu_raw));
				local_user_hash = bytes_to_hex(lu_raw, sizeof(lu_raw), true);
			}
			routing_info = RW_ANI_DEFAULT_RINFO;
		}
		if (!rw_ani_serial_is_valid(serial_number.c_str(), serial_number.size())) {
			serial_number = generate_synthetic_serial();
		}
		if (store_guid.empty()) {
			uint8_t g_raw[6];
			arc4random_buf(g_raw, sizeof(g_raw));
			store_guid = bytes_to_hex(g_raw, sizeof(g_raw), true);
		}
	}

	bool save_meta_locked(void) const {
		NSMutableDictionary *d = [@{
			@"hw_hex": rw_safe_nsstr(bytes_to_hex(hw.data(), hw.size(), false).c_str(), @""),
			@"device_id": rw_safe_nsstr(device_id.c_str(), @""),
			@"local_user_hash": rw_safe_nsstr(local_user_hash.c_str(), @""),
			@"store_guid": rw_safe_nsstr(store_guid.c_str(), @""),
			@"rinfo": rw_safe_nsstr(routing_info.c_str(), @RW_ANI_DEFAULT_RINFO),
		} mutableCopy];
		if (rw_ani_serial_is_valid(serial_number.c_str(), serial_number.size())) {
			d[@"serial_number"] = rw_safe_nsstr(serial_number.c_str(), @"");
		}
		NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
		if (!json.length) return false;
		return atomic_write_file(meta_path(), json.bytes, json.length, 0600);
	}

	void load_from_disk_locked(void) {
		std::vector<uint8_t> mb;
		if (!read_whole_file(meta_path(), mb, 16384u)) {
			return;
		}
		id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:mb.data() length:mb.size()] options:0 error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) return;
		NSDictionary *d = (NSDictionary *)obj;
		NSString *hwHex = d[@"hw_hex"];
		NSString *devId = d[@"device_id"];
		NSString *lu = d[@"local_user_hash"];
		NSString *sn = d[@"serial_number"];
		NSString *sg = d[@"store_guid"];
		NSString *ri = d[@"rinfo"];
		if (![hwHex isKindOfClass:[NSString class]] || ![devId isKindOfClass:[NSString class]] ||
		    ![lu isKindOfClass:[NSString class]]) {
			return;
		}
		apple_auth::HardwareId parsed_hw{};
		if (!hex_to_bytes(hwHex.UTF8String, parsed_hw.data(), parsed_hw.size())) return;
		hw = parsed_hw;
		device_id = devId.UTF8String;
		local_user_hash = lu.UTF8String;
		if ([sn isKindOfClass:[NSString class]] && sn.UTF8String != NULL &&
		    rw_ani_serial_is_valid(sn.UTF8String, strlen(sn.UTF8String))) {
			serial_number = sn.UTF8String;
		}
		if ([sg isKindOfClass:[NSString class]] && sg.length > 0) {
			store_guid = sg.UTF8String;
		}
		if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
			routing_info = ri.UTF8String;
		}

		std::vector<uint8_t> pb;
		if (read_whole_file(prof_path(), pb, 65536u)) {
			try {
				auto p = apple_auth::Profile::import_file(
				    apple_auth::ByteView(pb.data(), pb.size()), hw, RW_ANI_PROFILE_NAME);
				rw_ani_platform_t loaded_plat = platform_of_profile(p);
				profile = std::make_unique<apple_auth::Profile>(std::move(p));
				fprintf(stderr, "[annibale_anisetted] loaded persisted ADI profile (%zu B, plat=%s, rinfo=%s)\n",
				    pb.size(), rw_ani_platform_name(loaded_plat), routing_info.c_str());
			} catch (const std::exception &e) {
				fprintf(stderr, "[annibale_anisetted] persisted profile invalid (%s), will re-provision on demand\n", e.what());
				profile.reset();
			}
		}

		std::vector<uint8_t> spb;
		if (read_whole_file(store_prof_path(), spb, 65536u)) {
			try {
				auto sp = apple_auth::Profile::import_file(
				    apple_auth::ByteView(spb.data(), spb.size()), hw, RW_ANI_STORE_PROF_NAME);
				store_profile = std::make_unique<apple_auth::Profile>(std::move(sp));
				fprintf(stderr, "[annibale_anisetted] loaded persisted Store AMD profile (%zu B)\n", spb.size());
			} catch (const std::exception &e) {
				fprintf(stderr, "[annibale_anisetted] persisted Store profile invalid (%s), will re-provision on demand\n", e.what());
				store_profile.reset();
			}
		}
	}

	bool provision_locked(bool force_reset, int plat_override = 0) {
		if (force_reset) {
			profile.reset();
			unlink(prof_path().c_str());
			rw_ani_backoff_on_success(&gsa_backoff);
		}
		if (profile) return true;
		int64_t now_ms = rw_ani_monotonic_ms();
		if (!force_reset && rw_ani_backoff_is_open(&gsa_backoff, now_ms)) {
			return false;
		}

		(void)mkdir(RW_ANI_HAKIOS_DIR, 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		ensure_identity_locked();

		rw_ani_platform_t target_plat = configured_platform();
		if (plat_override == RW_ANI_PLAT_MAC || plat_override == RW_ANI_PLAT_IPHONE) {
			target_plat = (rw_ani_platform_t)plat_override;
		}
		if (force_reset && target_plat == RW_ANI_PLAT_IPHONE && local_user_hash.size() == 64u && !device_id.empty()) {
			NSData *didBytes = [NSData dataWithBytes:device_id.data() length:device_id.size()];
			NSString *b64 = [didBytes base64EncodedStringWithOptions:0];
			if (b64.length > 0) {
				local_user_hash = b64.UTF8String;
			}
		}
		const char *ci_str = rw_ani_client_info_for_platform(target_plat);
		apple_auth::ProfilePlatform aa_plat = (target_plat == RW_ANI_PLAT_IPHONE)
		    ? apple_auth::ProfilePlatform::iphone
		    : apple_auth::ProfilePlatform::mac;

		NSMutableDictionary *hdrs = [@{
			@"User-Agent": (target_plat == RW_ANI_PLAT_IPHONE) ? @"akd/1.0" : @RW_ANI_PROV_USER_AGENT,
			@"Content-Type": @"application/x-www-form-urlencoded",
			@"X-Mme-Device-Id": rw_safe_nsstr(device_id.c_str(), @""),
			@"X-Apple-I-MD-LU": rw_safe_nsstr(local_user_hash.c_str(), @""),
			@"X-MMe-Client-Info": rw_safe_nsstr(ci_str, @RW_ANI_PROV_CLIENT_INFO_MAC),
			@"X-Apple-Client-App-Name": (target_plat == RW_ANI_PLAT_IPHONE) ? @"akd" : @RW_ANI_PROV_APP_NAME,
			@"X-Apple-I-Client-Time": rw_safe_nsstr(iso_utc_now().c_str(), @""),
			@"X-Apple-I-TimeZone": @"UTC",
		} mutableCopy];
		if (target_plat == RW_ANI_PLAT_IPHONE) {
			hdrs[@"X-Apple-I-Locale"] = @"en_US";
		} else {
			hdrs[@"X-Apple-Locale"] = @"en_US";
		}
		if (rw_ani_serial_is_valid(serial_number.c_str(), serial_number.size())) {
			hdrs[@"X-Apple-I-SRL-NO"] = rw_safe_nsstr(serial_number.c_str(), @"");
		}

		long st = 0;
		NSData *bagData = https_apple_ipv4(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
		if (st != 200 || !bagData.length) {
			int64_t dms = rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] lookup failed http=%ld (backoff=%lldms)\n", st, (long long)dms);
			return false;
		}
		NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
		NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
		NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
		NSString *endUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midFinishProvisioning"] : nil;
		if (![startUrl isKindOfClass:[NSString class]] || !startUrl.length ||
		    ![endUrl isKindOfClass:[NSString class]] || !endUrl.length) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] lookup missing provisioning URLs\n");
			return false;
		}

		hdrs[@"X-Apple-I-Client-Time"] = rw_safe_nsstr(iso_utc_now().c_str(), @"");
		NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
		NSData *spimResp = https_apple_ipv4(@"POST", startUrl, hdrs, [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
		if (st != 200 || !spimResp.length) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] midStartProvisioning failed http=%ld\n", st);
			return false;
		}
		NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
		NSDictionary *spimRespDict = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"] : nil;
		NSString *spimB64 = [spimRespDict isKindOfClass:[NSDictionary class]] ? spimRespDict[@"spim"] : nil;
		NSData *spim = [spimB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
		if (!spim.length) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] missing spim\n");
			return false;
		}

		try {
			apple_auth::ProvisioningSession ps(
			    apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
			    hw, (uint32_t)time(NULL), aa_plat);
			std::string cpimB64 = apple_auth::base64(ps.request());

			hdrs[@"X-Apple-I-Client-Time"] = rw_safe_nsstr(iso_utc_now().c_str(), @"");
			NSString *endXml = [NSString stringWithFormat:
			    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict>"
			    "<key>cpim</key><string>%s</string></dict></dict></plist>", cpimB64.c_str()];
			NSData *endResp = https_apple_ipv4(@"POST", endUrl, hdrs, [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
			if (st != 200 || !endResp.length) {
				(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[annibale_anisetted] midFinishProvisioning failed http=%ld\n", st);
				return false;
			}
			NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
			NSDictionary *er = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"Response"] : nil;
			NSString *ptmB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"ptm"] : nil;
			NSString *tkB64 = [er isKindOfClass:[NSDictionary class]] ? er[@"tk"] : nil;
			NSString *ri = [er isKindOfClass:[NSDictionary class]] ? er[@"X-Apple-I-MD-RINFO"] : nil;
			NSData *ptm = [ptmB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:ptmB64 options:0] : nil;
			NSData *tk = [tkB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
			if (!ptm.length || tk.length != 16) {
				(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[annibale_anisetted] invalid ptm/tk\n");
				return false;
			}

			apple_auth::Block tkBlk{};
			memcpy(tkBlk.data(), tk.bytes, 16);
			auto p = ps.finish(apple_auth::ByteView((const uint8_t *)ptm.bytes, ptm.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_PROFILE_NAME);

			if ([ri isKindOfClass:[NSString class]] && ri.length > 0) {
				routing_info = ri.UTF8String;
			} else {
				routing_info = RW_ANI_DEFAULT_RINFO;
			}
			(void)save_meta_locked();
			(void)atomic_write_file(prof_path(), blob.data(), blob.size(), 0600);
			profile = std::make_unique<apple_auth::Profile>(std::move(p));
			rw_ani_backoff_on_success(&gsa_backoff);
			fprintf(stderr, "[annibale_anisetted] provisioned OK (plat=%s, blob=%zu B, rinfo=%s)\n",
			    rw_ani_platform_name(target_plat), blob.size(), routing_info.c_str());
			return true;
		} catch (const std::exception &e) {
			(void)rw_ani_backoff_on_failure(&gsa_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] provision exception: %s\n", e.what());
			return false;
		}
	}

	std::string build_headers_json(bool force_reprovision, int plat_override = 0) {
		pthread_mutex_lock(&mu);
		bool ok = provision_locked(force_reprovision, plat_override);
		std::string out;
		if (ok && profile) {
			try {
				rw_ani_platform_t active_plat = platform_of_profile(*profile);
				const char *ci_str = rw_ani_client_info_for_platform(active_plat);
				std::string mid = profile->machine_id_header();
				std::string otp = profile->otp_header(apple_auth::time_counter(time(NULL)));
				std::string now = iso_utc_now();
				NSMutableDictionary *d = [@{
					@"X-Apple-I-MD": rw_safe_nsstr(otp.c_str(), @""),
					@"X-Apple-I-MD-M": rw_safe_nsstr(mid.c_str(), @""),
					@"X-Apple-I-MD-RINFO": rw_safe_nsstr(routing_info.c_str(), @RW_ANI_DEFAULT_RINFO),
					@"X-Apple-I-MD-LU": rw_safe_nsstr(local_user_hash.c_str(), @""),
					@"X-Apple-I-Client-Time": rw_safe_nsstr(now.c_str(), @""),
					@"X-Apple-I-TimeZone": @"UTC",
					@"X-Apple-Locale": @"en_US",
					@"X-Redwood-GSA-Client-Info": rw_safe_nsstr(ci_str, @RW_ANI_PROV_CLIENT_INFO_MAC),
					@"X-Redwood-GSA-Device-Id": rw_safe_nsstr(device_id.c_str(), @""),
					@"X-Redwood-ADI-Platform": rw_safe_nsstr(rw_ani_platform_name(active_plat), @"mac"),
				} mutableCopy];
				if (active_plat == RW_ANI_PLAT_IPHONE) {
					d[@"X-Apple-I-Locale"] = @"en_US";
				}
				if (rw_ani_serial_is_valid(serial_number.c_str(), serial_number.size())) {
					d[@"X-Apple-I-SRL-NO"] = rw_safe_nsstr(serial_number.c_str(), @"");
				}
				NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
				if (json.length) {
					out.assign((const char *)json.bytes, json.length);
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[annibale_anisetted] otp error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	std::string build_login_code_json(void) {
		pthread_mutex_lock(&mu);
		bool ok = provision_locked(false);
		std::string out;
		if (ok && profile) {
			try {
				int64_t now = (int64_t)time(NULL);
				if (now < 0LL) now = 0LL;
				uint32_t ctr = apple_auth::time_counter(now);
				uint32_t ttl = rw_ani_login_code_ttl_sec(now);
				apple_auth::Block otp16 = profile->otp(ctr);
				apple_auth::MachineId mid60 = profile->machine_id();
				uint32_t code = 0u;
				bool derived = rw_ani_derive_login_code(otp16.data(), mid60.data(), &code);
				volatile uint8_t *votp = otp16.data();
				for (size_t i = 0u; i < otp16.size(); i++) votp[i] = 0u;
				volatile uint8_t *vmid = mid60.data();
				for (size_t i = 0u; i < mid60.size(); i++) vmid[i] = 0u;
				if (derived) {
					const char *aplat = rw_ani_platform_name(platform_of_profile(*profile));
					char buf[160];
					int n = snprintf(buf, sizeof(buf),
					    "{\"code\":%u,\"counter\":%u,\"ttl\":%u,\"adi_platform\":\"%s\"}",
					    code, ctr, ttl, aplat);
					if (n > 0 && (size_t)n < sizeof(buf)) {
						out.assign(buf, (size_t)n);
					}
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[annibale_anisetted] login_code error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	bool provision_store_locked(bool force_reset) {
		if (force_reset) {
			store_profile.reset();
			unlink(store_prof_path().c_str());
			rw_ani_backoff_on_success(&store_backoff);
		}
		if (store_profile) return true;
		int64_t now_ms = rw_ani_monotonic_ms();
		if (!force_reset && rw_ani_backoff_is_open(&store_backoff, now_ms)) {
			return false;
		}

		(void)mkdir(RW_ANI_HAKIOS_DIR, 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		ensure_identity_locked();

		NSMutableDictionary *hdrs = [@{
			@"User-Agent": @RW_ANI_PROV_USER_AGENT,
			@"Content-Type": @"application/x-www-form-urlencoded",
			@"X-Mme-Device-Id": rw_safe_nsstr(device_id.c_str(), @""),
			@"X-Apple-I-MD-LU": rw_safe_nsstr(local_user_hash.c_str(), @""),
			@"X-MMe-Client-Info": @RW_ANI_PROV_CLIENT_INFO,
			@"X-Apple-Client-App-Name": @RW_ANI_PROV_APP_NAME,
			@"X-Apple-I-Client-Time": rw_safe_nsstr(iso_utc_now().c_str(), @""),
			@"X-Apple-I-TimeZone": @"UTC",
			@"X-Apple-Locale": @"en_US",
		} mutableCopy];

		long st = 0;
		NSData *bagData = https_apple_ipv4(@"GET", @"https://gsa.apple.com/grandslam/GsService2/lookup", hdrs, nil, &st);
		if (st != 200 || !bagData.length) {
			int64_t dms = rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] store lookup failed http=%ld (backoff=%lldms)\n", st, (long long)dms);
			return false;
		}
		NSDictionary *bagPl = [NSPropertyListSerialization propertyListWithData:bagData options:0 format:NULL error:nil];
		NSDictionary *urls = [bagPl isKindOfClass:[NSDictionary class]] ? bagPl[@"urls"] : nil;
		NSString *startUrl = [urls isKindOfClass:[NSDictionary class]] ? urls[@"midStartProvisioning"] : nil;
		if (![startUrl isKindOfClass:[NSString class]] || !startUrl.length) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			return false;
		}

		hdrs[@"X-Apple-I-Client-Time"] = rw_safe_nsstr(iso_utc_now().c_str(), @"");
		NSString *startXml = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		    "<plist version=\"1.0\"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>";
		NSData *spimResp = https_apple_ipv4(@"POST", startUrl, hdrs, [startXml dataUsingEncoding:NSUTF8StringEncoding], &st);
		if (st != 200 || !spimResp.length) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] store midStartProvisioning failed http=%ld\n", st);
			return false;
		}
		NSDictionary *spimPl = [NSPropertyListSerialization propertyListWithData:spimResp options:0 format:NULL error:nil];
		NSDictionary *spimRespDict = [spimPl isKindOfClass:[NSDictionary class]] ? spimPl[@"Response"] : nil;
		NSString *spimB64 = [spimRespDict isKindOfClass:[NSDictionary class]] ? spimRespDict[@"spim"] : nil;
		NSData *spim = [spimB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:spimB64 options:0] : nil;
		if (!spim.length) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			return false;
		}

		try {
			apple_auth::ProvisioningSession ps(
			    apple_auth::ByteView((const uint8_t *)spim.bytes, spim.length),
			    hw, (uint32_t)time(NULL), apple_auth::ProfileKind::store);
			std::string cpimB64 = apple_auth::base64(ps.request());

			NSDictionary *storeHdrs = @{
				@"User-Agent": @RW_ANI_STORE_USER_AGENT,
				@"Content-Type": @"application/x-apple-plist",
				@"Accept-Language": @"en-US",
			};
			NSString *endXml = [NSString stringWithFormat:
			    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\"><dict>"
			    "<key>clientData</key><string>%s</string>"
			    "<key>guid</key><string>%s</string>"
			    "</dict></plist>", cpimB64.c_str(), store_guid.c_str()];
			NSData *endResp = https_apple_ipv4(@"POST", @RW_ANI_STORE_FINISH_URL, storeHdrs,
			    [endXml dataUsingEncoding:NSUTF8StringEncoding], &st);
			if (st != 200 || !endResp.length) {
				(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[annibale_anisetted] store amd-finish-provisioning failed http=%ld\n", st);
				return false;
			}
			NSDictionary *endPl = [NSPropertyListSerialization propertyListWithData:endResp options:0 format:NULL error:nil];
			NSString *siB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"settingInfo"] : nil;
			NSString *tkB64 = [endPl isKindOfClass:[NSDictionary class]] ? endPl[@"transportKey"] : nil;
			NSData *si = [siB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:siB64 options:0] : nil;
			NSData *tk = [tkB64 isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:0] : nil;
			if (!si.length || tk.length != 16) {
				(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
				fprintf(stderr, "[annibale_anisetted] store invalid settingInfo/transportKey\n");
				return false;
			}

			apple_auth::Block tkBlk{};
			memcpy(tkBlk.data(), tk.bytes, 16);
			auto p = ps.finish(apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_STORE_PROF_NAME);
			(void)save_meta_locked();
			(void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
			store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
			rw_ani_backoff_on_success(&store_backoff);
			fprintf(stderr, "[annibale_anisetted] provisioned Store AMD OK (blob=%zu B)\n", blob.size());
			return true;
		} catch (const std::exception &e) {
			(void)rw_ani_backoff_on_failure(&store_backoff, rw_ani_monotonic_ms(), 2000LL, 30000LL);
			fprintf(stderr, "[annibale_anisetted] store provision exception: %s\n", e.what());
			return false;
		}
	}

	std::string build_store_headers_json(bool force_reprovision) {
		pthread_mutex_lock(&mu);
		bool ok = provision_store_locked(force_reprovision);
		std::string out;
		if (ok && store_profile) {
			try {
				std::string mid = store_profile->machine_id_header();
				std::string otp = store_profile->otp_header(apple_auth::time_counter(time(NULL)));
				NSDictionary *d = @{
					@"X-Apple-AMD": rw_safe_nsstr(otp.c_str(), @""),
					@"X-Apple-AMD-M": rw_safe_nsstr(mid.c_str(), @""),
					@"X-Apple-AMD-RINFO": rw_safe_nsstr(routing_info.c_str(), @RW_ANI_DEFAULT_RINFO),
				};
				NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
				if (json.length) {
					out.assign((const char *)json.bytes, json.length);
				}
			} catch (const std::exception &e) {
				fprintf(stderr, "[annibale_anisetted] store otp error: %s\n", e.what());
			}
		}
		pthread_mutex_unlock(&mu);
		return out;
	}

	std::string build_kbsync_json(uint64_t dsid, const std::string &hw_hex_opt) {
		if (dsid == 0ULL) return "";
		std::string guid_hex;
		pthread_mutex_lock(&mu);
		bool had_guid = !store_guid.empty();
		ensure_identity_locked();
		if (!had_guid) {
			(void)mkdir(RW_ANI_HAKIOS_DIR, 0755);
			(void)mkdir(state_dir.c_str(), 0700);
			(void)chmod(state_dir.c_str(), 0700);
			(void)save_meta_locked();
		}
		guid_hex = store_guid;
		pthread_mutex_unlock(&mu);

		std::vector<uint8_t> hw_bytes;
		std::string used_hex;
		if (hw_hex_opt.size() == 12u || hw_hex_opt.size() == 40u) {
			hw_bytes.resize(hw_hex_opt.size() / 2u);
			if (hex_to_bytes(hw_hex_opt.c_str(), hw_bytes.data(), hw_bytes.size())) {
				used_hex = hw_hex_opt;
			} else {
				hw_bytes.clear();
			}
		}
		if (hw_bytes.empty()) {
			hw_bytes.resize(6u);
			if (!hex_to_bytes(guid_hex.c_str(), hw_bytes.data(), 6u)) {
				return "";
			}
			used_hex = guid_hex;
		}
		try {
			auto pkt = apple_auth::generate_kbsync(dsid, apple_auth::ByteView(hw_bytes.data(), hw_bytes.size()));
			std::string b64 = apple_auth::base64(pkt);
			NSDictionary *d = @{
				@"kbsync": rw_safe_nsstr(b64.c_str(), @""),
				@"bytes": @(pkt.size()),
				@"dsid": [NSString stringWithFormat:@"%llu", (unsigned long long)dsid],
				@"guid": rw_safe_nsstr(used_hex.c_str(), @""),
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				return std::string((const char *)json.bytes, json.length);
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[annibale_anisetted] kbsync error: %s\n", e.what());
		}
		return "";
	}

	apple_auth::Profile *load_md_profile_locked(uint64_t dsid) {
		if (dsid == 0ULL || dsid == UINT64_MAX || dsid == (UINT64_MAX - 1ULL)) return nullptr;
		auto it = md_profiles.find(dsid);
		if (it != md_profiles.end() && it->second) {
			return it->second.get();
		}
		std::vector<uint8_t> mb;
		if (!read_whole_file(md_prof_path(dsid), mb, 65536u)) {
			return nullptr;
		}
		try {
			auto p = apple_auth::Profile::import_file(
			    apple_auth::ByteView(mb.data(), mb.size()), hw, RW_ANI_STORE_PROF_NAME);
			if (md_profiles.size() >= RW_ANI_MAX_MD_CACHE) {
				md_profiles.erase(md_profiles.begin());
			}
			auto up = std::make_unique<apple_auth::Profile>(std::move(p));
			apple_auth::Profile *raw = up.get();
			md_profiles[dsid] = std::move(up);
			fprintf(stderr, "[annibale_anisetted] loaded persisted MD profile (dsid=%llu, %zu B)\n",
			    (unsigned long long)dsid, mb.size());
			return raw;
		} catch (const std::exception &e) {
			fprintf(stderr, "[annibale_anisetted] persisted MD profile invalid (dsid=%llu: %s)\n",
			    (unsigned long long)dsid, e.what());
			unlink(md_prof_path(dsid).c_str());
			return nullptr;
		}
	}

	int build_md_headers_json(uint64_t dsid, std::string &out_json) {
		out_json.clear();
		pthread_mutex_lock(&mu);
		apple_auth::Profile *p = load_md_profile_locked(dsid);
		if (!p) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"provisioned\":false}";
			return 404;
		}
		int status = 500;
		try {
			std::string mid = p->machine_id_header();
			std::string otp = p->otp_header(apple_auth::time_counter(time(NULL)));
			NSDictionary *d = @{
				@"X-Apple-MD": rw_safe_nsstr(otp.c_str(), @""),
				@"X-Apple-MD-M": rw_safe_nsstr(mid.c_str(), @""),
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				out_json.assign((const char *)json.bytes, json.length);
				status = 200;
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[annibale_anisetted] md otp error (dsid=%llu): %s\n",
			    (unsigned long long)dsid, e.what());
			out_json = "{\"error\":\"md_otp_failed\"}";
		}
		pthread_mutex_unlock(&mu);
		return status;
	}

	int start_provisioning_json(uint64_t dsid, bool is_store_amd,
	    const std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		std::vector<uint8_t> spim_bytes;
		if (req_body.empty()) {
			out_json = "{\"error\":\"empty_spim\"}";
			return 400;
		}
		if (req_body[0] == '{') {
			NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
			id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
			NSString *b64 = [obj isKindOfClass:[NSDictionary class]] ? ((NSDictionary *)obj)[@"spim"] : nil;
			NSData *dec = [b64 isKindOfClass:[NSString class]]
			    ? [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
			if (dec.length == 0) {
				out_json = "{\"error\":\"invalid_spim_json\"}";
				return 400;
			}
			spim_bytes.assign((const uint8_t *)dec.bytes, (const uint8_t *)dec.bytes + dec.length);
		} else {
			spim_bytes = req_body;
		}
		if (spim_bytes.size() < 64u || spim_bytes.size() > 4096u) {
			out_json = "{\"error\":\"invalid_spim_size\"}";
			return 400;
		}

		pthread_mutex_lock(&mu);
		(void)mkdir(RW_ANI_HAKIOS_DIR, 0755);
		(void)mkdir(state_dir.c_str(), 0700);
		(void)chmod(state_dir.c_str(), 0700);
		bool had_id = !device_id.empty();
		ensure_identity_locked();
		if (!had_id) {
			(void)save_meta_locked();
		}
		int64_t now = (int64_t)time(NULL);
		sweep_prov_locked(now);
		uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
		int status = 500;
		try {
			auto ps = std::make_unique<apple_auth::ProvisioningSession>(
			    apple_auth::ByteView(spim_bytes.data(), spim_bytes.size()),
			    hw, (uint32_t)now, eff_dsid);
			std::string cpim_b64 = apple_auth::base64(ps->request());
			size_t slot = rw_prov_pick_slot(prov_meta, RW_ANI_MAX_PROV_SESSIONS, now);
			uint32_t sid = rw_prov_next_sid(&next_prov_sid);
			prov_sessions[slot].reset();
			prov_sessions[slot] = std::move(ps);
			prov_meta[slot].session_id = sid;
			prov_meta[slot].dsid = eff_dsid;
			prov_meta[slot].created_at = now;
			prov_meta[slot].is_store_amd = is_store_amd;
			prov_meta[slot].active = true;

			NSDictionary *d = @{
				@"session_id": @(sid),
				@"cpim": rw_safe_nsstr(cpim_b64.c_str(), @""),
			};
			NSData *json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
			if (json.length) {
				out_json.assign((const char *)json.bytes, json.length);
				status = 200;
				fprintf(stderr, "[annibale_anisetted] %s start OK (dsid=%llu sid=%u spim=%zu B)\n",
				    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, spim_bytes.size());
			}
		} catch (const std::exception &e) {
			fprintf(stderr, "[annibale_anisetted] %s start exception (dsid=%llu): %s\n",
			    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, e.what());
			NSDictionary *ed = @{
				@"error": @"start_failed",
				@"detail": rw_safe_nsstr(e.what(), @"exception"),
			};
			NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
			out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"error\":\"start_failed\"}";
			status = 400;
		}
		pthread_mutex_unlock(&mu);
		return status;
	}

	int finish_provisioning_json(uint64_t dsid, bool is_store_amd, uint32_t sid,
	    const std::vector<uint8_t> &req_body, std::string &out_json) {
		out_json.clear();
		if (req_body.empty()) {
			out_json = "{\"error\":\"empty_body\"}";
			return 400;
		}
		NSData *raw = [NSData dataWithBytes:req_body.data() length:req_body.size()];
		id obj = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) {
			out_json = "{\"error\":\"invalid_json\"}";
			return 400;
		}
		NSDictionary *dict = (NSDictionary *)obj;
		NSString *siB64 = [dict[@"settingInfo"] isKindOfClass:[NSString class]] ? dict[@"settingInfo"] : nil;
		NSString *tkB64 = [dict[@"transportKey"] isKindOfClass:[NSString class]] ? dict[@"transportKey"] : nil;
		NSData *si = siB64.length ? [[NSData alloc] initWithBase64EncodedString:siB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
		NSData *tk = tkB64.length ? [[NSData alloc] initWithBase64EncodedString:tkB64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
		if (!si.length || tk.length != 16) {
			out_json = "{\"error\":\"invalid_settingInfo_or_transportKey\"}";
			return 400;
		}
		apple_auth::Block tkBlk{};
		memcpy(tkBlk.data(), tk.bytes, 16);

		pthread_mutex_lock(&mu);
		int64_t now = (int64_t)time(NULL);
		sweep_prov_locked(now);
		uint64_t eff_dsid = is_store_amd ? UINT64_MAX : dsid;
		int idx = rw_prov_find_slot(prov_meta, RW_ANI_MAX_PROV_SESSIONS, sid, eff_dsid, is_store_amd, now);
		if (idx < 0 || !prov_sessions[idx]) {
			pthread_mutex_unlock(&mu);
			out_json = "{\"error\":\"session_not_found\"}";
			return 404;
		}
		int status = 500;
		try {
			auto p = prov_sessions[idx]->finish(
			    apple_auth::ByteView((const uint8_t *)si.bytes, si.length), tkBlk);
			auto blob = p.export_file(hw, RW_ANI_STORE_PROF_NAME);
			(void)save_meta_locked();
			if (is_store_amd) {
				(void)atomic_write_file(store_prof_path(), blob.data(), blob.size(), 0600);
				store_profile = std::make_unique<apple_auth::Profile>(std::move(p));
			} else {
				(void)atomic_write_file(md_prof_path(dsid), blob.data(), blob.size(), 0600);
				if (md_profiles.size() >= RW_ANI_MAX_MD_CACHE && md_profiles.find(dsid) == md_profiles.end()) {
					md_profiles.erase(md_profiles.begin());
				}
				md_profiles[dsid] = std::make_unique<apple_auth::Profile>(std::move(p));
			}
			prov_sessions[idx].reset();
			prov_meta[idx].active = false;
			prov_meta[idx].session_id = 0u;
			prov_meta[idx].dsid = 0ULL;
			fprintf(stderr, "[annibale_anisetted] %s finish OK (dsid=%llu sid=%u blob=%zu B)\n",
			    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, blob.size());
			out_json = "{\"status\":\"ok\"}";
			status = 200;
		} catch (const std::exception &e) {
			fprintf(stderr, "[annibale_anisetted] %s finish exception (dsid=%llu sid=%u): %s\n",
			    is_store_amd ? "store" : "md", (unsigned long long)eff_dsid, sid, e.what());
			prov_sessions[idx].reset();
			prov_meta[idx].active = false;
			prov_meta[idx].session_id = 0u;
			prov_meta[idx].dsid = 0ULL;
			NSDictionary *ed = @{
				@"error": @"finish_failed",
				@"detail": rw_safe_nsstr(e.what(), @"exception"),
			};
			NSData *ej = [NSJSONSerialization dataWithJSONObject:ed options:0 error:nil];
			out_json = ej.length ? std::string((const char *)ej.bytes, ej.length) : "{\"error\":\"finish_failed\"}";
			status = 500;
		}
		pthread_mutex_unlock(&mu);
		return status;
	}

	void erase_md_profile(uint64_t dsid) {
		pthread_mutex_lock(&mu);
		md_profiles.erase(dsid);
		unlink(md_prof_path(dsid).c_str());
		for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
			if (prov_meta[i].active && !prov_meta[i].is_store_amd && prov_meta[i].dsid == dsid) {
				prov_meta[i].active = false;
				prov_meta[i].session_id = 0u;
				prov_meta[i].dsid = 0ULL;
				prov_sessions[i].reset();
			}
		}
		pthread_mutex_unlock(&mu);
		fprintf(stderr, "[annibale_anisetted] erased MD profile (dsid=%llu)\n", (unsigned long long)dsid);
	}

	void erase_store_profile(void) {
		pthread_mutex_lock(&mu);
		store_profile.reset();
		unlink(store_prof_path().c_str());
		rw_ani_backoff_on_success(&store_backoff);
		for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
			if (prov_meta[i].active && prov_meta[i].is_store_amd) {
				prov_meta[i].active = false;
				prov_meta[i].session_id = 0u;
				prov_meta[i].dsid = 0ULL;
				prov_sessions[i].reset();
			}
		}
		pthread_mutex_unlock(&mu);
		fprintf(stderr, "[annibale_anisetted] erased Store AMD profile\n");
	}

	std::string build_health_json(void) {
		pthread_mutex_lock(&mu);
		bool prov = (profile != nullptr);
		bool sprov = (store_profile != nullptr);
		size_t md_cnt = md_profiles.size();
		const char *aplat = prov ? rw_ani_platform_name(platform_of_profile(*profile)) : "none";
		std::string ri = rw_json_escape(routing_info);
		pthread_mutex_unlock(&mu);
		std::string ver = rw_json_escape(apple_auth::version() ? apple_auth::version() : "unknown");
		std::string out;
		out.reserve(288u + ri.size() + ver.size());
		char head[192];
		snprintf(head, sizeof(head),
		    "{\"status\":\"ok\",\"provisioned\":%s,\"adi_platform\":\"%s\",\"store_provisioned\":%s,\"md_v1\":true,\"md_count\":%zu,\"kbsync\":true,\"login_code\":true,\"rinfo\":\"",
		    prov ? "true" : "false", aplat, sprov ? "true" : "false", md_cnt);
		out += head;
		out += ri;
		out += "\",\"version\":\"";
		out += ver;
		out += "\"}";
		return out;
	}
};

static AnisetteState g_state;
