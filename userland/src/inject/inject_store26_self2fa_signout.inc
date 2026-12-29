// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/*
 * Self-2FA Trusted Device support (clean-room ADIGenerateOTPCode via redwood_anisetted /login_code):
 *   - Active whenever loopback redwood_anisetted is configured and the emergency kill-switch
 *     file /private/var/hakios_sapd/disable_self_2fa is absent.
 *   - Hooks +[AKAppleIDCodeGenerator generateLoginCode:] in akd so BOTH Settings -> Get Verification
 *     Code and incoming APNs cmd=100 Allow/Don't Allow popups generate genuine Apple 6-digit codes.
 *   - Never logs the live 6-digit code value anywhere.
 */
static bool
rw_self_2fa_enabled(void)
{
	NSString *urlStr = rw_anisette_configured_url();
	if (urlStr == nil || urlStr.UTF8String == NULL) {
		return false;
	}
	if (!rw_anisette_is_loopback_url(urlStr.UTF8String)) {
		return false;
	}
	return access(RW_SELF_2FA_DISABLE_PATH, F_OK) != 0;
}

static bool
rw_fetch_login_code(uint32_t *out_code)
{
	if (out_code != NULL) *out_code = 0u;
	if (out_code == NULL || t_in_anisette_fetch > 0) {
		return false;
	}
	NSString *baseStr = rw_anisette_configured_url();
	if (baseStr == nil || baseStr.UTF8String == NULL) {
		return false;
	}
	char epBuf[360];
	if (!rw_ak_login_code_url_build(baseStr.UTF8String, epBuf, sizeof(epBuf))) {
		return false;
	}
	NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:epBuf]];
	if (url == nil) {
		return false;
	}

	t_in_anisette_fetch++;
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
	req.HTTPMethod = @"GET";
	[req setValue:@"RedwoodAnisette/1.0" forHTTPHeaderField:@"User-Agent"];
	[req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

	long status = 0;
	NSData *respData = nil;
	for (int attempt = 0; ; attempt++) {
		status = 0;
		respData = rw_sync_http_request(rw_sapd_session(), req, 8, 4096u, &status, NULL);
		if (!rw_anisette_should_retry_connect(true, status, attempt)) {
			break;
		}
		usleep(150000);
	}
	t_in_anisette_fetch--;

	if (status != 200 || respData == nil || respData.length == 0u) {
		return false;
	}
	id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return false;
	}
	id codeObj = ((NSDictionary *)parsed)[@"code"];
	if (![codeObj isKindOfClass:[NSNumber class]]) {
		return false;
	}
	int64_t raw = [(NSNumber *)codeObj longLongValue];
	return rw_ak_login_code_validate(raw, out_code);
}

static id (*orig_ak_generate_login_code)(id, SEL, NSError **);
static uint32_t g_ak_codegen_log_cnt = 0;

static id
hook_ak_generate_login_code(id self, SEL _cmd, NSError **errorOut)
{
	if (g_is_akd && rw_self_2fa_enabled()) {
		uint32_t code = 0u;
		if (rw_fetch_login_code(&code)) {
			if (errorOut != NULL) {
				*errorOut = nil;
			}
			if (__atomic_fetch_add(&g_ak_codegen_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
				rw_log("redwood_store[akd]: AKAppleIDCodeGenerator generateLoginCode -> local ADI OK\n");
			}
			rw_gsa_diag_append("login_code", "akd/2fa/generate", "ok", 200, 1);
			return [NSNumber numberWithUnsignedInt:code];
		}
		if (__atomic_fetch_add(&g_ak_codegen_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
			rw_log("redwood_store[akd]: AKAppleIDCodeGenerator local /login_code unavailable, delegating to orig\n");
		}
		rw_gsa_diag_append("login_code", "akd/2fa/generate", "unavailable", 503, 0);
	}
	id (*orig_fn)(id, SEL, NSError **) = __atomic_load_n(&orig_ak_generate_login_code, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, errorOut) : nil;
}

/*
 * akd: -[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:] (0x1001976ec).
 * When self-2FA is enabled (default on loopback redwood_anisetted), allows command == 100
 * (AKPushMessageCommandShowLoginCode) through so akd calls our hooked
 * +[AKAppleIDCodeGenerator generateLoginCode:] and presents the native Allow/Don't Allow
 * map & 6-digit code alert. If /private/var/hakios_sapd/disable_self_2fa is present, cleanly
 * suppresses command == 100 as an emergency fallback.
 */
static BOOL (*orig_ak_should_process_push)(id, SEL, id, id);
static uint32_t g_ak_push_suppress_log_cnt = 0;
static uint32_t g_ak_push_allow_log_cnt = 0;

static BOOL
hook_ak_should_process_push(id self, SEL _cmd, id message, id account)
{
	if (g_is_akd && message != nil) {
		SEL cmd_sel = sel_registerName("command");
		if ([message respondsToSelector:cmd_sel]) {
			uint64_t cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, cmd_sel);
			bool ani_on = (rw_anisette_configured_url() != nil);
			bool self2fa = rw_self_2fa_enabled();
			if (rw_ak_push_should_suppress_cmd_ex(ani_on, self2fa, cmd)) {
				if (__atomic_fetch_add(&g_ak_push_suppress_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("redwood_store[akd]: suppress 2FA login-code push cmd=%llu (self-2FA disabled)\n",
					    (unsigned long long)cmd);
				}
				rw_gsa_diag_append("push_suppress", "akd/push/login_code", "disabled", 0, 1);
				return NO;
			}
			if (ani_on && self2fa && cmd == RW_AK_PUSH_CMD_LOGIN_CODE) {
				if (__atomic_fetch_add(&g_ak_push_allow_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("redwood_store[akd]: allow 2FA login-code push cmd=%llu (self-2FA active)\n",
					    (unsigned long long)cmd);
				}
				rw_gsa_diag_append("push_allow", "akd/push/login_code", "self_2fa", 200, 1);
			}
		}
	}
	BOOL (*orig_fn)(id, SEL, id, id) = __atomic_load_n(&orig_ak_should_process_push, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd, message, account) : NO;
}

/*
 * Stage 1 APNs Token injection for -[AKAppleIDPushHelperService publicAPSTokenString].
 * Reads /private/var/hakios_sapd/apns_token.txt (0644, 64..128 even hex chars) with a
 * short 5s monotonic TTL cache. When absent or invalid, transparently delegates to orig
 * without ever fabricating an invalid token string.
 */
static pthread_mutex_t g_apns_tok_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_apns_tok_cached_at_ms = 0LL;
static bool g_apns_tok_valid = false;
static char g_apns_tok_buf[RW_APNS_TOKEN_MAX_HEX + 1u];
static uint32_t g_apns_tok_log_cnt = 0;

static bool
rw_read_cached_apns_token(char *out, size_t cap)
{
	if (out == NULL || cap <= RW_APNS_TOKEN_MAX_HEX) {
		return false;
	}
	out[0] = '\0';
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_apns_tok_mu);
	if (rw_cache_is_fresh(g_apns_tok_cached_at_ms, now_ms, RW_APNS_TOKEN_CACHE_TTL_MS)) {
		bool ok = g_apns_tok_valid;
		if (ok) {
			strlcpy(out, g_apns_tok_buf, cap);
		}
		pthread_mutex_unlock(&g_apns_tok_mu);
		return ok;
	}
	pthread_mutex_unlock(&g_apns_tok_mu);

	char parsed[RW_APNS_TOKEN_MAX_HEX + 1u];
	parsed[0] = '\0';
	bool valid = false;
	int fd = rw_open_retry(RW_APNS_TOKEN_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_apns_token_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)) {
			char raw[RW_APNS_TOKEN_MAX_FILE_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_APNS_TOKEN_MAX_FILE_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				valid = rw_apns_parse_token_hex(raw, parsed, sizeof(parsed));
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_apns_tok_mu);
	g_apns_tok_cached_at_ms = now_ms;
	g_apns_tok_valid = valid;
	if (valid) {
		strlcpy(g_apns_tok_buf, parsed, sizeof(g_apns_tok_buf));
		strlcpy(out, parsed, cap);
	} else {
		g_apns_tok_buf[0] = '\0';
	}
	pthread_mutex_unlock(&g_apns_tok_mu);
	return valid;
}

static NSString *(*orig_ak_public_aps_token_string)(id, SEL);
static NSString *
hook_ak_public_aps_token_string(id self, SEL _cmd)
{
	char tok[RW_APNS_TOKEN_MAX_HEX + 1u];
	if (rw_read_cached_apns_token(tok, sizeof(tok))) {
		NSString *nsTok = [NSString stringWithUTF8String:tok];
		if (nsTok != nil && nsTok.length >= RW_APNS_TOKEN_MIN_HEX) {
			if (__atomic_fetch_add(&g_apns_tok_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
				rw_log("redwood_store[%s]: AKAppleIDPushHelperService publicAPSTokenString -> file (len=%lu)\n",
				    g_proc, (unsigned long)nsTok.length);
			}
			return nsTok;
		}
	}
	NSString *(*orig_fn)(id, SEL) = __atomic_load_n(&orig_ak_public_aps_token_string, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
}

/*
 * AppleAccount (Preferences / appleaccountd / accountsd):
 * 23G90 -[AADeviceProvisioningSession deviceProvisioningInfo] (0x1b953417c) calls static
 * CoreADI _qi864985u0 in-process and returns @{@"mid_data": b64NSString, @"otp_data": b64NSString}
 * consumed by addProvisioningInfoToURLRequest:sendEmptyValues: (X-Apple-MD-M / X-Apple-MD) and
 * addProvisioningInfoToAARequest:withFallback:. Relay paired GSA MID/OTP when opt-in enabled.
 */
static NSDictionary *(*orig_aa_dev_prov_info)(id, SEL);
static uint32_t g_aa_prov_log_cnt = 0;

static NSDictionary *
hook_aa_dev_prov_info(id self, SEL _cmd)
{
	bool enabled = (rw_anisette_configured_url() != nil);
	if (!enabled) {
		return orig_aa_dev_prov_info != NULL ? orig_aa_dev_prov_info(self, _cmd) : nil;
	}
	Class cls = object_getClass(self);
	Ivar dsid_ivar = cls != Nil ? class_getInstanceVariable(cls, "_dsid") : NULL;
	bool has_dsid_ivar = (dsid_ivar != NULL && ivar_getOffset(dsid_ivar) > 0);
	bool dsid_nonnil = has_dsid_ivar ? (object_getIvar(self, dsid_ivar) != nil) : true;
	if (has_dsid_ivar && !dsid_nonnil) {
		return nil;
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers();
	NSString *mid = [hdrs[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD-M"] : nil;
	NSString *otp = [hdrs[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? hdrs[@"X-Apple-I-MD"] : nil;
	rw_aa_prov_action_t act = rw_aa_dev_prov_decide(enabled, has_dsid_ivar, dsid_nonnil,
	    mid != nil ? (size_t)mid.length : 0, otp != nil ? (size_t)otp.length : 0);
	if (act == RW_AA_PROV_NIL_NO_DSID) {
		return nil;
	}
	if (act == RW_AA_PROV_RELAY_DICT) {
		if (__atomic_fetch_add(&g_aa_prov_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AADeviceProvisioningSession relay OK (mid_len=%lu otp_len=%lu)\n",
			    g_proc, (unsigned long)mid.length, (unsigned long)otp.length);
		}
		return @{
			@"mid_data": mid,
			@"otp_data": otp,
		};
	}
	return orig_aa_dev_prov_info != NULL ? orig_aa_dev_prov_info(self, _cmd) : nil;
}

/*
 * Stage 1 AAAbsintheSigner diagnostic observer + optional loopback NAC signer bridge
 * (Preferences / appleaccountd only). Default OFF: activates only when root-owned
 * /private/var/hakios_sapd/nac_signer.conf explicitly configures 127.0.0.1:<port> + nonce.
 * Never logs account identifiers, passwords, nonces, request bodies, or raw signatures.
 */
static pthread_mutex_t g_nac_conf_mu = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_nac_conf_cached_at_ms = 0LL;
static rw_nac_signer_conf_t g_nac_conf_cache;
static pthread_mutex_t g_nac_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_nac_cb = { 0u, 0LL };
static uint64_t g_nac_req_seq = 0ULL;
static uint32_t g_nac_diag_log_cnt = 0;

static void
rw_read_cached_nac_conf(rw_nac_signer_conf_t *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	int64_t now_ms = rw_monotonic_ms();
	pthread_mutex_lock(&g_nac_conf_mu);
	if (rw_cache_is_fresh(g_nac_conf_cached_at_ms, now_ms, RW_NAC_SIGNER_CONF_CACHE_MS)) {
		*out = g_nac_conf_cache;
		pthread_mutex_unlock(&g_nac_conf_mu);
		return;
	}
	pthread_mutex_unlock(&g_nac_conf_mu);

	rw_nac_signer_conf_t parsed;
	memset(&parsed, 0, sizeof(parsed));
	int fd = rw_open_retry(RW_NAC_SIGNER_CONF_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 &&
		    rw_nac_conf_validate_stat((uint32_t)st.st_mode, (uint32_t)st.st_uid, (int64_t)st.st_size)) {
			char raw[RW_NAC_SIGNER_CONF_MAX_BYTES + 1];
			ssize_t n;
			do {
				n = read(fd, raw, (size_t)RW_NAC_SIGNER_CONF_MAX_BYTES);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				raw[n] = '\0';
				(void)rw_nac_signer_parse_conf(raw, (size_t)n, &parsed);
			}
		}
		close(fd);
	}

	pthread_mutex_lock(&g_nac_conf_mu);
	g_nac_conf_cached_at_ms = now_ms;
	g_nac_conf_cache = parsed;
	*out = parsed;
	pthread_mutex_unlock(&g_nac_conf_mu);
}

static bool
rw_nac_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nr = read(fd, p + off, len - off);
		if (nr < 0 && errno == EINTR) {
			continue;
		}
		if (nr <= 0) {
			return false;
		}
		off += (size_t)nr;
	}
	return true;
}

static bool
rw_nac_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, p + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			return false;
		}
		off += (size_t)nw;
	}
	return true;
}

static NSData *
rw_nac_bridge_sign(const rw_nac_signer_conf_t *conf, NSData *body)
{
	if (conf == NULL || !conf->bridge_enabled || conf->port == 0u || conf->nonce[0] == '\0' ||
	    body == nil || body.length == 0u || body.length > RW_NAC_SIGNER_MAX_BODY_BYTES) {
		return nil;
	}
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return nil;
	}
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
		close(fd);
		return nil;
	}

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_len = sizeof(addr);
	addr.sin_family = AF_INET;
	addr.sin_port = htons(conf->port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (rc != 0) {
		if (errno != EINPROGRESS) {
			close(fd);
			return nil;
		}
		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		int pr;
		do {
			pr = poll(&pfd, 1, 2000);
		} while (pr < 0 && errno == EINTR);
		int so_err = 0;
		socklen_t so_len = sizeof(so_err);
		if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
			close(fd);
			return nil;
		}
	}
	if (fcntl(fd, F_SETFL, flags) != 0) {
		close(fd);
		return nil;
	}
	struct timeval snd_tv = { 5, 0 };
	struct timeval rcv_tv = { 45, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

	uint64_t req_id = __atomic_add_fetch(&g_nac_req_seq, 1ULL, __ATOMIC_RELAXED);
	NSString *nonceStr = [NSString stringWithUTF8String:conf->nonce];
	NSString *bodyEnc = [body base64EncodedStringWithOptions:0];
	if (nonceStr == nil || bodyEnc == nil) {
		close(fd);
		return nil;
	}
	NSDictionary *reqObj = @{
		@"op": @"nac-sign",
		@"nonce": nonceStr,
		@"request": @(req_id),
		@"body": bodyEnc,
	};
	NSData *wireReq = [NSJSONSerialization dataWithJSONObject:reqObj options:0 error:nil];
	if (wireReq == nil || wireReq.length == 0u || wireReq.length > 1500000u) {
		close(fd);
		return nil;
	}
	uint32_t reqLenNet = htonl((uint32_t)wireReq.length);
	if (!rw_nac_write_all(fd, &reqLenNet, sizeof(reqLenNet)) ||
	    !rw_nac_write_all(fd, wireReq.bytes, wireReq.length)) {
		close(fd);
		return nil;
	}

	uint32_t repLenNet = 0u;
	if (!rw_nac_read_all(fd, &repLenNet, sizeof(repLenNet))) {
		close(fd);
		return nil;
	}
	uint32_t repLen = ntohl(repLenNet);
	if (repLen == 0u || repLen > RW_NAC_SIGNER_MAX_REPLY_BYTES) {
		close(fd);
		return nil;
	}
	NSMutableData *wireRep = [NSMutableData dataWithLength:repLen];
	if (wireRep == nil || !rw_nac_read_all(fd, wireRep.mutableBytes, repLen)) {
		close(fd);
		return nil;
	}
	close(fd);

	id parsed = [NSJSONSerialization JSONObjectWithData:wireRep options:0 error:nil];
	if (![parsed isKindOfClass:[NSDictionary class]]) {
		return nil;
	}
	NSDictionary *rep = (NSDictionary *)parsed;
	id repNonce = rep[@"nonce"];
	id repReq = rep[@"request"];
	id repSig = rep[@"signature"];
	if (![repNonce isKindOfClass:[NSString class]] || ![(NSString *)repNonce isEqualToString:nonceStr] ||
	    ![repReq isKindOfClass:[NSNumber class]] || [(NSNumber *)repReq unsignedLongLongValue] != req_id ||
	    ![repSig isKindOfClass:[NSString class]] || [(NSString *)repSig length] == 0u) {
		return nil;
	}
	NSData *outSig = [[NSData alloc] initWithBase64EncodedString:(NSString *)repSig options:0];
	if (outSig == nil || outSig.length == 0u || outSig.length > 16384u) {
		return nil;
	}
	return outSig;
}

static void (*orig_aa_absinthe_signer_sig)(id, SEL, NSData *, void (^)(NSData *, NSError *));
static void
hook_aa_absinthe_signer_sig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *))
{
	void (*orig_fn)(id, SEL, NSData *, void (^)(NSData *, NSError *)) =
	    __atomic_load_n(&orig_aa_absinthe_signer_sig, __ATOMIC_ACQUIRE);
	rw_nac_signer_conf_t conf;
	rw_read_cached_nac_conf(&conf);
	bool diag = conf.diag_enabled || g_store_verbose;
	size_t in_len = [data isKindOfClass:[NSData class]] ? (size_t)data.length : 0u;

	if (conf.bridge_enabled && completion != nil &&
	    [data isKindOfClass:[NSData class]] && in_len > 0u && in_len <= RW_NAC_SIGNER_MAX_BODY_BYTES &&
	    !rw_cb_is_open(&g_nac_cb_mu, &g_nac_cb)) {
		void (^cb)(NSData *, NSError *) = [completion copy];
		NSData *bodyCopy = [data copy];
		rw_nac_signer_conf_t confCopy = conf;
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			@autoreleasepool {
				NSData *outSig = rw_nac_bridge_sign(&confCopy, bodyCopy);
				if (outSig != nil) {
					rw_cb_ok(&g_nac_cb_mu, &g_nac_cb);
					rw_aa_login_diag_append("AAAbsintheBridge", "absinthe_sign",
					    1L, (long)in_len, (int)outSig.length);
					if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
						rw_log("redwood_store[%s]: AAAbsintheSigner bridge OK (in_len=%zu out_len=%lu)\n",
						    g_proc, in_len, (unsigned long)outSig.length);
					}
					cb(outSig, nil);
					return;
				}
				rw_cb_fail(&g_nac_cb_mu, &g_nac_cb, 2000LL, 15000LL);
				rw_aa_login_diag_append("AAAbsintheBridge", "absinthe_sign",
				    0L, (long)in_len, 0);
				if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
					rw_log("redwood_store[%s]: AAAbsintheSigner bridge unavailable/timeout -> orig fallback (in_len=%zu)\n",
					    g_proc, in_len);
				}
				if (orig_fn != NULL) {
					orig_fn(self, _cmd, bodyCopy, cb);
				} else {
					cb(nil, nil);
				}
			}
		});
		return;
	}

	if (rw_aa_absinthe_signer_should_skip_local(g_proc, rw_anisette_configured_url() != nil,
	        completion != nil, conf.bridge_enabled)) {
		if (diag && __atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
			rw_log("redwood_store[%s]: AAAbsintheSigner skip local Absinthe (in_len=%zu)\n",
			    g_proc, in_len);
		}
		void (^cb)(NSData *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil, nil);
		});
		return;
	}

	if (diag && completion != nil && orig_fn != NULL) {
		void (^orig_cb)(NSData *, NSError *) = [completion copy];
		orig_fn(self, _cmd, data, ^(NSData *sigOut, NSError *errOut) {
			if (__atomic_fetch_add(&g_nac_diag_log_cnt, 1, __ATOMIC_RELAXED) < 16) {
				const char *edom = (errOut != nil && errOut.domain != nil && errOut.domain.UTF8String != NULL)
				    ? errOut.domain.UTF8String : "none";
				long ecode = errOut != nil ? (long)errOut.code : 0L;
				unsigned long slen = [sigOut isKindOfClass:[NSData class]] ? (unsigned long)sigOut.length : 0UL;
				rw_log("redwood_store[%s]: AAAbsintheSigner orig done (in_len=%zu sig_len=%lu err=%s:%ld)\n",
				    g_proc, in_len, slen, edom, ecode);
			}
			orig_cb(sigOut, errOut);
		});
		return;
	}

	if (orig_fn != NULL) {
		orig_fn(self, _cmd, data, completion);
	}
}

/*
 * Phase B: Clean Settings Sign-Out hooks (Preferences / appleaccountd only).
 * Adapted from tiann/iauth src/auth_compat.mm (GPL-3.0-or-later):
 * NX789J has no backupd (MobileBackup) or SEP Find My Activation Lock hardware,
 * and several absent dataclass daemons (homed/healthd/backupd) cause Settings
 * sign-out to fail with AAError -11 / -12 or stall for minutes.
 */
static void (*orig_aa_so_start)(id, SEL, id, id);
static void
hook_aa_so_start(id self, SEL _cmd, id acct, id comp)
{
	rw_log("redwood_store[%s]: SignOut signOutAppleAccount:start\n", g_proc);
	{
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] SignOut signOutAppleAccount:start\n", g_proc);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	void (^origCb)(BOOL, NSError *) = comp;
	void (^wrap)(BOOL, NSError *) = ^(BOOL ok, NSError *err) {
		const char *edom = (err != nil && err.domain != nil && err.domain.UTF8String != NULL)
		    ? err.domain.UTF8String : "none";
		rw_log("redwood_store[%s]: SignOut signOutAppleAccount:done ok=%d err=%s:%ld\n",
		    g_proc, ok ? 1 : 0, edom, err != nil ? (long)err.code : 0L);
		{
			char dln[192];
			int dn = snprintf(dln, sizeof(dln), "[%s] SignOut signOutAppleAccount:done ok=%d err=%s:%ld\n",
			    g_proc, ok ? 1 : 0, edom, err != nil ? (long)err.code : 0L);
			if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
		}
		if (origCb != nil) {
			origCb(ok, err);
		}
	};
	void (*orig_fn)(id, SEL, id, id) = __atomic_load_n(&orig_aa_so_start, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, acct, wrap);
	}
}

static void (*orig_aaui_completed_restore)(id, SEL, id);
static void
hook_aaui_completed_restore(id self, SEL _cmd, id comp)
{
	(void)self;
	(void)_cmd;
	rw_log("redwood_store[%s]: SignOut _completedRestoreFromiCloud -> YES (no backupd)\n", g_proc);
	{
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] SignOut _completedRestoreFromiCloud -> YES\n", g_proc);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	void (^cb)(BOOL) = comp;
	if (cb != nil) {
		cb(YES);
	}
}

static void (*orig_aaui_conv_completed_restore)(id, SEL, id);
static void
hook_aaui_conv_completed_restore(id self, SEL _cmd, id comp)
{
	(void)self;
	(void)_cmd;
	rw_log("redwood_store[%s]: SignOut conv._completedRestoreFromiCloud -> YES\n", g_proc);
	{
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] SignOut conv._completedRestoreFromiCloud -> YES\n", g_proc);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	void (^cb)(BOOL) = comp;
	if (cb != nil) {
		cb(YES);
	}
}

static BOOL (*orig_aaui_dls_state_known)(id, SEL);
static uint32_t g_dls_known_log_cnt = 0u;
static BOOL
hook_aaui_dls_state_known(id self, SEL _cmd)
{
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aaui_dls_state_known, __ATOMIC_ACQUIRE);
	BOOL orig = (orig_fn != NULL) ? orig_fn(self, _cmd) : NO;
	if (!orig && __atomic_fetch_add(&g_dls_known_log_cnt, 1u, __ATOMIC_RELAXED) < 6u) {
		rw_log("redwood_store[%s]: AAUIDeviceLocatorService.isStateKnown orig=0 -> YES\n", g_proc);
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] AAUIDeviceLocatorService.isStateKnown orig=0 -> YES\n", g_proc);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	return YES;
}

static BOOL (*orig_aaui_dls_enabled)(id, SEL);
static uint32_t g_dls_en_log_cnt = 0u;
static BOOL
hook_aaui_dls_enabled(id self, SEL _cmd)
{
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aaui_dls_enabled, __ATOMIC_ACQUIRE);
	BOOL en = (orig_fn != NULL) ? orig_fn(self, _cmd) : NO;
	if (__atomic_fetch_add(&g_dls_en_log_cnt, 1u, __ATOMIC_RELAXED) < 6u) {
		rw_log("redwood_store[%s]: AAUIDeviceLocatorService.isEnabled orig=%d -> NO\n",
		    g_proc, en ? 1 : 0);
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] AAUIDeviceLocatorService.isEnabled orig=%d -> NO\n",
		    g_proc, en ? 1 : 0);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	return NO;
}

static BOOL (*orig_aa_better_signout)(id, SEL);
static BOOL
hook_aa_better_signout(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

static BOOL (*orig_aaui_signout_redesign)(id, SEL);
static BOOL
hook_aaui_signout_redesign(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

static id (*orig_aaui_so_dataclass_opts)(id, SEL);
static id
hook_aaui_so_dataclass_opts(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return @{};
}

static BOOL (*orig_acd_can_remove)(id, SEL, id, id, NSError *__autoreleasing *);
static BOOL
hook_acd_can_remove(id self, SEL _cmd, id account, id store, NSError *__autoreleasing *error)
{
	NSError *localErr = nil;
	BOOL (*orig_fn)(id, SEL, id, id, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_acd_can_remove, __ATOMIC_ACQUIRE);
	BOOL ok = (orig_fn != NULL) ? orig_fn(self, _cmd, account, store, &localErr) : YES;
	if (!ok && localErr != nil) {
		const char *acctTypeC = NULL;
		if (account != nil && [account respondsToSelector:sel_registerName("accountType")]) {
			id at = ((id (*)(id, SEL))objc_msgSend)(account, sel_registerName("accountType"));
			if (at != nil && [at respondsToSelector:sel_registerName("identifier")]) {
				id ident = ((id (*)(id, SEL))objc_msgSend)(at, sel_registerName("identifier"));
				if ([ident isKindOfClass:[NSString class]]) {
					acctTypeC = [(NSString *)ident UTF8String];
				}
			}
		}
		const char *domC = (localErr.domain != nil) ? localErr.domain.UTF8String : NULL;
		long code = (long)localErr.code;
		if (rw_acd_should_allow_remove_override(acctTypeC, domC, code)) {
			char dln[192];
			int dn = snprintf(dln, sizeof(dln),
			    "[%s] ACDAccountNotifier.canRemoveAccount override AppleAccount ACErrorDeniedByPlugin(17) -> YES\n",
			    g_proc);
			if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
			if (error != NULL) {
				*error = nil;
			}
			return YES;
		}
	}
	if (error != NULL) {
		*error = localErr;
	}
	return ok;
}

/*
 * Phase B: Prevent Settings "Signing in..." 180s hang on IDSSignInController
 * when iMessage/FaceTime APNs registration is unavailable during zero-VM login.
 */
static double (*orig_ids_signin_timeout)(id, SEL);
static double
hook_ids_signin_timeout(id self, SEL _cmd)
{
	double (*orig_fn)(id, SEL) = __atomic_load_n(&orig_ids_signin_timeout, __ATOMIC_ACQUIRE);
	double orig = (orig_fn != NULL) ? orig_fn(self, _cmd) : 5.0;
	return (orig > 5.0 || orig <= 0.0) ? 5.0 : orig;
}

static void (*orig_ids_signin_cred)(id, SEL, id, id, unsigned long long, BOOL, id);
static void
hook_ids_signin_cred(id self, SEL _cmd, id user, id cred, unsigned long long svc, BOOL waitReg, id comp)
{
	if (waitReg) {
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] IDSSignInController svc=%llu waitReg=1 -> NO\n", g_proc, svc);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	void (*orig_fn)(id, SEL, id, id, unsigned long long, BOOL, id) =
	    __atomic_load_n(&orig_ids_signin_cred, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, user, cred, svc, NO, comp);
	}
}

static void (*orig_ids_signin_user)(id, SEL, id, unsigned long long, BOOL, id);
static void
hook_ids_signin_user(id self, SEL _cmd, id user, unsigned long long svc, BOOL waitReg, id comp)
{
	if (waitReg) {
		char dln[160];
		int dn = snprintf(dln, sizeof(dln), "[%s] IDSSignInController(noCred) svc=%llu waitReg=1 -> NO\n", g_proc, svc);
		if (dn > 0) rw_gsa_diag_write_line(dln, (size_t)dn < sizeof(dln) ? (size_t)dn : sizeof(dln) - 1u);
	}
	void (*orig_fn)(id, SEL, id, unsigned long long, BOOL, id) =
	    __atomic_load_n(&orig_ids_signin_user, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, user, svc, NO, comp);
	}
}

/*
 * AppleAccount (Preferences / appleaccountd / accountsd):
 * 23G90 -[AAURLSessionContext _additionalAbsintheHeadersForData:withFlowID:completion:] (0x1b950dfd0)
 * runs in-process static NAC _KxmB0CKvgWt (fails -42184) and its callback (0x1b950e0b8) injects
 * poison header X-MMe-Nas-E: -42184. Caller's completion block_invoke_2 (0x1b950de68) calls
 * dispatch_sync(self->_signingQueue, ...), so invoke completion(nil, nil) asynchronously to
 * guarantee zero deadlock while cleanly omitting X-MMe-Nas-E.
 * When loopback nac_signer.conf bridge is explicitly active in Preferences/appleaccountd,
 * allow execution to proceed into hooked -[AAAbsintheSigner signatureForData:completion:].
 */
static void (*orig_aa_absinthe_hdrs)(id, SEL, id, id, void (^)(NSDictionary *, NSError *));
static uint32_t g_aa_absinthe_log_cnt = 0;

static void
hook_aa_absinthe_hdrs(id self, SEL _cmd, id data, id flowID, void (^completion)(NSDictionary *, NSError *))
{
	bool nac_bridge_active = false;
	if (rw_proc_wants_nac_signer_hooks(g_proc)) {
		rw_nac_signer_conf_t nac_conf;
		rw_read_cached_nac_conf(&nac_conf);
		nac_bridge_active = nac_conf.bridge_enabled;
	}
	if (rw_aa_should_skip_absinthe_ex(rw_anisette_configured_url() != nil, completion != nil, nac_bridge_active)) {
		if (__atomic_fetch_add(&g_aa_absinthe_log_cnt, 1, __ATOMIC_RELAXED) < 4) {
			rw_log("redwood_store[%s]: AAURLSessionContext skip local Absinthe (omit X-MMe-Nas-E)\n",
			    g_proc);
		}
		void (^cb)(NSDictionary *, NSError *) = [completion copy];
		dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			cb(nil, nil);
		});
		return;
	}
	if (orig_aa_absinthe_hdrs != NULL) {
		orig_aa_absinthe_hdrs(self, _cmd, data, flowID, completion);
	}
}

/*
 * Zero-PII observer for 23G90 -[AALoginAccountResponse _parseResponse:responseBody:]
 * (0x1b94f95fc: (NSInteger httpStatus, NSDictionary *responseBody) -> void).
 * Records only allowlisted endpoint label, HTTP status, numeric plist status, and
 * whether loopback NAC bridge is configured; never reads or logs credentials/PII.
 */
static void (*orig_aa_login_acct_parse)(id, SEL, NSInteger, id);
static void
hook_aa_login_acct_parse(id self, SEL _cmd, NSInteger httpStatus, id responseBody)
{
	void (*orig_fn)(id, SEL, NSInteger, id) =
	    __atomic_load_n(&orig_aa_login_acct_parse, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, httpStatus, responseBody);
	}
	if (!rw_proc_wants_nac_signer_hooks(g_proc) || self == nil) {
		return;
	}
	const char *ep = "signin_v2_login";
	SEL hrSel = sel_registerName("httpResponse");
	if ([self respondsToSelector:hrSel]) {
		id hrObj = ((id (*)(id, SEL))objc_msgSend)(self, hrSel);
		if ([hrObj isKindOfClass:[NSHTTPURLResponse class]]) {
			NSString *u = [(NSHTTPURLResponse *)hrObj URL].absoluteString;
			if (u != nil && u.UTF8String != NULL) {
				ep = rw_aa_login_safe_endpoint(u.UTF8String);
			}
		}
	}
	long plistSt = -9999L;
	SEL stSel = sel_registerName("status");
	if ([self respondsToSelector:stSel]) {
		id stObj = ((id (*)(id, SEL))objc_msgSend)(self, stSel);
		if ([stObj respondsToSelector:@selector(integerValue)]) {
			plistSt = (long)[stObj integerValue];
		}
	}
	if (plistSt == -9999L && [responseBody isKindOfClass:[NSDictionary class]]) {
		NSDictionary *rb = (NSDictionary *)responseBody;
		id altSt = rb[@"status"];
		if (altSt == nil) {
			altSt = rb[@"errorCode"];
		}
		if (altSt == nil) {
			altSt = rb[@"error"];
		}
		if ([altSt respondsToSelector:@selector(integerValue)]) {
			plistSt = (long)[altSt integerValue];
		}
	}
	rw_nac_signer_conf_t nac_conf;
	rw_read_cached_nac_conf(&nac_conf);
	rw_aa_login_diag_append("AALoginAccountResp", ep, (long)httpStatus, plistSt,
	    nac_conf.bridge_enabled ? 1 : 0);
}

/*
 * AppleAccount PET->iCloud token-exchange GSA/ADI identity alignment (strictly
 * accountsd / appleaccountd / Preferences + exact setup.icloud.com
 * /setup/iosbuddy/loginDelegates and /setup/signin/v2/login):
 * akd mints the GSA PET on gsa.apple.com using redwood_anisetted's ADI identity
 * (X-Redwood-GSA-Client-Info + X-Redwood-GSA-Device-Id + X-Apple-I-MD*). Aligning
 * ONLY these two token-exchange requests keeps all other setup.icloud.com,
 * AppStore, appstored, and cloudd traffic 100% native iOS.
 */
static id
rw_align_aa_token_exchange_req(id reqObj, const char *hookTag)
{
	if (reqObj == nil || !rw_proc_wants_aa_login_delegates_align(g_proc) ||
	    rw_anisette_configured_url() == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_aa_token_exchange(reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSDictionary *hdrs = rw_fetch_anisette_headers_ex(true);
	id ciObj = hdrs[@"X-Redwood-GSA-Client-Info"];
	id didObj = hdrs[@"X-Redwood-GSA-Device-Id"];
	id luObj = hdrs[@"X-Apple-I-MD-LU"];
	id mdObj = hdrs[@"X-Apple-I-MD"];
	id mdmObj = hdrs[@"X-Apple-I-MD-M"];
	if (![ciObj isKindOfClass:[NSString class]] || [(NSString *)ciObj length] == 0 ||
	    ![didObj isKindOfClass:[NSString class]] || [(NSString *)didObj length] == 0) {
		rw_gsa_diag_append(hookTag, reqUrlStr.UTF8String, NULL, 0, 0);
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	[mreq setValue:(NSString *)ciObj forHTTPHeaderField:@"X-MMe-Client-Info"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Mme-Device-Id"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"Device-UDID"];
	[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-I-Provisioning-Device-Id"];
	if ([mreq valueForHTTPHeaderField:@"X-Client-UDID"] != nil) {
		[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Client-UDID"];
	}
	if ([mreq valueForHTTPHeaderField:@"X-Apple-Device-Id"] != nil) {
		[mreq setValue:(NSString *)didObj forHTTPHeaderField:@"X-Apple-Device-Id"];
	}
	if ([luObj isKindOfClass:[NSString class]] && [(NSString *)luObj length] > 0) {
		[mreq setValue:(NSString *)luObj forHTTPHeaderField:@"X-Apple-I-MD-LU"];
	}
	if ([mdObj isKindOfClass:[NSString class]] && [(NSString *)mdObj length] > 0 &&
	    [mdmObj isKindOfClass:[NSString class]] && [(NSString *)mdmObj length] > 0) {
		[mreq setValue:(NSString *)mdObj forHTTPHeaderField:@"X-Apple-MD"];
		[mreq setValue:(NSString *)mdmObj forHTTPHeaderField:@"X-Apple-MD-M"];
	}
	rw_gsa_diag_append(hookTag, reqUrlStr.UTF8String, NULL, 0, 1);
	return mreq;
}

static id (*orig_aa_base_req_url_req)(id, SEL);
static id
hook_aa_base_req_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_base_req_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (reqObj == nil || !rw_proc_wants_icloud_identity_align(g_proc) ||
	    rw_anisette_configured_url() == nil || ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_icloud_host_for_proc(g_proc, reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	rw_apply_gsa_identity_to_mreq(mreq, nil, "AAReqAlign");
	return mreq;
}

static void (*orig_aa_add_devid_hdr)(id, SEL);
static void
hook_aa_add_devid_hdr(id self, SEL _cmd)
{
	void (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_add_devid_hdr, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd);
	}
	if (rw_proc_wants_icloud_identity_align(g_proc) &&
	    rw_anisette_configured_url() != nil && [self isKindOfClass:[NSMutableURLRequest class]]) {
		rw_apply_gsa_identity_to_mreq((NSMutableURLRequest *)self, nil, "aa_addDeviceID");
	}
}

static id (*orig_aa_login_delegates_url_req)(id, SEL);
static id
hook_aa_login_delegates_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_login_delegates_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	return rw_align_aa_token_exchange_req(reqObj, "AALoginDelegatesReq");
}

static id (*orig_aa_login_acct_url_req)(id, SEL);
static id
hook_aa_login_acct_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_aa_login_acct_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	return rw_align_aa_token_exchange_req(reqObj, "AALoginAccountReq");
}

static id (*orig_lakitu_url_req)(id, SEL);
static id
hook_lakitu_url_req(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL) = __atomic_load_n(&orig_lakitu_url_req, __ATOMIC_ACQUIRE);
	id reqObj = orig_fn != NULL ? orig_fn(self, _cmd) : nil;
	if (!g_is_sbd || reqObj == nil || rw_anisette_configured_url() == nil ||
	    ![reqObj isKindOfClass:[NSURLRequest class]]) {
		return reqObj;
	}
	NSString *reqUrlStr = [(NSURLRequest *)reqObj URL].absoluteString;
	if (reqUrlStr == nil || !rw_url_is_icloud_host(reqUrlStr.UTF8String)) {
		return reqObj;
	}
	NSMutableURLRequest *mreq = [reqObj isKindOfClass:[NSMutableURLRequest class]]
	    ? (NSMutableURLRequest *)reqObj
	    : [(NSURLRequest *)reqObj mutableCopy];
	if (mreq == nil) {
		return reqObj;
	}
	rw_apply_gsa_identity_to_mreq(mreq, nil, "LakituReq");
	return mreq;
}

static id
rw_dict_get_key_ci(NSDictionary *dict, NSString *key)
{
	if (dict == nil || key == nil) {
		return nil;
	}
	id direct = dict[key];
	if (direct != nil) {
		return direct;
	}
	for (id ek in dict) {
		if ([ek isKindOfClass:[NSString class]] &&
		    [(NSString *)ek caseInsensitiveCompare:key] == NSOrderedSame) {
			return dict[ek];
		}
	}
	return nil;
}

