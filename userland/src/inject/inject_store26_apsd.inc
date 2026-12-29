// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_store26.m. */

/* ============================================================================
 * PART 4F: apsd standalone P12 client identity & BAA opt-out (strictly g_is_apsd)
 *   - Loads /private/var/hakios_sapd/apns_identity.p12 (fallback
 *     /private/var/mobile/Library/ApplePushService/apns_identity.p12) in-memory
 *     via SecPKCS12Import and serves it from APSKeychainClientIdentityProvider.
 *   - Disables BAA/MultiIdentityProvider probes in APSIdentityUtilities and
 *     short-circuits hasUnderlyingIdentityChanged when the P12 identity is active.
 *   - Zero impact when P12 file is absent (100% native passthrough).
 * ============================================================================ */

static pthread_mutex_t g_apsd_id_mu = PTHREAD_MUTEX_INITIALIZER;
static SecIdentityRef g_apsd_identity = NULL;
static int64_t g_apsd_last_attempt_ms = 0LL;
static bool g_apsd_logged_miss = false;

static BOOL (*orig_aps_util_baa_enabled)(id, SEL);
static BOOL (*orig_aps_util_use_multi)(id, SEL);
static BOOL (*orig_aps_util_dev_id_supported)(id, SEL);
static BOOL (*orig_aps_util_albert_supported)(id, SEL);
static void (*orig_aps_kc_copy_identity)(id, SEL, SecIdentityRef *);
static BOOL (*orig_aps_kc_has_underlying_changed)(id, SEL);

static void
rw_apsd_secure_zero(void *buf, size_t len)
{
	volatile unsigned char *p = (volatile unsigned char *)buf;
	for (size_t i = 0u; i < len; i++) {
		p[i] = 0u;
	}
}

static bool
rw_apsd_read_file_checked(
    const char *path,
    bool is_p12,
    uint8_t *buf,
    size_t cap,
    size_t *out_len,
    int *out_errno)
{
	if (out_len != NULL) {
		*out_len = 0u;
	}
	if (out_errno != NULL) {
		*out_errno = 0;
	}
	if (path == NULL || buf == NULL || cap == 0u) {
		return false;
	}
	int fd = rw_open_retry(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
	if (fd < 0) {
		if (out_errno != NULL) {
			*out_errno = errno;
		}
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		if (out_errno != NULL) {
			*out_errno = errno;
		}
		close(fd);
		return false;
	}
	bool stat_ok = is_p12
	    ? rw_apsd_p12_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size)
	    : rw_apsd_pass_validate_stat((uint32_t)st.st_mode, (int64_t)st.st_size);
	if (!stat_ok || (size_t)st.st_size > cap) {
		if (out_errno != NULL) {
			*out_errno = EACCES;
		}
		close(fd);
		return false;
	}
	size_t target = (size_t)st.st_size;
	size_t off = 0u;
	while (off < target) {
		ssize_t r = read(fd, buf + off, target - off);
		if (r < 0 && errno == EINTR) {
			continue;
		}
		if (r <= 0) {
			if (out_errno != NULL) {
				*out_errno = (r < 0) ? errno : EIO;
			}
			close(fd);
			return false;
		}
		off += (size_t)r;
	}
	close(fd);
	if (out_len != NULL) {
		*out_len = off;
	}
	return true;
}

static void
rw_apsd_load_p12_locked(void)
{
	static const char *const k_p12_paths[2] = {
		RW_APSD_IDENTITY_P12_PRIMARY,
		RW_APSD_IDENTITY_P12_FALLBACK,
	};
	static const char *const k_pass_paths[2] = {
		RW_APSD_IDENTITY_PASS_PRIMARY,
		RW_APSD_IDENTITY_PASS_FALLBACK,
	};
	uint8_t *p12_buf = (uint8_t *)malloc((size_t)RW_APSD_P12_MAX_BYTES);
	if (p12_buf == NULL) {
		return;
	}
	size_t p12_len = 0u;
	int chosen_idx = -1;
	int last_err = ENOENT;
	for (int i = 0; i < 2; i++) {
		int err = 0;
		if (rw_apsd_read_file_checked(k_p12_paths[i], true, p12_buf,
		    (size_t)RW_APSD_P12_MAX_BYTES, &p12_len, &err)) {
			chosen_idx = i;
			break;
		}
		if (err != 0) {
			last_err = err;
		}
	}
	if (chosen_idx < 0) {
		rw_apsd_secure_zero(p12_buf, (size_t)RW_APSD_P12_MAX_BYTES);
		free(p12_buf);
		if (!g_apsd_logged_miss && last_err != ENOENT) {
			g_apsd_logged_miss = true;
			rw_log("redwood_store[apsd]: standalone P12 unreadable (errno=%d)\n", last_err);
		}
		return;
	}

	char pass_raw[(size_t)RW_APSD_PASS_MAX_BYTES];
	char pass_clean[(size_t)RW_APSD_PASS_MAX_BYTES + 1u];
	pass_clean[0] = '\0';
	size_t pass_raw_len = 0u;
	int pass_err = 0;
	if (rw_apsd_read_file_checked(k_pass_paths[chosen_idx], false,
	    (uint8_t *)pass_raw, sizeof(pass_raw), &pass_raw_len, &pass_err)) {
		if (!rw_apsd_parse_passphrase(pass_raw, pass_raw_len, pass_clean, sizeof(pass_clean))) {
			pass_clean[0] = '\0';
		}
	}

	@autoreleasepool {
		NSData *p12Data = [NSData dataWithBytes:p12_buf length:p12_len];
		NSString *p12Pass = [NSString stringWithUTF8String:pass_clean];
		NSDictionary *opts = @{
			(__bridge id)kSecImportExportPassphrase : (p12Pass != nil ? p12Pass : @""),
		};
		CFArrayRef items = NULL;
		OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data,
		    (__bridge CFDictionaryRef)opts, &items);
		if (st == errSecSuccess && items != NULL) {
			CFIndex cnt = CFArrayGetCount(items);
			for (CFIndex idx = 0; idx < cnt; idx++) {
				CFTypeRef elem = CFArrayGetValueAtIndex(items, idx);
				if (elem == NULL || CFGetTypeID(elem) != CFDictionaryGetTypeID()) {
					continue;
				}
				CFTypeRef val = CFDictionaryGetValue((CFDictionaryRef)elem, kSecImportItemIdentity);
				if (val == NULL || CFGetTypeID(val) != SecIdentityGetTypeID()) {
					continue;
				}
				SecIdentityRef ident = (SecIdentityRef)val;
				SecCertificateRef cert = NULL;
				SecKeyRef pkey = NULL;
				OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
				OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
				size_t cert_len = 0u;
				if (c_st == errSecSuccess && cert != NULL) {
					CFDataRef cdata = SecCertificateCopyData(cert);
					if (cdata != NULL) {
						cert_len = (size_t)CFDataGetLength(cdata);
						CFRelease(cdata);
					}
				}
				if (c_st == errSecSuccess && cert != NULL && k_st == errSecSuccess && pkey != NULL) {
					g_apsd_identity = (SecIdentityRef)CFRetain(ident);
					rw_log("redwood_store[apsd]: loaded standalone P12 identity (path=%s p12_bytes=%zu cert_bytes=%zu)\n",
					    k_p12_paths[chosen_idx], p12_len, cert_len);
				} else {
					rw_log("redwood_store[apsd]: P12 identity validation failed (cert_st=%d key_st=%d)\n",
					    (int)c_st, (int)k_st);
				}
				if (cert != NULL) {
					CFRelease(cert);
				}
				if (pkey != NULL) {
					CFRelease(pkey);
				}
				if (g_apsd_identity != NULL) {
					break;
				}
			}
			CFRelease(items);
		} else {
			rw_log("redwood_store[apsd]: SecPKCS12Import failed (path=%s status=%d p12_bytes=%zu)\n",
			    k_p12_paths[chosen_idx], (int)st, p12_len);
		}
	}

	rw_apsd_secure_zero(pass_raw, sizeof(pass_raw));
	rw_apsd_secure_zero(pass_clean, sizeof(pass_clean));
	rw_apsd_secure_zero(p12_buf, (size_t)RW_APSD_P12_MAX_BYTES);
	free(p12_buf);
}

static SecIdentityRef
rw_apsd_copy_cached_identity(void)
{
	if (!g_is_apsd) {
		return NULL;
	}
	pthread_mutex_lock(&g_apsd_id_mu);
	if (g_apsd_identity != NULL) {
		SecIdentityRef out = (SecIdentityRef)CFRetain(g_apsd_identity);
		pthread_mutex_unlock(&g_apsd_id_mu);
		return out;
	}
	int64_t now_ms = rw_monotonic_ms();
	if (g_apsd_last_attempt_ms == 0LL ||
	    !rw_cache_is_fresh(g_apsd_last_attempt_ms, now_ms, RW_APSD_RETRY_TTL_MS)) {
		g_apsd_last_attempt_ms = now_ms;
		rw_apsd_load_p12_locked();
	}
	SecIdentityRef out = (g_apsd_identity != NULL) ? (SecIdentityRef)CFRetain(g_apsd_identity) : NULL;
	pthread_mutex_unlock(&g_apsd_id_mu);
	return out;
}

static bool
rw_apsd_has_identity(void)
{
	SecIdentityRef ident = rw_apsd_copy_cached_identity();
	if (ident != NULL) {
		CFRelease(ident);
		return true;
	}
	return false;
}

static BOOL
hook_aps_util_baa_enabled(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_baa_enabled, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_use_multi(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_use_multi, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_dev_id_supported(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_dev_id_supported, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static BOOL
hook_aps_util_albert_supported(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return YES;
	}
	BOOL (*fn)(id, SEL) = __atomic_load_n(&orig_aps_util_albert_supported, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static void
hook_aps_kc_copy_identity(id self, SEL _cmd, SecIdentityRef *outIdentity)
{
	if (g_is_apsd) {
		SecIdentityRef ident = rw_apsd_copy_cached_identity();
		if (ident != NULL) {
			if (outIdentity != NULL) {
				*outIdentity = ident;
			} else {
				CFRelease(ident);
			}
			return;
		}
	}
	void (*fn)(id, SEL, SecIdentityRef *) =
	    __atomic_load_n(&orig_aps_kc_copy_identity, __ATOMIC_ACQUIRE);
	if (fn != NULL) {
		fn(self, _cmd, outIdentity);
	}
}

static BOOL
hook_aps_kc_has_underlying_changed(id self, SEL _cmd)
{
	if (rw_apsd_should_override_identity(g_is_apsd, rw_apsd_has_identity())) {
		return NO;
	}
	BOOL (*fn)(id, SEL) =
	    __atomic_load_n(&orig_aps_kc_has_underlying_changed, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(self, _cmd) : NO;
}

static void
install_apsd_hooks(void)
{
	if (!g_is_apsd) {
		return;
	}
	int cnt = 0;
	if (objc_getClass("APSIdentityUtilities") != Nil) {
		cnt += rw_hook_method("APSIdentityUtilities", "baaPushIdentityEnabled", false,
		    (IMP)hook_aps_util_baa_enabled, (IMP *)&orig_aps_util_baa_enabled) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "useMultiIdentityProvider", false,
		    (IMP)hook_aps_util_use_multi, (IMP *)&orig_aps_util_use_multi) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "deviceIdentitySupported", false,
		    (IMP)hook_aps_util_dev_id_supported, (IMP *)&orig_aps_util_dev_id_supported) ? 1 : 0;
		cnt += rw_hook_method("APSIdentityUtilities", "albertIdentitySupported", false,
		    (IMP)hook_aps_util_albert_supported, (IMP *)&orig_aps_util_albert_supported) ? 1 : 0;
	}
	if (objc_getClass("APSKeychainClientIdentityProvider") != Nil) {
		cnt += rw_hook_method("APSKeychainClientIdentityProvider", "_copyClientIdentityFromKeychain:", false,
		    (IMP)hook_aps_kc_copy_identity, (IMP *)&orig_aps_kc_copy_identity) ? 1 : 0;
		cnt += rw_hook_method("APSKeychainClientIdentityProvider", "hasUnderlyingIdentityChanged", false,
		    (IMP)hook_aps_kc_has_underlying_changed, (IMP *)&orig_aps_kc_has_underlying_changed) ? 1 : 0;
	}
	rw_record_boot_hooks(RW_GRP_AA, cnt);
}

