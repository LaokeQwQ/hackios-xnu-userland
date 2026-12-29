// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/* Included by inject_fp26.c when !defined(RW_FP26_HOST_TEST). */

/* ---- Role 5: MobileInstallation (HFSX /private/var APFS & clonefile compat) ---- */

typedef BOOL (*rw_fp_mi_volinfo_fn)(id self, SEL _cmd, rw_mi_volume_info_t *info, id url, id *err);
typedef BOOL (*rw_fp_mi_copy_fn)(id self, SEL _cmd, id src, id dst, BOOL fail_if_missing,
    BOOL always_clone, BOOL ignore_errors, id *err);
typedef id (*rw_fp_mi_stage_copy_fn)(id self, SEL _cmd, id url, id item_name, id staging_dir,
    int staging_mode, uint32_t uid, uint32_t gid, int data_protection_class,
    BOOL *has_symlink, id *err);
typedef id (*rw_fp_mi_stage_url_fn)(id self, SEL _cmd, id url, id item_name, id staging_dir,
    int staging_mode, uint32_t uid, uint32_t gid, BOOL *has_symlink, id *err);
typedef BOOL (*rw_fp_mi_set_dp_fn)(id self, SEL _cmd, id url, long to_class, id predicate, id *err);
typedef BOOL (*rw_fp_mi_validate_sinf_fn)(id self, SEL _cmd, id *err);
typedef BOOL (*rw_fp_mi_finalize_fn)(id self, SEL _cmd, id *err);

static rw_fp_mi_volinfo_fn g_orig_mi_volinfo;
static rw_fp_mi_copy_fn g_orig_mi_copy;
static rw_fp_mi_stage_copy_fn g_orig_mi_stage_copy;
static rw_fp_mi_stage_url_fn g_orig_mi_stage_url;
static rw_fp_mi_set_dp_fn g_orig_mi_set_dp;
static rw_fp_mi_validate_sinf_fn g_orig_mi_validate_sinf;
static rw_fp_mi_finalize_fn g_orig_mi_finalize;

static int g_mi_volinfo_hooked;
static int g_mi_copy_hooked;
static int g_mi_stage_copy_hooked;
static int g_mi_stage_url_hooked;
static int g_mi_set_dp_hooked;
static int g_mi_validate_sinf_hooked;
static int g_mi_finalize_hooked;
static int g_mi_apfs_opt_hooked;
static uint32_t g_mi_fpdec_req_seq;

static BOOL
rw_fp_hook_mi_volinfo(id self, SEL _cmd, rw_mi_volume_info_t *info, id url, id *err)
{
	rw_fp_mi_volinfo_fn orig = __atomic_load_n(&g_orig_mi_volinfo, __ATOMIC_ACQUIRE);
	BOOL ok;

	if (orig == NULL) {
		return NO;
	}
	ok = orig(self, _cmd, info, url, err);
	if (ok != NO && info != NULL) {
		(void)rw_fp_mi_spoof_volume_info(info);
	}
	return ok;
}

static BOOL
rw_fp_hook_mi_copy(id self, SEL _cmd, id src, id dst, BOOL fail_if_missing,
    BOOL always_clone, BOOL ignore_errors, id *err)
{
	rw_fp_mi_copy_fn orig = __atomic_load_n(&g_orig_mi_copy, __ATOMIC_ACQUIRE);

	(void)always_clone;
	if (orig == NULL) {
		return NO;
	}
	return orig(self, _cmd, src, dst, fail_if_missing, NO, ignore_errors, err);
}

static id
rw_fp_hook_mi_stage_copy(id self, SEL _cmd, id url, id item_name, id staging_dir,
    int staging_mode, uint32_t uid, uint32_t gid, int data_protection_class,
    BOOL *has_symlink, id *err)
{
	rw_fp_mi_stage_copy_fn orig = __atomic_load_n(&g_orig_mi_stage_copy, __ATOMIC_ACQUIRE);

	if (orig == NULL) {
		return nil;
	}
	return orig(self, _cmd, url, item_name, staging_dir,
	    rw_fp_mi_map_staging_mode(staging_mode), uid, gid, data_protection_class,
	    has_symlink, err);
}

static id
rw_fp_hook_mi_stage_url(id self, SEL _cmd, id url, id item_name, id staging_dir,
    int staging_mode, uint32_t uid, uint32_t gid, BOOL *has_symlink, id *err)
{
	rw_fp_mi_stage_url_fn orig = __atomic_load_n(&g_orig_mi_stage_url, __ATOMIC_ACQUIRE);

	if (orig == NULL) {
		return nil;
	}
	return orig(self, _cmd, url, item_name, staging_dir,
	    rw_fp_mi_map_staging_mode(staging_mode), uid, gid, has_symlink, err);
}

static BOOL
rw_fp_hook_mi_perform_apfs_clone(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

static void
rw_fp_error_domain_and_code(id err_obj, const char **domain_out, long *code_out)
{
	SEL sel_domain;
	SEL sel_code;
	SEL sel_utf8;

	if (domain_out != NULL) {
		*domain_out = NULL;
	}
	if (code_out != NULL) {
		*code_out = 0L;
	}
	if (err_obj == nil) {
		return;
	}
	sel_domain = sel_registerName("domain");
	sel_code = sel_registerName("code");
	sel_utf8 = sel_registerName("UTF8String");
	if (domain_out != NULL && rw_fp_responds(err_obj, sel_domain)) {
		id dom = ((id (*)(id, SEL))objc_msgSend)(err_obj, sel_domain);
		if (dom != nil && rw_fp_responds(dom, sel_utf8)) {
			*domain_out = ((const char *(*)(id, SEL))objc_msgSend)(dom, sel_utf8);
		}
	}
	if (code_out != NULL && rw_fp_responds(err_obj, sel_code)) {
		*code_out = ((long (*)(id, SEL))objc_msgSend)(err_obj, sel_code);
	}
}

static BOOL
rw_fp_hook_mi_set_dp(id self, SEL _cmd, id url, long to_class, id predicate, id *err)
{
	rw_fp_mi_set_dp_fn orig = __atomic_load_n(&g_orig_mi_set_dp, __ATOMIC_ACQUIRE);
	id local_err = nil;
	BOOL ok;

	if (orig == NULL) {
		return NO;
	}
	ok = orig(self, _cmd, url, to_class, predicate, &local_err);
	if (ok != NO) {
		if (err != NULL) {
			*err = local_err;
		}
		return ok;
	}
	if (url != nil && local_err != nil) {
		SEL sel_path = sel_registerName("path");
		SEL sel_utf8 = sel_registerName("UTF8String");
		const char *path = NULL;
		const char *dom = NULL;
		long code = 0L;

		if (rw_fp_responds(url, sel_path)) {
			id path_obj = ((id (*)(id, SEL))objc_msgSend)(url, sel_path);
			if (path_obj != nil && rw_fp_responds(path_obj, sel_utf8)) {
				path = ((const char *(*)(id, SEL))objc_msgSend)(path_obj, sel_utf8);
			}
		}
		rw_fp_error_domain_and_code(local_err, &dom, &code);
		if (rw_fp_mi_should_ignore_dp_error(path, dom, code)) {
			if (err != NULL) {
				*err = nil;
			}
			return YES;
		}
	}
	if (err != NULL) {
		*err = local_err;
	}
	return NO;
}

static BOOL
rw_fp_hook_mi_validate_sinf(id self, SEL _cmd, id *err)
{
	rw_fp_mi_validate_sinf_fn orig = __atomic_load_n(&g_orig_mi_validate_sinf, __ATOMIC_ACQUIRE);
	id local_err = nil;
	BOOL ok;

	if (orig == NULL) {
		return NO;
	}
	ok = orig(self, _cmd, &local_err);
	if (ok != NO) {
		if (err != NULL) {
			*err = local_err;
		}
		return ok;
	}
	if (local_err != nil) {
		const char *dom = NULL;
		long code = 0L;

		rw_fp_error_domain_and_code(local_err, &dom, &code);
		if (rw_fp_mi_should_ignore_sinf_error(getprogname(), dom, code)) {
			if (err != NULL) {
				*err = nil;
			}
			return YES;
		}
	}
	if (err != NULL) {
		*err = local_err;
	}
	return NO;
}

static bool
rw_fp_mi_is_installd(void)
{
	int cached = __atomic_load_n(&g_fp_mi_installd_cached, __ATOMIC_ACQUIRE);
	if (cached < 0) {
		const char *prog = getprogname();
		cached = (prog != NULL && strcmp(prog, "installd") == 0) ? 1 : 0;
		__atomic_store_n(&g_fp_mi_installd_cached, cached, __ATOMIC_RELEASE);
	}
	return cached != 0;
}

static const char *
rw_fp_mi_url_fsrep(id url)
{
	if (url == nil) return NULL;
	SEL sel_fs = sel_registerName("fileSystemRepresentation");
	if (rw_fp_responds(url, sel_fs)) {
		return ((const char *(*)(id, SEL))objc_msgSend)(url, sel_fs);
	}
	SEL sel_path = sel_registerName("path");
	SEL sel_utf8 = sel_registerName("UTF8String");
	if (rw_fp_responds(url, sel_path)) {
		id p = ((id (*)(id, SEL))objc_msgSend)(url, sel_path);
		if (p != nil && rw_fp_responds(p, sel_utf8)) {
			return ((const char *(*)(id, SEL))objc_msgSend)(p, sel_utf8);
		}
	}
	return NULL;
}

static bool
rw_fp_mi_find_app_in_container_dir(const char *container_path, char *out, size_t cap)
{
	if (container_path == NULL || container_path[0] != '/') return false;
	int dfd = open(container_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return false;
	DIR *d = fdopendir(dfd);
	if (d == NULL) {
		close(dfd);
		return false;
	}
	struct dirent *de;
	bool found = false;
	while ((de = readdir(d)) != NULL) {
		size_t nl = strlen(de->d_name);
		if (de->d_name[0] == '.' || !rw_fp_mi_has_app_suffix(de->d_name, nl)) {
			continue;
		}
		char cand[1024];
		int n = snprintf(cand, sizeof(cand), "%s/%s", container_path, de->d_name);
		if (n > 0 && (size_t)n < sizeof(cand) &&
		    rw_fp_mi_normalize_app_bundle_path(cand, out, cap)) {
			found = true;
			break;
		}
	}
	closedir(d);
	return found;
}

static bool
rw_fp_mi_resolve_live_bundle_path(id installable, char *out, size_t cap)
{
	SEL sel_bc = sel_registerName("bundleContainer");
	SEL sel_bun = sel_registerName("bundle");
	SEL sel_burl = sel_registerName("bundleURL");
	SEL sel_curl = sel_registerName("containerURL");
	SEL sel_je = sel_registerName("journalEntry");

	id bc = rw_fp_responds(installable, sel_bc)
	    ? ((id (*)(id, SEL))objc_msgSend)(installable, sel_bc) : nil;
	if (bc != nil && rw_fp_responds(bc, sel_bun)) {
		id b = ((id (*)(id, SEL))objc_msgSend)(bc, sel_bun);
		if (b != nil && rw_fp_responds(b, sel_burl)) {
			const char *p = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(b, sel_burl));
			if (p != NULL && rw_fp_mi_normalize_app_bundle_path(p, out, cap)) {
				return true;
			}
		}
	}
	if (rw_fp_responds(installable, sel_bun)) {
		id b = ((id (*)(id, SEL))objc_msgSend)(installable, sel_bun);
		if (b != nil && rw_fp_responds(b, sel_burl)) {
			const char *p = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(b, sel_burl));
			if (p != NULL && rw_fp_mi_normalize_app_bundle_path(p, out, cap)) {
				return true;
			}
		}
	}
	if (bc != nil && rw_fp_responds(bc, sel_curl)) {
		const char *cp = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(bc, sel_curl));
		if (rw_fp_mi_find_app_in_container_dir(cp, out, cap)) {
			return true;
		}
	}
	if (rw_fp_responds(installable, sel_je)) {
		id je = ((id (*)(id, SEL))objc_msgSend)(installable, sel_je);
		if (je != nil && rw_fp_responds(je, sel_bc)) {
			id jbc = ((id (*)(id, SEL))objc_msgSend)(je, sel_bc);
			if (jbc != nil && rw_fp_responds(jbc, sel_curl)) {
				const char *cp = rw_fp_mi_url_fsrep(((id (*)(id, SEL))objc_msgSend)(jbc, sel_curl));
				if (rw_fp_mi_find_app_in_container_dir(cp, out, cap)) {
					return true;
				}
			}
		}
	}
	return false;
}

static bool
rw_fp_mi_try_http_decrypt(const char *bundle_path)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return false;
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	int fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(6969);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	if (rc < 0 && errno != EINPROGRESS) {
		close(fd);
		return false;
	}
	if (rc < 0) {
		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		int pr = poll(&pfd, 1, 1500);
		int soerr = 0;
		socklen_t slen = sizeof(soerr);
		if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
			close(fd);
			return false;
		}
	}
	if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
	struct timeval stv = { 5, 0 };
	struct timeval rtv = { 45, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

	size_t blen = strlen(bundle_path);
	char req[1408];
	int rlen = snprintf(req, sizeof(req),
	    "POST /v1/fairplay/decrypt HTTP/1.1\r\n"
	    "Host: 127.0.0.1:6969\r\n"
	    "Content-Type: text/plain\r\n"
	    "Content-Length: %zu\r\n"
	    "Connection: close\r\n\r\n%s",
	    blen, bundle_path);
	if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
		close(fd);
		return false;
	}
	size_t off = 0u;
	while (off < (size_t)rlen) {
		ssize_t nw = send(fd, req + off, (size_t)rlen - off, 0);
		if (nw < 0 && errno == EINTR) continue;
		if (nw <= 0) {
			close(fd);
			return false;
		}
		off += (size_t)nw;
	}
	char resp[512];
	size_t got = 0u;
	for (;;) {
		ssize_t nr = recv(fd, resp + got, sizeof(resp) - 1u - got, 0);
		if (nr < 0 && errno == EINTR) continue;
		if (nr <= 0) break;
		got += (size_t)nr;
		if (got >= sizeof(resp) - 1u) {
			/* Drain remainder without buffering */
			char drain[256];
			while (recv(fd, drain, sizeof(drain), 0) > 0) {}
			break;
		}
	}
	close(fd);
	resp[got] = '\0';
	return got >= 12u && strncmp(resp, "HTTP/1.", 7u) == 0 && strstr(resp, " 200 ") != NULL;
}

static void
rw_fp_mi_sync_decrypt_bundle(const char *bundle_path)
{
	if (bundle_path == NULL || bundle_path[0] == '\0') return;
	if (rw_fp_mi_try_http_decrypt(bundle_path)) {
		return;
	}
	/* Sandbox-proof fallback: atomic req file in apps_root wakes redwood_anisetted kqueue immediately (0 ms debounce). */
	char tmp_path[192], req_path[192];
	uint32_t seq = __atomic_fetch_add(&g_mi_fpdec_req_seq, 1u, __ATOMIC_RELAXED) + 1u;
	if (!rw_fp_mi_format_req_paths(RW_FP_APPS_ROOT_PRIV, (int)getpid(), seq,
	    tmp_path, sizeof(tmp_path), req_path, sizeof(req_path))) {
		return;
	}
	int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return;
	size_t blen = strlen(bundle_path);
	bool wr_ok = true;
	size_t off = 0u;
	while (off < blen) {
		ssize_t nw = write(fd, bundle_path + off, blen - off);
		if (nw < 0 && errno == EINTR) continue;
		if (nw <= 0) { wr_ok = false; break; }
		off += (size_t)nw;
	}
	if (wr_ok) {
		const char nl = '\n';
		ssize_t nw = write(fd, &nl, 1u);
		if (nw != 1) wr_ok = false;
	}
	(void)fchmod(fd, 0644);
	if (close(fd) != 0) wr_ok = false;
	if (!wr_ok || rename(tmp_path, req_path) != 0) {
		(void)unlink(tmp_path);
		return;
	}
	/* Wait bounded up to 45s in 50ms steps until redwood_anisetted finishes decryption and unlinks req_path. */
	for (unsigned step = 0u; step < 900u; step++) {
		if (access(req_path, F_OK) != 0) {
			return;
		}
		(void)usleep(50000u);
	}
	(void)unlink(req_path);
}

static BOOL
rw_fp_hook_mi_finalize_install(id self, SEL _cmd, id *err)
{
	rw_fp_mi_finalize_fn orig = __atomic_load_n(&g_orig_mi_finalize, __ATOMIC_ACQUIRE);
	BOOL ok;

	if (orig == NULL) {
		return NO;
	}
	ok = orig(self, _cmd, err);
	if (ok == NO || self == nil) {
		return ok;
	}
	SEL sel_ph = sel_registerName("isPlaceholderInstall");
	if (rw_fp_responds(self, sel_ph) && ((BOOL (*)(id, SEL))objc_msgSend)(self, sel_ph) != NO) {
		return YES;
	}
	/* Zero-overhead fast exit when no FairPlay credentials are installed on device. */
	if (access(RW_FP_ARMED_MARKER_PATH, F_OK) != 0) {
		return YES;
	}
	char bundle_path[1024];
	if (!rw_fp_mi_resolve_live_bundle_path(self, bundle_path, sizeof(bundle_path))) {
		return YES;
	}
	char sc_dir[1056];
	int sn = snprintf(sc_dir, sizeof(sc_dir), "%s/SC_Info", bundle_path);
	struct stat scst;
	if (sn <= 0 || (size_t)sn >= sizeof(sc_dir) || stat(sc_dir, &scst) != 0 || !S_ISDIR(scst.st_mode)) {
		return YES;
	}
	rw_fp_mi_sync_decrypt_bundle(bundle_path);
	return YES;
}

static bool
rw_fp_mi_all_hooked(void)
{
	bool base = __atomic_load_n(&g_mi_volinfo_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mi_copy_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mi_stage_copy_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mi_stage_url_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mi_set_dp_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_mi_apfs_opt_hooked, __ATOMIC_ACQUIRE) != 0;

	if (!base) {
		return false;
	}
	if (rw_fp_mi_is_installd()) {
		return __atomic_load_n(&g_mi_validate_sinf_hooked, __ATOMIC_ACQUIRE) != 0 &&
		    __atomic_load_n(&g_mi_finalize_hooked, __ATOMIC_ACQUIRE) != 0;
	}
	return true;
}

/* Idempotent & race-free: each hook installs at most once via CAS, publishing orig before swap. */
static bool
rw_fp_mi_try_install(void)
{
	Class fm = objc_getClass("MIFileManager");
	Class opt = objc_getClass("MIInstallOptions");

	if (fm != Nil) {
		if (__atomic_load_n(&g_mi_volinfo_hooked, __ATOMIC_ACQUIRE) == 0) {
			Method m = class_getInstanceMethod(fm, sel_registerName("copyVolumeInfo:forURL:error:"));
			if (m != NULL) {
				int expect = 0;
				if (__atomic_compare_exchange_n(&g_mi_volinfo_hooked, &expect, 1, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					IMP prev = method_getImplementation(m);
					__atomic_store_n(&g_orig_mi_volinfo, (rw_fp_mi_volinfo_fn)prev, __ATOMIC_RELEASE);
					(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_volinfo);
				}
			}
		}
		if (__atomic_load_n(&g_mi_copy_hooked, __ATOMIC_ACQUIRE) == 0) {
			Method m = class_getInstanceMethod(fm,
			    sel_registerName("_copyItemAtURL:toURL:failIfSrcMissing:alwaysClone:ignoreErrors:error:"));
			if (m != NULL) {
				int expect = 0;
				if (__atomic_compare_exchange_n(&g_mi_copy_hooked, &expect, 1, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					IMP prev = method_getImplementation(m);
					__atomic_store_n(&g_orig_mi_copy, (rw_fp_mi_copy_fn)prev, __ATOMIC_RELEASE);
					(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_copy);
				}
			}
		}
		if (__atomic_load_n(&g_mi_stage_copy_hooked, __ATOMIC_ACQUIRE) == 0) {
			Method m = class_getInstanceMethod(fm,
			    sel_registerName("_stageURLByCopying:toItemName:inStagingDir:stagingMode:settingUID:gid:dataProtectionClass:hasSymlink:error:"));
			if (m != NULL) {
				int expect = 0;
				if (__atomic_compare_exchange_n(&g_mi_stage_copy_hooked, &expect, 1, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					IMP prev = method_getImplementation(m);
					__atomic_store_n(&g_orig_mi_stage_copy, (rw_fp_mi_stage_copy_fn)prev, __ATOMIC_RELEASE);
					(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_stage_copy);
				}
			}
		}
		if (__atomic_load_n(&g_mi_stage_url_hooked, __ATOMIC_ACQUIRE) == 0) {
			Method m = class_getInstanceMethod(fm,
			    sel_registerName("stageURL:toItemName:inStagingDir:stagingMode:settingUID:gid:hasSymlink:error:"));
			if (m != NULL) {
				int expect = 0;
				if (__atomic_compare_exchange_n(&g_mi_stage_url_hooked, &expect, 1, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					IMP prev = method_getImplementation(m);
					__atomic_store_n(&g_orig_mi_stage_url, (rw_fp_mi_stage_url_fn)prev, __ATOMIC_RELEASE);
					(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_stage_url);
				}
			}
		}
		if (__atomic_load_n(&g_mi_set_dp_hooked, __ATOMIC_ACQUIRE) == 0) {
			Method m = class_getInstanceMethod(fm,
			    sel_registerName("setDataProtectionClassOfItemAtURL:toClass:ifPredicate:error:"));
			if (m != NULL) {
				int expect = 0;
				if (__atomic_compare_exchange_n(&g_mi_set_dp_hooked, &expect, 1, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					IMP prev = method_getImplementation(m);
					__atomic_store_n(&g_orig_mi_set_dp, (rw_fp_mi_set_dp_fn)prev, __ATOMIC_RELEASE);
					(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_set_dp);
				}
			}
		}
	}
	if (opt != Nil && __atomic_load_n(&g_mi_apfs_opt_hooked, __ATOMIC_ACQUIRE) == 0) {
		Method m = class_getInstanceMethod(opt, sel_registerName("performAPFSClone"));
		if (m != NULL) {
			int expect = 0;
			if (__atomic_compare_exchange_n(&g_mi_apfs_opt_hooked, &expect, 1, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_perform_apfs_clone);
			}
		}
	}
	if (rw_fp_mi_is_installd() && __atomic_load_n(&g_mi_validate_sinf_hooked, __ATOMIC_ACQUIRE) == 0) {
		Class eb = objc_getClass("MIExecutableBundle");
		Method m = (eb != Nil) ? class_getInstanceMethod(eb, sel_registerName("validateSinfWithError:")) : NULL;
		if (m != NULL) {
			int expect = 0;
			if (__atomic_compare_exchange_n(&g_mi_validate_sinf_hooked, &expect, 1, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				IMP prev = method_getImplementation(m);
				__atomic_store_n(&g_orig_mi_validate_sinf, (rw_fp_mi_validate_sinf_fn)prev, __ATOMIC_RELEASE);
				(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_validate_sinf);
			}
		}
	}
	if (rw_fp_mi_is_installd() && __atomic_load_n(&g_mi_finalize_hooked, __ATOMIC_ACQUIRE) == 0) {
		Class ib = objc_getClass("MIInstallableBundle");
		Method m = (ib != Nil) ? class_getInstanceMethod(ib, sel_registerName("finalizeInstallationWithError:")) : NULL;
		if (m != NULL) {
			int expect = 0;
			if (__atomic_compare_exchange_n(&g_mi_finalize_hooked, &expect, 1, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				IMP prev = method_getImplementation(m);
				__atomic_store_n(&g_orig_mi_finalize, (rw_fp_mi_finalize_fn)prev, __ATOMIC_RELEASE);
				(void)method_setImplementation(m, (IMP)rw_fp_hook_mi_finalize_install);
			}
		}
	}
	return rw_fp_mi_all_hooked();
}

static void
rw_fp_mi_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)slide;
	bool in_reg = __atomic_load_n(&g_fp_in_add_image_register, __ATOMIC_ACQUIRE) != 0;
	bool done = rw_fp_mi_all_hooked();
	if (in_reg || done) {
		return;
	}
	uint32_t ftype = 0u;
	const char *base = NULL;
	rw_fp_image_inspect(mh, &ftype, &base);
	if (!rw_fp_mi_image_wants_probe(false, false, ftype, base != NULL, base)) {
		return;
	}
	(void)rw_fp_mi_try_install();
}

static void
rw_fp_install_mi_hooks(void)
{
	if (rw_fp_mi_try_install()) {
		return;
	}
	__atomic_store_n(&g_fp_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_fp_mi_add_image);
	__atomic_store_n(&g_fp_in_add_image_register, 0, __ATOMIC_RELEASE);
	(void)rw_fp_mi_try_install();
}

