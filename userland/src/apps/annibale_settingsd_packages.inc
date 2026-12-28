/* The socket thread owns the job slot. The worker owns a duplicate of the
 * requesting socket so it never delays replies to other clients. */
static bool
package_peer_allowed(int fd)
{
#ifdef ANN_SETTINGSD_NO_DARWIN_IO
	(void)fd;
	return true;
#else
	uid_t uid;
	gid_t gid;
	if (getpeereid(fd, &uid, &gid) != 0) return false;
	if (uid == 0) return true;
	if (uid != 501) return false;

	/* mobile is shared by many apps. Limit package changes to K90 Control. */
	pid_t pid = 0;
	socklen_t len = sizeof(pid);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) || pid <= 0) return false;
	typedef int (*pid_path_fn)(int, void *, uint32_t);
	pid_path_fn pid_path = (pid_path_fn)dlsym(RTLD_DEFAULT, "proc_pidpath");
	char file[4096] = "";
	if (!pid_path || pid_path(pid, file, sizeof(file)) <= 0) return false;
	const char *p = strncmp(file, "/private/", 9) == 0 ? file + 8 : file;
	static const char base[] = "/var/containers/Bundle/Application/";
	if (strncmp(p, base, sizeof(base) - 1)) return false;
	const char *app = strchr(p + sizeof(base) - 1, '/');
	if (!app || strcmp(app, "/AnnibaleControl.app/AnnibaleControl")) return false;
	char *leaf = strrchr(file, '/');
	if ((size_t)(leaf - file) + sizeof("/Info.plist") > sizeof(file)) return false;
	memcpy(leaf, "/Info.plist", sizeof("/Info.plist"));
	int plist = open(file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (plist < 0) return false;
	UInt8 bytes[16384];
	ssize_t n = read(plist, bytes, sizeof(bytes));
	close(plist);
	if (n <= 0 || n == (ssize_t)sizeof(bytes)) return false;
	CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, bytes, n, kCFAllocatorNull);
	if (!data) return false;
	CFPropertyListRef info = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (!info) return false;
	CFTypeRef bid = CFGetTypeID(info) == CFDictionaryGetTypeID() ?
	    CFDictionaryGetValue(info, CFSTR("CFBundleIdentifier")) : NULL;
	bool ok = bid && CFEqual(bid, CFSTR("com.annibale.control"));
	CFRelease(info);
	return ok;
#endif
}

static void *
package_job(void *arg)
{
	struct ann_daemon_ctx *ctx = arg;
	char response[256];
	ann_settingsd_handle_request(ctx, ctx->package_action, response, sizeof(response));
	(void)write_all(ctx->package_fd, response, strlen(response));
	close(ctx->package_fd);
	__atomic_store_n(&ctx->package_busy, false, __ATOMIC_RELEASE);
	return NULL;
}

static bool
route_package_request(struct ann_daemon_ctx *ctx, int fd, const char *req)
{
	char line[ANN_RPC_MAX_LINE + 1], *args[3];
	memcpy(line, req, strlen(req) + 1);
	int argc = split_tokens(line, args, 3);
	if (!argc) return false;
	static const char *const actions[] = {
	    "INSTALL_JB", "WIPE_JB", "ARCHIVE_JB", "RESTORE_JB",
	    "INSTALL_IRISIN_ROOTLESS", "INSTALL_IRISIN_ROOTHIDE", "INSTALL_OWNGOAL"
	};
	const char *action = NULL;
	for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i) {
		if (!strcmp(args[0], actions[i])) action = actions[i];
	}
	bool toggle = !strcmp(args[0], "SET_JB") || !strcmp(args[0], "SET_TWEAKS") ||
	    !strcmp(args[0], "LIST_JB_DAEMONS") || !strcmp(args[0], "SET_JB_DAEMON") ||
	    !strcmp(args[0], "RESPRING");
	if (!action && !toggle) return false;
	if (!package_peer_allowed(fd)) {
		const char denied[] = "ERR 13 permission_denied\n";
		(void)write_all(fd, denied, sizeof(denied) - 1);
		return true;
	}
	if (__atomic_load_n(&ctx->package_busy, __ATOMIC_ACQUIRE)) {
		const char busy[] = "ERR 16 package_busy\n";
		(void)write_all(fd, busy, sizeof(busy) - 1);
		return true;
	}
	if (toggle || argc != 1) return false;
	if (ctx->package_joinable) {
		(void)pthread_join(ctx->package_thread, NULL);
		ctx->package_joinable = false;
	}
	ctx->package_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
	ctx->package_action = action;
	__atomic_store_n(&ctx->package_busy, true, __ATOMIC_RELEASE);
	if (ctx->package_fd >= 0 && pthread_create(&ctx->package_thread, NULL, package_job, ctx) == 0) {
		ctx->package_joinable = true;
	} else {
		if (ctx->package_fd >= 0) close(ctx->package_fd);
		__atomic_store_n(&ctx->package_busy, false, __ATOMIC_RELEASE);
		const char failed[] = "ERR 5 package_start_failed\n";
		(void)write_all(fd, failed, sizeof(failed) - 1);
	}
	return true;
}
