/*
 * annibale_settingsd_ext.inc - Extended RPC handlers for annibale-settingsd
 * (Safe Mode, SpringBoard crash-loop tracking, opt-in rootless /var/jb +
 * tweaks_enabled, read-only device info, and sanitized .ips crash preview).
 *
 * Included by annibale_settingsd.c to keep every C source file <= 1200 lines.
 */

#ifndef ANN_SETTINGSD_NO_DARWIN_IO
static int
darwin_manage_packages(void *opaque, const char *action)
{
	(void)opaque;
	char *argv[] = { "/annibale/bin/annibale-bootstrap", (char *)action, NULL };
	char *envp[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=/private/var/tmp", NULL };
	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) return -1;
	int rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
	pid_t pid;
	if (rc == 0) rc = posix_spawn(&pid, argv[0], NULL, &attr, argv, envp);
	posix_spawnattr_destroy(&attr);
	if (rc != 0) return -1;
	int status;
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int
darwin_respring(void *opaque)
{
	(void)opaque;
	return ann_respring_springboard();
}

static int
darwin_read_serial(void *opaque, char *buf, size_t cap)
{
	(void)opaque;
	if (buf == NULL || cap < 2) {
		return EINVAL;
	}
	buf[0] = '\0';
	io_service_t pe = IOServiceGetMatchingService(kIOMainPortDefault,
	    IOServiceMatching("IOPlatformExpertDevice"));
	if (pe == IO_OBJECT_NULL) {
		return ENOENT;
	}
	CFTypeRef ref = IORegistryEntryCreateCFProperty(pe, CFSTR("IOPlatformSerialNumber"),
	    kCFAllocatorDefault, 0);
	IOObjectRelease(pe);
	if (ref == NULL) {
		return ENOENT;
	}
	int rc = EINVAL;
	if (CFGetTypeID(ref) == CFStringGetTypeID() &&
	    CFStringGetCString((CFStringRef)ref, buf, (CFIndex)cap, kCFStringEncodingUTF8)) {
		rc = 0;
	}
	CFRelease(ref);
	return rc;
}
#endif

static int
disable_packages(struct ann_daemon_ctx *ctx)
{
	struct ann_jb_state state;
	ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, false, &state);
	int rc = ann_jb_set_enabled(&ctx->jb_paths, false, false);
	if (rc || state.layout < ANN_JB_ROOTLESS) return rc;
	if (!ctx->ops.manage_packages || ctx->ops.manage_packages(ctx->ops.opaque, "stop-irisin")) return EBUSY;
	return 0;
}

static int
set_next_safemode(struct ann_daemon_ctx *ctx, const char *value)
{
	if (ctx->ops.nvram_set_str == NULL) return ENOTSUP;
	return ctx->ops.nvram_set_str(ctx->ops.opaque, ANN_SAFEMODE_NVRAM_KEY, value);
}

static void
ann_settingsd_sync_exec_inject(struct ann_daemon_ctx *ctx)
{
	if (ctx == NULL || ctx->ops.sysctl_get_str == NULL || ctx->ops.sysctl_set_str == NULL) {
		return;
	}
	char cur[ANN_EXEC_INJECT_MAX_LEN + 2u];
	memset(cur, 0, sizeof(cur));
	if (ctx->ops.sysctl_get_str(ctx->ops.opaque, ANN_EXEC_INJECT_SYSCTL, cur, sizeof(cur)) != 0) {
		return;
	}
	bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
	struct ann_jb_state jb;
	ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);

	char next[ANN_EXEC_INJECT_MAX_LEN + 2u];
	memset(next, 0, sizeof(next));
	int rc;
	if (!ctx->boot_safemode && !crash_sm && jb.tweaks_effective) {
		char targets[ANN_EXEC_INJECT_MAX_TARGETS][ANN_EXEC_INJECT_TOKEN_MAX];
		const char *ptrs[ANN_EXEC_INJECT_MAX_TARGETS];
		size_t ntargets = 0;
		ann_exec_inject_collect_targets(&ctx->jb_paths, &ctx->exec_inject_opts,
		    targets, ANN_EXEC_INJECT_MAX_TARGETS, &ntargets);
		for (size_t i = 0; i < ntargets; i++) {
			ptrs[i] = targets[i];
		}
		rc = ann_exec_inject_build(cur, ANN_TWEAKS_DYLIB_PATH, ptrs, ntargets,
		    next, sizeof(next), NULL);
	} else {
		rc = ann_exec_inject_strip_clause(cur, ANN_TWEAKS_DYLIB_PATH, next, sizeof(next));
	}
	if (rc == 0 && strcmp(cur, next) != 0) {
		(void)ctx->ops.sysctl_set_str(ctx->ops.opaque, ANN_EXEC_INJECT_SYSCTL, next);
	}
}

static int
ann_settingsd_load_and_apply_boot(struct ann_daemon_ctx *ctx)
{
	int32_t schema_ver = 0;
	int load_rc = ann_settings_load_plist_version(ctx->plist_path, &ctx->state, &schema_ver);
	if (load_rc != 0 && load_rc != ENOENT) {
		fprintf(stderr, "annibale-settingsd: plist %s invalid (rc=%d), using defaults\n",
		    ctx->plist_path, load_rc);
	}
	char bootargs[2048] = "";
	int args_rc = ctx->ops.sysctl_get_str != NULL ?
	    ctx->ops.sysctl_get_str(ctx->ops.opaque, "kern.bootargs", bootargs, sizeof(bootargs)) : ENOTSUP;
	ann_sm_parse_bootargs(bootargs, &ctx->boot_safemode, &ctx->boot_safe_gfx);
	/* Keep the one-shot request until boot mode and prefix removal are confirmed. */
	if (args_rc != 0) {
		ctx->boot_safemode = true;
		ctx->boot_safe_gfx = false;
	}
	int rc = ann_jb_reconcile_boot(&ctx->jb_paths, ctx->boot_safemode);
	if (ctx->boot_safemode) {
		memset(&ctx->last_boot, 0, sizeof(ctx->last_boot));
		if (args_rc == 0 && rc == 0) rc = set_next_safemode(ctx, "");
	} else {
		(void)ann_roothide_repair_irisin_boot(&ctx->jb_paths);
		if (load_rc == 0 && schema_ver > 0 && schema_ver < ANN_SETTINGS_SCHEMA_VERSION) {
			int mig_rc = ann_settings_save_plist(ctx->plist_path, &ctx->state);
			if (mig_rc != 0) {
				fprintf(stderr, "annibale-settingsd: schema v%d->v%d migration save rc=%d\n",
				    schema_ver, ANN_SETTINGS_SCHEMA_VERSION, mig_rc);
			}
		}
		ann_settingsd_apply_all(ctx, true, ANN_GROUP_COUNT, &ctx->last_boot);
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		(void)ann_jbd_boot_start(&ctx->jbd, &ctx->jb_paths, false, crash_sm, NULL);
	}
	ann_settingsd_sync_exec_inject(ctx);
	if (args_rc != 0 || rc != 0) {
		fprintf(stderr, "annibale-settingsd: bootargs=%d safe=%d reconcile=%d\n", args_rc, ctx->boot_safemode, rc);
		ctx->last_boot.applied_err++;
		return args_rc != 0 ? args_rc : rc;
	}
	return load_rc;
}

static int64_t
daemon_now_sec(struct ann_daemon_ctx *ctx)
{
	if (ctx != NULL && ctx->ops.now_epoch_sec != NULL) {
		return ctx->ops.now_epoch_sec(ctx->ops.opaque);
	}
	return (int64_t)time(NULL);
}

static void
strip_newlines_in_place(char *s)
{
	if (s == NULL) {
		return;
	}
	for (char *p = s; *p != '\0'; p++) {
		if (*p == '\r' || *p == '\n') {
			*p = '\0';
			break;
		}
	}
}

/*
 * Returns true if the request was handled by an extended Post-v0.3.6 command.
 */
static bool
ann_settingsd_handle_ext_request(struct ann_daemon_ctx *ctx, int argc, char **argv,
    char *resp, size_t resp_cap)
{
	if (strcmp(argv[0], "GET_STATE") == 0 && argc == 1) {
		struct ann_sm_active_info act;
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, &act);
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		bool any_sm = ctx->boot_safemode || crash_sm;
		snprintf(resp, resp_cap,
		    "OK\n"
		    "safemode_active=%d\n"
		    "safemode_boot=%d\n"
		    "safemode_gfx=%d\n"
		    "safemode_crash=%d\n"
		    "safemode_crashes=%u\n"
		    "safemode_culprit=%s\n"
		    "safemode_candidates=%s\n"
		    "jb_enabled=%d\n"
		    "jb_present=%d\n"
		    "jb_linked=%d\n"
		    "jb_conflict=%d\n"
		    "jb_directory=%d\n"
		    "jb_installer=%d\n"
		    "jb_layout=%d\n"
		    "irisin_installer=1\n"
		    "injector_installed=%d\n"
		    "tweaks_enabled=%d\n"
		    "tweaks_effective=%d\n"
		    "tweak_count=%u\n"
		    "END\n",
		    any_sm ? 1 : 0,
		    ctx->boot_safemode ? 1 : 0,
		    ctx->boot_safe_gfx ? 1 : 0,
		    crash_sm ? 1 : 0,
		    act.crash_count,
		    act.culprit,
		    act.candidates,
		    jb.jb_enabled ? 1 : 0,
		    jb.jb_present ? 1 : 0,
		    jb.jb_linked ? 1 : 0,
		    jb.jb_conflict ? 1 : 0,
		    (int)jb.directory,
		    ctx->ops.manage_packages != NULL && access("/annibale/bin/annibale-bootstrap", X_OK) == 0,
		    (int)jb.layout,
		    jb.injector_installed ? 1 : 0,
		    jb.tweaks_enabled ? 1 : 0,
		    jb.tweaks_effective ? 1 : 0,
		    jb.tweak_count);
		return true;
	}

	if (strcmp(argv[0], "SET_SAFEMODE") == 0 && argc == 2) {
		int32_t level = -1;
		if (!ann_parse_int32(argv[1], &level) || level < 0 || level > 2) {
			snprintf(resp, resp_cap, "ERR %d invalid_safemode_level\n", EINVAL);
			return true;
		}
		const char *nv = (level == 0) ? "" : (level == 1 ? "1" : "2");
		int rc = set_next_safemode(ctx, nv);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d nvram_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK safemode_next=%d\n", level);
		return true;
	}

	if (strcmp(argv[0], "CLEAR_SAFEMODE") == 0 && argc == 1) {
		int rc = ann_sm_clear_active(ctx->sm_active_path, ctx->sm_state_path);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d clear_failed\n", rc);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		snprintf(resp, resp_cap, "OK cleared=1\n");
		return true;
	}

	if (strcmp(argv[0], "SM_SB_BOOT") == 0 && argc == 2) {
		int32_t pid = 0;
		if (!ann_parse_int32(argv[1], &pid) || pid <= 0) {
			snprintf(resp, resp_cap, "ERR %d invalid_pid\n", EINVAL);
			return true;
		}
		bool tripped = false;
		struct ann_sm_active_info act;
		int rc = ann_sm_on_sb_boot(ctx->sm_state_path, ctx->sm_active_path,
		    daemon_now_sec(ctx), pid, &tripped, &act);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d sm_boot_failed\n", rc);
			return true;
		}
		if (tripped) {
			ann_settingsd_sync_exec_inject(ctx);
			if (ctx->ops.notify_publish_u64 != NULL) {
				(void)ctx->ops.notify_publish_u64(ctx->ops.opaque, ANN_SM_NOTIFY_TRIGGERED, 1ULL);
			}
		}
		snprintf(resp, resp_cap, "OK active=%d tripped=%d crashes=%u culprit=%s\n",
		    (act.active || ctx->boot_safemode) ? 1 : 0,
		    tripped ? 1 : 0, act.crash_count, act.culprit);
		return true;
	}

	if (strcmp(argv[0], "SM_SB_LOADING") == 0 && argc == 2) {
		int rc = ann_sm_on_sb_loading(ctx->sm_state_path, argv[1]);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d sm_loading_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK\n");
		return true;
	}

	if (strcmp(argv[0], "SM_SB_LOADED") == 0 && argc == 1) {
		int rc = ann_sm_on_sb_loaded_ok(ctx->sm_state_path);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d sm_loaded_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK\n");
		return true;
	}

	if (strcmp(argv[0], "SM_SB_STABLE") == 0 && argc == 2) {
		int32_t pid = 0;
		if (!ann_parse_int32(argv[1], &pid) || pid <= 0) {
			snprintf(resp, resp_cap, "ERR %d invalid_pid\n", EINVAL);
			return true;
		}
		int rc = ann_sm_on_sb_stable(ctx->sm_state_path, daemon_now_sec(ctx), pid);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d not_yet_stable\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK stable=1\n");
		return true;
	}

	if (argc == 1 && (!strcmp(argv[0], "ARCHIVE_JB") || !strcmp(argv[0], "RESTORE_JB"))) {
		if (ctx->boot_safemode || ann_sm_read_active(ctx->sm_active_path, NULL)) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		bool restore = !strcmp(argv[0], "RESTORE_JB");
		int rc = ann_jb_archive_directory(&ctx->jb_paths, restore);
		if (rc) snprintf(resp, resp_cap, "ERR %d %s\n", rc,
		    rc == EBUSY || rc == EEXIST ? "directory_busy" : "directory_failed");
		else snprintf(resp, resp_cap, "OK directory_saved=%d\n", !restore);
		return true;
	}

	const char *install = NULL;
	if (argc == 1) {
		if (!strcmp(argv[0], "INSTALL_JB")) install = "install";
		if (!strcmp(argv[0], "INSTALL_IRISIN_ROOTLESS")) install = "irisin-rootless";
		if (!strcmp(argv[0], "INSTALL_IRISIN_ROOTHIDE")) install = "irisin-roothide";
		if (!strcmp(argv[0], "INSTALL_OWNGOAL")) {
			int rc = ctx->ops.manage_packages ? ctx->ops.manage_packages(ctx->ops.opaque, "owngoal") : -1;
			snprintf(resp, resp_cap, "%s", rc == 0 ? "OK installed=1\n" : "ERR 5 owngoal_failed\n");
			return true;
		}
	}
	bool empty_directory = false;
	if (install || (argc == 1 && !strcmp(argv[0], "WIPE_JB"))) {
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, false, &jb);
		empty_directory = jb.directory == ANN_JB_DIR_EMPTY;
		if (jb.jb_conflict || (empty_directory && !strcmp(argv[0], "WIPE_JB"))) {
			snprintf(resp, resp_cap, "ERR %d jb_conflict\n", EEXIST);
			return true;
		}
	}

	if (install) {
		if (ctx->boot_safemode || ann_sm_read_active(ctx->sm_active_path, NULL)) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		if (ctx->ops.manage_packages && empty_directory &&
		    ann_jb_remove_empty_directory(&ctx->jb_paths) != 0) {
			snprintf(resp, resp_cap, "ERR %d jb_conflict\n", EEXIST);
			return true;
		}
		int result = ctx->ops.manage_packages ? ctx->ops.manage_packages(ctx->ops.opaque, install) : -1;
		if (result != 0) {
			snprintf(resp, resp_cap, "ERR %d package_install_failed stage=%d\n", EIO, result);
			return true;
		}
		int rc = ann_jb_set_enabled(&ctx->jb_paths, true, false);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d package_activation_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK installed=1 jb_enabled=1\n");
		return true;
	}

	if (strcmp(argv[0], "SET_JB") == 0 && argc == 2) {
		int32_t v = -1;
		if (!ann_parse_int32(argv[1], &v) || (v != 0 && v != 1)) {
			snprintf(resp, resp_cap, "ERR %d invalid_value\n", EINVAL);
			return true;
		}
		int rc = v ? ann_jb_set_enabled(&ctx->jb_paths, true, ctx->boot_safemode) : disable_packages(ctx);
		if (rc != 0) {
			const char *reason = "jb_toggle_failed";
			if (v && rc == ENOENT) reason = "jb_missing";
			if (v && rc == EEXIST) reason = "jb_conflict";
			if (v && ctx->boot_safemode) reason = "safemode_active";
			snprintf(resp, resp_cap, "ERR %d %s\n", rc, reason);
			return true;
		}
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		if (!v) {
			ann_jbd_stop_all(&ctx->jbd);
		} else {
			(void)ann_jbd_boot_start(&ctx->jbd, &ctx->jb_paths, ctx->boot_safemode, crash_sm, NULL);
		}
		ann_settingsd_sync_exec_inject(ctx);
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		snprintf(resp, resp_cap, "OK jb_enabled=%d jb_present=%d jb_linked=%d tweaks_enabled=%d\n",
		    jb.jb_enabled ? 1 : 0, jb.jb_present ? 1 : 0,
		    jb.jb_linked ? 1 : 0, jb.tweaks_enabled ? 1 : 0);
		return true;
	}

	if (strcmp(argv[0], "SET_TWEAKS") == 0 && argc == 2) {
		int32_t v = -1;
		if (!ann_parse_int32(argv[1], &v) || (v != 0 && v != 1)) {
			snprintf(resp, resp_cap, "ERR %d invalid_value\n", EINVAL);
			return true;
		}
		if (v && (ctx->boot_safemode || ann_sm_read_active(ctx->sm_active_path, NULL))) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		int rc = ann_jb_set_tweaks_enabled(&ctx->jb_paths, v != 0);
		if (rc == EPERM) {
			snprintf(resp, resp_cap, "ERR %d jb_not_enabled\n", EPERM);
			return true;
		}
		if (rc == ENOENT) {
			snprintf(resp, resp_cap, "ERR %d injector_missing\n", ENOENT);
			return true;
		}
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d tweaks_toggle_failed\n", rc);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		struct ann_jb_state jb;
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		snprintf(resp, resp_cap, "OK tweaks_enabled=%d tweaks_effective=%d\n",
		    jb.tweaks_enabled ? 1 : 0, jb.tweaks_effective ? 1 : 0);
		return true;
	}

	if (strcmp(argv[0], "WIPE_JB") == 0 && argc == 1) {
		ann_jbd_stop_all(&ctx->jbd);
		(void)unlink(ctx->jbd.allow_file);
		int rc = disable_packages(ctx);
		if (rc == 0 && (!ctx->ops.manage_packages || ctx->ops.manage_packages(ctx->ops.opaque, "remove") != 0)) {
			snprintf(resp, resp_cap, "ERR %d package_remove_failed\n", EIO);
			return true;
		}
		if (rc == 0) rc = ann_jb_wipe(&ctx->jb_paths);
		if (rc == 0) rc = ann_sm_clear_active(ctx->sm_active_path, ctx->sm_state_path);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d wipe_failed\n", rc);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		snprintf(resp, resp_cap, "OK wiped=1\n");
		return true;
	}

	if (strcmp(argv[0], "LIST_JB_DAEMONS") == 0 && argc == 1) {
		struct ann_jbd_entry entries[ANN_JBD_MAX_DAEMONS];
		size_t count = 0;
		(void)ann_jbd_list(&ctx->jbd, &ctx->jb_paths, entries, ANN_JBD_MAX_DAEMONS, &count);
		size_t pos = 0;
		int n = snprintf(resp, resp_cap, "OK\n");
		if (n < 0 || (size_t)n >= resp_cap) {
			return true;
		}
		pos = (size_t)n;
		for (size_t i = 0; i < count; i++) {
			n = snprintf(resp + pos, resp_cap - pos, "DAEMON %s %d %d %d %s\n",
			    entries[i].label, entries[i].enabled ? 1 : 0,
			    entries[i].running ? 1 : 0, entries[i].pid, entries[i].program);
			if (n < 0 || pos + (size_t)n >= resp_cap) {
				break;
			}
			pos += (size_t)n;
		}
		(void)snprintf(resp + pos, resp_cap - pos, "END\n");
		return true;
	}

	if (strcmp(argv[0], "SET_JB_DAEMON") == 0 && argc == 3) {
		int32_t v = -1;
		if (!ann_jbd_label_valid(argv[1]) || !ann_parse_int32(argv[2], &v) || (v != 0 && v != 1)) {
			snprintf(resp, resp_cap, "ERR %d invalid_daemon_args\n", EINVAL);
			return true;
		}
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		if (v && (ctx->boot_safemode || crash_sm)) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		if (v && (!jb.jb_enabled || !jb.jb_linked || jb.jb_conflict)) {
			snprintf(resp, resp_cap, "ERR %d jb_not_enabled\n", EPERM);
			return true;
		}
		int32_t pid = 0;
		int rc = ann_jbd_set_enabled(&ctx->jbd, &ctx->jb_paths, argv[1], v != 0,
		    v != 0 && jb.jb_linked && !ctx->boot_safemode && !crash_sm, &pid);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d daemon_toggle_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK label=%s enabled=%d pid=%d\n", argv[1], v, pid);
		return true;
	}

	if (strcmp(argv[0], "RESPRING") == 0 && argc == 1) {
		if (ctx->ops.respring == NULL) {
			snprintf(resp, resp_cap, "ERR %d unsupported\n", ENOTSUP);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		int rc = ctx->ops.respring(ctx->ops.opaque);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d respring_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK respring=1\n");
		return true;
	}

	if (strcmp(argv[0], "GET_DEVICE_INFO") == 0 && argc == 1) {
		char model[128] = "";
		char osversion[128] = "";
		char kversion[256] = "";
		char raw_serial[128] = "";
		char masked_serial[64] = "";
		if (ctx->ops.sysctl_get_str != NULL) {
			(void)ctx->ops.sysctl_get_str(ctx->ops.opaque, "hw.model", model, sizeof(model));
			(void)ctx->ops.sysctl_get_str(ctx->ops.opaque, "kern.osversion", osversion, sizeof(osversion));
			(void)ctx->ops.sysctl_get_str(ctx->ops.opaque, "kern.version", kversion, sizeof(kversion));
		}
		if (ctx->ops.read_serial != NULL) {
			(void)ctx->ops.read_serial(ctx->ops.opaque, raw_serial, sizeof(raw_serial));
		}
		strip_newlines_in_place(model);
		strip_newlines_in_place(osversion);
		strip_newlines_in_place(kversion);
		strip_newlines_in_place(raw_serial);
		ann_device_mask_serial(raw_serial, masked_serial, sizeof(masked_serial));
		snprintf(resp, resp_cap,
		    "OK\n"
		    "model=%s\n"
		    "osversion=%s\n"
		    "kernel=%s\n"
		    "serial_masked=%s\n"
		    "serial_raw=%s\n"
		    "END\n",
		    model, osversion, kversion, masked_serial, raw_serial);
		return true;
	}

	if (strcmp(argv[0], "LIST_CRASHES") == 0 && argc == 1) {
		struct ann_crash_entry entries[ANN_CRASH_LIST_LIMIT];
		size_t count = 0;
		(void)ann_crash_list(ctx->crash_dir_mobile, ctx->crash_dir_root,
		    entries, ANN_CRASH_LIST_LIMIT, &count);
		size_t pos = 0;
		int n = snprintf(resp, resp_cap, "OK\n");
		if (n < 0 || (size_t)n >= resp_cap) {
			return true;
		}
		pos = (size_t)n;
		for (size_t i = 0; i < count; i++) {
			n = snprintf(resp + pos, resp_cap - pos, "CRASH %c %llu %lld %s\n",
			    entries[i].source, (unsigned long long)entries[i].size,
			    (long long)entries[i].mtime, entries[i].name);
			if (n < 0 || pos + (size_t)n >= resp_cap) {
				break;
			}
			pos += (size_t)n;
		}
		(void)snprintf(resp + pos, resp_cap - pos, "END\n");
		return true;
	}

	if (strcmp(argv[0], "READ_CRASH") == 0 && argc == 3) {
		if (strlen(argv[1]) != 1 || (argv[1][0] != 'm' && argv[1][0] != 'r')) {
			snprintf(resp, resp_cap, "ERR %d invalid_source\n", EINVAL);
			return true;
		}
		if (!ann_crash_filename_valid(argv[2])) {
			snprintf(resp, resp_cap, "ERR %d invalid_filename\n", EINVAL);
			return true;
		}
		size_t body_cap = (resp_cap > 128) ? (resp_cap - 128) : 0;
		if (body_cap < 64) {
			snprintf(resp, resp_cap, "ERR %d buffer_too_small\n", EOVERFLOW);
			return true;
		}
		char *san = malloc(body_cap);
		if (san == NULL) {
			snprintf(resp, resp_cap, "ERR %d out_of_memory\n", ENOMEM);
			return true;
		}
		struct ann_diag_redact_stats stats;
		memset(&stats, 0, sizeof(stats));
		int rc = ann_crash_read_sanitized(ctx->crash_dir_mobile, ctx->crash_dir_root,
		    argv[1][0], argv[2], san, body_cap, &stats);
		if (rc != 0) {
			free(san);
			snprintf(resp, resp_cap, "ERR %d read_crash_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK redacted=%u\n%s", stats.total, san);
		free(san);
		return true;
	}

	return false;
}
