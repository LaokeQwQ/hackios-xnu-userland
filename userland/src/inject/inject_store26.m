// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * inject_store26.m -- NX789J iOS 26.6.2 (23G90) Media Services / Weather / Store compatibility dylib.
 *
 * Strictly scoped by process name & loaded ObjC classes:
 *   1. AMS signing bridge -> local loopback sapd (http://127.0.0.1:8099/sign) for Weather & Store;
 *      also fast-returns NSPPrivateAccessTokenFetcher error when PAT proxy is unavailable (removes 30s stall).
 *   2. Store catalog & accountsd compatibility (AppStore / appstored / amsaccountsd / jetpackassetd /
 *      accountsd / itunesstored):
 *      - accountsd: one-shot ACDDatabaseInitializer _addiTunesStoreAccountType on daemon queue.
 *      - Storefront default fallback (143465-19,29 CN zh-Hans or /private/var/hakios_sapd/storefront.txt).
 *      - Deadlock guards for local account / storefront update / cookie sync / device type query.
 *      - CFNetwork AppSSO opt-out + HTTP/3 opt-out for amp-api/mzstatic TCP reliability.
 *      - Storefront apiToken capture + condvar-backed fetchMediaToken (AppStore only, zero timer spam).
 *      - Placeholder.mill iconArtwork -> sibling real artwork URL mapper on AMSURLResult data.
 *      - ISAMSBagShim absinthe-requests fallback rules for 2FA compatibility.
 *   3. akd compatibility: optional MSHookFunction protection-class mapping (akpu/SecAccessControl -> cku)
 *      strictly limited to akd so local keychain writes succeed without hardware passcode wrapping.
 *   4. passd compatibility (strictly scoped to passd only):
 *      - Prevents FinanceKit/CoreDataProvider.swift:34 SIGTRAP(5) crash when com.apple.financed
 *        is disabled under v56 CloudKit storm remediation (FKPaymentTransactionProcessor,
 *        PDMerchantTokenMetadataCache, PDFinanceSyncManager).
 *      - Disables PDCloudStoreContainer initialization via Apple's built-in
 *        _queue_canInitializeContainer gate (zero CKError 4097 storm against sunk cloudd).
 */

#import "inject_store26_common.h"

#include "inject_store26_sapd.inc"
#include "inject_store26_metal.inc"
#include "inject_store26_catalog.inc"
#include "inject_store26_keychain.inc"
#include "inject_store26_anisette_akd.inc"
#include "inject_store26_anisette_ams.inc"
#include "inject_store26_keybag_gsa.inc"
#include "inject_store26_self2fa_signout.inc"
#include "inject_store26_icloud_sync.inc"
#include "inject_store26_store_capture.inc"
#include "inject_store26_store_plist.inc"
#include "inject_store26_store_buy.inc"
#include "inject_store26_store_sinf.inc"
#include "inject_store26_daemons.inc"
#include "inject_store26_cloudd.inc"
#include "inject_store26_apsd.inc"

/* ============================================================================
 * dyld image callback & constructor
 * ============================================================================ */

static pthread_mutex_t g_store_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t g_late_image_epoch = 0;
static volatile int g_late_retry_armed = 0;
static _Thread_local int t_in_bundle_rehook = 0;

static void
rw_install_all_objc_hooks(void)
{
	pthread_mutex_lock(&g_store_hook_lock);
	if (g_is_passd) {
		install_passd_hooks();
		install_fp_guard_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_fp_guard_only) {
		install_fp_guard_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	if (g_is_preferences) {
		install_anisette_hooks();
		pthread_mutex_unlock(&g_store_hook_lock);
		return;
	}
	try_hook_pat();
	install_mescal_hooks();
	install_store_hooks();
	install_anisette_hooks();
	install_appstored_download_hooks();
	pthread_mutex_unlock(&g_store_hook_lock);
}

static BOOL (*orig_bundle_load)(id, SEL);
static BOOL
hook_bundle_load(id self, SEL _cmd)
{
	BOOL (*orig_fn)(id, SEL) = __atomic_load_n(&orig_bundle_load, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	BOOL ok = orig_fn(self, _cmd);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(ok, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return ok;
}

static BOOL (*orig_bundle_load_err)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_bundle_load_err(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	BOOL (*orig_fn)(id, SEL, NSError *__autoreleasing *) =
	    __atomic_load_n(&orig_bundle_load_err, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return NO;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	BOOL ok = orig_fn(self, _cmd, error);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(ok, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return ok;
}

static Class (*orig_bundle_principal_class)(id, SEL);
static Class
hook_bundle_principal_class(id self, SEL _cmd)
{
	Class (*orig_fn)(id, SEL) = __atomic_load_n(&orig_bundle_principal_class, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return Nil;
	}
	uint32_t before = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	Class cls = orig_fn(self, _cmd);
	uint32_t after = __atomic_load_n(&g_late_image_epoch, __ATOMIC_ACQUIRE);
	if (rw_bundle_load_needs_rehook(cls != Nil, before, after) && t_in_bundle_rehook == 0) {
		t_in_bundle_rehook++;
		rw_install_all_objc_hooks();
		t_in_bundle_rehook--;
	}
	return cls;
}

static void
install_bundle_rehook(void)
{
	static bool done_bundle = false;
	if (done_bundle || objc_getClass("NSBundle") == Nil) {
		return;
	}
	int cnt = 0;
	cnt += rw_hook_method("NSBundle", "load", false,
	    (IMP)hook_bundle_load, (IMP *)&orig_bundle_load) ? 1 : 0;
	cnt += rw_hook_method("NSBundle", "loadAndReturnError:", false,
	    (IMP)hook_bundle_load_err, (IMP *)&orig_bundle_load_err) ? 1 : 0;
	cnt += rw_hook_method("NSBundle", "principalClass", false,
	    (IMP)hook_bundle_principal_class, (IMP *)&orig_bundle_principal_class) ? 1 : 0;
	if (cnt > 0) {
		done_bundle = true;
	}
}

_Static_assert(RW_STORE_MH_MAGIC_64 == MH_MAGIC_64 &&
    RW_STORE_MIN_DYLIB_NAME_OFF == sizeof(struct dylib_command),
    "Mach-O 64/dylib_command constants mismatch");

static bool
rw_store_hooks_complete_for_proc(void)
{
	return !rw_store_should_register_late_hooks_w22(
	    g_is_passd, g_is_preferences, g_is_akd, g_is_fp_guard_only,
	    __atomic_load_n(&g_passd_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_pref_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_akd_all_done, __ATOMIC_ACQUIRE) != 0,
	    __atomic_load_n(&g_fp_guard_only_all_done, __ATOMIC_ACQUIRE) != 0);
}

static volatile int g_in_add_image_register = 0;

static void
rw_image_added(const struct mach_header *hdr, intptr_t slide)
{
	(void)slide;
	if (__atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *hdr64 = (const struct mach_header_64 *)hdr;
	if (!rw_store_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	const uint8_t *cmds_base = (const uint8_t *)(hdr64 + 1);
	uint32_t cmds_size = hdr64->sizeofcmds;
	uint32_t off = 0u;
	const char *name = NULL;
	for (uint32_t i = 0; i < hdr64->ncmds && off <= cmds_size; i++) {
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		const struct load_command *cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_store_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	const char *base = NULL;
	if (name != NULL) {
		base = strrchr(name, '/');
		base = base != NULL ? base + 1 : name;
	}
	bool complete = rw_store_hooks_complete_for_proc();
	uint32_t act = rw_store_add_image_decide_v20(
	    false, g_is_passd, g_is_preferences, g_wants_vfx,
	    __atomic_load_n(&g_metal_vfx_hooked, __ATOMIC_ACQUIRE) != 0,
	    complete, hdr64->filetype, base != NULL, base);
	if (!complete && (act & RW_STORE_IMG_ACT_REHOOK) == 0u && base != NULL &&
	    rw_store_image_wants_rehook_w22(g_is_passd, g_is_preferences, g_is_fp_guard_only, base)) {
		act |= RW_STORE_IMG_ACT_REHOOK;
	}
	if ((act & RW_STORE_IMG_ACT_PROBE_VFX) != 0u) {
		/* RedwoodMetal.bundle is MH_BUNDLE (no LC_ID_DYLIB); only UI/VFX processes probe it */
		try_hook_metal_vfx();
	}
	if ((act & RW_STORE_IMG_ACT_REHOOK) != 0u) {
		__atomic_fetch_add(&g_late_image_epoch, 1u, __ATOMIC_ACQ_REL);
		rw_install_all_objc_hooks();
		/* Coalesced delayed fallback for raw dlopen() callers that bypass NSBundle:
		 * dyld4 invokes add_image before libobjc map_images registers newly mapped classes.
		 * Skip scheduling any GCD timer if this daemon's hooks are already 100% complete. */
		if (!rw_store_hooks_complete_for_proc() &&
		    __atomic_exchange_n(&g_late_retry_armed, 1, __ATOMIC_ACQ_REL) == 0) {
			dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_MSEC), q, ^{
				if (!rw_store_hooks_complete_for_proc()) {
					rw_install_all_objc_hooks();
				}
			});
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150LL * NSEC_PER_MSEC), q, ^{
				__atomic_store_n(&g_late_retry_armed, 0, __ATOMIC_RELEASE);
				if (!rw_store_hooks_complete_for_proc()) {
					rw_install_all_objc_hooks();
				}
			});
		}
	}
}

static void
rw_register_add_image_cb(void)
{
	/*
	 * _dyld_register_func_for_add_image replays every already-loaded image synchronously
	 * before returning. Suppress that 400-600x replay storm since redwood_store26_init()
	 * just completed the full initial hook pass (eliminating redundant mutex/ObjC lookups
	 * and spurious +30ms/+150ms boot GCD worker wakeups across all 16 daemons).
	 */
	__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_image_added);
	__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
	if (!rw_store_hooks_complete_for_proc()) {
		rw_install_all_objc_hooks();
	}
}

static void
rw_load_storefront(void)
{
	char buf[64] = "";
	int fd = rw_open_retry("/private/var/hakios/storefront.txt", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
			ssize_t n;
			do {
				n = read(fd, buf, sizeof(buf) - 1u);
			} while (n < 0 && errno == EINTR);
			if (n > 0) {
				buf[n] = '\0';
				buf[strcspn(buf, "\r\n \t")] = '\0';
			}
		}
		close(fd);
	}
	NSString *parsed = buf[0] != '\0' ? [NSString stringWithUTF8String:buf] : nil;
	g_storefront = (parsed != nil && parsed.length > 0) ? parsed : @DEFAULT_STOREFRONT;
}

static volatile int g_icloud_align_in_add_image = 0;
static volatile int g_icloud_align_add_image_registered = 0;

static void
rw_icloud_align_on_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (__atomic_load_n(&g_icloud_align_in_add_image, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (objc_getClass("AKAppleIDSession") == Nil && objc_getClass("AARequest") == Nil) {
		return;
	}
	if (__atomic_exchange_n(&g_icloud_align_in_add_image, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	install_anisette_hooks();
	__atomic_store_n(&g_icloud_align_in_add_image, 0, __ATOMIC_RELEASE);
}

static void
rw_icloud_align_register_add_image_if_needed(void)
{
	if (objc_getClass("AKAppleIDSession") != Nil && objc_getClass("AARequest") != Nil) {
		return;
	}
	if (__atomic_exchange_n(&g_icloud_align_add_image_registered, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	__atomic_store_n(&g_icloud_align_in_add_image, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_icloud_align_on_add_image);
	__atomic_store_n(&g_icloud_align_in_add_image, 0, __ATOMIC_RELEASE);
}

__attribute__((constructor))
static void
redwood_store26_init(void)
{
	char hooks_buf[256];
	const char *pn = getprogname();
	if (pn != NULL && *pn != '\0') {
		strlcpy(g_proc, pn, sizeof(g_proc));
	}
	g_store_verbose = rw_store_verbose_enabled(getenv("RW_STORE_VERBOSE"));
	g_fp_force_probe = rw_store_force_fp_probe_enabled(getenv("RW_FAIRPLAYD_FORCE_PROBE"));
	rw_store_boot_summary_init(&g_boot_summary);
	g_storefront = @DEFAULT_STOREFRONT;

	g_is_appstore = (strcmp(g_proc, "AppStore") == 0);
	g_is_appstored = (strcmp(g_proc, "appstored") == 0);
	if (g_is_appstored) {
		rw_store_log_reset_on_boot();
	}
	g_is_accountsd = (strcmp(g_proc, "accountsd") == 0);
	g_is_appleaccountd = (strcmp(g_proc, "appleaccountd") == 0);
	g_is_preferences = rw_proc_is_preferences_only(g_proc);
	g_is_passd = rw_proc_is_passd_only(g_proc);
	g_is_itunescloudd = rw_proc_is_itunescloudd_only(g_proc);
	g_is_fp_guard_only = rw_proc_is_fp_guard_only(g_proc);
	g_is_akd = (strcmp(g_proc, "akd") == 0);
	g_is_mad = (strcmp(g_proc, "mobileactivationd") == 0);
	g_is_installd = (strcmp(g_proc, "installd") == 0 || strcmp(g_proc, "installcoordinationd") == 0);
	g_is_cdpd = (strcmp(g_proc, "cdpd") == 0);
	g_is_cloudd = rw_proc_is_cloudd_only(g_proc);
	g_is_sbd = (strcmp(g_proc, "com.apple.sbd") == 0);
	g_is_icloud_kc_only = rw_proc_is_icloud_kc_only(g_proc);
	g_is_apsd = rw_proc_is_apsd_only(g_proc);
	g_wants_vfx = rw_store_proc_wants_vfx(g_proc);
	if (g_is_mad) {
		install_mad_hooks();
		return;
	}
	if (g_is_installd) {
		install_store_compat_mg_hooks();
		return;
	}
	if (g_is_cdpd) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		install_cdpd_hooks();
		install_anisette_hooks();
		rw_icloud_align_register_add_image_if_needed();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[cdpd]: loaded (cdpd_guard=1 kc=1 icloud_align=1 hooks=%s)\n", hooks_buf);
		}
		return;
	}
	if (g_is_icloud_kc_only) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		if (g_is_cloudd) {
			install_cloudd_compat_hooks();
			rw_cloudd_register_add_image_if_needed();
		}
		bool icloud_align = rw_proc_wants_icloud_identity_align(g_proc) && !g_is_cloudd;
		if (icloud_align) {
			install_anisette_hooks();
			rw_icloud_align_register_add_image_if_needed();
		}
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[%s]: loaded (icloud_kc_only=1 kc=1 cloudd_compat=%d icloud_align=%d hooks=%s)\n",
			    g_proc, g_is_cloudd ? 1 : 0, icloud_align ? 1 : 0, hooks_buf);
		}
		return;
	}
	if (g_is_apsd) {
		g_needs_kc_compat = true;
		install_akd_kc_hooks();
		install_apsd_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[apsd]: loaded (apsd_standalone=1 kc=1 hooks=%s)\n", hooks_buf);
		}
		return;
	}
	if (g_is_passd) {
		rw_install_all_objc_hooks();
		install_fp_ipc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[passd]: loaded (passd_finance_cloud_guard=1 hooks=%s)\n", hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_fp_guard_only) {
		rw_install_all_objc_hooks();
		install_fp_ipc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[%s]: loaded (fp_guard_only=1 hooks=%s)\n", g_proc, hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	if (g_is_preferences) {
		rw_install_all_objc_hooks();
		if (rw_store_should_log_boot_banner(false, false, g_store_verbose)) {
			rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
			rw_log("redwood_store[Preferences]: loaded (aa_anisette_only=1 hooks=%s)\n", hooks_buf);
		}
		if (!rw_store_hooks_complete_for_proc()) {
			install_bundle_rehook();
			rw_register_add_image_cb();
		}
		return;
	}
	g_is_store_proc = g_is_appstore || g_is_accountsd ||
	    strcmp(g_proc, "appstored") == 0 ||
	    strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "amsengagementd") == 0 ||
	    strcmp(g_proc, "storekitd") == 0 ||
	    strcmp(g_proc, "jetpackassetd") == 0 ||
	    strcmp(g_proc, "itunesstored") == 0;
	if (rw_store_proc_needs_storefront(g_is_store_proc)) {
		rw_load_storefront();
	}
	g_needs_kc_compat = g_is_akd || g_is_accountsd || g_is_appleaccountd ||
	    g_is_appstore ||
	    strcmp(g_proc, "itunesstored") == 0 ||
	    strcmp(g_proc, "appstored") == 0 ||
	    strcmp(g_proc, "amsaccountsd") == 0 ||
	    strcmp(g_proc, "amsengagementd") == 0 ||
	    strcmp(g_proc, "storekitd") == 0;

	rw_install_all_objc_hooks();
	if (g_wants_vfx) {
		try_hook_metal_vfx();
	}
	install_akd_kc_hooks();
	install_fp_ipc_hooks();
	install_store_compat_mg_hooks();
	if (rw_store_should_log_boot_banner(g_is_appstored, g_is_appstore, g_store_verbose)) {
		rw_format_boot_hooks(hooks_buf, sizeof(hooks_buf));
		rw_log("redwood_store[%s]: loaded (store=%d appstore=%d akd=%d kc=%d sf=%s hooks=%s)\n",
		    g_proc, g_is_store_proc ? 1 : 0, g_is_appstore ? 1 : 0, g_is_akd ? 1 : 0,
		    g_needs_kc_compat ? 1 : 0, g_storefront != nil ? g_storefront.UTF8String : DEFAULT_STOREFRONT,
		    hooks_buf);
	}
	if (!rw_store_hooks_complete_for_proc() || g_wants_vfx) {
		install_bundle_rehook();
		rw_register_add_image_cb();
	}
}
