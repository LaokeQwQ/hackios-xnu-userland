// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * libredwood26_fp.dylib -- Process-gated compatibility shim for NX789J iOS 26 (23G90):
 *   1. FileProvider HFSX /private/var eligibility & Home-role shim:
 *      - "fileproviderd", "LocalStorageFileProvider":
 *        Swizzles -[FPDVolume initWithStatFS:knownRole:volumeManager:] and
 *        +[FPDVolume volumeRoleForStatFS:] when FPDVolume is loaded, spoofing a stack copy
 *        of statfs ("hfs", "/private/var" or "/var") -> "apfs" / Home volume role (1u).
 *   2. RunningBoard real kernel-persona fallback shim:
 *      - "runningboardd":
 *        Swizzles -[RBPersonaManager personaForIdentity:context:personaUID:personaUniqueString:]:
 *        calls original IMP first; if NO (because _personasSupported == 0), queries real XNU
 *        kernel personas via libSystem kpersona_find(). Only exact kernel-backed personas
 *        (rc==1 && cnt==1 && uid!=-1) succeed; legacy spoofed UUIDs (11111111-...) stay NO.
 *   3. Remote ShareSheet / QuickLook / Preview UI service runtime guard:
 *      - "SharingUIService", "SharingViewService", "QuickLookUIExtension", "Preview":
 *        Applies CoreAnimation caenv=NAME=VALUE boot-args before CA initializes, boosts sub-4 MiB
 *        pthread_create() stacks to 24 MiB via __DATA,__interpose (matching libredwood26.dylib
 *        for Adreno/Turnip/Metal shader & SwiftUI depth), and records fatal signals to
 *        /private/var/tmp/crash.log via async-signal-safe formatting.
 *        NEVER touches UserManagement persona attributes or spoofs any persona.
 *   4. VoiceMemos spatial-capture bypass:
 *      - "VoiceMemos":
 *        V53 Gestalt reports SpatialAudioCapture and rc_channelConfiguration defaults to 2, so
 *        VMAudioService routes recording through CaptureSessionRecorder (AVCaptureSession FOA ->
 *        cameracaptured), which this port cannot serve and the record button bounces back.
 *        Swizzles -[VMAudioService _userPreferenceIsSpatialCapture] -> NO and maps
 *        -[NSUserDefaults rc_channelConfiguration] 2 (Spatial) -> 0 (Mono), so recording takes
 *        the native VMRecordingEngine (AVAudioEngine) path. HAKIOS_VM_SPATIAL=1 skips the hooks.
 *        Same 24 MiB pthread stack floor as Role 3, so whichever __interpose wins when both
 *        libredwood26.dylib and this library are inserted, VoiceMemos never loses its big stacks.
 *   5. MobileInstallation HFSX /private/var compatibility shim:
 *      - "com.apple.MobileInstallationHelperService", "installd", "installcoordinationd":
 *        23G90 MobileInstallation requires /private/var to report "apfs" and uses APFS-only
 *        clonefile() / COPYFILE_CLONE_FORCE which fail with Code=166/233 or ENOTSUP on HFSX.
 *        Swizzles (via objc_getClass + late-load _dyld_register_func_for_add_image):
 *          - -[MIFileManager copyVolumeInfo:forURL:error:]: spoofs "hfs" -> "apfs" ONLY on
 *            /private/var or /var (0x420-byte struct: +0x00 uuid, +0x10 fs_type, +0x20 mount_point).
 *          - -[MIFileManager _copyItemAtURL:toURL:failIfSrcMissing:alwaysClone:ignoreErrors:error:]:
 *            forces alwaysClone=NO (COPYFILE_CLONE auto-falls back to copy on HFS+).
 *          - -[MIFileManager _stageURLByCopying:...] & -[MIFileManager stageURL:...]:
 *            maps stagingMode 2 (raw clonefile) -> 1 (copyfile 0x000c0008, HFS+ safe).
 *          - -[MIFileManager setDataProtectionClassOfItemAtURL:toClass:ifPredicate:error:]:
 *            ignores NSPOSIXErrorDomain Code=45 (ENOTSUP) ONLY on /private/var or /var (CONFIG_PROTECT=0).
 *          - -[MIExecutableBundle validateSinfWithError:] (installd only):
 *            ignores MIInstallerErrorDomain Code=120/174 (FairPlay -42056/-42057) when no FP silicon.
 *          - -[MIInstallOptions performAPFSClone] -> NO.
 *
 * Zero private framework hard links (otool -L links only libobjc + libSystem; RunningBoard is
 * resolved dynamically via dlopen(RTLD_LAZY) only when RBPersonaManager is not yet loaded).
 * Zero hardcoded slide offsets, pure C, dual-compiled for arm64e iOS 26 and host ASan+UBSan
 * unit tests (-DRW_FP26_HOST_TEST).
 */
#include <stdbool.h>
#include <stddef.h>

#include "inject_fp26_policy.h"

#ifndef RW_FP26_HOST_TEST

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <netinet/in.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int g_fp_in_add_image_register;
static int g_fp_big_stack_mode = -1;
static int g_fp_mi_installd_cached = -1;

static void
rw_fp_image_inspect(const struct mach_header *mh, uint32_t *filetype_out, const char **base_out)
{
	*filetype_out = 0u;
	*base_out = NULL;
	if (mh == NULL || mh->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
	*filetype_out = mh64->filetype;
	if (mh64->ncmds == 0u || mh64->ncmds > 4096u || mh64->sizeofcmds > (4u * 1024u * 1024u)) {
		return;
	}
	const uint8_t *cmd_base = (const uint8_t *)(mh64 + 1);
	const uint8_t *cmd_end = cmd_base + mh64->sizeofcmds;
	const uint8_t *cur = cmd_base;
	for (uint32_t i = 0u; i < mh64->ncmds; i++) {
		if ((size_t)(cmd_end - cur) < sizeof(struct load_command)) {
			return;
		}
		const struct load_command *lc = (const struct load_command *)cur;
		if (lc->cmdsize < sizeof(struct load_command) ||
		    (size_t)(cmd_end - cur) < (size_t)lc->cmdsize) {
			return;
		}
		if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
			const struct dylib_command *dc = (const struct dylib_command *)cur;
			uint32_t off = dc->dylib.name.offset;
			if (off >= sizeof(struct dylib_command) && off < lc->cmdsize) {
				const char *name = (const char *)(cur + off);
				size_t max_len = (size_t)(lc->cmdsize - off);
				if (memchr(name, '\0', max_len) != NULL) {
					const char *slash = strrchr(name, '/');
					*base_out = (slash != NULL && slash[1] != '\0') ? (slash + 1) : name;
				}
			}
			return;
		}
		cur += lc->cmdsize;
	}
}

_Static_assert(sizeof(struct statfs) == 2168u, "iOS arm64e struct statfs ABI must be 2168 bytes");
_Static_assert(sizeof(uid_t) == sizeof(uint32_t), "iOS arm64e uid_t must be 32-bit");

extern int kpersona_find(const char *name, uid_t uid, uid_t *id, size_t *idlen);
extern id objc_retainAutorelease(id obj);

/* ---- Role 1: fileproviderd / LocalStorageFileProvider (FPDVolume HFSX /private/var shim) ---- */

typedef id (*rw_fp_init_statfs_fn)(id self, SEL _cmd, const struct statfs *st,
    unsigned int known_role, id volume_manager);
typedef unsigned int (*rw_fp_vol_role_fn)(Class self, SEL _cmd, const struct statfs *st);

static rw_fp_init_statfs_fn g_orig_init_with_statfs;
static rw_fp_vol_role_fn g_orig_volume_role_for_statfs;

static id
rw_fp_hook_init_with_statfs(id self, SEL _cmd, const struct statfs *st,
    unsigned int known_role, id volume_manager)
{
	rw_fp_init_statfs_fn orig = __atomic_load_n(&g_orig_init_with_statfs, __ATOMIC_ACQUIRE);

	if (orig == NULL) {
		return nil;
	}
	if (st != NULL && rw_fp_is_hfs_private_var(st->f_fstypename, st->f_mntonname)) {
		struct statfs fake = *st;
		rw_fp_spoof_statfs_apfs(fake.f_fstypename, sizeof(fake.f_fstypename));
		return orig(self, _cmd, &fake, known_role, volume_manager);
	}
	return orig(self, _cmd, st, known_role, volume_manager);
}

static unsigned int
rw_fp_hook_volume_role_for_statfs(Class self, SEL _cmd, const struct statfs *st)
{
	rw_fp_vol_role_fn orig = __atomic_load_n(&g_orig_volume_role_for_statfs, __ATOMIC_ACQUIRE);

	if (st != NULL && rw_fp_is_hfs_private_var(st->f_fstypename, st->f_mntonname)) {
		return 1u;
	}
	if (orig == NULL) {
		return 0u;
	}
	return orig(self, _cmd, st);
}

static void
rw_fp_install_fileproviderd_hooks(void)
{
	Class cls;
	Method m_init;
	Method m_role;

	cls = objc_getClass("FPDVolume");
	if (cls == Nil) {
		return;
	}
	m_init = class_getInstanceMethod(cls, sel_registerName("initWithStatFS:knownRole:volumeManager:"));
	if (m_init != NULL) {
		IMP prev = method_getImplementation(m_init);
		if (prev != NULL && prev != (IMP)rw_fp_hook_init_with_statfs) {
			__atomic_store_n(&g_orig_init_with_statfs, (rw_fp_init_statfs_fn)prev, __ATOMIC_RELEASE);
			(void)method_setImplementation(m_init, (IMP)rw_fp_hook_init_with_statfs);
		}
	}
	m_role = class_getClassMethod(cls, sel_registerName("volumeRoleForStatFS:"));
	if (m_role != NULL) {
		IMP prev = method_getImplementation(m_role);
		if (prev != NULL && prev != (IMP)rw_fp_hook_volume_role_for_statfs) {
			__atomic_store_n(&g_orig_volume_role_for_statfs, (rw_fp_vol_role_fn)prev, __ATOMIC_RELEASE);
			(void)method_setImplementation(m_role, (IMP)rw_fp_hook_volume_role_for_statfs);
		}
	}
}

/* ---- Role 2: runningboardd (RBPersonaManager real kernel-persona fallback) ---- */

typedef BOOL (*rw_fp_rb_persona_fn)(id self, SEL _cmd, id identity, id context,
    uint32_t *out_uid, id *out_uniq);

static rw_fp_rb_persona_fn g_orig_rb_persona;

static int
rw_fp_prod_kpersona_find(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	uid_t tmp_id = (uid_t)-1;
	int rc = kpersona_find(name, (uid_t)uid, &tmp_id, idlen);

	if (id_out != NULL) {
		*id_out = (uint32_t)tmp_id;
	}
	return rc;
}

static bool
rw_fp_responds(id obj, SEL sel)
{
	if (obj == nil || sel == NULL) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static BOOL
rw_fp_hook_rb_persona(id self, SEL _cmd, id identity, id context,
    uint32_t *out_uid, id *out_uniq)
{
	rw_fp_rb_persona_fn orig = __atomic_load_n(&g_orig_rb_persona, __ATOMIC_ACQUIRE);
	SEL sel_persona_str;
	SEL sel_managed_persona;
	SEL sel_utf8;
	id cands[2];

	if (orig != NULL && orig(self, _cmd, identity, context, out_uid, out_uniq) != NO) {
		return YES;
	}

	sel_persona_str = sel_registerName("personaString");
	sel_managed_persona = sel_registerName("managedPersona");
	sel_utf8 = sel_registerName("UTF8String");
	cands[0] = nil;
	cands[1] = nil;

	if (identity != nil && rw_fp_responds(identity, sel_persona_str)) {
		cands[0] = ((id (*)(id, SEL))objc_msgSend)(identity, sel_persona_str);
	}
	if (context != nil && rw_fp_responds(context, sel_managed_persona)) {
		cands[1] = ((id (*)(id, SEL))objc_msgSend)(context, sel_managed_persona);
	}

	for (size_t i = 0u; i < 2u; i++) {
		id cand = cands[i];
		const char *utf8;
		uint32_t found_uid = (uint32_t)-1;

		if (cand == nil || !rw_fp_responds(cand, sel_utf8)) {
			continue;
		}
		utf8 = ((const char *(*)(id, SEL))objc_msgSend)(cand, sel_utf8);
		if (rw_fp_lookup_kernel_persona(utf8, &found_uid, rw_fp_prod_kpersona_find)) {
			if (out_uid != NULL) {
				*out_uid = found_uid;
			}
			if (out_uniq != NULL) {
				*out_uniq = objc_retainAutorelease(cand);
			}
			return YES;
		}
	}

	return NO;
}

static void
rw_fp_install_runningboardd_hooks(void)
{
	Class cls;
	Method m_persona;

	cls = objc_getClass("RBPersonaManager");
	if (cls == Nil) {
		(void)dlopen("/System/Library/PrivateFrameworks/RunningBoard.framework/RunningBoard", RTLD_LAZY | RTLD_LOCAL);
		cls = objc_getClass("RBPersonaManager");
	}
	if (cls == Nil) {
		return;
	}
	m_persona = class_getInstanceMethod(cls,
	    sel_registerName("personaForIdentity:context:personaUID:personaUniqueString:"));
	if (m_persona != NULL) {
		IMP prev = method_getImplementation(m_persona);
		if (prev != NULL && prev != (IMP)rw_fp_hook_rb_persona) {
			__atomic_store_n(&g_orig_rb_persona, (rw_fp_rb_persona_fn)prev, __ATOMIC_RELEASE);
			(void)method_setImplementation(m_persona, (IMP)rw_fp_hook_rb_persona);
		}
	}
}

/* ---- Role 3: SharingUIService / SharingViewService / QuickLookUIExtension / Preview ---- */

static char g_rw_fp_crash_proc[64];
static int g_rw_fp_crash_busy;

static int
rw_fp_prod_setenv(const char *name, const char *value, int overwrite, void *ctx)
{
	(void)ctx;
	return setenv(name, value, overwrite);
}

static void
rw_fp_apply_caenv_from_bootargs(void)
{
	char args[2048];
	size_t size = sizeof(args) - 1u;

	memset(args, 0, sizeof(args));
	if (sysctlbyname("kern.bootargs", args, &size, NULL, 0) != 0) {
		return;
	}
	if (size >= sizeof(args)) {
		size = sizeof(args) - 1u;
	}
	args[size] = '\0';
	(void)rw_fp_parse_caenv(args, rw_fp_prod_setenv, NULL);
}

static void
rw_fp_fatal_sig(int sig, siginfo_t *info, void *uctx)
{
	char line[256];
	size_t n;
	int fd;
	uintptr_t addr = 0u;

	(void)uctx;
	if (__atomic_exchange_n(&g_rw_fp_crash_busy, 1, __ATOMIC_ACQ_REL) == 0) {
		if (info != NULL) {
			addr = (uintptr_t)info->si_addr;
		}
		n = rw_fp_format_crash_line(line, sizeof(line), g_rw_fp_crash_proc,
		    (int)getpid(), sig, addr);
		if (n > 0u) {
			fd = open("/private/var/tmp/crash.log",
			    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
			if (fd >= 0) {
				struct stat st;
				if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
					ssize_t ignored = write(fd, line, n);
					(void)ignored;
				}
				(void)close(fd);
			}
		}
	}
	(void)signal(sig, SIG_DFL);
	(void)raise(sig);
}

static void
rw_fp_install_ui_crash_logger(const char *prog)
{
	static const int fatal_sigs[] = { SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGTRAP };
	struct sigaction sa;
	size_t n;

	if (prog != NULL && prog[0] != '\0') {
		n = strlen(prog);
		if (n >= sizeof(g_rw_fp_crash_proc)) {
			n = sizeof(g_rw_fp_crash_proc) - 1u;
		}
		memcpy(g_rw_fp_crash_proc, prog, n);
		g_rw_fp_crash_proc[n] = '\0';
	} else {
		memcpy(g_rw_fp_crash_proc, "unknown", 8u);
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = rw_fp_fatal_sig;
	sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
	sigemptyset(&sa.sa_mask);
	for (size_t i = 0u; i < sizeof(fatal_sigs) / sizeof(fatal_sigs[0]); i++) {
		(void)sigaction(fatal_sigs[i], &sa, NULL);
	}
}

static int
rw_fp_big_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
    void *(*start)(void *), void *arg)
{
	int mode = __atomic_load_n(&g_fp_big_stack_mode, __ATOMIC_ACQUIRE);
	const char *prog = NULL;
	size_t stack = 0u;

	if (mode < 0) {
		prog = getprogname();
		mode = (rw_fp_is_ui_service_prog(prog) || rw_fp_is_voicememos_prog(prog)) ? 1 : 0;
		__atomic_store_n(&g_fp_big_stack_mode, mode, __ATOMIC_RELEASE);
	}
	if (mode == 0) {
		return pthread_create(thread, attr, start, arg);
	}
	if (prog == NULL) {
		prog = getprogname();
	}
	if (attr != NULL) {
		(void)pthread_attr_getstacksize(attr, &stack);
	}
	if (rw_fp_should_boost_stack(prog, stack)) {
		pthread_attr_t own;

		if (pthread_attr_init(&own) == 0) {
			if (attr != NULL) {
				own = *attr;
			}
			if (pthread_attr_setstacksize(&own, RW_FP_BIG_STACK) == 0) {
				int rc = pthread_create(thread, &own, start, arg);
				(void)pthread_attr_destroy(&own);
				return rc;
			}
			(void)pthread_attr_destroy(&own);
		}
	}
	return pthread_create(thread, attr, start, arg);
}

__attribute__((used)) static struct {
	const void *replacement;
	const void *original;
} rw_fp_interposers[] __attribute__((section("__DATA,__interpose"))) = {
	{ (const void *)(uintptr_t)&rw_fp_big_pthread_create, (const void *)(uintptr_t)&pthread_create },
};

/* ---- Role 4: VoiceMemos (spatial-capture bypass -> native VMRecordingEngine) ---- */

typedef BOOL (*rw_fp_vm_bool_fn)(id self, SEL _cmd);
typedef long (*rw_fp_vm_long_fn)(id self, SEL _cmd);

static rw_fp_vm_long_fn g_orig_vm_channel_cfg;
static int g_vm_svc_hooked;
static int g_vm_cfg_hooked;

static BOOL
rw_fp_hook_vm_spatial_pref(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
	return NO;
}

static long
rw_fp_hook_vm_channel_cfg(id self, SEL _cmd)
{
	rw_fp_vm_long_fn orig = __atomic_load_n(&g_orig_vm_channel_cfg, __ATOMIC_ACQUIRE);

	if (orig == NULL) {
		return 0L;
	}
	return rw_fp_vm_map_channel_config(orig(self, _cmd));
}

static void
rw_fp_vm_note(const char *what)
{
	char line[96];
	size_t pos = 0u;

	line[0] = '\0';
	rw_fp_append_cstr(line, sizeof(line), &pos, "[redwood26_fp] VoiceMemos ");
	rw_fp_append_cstr(line, sizeof(line), &pos, what);
	rw_fp_append_cstr(line, sizeof(line), &pos, " svc=");
	rw_fp_append_dec(line, sizeof(line), &pos, __atomic_load_n(&g_vm_svc_hooked, __ATOMIC_ACQUIRE));
	rw_fp_append_cstr(line, sizeof(line), &pos, " cfg=");
	rw_fp_append_dec(line, sizeof(line), &pos, __atomic_load_n(&g_vm_cfg_hooked, __ATOMIC_ACQUIRE));
	rw_fp_append_bytes(line, sizeof(line), &pos, "\n", 1u);
	{
		ssize_t ignored = write(STDERR_FILENO, line, pos);
		(void)ignored;
	}
}

/* Idempotent: each hook is installed at most once (CAS on its flag). Returns true when both are in. */
static bool
rw_fp_vm_try_install(void)
{
	if (__atomic_load_n(&g_vm_svc_hooked, __ATOMIC_ACQUIRE) == 0) {
		Class svc = objc_getClass("VMAudioService");
		Method m;

		if (svc == Nil) {
			svc = objc_getClass("_TtC10VoiceMemos14VMAudioService");
		}
		m = (svc != Nil) ? class_getInstanceMethod(svc, sel_registerName("_userPreferenceIsSpatialCapture")) : NULL;
		if (m != NULL) {
			int expect = 0;

			if (__atomic_compare_exchange_n(&g_vm_svc_hooked, &expect, 1, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				(void)method_setImplementation(m, (IMP)rw_fp_hook_vm_spatial_pref);
			}
		}
	}
	if (__atomic_load_n(&g_vm_cfg_hooked, __ATOMIC_ACQUIRE) == 0) {
		Class ud = objc_getClass("NSUserDefaults");
		Method m = (ud != Nil) ? class_getInstanceMethod(ud, sel_registerName("rc_channelConfiguration")) : NULL;

		if (m != NULL) {
			int expect = 0;

			if (__atomic_compare_exchange_n(&g_vm_cfg_hooked, &expect, 1, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				IMP prev = method_getImplementation(m);

				__atomic_store_n(&g_orig_vm_channel_cfg, (rw_fp_vm_long_fn)prev, __ATOMIC_RELEASE);
				(void)method_setImplementation(m, (IMP)rw_fp_hook_vm_channel_cfg);
			}
		}
	}
	return __atomic_load_n(&g_vm_svc_hooked, __ATOMIC_ACQUIRE) != 0 &&
	       __atomic_load_n(&g_vm_cfg_hooked, __ATOMIC_ACQUIRE) != 0;
}

/* Late-loaded image (VoiceMemos.framework not yet mapped at constructor time): retry, then stop. */
static void
rw_fp_vm_add_image(const struct mach_header *mh, intptr_t slide)
{
	(void)slide;
	bool in_reg = __atomic_load_n(&g_fp_in_add_image_register, __ATOMIC_ACQUIRE) != 0;
	bool done = __atomic_load_n(&g_vm_svc_hooked, __ATOMIC_ACQUIRE) != 0 &&
	    __atomic_load_n(&g_vm_cfg_hooked, __ATOMIC_ACQUIRE) != 0;
	if (in_reg || done) {
		return;
	}
	uint32_t ftype = 0u;
	const char *base = NULL;
	rw_fp_image_inspect(mh, &ftype, &base);
	if (!rw_fp_vm_image_wants_probe(false, false, ftype, base != NULL, base)) {
		return;
	}
	if (rw_fp_vm_try_install()) {
		rw_fp_vm_note("spatial-bypass late");
	}
}

static void
rw_fp_install_voicememos_hooks(void)
{
	if (!rw_fp_vm_bypass_enabled(getenv("HAKIOS_VM_SPATIAL"))) {
		rw_fp_vm_note("spatial-bypass skipped (HAKIOS_VM_SPATIAL=1)");
		return;
	}
	if (rw_fp_vm_try_install()) {
		rw_fp_vm_note("spatial-bypass");
		return;
	}
	__atomic_store_n(&g_fp_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_fp_vm_add_image);
	__atomic_store_n(&g_fp_in_add_image_register, 0, __ATOMIC_RELEASE);
	if (rw_fp_vm_try_install()) {
		rw_fp_vm_note("spatial-bypass late");
	} else if (rw_fp_verbose_enabled(getenv("RW_FP_VERBOSE"))) {
		rw_fp_vm_note("spatial-bypass pending");
	}
}


#include "inject_fp26_installd.inc"

__attribute__((constructor))
static void
rw_fp26_init(void)
{
	const char *prog = getprogname();

	if (rw_fp_is_target_prog(prog)) {
		rw_fp_install_fileproviderd_hooks();
	} else if (rw_fp_is_rb_prog(prog)) {
		rw_fp_install_runningboardd_hooks();
	} else if (rw_fp_is_ui_service_prog(prog)) {
		rw_fp_apply_caenv_from_bootargs();
		rw_fp_install_ui_crash_logger(prog);
	} else if (rw_fp_is_voicememos_prog(prog)) {
		rw_fp_install_voicememos_hooks();
	} else if (rw_fp_is_mi_prog(prog)) {
		rw_fp_install_mi_hooks();
	}
}

#endif /* !RW_FP26_HOST_TEST */
