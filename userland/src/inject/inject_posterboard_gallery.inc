// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * inject_posterboard_gallery.inc -- Included by inject_posterboard.c (and host tests).
 *
 * Stock-parity PosterBoard wallpaper gallery & broken-HEIC default recovery:
 *   1. Offline Gallery Fallback (PosterBoard-only, fail-closed):
 *      When com.apple.proactive.FaceSuggestions.xpc (duetexpertd) is absent, swaps
 *      PBFProactivePosterGalleryLayoutProvider -> Apple's offline
 *      PBFBasicPosterGalleryLayoutProvider in PBFGalleryController, short-circuits
 *      FaceSuggestions.xpc NSXPCConnection lookups, purges stale GalleryCache plists
 *      via dir-FD-anchored TOCTOU-safe openat/fstatat/unlinkat, and filters descriptors
 *      to verified lightweight extensions (capped at 4 items/ext) so "Add New Wallpaper"
 *      opens instantly instead of spinning/blank.
 *   2. Broken HEIC Default Recovery (PosterBoard-only):
 *      Preserves stock iPhone 17 MercuryPoster default wallpaper; if initial or single
 *      persisted LockScreen ever resolves to broken HEIC CollectionsPoster:7565 (or nil),
 *      substitutes native procedural MercuryPoster:fluidity.one (fallback
 *      GradientPosterExtension:hero).
 *
 * Opt-out: ANNIBALE_POSTER_GALLERY_FIX=0 (or RW_V29_POSTER_FIX=0).
 */
#ifndef ANNIBALE_POSTERBOARD_GALLERY_INC
#define ANNIBALE_POSTERBOARD_GALLERY_INC

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RW_POSTER_FACE_SUGGESTIONS_SVC "com.apple.proactive.FaceSuggestions.xpc"
#define RW_POSTER_BROKEN_HEIC_PROVIDER "com.apple.WallpaperKit.CollectionsPoster"
#define RW_POSTER_BROKEN_HEIC_DESC     "7565"
#define RW_POSTER_DEFAULT_PROVIDER_1   "com.apple.MercuryPoster"
#define RW_POSTER_DEFAULT_DESC_1       "fluidity.one"
#define RW_POSTER_DEFAULT_PROVIDER_2   "com.apple.GradientPoster.GradientPosterExtension"
#define RW_POSTER_DEFAULT_DESC_2       "hero"
#define RW_POSTER_ROLE_LOCKSCREEN      "PRPosterRoleLockScreen"
#define RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT 4u
#define RW_POSTER_GALLERY_PURGE_MARKER ".annibale_safe_gallery_v1"
#define RW_POSTER_MH_EXECUTE           2u
#define RW_POSTER_MH_BUNDLE            8u
#define RW_POSTER_SVC_PROBE_TTL_MS     15000LL

/* Verified 23G90 fast-rendering, zero-crash gallery poster extensions (including K90 MercuryPoster) */
static const char *const k_rw_safe_gallery_exts[] = {
	"com.apple.MercuryPoster",
	"com.apple.GradientPoster.GradientPosterExtension",
	"com.apple.PhotosUIPrivate.PhotosPosterProvider",
	"com.apple.EmojiPoster.EmojiPosterExtension",
	"com.apple.Posters.KaleidoscopePosterApp.KaleidoscopePoster",
	"com.apple.PridePoster.PridePosterExtension",
};

/* ---- Pure decision helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

static inline bool
rw_poster_is_posterboard_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "PosterBoard") == 0;
}

static inline bool
rw_poster_fix_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 ||
	    strcmp(env_val, "off") == 0 || strcmp(env_val, "OFF") == 0 ||
	    strcmp(env_val, "false") == 0 || strcmp(env_val, "FALSE") == 0) {
		return false;
	}
	return true;
}

static inline bool
rw_poster_should_use_basic_gallery(bool fix_enabled, bool is_posterboard, bool face_suggestions_up)
{
	return fix_enabled && is_posterboard && !face_suggestions_up;
}

static inline bool
rw_poster_is_lockscreen_role(const char *role)
{
	return role != NULL && strcmp(role, RW_POSTER_ROLE_LOCKSCREEN) == 0;
}

static inline bool
rw_poster_is_broken_heic_poster(const char *provider_id, const char *descriptor_id)
{
	if (provider_id == NULL || strcmp(provider_id, RW_POSTER_BROKEN_HEIC_PROVIDER) != 0) {
		return false;
	}
	if (descriptor_id == NULL || descriptor_id[0] == '\0') {
		return true;
	}
	return strcmp(descriptor_id, RW_POSTER_BROKEN_HEIC_DESC) == 0;
}

static inline bool
rw_poster_should_upgrade_persisted_7565(
    bool fix_enabled,
    bool is_posterboard,
    size_t lockscreen_count,
    const char *active_provider,
    const char *active_descriptor)
{
	if (!fix_enabled || !is_posterboard || lockscreen_count != 1u) {
		return false;
	}
	return rw_poster_is_broken_heic_poster(active_provider, active_descriptor);
}

static inline bool
rw_poster_is_safe_gallery_extension(const char *ext_bundle_id)
{
	if (ext_bundle_id == NULL || ext_bundle_id[0] == '\0') {
		return false;
	}
	for (size_t i = 0u; i < sizeof(k_rw_safe_gallery_exts) / sizeof(k_rw_safe_gallery_exts[0]); i++) {
		if (strcmp(ext_bundle_id, k_rw_safe_gallery_exts[i]) == 0) {
			return true;
		}
	}
	return false;
}

static inline size_t
rw_poster_gallery_cap_count(size_t count)
{
	return count > RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT ? RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT : count;
}

static inline bool
rw_poster_is_gallery_cache_plist_name(const char *name)
{
	if (name == NULL || name[0] == '\0' || name[0] == '.') {
		return false;
	}
	size_t len = strlen(name);
	return len > 6u && strcmp(name + len - 6u, ".plist") == 0;
}

static inline bool
rw_poster_truthy_env(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 || strcmp(env_val, "YES") == 0 ||
	       strcmp(env_val, "on") == 0 || strcmp(env_val, "ON") == 0;
}

static inline bool
rw_poster_verbose_enabled(const char *env_val)
{
	return rw_poster_truthy_env(env_val);
}

static inline bool
rw_poster_face_force_probe_enabled(const char *env_val)
{
	return rw_poster_truthy_env(env_val);
}

static inline bool
rw_poster_should_probe_face_mach(bool daemon_files_present, bool force_probe)
{
	return daemon_files_present || force_probe;
}

static inline bool
rw_poster_is_blocked_face_xpc_service(
    bool fix_enabled,
    bool is_posterboard,
    bool face_suggestions_up,
    const char *service_name)
{
	if (!fix_enabled || !is_posterboard || face_suggestions_up || service_name == NULL) {
		return false;
	}
	return strcmp(service_name, RW_POSTER_FACE_SUGGESTIONS_SVC) == 0;
}

static inline bool
rw_poster_gallery_hooks_done(
    bool is_posterboard,
    bool fix_enabled,
    bool gal_patched,
    bool basic_patched,
    bool init_patched,
    bool store_patched,
    bool xpc_patched)
{
	if (!is_posterboard || !fix_enabled) {
		return true;
	}
	return gal_patched && basic_patched && init_patched && store_patched && xpc_patched;
}

static inline bool
rw_poster_image_wants_probe(
    bool in_register,
    bool all_done,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	if (in_register || all_done) {
		return false;
	}
	if (!has_dylib_id) {
		return filetype == RW_POSTER_MH_BUNDLE || filetype == RW_POSTER_MH_EXECUTE;
	}
	if (base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strstr(base_name, "Poster") != NULL || strstr(base_name, "poster") != NULL;
}

typedef struct {
	bool initialized;
	bool available;
	int64_t next_probe_ms;
} rw_poster_svc_probe_cache_t;

static inline bool
rw_poster_svc_probe_should_query(const rw_poster_svc_probe_cache_t *c, int64_t now_ms)
{
	if (c == NULL || !c->initialized) {
		return true;
	}
	return now_ms >= c->next_probe_ms;
}

static inline void
rw_poster_svc_probe_record(
    rw_poster_svc_probe_cache_t *c,
    bool available,
    int64_t now_ms,
    int64_t ttl_ms)
{
	if (c == NULL) {
		return;
	}
	if (ttl_ms < 0LL) {
		ttl_ms = 0LL;
	}
	c->initialized = true;
	c->available = available;
	c->next_probe_ms = (now_ms <= INT64_MAX - ttl_ms) ? (now_ms + ttl_ms) : INT64_MAX;
}

static inline bool
rw_poster_should_log_routine(uint32_t prior_count, bool verbose)
{
	return verbose && prior_count == 0u;
}

#define RW_POSTER_MH_MAGIC_64         0xfeedfacfu
#define RW_POSTER_MAX_NCMDS           4096u
#define RW_POSTER_MAX_SIZEOFCMDS      (4u * 1024u * 1024u)
#define RW_POSTER_MIN_DYLIB_NAME_OFF  24u

static inline bool
rw_poster_macho_header_valid(uint32_t magic, uint32_t ncmds, uint32_t sizeofcmds)
{
	if (magic != RW_POSTER_MH_MAGIC_64) {
		return false;
	}
	if (ncmds == 0u || ncmds > RW_POSTER_MAX_NCMDS) {
		return false;
	}
	if (sizeofcmds < 8u || sizeofcmds > RW_POSTER_MAX_SIZEOFCMDS) {
		return false;
	}
	return true;
}

static inline bool
rw_poster_dylib_name_offset_valid(uint32_t name_off, uint32_t cmdsize)
{
	return name_off >= RW_POSTER_MIN_DYLIB_NAME_OFF && name_off < cmdsize;
}

#if !defined(RW_POSTER_HOST_TEST) || defined(RW_POSTER_POSIX_TEST)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Directory-FD-anchored gallery cache purge (zero raw opendir / path-based TOCTOU).
 * Returns >= 0 count of removed regular stale .plist files, or -1 if dir cannot be opened
 * safely (e.g. missing, symlink, or non-directory). Sets *done_out = true once marker exists.
 */
static inline int
rw_poster_purge_cache_dir_fd(const char *dir_buf, bool *done_out)
{
	DIR *dir;
	struct dirent *de;
	struct stat st;
	int dfd, base_fd, mfd;
	int removed = 0;

	if (done_out != NULL) {
		*done_out = false;
	}
	if (dir_buf == NULL || dir_buf[0] != '/') {
		return -1;
	}
	do {
		dfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	} while (dfd < 0 && errno == EINTR);
	if (dfd < 0) {
		return -1;
	}
	if (faccessat(dfd, RW_POSTER_GALLERY_PURGE_MARKER, F_OK, AT_SYMLINK_NOFOLLOW) == 0) {
		(void)close(dfd);
		if (done_out != NULL) {
			*done_out = true;
		}
		return 0;
	}
	dir = fdopendir(dfd);
	if (dir == NULL) {
		(void)close(dfd);
		return -1;
	}
	base_fd = dirfd(dir);
	while (base_fd >= 0 && (de = readdir(dir)) != NULL) {
		if (!rw_poster_is_gallery_cache_plist_name(de->d_name)) {
			continue;
		}
		if (fstatat(base_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    S_ISREG(st.st_mode)) {
			if (unlinkat(base_fd, de->d_name, 0) == 0) {
				removed++;
			}
		}
	}
	if (base_fd >= 0) {
		do {
			mfd = openat(base_fd, RW_POSTER_GALLERY_PURGE_MARKER,
			    O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
		} while (mfd < 0 && errno == EINTR);
		if (mfd >= 0) {
			(void)close(mfd);
			if (done_out != NULL) {
				*done_out = true;
			}
		}
	}
	closedir(dir);
	return removed;
}
#endif /* !RW_POSTER_HOST_TEST || RW_POSTER_POSIX_TEST */

#ifndef RW_POSTER_HOST_TEST

#include <mach-o/loader.h>
#include <mach/mach.h>
#include <os/lock.h>
#include <stdarg.h>

_Static_assert(RW_POSTER_MH_EXECUTE == MH_EXECUTE && RW_POSTER_MH_BUNDLE == MH_BUNDLE,
    "Mach-O filetype constants mismatch");
_Static_assert(RW_POSTER_MH_MAGIC_64 == MH_MAGIC_64 &&
    RW_POSTER_MIN_DYLIB_NAME_OFF == sizeof(struct dylib_command),
    "Mach-O 64/dylib_command constants mismatch");

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static os_unfair_lock g_pb_gal_lock = OS_UNFAIR_LOCK_INIT;
static os_unfair_lock g_pb_svc_probe_lock = OS_UNFAIR_LOCK_INIT;
static rw_poster_svc_probe_cache_t g_pb_face_svc_cache = { false, false, 0LL };
static bool g_pb_gallery_patched = false;
static bool g_pb_basic_patched = false;
static bool g_pb_initial_patched = false;
static bool g_pb_store_patched = false;
static bool g_pb_xpc_face_patched = false;
static volatile int g_pb_gal_all_done = 0;
static volatile int g_pb_in_add_image = 0;
static volatile int g_pb_gallery_cache_checked = 0;
static bool g_pb_is_posterboard = false;
static bool g_pb_gallery_fix = true;
static bool g_pb_verbose = false;
static bool g_pb_face_force_probe = false;
static volatile int g_pb_log_gallery = 0;
static volatile uint32_t g_pb_log_gallery_filter = 0;
static volatile int g_pb_log_initial = 0;
static volatile int g_pb_persisted_checked = 0;
static volatile uint32_t g_pb_face_xpc_blocked = 0;

static IMP g_pb_orig_gallery_init = NULL;
static IMP g_pb_orig_basic_handle_desc = NULL;
static IMP g_pb_orig_basic_set_desc = NULL;
static IMP g_pb_orig_initial_posters = NULL;
static IMP g_pb_orig_switcher_cfg = NULL;
static IMP g_pb_orig_xpc_init_mach = NULL;

static void pb_gal_say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
pb_gal_say(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n, fd;
	ssize_t wr;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	do {
		wr = write(2, line, (size_t)n);
	} while (wr < 0 && errno == EINTR);
	do {
		fd = open("/dev/console", O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC | O_APPEND);
	} while (fd < 0 && errno == EINTR);
	if (fd >= 0) {
		do {
			wr = write(fd, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		(void)close(fd);
	}
}

static bool
pb_gal_responds(id obj, SEL sel)
{
	if (obj == nil) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static bool
pb_gal_nsstr_cstr(id obj, char *buf, size_t sz)
{
	if (obj == nil || buf == NULL || sz == 0u) {
		return false;
	}
	if (CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString((CFStringRef)obj, buf, (CFIndex)sz, kCFStringEncodingUTF8) != false;
}

typedef kern_return_t (*pb_gal_bs_lookup_fn)(mach_port_t, const char *, mach_port_t *);
static pb_gal_bs_lookup_fn g_pb_bs_lookup = NULL;
static dispatch_once_t g_pb_bs_once;

static void
pb_gal_resolve_bs_lookup(void *ctx)
{
	(void)ctx;
	g_pb_bs_lookup = (pb_gal_bs_lookup_fn)dlsym(RTLD_DEFAULT, "bootstrap_look_up");
}

static int64_t
pb_gal_monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_UPTIME_RAW, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	return 0LL;
}

static bool
pb_gal_face_daemon_files_present(void)
{
	/* Check LaunchDaemon plists ONLY (not /usr/libexec/duetexpertd on RO rootfs). */
	static const char *const k_paths[] = {
		"/System/Library/LaunchDaemons/com.apple.duetexpertd.plist",
		"/System/Library/LaunchDaemons/com.apple.proactive.FaceSuggestions.plist",
		"/System/Library/LaunchDaemons/com.apple.proactived.plist",
	};
	for (size_t i = 0u; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
		if (access(k_paths[i], F_OK) == 0) {
			return true;
		}
	}
	return false;
}

static bool
pb_gal_mach_service_available(const char *svc_name)
{
	mach_port_t bp = MACH_PORT_NULL;
	mach_port_t sp = MACH_PORT_NULL;
	kern_return_t kr;
	bool ok = false;
	bool is_face_svc;
	int64_t now_ms = 0LL;

	if (svc_name == NULL || svc_name[0] == '\0') {
		return false;
	}
	is_face_svc = (strcmp(svc_name, RW_POSTER_FACE_SUGGESTIONS_SVC) == 0);
	if (is_face_svc) {
		now_ms = pb_gal_monotonic_ms();
		os_unfair_lock_lock(&g_pb_svc_probe_lock);
		if (!rw_poster_svc_probe_should_query(&g_pb_face_svc_cache, now_ms)) {
			ok = g_pb_face_svc_cache.available;
			os_unfair_lock_unlock(&g_pb_svc_probe_lock);
			return ok;
		}
		os_unfair_lock_unlock(&g_pb_svc_probe_lock);
		if (!rw_poster_should_probe_face_mach(
		    pb_gal_face_daemon_files_present(), g_pb_face_force_probe)) {
			os_unfair_lock_lock(&g_pb_svc_probe_lock);
			rw_poster_svc_probe_record(&g_pb_face_svc_cache, false, now_ms, RW_POSTER_SVC_PROBE_TTL_MS);
			os_unfair_lock_unlock(&g_pb_svc_probe_lock);
			return false;
		}
	}
	dispatch_once_f(&g_pb_bs_once, NULL, pb_gal_resolve_bs_lookup);
	if (g_pb_bs_lookup == NULL) {
		return false;
	}
	kr = task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp);
	if (kr != KERN_SUCCESS || bp == MACH_PORT_NULL) {
		return false;
	}
	kr = g_pb_bs_lookup(bp, svc_name, &sp);
	if (kr == KERN_SUCCESS && sp != MACH_PORT_NULL) {
		ok = true;
		(void)mach_port_deallocate(mach_task_self(), sp);
	}
	(void)mach_port_deallocate(mach_task_self(), bp);
	if (is_face_svc) {
		os_unfair_lock_lock(&g_pb_svc_probe_lock);
		rw_poster_svc_probe_record(&g_pb_face_svc_cache, ok, now_ms, RW_POSTER_SVC_PROBE_TTL_MS);
		os_unfair_lock_unlock(&g_pb_svc_probe_lock);
	}
	return ok;
}

typedef struct {
	unsigned long location;
	unsigned long length;
} pb_gal_nsrange_t;

static void
pb_gal_purge_stale_cache_once(id cache_url)
{
	char dir_buf[384];
	bool done = false;
	int removed;

	if (__atomic_load_n(&g_pb_gallery_cache_checked, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (cache_url == nil || !pb_gal_responds(cache_url, sel_registerName("path"))) {
		return;
	}
	if (!pb_gal_nsstr_cstr(((id (*)(id, SEL))objc_msgSend)(cache_url, sel_registerName("path")),
	    dir_buf, sizeof(dir_buf)) || dir_buf[0] != '/') {
		return;
	}
	removed = rw_poster_purge_cache_dir_fd(dir_buf, &done);
	if (done) {
		__atomic_store_n(&g_pb_gallery_cache_checked, 1, __ATOMIC_RELEASE);
	}
	if (removed > 0) {
		pb_gal_say("pb26-gallery: purged %d stale GalleryCache plists for safe whitelist\n", removed);
	}
}

static id
pb_gal_filter_descriptors_dict(id desc_dict)
{
	Class mdict_cls;
	id out_dict, keys;
	unsigned long total_keys, kept_keys = 0, i;

	if (desc_dict == nil || !pb_gal_responds(desc_dict, sel_registerName("allKeys"))) {
		return desc_dict;
	}
	mdict_cls = objc_getClass("NSMutableDictionary");
	if (mdict_cls == Nil) {
		return desc_dict;
	}
	keys = ((id (*)(id, SEL))objc_msgSend)(desc_dict, sel_registerName("allKeys"));
	if (keys == nil || !pb_gal_responds(keys, sel_registerName("count"))) {
		out_dict = ((id (*)(id, SEL))objc_msgSend)((id)mdict_cls, sel_registerName("dictionary"));
		return out_dict != nil ? out_dict : desc_dict;
	}
	total_keys = ((unsigned long (*)(id, SEL))objc_msgSend)(keys, sel_registerName("count"));
	{
		unsigned long init_cap = total_keys < 8ul ? total_keys : 8ul;
		out_dict = ((id (*)(id, SEL, unsigned long))objc_msgSend)(
		    (id)mdict_cls, sel_registerName("dictionaryWithCapacity:"), init_cap);
	}
	if (out_dict == nil) {
		return desc_dict;
	}
	for (i = 0; i < total_keys; i++) {
		char key_buf[160];
		id key = ((id (*)(id, SEL, unsigned long))objc_msgSend)(keys, sel_registerName("objectAtIndex:"), i);
		id val;
		if (!pb_gal_nsstr_cstr(key, key_buf, sizeof(key_buf)) ||
		    !rw_poster_is_safe_gallery_extension(key_buf)) {
			continue;
		}
		val = ((id (*)(id, SEL, id))objc_msgSend)(desc_dict, sel_registerName("objectForKey:"), key);
		if (val == nil) {
			continue;
		}
		if (pb_gal_responds(val, sel_registerName("count")) &&
		    pb_gal_responds(val, sel_registerName("subarrayWithRange:"))) {
			size_t cnt = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(val, sel_registerName("count"));
			size_t cap = rw_poster_gallery_cap_count(cnt);
			if (cnt == 0u) {
				continue;
			}
			if (cap < cnt) {
				pb_gal_nsrange_t r = { 0u, (unsigned long)cap };
				id sub = ((id (*)(id, SEL, pb_gal_nsrange_t))objc_msgSend)(val, sel_registerName("subarrayWithRange:"), r);
				if (sub != nil) {
					val = sub;
				}
			}
		}
		((void (*)(id, SEL, id, id))objc_msgSend)(out_dict, sel_registerName("setObject:forKey:"), val, key);
		kept_keys++;
	}
	if (total_keys > 0) {
		uint32_t prior = __atomic_fetch_add(&g_pb_log_gallery_filter, 1u, __ATOMIC_RELAXED);
		if (rw_poster_should_log_routine(prior, g_pb_verbose)) {
			pb_gal_say("pb26-gallery: whitelist %lu -> %lu safe exts (cap=%u/ext)\n",
			    total_keys, kept_keys, (unsigned)RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT);
		}
	}
	return out_dict;
}

static void
pb_gal_basic_handle_desc(id self, SEL _cmd, id desc_dict, id completion)
{
	typedef void (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_pb_orig_basic_handle_desc, __ATOMIC_ACQUIRE);
	id filtered = (g_pb_gallery_fix && g_pb_is_posterboard)
	    ? pb_gal_filter_descriptors_dict(desc_dict) : desc_dict;

	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, filtered, completion);
	}
}

static void
pb_gal_basic_set_desc(id self, SEL _cmd, id desc_dict)
{
	typedef void (*fn_t)(id, SEL, id);
	IMP orig_fn = __atomic_load_n(&g_pb_orig_basic_set_desc, __ATOMIC_ACQUIRE);
	id filtered = (g_pb_gallery_fix && g_pb_is_posterboard)
	    ? pb_gal_filter_descriptors_dict(desc_dict) : desc_dict;

	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, filtered);
	}
}

static id
pb_gal_gallery_init(id self, SEL _cmd, id cache_url, id layout_provider, id assertion_provider)
{
	typedef id (*fn_t)(id, SEL, id, id, id);
	IMP orig_fn = __atomic_load_n(&g_pb_orig_gallery_init, __ATOMIC_ACQUIRE);
	id chosen = layout_provider;
	id created_basic = nil;
	id res;

	if (orig_fn == NULL) {
		return nil;
	}
	if (rw_poster_should_use_basic_gallery(
	    g_pb_gallery_fix, g_pb_is_posterboard,
	    pb_gal_mach_service_available(RW_POSTER_FACE_SUGGESTIONS_SVC))) {
		Class proactive_cls = objc_getClass("PBFProactivePosterGalleryLayoutProvider");
		Class basic_cls = objc_getClass("PBFBasicPosterGalleryLayoutProvider");
		bool is_proactive = (layout_provider == nil) ||
		    (proactive_cls != Nil &&
		     ((BOOL (*)(id, SEL, Class))objc_msgSend)(layout_provider, sel_registerName("isKindOfClass:"), proactive_cls) != NO);
		pb_gal_purge_stale_cache_once(cache_url);
		if (is_proactive && basic_cls != Nil) {
			id allocd = ((id (*)(id, SEL))objc_msgSend)((id)basic_cls, sel_registerName("alloc"));
			created_basic = allocd != nil
			    ? ((id (*)(id, SEL))objc_msgSend)(allocd, sel_registerName("init"))
			    : nil;
			if (created_basic != nil) {
				chosen = created_basic;
				if (g_pb_verbose && __sync_bool_compare_and_swap(&g_pb_log_gallery, 0, 1)) {
					pb_gal_say("pb26-gallery: PBFBasicPosterGalleryLayoutProvider active (%s absent)\n",
					    RW_POSTER_FACE_SUGGESTIONS_SVC);
				}
			}
		}
	}
	res = ((fn_t)orig_fn)(self, _cmd, cache_url, chosen, assertion_provider);
	if (created_basic != nil) {
		((void (*)(id, SEL))objc_msgSend)(created_basic, sel_registerName("release"));
	}
	return res;
}

static id
pb_gal_lookup_template_path(id coord_provider, CFStringRef provider_id, CFStringRef desc_id)
{
	id err = nil;
	id ext_coord, desc_coord;

	if (coord_provider == nil || provider_id == NULL || desc_id == NULL) {
		return nil;
	}
	if (!pb_gal_responds(coord_provider,
	    sel_registerName("pbf_posterExtensionStoreCoordinatorForProviderIdentifier:error:"))) {
		return nil;
	}
	ext_coord = ((id (*)(id, SEL, id, id *))objc_msgSend)(
	    coord_provider,
	    sel_registerName("pbf_posterExtensionStoreCoordinatorForProviderIdentifier:error:"),
	    (id)provider_id, &err);
	if (ext_coord == nil) {
		return nil;
	}
	if (pb_gal_responds(ext_coord, sel_registerName("staticDescriptorStoreCoordinatorForIdentifier:"))) {
		desc_coord = ((id (*)(id, SEL, id))objc_msgSend)(
		    ext_coord, sel_registerName("staticDescriptorStoreCoordinatorForIdentifier:"), (id)desc_id);
		if (desc_coord != nil &&
		    pb_gal_responds(desc_coord, sel_registerName("hasKnownVersions")) &&
		    ((BOOL (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("hasKnownVersions")) != NO &&
		    pb_gal_responds(desc_coord, sel_registerName("pathOfLatestVersion"))) {
			id p = ((id (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("pathOfLatestVersion"));
			if (p != nil) {
				return p;
			}
		}
	}
	if (pb_gal_responds(ext_coord, sel_registerName("dynamicDescriptorStoreCoordinatorForIdentifier:"))) {
		desc_coord = ((id (*)(id, SEL, id))objc_msgSend)(
		    ext_coord, sel_registerName("dynamicDescriptorStoreCoordinatorForIdentifier:"), (id)desc_id);
		if (desc_coord != nil &&
		    pb_gal_responds(desc_coord, sel_registerName("hasKnownVersions")) &&
		    ((BOOL (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("hasKnownVersions")) != NO &&
		    pb_gal_responds(desc_coord, sel_registerName("pathOfLatestVersion"))) {
			return ((id (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("pathOfLatestVersion"));
		}
	}
	return nil;
}

static bool
pb_gal_config_is_broken_7565(id cfg)
{
	char prov_buf[128] = "";
	char desc_buf[64] = "";

	if (cfg == nil) {
		return false;
	}
	if (pb_gal_responds(cfg, sel_registerName("_path"))) {
		id path = ((id (*)(id, SEL))objc_msgSend)(cfg, sel_registerName("_path"));
		if (path != nil && pb_gal_responds(path, sel_registerName("serverIdentity"))) {
			id ident = ((id (*)(id, SEL))objc_msgSend)(path, sel_registerName("serverIdentity"));
			if (ident != nil) {
				if (pb_gal_responds(ident, sel_registerName("provider"))) {
					(void)pb_gal_nsstr_cstr(
					    ((id (*)(id, SEL))objc_msgSend)(ident, sel_registerName("provider")),
					    prov_buf, sizeof(prov_buf));
				}
				if (pb_gal_responds(ident, sel_registerName("descriptorIdentifier"))) {
					(void)pb_gal_nsstr_cstr(
					    ((id (*)(id, SEL))objc_msgSend)(ident, sel_registerName("descriptorIdentifier")),
					    desc_buf, sizeof(desc_buf));
				}
			}
		}
	}
	if (desc_buf[0] == '\0' && pb_gal_responds(cfg, sel_registerName("descriptorIdentifier"))) {
		(void)pb_gal_nsstr_cstr(
		    ((id (*)(id, SEL))objc_msgSend)(cfg, sel_registerName("descriptorIdentifier")),
		    desc_buf, sizeof(desc_buf));
	}
	return rw_poster_is_broken_heic_poster(
	    prov_buf[0] ? prov_buf : NULL, desc_buf[0] ? desc_buf : NULL);
}

static id
pb_gal_initial_posters(id self, SEL _cmd, id coord_provider, id role)
{
	typedef id (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_pb_orig_initial_posters, __ATOMIC_ACQUIRE);
	id orig_arr = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, coord_provider, role) : nil;
	char role_buf[64];

	if (!g_pb_gallery_fix || !g_pb_is_posterboard ||
	    !pb_gal_nsstr_cstr(role, role_buf, sizeof(role_buf)) ||
	    !rw_poster_is_lockscreen_role(role_buf)) {
		return orig_arr;
	}

	/* Keep stock initial posters whenever present and not broken HEIC CollectionsPoster:7565. */
	bool needs_sub = (orig_arr == nil);
	if (!needs_sub && pb_gal_responds(orig_arr, sel_registerName("count"))) {
		unsigned long cnt = ((unsigned long (*)(id, SEL))objc_msgSend)(orig_arr, sel_registerName("count"));
		if (cnt == 0ul) {
			needs_sub = true;
		} else if (cnt == 1ul && pb_gal_responds(orig_arr, sel_registerName("objectAtIndex:"))) {
			id first = ((id (*)(id, SEL, unsigned long))objc_msgSend)(
			    orig_arr, sel_registerName("objectAtIndex:"), 0ul);
			if (pb_gal_config_is_broken_7565(first)) {
				needs_sub = true;
			}
		}
	}
	if (!needs_sub) {
		return orig_arr;
	}

	static const char *const k_providers[2] = {
		RW_POSTER_DEFAULT_PROVIDER_1,
		RW_POSTER_DEFAULT_PROVIDER_2,
	};
	static const char *const k_descs[2] = {
		RW_POSTER_DEFAULT_DESC_1,
		RW_POSTER_DEFAULT_DESC_2,
	};
	for (int i = 0; i < 2; i++) {
		CFStringRef pid_cf = CFStringCreateWithCString(kCFAllocatorDefault, k_providers[i], kCFStringEncodingUTF8);
		CFStringRef did_cf = CFStringCreateWithCString(kCFAllocatorDefault, k_descs[i], kCFStringEncodingUTF8);
		id tpath = (pid_cf != NULL && did_cf != NULL)
		    ? pb_gal_lookup_template_path(coord_provider, pid_cf, did_cf)
		    : nil;
		if (pid_cf != NULL) CFRelease(pid_cf);
		if (did_cf != NULL) CFRelease(did_cf);
		if (tpath != nil) {
			Class dict_cls = objc_getClass("NSDictionary");
			Class arr_cls = objc_getClass("NSArray");
			id uinfo = dict_cls != Nil ? ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary")) : nil;
			id cfg = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
			    self,
			    sel_registerName("incomingPosterConfigurationForRole:templatePath:userInfo:"),
			    role, tpath, uinfo);
			if (cfg != nil && arr_cls != Nil) {
				id arr = ((id (*)(id, SEL, id))objc_msgSend)((id)arr_cls, sel_registerName("arrayWithObject:"), cfg);
				if (arr != nil) {
					if (__sync_bool_compare_and_swap(&g_pb_log_initial, 0, 1)) {
						pb_gal_say("pb26-gallery: recovered LockScreen default -> %s:%s\n",
						    k_providers[i], k_descs[i]);
					}
					return arr;
				}
			}
		}
	}
	return orig_arr;
}

static bool
pb_gal_switcher_is_single_7565(id sw)
{
	id configs = nil;
	id active = nil;
	size_t cnt = 0;

	if (sw == nil) {
		return false;
	}
	if (pb_gal_responds(sw, sel_registerName("configurations"))) {
		configs = ((id (*)(id, SEL))objc_msgSend)(sw, sel_registerName("configurations"));
	}
	if (configs != nil && pb_gal_responds(configs, sel_registerName("count"))) {
		cnt = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(configs, sel_registerName("count"));
	}
	if (cnt != 1u) {
		return false;
	}
	if (pb_gal_responds(sw, sel_registerName("activeConfiguration"))) {
		active = ((id (*)(id, SEL))objc_msgSend)(sw, sel_registerName("activeConfiguration"));
	}
	if (active == nil && pb_gal_responds(sw, sel_registerName("selectedConfiguration"))) {
		active = ((id (*)(id, SEL))objc_msgSend)(sw, sel_registerName("selectedConfiguration"));
	}
	return pb_gal_config_is_broken_7565(active);
}

static void
pb_gal_upgrade_persisted_cb(void *ctx)
{
	typedef id (*fn_t)(id, SEL);
	id ds_ref = (id)ctx;
	IMP orig_fn = __atomic_load_n(&g_pb_orig_switcher_cfg, __ATOMIC_ACQUIRE);
	void *pool = objc_autoreleasePoolPush();

	if (ds_ref != nil && orig_fn != NULL) {
		id cur_sw = ((fn_t)orig_fn)(ds_ref, sel_registerName("switcherConfiguration"));
		if (pb_gal_switcher_is_single_7565(cur_sw)) {
			bool ready =
			    (pb_gal_lookup_template_path(ds_ref, CFSTR(RW_POSTER_DEFAULT_PROVIDER_1), CFSTR(RW_POSTER_DEFAULT_DESC_1)) != nil) ||
			    (pb_gal_lookup_template_path(ds_ref, CFSTR(RW_POSTER_DEFAULT_PROVIDER_2), CFSTR(RW_POSTER_DEFAULT_DESC_2)) != nil);
			if (ready && pb_gal_responds(ds_ref, sel_registerName("resetRole:error:"))) {
				id err = nil;
				BOOL ok = ((BOOL (*)(id, SEL, id, id *))objc_msgSend)(
				    ds_ref, sel_registerName("resetRole:error:"),
				    (id)CFSTR(RW_POSTER_ROLE_LOCKSCREEN), &err);
				pb_gal_say("pb26-gallery: upgraded persisted CollectionsPoster:7565 via resetRole ok=%d\n",
				    ok ? 1 : 0);
			}
		}
		((void (*)(id, SEL))objc_msgSend)(ds_ref, sel_registerName("release"));
	}
	objc_autoreleasePoolPop(pool);
}

static id
pb_gal_switcher_cfg(id self, SEL _cmd)
{
	typedef id (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_pb_orig_switcher_cfg, __ATOMIC_ACQUIRE);
	id sw = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : nil;

	if (g_pb_gallery_fix && g_pb_is_posterboard && sw != nil &&
	    !__atomic_load_n(&g_pb_persisted_checked, __ATOMIC_ACQUIRE)) {
		if (!pb_gal_switcher_is_single_7565(sw)) {
			__atomic_store_n(&g_pb_persisted_checked, 1, __ATOMIC_RELEASE);
		} else if (__sync_bool_compare_and_swap(&g_pb_persisted_checked, 0, 1)) {
			id ds_ref = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("retain"));
			if (ds_ref != nil && orig_fn != NULL) {
				dispatch_after_f(
				    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3ULL * NSEC_PER_SEC)),
				    dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0),
				    (void *)ds_ref,
				    pb_gal_upgrade_persisted_cb);
			}
		}
	}
	return sw;
}

static id
pb_gal_xpc_init_mach(id self, SEL _cmd, id service_name, unsigned long options)
{
	typedef id (*fn_t)(id, SEL, id, unsigned long);
	IMP orig_fn = __atomic_load_n(&g_pb_orig_xpc_init_mach, __ATOMIC_ACQUIRE);
	char svc_buf[128];

	if (g_pb_gallery_fix && g_pb_is_posterboard &&
	    pb_gal_nsstr_cstr(service_name, svc_buf, sizeof(svc_buf)) &&
	    rw_poster_is_blocked_face_xpc_service(
	        g_pb_gallery_fix, g_pb_is_posterboard,
	        pb_gal_mach_service_available(RW_POSTER_FACE_SUGGESTIONS_SVC),
	        svc_buf)) {
		Class listener_cls = objc_getClass("NSXPCListener");
		SEL s_anon = sel_registerName("anonymousListener");
		SEL s_ep = sel_registerName("endpoint");
		SEL s_init_ep = sel_registerName("initWithListenerEndpoint:");
		SEL s_inv = sel_registerName("invalidate");

		if (listener_cls != Nil &&
		    pb_gal_responds((id)listener_cls, s_anon) &&
		    pb_gal_responds(self, s_init_ep)) {
			void *pool = objc_autoreleasePoolPush();
			id listener = ((id (*)(id, SEL))objc_msgSend)((id)listener_cls, s_anon);
			id ep = (listener != nil && pb_gal_responds(listener, s_ep))
			    ? ((id (*)(id, SEL))objc_msgSend)(listener, s_ep)
			    : nil;
			if (ep != nil) {
				id conn = ((id (*)(id, SEL, id))objc_msgSend)(self, s_init_ep, ep);
				if (pb_gal_responds(listener, s_inv)) {
					((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
				}
				if (conn != nil && pb_gal_responds(conn, s_inv)) {
					((void (*)(id, SEL))objc_msgSend)(conn, s_inv);
				}
				uint32_t prior = __atomic_fetch_add(&g_pb_face_xpc_blocked, 1u, __ATOMIC_RELAXED);
				if (rw_poster_should_log_routine(prior, g_pb_verbose)) {
					pb_gal_say("pb26-gallery: short-circuited %s XPC lookup (daemon absent)\n",
					    svc_buf);
				}
				objc_autoreleasePoolPop(pool);
				return conn;
			}
			if (listener != nil && pb_gal_responds(listener, s_inv)) {
				((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
			}
			objc_autoreleasePoolPop(pool);
		}
	}
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, service_name, options) : nil;
}

static bool
pb_gal_hook_method(const char *cls_name, const char *sel_name, bool is_class_method, IMP rep, IMP *orig_slot)
{
	Class c = objc_getClass(cls_name);
	if (c == Nil) return false;
	SEL s = sel_registerName(sel_name);
	Method m = is_class_method ? class_getClassMethod(c, s) : class_getInstanceMethod(c, s);
	if (m == NULL) return false;
	IMP cur = method_getImplementation(m);
	if (cur != rep) {
		__atomic_store_n(orig_slot, cur, __ATOMIC_RELEASE);
		method_setImplementation(m, rep);
	}
	return true;
}

static void
pb_gal_try_patch_all(void)
{
	int hooked = 0;

	if (!g_pb_is_posterboard || !g_pb_gallery_fix) {
		__atomic_store_n(&g_pb_gal_all_done, 1, __ATOMIC_RELEASE);
		return;
	}
	os_unfair_lock_lock(&g_pb_gal_lock);
	if (!g_pb_gallery_patched &&
	    pb_gal_hook_method("PBFGalleryController",
	        "initWithGalleryCacheURL:galleryLayoutProvider:runtimeAssertionProvider:",
	        false, (IMP)pb_gal_gallery_init, &g_pb_orig_gallery_init)) {
		g_pb_gallery_patched = true;
		hooked++;
	}
	if (!g_pb_basic_patched) {
		int ok = 0;
		ok += pb_gal_hook_method("PBFBasicPosterGalleryLayoutProvider",
		    "handlePosterDescriptorsDidChange:withCompletion:",
		    false, (IMP)pb_gal_basic_handle_desc, &g_pb_orig_basic_handle_desc) ? 1 : 0;
		ok += pb_gal_hook_method("PBFBasicPosterGalleryLayoutProvider",
		    "setPosterDescriptorsByExtensionBundleIdentifier:",
		    false, (IMP)pb_gal_basic_set_desc, &g_pb_orig_basic_set_desc) ? 1 : 0;
		if (ok > 0) {
			g_pb_basic_patched = true;
			hooked++;
		}
	}
	if (!g_pb_initial_patched &&
	    pb_gal_hook_method("PBFInitialPosterHelper",
	        "initialPosterConfigurationsWithModelCoordinatorProvider:role:",
	        true, (IMP)pb_gal_initial_posters, &g_pb_orig_initial_posters)) {
		g_pb_initial_patched = true;
		hooked++;
	}
	if (!g_pb_store_patched &&
	    pb_gal_hook_method("PBFPosterExtensionDataStore", "switcherConfiguration",
	        false, (IMP)pb_gal_switcher_cfg, &g_pb_orig_switcher_cfg)) {
		g_pb_store_patched = true;
		hooked++;
	}
	if (!g_pb_xpc_face_patched &&
	    pb_gal_hook_method("NSXPCConnection", "initWithMachServiceName:options:",
	        false, (IMP)pb_gal_xpc_init_mach, &g_pb_orig_xpc_init_mach)) {
		g_pb_xpc_face_patched = true;
	}
	if (rw_poster_gallery_hooks_done(g_pb_is_posterboard, g_pb_gallery_fix,
	    g_pb_gallery_patched, g_pb_basic_patched, g_pb_initial_patched,
	    g_pb_store_patched, g_pb_xpc_face_patched)) {
		__atomic_store_n(&g_pb_gal_all_done, 1, __ATOMIC_RELEASE);
	}
	os_unfair_lock_unlock(&g_pb_gal_lock);

	if (hooked > 0) {
		pb_gal_say("pb26-gallery: PosterBoard offline gallery hooks installed (%d/4)\n", hooked);
	}
}

static void
pb_gal_add_image_cb(const struct mach_header *header, intptr_t slide)
{
	const struct mach_header_64 *hdr64;
	const uint8_t *cmds_base;
	uint32_t cmds_size, off = 0u, i;
	const char *name = NULL;
	const char *base = NULL;

	(void)slide;
	if (__atomic_load_n(&g_pb_in_add_image, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_pb_gal_all_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (header == NULL || header->magic != MH_MAGIC_64) {
		return;
	}
	hdr64 = (const struct mach_header_64 *)header;
	if (!rw_poster_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	cmds_base = (const uint8_t *)(hdr64 + 1);
	cmds_size = hdr64->sizeofcmds;
	for (i = 0u; i < hdr64->ncmds && off <= cmds_size; i++) {
		const struct load_command *cmd;
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_poster_dylib_name_offset_valid(noff, cmd->cmdsize)) {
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
	if (name != NULL) {
		base = strrchr(name, '/');
		base = base != NULL ? base + 1 : name;
	}
	if (rw_poster_image_wants_probe(false, false, hdr64->filetype, base != NULL, base)) {
		pb_gal_try_patch_all();
	}
}

static const char *
pb_gal_env_pair(const char *primary, const char *compat)
{
	const char *v = getenv(primary);
	return (v != NULL && v[0] != '\0') ? v : getenv(compat);
}

static void
annibale_posterboard_gallery_init(void)
{
	const char *prog = getprogname();

	g_pb_is_posterboard = rw_poster_is_posterboard_process(prog);
	if (!g_pb_is_posterboard) {
		return;
	}
	g_pb_gallery_fix = rw_poster_fix_enabled(
	    pb_gal_env_pair("ANNIBALE_POSTER_GALLERY_FIX", "RW_V29_POSTER_FIX"));
	g_pb_verbose = rw_poster_verbose_enabled(
	    pb_gal_env_pair("ANNIBALE_POSTER_VERBOSE", "RW_POSTER_VERBOSE"));
	g_pb_face_force_probe = rw_poster_face_force_probe_enabled(
	    pb_gal_env_pair("ANNIBALE_POSTER_FACE_FORCE_PROBE", "RW_POSTER_FACE_FORCE_PROBE"));
	pb_gal_try_patch_all();
	if (__atomic_load_n(&g_pb_gal_all_done, __ATOMIC_ACQUIRE) == 0) {
		__atomic_store_n(&g_pb_in_add_image, 1, __ATOMIC_RELEASE);
		_dyld_register_func_for_add_image(pb_gal_add_image_cb);
		__atomic_store_n(&g_pb_in_add_image, 0, __ATOMIC_RELEASE);
		if (__atomic_load_n(&g_pb_gal_all_done, __ATOMIC_ACQUIRE) == 0) {
			pb_gal_try_patch_all();
		}
	}
}

#endif /* !RW_POSTER_HOST_TEST */
#endif /* ANNIBALE_POSTERBOARD_GALLERY_INC */
