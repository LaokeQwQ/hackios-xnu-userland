/*
 * PosterBoard diagnostics log fixed error domains, codes and system module offsets.
 * ANNIBALE_POSTER_SNAPSHOT_DIAG=1 adds bounded, asynchronous file metadata checks for G52.
 * The 23G90 cache reader runs while the switcher is opening. Keep disk I/O out of NSError init.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>
#include <CoreFoundation/CoreFoundation.h>
#include <crt_externs.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <notify.h>
#include <dispatch/dispatch.h>

#include "inject_posterboard_gallery.inc"

enum { ERROR_LINES = 300, FRAMES = 8 };

static unsigned errors;
static id (*error_init)(id, SEL, id, long, id);
static id (*store_init)(id, SEL, id, id, id, id, BOOL, id, id *);
static BOOL (*up_to_date)(id, SEL);
static long (*migrate)(id, SEL, id *);
static BOOL (*bundle_migration)(id, SEL, id *), (*validate)(id, SEL, id *);
static id (*database_init)(id, SEL, id, unsigned long, id *);
static BOOL (*necessary_migrations)(id, SEL, id, BOOL, id *);
static BOOL (*migrate_between)(id, SEL, id, unsigned long, unsigned long, BOOL, id *);
static unsigned long (*newest_valid)(id, SEL);

#define PB_IMAGE_DOMAIN "com.apple.PosterBoard.PosterUIFoundation.ImageEncoding"
static dispatch_queue_t snapshot_queue;
static _Thread_local bool observing_error;

static const char *
error_domain(CFStringRef domain)
{
    if (!domain) return "none";
    if (CFEqual(domain, CFSTR(PB_IMAGE_DOMAIN))) return PB_IMAGE_DOMAIN;
    if (CFEqual(domain, CFSTR("com.apple.PosterBoard.generalErrorDomain"))) return "com.apple.PosterBoard.generalErrorDomain";
    if (CFEqual(domain, CFSTR("NSPOSIXErrorDomain"))) return "NSPOSIXErrorDomain";
    if (CFEqual(domain, CFSTR("NSCocoaErrorDomain"))) return "NSCocoaErrorDomain";
    if (CFEqual(domain, CFSTR("FBSceneErrorDomain"))) return "FBSceneErrorDomain";
    if (CFEqual(domain, CFSTR("NSURLErrorDomain"))) return "NSURLErrorDomain";
    return "other";
}

static long
error_code(id error)
{
    return error ? (long)CFErrorGetCode((CFErrorRef)error) : 0;
}

static const char *
snapshot_kind(mode_t mode)
{
    if (!mode) return "-";
    if (S_ISREG(mode)) return "file";
    if (S_ISDIR(mode)) return "dir";
    if (S_ISLNK(mode)) return "link";
    return "other";
}

/* Called on a serial diagnostic queue. Only the fixed store prefix may contain the /var alias. */
static void
snapshot_probe(unsigned index, uint64_t at, CFURLRef url)
{
    static const char root[] = "/var/mobile/Library/Application Support/PRBPosterExtensionDataStore/";
    char path[PATH_MAX];
    CFStringRef scheme = CFURLCopyScheme(url);
    CFStringRef host = CFURLCopyHostName(url);
    bool local = scheme && CFEqual(scheme, CFSTR("file")) && (!host || !CFStringGetLength(host));
    if (scheme) CFRelease(scheme);
    if (host) CFRelease(host);
    if (!local || !CFURLGetFileSystemRepresentation(url, false, (UInt8 *)path, sizeof(path))) return;
    char *base = strncmp(path, "/private/", 9) == 0 ? path + 8 : path;
    if (strncmp(base, root, sizeof(root) - 1)) return;
    char *relative = base + sizeof(root) - 1;
    size_t version = strspn(relative, "0123456789");
    if (!version || strncmp(relative + version, "/Extensions/", 12) || strstr(relative, "/../") ||
        strstr(relative, "/./") || strstr(relative, "//")) return;
    char *cache = strstr(relative, "/SnapshotCache.cachedb/");
    char *leaf = strrchr(relative, '/');
    if (!cache || !leaf || !leaf[1] || leaf[1] == '.') return;
    const char *area = strstr(cache, "/PosterSnapshotCache.bundle/") ? "bundle" : "cache";
    const char *ext = strrchr(leaf, '.');
    const char *format = ext && !strcasecmp(ext, ".png") ? "png" :
        ext && !strcasecmp(ext, ".atx") ? "atx" : "other";
    relative[-1] = 0;
    *leaf++ = 0;
    uint64_t sampled = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000;
    int anchor = open(path, O_SEARCH | O_NOFOLLOW | O_CLOEXEC);
    int parent = anchor < 0 ? -1 : openat(anchor, relative, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
    int direrr = parent < 0 ? errno : 0;
    if (anchor >= 0) close(anchor);
    struct stat ls = {0}, st = {0}, opened = {0};
    int lerr = -1, serr = -1, oerr = -1;
    if (parent >= 0) {
        lerr = fstatat(parent, leaf, &ls, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : errno;
        serr = fstatat(parent, leaf, &st, AT_SYMLINK_NOFOLLOW_ANY) == 0 ? 0 : errno;
        if (serr == ENOENT || (!serr && S_ISREG(st.st_mode))) {
            int fd = openat(parent, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            oerr = fd < 0 ? errno : 0;
            if (fd >= 0) {
                (void)fstat(fd, &opened);
                close(fd);
            }
        }
        close(parent);
    }
    fprintf(stderr, "pb26 snapshot %u at_us=%llu sample_us=%llu area=%s fmt=%s dir=%d lstat=%d/%s/%lld "
        "stat=%d/%s/%lld open=%d/%s/%lld\n", index, at, sampled, area, format, direrr,
        lerr, snapshot_kind(ls.st_mode), ls.st_size, serr, snapshot_kind(st.st_mode), st.st_size,
        oerr, snapshot_kind(opened.st_mode), opened.st_size);
}

static void
queue_snapshot(unsigned index, uint64_t at, CFDictionaryRef info)
{
    static unsigned queued;
    CFURLRef url = info ? CFDictionaryGetValue(info, kCFErrorURLKey) : NULL;
    if (!url || CFGetTypeID(url) != CFURLGetTypeID() ||
        __atomic_fetch_add(&queued, 1, __ATOMIC_RELAXED) >= 64) return;
    CFRetain(url);
    dispatch_async(snapshot_queue, ^{
        observing_error = true;
        snapshot_probe(index, at, url);
        CFRelease(url);
        observing_error = false;
    });
}

/* The callers as "image+offset", skipping this file and Foundation's NSError constructors. */
static void
callers(char *out, size_t size)
{
    static const char *const modules[] = {
        "PosterBoard", "PosterFoundation", "PosterKit", "PosterUIFoundation", "PosterFuturesKit",
        "PosterBoardServices", "PosterBoardUI", "BoardServices", "ChronoUIServices", "FrontBoard",
        "FrontBoardServices", "SpringBoard", "UIKitCore", "libdispatch.dylib", NULL
    };
    void *frames[FRAMES + 4];
    int n = backtrace(frames, FRAMES + 4);
    size_t used = 0;
    out[0] = '\0';
    for (int i = 2; i < n && used + 1 < size; i++) {
        Dl_info info;
        if (!dladdr(frames[i], &info) || !info.dli_fname) continue;
        const char *name = strrchr(info.dli_fname, '/');
        name = name ? name + 1 : info.dli_fname;
        unsigned j = 0;
        while (modules[j] && strcmp(modules[j], name)) j++;
        if (!modules[j]) continue;
        used += (size_t)snprintf(out + used, size - used, " %s+%#lx", name,
            (unsigned long)((char *)frames[i] - (char *)info.dli_fbase));
    }
}

static id
logged_error_init(id self, SEL cmd, id domain, long code, id info)
{
    id made = error_init(self, cmd, domain, code, info);
    if (observing_error || __atomic_load_n(&errors, __ATOMIC_RELAXED) >= ERROR_LINES) return made;
    int saved_errno = errno;
    observing_error = true;
    uint64_t at = snapshot_queue && code == 4 ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000 : 0;
    char where[512];
    callers(where, sizeof(where));
    if (strstr(where, "Poster")) {
        unsigned index = __atomic_fetch_add(&errors, 1, __ATOMIC_RELAXED);
        CFDictionaryRef dict = (CFDictionaryRef)info;
        CFErrorRef cause = dict ? (CFErrorRef)CFDictionaryGetValue(dict, kCFErrorUnderlyingErrorKey) : NULL;
        if (cause && CFGetTypeID(cause) != CFErrorGetTypeID()) cause = NULL;
        const char *name = error_domain((CFStringRef)domain);
        fprintf(stderr, "pb26 error %u: %s %ld underlying=%s/%ld, made at%s\n", index,
            name, code, cause ? error_domain(CFErrorGetDomain(cause)) : "none",
            cause ? (long)CFErrorGetCode(cause) : 0, where);
        if (at && !strcmp(name, PB_IMAGE_DOMAIN) && strstr(where, "PosterUIFoundation+0x721e0")) {
            queue_snapshot(index, at, dict);
        }
    }
    observing_error = false;
    errno = saved_errno;
    return made;
}

static id
logged_store_init(id self, SEL cmd, id url, id assertions, id extensions, id observer, BOOL migrated,
    id monitor, id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    id made = store_init(self, cmd, url, assertions, extensions, observer, migrated, monitor, out);
    fprintf(stderr, "pb26 data store init migrated %d -> %d, error %ld\n", migrated, made != nil,
        made ? 0L : error_code(*out));
    return made;
}

static BOOL
logged_up_to_date(id self, SEL cmd)
{
    BOOL answer = up_to_date(self, cmd);
    fprintf(stderr, "pb26 isDataStoreUpToDateForCurrentVersion -> %d\n", answer);
    return answer;
}

static long
logged_migrate(id self, SEL cmd, id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    long result = migrate(self, cmd, out);
    fprintf(stderr, "pb26 migrateDataStoreToCurrentVersion -> %ld, error %ld\n", result, error_code(*out));
    return result;
}

static BOOL
logged_bundle_migration(id self, SEL cmd, id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    BOOL ok = bundle_migration(self, cmd, out);
    fprintf(stderr, "pb26 performPosterBundleIdentifierMigrationIfNeeded -> %d, error %ld\n", ok,
        ok ? 0L : error_code(*out));
    return ok;
}

static BOOL
logged_validate(id self, SEL cmd, id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    BOOL ok = validate(self, cmd, out);
    fprintf(stderr, "pb26 validateDataStoreIntegrity -> %d, error %ld\n", ok, ok ? 0L : error_code(*out));
    return ok;
}

static id
logged_database_init(id self, SEL cmd, id url, unsigned long options, id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    id made = database_init(self, cmd, url, options, out);
    fprintf(stderr, "pb26 database options %#lx -> %d, error %ld\n", options,
        made != nil, made ? 0L : error_code(*out));
    return made;
}

static BOOL
logged_necessary_migrations(id self, SEL cmd, id url, BOOL force, id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    BOOL ok = necessary_migrations(self, cmd, url, force, out);
    fprintf(stderr, "pb26 performNecessaryMigrations force %d -> %d, error %ld\n",
        force, ok, ok ? 0L : error_code(*out));
    return ok;
}

enum { RESOURCE_LINES = 8 };

static BOOL (*reachable_conform)(id, SEL, id, id *), (*conforms)(id, SEL, id, id *);
static BOOL (*update_values)(id, SEL, id, id *), (*recursive_update)(id, SEL, id, id *);

static BOOL
resource_call(BOOL (*original)(id, SEL, id, id *), unsigned *calls, id self, SEL cmd, id values, id *error)
{
    BOOL ok = original(self, cmd, values, error);
    if (__atomic_fetch_add(calls, 1, __ATOMIC_RELAXED) < RESOURCE_LINES)
        fprintf(stderr, "pb26 %s -> %d\n", sel_getName(cmd), ok);
    return ok;
}

static BOOL
logged_reachable_conform(id self, SEL cmd, id values, id *error)
{
    static unsigned calls;
    return resource_call(reachable_conform, &calls, self, cmd, values, error);
}

static BOOL
logged_conforms(id self, SEL cmd, id values, id *error)
{
    static unsigned calls;
    return resource_call(conforms, &calls, self, cmd, values, error);
}

static BOOL
logged_update_values(id self, SEL cmd, id values, id *error)
{
    static unsigned calls;
    return resource_call(update_values, &calls, self, cmd, values, error);
}

static BOOL
logged_recursive_update(id self, SEL cmd, id values, id *error)
{
    static unsigned calls;
    return resource_call(recursive_update, &calls, self, cmd, values, error);
}

static BOOL
logged_migrate_between(id self, SEL cmd, id url, unsigned long from, unsigned long to, BOOL cleanup,
    id *error)
{
    id local = nil;
    id *out = error ? error : &local;
    BOOL ok = migrate_between(self, cmd, url, from, to, cleanup, out);
    fprintf(stderr, "pb26 migrate from %lu to %lu -> %d, error %ld\n", from, to, ok,
        ok ? 0L : error_code(*out));
    return ok;
}

static unsigned long
logged_newest_valid(id self, SEL cmd)
{
    unsigned long version = newest_valid(self, cmd);
    fprintf(stderr, "pb26 newest valid version -> %lu\n", version);
    return version;
}

static void
replace_in(BOOL class_method, const char *class_name, const char *selector, IMP with, void *original)
{
    Class cls = objc_getClass(class_name);
    SEL sel = sel_registerName(selector);
    Method m = !cls ? NULL : class_method ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) {
        fprintf(stderr, "pb26: no %c[%s %s] to watch\n", class_method ? '+' : '-', class_name, selector);
        return;
    }
    *(IMP *)original = method_setImplementation(m, with);
}

static void
replace(const char *class_name, const char *selector, IMP with, void *original)
{
    replace_in(NO, class_name, selector, with, original);
}

__attribute__((constructor)) static void
install_posterboard(void)
{
    if (!getprogname() || strcmp(getprogname(), "PosterBoard")) return;
    const char *probe = getenv("ANNIBALE_POSTER_SNAPSHOT_DIAG");
    if (probe && !strcmp(probe, "1")) {
        snapshot_queue = dispatch_queue_create("annibale.poster.snapshot", DISPATCH_QUEUE_SERIAL);
        if (snapshot_queue) fprintf(stderr, "pb26 snapshot probe enabled\n");
    }
    replace("NSError", "initWithDomain:code:userInfo:", (IMP)logged_error_init, &error_init);
    replace("PBFPosterExtensionDataStore",
        "initWithURL:runtimeAssertionProvider:extensionProvider:observer:wasMigrationJustPerformed:"
        "applicationStateMonitor:error:", (IMP)logged_store_init, &store_init);
    replace("PBFPosterExtensionDataStoreMigrator", "isDataStoreUpToDateForCurrentVersion",
        (IMP)logged_up_to_date, &up_to_date);
    replace("PBFPosterExtensionDataStoreMigrator", "migrateDataStoreToCurrentVersion:",
        (IMP)logged_migrate, &migrate);
    replace("PBFPosterExtensionDataStoreMigrator", "performPosterBundleIdentifierMigrationIfNeeded:",
        (IMP)logged_bundle_migration, &bundle_migration);
    replace("PBFPosterExtensionDataStoreMigrator", "validateDataStoreIntegrity:", (IMP)logged_validate,
        &validate);
    replace("PBFPosterExtensionDataStoreSQLiteDatabase", "initWithURL:options:error:",
        (IMP)logged_database_init, &database_init);
    replace("PBFPosterExtensionDataStoreXPCServiceGlue",
        "_lock_performNecessaryMigrationsForDataStoreAtURL:shouldForce:error:",
        (IMP)logged_necessary_migrations, &necessary_migrations);
    replace_in(YES, "PBFPosterExtensionDataStoreMigrator",
        "migrateDataStoreAtBaseURL:fromVersion:toVersion:cleanupAfterMigrationSucceeds:error:",
        (IMP)logged_migrate_between, &migrate_between);
    replace("PBFPosterExtensionDataStoreMigrator", "_mostUpToDateValidDataStoreToMigrateFrom",
        (IMP)logged_newest_valid, &newest_valid);
    replace("NSURL", "pbf_URLIsReachableAndConformToResourceValues:error:", (IMP)logged_reachable_conform,
        &reachable_conform);
    replace("NSURL", "pbf_URLConformsToExpectedResourceValues:error:", (IMP)logged_conforms, &conforms);
    replace("NSURL", "pbf_updateResourceValues:error:", (IMP)logged_update_values, &update_values);
    replace("NSURL", "pbf_recursivelyUpdateResourceValues:error:", (IMP)logged_recursive_update,
        &recursive_update);
    annibale_posterboard_gallery_init();
    fprintf(stderr, "pb26: watching NSError, the data store init and its steps\n");
}

/*
 * MercuryPosterExtension, the provider of the default wallpaper, is an ExtensionKit extension
 * whose standard error is /dev/null, so its os_log lines and the Metal library's printf output are
 * lost. Here its standard error goes into a pipe and a thread passes each line to
 * kern.annibale.say ("say PID MercuryPosterExtension: ...").
 *
 * It has no launchd job for JOB_ENV to give variables to: /annibale/etc/env/MercuryPosterExtension
 * (EXT_ENV in tools/k90auto/package.py), one KEY=VALUE a line, is put in its environment here and
 * the process executes itself again, because some variables are read once while libSystem starts,
 * before any inserted library runs: OS_ACTIVITY_DT_MODE=YES, the copy of os_log on standard error,
 * set here and not again in kernel-12377-cmd44-bo25 printed none of the extension's os_log lines.
 * ANNIBALE_EXT_ENV marks the second start. The kernel inserts this library again at that exec
 * (kern.exec_inject matches the program name).
 */
#define EXT_ENV_FILE "/annibale/etc/env/MercuryPosterExtension"

static int
read_env(const char *path)
{
    FILE *file = fopen(path, "r");
    char line[256];
    int count = 0;

    while (file != NULL && fgets(line, sizeof(line), file) != NULL) {
        char *equals = strchr(line, '=');

        line[strcspn(line, "\n")] = '\0';
        if (equals == NULL || equals == line) continue;
        *equals = '\0';
        setenv(line, equals + 1, 1);
        count++;
    }
    if (file != NULL) fclose(file);
    return count;
}

static void *
forward_stderr(void *arg)
{
    FILE *in = fdopen((int)(intptr_t)arg, "r");
    char line[256];

    /* paced under the 200 lines a second the kernel keeps; a full pipe makes the writer wait */
    while (in != NULL && fgets(line, sizeof(line), in) != NULL) {
        sysctlbyname("kern.annibale.say", NULL, NULL, line, strlen(line));
        usleep(5000);
    }
    return NULL;
}

static int s_wallpaper_suspended = 0;
#define MAX_DISPLAY_LINKS 16
static id s_display_links[MAX_DISPLAY_LINKS];
static int s_num_display_links = 0;
static pthread_mutex_t s_link_mutex = PTHREAD_MUTEX_INITIALIZER;

static void (*orig_add_to_run_loop)(id, SEL, id, id);
static void (*orig_display_link_invalidate)(id, SEL);

static void
mercury_display_link_add_to_run_loop(id self, SEL cmd, id runloop, id mode)
{
    pthread_mutex_lock(&s_link_mutex);
    int found = 0;
    for (int i = 0; i < s_num_display_links; i++) {
        if (s_display_links[i] == self) {
            found = 1;
            break;
        }
    }
    if (!found && s_num_display_links < MAX_DISPLAY_LINKS) {
        s_display_links[s_num_display_links++] = self;
    }
    if (s_wallpaper_suspended) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(self, sel_registerName("setPaused:"), YES);
    }
    pthread_mutex_unlock(&s_link_mutex);

    if (orig_add_to_run_loop) {
        orig_add_to_run_loop(self, cmd, runloop, mode);
    }
}

static void
mercury_display_link_invalidate(id self, SEL cmd)
{
    pthread_mutex_lock(&s_link_mutex);
    for (int i = 0; i < s_num_display_links; i++) {
        if (s_display_links[i] == self) {
            s_display_links[i] = s_display_links[--s_num_display_links];
            break;
        }
    }
    pthread_mutex_unlock(&s_link_mutex);

    if (orig_display_link_invalidate) {
        orig_display_link_invalidate(self, cmd);
    }
}

static void
mercury_set_suspended(int suspend)
{
    pthread_mutex_lock(&s_link_mutex);
    if (s_wallpaper_suspended == suspend) {
        pthread_mutex_unlock(&s_link_mutex);
        return;
    }
    s_wallpaper_suspended = suspend;
    for (int i = 0; i < s_num_display_links; i++) {
        id link = s_display_links[i];
        if (link) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(link, sel_registerName("setPaused:"), suspend ? YES : NO);
        }
    }
    pthread_mutex_unlock(&s_link_mutex);
    fprintf(stderr, "pb26: mercury poster submissions %s\n", suspend ? "suspended" : "resumed");
}

enum {
    PB_HOOK_DISPLAYLINK = 1u << 0,
    PB_HOOK_NOTIFY      = 1u << 1,
    PB_HOOK_ALL         = PB_HOOK_DISPLAYLINK | PB_HOOK_NOTIFY,
};
static unsigned s_mercury_hooks_mask = 0;

static void
install_mercury_hooks(void)
{
    unsigned before = s_mercury_hooks_mask;
    if ((before & PB_HOOK_ALL) == PB_HOOK_ALL) return;

    if (!(s_mercury_hooks_mask & PB_HOOK_DISPLAYLINK)) {
        Class dl_cls = objc_getClass("CADisplayLink");
        if (dl_cls) {
            Method m_add = class_getInstanceMethod(dl_cls, sel_registerName("addToRunLoop:forMode:"));
            if (m_add) {
                orig_add_to_run_loop = (void (*)(id, SEL, id, id))method_getImplementation(m_add);
                method_setImplementation(m_add, (IMP)mercury_display_link_add_to_run_loop);
            }
            Method m_inv = class_getInstanceMethod(dl_cls, sel_registerName("invalidate"));
            if (m_inv) {
                orig_display_link_invalidate = (void (*)(id, SEL))method_getImplementation(m_inv);
                method_setImplementation(m_inv, (IMP)mercury_display_link_invalidate);
            }
            s_mercury_hooks_mask |= PB_HOOK_DISPLAYLINK;
        }
    }


    if (!(s_mercury_hooks_mask & PB_HOOK_NOTIFY)) {
        int token_suspend = 0;
        if (notify_register_dispatch("com.annibale.wallpaper.suspend", &token_suspend,
            dispatch_get_main_queue(), ^(int t) {
            (void)t;
            mercury_set_suspended(1);
        }) == NOTIFY_STATUS_OK) {
            uint64_t initial = 0;
            if (notify_get_state(token_suspend, &initial) == NOTIFY_STATUS_OK && initial != 0) {
                mercury_set_suspended(1);
            }
        }

        int token_resume = 0;
        notify_register_dispatch("com.annibale.wallpaper.resume", &token_resume,
            dispatch_get_main_queue(), ^(int t) {
            (void)t;
            mercury_set_suspended(0);
        });
        s_mercury_hooks_mask |= PB_HOOK_NOTIFY;
    }

    if (s_mercury_hooks_mask != before && (s_mercury_hooks_mask & PB_HOOK_ALL) == PB_HOOK_ALL) {
        fprintf(stderr, "pb26: mercury poster throttling and suspension hooks installed\n");
    }
}

static void
mercury_image_callback(const struct mach_header *header, intptr_t slide)
{
    (void)header;
    (void)slide;
    if ((s_mercury_hooks_mask & PB_HOOK_ALL) != PB_HOOK_ALL) {
        install_mercury_hooks();
    }
}

__attribute__((constructor)) static void
install_mercury(void)
{
    int ends[2];
    pthread_t thread;

    if (!getprogname() || strcmp(getprogname(), "MercuryPosterExtension")) return;
    if (getenv("ANNIBALE_EXT_ENV") == NULL && read_env(EXT_ENV_FILE) > 0) {
        char path[1024];
        uint32_t size = sizeof(path);

        setenv("ANNIBALE_EXT_ENV", EXT_ENV_FILE, 1);
        if (_NSGetExecutablePath(path, &size) == 0)
            execve(path, *_NSGetArgv(), *_NSGetEnviron());
    }

    install_mercury_hooks();
    _dyld_register_func_for_add_image(mercury_image_callback);

    if (pipe(ends) != 0) return;
    if (pthread_create(&thread, NULL, forward_stderr, (void *)(intptr_t)ends[0]) != 0) {
        close(ends[0]);
        close(ends[1]);
        return;
    }
    pthread_detach(thread);
    dup2(ends[1], STDERR_FILENO);
    close(ends[1]);
    if (getenv("ANNIBALE_EXT_ENV") != NULL)
        fprintf(stderr, "pb26: started again with the extension environment\n");
}


/*
 * Poster snapshots as PNG. PosterUIFoundation writes every snapshot as ATX ("Snapshot-[%@].atx",
 * +[PUIImageOnDiskFormat defaultATX]): ASTC blocks laid out for Apple's GPU. SpringBoard's wallpaper
 * window shows such a snapshot, QuartzCore sends it to backboardd as a block-compressed image, and
 * here its data is empty: SpringBoard asks for a memory entry of 0 bytes (kernel-12377-cmd46-bo34),
 * backboardd answers "CompressedImage port is MACH_PORT_NULL!" and drops the whole commit of the
 * window, the hosted poster scene included. Both ATX formats answer with the PNG one instead; the
 * reader goes by the bytes and not by the file name. PosterUIFoundation is loaded at launch by
 * PosterBoard, SpringBoard and the poster extensions, and otherwise when an image is added.
 */
static id
png_format(id self, SEL cmd)
{
    (void)cmd;
    return ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("png"));
}

static id
png_format_sized(id self, SEL cmd, long block_size, BOOL twiddling)
{
    (void)block_size;
    (void)twiddling;
    return png_format(self, cmd);
}

static void
use_png_snapshots(const struct mach_header *header, intptr_t slide)
{
    static int done;
    Class format = objc_getClass("PUIImageOnDiskFormat");

    (void)header;
    (void)slide;
    if (done || !format) return;
    done = 1;
    method_setImplementation(class_getClassMethod(format, sel_registerName("defaultATX")),
        (IMP)png_format);
    method_setImplementation(class_getClassMethod(format, sel_registerName("atxWithBlockSize:twiddling:")),
        (IMP)png_format_sized);
    fprintf(stderr, "pb26: %s writes poster snapshots as PNG\n", getprogname());
}

__attribute__((constructor)) static void
install_png_snapshots(void)
{
    _dyld_register_func_for_add_image(use_png_snapshots);
}
