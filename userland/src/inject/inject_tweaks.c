/*
 * libannibale-tweaks.dylib: the tweak loader of this port.
 *
 * A tweak is a dylib that a package manager put in /var/jb/usr/lib/TweakInject, beside a property
 * list of the same name whose Filter says which programs it belongs in. Something has to be inside
 * every program to read that directory and open the tweaks that name it; on a jailbroken phone the
 * jailbreak's own hook does it, and ElleKit ships one (ellekit/libinjector.dylib). That one opens
 * here but loads nothing and says nothing about why, so this is ours, which says what it does.
 *
 * ElleKit is still what does the work a tweak asks for: the tweaks link against
 * /var/jb/usr/lib/libsubstrate.dylib (libhooker, CydiaSubstrate), which is ElleKit's libellekit,
 * and that is the engine that replaces functions and methods. Only the finding and opening is ours.
 *
 * It goes into a program either as the one library the kernel inserts (etc/inject.conf, see
 * src/init.c) or because a library of ours that is already there opens it (src/inject_sb.c does,
 * for SpringBoard). Loading it twice is harmless: the second time does nothing.
 *
 * A Filter says any of:
 *   Bundles               the identifier of the program's main bundle (com.apple.springboard)
 *   Executables           the file name of the program (SpringBoard)
 *   Classes               an Objective-C class the program has
 *   CoreFoundationVersion [min] or [min, max) mandatory version gate
 * Matching follows Cydia Substrate / ElleKit rules: by default (no Mode or "All"), every specified
 * target category must match (AND); with Mode = "Any", any matching target category suffices (OR).
 * A Filter dict with no target categories fails closed. A list with no Filter key at all belongs
 * in every non-denylisted program, as it does on a phone.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "annibale_safemode.h"
#include "annibale_settings_core.h"
#include "annibale_tweak_filter.h"

/*
 * Both places a package may put a tweak: the one ElleKit uses now, and the one Cydia Substrate used,
 * which is a symbolic link to it on a phone -- but a package unpacked on this machine can leave it a
 * real directory, and some packages still write there. Looking in both costs nothing.
 */
static const char *const tweak_dirs[] = {
	"/var/jb/usr/lib/TweakInject",
	"/var/jb/Library/MobileSubstrate/DynamicLibraries",
};

static void
say(const char *format, ...)
{
	char line[512];
	va_list args;
	int n, fd;

	va_start(args, format);
	n = vsnprintf(line, sizeof(line), format, args);
	va_end(args);
	if (n <= 0) {
		return;
	}
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		(void)write(fd, line, (size_t)(n < (int)sizeof(line) ? n : (int)sizeof(line) - 1));
		close(fd);
	}
}

/* The name this program was started as, and its bundle identifier when it has one yet. */
static const char *
executable_name(void)
{
	static char path[1024];
	uint32_t size = sizeof(path);
	char *slash;

	if (_NSGetExecutablePath(path, &size) != 0) {
		return NULL;
	}
	slash = strrchr(path, '/');
	return slash != NULL ? slash + 1 : path;
}

static bool
bundle_identifier(char *out, size_t size)
{
	CFBundleRef bundle = CFBundleGetMainBundle();
	CFStringRef identifier;

	if (bundle == NULL) {
		return false;
	}
	identifier = CFBundleGetIdentifier(bundle);
	return identifier != NULL && CFStringGetCString(identifier, out, (CFIndex)size, kCFStringEncodingUTF8);
}

static bool
objc_class_exists(const char *cls_name, void *ctx)
{
	(void)ctx;
	return cls_name != NULL && objc_getClass(cls_name) != NULL;
}

/* Whether the list at `path` names this program. */
static bool
wanted_here(const char *path, const char *name, const char *identifier)
{
	CFPropertyListRef plist;
	CFDataRef data;
	bool wanted;
	int fd;
	uint8_t buffer[65536];
	size_t got = 0;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		return false;
	}
	while (got < sizeof(buffer)) {
		ssize_t r = read(fd, buffer + got, sizeof(buffer) - got);
		if (r < 0) {
			if (errno == EINTR) {
				continue;
			}
			close(fd);
			return false;
		}
		if (r == 0) {
			break;
		}
		got += (size_t)r;
	}
	uint8_t extra = 0;
	bool too_large = (got == sizeof(buffer) && read(fd, &extra, 1) > 0);
	close(fd);
	if (got == 0 || too_large) {
		return false;
	}
	data = CFDataCreate(NULL, buffer, (CFIndex)got);
	if (data == NULL) {
		return false;
	}
	plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		if (plist != NULL) {
			CFRelease(plist);
		}
		say("annibale: tweaks: %s is not a property list\n", path);
		return false;
	}
	wanted = ann_tweak_filter_match_plist((CFDictionaryRef)plist, name, identifier,
	    kCFCoreFoundationVersionNumber, objc_class_exists, NULL);
	CFRelease(plist);
	return wanted;
}

static bool
settingsd_rpc(const char *cmd, char *reply, size_t reply_cap)
{
	if (reply != NULL && reply_cap > 0) {
		reply[0] = '\0';
	}
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		return false;
	}
	struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ANN_SETTINGS_SOCK_DEFAULT);
	addr.sun_len = (unsigned char)sizeof(addr);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return false;
	}
	char wire[320];
	int n = snprintf(wire, sizeof(wire), "%s\n", cmd);
	if (n <= 0 || (size_t)n >= sizeof(wire) || write(fd, wire, (size_t)n) != n) {
		close(fd);
		return false;
	}
	if (reply != NULL && reply_cap > 1) {
		ssize_t r = read(fd, reply, reply_cap - 1);
		if (r > 0) {
			reply[r] = '\0';
		}
	}
	close(fd);
	return true;
}

static bool
tweaks_allowed_for_process(const char *name)
{
	if (ann_sm_is_process_denylisted(name)) {
		return false;
	}
	char bootargs[2048];
	size_t blen = sizeof(bootargs) - 1;
	memset(bootargs, 0, sizeof(bootargs));
	if (sysctlbyname("kern.bootargs", bootargs, &blen, NULL, 0) == 0) {
		bool boot_sm = false;
		ann_sm_parse_bootargs(bootargs, &boot_sm, NULL);
		if (boot_sm) {
			say("annibale: tweaks: skipped %s (boot safemode)\n", name);
			return false;
		}
	}
	if (access(ANN_JB_FLAG_DEFAULT, F_OK) != 0 ||
	    access(ANN_TWEAKS_FLAG_DEFAULT, F_OK) != 0) {
		return false;
	}
	if (access("/var/jb/" ANN_JB_INJECTOR_REL, R_OK) != 0) {
		return false;
	}
	if (access(ANN_SM_ACTIVE_FILE_DEFAULT, F_OK) == 0) {
		say("annibale: tweaks: skipped %s (crash-loop safemode active)\n", name);
		return false;
	}
	return true;
}

static void
load_the_tweaks(void)
{
	char identifier[256];
	const char *name = executable_name();
	if (!tweaks_allowed_for_process(name)) {
		return;
	}
	bool is_sb = (name != NULL && strcmp(name, "SpringBoard") == 0);
	bool sb_boot_recorded = false;
	const char *who = bundle_identifier(identifier, sizeof(identifier)) ? identifier : NULL;
	int opened = 0, tried = 0;

	for (unsigned d = 0; d < sizeof(tweak_dirs) / sizeof(tweak_dirs[0]); d++) {
		const char *where = tweak_dirs[d];
		struct dirent *entry;
		struct stat st;
		DIR *dir;

		/* the second is usually a link to the first: then it is the same directory, done already */
		if (d > 0 && lstat(where, &st) == 0 && S_ISLNK(st.st_mode)) {
			continue;
		}
		dir = opendir(where);
		if (dir == NULL) {
			continue;                       /* no prefix, or no tweaks in it */
		}
		while ((entry = readdir(dir)) != NULL) {
			char plist[1024], dylib[1024];
			size_t length = strlen(entry->d_name);

			if (length < 7 || strcmp(entry->d_name + length - 6, ".plist") != 0) {
				continue;
			}
			snprintf(plist, sizeof(plist), "%s/%s", where, entry->d_name);
			snprintf(dylib, sizeof(dylib), "%s/%.*s.dylib", where, (int)(length - 6), entry->d_name);
			if (!wanted_here(plist, name, who)) {
				continue;
			}
			if (is_sb && !sb_boot_recorded) {
				char cmd[64], reply[256];
				sb_boot_recorded = true;
				snprintf(cmd, sizeof(cmd), "SM_SB_BOOT %ld", (long)getpid());
				if (settingsd_rpc(cmd, reply, sizeof(reply)) &&
				    (strstr(reply, "tripped=1") != NULL || strstr(reply, "active=1") != NULL)) {
					say("annibale: tweaks: SpringBoard crash-loop safemode engaged\n");
					closedir(dir);
					return;
				}
			}
			tried++;
			if (is_sb) {
				char cmd[256];
				snprintf(cmd, sizeof(cmd), "SM_SB_LOADING %.*s.dylib", (int)(length - 6), entry->d_name);
				(void)settingsd_rpc(cmd, NULL, 0);
			}
			if (dlopen(dylib, RTLD_NOW | RTLD_GLOBAL) != NULL) {
				opened++;
				say("annibale: tweaks: %s\n", dylib);
			} else {
				say("annibale: tweaks: %s: %s\n", dylib, dlerror());
			}
			if (is_sb) {
				(void)settingsd_rpc("SM_SB_LOADED", NULL, 0);
			}
		}
		closedir(dir);
	}
	if (is_sb && sb_boot_recorded) {
		pid_t sb_pid = getpid();
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)ANN_SM_STABLE_UPTIME_SEC * NSEC_PER_SEC),
		    dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
			char cmd[64];
			snprintf(cmd, sizeof(cmd), "SM_SB_STABLE %ld", (long)sb_pid);
			(void)settingsd_rpc(cmd, NULL, 0);
		});
	}
	if (tried > 0) {
		say("annibale: tweaks: %s (%s): %d of %d opened\n", name != NULL ? name : "?",
		    who != NULL ? who : "no bundle", opened, tried);
	}
}

__attribute__((constructor))
static void
annibale_tweaks_init(void)
{
	static bool done;

	if (done) {
		return;
	}
	done = true;
	load_the_tweaks();
}
