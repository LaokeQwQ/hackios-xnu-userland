// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

#ifndef INJECT_STORE26_COMMON_H
#define INJECT_STORE26_COMMON_H

#ifdef RW_STORE_HOST_TEST
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "inject_store26_anisette_util.h"
#include "inject_store26_policy_auth.h"
#include "inject_store26_policy_dd.h"
#include "inject_store26_policy_nac.h"
#include "inject_store26_policy_sync.h"
#else /* !RW_STORE_HOST_TEST */

#import <Foundation/Foundation.h>
#import <Security/Security.h>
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
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "inject_store26_anisette_util.h"

#define SAPD_SIGN_URL "http://127.0.0.1:8099/sign"
#define DEFAULT_STOREFRONT "143465-19,29"

static const char *const kAbsintheRequestsJSON =
    "[{\"criteria\":{\"path\":\"/buyProduct\",\"buyParams\":{\"addFunds\":\"true\"},\"host\":\"buy.itunes.apple.com\"},\"body\":true},"
    "{\"headers\":[\"X-Apple-I-Client-Time\"],\"criteria\":{\"regex\":\"^https://.*-?buy[.]itunes[.]apple[.]com.*/offers/device($|[?].*)\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://.*-?buy[.]itunes[.]apple[.]com/commerce/adoption/eligibility.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://.*-?buy[.]itunes[.]apple[.]com/WebObjects/MZFinance[.]woa/wa((/com[.]apple[.]jingle[.]app[.]finance[.]DirectAction)?)/adopt.*\"},\"body\":false,\"params\":[\"udid\",\"serial-no\"]},"
    "{\"criteria\":{\"regex\":\"^(http|https)://play[.]itunes[.]apple[.]com/WebObjects/MZPlay[.]woa/wa/eligibility/deviceAccountCheck.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://musicstatus[.]itunes[.]apple[.]com/v1/eligibility/deviceAccountCheck.*\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://mzstorekit(-sb)?[.]itunes[.]apple[.]com/inApps/v1/refund.*\"},\"body\":false,\"params\":[\"guid\"]},"
    "{\"criteria\":{\"path\":\"/v1/owl/signToken\",\"host\":\"news-client.apple.com\",\"params\":[\"udid\",\"serial-no\"]},\"body\":true},"
    "{\"criteria\":{\"path\":\"/account/reengagement/token/evaluate\"},\"body\":true},"
    "{\"criteria\":{\"path\":\"/adAttribution/reengagement/token/evaluate\"},\"body\":true},"
    "{\"criteria\":{\"regex\":\"^(http|https)://amp-api[.]apps-marketplace[.]apple[.]com/report/2/xp_app_install\"},\"body\":true}]";

static char g_proc[64] = "unknown";
static NSString *g_storefront = nil;
static bool g_is_appstore = false;
static bool g_is_appstored = false;
static bool g_is_store_proc = false;
static bool g_is_accountsd = false;
static bool g_is_appleaccountd = false;
static bool g_is_preferences = false;
static bool g_is_passd = false;
static bool g_is_itunescloudd = false;
static bool g_is_fp_guard_only = false;
static bool g_is_akd = false;
static bool g_is_mad = false;
static bool g_is_installd = false;
static bool g_is_cdpd = false;
static bool g_is_cloudd = false;
static bool g_is_sbd = false;
static bool g_is_icloud_kc_only = false;
static bool g_is_apsd = false;
static bool g_needs_kc_compat = false;
static bool g_fp_force_probe = false;
static volatile int g_itunescloudd_all_done = 0;
static volatile int g_fp_guard_only_all_done = 0;


#include "inject_store26_policy_auth.h"
#include "inject_store26_policy_dd.h"
#include "inject_store26_policy_nac.h"
#include "inject_store26_policy_sync.h"


#define RW_STORE_CONSOLE_LOG_PRIMARY "/private/var/tmp/store_console.log"
#define RW_STORE_CONSOLE_LOG_FALLBACK "/private/var/mobile/Library/Caches/com.apple.appstored/annibale_store.log"

static int64_t
rw_store_log_get_boot_sec(void)
{
	int mib[2] = { CTL_KERN, KERN_BOOTTIME };
	struct timeval bt;
	size_t sz = sizeof(bt);
	memset(&bt, 0, sizeof(bt));
	if (sysctl(mib, 2, &bt, &sz, NULL, 0) == 0 && bt.tv_sec > 0) {
		return (int64_t)bt.tv_sec;
	}
	return 0;
}

static int
rw_open_retry(const char *path, int flags, mode_t mode)
{
	int fd;
	do {
		fd = open(path, flags, mode);
	} while (fd < 0 && errno == EINTR);
	return fd;
}

static void
rw_store_log_reset_on_boot(void)
{
	if (!g_is_appstored) {
		return;
	}
	static const char *const k_paths[2] = {
		RW_STORE_CONSOLE_LOG_PRIMARY,
		RW_STORE_CONSOLE_LOG_FALLBACK,
	};
	int64_t boot_sec = rw_store_log_get_boot_sec();
	for (size_t i = 0u; i < 2u; i++) {
		/* Open without O_TRUNC first, validate regular file via fstat(fd), then ftruncate(fd, 0). */
		int fd = rw_open_retry(k_paths[i],
		    O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
		if (fd >= 0) {
			struct stat fst;
			bool ok = (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode));
			if (ok) {
				size_t cur_sz = (fst.st_size > 0) ? (size_t)fst.st_size : 0u;
				bool need_trunc = rw_store_log_should_reset_on_init(true,
				    (int64_t)fst.st_mtime, boot_sec, cur_sz, RW_STORE_LOG_MAX_BYTES);
				if (need_trunc) {
					(void)ftruncate(fd, 0);
				}
			}
			close(fd);
			if (ok) {
				return;
			}
		}
	}
}

static pthread_mutex_t g_store_log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_boot_summary_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_store_boot_summary_t g_boot_summary;
static bool g_store_verbose = false;

static void
rw_record_boot_hooks(rw_store_hook_group_t grp, int cnt)
{
	if (cnt <= 0) {
		return;
	}
	pthread_mutex_lock(&g_boot_summary_mu);
	rw_store_boot_summary_record(&g_boot_summary, grp, cnt);
	pthread_mutex_unlock(&g_boot_summary_mu);
}

static size_t
rw_format_boot_hooks(char *out, size_t cap)
{
	pthread_mutex_lock(&g_boot_summary_mu);
	size_t n = rw_store_boot_summary_format(&g_boot_summary, out, cap);
	pthread_mutex_unlock(&g_boot_summary_mu);
	return n;
}

static int64_t
rw_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000L);
}

static void
rw_write_all_fd(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t nw = write(fd, p + off, len - off);
		if (nw < 0 && errno == EINTR) {
			continue;
		}
		if (nw <= 0) {
			break;
		}
		off += (size_t)nw;
	}
}

static void
rw_log_tee_appstored(const char *line, size_t len)
{
	if (!g_is_appstored || line == NULL || len == 0u) {
		return;
	}
	if (len > RW_STORE_LOG_MAX_BYTES) {
		len = RW_STORE_LOG_MAX_BYTES;
	}
	static const char *const k_paths[2] = {
		RW_STORE_CONSOLE_LOG_PRIMARY,
		RW_STORE_CONSOLE_LOG_FALLBACK,
	};
	pthread_mutex_lock(&g_store_log_mu);
	for (size_t i = 0u; i < 2u; i++) {
		int fd = rw_open_retry(k_paths[i], O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
		if (fd < 0) {
			continue;
		}
		struct stat st;
		if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
			close(fd);
			continue;
		}
		size_t cur_sz = (size_t)st.st_size;
		rw_store_log_action_t act = rw_store_log_plan_write(true, cur_sz, len, RW_STORE_LOG_MAX_BYTES);
		if (act == RW_STORE_LOG_APPEND) {
			if (lseek(fd, 0, SEEK_END) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		} else if (act == RW_STORE_LOG_ROTATE_KEEP_TAIL) {
			size_t keep_cap = (len < RW_STORE_LOG_TAIL_KEEP_BYTES)
			    ? (RW_STORE_LOG_TAIL_KEEP_BYTES - len) : 0u;
			size_t read_sz = (cur_sz <= RW_STORE_LOG_MAX_BYTES) ? cur_sz : RW_STORE_LOG_MAX_BYTES;
			off_t read_off = (off_t)(cur_sz - read_sz);
			size_t kept_len = 0u;
			if (keep_cap > 0u && read_sz > 0u) {
				uint8_t *tmp = (uint8_t *)malloc(read_sz);
				if (tmp != NULL) {
					size_t got = 0u;
					while (got < read_sz) {
						ssize_t nr = pread(fd, tmp + got, read_sz - got, read_off + (off_t)got);
						if (nr < 0 && errno == EINTR) continue;
						if (nr <= 0) break;
						got += (size_t)nr;
					}
					if (got > 0u) {
						size_t tail_off = rw_store_log_tail_offset(tmp, got, keep_cap);
						size_t tail_len = got - tail_off;
						size_t written = 0u;
						while (written < tail_len) {
							ssize_t nw = pwrite(fd, tmp + tail_off + written,
							    tail_len - written, (off_t)written);
							if (nw < 0 && errno == EINTR) continue;
							if (nw <= 0) break;
							written += (size_t)nw;
						}
						if (written == tail_len) {
							kept_len = tail_len;
						}
					}
					free(tmp);
				}
			}
			if (ftruncate(fd, (off_t)kept_len) != 0) {
				(void)ftruncate(fd, 0);
				kept_len = 0u;
			}
			if (lseek(fd, (off_t)kept_len, SEEK_SET) >= 0) {
				rw_write_all_fd(fd, line, len);
			}
		}
		close(fd);
		pthread_mutex_unlock(&g_store_log_mu);
		return;
	}
	pthread_mutex_unlock(&g_store_log_mu);
}

static void
rw_log(const char *fmt, ...)
{
	char line[1024];
	va_list ap;
	int n;
	int fd;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}
	if (line[n - 1] != '\n') {
		if (n >= (int)sizeof(line) - 1) {
			line[n - 1] = '\n';
		} else {
			line[n++] = '\n';
			line[n] = '\0';
		}
	}
	fd = rw_open_retry("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		ssize_t wr;
		do {
			wr = write(fd, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		close(fd);
	}
	if (g_is_appstored) {
		rw_log_tee_appstored(line, (size_t)n);
	}
}

static bool
rw_hook_method(const char *cls_name, const char *sel_name, bool is_class_method, IMP replacement, IMP *orig_out)
{
	if (cls_name == NULL || sel_name == NULL || replacement == NULL) {
		return false;
	}
	Class cls = objc_getClass(cls_name);
	SEL sel = sel_registerName(sel_name);
	Method m;

	if (cls == Nil) {
		return false;
	}
	if (is_class_method) {
		m = class_getClassMethod(cls, sel);
		if (m == NULL) {
			return false;
		}
		IMP cur = method_getImplementation(m);
		if (cur == replacement) {
			return true;
		}
		Class meta = object_getClass((id)cls);
		if (meta == Nil) {
			return false;
		}
		Class super_meta = class_getSuperclass(meta);
		if (super_meta != Nil && class_getInstanceMethod(super_meta, sel) == m) {
			/* Do not mutate superclass method directly; add on subclass metaclass */
			if (orig_out != NULL) {
				__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
			}
			return class_addMethod(meta, sel, replacement, method_getTypeEncoding(m));
		}
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
		}
		method_setImplementation(m, replacement);
		return true;
	}
	m = class_getInstanceMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	IMP cur = method_getImplementation(m);
	if (cur == replacement) {
		return true;
	}
	Class super_cls = class_getSuperclass(cls);
	if (super_cls != Nil && class_getInstanceMethod(super_cls, sel) == m) {
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
		}
		return class_addMethod(cls, sel, replacement, method_getTypeEncoding(m));
	}
	if (orig_out != NULL) {
		__atomic_store_n(orig_out, cur, __ATOMIC_RELEASE);
	}
	method_setImplementation(m, replacement);
	return true;
}


static bool
rw_roothide_jbroot_name_valid(const char *name)
{
	if (name == NULL || strncmp(name, ".jbroot-", 8) != 0) {
		return false;
	}
	uint64_t val = 0;
	for (size_t i = 0; i < 16u; i++) {
		unsigned char c = (unsigned char)name[8u + i];
		unsigned int nib;
		if (c >= '0' && c <= '9') nib = (unsigned int)(c - '0');
		else if (c >= 'a' && c <= 'f') nib = (unsigned int)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') nib = (unsigned int)(c - 'A' + 10);
		else return false;
		val = (val << 4) | nib;
	}
	if (name[24] != '\0' || val == 0) {
		return false;
	}
	uint8_t check = 0;
	for (int shift = 8; shift < 64; shift += 8) {
		check ^= (uint8_t)(val >> shift);
	}
	return check == (uint8_t)val;
}

static void *
rw_dlopen_roothide_hooklib(void)
{
	static const char k_parent[] = "/private/var/containers/Bundle/Application";
	static const char *const k_rels[] = {
		"usr/lib/libellekit.dylib",
		"usr/lib/libsubstrate.dylib",
		"Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
	};
	int dfd = rw_open_retry(k_parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
	if (dfd < 0) {
		return NULL;
	}
	DIR *dir = fdopendir(dfd);
	if (dir == NULL) {
		close(dfd);
		return NULL;
	}
	void *handle = NULL;
	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (!rw_roothide_jbroot_name_valid(de->d_name)) {
			continue;
		}
		struct stat st;
		if (fstatat(dirfd(dir), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) {
			continue;
		}
		for (size_t i = 0u; i < sizeof(k_rels) / sizeof(k_rels[0]); i++) {
			char cand[512];
			int n = snprintf(cand, sizeof(cand), "%s/%s/%s", k_parent, de->d_name, k_rels[i]);
			if (n > 0 && (size_t)n < sizeof(cand)) {
				handle = dlopen(cand, RTLD_NOW | RTLD_LOCAL);
				if (handle != NULL) {
					break;
				}
			}
		}
		if (handle != NULL) {
			break;
		}
	}
	closedir(dir);
	return handle;
}

#endif /* RW_STORE_HOST_TEST */

#endif /* INJECT_STORE26_COMMON_H */
