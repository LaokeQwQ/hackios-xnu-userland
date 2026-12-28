/*
 * annibale_safemode.c - Implementation of two-layer Safe Mode, 19-process
 * tweak denylist, opt-in rootless /var/jb & tweaks_enabled state management,
 * masked device serial formatting, and sanitized .ips crash-log preview.
 *
 * Pure POSIX/C11 with atomic O_CREAT|O_EXCL|O_NOFOLLOW file writes so every
 * code path is verified under host ASan+UBSan tests and iPhoneOS arm64e.
 */
#include "annibale_safemode.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* --- Helpers --- */

static int
ensure_parent_dir(const char *path)
{
	const char *slash = strrchr(path, '/');
	if (slash == NULL || slash == path) {
		return 0;
	}
	char dir[512];
	size_t dlen = (size_t)(slash - path);
	if (dlen >= sizeof(dir)) {
		return ENAMETOOLONG;
	}
	memcpy(dir, path, dlen);
	dir[dlen] = '\0';
	if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
		return errno;
	}
	return 0;
}

static int
atomic_write_text(const char *path, const char *content, size_t len, mode_t mode)
{
	if (path == NULL || path[0] != '/' || content == NULL) {
		return EINVAL;
	}
	int rc = ensure_parent_dir(path);
	if (rc != 0) {
		return rc;
	}
	struct stat lst;
	if (lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
		return ELOOP;
	}

	char tmp[576];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
	if (n < 0 || (size_t)n >= sizeof(tmp)) {
		return ENAMETOOLONG;
	}
	(void)unlink(tmp);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
	if (fd < 0) {
		return errno;
	}
	size_t off = 0;
	int err = 0;
	while (off < len) {
		ssize_t w = write(fd, content + off, len - off);
		if (w < 0) {
			if (errno == EINTR) {
				continue;
			}
			err = errno;
			break;
		}
		off += (size_t)w;
	}
	if (err == 0 && fsync(fd) != 0) {
		err = errno;
	}
	close(fd);
	if (err != 0) {
		(void)unlink(tmp);
		return err;
	}
	(void)chmod(tmp, mode);
	if (rename(tmp, path) != 0) {
		err = errno;
		(void)unlink(tmp);
		return err;
	}
	return 0;
}

static int
read_small_file(const char *path, char *buf, size_t cap, size_t *out_len)
{
	if (path == NULL || buf == NULL || cap < 2) {
		return EINVAL;
	}
	int fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0) {
		return errno;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		int err = errno;
		close(fd);
		return err;
	}
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		return EINVAL;
	}
	size_t pos = 0;
	while (pos + 1 < cap) {
		ssize_t r = read(fd, buf + pos, cap - 1 - pos);
		if (r < 0) {
			if (errno == EINTR) {
				continue;
			}
			int err = errno;
			close(fd);
			return err;
		}
		if (r == 0) {
			break;
		}
		pos += (size_t)r;
	}
	close(fd);
	buf[pos] = '\0';
	if (out_len != NULL) {
		*out_len = pos;
	}
	return 0;
}

static bool
parse_i64(const char *s, int64_t *out)
{
	if (s == NULL || *s == '\0') {
		return false;
	}
	char *end = NULL;
	errno = 0;
	long long v = strtoll(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0') {
		return false;
	}
	*out = (int64_t)v;
	return true;
}

static void
sanitize_tweak_token(const char *in, char *out, size_t cap)
{
	if (out == NULL || cap == 0) {
		return;
	}
	out[0] = '\0';
	if (in == NULL) {
		return;
	}
	const char *base = strrchr(in, '/');
	const char *p = (base != NULL) ? base + 1 : in;
	size_t pos = 0;
	while (*p != '\0' && pos + 1 < cap) {
		unsigned char c = (unsigned char)*p++;
		if (isalnum(c) || c == '.' || c == '_' || c == '-' || c == '+') {
			out[pos++] = (char)c;
		}
	}
	out[pos] = '\0';
}

/* --- A. Boot Safe Mode Token Parser --- */

void
ann_sm_parse_bootargs(const char *bootargs, bool *out_safemode, bool *out_safe_gfx)
{
	bool sm = false;
	bool gfx = false;
	if (bootargs != NULL) {
		const char *p = bootargs;
		while (*p != '\0') {
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
				p++;
			}
			if (*p == '\0') {
				break;
			}
			const char *start = p;
			while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
				p++;
			}
			size_t len = (size_t)(p - start);
			if (len == 19 && memcmp(start, "annibale_safemode=1", 19) == 0) {
				sm = true;
			} else if (len == 19 && memcmp(start, "annibale_safemode=0", 19) == 0) {
				sm = false;
			} else if (len == 19 && memcmp(start, "annibale_safe_gfx=1", 19) == 0) {
				gfx = true;
			} else if (len == 19 && memcmp(start, "annibale_safe_gfx=0", 19) == 0) {
				gfx = false;
			}
		}
	}
	if (out_safemode != NULL) {
		*out_safemode = sm;
	}
	if (out_safe_gfx != NULL) {
		*out_safe_gfx = gfx;
	}
}

/* --- B. 21-Process Hard System Denylist (Design §3.2) --- */

static const char *const kProcessDenylist[] = {
	"launchd",
	"xpcproxy",
	"annibale-settingsd",
	"annibale-jpegd",
	"annibale-bootstrap",
	"trollstorehelper",
	"AnnibaleControl",
	"input26-service",
	"orientd",
	"annsh",
	"backboardd",
	"WindowServer",
	"CommCenter",
	"bluetoothd",
	"wifid",
	"securityd",
	"containermanagerd",
	"lsd",
	"installd",
	"mobileactivationd",
	"sapd",
};

bool
ann_sm_is_process_denylisted(const char *proc_name)
{
	if (proc_name == NULL || proc_name[0] == '\0') {
		return true; /* fail closed when executable name is unknown */
	}
	const char *base = strrchr(proc_name, '/');
	const char *name = (base != NULL) ? base + 1 : proc_name;
	for (size_t i = 0; i < sizeof(kProcessDenylist) / sizeof(kProcessDenylist[0]); i++) {
		if (strcmp(name, kProcessDenylist[i]) == 0) {
			return true;
		}
	}
	return false;
}

/* --- C. SpringBoard Crash-Loop Safe Mode State Machine --- */

struct sm_boot_state {
	int64_t window_start_sec;
	int64_t last_boot_sec;
	int32_t last_pid;
	uint32_t consecutive_crashes;
	bool boot_in_progress;
	char loading_tweak[128];
	char loaded_tweaks[512];
};

static void
load_boot_state(const char *state_path, struct sm_boot_state *st)
{
	memset(st, 0, sizeof(*st));
	char buf[2048];
	if (read_small_file(state_path, buf, sizeof(buf), NULL) != 0) {
		return;
	}
	char *p = buf;
	while (*p != '\0') {
		char *nl = strchr(p, '\n');
		if (nl != NULL) {
			*nl = '\0';
		}
		char *eq = strchr(p, '=');
		if (eq != NULL) {
			*eq = '\0';
			const char *k = p;
			const char *v = eq + 1;
			int64_t iv = 0;
			if (strcmp(k, "window_start") == 0 && parse_i64(v, &iv)) {
				st->window_start_sec = iv;
			} else if (strcmp(k, "last_boot") == 0 && parse_i64(v, &iv)) {
				st->last_boot_sec = iv;
			} else if (strcmp(k, "last_pid") == 0 && parse_i64(v, &iv)) {
				st->last_pid = (int32_t)iv;
			} else if (strcmp(k, "crashes") == 0 && parse_i64(v, &iv) && iv >= 0 && iv <= 1000) {
				st->consecutive_crashes = (uint32_t)iv;
			} else if (strcmp(k, "in_progress") == 0 && parse_i64(v, &iv)) {
				st->boot_in_progress = (iv != 0);
			} else if (strcmp(k, "loading_tweak") == 0) {
				sanitize_tweak_token(v, st->loading_tweak, sizeof(st->loading_tweak));
			} else if (strcmp(k, "loaded_tweaks") == 0) {
				snprintf(st->loaded_tweaks, sizeof(st->loaded_tweaks), "%s", v);
			}
		}
		if (nl == NULL) {
			break;
		}
		p = nl + 1;
	}
}

static int
save_boot_state(const char *state_path, const struct sm_boot_state *st)
{
	char buf[2048];
	int n = snprintf(buf, sizeof(buf),
	    "window_start=%lld\n"
	    "last_boot=%lld\n"
	    "last_pid=%d\n"
	    "crashes=%u\n"
	    "in_progress=%d\n"
	    "loading_tweak=%s\n"
	    "loaded_tweaks=%s\n",
	    (long long)st->window_start_sec,
	    (long long)st->last_boot_sec,
	    st->last_pid,
	    st->consecutive_crashes,
	    st->boot_in_progress ? 1 : 0,
	    st->loading_tweak,
	    st->loaded_tweaks);
	if (n < 0 || (size_t)n >= sizeof(buf)) {
		return EOVERFLOW;
	}
	return atomic_write_text(state_path, buf, (size_t)n, 0644);
}

static int
save_active_info(const char *active_path, const struct ann_sm_active_info *info)
{
	char buf[1024];
	int n = snprintf(buf, sizeof(buf),
	    "triggered=%lld\n"
	    "crashes=%u\n"
	    "culprit=%s\n"
	    "candidates=%s\n",
	    (long long)info->triggered_sec,
	    info->crash_count,
	    info->culprit,
	    info->candidates);
	if (n < 0 || (size_t)n >= sizeof(buf)) {
		return EOVERFLOW;
	}
	return atomic_write_text(active_path, buf, (size_t)n, 0644);
}

bool
ann_sm_read_active(const char *active_path, struct ann_sm_active_info *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (active_path == NULL) {
		return false;
	}
	char buf[1024];
	if (read_small_file(active_path, buf, sizeof(buf), NULL) != 0) {
		return false;
	}
	if (out == NULL) {
		return true;
	}
	out->active = true;
	char *p = buf;
	while (*p != '\0') {
		char *nl = strchr(p, '\n');
		if (nl != NULL) {
			*nl = '\0';
		}
		char *eq = strchr(p, '=');
		if (eq != NULL) {
			*eq = '\0';
			const char *k = p;
			const char *v = eq + 1;
			int64_t iv = 0;
			if (strcmp(k, "triggered") == 0 && parse_i64(v, &iv)) {
				out->triggered_sec = iv;
			} else if (strcmp(k, "crashes") == 0 && parse_i64(v, &iv) && iv >= 0 && iv <= 1000) {
				out->crash_count = (uint32_t)iv;
			} else if (strcmp(k, "culprit") == 0) {
				sanitize_tweak_token(v, out->culprit, sizeof(out->culprit));
			} else if (strcmp(k, "candidates") == 0) {
				snprintf(out->candidates, sizeof(out->candidates), "%s", v);
			}
		}
		if (nl == NULL) {
			break;
		}
		p = nl + 1;
	}
	return true;
}

int
ann_sm_on_sb_boot(const char *state_path, const char *active_path,
    int64_t now_sec, int32_t pid, bool *out_tripped, struct ann_sm_active_info *out_active)
{
	if (out_tripped != NULL) {
		*out_tripped = false;
	}
	if (out_active != NULL) {
		memset(out_active, 0, sizeof(*out_active));
	}
	if (state_path == NULL || active_path == NULL || now_sec <= 0) {
		return EINVAL;
	}
	if (ann_sm_read_active(active_path, out_active)) {
		return 0;
	}

	struct sm_boot_state st;
	load_boot_state(state_path, &st);

	if (st.boot_in_progress) {
		/* Previous SpringBoard boot never survived to the 20 s stable mark. */
		bool in_window = (st.window_start_sec > 0 && now_sec >= st.window_start_sec &&
		    (now_sec - st.window_start_sec) <= ANN_SM_CRASH_WINDOW_SEC);
		if (in_window) {
			st.consecutive_crashes++;
		} else {
			st.window_start_sec = (st.last_boot_sec > 0 && now_sec >= st.last_boot_sec &&
			    (now_sec - st.last_boot_sec) <= ANN_SM_CRASH_WINDOW_SEC)
			    ? st.last_boot_sec : now_sec;
			st.consecutive_crashes = 1;
		}

		if (st.consecutive_crashes >= ANN_SM_CRASH_THRESHOLD) {
			struct ann_sm_active_info act;
			memset(&act, 0, sizeof(act));
			act.active = true;
			act.triggered_sec = now_sec;
			act.crash_count = st.consecutive_crashes;
			snprintf(act.culprit, sizeof(act.culprit), "%s", st.loading_tweak);
			snprintf(act.candidates, sizeof(act.candidates), "%s", st.loaded_tweaks);
			int arc = save_active_info(active_path, &act);
			if (arc != 0) {
				return arc;
			}
			st.boot_in_progress = false;
			st.last_boot_sec = now_sec;
			st.last_pid = pid;
			(void)save_boot_state(state_path, &st);
			if (out_tripped != NULL) {
				*out_tripped = true;
			}
			if (out_active != NULL) {
				*out_active = act;
			}
			return 0;
		}
	} else {
		if (st.window_start_sec == 0 || now_sec < st.window_start_sec ||
		    (now_sec - st.window_start_sec) > ANN_SM_CRASH_WINDOW_SEC) {
			st.window_start_sec = now_sec;
			st.consecutive_crashes = 0;
		}
	}

	st.boot_in_progress = true;
	st.last_boot_sec = now_sec;
	st.last_pid = pid;
	st.loading_tweak[0] = '\0';
	st.loaded_tweaks[0] = '\0';
	return save_boot_state(state_path, &st);
}

static bool
csv_contains(const char *csv, const char *tok)
{
	size_t tlen = strlen(tok);
	if (tlen == 0) {
		return true;
	}
	const char *p = csv;
	while (*p != '\0') {
		const char *comma = strchr(p, ',');
		size_t len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
		if (len == tlen && memcmp(p, tok, tlen) == 0) {
			return true;
		}
		if (comma == NULL) {
			break;
		}
		p = comma + 1;
	}
	return false;
}

int
ann_sm_on_sb_loading(const char *state_path, const char *tweak_name)
{
	if (state_path == NULL || tweak_name == NULL) {
		return EINVAL;
	}
	char clean[128];
	sanitize_tweak_token(tweak_name, clean, sizeof(clean));
	if (clean[0] == '\0') {
		return EINVAL;
	}
	struct sm_boot_state st;
	load_boot_state(state_path, &st);
	snprintf(st.loading_tweak, sizeof(st.loading_tweak), "%s", clean);
	if (!csv_contains(st.loaded_tweaks, clean)) {
		size_t cur = strlen(st.loaded_tweaks);
		size_t add = strlen(clean) + (cur > 0 ? 1 : 0);
		if (cur + add < sizeof(st.loaded_tweaks)) {
			if (cur > 0) {
				st.loaded_tweaks[cur++] = ',';
			}
			memcpy(st.loaded_tweaks + cur, clean, strlen(clean) + 1);
		}
	}
	return save_boot_state(state_path, &st);
}

int
ann_sm_on_sb_loaded_ok(const char *state_path)
{
	if (state_path == NULL) {
		return EINVAL;
	}
	struct sm_boot_state st;
	load_boot_state(state_path, &st);
	st.loading_tweak[0] = '\0';
	return save_boot_state(state_path, &st);
}

int
ann_sm_on_sb_stable(const char *state_path, int64_t now_sec, int32_t pid)
{
	if (state_path == NULL || now_sec <= 0) {
		return EINVAL;
	}
	struct sm_boot_state st;
	load_boot_state(state_path, &st);
	if (st.last_pid > 0 && pid > 0 && pid != st.last_pid) {
		return 0; /* stale timer from an older SpringBoard instance */
	}
	if (st.last_boot_sec > 0 && now_sec < st.last_boot_sec + ANN_SM_STABLE_UPTIME_SEC) {
		return EAGAIN;
	}
	st.boot_in_progress = false;
	st.consecutive_crashes = 0;
	st.window_start_sec = 0;
	st.loading_tweak[0] = '\0';
	return save_boot_state(state_path, &st);
}

int
ann_sm_clear_active(const char *active_path, const char *state_path)
{
	int err = 0;
	if (active_path != NULL && unlink(active_path) != 0 && errno != ENOENT) {
		err = errno;
	}
	if (state_path != NULL && unlink(state_path) != 0 && errno != ENOENT && err == 0) {
		err = errno;
	}
	return err;
}

/* --- D. Opt-In Rootless /var/jb & Separate Tweaks Flag Manager --- */

void
ann_jb_paths_init_default(struct ann_jb_paths *paths)
{
	if (paths == NULL) {
		return;
	}
	memset(paths, 0, sizeof(*paths));
	snprintf(paths->store_dir, sizeof(paths->store_dir), "%s", ANN_JB_STORE_DIR_DEFAULT);
	snprintf(paths->jb_link, sizeof(paths->jb_link), "%s", ANN_JB_LINK_DEFAULT);
	snprintf(paths->jb_flag, sizeof(paths->jb_flag), "%s", ANN_JB_FLAG_DEFAULT);
	snprintf(paths->tweaks_flag, sizeof(paths->tweaks_flag), "%s", ANN_TWEAKS_FLAG_DEFAULT);
}

static bool
is_regular_file(const char *path)
{
	struct stat st;
	return path != NULL && lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int
open_store_parent(const struct ann_jb_paths *paths, const char **name)
{
	const char *slash = strrchr(paths->store_dir, '/');
	if (paths->store_dir[0] != '/' || slash == paths->store_dir || strcmp(slash + 1, "procursus") != 0) {
		errno = EINVAL;
		return -1;
	}
	char parent[sizeof(paths->store_dir)];
	size_t n = (size_t)(slash - paths->store_dir);
	memcpy(parent, paths->store_dir, n);
	parent[n] = '\0';
	*name = slash + 1;
	return open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* Only the importer publishes the version marker. A pre-existing dpkg database
 * alone cannot establish ownership for activation or removal. */
static int
open_managed_prefix(const struct ann_jb_paths *paths, bool staging, enum ann_jb_layout *layout)
{
	const char *name;
	int parent = open_store_parent(paths, &name);
	if (parent < 0) return -1;
	struct stat st;
	if (fstat(parent, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) {
		close(parent);
		errno = EACCES;
		return -1;
	}
	int fd = openat(parent, staging ? "procursus.new" : name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	int err = errno;
	close(parent);
	if (fd < 0) {
		errno = err;
		return -1;
	}
	int marker = openat(fd, ".annibale-bootstrap", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	char version[3];
	bool managed = marker >= 0 && !fstat(fd, &st) && st.st_uid == geteuid() && !(st.st_mode & 0022) &&
	    !fstat(marker, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 0022) &&
	    st.st_nlink == 1 && read(marker, version, sizeof(version)) == 2 && version[1] == '\n' && version[0] >= '1' && version[0] <= '3';
	if (marker >= 0) close(marker);
	if (!managed) {
		close(fd);
		errno = EEXIST;
		return -1;
	}
	if (layout) *layout = (enum ann_jb_layout)(version[0] - '0');
	return fd;
}

static int
jb_store_status(const struct ann_jb_paths *paths, enum ann_jb_layout *layout)
{
	int fd = open_managed_prefix(paths, false, layout);
	if (fd < 0) return errno;
	struct stat st;
	const char *const dirs[] = { "Library", "dpkg" };
	for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		int next = openat(fd, dirs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		close(fd);
		if (next < 0) return EIO;
		fd = next;
	}
	bool present = fstatat(fd, "status", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
	close(fd);
	return present ? 0 : EIO;
}

static int
jb_link_status(const struct ann_jb_paths *paths)
{
	char target[sizeof(paths->store_dir)];
	ssize_t n = readlink(paths->jb_link, target, sizeof(target));
	if (n < 0) {
		return errno == EINVAL ? EEXIST : errno;
	}
	return (size_t)n == strlen(paths->store_dir) && memcmp(target, paths->store_dir, (size_t)n) == 0 ? 0 : EEXIST;
}

static bool
injector_readable(const struct ann_jb_paths *paths)
{
	char p[640];
	int n = snprintf(p, sizeof(p), "%s/%s", paths->store_dir, ANN_JB_INJECTOR_REL);
	if (n < 0 || (size_t)n >= sizeof(p)) {
		return false;
	}
	struct stat st;
	return stat(p, &st) == 0 && S_ISREG(st.st_mode) && access(p, R_OK) == 0;
}

static uint32_t
count_installed_tweaks(const struct ann_jb_paths *paths)
{
	const char *rels[2] = { ANN_JB_TWEAKS_DIR_REL, ANN_JB_SUBSTRATE_DIR_REL };
	char seen[128][128];
	size_t nseen = 0;
	uint32_t count = 0;

	for (size_t d = 0; d < 2; d++) {
		char p[640];
		int n = snprintf(p, sizeof(p), "%s/%s", paths->store_dir, rels[d]);
		if (n < 0 || (size_t)n >= sizeof(p)) {
			continue;
		}
		struct stat dst;
		if (d > 0 && lstat(p, &dst) == 0 && S_ISLNK(dst.st_mode)) {
			continue; /* symlink to TweakInject: avoid double counting */
		}
		DIR *dir = opendir(p);
		if (dir == NULL) {
			continue;
		}
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			size_t len = strlen(de->d_name);
			if (len < 7 || strcmp(de->d_name + len - 6, ".plist") != 0) {
				continue;
			}
			size_t stem_len = len - 6;
			char dylib[768];
			int dn = snprintf(dylib, sizeof(dylib), "%s/%.*s.dylib",
			    p, (int)stem_len, de->d_name);
			if (dn < 0 || (size_t)dn >= sizeof(dylib)) {
				continue;
			}
			struct stat st;
			if (stat(dylib, &st) != 0 || !S_ISREG(st.st_mode)) {
				continue;
			}
			if (stem_len < sizeof(seen[0])) {
				bool dup = false;
				for (size_t i = 0; i < nseen; i++) {
					if (strlen(seen[i]) == stem_len &&
					    memcmp(seen[i], de->d_name, stem_len) == 0) {
						dup = true;
						break;
					}
				}
				if (dup) {
					continue;
				}
				if (nseen < sizeof(seen) / sizeof(seen[0])) {
					memcpy(seen[nseen], de->d_name, stem_len);
					seen[nseen][stem_len] = '\0';
					nseen++;
				}
			}
			count++;
		}
		closedir(dir);
	}
	return count;
}

/* System /bin links must never resolve through an unrelated /var/jb. */
static int
sileo_commands(const struct ann_jb_paths *paths, bool enable)
{
	const char *name;
	int fd = open_store_parent(paths, &name);
	if (fd < 0) return !enable && errno == ENOENT ? 0 : errno;
	struct stat st;
	int rc = 0;
	const char link[] = "sileo-bin", target[] = "procursus/usr/bin";
	char buf[sizeof(target)];
	if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) rc = EACCES;
	else {
		ssize_t n = readlinkat(fd, link, buf, sizeof(buf));
		if (n < 0 && errno == ENOENT) {
			if (enable && symlinkat(target, fd, link)) rc = errno;
		} else if (n != sizeof(target) - 1 || memcmp(buf, target, sizeof(target) - 1)) rc = EEXIST;
		else if (!enable && unlinkat(fd, link, 0)) rc = errno;
	}
	close(fd);
	return rc;
}

static int
unlink_jb_symlink_only(const struct ann_jb_paths *paths)
{
	int undo = sileo_commands(paths, false);
	if (undo) return undo;
	/* A pre-existing installation owns its own prefix, even on a normal boot. */
	int rc = jb_link_status(paths);
	if (rc != 0) {
		return (rc == ENOENT || rc == EEXIST) ? 0 : rc;
	}
	int fd = open_managed_prefix(paths, false, NULL);
	if (fd < 0) return EEXIST;
	close(fd);
	return unlink(paths->jb_link) == 0 ? 0 : errno;
}

static int
link_jb_symlink(const struct ann_jb_paths *paths, bool *created)
{
	enum ann_jb_layout layout;
	int status = jb_store_status(paths, &layout);
	if (status) return status;
	int rc = jb_link_status(paths);
	if (layout == ANN_JB_ROOTHIDE) return rc == ENOENT ? sileo_commands(paths, false) : EEXIST;
	if (rc != 0 && rc != ENOENT) return rc;
	if (rc == ENOENT && symlink(paths->store_dir, paths->jb_link)) return errno;
	int err = sileo_commands(paths, layout == ANN_JB_SILEO);
	if (rc == ENOENT && err) (void)unlink_jb_symlink_only(paths);
	if (created) *created = rc == ENOENT;
	return err;
}

#include "annibale_directory.inc"

void
ann_jb_query_state(const struct ann_jb_paths *paths, bool boot_safemode,
    bool crash_safemode, struct ann_jb_state *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (paths == NULL) {
		return;
	}
	out->jb_enabled = is_regular_file(paths->jb_flag);
	int status = jb_store_status(paths, &out->layout);
	out->jb_present = status == 0;
	int link_status = jb_link_status(paths);
	out->jb_linked = out->jb_present && out->layout != ANN_JB_ROOTHIDE && link_status == 0;
	out->jb_conflict = (link_status != ENOENT && !out->jb_linked) || (status != 0 && status != ENOENT);
	out->directory = directory_state(paths);
	if (out->directory == ANN_JB_DIR_EMPTY) out->jb_conflict = false;
	out->injector_installed = out->jb_present && out->layout != ANN_JB_ROOTHIDE && injector_readable(paths);
	out->tweaks_enabled = out->jb_enabled && is_regular_file(paths->tweaks_flag);
	out->tweaks_effective = out->jb_linked && out->tweaks_enabled &&
	    out->injector_installed && !boot_safemode && !crash_safemode;
	if (out->jb_present) {
		out->tweak_count = count_installed_tweaks(paths);
	}
}

int
ann_jb_reconcile_boot(const struct ann_jb_paths *paths, bool boot_safemode)
{
	if (paths == NULL) {
		return EINVAL;
	}
	bool enabled = is_regular_file(paths->jb_flag);
	/* Recover a power loss during first-install database generation. */
	char target[sizeof(paths->store_dir) + 4];
	ssize_t n = readlink(paths->jb_link, target, sizeof(target));
	size_t len = strlen(paths->store_dir);
	if (n == (ssize_t)(len + 4) && !memcmp(target, paths->store_dir, len) && !memcmp(target + len, ".new", 4)) {
		int fd = open_managed_prefix(paths, true, NULL);
		if (fd < 0) return EEXIST;
		close(fd);
		if (unlink(paths->jb_link) != 0) return errno;
	}
	if (boot_safemode || !enabled) {
		return unlink_jb_symlink_only(paths);
	}
	int status = jb_store_status(paths, NULL);
	if (status != 0) {
		int rc = unlink_jb_symlink_only(paths);
		return rc != 0 ? rc : status;
	}
	return link_jb_symlink(paths, NULL);
}

int
ann_jb_set_enabled(const struct ann_jb_paths *paths, bool enabled, bool boot_safemode)
{
	if (paths == NULL) {
		return EINVAL;
	}
	if (!enabled) {
		int rc = ann_jb_set_tweaks_enabled(paths, false);
		if (rc != 0) {
			return rc;
		}
		if (unlink(paths->jb_flag) != 0 && errno != ENOENT) {
			return errno;
		}
		return unlink_jb_symlink_only(paths);
	}
	if (boot_safemode) {
		return EPERM;
	}
	bool created = false;
	int rc = link_jb_symlink(paths, &created);
	if (rc != 0) {
		return rc;
	}
	const char body[] = "enabled\n";
	rc = atomic_write_text(paths->jb_flag, body, sizeof(body) - 1, 0644);
	if (rc != 0 && created) {
		int undo_rc = unlink_jb_symlink_only(paths);
		if (undo_rc != 0) return undo_rc;
	}
	return rc;
}

int
ann_jb_set_tweaks_enabled(const struct ann_jb_paths *paths, bool enabled)
{
	if (paths == NULL) {
		return EINVAL;
	}
	if (!enabled) {
		if (unlink(paths->tweaks_flag) != 0 && errno != ENOENT) {
			return errno;
		}
		return 0;
	}
	/* Strict prerequisite gate: jb_enabled=1 AND ElleKit injector installed. */
	if (!is_regular_file(paths->jb_flag)) {
		return EPERM;
	}
	if (jb_store_status(paths, NULL) || jb_link_status(paths) || !injector_readable(paths)) {
		return ENOENT;
	}
	const char body[] = "enabled\n";
	return atomic_write_text(paths->tweaks_flag, body, sizeof(body) - 1, 0644);
}

static int
rm_tree_nofollow(int parent, const char *name, int depth)
{
	if (depth > 32) return ELOOP;
	struct stat st;
	if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
		return errno == ENOENT ? 0 : errno;
	}
	if (!S_ISDIR(st.st_mode)) {
		if (depth == 0) return ENOTDIR;
		return unlinkat(parent, name, 0) == 0 ? 0 : errno;
	}
	int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return errno;
	DIR *dir = fdopendir(fd);
	if (dir == NULL) {
		int rc = errno;
		close(fd);
		return rc;
	}
	int rc = 0;
	while (rc == 0) {
		errno = 0;
		struct dirent *de = readdir(dir);
		if (de == NULL) {
			rc = errno;
			break;
		}
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		rc = rm_tree_nofollow(dirfd(dir), de->d_name, depth + 1);
	}
	closedir(dir);
	if (rc != 0) return rc;
	return unlinkat(parent, name, AT_REMOVEDIR) == 0 ? 0 : errno;
}

int
ann_jb_wipe(const struct ann_jb_paths *paths)
{
	if (paths == NULL) return EINVAL;
	if (is_regular_file(paths->jb_flag) || is_regular_file(paths->tweaks_flag) || jb_link_status(paths) != ENOENT) {
		return EBUSY;
	}
	int status = jb_store_status(paths, NULL);
	if (status) return status == ENOENT ? 0 : status;
	const char *name;
	int fd = open_store_parent(paths, &name);
	if (fd < 0) return errno == ENOENT ? 0 : errno;
	int rc = rm_tree_nofollow(fd, name, 0);
	close(fd);
	return rc;
}

/* --- E. Masked Device Info --- */

void
ann_device_mask_serial(const char *raw_serial, char *out, size_t cap)
{
	if (out == NULL || cap == 0) {
		return;
	}
	out[0] = '\0';
	if (raw_serial == NULL || raw_serial[0] == '\0') {
		snprintf(out, cap, "--");
		return;
	}
	size_t len = strlen(raw_serial);
	if (len >= 8) {
		snprintf(out, cap, "%.3s****%s", raw_serial, raw_serial + len - 4);
	} else if (len >= 4) {
		snprintf(out, cap, "%.1s****%s", raw_serial, raw_serial + len - 2);
	} else {
		snprintf(out, cap, "****");
	}
}

/* --- F. Sanitized .ips Crash-Report List & Preview --- */

static bool
has_crash_suffix(const char *name)
{
	size_t len = strlen(name);
	if (len > 4 && strcmp(name + len - 4, ".ips") == 0) {
		return true;
	}
	if (len > 11 && strcmp(name + len - 11, ".ips.synced") == 0) {
		return true;
	}
	if (len > 6 && strcmp(name + len - 6, ".crash") == 0) {
		return true;
	}
	return false;
}

bool
ann_crash_filename_valid(const char *name)
{
	if (name == NULL || name[0] == '\0' || name[0] == '.') {
		return false;
	}
	size_t len = strlen(name);
	if (len >= 159 || !has_crash_suffix(name)) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (c < 0x21 || c > 0x7e || c == '/' || c == '\\') {
			return false;
		}
		if (c == '.' && i + 1 < len && name[i + 1] == '.') {
			return false;
		}
	}
	return true;
}

static int
cmp_crash_desc(const void *a, const void *b)
{
	const struct ann_crash_entry *ea = (const struct ann_crash_entry *)a;
	const struct ann_crash_entry *eb = (const struct ann_crash_entry *)b;
	if (ea->mtime != eb->mtime) {
		return (eb->mtime > ea->mtime) ? 1 : -1;
	}
	return strcmp(ea->name, eb->name);
}

static void
scan_crash_dir(const char *dir_path, char source,
    struct ann_crash_entry *list, size_t cap, size_t *count)
{
	if (dir_path == NULL || dir_path[0] == '\0') {
		return;
	}
	DIR *dir = opendir(dir_path);
	if (dir == NULL) {
		return;
	}
	struct dirent *de;
	while ((de = readdir(dir)) != NULL && *count < cap) {
		if (!ann_crash_filename_valid(de->d_name)) {
			continue;
		}
		char full[768];
		int n = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
		if (n < 0 || (size_t)n >= sizeof(full)) {
			continue;
		}
		struct stat st;
		if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
			continue;
		}
		struct ann_crash_entry *e = &list[*count];
		memset(e, 0, sizeof(*e));
		e->source = source;
		snprintf(e->name, sizeof(e->name), "%s", de->d_name);
		e->size = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
		e->mtime = (int64_t)st.st_mtime;
		(*count)++;
	}
	closedir(dir);
}

int
ann_crash_list(const char *dir_mobile, const char *dir_root,
    struct ann_crash_entry *out_entries, size_t max_entries, size_t *out_count)
{
	if (out_entries == NULL || max_entries == 0 || out_count == NULL) {
		return EINVAL;
	}
	struct ann_crash_entry tmp[128];
	size_t n = 0;
	scan_crash_dir(dir_mobile, 'm', tmp, 128, &n);
	scan_crash_dir(dir_root, 'r', tmp, 128, &n);
	if (n > 1) {
		qsort(tmp, n, sizeof(tmp[0]), cmp_crash_desc);
	}
	size_t keep = (n < max_entries) ? n : max_entries;
	if (keep > 0) {
		memcpy(out_entries, tmp, keep * sizeof(tmp[0]));
	}
	*out_count = keep;
	return 0;
}

#ifndef ANN_SAFEMODE_MINIMAL
int
ann_crash_read_sanitized(const char *dir_mobile, const char *dir_root,
    char source, const char *filename,
    char *out_buf, size_t out_cap, struct ann_diag_redact_stats *out_stats)
{
	if (out_buf == NULL || out_cap < 16 || !ann_crash_filename_valid(filename)) {
		return EINVAL;
	}
	const char *base_dir = NULL;
	if (source == 'm') {
		base_dir = dir_mobile;
	} else if (source == 'r') {
		base_dir = dir_root;
	} else {
		return EINVAL;
	}
	if (base_dir == NULL || base_dir[0] == '\0') {
		return ENOENT;
	}
	char full[768];
	int n = snprintf(full, sizeof(full), "%s/%s", base_dir, filename);
	if (n < 0 || (size_t)n >= sizeof(full)) {
		return ENAMETOOLONG;
	}
	char *raw = malloc(ANN_CRASH_PREVIEW_MAX_BYTES + 1);
	if (raw == NULL) {
		return ENOMEM;
	}
	size_t raw_len = 0;
	int rc = read_small_file(full, raw, ANN_CRASH_PREVIEW_MAX_BYTES + 1, &raw_len);
	if (rc != 0) {
		free(raw);
		return rc;
	}
	struct ann_diag_redact_stats st;
	memset(&st, 0, sizeof(st));
	(void)ann_diag_sanitize_text(raw, raw_len, out_buf, out_cap, &st);
	free(raw);
	if (out_stats != NULL) {
		*out_stats = st;
	}
	return 0;
}
#endif /* !ANN_SAFEMODE_MINIMAL */
