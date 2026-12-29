/* An older developer image could leave a tools directory at the package
 * prefix. Classify it without traversing its files or starting any program.
 * The archive is a sibling of the managed store, outside the wipe target. */
#include <sys/mount.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#include <sys/xattr.h>
#endif

#define ANN_PREVIOUS_DIR "previous"
#define ANN_PREVIOUS_MARK ".previous-v1"

static bool
private_directory(const struct stat *st)
{
	return S_ISDIR(st->st_mode) && st->st_uid == geteuid() && !(st->st_mode & 0022);
}

static bool
entry_absent(int dir, const char *name)
{
	struct stat st;
	return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

static bool
directory_has_mount(const char *path)
{
#ifdef __APPLE__
	int n = getfsstat(NULL, 0, MNT_NOWAIT);
	if (n <= 0 || n > 1024) return true;
	struct statfs *list = calloc((size_t)n + 1, sizeof(*list));
	if (!list) return true;
	int count = getfsstat(list, (int)((n + 1) * sizeof(*list)), MNT_NOWAIT);
	bool busy = count <= 0 || count > n;
	for (int i = 0; !busy && i < count; ++i) {
		const char *mountpoint = list[i].f_mntonname;
		const char *p = path;
		if (!strncmp(p, "/private/var/", 13) && !strncmp(mountpoint, "/var/", 5)) p += 8;
		size_t len = strlen(p);
		busy = !strncmp(mountpoint, p, len) && (!mountpoint[len] || mountpoint[len] == '/');
	}
	free(list);
	return busy;
#else
	(void)path;
	return true;
#endif
}

/* A complete installation, a link, or an unknown layout must stay in place.
 * The legacy tree has only usr, etc and var at the top level. */
static enum ann_jb_directory
classify_directory(const char *path, struct stat *st)
{
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return ANN_JB_DIR_NONE;
	DIR *dir = fdopendir(fd);
	if (!dir) { close(fd); return ANN_JB_DIR_NONE; }
	unsigned seen = 0;
	bool ok = !fstat(fd, st) && private_directory(st) && !directory_has_mount(path);
	while (ok) {
		errno = 0;
		struct dirent *de = readdir(dir);
		if (!de) { ok = !errno; break; }
		const char *name = de->d_name;
		if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
		unsigned bit = !strcmp(name, "usr") ? 1 : !strcmp(name, "etc") ? 2 : !strcmp(name, "var") ? 4 : 0;
		if (!bit) { ok = false; break; }
		int child = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (child < 0) { ok = false; break; }
		if (bit == 2) ok = entry_absent(child, "apt");
		if (bit == 4) {
			int lib = openat(child, "lib", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			ok = lib < 0 ? errno == ENOENT : entry_absent(lib, "dpkg");
			if (lib >= 0) close(lib);
		}
		close(child);
		seen |= bit;
	}
#ifdef __APPLE__
	/* Removing an otherwise empty directory would also discard its metadata. */
	if (ok && !seen) {
		char xbuf[256];
		ssize_t xn = flistxattr(fd, xbuf, sizeof(xbuf), 0);
		if (xn < 0) {
			ok = false;
		} else if (xn > 0) {
#if !TARGET_OS_IPHONE
			/* macOS host tests inherit SIP-immutable com.apple.provenance on temp dirs. */
			if (xn != (ssize_t)sizeof("com.apple.provenance") ||
			    memcmp(xbuf, "com.apple.provenance", sizeof("com.apple.provenance")) != 0) {
				ok = false;
			}
#else
			ok = false;
#endif
		}
	}
#endif
	closedir(dir);
	if (!ok || (seen && seen != 7)) return ANN_JB_DIR_NONE;
	return seen ? ANN_JB_DIR_ARCHIVABLE : ANN_JB_DIR_EMPTY;
}

/* A marker also identifies an interrupted move: before the exclusive rename,
 * or just after a restore, the same inode is still at the original path. */
static bool
directory_marker_matches(int parent, ino_t expected)
{
	struct stat marker;
	int fd = openat(parent, ANN_PREVIOUS_MARK, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) return false;
	ino_t ino;
	bool ok = !fstat(fd, &marker) && S_ISREG(marker.st_mode) && marker.st_uid == geteuid() &&
	    !(marker.st_mode & 0022) && marker.st_nlink == 1 && marker.st_size == sizeof(ino) &&
	    read(fd, &ino, sizeof(ino)) == sizeof(ino) && ino == expected;
	close(fd);
	return ok;
}

static bool
saved_directory(int parent)
{
	struct stat saved;
	return !fstatat(parent, ANN_PREVIOUS_DIR, &saved, AT_SYMLINK_NOFOLLOW) &&
	    private_directory(&saved) && directory_marker_matches(parent, saved.st_ino);
}

static enum ann_jb_directory
directory_state(const struct ann_jb_paths *paths)
{
	struct stat st;
	const char *name;
	int parent = open_store_parent(paths, &name);
	if (parent >= 0) {
		bool trusted = !fstat(parent, &st) && private_directory(&st);
		bool idle = trusted && entry_absent(parent, "procursus.new");
		bool saved = idle && saved_directory(parent);
		bool available = idle && entry_absent(parent, name) &&
		    entry_absent(parent, ANN_PREVIOUS_DIR) && (entry_absent(parent, ANN_PREVIOUS_MARK) ||
		    (!lstat(paths->jb_link, &st) && private_directory(&st) && directory_marker_matches(parent, st.st_ino)));
		close(parent);
		if (saved) return ANN_JB_DIR_SAVED;
		if (!available) return ANN_JB_DIR_NONE;
	} else if (errno != ENOENT) return ANN_JB_DIR_NONE;
	if (!entry_absent(AT_FDCWD, paths->jb_flag) || !entry_absent(AT_FDCWD, paths->tweaks_flag)) return ANN_JB_DIR_NONE;
	if (scan_roothide_parent(paths, NULL, NULL) != ENOENT) return ANN_JB_DIR_NONE;
	return classify_directory(paths->jb_link, &st);
}

int
ann_jb_remove_empty_directory(const struct ann_jb_paths *paths)
{
	if (directory_state(paths) != ANN_JB_DIR_EMPTY) return EEXIST;
	/* rmdir atomically refuses a directory that filled up after inspection. */
	return rmdir(paths->jb_link) == 0 ? 0 : errno;
}

int
ann_jb_archive_directory(const struct ann_jb_paths *paths, bool restore)
{
#ifdef __APPLE__
	if (directory_state(paths) != (restore ? ANN_JB_DIR_SAVED : ANN_JB_DIR_ARCHIVABLE)) return EBUSY;
	int rc = ensure_parent_dir(paths->store_dir);
	if (rc) return rc;
	const char *name;
	int parent = open_store_parent(paths, &name);
	if (parent < 0) return errno;
	struct stat st;
	rc = EBUSY;
	if (fstat(parent, &st) || !private_directory(&st) || !entry_absent(parent, name) ||
	    !entry_absent(parent, "procursus.new") || !entry_absent(AT_FDCWD, paths->jb_flag) ||
	    !entry_absent(AT_FDCWD, paths->tweaks_flag)) goto done;
	if (restore) {
		if (!saved_directory(parent)) goto done;
		if (renameatx_np(parent, ANN_PREVIOUS_DIR, AT_FDCWD, paths->jb_link, RENAME_EXCL)) {
			rc = errno;
			goto done;
		}
		(void)unlinkat(parent, ANN_PREVIOUS_MARK, 0);
		rc = 0;
	} else {
		if (classify_directory(paths->jb_link, &st) != ANN_JB_DIR_ARCHIVABLE ||
		    !entry_absent(parent, ANN_PREVIOUS_DIR)) goto done;
		rc = 0;
		if (!directory_marker_matches(parent, st.st_ino)) {
			int marker = openat(parent, ANN_PREVIOUS_MARK, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
			if (marker < 0) { rc = errno; goto done; }
			ssize_t wrote = write(marker, &st.st_ino, sizeof(st.st_ino));
			if (wrote != sizeof(st.st_ino)) rc = EIO;
			if (!rc && fsync(marker)) rc = errno;
			if (close(marker) && !rc) rc = errno;
		}
		if (!rc && renameatx_np(AT_FDCWD, paths->jb_link, parent, ANN_PREVIOUS_DIR, RENAME_EXCL)) rc = errno;
		if (rc) (void)unlinkat(parent, ANN_PREVIOUS_MARK, 0);
	}
done:
	close(parent);
	return rc;
#else
	(void)paths; (void)restore;
	return ENOTSUP;
#endif
}
