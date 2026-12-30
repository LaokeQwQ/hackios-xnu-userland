/*
 * annibale_roothide.inc - Managed RootHide (.jbroot-<16HEX>) directory
 * validation and discovery under /private/var/containers/Bundle/Application.
 *
 * Included by annibale_safemode.c to keep every C source file <= 1200 lines.
 */

static bool
ann_roothide_name_valid(const char *name)
{
	if (name == NULL || strncmp(name, ".jbroot-", 8) != 0) {
		return false;
	}
	uint64_t val = 0;
	for (size_t i = 0; i < 16; i++) {
		unsigned char c = (unsigned char)name[8 + i];
		unsigned int nib;
		if (c >= '0' && c <= '9') {
			nib = (unsigned int)(c - '0');
		} else if (c >= 'a' && c <= 'f') {
			nib = (unsigned int)(c - 'a' + 10);
		} else if (c >= 'A' && c <= 'F') {
			nib = (unsigned int)(c - 'A' + 10);
		} else {
			return false;
		}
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

/* Scan roothide_parent for valid .jbroot-<16HEX> directory names without
 * touching unrelated UUID application containers. Returns:
 *   0      - exactly one .jbroot-<16HEX> entry found (out_parent_fd opened)
 *   ENOENT - parent absent or no .jbroot-<16HEX> entry present
 *   EEXIST - multiple .jbroot-<16HEX> entries or parent is not a directory
 */
static int
scan_roothide_parent(const struct ann_jb_paths *paths, int *out_parent_fd,
    char out_name[32])
{
	if (out_parent_fd != NULL) {
		*out_parent_fd = -1;
	}
	if (out_name != NULL) {
		out_name[0] = '\0';
	}
	if (paths == NULL || paths->roothide_parent[0] == '\0') {
		return ENOENT;
	}
	int fd = open(paths->roothide_parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT) {
			return ENOENT;
		}
		return errno == ENOTDIR ? EEXIST : errno;
	}
	int dup_fd = dup(fd);
	if (dup_fd < 0) {
		int err = errno;
		close(fd);
		return err;
	}
	DIR *dir = fdopendir(dup_fd);
	if (dir == NULL) {
		int err = errno;
		close(dup_fd);
		close(fd);
		return err;
	}
	char found[32] = "";
	int count = 0;
	int err = 0;
	for (;;) {
		errno = 0;
		struct dirent *de = readdir(dir);
		if (de == NULL) {
			err = errno;
			break;
		}
		if (!ann_roothide_name_valid(de->d_name)) {
			continue;
		}
		count++;
		if (count == 1) {
			memcpy(found, de->d_name, 25);
		} else {
			break;
		}
	}
	closedir(dir);
	if (err != 0) {
		close(fd);
		return err;
	}
	if (count == 0) {
		close(fd);
		return ENOENT;
	}
	if (count > 1) {
		close(fd);
		return EEXIST;
	}
	if (out_name != NULL) {
		memcpy(out_name, found, 25);
	}
	if (out_parent_fd != NULL) {
		*out_parent_fd = fd;
	} else {
		close(fd);
	}
	return 0;
}

static int
open_managed_at(int parent, const char *name, bool require_roothide,
    enum ann_jb_layout *layout)
{
	int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return -1;
	}
	struct stat st;
	int marker = openat(fd, ".annibale-bootstrap", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	char version[3];
	bool managed = marker >= 0 && !fstat(fd, &st) && st.st_uid == geteuid() && !(st.st_mode & 0022) &&
	    !fstat(marker, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 0022) &&
	    st.st_nlink == 1 && read(marker, version, sizeof(version)) == 2 && version[1] == '\n' &&
	    (require_roothide ? (version[0] == '3') : (version[0] >= '1' && version[0] <= '3'));
	if (marker >= 0) {
		close(marker);
	}
	if (!managed) {
		close(fd);
		errno = EEXIST;
		return -1;
	}
	if (layout != NULL) {
		*layout = (enum ann_jb_layout)(version[0] - '0');
	}
	return fd;
}

/* Only the importer publishes the version marker. A pre-existing dpkg database
 * alone cannot establish ownership for activation or removal. */
static int
open_managed_prefix(const struct ann_jb_paths *paths, bool staging, enum ann_jb_layout *layout)
{
	const char *name;
	int parent = open_store_parent(paths, &name);
	if (staging) {
		if (parent < 0) return -1;
		struct stat st;
		if (fstat(parent, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) {
			close(parent);
			errno = EACCES;
			return -1;
		}
		int fd = open_managed_at(parent, "procursus.new", false, layout);
		int err = errno;
		close(parent);
		if (fd < 0) errno = err;
		return fd;
	}

	bool store_exists = false;
	if (parent >= 0) {
		struct stat st;
		if (fstat(parent, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) {
			close(parent);
			errno = EACCES;
			return -1;
		}
		if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
			store_exists = true;
		} else if (errno != ENOENT) {
			int err = errno;
			close(parent);
			errno = err;
			return -1;
		}
	} else if (errno != ENOENT) {
		return -1;
	}

	int rh_parent = -1;
	char rh_name[32];
	int rh_rc = scan_roothide_parent(paths, &rh_parent, rh_name);
	if (rh_rc != 0 && rh_rc != ENOENT) {
		if (parent >= 0) close(parent);
		errno = rh_rc;
		return -1;
	}
	if (store_exists && rh_rc == 0) {
		close(rh_parent);
		close(parent);
		errno = EEXIST;
		return -1;
	}
	if (store_exists) {
		int fd = open_managed_at(parent, name, false, layout);
		int err = errno;
		close(parent);
		if (fd < 0) errno = err;
		return fd;
	}
	if (parent >= 0) close(parent);
	if (rh_rc == 0) {
		int fd = open_managed_at(rh_parent, rh_name, true, layout);
		int err = errno;
		close(rh_parent);
		if (fd < 0) errno = err;
		return fd;
	}
	errno = ENOENT;
	return -1;
}

static void
ann_roothide_gen_name(char out[25])
{
	uint8_t b[8] = { 0 };
	int rfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (rfd >= 0) {
		(void)read(rfd, b, 7);
		close(rfd);
	}
	uint64_t mix = ((uint64_t)time(NULL) << 16) ^ (uint64_t)getpid();
	if ((b[0] | b[1] | b[2] | b[3] | b[4] | b[5] | b[6]) == 0) {
		for (int i = 0; i < 7; i++) {
			b[i] = (uint8_t)((mix >> (i * 8)) & 0xffu);
		}
		if ((b[0] | b[1] | b[2] | b[3] | b[4] | b[5] | b[6]) == 0) {
			b[0] = 0x4bu;
		}
	}
	uint8_t chk = 0;
	for (int i = 0; i < 7; i++) {
		chk ^= b[i];
	}
	b[7] = chk;
	snprintf(out, 25, ".jbroot-%02X%02X%02X%02X%02X%02X%02X%02X",
	    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
}

static void
ann_roothide_copy_shim_if_missing(const char *jbroot, const char *shim_src)
{
	if (jbroot == NULL || shim_src == NULL || shim_src[0] == '\0') {
		return;
	}
	char usr_dir[PATH_MAX], lib_dir[PATH_MAX], dst[PATH_MAX], tmp[PATH_MAX];
	if (snprintf(usr_dir, sizeof(usr_dir), "%s/usr", jbroot) >= (int)sizeof(usr_dir) ||
	    snprintf(lib_dir, sizeof(lib_dir), "%s/usr/lib", jbroot) >= (int)sizeof(lib_dir) ||
	    snprintf(dst, sizeof(dst), "%s/usr/lib/libroothide.dylib", jbroot) >= (int)sizeof(dst) ||
	    snprintf(tmp, sizeof(tmp), "%s/usr/lib/.libroothide.dylib.tmp", jbroot) >= (int)sizeof(tmp)) {
		return;
	}
	struct stat st;
	if (lstat(dst, &st) == 0) {
		return; /* Never overwrite an existing libroothide.dylib. */
	}
	int sfd = open(shim_src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (sfd < 0) {
		return;
	}
	(void)mkdir(usr_dir, 0755);
	(void)mkdir(lib_dir, 0755);
	(void)unlink(tmp);
	int dfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0755);
	if (dfd < 0) {
		close(sfd);
		return;
	}
	uint8_t buf[8192];
	bool ok = true;
	for (;;) {
		ssize_t r = read(sfd, buf, sizeof(buf));
		if (r < 0) {
			if (errno == EINTR) continue;
			ok = false;
			break;
		}
		if (r == 0) break;
		ssize_t off = 0;
		while (off < r) {
			ssize_t w = write(dfd, buf + off, (size_t)(r - off));
			if (w < 0) {
				if (errno == EINTR) continue;
				ok = false;
				break;
			}
			off += w;
		}
		if (!ok) break;
	}
	if (ok && fchmod(dfd, 0755) != 0) {
		ok = false;
	}
	close(sfd);
	if (close(dfd) != 0) {
		ok = false;
	}
	if (!ok || rename(tmp, dst) != 0) {
		(void)unlink(tmp);
	}
}

static void
ann_roothide_ensure_symlink(const char *link_path, const char *target)
{
	struct stat st;
	if (lstat(link_path, &st) == 0) {
		if (!S_ISLNK(st.st_mode)) {
			return;
		}
		char cur[PATH_MAX];
		ssize_t n = readlink(link_path, cur, sizeof(cur) - 1);
		if (n >= 0) {
			cur[n] = '\0';
			if (strcmp(cur, target) == 0) {
				return;
			}
		}
		(void)unlink(link_path);
	}
	(void)symlink(target, link_path);
}

/*
 * Boot-time self-healing for RootHide Irisin installations:
 *   1. Migrates legacy v0.3.10 RootHide store (/private/var/annibale-jb/procursus,
 *      marker "3\n") into <roothide_parent>/.jbroot-<16HEX>.
 *   2. Stages libroothide.dylib compatibility shim into <jbroot>/usr/lib/ if absent.
 *   3. Links <UUID>/irisin.app/.jbroot -> <jbroot> so Irisin's JailbreakRoot detects
 *      RootHide (iphoneos-arm64e) instead of reporting unsupported architecture.
 */
int
ann_roothide_repair_irisin_at(const struct ann_jb_paths *paths, const char *shim_src)
{
	if (paths == NULL || paths->roothide_parent[0] == '\0') {
		return EINVAL;
	}
	int rh_parent = -1;
	char rh_name[32] = "";
	int rh_rc = scan_roothide_parent(paths, &rh_parent, rh_name);
	if (rh_rc == ENOENT) {
		/* Check for legacy v0.3.10 RootHide store at paths->store_dir (marker 3\n). */
		const char *store_name = NULL;
		int store_parent = open_store_parent(paths, &store_name);
		if (store_parent >= 0) {
			enum ann_jb_layout lay = ANN_JB_NONE;
			int mfd = open_managed_at(store_parent, store_name, true, &lay);
			close(store_parent);
			if (mfd >= 0) {
				close(mfd);
				if (lay == ANN_JB_ROOTHIDE) {
					char gen[25];
					char dest[PATH_MAX];
					ann_roothide_gen_name(gen);
					(void)mkdir(paths->roothide_parent, 0755);
					if (snprintf(dest, sizeof(dest), "%s/%s", paths->roothide_parent, gen) < (int)sizeof(dest) &&
					    rename(paths->store_dir, dest) == 0) {
						rh_rc = scan_roothide_parent(paths, &rh_parent, rh_name);
					}
				}
			}
		}
	}
	if (rh_rc != 0) {
		return rh_rc == ENOENT ? 0 : rh_rc;
	}
	enum ann_jb_layout lay = ANN_JB_NONE;
	int mfd = open_managed_at(rh_parent, rh_name, true, &lay);
	close(rh_parent);
	if (mfd < 0) {
		return 0;
	}
	close(mfd);

	char jbroot[PATH_MAX];
	if (snprintf(jbroot, sizeof(jbroot), "%s/%s", paths->roothide_parent, rh_name) >= (int)sizeof(jbroot)) {
		return ENAMETOOLONG;
	}
	char root_link[PATH_MAX], lib_link[PATH_MAX];
	if (snprintf(root_link, sizeof(root_link), "%s/.jbroot", jbroot) < (int)sizeof(root_link)) {
		ann_roothide_ensure_symlink(root_link, ".");
	}
	ann_roothide_copy_shim_if_missing(jbroot, shim_src);
	if (snprintf(lib_link, sizeof(lib_link), "%s/usr/lib/.jbroot", jbroot) < (int)sizeof(lib_link)) {
		ann_roothide_ensure_symlink(lib_link, "../../.jbroot");
	}

	DIR *dir = opendir(paths->roothide_parent);
	if (dir == NULL) {
		return 0;
	}
	struct dirent *de;
	while ((de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.') {
			continue;
		}
		char plist_path[PATH_MAX], app_link[PATH_MAX];
		struct stat st;
		if (snprintf(plist_path, sizeof(plist_path), "%s/%s/irisin.app/Info.plist",
		        paths->roothide_parent, de->d_name) < (int)sizeof(plist_path) &&
		    lstat(plist_path, &st) == 0 && S_ISREG(st.st_mode) &&
		    snprintf(app_link, sizeof(app_link), "%s/%s/irisin.app/.jbroot",
		        paths->roothide_parent, de->d_name) < (int)sizeof(app_link)) {
			ann_roothide_ensure_symlink(app_link, jbroot);
		}
	}
	closedir(dir);
	return 0;
}

int
ann_roothide_repair_irisin_boot(const struct ann_jb_paths *paths)
{
	return ann_roothide_repair_irisin_at(paths, "/annibale/lib/libannibale-roothide-shim.dylib");
}
