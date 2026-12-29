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
