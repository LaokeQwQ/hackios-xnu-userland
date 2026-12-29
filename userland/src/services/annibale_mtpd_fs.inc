#pragma once
/* ---- Security Sandbox Helpers ---- */
static inline bool mtpd_is_staging_tmp_name(const char *name)
{
	return name != NULL && strncmp(name, MTP_STAGING_TMP_PREFIX, MTP_STAGING_TMP_PREFIX_LEN) == 0;
}

static bool mtpd_validate_filename(const char *name)
{
	size_t len;
	if (!name || name[0] == '\0') return false;
	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
	if (mtpd_is_staging_tmp_name(name)) return false;
	if (strcmp(name, ".Trash") == 0 || strcmp(name, ".TemporaryItems") == 0 ||
	    strncmp(name, ".com.apple.", 11u) == 0) {
		return false;
	}
	len = strlen(name);
	if (len == 0u || len > 250u) return false;
	for (size_t i = 0u; i < len; ++i) {
		unsigned char c = (unsigned char)name[i];
		if (c == '/' || c == '\\' || c < 0x20u || c == 0x7Fu) {
			return false;
		}
	}
	return true;
}

static bool mtpd_path_within_root(const char *candidate_real, const char *root_real)
{
	size_t rlen;
	if (!candidate_real || !root_real || root_real[0] != '/') return false;
	/* Never allow exposing filesystem root "/" as a storage root. */
	if (root_real[1] == '\0') return false;
	rlen = strlen(root_real);
	if (strncmp(candidate_real, root_real, rlen) != 0) return false;
	return candidate_real[rlen] == '\0' || candidate_real[rlen] == '/';
}

static bool mtpd_build_safe_child_path(const struct mtpd_storage *st,
                                       const char *parent_dir,
                                       const char *child_name,
                                       char out_path[PATH_MAX])
{
	char parent_real[PATH_MAX];
	int n;
	if (!st || !st->root_ready || !parent_dir || !mtpd_validate_filename(child_name)) {
		return false;
	}
	if (!realpath(parent_dir, parent_real)) {
		return false;
	}
	if (!mtpd_path_within_root(parent_real, st->root_real)) {
		return false;
	}
	n = snprintf(out_path, PATH_MAX, "%s/%s", parent_real, child_name);
	if (n <= 0 || (size_t)n >= PATH_MAX) {
		return false;
	}
	return mtpd_path_within_root(out_path, st->root_real);
}

static bool mtpd_verify_existing_path_safe(const struct mtpd_storage *st,
                                           const char *path,
                                           struct stat *lst_out)
{
	struct stat lst;
	char real_buf[PATH_MAX];
	if (!st || !st->root_ready || !path) return false;
	if (lstat(path, &lst) != 0) return false;
	if (S_ISLNK(lst.st_mode)) return false;
	if (!S_ISREG(lst.st_mode) && !S_ISDIR(lst.st_mode)) return false;
	if (!realpath(path, real_buf)) return false;
	if (!mtpd_path_within_root(real_buf, st->root_real)) return false;
	if (lst_out) *lst_out = lst;
	return true;
}

static int mtpd_ascii_casecmp(const char *a, const char *b)
{
	while (*a && *b) {
		unsigned char ca = (unsigned char)*a++;
		unsigned char cb = (unsigned char)*b++;
		if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
		if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
		if (ca != cb) return (int)ca - (int)cb;
	}
	return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static uint16_t mtpd_guess_format(const char *name, bool is_dir)
{
	const char *dot;
	if (is_dir) return MTP_FMT_ASSOCIATION;
	if (!name) return MTP_FMT_UNDEFINED;
	dot = strrchr(name, '.');
	if (!dot || dot[1] == '\0') return MTP_FMT_UNDEFINED;
	dot++;
	if (mtpd_ascii_casecmp(dot, "jpg") == 0 || mtpd_ascii_casecmp(dot, "jpeg") == 0)
		return MTP_FMT_EXIF_JPEG;
	if (mtpd_ascii_casecmp(dot, "png") == 0) return MTP_FMT_PNG;
	if (mtpd_ascii_casecmp(dot, "heic") == 0 || mtpd_ascii_casecmp(dot, "heif") == 0)
		return MTP_FMT_HEIF;
	if (mtpd_ascii_casecmp(dot, "mp4") == 0 || mtpd_ascii_casecmp(dot, "m4v") == 0)
		return MTP_FMT_MP4;
	if (mtpd_ascii_casecmp(dot, "mov") == 0) return MTP_FMT_MOV;
	if (mtpd_ascii_casecmp(dot, "mp3") == 0) return MTP_FMT_MP3;
	if (mtpd_ascii_casecmp(dot, "wav") == 0) return MTP_FMT_WAV;
	if (mtpd_ascii_casecmp(dot, "txt") == 0 || mtpd_ascii_casecmp(dot, "log") == 0)
		return MTP_FMT_TEXT;
	return MTP_FMT_UNDEFINED;
}

static void mtpd_format_ptp_time(int64_t epoch_sec, char out[32])
{
	time_t t = (time_t)(epoch_sec > 0 ? epoch_sec : 0);
	struct tm tm_utc;
	if (!gmtime_r(&t, &tm_utc)) {
		snprintf(out, 32u, "19700101T000000");
		return;
	}
	snprintf(out, 32u, "%04d%02d%02dT%02d%02d%02d",
	         tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
	         tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
}

/* ---- Storage & Object Handle Table Management ---- */
static struct mtpd_storage *mtpd_find_storage(struct mtpd_ctx *ctx, uint32_t storage_id)
{
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].id == storage_id) {
			return &ctx->storages[i];
		}
	}
	return NULL;
}

static int mtpd_storage_index(const struct mtpd_ctx *ctx, uint32_t storage_id)
{
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].id == storage_id) return (int)i;
	}
	return -1;
}

static bool mtpd_memfind(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen)
{
	if (!hay || !needle || nlen == 0u || hlen < nlen) return false;
	size_t limit = hlen - nlen;
	for (size_t i = 0u; i <= limit; ++i) {
		if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
			return true;
		}
	}
	return false;
}

static bool mtpd_join_path_exact(const char *dir, const char *leaf, char out[PATH_MAX])
{
	size_t dlen, llen;
	if (!dir || !leaf || dir[0] != '/' || leaf[0] == '\0') return false;
	dlen = strlen(dir);
	llen = strlen(leaf);
	if (dlen + 1u + llen >= PATH_MAX) return false;
	memcpy(out, dir, dlen);
	out[dlen] = '/';
	memcpy(out + dlen + 1u, leaf, llen + 1u);
	return true;
}

static bool mtpd_plist_matches_local_fp(const uint8_t *buf, size_t len)
{
	static const char k_gid[] = MTP_LOCAL_FP_GROUP_ID;
	const size_t gid_len = sizeof(k_gid) - 1u; /* 41 == 0x29 */
	if (!buf || len < gid_len) return false;

	if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
		/* Exact bplist00 ASCII string encoding: 0x5F 0x10 <1B len> (or 0x5F 0x11 <2B BE len>). */
		uint8_t pat1[3u + sizeof(k_gid) - 1u];
		uint8_t pat2[4u + sizeof(k_gid) - 1u];
		pat1[0] = 0x5Fu;
		pat1[1] = 0x10u;
		pat1[2] = (uint8_t)gid_len;
		memcpy(pat1 + 3u, k_gid, gid_len);
		if (mtpd_memfind(buf, len, pat1, sizeof(pat1))) return true;

		pat2[0] = 0x5Fu;
		pat2[1] = 0x11u;
		pat2[2] = (uint8_t)((gid_len >> 8) & 0xFFu);
		pat2[3] = (uint8_t)(gid_len & 0xFFu);
		memcpy(pat2 + 4u, k_gid, gid_len);
		return mtpd_memfind(buf, len, pat2, sizeof(pat2));
	}

	static const char k_xml[] = "<string>" MTP_LOCAL_FP_GROUP_ID "</string>";
	return mtpd_memfind(buf, len, (const uint8_t *)k_xml, sizeof(k_xml) - 1u);
}

static void mtpd_fchown_dir_nofollow(const char *path, uid_t uid, gid_t gid)
{
	int dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return;
	if (fchown(dfd, uid, gid) != 0) {
		/* Best-effort: succeeds as root on iOS (mobile:mobile); may EPERM in non-root host tests. */
	}
	close(dfd);
}

static bool mtpd_discover_local_files_root(const char *appgroup_root, char out_path[PATH_MAX])
{
	struct stat root_sb;
	char ag_real[PATH_MAX];
	DIR *dp;
	struct dirent *de;
	bool found = false;

	if (!appgroup_root || !out_path || appgroup_root[0] != '/' || appgroup_root[1] == '\0') {
		return false;
	}
	if (lstat(appgroup_root, &root_sb) != 0 || !S_ISDIR(root_sb.st_mode) || S_ISLNK(root_sb.st_mode)) {
		return false;
	}
	if (!realpath(appgroup_root, ag_real) || ag_real[0] != '/' || ag_real[1] == '\0') {
		return false;
	}

	dp = opendir(ag_real);
	if (!dp) return false;

	while ((de = readdir(dp)) != NULL) {
		char cont_path[PATH_MAX];
		char plist_path[PATH_MAX];
		char fps_path[PATH_MAX];
		char fps_real[PATH_MAX];
		struct stat csb, psb, fsb;

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		if (strchr(de->d_name, '/') != NULL) continue;
		if (!mtpd_join_path_exact(ag_real, de->d_name, cont_path)) continue;
		if (lstat(cont_path, &csb) != 0 || !S_ISDIR(csb.st_mode) || S_ISLNK(csb.st_mode)) continue;
		if (!mtpd_join_path_exact(cont_path, MTP_MCM_META_FILENAME, plist_path)) continue;

		int fd = open(plist_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0) continue;
		if (fstat(fd, &psb) != 0 || !S_ISREG(psb.st_mode) ||
		    psb.st_size <= 0 || (uint64_t)psb.st_size > MTP_MCM_META_MAX_BYTES) {
			close(fd);
			continue;
		}
		size_t psz = (size_t)psb.st_size;
		uint8_t *pbuf = (uint8_t *)malloc(psz);
		if (!pbuf) {
			close(fd);
			continue;
		}
		size_t got = 0u;
		while (got < psz) {
			ssize_t r = read(fd, pbuf + got, psz - got);
			if (r < 0) {
				if (errno == EINTR) continue;
				break;
			}
			if (r == 0) break;
			got += (size_t)r;
		}
		close(fd);

		bool matched = mtpd_plist_matches_local_fp(pbuf, got);
		free(pbuf);
		if (!matched) continue;

		if (!mtpd_join_path_exact(cont_path, MTP_LOCAL_FP_SUBDIR, fps_path)) continue;
		if (lstat(fps_path, &fsb) != 0 && errno == ENOENT) {
			if (mkdir(fps_path, 0755) == 0 && (csb.st_uid != 0 || csb.st_gid != 0)) {
				mtpd_fchown_dir_nofollow(fps_path, csb.st_uid, csb.st_gid);
			}
		}
		if (lstat(fps_path, &fsb) != 0 || !S_ISDIR(fsb.st_mode) || S_ISLNK(fsb.st_mode)) continue;
		if (!realpath(fps_path, fps_real)) continue;
		if (!mtpd_path_within_root(fps_real, ag_real)) continue;

		size_t rlen = strlen(fps_real);
		if (rlen > 1u && rlen < PATH_MAX) {
			memcpy(out_path, fps_real, rlen + 1u);
			found = true;
			break;
		}
	}
	closedir(dp);
	return found;
}

static void mtpd_refresh_storage_roots(struct mtpd_ctx *ctx)
{
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		struct mtpd_storage *st = &ctx->storages[i];
		struct stat sb;
		st->root_ready = 0u;
		st->root_real[0] = '\0';
		st->has_owner = 0u;

		if (st->id == MTP_STORAGE_FILES && st->auto_create_root == 0u &&
		    ctx->appgroup_scan_root[0] == '/') {
			if (st->root_cfg[0] != '\0') {
				if (lstat(st->root_cfg, &sb) != 0 || !S_ISDIR(sb.st_mode) || S_ISLNK(sb.st_mode)) {
					st->root_cfg[0] = '\0';
				}
			}
			if (st->root_cfg[0] == '\0') {
				char discovered[PATH_MAX];
				if (mtpd_discover_local_files_root(ctx->appgroup_scan_root, discovered)) {
					size_t dlen = strlen(discovered);
					if (dlen > 1u && dlen < sizeof(st->root_cfg)) {
						memcpy(st->root_cfg, discovered, dlen + 1u);
					}
				}
			}
		}

		if (st->root_cfg[0] != '/' || st->root_cfg[1] == '\0') continue;
		if (st->auto_create_root != 0u && stat(st->root_cfg, &sb) != 0) {
			(void)mkdir(st->root_cfg, 0755);
		}
		if (lstat(st->root_cfg, &sb) == 0 && S_ISDIR(sb.st_mode) && !S_ISLNK(sb.st_mode)) {
			if (realpath(st->root_cfg, st->root_real) != NULL &&
			    st->root_real[0] == '/' && st->root_real[1] != '\0') {
				st->root_ready = 1u;
				if (sb.st_uid != 0 || sb.st_gid != 0) {
					st->has_owner = 1u;
					st->owner_uid = sb.st_uid;
					st->owner_gid = sb.st_gid;
				}
			}
		}
	}
}

static void mtpd_cleanup_stale_temps_dir(const struct mtpd_storage *st,
                                         const char *dir_path, uint32_t depth)
{
	DIR *dp;
	struct dirent *de;
	if (!st || !st->root_ready || !dir_path || depth > MTP_MAX_DEPTH) return;
	dp = opendir(dir_path);
	if (!dp) return;
	while ((de = readdir(dp)) != NULL) {
		char child_path[PATH_MAX];
		struct stat lst;
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		size_t dlen = strlen(dir_path);
		size_t nlen = strlen(de->d_name);
		if (dlen + 1u + nlen >= sizeof(child_path)) continue;
		memcpy(child_path, dir_path, dlen);
		child_path[dlen] = '/';
		memcpy(child_path + dlen + 1u, de->d_name, nlen + 1u);
		if (lstat(child_path, &lst) != 0 || S_ISLNK(lst.st_mode)) continue;
		if (S_ISREG(lst.st_mode) && mtpd_is_staging_tmp_name(de->d_name)) {
			if (mtpd_path_within_root(child_path, st->root_real)) {
				(void)unlink(child_path);
			}
		} else if (S_ISDIR(lst.st_mode) && mtpd_validate_filename(de->d_name)) {
			if (mtpd_verify_existing_path_safe(st, child_path, NULL)) {
				mtpd_cleanup_stale_temps_dir(st, child_path, depth + 1u);
			}
		}
	}
	closedir(dp);
}

static void mtpd_cleanup_stale_temps(struct mtpd_ctx *ctx)
{
	if (!ctx) return;
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].root_ready) {
			mtpd_cleanup_stale_temps_dir(&ctx->storages[i], ctx->storages[i].root_real, 0u);
		}
	}
}

static void mtpd_clear_pending_send(struct mtpd_ctx *ctx)
{
	ctx->pending_send = 0u;
	ctx->pending_existed = 0u;
	ctx->pending_handle = 0u;
	ctx->pending_storage_id = 0u;
	ctx->pending_parent_handle = 0u;
	ctx->pending_format = 0u;
	ctx->pending_size = 0u;
	ctx->pending_name[0] = '\0';
	ctx->pending_path[0] = '\0';
}

static void mtpd_free_objects(struct mtpd_ctx *ctx)
{
	if (ctx->objs) {
		for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
			free(ctx->objs[i].name);
			free(ctx->objs[i].full_path);
		}
		free(ctx->objs);
		ctx->objs = NULL;
	}
	ctx->obj_count = 0u;
	ctx->obj_cap = 0u;
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		ctx->root_scanned[i] = 0u;
	}
	mtpd_clear_pending_send(ctx);
}

static void mtpd_reset_session_locked(struct mtpd_ctx *ctx)
{
	ctx->session_open = 0u;
	ctx->session_id = 0u;
	mtpd_free_objects(ctx);
}

static void mtpd_reset_session(struct mtpd_ctx *ctx)
{
	mtpd_lock(ctx);
	mtpd_reset_session_locked(ctx);
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);
}

static struct mtpd_obj *mtpd_find_obj(struct mtpd_ctx *ctx, uint32_t handle)
{
	if (handle == 0u || handle > ctx->obj_count) return NULL;
	struct mtpd_obj *o = &ctx->objs[handle - 1u];
	return o->deleted ? NULL : o;
}

static struct mtpd_obj *mtpd_find_obj_by_path(struct mtpd_ctx *ctx, uint32_t storage_id, const char *full_path)
{
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->storage_id == storage_id &&
		    o->full_path && strcmp(o->full_path, full_path) == 0) {
			return o;
		}
	}
	return NULL;
}

static struct mtpd_obj *mtpd_add_or_update_obj(struct mtpd_ctx *ctx,
                                               uint32_t storage_id,
                                               uint32_t parent_handle,
                                               const char *name,
                                               const char *full_path,
                                               uint16_t format,
                                               bool is_dir,
                                               uint64_t size,
                                               int64_t mtime,
                                               int64_t ctime)
{
	struct mtpd_obj *existing = mtpd_find_obj_by_path(ctx, storage_id, full_path);
	if (existing) {
		existing->size = size;
		existing->mtime = mtime;
		existing->ctime = ctime;
		existing->is_dir = is_dir ? 1u : 0u;
		existing->format = format;
		return existing;
	}
	if (ctx->obj_count >= MTP_MAX_HANDLES) return NULL;
	if (ctx->obj_count >= ctx->obj_cap) {
		uint32_t new_cap = ctx->obj_cap ? (ctx->obj_cap * 2u) : 128u;
		if (new_cap > MTP_MAX_HANDLES) new_cap = MTP_MAX_HANDLES;
		struct mtpd_obj *na = (struct mtpd_obj *)realloc(ctx->objs, (size_t)new_cap * sizeof(*na));
		if (!na) return NULL;
		ctx->objs = na;
		ctx->obj_cap = new_cap;
	}
	char *dup_name = strdup(name);
	char *dup_path = strdup(full_path);
	if (!dup_name || !dup_path) {
		free(dup_name);
		free(dup_path);
		return NULL;
	}
	struct mtpd_obj *o = &ctx->objs[ctx->obj_count];
	memset(o, 0, sizeof(*o));
	o->handle = ctx->obj_count + 1u;
	o->storage_id = storage_id;
	o->parent_handle = parent_handle;
	o->format = format;
	o->is_dir = is_dir ? 1u : 0u;
	o->size = size;
	o->mtime = mtime;
	o->ctime = ctime;
	o->name = dup_name;
	o->full_path = dup_path;
	ctx->obj_count++;
	return o;
}

static void mtpd_scan_dir(struct mtpd_ctx *ctx, struct mtpd_storage *st,
                          uint32_t parent_handle, const char *dir_path,
                          bool recursive, uint32_t depth)
{
	DIR *dp;
	struct dirent *de;
	if (!st || !st->root_ready || !dir_path || depth > MTP_MAX_DEPTH) return;

	dp = opendir(dir_path);
	if (!dp) return;

	while ((de = readdir(dp)) != NULL) {
		char child_path[PATH_MAX];
		struct stat lst;
		if (!mtpd_validate_filename(de->d_name)) continue;
		if (!mtpd_build_safe_child_path(st, dir_path, de->d_name, child_path)) continue;
		if (!mtpd_verify_existing_path_safe(st, child_path, &lst)) continue;
		bool is_dir = S_ISDIR(lst.st_mode);
		uint64_t fsize = is_dir ? 0u : (lst.st_size > 0 ? (uint64_t)lst.st_size : 0u);
		uint16_t fmt = mtpd_guess_format(de->d_name, is_dir);
		struct mtpd_obj *obj = mtpd_add_or_update_obj(
		    ctx, st->id, parent_handle, de->d_name, child_path, fmt, is_dir,
		    fsize, (int64_t)lst.st_mtime, (int64_t)lst.st_ctime);
		if (!obj) continue;
		if (is_dir && recursive) {
			uint32_t child_handle = obj->handle;
			/* Re-fetch path after possible realloc during recursion. */
			char subdir_copy[PATH_MAX];
			snprintf(subdir_copy, sizeof(subdir_copy), "%.*s", (int)(sizeof(subdir_copy) - 1u), child_path);
			mtpd_scan_dir(ctx, st, child_handle, subdir_copy, true, depth + 1u);
			struct mtpd_obj *after = mtpd_find_obj(ctx, child_handle);
			if (after) after->children_scanned = 1u;
		}
	}
	closedir(dp);

	/* Prune any previously-indexed child whose file vanished on disk. */
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->storage_id == st->id && o->parent_handle == parent_handle) {
			struct stat chk;
			if (!mtpd_verify_existing_path_safe(st, o->full_path, &chk)) {
				o->deleted = 1u;
			}
		}
	}
}

static void mtpd_ensure_scanned(struct mtpd_ctx *ctx, uint32_t storage_id,
                                uint32_t parent_handle, bool recursive)
{
	mtpd_refresh_storage_roots(ctx);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		struct mtpd_storage *st = &ctx->storages[i];
		if (storage_id != 0xFFFFFFFFu && st->id != storage_id) continue;
		if (!st->root_ready) continue;
		if (parent_handle == 0u || parent_handle == 0xFFFFFFFFu) {
			mtpd_scan_dir(ctx, st, 0u, st->root_real, recursive, 0u);
			ctx->root_scanned[i] = 1u;
		} else {
			struct mtpd_obj *p = mtpd_find_obj(ctx, parent_handle);
			if (p && p->is_dir && p->storage_id == st->id) {
				char pcopy[PATH_MAX];
				snprintf(pcopy, sizeof(pcopy), "%.*s", (int)(sizeof(pcopy) - 1u), p->full_path);
				mtpd_scan_dir(ctx, st, parent_handle, pcopy, recursive, 1u);
				p = mtpd_find_obj(ctx, parent_handle);
				if (p) p->children_scanned = 1u;
			}
		}
	}
}

/* ---- Exact Wire Framing Helpers ---- */
static uint32_t mtpd_current_mps(struct mtpd_ctx *ctx)
{
	if (ctx->io.get_status_fn) {
		struct annibale_mtp_status st;
		memset(&st, 0, sizeof(st));
		if (ctx->io.get_status_fn(ctx->io.ctx, &st) == 0 && st.max_packet > 0u) {
			ctx->max_packet = st.max_packet;
		}
	}
	return ctx->max_packet ? ctx->max_packet : 512u;
}

static int mtpd_read_exact(struct mtpd_ctx *ctx, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t r = ctx->io.read_fn(ctx->io.ctx, p + off, len - off);
		if (r < 0) {
			if (errno == EINTR) return -EINTR;
			return -errno;
		}
		if (r == 0) return -ENODEV;
		off += (size_t)r;
	}
	return 0;
}

static int mtpd_write_all(struct mtpd_ctx *ctx, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t off = 0u;
	while (off < len) {
		ssize_t w = ctx->io.write_fn(ctx->io.ctx, p + off, len - off);
		if (w < 0) {
			if (errno == EINTR) return -EINTR;
			return -errno;
		}
		if (w == 0) return -EPIPE;
		off += (size_t)w;
	}
	return 0;
}

static inline size_t mtpd_first_chunk_payload_cap(size_t buf_cap)
{
	return (buf_cap > MTP_HDR_BYTES) ? (buf_cap - MTP_HDR_BYTES) : 0u;
}

static int mtpd_finish_tx_container(struct mtpd_ctx *ctx, uint64_t total_wire_bytes)
{
	uint32_t mps = mtpd_current_mps(ctx);
	uint32_t need_zlp = (total_wire_bytes > 0u && (total_wire_bytes % (uint64_t)mps) == 0u) ? 1u : 0u;
	uint32_t tmo_ms = total_wire_bytes >= 65536u
	                      ? ANNMTP_TX_SYNC_MAX_MS
	                      : ANNMTP_TX_SYNC_DEFAULT_MS;
	if (ctx->io.tx_sync_fn) {
		int rc = ctx->io.tx_sync_fn(ctx->io.ctx, need_zlp, tmo_ms);
		if (rc < 0) return rc;
	}
	return 0;
}

static int mtpd_emit_event(struct mtpd_ctx *ctx, uint16_t event_code, uint32_t param1)
{
	uint8_t ev[16];
	if (!ctx || !ctx->io.send_event_fn) return -ENOTSUP;
	wr_le32(ev + 0u, 16u);
	wr_le16(ev + 4u, MTP_CONTAINER_EVENT);
	wr_le16(ev + 6u, event_code);
	wr_le32(ev + 8u, 0xFFFFFFFFu); /* PIMA 15740 sec 7.1.1: session-wide async event */
	wr_le32(ev + 12u, param1);
	int rc = ctx->io.send_event_fn(ctx->io.ctx, ev, sizeof(ev));
	if (rc == 0) {
		__atomic_add_fetch(&ctx->events_sent, 1u, __ATOMIC_RELAXED);
	} else {
		__atomic_add_fetch(&ctx->events_dropped, 1u, __ATOMIC_RELAXED);
	}
	return rc;
}

/* ---- Bounded Pure-C EXIF IFD1 JPEG Thumbnail Extractor (0 alloc, 0 FP) ---- */
static inline uint16_t rd_u16_end(const uint8_t *p, bool le)
{
	return le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8))
	          : (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t rd_u32_end(const uint8_t *p, bool le)
{
	return le ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	             ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
	          : (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	             ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

static bool mtpd_parse_jpeg_exif_thumb_buf(const uint8_t *buf, size_t n,
                                           size_t *thumb_off_out, uint32_t *thumb_len_out)
{
	if (!buf || n < 24u || buf[0] != 0xFFu || buf[1] != 0xD8u) return false;
	size_t pos = 2u;
	for (uint32_t iter = 0u; iter < 32u && pos + 2u <= n; ++iter) {
		if (buf[pos] != 0xFFu) return false;
		while (pos < n && buf[pos] == 0xFFu) pos++;
		if (pos >= n) return false;
		uint8_t marker = buf[pos++];
		if (marker == 0xDAu || marker == 0xD9u || marker == 0x00u) return false;
		if ((marker >= 0xD0u && marker <= 0xD8u) || marker == 0x01u) continue;
		if (pos + 2u > n) return false;
		uint32_t seg_len = ((uint32_t)buf[pos] << 8) | (uint32_t)buf[pos + 1u];
		if (seg_len < 2u || seg_len > n - pos) return false;
		if (marker == 0xE1u && seg_len >= 16u && memcmp(buf + pos + 2u, "Exif\0\0", 6u) == 0) {
			const uint8_t *tiff = buf + pos + 8u;
			size_t tiff_len = (size_t)(seg_len - 8u);
			bool le;
			if (tiff_len < 16u) return false;
			if (tiff[0] == 'I' && tiff[1] == 'I') le = true;
			else if (tiff[0] == 'M' && tiff[1] == 'M') le = false;
			else return false;
			if (rd_u16_end(tiff + 2u, le) != 0x002Au) return false;
			uint32_t ifd0 = rd_u32_end(tiff + 4u, le);
			if (ifd0 < 8u || ifd0 > tiff_len - 2u) return false;
			uint32_t n0 = rd_u16_end(tiff + ifd0, le);
			if (n0 > 256u || (size_t)ifd0 + 2u + (size_t)n0 * 12u + 4u > tiff_len) return false;
			uint32_t ifd1 = rd_u32_end(tiff + ifd0 + 2u + n0 * 12u, le);
			if (ifd1 < 8u || ifd1 > tiff_len - 2u) return false;
			uint32_t n1 = rd_u16_end(tiff + ifd1, le);
			if (n1 == 0u || n1 > 128u || (size_t)ifd1 + 2u + (size_t)n1 * 12u > tiff_len) return false;
			bool has_off = false, has_len = false;
			uint32_t toff = 0u, tlen = 0u;
			for (uint32_t i = 0u; i < n1; ++i) {
				const uint8_t *e = tiff + ifd1 + 2u + i * 12u;
				uint16_t tag = rd_u16_end(e + 0u, le);
				uint16_t typ = rd_u16_end(e + 2u, le);
				uint32_t cnt = rd_u32_end(e + 4u, le);
				if (cnt != 1u || (typ != 3u && typ != 4u)) continue;
				uint32_t val = (typ == 3u) ? (uint32_t)rd_u16_end(e + 8u, le) : rd_u32_end(e + 8u, le);
				if (tag == 0x0201u) { toff = val; has_off = true; }
				else if (tag == 0x0202u) { tlen = val; has_len = true; }
			}
			if (!has_off || !has_len || tlen < 4u || tlen > (MTP_STREAM_CHUNK_BYTES - MTP_HDR_BYTES)) {
				return false;
			}
			if (toff > tiff_len || tlen > tiff_len - toff) return false;
			if (tiff[toff] != 0xFFu || tiff[toff + 1u] != 0xD8u) return false;
			if (thumb_off_out) *thumb_off_out = (size_t)((tiff + toff) - buf);
			if (thumb_len_out) *thumb_len_out = tlen;
			return true;
		}
		pos += seg_len;
	}
	return false;
}

static bool mtpd_probe_jpeg_thumb_file(const char *path, uint8_t *scan_buf, size_t scan_cap,
                                       size_t *thumb_off_out, uint32_t *thumb_len_out)
{
	struct stat sb;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return false;
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 24) {
		close(fd);
		return false;
	}
	size_t want = (uint64_t)sb.st_size < scan_cap ? (size_t)sb.st_size : scan_cap;
	size_t got = 0u;
	while (got < want) {
		ssize_t r = read(fd, scan_buf + got, want - got);
		if (r < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (r == 0) break;
		got += (size_t)r;
	}
	close(fd);
	return mtpd_parse_jpeg_exif_thumb_buf(scan_buf, got, thumb_off_out, thumb_len_out);
}

static int mtpd_send_response(struct mtpd_ctx *ctx, uint16_t code, uint32_t txid,
                              uint32_t nparams, const uint32_t *params)
{
	uint8_t pkt[MTP_MAX_CMD_BYTES];
	uint32_t len = MTP_HDR_BYTES + nparams * 4u;
	int rc;
	if (nparams > 5u) nparams = 5u;
	wr_le32(pkt + 0u, len);
	wr_le16(pkt + 4u, MTP_CONTAINER_RESP);
	wr_le16(pkt + 6u, code);
	wr_le32(pkt + 8u, txid);
	for (uint32_t i = 0u; i < nparams; ++i) {
		wr_le32(pkt + 12u + i * 4u, params[i]);
	}
	rc = mtpd_write_all(ctx, pkt, len);
	if (rc < 0) return rc;
	return mtpd_finish_tx_container(ctx, len);
}

static int mtpd_send_data_buf(struct mtpd_ctx *ctx, uint16_t code, uint32_t txid,
                              const uint8_t *payload, size_t payload_len)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint64_t total = (uint64_t)MTP_HDR_BYTES + (uint64_t)payload_len;
	uint32_t wire_len = (total >= 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)total;
	int rc;

	wr_le32(hdr + 0u, wire_len);
	wr_le16(hdr + 4u, MTP_CONTAINER_DATA);
	wr_le16(hdr + 6u, code);
	wr_le32(hdr + 8u, txid);

	/* Always coalesce the 12-byte MTP DATA header with the leading payload chunk so
	 * DWC3 Bulk IN never emits a standalone 12-byte short packet (< 512/1024 MPS) that
	 * could prematurely terminate the MTP container on Windows WpdMtp.dll. */
	size_t first_cap = mtpd_first_chunk_payload_cap(sizeof(ctx->stream_buf));
	size_t first_len = payload_len < first_cap ? payload_len : first_cap;
	memcpy(ctx->stream_buf, hdr, MTP_HDR_BYTES);
	if (first_len > 0u) {
		memcpy(ctx->stream_buf + MTP_HDR_BYTES, payload, first_len);
	}
	rc = mtpd_write_all(ctx, ctx->stream_buf, MTP_HDR_BYTES + first_len);
	if (rc == 0 && first_len < payload_len) {
		rc = mtpd_write_all(ctx, payload + first_len, payload_len - first_len);
	}
	if (rc < 0) return rc;
	return mtpd_finish_tx_container(ctx, total);
}

/* ---- Object Property Encoding (Windows WpdMtp.dll Critical Path) ---- */
static const uint16_t k_supported_obj_props[] = {
	MTP_OPROP_STORAGE_ID,
	MTP_OPROP_OBJECT_FORMAT,
	MTP_OPROP_PROTECTION_STATUS,
	MTP_OPROP_OBJECT_SIZE,
	MTP_OPROP_OBJECT_FILENAME,
	MTP_OPROP_DATE_CREATED,
	MTP_OPROP_DATE_MODIFIED,
	MTP_OPROP_PARENT_OBJECT,
	MTP_OPROP_PERSISTENT_UID,
	MTP_OPROP_NAME,
};
#define K_NUM_OBJ_PROPS ((uint32_t)(sizeof(k_supported_obj_props) / sizeof(k_supported_obj_props[0])))

static uint16_t mtpd_obj_prop_datatype(uint16_t prop_code)
{
	switch (prop_code) {
	case MTP_OPROP_STORAGE_ID:
	case MTP_OPROP_PARENT_OBJECT:
		return MTP_TYPE_UINT32;
	case MTP_OPROP_OBJECT_FORMAT:
	case MTP_OPROP_PROTECTION_STATUS:
		return MTP_TYPE_UINT16;
	case MTP_OPROP_OBJECT_SIZE:
		return MTP_TYPE_UINT64;
	case MTP_OPROP_PERSISTENT_UID:
		return MTP_TYPE_UINT128;
	case MTP_OPROP_OBJECT_FILENAME:
	case MTP_OPROP_DATE_CREATED:
	case MTP_OPROP_DATE_MODIFIED:
	case MTP_OPROP_NAME:
		return MTP_TYPE_STR;
	default:
		return 0u;
	}
}

static bool mtpd_encode_obj_prop_value(struct mtpd_buf *b, const struct mtpd_obj *o, uint16_t prop_code)
{
	char tbuf[32];
	switch (prop_code) {
	case MTP_OPROP_STORAGE_ID:
		mbuf_put_u32(b, o->storage_id);
		return true;
	case MTP_OPROP_OBJECT_FORMAT:
		mbuf_put_u16(b, o->format);
		return true;
	case MTP_OPROP_PROTECTION_STATUS:
		mbuf_put_u16(b, 0x0000u); /* No protection (read-write) */
		return true;
	case MTP_OPROP_OBJECT_SIZE:
		mbuf_put_u64(b, o->size);
		return true;
	case MTP_OPROP_OBJECT_FILENAME:
	case MTP_OPROP_NAME:
		mbuf_put_ptp_str(b, o->name);
		return true;
	case MTP_OPROP_DATE_CREATED:
		mtpd_format_ptp_time(o->ctime, tbuf);
		mbuf_put_ptp_str(b, tbuf);
		return true;
	case MTP_OPROP_DATE_MODIFIED:
		mtpd_format_ptp_time(o->mtime, tbuf);
		mbuf_put_ptp_str(b, tbuf);
		return true;
	case MTP_OPROP_PARENT_OBJECT:
		mbuf_put_u32(b, o->parent_handle);
		return true;
	case MTP_OPROP_PERSISTENT_UID:
		mbuf_put_u128(b, ((uint64_t)o->storage_id << 32) | (uint64_t)o->handle,
		              (uint64_t)(o->mtime > 0 ? o->mtime : 0));
		return true;
	default:
		return false;
	}
}

/* ---- Recursive Safe Deletion Inside Sandbox ---- */
static int mtpd_delete_tree_safe(const struct mtpd_storage *st, const char *path, uint32_t depth)
{
	struct stat lst;
	if (!mtpd_verify_existing_path_safe(st, path, &lst) || depth > MTP_MAX_DEPTH) {
		return -EACCES;
	}
	if (!S_ISDIR(lst.st_mode)) {
		return unlink(path) == 0 ? 0 : -errno;
	}
	DIR *dp = opendir(path);
	if (!dp) return -errno;
	struct dirent *de;
	int first_err = 0;
	while ((de = readdir(dp)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		char child[PATH_MAX];
		if (!mtpd_build_safe_child_path(st, path, de->d_name, child)) {
			if (!first_err) first_err = -EACCES;
			continue;
		}
		int rc = mtpd_delete_tree_safe(st, child, depth + 1u);
		if (rc < 0 && !first_err) first_err = rc;
	}
	closedir(dp);
	if (first_err < 0) return first_err;
	return rmdir(path) == 0 ? 0 : -errno;
}

struct mtpd_pending_ev {
	uint16_t code;
	uint32_t handle;
};

static void mtpd_queue_ev(struct mtpd_pending_ev *evs, uint32_t *ev_cnt, uint32_t ev_cap,
                          uint16_t code, uint32_t handle)
{
	if (evs && ev_cnt && *ev_cnt < ev_cap) {
		evs[*ev_cnt].code = code;
		evs[*ev_cnt].handle = handle;
		(*ev_cnt)++;
	}
}

static void mtpd_mark_subtree_deleted_notify(struct mtpd_ctx *ctx, uint32_t handle,
                                             struct mtpd_pending_ev *evs,
                                             uint32_t *ev_cnt, uint32_t ev_cap)
{
	struct mtpd_obj *o = mtpd_find_obj(ctx, handle);
	if (!o) return;
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		if (!ctx->objs[i].deleted && ctx->objs[i].parent_handle == handle) {
			mtpd_mark_subtree_deleted_notify(ctx, ctx->objs[i].handle, evs, ev_cnt, ev_cap);
		}
	}
	o = mtpd_find_obj(ctx, handle);
	if (o) {
		o->deleted = 1u;
		mtpd_queue_ev(evs, ev_cnt, ev_cap, MTP_EV_OBJECT_REMOVED, handle);
	}
}

static void mtpd_mark_subtree_deleted(struct mtpd_ctx *ctx, uint32_t handle)
{
	mtpd_mark_subtree_deleted_notify(ctx, handle, NULL, NULL, 0u);
}

/* Incremental directory diff: detects newly captured photos/videos, modified sizes,
 * new DCIM/101APPLE subdirs, and deletions while respecting sandbox & pending uploads. */
static void mtpd_scan_dir_notify(struct mtpd_ctx *ctx, struct mtpd_storage *st,
                                 uint32_t parent_handle, const char *dir_path,
                                 uint32_t depth, struct mtpd_pending_ev *evs,
                                 uint32_t *ev_cnt, uint32_t ev_cap)
{
	DIR *dp;
	struct dirent *de;
	if (!st || !st->root_ready || !dir_path || depth > MTP_MAX_DEPTH) return;

	dp = opendir(dir_path);
	if (!dp) return;

	while ((de = readdir(dp)) != NULL) {
		char child_path[PATH_MAX];
		struct stat lst;
		if (!mtpd_validate_filename(de->d_name)) continue;
		if (!mtpd_build_safe_child_path(st, dir_path, de->d_name, child_path)) continue;
		if (!mtpd_verify_existing_path_safe(st, child_path, &lst)) continue;
		bool is_dir = S_ISDIR(lst.st_mode);
		uint64_t fsize = is_dir ? 0u : (lst.st_size > 0 ? (uint64_t)lst.st_size : 0u);
		int64_t fmtime = (int64_t)lst.st_mtime;
		int64_t fctime = (int64_t)lst.st_ctime;
		uint16_t fmt = mtpd_guess_format(de->d_name, is_dir);

		struct mtpd_obj *existing = mtpd_find_obj_by_path(ctx, st->id, child_path);
		uint32_t child_handle = 0u;
		if (!existing) {
			struct mtpd_obj *added = mtpd_add_or_update_obj(
			    ctx, st->id, parent_handle, de->d_name, child_path, fmt, is_dir,
			    fsize, fmtime, fctime);
			if (!added) continue;
			child_handle = added->handle;
			if (!(ctx->pending_send && child_handle == ctx->pending_handle)) {
				mtpd_queue_ev(evs, ev_cnt, ev_cap, MTP_EV_OBJECT_ADDED, child_handle);
			}
		} else {
			child_handle = existing->handle;
			bool changed = (!is_dir && (existing->size != fsize || existing->mtime != fmtime));
			existing->size = fsize;
			existing->mtime = fmtime;
			existing->ctime = fctime;
			existing->format = fmt;
			existing->is_dir = is_dir ? 1u : 0u;
			if (changed && !(ctx->pending_send && child_handle == ctx->pending_handle)) {
				mtpd_queue_ev(evs, ev_cnt, ev_cap, MTP_EV_OBJECT_INFO_CHANGED, child_handle);
			}
		}
		if (is_dir && child_handle > 0u) {
			char subcopy[PATH_MAX];
			snprintf(subcopy, sizeof(subcopy), "%.*s", (int)(sizeof(subcopy) - 1u), child_path);
			mtpd_scan_dir_notify(ctx, st, child_handle, subcopy, depth + 1u, evs, ev_cnt, ev_cap);
			struct mtpd_obj *after = mtpd_find_obj(ctx, child_handle);
			if (after) after->children_scanned = 1u;
		}
	}
	closedir(dp);

	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->storage_id == st->id && o->parent_handle == parent_handle) {
			if (ctx->pending_send && o->handle == ctx->pending_handle) continue;
			struct stat chk;
			if (!mtpd_verify_existing_path_safe(st, o->full_path, &chk)) {
				mtpd_mark_subtree_deleted_notify(ctx, o->handle, evs, ev_cnt, ev_cap);
			}
		}
	}
}

/* Host-testable incremental rescan + Interrupt IN event push (ObjectAdded 0x4002 /
 * ObjectRemoved 0x4003 / ObjectInfoChanged 0x4007). Safe to call concurrently with mtpd_step(). */
static int mtpd_rescan_and_notify(struct mtpd_ctx *ctx, uint32_t storage_id)
{
	struct mtpd_pending_ev evs[MTP_MAX_EVENTS_PER_SCAN];
	uint32_t ev_cnt = 0u;
	int emitted = 0;

	if (!ctx) return -EINVAL;
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return 0;
	}
	mtpd_refresh_storage_roots(ctx);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		struct mtpd_storage *st = &ctx->storages[i];
		if (storage_id != 0xFFFFFFFFu && st->id != storage_id) continue;
		if (!ctx->root_scanned[i] || !st->root_ready) continue;
		mtpd_scan_dir_notify(ctx, st, 0u, st->root_real, 0u, evs, &ev_cnt, MTP_MAX_EVENTS_PER_SCAN);
	}
	mtpd_unlock(ctx);

	for (uint32_t k = 0u; k < ev_cnt; ++k) {
		if (mtpd_emit_event(ctx, evs[k].code, evs[k].handle) == 0) {
			emitted++;
		}
	}
	return emitted;
}

