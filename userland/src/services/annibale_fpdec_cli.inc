// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// CLI commands, credential store, Manifest.plist + recursive bundle scanner
// for annibale_fpdec.c.

#ifndef ANNIBALE_FPDEC_LIBRARY_ONLY

static DIR *
opendir_nofollow_cloexec(const char *path)
{
	if (path == NULL || path[0] == '\0') {
		return NULL;
	}
	int dfd = open_retry(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
	if (dfd < 0) {
		return NULL;
	}
	DIR *d = fdopendir(dfd);
	if (d == NULL) {
		close(dfd);
		return NULL;
	}
	return d;
}

static bool
ends_with(const char *s, const char *suf)
{
	size_t sl = strlen(s);
	size_t fl = strlen(suf);
	return sl >= fl && strcmp(s + (sl - fl), suf) == 0;
}

static bool
ends_with_ci(const char *s, const char *suf)
{
	size_t sl = strlen(s);
	size_t fl = strlen(suf);
	if (sl < fl) return false;
	for (size_t i = 0u; i < fl; i++) {
		int a = tolower((unsigned char)s[sl - fl + i]);
		int b = tolower((unsigned char)suf[i]);
		if (a != b) return false;
	}
	return true;
}

static bool
path_within_root(const char *root_real, const char *cand_real)
{
	size_t rlen = strlen(root_real);
	if (strncmp(cand_real, root_real, rlen) != 0) return false;
	return cand_real[rlen] == '\0' || cand_real[rlen] == '/';
}

static bool
verify_regular_inside_root(const char *root_real, const char *path)
{
	struct stat lst;
	if (lstat(path, &lst) != 0 || S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
		return false;
	}
	char rbuf[PATH_MAX];
	if (realpath(path, rbuf) == NULL) return false;
	return path_within_root(root_real, rbuf);
}

static void
json_print_escaped(FILE *fp, const char *s)
{
	fputc('"', fp);
	if (s != NULL) {
		for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
			if (*p == '"') fputs("\\\"", fp);
			else if (*p == '\\') fputs("\\\\", fp);
			else if (*p == '\n') fputs("\\n", fp);
			else if (*p == '\r') fputs("\\r", fp);
			else if (*p == '\t') fputs("\\t", fp);
			else if (*p < 0x20u) fprintf(fp, "\\u%04x", (unsigned)*p);
			else fputc((int)*p, fp);
		}
	}
	fputc('"', fp);
}

static void
sanitize_basename(const char *path, char *out, size_t cap)
{
	const char *base = strrchr(path, '/');
	base = (base != NULL) ? (base + 1) : path;
	size_t o = 0u;
	for (size_t i = 0u; base[i] != '\0' && o + 1u < cap; i++) {
		unsigned char c = (unsigned char)base[i];
		if (c >= 0x20u && c < 0x7fu && c != '"' && c != '\\') {
			out[o++] = (char)c;
		}
	}
	out[o] = '\0';
}

static annibale_fpdec_err_t
load_single_cred_file(const char *path, annibale_fpdec_cred_t *out)
{
	uint8_t *buf = NULL;
	size_t len = 0u;
	annibale_fpdec_err_t err = read_file_strict(path, ANNIBALE_FPDEC_MAX_CRED_BYTES, &buf, &len);
	if (err != ANNIBALE_FPDEC_OK) return err;
	err = annibale_fpdec_parse_cred(buf, len, out);
	annibale_fpdec_secure_zero(buf, len);
	free(buf);
	if (err != ANNIBALE_FPDEC_OK) return err;

	sanitize_basename(path, out->source_name, sizeof(out->source_name));
	if (!out->has_selector && strlen(out->source_name) >= 17u) {
		char sel_try[18];
		memcpy(sel_try, out->source_name, 17u);
		sel_try[17] = '\0';
		uint32_t u = 0u, k = 0u;
		if (annibale_fpdec_parse_selector_str(sel_try, &u, &k) &&
		    (out->source_name[17] == '.' || out->source_name[17] == '\0')) {
			out->has_selector = true;
			out->user_id = u;
			out->key_id = k;
		}
	}
	return ANNIBALE_FPDEC_OK;
}

static size_t
load_cred_dir(const char *dir_path, annibale_fpdec_cred_t *creds, size_t max_creds)
{
	if (dir_path == NULL || creds == NULL || max_creds == 0u) return 0u;
	struct stat dst;
	if (lstat(dir_path, &dst) != 0 || S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode)) {
		return 0u;
	}
	DIR *d = opendir_nofollow_cloexec(dir_path);
	if (d == NULL) return 0u;
	size_t loaded = 0u;
	struct dirent *de;
	while ((de = readdir(d)) != NULL && loaded < max_creds) {
		if (de->d_name[0] == '.') continue;
		if (ends_with_ci(de->d_name, ".tmp")) continue;
		if (!(ends_with_ci(de->d_name, ".cred") || ends_with_ci(de->d_name, ".bin") ||
		      ends_with_ci(de->d_name, ".hex") || ends_with_ci(de->d_name, ".fpsenr2") ||
		      ends_with_ci(de->d_name, ".fpsenr1") || ends_with_ci(de->d_name, ".model"))) {
			continue;
		}
		char full[PATH_MAX];
		int n = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(full)) continue;
		if (load_single_cred_file(full, &creds[loaded]) == ANNIBALE_FPDEC_OK) {
			loaded++;
		}
	}
	closedir(d);
	return loaded;
}

typedef struct {
	char bin_path[PATH_MAX];
	char supf_v5_path[PATH_MAX];
	char supf_v3_path[PATH_MAX];
	char sinf_path[PATH_MAX];
} bundle_target_t;

typedef struct {
	bundle_target_t *items;
	size_t count;
	size_t cap;
} target_list_t;

static void
target_list_free(target_list_t *tl)
{
	free(tl->items);
	tl->items = NULL;
	tl->count = 0u;
	tl->cap = 0u;
}

static bool
target_list_contains(const target_list_t *tl, const char *bin_path)
{
	for (size_t i = 0u; i < tl->count; i++) {
		if (strcmp(tl->items[i].bin_path, bin_path) == 0) return true;
	}
	return false;
}

static annibale_fpdec_err_t
target_list_push(target_list_t *tl, const bundle_target_t *item)
{
	if (target_list_contains(tl, item->bin_path)) return ANNIBALE_FPDEC_OK;
	if (tl->count == tl->cap) {
		size_t ncap = (tl->cap == 0u) ? 16u : (tl->cap * 2u);
		if (ncap > 2048u) return ANNIBALE_FPDEC_ERR_BOUNDS;
		bundle_target_t *ni = (bundle_target_t *)realloc(tl->items, ncap * sizeof(*ni));
		if (ni == NULL) return ANNIBALE_FPDEC_ERR_OOM;
		tl->items = ni;
		tl->cap = ncap;
	}
	tl->items[tl->count++] = *item;
	return ANNIBALE_FPDEC_OK;
}

static bool
find_enclosing_app_sinf(const char *root_real, const char *bundle_dir, char out[PATH_MAX])
{
	char cur[PATH_MAX];
	if (strlen(bundle_dir) >= sizeof(cur)) return false;
	strcpy(cur, bundle_dir);

	for (unsigned depth = 0u; depth < 12u; depth++) {
		if (!path_within_root(root_real, cur)) break;
		if (ends_with(cur, ".app")) {
			char sc_dir[PATH_MAX];
			int n = snprintf(sc_dir, sizeof(sc_dir), "%s/SC_Info", cur);
			if (n > 0 && (size_t)n < sizeof(sc_dir)) {
				const char *base = strrchr(cur, '/');
				base = base ? base + 1 : cur;
				size_t stem_len = strlen(base) - 4u;
				char pref[PATH_MAX];
				if (stem_len > 0u && stem_len < 240u) {
					int pn = snprintf(pref, sizeof(pref), "%s/%.*s.sinf",
					    sc_dir, (int)stem_len, base);
					if (pn > 0 && (size_t)pn < sizeof(pref) &&
					    verify_regular_inside_root(root_real, pref)) {
						strcpy(out, pref);
						return true;
					}
					pn = snprintf(pref, sizeof(pref), "%s/%.*s.v4.sinf",
					    sc_dir, (int)stem_len, base);
					if (pn > 0 && (size_t)pn < sizeof(pref) &&
					    verify_regular_inside_root(root_real, pref)) {
						strcpy(out, pref);
						return true;
					}
				}
				DIR *d = opendir_nofollow_cloexec(sc_dir);
				if (d != NULL) {
					char any_v4[PATH_MAX] = "";
					struct dirent *de;
					while ((de = readdir(d)) != NULL) {
						if (!ends_with(de->d_name, ".sinf")) continue;
						char cand[PATH_MAX];
						int cn = snprintf(cand, sizeof(cand), "%s/%s", sc_dir, de->d_name);
						if (cn <= 0 || (size_t)cn >= sizeof(cand)) continue;
						if (!verify_regular_inside_root(root_real, cand)) continue;
						if (!ends_with(de->d_name, ".v4.sinf")) {
							strcpy(out, cand);
							closedir(d);
							return true;
						} else if (any_v4[0] == '\0') {
							strcpy(any_v4, cand);
						}
					}
					closedir(d);
					if (any_v4[0] != '\0') {
						strcpy(out, any_v4);
						return true;
					}
				}
			}
		}
		if (strcmp(cur, root_real) == 0) break;
		char *slash = strrchr(cur, '/');
		if (slash == NULL || slash == cur) break;
		*slash = '\0';
	}
	return false;
}

static annibale_fpdec_err_t
register_bundle_target(const char *root_real, const char *parent_dir, const char *stem,
    target_list_t *tl)
{
	if (stem[0] == '\0' || strchr(stem, '/') != NULL || strcmp(stem, ".") == 0 || strcmp(stem, "..") == 0) {
		return ANNIBALE_FPDEC_ERR_UNSAFE_PATH;
	}
	bundle_target_t *t = (bundle_target_t *)calloc(1u, sizeof(*t));
	if (t == NULL) {
		return ANNIBALE_FPDEC_ERR_OOM;
	}
	annibale_fpdec_err_t rc = ANNIBALE_FPDEC_OK;

	int n = snprintf(t->bin_path, sizeof(t->bin_path), "%s/%s", parent_dir, stem);
	if (n <= 0 || (size_t)n >= sizeof(t->bin_path)) {
		rc = ANNIBALE_FPDEC_ERR_BOUNDS;
		goto out;
	}
	if (!verify_regular_inside_root(root_real, t->bin_path)) {
		goto out;
	}

	char cand[PATH_MAX];
	int n5 = snprintf(cand, sizeof(cand), "%s/SC_Info/%s.v5.supf", parent_dir, stem);
	if (n5 > 0 && (size_t)n5 < sizeof(cand) && verify_regular_inside_root(root_real, cand)) {
		strcpy(t->supf_v5_path, cand);
	}
	int n3 = snprintf(cand, sizeof(cand), "%s/SC_Info/%s.supf", parent_dir, stem);
	if (n3 > 0 && (size_t)n3 < sizeof(cand) && verify_regular_inside_root(root_real, cand)) {
		strcpy(t->supf_v3_path, cand);
	}
	if (t->supf_v5_path[0] == '\0' && t->supf_v3_path[0] == '\0') {
		goto out;
	}

	bool found_sinf = false;
	if (t->supf_v5_path[0] != '\0') {
		int ns1 = snprintf(cand, sizeof(cand), "%s/SC_Info/%s.v4.sinf", parent_dir, stem);
		if (ns1 > 0 && (size_t)ns1 < sizeof(cand) && verify_regular_inside_root(root_real, cand)) {
			strcpy(t->sinf_path, cand);
			found_sinf = true;
		}
	}
	if (!found_sinf) {
		int ns2 = snprintf(cand, sizeof(cand), "%s/SC_Info/%s.sinf", parent_dir, stem);
		if (ns2 > 0 && (size_t)ns2 < sizeof(cand) && verify_regular_inside_root(root_real, cand)) {
			strcpy(t->sinf_path, cand);
			found_sinf = true;
		}
	}
	if (!found_sinf) {
		int ns1 = snprintf(cand, sizeof(cand), "%s/SC_Info/%s.v4.sinf", parent_dir, stem);
		if (ns1 > 0 && (size_t)ns1 < sizeof(cand) && verify_regular_inside_root(root_real, cand)) {
			strcpy(t->sinf_path, cand);
			found_sinf = true;
		}
	}
	if (!found_sinf && !find_enclosing_app_sinf(root_real, parent_dir, t->sinf_path)) {
		goto out;
	}

	rc = target_list_push(tl, t);
out:
	free(t);
	return rc;
}

static void
xml_unescape_copy(const char *src, size_t src_len, char *dst, size_t dst_cap)
{
	size_t o = 0u;
	for (size_t i = 0u; i < src_len && o + 1u < dst_cap; ) {
		if (src[i] == '&') {
			if (i + 5u <= src_len && memcmp(src + i, "&amp;", 5u) == 0) { dst[o++] = '&'; i += 5u; continue; }
			if (i + 4u <= src_len && memcmp(src + i, "&lt;", 4u) == 0) { dst[o++] = '<'; i += 4u; continue; }
			if (i + 4u <= src_len && memcmp(src + i, "&gt;", 4u) == 0) { dst[o++] = '>'; i += 4u; continue; }
			if (i + 6u <= src_len && memcmp(src + i, "&quot;", 6u) == 0) { dst[o++] = '"'; i += 6u; continue; }
			if (i + 6u <= src_len && memcmp(src + i, "&apos;", 6u) == 0) { dst[o++] = '\''; i += 6u; continue; }
		}
		dst[o++] = src[i++];
	}
	dst[o] = '\0';
}

static annibale_fpdec_err_t
parse_manifest_plist_targets(const char *root_real, target_list_t *tl)
{
	char mpath[PATH_MAX];
	int mn = snprintf(mpath, sizeof(mpath), "%s/SC_Info/Manifest.plist", root_real);
	if (mn <= 0 || (size_t)mn >= sizeof(mpath)) return ANNIBALE_FPDEC_ERR_BOUNDS;
	if (!verify_regular_inside_root(root_real, mpath)) return ANNIBALE_FPDEC_OK;

	uint8_t *raw = NULL;
	size_t rlen = 0u;
	if (read_file_strict(mpath, 524288u, &raw, &rlen) != ANNIBALE_FPDEC_OK || rlen == 0u || raw == NULL) {
		free(raw);
		return ANNIBALE_FPDEC_OK;
	}
	char *xml = (char *)malloc(rlen + 1u);
	if (xml == NULL) {
		free(raw);
		return ANNIBALE_FPDEC_ERR_OOM;
	}
	memcpy(xml, raw, rlen);
	xml[rlen] = '\0';
	free(raw);

	static const char *const k_keys[2] = {
		"<key>SinfPaths</key>",
		"<key>SinfReplicationPaths</key>",
	};
	for (size_t ki = 0u; ki < 2u; ki++) {
		const char *kp = strstr(xml, k_keys[ki]);
		if (kp == NULL) continue;
		const char *after_k = kp + strlen(k_keys[ki]);
		const char *next_k = strstr(after_k, "<key>");
		const char *ap = strstr(after_k, "<array>");
		if (ap == NULL || (next_k != NULL && next_k < ap)) continue;
		const char *ae = strstr(ap, "</array>");
		if (ae == NULL) continue;
		const char *p = ap + 7;
		while (p < ae) {
			const char *sp = strstr(p, "<string>");
			if (sp == NULL || sp >= ae) break;
			sp += 8;
			const char *se = strstr(sp, "</string>");
			if (se == NULL || se > ae) break;
			char rel[PATH_MAX];
			xml_unescape_copy(sp, (size_t)(se - sp), rel, sizeof(rel));
			if (!annibale_fpdec_relpath_safe(rel)) {
				free(xml);
				return ANNIBALE_FPDEC_ERR_UNSAFE_PATH;
			}
			const char *sc = strstr(rel, "/SC_Info/");
			const char *fname = NULL;
			char parent_dir[PATH_MAX];
			if (sc != NULL) {
				fname = sc + 9;
				int dn = snprintf(parent_dir, sizeof(parent_dir), "%s/%.*s",
				    root_real, (int)(sc - rel), rel);
				if (dn <= 0 || (size_t)dn >= sizeof(parent_dir)) {
					free(xml);
					return ANNIBALE_FPDEC_ERR_BOUNDS;
				}
			} else if (strncmp(rel, "SC_Info/", 8u) == 0) {
				fname = rel + 8;
				int dn = snprintf(parent_dir, sizeof(parent_dir), "%s", root_real);
				if (dn <= 0 || (size_t)dn >= sizeof(parent_dir)) {
					free(xml);
					return ANNIBALE_FPDEC_ERR_BOUNDS;
				}
			}
			if (fname != NULL && ends_with(fname, ".sinf") && strchr(fname, '/') == NULL) {
				char stem[256];
				size_t slen = strlen(fname) - 5u;
				if (slen > 0u && slen < sizeof(stem)) {
					memcpy(stem, fname, slen);
					stem[slen] = '\0';
					annibale_fpdec_err_t rerr = register_bundle_target(root_real, parent_dir, stem, tl);
					if (rerr != ANNIBALE_FPDEC_OK) {
						free(xml);
						return rerr;
					}
				}
			}
			p = se + 9;
		}
	}
	free(xml);
	return ANNIBALE_FPDEC_OK;
}

static annibale_fpdec_err_t
walk_bundle_dir_recursive(const char *root_real, const char *cur_dir, unsigned depth, target_list_t *tl)
{
	if (depth > 10u) return ANNIBALE_FPDEC_OK;
	struct stat dst;
	if (lstat(cur_dir, &dst) != 0 || S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode)) {
		return ANNIBALE_FPDEC_OK;
	}
	char cur_real[PATH_MAX];
	if (realpath(cur_dir, cur_real) == NULL || !path_within_root(root_real, cur_real)) {
		return ANNIBALE_FPDEC_ERR_UNSAFE_PATH;
	}
	DIR *d = opendir_nofollow_cloexec(cur_real);
	if (d == NULL) return ANNIBALE_FPDEC_OK;
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		if (strcmp(de->d_name, "__MACOSX") == 0) continue;
		char child[PATH_MAX];
		int n = snprintf(child, sizeof(child), "%s/%s", cur_real, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(child)) continue;
		struct stat cst;
		if (lstat(child, &cst) != 0 || S_ISLNK(cst.st_mode)) continue;
		if (!S_ISDIR(cst.st_mode)) continue;

		if (strcmp(de->d_name, "SC_Info") == 0) {
			DIR *sd = opendir_nofollow_cloexec(child);
			if (sd != NULL) {
				struct dirent *sde;
				while ((sde = readdir(sd)) != NULL) {
					size_t stem_len = 0u;
					if (ends_with(sde->d_name, ".v5.supf")) {
						stem_len = strlen(sde->d_name) - 8u;
					} else if (ends_with(sde->d_name, ".supf")) {
						stem_len = strlen(sde->d_name) - 5u;
					}
					if (stem_len == 0u || stem_len >= 256u) continue;
					char stem[256];
					memcpy(stem, sde->d_name, stem_len);
					stem[stem_len] = '\0';
					annibale_fpdec_err_t rerr = register_bundle_target(root_real, cur_real, stem, tl);
					if (rerr != ANNIBALE_FPDEC_OK) {
						closedir(sd);
						closedir(d);
						return rerr;
					}
				}
				closedir(sd);
			}
		} else {
			annibale_fpdec_err_t werr = walk_bundle_dir_recursive(root_real, child, depth + 1u, tl);
			if (werr != ANNIBALE_FPDEC_OK) {
				closedir(d);
				return werr;
			}
		}
	}
	closedir(d);
	return ANNIBALE_FPDEC_OK;
}

static annibale_fpdec_err_t
discover_bundle_targets(const char *bundle_path, char root_real[PATH_MAX], target_list_t *tl)
{
	struct stat bst;
	if (lstat(bundle_path, &bst) != 0 || S_ISLNK(bst.st_mode) || !S_ISDIR(bst.st_mode)) {
		return ANNIBALE_FPDEC_ERR_UNSAFE_PATH;
	}
	if (realpath(bundle_path, root_real) == NULL) return ANNIBALE_FPDEC_ERR_IO;
	annibale_fpdec_err_t err = parse_manifest_plist_targets(root_real, tl);
	if (err != ANNIBALE_FPDEC_OK) return err;
	return walk_bundle_dir_recursive(root_real, root_real, 0u, tl);
}

static annibale_fpdec_err_t
process_bundle(const char *bundle_path, const annibale_fpdec_cred_t *creds, size_t cred_count,
    const char *ldid_path, bool dry_run, annibale_fpdec_backend_t backend, annibale_fpdec_stats_t *stats,
    bool emit_items_json, bool *first_item_flag)
{
	char root_real[PATH_MAX];
	target_list_t tl;
	memset(&tl, 0, sizeof(tl));
	annibale_fpdec_err_t err = discover_bundle_targets(bundle_path, root_real, &tl);
	if (err != ANNIBALE_FPDEC_OK) {
		target_list_free(&tl);
		stats->errors++;
		return err;
	}
	stats->bundles_scanned++;
	bool any_decrypted_in_bundle = false;
	annibale_fpdec_err_t worst_err = ANNIBALE_FPDEC_OK;

	for (size_t i = 0u; i < tl.count; i++) {
		const bundle_target_t *t = &tl.items[i];
		stats->binaries_inspected++;

		int fd = open_retry(t->bin_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
		if (fd < 0) {
			stats->errors++;
			worst_err = ANNIBALE_FPDEC_ERR_IO;
			continue;
		}
		struct stat st;
		if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
			close(fd);
			continue;
		}
		annibale_fpdec_macho_t macho;
		annibale_fpdec_err_t merr = annibale_fpdec_parse_macho_fd(fd, (uint64_t)st.st_size, &macho);
		close(fd);
		if (merr != ANNIBALE_FPDEC_OK) {
			continue;
		}
		if (macho.encrypted_count == 0u) {
			stats->binaries_already_clear++;
			continue;
		}
		stats->binaries_encrypted++;

		uint8_t *sinf_buf = NULL, *supf_buf = NULL, *v3_buf = NULL;
		size_t sinf_len = 0u, supf_len = 0u, v3_len = 0u;
		annibale_fpdec_err_t rerr = read_file_strict(t->sinf_path, ANNIBALE_FPDEC_MAX_SINF_BYTES, &sinf_buf, &sinf_len);
		if (rerr != ANNIBALE_FPDEC_OK) {
			stats->errors++;
			worst_err = rerr;
			continue;
		}

		const char *primary_supf = (t->supf_v5_path[0] != '\0') ? t->supf_v5_path : t->supf_v3_path;
		rerr = read_file_strict(primary_supf, ANNIBALE_FPDEC_MAX_SUPF_BYTES, &supf_buf, &supf_len);
		if (rerr != ANNIBALE_FPDEC_OK) {
			free(sinf_buf);
			stats->errors++;
			worst_err = rerr;
			continue;
		}
		if (t->supf_v5_path[0] != '\0' && t->supf_v3_path[0] != '\0') {
			if (read_file_strict(t->supf_v3_path, ANNIBALE_FPDEC_MAX_SUPF_BYTES, &v3_buf, &v3_len) == ANNIBALE_FPDEC_OK) {
				if (v3_len == 0u) {
					free(v3_buf);
					v3_buf = NULL;
				}
			}
		}

		annibale_fpdec_sinf_t sinf_meta;
		char sel_str[24] = "unknown";
		if (annibale_fpdec_parse_sinf(sinf_buf, sinf_len, &sinf_meta) == ANNIBALE_FPDEC_OK) {
			snprintf(sel_str, sizeof(sel_str), "%08x:%08x", sinf_meta.user_id, sinf_meta.key_id);
		}

		uint64_t pages = 0ULL;
		bool unmatched = false;
		bool kernel_reg = false;
		annibale_fpdec_err_t derr = annibale_fpdec_decrypt_file_atomic_ex(
		    t->bin_path, sinf_buf, sinf_len,
		    supf_buf, supf_len, v3_buf, v3_len,
		    creds, cred_count, ldid_path, dry_run,
		    backend, ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV,
		    &pages, &unmatched, &kernel_reg);
		(void)kernel_reg;
		free(sinf_buf);
		free(supf_buf);
		free(v3_buf);

		const char *rel_bin = t->bin_path + strlen(root_real);
		if (*rel_bin == '/') rel_bin++;

		if (derr == ANNIBALE_FPDEC_OK) {
			stats->binaries_decrypted++;
			stats->pages_decrypted += pages;
			any_decrypted_in_bundle = true;
		} else if (unmatched) {
			stats->binaries_unmatched++;
			if (worst_err == ANNIBALE_FPDEC_OK) worst_err = ANNIBALE_FPDEC_ERR_KEY_MISMATCH;
		} else {
			stats->errors++;
			worst_err = derr;
		}

		if (emit_items_json) {
			if (!(*first_item_flag)) fputc(',', stdout);
			*first_item_flag = false;
			fputs("{\"binary\":", stdout);
			json_print_escaped(stdout, rel_bin);
			fprintf(stdout, ",\"selector\":\"%s\",\"pages\":%llu,\"status\":",
			    sel_str, (unsigned long long)pages);
			json_print_escaped(stdout, unmatched ? "unmatched_selector" : annibale_fpdec_err_str(derr));
			fputc('}', stdout);
		}
	}
	if (any_decrypted_in_bundle) stats->bundles_decrypted++;
	target_list_free(&tl);
	return worst_err;
}

static int
cmd_import(const char *src_path, const char *dest_dir, const char *selector_opt, bool as_json)
{
	uint8_t *raw = NULL;
	size_t raw_len = 0u;
	annibale_fpdec_err_t err = read_file_strict(src_path, ANNIBALE_FPDEC_MAX_CRED_BYTES, &raw, &raw_len);
	if (err != ANNIBALE_FPDEC_OK) {
		if (as_json) printf("{\"status\":\"error\",\"error\":\"%s\"}\n", annibale_fpdec_err_str(err));
		else fprintf(stderr, "annibale_fpdec: import read failed: %s\n", annibale_fpdec_err_str(err));
		return 1;
	}
	annibale_fpdec_cred_t cred;
	err = annibale_fpdec_parse_cred(raw, raw_len, &cred);
	if (err != ANNIBALE_FPDEC_OK) {
		annibale_fpdec_secure_zero(raw, raw_len);
		free(raw);
		if (as_json) printf("{\"status\":\"error\",\"error\":\"%s\"}\n", annibale_fpdec_err_str(err));
		else fprintf(stderr, "annibale_fpdec: invalid credential/model format\n");
		return 1;
	}

	uint32_t sel_u = 0u, sel_k = 0u;
	bool has_sel = cred.has_selector;
	if (has_sel) {
		sel_u = cred.user_id;
		sel_k = cred.key_id;
	}
	if (selector_opt != NULL) {
		uint32_t opt_u = 0u, opt_k = 0u;
		if (!annibale_fpdec_parse_selector_str(selector_opt, &opt_u, &opt_k)) {
			annibale_fpdec_secure_zero(raw, raw_len);
			annibale_fpdec_secure_zero(&cred, sizeof(cred));
			free(raw);
			if (as_json) printf("{\"status\":\"error\",\"error\":\"invalid_selector\"}\n");
			else fprintf(stderr, "annibale_fpdec: selector must be 8hex:8hex\n");
			return 1;
		}
		if (cred.has_selector && (opt_u != cred.user_id || opt_k != cred.key_id)) {
			annibale_fpdec_secure_zero(raw, raw_len);
			annibale_fpdec_secure_zero(&cred, sizeof(cred));
			free(raw);
			if (as_json) printf("{\"status\":\"error\",\"error\":\"selector_mismatch_with_model\"}\n");
			else fprintf(stderr, "annibale_fpdec: --selector does not match FPSENR2 embedded selector\n");
			return 1;
		}
		sel_u = opt_u;
		sel_k = opt_k;
		has_sel = true;
	}

	char parent[PATH_MAX];
	if (strlen(dest_dir) < sizeof(parent)) {
		strcpy(parent, dest_dir);
		char *sl = strrchr(parent, '/');
		if (sl != NULL && sl != parent) {
			*sl = '\0';
			(void)mkdir(parent, 0755);
		}
	}
	(void)mkdir(dest_dir, 0700);
	int dfd = open_retry(dest_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
	struct stat dst;
	if (dfd < 0 || fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
		if (dfd >= 0) close(dfd);
		annibale_fpdec_secure_zero(raw, raw_len);
		annibale_fpdec_secure_zero(&cred, sizeof(cred));
		free(raw);
		if (as_json) printf("{\"status\":\"error\",\"error\":\"unsafe_cred_dir\"}\n");
		return 1;
	}
	(void)fchmod(dfd, 0700);
	close(dfd);

	const char *ext = (cred.kind == ANNIBALE_FPDEC_CRED_FPSENR2) ? "fpsenr2" :
	                  (cred.kind == ANNIBALE_FPDEC_CRED_FPSENR1) ? "fpsenr1" : "cred";
	char dst_name[64];
	if (has_sel) {
		snprintf(dst_name, sizeof(dst_name), "%08x_%08x.%s", sel_u, sel_k, ext);
	} else {
		snprintf(dst_name, sizeof(dst_name), "default.%s", ext);
	}

	char dst_path[PATH_MAX], tmp_prefix[PATH_MAX], tmp_path[PATH_MAX];
	int dn = snprintf(dst_path, sizeof(dst_path), "%s/%s", dest_dir, dst_name);
	int pn = snprintf(tmp_prefix, sizeof(tmp_prefix), "%s/.%s", dest_dir, dst_name);
	if (dn <= 0 || (size_t)dn >= sizeof(dst_path) || pn <= 0 || (size_t)pn >= sizeof(tmp_prefix)) {
		annibale_fpdec_secure_zero(raw, raw_len);
		annibale_fpdec_secure_zero(&cred, sizeof(cred));
		free(raw);
		return 1;
	}

	uint8_t norm16[16];
	const uint8_t *write_ptr = raw;
	size_t write_len = raw_len;
	if (cred.kind == ANNIBALE_FPDEC_CRED_RAW16 || cred.kind == ANNIBALE_FPDEC_CRED_HEX32) {
		for (unsigned i = 0u; i < 16u; i++) norm16[i] = (uint8_t)(cred.aes_key[i] ^ 0x30u);
		write_ptr = norm16;
		write_len = 16u;
	}

	int fd = open_unique_temp_file(tmp_prefix, "imp", tmp_path, 0600);
	bool wr_ok = false;
	if (fd >= 0) {
		wr_ok = (pwrite_exact(fd, write_ptr, write_len, 0ULL) == 0 &&
		         fchmod(fd, 0600) == 0 && fsync_retry(fd) == 0);
		close(fd);
	}
	annibale_fpdec_secure_zero(norm16, sizeof(norm16));
	annibale_fpdec_secure_zero(raw, raw_len);
	free(raw);

	if (!wr_ok || rename(tmp_path, dst_path) != 0) {
		(void)unlink(tmp_path);
		annibale_fpdec_secure_zero(&cred, sizeof(cred));
		if (as_json) printf("{\"status\":\"error\",\"error\":\"write_failed\"}\n");
		return 1;
	}

	char sel_buf[24] = "any";
	if (has_sel) snprintf(sel_buf, sizeof(sel_buf), "%08x:%08x", sel_u, sel_k);
	if (as_json) {
		printf("{\"status\":\"ok\",\"format\":\"%s\",\"selector\":\"%s\",\"bytes\":%zu,\"stored_name\":",
		    annibale_fpdec_cred_kind_str(cred.kind), sel_buf, write_len);
		json_print_escaped(stdout, dst_name);
		printf(",\"mode\":\"0600\"}\n");
	} else {
		printf("imported format=%s selector=%s bytes=%zu file=%s mode=0600\n",
		    annibale_fpdec_cred_kind_str(cred.kind), sel_buf, write_len, dst_name);
	}
	annibale_fpdec_secure_zero(&cred, sizeof(cred));
	return 0;
}

static int
cmd_inspect(const char *target_path, const annibale_fpdec_cred_t *creds, size_t cred_count, bool as_json)
{
	struct stat st;
	if (lstat(target_path, &st) != 0 || S_ISLNK(st.st_mode)) {
		if (as_json) printf("{\"status\":\"error\",\"error\":\"unsafe_or_missing_path\"}\n");
		else fprintf(stderr, "annibale_fpdec: invalid inspect target\n");
		return 1;
	}
	if (S_ISREG(st.st_mode)) {
		int fd = open_retry(target_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
		if (fd < 0) return 1;
		struct stat fst;
		if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < 0) {
			close(fd);
			if (as_json) printf("{\"status\":\"error\",\"error\":\"unsafe_or_missing_path\"}\n");
			return 1;
		}
		annibale_fpdec_macho_t macho;
		annibale_fpdec_err_t merr = annibale_fpdec_parse_macho_fd(fd, (uint64_t)fst.st_size, &macho);
		close(fd);
		if (merr != ANNIBALE_FPDEC_OK) {
			if (as_json) printf("{\"status\":\"error\",\"error\":\"%s\"}\n", annibale_fpdec_err_str(merr));
			return 1;
		}
		if (as_json) {
			printf("{\"status\":\"ok\",\"kind\":\"macho\",\"is_fat\":%s,\"slices\":%zu,\"encrypted_slices\":%zu,\"items\":[",
			    macho.is_fat ? "true" : "false", macho.slice_count, macho.encrypted_count);
			for (size_t i = 0u; i < macho.slice_count; i++) {
				const annibale_fpdec_slice_t *sl = &macho.slices[i];
				if (i > 0u) fputc(',', stdout);
				printf("{\"subtype\":%u,\"slice_offset\":%llu,\"cryptoff\":%u,\"cryptsize\":%u,\"cryptid\":%u,\"pages\":%u}",
				    sl->cpu_subtype, (unsigned long long)sl->slice_offset,
				    sl->cryptoff, sl->cryptsize, sl->cryptid, sl->cryptsize / ANNIBALE_FPDEC_PAGE_SIZE);
			}
			printf("]}\n");
		} else {
			printf("macho slices=%zu encrypted=%zu\n", macho.slice_count, macho.encrypted_count);
		}
		return 0;
	}
	if (!S_ISDIR(st.st_mode)) return 1;

	char root_real[PATH_MAX];
	target_list_t tl;
	memset(&tl, 0, sizeof(tl));
	annibale_fpdec_err_t derr = discover_bundle_targets(target_path, root_real, &tl);
	if (derr != ANNIBALE_FPDEC_OK) {
		target_list_free(&tl);
		if (as_json) printf("{\"status\":\"error\",\"error\":\"%s\"}\n", annibale_fpdec_err_str(derr));
		return 1;
	}

	uint32_t encrypted_bins = 0u, matched_bins = 0u;
	if (as_json) printf("{\"status\":\"ok\",\"kind\":\"bundle\",\"creds_loaded\":%zu,\"binaries\":[", cred_count);
	bool first = true;
	for (size_t i = 0u; i < tl.count; i++) {
		const bundle_target_t *t = &tl.items[i];
		int fd = open_retry(t->bin_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
		if (fd < 0) continue;
		struct stat fst;
		if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < 0) { close(fd); continue; }
		annibale_fpdec_macho_t macho;
		annibale_fpdec_err_t merr = annibale_fpdec_parse_macho_fd(fd, (uint64_t)fst.st_size, &macho);
		close(fd);
		if (merr != ANNIBALE_FPDEC_OK) continue;

		uint64_t pages = 0ULL;
		for (size_t s = 0u; s < macho.slice_count; s++) {
			if (macho.slices[s].cryptid == 1u) pages += macho.slices[s].cryptsize / ANNIBALE_FPDEC_PAGE_SIZE;
		}
		bool is_enc = (macho.encrypted_count > 0u);
		if (is_enc) encrypted_bins++;

		char sel_str[24] = "none";
		bool cred_match = false;
		uint8_t *sinf_buf = NULL;
		size_t sinf_len = 0u;
		if (read_file_strict(t->sinf_path, ANNIBALE_FPDEC_MAX_SINF_BYTES, &sinf_buf, &sinf_len) == ANNIBALE_FPDEC_OK) {
			annibale_fpdec_sinf_t sinf;
			if (annibale_fpdec_parse_sinf(sinf_buf, sinf_len, &sinf) == ANNIBALE_FPDEC_OK) {
				snprintf(sel_str, sizeof(sel_str), "%08x:%08x", sinf.user_id, sinf.key_id);
				uint8_t w16[16];
				if (select_cred_for_sinf(creds, cred_count, &sinf, w16) == ANNIBALE_FPDEC_OK) {
					cred_match = true;
					if (is_enc) matched_bins++;
				}
				annibale_fpdec_secure_zero(w16, sizeof(w16));
			}
			free(sinf_buf);
		}
		int supf_ver = (t->supf_v5_path[0] != '\0') ? 5 : ((t->supf_v3_path[0] != '\0') ? 3 : 0);
		const char *rel = t->bin_path + strlen(root_real);
		if (*rel == '/') rel++;
		if (as_json) {
			if (!first) fputc(',', stdout);
			first = false;
			fputs("{\"binary\":", stdout);
			json_print_escaped(stdout, rel);
			printf(",\"encrypted\":%s,\"pages\":%llu,\"supf_version\":%d,\"selector\":\"%s\",\"credential_match\":%s}",
			    is_enc ? "true" : "false", (unsigned long long)pages, supf_ver, sel_str,
			    cred_match ? "true" : "false");
		} else {
			printf("%s encrypted=%d pages=%llu supf=v%d selector=%s match=%d\n",
			    rel, is_enc ? 1 : 0, (unsigned long long)pages, supf_ver, sel_str, cred_match ? 1 : 0);
		}
	}
	if (as_json) {
		printf("],\"encrypted_binaries\":%u,\"matched_binaries\":%u}\n", encrypted_bins, matched_bins);
	}
	target_list_free(&tl);
	return 0;
}

static int
cmd_scan_installed(const char *apps_root, const annibale_fpdec_cred_t *creds, size_t cred_count,
    const char *ldid_path, bool dry_run, annibale_fpdec_backend_t backend, bool as_json)
{
	annibale_fpdec_stats_t stats;
	memset(&stats, 0, sizeof(stats));

	struct stat rst;
	if (lstat(apps_root, &rst) != 0 || S_ISLNK(rst.st_mode) || !S_ISDIR(rst.st_mode)) {
		if (as_json) {
			printf("{\"status\":\"error\",\"error\":\"missing_apps_root\"}\n");
		} else {
			fprintf(stderr, "annibale_fpdec: apps root unavailable\n");
		}
		return 1;
	}

	if (as_json) {
		printf("{\"status\":\"ok\",\"mode\":\"scan-installed\",\"dry_run\":%s,\"creds_loaded\":%zu,\"items\":[",
		    dry_run ? "true" : "false", cred_count);
	}
	bool first_item = true;
	DIR *rd = opendir_nofollow_cloexec(apps_root);
	if (rd != NULL) {
		struct dirent *rde;
		while ((rde = readdir(rd)) != NULL) {
			if (rde->d_name[0] == '.') continue;
			char entry[PATH_MAX];
			int en = snprintf(entry, sizeof(entry), "%s/%s", apps_root, rde->d_name);
			if (en <= 0 || (size_t)en >= sizeof(entry)) continue;
			struct stat est;
			if (lstat(entry, &est) != 0 || S_ISLNK(est.st_mode) || !S_ISDIR(est.st_mode)) continue;

			if (ends_with(rde->d_name, ".app")) {
				(void)process_bundle(entry, creds, cred_count, ldid_path, dry_run, backend, &stats, as_json, &first_item);
				continue;
			}
			DIR *ud = opendir_nofollow_cloexec(entry);
			if (ud == NULL) continue;
			struct dirent *ude;
			while ((ude = readdir(ud)) != NULL) {
				if (ude->d_name[0] == '.' || !ends_with(ude->d_name, ".app")) continue;
				char app_path[PATH_MAX];
				int an = snprintf(app_path, sizeof(app_path), "%s/%s", entry, ude->d_name);
				if (an <= 0 || (size_t)an >= sizeof(app_path)) continue;
				(void)process_bundle(app_path, creds, cred_count, ldid_path, dry_run, backend, &stats, as_json, &first_item);
			}
			closedir(ud);
		}
		closedir(rd);
	}

	if (as_json) {
		printf("],\"bundles_scanned\":%u,\"bundles_decrypted\":%u,\"binaries_inspected\":%u,"
		       "\"binaries_encrypted\":%u,\"binaries_decrypted\":%u,\"binaries_already_clear\":%u,"
		       "\"binaries_unmatched\":%u,\"pages_decrypted\":%llu,\"errors\":%u}\n",
		    stats.bundles_scanned, stats.bundles_decrypted, stats.binaries_inspected,
		    stats.binaries_encrypted, stats.binaries_decrypted, stats.binaries_already_clear,
		    stats.binaries_unmatched, (unsigned long long)stats.pages_decrypted, stats.errors);
	} else {
		printf("scan-installed bundles=%u decrypted_bundles=%u binaries_decrypted=%u clear=%u unmatched=%u pages=%llu errors=%u\n",
		    stats.bundles_scanned, stats.bundles_decrypted, stats.binaries_decrypted,
		    stats.binaries_already_clear, stats.binaries_unmatched,
		    (unsigned long long)stats.pages_decrypted, stats.errors);
	}
	return (stats.errors == 0u) ? 0 : 1;
}

static int
cmd_kernel_status(bool as_json)
{
	int kfd = open_retry(ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV, O_RDONLY | O_CLOEXEC, 0);
	if (kfd < 0) {
		if (as_json) printf("{\"status\":\"error\",\"error\":\"kernel_dev_unavailable\"}\n");
		else fprintf(stderr, "annibale_fpdec: %s unavailable (%s)\n", ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV, strerror(errno));
		return 1;
	}
	struct hakios_fp_stats st;
	memset(&st, 0, sizeof(st));
	int rc = ioctl(kfd, HAKIOS_FP_IOC_GET_STATS, &st);
	int saved = errno;
	close(kfd);
	if (rc != 0 || st.magic != HAKIOS_FP_ABI_MAGIC) {
		if (as_json) printf("{\"status\":\"error\",\"error\":\"ioctl_failed\"}\n");
		else fprintf(stderr, "annibale_fpdec: GET_STATS failed (%s)\n", strerror(saved));
		return 1;
	}
	if (as_json) {
		printf("{\"status\":\"ok\",\"reg_count\":%u,\"max_entries\":%u,\"total_pages\":%llu,"
		       "\"total_rec_bytes\":%llu,\"hit_attach\":%llu,\"miss_attach\":%llu,"
		       "\"pages_decrypted\":%llu,\"decrypt_errors\":%llu,\"idempotent_hits\":%llu,"
		       "\"unreg_count\":%llu}\n",
		    st.reg_count, st.max_entries, (unsigned long long)st.total_pages,
		    (unsigned long long)st.total_rec_bytes, (unsigned long long)st.hit_attach,
		    (unsigned long long)st.miss_attach, (unsigned long long)st.pages_decrypted,
		    (unsigned long long)st.decrypt_errors, (unsigned long long)st.idempotent_hits,
		    (unsigned long long)st.unreg_count);
	} else {
		printf("kernel-fp reg=%u/%u pages=%llu mem=%llu hit=%llu miss=%llu dec=%llu err=%llu idem=%llu unreg=%llu\n",
		    st.reg_count, st.max_entries, (unsigned long long)st.total_pages,
		    (unsigned long long)st.total_rec_bytes, (unsigned long long)st.hit_attach,
		    (unsigned long long)st.miss_attach, (unsigned long long)st.pages_decrypted,
		    (unsigned long long)st.decrypt_errors, (unsigned long long)st.idempotent_hits,
		    (unsigned long long)st.unreg_count);
	}
	return 0;
}

static int
cmd_kernel_flush(bool as_json)
{
	int kfd = open_retry(ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV, O_RDWR | O_CLOEXEC, 0);
	if (kfd < 0) {
		if (as_json) printf("{\"status\":\"error\",\"error\":\"kernel_dev_unavailable\"}\n");
		else fprintf(stderr, "annibale_fpdec: %s unavailable (%s)\n", ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV, strerror(errno));
		return 1;
	}
	int rc = ioctl(kfd, HAKIOS_FP_IOC_FLUSH_ALL);
	int saved = errno;
	close(kfd);
	if (rc != 0) {
		if (as_json) printf("{\"status\":\"error\",\"error\":\"ioctl_failed\"}\n");
		else fprintf(stderr, "annibale_fpdec: FLUSH_ALL failed (%s)\n", strerror(saved));
		return 1;
	}
	if (as_json) printf("{\"status\":\"ok\",\"flushed\":true}\n");
	else printf("kernel-fp flushed\n");
	return 0;
}

#endif /* ANNIBALE_FPDEC_LIBRARY_ONLY */
