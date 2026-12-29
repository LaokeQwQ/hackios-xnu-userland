// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// File I/O, CodeDirectory TeamIdentifier stamping, zero-shell ldid resign,
// /dev/hakios_fp kernel pager registration, and streaming atomic decryption
// for annibale_fpdec.c.

static int
write_all_at(int fd, const void *buf, size_t len, uint64_t off)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t done = 0u;
	while (done < len) {
		ssize_t w = pwrite(fd, p + done, len - done, (off_t)(off + (uint64_t)done));
		if (w < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (w == 0) return -1;
		done += (size_t)w;
	}
	return 0;
}

static int
read_all_at(int fd, void *buf, size_t len, uint64_t off)
{
	uint8_t *p = (uint8_t *)buf;
	size_t done = 0u;
	while (done < len) {
		ssize_t r = pread(fd, p + done, len - done, (off_t)(off + (uint64_t)done));
		if (r < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (r == 0) return -1;
		done += (size_t)r;
	}
	return 0;
}

static annibale_fpdec_err_t
fallback_ident_from_basename(const char *orig_path, char *ident_out, size_t ident_cap)
{
	const char *base = strrchr(orig_path, '/');
	base = (base != NULL) ? (base + 1) : orig_path;
	if (base[0] == '\0') {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	size_t blen = strlen(base);
	const char *fpdec_tag = strstr(base, ".fpdec.");
	if (fpdec_tag != NULL && blen >= 4u && strcmp(base + blen - 4u, ".tmp") == 0) {
		blen = (size_t)(fpdec_tag - base);
	}

	char fb[ANNIBALE_FPDEC_MAX_IDENT_BYTES];
	size_t o = 0u;
	for (size_t i = 0u; i < blen && o + 1u < sizeof(fb); i++) {
		unsigned char c = (unsigned char)base[i];
		if (c >= 0x20u && c <= 0x7Eu && c != '/' && c != '\\') {
			if (o == 0u && (c == ' ' || c == '-')) {
				continue;
			}
			fb[o++] = (char)c;
		}
	}
	while (o > 0u && fb[o - 1u] == ' ') {
		o--;
	}
	fb[o] = '\0';

	if (!annibale_fpdec_ident_is_valid(fb)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (o + 1u > ident_cap) {
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	memcpy(ident_out, fb, o + 1u);
	return ANNIBALE_FPDEC_OK;
}

annibale_fpdec_err_t
annibale_fpdec_resolve_resign_ident(const char *orig_path, char *ident_out, size_t ident_cap)
{
	if (orig_path == NULL || orig_path[0] == '\0' || ident_out == NULL || ident_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	ident_out[0] = '\0';

	int fd = open_retry(orig_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 32) {
			annibale_fpdec_err_t cerr = annibale_fpdec_extract_cd_ident_fd(fd, (uint64_t)st.st_size,
			    ident_out, ident_cap);
			if (cerr == ANNIBALE_FPDEC_OK || cerr == ANNIBALE_FPDEC_ERR_BOUNDS) {
				close(fd);
				return cerr;
			}
		}
		close(fd);
	}

	char plist_path[PATH_MAX];
	const char *slash = strrchr(orig_path, '/');
	int pn = -1;
	if (slash == NULL) {
		pn = snprintf(plist_path, sizeof(plist_path), "Info.plist");
	} else if (slash == orig_path) {
		pn = snprintf(plist_path, sizeof(plist_path), "/Info.plist");
	} else {
		pn = snprintf(plist_path, sizeof(plist_path), "%.*s/Info.plist",
		    (int)(slash - orig_path), orig_path);
	}
	if (pn > 0 && (size_t)pn < sizeof(plist_path)) {
		uint8_t *pbuf = NULL;
		size_t plen = 0u;
		if (read_file_strict(plist_path, 1048576u, &pbuf, &plen) == ANNIBALE_FPDEC_OK) {
			annibale_fpdec_err_t perr = ANNIBALE_FPDEC_ERR_FORMAT;
			if (pbuf != NULL && plen > 0u) {
				perr = annibale_fpdec_extract_plist_bundle_id(pbuf, plen, ident_out, ident_cap);
			}
			free(pbuf);
			if (perr == ANNIBALE_FPDEC_OK || perr == ANNIBALE_FPDEC_ERR_BOUNDS) {
				return perr;
			}
		}
	}

	return fallback_ident_from_basename(orig_path, ident_out, ident_cap);
}

annibale_fpdec_err_t
annibale_fpdec_stamp_cd_teamid_file(const char *macho_path, const char *teamid)
{
	if (macho_path == NULL || !annibale_fpdec_teamid_is_valid(teamid)) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	size_t tlen = strlen(teamid);
	size_t add_len = tlen + 1u;

	int fd = open_retry(macho_path, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0);
	if (fd < 0) return ANNIBALE_FPDEC_ERR_IO;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4096) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint64_t file_size = (uint64_t)st.st_size;

	uint8_t mh[32];
	if (read_all_at(fd, mh, sizeof(mh), 0ULL) != 0) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_IO;
	}
	if (rd_le32(mh + 0u) != 0xFEEDFACFu || rd_le32(mh + 4u) != ANNIBALE_FPDEC_CPU_TYPE_ARM64) {
		close(fd);
		return ANNIBALE_FPDEC_OK;
	}
	uint32_t ncmds = rd_le32(mh + 16u);
	uint32_t sizeofcmds = rd_le32(mh + 20u);
	if (ncmds == 0u || ncmds > ANNIBALE_FPDEC_MAX_NCMDS ||
	    sizeofcmds == 0u || sizeofcmds > ANNIBALE_FPDEC_MAX_SIZEOFCMDS ||
	    32ULL + (uint64_t)sizeofcmds > file_size) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	uint8_t *cmds = (uint8_t *)malloc(sizeofcmds);
	if (cmds == NULL) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_OOM;
	}
	if (read_all_at(fd, cmds, sizeofcmds, 32ULL) != 0) {
		free(cmds);
		close(fd);
		return ANNIBALE_FPDEC_ERR_IO;
	}

	bool found_le = false, found_cs = false;
	uint32_t le_cmd_off = 0u, cs_cmd_off = 0u;
	uint64_t le_vmsize = 0ULL, le_fileoff = 0ULL, le_filesize = 0ULL;
	uint32_t sig_off = 0u, sig_sz = 0u;
	uint32_t pos = 0u;
	for (uint32_t i = 0u; i < ncmds; i++) {
		if (pos + 8u > sizeofcmds) break;
		uint32_t cmd = rd_le32(cmds + pos);
		uint32_t cmdsz = rd_le32(cmds + pos + 4u);
		if (cmdsz < 8u || pos + cmdsz > sizeofcmds) break;
		if (cmd == 0x19u && cmdsz >= 72u && memcmp(cmds + pos + 8u, "__LINKEDIT\0", 11u) == 0) {
			found_le = true;
			le_cmd_off = pos;
			le_vmsize = rd_le64(cmds + pos + 32u);
			le_fileoff = rd_le64(cmds + pos + 40u);
			le_filesize = rd_le64(cmds + pos + 48u);
		} else if (cmd == 0x1Du && cmdsz >= 16u) {
			found_cs = true;
			cs_cmd_off = pos;
			sig_off = rd_le32(cmds + pos + 8u);
			sig_sz = rd_le32(cmds + pos + 12u);
		}
		pos += cmdsz;
	}
	free(cmds);

	if (!found_le || !found_cs || sig_sz < 12u || sig_sz > ANNIBALE_FPDEC_MAX_SIG_BYTES ||
	    (uint64_t)sig_off < le_fileoff ||
	    (uint64_t)sig_off + (uint64_t)sig_sz > file_size ||
	    file_size - ((uint64_t)sig_off + (uint64_t)sig_sz) > 16ULL ||
	    le_fileoff + le_filesize > file_size) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	uint8_t *old_sb = (uint8_t *)malloc(sig_sz);
	if (old_sb == NULL) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_OOM;
	}
	if (read_all_at(fd, old_sb, sig_sz, (uint64_t)sig_off) != 0) {
		free(old_sb);
		close(fd);
		return ANNIBALE_FPDEC_ERR_IO;
	}

	uint32_t sb_magic = rd_be32(old_sb + 0u);
	uint32_t sb_len = rd_be32(old_sb + 4u);
	uint32_t sb_count = rd_be32(old_sb + 8u);
	if (sb_magic != 0xFADE0CC0u || sb_len < 12u || sb_len > sig_sz ||
	    sb_count == 0u || sb_count > 64u || 12ULL + (uint64_t)sb_count * 8ULL > (uint64_t)sb_len) {
		free(old_sb);
		close(fd);
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	struct {
		uint32_t btype;
		uint32_t old_off;
		uint32_t old_len;
		uint32_t new_off;
		uint32_t new_len;
		uint32_t ins_pos;
		uint32_t page_sz;
		uint8_t  hash_type;
		uint8_t  hash_size;
		bool     stamp_cd;
	} slots[64];
	memset(slots, 0, sizeof(slots));

	uint32_t cd_stamped_count = 0u;
	uint32_t max_page_sz = 4096u;
	uint32_t hdr_size_total = 12u + sb_count * 8u;
	uint64_t new_sb_len64 = (uint64_t)hdr_size_total;

	for (uint32_t i = 0u; i < sb_count; i++) {
		uint32_t btype = rd_be32(old_sb + 12u + i * 8u);
		uint32_t boff = rd_be32(old_sb + 12u + i * 8u + 4u);
		if (boff < hdr_size_total || boff + 8u > sb_len) {
			free(old_sb);
			close(fd);
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		uint32_t blen = rd_be32(old_sb + boff + 4u);
		if (blen < 8u || (uint64_t)boff + (uint64_t)blen > (uint64_t)sb_len) {
			free(old_sb);
			close(fd);
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		slots[i].btype = btype;
		slots[i].old_off = boff;
		slots[i].old_len = blen;
		slots[i].new_len = blen;

		bool is_cd = (btype == 0u || (btype >= 0x1000u && btype <= 0x1004u));
		if (is_cd && blen >= 52u && rd_be32(old_sb + boff) == 0xFADE0C02u) {
			const uint8_t *cd = old_sb + boff;
			uint32_t ver = rd_be32(cd + 8u);
			uint32_t hash_off = rd_be32(cd + 16u);
			uint32_t ident_off = rd_be32(cd + 20u);
			uint32_t n_spec = rd_be32(cd + 24u);
			uint32_t n_code = rd_be32(cd + 28u);
			uint32_t code_limit = rd_be32(cd + 32u);
			uint8_t hsz = cd[36];
			uint8_t htype = cd[37];
			uint8_t pshift = cd[39];
			uint32_t team_off = rd_be32(cd + 48u);
			bool valid_hash = ((htype == 2u && hsz == 32u) || (htype == 1u && hsz == 20u));
			if (ver >= 0x20200u && team_off == 0u && valid_hash &&
			    pshift >= 12u && pshift <= 16u &&
			    ident_off >= 52u && ident_off < blen &&
			    (uint64_t)n_spec * (uint64_t)hsz <= (uint64_t)hash_off &&
			    (uint64_t)hash_off + (uint64_t)n_code * (uint64_t)hsz <= (uint64_t)blen &&
			    code_limit == sig_off) {
				const void *nul = memchr(cd + ident_off, '\0', (size_t)(blen - ident_off));
				if (nul != NULL) {
					uint32_t ins = ident_off + (uint32_t)((const uint8_t *)nul - (cd + ident_off)) + 1u;
					uint32_t spec_start = hash_off - n_spec * (uint32_t)hsz;
					if (ins <= spec_start) {
						slots[i].stamp_cd = true;
						slots[i].ins_pos = ins;
						slots[i].new_len = blen + (uint32_t)add_len;
						slots[i].page_sz = 1u << pshift;
						slots[i].hash_type = htype;
						slots[i].hash_size = hsz;
						if (slots[i].page_sz > max_page_sz) {
							max_page_sz = slots[i].page_sz;
						}
						cd_stamped_count++;
					}
				}
			}
		}
		slots[i].new_off = (uint32_t)new_sb_len64;
		new_sb_len64 += (uint64_t)slots[i].new_len;
	}

	if (cd_stamped_count == 0u) {
		free(old_sb);
		close(fd);
		return ANNIBALE_FPDEC_OK;
	}
	if (new_sb_len64 > (uint64_t)ANNIBALE_FPDEC_MAX_SIG_BYTES) {
		free(old_sb);
		close(fd);
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	uint32_t new_sb_len = (uint32_t)new_sb_len64;

	uint32_t hdr_bytes_raw = 32u + sizeofcmds;
	uint32_t hdr_span = ((hdr_bytes_raw + max_page_sz - 1u) / max_page_sz) * max_page_sz;
	if ((uint64_t)hdr_span > (uint64_t)sig_off) {
		hdr_span = sig_off;
	}
	uint8_t *hdr_buf = (uint8_t *)malloc(hdr_span);
	uint8_t *new_sb = (uint8_t *)calloc(1u, new_sb_len);
	if (hdr_buf == NULL || new_sb == NULL) {
		free(hdr_buf);
		free(new_sb);
		free(old_sb);
		close(fd);
		return ANNIBALE_FPDEC_ERR_OOM;
	}
	if (read_all_at(fd, hdr_buf, hdr_span, 0ULL) != 0) {
		free(hdr_buf);
		free(new_sb);
		free(old_sb);
		close(fd);
		return ANNIBALE_FPDEC_ERR_IO;
	}

	uint64_t new_le_filesz = ((uint64_t)sig_off - le_fileoff) + (uint64_t)new_sb_len;
	uint64_t new_le_vmsz = le_vmsize;
	if (new_le_vmsz < new_le_filesz) {
		new_le_vmsz = (new_le_filesz + 0x3FFFULL) & ~0x3FFFULL;
	}
	wr_le32(hdr_buf + 32u + cs_cmd_off + 12u, new_sb_len);
	wr_le64(hdr_buf + 32u + le_cmd_off + 32u, new_le_vmsz);
	wr_le64(hdr_buf + 32u + le_cmd_off + 48u, new_le_filesz);

	wr_be32(new_sb + 0u, 0xFADE0CC0u);
	wr_be32(new_sb + 4u, new_sb_len);
	wr_be32(new_sb + 8u, sb_count);
	for (uint32_t i = 0u; i < sb_count; i++) {
		wr_be32(new_sb + 12u + i * 8u, slots[i].btype);
		wr_be32(new_sb + 12u + i * 8u + 4u, slots[i].new_off);
		const uint8_t *src = old_sb + slots[i].old_off;
		uint8_t *dst = new_sb + slots[i].new_off;
		if (!slots[i].stamp_cd) {
			memcpy(dst, src, slots[i].old_len);
			continue;
		}
		uint32_t ins = slots[i].ins_pos;
		memcpy(dst, src, ins);
		memcpy(dst + ins, teamid, add_len);
		memcpy(dst + ins + add_len, src + ins, slots[i].old_len - ins);

		uint32_t new_hash_off = rd_be32(src + 16u) + (uint32_t)add_len;
		uint32_t scatter_off = rd_be32(src + 44u);
		wr_be32(dst + 4u, slots[i].new_len);
		wr_be32(dst + 16u, new_hash_off);
		if (scatter_off >= ins) {
			wr_be32(dst + 44u, scatter_off + (uint32_t)add_len);
		}
		wr_be32(dst + 48u, ins);

		uint32_t n_code = rd_be32(src + 28u);
		uint32_t psz = slots[i].page_sz;
		uint32_t touched_pages = (hdr_bytes_raw + psz - 1u) / psz;
		for (uint32_t pg = 0u; pg < touched_pages && pg < n_code; pg++) {
			uint32_t pg_off = pg * psz;
			if (pg_off >= hdr_span) break;
			uint32_t pg_len = psz;
			if (pg_off + pg_len > sig_off) pg_len = sig_off - pg_off;
			if (pg_off + pg_len > hdr_span) pg_len = hdr_span - pg_off;
			uint8_t *slot_dst = dst + new_hash_off + pg * (uint32_t)slots[i].hash_size;
			if (slots[i].hash_type == 2u) {
				annibale_fpdec_sha256(hdr_buf + pg_off, pg_len, slot_dst);
			} else {
				annibale_fpdec_sha1(hdr_buf + pg_off, pg_len, slot_dst);
			}
		}
	}

	annibale_fpdec_err_t werr = ANNIBALE_FPDEC_OK;
	if (write_all_at(fd, hdr_buf, hdr_span, 0ULL) != 0 ||
	    write_all_at(fd, new_sb, new_sb_len, (uint64_t)sig_off) != 0 ||
	    ftruncate(fd, (off_t)((uint64_t)sig_off + (uint64_t)new_sb_len)) != 0) {
		werr = ANNIBALE_FPDEC_ERR_IO;
	} else {
		(void)fsync(fd);
	}

	free(hdr_buf);
	free(new_sb);
	free(old_sb);
	close(fd);
	return werr;
}

static int
spawn_and_wait(const char *exe, char *const argv[], int stdout_fd)
{
	posix_spawn_file_actions_t fa;
	if (posix_spawn_file_actions_init(&fa) != 0) return -1;
	int devnull = open_retry("/dev/null", O_RDWR | O_CLOEXEC, 0);
	if (devnull < 0) {
		posix_spawn_file_actions_destroy(&fa);
		return -1;
	}
	if (posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO) != 0 ||
	    posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO) != 0 ||
	    posix_spawn_file_actions_adddup2(&fa, (stdout_fd >= 0) ? stdout_fd : devnull, STDOUT_FILENO) != 0) {
		posix_spawn_file_actions_destroy(&fa);
		close(devnull);
		return -1;
	}
	pid_t pid = -1;
#ifdef __APPLE__
	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) {
		posix_spawn_file_actions_destroy(&fa);
		close(devnull);
		return -1;
	}
	if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) != 0) {
		posix_spawnattr_destroy(&attr);
		posix_spawn_file_actions_destroy(&fa);
		close(devnull);
		return -1;
	}
	int sp = posix_spawn(&pid, exe, &fa, &attr, argv, environ);
	posix_spawnattr_destroy(&attr);
#else
	int sp = posix_spawn(&pid, exe, &fa, NULL, argv, environ);
#endif
	posix_spawn_file_actions_destroy(&fa);
	close(devnull);
	if (sp != 0 || pid <= 0) return -1;

	int status = 0;
	int64_t timeout_ms = (int64_t)ANNIBALE_FPDEC_SPAWN_TIMEOUT_MS;
	int64_t start_ms = annibale_fpdec_monotonic_ms();
	int64_t deadline_ms = annibale_fpdec_spawn_deadline_ms(start_ms, timeout_ms);
	int64_t slept_ms = 0LL;
	long sleep_ms = 1L;
	for (;;) {
		pid_t wr = waitpid(pid, &status, WNOHANG);
		if (wr == pid) {
			break;
		}
		if (wr < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		int64_t now_ms = annibale_fpdec_monotonic_ms();
		bool timed_out = (now_ms > 0LL && start_ms > 0LL && now_ms >= deadline_ms) ||
		    (timeout_ms <= 0LL) || (slept_ms >= timeout_ms);
		if (timed_out) {
			(void)kill(pid, SIGKILL);
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
			}
			return -1;
		}
		struct timespec nap;
		nap.tv_sec = 0;
		nap.tv_nsec = sleep_ms * 1000000L;
		(void)nanosleep(&nap, NULL);
		if (slept_ms <= INT64_MAX - (int64_t)sleep_ms) {
			slept_ms += (int64_t)sleep_ms;
		}
		sleep_ms = annibale_fpdec_spawn_next_nap_ms(sleep_ms);
	}
	if (!WIFEXITED(status)) return -1;
	return WEXITSTATUS(status);
}

static annibale_fpdec_err_t
resign_preserving_entitlements(const char *ldid_path, const char *orig_path, const char *tmp_path)
{
	if (ldid_path == NULL || ldid_path[0] == '\0') return ANNIBALE_FPDEC_OK;
	if (access(ldid_path, X_OK) != 0) return ANNIBALE_FPDEC_ERR_RESIGN;

	char orig_ident[ANNIBALE_FPDEC_MAX_IDENT_BYTES];
	annibale_fpdec_err_t ierr = annibale_fpdec_resolve_resign_ident(orig_path, orig_ident, sizeof(orig_ident));
	if (ierr != ANNIBALE_FPDEC_OK || !annibale_fpdec_ident_is_valid(orig_ident)) {
		return (ierr == ANNIBALE_FPDEC_ERR_BOUNDS) ? ANNIBALE_FPDEC_ERR_BOUNDS : ANNIBALE_FPDEC_ERR_RESIGN;
	}
	char orig_teamid[ANNIBALE_FPDEC_MAX_TEAMID_BYTES];
	orig_teamid[0] = '\0';
	{
		int ofd = open_retry(orig_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
		if (ofd >= 0) {
			struct stat ost;
			if (fstat(ofd, &ost) == 0 && S_ISREG(ost.st_mode) && ost.st_size >= 32) {
				(void)annibale_fpdec_extract_cd_teamid_fd(ofd, (uint64_t)ost.st_size,
				    orig_teamid, sizeof(orig_teamid));
			}
			close(ofd);
		}
	}
	char i_flag[ANNIBALE_FPDEC_MAX_IDENT_BYTES + 4];
	int in = snprintf(i_flag, sizeof(i_flag), "-I%s", orig_ident);
	if (in <= 0 || (size_t)in >= sizeof(i_flag)) return ANNIBALE_FPDEC_ERR_BOUNDS;

	char ent_path[PATH_MAX];
	int en = snprintf(ent_path, sizeof(ent_path), "%s.ent.plist", tmp_path);
	if (en <= 0 || (size_t)en >= sizeof(ent_path)) return ANNIBALE_FPDEC_ERR_BOUNDS;
	(void)unlink(ent_path);

	int ent_fd = open_retry(ent_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (ent_fd < 0) return ANNIBALE_FPDEC_ERR_IO;

	char *e_argv[4] = { (char *)ldid_path, (char *)"-e", (char *)orig_path, NULL };
	int e_rc = spawn_and_wait(ldid_path, e_argv, ent_fd);
	close(ent_fd);

	if (annibale_fpdec_resign_should_abort_on_extract(e_rc)) {
		(void)unlink(ent_path);
		return ANNIBALE_FPDEC_ERR_RESIGN;
	}

	bool has_ent = false;
	if (e_rc == 0) {
		uint8_t *ebuf = NULL;
		size_t elen = 0u;
		if (read_file_strict(ent_path, 262144u, &ebuf, &elen) == ANNIBALE_FPDEC_OK) {
			if (elen > 0u && ebuf != NULL) {
				if (orig_teamid[0] == '\0') {
					(void)annibale_fpdec_extract_ent_teamid(ebuf, elen,
					    orig_teamid, sizeof(orig_teamid));
				}
				char *sbuf = (char *)malloc(elen + 1u);
				if (sbuf != NULL) {
					memcpy(sbuf, ebuf, elen);
					sbuf[elen] = '\0';
					if (strstr(sbuf, "<plist") != NULL || strstr(sbuf, "<dict") != NULL) {
						has_ent = true;
					}
					free(sbuf);
				}
			}
			free(ebuf);
		}
	}

	int s_rc = -1;
	if (has_ent) {
		char s_flag[PATH_MAX + 4];
		int sn = snprintf(s_flag, sizeof(s_flag), "-S%s", ent_path);
		if (sn > 0 && (size_t)sn < sizeof(s_flag)) {
			char *s_argv[5] = { (char *)ldid_path, i_flag, s_flag, (char *)tmp_path, NULL };
			s_rc = spawn_and_wait(ldid_path, s_argv, -1);
		}
	} else {
		char *s_argv[5] = { (char *)ldid_path, i_flag, (char *)"-S", (char *)tmp_path, NULL };
		s_rc = spawn_and_wait(ldid_path, s_argv, -1);
	}
	(void)unlink(ent_path);
	if (s_rc != 0) {
		return ANNIBALE_FPDEC_ERR_RESIGN;
	}
	if (orig_teamid[0] != '\0') {
		(void)annibale_fpdec_stamp_cd_teamid_file(tmp_path, orig_teamid);
	}
	return ANNIBALE_FPDEC_OK;
}

static bool
slice_offset_is_encrypted(const annibale_fpdec_macho_t *macho, uint64_t off, uint64_t len)
{
	if (len == 0ULL || off > UINT64_MAX - len) return false;
	uint64_t end = off + len;
	for (size_t i = 0u; i < macho->slice_count; i++) {
		const annibale_fpdec_slice_t *sl = &macho->slices[i];
		if (sl->cryptid != 1u) continue;
		uint64_t c0 = sl->slice_offset + (uint64_t)sl->cryptoff;
		uint64_t c1 = c0 + (uint64_t)sl->cryptsize;
		if (off < c1 && end > c0) return true;
	}
	return false;
}

annibale_fpdec_err_t
annibale_fpdec_decrypt_file_atomic_ex(const char *macho_path,
    const uint8_t *sinf_buf, size_t sinf_len,
    const uint8_t *supf_buf, size_t supf_len,
    const uint8_t *supf_v3_buf, size_t supf_v3_len,
    const annibale_fpdec_cred_t *creds, size_t cred_count,
    const char *ldid_path, bool dry_run,
    annibale_fpdec_backend_t backend, const char *kernel_dev_path,
    uint64_t *pages_out, bool *unmatched_out, bool *kernel_registered_out)
{
	if (pages_out != NULL) *pages_out = 0ULL;
	if (unmatched_out != NULL) *unmatched_out = false;
	if (kernel_registered_out != NULL) *kernel_registered_out = false;
	if (macho_path == NULL || sinf_buf == NULL || supf_buf == NULL) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}

	int in_fd = open_retry(macho_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (in_fd < 0) return ANNIBALE_FPDEC_ERR_IO;
	struct stat st;
	if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
		close(in_fd);
		return ANNIBALE_FPDEC_ERR_IO;
	}
	uint64_t file_size = (uint64_t)st.st_size;
	mode_t target_mode = st.st_mode & (mode_t)0777u;

	annibale_fpdec_macho_t macho;
	annibale_fpdec_err_t err = annibale_fpdec_parse_macho_fd(in_fd, file_size, &macho);
	if (err != ANNIBALE_FPDEC_OK) {
		close(in_fd);
		return err;
	}
	if (macho.encrypted_count == 0u) {
		close(in_fd);
		return ANNIBALE_FPDEC_ERR_NO_ENCRYPTED;
	}

	annibale_fpdec_sinf_t sinf;
	err = annibale_fpdec_parse_sinf(sinf_buf, sinf_len, &sinf);
	if (err != ANNIBALE_FPDEC_OK) {
		close(in_fd);
		return err;
	}

	annibale_fpdec_supf_t supf;
	err = annibale_fpdec_parse_supf(supf_buf, supf_len, &supf);
	if (err != ANNIBALE_FPDEC_OK) {
		close(in_fd);
		return err;
	}
	if (supf_v3_buf != NULL && supf_v3_len > 0u) {
		annibale_fpdec_supf_t v3;
		err = annibale_fpdec_parse_supf(supf_v3_buf, supf_v3_len, &v3);
		if (err != ANNIBALE_FPDEC_OK) {
			close(in_fd);
			return err;
		}
		annibale_fpdec_supf_t merged;
		err = annibale_fpdec_validate_supf_pair(supf_v3_buf, &v3, supf_buf, &supf, &merged);
		if (err != ANNIBALE_FPDEC_OK) {
			close(in_fd);
			return err;
		}
		supf = merged;
	}

	uint8_t work16[16];
	err = select_cred_for_sinf(creds, cred_count, &sinf, work16);
	if (err != ANNIBALE_FPDEC_OK) {
		close(in_fd);
		if (err == ANNIBALE_FPDEC_ERR_KEY_MISMATCH && unmatched_out != NULL) {
			*unmatched_out = true;
		}
		return err;
	}

	uint64_t total_pages = 0ULL;
	for (size_t i = 0u; i < macho.slice_count; i++) {
		const annibale_fpdec_slice_t *sl = &macho.slices[i];
		if (sl->cryptid != 1u) continue;
		uint32_t want_pages = sl->cryptsize / ANNIBALE_FPDEC_PAGE_SIZE;
		const annibale_fpdec_supf_arch_t *arch = annibale_fpdec_supf_find_arch(&supf, sl->cpu_type, sl->cpu_subtype);
		if (arch == NULL || arch->page_count != want_pages) {
			annibale_fpdec_secure_zero(work16, sizeof(work16));
			close(in_fd);
			return ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
		}
		err = validate_sig_binding_common(read_from_fd_cb, &in_fd, file_size, sl, arch);
		if (err != ANNIBALE_FPDEC_OK) {
			annibale_fpdec_secure_zero(work16, sizeof(work16));
			close(in_fd);
			return err;
		}
		total_pages += (uint64_t)want_pages;
	}

	if (dry_run) {
		annibale_fpdec_secure_zero(work16, sizeof(work16));
		close(in_fd);
		if (pages_out != NULL) *pages_out = total_pages;
		return ANNIBALE_FPDEC_OK;
	}

	/* In-kernel apple_protect_pager registration (/dev/hakios_fp) */
	if (backend != ANNIBALE_FPDEC_BACKEND_OFFLINE) {
		const char *dev_path = (kernel_dev_path != NULL && kernel_dev_path[0] != '\0')
		    ? kernel_dev_path : ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV;
		int kfd = open_retry(dev_path, O_RDWR | O_CLOEXEC, 0);
		if (kfd < 0) {
			if (backend == ANNIBALE_FPDEC_BACKEND_KERNEL) {
				annibale_fpdec_secure_zero(work16, sizeof(work16));
				close(in_fd);
				return ANNIBALE_FPDEC_ERR_IO;
			}
		} else {
			annibale_fpdec_err_t kerr = ANNIBALE_FPDEC_OK;
			for (size_t i = 0u; i < macho.slice_count; i++) {
				const annibale_fpdec_slice_t *sl = &macho.slices[i];
				if (sl->cryptid != 1u) continue;
				const annibale_fpdec_supf_arch_t *arch = annibale_fpdec_supf_find_arch(&supf, sl->cpu_type, sl->cpu_subtype);
				if (arch == NULL || arch->page_count == 0u) {
					kerr = ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
					break;
				}
				uint64_t rec_bytes = (uint64_t)arch->page_count * 32ULL;
				if (arch->records_offset > supf_len ||
				    rec_bytes > (uint64_t)(supf_len - arch->records_offset)) {
					kerr = ANNIBALE_FPDEC_ERR_BOUNDS;
					break;
				}
				struct hakios_fp_reg_req req;
				memset(&req, 0, sizeof(req));
				req.magic = HAKIOS_FP_ABI_MAGIC;
				req.version = HAKIOS_FP_ABI_VERSION;
				req.flags = HAKIOS_FP_FLAG_REPLACE;
				req.dev = (uint32_t)st.st_dev;
				req.ino = (uint64_t)st.st_ino;
				req.file_size = file_size;
				req.slice_offset = sl->slice_offset;
				req.cpu_type = sl->cpu_type;
				req.cpu_subtype = sl->cpu_subtype;
				req.cryptoff = sl->cryptoff;
				req.cryptsize = sl->cryptsize;
				req.page_count = arch->page_count;
				req.reserved0 = 0u;
				memcpy(req.work16, work16, sizeof(req.work16));
				req.records_user_addr = (uint64_t)(uintptr_t)(supf_buf + arch->records_offset);
				req.records_bytes = rec_bytes;

				int ioc_rc = ioctl(kfd, HAKIOS_FP_IOC_REGISTER, &req);
				int saved_errno = errno;
				annibale_fpdec_secure_zero(req.work16, sizeof(req.work16));
				if (ioc_rc != 0) {
					if (saved_errno == ENOMEM) kerr = ANNIBALE_FPDEC_ERR_OOM;
					else if (saved_errno == E2BIG || saved_errno == ENOSPC) kerr = ANNIBALE_FPDEC_ERR_BOUNDS;
					else kerr = ANNIBALE_FPDEC_ERR_IO;
					break;
				}
			}
			close(kfd);
			annibale_fpdec_secure_zero(work16, sizeof(work16));
			close(in_fd);
			if (kerr != ANNIBALE_FPDEC_OK) {
				return kerr;
			}
			if (pages_out != NULL) *pages_out = total_pages;
			if (kernel_registered_out != NULL) *kernel_registered_out = true;
			return ANNIBALE_FPDEC_OK;
		}
	}

	char tmp_path[PATH_MAX];
	int out_fd = open_unique_temp_file(macho_path, "fpdec", tmp_path, 0600);
	if (out_fd < 0) {
		annibale_fpdec_err_t oerr = (errno == ENAMETOOLONG) ? ANNIBALE_FPDEC_ERR_BOUNDS : ANNIBALE_FPDEC_ERR_IO;
		annibale_fpdec_secure_zero(work16, sizeof(work16));
		close(in_fd);
		return oerr;
	}

	const size_t copy_cap = 65536u;
	uint8_t *copy_buf = (uint8_t *)malloc(copy_cap);
	if (copy_buf == NULL) {
		err = ANNIBALE_FPDEC_ERR_OOM;
		goto fail_cleanup;
	}
	uint64_t off = 0ULL;
	while (off < file_size) {
		uint64_t rem = file_size - off;
		size_t chunk = (rem > copy_cap) ? copy_cap : (size_t)rem;
		if (!slice_offset_is_encrypted(&macho, off, chunk)) {
			if (pread_exact(in_fd, copy_buf, chunk, off) != 0 ||
			    pwrite_exact(out_fd, copy_buf, chunk, off) != 0) {
				free(copy_buf);
				err = ANNIBALE_FPDEC_ERR_IO;
				goto fail_cleanup;
			}
		} else {
			uint64_t sub = off;
			uint64_t sub_end = off + chunk;
			while (sub < sub_end) {
				size_t step = (size_t)((sub_end - sub > ANNIBALE_FPDEC_PAGE_SIZE)
				    ? ANNIBALE_FPDEC_PAGE_SIZE : (sub_end - sub));
				if (!slice_offset_is_encrypted(&macho, sub, step)) {
					if (pread_exact(in_fd, copy_buf, step, sub) != 0 ||
					    pwrite_exact(out_fd, copy_buf, step, sub) != 0) {
						free(copy_buf);
						err = ANNIBALE_FPDEC_ERR_IO;
						goto fail_cleanup;
					}
				}
				sub += step;
			}
		}
		off += chunk;
	}
	free(copy_buf);

	annibale_fpdec_ecb_ctx_t ecb;
	if (annibale_fpdec_ecb_init(&ecb, work16) != 0) {
		err = ANNIBALE_FPDEC_ERR_CRYPTO;
		goto fail_cleanup;
	}
	annibale_fpdec_secure_zero(work16, sizeof(work16));

	uint8_t page_key[16];
	uint8_t cipher_page[ANNIBALE_FPDEC_PAGE_SIZE];
	uint8_t plain_page[ANNIBALE_FPDEC_PAGE_SIZE];
	uint8_t zero4[4] = { 0u, 0u, 0u, 0u };

	for (size_t i = 0u; i < macho.slice_count; i++) {
		const annibale_fpdec_slice_t *sl = &macho.slices[i];
		if (sl->cryptid != 1u) continue;
		const annibale_fpdec_supf_arch_t *arch = annibale_fpdec_supf_find_arch(&supf, sl->cpu_type, sl->cpu_subtype);
		if (arch == NULL) {
			annibale_fpdec_secure_zero(page_key, sizeof(page_key));
			annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
			annibale_fpdec_ecb_free(&ecb);
			err = ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
			goto fail_cleanup;
		}
		for (uint32_t p = 0u; p < arch->page_count; p++) {
			const uint8_t *rec = supf_buf + arch->records_offset + (size_t)p * 32u;
			uint64_t page_off = sl->slice_offset + (uint64_t)sl->cryptoff +
			    (uint64_t)p * (uint64_t)ANNIBALE_FPDEC_PAGE_SIZE;
			if (pread_exact(in_fd, cipher_page, ANNIBALE_FPDEC_PAGE_SIZE, page_off) != 0) {
				annibale_fpdec_secure_zero(page_key, sizeof(page_key));
				annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
				annibale_fpdec_ecb_free(&ecb);
				err = ANNIBALE_FPDEC_ERR_IO;
				goto fail_cleanup;
			}
			if (derive_page_key_with_ctx(rec, page_off, &ecb, page_key) != 0 ||
			    annibale_fpdec_aes128_cbc_decrypt(page_key, rec + 16u,
			        cipher_page, plain_page, ANNIBALE_FPDEC_PAGE_SIZE) != 0) {
				annibale_fpdec_secure_zero(page_key, sizeof(page_key));
				annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
				annibale_fpdec_ecb_free(&ecb);
				err = ANNIBALE_FPDEC_ERR_CRYPTO;
				goto fail_cleanup;
			}
			if (pwrite_exact(out_fd, plain_page, ANNIBALE_FPDEC_PAGE_SIZE, page_off) != 0) {
				annibale_fpdec_secure_zero(page_key, sizeof(page_key));
				annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
				annibale_fpdec_ecb_free(&ecb);
				err = ANNIBALE_FPDEC_ERR_IO;
				goto fail_cleanup;
			}
		}
		if (pwrite_exact(out_fd, zero4, sizeof(zero4), sl->cryptid_file_offset) != 0) {
			annibale_fpdec_secure_zero(page_key, sizeof(page_key));
			annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
			annibale_fpdec_ecb_free(&ecb);
			err = ANNIBALE_FPDEC_ERR_IO;
			goto fail_cleanup;
		}
	}
	annibale_fpdec_secure_zero(page_key, sizeof(page_key));
	annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
	annibale_fpdec_ecb_free(&ecb);

	if (fsync_retry(out_fd) != 0) {
		err = ANNIBALE_FPDEC_ERR_IO;
		goto fail_cleanup;
	}

	if (ldid_path != NULL && ldid_path[0] != '\0') {
		close(out_fd);
		out_fd = -1;
		close(in_fd);
		in_fd = -1;

		err = resign_preserving_entitlements(ldid_path, macho_path, tmp_path);
		if (err != ANNIBALE_FPDEC_OK) {
			(void)unlink(tmp_path);
			return err;
		}
		int rfd = open_retry(tmp_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
		if (rfd < 0) {
			(void)unlink(tmp_path);
			return ANNIBALE_FPDEC_ERR_IO;
		}
		struct stat rst;
		if (fstat(rfd, &rst) != 0 || !S_ISREG(rst.st_mode)) {
			close(rfd);
			(void)unlink(tmp_path);
			return ANNIBALE_FPDEC_ERR_UNSAFE_PATH;
		}
		if (fchown(rfd, st.st_uid, st.st_gid) != 0) {
			/* best-effort on non-root hosts */
		}
		(void)fchmod(rfd, target_mode);
		if (fsync_retry(rfd) != 0) {
			close(rfd);
			(void)unlink(tmp_path);
			return ANNIBALE_FPDEC_ERR_IO;
		}
		close(rfd);
	} else {
		if (fchown(out_fd, st.st_uid, st.st_gid) != 0) {
			/* best-effort on non-root hosts */
		}
		(void)fchmod(out_fd, target_mode);
		if (fsync_retry(out_fd) != 0) {
			err = ANNIBALE_FPDEC_ERR_IO;
			goto fail_cleanup;
		}
		close(out_fd);
		out_fd = -1;
		close(in_fd);
		in_fd = -1;
	}

	if (rename(tmp_path, macho_path) != 0) {
		(void)unlink(tmp_path);
		return ANNIBALE_FPDEC_ERR_IO;
	}
	if (pages_out != NULL) *pages_out = total_pages;
	return ANNIBALE_FPDEC_OK;

fail_cleanup:
	annibale_fpdec_secure_zero(work16, sizeof(work16));
	if (out_fd >= 0) close(out_fd);
	if (in_fd >= 0) close(in_fd);
	(void)unlink(tmp_path);
	return err;
}

annibale_fpdec_err_t
annibale_fpdec_decrypt_file_atomic(const char *macho_path,
    const uint8_t *sinf_buf, size_t sinf_len,
    const uint8_t *supf_buf, size_t supf_len,
    const uint8_t *supf_v3_buf, size_t supf_v3_len,
    const annibale_fpdec_cred_t *creds, size_t cred_count,
    const char *ldid_path, bool dry_run,
    uint64_t *pages_out, bool *unmatched_out)
{
	return annibale_fpdec_decrypt_file_atomic_ex(macho_path,
	    sinf_buf, sinf_len, supf_buf, supf_len, supf_v3_buf, supf_v3_len,
	    creds, cred_count, ldid_path, dry_run,
	    ANNIBALE_FPDEC_BACKEND_AUTO, ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV,
	    pages_out, unmatched_out, NULL);
}
