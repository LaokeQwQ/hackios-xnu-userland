// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Per-page key derivation, Mach-O Thin/FAT32/FAT64 streaming parser,
// in-memory buffer decryption, CodeDirectory identifier & TeamIdentifier
// extraction for annibale_fpdec.c.

/* ============================================================================
 * Per-Page Key Derivation (3-round AES-128-ECB + Squaring Fold)
 * ============================================================================ */

void
annibale_fpdec_page_fold(const uint8_t in[16], uint8_t out[16])
{
	if (in == NULL || out == NULL) return;
	static const uint8_t k_perm[4][8] = {
		{ 0, 1, 2, 3, 4, 5, 6, 7 },
		{ 2, 1, 0, 3, 4, 7, 6, 5 },
		{ 2, 0, 4, 1, 6, 3, 7, 5 },
		{ 1, 2, 4, 0, 7, 3, 5, 6 },
	};
	static const uint32_t k_rconst[4] = {
		0x68547c2eu, 0x7e05e1deu, 0xd495038bu, 0x0ab24addu
	};
	static const uint8_t k_fquad[4][4] = {
		{ 0, 1, 2, 3 },
		{ 0, 2, 4, 6 },
		{ 0, 3, 5, 7 },
		{ 4, 5, 6, 7 },
	};
	static const uint32_t k_fconst[4] = {
		0x5b7198c7u, 0xeb5de22cu, 0x0f8aa8fau, 0xf6e1bb3fu
	};

	uint16_t init[8];
	uint16_t st[8];
	for (unsigned i = 0u; i < 8u; i++) {
		init[i] = rd_be16(in + i * 2u);
		st[i] = init[i];
	}

	for (unsigned r = 0u; r < 4u; r++) {
		uint16_t nxt[8];
		for (unsigned p = 0u; p < 4u; p++) {
			uint32_t sum = (uint32_t)st[k_perm[r][p * 2u]] + (uint32_t)st[k_perm[r][p * 2u + 1u]];
			uint32_t sq32 = (uint32_t)((uint64_t)sum * (uint64_t)sum);
			uint32_t x = sq32 ^ (sum >> 16) ^ k_rconst[p];
			nxt[p * 2u] = (uint16_t)(x & 0xffffu);
			nxt[p * 2u + 1u] = (uint16_t)(x >> 16);
		}
		memcpy(st, nxt, sizeof(st));
	}

	for (unsigned p = 0u; p < 4u; p++) {
		uint32_t a = ((uint32_t)st[k_fquad[p][1]] << 16) | (uint32_t)st[k_fquad[p][0]];
		uint32_t b = ((uint32_t)st[k_fquad[p][3]] << 16) | (uint32_t)st[k_fquad[p][2]];
		uint32_t mixed = (uint32_t)(a + b);
		uint64_t sq64 = (uint64_t)mixed * (uint64_t)mixed;
		uint32_t x = (uint32_t)(sq64 & 0xffffffffULL) ^ (uint32_t)(sq64 >> 32) ^ k_fconst[p];
		wr_be16(out + p * 4u, (uint16_t)(init[p * 2u] ^ (uint16_t)(x & 0xffffu)));
		wr_be16(out + p * 4u + 2u, (uint16_t)(init[p * 2u + 1u] ^ (uint16_t)(x >> 16)));
	}
	annibale_fpdec_secure_zero(init, sizeof(init));
	annibale_fpdec_secure_zero(st, sizeof(st));
}

static int
derive_page_key_with_ctx(const uint8_t wrapped16[16], uint64_t page_byte_offset,
    const annibale_fpdec_ecb_ctx_t *ecb_ctx, uint8_t page_key_out[16])
{
	uint8_t src[3][16];
	uint8_t enc[3][16];
	uint8_t off_be[8];
	wr_be64(off_be, page_byte_offset);

	memcpy(src[0], wrapped16 + 8u, 8u);
	memcpy(src[0] + 8u, off_be, 8u);
	memcpy(src[1], wrapped16, 16u);
	memcpy(src[2], off_be, 8u);
	memcpy(src[2] + 8u, wrapped16, 8u);

	for (unsigned i = 0u; i < 3u; i++) {
		if (annibale_fpdec_ecb_encrypt_ctx(ecb_ctx, src[i], enc[i]) != 0) {
			annibale_fpdec_secure_zero(src, sizeof(src));
			annibale_fpdec_secure_zero(enc, sizeof(enc));
			return -1;
		}
	}

	uint8_t s[16];
	annibale_fpdec_page_fold(enc[0], s);
	for (unsigned i = 0u; i < 16u; i++) s[i] ^= enc[1][i];
	annibale_fpdec_page_fold(s, s);
	for (unsigned i = 0u; i < 16u; i++) s[i] ^= enc[2][i];
	annibale_fpdec_page_fold(s, page_key_out);

	annibale_fpdec_secure_zero(src, sizeof(src));
	annibale_fpdec_secure_zero(enc, sizeof(enc));
	annibale_fpdec_secure_zero(s, sizeof(s));
	return 0;
}

int
annibale_fpdec_derive_page_key(const uint8_t wrapped16[16], uint64_t page_byte_offset,
    const uint8_t work16[16], uint8_t page_key_out[16])
{
	if (wrapped16 == NULL || work16 == NULL || page_key_out == NULL) return -1;
	annibale_fpdec_ecb_ctx_t ctx;
	if (annibale_fpdec_ecb_init(&ctx, work16) != 0) return -1;
	int rc = derive_page_key_with_ctx(wrapped16, page_byte_offset, &ctx, page_key_out);
	annibale_fpdec_ecb_free(&ctx);
	return rc;
}

/* ============================================================================
 * Mach-O Thin / FAT32 / FAT64 Streaming Parser
 * ============================================================================ */

static int
pread_exact(int fd, void *buf, size_t len, uint64_t off)
{
	if (len == 0u) return 0;
	if (buf == NULL || off > (uint64_t)INT64_MAX || len > (uint64_t)INT64_MAX - off) {
		return -1;
	}
	uint8_t *p = (uint8_t *)buf;
	size_t got = 0u;
	while (got < len) {
		ssize_t n = pread(fd, p + got, len - got, (off_t)(off + got));
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return -1;
		got += (size_t)n;
	}
	return 0;
}

static int
pwrite_exact(int fd, const void *buf, size_t len, uint64_t off)
{
	if (len == 0u) return 0;
	if (buf == NULL || off > (uint64_t)INT64_MAX || len > (uint64_t)INT64_MAX - off) {
		return -1;
	}
	const uint8_t *p = (const uint8_t *)buf;
	size_t put = 0u;
	while (put < len) {
		ssize_t n = pwrite(fd, p + put, len - put, (off_t)(off + put));
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return -1;
		put += (size_t)n;
	}
	return 0;
}

typedef int (*annibale_read_fn_t)(void *opaque, void *dst, size_t len, uint64_t off);

static int
read_from_buf_cb(void *opaque, void *dst, size_t len, uint64_t off)
{
	const struct { const uint8_t *buf; size_t len; } *b = opaque;
	if (off > (uint64_t)b->len || len > (size_t)((uint64_t)b->len - off)) return -1;
	memcpy(dst, b->buf + off, len);
	return 0;
}

static int
read_from_fd_cb(void *opaque, void *dst, size_t len, uint64_t off)
{
	int fd = *(const int *)opaque;
	return pread_exact(fd, dst, len, off);
}

static annibale_fpdec_err_t
parse_arm64_slice_common(annibale_read_fn_t rfn, void *opaque, uint64_t file_size,
    uint64_t slice_off, uint64_t slice_size, uint32_t expected_subtype, bool check_subtype,
    annibale_fpdec_slice_t *out)
{
	if (slice_off > file_size || slice_size > file_size - slice_off || slice_size < 32ULL) {
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	uint8_t hdr[32];
	if (rfn(opaque, hdr, sizeof(hdr), slice_off) != 0) return ANNIBALE_FPDEC_ERR_IO;

	uint32_t magic = rd_le32(hdr + 0u);
	uint32_t cpu = rd_le32(hdr + 4u);
	uint32_t sub = rd_le32(hdr + 8u);
	uint32_t ncmds = rd_le32(hdr + 16u);
	uint32_t sizeofcmds = rd_le32(hdr + 20u);
	if (magic != 0xfeedfacfu || cpu != ANNIBALE_FPDEC_CPU_TYPE_ARM64 ||
	    ncmds > ANNIBALE_FPDEC_MAX_NCMDS || sizeofcmds > ANNIBALE_FPDEC_MAX_SIZEOFCMDS) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (32ULL + (uint64_t)sizeofcmds > slice_size) {
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	if (check_subtype && sub != expected_subtype) {
		expected_subtype = sub;
	}
	(void)expected_subtype;

	uint8_t *cmds = (uint8_t *)malloc(sizeofcmds > 0u ? sizeofcmds : 1u);
	if (cmds == NULL) return ANNIBALE_FPDEC_ERR_OOM;
	if (sizeofcmds > 0u && rfn(opaque, cmds, sizeofcmds, slice_off + 32ULL) != 0) {
		free(cmds);
		return ANNIBALE_FPDEC_ERR_IO;
	}

	memset(out, 0, sizeof(*out));
	out->slice_offset = slice_off;
	out->slice_size = slice_size;
	out->cpu_type = cpu;
	out->cpu_subtype = sub;

	size_t pos = 0u;
	size_t enc_cmds = 0u;
	size_t sig_cmds = 0u;
	for (uint32_t i = 0u; i < ncmds; i++) {
		if (sizeofcmds - pos < 8u) {
			free(cmds);
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		uint32_t cmd = rd_le32(cmds + pos);
		uint32_t csz = rd_le32(cmds + pos + 4u);
		if (csz < 8u || csz > (uint32_t)(sizeofcmds - pos)) {
			free(cmds);
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		if ((csz & 3u) != 0u) {
			free(cmds);
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		if (cmd == 0x2cu) { /* LC_ENCRYPTION_INFO_64 */
			if (csz < 24u) {
				free(cmds);
				return ANNIBALE_FPDEC_ERR_FORMAT;
			}
			enc_cmds++;
			if (enc_cmds > 1u) {
				free(cmds);
				return ANNIBALE_FPDEC_ERR_FORMAT;
			}
			out->cryptoff = rd_le32(cmds + pos + 8u);
			out->cryptsize = rd_le32(cmds + pos + 12u);
			out->cryptid = rd_le32(cmds + pos + 16u);
			out->cryptid_file_offset = slice_off + 32ULL + (uint64_t)pos + 16ULL;
		} else if (cmd == 0x1du) { /* LC_CODE_SIGNATURE */
			if (csz < 16u) {
				free(cmds);
				return ANNIBALE_FPDEC_ERR_FORMAT;
			}
			sig_cmds++;
			if (sig_cmds > 1u) {
				free(cmds);
				return ANNIBALE_FPDEC_ERR_FORMAT;
			}
			out->sig_offset = rd_le32(cmds + pos + 8u);
			out->sig_size = rd_le32(cmds + pos + 12u);
		}
		pos += csz;
	}
	free(cmds);

	if (pos != sizeofcmds) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (out->sig_size > 0u) {
		if ((uint64_t)out->sig_offset > slice_size ||
		    (uint64_t)out->sig_size > slice_size - (uint64_t)out->sig_offset) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
	}
	if (out->cryptid != 0u) {
		if (out->cryptid != 1u || out->cryptsize == 0u || (out->cryptsize % ANNIBALE_FPDEC_PAGE_SIZE) != 0u) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		if ((uint64_t)out->cryptoff < 32ULL + (uint64_t)sizeofcmds) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		if ((uint64_t)out->cryptoff > slice_size ||
		    (uint64_t)out->cryptsize > slice_size - (uint64_t)out->cryptoff) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		if (((slice_off + (uint64_t)out->cryptoff) % ANNIBALE_FPDEC_PAGE_SIZE) != 0ULL) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		if (out->cryptid_file_offset + 4ULL > slice_off + (uint64_t)out->cryptoff) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		if (out->sig_size > 0u) {
			uint64_t c0 = (uint64_t)out->cryptoff;
			uint64_t c1 = c0 + (uint64_t)out->cryptsize;
			uint64_t s0 = (uint64_t)out->sig_offset;
			uint64_t s1 = s0 + (uint64_t)out->sig_size;
			if (c0 < s1 && s0 < c1) {
				return ANNIBALE_FPDEC_ERR_BOUNDS;
			}
		}
	}
	return ANNIBALE_FPDEC_OK;
}

static annibale_fpdec_err_t
parse_macho_common(annibale_read_fn_t rfn, void *opaque, uint64_t file_size, annibale_fpdec_macho_t *out)
{
	if (out == NULL || file_size < 32ULL) return ANNIBALE_FPDEC_ERR_FORMAT;
	memset(out, 0, sizeof(*out));

	uint8_t top[8];
	if (rfn(opaque, top, sizeof(top), 0ULL) != 0) return ANNIBALE_FPDEC_ERR_IO;

	if (memcmp(top, "\xcf\xfa\xed\xfe", 4u) == 0) {
		out->is_fat = false;
		annibale_fpdec_slice_t sl;
		annibale_fpdec_err_t err = parse_arm64_slice_common(rfn, opaque, file_size,
		    0ULL, file_size, 0u, false, &sl);
		if (err != ANNIBALE_FPDEC_OK) return err;
		out->slices[0] = sl;
		out->slice_count = 1u;
		out->encrypted_count = (sl.cryptid == 1u) ? 1u : 0u;
		return ANNIBALE_FPDEC_OK;
	}

	bool is_fat32 = (memcmp(top, "\xca\xfe\xba\xbe", 4u) == 0);
	bool is_fat64 = (memcmp(top, "\xca\xfe\xba\xbf", 4u) == 0);
	if (!is_fat32 && !is_fat64) {
		return ANNIBALE_FPDEC_ERR_NOT_ARM64;
	}
	out->is_fat = true;
	uint32_t count = rd_be32(top + 4u);
	size_t ent_sz = is_fat32 ? 20u : 32u;
	uint64_t fat_hdr_end = 8ULL + (uint64_t)count * (uint64_t)ent_sz;
	if (count == 0u || count > ANNIBALE_FPDEC_MAX_SLICES || fat_hdr_end > file_size) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint8_t tbl[ANNIBALE_FPDEC_MAX_SLICES * 32u];
	if (rfn(opaque, tbl, (size_t)count * ent_sz, 8ULL) != 0) return ANNIBALE_FPDEC_ERR_IO;

	uint32_t all_cpu[ANNIBALE_FPDEC_MAX_SLICES];
	uint32_t all_sub[ANNIBALE_FPDEC_MAX_SLICES];
	uint64_t all_off[ANNIBALE_FPDEC_MAX_SLICES];
	uint64_t all_sz[ANNIBALE_FPDEC_MAX_SLICES];
	for (uint32_t i = 0u; i < count; i++) {
		const uint8_t *e = tbl + (size_t)i * ent_sz;
		uint32_t cpu = rd_be32(e + 0u);
		uint32_t sub = rd_be32(e + 4u);
		uint64_t off = is_fat32 ? (uint64_t)rd_be32(e + 8u) : rd_be64(e + 8u);
		uint64_t sz  = is_fat32 ? (uint64_t)rd_be32(e + 12u) : rd_be64(e + 16u);
		if (off < fat_hdr_end || off > file_size || sz == 0ULL || sz > file_size - off) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		for (uint32_t prev = 0u; prev < i; prev++) {
			if (off < all_off[prev] + all_sz[prev] && all_off[prev] < off + sz) {
				return ANNIBALE_FPDEC_ERR_BOUNDS;
			}
		}
		all_cpu[i] = cpu;
		all_sub[i] = sub;
		all_off[i] = off;
		all_sz[i] = sz;
	}
	for (uint32_t i = 0u; i < count; i++) {
		if (all_cpu[i] != ANNIBALE_FPDEC_CPU_TYPE_ARM64) continue;
		if (out->slice_count >= ANNIBALE_FPDEC_MAX_SLICES) return ANNIBALE_FPDEC_ERR_FORMAT;
		annibale_fpdec_slice_t sl;
		annibale_fpdec_err_t err = parse_arm64_slice_common(rfn, opaque, file_size,
		    all_off[i], all_sz[i], all_sub[i], true, &sl);
		if (err != ANNIBALE_FPDEC_OK) return err;
		for (size_t prev = 0u; prev < out->slice_count; prev++) {
			if (out->slices[prev].cpu_type == sl.cpu_type &&
			    out->slices[prev].cpu_subtype == sl.cpu_subtype) {
				return ANNIBALE_FPDEC_ERR_FORMAT;
			}
		}
		out->slices[out->slice_count++] = sl;
		if (sl.cryptid == 1u) out->encrypted_count++;
	}
	if (out->slice_count == 0u) return ANNIBALE_FPDEC_ERR_NOT_ARM64;
	return ANNIBALE_FPDEC_OK;
}

annibale_fpdec_err_t
annibale_fpdec_parse_macho_buf(const uint8_t *buf, size_t len, annibale_fpdec_macho_t *out)
{
	if (buf == NULL || out == NULL) return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	struct { const uint8_t *buf; size_t len; } ctx = { buf, len };
	return parse_macho_common(read_from_buf_cb, &ctx, (uint64_t)len, out);
}

annibale_fpdec_err_t
annibale_fpdec_parse_macho_fd(int fd, uint64_t file_size, annibale_fpdec_macho_t *out)
{
	if (fd < 0 || out == NULL) return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	return parse_macho_common(read_from_fd_cb, &fd, file_size, out);
}

static bool
bytes_all_zero(const uint8_t *p, size_t n)
{
	for (size_t i = 0u; i < n; i++) {
		if (p[i] != 0u) return false;
	}
	return true;
}

static annibale_fpdec_err_t
validate_sig_binding_common(annibale_read_fn_t rfn, void *opaque, uint64_t file_size,
    const annibale_fpdec_slice_t *sl, const annibale_fpdec_supf_arch_t *arch)
{
	if (!arch->has_sig_sha1 || bytes_all_zero(arch->sig_sha1, 20u)) {
		return ANNIBALE_FPDEC_OK;
	}
	if (sl->sig_size == 0u ||
	    sl->slice_offset > file_size ||
	    (uint64_t)sl->sig_offset > sl->slice_size ||
	    (uint64_t)sl->sig_size > sl->slice_size - (uint64_t)sl->sig_offset ||
	    sl->sig_size > ANNIBALE_FPDEC_MAX_SIG_BYTES ||
	    (uint64_t)sl->sig_offset > file_size - sl->slice_offset ||
	    (uint64_t)sl->sig_size > file_size - sl->slice_offset - (uint64_t)sl->sig_offset) {
		return ANNIBALE_FPDEC_ERR_SIG_BINDING;
	}
	uint8_t *sig = (uint8_t *)malloc(sl->sig_size);
	if (sig == NULL) return ANNIBALE_FPDEC_ERR_OOM;
	if (rfn(opaque, sig, sl->sig_size, sl->slice_offset + (uint64_t)sl->sig_offset) != 0) {
		free(sig);
		return ANNIBALE_FPDEC_ERR_IO;
	}
	uint8_t digest[20];
	annibale_fpdec_sha1(sig, sl->sig_size, digest);
	free(sig);
	if (memcmp(digest, arch->sig_sha1, 20u) != 0) {
		return ANNIBALE_FPDEC_ERR_SIG_BINDING;
	}
	return ANNIBALE_FPDEC_OK;
}

/* ============================================================================
 * In-Memory Decryption (Unit Tests / Fuzz)
 * ============================================================================ */

annibale_fpdec_err_t
annibale_fpdec_decrypt_buffer(uint8_t *macho_buf, size_t macho_len,
    const uint8_t *sinf_buf, size_t sinf_len,
    const uint8_t *supf_buf, size_t supf_len,
    const annibale_fpdec_cred_t *cred, uint64_t *pages_out)
{
	if (pages_out != NULL) *pages_out = 0ULL;
	if (macho_buf == NULL || sinf_buf == NULL || supf_buf == NULL || cred == NULL) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	annibale_fpdec_macho_t macho;
	annibale_fpdec_err_t err = annibale_fpdec_parse_macho_buf(macho_buf, macho_len, &macho);
	if (err != ANNIBALE_FPDEC_OK) return err;
	if (macho.encrypted_count == 0u) return ANNIBALE_FPDEC_ERR_NO_ENCRYPTED;

	annibale_fpdec_sinf_t sinf;
	err = annibale_fpdec_parse_sinf(sinf_buf, sinf_len, &sinf);
	if (err != ANNIBALE_FPDEC_OK) return err;

	annibale_fpdec_supf_t supf;
	err = annibale_fpdec_parse_supf(supf_buf, supf_len, &supf);
	if (err != ANNIBALE_FPDEC_OK) return err;

	uint8_t work16[16];
	err = annibale_fpdec_derive_work16(cred, &sinf, work16);
	if (err != ANNIBALE_FPDEC_OK) return err;

	struct { const uint8_t *buf; size_t len; } rctx = { macho_buf, macho_len };
	for (size_t i = 0u; i < macho.slice_count; i++) {
		const annibale_fpdec_slice_t *sl = &macho.slices[i];
		if (sl->cryptid != 1u) continue;
		uint32_t want_pages = sl->cryptsize / ANNIBALE_FPDEC_PAGE_SIZE;
		const annibale_fpdec_supf_arch_t *arch = annibale_fpdec_supf_find_arch(&supf, sl->cpu_type, sl->cpu_subtype);
		if (arch == NULL || arch->page_count != want_pages) {
			annibale_fpdec_secure_zero(work16, sizeof(work16));
			return ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
		}
		err = validate_sig_binding_common(read_from_buf_cb, &rctx, (uint64_t)macho_len, sl, arch);
		if (err != ANNIBALE_FPDEC_OK) {
			annibale_fpdec_secure_zero(work16, sizeof(work16));
			return err;
		}
	}

	annibale_fpdec_ecb_ctx_t ecb;
	if (annibale_fpdec_ecb_init(&ecb, work16) != 0) {
		annibale_fpdec_secure_zero(work16, sizeof(work16));
		return ANNIBALE_FPDEC_ERR_CRYPTO;
	}
	annibale_fpdec_secure_zero(work16, sizeof(work16));

	uint64_t total_pages = 0ULL;
	uint8_t page_key[16];
	uint8_t plain_page[ANNIBALE_FPDEC_PAGE_SIZE];
	for (size_t i = 0u; i < macho.slice_count; i++) {
		const annibale_fpdec_slice_t *sl = &macho.slices[i];
		if (sl->cryptid != 1u) continue;
		const annibale_fpdec_supf_arch_t *arch = annibale_fpdec_supf_find_arch(&supf, sl->cpu_type, sl->cpu_subtype);
		if (arch == NULL) {
			annibale_fpdec_secure_zero(page_key, sizeof(page_key));
			annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
			annibale_fpdec_ecb_free(&ecb);
			return ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
		}
		for (uint32_t p = 0u; p < arch->page_count; p++) {
			const uint8_t *rec = supf_buf + arch->records_offset + (size_t)p * 32u;
			uint64_t page_off = sl->slice_offset + (uint64_t)sl->cryptoff +
			    (uint64_t)p * (uint64_t)ANNIBALE_FPDEC_PAGE_SIZE;
			if (derive_page_key_with_ctx(rec, page_off, &ecb, page_key) != 0 ||
			    annibale_fpdec_aes128_cbc_decrypt(page_key, rec + 16u,
			        macho_buf + page_off, plain_page, ANNIBALE_FPDEC_PAGE_SIZE) != 0) {
				annibale_fpdec_secure_zero(page_key, sizeof(page_key));
				annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
				annibale_fpdec_ecb_free(&ecb);
				return ANNIBALE_FPDEC_ERR_CRYPTO;
			}
			memcpy(macho_buf + page_off, plain_page, ANNIBALE_FPDEC_PAGE_SIZE);
			total_pages++;
		}
		wr_le32(macho_buf + sl->cryptid_file_offset, 0u);
	}
	annibale_fpdec_secure_zero(page_key, sizeof(page_key));
	annibale_fpdec_secure_zero(plain_page, sizeof(plain_page));
	annibale_fpdec_ecb_free(&ecb);
	if (pages_out != NULL) *pages_out = total_pages;
	return ANNIBALE_FPDEC_OK;
}

/* ============================================================================
 * CodeDirectory Identifier & TeamIdentifier Extraction
 * ============================================================================ */

bool
annibale_fpdec_ident_is_valid(const char *ident)
{
	if (ident == NULL || ident[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	while (ident[len] != '\0') {
		if (len + 1u >= ANNIBALE_FPDEC_MAX_IDENT_BYTES) {
			return false;
		}
		unsigned char c = (unsigned char)ident[len];
		if (c < 0x20u || c > 0x7Eu || c == '/' || c == '\\') {
			return false;
		}
		len++;
	}
	if (len == 0u) {
		return false;
	}
	if (ident[0] == ' ' || ident[len - 1u] == ' ' || ident[0] == '-') {
		return false;
	}
	if ((len == 1u && ident[0] == '.') || (len == 2u && ident[0] == '.' && ident[1] == '.')) {
		return false;
	}
	if (strstr(ident, ".fpdec.") != NULL && len >= 4u &&
	    strcmp(ident + len - 4u, ".tmp") == 0) {
		return false;
	}
	return true;
}

static annibale_fpdec_err_t
extract_cd_ident_from_slice(annibale_read_fn_t rfn, void *opaque, uint64_t file_size,
    const annibale_fpdec_slice_t *sl, char *ident_out, size_t ident_cap)
{
	if (sl->sig_size < 12u ||
	    sl->slice_offset > file_size ||
	    (uint64_t)sl->sig_offset > sl->slice_size ||
	    (uint64_t)sl->sig_size > sl->slice_size - (uint64_t)sl->sig_offset ||
	    (uint64_t)sl->sig_offset > file_size - sl->slice_offset ||
	    (uint64_t)sl->sig_size > file_size - sl->slice_offset - (uint64_t)sl->sig_offset) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	uint64_t sig_abs = sl->slice_offset + (uint64_t)sl->sig_offset;
	uint8_t sb_hdr[12];
	if (rfn(opaque, sb_hdr, sizeof(sb_hdr), sig_abs) != 0) {
		return ANNIBALE_FPDEC_ERR_IO;
	}
	uint32_t sb_magic = rd_be32(sb_hdr + 0u);
	uint32_t sb_len = rd_be32(sb_hdr + 4u);
	uint32_t sb_count = rd_be32(sb_hdr + 8u);
	if (sb_magic != 0xFADE0CC0u || sb_len < 12u || sb_len > sl->sig_size ||
	    sb_count == 0u || sb_count > 64u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint64_t idx_bytes = (uint64_t)sb_count * 8ULL;
	if (12ULL + idx_bytes > (uint64_t)sb_len) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	uint8_t idx_tbl[64u * 8u];
	if (rfn(opaque, idx_tbl, (size_t)idx_bytes, sig_abs + 12ULL) != 0) {
		return ANNIBALE_FPDEC_ERR_IO;
	}

	uint32_t cands[64];
	size_t n_cands = 0u;
	for (unsigned pass = 0u; pass < 2u; pass++) {
		for (uint32_t i = 0u; i < sb_count; i++) {
			uint32_t btype = rd_be32(idx_tbl + (size_t)i * 8u);
			uint32_t boff = rd_be32(idx_tbl + (size_t)i * 8u + 4u);
			bool match = (pass == 0u) ? (btype == 0u) : (btype >= 0x1000u && btype <= 0x1004u);
			if (match && n_cands < 64u) {
				cands[n_cands++] = boff;
			}
		}
	}

	for (size_t c = 0u; c < n_cands; c++) {
		uint32_t boff = cands[c];
		if ((uint64_t)boff < 12ULL + idx_bytes || boff >= sb_len || (sb_len - boff) < 44u) {
			continue;
		}
		uint8_t cd_hdr[44];
		if (rfn(opaque, cd_hdr, sizeof(cd_hdr), sig_abs + (uint64_t)boff) != 0) {
			return ANNIBALE_FPDEC_ERR_IO;
		}
		uint32_t cd_magic = rd_be32(cd_hdr + 0u);
		uint32_t cd_len = rd_be32(cd_hdr + 4u);
		uint32_t ident_off = rd_be32(cd_hdr + 20u);
		if (cd_magic != 0xFADE0C02u || cd_len < 44u || cd_len > (sb_len - boff) ||
		    ident_off < 44u || ident_off >= cd_len) {
			continue;
		}
		uint32_t avail = cd_len - ident_off;
		size_t to_read = (avail < ANNIBALE_FPDEC_MAX_IDENT_BYTES)
		    ? (size_t)avail : (size_t)ANNIBALE_FPDEC_MAX_IDENT_BYTES;
		char raw[ANNIBALE_FPDEC_MAX_IDENT_BYTES];
		if (rfn(opaque, raw, to_read, sig_abs + (uint64_t)boff + (uint64_t)ident_off) != 0) {
			return ANNIBALE_FPDEC_ERR_IO;
		}
		const void *nul = memchr(raw, '\0', to_read);
		if (nul == NULL) {
			continue;
		}
		size_t ilen = (size_t)((const char *)nul - raw);
		if (!annibale_fpdec_ident_is_valid(raw)) {
			continue;
		}
		if (ilen + 1u > ident_cap) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		memcpy(ident_out, raw, ilen + 1u);
		return ANNIBALE_FPDEC_OK;
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}

static annibale_fpdec_err_t
extract_cd_ident_common(annibale_read_fn_t rfn, void *opaque, uint64_t file_size,
    char *ident_out, size_t ident_cap)
{
	if (ident_out == NULL || ident_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	ident_out[0] = '\0';

	annibale_fpdec_macho_t macho;
	annibale_fpdec_err_t err = parse_macho_common(rfn, opaque, file_size, &macho);
	if (err != ANNIBALE_FPDEC_OK) {
		return err;
	}

	for (unsigned pass = 0u; pass < 2u; pass++) {
		for (size_t i = 0u; i < macho.slice_count; i++) {
			const annibale_fpdec_slice_t *sl = &macho.slices[i];
			bool is_arm64e = ((sl->cpu_subtype & 0x00ffffffu) == 2u);
			if ((pass == 0u) != is_arm64e) {
				continue;
			}
			if (sl->sig_size < 12u) {
				continue;
			}
			annibale_fpdec_err_t serr = extract_cd_ident_from_slice(rfn, opaque, file_size,
			    sl, ident_out, ident_cap);
			if (serr == ANNIBALE_FPDEC_OK || serr == ANNIBALE_FPDEC_ERR_BOUNDS) {
				return serr;
			}
		}
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}

annibale_fpdec_err_t
annibale_fpdec_extract_cd_ident_buf(const uint8_t *buf, size_t len,
    char *ident_out, size_t ident_cap)
{
	if (buf == NULL || ident_out == NULL || ident_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	struct { const uint8_t *buf; size_t len; } ctx = { buf, len };
	return extract_cd_ident_common(read_from_buf_cb, &ctx, (uint64_t)len, ident_out, ident_cap);
}

annibale_fpdec_err_t
annibale_fpdec_extract_cd_ident_fd(int fd, uint64_t file_size,
    char *ident_out, size_t ident_cap)
{
	if (fd < 0 || ident_out == NULL || ident_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	return extract_cd_ident_common(read_from_fd_cb, &fd, file_size, ident_out, ident_cap);
}

static uint64_t
bplist_read_be(const uint8_t *p, uint8_t sz)
{
	uint64_t v = 0ULL;
	for (uint8_t i = 0u; i < sz; i++) {
		v = (v << 8) | (uint64_t)p[i];
	}
	return v;
}

static bool
bplist_read_count(const uint8_t *buf, size_t limit, size_t pos, uint8_t low_nibble,
    uint64_t *cnt_out, size_t *after_pos)
{
	if (pos >= limit) {
		return false;
	}
	if (low_nibble < 0x0Fu) {
		*cnt_out = (uint64_t)low_nibble;
		*after_pos = pos + 1u;
		return true;
	}
	if (limit - pos < 2u) {
		return false;
	}
	uint8_t imark = buf[pos + 1u];
	if ((imark & 0xF0u) != 0x10u) {
		return false;
	}
	uint8_t exp = (uint8_t)(imark & 0x0Fu);
	if (exp > 3u) {
		return false;
	}
	uint8_t isz = (uint8_t)(1u << exp);
	if (limit - pos - 2u < (size_t)isz) {
		return false;
	}
	*cnt_out = bplist_read_be(buf + pos + 2u, isz);
	*after_pos = pos + 2u + (size_t)isz;
	return true;
}

static bool
bplist_read_ascii_string(const uint8_t *buf, size_t limit, size_t obj_pos,
    char *out, size_t out_cap)
{
	if (obj_pos >= limit || out_cap < 2u) {
		return false;
	}
	uint8_t m = buf[obj_pos];
	uint8_t hi = (uint8_t)(m & 0xF0u);
	uint8_t lo = (uint8_t)(m & 0x0Fu);
	if (hi != 0x50u && hi != 0x60u) {
		return false;
	}
	uint64_t slen = 0ULL;
	size_t dpos = 0u;
	if (!bplist_read_count(buf, limit, obj_pos, lo, &slen, &dpos)) {
		return false;
	}
	if (slen == 0ULL || slen >= (uint64_t)out_cap) {
		return false;
	}
	if (hi == 0x50u) {
		if (slen > (uint64_t)(limit - dpos)) {
			return false;
		}
		if (memchr(buf + dpos, '\0', (size_t)slen) != NULL) {
			return false;
		}
		memcpy(out, buf + dpos, (size_t)slen);
		out[slen] = '\0';
		return true;
	}
	if (slen > (uint64_t)(limit - dpos) / 2ULL) {
		return false;
	}
	for (size_t i = 0u; i < (size_t)slen; i++) {
		uint16_t ch = rd_be16(buf + dpos + i * 2u);
		if (ch == 0u || ch > 0x7Fu) {
			return false;
		}
		out[i] = (char)ch;
	}
	out[slen] = '\0';
	return true;
}

static annibale_fpdec_err_t
extract_bplist_bundle_id(const uint8_t *buf, size_t len, char *ident_out, size_t ident_cap)
{
	if (len < 40u || memcmp(buf, "bplist00", 8u) != 0) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	const uint8_t *tr = buf + (len - 32u);
	uint8_t off_sz = tr[6];
	uint8_t ref_sz = tr[7];
	if ((off_sz != 1u && off_sz != 2u && off_sz != 4u && off_sz != 8u) ||
	    (ref_sz != 1u && ref_sz != 2u && ref_sz != 4u && ref_sz != 8u)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint64_t num_objs = rd_be64(tr + 8u);
	uint64_t top_obj = rd_be64(tr + 16u);
	uint64_t off_tbl = rd_be64(tr + 24u);
	if (num_objs == 0ULL || num_objs > 65536ULL || top_obj >= num_objs) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (off_tbl < 8ULL || off_tbl > (uint64_t)(len - 32u)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (num_objs > ((uint64_t)(len - 32u) - off_tbl) / (uint64_t)off_sz) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	uint64_t top_pos = bplist_read_be(buf + (size_t)off_tbl + (size_t)top_obj * (size_t)off_sz, off_sz);
	if (top_pos < 8ULL || top_pos >= off_tbl) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint8_t tm = buf[(size_t)top_pos];
	if ((tm & 0xF0u) != 0xD0u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint64_t pair_cnt = 0ULL;
	size_t after_pos = 0u;
	if (!bplist_read_count(buf, (size_t)off_tbl, (size_t)top_pos, (uint8_t)(tm & 0x0Fu),
	        &pair_cnt, &after_pos)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (pair_cnt == 0ULL || pair_cnt > 4096ULL ||
	    pair_cnt > (off_tbl - (uint64_t)after_pos) / (2ULL * (uint64_t)ref_sz)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	size_t keys_pos = after_pos;
	size_t vals_pos = after_pos + (size_t)pair_cnt * (size_t)ref_sz;
	for (size_t i = 0u; i < (size_t)pair_cnt; i++) {
		uint64_t kref = bplist_read_be(buf + keys_pos + i * (size_t)ref_sz, ref_sz);
		if (kref >= num_objs) {
			continue;
		}
		uint64_t kpos = bplist_read_be(buf + (size_t)off_tbl + (size_t)kref * (size_t)off_sz, off_sz);
		if (kpos < 8ULL || kpos >= off_tbl) {
			continue;
		}
		char kbuf[32];
		if (!bplist_read_ascii_string(buf, (size_t)off_tbl, (size_t)kpos, kbuf, sizeof(kbuf))) {
			continue;
		}
		if (strcmp(kbuf, "CFBundleIdentifier") != 0) {
			continue;
		}
		uint64_t vref = bplist_read_be(buf + vals_pos + i * (size_t)ref_sz, ref_sz);
		if (vref >= num_objs) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		uint64_t vpos = bplist_read_be(buf + (size_t)off_tbl + (size_t)vref * (size_t)off_sz, off_sz);
		if (vpos < 8ULL || vpos >= off_tbl) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		char vbuf[ANNIBALE_FPDEC_MAX_IDENT_BYTES];
		if (!bplist_read_ascii_string(buf, (size_t)off_tbl, (size_t)vpos, vbuf, sizeof(vbuf))) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		if (!annibale_fpdec_ident_is_valid(vbuf)) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		size_t vlen = strlen(vbuf);
		if (vlen + 1u > ident_cap) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		memcpy(ident_out, vbuf, vlen + 1u);
		return ANNIBALE_FPDEC_OK;
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}

annibale_fpdec_err_t
annibale_fpdec_extract_plist_bundle_id(const uint8_t *buf, size_t len,
    char *ident_out, size_t ident_cap)
{
	if (buf == NULL || ident_out == NULL || ident_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	ident_out[0] = '\0';
	if (len == 0u || len > 1048576u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (len >= 8u && memcmp(buf, "bplist00", 8u) == 0) {
		return extract_bplist_bundle_id(buf, len, ident_out, ident_cap);
	}

	static const char k_key[] = "<key>CFBundleIdentifier</key>";
	static const char k_sopen[] = "<string>";
	static const char k_sclose[] = "</string>";
	const size_t key_len = sizeof(k_key) - 1u;
	const size_t open_len = sizeof(k_sopen) - 1u;
	const size_t close_len = sizeof(k_sclose) - 1u;

	size_t pos = 0u;
	while (pos + key_len <= len) {
		if (memcmp(buf + pos, k_key, key_len) != 0) {
			pos++;
			continue;
		}
		size_t cur = pos + key_len;
		while (cur < len && (buf[cur] == ' ' || buf[cur] == '\t' ||
		    buf[cur] == '\r' || buf[cur] == '\n')) {
			cur++;
		}
		if (cur + open_len > len || memcmp(buf + cur, k_sopen, open_len) != 0) {
			pos += key_len;
			continue;
		}
		size_t vstart = cur + open_len;
		size_t vend = vstart;
		bool found_close = false;
		while (vend + close_len <= len && (vend - vstart) < ANNIBALE_FPDEC_MAX_IDENT_BYTES) {
			if (memcmp(buf + vend, k_sclose, close_len) == 0) {
				found_close = true;
				break;
			}
			if (buf[vend] == '<' || buf[vend] == '>' || buf[vend] == '&' || buf[vend] == '\0') {
				break;
			}
			vend++;
		}
		if (found_close && vend > vstart) {
			size_t vlen = vend - vstart;
			char vbuf[ANNIBALE_FPDEC_MAX_IDENT_BYTES];
			memcpy(vbuf, buf + vstart, vlen);
			vbuf[vlen] = '\0';
			if (annibale_fpdec_ident_is_valid(vbuf)) {
				if (vlen + 1u > ident_cap) {
					return ANNIBALE_FPDEC_ERR_BOUNDS;
				}
				memcpy(ident_out, vbuf, vlen + 1u);
				return ANNIBALE_FPDEC_OK;
			}
		}
		pos += key_len;
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}

bool
annibale_fpdec_teamid_is_valid(const char *teamid)
{
	if (teamid == NULL || teamid[0] == '\0') {
		return false;
	}
	size_t len = 0u;
	while (teamid[len] != '\0') {
		if (len + 1u >= ANNIBALE_FPDEC_MAX_TEAMID_BYTES) {
			return false;
		}
		unsigned char c = (unsigned char)teamid[len];
		bool ok = (c >= '0' && c <= '9') ||
		    (c >= 'A' && c <= 'Z') ||
		    (c >= 'a' && c <= 'z');
		if (!ok) {
			return false;
		}
		len++;
	}
	return len > 0u;
}

static annibale_fpdec_err_t
extract_cd_teamid_from_slice(annibale_read_fn_t rfn, void *opaque, uint64_t file_size,
    const annibale_fpdec_slice_t *sl, char *team_out, size_t team_cap)
{
	if (sl->sig_size < 12u ||
	    sl->slice_offset > file_size ||
	    (uint64_t)sl->sig_offset > sl->slice_size ||
	    (uint64_t)sl->sig_size > sl->slice_size - (uint64_t)sl->sig_offset ||
	    (uint64_t)sl->sig_offset > file_size - sl->slice_offset ||
	    (uint64_t)sl->sig_size > file_size - sl->slice_offset - (uint64_t)sl->sig_offset) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint64_t sig_abs = sl->slice_offset + (uint64_t)sl->sig_offset;
	uint8_t sb_hdr[12];
	if (rfn(opaque, sb_hdr, sizeof(sb_hdr), sig_abs) != 0) {
		return ANNIBALE_FPDEC_ERR_IO;
	}
	uint32_t sb_magic = rd_be32(sb_hdr + 0u);
	uint32_t sb_len = rd_be32(sb_hdr + 4u);
	uint32_t sb_count = rd_be32(sb_hdr + 8u);
	if (sb_magic != 0xFADE0CC0u || sb_len < 12u || sb_len > sl->sig_size ||
	    sb_count == 0u || sb_count > 64u || 12ULL + (uint64_t)sb_count * 8ULL > (uint64_t)sb_len) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint8_t idx_tbl[64u * 8u];
	if (rfn(opaque, idx_tbl, (size_t)sb_count * 8u, sig_abs + 12ULL) != 0) {
		return ANNIBALE_FPDEC_ERR_IO;
	}
	for (unsigned pass = 0u; pass < 2u; pass++) {
		for (uint32_t i = 0u; i < sb_count; i++) {
			uint32_t btype = rd_be32(idx_tbl + (size_t)i * 8u);
			uint32_t boff = rd_be32(idx_tbl + (size_t)i * 8u + 4u);
			bool match = (pass == 0u) ? (btype == 0u) : (btype >= 0x1000u && btype <= 0x1004u);
			if (!match || (uint64_t)boff < 12ULL + (uint64_t)sb_count * 8ULL ||
			    boff >= sb_len || (sb_len - boff) < 52u) {
				continue;
			}
			uint8_t cd_hdr[52];
			if (rfn(opaque, cd_hdr, sizeof(cd_hdr), sig_abs + (uint64_t)boff) != 0) {
				return ANNIBALE_FPDEC_ERR_IO;
			}
			uint32_t cd_magic = rd_be32(cd_hdr + 0u);
			uint32_t cd_len = rd_be32(cd_hdr + 4u);
			uint32_t cd_ver = rd_be32(cd_hdr + 8u);
			uint32_t team_off = rd_be32(cd_hdr + 48u);
			if (cd_magic != 0xFADE0C02u || cd_ver < 0x20200u ||
			    cd_len < 52u || cd_len > (sb_len - boff) ||
			    team_off < 52u || team_off >= cd_len) {
				continue;
			}
			uint32_t avail = cd_len - team_off;
			size_t to_read = (avail < ANNIBALE_FPDEC_MAX_TEAMID_BYTES)
			    ? (size_t)avail : (size_t)ANNIBALE_FPDEC_MAX_TEAMID_BYTES;
			char raw[ANNIBALE_FPDEC_MAX_TEAMID_BYTES];
			if (rfn(opaque, raw, to_read, sig_abs + (uint64_t)boff + (uint64_t)team_off) != 0) {
				return ANNIBALE_FPDEC_ERR_IO;
			}
			const void *nul = memchr(raw, '\0', to_read);
			if (nul == NULL) {
				continue;
			}
			size_t tlen = (size_t)((const char *)nul - raw);
			if (!annibale_fpdec_teamid_is_valid(raw)) {
				continue;
			}
			if (tlen + 1u > team_cap) {
				return ANNIBALE_FPDEC_ERR_BOUNDS;
			}
			memcpy(team_out, raw, tlen + 1u);
			return ANNIBALE_FPDEC_OK;
		}
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}

annibale_fpdec_err_t
annibale_fpdec_extract_cd_teamid_fd(int fd, uint64_t file_size, char *team_out, size_t team_cap)
{
	if (fd < 0 || team_out == NULL || team_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	team_out[0] = '\0';
	annibale_fpdec_macho_t macho;
	annibale_fpdec_err_t err = parse_macho_common(read_from_fd_cb, &fd, file_size, &macho);
	if (err != ANNIBALE_FPDEC_OK) {
		return err;
	}
	for (unsigned pass = 0u; pass < 2u; pass++) {
		for (size_t i = 0u; i < macho.slice_count; i++) {
			const annibale_fpdec_slice_t *sl = &macho.slices[i];
			bool is_arm64e = ((sl->cpu_subtype & 0x00ffffffu) == 2u);
			if ((pass == 0u) != is_arm64e || sl->sig_size < 12u) {
				continue;
			}
			annibale_fpdec_err_t serr = extract_cd_teamid_from_slice(read_from_fd_cb, &fd,
			    file_size, sl, team_out, team_cap);
			if (serr == ANNIBALE_FPDEC_OK || serr == ANNIBALE_FPDEC_ERR_BOUNDS) {
				return serr;
			}
		}
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}

static bool
extract_xml_plist_string(const uint8_t *buf, size_t len, const char *key_tag,
    char *val_out, size_t val_cap)
{
	const size_t key_len = strlen(key_tag);
	static const char k_open[] = "<string>";
	static const char k_close[] = "</string>";
	const size_t open_len = sizeof(k_open) - 1u;
	const size_t close_len = sizeof(k_close) - 1u;
	size_t pos = 0u;
	while (pos + key_len <= len) {
		if (memcmp(buf + pos, key_tag, key_len) != 0) {
			pos++;
			continue;
		}
		size_t cur = pos + key_len;
		while (cur < len && (buf[cur] == ' ' || buf[cur] == '\t' ||
		    buf[cur] == '\r' || buf[cur] == '\n')) {
			cur++;
		}
		if (cur + open_len > len || memcmp(buf + cur, k_open, open_len) != 0) {
			pos += key_len;
			continue;
		}
		size_t vstart = cur + open_len;
		size_t vend = vstart;
		while (vend + close_len <= len && (vend - vstart) + 1u < val_cap) {
			if (memcmp(buf + vend, k_close, close_len) == 0) {
				size_t vlen = vend - vstart;
				if (vlen > 0u) {
					memcpy(val_out, buf + vstart, vlen);
					val_out[vlen] = '\0';
					return true;
				}
				break;
			}
			if (buf[vend] == '<' || buf[vend] == '>' || buf[vend] == '\0') {
				break;
			}
			vend++;
		}
		pos += key_len;
	}
	return false;
}

annibale_fpdec_err_t
annibale_fpdec_extract_ent_teamid(const uint8_t *buf, size_t len, char *team_out, size_t team_cap)
{
	if (buf == NULL || team_out == NULL || team_cap < 2u) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	team_out[0] = '\0';
	if (len == 0u || len > 262144u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	char cand[ANNIBALE_FPDEC_MAX_IDENT_BYTES];
	if (extract_xml_plist_string(buf, len, "<key>com.apple.developer.team-identifier</key>",
	    cand, sizeof(cand)) && annibale_fpdec_teamid_is_valid(cand)) {
		size_t clen = strlen(cand);
		if (clen + 1u > team_cap) return ANNIBALE_FPDEC_ERR_BOUNDS;
		memcpy(team_out, cand, clen + 1u);
		return ANNIBALE_FPDEC_OK;
	}
	if (extract_xml_plist_string(buf, len, "<key>application-identifier</key>",
	    cand, sizeof(cand))) {
		const char *dot = strchr(cand, '.');
		if (dot != NULL && dot[1] != '\0') {
			size_t plen = (size_t)(dot - cand);
			if (plen == 10u) {
				bool upper_alnum = true;
				for (size_t i = 0u; i < plen; i++) {
					unsigned char c = (unsigned char)cand[i];
					if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) {
						upper_alnum = false;
						break;
					}
				}
				if (upper_alnum) {
					if (plen + 1u > team_cap) return ANNIBALE_FPDEC_ERR_BOUNDS;
					memcpy(team_out, cand, plen);
					team_out[plen] = '\0';
					return ANNIBALE_FPDEC_OK;
				}
			}
		}
	}
	return ANNIBALE_FPDEC_ERR_FORMAT;
}
