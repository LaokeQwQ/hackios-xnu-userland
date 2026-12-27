/*
 * annibale_ipa_preflight.h - Pure-C read-only static security and compatibility
 * analyzer for iOS .ipa archives (ZIP/ZIP64 Central Directory + bounded zlib
 * stream + Mach-O / Universal Fat + FairPlay LC_ENCRYPTION_INFO[_64] inspection).
 *
 * Runs strictly read-only in UID 501 inside AnnibaleControl (zero writes, zero
 * daemon privilege, zero PrivateSDK dependencies — standard POSIX pread + -lz).
 */
#ifndef ANNIBALE_IPA_PREFLIGHT_H
#define ANNIBALE_IPA_PREFLIGHT_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ann_ipa_status {
	ANN_IPA_OK               = 0,
	ANN_IPA_ERR_IO           = 1,
	ANN_IPA_ERR_ZIP          = 2,
	ANN_IPA_ERR_UNSAFE_PATH  = 3,
	ANN_IPA_ERR_NO_APP       = 4,
	ANN_IPA_ERR_MISSING_EXEC = 5,
	ANN_IPA_ERR_BAD_MACHO    = 6,
	ANN_IPA_ERR_NO_ARM64     = 7,
	ANN_IPA_ERR_ENCRYPTED    = 8,
};

#define ANN_IPA_MAX_ENTRIES        100000u
#define ANN_IPA_MAX_CD_BYTES       (32u * 1024u * 1024u)
#define ANN_IPA_MAX_PLIST_BYTES    (4u * 1024u * 1024u)
#define ANN_IPA_MAX_SYMLINK_BYTES  4096u
#define ANN_IPA_MAX_LOAD_CMDS      (4u * 1024u * 1024u)
#define ANN_IPA_MAX_FAT_ARCHES     64u
#define ANN_IPA_MAX_LFH_FULL_AUDIT 10000u
#define ANN_IPA_STREAM_CHUNK       16384u

/* ZIP record signatures */
#define ANN_ZIP_SIG_LFH            0x04034b50u
#define ANN_ZIP_SIG_CDH            0x02014b50u
#define ANN_ZIP_SIG_EOCD           0x06054b50u
#define ANN_ZIP_SIG_Z64_EOCD       0x06064b50u
#define ANN_ZIP_SIG_Z64_LOC        0x07064b50u
#define ANN_ZIP_EXTRA_ZIP64        0x0001u
#define ANN_ZIP_EXTRA_UNICODE_PATH 0x7075u

/* Mach-O & Universal Fat constants */
#define ANN_MH_MAGIC_32            0xfeedfaceu
#define ANN_MH_CIGAM_32            0xcefaedfeu
#define ANN_MH_MAGIC_64            0xfeedfacfu
#define ANN_MH_CIGAM_64            0xcffaedfeu
#define ANN_FAT_MAGIC              0xcafebabeu
#define ANN_FAT_CIGAM              0xbebafecau
#define ANN_FAT_MAGIC_64           0xcafebabfu
#define ANN_FAT_CIGAM_64           0xbfbafecau

#define ANN_CPU_TYPE_X86_64        0x01000007u
#define ANN_CPU_TYPE_ARM           0x0000000cu
#define ANN_CPU_TYPE_ARM64         0x0100000cu
#define ANN_CPU_SUBTYPE_MASK       0x00ffffffu
#define ANN_CPU_SUBTYPE_ARM64E     2u
#define ANN_MH_EXECUTE             2u

#define ANN_LC_ENCRYPTION_INFO     0x21u
#define ANN_LC_ENCRYPTION_INFO_64  0x2cu

struct ann_ipa_zip_entry {
	uint64_t lfh_offset;
	uint64_t comp_size;
	uint64_t uncomp_size;
	uint16_t method;
	uint16_t mode;
	bool     found;
};

struct ann_ipa_scan {
	enum ann_ipa_status status;
	char     detail[256];
	char     app_dir[256];      /* e.g. "Payload/Demo.app" */
	uint32_t entry_count;
	uint32_t symlink_count;
	uint64_t total_uncompressed;
	uint64_t cd_offset;
	uint64_t cd_size;
	uint32_t cd_entries;
	struct ann_ipa_zip_entry plist_entry;
};

struct ann_ipa_macho_report {
	enum ann_ipa_status status;
	char     detail[256];
	char     archs[128];        /* e.g. "arm64", "arm64e", "x86_64, arm64" */
	uint32_t slice_count;
	bool     has_arm64;
	bool     has_arm64e;
	bool     encrypted;
	uint32_t cryptid;
};

static inline uint16_t
ann_ipa_rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t
ann_ipa_rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
ann_ipa_rd_le64(const uint8_t *p)
{
	return (uint64_t)ann_ipa_rd_le32(p) | ((uint64_t)ann_ipa_rd_le32(p + 4) << 32);
}

static inline uint32_t
ann_ipa_rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t
ann_ipa_rd_be64(const uint8_t *p)
{
	return ((uint64_t)ann_ipa_rd_be32(p) << 32) | (uint64_t)ann_ipa_rd_be32(p + 4);
}

static inline bool
ann_ipa_pread_all(int fd, uint64_t off, void *buf, size_t len)
{
	uint8_t *dst = (uint8_t *)buf;
	size_t done = 0;
	while (done < len) {
		ssize_t n = pread(fd, dst + done, len - done, (off_t)(off + done));
		if (n < 0) {
			if (errno == EINTR) continue;
			return false;
		}
		if (n == 0) {
			return false;
		}
		done += (size_t)n;
	}
	return true;
}

static inline bool
ann_ipa_find_eocd(int fd, uint64_t file_size, uint32_t *cd_entries, uint64_t *cd_size,
    uint64_t *cd_offset, char *detail, size_t dcap)
{
	if (file_size < 22u) {
		snprintf(detail, dcap, "文件过小，无法作为有效 ZIP 归档");
		return false;
	}
	size_t scan_len = (file_size < 22u + 65535u) ? (size_t)file_size : (22u + 65535u);
	uint8_t *tail = (uint8_t *)malloc(scan_len);
	if (tail == NULL) {
		snprintf(detail, dcap, "内存不足");
		return false;
	}
	if (!ann_ipa_pread_all(fd, file_size - scan_len, tail, scan_len)) {
		free(tail);
		snprintf(detail, dcap, "读取 ZIP 尾记录失败");
		return false;
	}

	ssize_t eocd_rel = -1;
	for (ssize_t i = (ssize_t)scan_len - 22; i >= 0; i--) {
		if (ann_ipa_rd_le32(tail + i) == ANN_ZIP_SIG_EOCD) {
			uint16_t clen = ann_ipa_rd_le16(tail + i + 20);
			if ((size_t)i + 22u + (size_t)clen == scan_len) {
				eocd_rel = i;
				break;
			}
		}
	}
	if (eocd_rel < 0) {
		free(tail);
		snprintf(detail, dcap, "未找到 ZIP 中央目录结束标记（归档可能损坏或截断）");
		return false;
	}

	uint64_t eocd_pos = (file_size - scan_len) + (uint64_t)eocd_rel;
	uint64_t entries = ann_ipa_rd_le16(tail + eocd_rel + 10);
	uint64_t size = ann_ipa_rd_le32(tail + eocd_rel + 12);
	uint64_t offset = ann_ipa_rd_le32(tail + eocd_rel + 16);
	free(tail);

	if (entries == 0xffffu || size == 0xffffffffu || offset == 0xffffffffu) {
		if (eocd_pos < 20u) {
			snprintf(detail, dcap, "缺少 ZIP64 定位记录");
			return false;
		}
		uint8_t loc[20];
		if (!ann_ipa_pread_all(fd, eocd_pos - 20u, loc, sizeof(loc)) ||
		    ann_ipa_rd_le32(loc) != ANN_ZIP_SIG_Z64_LOC) {
			snprintf(detail, dcap, "ZIP64 定位记录无效");
			return false;
		}
		uint64_t z64_off = ann_ipa_rd_le64(loc + 8);
		if (z64_off > file_size || file_size - z64_off < 56u) {
			snprintf(detail, dcap, "ZIP64 目录偏移越界");
			return false;
		}
		uint8_t z64[56];
		if (!ann_ipa_pread_all(fd, z64_off, z64, sizeof(z64)) ||
		    ann_ipa_rd_le32(z64) != ANN_ZIP_SIG_Z64_EOCD) {
			snprintf(detail, dcap, "ZIP64 目录结束记录无效");
			return false;
		}
		if (entries == 0xffffu) entries = ann_ipa_rd_le64(z64 + 32);
		if (size == 0xffffffffu) size = ann_ipa_rd_le64(z64 + 40);
		if (offset == 0xffffffffu) offset = ann_ipa_rd_le64(z64 + 48);
	}

	if (entries > ANN_IPA_MAX_ENTRIES) {
		snprintf(detail, dcap, "归档条目数量超出安全上限");
		return false;
	}
	if (size > ANN_IPA_MAX_CD_BYTES || offset > file_size || size > file_size - offset) {
		snprintf(detail, dcap, "ZIP 中央目录越界或过大");
		return false;
	}
	*cd_entries = (uint32_t)entries;
	*cd_size = size;
	*cd_offset = offset;
	return true;
}

static inline enum ann_ipa_status
ann_ipa_audit_extra(const uint8_t *extra, size_t extra_len,
    const uint8_t **z64_out, size_t *z64_len_out, char *detail, size_t dcap)
{
	if (z64_out) *z64_out = NULL;
	if (z64_len_out) *z64_len_out = 0;
	size_t pos = 0;
	while (pos + 4u <= extra_len) {
		uint16_t tag = ann_ipa_rd_le16(extra + pos);
		uint16_t sz = ann_ipa_rd_le16(extra + pos + 2);
		pos += 4u;
		if (sz > extra_len - pos) {
			snprintf(detail, dcap, "ZIP 扩展字段截断");
			return ANN_IPA_ERR_ZIP;
		}
		if (tag == ANN_ZIP_EXTRA_UNICODE_PATH) {
			if (sz < 5u) {
				snprintf(detail, dcap, "Unicode 路径扩展字段截断");
				return ANN_IPA_ERR_ZIP;
			}
			if (extra[pos] == 1u && memchr(extra + pos + 5u, '\0', sz - 5u) != NULL) {
				snprintf(detail, dcap, "Unicode 路径扩展字段包含非法空字节");
				return ANN_IPA_ERR_UNSAFE_PATH;
			}
		} else if (tag == ANN_ZIP_EXTRA_ZIP64) {
			if (z64_out) *z64_out = extra + pos;
			if (z64_len_out) *z64_len_out = sz;
		}
		pos += sz;
	}
	return ANN_IPA_OK;
}

/* Validate ZIP member path and emit normalized path without leading/trailing '/'. */
static inline enum ann_ipa_status
ann_ipa_validate_path(const uint8_t *raw, size_t raw_len, char *norm, size_t ncap,
    bool *trailing_slash, char *detail, size_t dcap)
{
	if (raw_len == 0) {
		snprintf(detail, dcap, "归档包含空路径成员");
		return ANN_IPA_ERR_UNSAFE_PATH;
	}
	if (memchr(raw, '\0', raw_len) != NULL) {
		snprintf(detail, dcap, "归档成员名包含非法空字节");
		return ANN_IPA_ERR_UNSAFE_PATH;
	}
	if (raw[0] == '/') {
		snprintf(detail, dcap, "归档包含绝对路径成员");
		return ANN_IPA_ERR_UNSAFE_PATH;
	}
	for (size_t i = 0; i < raw_len; i++) {
		if (raw[i] == '\\') {
			snprintf(detail, dcap, "归档成员名包含非法反斜杠");
			return ANN_IPA_ERR_UNSAFE_PATH;
		}
	}
	if (trailing_slash) {
		*trailing_slash = (raw[raw_len - 1u] == '/');
	}

	size_t out_len = 0;
	size_t pos = 0;
	while (pos < raw_len) {
		while (pos < raw_len && raw[pos] == '/') pos++;
		if (pos >= raw_len) break;
		size_t seg_start = pos;
		while (pos < raw_len && raw[pos] != '/') pos++;
		size_t seg_len = pos - seg_start;
		if (seg_len == 1u && raw[seg_start] == '.') {
			continue;
		}
		if (seg_len == 2u && raw[seg_start] == '.' && raw[seg_start + 1u] == '.') {
			snprintf(detail, dcap, "检测到路径穿越成员（..）");
			return ANN_IPA_ERR_UNSAFE_PATH;
		}
		if (out_len > 0) {
			if (out_len + 1u >= ncap) {
				snprintf(detail, dcap, "归档成员路径过长");
				return ANN_IPA_ERR_UNSAFE_PATH;
			}
			norm[out_len++] = '/';
		}
		if (out_len + seg_len >= ncap) {
			snprintf(detail, dcap, "归档成员路径过长");
			return ANN_IPA_ERR_UNSAFE_PATH;
		}
		memcpy(norm + out_len, raw + seg_start, seg_len);
		out_len += seg_len;
	}
	if (out_len == 0) {
		snprintf(detail, dcap, "归档成员路径无效");
		return ANN_IPA_ERR_UNSAFE_PATH;
	}
	norm[out_len] = '\0';
	return ANN_IPA_OK;
}

static inline enum ann_ipa_status
ann_ipa_audit_lfh(int fd, uint64_t file_size, uint64_t lfh_offset,
    const uint8_t *cd_fname, size_t cd_fname_len, uint64_t *data_offset_out,
    char *detail, size_t dcap)
{
	if (lfh_offset > file_size || file_size - lfh_offset < 30u) {
		snprintf(detail, dcap, "本地文件头偏移越界");
		return ANN_IPA_ERR_ZIP;
	}
	uint8_t lfh[30];
	if (!ann_ipa_pread_all(fd, lfh_offset, lfh, sizeof(lfh)) ||
	    ann_ipa_rd_le32(lfh) != ANN_ZIP_SIG_LFH) {
		snprintf(detail, dcap, "本地文件头签名无效");
		return ANN_IPA_ERR_ZIP;
	}
	uint16_t fn_len = ann_ipa_rd_le16(lfh + 26);
	uint16_t ex_len = ann_ipa_rd_le16(lfh + 28);
	uint64_t meta_total = 30u + (uint64_t)fn_len + (uint64_t)ex_len;
	if (meta_total > file_size - lfh_offset) {
		snprintf(detail, dcap, "本地文件头元数据截断");
		return ANN_IPA_ERR_ZIP;
	}
	if (fn_len != cd_fname_len) {
		snprintf(detail, dcap, "中央目录与本地文件头文件名不一致");
		return ANN_IPA_ERR_UNSAFE_PATH;
	}
	if (fn_len > 0) {
		uint8_t *lfn = (uint8_t *)malloc(fn_len);
		if (lfn == NULL) {
			snprintf(detail, dcap, "内存不足");
			return ANN_IPA_ERR_IO;
		}
		bool ok = ann_ipa_pread_all(fd, lfh_offset + 30u, lfn, fn_len);
		bool same = ok && (memcmp(lfn, cd_fname, fn_len) == 0);
		bool has_nul = ok && (memchr(lfn, '\0', fn_len) != NULL);
		free(lfn);
		if (!ok) {
			snprintf(detail, dcap, "读取本地文件头失败");
			return ANN_IPA_ERR_IO;
		}
		if (has_nul || !same) {
			snprintf(detail, dcap, "中央目录与本地文件头文件名不一致或含空字节");
			return ANN_IPA_ERR_UNSAFE_PATH;
		}
	}
	if (ex_len > 0) {
		uint8_t *lex = (uint8_t *)malloc(ex_len);
		if (lex == NULL) {
			snprintf(detail, dcap, "内存不足");
			return ANN_IPA_ERR_IO;
		}
		bool ok = ann_ipa_pread_all(fd, lfh_offset + 30u + fn_len, lex, ex_len);
		enum ann_ipa_status ex_st = ok ? ann_ipa_audit_extra(lex, ex_len, NULL, NULL, detail, dcap)
		                               : ANN_IPA_ERR_IO;
		free(lex);
		if (ex_st != ANN_IPA_OK) {
			return ex_st;
		}
	}
	if (data_offset_out) {
		*data_offset_out = lfh_offset + meta_total;
	}
	return ANN_IPA_OK;
}

/* Stream a byte range [range_off, range_off + range_len) from a STORED (0) or DEFLATED (8) ZIP entry. */
static inline enum ann_ipa_status
ann_ipa_read_entry_range(int fd, uint64_t file_size, const struct ann_ipa_zip_entry *e,
    uint64_t data_offset, uint64_t range_off, uint8_t *out_buf, size_t range_len,
    char *detail, size_t dcap)
{
	if (range_len == 0) {
		return ANN_IPA_OK;
	}
	if (range_off > e->uncomp_size || range_len > e->uncomp_size - range_off) {
		snprintf(detail, dcap, "归档成员内容截断");
		return ANN_IPA_ERR_ZIP;
	}
	if (data_offset > file_size || e->comp_size > file_size - data_offset) {
		snprintf(detail, dcap, "归档压缩数据越界");
		return ANN_IPA_ERR_ZIP;
	}

	if (e->method == 0u) {
		if (e->comp_size != e->uncomp_size) {
			snprintf(detail, dcap, "未压缩成员大小字段不一致");
			return ANN_IPA_ERR_ZIP;
		}
		if (!ann_ipa_pread_all(fd, data_offset + range_off, out_buf, range_len)) {
			snprintf(detail, dcap, "读取归档成员数据失败");
			return ANN_IPA_ERR_IO;
		}
		return ANN_IPA_OK;
	}

	if (e->method != 8u) {
		snprintf(detail, dcap, "不支持的 ZIP 压缩方式（method=%u）", e->method);
		return ANN_IPA_ERR_ZIP;
	}

	z_stream zs;
	memset(&zs, 0, sizeof(zs));
	if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
		snprintf(detail, dcap, "初始化解压器失败");
		return ANN_IPA_ERR_IO;
	}

	uint8_t *in_chunk = (uint8_t *)malloc(ANN_IPA_STREAM_CHUNK);
	uint8_t *out_chunk = (uint8_t *)malloc(ANN_IPA_STREAM_CHUNK);
	if (in_chunk == NULL || out_chunk == NULL) {
		free(in_chunk);
		free(out_chunk);
		inflateEnd(&zs);
		snprintf(detail, dcap, "内存不足");
		return ANN_IPA_ERR_IO;
	}

	uint64_t comp_rem = e->comp_size;
	uint64_t comp_pos = data_offset;
	uint64_t logical_pos = 0;
	uint64_t want_end = range_off + (uint64_t)range_len;
	size_t copied = 0;
	enum ann_ipa_status st = ANN_IPA_OK;

	while (copied < range_len) {
		if (zs.avail_in == 0) {
			if (comp_rem == 0) {
				snprintf(detail, dcap, "压缩流提前结束");
				st = ANN_IPA_ERR_ZIP;
				break;
			}
			size_t to_read = (comp_rem > ANN_IPA_STREAM_CHUNK) ? ANN_IPA_STREAM_CHUNK : (size_t)comp_rem;
			if (!ann_ipa_pread_all(fd, comp_pos, in_chunk, to_read)) {
				snprintf(detail, dcap, "读取压缩数据失败");
				st = ANN_IPA_ERR_IO;
				break;
			}
			comp_pos += to_read;
			comp_rem -= to_read;
			zs.next_in = in_chunk;
			zs.avail_in = (uInt)to_read;
		}

		zs.next_out = out_chunk;
		zs.avail_out = ANN_IPA_STREAM_CHUNK;
		int zrc = inflate(&zs, Z_NO_FLUSH);
		if (zrc != Z_OK && zrc != Z_STREAM_END) {
			snprintf(detail, dcap, "ZIP 压缩数据损坏（zlib=%d）", zrc);
			st = ANN_IPA_ERR_ZIP;
			break;
		}

		size_t produced = ANN_IPA_STREAM_CHUNK - (size_t)zs.avail_out;
		if (produced > 0) {
			uint64_t seg_start = logical_pos;
			uint64_t seg_end = logical_pos + produced;
			if (seg_end > range_off && seg_start < want_end) {
				uint64_t c_start = (seg_start > range_off) ? seg_start : range_off;
				uint64_t c_end = (seg_end < want_end) ? seg_end : want_end;
				size_t n = (size_t)(c_end - c_start);
				memcpy(out_buf + (size_t)(c_start - range_off),
				       out_chunk + (size_t)(c_start - seg_start), n);
				copied += n;
			}
			logical_pos = seg_end;
		}

		if (zrc == Z_STREAM_END && copied < range_len) {
			snprintf(detail, dcap, "解压后数据短于预期大小");
			st = ANN_IPA_ERR_ZIP;
			break;
		}
	}

	free(in_chunk);
	free(out_chunk);
	inflateEnd(&zs);
	return st;
}

static inline enum ann_ipa_status
ann_ipa_validate_symlink_target(const char *norm_path, const uint8_t *target, size_t tlen,
    char *detail, size_t dcap)
{
	if (tlen == 0 || memchr(target, '\0', tlen) != NULL || target[0] == '/') {
		snprintf(detail, dcap, "归档包含绝对路径或空字节符号链接");
		return ANN_IPA_ERR_UNSAFE_PATH;
	}
	for (size_t i = 0; i < tlen; i++) {
		if (target[i] == '\\') {
			snprintf(detail, dcap, "符号链接目标包含非法反斜杠");
			return ANN_IPA_ERR_UNSAFE_PATH;
		}
	}

	/* Compute directory depth of norm_path and check whether it sits inside Payload/<app>.app/. */
	int depth = 0;
	int min_depth = 0;
	const char *p = norm_path;
	while ((p = strchr(p, '/')) != NULL) {
		depth++;
		p++;
	}
	if (strncmp(norm_path, "Payload/", 8) == 0) {
		const char *s2 = strchr(norm_path + 8, '/');
		if (s2 != NULL && (size_t)(s2 - (norm_path + 8)) > 4u &&
		    memcmp(s2 - 4, ".app", 4) == 0) {
			min_depth = 2; /* must stay inside Payload/<name>.app */
		}
	}

	int cur = depth;
	size_t pos = 0;
	while (pos < tlen) {
		while (pos < tlen && target[pos] == '/') pos++;
		if (pos >= tlen) break;
		size_t start = pos;
		while (pos < tlen && target[pos] != '/') pos++;
		size_t slen = pos - start;
		if (slen == 1u && target[start] == '.') {
			continue;
		}
		if (slen == 2u && target[start] == '.' && target[start + 1u] == '.') {
			cur--;
			if (cur < min_depth) {
				snprintf(detail, dcap, "符号链接目标越出应用包或归档根目录");
				return ANN_IPA_ERR_UNSAFE_PATH;
			}
		} else {
			cur++;
		}
	}
	return ANN_IPA_OK;
}

static inline enum ann_ipa_status
ann_ipa_scan_zip(int fd, uint64_t file_size, struct ann_ipa_scan *out,
    uint8_t **plist_buf_out, size_t *plist_len_out)
{
	if (out == NULL || fd < 0) {
		return ANN_IPA_ERR_IO;
	}
	memset(out, 0, sizeof(*out));
	if (plist_buf_out) *plist_buf_out = NULL;
	if (plist_len_out) *plist_len_out = 0;

	if (!ann_ipa_find_eocd(fd, file_size, &out->cd_entries, &out->cd_size, &out->cd_offset,
	        out->detail, sizeof(out->detail))) {
		out->status = ANN_IPA_ERR_ZIP;
		return out->status;
	}

	uint8_t *cd = (uint8_t *)malloc((size_t)out->cd_size);
	if (cd == NULL) {
		snprintf(out->detail, sizeof(out->detail), "内存不足");
		out->status = ANN_IPA_ERR_IO;
		return out->status;
	}
	if (!ann_ipa_pread_all(fd, out->cd_offset, cd, (size_t)out->cd_size)) {
		free(cd);
		snprintf(out->detail, sizeof(out->detail), "读取 ZIP 中央目录失败");
		out->status = ANN_IPA_ERR_IO;
		return out->status;
	}

	uint64_t plist_data_offset = 0;
	bool full_lfh_audit = (out->cd_entries <= ANN_IPA_MAX_LFH_FULL_AUDIT);
	size_t pos = 0;
	uint32_t seen = 0;
	char norm[1024];

	while (pos < (size_t)out->cd_size) {
		if ((size_t)out->cd_size - pos < 46u || ann_ipa_rd_le32(cd + pos) != ANN_ZIP_SIG_CDH) {
			free(cd);
			snprintf(out->detail, sizeof(out->detail), "ZIP 中央目录记录损坏");
			out->status = ANN_IPA_ERR_ZIP;
			return out->status;
		}
		uint16_t method = ann_ipa_rd_le16(cd + pos + 10);
		uint64_t comp_sz = ann_ipa_rd_le32(cd + pos + 20);
		uint64_t uncomp_sz = ann_ipa_rd_le32(cd + pos + 24);
		uint16_t fn_len = ann_ipa_rd_le16(cd + pos + 28);
		uint16_t ex_len = ann_ipa_rd_le16(cd + pos + 30);
		uint16_t cm_len = ann_ipa_rd_le16(cd + pos + 32);
		uint32_t ext_attr = ann_ipa_rd_le32(cd + pos + 38);
		uint64_t lfh_off = ann_ipa_rd_le32(cd + pos + 42);
		size_t rec_len = 46u + (size_t)fn_len + (size_t)ex_len + (size_t)cm_len;
		if (rec_len > (size_t)out->cd_size - pos) {
			free(cd);
			snprintf(out->detail, sizeof(out->detail), "ZIP 中央目录条目截断");
			out->status = ANN_IPA_ERR_ZIP;
			return out->status;
		}

		const uint8_t *fn_raw = cd + pos + 46u;
		const uint8_t *ex_raw = fn_raw + fn_len;
		const uint8_t *z64 = NULL;
		size_t z64_len = 0;
		enum ann_ipa_status st = ann_ipa_audit_extra(ex_raw, ex_len, &z64, &z64_len,
		    out->detail, sizeof(out->detail));
		if (st != ANN_IPA_OK) {
			free(cd);
			out->status = st;
			return st;
		}

		size_t zpos = 0;
		if (uncomp_sz == 0xffffffffu) {
			if (z64 == NULL || z64_len - zpos < 8u) {
				free(cd);
				snprintf(out->detail, sizeof(out->detail), "ZIP64 未压缩大小缺失");
				out->status = ANN_IPA_ERR_ZIP;
				return out->status;
			}
			uncomp_sz = ann_ipa_rd_le64(z64 + zpos);
			zpos += 8u;
		}
		if (comp_sz == 0xffffffffu) {
			if (z64 == NULL || z64_len - zpos < 8u) {
				free(cd);
				snprintf(out->detail, sizeof(out->detail), "ZIP64 压缩大小缺失");
				out->status = ANN_IPA_ERR_ZIP;
				return out->status;
			}
			comp_sz = ann_ipa_rd_le64(z64 + zpos);
			zpos += 8u;
		}
		if (lfh_off == 0xffffffffu) {
			if (z64 == NULL || z64_len - zpos < 8u) {
				free(cd);
				snprintf(out->detail, sizeof(out->detail), "ZIP64 本地头偏移缺失");
				out->status = ANN_IPA_ERR_ZIP;
				return out->status;
			}
			lfh_off = ann_ipa_rd_le64(z64 + zpos);
		}

		bool trailing_slash = false;
		st = ann_ipa_validate_path(fn_raw, fn_len, norm, sizeof(norm), &trailing_slash,
		    out->detail, sizeof(out->detail));
		if (st != ANN_IPA_OK) {
			free(cd);
			out->status = st;
			return st;
		}

		uint16_t mode = (uint16_t)((ext_attr >> 16) & 0xffffu);
		uint16_t ftype = mode & S_IFMT;
		if (ftype == S_IFIFO || ftype == S_IFCHR || ftype == S_IFBLK || ftype == S_IFSOCK) {
			free(cd);
			snprintf(out->detail, sizeof(out->detail), "归档包含非法设备或管道节点");
			out->status = ANN_IPA_ERR_UNSAFE_PATH;
			return out->status;
		}

		bool is_symlink = (ftype == S_IFLNK);
		bool is_app_plist = false;

		if (strncmp(norm, "Payload/", 8) == 0) {
			const char *after_payload = norm + 8;
			const char *slash = strchr(after_payload, '/');
			size_t app_name_len = slash ? (size_t)(slash - after_payload) : strlen(after_payload);
			if (app_name_len > 4u && memcmp(after_payload + app_name_len - 4u, ".app", 4) == 0) {
				char candidate_dir[256];
				if (8u + app_name_len < sizeof(candidate_dir)) {
					memcpy(candidate_dir, norm, 8u + app_name_len);
					candidate_dir[8u + app_name_len] = '\0';
					if (out->app_dir[0] == '\0') {
						memcpy(out->app_dir, candidate_dir, 8u + app_name_len + 1u);
					}
					if (slash != NULL && strcmp(slash + 1, "Info.plist") == 0 &&
					    strcmp(out->app_dir, candidate_dir) == 0 &&
					    !is_symlink && !trailing_slash && ftype != S_IFDIR) {
						is_app_plist = true;
					}
				}
			}
		}

		uint64_t data_off = 0;
		if (full_lfh_audit || is_symlink || is_app_plist) {
			st = ann_ipa_audit_lfh(fd, file_size, lfh_off, fn_raw, fn_len, &data_off,
			    out->detail, sizeof(out->detail));
			if (st != ANN_IPA_OK) {
				free(cd);
				out->status = st;
				return st;
			}
		}

		if (is_symlink) {
			if (trailing_slash) {
				free(cd);
				snprintf(out->detail, sizeof(out->detail), "符号链接路径不能以斜杠结尾");
				out->status = ANN_IPA_ERR_UNSAFE_PATH;
				return out->status;
			}
			if (uncomp_sz == 0 || uncomp_sz > ANN_IPA_MAX_SYMLINK_BYTES) {
				free(cd);
				snprintf(out->detail, sizeof(out->detail), "符号链接目标长度异常");
				out->status = ANN_IPA_ERR_UNSAFE_PATH;
				return out->status;
			}
			struct ann_ipa_zip_entry se = { lfh_off, comp_sz, uncomp_sz, method, mode, true };
			uint8_t *tbuf = (uint8_t *)malloc((size_t)uncomp_sz);
			if (tbuf == NULL) {
				free(cd);
				snprintf(out->detail, sizeof(out->detail), "内存不足");
				out->status = ANN_IPA_ERR_IO;
				return out->status;
			}
			st = ann_ipa_read_entry_range(fd, file_size, &se, data_off, 0, tbuf,
			    (size_t)uncomp_sz, out->detail, sizeof(out->detail));
			if (st == ANN_IPA_OK) {
				st = ann_ipa_validate_symlink_target(norm, tbuf, (size_t)uncomp_sz,
				    out->detail, sizeof(out->detail));
			}
			free(tbuf);
			if (st != ANN_IPA_OK) {
				free(cd);
				out->status = st;
				return st;
			}
			out->symlink_count++;
		}

		if (is_app_plist && !out->plist_entry.found) {
			out->plist_entry.lfh_offset = lfh_off;
			out->plist_entry.comp_size = comp_sz;
			out->plist_entry.uncomp_size = uncomp_sz;
			out->plist_entry.method = method;
			out->plist_entry.mode = mode;
			out->plist_entry.found = true;
			plist_data_offset = data_off;
		}

		if (UINT64_MAX - out->total_uncompressed < uncomp_sz) {
			out->total_uncompressed = UINT64_MAX;
		} else {
			out->total_uncompressed += uncomp_sz;
		}
		seen++;
		pos += rec_len;
	}
	free(cd);

	if (seen != out->cd_entries) {
		snprintf(out->detail, sizeof(out->detail), "ZIP 条目计数不一致");
		out->status = ANN_IPA_ERR_ZIP;
		return out->status;
	}
	out->entry_count = seen;

	if (out->app_dir[0] == '\0' || !out->plist_entry.found) {
		snprintf(out->detail, sizeof(out->detail), "未找到 Payload/*.app/Info.plist");
		out->status = ANN_IPA_ERR_NO_APP;
		return out->status;
	}
	if (out->plist_entry.uncomp_size == 0 || out->plist_entry.uncomp_size > ANN_IPA_MAX_PLIST_BYTES) {
		snprintf(out->detail, sizeof(out->detail), "Info.plist 大小异常");
		out->status = ANN_IPA_ERR_NO_APP;
		return out->status;
	}

	if (plist_buf_out != NULL) {
		uint8_t *pbuf = (uint8_t *)malloc((size_t)out->plist_entry.uncomp_size);
		if (pbuf == NULL) {
			snprintf(out->detail, sizeof(out->detail), "内存不足");
			out->status = ANN_IPA_ERR_IO;
			return out->status;
		}
		enum ann_ipa_status pst = ann_ipa_read_entry_range(fd, file_size, &out->plist_entry,
		    plist_data_offset, 0, pbuf, (size_t)out->plist_entry.uncomp_size,
		    out->detail, sizeof(out->detail));
		if (pst != ANN_IPA_OK) {
			free(pbuf);
			out->status = pst;
			return pst;
		}
		*plist_buf_out = pbuf;
		if (plist_len_out) *plist_len_out = (size_t)out->plist_entry.uncomp_size;
	}

	out->status = ANN_IPA_OK;
	return ANN_IPA_OK;
}

static inline void
ann_ipa_append_arch(char *buf, size_t cap, uint32_t cputype, uint32_t cpusubtype)
{
	const char *label = "other";
	if (cputype == ANN_CPU_TYPE_ARM64) {
		label = ((cpusubtype & ANN_CPU_SUBTYPE_MASK) == ANN_CPU_SUBTYPE_ARM64E) ? "arm64e" : "arm64";
	} else if (cputype == ANN_CPU_TYPE_X86_64) {
		label = "x86_64";
	} else if (cputype == ANN_CPU_TYPE_ARM) {
		label = "armv7";
	}
	size_t cur = strlen(buf);
	if (cur > 0 && cur + 2u < cap) {
		buf[cur++] = ',';
		buf[cur++] = ' ';
		buf[cur] = '\0';
	}
	if (cur < cap) {
		snprintf(buf + cur, cap - cur, "%s", label);
	}
}

static inline enum ann_ipa_status
ann_ipa_inspect_thin_slice(int fd, uint64_t file_size, const struct ann_ipa_zip_entry *e,
    uint64_t data_offset, uint64_t slice_off, uint64_t slice_sz, struct ann_ipa_macho_report *rep)
{
	if (slice_sz < 28u) {
		snprintf(rep->detail, sizeof(rep->detail), "Mach-O 切片过短");
		return ANN_IPA_ERR_BAD_MACHO;
	}
	uint8_t hdr[32];
	size_t hdr_len = (slice_sz < 32u) ? 28u : 32u;
	enum ann_ipa_status st = ann_ipa_read_entry_range(fd, file_size, e, data_offset,
	    slice_off, hdr, hdr_len, rep->detail, sizeof(rep->detail));
	if (st != ANN_IPA_OK) {
		return st;
	}

	uint32_t magic = ann_ipa_rd_le32(hdr);
	if (magic == ANN_MH_MAGIC_32 || magic == ANN_MH_CIGAM_32) {
		bool be = (magic == ANN_MH_CIGAM_32);
		uint32_t cputype = be ? ann_ipa_rd_be32(hdr + 4) : ann_ipa_rd_le32(hdr + 4);
		uint32_t subtype = be ? ann_ipa_rd_be32(hdr + 8) : ann_ipa_rd_le32(hdr + 8);
		rep->slice_count++;
		ann_ipa_append_arch(rep->archs, sizeof(rep->archs), cputype, subtype);
		return ANN_IPA_OK;
	}
	if (magic != ANN_MH_MAGIC_64 || hdr_len < 32u) {
		snprintf(rep->detail, sizeof(rep->detail), "主程序不是有效的 64 位 Mach-O 可执行文件");
		return ANN_IPA_ERR_BAD_MACHO;
	}

	uint32_t cputype = ann_ipa_rd_le32(hdr + 4);
	uint32_t subtype = ann_ipa_rd_le32(hdr + 8);
	uint32_t filetype = ann_ipa_rd_le32(hdr + 12);
	uint32_t ncmds = ann_ipa_rd_le32(hdr + 16);
	uint32_t sizeofcmds = ann_ipa_rd_le32(hdr + 20);
	rep->slice_count++;
	ann_ipa_append_arch(rep->archs, sizeof(rep->archs), cputype, subtype);

	if (cputype != ANN_CPU_TYPE_ARM64 || filetype != ANN_MH_EXECUTE) {
		return ANN_IPA_OK;
	}
	rep->has_arm64 = true;
	if ((subtype & ANN_CPU_SUBTYPE_MASK) == ANN_CPU_SUBTYPE_ARM64E) {
		rep->has_arm64e = true;
	}

	if (sizeofcmds > ANN_IPA_MAX_LOAD_CMDS || (uint64_t)sizeofcmds > slice_sz - 32u) {
		snprintf(rep->detail, sizeof(rep->detail), "Mach-O 加载命令表越界或过大");
		return ANN_IPA_ERR_BAD_MACHO;
	}
	if (sizeofcmds == 0) {
		return ANN_IPA_OK;
	}

	uint8_t *cmds = (uint8_t *)malloc(sizeofcmds);
	if (cmds == NULL) {
		snprintf(rep->detail, sizeof(rep->detail), "内存不足");
		return ANN_IPA_ERR_IO;
	}
	st = ann_ipa_read_entry_range(fd, file_size, e, data_offset,
	    slice_off + 32u, cmds, sizeofcmds, rep->detail, sizeof(rep->detail));
	if (st != ANN_IPA_OK) {
		free(cmds);
		return st;
	}

	uint32_t pos = 0;
	for (uint32_t i = 0; i < ncmds; i++) {
		if (sizeofcmds - pos < 8u) {
			free(cmds);
			snprintf(rep->detail, sizeof(rep->detail), "Mach-O 加载命令截断");
			return ANN_IPA_ERR_BAD_MACHO;
		}
		uint32_t cmd = ann_ipa_rd_le32(cmds + pos);
		uint32_t cmdsize = ann_ipa_rd_le32(cmds + pos + 4);
		if (cmdsize < 8u || cmdsize > sizeofcmds - pos) {
			free(cmds);
			snprintf(rep->detail, sizeof(rep->detail), "Mach-O 加载命令长度无效");
			return ANN_IPA_ERR_BAD_MACHO;
		}
		if ((cmd == ANN_LC_ENCRYPTION_INFO && cmdsize >= 20u) ||
		    (cmd == ANN_LC_ENCRYPTION_INFO_64 && cmdsize >= 24u)) {
			uint32_t cid = ann_ipa_rd_le32(cmds + pos + 16);
			if (cid != 0u) {
				rep->encrypted = true;
				rep->cryptid = cid;
			}
		}
		pos += cmdsize;
	}
	free(cmds);
	return ANN_IPA_OK;
}

static inline enum ann_ipa_status
ann_ipa_inspect_executable(int fd, uint64_t file_size, const struct ann_ipa_scan *scan,
    const char *exec_name, struct ann_ipa_macho_report *rep)
{
	if (rep == NULL || scan == NULL || exec_name == NULL || exec_name[0] == '\0') {
		return ANN_IPA_ERR_MISSING_EXEC;
	}
	memset(rep, 0, sizeof(*rep));
	if (strchr(exec_name, '/') != NULL || strchr(exec_name, '\\') != NULL ||
	    strcmp(exec_name, ".") == 0 || strcmp(exec_name, "..") == 0) {
		snprintf(rep->detail, sizeof(rep->detail), "Info.plist 中的 CFBundleExecutable 名称无效");
		rep->status = ANN_IPA_ERR_UNSAFE_PATH;
		return rep->status;
	}

	char target_path[512];
	int tlen = snprintf(target_path, sizeof(target_path), "%s/%s", scan->app_dir, exec_name);
	if (tlen <= 0 || (size_t)tlen >= sizeof(target_path)) {
		snprintf(rep->detail, sizeof(rep->detail), "主程序路径过长");
		rep->status = ANN_IPA_ERR_MISSING_EXEC;
		return rep->status;
	}

	if (scan->cd_size == 0 || scan->cd_size > ANN_IPA_MAX_CD_BYTES) {
		snprintf(rep->detail, sizeof(rep->detail), "ZIP 中央目录大小无效");
		rep->status = ANN_IPA_ERR_ZIP;
		return rep->status;
	}
	uint8_t *cd = (uint8_t *)malloc((size_t)scan->cd_size);
	if (cd == NULL) {
		snprintf(rep->detail, sizeof(rep->detail), "内存不足");
		rep->status = ANN_IPA_ERR_IO;
		return rep->status;
	}
	if (!ann_ipa_pread_all(fd, scan->cd_offset, cd, (size_t)scan->cd_size)) {
		free(cd);
		snprintf(rep->detail, sizeof(rep->detail), "读取 ZIP 中央目录失败");
		rep->status = ANN_IPA_ERR_IO;
		return rep->status;
	}

	struct ann_ipa_zip_entry exec_entry;
	memset(&exec_entry, 0, sizeof(exec_entry));
	uint64_t exec_data_off = 0;
	size_t pos = 0;
	char norm[1024];

	while (pos < (size_t)scan->cd_size) {
		if ((size_t)scan->cd_size - pos < 46u || ann_ipa_rd_le32(cd + pos) != ANN_ZIP_SIG_CDH) {
			break;
		}
		uint16_t method = ann_ipa_rd_le16(cd + pos + 10);
		uint64_t comp_sz = ann_ipa_rd_le32(cd + pos + 20);
		uint64_t uncomp_sz = ann_ipa_rd_le32(cd + pos + 24);
		uint16_t fn_len = ann_ipa_rd_le16(cd + pos + 28);
		uint16_t ex_len = ann_ipa_rd_le16(cd + pos + 30);
		uint16_t cm_len = ann_ipa_rd_le16(cd + pos + 32);
		uint32_t ext_attr = ann_ipa_rd_le32(cd + pos + 38);
		uint64_t lfh_off = ann_ipa_rd_le32(cd + pos + 42);
		size_t rec_len = 46u + (size_t)fn_len + (size_t)ex_len + (size_t)cm_len;
		if (rec_len > (size_t)scan->cd_size - pos) {
			break;
		}
		const uint8_t *fn_raw = cd + pos + 46u;
		const uint8_t *ex_raw = fn_raw + fn_len;

		const uint8_t *z64 = NULL;
		size_t z64_len = 0;
		(void)ann_ipa_audit_extra(ex_raw, ex_len, &z64, &z64_len, rep->detail, sizeof(rep->detail));
		size_t zpos = 0;
		if (uncomp_sz == 0xffffffffu && z64 && z64_len - zpos >= 8u) {
			uncomp_sz = ann_ipa_rd_le64(z64 + zpos);
			zpos += 8u;
		}
		if (comp_sz == 0xffffffffu && z64 && z64_len - zpos >= 8u) {
			comp_sz = ann_ipa_rd_le64(z64 + zpos);
			zpos += 8u;
		}
		if (lfh_off == 0xffffffffu && z64 && z64_len - zpos >= 8u) {
			lfh_off = ann_ipa_rd_le64(z64 + zpos);
		}

		bool trailing_slash = false;
		if (ann_ipa_validate_path(fn_raw, fn_len, norm, sizeof(norm), &trailing_slash,
		        rep->detail, sizeof(rep->detail)) == ANN_IPA_OK &&
		    strcmp(norm, target_path) == 0) {
			uint16_t mode = (uint16_t)((ext_attr >> 16) & 0xffffu);
			uint16_t ftype = mode & S_IFMT;
			if (trailing_slash || ftype == S_IFDIR || ftype == S_IFLNK) {
				free(cd);
				snprintf(rep->detail, sizeof(rep->detail), "CFBundleExecutable 不是普通文件");
				rep->status = ANN_IPA_ERR_MISSING_EXEC;
				return rep->status;
			}
			enum ann_ipa_status lst = ann_ipa_audit_lfh(fd, file_size, lfh_off, fn_raw, fn_len,
			    &exec_data_off, rep->detail, sizeof(rep->detail));
			if (lst != ANN_IPA_OK) {
				free(cd);
				rep->status = lst;
				return lst;
			}
			exec_entry.lfh_offset = lfh_off;
			exec_entry.comp_size = comp_sz;
			exec_entry.uncomp_size = uncomp_sz;
			exec_entry.method = method;
			exec_entry.mode = mode;
			exec_entry.found = true;
			break;
		}
		pos += rec_len;
	}
	free(cd);

	if (!exec_entry.found) {
		snprintf(rep->detail, sizeof(rep->detail), "归档中缺少主程序文件：%s", exec_name);
		rep->status = ANN_IPA_ERR_MISSING_EXEC;
		return rep->status;
	}
	if (exec_entry.uncomp_size < 28u) {
		snprintf(rep->detail, sizeof(rep->detail), "主程序文件过小");
		rep->status = ANN_IPA_ERR_BAD_MACHO;
		return rep->status;
	}

	uint8_t top[8];
	enum ann_ipa_status st = ann_ipa_read_entry_range(fd, file_size, &exec_entry, exec_data_off,
	    0, top, sizeof(top), rep->detail, sizeof(rep->detail));
	if (st != ANN_IPA_OK) {
		rep->status = st;
		return st;
	}

	uint32_t magic_be = ann_ipa_rd_be32(top);
	if (magic_be == ANN_FAT_MAGIC || magic_be == ANN_FAT_MAGIC_64) {
		bool is64 = (magic_be == ANN_FAT_MAGIC_64);
		uint32_t nfat = ann_ipa_rd_be32(top + 4);
		if (nfat == 0 || nfat > ANN_IPA_MAX_FAT_ARCHES) {
			snprintf(rep->detail, sizeof(rep->detail), "Universal Mach-O 切片数异常（%u）", nfat);
			rep->status = ANN_IPA_ERR_BAD_MACHO;
			return rep->status;
		}
		size_t stride = is64 ? 32u : 20u;
		size_t table_sz = (size_t)nfat * stride;
		uint8_t *table = (uint8_t *)malloc(table_sz);
		if (table == NULL) {
			snprintf(rep->detail, sizeof(rep->detail), "内存不足");
			rep->status = ANN_IPA_ERR_IO;
			return rep->status;
		}
		st = ann_ipa_read_entry_range(fd, file_size, &exec_entry, exec_data_off,
		    8u, table, table_sz, rep->detail, sizeof(rep->detail));
		if (st != ANN_IPA_OK) {
			free(table);
			rep->status = st;
			return st;
		}
		for (uint32_t i = 0; i < nfat; i++) {
			const uint8_t *ent = table + (size_t)i * stride;
			uint64_t soff = is64 ? ann_ipa_rd_be64(ent + 8) : ann_ipa_rd_be32(ent + 8);
			uint64_t ssz = is64 ? ann_ipa_rd_be64(ent + 16) : ann_ipa_rd_be32(ent + 12);
			if (soff > exec_entry.uncomp_size || ssz > exec_entry.uncomp_size - soff) {
				free(table);
				snprintf(rep->detail, sizeof(rep->detail), "Universal Mach-O 切片偏移越界");
				rep->status = ANN_IPA_ERR_BAD_MACHO;
				return rep->status;
			}
			st = ann_ipa_inspect_thin_slice(fd, file_size, &exec_entry, exec_data_off,
			    soff, ssz, rep);
			if (st != ANN_IPA_OK) {
				free(table);
				rep->status = st;
				return st;
			}
		}
		free(table);
	} else {
		st = ann_ipa_inspect_thin_slice(fd, file_size, &exec_entry, exec_data_off,
		    0, exec_entry.uncomp_size, rep);
		if (st != ANN_IPA_OK) {
			rep->status = st;
			return st;
		}
	}

	if (!rep->has_arm64) {
		snprintf(rep->detail, sizeof(rep->detail), "未包含 ARM64 可执行架构切片（当前：%s）",
		    rep->archs[0] ? rep->archs : "未知");
		rep->status = ANN_IPA_ERR_NO_ARM64;
		return rep->status;
	}
	if (rep->encrypted) {
		snprintf(rep->detail, sizeof(rep->detail),
		    "检测到 FairPlay 加密（cryptid=%u），本机缺少 FairPlay 硬件解密，请改用已砸壳安装包",
		    rep->cryptid);
		rep->status = ANN_IPA_ERR_ENCRYPTED;
		return rep->status;
	}

	snprintf(rep->detail, sizeof(rep->detail), "未加密的 ARM64 安装包，结构与路径校验通过");
	rep->status = ANN_IPA_OK;
	return ANN_IPA_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_IPA_PREFLIGHT_H */
