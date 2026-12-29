// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_fpdec.c -- Redmi K90 (annibale) on-device pure-C FairPlay cryptid=1
 * decryptor & /dev/hakios_fp kernel registrar CLI.
 *
 * Implements FairPlay offline decryption & kernel pager registration algorithms
 * verified against EthanArbuckle/fairplay-decrypt and DrWhax/unfairplay.
 */
#if !defined(__APPLE__)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include "annibale_fpdec.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Shared /dev/hakios_fp UAPI ABI (binary-identical to annibale_fairplay_abi.h) */
#define HAKIOS_FP_ABI_MAGIC       0x484B4650u /* "HKFP" */
#define HAKIOS_FP_ABI_VERSION     1u
#define HAKIOS_FP_FLAG_NONE       0u
#define HAKIOS_FP_FLAG_REPLACE    (1u << 0)

struct hakios_fp_reg_req {
	uint32_t magic;
	uint32_t version;
	uint32_t flags;
	uint32_t dev;
	uint64_t ino;
	uint64_t file_size;
	uint64_t slice_offset;
	uint32_t cpu_type;
	uint32_t cpu_subtype;
	uint32_t cryptoff;
	uint32_t cryptsize;
	uint32_t page_count;
	uint32_t reserved0;
	uint8_t  work16[16];
	uint64_t records_user_addr;
	uint64_t records_bytes;
};

struct hakios_fp_unreg_req {
	uint32_t magic;
	uint32_t version;
	uint32_t dev;
	uint32_t cpu_type;
	uint64_t ino;
	uint32_t cpu_subtype;
	uint32_t reserved0;
};

struct hakios_fp_stats {
	uint32_t magic;
	uint32_t version;
	uint32_t reg_count;
	uint32_t max_entries;
	uint64_t total_pages;
	uint64_t total_rec_bytes;
	uint64_t hit_attach;
	uint64_t miss_attach;
	uint64_t pages_decrypted;
	uint64_t decrypt_errors;
	uint64_t idempotent_hits;
	uint64_t unreg_count;
};

#define HAKIOS_FP_IOC_REGISTER   _IOW('F', 1, struct hakios_fp_reg_req)
#define HAKIOS_FP_IOC_UNREGISTER _IOW('F', 2, struct hakios_fp_unreg_req)
#define HAKIOS_FP_IOC_FLUSH_ALL  _IO('F', 3)
#define HAKIOS_FP_IOC_GET_STATS  _IOR('F', 4, struct hakios_fp_stats)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct hakios_fp_reg_req) == 96u, "hakios_fp_reg_req ABI size mismatch");
_Static_assert(sizeof(struct hakios_fp_unreg_req) == 32u, "hakios_fp_unreg_req ABI size mismatch");
_Static_assert(sizeof(struct hakios_fp_stats) == 80u, "hakios_fp_stats ABI size mismatch");
#endif

#if defined(__APPLE__) && !defined(ANNIBALE_FPDEC_FORCE_PORTABLE_CRYPTO)
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#define ANNIBALE_FPDEC_USE_COMMONCRYPTO 1
#else
#define ANNIBALE_FPDEC_USE_COMMONCRYPTO 0
#endif

extern char **environ;

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef ANNIBALE_FPDEC_SPAWN_TIMEOUT_MS
#define ANNIBALE_FPDEC_SPAWN_TIMEOUT_MS 30000LL
#endif

/* ============================================================================
 * Utilities & Safe Endianness Readers/Writers
 * ============================================================================ */

void
annibale_fpdec_secure_zero(void *ptr, size_t len)
{
	if (ptr == NULL || len == 0u) {
		return;
	}
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	for (size_t i = 0u; i < len; i++) {
		p[i] = 0u;
	}
}

const char *
annibale_fpdec_err_str(annibale_fpdec_err_t err)
{
	switch (err) {
	case ANNIBALE_FPDEC_OK: return "ok";
	case ANNIBALE_FPDEC_ERR_INVALID_ARG: return "invalid_arg";
	case ANNIBALE_FPDEC_ERR_IO: return "io_error";
	case ANNIBALE_FPDEC_ERR_FORMAT: return "invalid_format";
	case ANNIBALE_FPDEC_ERR_BOUNDS: return "bounds_error";
	case ANNIBALE_FPDEC_ERR_CRYPTO: return "crypto_error";
	case ANNIBALE_FPDEC_ERR_KEY_MISMATCH: return "key_mismatch";
	case ANNIBALE_FPDEC_ERR_NOT_ARM64: return "not_arm64_macho";
	case ANNIBALE_FPDEC_ERR_NO_ENCRYPTED: return "no_encrypted_slices";
	case ANNIBALE_FPDEC_ERR_SUPF_MISMATCH: return "supf_mismatch";
	case ANNIBALE_FPDEC_ERR_SIG_BINDING: return "sig_binding_mismatch";
	case ANNIBALE_FPDEC_ERR_UNSAFE_PATH: return "unsafe_path";
	case ANNIBALE_FPDEC_ERR_RESIGN: return "resign_failed";
	case ANNIBALE_FPDEC_ERR_OOM: return "out_of_memory";
	default: return "unknown_error";
	}
}

const char *
annibale_fpdec_cred_kind_str(annibale_fpdec_cred_kind_t kind)
{
	switch (kind) {
	case ANNIBALE_FPDEC_CRED_RAW16: return "raw16";
	case ANNIBALE_FPDEC_CRED_HEX32: return "hex32";
	case ANNIBALE_FPDEC_CRED_FPSENR1: return "fpsenr1";
	case ANNIBALE_FPDEC_CRED_FPSENR2: return "fpsenr2";
	default: return "none";
	}
}

static inline uint16_t
rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t
rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t
rd_be64(const uint8_t *p)
{
	return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static inline uint32_t
rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
rd_le64(const uint8_t *p)
{
	return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void
wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffu);
}

static inline void
wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

static inline void
wr_be64(uint8_t *p, uint64_t v)
{
	p[0] = (uint8_t)(v >> 56);
	p[1] = (uint8_t)(v >> 48);
	p[2] = (uint8_t)(v >> 40);
	p[3] = (uint8_t)(v >> 32);
	p[4] = (uint8_t)(v >> 24);
	p[5] = (uint8_t)(v >> 16);
	p[6] = (uint8_t)(v >> 8);
	p[7] = (uint8_t)(v & 0xffu);
}

static inline void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void
wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xffffffffu));
	wr_le32(p + 4, (uint32_t)(v >> 32));
}

static int
hex_nibble(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

bool
annibale_fpdec_parse_selector_str(const char *s, uint32_t *user_out, uint32_t *key_out)
{
	if (s == NULL || user_out == NULL || key_out == NULL) return false;
	if (strlen(s) != 17u || (s[8] != ':' && s[8] != '_')) return false;
	uint32_t u = 0u, k = 0u;
	for (size_t i = 0u; i < 8u; i++) {
		int nu = hex_nibble((unsigned char)s[i]);
		int nk = hex_nibble((unsigned char)s[i + 9u]);
		if (nu < 0 || nk < 0) return false;
		u = (u << 4) | (uint32_t)nu;
		k = (k << 4) | (uint32_t)nk;
	}
	*user_out = u;
	*key_out = k;
	return true;
}

bool
annibale_fpdec_relpath_safe(const char *rel)
{
	if (rel == NULL || rel[0] == '\0' || rel[0] == '/') return false;
	size_t i = 0u;
	size_t seg_start = 0u;
	for (;; i++) {
		unsigned char c = (unsigned char)rel[i];
		if (c == '\\') return false;
		if (c != '\0' && (c < 0x20u || c == 0x7fu)) return false;
		if (c == '/' || c == '\0') {
			size_t seg_len = i - seg_start;
			if (seg_len == 0u) return false;
			if (seg_len == 1u && rel[seg_start] == '.') return false;
			if (seg_len == 2u && rel[seg_start] == '.' && rel[seg_start + 1u] == '.') return false;
			if (c == '\0') break;
			seg_start = i + 1u;
		}
	}
	return i < PATH_MAX;
}

static volatile uint64_t g_fpdec_tmp_seq = 0ULL;

static int
open_retry(const char *path, int flags, mode_t mode)
{
	int fd;
	do {
		fd = open(path, flags, mode);
	} while (fd < 0 && errno == EINTR);
	return fd;
}

static int
fsync_retry(int fd)
{
	int rc;
	do {
		rc = fsync(fd);
	} while (rc != 0 && errno == EINTR);
	return rc;
}

static int
open_unique_temp_file(const char *prefix_path, const char *tag, char out_path[PATH_MAX], mode_t mode)
{
	if (prefix_path == NULL || tag == NULL || out_path == NULL) return -1;
	long pid = (long)getpid();
	for (unsigned attempt = 0u; attempt < 8u; attempt++) {
		uint64_t seq = __atomic_fetch_add(&g_fpdec_tmp_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
		int tn = snprintf(out_path, PATH_MAX, "%s.%s.%ld.%llu.tmp",
		    prefix_path, tag, pid, (unsigned long long)seq);
		if (tn <= 0 || (size_t)tn >= PATH_MAX) {
			errno = ENAMETOOLONG;
			return -1;
		}
		int fd = open_retry(out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
		if (fd >= 0) {
			return fd;
		}
		if (errno != EEXIST) {
			return -1;
		}
	}
	return -1;
}

static int64_t
annibale_fpdec_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	return 0LL;
}

int64_t
annibale_fpdec_spawn_deadline_ms(int64_t now_ms, int64_t timeout_ms)
{
	if (timeout_ms <= 0LL) {
		return now_ms;
	}
	if (now_ms > INT64_MAX - timeout_ms) {
		return INT64_MAX;
	}
	return now_ms + timeout_ms;
}

long
annibale_fpdec_spawn_next_nap_ms(long cur_ms)
{
	if (cur_ms < 1L) return 1L;
	if (cur_ms < 5L) return 5L;
	return 20L;
}

bool
annibale_fpdec_resign_should_abort_on_extract(int extract_rc)
{
	return extract_rc < 0;
}

#include "annibale_fpdec_crypto.inc"
#include "annibale_fpdec_macho.inc"

static annibale_fpdec_err_t
read_file_strict(const char *path, size_t max_bytes, uint8_t **out_buf, size_t *out_len)
{
	if (out_buf == NULL || out_len == NULL || path == NULL || path[0] == '\0') {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	*out_buf = NULL;
	*out_len = 0u;
	int fd = open_retry(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
	if (fd < 0) return ANNIBALE_FPDEC_ERR_IO;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
	    (uint64_t)st.st_size > (uint64_t)max_bytes) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	size_t sz = (size_t)st.st_size;
	if (sz == 0u) {
		close(fd);
		return ANNIBALE_FPDEC_OK;
	}
	uint8_t *buf = (uint8_t *)malloc(sz);
	if (buf == NULL) {
		close(fd);
		return ANNIBALE_FPDEC_ERR_OOM;
	}
	if (pread_exact(fd, buf, sz, 0ULL) != 0) {
		free(buf);
		close(fd);
		return ANNIBALE_FPDEC_ERR_IO;
	}
	uint8_t extra = 0u;
	ssize_t tr;
	do {
		tr = pread(fd, &extra, 1u, (off_t)sz);
	} while (tr < 0 && errno == EINTR);
	if (tr > 0 && sz >= max_bytes) {
		free(buf);
		close(fd);
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	close(fd);
	*out_buf = buf;
	*out_len = sz;
	return ANNIBALE_FPDEC_OK;
}

static annibale_fpdec_err_t
select_cred_for_sinf(const annibale_fpdec_cred_t *creds, size_t cred_count,
    const annibale_fpdec_sinf_t *sinf, uint8_t work16_out[16])
{
	for (size_t i = 0u; i < cred_count; i++) {
		if (creds[i].has_selector &&
		    creds[i].user_id == sinf->user_id && creds[i].key_id == sinf->key_id) {
			if (annibale_fpdec_derive_work16(&creds[i], sinf, work16_out) == ANNIBALE_FPDEC_OK) {
				return ANNIBALE_FPDEC_OK;
			}
		}
	}
	for (size_t i = 0u; i < cred_count; i++) {
		if (!creds[i].has_selector) {
			if (annibale_fpdec_derive_work16(&creds[i], sinf, work16_out) == ANNIBALE_FPDEC_OK) {
				return ANNIBALE_FPDEC_OK;
			}
		}
	}
	return ANNIBALE_FPDEC_ERR_KEY_MISMATCH;
}

#include "annibale_fpdec_kernel.inc"
#include "annibale_fpdec_cli.inc"

#ifndef ANNIBALE_FPDEC_LIBRARY_ONLY

static bool
fpdec_jbroot_name_valid(const char *name)
{
	if (name == NULL || strncmp(name, ".jbroot-", 8) != 0) return false;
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
	if (name[24] != '\0' || val == 0) return false;
	uint8_t check = 0;
	for (int shift = 8; shift < 64; shift += 8) check ^= (uint8_t)(val >> shift);
	return check == (uint8_t)val;
}

static const char *
fpdec_resolve_default_ldid(const char *apps_root, const char *requested, char buf[PATH_MAX])
{
	if (requested == NULL || requested[0] == '\0') return requested;
	if (access(requested, X_OK) == 0) return requested;
	if (strcmp(requested, ANNIBALE_FPDEC_DEFAULT_LDID_PATH) != 0) return requested;
	if (access("/annibale/bin/ldid", X_OK) == 0) return "/annibale/bin/ldid";
	if (apps_root != NULL && apps_root[0] != '\0') {
		DIR *d = opendir_nofollow_cloexec(apps_root);
		if (d != NULL) {
			struct dirent *de;
			while ((de = readdir(d)) != NULL) {
				if (!fpdec_jbroot_name_valid(de->d_name)) continue;
				int n = snprintf(buf, PATH_MAX, "%s/%s/usr/bin/ldid", apps_root, de->d_name);
				if (n > 0 && (size_t)n < PATH_MAX && access(buf, X_OK) == 0) {
					closedir(d);
					return buf;
				}
			}
			closedir(d);
		}
	}
	return requested;
}

static void
usage(void)
{
	fprintf(stderr,
	    "Usage:\n"
	    "  annibale_fpdec --inspect <bundle_or_macho> [--cred <file> | --cred-dir <dir>] [--json]\n"
	    "  annibale_fpdec --import <cred_or_fpsenr2> [--dir <dir>] [--selector <user:key>] [--json]\n"
	    "  annibale_fpdec --bundle <App.app> [--cred <file> | --cred-dir <dir>] [--kernel-register | --offline-decrypt] [--resign <ldid> | --no-resign] [--dry-run] [--json]\n"
	    "  annibale_fpdec --scan-installed [--apps-root <dir>] [--cred-dir <dir>] [--kernel-register | --offline-decrypt] [--resign <ldid> | --no-resign] [--dry-run] [--json]\n"
	    "  annibale_fpdec --kernel-status [--json]\n"
	    "  annibale_fpdec --kernel-flush [--json]\n"
	    "  annibale_fpdec --stamp-teamid <teamid> <macho_file>\n");
}

int
main(int argc, char **argv)
{
	const char *mode_inspect = NULL;
	const char *mode_import = NULL;
	const char *mode_bundle = NULL;
	const char *mode_stamp_teamid = NULL;
	const char *mode_stamp_file = NULL;
	bool mode_scan = false;
	bool mode_kernel_status = false;
	bool mode_kernel_flush = false;

	const char *cred_file = NULL;
	const char *cred_dir = ANNIBALE_FPDEC_DEFAULT_CRED_DIR;
	const char *apps_root = ANNIBALE_FPDEC_DEFAULT_APPS_ROOT;
	const char *ldid_path = ANNIBALE_FPDEC_DEFAULT_LDID_PATH;
	const char *selector_opt = NULL;
	annibale_fpdec_backend_t backend = ANNIBALE_FPDEC_BACKEND_AUTO;
	bool dry_run = false;
	bool as_json = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--inspect") == 0 && i + 1 < argc) mode_inspect = argv[++i];
		else if (strcmp(argv[i], "--import") == 0 && i + 1 < argc) mode_import = argv[++i];
		else if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) mode_bundle = argv[++i];
		else if (strcmp(argv[i], "--stamp-teamid") == 0 && i + 2 < argc) {
			mode_stamp_teamid = argv[++i];
			mode_stamp_file = argv[++i];
		}
		else if (strcmp(argv[i], "--scan-installed") == 0) mode_scan = true;
		else if (strcmp(argv[i], "--kernel-status") == 0) mode_kernel_status = true;
		else if (strcmp(argv[i], "--kernel-flush") == 0) mode_kernel_flush = true;
		else if (strcmp(argv[i], "--kernel-register") == 0) backend = ANNIBALE_FPDEC_BACKEND_KERNEL;
		else if (strcmp(argv[i], "--offline-decrypt") == 0) backend = ANNIBALE_FPDEC_BACKEND_OFFLINE;
		else if (strcmp(argv[i], "--cred") == 0 && i + 1 < argc) cred_file = argv[++i];
		else if ((strcmp(argv[i], "--cred-dir") == 0 || strcmp(argv[i], "--dir") == 0) && i + 1 < argc) cred_dir = argv[++i];
		else if (strcmp(argv[i], "--apps-root") == 0 && i + 1 < argc) apps_root = argv[++i];
		else if (strcmp(argv[i], "--resign") == 0 && i + 1 < argc) ldid_path = argv[++i];
		else if (strcmp(argv[i], "--no-resign") == 0) ldid_path = NULL;
		else if (strcmp(argv[i], "--selector") == 0 && i + 1 < argc) selector_opt = argv[++i];
		else if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
		else if (strcmp(argv[i], "--json") == 0) as_json = true;
		else {
			usage();
			return 2;
		}
	}

	int modes = (mode_inspect != NULL) + (mode_import != NULL) + (mode_bundle != NULL) +
	    (mode_stamp_teamid != NULL) + (mode_scan ? 1 : 0) +
	    (mode_kernel_status ? 1 : 0) + (mode_kernel_flush ? 1 : 0);
	if (modes != 1) {
		usage();
		return 2;
	}

	if (mode_kernel_status) return cmd_kernel_status(as_json);
	if (mode_kernel_flush) return cmd_kernel_flush(as_json);

	if (mode_stamp_teamid != NULL) {
		annibale_fpdec_err_t serr = annibale_fpdec_stamp_cd_teamid_file(mode_stamp_file, mode_stamp_teamid);
		if (serr != ANNIBALE_FPDEC_OK) {
			fprintf(stderr, "annibale_fpdec: --stamp-teamid failed: %s\n", annibale_fpdec_err_str(serr));
			return 1;
		}
		printf("stamped teamid=%s file=%s\n", mode_stamp_teamid, mode_stamp_file);
		return 0;
	}

	if (mode_import != NULL) {
		return cmd_import(mode_import, cred_dir, selector_opt, as_json);
	}

	annibale_fpdec_cred_t *creds = (annibale_fpdec_cred_t *)calloc(ANNIBALE_FPDEC_MAX_CREDS_LOADED, sizeof(*creds));
	if (creds == NULL) return 1;
	size_t cred_count = 0u;
	if (cred_file != NULL) {
		if (load_single_cred_file(cred_file, &creds[0]) == ANNIBALE_FPDEC_OK) {
			cred_count = 1u;
		} else if (mode_bundle != NULL) {
			annibale_fpdec_secure_zero(creds, ANNIBALE_FPDEC_MAX_CREDS_LOADED * sizeof(*creds));
			free(creds);
			if (as_json) printf("{\"status\":\"error\",\"error\":\"invalid_credential_file\"}\n");
			else fprintf(stderr, "annibale_fpdec: failed to load --cred file\n");
			return 1;
		}
	} else {
		cred_count = load_cred_dir(cred_dir, creds, ANNIBALE_FPDEC_MAX_CREDS_LOADED);
	}

	char resolved_ldid[PATH_MAX];
	ldid_path = fpdec_resolve_default_ldid(apps_root, ldid_path, resolved_ldid);

	int rc = 0;
	if (mode_inspect != NULL) {
		rc = cmd_inspect(mode_inspect, creds, cred_count, as_json);
	} else if (mode_bundle != NULL) {
		annibale_fpdec_stats_t stats;
		memset(&stats, 0, sizeof(stats));
		if (as_json) {
			printf("{\"schema\":\"annibale.fpdec.bundle.v1\",\"mode\":\"bundle\",\"dry_run\":%s,\"items\":[",
			    dry_run ? "true" : "false");
		}
		bool first_item = true;
		annibale_fpdec_err_t berr = process_bundle(mode_bundle, creds, cred_count, ldid_path,
		    dry_run, backend, &stats, as_json, &first_item);
		bool ok = (berr == ANNIBALE_FPDEC_OK && stats.errors == 0u && stats.binaries_unmatched == 0u);
		if (as_json) {
			printf("],\"status\":\"%s\",\"ok\":%s,\"error\":\"%s\",\"binaries_inspected\":%u,\"binaries_encrypted\":%u,"
			       "\"binaries_decrypted\":%u,\"binaries_already_clear\":%u,\"binaries_unmatched\":%u,"
			       "\"pages_decrypted\":%llu,\"errors\":%u}\n",
			    ok ? "ok" : "error", ok ? "true" : "false", annibale_fpdec_err_str(berr),
			    stats.binaries_inspected, stats.binaries_encrypted,
			    stats.binaries_decrypted, stats.binaries_already_clear,
			    stats.binaries_unmatched, (unsigned long long)stats.pages_decrypted, stats.errors);
		} else {
			printf("bundle ok=%d decrypted=%u clear=%u unmatched=%u pages=%llu errors=%u (%s)\n",
			    ok ? 1 : 0, stats.binaries_decrypted, stats.binaries_already_clear,
			    stats.binaries_unmatched, (unsigned long long)stats.pages_decrypted,
			    stats.errors, annibale_fpdec_err_str(berr));
		}
		rc = ok ? 0 : 1;
	} else {
		rc = cmd_scan_installed(apps_root, creds, cred_count, ldid_path, dry_run, backend, as_json);
	}

	annibale_fpdec_secure_zero(creds, ANNIBALE_FPDEC_MAX_CREDS_LOADED * sizeof(*creds));
	free(creds);
	return rc;
}

#endif /* ANNIBALE_FPDEC_LIBRARY_ONLY */
