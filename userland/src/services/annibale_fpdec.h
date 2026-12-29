// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_fpdec.h -- Redmi K90 (annibale) on-device pure-C FairPlay cryptid=1
 * decryptor & /dev/hakios_fp kernel registrar CLI.
 *
 * Zero Python dependencies, zero PrivateFrameworks, 4 KB streaming low-memory I/O.
 * Supports:
 *   - Raw 16-byte credential.bin (model_key = cred ^ 0x30)
 *   - 32-hex ASCII credential text files
 *   - DrWhax/unfairplay FPSENR2 (4184 B), FPSENR1 / FPS26A4 (4176 B) enrollment models
 *   - Thin arm64/arm64e (0xFEEDFACF) and FAT32/FAT64 (0xCAFEBABE / 0xCAFEBABF) Mach-O
 *   - SUPF v3 (32 B arch header + 20 B signature SHA-1) and v5 (12 B arch header)
 *   - Auto /dev/hakios_fp registration + offline ldid entitlements-preserving fallback
 */
#ifndef ANNIBALE_FPDEC_H
#define ANNIBALE_FPDEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANNIBALE_FPDEC_PAGE_SIZE            4096u
#define ANNIBALE_FPDEC_CPU_TYPE_ARM64       0x0100000Cu
#define ANNIBALE_FPDEC_MAX_SLICES           16u
#define ANNIBALE_FPDEC_MAX_SUPF_ARCHS       32u
#define ANNIBALE_FPDEC_MAX_NCMDS            1000u
#define ANNIBALE_FPDEC_MAX_SIZEOFCMDS       (1024u * 1024u)
#define ANNIBALE_FPDEC_MAX_SINF_BYTES       (1024u * 1024u)
#define ANNIBALE_FPDEC_MAX_SUPF_BYTES       (64u * 1024u * 1024u)
#define ANNIBALE_FPDEC_MAX_SIG_BYTES        (32u * 1024u * 1024u)
#define ANNIBALE_FPDEC_MAX_IDENT_BYTES      256u
#define ANNIBALE_FPDEC_MAX_TEAMID_BYTES     64u
#define ANNIBALE_FPDEC_MAX_CRED_BYTES       8192u
#define ANNIBALE_FPDEC_MAX_CREDS_LOADED     32u

#define ANNIBALE_FPDEC_MODEL_V1_BYTES       4176u
#define ANNIBALE_FPDEC_MODEL_V2_BYTES       4184u

#define ANNIBALE_FPDEC_DEFAULT_CRED_DIR     "/private/var/hakios/fairplay"
#define ANNIBALE_FPDEC_DEFAULT_APPS_ROOT    "/private/var/containers/Bundle/Application"
#define ANNIBALE_FPDEC_DEFAULT_LDID_PATH    "/var/jb/usr/bin/ldid"
#define ANNIBALE_FPDEC_DEFAULT_KERNEL_DEV   "/dev/hakios_fp"

typedef enum {
	ANNIBALE_FPDEC_BACKEND_AUTO = 0,
	ANNIBALE_FPDEC_BACKEND_KERNEL = 1,
	ANNIBALE_FPDEC_BACKEND_OFFLINE = 2,
} annibale_fpdec_backend_t;

typedef enum {
	ANNIBALE_FPDEC_OK = 0,
	ANNIBALE_FPDEC_ERR_INVALID_ARG = -1,
	ANNIBALE_FPDEC_ERR_IO = -2,
	ANNIBALE_FPDEC_ERR_FORMAT = -3,
	ANNIBALE_FPDEC_ERR_BOUNDS = -4,
	ANNIBALE_FPDEC_ERR_CRYPTO = -5,
	ANNIBALE_FPDEC_ERR_KEY_MISMATCH = -6,
	ANNIBALE_FPDEC_ERR_NOT_ARM64 = -7,
	ANNIBALE_FPDEC_ERR_NO_ENCRYPTED = -8,
	ANNIBALE_FPDEC_ERR_SUPF_MISMATCH = -9,
	ANNIBALE_FPDEC_ERR_SIG_BINDING = -10,
	ANNIBALE_FPDEC_ERR_UNSAFE_PATH = -11,
	ANNIBALE_FPDEC_ERR_RESIGN = -12,
	ANNIBALE_FPDEC_ERR_OOM = -13,
} annibale_fpdec_err_t;

typedef enum {
	ANNIBALE_FPDEC_CRED_NONE = 0,
	ANNIBALE_FPDEC_CRED_RAW16 = 1,
	ANNIBALE_FPDEC_CRED_HEX32 = 2,
	ANNIBALE_FPDEC_CRED_FPSENR1 = 3,
	ANNIBALE_FPDEC_CRED_FPSENR2 = 4,
} annibale_fpdec_cred_kind_t;

typedef struct {
	annibale_fpdec_cred_kind_t kind;
	bool has_selector;
	uint32_t user_id;
	uint32_t key_id;
	uint8_t aes_key[16];
	uint8_t whitening[16];
	bool has_custom_decode;
	uint8_t input_decode[16u * 256u];
	char source_name[128];
} annibale_fpdec_cred_t;

typedef struct {
	uint32_t user_id;
	uint32_t key_id;
	char frma[5];
	char schm[5];
	uint8_t iviv[16];
	uint8_t name[256];
	size_t name_len;
	size_t name_trim_len;
	uint8_t righ[256];
	size_t righ_len;
	uint8_t priv[624];
	size_t priv_len;
} annibale_fpdec_sinf_t;

typedef struct {
	uint32_t cpu_type;
	uint32_t cpu_subtype;
	uint32_t page_count;
	size_t records_offset;
	bool has_sig_sha1;
	uint8_t sig_sha1[20];
} annibale_fpdec_supf_arch_t;

typedef struct {
	uint8_t variant;
	size_t arch_count;
	annibale_fpdec_supf_arch_t archs[ANNIBALE_FPDEC_MAX_SUPF_ARCHS];
} annibale_fpdec_supf_t;

typedef struct {
	uint64_t slice_offset;
	uint64_t slice_size;
	uint32_t cpu_type;
	uint32_t cpu_subtype;
	uint32_t cryptoff;
	uint32_t cryptsize;
	uint32_t cryptid;
	uint64_t cryptid_file_offset;
	uint32_t sig_offset;
	uint32_t sig_size;
} annibale_fpdec_slice_t;

typedef struct {
	bool is_fat;
	size_t slice_count;
	size_t encrypted_count;
	annibale_fpdec_slice_t slices[ANNIBALE_FPDEC_MAX_SLICES];
} annibale_fpdec_macho_t;

typedef struct {
	uint32_t bundles_scanned;
	uint32_t bundles_decrypted;
	uint32_t binaries_inspected;
	uint32_t binaries_encrypted;
	uint32_t binaries_decrypted;
	uint32_t binaries_already_clear;
	uint32_t binaries_unmatched;
	uint64_t pages_decrypted;
	uint32_t errors;
} annibale_fpdec_stats_t;

void annibale_fpdec_secure_zero(void *ptr, size_t len);
const char *annibale_fpdec_err_str(annibale_fpdec_err_t err);
const char *annibale_fpdec_cred_kind_str(annibale_fpdec_cred_kind_t kind);

int annibale_fpdec_aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
int annibale_fpdec_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
    const uint8_t *in, uint8_t *out, size_t len);
void annibale_fpdec_md5(const uint8_t *in, size_t len, uint8_t out[16]);
void annibale_fpdec_sha1(const uint8_t *in, size_t len, uint8_t out[20]);
void annibale_fpdec_sha256(const uint8_t *in, size_t len, uint8_t out[32]);

annibale_fpdec_err_t annibale_fpdec_parse_cred(const uint8_t *buf, size_t len, annibale_fpdec_cred_t *out);
bool annibale_fpdec_parse_selector_str(const char *s, uint32_t *user_out, uint32_t *key_out);
bool annibale_fpdec_relpath_safe(const char *rel);

annibale_fpdec_err_t annibale_fpdec_parse_sinf(const uint8_t *buf, size_t len, annibale_fpdec_sinf_t *out);
annibale_fpdec_err_t annibale_fpdec_derive_work16(const annibale_fpdec_cred_t *cred,
    const annibale_fpdec_sinf_t *sinf, uint8_t work16_out[16]);

annibale_fpdec_err_t annibale_fpdec_parse_supf(const uint8_t *buf, size_t len, annibale_fpdec_supf_t *out);
annibale_fpdec_err_t annibale_fpdec_validate_supf_pair(const uint8_t *v3_buf, const annibale_fpdec_supf_t *v3,
    const uint8_t *v5_buf, const annibale_fpdec_supf_t *v5, annibale_fpdec_supf_t *merged_v5_out);
const annibale_fpdec_supf_arch_t *annibale_fpdec_supf_find_arch(const annibale_fpdec_supf_t *supf,
    uint32_t cpu_type, uint32_t cpu_subtype);

void annibale_fpdec_page_fold(const uint8_t in[16], uint8_t out[16]);
int annibale_fpdec_derive_page_key(const uint8_t wrapped16[16], uint64_t page_byte_offset,
    const uint8_t work16[16], uint8_t page_key_out[16]);

annibale_fpdec_err_t annibale_fpdec_parse_macho_buf(const uint8_t *buf, size_t len, annibale_fpdec_macho_t *out);
annibale_fpdec_err_t annibale_fpdec_parse_macho_fd(int fd, uint64_t file_size, annibale_fpdec_macho_t *out);

annibale_fpdec_err_t annibale_fpdec_decrypt_buffer(uint8_t *macho_buf, size_t macho_len,
    const uint8_t *sinf_buf, size_t sinf_len,
    const uint8_t *supf_buf, size_t supf_len,
    const annibale_fpdec_cred_t *cred, uint64_t *pages_out);

int64_t annibale_fpdec_spawn_deadline_ms(int64_t now_ms, int64_t timeout_ms);
long annibale_fpdec_spawn_next_nap_ms(long cur_ms);
bool annibale_fpdec_resign_should_abort_on_extract(int extract_rc);

bool annibale_fpdec_ident_is_valid(const char *ident);
annibale_fpdec_err_t annibale_fpdec_extract_cd_ident_buf(const uint8_t *buf, size_t len,
    char *ident_out, size_t ident_cap);
annibale_fpdec_err_t annibale_fpdec_extract_cd_ident_fd(int fd, uint64_t file_size,
    char *ident_out, size_t ident_cap);
annibale_fpdec_err_t annibale_fpdec_extract_plist_bundle_id(const uint8_t *buf, size_t len,
    char *ident_out, size_t ident_cap);
annibale_fpdec_err_t annibale_fpdec_resolve_resign_ident(const char *orig_path,
    char *ident_out, size_t ident_cap);

bool annibale_fpdec_teamid_is_valid(const char *teamid);
annibale_fpdec_err_t annibale_fpdec_extract_cd_teamid_fd(int fd, uint64_t file_size,
    char *team_out, size_t team_cap);
annibale_fpdec_err_t annibale_fpdec_extract_ent_teamid(const uint8_t *buf, size_t len,
    char *team_out, size_t team_cap);
annibale_fpdec_err_t annibale_fpdec_stamp_cd_teamid_file(const char *macho_path,
    const char *teamid);

annibale_fpdec_err_t annibale_fpdec_decrypt_file_atomic_ex(const char *macho_path,
    const uint8_t *sinf_buf, size_t sinf_len,
    const uint8_t *supf_buf, size_t supf_len,
    const uint8_t *supf_v3_buf, size_t supf_v3_len,
    const annibale_fpdec_cred_t *creds, size_t cred_count,
    const char *ldid_path, bool dry_run,
    annibale_fpdec_backend_t backend, const char *kernel_dev_path,
    uint64_t *pages_out, bool *unmatched_out, bool *kernel_registered_out);

annibale_fpdec_err_t annibale_fpdec_decrypt_file_atomic(const char *macho_path,
    const uint8_t *sinf_buf, size_t sinf_len,
    const uint8_t *supf_buf, size_t supf_len,
    const uint8_t *supf_v3_buf, size_t supf_v3_len,
    const annibale_fpdec_cred_t *creds, size_t cred_count,
    const char *ldid_path, bool dry_run,
    uint64_t *pages_out, bool *unmatched_out);

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_FPDEC_H */
