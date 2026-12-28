/*
 * aks_migrate_core.h: S23 Stage 4 (D8) in-place keychain-2.db HKwr -> HKw2
 * re-wrapping engine.
 *
 * Implements docs/plan/2026-12-25-keychain-class-key-design.md (§4.6, §6.4):
 *   - SQLite backup API copy (<db>.s23-backup, mode 0600) before any write
 *   - Exact protobuf field patching for genp/inet/cert/keys (4-byte LE version
 *     >= 7, outer field 1 -> inner field 2 -> field 1 wrapped key, outer field 3
 *     protection class) preserving all ciphertext, metadata, and unknown fields
 *     byte-for-byte
 *   - Raw wrapped-key re-wrapping for metadatakeys
 *   - 0x0b unwrap -> 0x0a wrap (HKw2) -> 0x0b read-back equality verification
 *     with unconditional plaintext key zeroing
 *   - Batched BEGIN IMMEDIATE transactions with optimistic CAS
 *     (WHERE rowid = ? AND data = ?), safe to interrupt and re-run idempotently
 *   - WAL checkpoint (TRUNCATE) and backup deletion only on zero errors
 *   - Zero item contents, attributes, or raw keys ever logged
 */
#ifndef _AKS_MIGRATE_CORE_H_
#define _AKS_MIGRATE_CORE_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sqlite3.h>

enum {
	AKS_MIGR_MAX_KEY_LEN       = 64u,
	AKS_MIGR_MAX_WRAPPED_LEN   = 80u,
	AKS_MIGR_DEFAULT_BATCH     = 64u,
	AKS_MIGR_MAX_BATCH         = 256u,
	AKS_MIGR_CLASS_MIN         = 6u,
	AKS_MIGR_CLASS_MAX         = 12u,
	AKS_MIGR_MIN_ITEM_VERSION  = 7u,
};

enum aks_migr_row_status {
	AKS_MIGR_ROW_REWRAPPED     = 0,
	AKS_MIGR_ROW_ALREADY_V2    = 1,
	AKS_MIGR_ROW_SKIPPED       = 2, /* non-HKwr (e.g. refkey) or non-migrated format */
	AKS_MIGR_ROW_MALFORMED     = 3,
	AKS_MIGR_ROW_LOCKED_OR_ERR = 4, /* kernel unwrap/wrap error (row preserved untouched) */
	AKS_MIGR_ROW_READBACK_FAIL = 5, /* fatal: 0x0b read-back did not match original key */
};

struct aks_migr_crypto_ops {
	void *ctx;
	/* Returns 0 on success, non-zero (e.g. IOReturn/errno) on failure. */
	int (*unwrap_key)(void *ctx, uint32_t key_class,
	    const uint8_t *wrapped, size_t wrapped_len,
	    uint8_t *plain_out, size_t plain_cap, size_t *plain_len_out);
	int (*wrap_key)(void *ctx, uint32_t key_class,
	    const uint8_t *plain, size_t plain_len,
	    uint8_t *wrapped_out, size_t wrapped_cap, size_t *wrapped_len_out);
};

struct aks_migr_table_stats {
	const char *name;
	bool        present;
	int64_t     rows_before;
	int64_t     rows_after;
	uint64_t    scanned;
	uint64_t    hkwr_found;
	uint64_t    rewrapped;
	uint64_t    already_v2;
	uint64_t    skipped;
	uint64_t    malformed;
	uint64_t    locked_or_err;
	uint64_t    cas_conflicts;
	uint64_t    readback_fails;
};

struct aks_migr_options {
	bool     dry_run;
	bool     keep_backup;
	uint32_t batch_size;
	/* Optional test hook: stop after committing N batches (0 = unlimited). */
	uint32_t max_batches;
	/* Optional test hook invoked just before each batch's BEGIN IMMEDIATE. */
	void (*before_batch_commit)(void *ctx, const char *table, uint32_t batch_idx);
	void *hook_ctx;
};

struct aks_migr_summary {
	struct aks_migr_table_stats tables[5];
	bool                        backup_created;
	bool                        backup_removed;
	bool                        aborted;
	int                         fatal_err;
};

static inline void
aks_migr_zero(void *buf, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)buf;
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

static inline bool
aks_migr_ct_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0u;
	for (size_t i = 0u; i < len; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0u;
}

static inline bool
aks_migr_is_hkwr(const uint8_t *b, size_t n)
{
	return b != NULL && n > 8u && n <= AKS_MIGR_MAX_WRAPPED_LEN &&
	    b[0] == 'H' && b[1] == 'K' && b[2] == 'w' && b[3] == 'r';
}

static inline bool
aks_migr_is_hkw2(const uint8_t *b, size_t n)
{
	return b != NULL && n >= 24u && n <= AKS_MIGR_MAX_WRAPPED_LEN &&
	    b[0] == 'H' && b[1] == 'K' && b[2] == 'w' && b[3] == '2';
}

static inline bool
aks_migr_norm_class(uint32_t raw, uint32_t *out)
{
	uint32_t c = raw & 0x1fu;
	if (c < AKS_MIGR_CLASS_MIN || c > AKS_MIGR_CLASS_MAX) {
		return false;
	}
	if (out != NULL) {
		*out = c;
	}
	return true;
}

/* ---- Minimal strict protobuf wire-format scanner & length-prefix patcher ---- */

static inline bool
pb_read_varint(const uint8_t *buf, size_t len, size_t *pos, uint64_t *val_out)
{
	uint64_t v = 0u;
	unsigned shift = 0u;
	size_t p = *pos;

	while (p < len && shift < 64u) {
		uint8_t byte = buf[p++];
		v |= (uint64_t)(byte & 0x7fu) << shift;
		if ((byte & 0x80u) == 0u) {
			*pos = p;
			*val_out = v;
			return true;
		}
		shift += 7u;
	}
	return false;
}

static inline size_t
pb_varint_size(uint64_t v)
{
	size_t n = 1u;
	while (v >= 0x80u) {
		v >>= 7u;
		n++;
	}
	return n;
}

static inline size_t
pb_write_varint(uint8_t *dst, uint64_t v)
{
	size_t n = 0u;
	while (v >= 0x80u) {
		dst[n++] = (uint8_t)((v & 0x7fu) | 0x80u);
		v >>= 7u;
	}
	dst[n++] = (uint8_t)v;
	return n;
}

struct pb_field_span {
	bool     found;
	uint32_t wire_type;
	size_t   field_start; /* offset of tag byte */
	size_t   val_start;   /* offset of payload (for wire type 2) */
	size_t   val_len;     /* byte length of payload (for wire type 2) */
	size_t   field_end;   /* offset immediately after field */
	uint64_t varint_val;  /* value (for wire type 0) */
};

/*
 * Scan a protobuf message validating every field's framing strictly, while
 * recording up to two requested field numbers (target_a, target_b).
 */
static inline bool
pb_scan_message(const uint8_t *buf, size_t len,
    uint32_t target_a, struct pb_field_span *span_a,
    uint32_t target_b, struct pb_field_span *span_b)
{
	if (span_a != NULL) memset(span_a, 0, sizeof(*span_a));
	if (span_b != NULL) memset(span_b, 0, sizeof(*span_b));

	size_t pos = 0u;
	while (pos < len) {
		size_t fstart = pos;
		uint64_t tag = 0u;
		if (!pb_read_varint(buf, len, &pos, &tag) || tag == 0u) {
			return false;
		}
		uint32_t fnum = (uint32_t)(tag >> 3u);
		uint32_t wtype = (uint32_t)(tag & 7u);
		if (fnum == 0u) {
			return false;
		}

		struct pb_field_span cur;
		memset(&cur, 0, sizeof(cur));
		cur.found = true;
		cur.wire_type = wtype;
		cur.field_start = fstart;

		if (wtype == 0u) {
			if (!pb_read_varint(buf, len, &pos, &cur.varint_val)) {
				return false;
			}
			cur.field_end = pos;
		} else if (wtype == 1u) {
			if (len - pos < 8u) return false;
			pos += 8u;
			cur.field_end = pos;
		} else if (wtype == 2u) {
			uint64_t flen = 0u;
			if (!pb_read_varint(buf, len, &pos, &flen) || flen > (uint64_t)(len - pos)) {
				return false;
			}
			cur.val_start = pos;
			cur.val_len = (size_t)flen;
			pos += (size_t)flen;
			cur.field_end = pos;
		} else if (wtype == 5u) {
			if (len - pos < 4u) return false;
			pos += 4u;
			cur.field_end = pos;
		} else {
			/* Reject deprecated group / invalid wire types. */
			return false;
		}

		if (span_a != NULL && fnum == target_a) {
			if (span_a->found) return false; /* duplicate target field */
			*span_a = cur;
		}
		if (span_b != NULL && fnum == target_b) {
			if (span_b->found) return false;
			*span_b = cur;
		}
	}
	return pos == len;
}

/*
 * Replace a length-delimited field's payload inside msg[0..msg_len) while
 * preserving every other byte verbatim. Caller frees *out_buf.
 */
static inline bool
pb_replace_ld_field(const uint8_t *msg, size_t msg_len,
    const struct pb_field_span *span, uint32_t field_num,
    const uint8_t *new_payload, size_t new_payload_len,
    uint8_t **out_buf, size_t *out_len)
{
	uint64_t tag = ((uint64_t)field_num << 3u) | 2u;
	size_t tag_sz = pb_varint_size(tag);
	size_t len_sz = pb_varint_size(new_payload_len);
	size_t prefix_len = span->field_start;
	size_t suffix_len = msg_len - span->field_end;
	size_t total = prefix_len + tag_sz + len_sz + new_payload_len + suffix_len;

	uint8_t *dst = (uint8_t *)malloc(total);
	if (dst == NULL) {
		return false;
	}
	size_t p = 0u;
	if (prefix_len > 0u) {
		memcpy(dst + p, msg, prefix_len);
		p += prefix_len;
	}
	p += pb_write_varint(dst + p, tag);
	p += pb_write_varint(dst + p, new_payload_len);
	if (new_payload_len > 0u) {
		memcpy(dst + p, new_payload, new_payload_len);
		p += new_payload_len;
	}
	if (suffix_len > 0u) {
		memcpy(dst + p, msg + span->field_end, suffix_len);
		p += suffix_len;
	}
	*out_buf = dst;
	*out_len = p;
	return true;
}

/* ---- Core 0x0b -> 0x0a -> 0x0b verified single-key re-wrap (§6.4 step 3) ---- */

static inline enum aks_migr_row_status
aks_migr_rewrap_blob(const struct aks_migr_crypto_ops *ops, uint32_t key_class,
    const uint8_t *old_blob, size_t old_len,
    uint8_t new_blob_out[AKS_MIGR_MAX_WRAPPED_LEN], size_t *new_len_out)
{
	*new_len_out = 0u;
	if (aks_migr_is_hkw2(old_blob, old_len)) {
		return AKS_MIGR_ROW_ALREADY_V2;
	}
	if (!aks_migr_is_hkwr(old_blob, old_len)) {
		return AKS_MIGR_ROW_SKIPPED;
	}
	uint32_t norm_cls = 0u;
	uint32_t raw_cls = (key_class != 0u) ? key_class : (uint32_t)old_blob[4];
	if (!aks_migr_norm_class(raw_cls, &norm_cls)) {
		return AKS_MIGR_ROW_MALFORMED;
	}

	uint8_t plain[AKS_MIGR_MAX_KEY_LEN];
	uint8_t check[AKS_MIGR_MAX_KEY_LEN];
	size_t plain_len = 0u, check_len = 0u;
	enum aks_migr_row_status st = AKS_MIGR_ROW_LOCKED_OR_ERR;

	memset(plain, 0, sizeof(plain));
	memset(check, 0, sizeof(check));

	if (ops->unwrap_key(ops->ctx, norm_cls, old_blob, old_len,
	    plain, sizeof(plain), &plain_len) != 0 || plain_len == 0u || plain_len > sizeof(plain)) {
		st = AKS_MIGR_ROW_LOCKED_OR_ERR;
		goto out;
	}
	if (ops->wrap_key(ops->ctx, norm_cls, plain, plain_len,
	    new_blob_out, AKS_MIGR_MAX_WRAPPED_LEN, new_len_out) != 0 ||
	    !aks_migr_is_hkw2(new_blob_out, *new_len_out)) {
		st = AKS_MIGR_ROW_LOCKED_OR_ERR;
		goto out;
	}
	if (ops->unwrap_key(ops->ctx, norm_cls, new_blob_out, *new_len_out,
	    check, sizeof(check), &check_len) != 0 ||
	    check_len != plain_len || !aks_migr_ct_eq(plain, check, plain_len)) {
		st = AKS_MIGR_ROW_READBACK_FAIL;
		goto out;
	}
	st = AKS_MIGR_ROW_REWRAPPED;

out:
	aks_migr_zero(plain, sizeof(plain));
	aks_migr_zero(check, sizeof(check));
	if (st != AKS_MIGR_ROW_REWRAPPED) {
		aks_migr_zero(new_blob_out, AKS_MIGR_MAX_WRAPPED_LEN);
		*new_len_out = 0u;
	}
	return st;
}

/*
 * Parse & patch one genp/inet/cert/keys `data` BLOB (§4.6).
 * When dry_run is true, classifies without calling unwrap/wrap.
 * On AKS_MIGR_ROW_REWRAPPED (non-dry-run), caller must free(*out_data).
 */
static inline enum aks_migr_row_status
aks_migr_process_item_blob(const struct aks_migr_crypto_ops *ops, bool dry_run,
    const uint8_t *data, size_t len, uint8_t **out_data, size_t *out_len)
{
	*out_data = NULL;
	*out_len = 0u;
	if (data == NULL || len < 8u) {
		return AKS_MIGR_ROW_MALFORMED;
	}
	uint32_t ver = (uint32_t)data[0] | ((uint32_t)data[1] << 8u) |
	    ((uint32_t)data[2] << 16u) | ((uint32_t)data[3] << 24u);
	if (ver < AKS_MIGR_MIN_ITEM_VERSION) {
		return AKS_MIGR_ROW_SKIPPED;
	}

	const uint8_t *outer = data + 4u;
	size_t outer_len = len - 4u;
	struct pb_field_span f_enc, f_cls;
	if (!pb_scan_message(outer, outer_len, 1u, &f_enc, 3u, &f_cls) ||
	    !f_enc.found || f_enc.wire_type != 2u) {
		return AKS_MIGR_ROW_MALFORMED;
	}
	uint32_t outer_cls = (f_cls.found && f_cls.wire_type == 0u) ? (uint32_t)f_cls.varint_val : 0u;

	const uint8_t *enc = outer + f_enc.val_start;
	size_t enc_len = f_enc.val_len;
	struct pb_field_span f_wko;
	if (!pb_scan_message(enc, enc_len, 2u, &f_wko, 0u, NULL) ||
	    !f_wko.found || f_wko.wire_type != 2u) {
		return AKS_MIGR_ROW_MALFORMED;
	}

	const uint8_t *wko = enc + f_wko.val_start;
	size_t wko_len = f_wko.val_len;
	struct pb_field_span f_wk, f_ref;
	if (!pb_scan_message(wko, wko_len, 1u, &f_wk, 2u, &f_ref)) {
		return AKS_MIGR_ROW_MALFORMED;
	}
	if (!f_wk.found || f_wk.wire_type != 2u) {
		/* Reference-key-only entry (field 2 present without field 1). */
		return f_ref.found ? AKS_MIGR_ROW_SKIPPED : AKS_MIGR_ROW_MALFORMED;
	}

	const uint8_t *old_wk = wko + f_wk.val_start;
	size_t old_wk_len = f_wk.val_len;
	if (aks_migr_is_hkw2(old_wk, old_wk_len)) {
		return AKS_MIGR_ROW_ALREADY_V2;
	}
	if (!aks_migr_is_hkwr(old_wk, old_wk_len)) {
		return AKS_MIGR_ROW_SKIPPED;
	}
	if (dry_run) {
		uint32_t norm_cls = 0u;
		uint32_t raw_cls = (outer_cls != 0u) ? outer_cls : (uint32_t)old_wk[4];
		return aks_migr_norm_class(raw_cls, &norm_cls) ? AKS_MIGR_ROW_REWRAPPED : AKS_MIGR_ROW_MALFORMED;
	}

	uint8_t new_wk[AKS_MIGR_MAX_WRAPPED_LEN];
	size_t new_wk_len = 0u;
	enum aks_migr_row_status st = aks_migr_rewrap_blob(ops, outer_cls, old_wk, old_wk_len,
	    new_wk, &new_wk_len);
	if (st != AKS_MIGR_ROW_REWRAPPED) {
		return st;
	}

	uint8_t *new_wko = NULL, *new_enc = NULL, *new_outer = NULL;
	size_t new_wko_len = 0u, new_enc_len = 0u, new_outer_len = 0u;
	bool ok = pb_replace_ld_field(wko, wko_len, &f_wk, 1u, new_wk, new_wk_len, &new_wko, &new_wko_len) &&
	    pb_replace_ld_field(enc, enc_len, &f_wko, 2u, new_wko, new_wko_len, &new_enc, &new_enc_len) &&
	    pb_replace_ld_field(outer, outer_len, &f_enc, 1u, new_enc, new_enc_len, &new_outer, &new_outer_len);
	free(new_wko);
	free(new_enc);
	if (!ok) {
		free(new_outer);
		return AKS_MIGR_ROW_LOCKED_OR_ERR;
	}

	uint8_t *final_buf = (uint8_t *)malloc(4u + new_outer_len);
	if (final_buf == NULL) {
		free(new_outer);
		return AKS_MIGR_ROW_LOCKED_OR_ERR;
	}
	memcpy(final_buf, data, 4u);
	memcpy(final_buf + 4u, new_outer, new_outer_len);
	free(new_outer);
	*out_data = final_buf;
	*out_len = 4u + new_outer_len;
	return AKS_MIGR_ROW_REWRAPPED;
}

/* ---- SQLite backup, table enumeration, and batched CAS migration (§6.4) ---- */

static inline bool
aks_migr_table_exists(sqlite3 *db, const char *table)
{
	sqlite3_stmt *stmt = NULL;
	const char *sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1";
	bool exists = false;
	if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
		sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC);
		exists = (sqlite3_step(stmt) == SQLITE_ROW);
		sqlite3_finalize(stmt);
	}
	return exists;
}

static inline int64_t
aks_migr_count_rows(sqlite3 *db, const char *table)
{
	char sql[128];
	snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", table);
	sqlite3_stmt *stmt = NULL;
	int64_t count = -1;
	if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
		if (sqlite3_step(stmt) == SQLITE_ROW) {
			count = sqlite3_column_int64(stmt, 0);
		}
		sqlite3_finalize(stmt);
	}
	return count;
}

static inline int
aks_migr_backup_db(sqlite3 *src_db, const char *backup_path)
{
	(void)unlink(backup_path);
	sqlite3 *dst_db = NULL;
	int rc = sqlite3_open_v2(backup_path, &dst_db,
	    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
	if (rc != SQLITE_OK) {
		if (dst_db != NULL) sqlite3_close(dst_db);
		return rc;
	}
	(void)chmod(backup_path, 0600);
	sqlite3_backup *bk = sqlite3_backup_init(dst_db, "main", src_db, "main");
	if (bk == NULL) {
		rc = sqlite3_errcode(dst_db);
		sqlite3_close(dst_db);
		return rc;
	}
	rc = sqlite3_backup_step(bk, -1);
	int frc = sqlite3_backup_finish(bk);
	sqlite3_close(dst_db);
	if (rc != SQLITE_DONE) {
		return rc;
	}
	if (frc != SQLITE_OK) {
		return frc;
	}
	(void)chmod(backup_path, 0600);
	return SQLITE_OK;
}

struct aks_migr_pending_row {
	sqlite3_int64 rowid;
	uint8_t      *old_data;
	size_t        old_len;
	uint8_t      *new_data;
	size_t        new_len;
};

static inline void
aks_migr_free_batch(struct aks_migr_pending_row *rows, size_t n)
{
	for (size_t i = 0u; i < n; i++) {
		free(rows[i].old_data);
		free(rows[i].new_data);
		rows[i].old_data = NULL;
		rows[i].new_data = NULL;
	}
}

static inline int
aks_migr_commit_batch(sqlite3 *db, const char *table,
    const struct aks_migr_pending_row *rows, size_t n,
    struct aks_migr_table_stats *st)
{
	if (n == 0u) {
		return SQLITE_OK;
	}
	int rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
	if (rc != SQLITE_OK) {
		return rc;
	}
	char sql[128];
	snprintf(sql, sizeof(sql), "UPDATE \"%s\" SET data=?1 WHERE rowid=?2 AND data=?3", table);
	sqlite3_stmt *upd = NULL;
	rc = sqlite3_prepare_v2(db, sql, -1, &upd, NULL);
	if (rc != SQLITE_OK) {
		(void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
		return rc;
	}

	uint64_t batch_rewrapped = 0u;
	uint64_t batch_conflicts = 0u;
	for (size_t i = 0u; i < n; i++) {
		sqlite3_reset(upd);
		sqlite3_clear_bindings(upd);
		sqlite3_bind_blob(upd, 1, rows[i].new_data, (int)rows[i].new_len, SQLITE_STATIC);
		sqlite3_bind_int64(upd, 2, rows[i].rowid);
		sqlite3_bind_blob(upd, 3, rows[i].old_data, (int)rows[i].old_len, SQLITE_STATIC);
		rc = sqlite3_step(upd);
		if (rc != SQLITE_DONE) {
			sqlite3_finalize(upd);
			(void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
			return rc;
		}
		if (sqlite3_changes(db) == 1) {
			batch_rewrapped++;
		} else {
			batch_conflicts++;
		}
	}
	sqlite3_finalize(upd);
	rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
	if (rc != SQLITE_OK) {
		(void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
		return rc;
	}
	st->rewrapped += batch_rewrapped;
	st->cas_conflicts += batch_conflicts;
	return SQLITE_OK;
}

static inline int
aks_migr_process_table(sqlite3 *db, const char *table, bool is_metadata,
    const struct aks_migr_crypto_ops *ops, const struct aks_migr_options *opt,
    struct aks_migr_table_stats *st, uint32_t *io_batches, bool *out_abort)
{
	memset(st, 0, sizeof(*st));
	st->name = table;
	st->present = aks_migr_table_exists(db, table);
	if (!st->present) {
		return SQLITE_OK;
	}
	st->rows_before = aks_migr_count_rows(db, table);

	uint32_t batch_cap = opt->batch_size;
	if (batch_cap == 0u || batch_cap > AKS_MIGR_MAX_BATCH) {
		batch_cap = AKS_MIGR_DEFAULT_BATCH;
	}

	struct aks_migr_pending_row *batch = (struct aks_migr_pending_row *)calloc(
	    batch_cap, sizeof(*batch));
	if (batch == NULL) {
		return SQLITE_NOMEM;
	}

	char sql[160];
	if (is_metadata) {
		snprintf(sql, sizeof(sql),
		    "SELECT rowid, keyclass, data FROM \"%s\" WHERE rowid > ?1 ORDER BY rowid ASC LIMIT ?2",
		    table);
	} else {
		snprintf(sql, sizeof(sql),
		    "SELECT rowid, 0, data FROM \"%s\" WHERE rowid > ?1 ORDER BY rowid ASC LIMIT ?2",
		    table);
	}
	sqlite3_stmt *sel = NULL;
	int rc = sqlite3_prepare_v2(db, sql, -1, &sel, NULL);
	if (rc != SQLITE_OK && is_metadata) {
		/* Fallback if test metadatakeys table omits keyclass column. */
		snprintf(sql, sizeof(sql),
		    "SELECT rowid, 0, data FROM \"%s\" WHERE rowid > ?1 ORDER BY rowid ASC LIMIT ?2",
		    table);
		rc = sqlite3_prepare_v2(db, sql, -1, &sel, NULL);
	}
	if (rc != SQLITE_OK) {
		free(batch);
		return rc;
	}

	sqlite3_int64 last_rowid = 0;
	for (;;) {
		if (opt->max_batches > 0u && *io_batches >= opt->max_batches) {
			break;
		}
		sqlite3_reset(sel);
		sqlite3_clear_bindings(sel);
		sqlite3_bind_int64(sel, 1, last_rowid);
		sqlite3_bind_int(sel, 2, (int)batch_cap);

		size_t pending = 0u;
		size_t fetched = 0u;
		while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
			fetched++;
			sqlite3_int64 rid = sqlite3_column_int64(sel, 0);
			uint32_t col_cls = (uint32_t)sqlite3_column_int(sel, 1);
			const uint8_t *blob = (const uint8_t *)sqlite3_column_blob(sel, 2);
			int blen_i = sqlite3_column_bytes(sel, 2);
			last_rowid = rid;
			st->scanned++;

			if (blob == NULL || blen_i <= 0) {
				st->malformed++;
				continue;
			}
			size_t blen = (size_t)blen_i;
			uint8_t *new_buf = NULL;
			size_t new_len = 0u;
			enum aks_migr_row_status rst;

			if (is_metadata) {
				if (aks_migr_is_hkw2(blob, blen)) {
					rst = AKS_MIGR_ROW_ALREADY_V2;
				} else if (!aks_migr_is_hkwr(blob, blen)) {
					rst = AKS_MIGR_ROW_SKIPPED;
				} else if (opt->dry_run) {
					uint32_t norm_c = 0u;
					rst = aks_migr_norm_class(col_cls ? col_cls : blob[4], &norm_c)
					    ? AKS_MIGR_ROW_REWRAPPED : AKS_MIGR_ROW_MALFORMED;
				} else {
					uint8_t tmp[AKS_MIGR_MAX_WRAPPED_LEN];
					rst = aks_migr_rewrap_blob(ops, col_cls, blob, blen, tmp, &new_len);
					if (rst == AKS_MIGR_ROW_REWRAPPED) {
						new_buf = (uint8_t *)malloc(new_len);
						if (new_buf == NULL) {
							rst = AKS_MIGR_ROW_LOCKED_OR_ERR;
						} else {
							memcpy(new_buf, tmp, new_len);
						}
					}
				}
			} else {
				rst = aks_migr_process_item_blob(ops, opt->dry_run, blob, blen,
				    &new_buf, &new_len);
			}

			if (rst == AKS_MIGR_ROW_ALREADY_V2) {
				st->already_v2++;
			} else if (rst == AKS_MIGR_ROW_SKIPPED) {
				st->skipped++;
			} else if (rst == AKS_MIGR_ROW_MALFORMED) {
				st->malformed++;
			} else if (rst == AKS_MIGR_ROW_LOCKED_OR_ERR) {
				st->hkwr_found++;
				st->locked_or_err++;
			} else if (rst == AKS_MIGR_ROW_READBACK_FAIL) {
				st->hkwr_found++;
				st->readback_fails++;
				*out_abort = true;
				break;
			} else if (rst == AKS_MIGR_ROW_REWRAPPED) {
				st->hkwr_found++;
				if (!opt->dry_run) {
					uint8_t *old_copy = (uint8_t *)malloc(blen);
					if (old_copy == NULL) {
						free(new_buf);
						rc = SQLITE_NOMEM;
						break;
					}
					memcpy(old_copy, blob, blen);
					batch[pending].rowid = rid;
					batch[pending].old_data = old_copy;
					batch[pending].old_len = blen;
					batch[pending].new_data = new_buf;
					batch[pending].new_len = new_len;
					pending++;
				}
			}
		}

		if (rc == SQLITE_DONE) {
			rc = SQLITE_OK;
		}
		if (*out_abort || rc != SQLITE_OK) {
			aks_migr_free_batch(batch, pending);
			break;
		}
		if (pending > 0u) {
			if (opt->before_batch_commit != NULL) {
				opt->before_batch_commit(opt->hook_ctx, table, *io_batches);
			}
			rc = aks_migr_commit_batch(db, table, batch, pending, st);
			aks_migr_free_batch(batch, pending);
			if (rc != SQLITE_OK) {
				break;
			}
			(*io_batches)++;
		}
		if (fetched < batch_cap) {
			break;
		}
	}

	sqlite3_finalize(sel);
	free(batch);
	st->rows_after = aks_migr_count_rows(db, table);
	return rc;
}

static inline int
aks_migr_run_database(const char *db_path, const struct aks_migr_crypto_ops *ops,
    const struct aks_migr_options *opt, struct aks_migr_summary *sum)
{
	static const char *kTables[5] = { "metadatakeys", "genp", "inet", "cert", "keys" };
	memset(sum, 0, sizeof(*sum));
	if (db_path == NULL || ops == NULL || opt == NULL) {
		sum->fatal_err = EINVAL;
		return EINVAL;
	}

	char backup_path[512];
	int bn = snprintf(backup_path, sizeof(backup_path), "%s.s23-backup", db_path);
	if (bn <= 0 || (size_t)bn >= sizeof(backup_path)) {
		sum->fatal_err = ENAMETOOLONG;
		return ENAMETOOLONG;
	}

	sqlite3 *db = NULL;
	int flags = opt->dry_run ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
	int rc = sqlite3_open_v2(db_path, &db, flags, NULL);
	if (rc != SQLITE_OK) {
		sum->fatal_err = rc;
		if (db != NULL) sqlite3_close(db);
		return rc;
	}
	sqlite3_busy_timeout(db, 5000);

	if (!opt->dry_run) {
		rc = aks_migr_backup_db(db, backup_path);
		if (rc != SQLITE_OK) {
			sum->fatal_err = rc;
			sqlite3_close(db);
			return rc;
		}
		sum->backup_created = true;
	}

	uint32_t batches = 0u;
	bool abort_now = false;
	for (size_t t = 0u; t < 5u; t++) {
		rc = aks_migr_process_table(db, kTables[t], t == 0u, ops, opt,
		    &sum->tables[t], &batches, &abort_now);
		if (abort_now || rc != SQLITE_OK) {
			sum->aborted = true;
			sum->fatal_err = (rc != SQLITE_OK) ? rc : EIO;
			break;
		}
	}

	if (!opt->dry_run && !sum->aborted) {
		(void)sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL, NULL);
	}
	sqlite3_close(db);

	/* Delete backup ONLY when zero errors, zero readback fails, zero locked/malformed, and complete. */
	if (sum->backup_created && !opt->keep_backup && !sum->aborted && opt->max_batches == 0u) {
		bool clean = true;
		for (size_t t = 0u; t < 5u; t++) {
			const struct aks_migr_table_stats *ts = &sum->tables[t];
			if (!ts->present) continue;
			if (ts->readback_fails > 0u || ts->locked_or_err > 0u ||
			    ts->cas_conflicts > 0u || ts->malformed > 0u ||
			    ts->rows_after < ts->rows_before) {
				clean = false;
				break;
			}
		}
		if (clean && unlink(backup_path) == 0) {
			sum->backup_removed = true;
		}
	}
	return sum->fatal_err;
}

#endif /* _AKS_MIGRATE_CORE_H_ */
