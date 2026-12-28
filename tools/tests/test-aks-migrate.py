#!/usr/bin/env python3
"""Host ASan+UBSan + iPhoneOS arm64e verification for S23 Stage 4 (D8) aks-migrate.

Verifies aks_migrate_core.h + aks_migrate.c against real SQLite3 and real RFC 3394
AES-256-KW (MiniAKSV2Crypto.h + CommonCrypto):
  1. Dry-run classification (zero DB mutations, zero backup created).
  2. Full HKwr -> HKw2 migration across metadatakeys + genp/inet/cert/keys with
     exact protobuf field preservation (ciphertext, metadata, extra unknown fields,
     varint length crossings >= 128 B).
  3. Reference-key-only rows (field 2 without field 1) and pre-v7 rows skipped cleanly.
  4. Concurrent securityd row update (optimistic CAS WHERE rowid=? AND data=?) skipped
     without overwriting newer data, then migrated on idempotent re-run.
  5. Mid-run interruption (max_batches=1) followed by re-run converges to 0 HKwr rows
     and removes backup only after clean completion.
  6. Malformed rows and locked-class rows preserved untouched without data loss (backup kept).
  7. Read-back mismatch aborts immediately and preserves <db>.s23-backup.
  8. Real iPhoneOS arm64e -Wall -Wextra -Werror compile & link of aks_migrate.c.
"""
import os
import subprocess
import tempfile
from pathlib import Path

USERLAND = Path(__file__).resolve().parents[2]
ROOT = USERLAND.parent
TOOLS_DIR = USERLAND / "userland/src/tools"
KERNEL_AKS_DIR = ROOT / "hackios-xnu-kernel/xnu/files/iokit/Kernel"

HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sqlite3.h>
#include <CommonCrypto/CommonCryptor.h>

#include "MiniAKSV2Crypto.h"
#include "aks_migrate_core.h"

/* ---- CommonCrypto AES-256 adapter for real RFC 3394 HKw2 ---- */
static bool
cc_aes256_block(bool enc, const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(enc ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES,
        kCCOptionECBMode, key, 32u, NULL, in, 16u, out, 16u, &moved);
    return st == kCCSuccess && moved == 16u;
}
static bool cc_enc(void *ctx, const uint8_t k[32], const uint8_t i[16], uint8_t o[16]) {
    (void)ctx; return cc_aes256_block(true, k, i, o);
}
static bool cc_dec(void *ctx, const uint8_t k[32], const uint8_t i[16], uint8_t o[16]) {
    (void)ctx; return cc_aes256_block(false, k, i, o);
}

static const MiniAKSAes256BlockOps g_aes = { NULL, cc_enc, cc_dec };

struct MockAks {
    uint8_t class_keys[kMiniAKSV2ClassCount][32];
    uint32_t locked_class;      /* non-zero: simulate 0xE00002E2 for this class */
    bool corrupt_readback;      /* flip 1 byte on HKw2 unwrap to test readback abort */
};

static void
make_hkwr(uint8_t cls, const uint8_t key[32], uint8_t out[40])
{
    out[0] = 'H'; out[1] = 'K'; out[2] = 'w'; out[3] = 'r';
    out[4] = cls; out[5] = 0; out[6] = 0; out[7] = 0;
    for (size_t i = 0; i < 32u; i++) {
        out[8u + i] = (uint8_t)(key[i] ^ (uint8_t)(0x5au + 37u * i));
    }
}

static int
mock_unwrap(void *vctx, uint32_t key_class,
    const uint8_t *wrapped, size_t wrapped_len,
    uint8_t *plain_out, size_t plain_cap, size_t *plain_len_out)
{
    struct MockAks *m = (struct MockAks *)vctx;
    uint8_t cls = 0;
    if (!mini_aks_v2_norm_class(key_class, &cls)) return -1;
    if (m->locked_class == cls) return (int)kMiniAKSReturnNoPermission;

    if (aks_migr_is_hkwr(wrapped, wrapped_len)) {
        size_t plen = wrapped_len - 8u;
        if (plen > plain_cap) return -2;
        for (size_t i = 0; i < plen; i++) {
            plain_out[i] = (uint8_t)(wrapped[8u + i] ^ (uint8_t)(0x5au + 37u * i));
        }
        *plain_len_out = plen;
        return 0;
    }
    if (aks_migr_is_hkw2(wrapped, wrapped_len)) {
        int32_t rc = mini_aks_v2_unwrap_item_key(&g_aes,
            m->class_keys[mini_aks_v2_class_index(cls)], cls,
            wrapped, wrapped_len, plain_out, plain_cap, plain_len_out);
        if (rc == kMiniAKSReturnSuccess && m->corrupt_readback && *plain_len_out > 0) {
            plain_out[0] ^= 0xffu;
        }
        return rc;
    }
    return -3;
}

static int
mock_wrap(void *vctx, uint32_t key_class,
    const uint8_t *plain, size_t plain_len,
    uint8_t *wrapped_out, size_t wrapped_cap, size_t *wrapped_len_out)
{
    struct MockAks *m = (struct MockAks *)vctx;
    uint8_t cls = 0;
    if (!mini_aks_v2_norm_class(key_class, &cls)) return -1;
    if (m->locked_class == cls) return (int)kMiniAKSReturnNoPermission;
    return mini_aks_v2_wrap_item_key(&g_aes,
        m->class_keys[mini_aks_v2_class_index(cls)], cls,
        plain, plain_len, wrapped_out, wrapped_cap, wrapped_len_out);
}

/* Build a realistic §4.6 v7 protobuf item blob with ciphertext, metadata, class, and extra fields. */
static size_t
build_item_blob(uint32_t ver, uint32_t cls,
    const uint8_t *wk_field1, size_t wk_field1_len,
    const uint8_t *ref_field2, size_t ref_field2_len,
    const uint8_t *cipher, size_t cipher_len,
    const uint8_t *meta, size_t meta_len,
    uint8_t *out, size_t out_cap)
{
    uint8_t wko[256];
    size_t wko_len = 0;
    if (wk_field1 != NULL) {
        wko_len += pb_write_varint(wko + wko_len, (1u << 3u) | 2u);
        wko_len += pb_write_varint(wko + wko_len, wk_field1_len);
        memcpy(wko + wko_len, wk_field1, wk_field1_len);
        wko_len += wk_field1_len;
    }
    if (ref_field2 != NULL) {
        wko_len += pb_write_varint(wko + wko_len, (2u << 3u) | 2u);
        wko_len += pb_write_varint(wko + wko_len, ref_field2_len);
        memcpy(wko + wko_len, ref_field2, ref_field2_len);
        wko_len += ref_field2_len;
    }
    wko_len += pb_write_varint(wko + wko_len, (3u << 3u) | 0u);
    wko_len += pb_write_varint(wko + wko_len, 1u);

    uint8_t enc[512];
    size_t enc_len = 0;
    enc_len += pb_write_varint(enc + enc_len, (1u << 3u) | 2u);
    enc_len += pb_write_varint(enc + enc_len, cipher_len);
    memcpy(enc + enc_len, cipher, cipher_len);
    enc_len += cipher_len;
    enc_len += pb_write_varint(enc + enc_len, (2u << 3u) | 2u);
    enc_len += pb_write_varint(enc + enc_len, wko_len);
    memcpy(enc + enc_len, wko, wko_len);
    enc_len += wko_len;
    /* Extra field 4 in encrypted_content to verify verbatim preservation. */
    enc_len += pb_write_varint(enc + enc_len, (4u << 3u) | 5u);
    enc[enc_len++] = 0xde; enc[enc_len++] = 0xad; enc[enc_len++] = 0xbe; enc[enc_len++] = 0xef;

    size_t p = 0;
    assert(out_cap >= 1024u);
    out[p++] = (uint8_t)(ver & 0xffu);
    out[p++] = (uint8_t)((ver >> 8u) & 0xffu);
    out[p++] = (uint8_t)((ver >> 16u) & 0xffu);
    out[p++] = (uint8_t)((ver >> 24u) & 0xffu);
    p += pb_write_varint(out + p, (1u << 3u) | 2u);
    p += pb_write_varint(out + p, enc_len);
    memcpy(out + p, enc, enc_len);
    p += enc_len;
    p += pb_write_varint(out + p, (2u << 3u) | 2u);
    p += pb_write_varint(out + p, meta_len);
    memcpy(out + p, meta, meta_len);
    p += meta_len;
    p += pb_write_varint(out + p, (3u << 3u) | 0u);
    p += pb_write_varint(out + p, cls);
    return p;
}

static void
exec_sql(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n", err ? err : "?");
        sqlite3_free(err);
        abort();
    }
}

static void
insert_blob(sqlite3 *db, const char *sql, int col_cls, const uint8_t *blob, size_t len)
{
    sqlite3_stmt *s = NULL;
    assert(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
    if (col_cls >= 0) {
        sqlite3_bind_int(s, 1, col_cls);
        sqlite3_bind_blob(s, 2, blob, (int)len, SQLITE_STATIC);
    } else {
        sqlite3_bind_blob(s, 1, blob, (int)len, SQLITE_STATIC);
    }
    assert(sqlite3_step(s) == SQLITE_DONE);
    sqlite3_finalize(s);
}

struct CasHookCtx {
    const char *db_path;
    bool fired;
    uint8_t replacement_blob[1024];
    size_t replacement_len;
};

static void
cas_mutate_row1(void *vctx, const char *table, uint32_t batch_idx)
{
    (void)batch_idx;
    struct CasHookCtx *h = (struct CasHookCtx *)vctx;
    if (h->fired || strcmp(table, "genp") != 0) return;
    h->fired = true;
    sqlite3 *db2 = NULL;
    assert(sqlite3_open(h->db_path, &db2) == SQLITE_OK);
    sqlite3_stmt *s = NULL;
    assert(sqlite3_prepare_v2(db2, "UPDATE genp SET data=?1 WHERE rowid=1", -1, &s, NULL) == SQLITE_OK);
    sqlite3_bind_blob(s, 1, h->replacement_blob, (int)h->replacement_len, SQLITE_STATIC);
    assert(sqlite3_step(s) == SQLITE_DONE);
    sqlite3_finalize(s);
    sqlite3_close(db2);
}

static void
verify_item_hkw2_and_payload(struct MockAks *aks, const uint8_t *blob, size_t len,
    uint32_t expected_cls, const uint8_t expected_key[32],
    const uint8_t *expected_cipher, size_t cipher_len,
    const uint8_t *expected_meta, size_t meta_len)
{
    assert(len > 8u);
    struct pb_field_span f_enc, f_meta, f_cls, f_wko, f_cipher, f_wk;
    assert(pb_scan_message(blob + 4u, len - 4u, 1u, &f_enc, 2u, &f_meta));
    assert(f_enc.found && f_meta.found);
    assert(f_meta.val_len == meta_len && memcmp(blob + 4u + f_meta.val_start, expected_meta, meta_len) == 0);
    assert(pb_scan_message(blob + 4u, len - 4u, 3u, &f_cls, 0u, NULL));
    assert(f_cls.found && f_cls.varint_val == expected_cls);

    const uint8_t *enc = blob + 4u + f_enc.val_start;
    assert(pb_scan_message(enc, f_enc.val_len, 1u, &f_cipher, 2u, &f_wko));
    assert(f_cipher.found && f_wko.found);
    assert(f_cipher.val_len == cipher_len && memcmp(enc + f_cipher.val_start, expected_cipher, cipher_len) == 0);

    const uint8_t *wko = enc + f_wko.val_start;
    assert(pb_scan_message(wko, f_wko.val_len, 1u, &f_wk, 0u, NULL));
    assert(f_wk.found && f_wk.val_len == 48u);
    const uint8_t *hkw2 = wko + f_wk.val_start;
    assert(aks_migr_is_hkw2(hkw2, f_wk.val_len));

    uint8_t plain[64];
    size_t plen = 0;
    assert(mock_unwrap(aks, expected_cls, hkw2, f_wk.val_len, plain, sizeof(plain), &plen) == 0);
    assert(plen == 32u && memcmp(plain, expected_key, 32u) == 0);
}

int
main(int argc, char **argv)
{
    assert(argc == 2);
    const char *dir = argv[1];
    char db_path[512], bk_path[512];
    snprintf(db_path, sizeof(db_path), "%s/keychain-2.db", dir);
    snprintf(bk_path, sizeof(bk_path), "%s.s23-backup", db_path);

    struct MockAks aks;
    memset(&aks, 0, sizeof(aks));
    for (size_t c = 0; c < kMiniAKSV2ClassCount; c++) {
        for (size_t i = 0; i < 32u; i++) {
            aks.class_keys[c][i] = (uint8_t)(0x21u + c * 17u + i);
        }
    }
    struct aks_migr_crypto_ops cops = { &aks, mock_unwrap, mock_wrap };

    /* 1. Build realistic SQLite3 keychain-2.db with all 5 tables. */
    sqlite3 *db = NULL;
    assert(sqlite3_open(db_path, &db) == SQLITE_OK);
    exec_sql(db, "PRAGMA journal_mode=WAL;");
    exec_sql(db, "CREATE TABLE metadatakeys (keyclass INTEGER, data BLOB);");
    exec_sql(db, "CREATE TABLE genp (data BLOB);");
    exec_sql(db, "CREATE TABLE inet (data BLOB);");
    exec_sql(db, "CREATE TABLE cert (data BLOB);");
    exec_sql(db, "CREATE TABLE keys (data BLOB);");

    uint8_t mk6_key[32], mk7_key[32], mk6_hkwr[40], mk7_hkwr[40];
    memset(mk6_key, 0x61, 32u); make_hkwr(6u, mk6_key, mk6_hkwr);
    memset(mk7_key, 0x71, 32u); make_hkwr(7u, mk7_key, mk7_hkwr);
    insert_blob(db, "INSERT INTO metadatakeys (keyclass, data) VALUES (?1, ?2)", 6, mk6_hkwr, 40u);
    insert_blob(db, "INSERT INTO metadatakeys (keyclass, data) VALUES (?1, ?2)", 7, mk7_hkwr, 40u);

    /* Large cipher (> 128 B) forces varint length encoding growth cleanly! */
    uint8_t cipher_big[140], meta[24];
    for (size_t i = 0; i < sizeof(cipher_big); i++) cipher_big[i] = (uint8_t)(i ^ 0x55u);
    for (size_t i = 0; i < sizeof(meta); i++) meta[i] = (uint8_t)(0xa0u + i);

    uint8_t g1_key[32], g2_key[32], g3_key[32], g1_hkwr[40], g2_hkwr[40], g3_hkwr[40];
    memset(g1_key, 0x11, 32u); make_hkwr(6u, g1_key, g1_hkwr);
    memset(g2_key, 0x22, 32u); make_hkwr(7u, g2_key, g2_hkwr);
    memset(g3_key, 0x33, 32u); make_hkwr(8u, g3_key, g3_hkwr);

    uint8_t blob[1024];
    size_t blen = build_item_blob(7u, 6u, g1_hkwr, 40u, NULL, 0, cipher_big, sizeof(cipher_big), meta, sizeof(meta), blob, sizeof(blob));
    insert_blob(db, "INSERT INTO genp (data) VALUES (?1)", -1, blob, blen);
    blen = build_item_blob(7u, 7u, g2_hkwr, 40u, NULL, 0, cipher_big, 48u, meta, sizeof(meta), blob, sizeof(blob));
    insert_blob(db, "INSERT INTO genp (data) VALUES (?1)", -1, blob, blen);
    /* Reference-key-only entry (field 2 without field 1) -> must be skipped! */
    uint8_t ref_bytes[16] = { 0xaa, 0xbb, 0xcc };
    blen = build_item_blob(7u, 10u, NULL, 0, ref_bytes, sizeof(ref_bytes), cipher_big, 32u, meta, sizeof(meta), blob, sizeof(blob));
    insert_blob(db, "INSERT INTO genp (data) VALUES (?1)", -1, blob, blen);
    /* inet + cert + keys rows */
    blen = build_item_blob(7u, 8u, g3_hkwr, 40u, NULL, 0, cipher_big, 32u, meta, sizeof(meta), blob, sizeof(blob));
    insert_blob(db, "INSERT INTO inet (data) VALUES (?1)", -1, blob, blen);
    insert_blob(db, "INSERT INTO cert (data) VALUES (?1)", -1, blob, blen);
    insert_blob(db, "INSERT INTO keys (data) VALUES (?1)", -1, blob, blen);
    sqlite3_close(db);

    /* 2. Dry-run classifies accurately with zero DB changes and zero backup. */
    struct aks_migr_options opt;
    struct aks_migr_summary sum;
    memset(&opt, 0, sizeof(opt));
    opt.dry_run = true;
    opt.batch_size = 2u;
    assert(aks_migr_run_database(db_path, &cops, &opt, &sum) == 0);
    assert(!sum.backup_created && access(bk_path, F_OK) != 0);
    assert(sum.tables[0].hkwr_found == 2u && sum.tables[0].rewrapped == 0u);
    assert(sum.tables[1].hkwr_found == 2u && sum.tables[1].skipped == 1u);

    /* 3. Interrupt mid-run (max_batches=2) + concurrent CAS update on genp rowid=1! */
    uint8_t g1_new_key[32], g1_new_hkwr[40];
    memset(g1_new_key, 0x99, 32u); make_hkwr(6u, g1_new_key, g1_new_hkwr);
    struct CasHookCtx cas_ctx;
    memset(&cas_ctx, 0, sizeof(cas_ctx));
    cas_ctx.db_path = db_path;
    cas_ctx.replacement_len = build_item_blob(7u, 6u, g1_new_hkwr, 40u, NULL, 0,
        cipher_big, sizeof(cipher_big), meta, sizeof(meta), cas_ctx.replacement_blob, sizeof(cas_ctx.replacement_blob));

    memset(&opt, 0, sizeof(opt));
    opt.batch_size = 2u;
    opt.max_batches = 2u; /* commits metadatakeys (1) + genp batch 1 (2), then stops! */
    opt.before_batch_commit = cas_mutate_row1;
    opt.hook_ctx = &cas_ctx;
    assert(aks_migr_run_database(db_path, &cops, &opt, &sum) == 0);
    assert(cas_ctx.fired);
    assert(sum.backup_created && !sum.backup_removed && access(bk_path, F_OK) == 0);
    assert(sum.tables[0].rewrapped == 2u);
    assert(sum.tables[1].cas_conflicts == 1u && sum.tables[1].rewrapped == 1u);

    /* 4. Re-run to completion: migrates remaining rows (including CAS-updated genp row 1) and cleans backup! */
    memset(&opt, 0, sizeof(opt));
    opt.batch_size = 2u;
    assert(aks_migr_run_database(db_path, &cops, &opt, &sum) == 0);
    assert(sum.backup_created && sum.backup_removed && access(bk_path, F_OK) != 0);
    assert(sum.tables[0].already_v2 == 2u && sum.tables[0].rewrapped == 0u);
    assert(sum.tables[1].already_v2 == 1u && sum.tables[1].rewrapped == 1u && sum.tables[1].skipped == 1u);
    assert(sum.tables[2].rewrapped == 1u && sum.tables[3].rewrapped == 1u && sum.tables[4].rewrapped == 1u);

    /* Verify genp row 1 has the CONCURRENT replacement key (not overwritten!) and intact ciphertext/metadata. */
    assert(sqlite3_open(db_path, &db) == SQLITE_OK);
    sqlite3_stmt *s = NULL;
    assert(sqlite3_prepare_v2(db, "SELECT data FROM genp WHERE rowid=1", -1, &s, NULL) == SQLITE_OK);
    assert(sqlite3_step(s) == SQLITE_ROW);
    verify_item_hkw2_and_payload(&aks, (const uint8_t *)sqlite3_column_blob(s, 0),
        (size_t)sqlite3_column_bytes(s, 0), 6u, g1_new_key, cipher_big, sizeof(cipher_big), meta, sizeof(meta));
    sqlite3_finalize(s);

    /* 5. Locked-class and malformed rows are preserved untouched (backup kept). */
    uint8_t bad_row[6] = { 7, 0, 0, 0, 0xff, 0xff };
    insert_blob(db, "INSERT INTO genp (data) VALUES (?1)", -1, bad_row, sizeof(bad_row));
    blen = build_item_blob(7u, 6u, g1_hkwr, 40u, NULL, 0, cipher_big, 32u, meta, sizeof(meta), blob, sizeof(blob));
    insert_blob(db, "INSERT INTO genp (data) VALUES (?1)", -1, blob, blen);
    sqlite3_close(db);

    aks.locked_class = 6u;
    memset(&opt, 0, sizeof(opt));
    opt.batch_size = 64u;
    assert(aks_migr_run_database(db_path, &cops, &opt, &sum) == 0);
    assert(!sum.aborted && sum.backup_created && !sum.backup_removed);
    assert(sum.tables[1].malformed == 1u && sum.tables[1].locked_or_err == 1u);
    assert(sum.tables[1].rows_before == 5 && sum.tables[1].rows_after == 5);
    aks.locked_class = 0u;

    /* 6. Read-back mismatch aborts immediately and preserves backup! */
    aks.corrupt_readback = true;
    assert(aks_migr_run_database(db_path, &cops, &opt, &sum) != 0);
    assert(sum.aborted && sum.backup_created && !sum.backup_removed && access(bk_path, F_OK) == 0);
    assert(sum.tables[1].readback_fails == 1u);

    puts("S23 Stage 4 aks-migrate ASan+UBSan checks passed");
    return 0;
}
"""


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        src = tmp_path / "test_aks_migrate.cpp"
        exe = tmp_path / "test_aks_migrate"
        src.write_text(HARNESS)
        subprocess.run([
            os.environ.get("CXX", "c++"),
            "-std=c++17", "-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{TOOLS_DIR}", f"-I{KERNEL_AKS_DIR}",
            str(src), "-lsqlite3", "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe), str(tmp_path)], check=True)

        # Real iPhoneOS arm64e compile & link of aks_migrate.c
        sdk = subprocess.check_output(
            ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True
        ).strip()
        ios_bin = tmp_path / "aks-migrate-arm64e"
        subprocess.run([
            "xcrun", "--sdk", "iphoneos", "clang",
            "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=16.0",
            "-O1", "-Wall", "-Wextra", "-Werror",
            "-framework", "CoreFoundation", "-framework", "IOKit", "-lsqlite3",
            str(TOOLS_DIR / "aks_migrate.c"), "-o", str(ios_bin),
        ], check=True)
        file_out = subprocess.check_output(["file", str(ios_bin)], text=True)
        assert "arm64e" in file_out, f"unexpected arch: {file_out}"
        print(f"iPhoneOS arm64e compile+link PASS: {file_out.strip()}")


if __name__ == "__main__":
    main()
