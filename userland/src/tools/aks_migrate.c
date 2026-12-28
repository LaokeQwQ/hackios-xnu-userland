/*
 * aks-migrate: S23 Stage 4 (D8) standalone in-place keychain-2.db HKwr -> HKw2
 * re-wrapping CLI for REDMI K90 (iOS 26 / HackiOS).
 *
 * Usage:
 *   aks-migrate [--db <path>] [--dry-run] [--keep-backup] [--batch-size <N>]
 *
 * Requires kernel S23 Stage 3 v2 keybag active (kern.annibale.aks_v2_status:
 * active=1 unavail=0) and device unlocked after first unlock.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#include "aks_migrate_core.h"

enum {
	kAKSSelectorWrapKey   = 0x0a,
	kAKSSelectorUnwrapKey = 0x0b,
};

struct aks_iokit_ctx {
	io_connect_t conn;
};

static bool
check_kernel_v2_active(char *status_buf, size_t status_cap)
{
	size_t len = status_cap;
	memset(status_buf, 0, status_cap);
	if (sysctlbyname("kern.annibale.aks_v2_status", status_buf, &len, NULL, 0) != 0) {
		return false;
	}
	status_buf[status_cap - 1u] = '\0';
	return strstr(status_buf, "active=1") != NULL && strstr(status_buf, "unavail=0") != NULL;
}

static int
aks_iokit_unwrap(void *vctx, uint32_t key_class,
    const uint8_t *wrapped, size_t wrapped_len,
    uint8_t *plain_out, size_t plain_cap, size_t *plain_len_out)
{
	struct aks_iokit_ctx *ctx = (struct aks_iokit_ctx *)vctx;
	uint64_t in_scalars[2] = { 0ULL, (uint64_t)key_class };
	size_t out_sz = plain_cap;
	kern_return_t kr = IOConnectCallMethod(ctx->conn, kAKSSelectorUnwrapKey,
	    in_scalars, 2u, wrapped, wrapped_len,
	    NULL, NULL, plain_out, &out_sz);
	if (kr != KERN_SUCCESS) {
		aks_migr_zero(plain_out, plain_cap);
		*plain_len_out = 0u;
		return (int)kr;
	}
	*plain_len_out = out_sz;
	return 0;
}

static int
aks_iokit_wrap(void *vctx, uint32_t key_class,
    const uint8_t *plain, size_t plain_len,
    uint8_t *wrapped_out, size_t wrapped_cap, size_t *wrapped_len_out)
{
	struct aks_iokit_ctx *ctx = (struct aks_iokit_ctx *)vctx;
	uint64_t in_scalars[2] = { 0ULL, (uint64_t)key_class };
	uint64_t out_scalars[1] = { 0ULL };
	uint32_t out_sc_cnt = 1u;
	size_t out_sz = wrapped_cap;
	kern_return_t kr = IOConnectCallMethod(ctx->conn, kAKSSelectorWrapKey,
	    in_scalars, 2u, plain, plain_len,
	    out_scalars, &out_sc_cnt, wrapped_out, &out_sz);
	if (kr != KERN_SUCCESS) {
		aks_migr_zero(wrapped_out, wrapped_cap);
		*wrapped_len_out = 0u;
		return (int)kr;
	}
	*wrapped_len_out = out_sz;
	return 0;
}

static void
usage(const char *prog)
{
	fprintf(stderr,
	    "usage: %s [--db <path>] [--dry-run] [--keep-backup] [--batch-size <1..256>]\n",
	    prog);
}

int
main(int argc, char **argv)
{
	const char *db_path = "/private/var/Keychains/keychain-2.db";
	struct aks_migr_options opt;
	memset(&opt, 0, sizeof(opt));
	opt.batch_size = AKS_MIGR_DEFAULT_BATCH;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
			db_path = argv[++i];
		} else if (strcmp(argv[i], "--dry-run") == 0) {
			opt.dry_run = true;
		} else if (strcmp(argv[i], "--keep-backup") == 0) {
			opt.keep_backup = true;
		} else if (strcmp(argv[i], "--batch-size") == 0 && i + 1 < argc) {
			long v = strtol(argv[++i], NULL, 10);
			if (v < 1 || v > (long)AKS_MIGR_MAX_BATCH) {
				usage(argv[0]);
				return 2;
			}
			opt.batch_size = (uint32_t)v;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 2;
		}
	}

	char status_buf[256];
	if (!check_kernel_v2_active(status_buf, sizeof(status_buf))) {
		fprintf(stderr, "aks-migrate: kernel AKS v2 is not active (%s)\n",
		    status_buf[0] ? status_buf : "sysctl unavailable");
		return 1;
	}

	struct aks_iokit_ctx ioctx = { .conn = IO_OBJECT_NULL };
	if (!opt.dry_run) {
		io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
		    IOServiceMatching("AppleKeyStore"));
		if (svc == IO_OBJECT_NULL) {
			fprintf(stderr, "aks-migrate: AppleKeyStore service not found\n");
			return 1;
		}
		kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0u, &ioctx.conn);
		IOObjectRelease(svc);
		if (kr != KERN_SUCCESS || ioctx.conn == IO_OBJECT_NULL) {
			fprintf(stderr, "aks-migrate: IOServiceOpen(AppleKeyStore) failed: 0x%x\n",
			    (unsigned)kr);
			return 1;
		}
	}

	struct aks_migr_crypto_ops cops = {
		.ctx = &ioctx,
		.unwrap_key = aks_iokit_unwrap,
		.wrap_key = aks_iokit_wrap,
	};
	struct aks_migr_summary sum;
	int rc = aks_migr_run_database(db_path, &cops, &opt, &sum);

	if (ioctx.conn != IO_OBJECT_NULL) {
		IOServiceClose(ioctx.conn);
	}

	printf("aks-migrate: mode=%s db=%s rc=%d aborted=%u backup=%s\n",
	    opt.dry_run ? "dry-run" : "apply",
	    db_path, rc, sum.aborted ? 1u : 0u,
	    !sum.backup_created ? "none" : (sum.backup_removed ? "cleaned" : "kept"));
	for (size_t i = 0u; i < 5u; i++) {
		const struct aks_migr_table_stats *ts = &sum.tables[i];
		if (!ts->present) {
			continue;
		}
		printf("  %-13s rows=%lld->%lld scanned=%llu hkwr=%llu rewrapped=%llu "
		    "hkw2=%llu skip=%llu mal=%llu err=%llu cas=%llu rbfail=%llu\n",
		    ts->name, (long long)ts->rows_before, (long long)ts->rows_after,
		    (unsigned long long)ts->scanned, (unsigned long long)ts->hkwr_found,
		    (unsigned long long)ts->rewrapped, (unsigned long long)ts->already_v2,
		    (unsigned long long)ts->skipped, (unsigned long long)ts->malformed,
		    (unsigned long long)ts->locked_or_err, (unsigned long long)ts->cas_conflicts,
		    (unsigned long long)ts->readback_fails);
	}
	return (rc == 0 && !sum.aborted) ? 0 : 1;
}
