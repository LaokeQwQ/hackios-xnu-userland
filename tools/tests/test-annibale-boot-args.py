#!/usr/bin/env python3
"""Host regression tests for annibale_read_boot_args() in userland/src/annibale_boot_args.h."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HEADER = ROOT / "userland/src/annibale_boot_args.h"


def main():
    header = HEADER.read_text()
    source = r'''
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int annibale_err = 0;
static int legacy_err = 0;
static const char *annibale_value = "";
static const char *legacy_value = "";
static int annibale_calls = 0;
static int legacy_calls = 0;
static size_t legacy_seen_size = 0;

static int fake_sysctlbyname(const char *name, void *old, size_t *oldlen, void *newp, size_t newlen) {
    assert(old && oldlen && !newp && !newlen);
    if (strcmp(name, "kern.annibale.bootargs") == 0) {
        annibale_calls++;
        if (annibale_err != 0) {
            errno = annibale_err;
            *oldlen = 0;
            return -1;
        }
        size_t n = strlen(annibale_value) + 1;
        if (n > *oldlen) {
            errno = ENOMEM;
            return -1;
        }
        memcpy(old, annibale_value, n);
        *oldlen = n;
        return 0;
    }
    if (strcmp(name, "kern.bootargs") == 0) {
        legacy_calls++;
        legacy_seen_size = *oldlen;
        if (legacy_err != 0) {
            errno = legacy_err;
            return -1;
        }
        size_t n = strlen(legacy_value) + 1;
        if (n > *oldlen) {
            errno = ENOMEM;
            return -1;
        }
        memcpy(old, legacy_value, n);
        *oldlen = n;
        return 0;
    }
    assert(0 && "unexpected sysctl name");
    return -1;
}
#define sysctlbyname fake_sysctlbyname
''' + header + r'''

int main(void) {
    annibale_boot_args buf;

    /* 1. Full 4095-byte command line comes from kern.annibale.bootargs without touching kern.bootargs. */
    char long_line[4096];
    memset(long_line, 'x', 4095);
    long_line[4095] = '\0';
    memcpy(long_line + 4070, " root_apfs=ufs_darwin", 21);
    annibale_err = 0;
    annibale_value = long_line;
    annibale_calls = legacy_calls = 0;
    memset(buf, 'Z', sizeof(buf));
    assert(annibale_read_boot_args(buf) == 0);
    assert(annibale_calls == 1 && legacy_calls == 0);
    assert(strcmp(buf, long_line) == 0);

    /* 2. Missing kern.annibale.bootargs falls back to kern.bootargs with restored buffer size. */
    annibale_err = ENOENT;
    legacy_err = 0;
    legacy_value = "debug=0x8 cpus=1";
    annibale_calls = legacy_calls = 0;
    legacy_seen_size = 0;
    memset(buf, 'Z', sizeof(buf));
    assert(annibale_read_boot_args(buf) == 0);
    assert(annibale_calls == 1 && legacy_calls == 1);
    assert(legacy_seen_size == sizeof(annibale_boot_args));
    assert(strcmp(buf, legacy_value) == 0);

    /* 3. Failure of both clears args[0] and returns error. */
    annibale_err = ENOENT;
    legacy_err = EPERM;
    memset(buf, 'Z', sizeof(buf));
    assert(annibale_read_boot_args(buf) == -1);
    assert(buf[0] == '\0');

    puts("PASS: annibale_read_boot_args reads kern.annibale.bootargs and falls back cleanly");
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="annibale-boot-args-") as directory:
        cfile = Path(directory) / "test.c"
        binary = Path(directory) / "test"
        cfile.write_text(source)
        subprocess.run(
            ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
             str(cfile), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()
