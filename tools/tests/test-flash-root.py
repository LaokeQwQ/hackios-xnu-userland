#!/usr/bin/env python3
"""Exercise stage0, flash_root and PID 1 diagnostics with simulated syscalls.

Requires Python 3 and a host C compiler (CC, or clang). The harness supplies
mounts, exec, the diagnostic sysctl and reboot. Run from any working directory.
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile

HEADER = r'''

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define MNT_RDONLY 1
#define MNT_UNION 2
enum scenario_id {
    SINGLE_CONTAINER,
    THREE_CONTAINERS,
    MISSING_CRYPTEX,
    BIND_FAILURE,
    XPC_FAILURE,
    SWITCH_FAILURE,
    ROOT_FAILURE,
    HELPER_FAILURE,
    GROUP_FAILURE,
    SCENARIO_COUNT,
    STAGE_MOUNT, STAGE_BIND, STAGE_FLASH, STAGE_RAM_MISSING, STAGE_EXEC
};
static int scenario, switches, binds, xpc_bound, synths, cryptexes;
static char created[12][128];
static int reported, execs, halts, pid = 1;
static char messages[3][81];
static const char *script;
static int read_error;
static void expect(int index, const char *stage, int number) {
    char wanted[81];
    snprintf(wanted, sizeof(wanted), "boot failure %s=%d", stage, number);
    assert(reported > index && !strcmp(messages[index], wanted));
}
static int fake_lstat(const char *p, struct stat *s) {
    memset(s, 0, sizeof(*s));
    s->st_mode = S_IFDIR;
    if (((scenario == STAGE_FLASH || scenario == STAGE_RAM_MISSING) && !strcmp(p, "/System/Library/xpc")) ||
        (scenario == STAGE_RAM_MISSING && !strcmp(p, "/flash"))) {
        errno = ENOENT;
        return -1;
    }
    if (scenario == GROUP_FAILURE && !strcmp(p, "/flash/private/preboot")) s->st_mode = S_IFREG;
    if (!strcmp(p, "/fw") || !strcmp(p, "/jb-bin") || strstr(p, "AnnibaleMetal.bundle")) {
        errno = ENOENT;
        return -1;
    }
    if (strstr(p, "/System/Cryptexes/") && scenario == MISSING_CRYPTEX) {
        errno = ENOENT;
        return -1;
    }
    if (strstr(p, "NanoLaunchDaemons") || strstr(p, "LaunchAngels")) {
        for (int i = 0; i < synths; i++)
            if (!strcmp(p, created[i]))
                return 0;
        errno = ENOENT;
        return -1;
    }
    return 0;
}
static int fake_mount(const char *type, const char *to, int flags, void *data) {
    (void)flags;
    if (scenario >= STAGE_MOUNT) {
        if (!strcmp(to, "/System/Library/xpc")) {
            xpc_bound++;
            if (scenario == STAGE_FLASH || scenario == STAGE_RAM_MISSING) {
                errno = ENOENT;
                return -1;
            }
        }
        int fail = !strcmp(type, "apfs") ? scenario == STAGE_MOUNT : scenario == STAGE_BIND;
        errno = fail ? EACCES : 0;
        return fail ? -1 : 0;
    }
    if (!strcmp(type, "apfs")) {
        if (!strcmp(to, "/flash")) {
            if (scenario == ROOT_FAILURE) {
                errno = EIO;
                return -1;
            }
            return 0;
        }
        if (scenario == THREE_CONTAINERS && strstr((char *)data, "ufs_darwin")) {
            cryptexes++;
            return 0;
        }
        errno = EINVAL;
        return -1;
    }
    binds++;
    if (strstr(to, "/xpc"))
        xpc_bound++;
    if (scenario == XPC_FAILURE && !strcmp(to, "/flash/System/Library/xpc")) {
        errno = ENOENT;
        return -1;
    }
    if ((scenario == BIND_FAILURE && strstr(to, "NanoLaunchDaemons")) ||
        (scenario == GROUP_FAILURE && (strstr(to, "LaunchDaemons") || strstr(to, "VideoEncoders")))) {
        errno = EIO;
        return -1;
    }
    if (scenario == HELPER_FAILURE && !strcmp(to, "/annibale")) {
        errno = EIO;
        return -1;
    }
    struct stat st;
    if (fake_lstat(to, &st))
        return -1;
    return 0;
}
static int fake_sysctl(const char *name, void *a, size_t *b, void *data, size_t n) {
    if (!strcmp(name, "kern.annibale.say")) {
        assert(!a && !b && n && n <= 80 && reported < 3 && !memchr(data, 0, n));
        memcpy(messages[reported], data, n);
        messages[reported++][n] = 0;
        errno = EPERM;  /* Missing diagnostic support must not change startup or its errno. */
        return -1;
    }
    if (!strcmp(name, "kern.apfs_synthetic")) {
        assert(synths < 12);
        strcpy(created[synths++], data);
        return 0;
    }
    if (!strcmp(name, "kern.annibale_switch_root")) {
        switches++;
        if (scenario == SWITCH_FAILURE) {
            errno = EIO;
            return -1;
        }
        return 0;
    }
    return -1;
}
static int fake_open(const char *p, int f, ...) {
    (void)f;
    if (!strcmp(p, "/dev/console")) return 3;
    if (script && !strcmp(p, "/test-rc")) return 4;
    errno = ENOENT;
    return -1;
}
static ssize_t fake_read(int fd, void *buf, size_t n) {
    assert(fd == 4);
    if (read_error) { errno = read_error; return -1; }
    size_t len = strlen(script);
    assert(len <= n);
    memcpy(buf, script, len);
    script += len;
    return len;
}
static int fake_exec(void) {
    ++execs;
    errno = scenario == STAGE_FLASH ? EACCES : ENOEXEC;
    return -1;
}
static int fake_halt(int flags) { assert(flags == 8); ++halts; return -1; }
static ssize_t fake_entries(int f, char *b, size_t n, off_t *p) {
    (void)f;
    (void)b;
    (void)n;
    (void)p;
    return 0;
}
static int fake_chdir(const char *p) {
    (void)p;
    return 0;
}
static int os_cryptex_grafted;
static int fake_fsctl(const char *path, unsigned long op, void *data, unsigned options) {
    (void)path;
    (void)op;
    (void)data;
    (void)options;
    errno = ENOTTY;
    return -1;
}
#define fsctl fake_fsctl
#define lstat fake_lstat
#define stat(p, s) fake_lstat(p, s)
#define mount fake_mount
#define sysctlbyname fake_sysctl
#define open fake_open
#define read fake_read
#define close(fd) ((void)(fd))
#define dup2(...) ((void)0)
#define execve(path, argv, envp) ((void)(path), (void)(argv), (void)(envp), fake_exec())
#define getpid() pid
#define reboot fake_halt
#define fork() (abort(), -1)
#define wait4(...) (abort(), -1)
#define _exit(status) abort()
#define usleep(...) abort()
#define getdirentries fake_entries
#define chdir fake_chdir
'''
TEST_MAIN = r'''

int main(void) {
    errno = EIO;
    BOOT_ERRNO("test", errno);
    assert(errno == EIO);
    expect(0, "test errno", EIO);
    for (scenario = STAGE_MOUNT; scenario <= STAGE_EXEC; ++scenario) {
        reported = execs = halts = xpc_bound = 0;
        assert(stage0(0, NULL, NULL) == 1 && halts == 1);
        assert(execs == (scenario != STAGE_MOUNT));
        assert(xpc_bound == (scenario != STAGE_MOUNT && scenario != STAGE_FLASH));
        if (scenario == STAGE_BIND) {
            assert(reported == 3);
            expect(0, "stage0.jobs errno", EACCES);
            expect(1, "stage0.xpc errno", EACCES);
        } else if (scenario == STAGE_RAM_MISSING) {
            assert(reported == 2);
            expect(0, "stage0.xpc errno", ENOENT);
        } else {
            assert(reported == 1);
        }
        if (scenario == STAGE_MOUNT) expect(0, "stage0.mount errno", EACCES);
        else expect(reported-1, "stage0.exec errno", scenario == STAGE_FLASH ? EACCES : ENOEXEC);
    }
    base = "/annibale";
    for (scenario = SINGLE_CONTAINER; scenario < SCENARIO_COUNT; scenario++) {
        reported = 0;
        checks = failures = flash_root_mode = switches = binds = xpc_bound = synths = cryptexes = 0;
        int ok = flash_root("ufs_darwin");
        assert(ok == (scenario == SINGLE_CONTAINER || scenario == THREE_CONTAINERS));
        assert(flash_root_mode == ok);
        int expected = ok ? 0 : 1;
        if (scenario == MISSING_CRYPTEX) expected = 2;
        if (scenario == GROUP_FAILURE) {
            expected = 3;
            assert(!switches);
            expect(0, "init.flash.prepare failures", 1);
            expect(1, "init.flash.jobs failures", 2);
            expect(2, "init.flash.bundles failures", 1);
        }
        assert(reported == expected);
        if (scenario == ROOT_FAILURE) expect(0, "init.flash.mount errno", EIO);
        if (scenario == BIND_FAILURE || scenario == XPC_FAILURE) {
            expect(0, "init.flash.jobs failures", 1);
            assert(!switches);
        }
        if (scenario == SWITCH_FAILURE) expect(0, "init.flash.switch errno", EIO);
        if (scenario == MISSING_CRYPTEX) {
            expect(0, "init.flash.cryptex.os errno", EINVAL);
            expect(1, "init.flash.cryptex.app errno", EINVAL);
        }
        if (scenario == HELPER_FAILURE) expect(0, "init.flash.rebind failures", 1);
        if (scenario != ROOT_FAILURE)
            assert(xpc_bound == 1);
        if (scenario == SINGLE_CONTAINER || scenario == THREE_CONTAINERS)
            assert(synths == 2);
        if (scenario == THREE_CONTAINERS)
            assert(cryptexes == 2);
        if (scenario == ROOT_FAILURE)
            assert(switches == 0);
    }
    reported = 0;
    run_rc("/test-rc");
    expect(0, "init.rc.open errno", ENOENT);
    script = ""; read_error = EIO;
    run_rc("/test-rc");
    expect(1, "init.rc.read errno", EIO);
    script = "# no commands\n  \n"; read_error = 0;
    run_rc("/test-rc");
    expect(2, "init.rc.empty failures", 1);
    reported = execs = 0;
    script = "exec /test-one arg\nexec /test-two\n";
    run_rc("/test-rc");
    assert(execs == 2 && reported == 1);
    expect(0, "init.rc.exec errno", ENOEXEC);
    reported = 0;
    script = "sleep 0\n";
    run_rc("/test-rc");
    pid = 2; script = "exec /test-job\n";
    run_rc("/test-rc");
    assert(execs == 3 && !reported);
    puts("PASS: stage0, nine flash_root scenarios and bounded PID 1 failure reports");
}
'''


def main():
    root = Path(__file__).resolve().parents[2]
    boot_args_header = (root / "userland/src/annibale_boot_args.h").read_text()
    boot = root / "userland/src/boot"
    diagnostics = (boot / "boot_failure.h").read_text()
    stage0 = (boot / "stage0.c").read_text().split('#include "boot_failure.h"')[1].replace('main(', 'stage0(')
    source = (root / "userland/src/boot/init.c").read_text()
    # Compile the current implementation, including its check() failure accounting.
    start = source.index("#define PATTERN_SIZE")
    end = source.index("/* Same formula as build.sh", start)
    mounts = (root / "userland/src/boot/init_mount.inc").read_text()
    mount_start = mounts.index("struct apfs_graft_req {")
    mount_end = mounts.index("\n}\n", mounts.index("static int\nflash_root(const char *dev)")) + 3
    read_config = mounts[mounts.index("static ssize_t\nread_config("):mounts.index("static ssize_t\nread_whole(")]
    rc = source[source.index("static int\nrun_command("):source.index("static void\nsetup_disk_dev_nodes(")]
    compiler = shlex.split(os.environ.get("CC", "clang"))
    with tempfile.TemporaryDirectory(prefix="flash-root-test-") as temp:
        directory = Path(temp)
        c_file = directory / "flash-root.c"
        binary = directory / "flash-root-test"
        c_file.write_text(HEADER + boot_args_header + diagnostics + stage0 + source[start:end]
                          + mounts[mount_start:mount_end] + read_config + rc + TEST_MAIN)
        subprocess.run(compiler + ["-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                                   str(c_file), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()
