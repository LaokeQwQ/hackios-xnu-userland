#!/usr/bin/env python3
"""Exercise init's actual data-volume mount and subsequent startup control flow.

Host stubs record filesystem/process calls; no volume is mounted and no child is
started. This checks mount-error propagation and the choice between the APFS data
volume and ramfs by darwin_var's block 0, not the kernel's persistence policy.
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PRELUDE = r'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define RB_HALT 8
#define MNT_RDONLY 1
#define reboot fake_reboot
static int mount_error, checks, failures, skeleton_reads, restores, processes, rc_runs, halts;
static int camera_error;
static char report[81];
static int var_apfs, var_on_flash, apfs_mounts, ramfs_mounts, raw_open, cam_vol_unlinks, mg_cache_unlinks;
static unsigned long long var_bytes = 104ULL << 30;
static int unexpected(void) { assert(!"unexpected host filesystem/process operation"); return -1; }
static const char *package_source;
static int prefix_type, backing_type = S_IFDIR, fail_mount, fail_link, fail_graft;
static int package_mounts, package_links, grafts, mobile_writes;
static int fake_mount(const char *type, const char *path, int flags, void *data) {
    if (!strcmp(type, "bindfs")) {
        assert(strstr(path, "CMCapture.framework/V57") && flags == MNT_RDONLY && data);
        errno = camera_error;
        return camera_error ? -1 : 0;
    }
    if (!strcmp(path, "/private/preboot/jb-rw")) {
        assert(!strcmp(type, "ramfs") && !data && !flags);
        package_mounts++;
        return fail_mount ? -1 : 0;
    }
    assert(!strcmp(path, "/private/var") && !flags);
    if (!strcmp(type, "apfs")) {
        assert(data && !strcmp(data, "/dev/disk1s2")); apfs_mounts++;
    } else {
        assert(!strcmp(type, "ramfs") && !data); ramfs_mounts++;
    }
    errno = mount_error;
    return mount_error ? -1 : 0;
}
/* darwin_var's block 0, read through /dev/rdisk1s2 */
static int fake_open(const char *path, int flags, int mode) {
    assert(!strcmp(path, "/dev/rdisk1s2") && flags == O_RDONLY && !mode && !raw_open); raw_open = 1; return 7;
}
static ssize_t fake_pread(int fd, void *buf, size_t n, off_t at) {
    assert(fd == 7 && raw_open && n == 4096 && at == 0);
    memset(buf, 0, n);
    if (var_apfs) memcpy((char *)buf + 32, "NXSB", 4);
    return (ssize_t)n;
}
static int fake_close(int fd) { assert(fd == 7 && raw_open); raw_open = 0; return 0; }
static int fake_lstat(const char *path, struct stat *st) {
    int type = S_IFDIR;
    if (!strcmp(path, "/jb") || !strcmp(path, "/private/preboot/jb"))
        type = package_source && !strcmp(path, package_source) ? S_IFDIR : 0;
    if (!strcmp(path, "/private/preboot/jb-rw")) type = backing_type;
    if (!strcmp(path, "/private/var/jb")) type = prefix_type;
    if (!strcmp(path, "/private/var/jb/usr/sbin/pwd_mkdb")) type = 0;
    if (type <= 0) { errno = type ? EACCES : ENOENT; return -1; }
    memset(st, 0, sizeof(*st)); st->st_mode = type; return 0;
}
static int fake_link(const char *source, const char *path) {
    assert(!strcmp(source, "/private/preboot/jb-rw/procursus") && !strcmp(path, "/private/var/jb"));
    package_links++;
    return fail_link ? -1 : 0;
}
static int fake_graft(const char *source, const char *to) {
    assert(!strcmp(source, package_source));
    assert(!strcmp(to, var_on_flash ? "/private/preboot/jb-rw/procursus" : "/private/var/jb"));
    grafts++;
    return !fail_graft;
}
static int fake_mobile(const char *path) {
    assert(strstr(path, "/private/var/jb/var/") == path);
    mobile_writes++;
    return 0;
}
static int fake_chmod(const char *path, int mode) {
    assert(!strcmp(path, "/dev/console") && mode == 0666); return 0;
}
static int fake_unlink(const char *path) {
    if (!strcmp(path, "/private/var/mobile/Library/Preferences/com.apple.cameracapture.volatile.plist") ||
        !strcmp(path, "/private/var/root/Library/Preferences/com.apple.cameracapture.volatile.plist")) {
        cam_vol_unlinks++;
        return 0;
    }
    if (!strcmp(path, "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist")) {
        mg_cache_unlinks++;
        return 0;
    }
    assert(!"unexpected unlink path");
    return 0;
}
static void check(int ok, const char *what) { (void)what; checks++; failures += !ok; }
static void launchservices_rebuild_once(void) {}
static const char *in_image(const char *path) { return path; }
static ssize_t read_whole(const char *path, char *buf, size_t size) {
    assert(!strcmp(path, "/etc/var.skel") && size >= 103);
    skeleton_reads++;
    for (int i = 0; i < 51; i++) { buf[2*i] = 'd'; buf[2*i+1] = '\n'; }
    buf[102] = 0; return 102;
}
static int split_tabs(char *line, char **fields, int n) {
    (void)line; assert(n == 6);
    fields[0] = "d"; fields[1] = "755"; fields[2] = "0";
    fields[3] = "0"; fields[4] = "/private/var/test"; return 5;
}
static unsigned long parse_number(const char *s, int base) { return strtoul(s, NULL, base); }
/* init reads its switches from the kernel command line; this run enables the self-tests */
static const char *kernel_bootargs = "debug=0x10e init_selftest=1";
static int fake_sysctlbyname(const char *name, void *old, size_t *oldlen, void *new, size_t newlen) {
    if (!strcmp(name, "kern.annibale.say")) {
        assert(!old && !oldlen && !report[0] && newlen && newlen < sizeof(report));
        memcpy(report, new, newlen);
        report[newlen] = 0;
        errno = EPERM;
        return -1;
    }
    assert(old && oldlen && !new && !newlen);
    if (!strcmp(name, "kern.annibale.darwin_var_bytes")) {
        assert(*oldlen == sizeof(var_bytes)); memcpy(old, &var_bytes, sizeof(var_bytes)); return 0;
    }
    if (!strcmp(name, "kern.annibale.bootargs")) {
        size_t n = strlen(kernel_bootargs);
        if (n + 1 > *oldlen) { errno = ENOMEM; return -1; }
        memcpy(old, kernel_bootargs, n + 1); *oldlen = n + 1; return 0;
    }
    assert(!strcmp(name, "kern.bootargs"));
    size_t n = strlen(kernel_bootargs);
    if (n >= 1024) {
        n = 1023;
        if (kernel_bootargs[n] != ' ' && kernel_bootargs[n] != '\t') {
            while (n > 0 && kernel_bootargs[n - 1] != ' ' && kernel_bootargs[n - 1] != '\t') n--;
        }
        while (n > 0 && (kernel_bootargs[n - 1] == ' ' || kernel_bootargs[n - 1] == '\t')) n--;
    }
    if (n + 1 > *oldlen) { errno = ENOMEM; return -1; }
    memcpy(old, kernel_bootargs, n); ((char *)old)[n] = '\0'; *oldlen = n + 1; return 0;
}
#define sysctlbyname fake_sysctlbyname
#define mount fake_mount
#define lstat fake_lstat
#define stat(p, s) fake_lstat(p, s)
#define chmod fake_chmod
#define mkdir(path, ...) fake_mobile(path)
#define chown(path, ...) fake_mobile(path)
#define copy_file(...) unexpected()
#define open fake_open
#define pread fake_pread
#define close fake_close
#define symlink fake_link
#define unlink fake_unlink
#define graft_tree(source, to, ...) fake_graft(source, to)
#define own_tree(path, ...) (fake_mobile(path) == 0)
#define fork(...) unexpected()
#define execve(...) unexpected()
#define wait4(...) unexpected()
#define _exit(...) unexpected()
'''
STUBS = r'''
static void show_system(void) {}
static void restore_var(void) { restores++; }
static void baseband_images(void) { assert(var_on_flash == (var_apfs && !mount_error)); }
static void test_files(void) {}
static void test_writable(void) {}
static void test_memory(void) {}
static void test_processes(void) { processes++; }
static void test_dynamic(void) {}
static void test_devices(void) {}
static void test_time(void) {}
static void bind_weights(void) {}
static void configure_inject(void) {}
static void configure_vnodes(void) {}
static void configure_setup_sentinel(void) {}
static void run_rc(const char *path) { assert(!strcmp(path, "/etc/rc")); rc_runs++; }
static int reboot(int flags) { assert(flags == RB_HALT); halts++; return -1; }
'''
SCENARIOS = r'''
int main(void) {
    const int errors[] = { EIO, ENXIO, ENOSPC, 0 };
    camera_error = ENOENT;
    assert(startup() == 1 && halts == 1 && !apfs_mounts && !ramfs_mounts && !rc_runs);
    assert(!strcmp(report, "boot failure init.camera errno=2"));
    camera_error = 0;
    /* 1. darwin_var present and formatted as APFS: mounts APFS or halts on mount error */
    var_bytes = 104ULL << 30;
    var_apfs = 1;
    for (unsigned i = 0; i < sizeof(errors)/sizeof(errors[0]); i++) {
        report[0] = 0;
        mount_error = errors[i]; checks = failures = skeleton_reads = restores = processes = rc_runs = halts = 0;
        apfs_mounts = ramfs_mounts = cam_vol_unlinks = mg_cache_unlinks = 0;
        int result = startup();
        assert(halts == 1 && !raw_open);
        assert(apfs_mounts == 1 && ramfs_mounts == 0);
        if (mount_error) {
            char expected[81];
            snprintf(expected, sizeof(expected), "boot failure init.data.apfs errno=%d", mount_error);
            assert(!strcmp(report, expected));
            assert(result == 1 && failures == 1);
            assert(!skeleton_reads && !restores && !processes && !rc_runs);
            assert(!cam_vol_unlinks && !mg_cache_unlinks);
        } else {
            assert(!report[0]);
            assert(result == 0 && failures == 0);
            assert(skeleton_reads == 1 && restores == 1 && processes == 1 && rc_runs == 1);
            assert(cam_vol_unlinks == 2 && mg_cache_unlinks == 1);
        }
    }
    /* 2. darwin_var present and NOT APFS (legacy ANNFS001 or unformatted): refuses ramfs and halts */
    var_bytes = 104ULL << 30;
    var_apfs = 0;
    mount_error = 0; checks = failures = skeleton_reads = restores = processes = rc_runs = halts = 0;
    apfs_mounts = ramfs_mounts = 0;
    assert(startup() == 1 && halts == 1 && !raw_open);
    assert(!strcmp(report, "boot failure init.data.header failures=1"));
    report[0] = 0;
    assert(apfs_mounts == 0 && ramfs_mounts == 0 && failures == 1);
    assert(!skeleton_reads && !restores && !processes && !rc_runs);

    /* 3. Memory-only boot without darwin_var or root_apfs: mounts pure in-memory ramfs */
    var_bytes = 0; var_apfs = 0; mount_error = 0;
    checks = failures = skeleton_reads = restores = processes = rc_runs = halts = 0;
    apfs_mounts = ramfs_mounts = cam_vol_unlinks = mg_cache_unlinks = 0;
    assert(startup() == 0 && halts == 1 && !raw_open);
    assert(!report[0]);
    assert(ramfs_mounts == 1 && apfs_mounts == 0 && failures == 0);
    assert(skeleton_reads == 1 && restores == 1 && processes == 1 && rc_runs == 1);
    assert(cam_vol_unlinks == 2 && mg_cache_unlinks == 1);

    /* 4. Flash-root boot (root_apfs=) with missing darwin_var: refuses volatile ramfs and halts */
    char long_line[4096];
    const char suffix[] = " init_selftest=1 root_apfs=ufs_darwin";
    memset(long_line, ' ', sizeof(long_line));
    memcpy(long_line + sizeof(long_line) - sizeof(suffix), suffix, sizeof(suffix));
    kernel_bootargs = long_line;
    var_bytes = 0; var_apfs = 0; mount_error = 0;
    checks = failures = skeleton_reads = restores = processes = rc_runs = halts = 0;
    apfs_mounts = ramfs_mounts = 0;
    assert(startup() == 1 && halts == 1 && !raw_open);
    assert(!strcmp(report, "boot failure init.data.unavailable failures=1"));
    report[0] = 0;
    assert(apfs_mounts == 0 && ramfs_mounts == 0 && failures == 1);
    assert(!skeleton_reads && !restores && !processes && !rc_runs);

    /* Only a new temporary tree may receive legacy package files or ownership changes. */
    assert(!package_mounts && !package_links && !grafts && !mobile_writes);
    var_bytes = 104ULL << 30; var_apfs = 1;
    package_source = "/private/preboot/jb";
    int occupied[] = { S_IFDIR, S_IFREG, S_IFLNK, -1 };
    for (unsigned i = 0; i < sizeof(occupied) / sizeof(occupied[0]); i++) {
        prefix_type = occupied[i];
        assert(mount_writable() && !package_mounts && !package_links && !grafts && !mobile_writes);
    }
    prefix_type = 0;
    backing_type = S_IFLNK;
    assert(mount_writable() && !package_mounts && !package_links && !grafts && !mobile_writes);
    backing_type = S_IFDIR;
    fail_mount = 1;
    assert(mount_writable() && package_mounts == 1 && !package_links && !grafts && !mobile_writes);
    fail_mount = 0; fail_link = 1;
    assert(mount_writable() && package_mounts == 2 && package_links == 1 && !grafts && !mobile_writes);
    fail_link = 0; fail_graft = 1;
    assert(mount_writable() && grafts == 1 && !mobile_writes);
    fail_graft = 0;
    assert(mount_writable() && grafts == 2 && mobile_writes);
    package_source = "/jb";
    mobile_writes = 0;
    assert(mount_writable() && grafts == 2 && !mobile_writes);
    var_apfs = var_bytes = var_on_flash = 0;
    kernel_bootargs = "";
    assert(mount_writable() && grafts == 3 && mobile_writes);

    puts("PASS: init requires APFS on persistent darwin_var, halts with migration notice on non-APFS, "
         "and mounts ramfs only on memory-only runs");
    return 0;
}
'''


def check_legacy_image_gate():
    # Run only the build's job selection and predicate, never the copy commands.
    build = (ROOT / 'userland/build.sh').read_text()
    start = build.index('legacy_sileo_image() {')
    predicate = build[start:build.index('\n}\n', start) + 3]
    selection = build[build.index('rc_jobs_src='):build.index('cp "$rc_jobs_src" root/etc/rc.jobs')]
    assert build.count('if legacy_sileo_image; then') == 2
    with tempfile.TemporaryDirectory(prefix='init-image-gate-') as tmp:
        work = Path(tmp) / 'userland'
        jobs = work / 'jobs'
        jobs.mkdir(parents=True)
        (jobs / 'rc.jobs').touch()
        (jobs / 'rc.jobs.sileo').touch()
        script = predicate + selection + 'legacy_sileo_image\n'

        def expect(job, enabled):
            env = {} if job is None else {'RC_JOBS': job}
            result = subprocess.run(['/bin/bash', '-eu', '-c', script], cwd=work, env=env)
            assert result.returncode == (0 if enabled else 1), (job, result.returncode)

        expect('jobs/rc.jobs.sileo', False)  # No local tree.
        (Path(tmp) / 'jb/root/var/jb').mkdir(parents=True)
        expect(None, False)
        expect('rc.jobs.sileo', True)
        (work / 'rc.jobs.sileo').touch()  # Same basename, different job.
        expect('rc.jobs.sileo', False)
        expect('jobs/rc.jobs.sileo', True)

        # Exercise the real image reuse condition without constructing a system volume.
        (work / 'obj/.deps').mkdir(parents=True)
        for name in ('system.manifest', 'cache', 'system26.apfs'):
            (work / name).touch()
        start = build.index('plain_stamp=')
        condition = build[start:build.index('rm -rf sysroot', start)]
        finish = build[build.index('rm -f "$plain_stamp"'):build.rindex('rm -rf sysroot')]
        script = (predicate + selection + 'V=26 IOS=. CACHE=. DSC=cache SYSTEM= CHECK=\n'
                  'python3() { echo rebuilt; }\n' + condition + finish + 'fi\n')

        def rebuild(job='jobs/rc.jobs'):
            result = subprocess.run(['/bin/bash', '-eu', '-c', script], cwd=work,
                                    env={'RC_JOBS': job}, check=True, text=True, capture_output=True)
            return result.stdout.strip() == 'rebuilt'

        assert rebuild() and not rebuild()  # Unknown previous image, then normal reuse.
        (work / 'sysroot/jb').mkdir(parents=True)
        assert rebuild('jobs/rc.jobs.sileo')
        (work / 'sysroot/jb').rmdir()
        assert rebuild() and not rebuild()
    print('PASS: both image paths require the selected legacy job and its local tree')


def main():
    check_legacy_image_gate()
    mounts = (ROOT / 'userland/src/boot/init_mount.inc').read_text()
    init = (ROOT / 'userland/src/boot/init.c').read_text()
    def function(text, head):
        start = text.index(head)
        return text[start:text.index('\n}\n', start) + 3]
    mount_function = (function(init, 'static const char *\nboot_arg(const char *name)')
                      + function(mounts, 'static int\nvar_is_apfs(void)')
                      + function(mounts, 'static int\nmount_writable(void)'))
    startup = init[init.index('\tif (mount("bindfs",', init.index('\nmain(')):]
    boot_args = (ROOT / 'userland/src/annibale_boot_args.h').read_text()
    diagnostics = (ROOT / 'userland/src/boot/boot_failure.h').read_text()
    source = (PRELUDE + boot_args + diagnostics + mount_function + STUBS
              + '\nstatic int startup(void) {\nvar_on_flash = 0;\n' + startup + SCENARIOS)
    compiler = shlex.split(os.environ.get('CC', 'clang'))
    mutations = {
        'mount failure falls through to seed': ('\tif (!ok) {\n\t\treturn 0;\n\t}', ''),
        'caller ignores mount failure': ('if (!mount_writable())', 'if ((mount_writable(), 0))'),
        'block 0 ignored': ('if (kind > 0) {', 'if ((void)kind, 0) {'),
        'non-apfs darwin_var falls back to ramfs': ('} else if (kind == 0) {', '} else if (1) {'),
    }
    with tempfile.TemporaryDirectory(prefix='init-data-mount-') as temporary:
        cfile, binary = Path(temporary) / 'test.c', Path(temporary) / 'test'
        for name, replacement in [('production', None), *mutations.items()]:
            content = source
            if replacement:
                before, after = replacement
                assert content.count(before) == 1, name
                content = content.replace(before, after)
            cfile.write_text(content)
            subprocess.run(compiler + ['-Wall', '-Wextra', '-Werror', '-Wno-unused-variable',
                                       str(cfile), '-o', str(binary)], check=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            if replacement:
                assert result.returncode != 0, name
                print('mutation rejected:', name)
            else:
                assert result.returncode == 0, result.stdout + result.stderr
                print(result.stdout, end='')


if __name__ == '__main__':
    main()
