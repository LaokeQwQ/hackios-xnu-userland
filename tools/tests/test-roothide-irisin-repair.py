#!/usr/bin/env python3
"""Host ASan+UBSan test for roothide_shim.c and ann_roothide_repair_irisin_at()."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
LIBS = ROOT / "userland/src/libs"

HARNESS = r'''
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "annibale_safemode.h"

/* Pull pure path resolution helpers from roothide_shim.c under a prefixed symbol. */
#define jbroot shim_test_jbroot
#include "roothide_shim.c"
#undef jbroot

static void write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    size_t n = strlen(data);
    assert(write(fd, data, n) == (ssize_t)n);
    close(fd);
}

static void read_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1);
    assert(n >= 0);
    buf[n] = '\0';
    close(fd);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *base = argv[1];

    /* 1. Test roothide_shim path extraction & formatting */
    char pref[PATH_MAX];
    const char *valid_dylib = "/private/var/containers/Bundle/Application/.jbroot-0102030405060700/usr/lib/libroothide.dylib";
    assert(extract_jbroot_from_path(valid_dylib, pref, sizeof(pref)));
    assert(strcmp(pref, "/private/var/containers/Bundle/Application/.jbroot-0102030405060700") == 0);
    assert(strcmp(format_jbroot_result(pref, "/"), pref) == 0);
    assert(strcmp(format_jbroot_result(pref, "/usr/bin"),
        "/private/var/containers/Bundle/Application/.jbroot-0102030405060700/usr/bin") == 0);
    /* Invalid checksum byte rejected */
    assert(!extract_jbroot_from_path(
        "/private/var/containers/Bundle/Application/.jbroot-0102030405060701/usr/lib/libroothide.dylib",
        pref, sizeof(pref)));

    /* 2. Test legacy v0.3.10 RootHide migration + shim staging + irisin.app/.jbroot symlink */
    char store_parent[PATH_MAX], store_dir[PATH_MAX], marker_path[PATH_MAX];
    char apps_dir[PATH_MAX], irisin_uuid[PATH_MAX], irisin_app[PATH_MAX], irisin_plist[PATH_MAX];
    char shim_src[PATH_MAX];
    snprintf(store_parent, sizeof(store_parent), "%s/annibale-jb", base);
    snprintf(store_dir, sizeof(store_dir), "%s/procursus", store_parent);
    snprintf(marker_path, sizeof(marker_path), "%s/.annibale-bootstrap", store_dir);
    snprintf(apps_dir, sizeof(apps_dir), "%s/Application", base);
    snprintf(irisin_uuid, sizeof(irisin_uuid), "%s/11111111-2222-3333-4444-555555555555", apps_dir);
    snprintf(irisin_app, sizeof(irisin_app), "%s/irisin.app", irisin_uuid);
    snprintf(irisin_plist, sizeof(irisin_plist), "%s/Info.plist", irisin_app);
    snprintf(shim_src, sizeof(shim_src), "%s/libannibale-roothide-shim.dylib", base);

    assert(mkdir(store_parent, 0755) == 0);
    assert(mkdir(store_dir, 0755) == 0);
    write_file(marker_path, "3\n");
    assert(chmod(marker_path, 0644) == 0);
    assert(mkdir(apps_dir, 0755) == 0);
    assert(mkdir(irisin_uuid, 0755) == 0);
    assert(mkdir(irisin_app, 0755) == 0);
    write_file(irisin_plist, "<plist/>");
    write_file(shim_src, "SHIM_DYLIB_BYTES");

    struct ann_jb_paths paths;
    ann_jb_paths_init_default(&paths);
    snprintf(paths.store_dir, sizeof(paths.store_dir), "%s", store_dir);
    snprintf(paths.roothide_parent, sizeof(paths.roothide_parent), "%s", apps_dir);

    assert(ann_roothide_repair_irisin_at(&paths, shim_src) == 0);

    /* Legacy store_dir migrated into apps_dir/.jbroot-<16HEX> */
    struct stat st;
    assert(lstat(store_dir, &st) != 0 && errno == ENOENT);

    /* irisin.app/.jbroot symlink points to migrated .jbroot-<16HEX> */
    char app_link[PATH_MAX], jbroot_target[PATH_MAX];
    snprintf(app_link, sizeof(app_link), "%s/.jbroot", irisin_app);
    ssize_t n = readlink(app_link, jbroot_target, sizeof(jbroot_target) - 1);
    assert(n > 0);
    jbroot_target[n] = '\0';
    assert(extract_jbroot_from_path(jbroot_target, pref, sizeof(pref)));
    assert(strcmp(pref, jbroot_target) == 0);

    /* libroothide.dylib shim staged inside <jbroot>/usr/lib/ */
    char lib_path[PATH_MAX], got[64];
    snprintf(lib_path, sizeof(lib_path), "%s/usr/lib/libroothide.dylib", jbroot_target);
    read_file(lib_path, got, sizeof(got));
    assert(strcmp(got, "SHIM_DYLIB_BYTES") == 0);

    /* Re-running repair must NEVER overwrite a real package-installed libroothide.dylib */
    write_file(lib_path, "REAL_OWNGOAL_LIBROOTHIDE");
    assert(ann_roothide_repair_irisin_at(&paths, shim_src) == 0);
    read_file(lib_path, got, sizeof(got));
    assert(strcmp(got, "REAL_OWNGOAL_LIBROOTHIDE") == 0);

    /* find_jbroot_dir finds the migrated root cleanly */
    assert(find_jbroot_dir(apps_dir, pref, sizeof(pref)));
    assert(strcmp(pref, jbroot_target) == 0);

    puts("test-roothide-irisin-repair: PASS (ASan+UBSan)");
    return 0;
}
'''


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="roothide-irisin-") as td:
        c = Path(td) / "test.c"
        exe = Path(td) / "test"
        work = Path(td) / "work"
        work.mkdir()
        c.write_text(HARNESS, encoding="utf-8")
        subprocess.run(
            ["clang", "-std=c11", "-D_GNU_SOURCE", "-DANN_SAFEMODE_MINIMAL",
             "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-fsanitize=address,undefined",
             "-I", str(APPS), "-I", str(LIBS),
             str(c), str(APPS / "annibale_safemode.c"),
             "-o", str(exe)],
            check=True,
        )
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        subprocess.run([str(exe), str(work)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
