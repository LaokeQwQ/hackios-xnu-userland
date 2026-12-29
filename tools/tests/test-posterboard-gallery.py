#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for userland/src/inject/inject_posterboard_gallery.inc."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INJECT_DIR = ROOT / "userland/src/inject"

TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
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

#define RW_POSTER_HOST_TEST 1
#define RW_POSTER_POSIX_TEST 1
#include "inject_posterboard_gallery.inc"

static void touch_file(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0);
    assert(write(fd, "x", 1) == 1);
    close(fd);
}

int main(void) {
    /* 1. Process & env gating */
    assert(rw_poster_is_posterboard_process("PosterBoard") == true);
    assert(rw_poster_is_posterboard_process("SpringBoard") == false);
    assert(rw_poster_is_posterboard_process(NULL) == false);

    assert(rw_poster_fix_enabled(NULL) == true);
    assert(rw_poster_fix_enabled("") == true);
    assert(rw_poster_fix_enabled("1") == true);
    assert(rw_poster_fix_enabled("0") == false);
    assert(rw_poster_fix_enabled("off") == false);
    assert(rw_poster_fix_enabled("FALSE") == false);

    /* 2. Offline gallery fallback & FaceSuggestions.xpc short-circuit */
    assert(rw_poster_should_use_basic_gallery(true, true, false) == true);
    assert(rw_poster_should_use_basic_gallery(true, true, true) == false);
    assert(rw_poster_should_use_basic_gallery(false, true, false) == false);
    assert(rw_poster_should_use_basic_gallery(true, false, false) == false);

    assert(rw_poster_is_blocked_face_xpc_service(true, true, false, RW_POSTER_FACE_SUGGESTIONS_SVC) == true);
    assert(rw_poster_is_blocked_face_xpc_service(true, true, true, RW_POSTER_FACE_SUGGESTIONS_SVC) == false);
    assert(rw_poster_is_blocked_face_xpc_service(true, true, false, "com.apple.other.xpc") == false);
    assert(rw_poster_should_probe_face_mach(false, false) == false);
    assert(rw_poster_should_probe_face_mach(true, false) == true);
    assert(rw_poster_should_probe_face_mach(false, true) == true);

    /* 3. Broken HEIC default recovery predicate */
    assert(rw_poster_is_lockscreen_role(RW_POSTER_ROLE_LOCKSCREEN) == true);
    assert(rw_poster_is_lockscreen_role("PRPosterRoleAmbient") == false);
    assert(rw_poster_is_broken_heic_poster(RW_POSTER_BROKEN_HEIC_PROVIDER, "7565") == true);
    assert(rw_poster_is_broken_heic_poster(RW_POSTER_BROKEN_HEIC_PROVIDER, NULL) == true);
    assert(rw_poster_is_broken_heic_poster(RW_POSTER_BROKEN_HEIC_PROVIDER, "9999") == false);
    assert(rw_poster_is_broken_heic_poster("com.apple.MercuryPoster", "fluidity.one") == false);
    assert(rw_poster_should_upgrade_persisted_7565(true, true, 1u, RW_POSTER_BROKEN_HEIC_PROVIDER, "7565") == true);
    assert(rw_poster_should_upgrade_persisted_7565(true, true, 2u, RW_POSTER_BROKEN_HEIC_PROVIDER, "7565") == false);
    assert(rw_poster_should_upgrade_persisted_7565(true, true, 1u, "com.apple.MercuryPoster", "fluidity.one") == false);

    /* 4. Safe gallery extension whitelist & 4-item cap */
    assert(rw_poster_is_safe_gallery_extension("com.apple.MercuryPoster") == true);
    assert(rw_poster_is_safe_gallery_extension("com.apple.GradientPoster.GradientPosterExtension") == true);
    assert(rw_poster_is_safe_gallery_extension("com.apple.PhotosUIPrivate.PhotosPosterProvider") == true);
    assert(rw_poster_is_safe_gallery_extension("com.apple.EmojiPoster.EmojiPosterExtension") == true);
    assert(rw_poster_is_safe_gallery_extension("com.apple.WallpaperKit.CollectionsPoster") == false);
    assert(rw_poster_is_safe_gallery_extension("com.apple.weather.poster") == false);
    assert(rw_poster_is_safe_gallery_extension(NULL) == false);
    assert(rw_poster_gallery_cap_count(0u) == 0u);
    assert(rw_poster_gallery_cap_count(3u) == 3u);
    assert(rw_poster_gallery_cap_count(4u) == 4u);
    assert(rw_poster_gallery_cap_count(19u) == 4u);

    /* 5. Mach-O header & LC_ID_DYLIB bounds guards + image probe gating */
    assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 16u, 4096u) == true);
    assert(rw_poster_macho_header_valid(0xdeadbeefu, 16u, 4096u) == false);
    assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 0u, 4096u) == false);
    assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, RW_POSTER_MAX_NCMDS + 1u, 4096u) == false);
    assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 16u, RW_POSTER_MAX_SIZEOFCMDS + 1u) == false);
    assert(rw_poster_dylib_name_offset_valid(24u, 48u) == true);
    assert(rw_poster_dylib_name_offset_valid(23u, 48u) == false);
    assert(rw_poster_dylib_name_offset_valid(48u, 48u) == false);

    assert(rw_poster_image_wants_probe(true, false, RW_POSTER_MH_EXECUTE, false, NULL) == false);
    assert(rw_poster_image_wants_probe(false, true, RW_POSTER_MH_EXECUTE, false, NULL) == false);
    assert(rw_poster_image_wants_probe(false, false, RW_POSTER_MH_EXECUTE, false, NULL) == true);
    assert(rw_poster_image_wants_probe(false, false, RW_POSTER_MH_BUNDLE, false, NULL) == true);
    assert(rw_poster_image_wants_probe(false, false, 6u, true, "PosterBoard") == true);
    assert(rw_poster_image_wants_probe(false, false, 6u, true, "UIKitCore") == false);

    /* 6. Service probe TTL cache */
    rw_poster_svc_probe_cache_t cache = { false, false, 0LL };
    assert(rw_poster_svc_probe_should_query(&cache, 1000LL) == true);
    rw_poster_svc_probe_record(&cache, false, 1000LL, 15000LL);
    assert(rw_poster_svc_probe_should_query(&cache, 15999LL) == false);
    assert(rw_poster_svc_probe_should_query(&cache, 16000LL) == true);

    /* 7. Dir-FD-anchored GalleryCache purge + symlink rejection */
    char tmpl[] = "/tmp/pb-gal-test-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char cache_dir[PATH_MAX], link_dir[PATH_MAX], f1[PATH_MAX], f2[PATH_MAX], keep[PATH_MAX], symf[PATH_MAX];
    snprintf(cache_dir, sizeof(cache_dir), "%s/cache", root);
    snprintf(link_dir, sizeof(link_dir), "%s/symlink-cache", root);
    assert(mkdir(cache_dir, 0755) == 0);
    assert(symlink(cache_dir, link_dir) == 0);

    snprintf(f1, sizeof(f1), "%s/a.plist", cache_dir);
    snprintf(f2, sizeof(f2), "%s/b.plist", cache_dir);
    snprintf(keep, sizeof(keep), "%s/keep.txt", cache_dir);
    snprintf(symf, sizeof(symf), "%s/sym.plist", cache_dir);
    touch_file(f1);
    touch_file(f2);
    touch_file(keep);
    assert(symlink(keep, symf) == 0);

    /* Reject symlink directory (O_NOFOLLOW) */
    bool done = true;
    assert(rw_poster_purge_cache_dir_fd(link_dir, &done) == -1);
    assert(done == false);
    /* Reject relative path */
    assert(rw_poster_purge_cache_dir_fd("relative/path", &done) == -1);

    /* Real directory removes only regular .plist files, preserves .txt and symlink */
    int removed = rw_poster_purge_cache_dir_fd(cache_dir, &done);
    assert(removed == 2);
    assert(done == true);
    assert(access(f1, F_OK) != 0);
    assert(access(f2, F_OK) != 0);
    assert(access(keep, F_OK) == 0);
    struct stat sst;
    assert(lstat(symf, &sst) == 0 && S_ISLNK(sst.st_mode));

    /* Second call is idempotent (marker present -> removes 0 even if new plist exists) */
    touch_file(f1);
    done = false;
    assert(rw_poster_purge_cache_dir_fd(cache_dir, &done) == 0);
    assert(done == true);
    assert(access(f1, F_OK) == 0);

    /* Cleanup */
    char marker[PATH_MAX];
    snprintf(marker, sizeof(marker), "%s/%s", cache_dir, RW_POSTER_GALLERY_PURGE_MARKER);
    unlink(f1);
    unlink(keep);
    unlink(symf);
    unlink(marker);
    unlink(link_dir);
    rmdir(cache_dir);
    rmdir(root);

    printf("PASS: test-posterboard-gallery host ASan+UBSan assertions passed\n");
    return 0;
}
'''


def main() -> int:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        print("SKIP: no host C compiler found", file=sys.stderr)
        return 0
    with tempfile.TemporaryDirectory(prefix="pb-gal-test-") as td:
        src = Path(td) / "test_pb_gal.c"
        exe = Path(td) / "test_pb_gal"
        src.write_text(TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{INJECT_DIR}",
            str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
