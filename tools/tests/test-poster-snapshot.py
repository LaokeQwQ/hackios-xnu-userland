#!/usr/bin/env python3
"""Exercise PosterBoard's read-only snapshot diagnostics in an isolated fixture store."""
from pathlib import Path
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/inject/inject_posterboard.c"

PRELUDE = r'''
#import <Foundation/Foundation.h>
#include <assert.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static unsigned errors;
enum { ERROR_LINES = 300 };
static id error_init(id object, SEL cmd, id domain, long code, id info) {
    (void)cmd; (void)domain; (void)code; (void)info;
    errno = EAGAIN;
    return object;
}
static void callers(char *out, size_t size) {
    strlcpy(out, " PosterUIFoundation+0x721e0 PosterBoard+0x115284", size);
}
'''

TEST = r'''
static void report(NSString *path, NSString *domain, long code) {
    NSError *cause = [NSError errorWithDomain:NSPOSIXErrorDomain code:ENOENT userInfo:nil];
    NSDictionary *info = @{NSURLErrorKey: [NSURL fileURLWithPath:path], NSUnderlyingErrorKey: cause,
        NSLocalizedDescriptionKey: @"private-message"};
    id made = logged_error_init(info, NULL, domain, code, info);
    assert(made == info && errno == EAGAIN && error_code(cause) == ENOENT);
}
int main(int argc, char **argv) {
    @autoreleasepool {
        assert(argc == 2);
        NSString *path = [NSString stringWithUTF8String:argv[1]];
        NSString *file = [path stringByAppendingPathComponent:@"private-file.png"];
        report(file, @PB_IMAGE_DOMAIN, 4);
        snapshot_queue = dispatch_queue_create("test", DISPATCH_QUEUE_SERIAL);
        report(file, @PB_IMAGE_DOMAIN, 4);
        report([path stringByAppendingPathComponent:@"missing.png"], @PB_IMAGE_DOMAIN, 4);
        report([path stringByAppendingPathComponent:@"link.png"], @PB_IMAGE_DOMAIN, 4);
        report([path stringByAppendingPathComponent:@"other"], @"private-domain", 4);
        report(file, @PB_IMAGE_DOMAIN, 2);
        report(@"/outside/notice.png", @PB_IMAGE_DOMAIN, 4);
        observing_error = true;
        report(file, @PB_IMAGE_DOMAIN, 4);
        observing_error = false;
        dispatch_sync(snapshot_queue, ^{});
    }
    return 0;
}
'''


def main():
    if sys.platform != "darwin":
        print("SKIP: requires Foundation")
        return
    text = SOURCE.read_text()
    helpers = text[text.index("#define PB_IMAGE_DOMAIN"):text.index("/* The callers")]
    wrapper = text[text.index("static id\nlogged_error_init"):text.index("static id\nlogged_store_init")]
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        store = root / "fixture"
        folder = store / "61/Extensions/private-id/SnapshotCache.cachedb/PosterSnapshotCache.bundle"
        folder.mkdir(parents=True)
        (folder / "private-file.png").write_bytes(b"sample")
        (folder / "link.png").symlink_to("private-file.png")
        fixture = str(store).removeprefix("/private") + "/"
        helpers = helpers.replace("/var/mobile/Library/Application Support/PRBPosterExtensionDataStore/", fixture)
        (root / "probe.m").write_text(PRELUDE + helpers + wrapper + TEST)
        subprocess.run(["clang", "-Os", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-framework", "Foundation", str(root / "probe.m"), "-o", str(root / "probe")], check=True)
        out = subprocess.run([str(root / "probe"), str(folder)], capture_output=True, text=True, check=True).stderr
        assert not any(value in out for value in [fixture, "private-", "file://", "missing.png", "link.png"]), out
        assert "underlying=NSPOSIXErrorDomain/2" in out and "other 4" in out, out
        results = [line for line in out.splitlines() if line.startswith("pb26 snapshot ")]
        assert len(results) == 3, out
        assert "snapshot 1 " in results[0] and "open=0/file/6" in results[0], out
        assert "lstat=2/-/0 stat=2/-/0 open=2/-/0" in results[1], out
        assert "lstat=0/link/" in results[2] and "open=-1/-/0" in results[2], out
        assert (folder / "private-file.png").read_bytes() == b"sample" and (folder / "link.png").is_symlink()
    print("PASS: snapshot metadata, opt-in, recursion guard and redaction")


if __name__ == "__main__":
    main()
