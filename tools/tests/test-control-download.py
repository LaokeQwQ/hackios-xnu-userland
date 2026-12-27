#!/usr/bin/env python3
"""Exercise the two package transfers in a temporary directory, without network access."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

SRC = Path(__file__).resolve().parents[2] / "userland/src"

PRELUDE = r'''
#import <Foundation/Foundation.h>
#include <assert.h>
@interface PackageProtocol : NSURLProtocol
@end
'''

HARNESS = r'''
enum Scenario { good, badHash, overrun, interrupted, rejected, badRedirect, timeout, badCertificate };
static enum Scenario scenario;
static int count[2], mirrorRequests;

@implementation PackageProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request { (void)request; return YES; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
    NSURLRequest *request = self.request;
    NSString *url = request.URL.absoluteString;
    assert([request.HTTPMethod isEqual:@"GET"] && !request.HTTPBody);
    assert(![request valueForHTTPHeaderField:@"Authorization"] && ![request valueForHTTPHeaderField:@"Cookie"]);
    NSString *asset = @"https://release-assets.githubusercontent.com/example";
    if ([url isEqual:AnnPackageSources[1]]) {
        count[1]++;
        if (scenario == timeout || scenario == badCertificate) {
            NSInteger code = scenario == timeout ? NSURLErrorTimedOut : NSURLErrorServerCertificateUntrusted;
            [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:code userInfo:nil]];
            return;
        }
        NSString *next = scenario == badRedirect ? @"https://other.invalid/file" : asset;
        NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:302
            HTTPVersion:@"HTTP/1.1" headerFields:@{@"Location":next}];
        [self.client URLProtocol:self wasRedirectedToRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:next]]
            redirectResponse:response];
        return;
    }
    NSUInteger index = [url isEqual:AnnPackageSources[0]] ? 0 : 1;
    if ([url isEqual:AnnSileoMirror]) mirrorRequests++;
    else if (index) assert([url isEqual:asset]);
    else count[0]++;
    NSMutableData *chunk = [NSMutableData dataWithLength:8192];
    memset(chunk.mutableBytes, (index == 1 && scenario == badHash) ? 'X' : ('A' + index), chunk.length);
    NSInteger status = scenario == rejected ? 404 : 200;
    NSHTTPURLResponse *res = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:status
        HTTPVersion:@"HTTP/1.1" headerFields:@{}];
    [self.client URLProtocol:self didReceiveResponse:res cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:chunk];
    if (scenario == interrupted) return;
    [self.client URLProtocol:self didLoadData:chunk];
    if (scenario == overrun) [self.client URLProtocol:self didLoadData:chunk];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {}
@end

static void run(enum Scenario test, BOOL expected) {
    scenario = test;
    AnnibalePackageDownload *transfer = [[AnnibalePackageDownload alloc] init];
    __block BOOL done = NO;
    __block NSUInteger last = 0;
    [transfer startWithProgress:^(__unused NSString *label, NSUInteger pct) {
        assert([NSThread isMainThread] && pct >= last && pct <= 100);
        last = pct;
        if (pct && test == interrupted) [transfer cancel];
    } completion:^(BOOL success, NSString *message) {
        assert([NSThread isMainThread] && !done && success == expected);
        if (test == interrupted) assert(message == nil && last > 0 && last < 100);
        else if (!success) assert(message.length);
        done = YES;
    }];
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!done && limit.timeIntervalSinceNow > 0) {
        [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
    assert(done);
    int fd = AnnOpenStage(NO);
    assert(fd >= 0 && faccessat(fd, AnnStagePartial, F_OK, 0) != 0);
    close(fd);
}

int main(void) {
    @autoreleasepool {
        assert(AnnPackageManifest().count == 2);
        run(badRedirect, NO);
        assert(count[0] == 1 && count[1] == 1);
        count[1] = 0;
        run(badHash, NO);
        assert(count[0] == 1 && count[1] == 1);
        run(good, YES);
        assert(count[0] == 1 && count[1] == 2);
        run(good, YES);
        assert(count[0] == 1 && count[1] == 2);
        int fd = AnnOpenStage(NO);
        const char *name = AnnPackageSources[0].lastPathComponent.fileSystemRepresentation;
        int file = openat(fd, name, O_RDWR | O_NOFOLLOW);
        assert(file >= 0 && write(file,"Z",1) == 1);
        close(file);
        run(good, YES);
        assert(count[0] == 2 && count[1] == 2);
        assert(AnnClearDownloads());
        run(badCertificate, NO);
        assert(mirrorRequests == 0);
        run(timeout, YES);
        assert(mirrorRequests == 1 && AnnClearDownloads());
        run(interrupted, NO);
        run(overrun, NO);
        run(rejected, NO);
        assert(faccessat(fd, name, F_OK, 0) != 0);
        assert(symlinkat("unrelated", fd, name) == 0);
        int before = count[0];
        run(good, NO);
        assert(count[0] == before && !AnnClearDownloads());
        struct stat st;
        assert(fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode));
        close(fd);
    }
    return 0;
}
'''


def main():
    if sys.platform != "darwin":
        print("SKIP: requires Foundation")
        return
    items = json.loads((SRC / "bootstrap/packages.json").read_text())
    for item in items:
        data = (b"A" if item["name"].endswith(".zst") else b"B") * 16384
        item.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        (temp / "packages.json").write_text(json.dumps(items[::-1]))
        code = (SRC / "apps/control_app_download.inc").read_text()
        code = code.replace('/private/var/tmp/annibale-jb-stage', str(temp / "stage"))
        code = code.replace('AnnStageOwner = 501;', f'AnnStageOwner = {os.getuid()};')
        code = code.replace('cfg.URLCredentialStorage = nil;',
                            'cfg.protocolClasses = @[PackageProtocol.class]; cfg.URLCredentialStorage = nil;')
        assert 'cfg.protocolClasses' in code and str(temp / 'stage') in code
        (temp / "test.m").write_text(PRELUDE + code + HARNESS)
        subprocess.run(["clang", "-fobjc-arc", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        "-framework", "Foundation", str(temp / "test.m"), "-o", str(temp / "test")], check=True)
        subprocess.run([str(temp / "test")], check=True)
    print("PASS: package verification, selective retry, cancellation, transfer errors and symlink refusal")


if __name__ == "__main__":
    main()
