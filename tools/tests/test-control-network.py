#!/usr/bin/env python3
"""Run the control app's network checks against local NSURLProtocol responses."""
from pathlib import Path
import subprocess
import sys
import tempfile

SRC = Path(__file__).resolve().parents[2] / "userland/src"
HARNESS = r'''
#include <assert.h>

@interface TestEndpoint : NSURLProtocol
@end

@implementation TestEndpoint
+ (BOOL)canInitWithRequest:(NSURLRequest *)request { (void)request; return YES; }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
    NSURLRequest *req = self.request;
    assert([req.HTTPMethod isEqual:@"HEAD"] && !req.HTTPBody);
    assert(![req valueForHTTPHeaderField:@"Cookie"] && ![req valueForHTTPHeaderField:@"Authorization"]);
    NSString *path = req.URL.path;
    BOOL latest = [path hasSuffix:@"/latest"];
    BOOL redirect = latest || [path hasSuffix:@".deb"];
    NSString *target = latest ? [AnnProjectURL stringByAppendingString:@"/releases/tag/v1.2.3"] : @"https://example.invalid/";
    NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:req.URL statusCode:redirect ? 302 : 200
        HTTPVersion:@"HTTP/1.1" headerFields:redirect ? @{@"Location":target} : @{}];
    [self.client URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {}
@end

int main(int argc, const char **argv) {
    @autoreleasepool {
        assert(argc == 2);
        NSData *data = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:argv[1]]];
        NSArray *packages = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSURL *bootstrap = AnnSourceURL(packages, @"url", @"apt.procurs.us", @"/bootstraps/");
        NSURL *sileo = AnnSourceURL(packages, @"url", @"github.com", @"/Sileo/Sileo/releases/download/");
        NSURL *mirror = AnnSourceURL(packages, @"mirror", @"apt.procurs.us", @"/pool/main/iphoneos-arm64-rootless/1800/sileo/");
        assert(bootstrap && sileo && [mirror.lastPathComponent isEqual:sileo.lastPathComponent]);
        NSArray *invalid = @[@{@"name":@"file", @"url":@"https://other.invalid/bootstraps/file"}];
        assert(!AnnSourceURL(invalid, @"url", @"apt.procurs.us", @"/bootstraps/"));
        NSURL *latest = [NSURL URLWithString:[AnnProjectURL stringByAppendingString:@"/releases/latest"]];
        NSHTTPURLResponse *other = [[NSHTTPURLResponse alloc] initWithURL:latest statusCode:302 HTTPVersion:@"HTTP/1.1"
            headerFields:@{@"Location": @"https://github.com/other/repo/releases/tag/v9"}];
        assert([AnnHeadStatus(other, nil, YES) isEqual:@"未取得发布标签"]);
        AnnibaleCheckDelegate *delegate = [AnnibaleCheckDelegate new];
        NSURLSessionConfiguration *cfg = AnnCheckConfiguration();
        assert(!cfg.URLCache && !cfg.HTTPCookieStorage && !cfg.HTTPShouldSetCookies && !cfg.URLCredentialStorage);
        cfg.protocolClasses = @[TestEndpoint.class];
        NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:delegate delegateQueue:nil];
        __block BOOL blocked = NO;
        NSURLSessionTask *pending = [session dataTaskWithURL:latest];
        [delegate URLSession:session task:pending willPerformHTTPRedirection:other newRequest:[NSURLRequest requestWithURL:latest]
            completionHandler:^(NSURLRequest *next) { blocked = next == nil; }];
        [pending cancel];
        assert(blocked);
        dispatch_group_t group = dispatch_group_create();
        NSArray *expected = @[@"可访问", @"收到重定向（HTTP 302）", @"GitHub 最新发布 · v1.2.3", @"未找到组件地址"];
        NSURL *targets[] = {bootstrap, sileo, latest, nil};
        for (NSUInteger i = 0; i < expected.count; i++) {
            dispatch_group_enter(group);
            AnnCheckHEAD(session, targets[i], i == 2, ^(NSString *status) {
                assert([status isEqual:expected[i]]);
                dispatch_group_leave(group);
            });
        }
        assert(!dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC)));
        [session finishTasksAndInvalidate];
    }
    return 0;
}
'''


def main():
    if sys.platform != "darwin":
        print("SKIP: requires Foundation")
        return
    source = (SRC / "apps/control_app_system_vc.m").read_text()
    helpers = source[source.index("#pragma mark - Manual network"):source.index("#pragma mark - Device Info")]
    with tempfile.TemporaryDirectory() as temp:
        p = Path(temp)
        (p / "check.m").write_text(helpers + HARNESS)
        subprocess.run(["clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                        "-fsanitize=address,undefined", "-framework", "Foundation", str(p / "check.m"),
                        "-o", str(p / "check")], check=True)
        subprocess.run([str(p / "check"), str(SRC / "bootstrap/packages.json")], check=True)
    print("PASS: control app HEAD requests, redirects, manifest URLs and release tags")


if __name__ == "__main__":
    main()
