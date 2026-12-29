/* Only release artifacts in the app's bundled manifests may enter the staging directory. */
#import <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static const char AnnStagePath[] = "/private/var/tmp/annibale-jb-stage";
static const uid_t AnnStageOwner = 501;
static const char AnnStagePartial[] = ".download.partial";
static NSString *const AnnPackageSources[] = {
	@"https://apt.procurs.us/bootstraps/1900/bootstrap-iphoneos-arm64.tar.zst",
	@"https://github.com/Sileo/Sileo/releases/download/2.5.1/org.coolstar.sileo_2.5.1_iphoneos-arm64.deb",
};
static NSString *const AnnSileoMirror = @"https://apt.procurs.us/pool/main/iphoneos-arm64-rootless/1800/sileo/org.coolstar.sileo_2.5.1_iphoneos-arm64.deb";

static NSArray<NSDictionary *> *AnnPackageManifest(void)
{
	NSURL *url = [[NSBundle mainBundle] URLForResource:@"packages" withExtension:@"json"];
	NSData *data = url ? [NSData dataWithContentsOfURL:url] : nil;
	id rows = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
	if (![rows isKindOfClass:NSArray.class] || [rows count] != 2) return nil;
	NSMutableArray *ordered = [NSMutableArray array];
	NSCharacterSet *invalid = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"].invertedSet;
	for (NSString *source in @[AnnPackageSources[0], AnnPackageSources[1]]) {
		for (NSDictionary *row in rows) {
			if (![row isKindOfClass:NSDictionary.class]) return nil;
			if (![source isEqual:row[@"url"]]) continue;
			if ([source isEqual:AnnPackageSources[1]] && ![AnnSileoMirror isEqual:row[@"mirror"]]) return nil;
			NSString *hash = row[@"sha256"];
			NSNumber *size = row[@"size"];
			if (![source.lastPathComponent isEqual:row[@"name"]] ||
			    ![size isKindOfClass:NSNumber.class] || size.longLongValue <= 0 || size.longLongValue > INT32_MAX ||
			    ![hash isKindOfClass:NSString.class] || hash.length != CC_SHA256_DIGEST_LENGTH * 2 ||
			    [hash rangeOfCharacterFromSet:invalid].location != NSNotFound) return nil;
			[ordered addObject:row];
			break;
		}
	}
	return ordered.count == 2 ? ordered : nil;
}

static NSDictionary *AnnIrisinPackage(BOOL rootless)
{
	static NSDictionary *manifest;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		NSURL *url = [[NSBundle mainBundle] URLForResource:@"irisin" withExtension:@"json"];
		NSData *data = url ? [NSData dataWithContentsOfURL:url] : nil;
		id value = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
		if ([value isKindOfClass:NSDictionary.class]) manifest = value;
	});
	NSString *version = manifest[@"version"];
	NSDictionary *row = manifest[rootless ? @"Rootless" : @"RootHide"];
	NSString *arch = rootless ? @"iphoneos-arm64" : @"iphoneos-arm64e";
	if (![row isKindOfClass:NSDictionary.class] || ![arch isEqual:row[@"architecture"]] ||
	    ![version isKindOfClass:NSString.class] || !version.length || version.length > 32 ||
	    [version rangeOfString:@"^[0-9]+[.][0-9]+[.][0-9]+$" options:NSRegularExpressionSearch].length != version.length) return nil;
	NSNumber *size = row[@"size"];
	NSString *hash = row[@"sha256"];
	if (![size isKindOfClass:NSNumber.class] || size.longLongValue <= 0 || size.longLongValue > 64 * 1024 * 1024 ||
	    ![hash isKindOfClass:NSString.class] || hash.length != 64 ||
	    [hash rangeOfString:@"^[0-9a-f]{64}$" options:NSRegularExpressionSearch].length != 64) return nil;
	NSString *name = [NSString stringWithFormat:@"wiki.qaq.irisin_%@_%@.deb", version, arch];
	NSString *url = [NSString stringWithFormat:@"https://github.com/Lakr233/Irisin/releases/download/v%@/%@", version, name];
	return @{@"version": version, @"name": name, @"url": url, @"size": size, @"sha256": hash};
}

static int AnnOpenStage(BOOL create)
{
	if (create && mkdir(AnnStagePath, 0700) != 0 && errno != EEXIST) return -1;
	int dir = open(AnnStagePath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dir < 0) return -1;
	struct stat st;
	if (fstat(dir, &st) != 0 || st.st_uid != AnnStageOwner || (st.st_mode & 0077)) {
		close(dir);
		errno = EPERM;
		return -1;
	}
	return dir;
}

static BOOL AnnStageFile(const struct stat *st)
{
	return S_ISREG(st->st_mode) && st->st_uid == AnnStageOwner && st->st_nlink == 1 && !(st->st_mode & 0022);
}

static BOOL AnnRemoveStageFile(int dir, const char *name)
{
	struct stat st;
	if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
	return AnnStageFile(&st) && unlinkat(dir, name, 0) == 0;
}

static BOOL AnnClearDownloads(void)
{
	int dir = AnnOpenStage(NO);
	if (dir < 0) return errno == ENOENT;
	BOOL ok = AnnRemoveStageFile(dir, AnnStagePartial);
	for (NSString *source in @[AnnPackageSources[0], AnnPackageSources[1]]) {
		if (!AnnRemoveStageFile(dir, source.lastPathComponent.fileSystemRepresentation)) ok = NO;
	}
	for (int rootless = 0; rootless <= 1; ++rootless) {
		NSString *name = AnnIrisinPackage(rootless)[@"name"];
		if (name && !AnnRemoveStageFile(dir, name.fileSystemRepresentation)) ok = NO;
	}
	close(dir);
	return ok;
}

static BOOL AnnVerifyPackage(int fd, NSDictionary *package)
{
	struct stat st;
	if (fstat(fd, &st) || !AnnStageFile(&st) || st.st_size != [package[@"size"] longLongValue] ||
	    lseek(fd, 0, SEEK_SET) < 0) return NO;
	CC_SHA256_CTX context;
	CC_SHA256_Init(&context);
	uint8_t block[16384];
	for (off_t left = st.st_size; left > 0; ) {
		ssize_t count = read(fd, block, MIN((size_t)left, sizeof(block)));
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return NO;
		CC_SHA256_Update(&context, block, (CC_LONG)count);
		left -= count;
	}
	uint8_t digest[CC_SHA256_DIGEST_LENGTH];
	CC_SHA256_Final(digest, &context);
	char hex[CC_SHA256_DIGEST_LENGTH * 2 + 1];
	for (unsigned i = 0; i < sizeof(digest); i++) {
		snprintf(hex + 2 * i, 3, "%02x", digest[i]);
	}
	return strcmp(hex, [package[@"sha256"] UTF8String]) == 0;
}

@interface AnnibalePackageDownload : NSObject <NSURLSessionDataDelegate>
@property (atomic, assign) BOOL cancelled;
- (instancetype)initForIrisinRootless:(BOOL)rootless;
- (void)startWithProgress:(void (^)(NSString *, NSUInteger))progress
               completion:(void (^)(BOOL, NSString *))completion;
- (void)cancel;
@end

@implementation AnnibalePackageDownload {
	NSOperationQueue *_queue;
	NSURLSession *_session;
	NSArray<NSDictionary *> *_packages;
	NSUInteger _index;
	int _dir, _fd;
	int64_t _received, _size, _verified, _total;
	NSInteger _lastPercent;
	BOOL _redirected, _usingMirror, _irisin, _rootless;
	void (^_progress)(NSString *, NSUInteger);
	void (^_completion)(BOOL, NSString *);
}

- (instancetype)initForIrisinRootless:(BOOL)rootless
{
	self = [super init];
	if (self) {
		_irisin = YES;
		_rootless = rootless;
	}
	return self;
}

- (void)finish:(NSString *)failure
{
	if (!_completion) return;
	if (_fd >= 0) {
		close(_fd);
		AnnRemoveStageFile(_dir, AnnStagePartial);
	}
	if (_dir >= 0) close(_dir);
	[_session invalidateAndCancel];
	_session = nil;
	void (^done)(BOOL, NSString *) = _completion;
	_completion = nil;
	_progress = nil;
	dispatch_async(dispatch_get_main_queue(), ^{
		done(!self.cancelled && failure == nil, self.cancelled ? nil : failure);
	});
}

- (void)cancel
{
	self.cancelled = YES;
	[_queue addOperationWithBlock:^{ [self finish:nil]; }];
}

- (void)reportProgress
{
	NSInteger percent = (NSInteger)((_verified + _received) * 100 / _total);
	if (_lastPercent == percent) return;
	_lastPercent = percent;
	NSString *name = _irisin ? @"Irisin" : _index == 0 ? @"Procursus" : @"Sileo";
	void (^update)(NSString *, NSUInteger) = _progress;
	dispatch_async(dispatch_get_main_queue(), ^{
		if (!self.cancelled) update(name, (NSUInteger)percent);
	});
}

- (void)requestPackage:(NSString *)url
{
	NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
	[request setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
	[[_session dataTaskWithRequest:request] resume];
}

- (void)nextPackage
{
	while (_index < _packages.count && !self.cancelled) {
		NSDictionary *package = _packages[_index];
		const char *name = [package[@"name"] fileSystemRepresentation];
		_size = [package[@"size"] longLongValue];
		_received = 0;
		_lastPercent = -1;
		_redirected = NO;
		[self reportProgress];
		int existing = openat(_dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
		if (existing >= 0) {
			struct stat st;
			BOOL safe = fstat(existing, &st) == 0 && AnnStageFile(&st);
			BOOL valid = safe && AnnVerifyPackage(existing, package);
			close(existing);
			if (!safe) {
				[self finish:NSLocalizedString(@"已有文件类型或权限异常。请检查下载目录。", nil)];
				return;
			}
			if (valid) {
				_verified += _size;
				_index++;
				continue;
			}
		} else if (errno != ENOENT) {
			[self finish:NSLocalizedString(@"无法读取已有下载。请检查存储权限。", nil)];
			return;
		}
		if (self.cancelled) break;
		_fd = openat(_dir, AnnStagePartial, O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600);
		if (_fd < 0) {
			[self finish:NSLocalizedString(@"无法创建下载文件。请检查可用空间和存储权限。", nil)];
			return;
		}
		[self requestPackage:package[@"url"]];
		return;
	}
	[self finish:nil];
}

- (void)startWithProgress:(void (^)(NSString *, NSUInteger))progress
               completion:(void (^)(BOOL, NSString *))completion
{
	_progress = [progress copy];
	_completion = [completion copy];
	_fd = _dir = -1;
	_queue = [[NSOperationQueue alloc] init];
	_queue.maxConcurrentOperationCount = 1;
	[_queue addOperationWithBlock:^{
		if (self->_irisin) {
			NSDictionary *item = AnnIrisinPackage(self->_rootless);
			if (item) self->_packages = @[item];
		} else {
			self->_packages = AnnPackageManifest();
		}
		if (!self->_packages) {
			[self finish:NSLocalizedString(@"组件清单缺失或无效。请检查控制应用版本。", nil)];
			return;
		}
		for (NSDictionary *entry in self->_packages) self->_total += [entry[@"size"] longLongValue];
		self->_dir = AnnOpenStage(YES);
		if (self->_dir < 0 || !AnnRemoveStageFile(self->_dir, AnnStagePartial)) {
			[self finish:NSLocalizedString(@"无法安全使用下载目录。请检查存储权限。", nil)];
			return;
		}
		NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		cfg.URLCredentialStorage = nil;
		cfg.HTTPCookieStorage = nil;
		cfg.HTTPShouldSetCookies = NO;
		cfg.URLCache = nil;
		cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
		cfg.timeoutIntervalForRequest = 30;
		self->_session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:self->_queue];
		[self nextPackage];
	}];
}

- (void)URLSession:(__unused NSURLSession *)session task:(__unused NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
    completionHandler:(void (^)(NSURLRequest *))completion
{
	NSURL *url = request.URL;
	if (!_completion || self.cancelled || (!_irisin && _index != 1) || _redirected || _usingMirror || response.statusCode != 302 ||
	    ![response.URL.absoluteString isEqualToString:_packages[_index][@"url"]] ||
	    ![url.scheme isEqualToString:@"https"] || ![url.host isEqualToString:@"release-assets.githubusercontent.com"] ||
	    url.user || url.password || url.port || ![request.HTTPMethod isEqualToString:@"GET"]) {
		completion(nil);
		[self finish:NSLocalizedString(@"下载地址发生未经允许的跳转。", nil)];
		return;
	}
	_redirected = YES;
	NSMutableURLRequest *next = [NSMutableURLRequest requestWithURL:url];
	[next setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
	completion(next);
}

- (void)URLSession:(__unused NSURLSession *)session task:(__unused NSURLSessionTask *)task
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
    completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completion
{
	BOOL server = [challenge.protectionSpace.authenticationMethod isEqual:NSURLAuthenticationMethodServerTrust];
	completion(server ? NSURLSessionAuthChallengePerformDefaultHandling : NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
}

- (void)URLSession:(__unused NSURLSession *)session dataTask:(__unused NSURLSessionDataTask *)task
    didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))completion
{
	NSInteger status = [(NSHTTPURLResponse *)response statusCode];
	if (!_completion || self.cancelled || status != 200 ||
	    (response.expectedContentLength >= 0 && response.expectedContentLength != _size)) {
		completion(NSURLSessionResponseCancel);
		[self finish:status != 200 ? [NSString stringWithFormat:NSLocalizedString(@"下载请求失败（HTTP %ld）。", nil), (long)status] : NSLocalizedString(@"文件大小与清单不符。", nil)];
		return;
	}
	completion(NSURLSessionResponseAllow);
}

- (void)URLSession:(__unused NSURLSession *)session dataTask:(__unused NSURLSessionDataTask *)task didReceiveData:(NSData *)data
{
	if (!_completion || self.cancelled) return;
	if (data.length > (NSUInteger)(_size - _received)) {
		[self finish:NSLocalizedString(@"下载内容超出清单大小。", nil)];
		return;
	}
	const uint8_t *source = data.bytes;
	for (NSUInteger left = data.length; left > 0; ) {
		ssize_t n = write(_fd, source, left);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			[self finish:NSLocalizedString(@"写入失败。请检查设备的可用空间。", nil)];
			return;
		}
		source += n;
		left -= (NSUInteger)n;
		_received += n;
	}
	[self reportProgress];
}

- (void)URLSession:(__unused NSURLSession *)session task:(__unused NSURLSessionTask *)task
    didCompleteWithError:(NSError *)error
{
	if (!_completion) return;
	/* Retry the identical distribution file only for connection failures before
	 * receiving bytes. A TLS, redirect or integrity failure is final. */
	if (!self.cancelled && !_irisin && _index == 1 && !_usingMirror && !_received && [error.domain isEqual:NSURLErrorDomain] &&
	    (error.code == NSURLErrorTimedOut || error.code == NSURLErrorCannotFindHost ||
	     error.code == NSURLErrorCannotConnectToHost || error.code == NSURLErrorDNSLookupFailed)) {
		_usingMirror = YES;
		[self requestPackage:_packages[_index][@"mirror"]];
		return;
	}
	if (self.cancelled || error) {
		[self finish:error.code == NSURLErrorTimedOut ? NSLocalizedString(@"下载超时。", nil) : NSLocalizedString(@"下载中断。请检查网络连接。", nil)];
		return;
	}
	NSDictionary *package = _packages[_index];
	if (_received != _size || !AnnVerifyPackage(_fd, package)) {
		[self finish:NSLocalizedString(@"文件大小或 SHA-256 校验失败。", nil)];
		return;
	}
	if (self.cancelled || fsync(_fd) != 0 || renameat(_dir, AnnStagePartial, _dir,
	    [package[@"name"] fileSystemRepresentation]) != 0) {
		[self finish:NSLocalizedString(@"无法保存已校验的文件。请检查设备的可用空间。", nil)];
		return;
	}
	close(_fd);
	_fd = -1;
	_verified += _size;
	_index++;
	[self nextPackage];
}
@end
