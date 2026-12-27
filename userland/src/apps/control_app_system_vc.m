/*
 * control_app_system_vc.m - Sanitized .ips crash-log viewer, read-only masked
 * Device Info, one-shot Safe Mode Reboot action, and About / Open Source
 * Licenses screens with on-demand network and release checks.
 */
#import "control_app_client.h"

#pragma mark - Sanitized Crash Detail View Controller

@interface AnnibaleCrashDetailViewController : UIViewController
- (instancetype)initWithEntry:(AnnibaleCrashEntry *)entry;
@end

@implementation AnnibaleCrashDetailViewController {
	AnnibaleCrashEntry *_entry;
	UILabel *_summaryLabel;
	UITextView *_textView;
	UIButton *_shareButton;
	UIButton *_copyButton;
	NSString *_sanitizedText;
}

- (instancetype)initWithEntry:(AnnibaleCrashEntry *)entry
{
	self = [super init];
	if (self != nil) {
		_entry = entry;
	}
	return self;
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = _entry.name;
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;

	_summaryLabel = [[UILabel alloc] init];
	_summaryLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
	_summaryLabel.textColor = UIColor.secondaryLabelColor;
	_summaryLabel.numberOfLines = 0;
	_summaryLabel.text = @"正在读取并脱敏崩溃报告…";

	_copyButton = [UIButton buttonWithType:UIButtonTypeSystem];
	[_copyButton setTitle:@"复制脱敏正文" forState:UIControlStateNormal];
	_copyButton.enabled = NO;
	[_copyButton addTarget:self action:@selector(copyContent) forControlEvents:UIControlEventTouchUpInside];

	_shareButton = [UIButton buttonWithType:UIButtonTypeSystem];
	[_shareButton setTitle:@"分享" forState:UIControlStateNormal];
	_shareButton.enabled = NO;
	[_shareButton addTarget:self action:@selector(shareContent:) forControlEvents:UIControlEventTouchUpInside];

	UIStackView *actions = [[UIStackView alloc] initWithArrangedSubviews:@[_copyButton, _shareButton]];
	actions.axis = UILayoutConstraintAxisHorizontal;
	actions.spacing = 12;
	actions.distribution = UIStackViewDistributionFillEqually;

	_textView = [[UITextView alloc] init];
	_textView.editable = NO;
	_textView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
	_textView.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
	_textView.layer.cornerRadius = 12.0;
	_textView.layer.cornerCurve = kCACornerCurveContinuous;
	_textView.textContainerInset = UIEdgeInsetsMake(10, 10, 10, 10);

	UIStackView *root = [[UIStackView alloc] initWithArrangedSubviews:@[_summaryLabel, actions, _textView]];
	root.axis = UILayoutConstraintAxisVertical;
	root.spacing = 10;
	root.translatesAutoresizingMaskIntoConstraints = NO;
	[self.view addSubview:root];

	UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
	[NSLayoutConstraint activateConstraints:@[
		[root.topAnchor constraintEqualToAnchor:safe.topAnchor constant:12],
		[root.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-12],
		[root.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],
		[root.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16],
	]];

	[[AnnibaleSettingsClient sharedClient] fetchCrashPreviewForSource:_entry.source
	                                                             name:_entry.name
	                                                       completion:^(BOOL ok, uint32_t redacted, NSString *content, NSString *err) {
		if (ok && content != nil) {
			self->_sanitizedText = content;
			self->_textView.text = content;
			self->_summaryLabel.text = [NSString stringWithFormat:@"已完成隐私脱敏（替换 %u 处敏感字段）· 原始大小 %llu 字节",
			    redacted, (unsigned long long)self->_entry.sizeBytes];
			self->_copyButton.enabled = YES;
			self->_shareButton.enabled = YES;
		} else {
			self->_summaryLabel.text = err ?: @"读取崩溃报告失败";
			self->_textView.text = @"";
		}
	}];
}

- (void)copyContent
{
	if (_sanitizedText.length == 0) return;
	[UIPasteboard generalPasteboard].string = _sanitizedText;
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"已复制脱敏崩溃报告"
	    message:@"已移除序列号、地址与凭据等敏感字段。"
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)shareContent:(UIButton *)sender
{
	if (_sanitizedText.length == 0) return;
	UIActivityViewController *vc = [[UIActivityViewController alloc] initWithActivityItems:@[_sanitizedText]
	                                                                 applicationActivities:nil];
	vc.popoverPresentationController.sourceView = sender;
	vc.popoverPresentationController.sourceRect = sender.bounds;
	[self presentViewController:vc animated:YES completion:nil];
}

@end

#pragma mark - Crash Report List View Controller

@implementation AnnibaleCrashListViewController {
	NSArray<AnnibaleCrashEntry *> *_entries;
	NSString *_errorText;
	BOOL _loading;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = @"应用崩溃报告";
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
	    initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reloadList)];
	_entries = @[];
	[self reloadList];
}

- (void)reloadList
{
	_loading = YES;
	[self.tableView reloadData];
	[[AnnibaleSettingsClient sharedClient] fetchCrashListWithCompletion:^(NSArray<AnnibaleCrashEntry *> *entries, NSString *err) {
		self->_loading = NO;
		self->_entries = entries ?: @[];
		self->_errorText = err;
		[self.tableView reloadData];
	}];
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return 1;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(__unused NSInteger)section
{
	return @"最近崩溃记录（按时间倒序）";
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(__unused NSInteger)section
{
	return @"点击任意 .ips 报告可查看自动脱敏后的正文并复制或分享，原始日志中的序列号、IP、MAC 与路径会自动遮盖。";
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section
{
	return (_entries.count > 0) ? (NSInteger)_entries.count : 1;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
	UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
	if (_entries.count == 0) {
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		cfg.text = _loading ? @"正在读取崩溃报告…" : (_errorText ?: @"暂无崩溃报告");
		cfg.textProperties.color = UIColor.secondaryLabelColor;
		cell.contentConfiguration = cfg;
		return cell;
	}
	AnnibaleCrashEntry *e = _entries[(NSUInteger)indexPath.row];
	cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
	cfg.text = e.name;
	cfg.textProperties.lineBreakMode = NSLineBreakByTruncatingMiddle;
	NSDate *dt = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)e.mtime];
	NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
	fmt.dateFormat = @"yyyy-MM-dd HH:mm:ss";
	cfg.secondaryText = [NSString stringWithFormat:@"%@ · %.1f KB · %@",
	    [e.source isEqualToString:@"r"] ? @"系统" : @"用户",
	    (double)e.sizeBytes / 1024.0,
	    (e.mtime > 0) ? [fmt stringFromDate:dt] : @"--"];
	cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (_entries.count == 0) return;
	AnnibaleCrashEntry *e = _entries[(NSUInteger)indexPath.row];
	[self.navigationController pushViewController:[[AnnibaleCrashDetailViewController alloc] initWithEntry:e]
	                                     animated:YES];
}

@end

#pragma mark - Manual network and release checks

#import <Foundation/Foundation.h>
#include <net/if.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static NSString *const AnnProjectURL = @"https://github.com/iola1999/hackios-redmi-k90-annibale";

static NSString *AnnLinkStatus(const char *name)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return @"无法读取";
	struct ifmediareq media = {0};
	strlcpy(media.ifm_name, name, sizeof(media.ifm_name));
	int rc = ioctl(fd, SIOCGIFMEDIA, &media);
	close(fd);
	/* The iPhoneOS SDK omits net/if_media.h. Both K90 drivers return IFM_AVALID and IFM_ACTIVE. */
	const int valid = 0x01, active = 0x02;
	if (rc < 0 || !(media.ifm_status & valid)) return @"无法读取";
	return (media.ifm_status & active) ? @"已连接" : @"未连接";
}

static NSString *AnnDNSStatus(void)
{
	struct addrinfo hints = {0}, *result = NULL;
	hints.ai_socktype = SOCK_STREAM;
	int rc = getaddrinfo("github.com", NULL, &hints, &result);
	BOOL resolved = rc == 0 && result != NULL;
	if (result) freeaddrinfo(result);
	return resolved ? @"解析成功" : @"解析失败";
}

static NSURL *AnnSourceURL(NSArray *packages, NSString *field, NSString *host, NSString *prefix)
{
	for (NSDictionary *entry in packages) {
		if (![entry isKindOfClass:NSDictionary.class]) continue;
		NSString *value = entry[field];
		if (![value isKindOfClass:NSString.class]) continue;
		NSURL *url = [NSURL URLWithString:value];
		if ([url.scheme isEqualToString:@"https"] && [url.host isEqualToString:host] &&
		    !url.user && !url.password && !url.port && !url.query && !url.fragment &&
		    [url.path hasPrefix:prefix] && [url.lastPathComponent isEqual:entry[@"name"]]) {
			return url;
		}
	}
	return nil;
}

static NSString *AnnHeadStatus(NSHTTPURLResponse *response, NSError *error, BOOL release)
{
	if (error) {
		if (error.code == NSURLErrorTimedOut) return @"请求超时";
		if (error.code == NSURLErrorNotConnectedToInternet) return @"网络未连接";
		if (error.code == NSURLErrorCannotFindHost) return @"域名解析失败";
		return [NSString stringWithFormat:@"请求失败（%ld）", (long)error.code];
	}
	NSInteger code = response.statusCode;
	if (code >= 300 && code < 400) {
		if (release) {
			NSString *location = [response valueForHTTPHeaderField:@"Location"];
			NSString *prefix = [AnnProjectURL stringByAppendingString:@"/releases/tag/"];
			if ([location hasPrefix:prefix]) {
				NSString *tag = [location substringFromIndex:prefix.length];
				NSCharacterSet *chars = [NSCharacterSet characterSetWithCharactersInString:
				    @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-+"];
				if (tag.length && tag.length <= 64 && [tag rangeOfCharacterFromSet:chars.invertedSet].location == NSNotFound) {
					return [@"GitHub 最新发布 · " stringByAppendingString:tag];
				}
			}
			return @"未取得发布标签";
		}
		return [NSString stringWithFormat:@"收到重定向（HTTP %ld）", (long)code];
	}
	if (code >= 200 && code < 300) return release ? @"未取得发布标签" : @"可访问";
	return code > 0 ? [NSString stringWithFormat:@"HTTP %ld", (long)code] : @"未收到响应";
}

static NSURLSessionConfiguration *AnnCheckConfiguration(void)
{
	NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
	cfg.HTTPCookieStorage = nil;
	cfg.HTTPShouldSetCookies = NO;
	cfg.URLCredentialStorage = nil;
	cfg.URLCache = nil;
	cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
	cfg.timeoutIntervalForRequest = 8;
	cfg.timeoutIntervalForResource = 12;
	return cfg;
}

static void AnnCheckHEAD(NSURLSession *session, NSURL *url, BOOL release, void (^done)(NSString *))
{
	if (!url) {
		done(@"未找到组件地址");
		return;
	}
	NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
	request.HTTPMethod = @"HEAD";
	[[session dataTaskWithRequest:request completionHandler:^(__unused NSData *data, NSURLResponse *res, NSError *error) {
		done(AnnHeadStatus((NSHTTPURLResponse *)res, error, release));
	}] resume];
}

@interface AnnibaleCheckDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation AnnibaleCheckDelegate
- (void)URLSession:(__unused NSURLSession *)session task:(__unused NSURLSessionTask *)task
    willPerformHTTPRedirection:(__unused NSHTTPURLResponse *)response newRequest:(__unused NSURLRequest *)request
    completionHandler:(void (^)(NSURLRequest *))completion
{
	/* The release tag is in Location. A package redirect only confirms the first endpoint responded. */
	completion(nil);
}
@end

#pragma mark - Device Info, Safe Mode Reboot & About View Controller

@implementation AnnibaleDeviceInfoViewController {
	AnnibaleDeviceInfo *_info;
	BOOL _serialRevealed;
	NSURLSession *_checkSession;
	NSString *_releaseStatus;
	NSArray<NSString *> *_networkStatus;
	BOOL _checkingRelease;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = @"设备信息与关于";
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	_info = [[AnnibaleDeviceInfo alloc] init];
	_serialRevealed = NO;
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[[AnnibaleSettingsClient sharedClient] fetchDeviceInfoWithCompletion:^(AnnibaleDeviceInfo *info, __unused NSString *err) {
		if (info != nil) {
			self->_info = info;
			[self.tableView reloadData];
		}
	}];
}

- (void)viewDidDisappear:(BOOL)animated
{
	[super viewDidDisappear:animated];
	[_checkSession invalidateAndCancel];
	_checkSession = nil;
}

- (void)startCheckForRelease:(BOOL)release
{
	if (_checkSession) return;
	_checkingRelease = release;
	if (release) _releaseStatus = nil;
	else _networkStatus = nil;
	NSURLSession *session = [NSURLSession sessionWithConfiguration:AnnCheckConfiguration()
	    delegate:[[AnnibaleCheckDelegate alloc] init] delegateQueue:NSOperationQueue.mainQueue];
	_checkSession = session;
	[self.tableView reloadData];
	__weak typeof(self) weakSelf = self;
	if (release) {
		NSURL *latest = [NSURL URLWithString:[AnnProjectURL stringByAppendingString:@"/releases/latest"]];
		AnnCheckHEAD(session, latest, YES, ^(NSString *status) {
			[session finishTasksAndInvalidate];
			typeof(self) owner = weakSelf;
			if (!owner || owner->_checkSession != session) return;
			owner->_releaseStatus = status;
			owner->_checkSession = nil;
			[owner.tableView reloadData];
		});
	} else {
		NSURL *manifest = [[NSBundle mainBundle] URLForResource:@"packages" withExtension:@"json"];
		NSData *data = manifest ? [NSData dataWithContentsOfURL:manifest] : nil;
		id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
		NSArray *packages = [json isKindOfClass:NSArray.class] ? json : @[];
		NSURL *targets[] = {
			[NSURL URLWithString:AnnProjectURL],
			AnnSourceURL(packages, @"url", @"apt.procurs.us", @"/bootstraps/"),
			AnnSourceURL(packages, @"url", @"github.com", @"/Sileo/Sileo/releases/download/"),
			AnnSourceURL(packages, @"mirror", @"apt.procurs.us", @"/pool/main/iphoneos-arm64-rootless/1800/sileo/"),
		};
		__block NSArray<NSString *> *local;
		NSMutableArray<NSString *> *remote = [NSMutableArray array];
		dispatch_group_t group = dispatch_group_create();
		dispatch_group_async(group, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
			local = @[AnnLinkStatus("en0"), AnnLinkStatus("pdp_ip0"), AnnDNSStatus()];
		});
		for (NSUInteger i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
			[remote addObject:@""];
			dispatch_group_enter(group);
			AnnCheckHEAD(session, targets[i], NO, ^(NSString *status) {
				remote[i] = status;
				dispatch_group_leave(group);
			});
		}
		dispatch_group_notify(group, dispatch_get_main_queue(), ^{
			[session finishTasksAndInvalidate];
			typeof(self) owner = weakSelf;
			if (!owner || owner->_checkSession != session) return;
			owner->_networkStatus = [local arrayByAddingObjectsFromArray:remote];
			owner->_checkSession = nil;
			[owner.tableView reloadData];
		});
	}
}

- (void)promptSafeModeReboot
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"以安全模式重启"
	    message:@"单次安全模式将跳过 NVRAM 自定义启动参数、无根环境与全部插件，进入桌面后自动清除该标记；下次正常重启即恢复原设置。"
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:@"标准安全模式（仅本次）" style:UIAlertActionStyleDefault
	    handler:^(__unused UIAlertAction *a) {
		[self armSafeModeLevel:1 label:@"标准安全模式"];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"安全模式 + 保守图形基线（仅本次）" style:UIAlertActionStyleDestructive
	    handler:^(__unused UIAlertAction *a) {
		[self armSafeModeLevel:2 label:@"安全模式 + 保守图形基线"];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)armSafeModeLevel:(int)level label:(NSString *)label
{
	[[AnnibaleSettingsClient sharedClient] setSafeModeLevel:level completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
		UIAlertController *res = [UIAlertController alertControllerWithTitle:(ok ? @"已设置单次安全模式" : @"设置失败")
		    message:(ok ? [NSString stringWithFormat:@"已写入 %@ 标记。请在「设置 -> 通用 -> 关机」或使用电源键重启设备，启动完成将自动清除该标记。", label]
		                : (msg ?: @"无法写入安全模式标记"))
		    preferredStyle:UIAlertControllerStyleAlert];
		[res addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
		[self presentViewController:res animated:YES completion:nil];
	}];
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return 4;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	switch (section) {
	case 0: return @"设备标识与系统版本（只读）";
	case 1: return @"单次安全模式启动";
	case 3: return @"网络与更新";
	default: return @"关于与开源许可";
	}
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (section == 0) {
		return @"轻点序列号可显示或隐藏完整内容。";
	}
	if (section == 2) {
		return @"首次启用无根环境时，控制应用会从上游下载 Procursus 和 Sileo。";
	}
	if (section == 3) {
		return @"点按后才联网。网络自检会检查本机连接、解析 github.com，并读取 GitHub 和 Procursus 的响应头。版本检查仅查看 HackiOS 的发布标签。";
	}
	return nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	switch (section) {
	case 0: return 5;
	case 1: return 1;
	case 3: return 2 + (NSInteger)_networkStatus.count;
	default: return 3;
	}
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	if (indexPath.section == 3) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		if (indexPath.row < 2) {
			BOOL release = indexPath.row == 1;
			cfg.text = release ? @"检查 HackiOS 新版本" : @"网络自检";
			cfg.image = [UIImage systemImageNamed:release ? @"arrow.down.circle" : @"network"];
			cfg.textProperties.color = _checkSession ? UIColor.secondaryLabelColor : UIColor.systemBlueColor;
			if (_checkSession && _checkingRelease == release) {
				cfg.secondaryText = @"正在检查…";
			} else if (release) {
				cfg.secondaryText = _releaseStatus;
			}
			if (_checkSession) cell.selectionStyle = UITableViewCellSelectionStyleNone;
		} else {
			NSArray *titles = @[@"Wi-Fi", @"蜂窝数据", @"DNS · github.com", @"GitHub 项目", @"Procursus", @"Sileo · GitHub", @"Sileo · Procursus"];
			NSUInteger i = (NSUInteger)indexPath.row - 2;
			cfg = [UIListContentConfiguration valueCellConfiguration];
			cfg.text = titles[i];
			cfg.secondaryText = _networkStatus[i];
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
		}
		cfg.secondaryTextProperties.numberOfLines = 2;
		cell.contentConfiguration = cfg;
		return cell;
	}
	if (indexPath.section == 1) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = @"以安全模式重启…";
		cfg.textProperties.color = UIColor.systemOrangeColor;
		cfg.image = [UIImage systemImageNamed:@"shield.lefthalf.filled"];
		cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
		cell.contentConfiguration = cfg;
		return cell;
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
	UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
	cfg.secondaryTextProperties.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];

	if (indexPath.section == 0) {
		if (indexPath.row == 0) {
			cfg.text = @"序列号";
			cfg.secondaryText = (_serialRevealed && _info.serialRaw.length > 0)
			    ? _info.serialRaw
			    : (_info.serialMasked.length > 0 ? _info.serialMasked : @"--");
			cfg.image = [UIImage systemImageNamed:(_serialRevealed ? @"eye.slash" : @"eye")];
			cfg.imageProperties.tintColor = UIColor.systemBlueColor;
		} else if (indexPath.row == 1) {
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			cfg.text = @"硬件型号";
			cfg.secondaryText = _info.model.length > 0 ? _info.model : @"--";
		} else if (indexPath.row == 2) {
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			cfg.text = @"系统版本";
			cfg.secondaryText = _info.osVersion.length > 0 ? _info.osVersion : @"--";
		} else if (indexPath.row == 3) {
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			cfg.text = @"控制应用版本";
			NSString *ver = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"--";
			cfg.secondaryText = ver;
		} else {
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			cfg = [cell defaultContentConfiguration];
			cfg.text = @"内核构建";
			cfg.secondaryText = _info.kernelVersion.length > 0 ? _info.kernelVersion : @"--";
			cfg.secondaryTextProperties.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
			cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
			cfg.secondaryTextProperties.numberOfLines = 3;
		}
		cell.contentConfiguration = cfg;
		return cell;
	}

	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	if (indexPath.row == 0) {
		cfg = [cell defaultContentConfiguration];
		cfg.text = @"项目仓库";
		cfg.secondaryText = @"github.com/iola1999/hackios-redmi-k90-annibale";
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
	} else if (indexPath.row == 1) {
		cfg = [cell defaultContentConfiguration];
		cfg.text = @"核心组件许可";
		cfg.secondaryText = @"XNU、Mesa、TrollStore 和软件包安装工具";
		cell.selectionStyle = UITableViewCellSelectionStyleDefault;
		cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
	} else {
		cfg = [cell defaultContentConfiguration];
		cfg.text = @"可选外部组件上游";
		cfg.secondaryText = @"Procursus (apt.procurs.us) · Sileo (github.com/Sileo) · ElleKit (ellekit.space)";
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cfg.secondaryTextProperties.numberOfLines = 2;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 0 && indexPath.row == 0) {
		_serialRevealed = !_serialRevealed;
		[self.tableView reloadRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationNone];
	} else if (indexPath.section == 1) {
		[self promptSafeModeReboot];
	} else if (indexPath.section == 2 && indexPath.row == 1) {
		UIViewController *vc = [[UIViewController alloc] init];
		vc.title = @"开源许可";
		UITextView *notice = [[UITextView alloc] init];
		notice.editable = NO;
		notice.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
		notice.adjustsFontForContentSizeCategory = YES;
		notice.textContainerInset = UIEdgeInsetsMake(16, 16, 16, 16);
		NSURL *url = [[NSBundle mainBundle] URLForResource:@"NOTICE" withExtension:@"txt"];
		NSString *text = url ? [NSString stringWithContentsOfURL:url encoding:NSUTF8StringEncoding error:nil] : nil;
		notice.text = [@"XNU (APSL-2.0) · Mesa ir3 (MIT) · TrollStore (MIT)\n\n" stringByAppendingString:text ?: @""];
		vc.view = notice;
		[self.navigationController pushViewController:vc animated:YES];
	} else if (indexPath.section == 3 && indexPath.row < 2) {
		[self startCheckForRelease:indexPath.row == 1];
	}
}

@end
