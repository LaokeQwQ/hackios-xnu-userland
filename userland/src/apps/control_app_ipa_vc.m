/*
 * control_app_ipa_vc.m - Strictly read-only in-app local .ipa static preflight
 * checker (UID 501 only, zero daemon IPC, zero disk writes).
 *
 * Validates ZIP/ZIP64 headers, path/symlink safety, Payload/<app>.app/Info.plist
 * metadata, ARM64/ARM64e Mach-O slice presence, and FairPlay encryption status.
 */
#import "control_app_client.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include "annibale_ipa_preflight.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

@interface AnnibaleIpaResult : NSObject
@property (nonatomic, assign) enum ann_ipa_status status;
@property (nonatomic, copy) NSString *fileName;
@property (nonatomic, assign) uint64_t fileSize;
@property (nonatomic, assign) uint32_t entryCount;
@property (nonatomic, assign) uint32_t symlinkCount;
@property (nonatomic, assign) uint64_t uncompressedBytes;
@property (nonatomic, copy) NSString *detail;
@property (nonatomic, copy) NSString *displayName;
@property (nonatomic, copy) NSString *bundleId;
@property (nonatomic, copy) NSString *versionText;
@property (nonatomic, copy) NSString *minOsVersion;
@property (nonatomic, copy) NSString *executableName;
@property (nonatomic, copy) NSString *archsText;
@property (nonatomic, assign) BOOL encrypted;
@property (nonatomic, assign) uint32_t cryptid;
@end

@implementation AnnibaleIpaResult
- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_fileName = @"";
		_detail = @"";
		_displayName = @"";
		_bundleId = @"";
		_versionText = @"";
		_minOsVersion = @"";
		_executableName = @"";
		_archsText = @"";
	}
	return self;
}
@end

static NSString *
AnnFormatBytes(uint64_t bytes)
{
	if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
		return [NSString stringWithFormat:@"%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0)];
	}
	if (bytes >= 1024ULL * 1024ULL) {
		return [NSString stringWithFormat:@"%.1f MB", (double)bytes / (1024.0 * 1024.0)];
	}
	if (bytes >= 1024ULL) {
		return [NSString stringWithFormat:@"%.1f KB", (double)bytes / 1024.0];
	}
	return [NSString stringWithFormat:@"%llu B", (unsigned long long)bytes];
}

static NSString *
AnnPlistString(NSDictionary *dict, NSString *key)
{
	id val = dict[key];
	return [val isKindOfClass:NSString.class] ? (NSString *)val : @"";
}

static AnnibaleIpaResult *
AnnRunIpaPreflight(NSURL *url)
{
	AnnibaleIpaResult *res = [[AnnibaleIpaResult alloc] init];
	res.fileName = url.lastPathComponent ?: NSLocalizedString(@"未命名安装包", nil);

	BOOL scoped = [url startAccessingSecurityScopedResource];
	const char *path = url.fileSystemRepresentation;
	int fd = (path != NULL && path[0] != '\0') ? open(path, O_RDONLY | O_CLOEXEC) : -1;
	if (fd < 0) {
		if (scoped) [url stopAccessingSecurityScopedResource];
		res.status = ANN_IPA_ERR_IO;
		res.detail = NSLocalizedString(@"无法以只读方式打开所选文件。", nil);
		return res;
	}

	struct stat sb;
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 0) {
		close(fd);
		if (scoped) [url stopAccessingSecurityScopedResource];
		res.status = ANN_IPA_ERR_IO;
		res.detail = NSLocalizedString(@"所选对象不是普通文件。", nil);
		return res;
	}
	uint64_t fileSize = (uint64_t)sb.st_size;
	res.fileSize = fileSize;

	struct ann_ipa_scan scan;
	uint8_t *plistBuf = NULL;
	size_t plistLen = 0;
	enum ann_ipa_status st = ann_ipa_scan_zip(fd, fileSize, &scan, &plistBuf, &plistLen);
	res.entryCount = scan.entry_count;
	res.symlinkCount = scan.symlink_count;
	res.uncompressedBytes = scan.total_uncompressed;

	if (st != ANN_IPA_OK) {
		free(plistBuf);
		close(fd);
		if (scoped) [url stopAccessingSecurityScopedResource];
		res.status = st;
		NSString *detail = AnnLIpaDetail(scan.detail);
		res.detail = detail.length > 0 ? detail : NSLocalizedString(@"归档结构检查未通过。", nil);
		return res;
	}

	NSData *plistData = [NSData dataWithBytesNoCopy:plistBuf length:plistLen freeWhenDone:YES];
	id parsed = [NSPropertyListSerialization propertyListWithData:plistData
	                                                      options:NSPropertyListImmutable
	                                                       format:NULL
	                                                        error:NULL];
	if (![parsed isKindOfClass:NSDictionary.class]) {
		close(fd);
		if (scoped) [url stopAccessingSecurityScopedResource];
		res.status = ANN_IPA_ERR_NO_APP;
		res.detail = NSLocalizedString(@"Info.plist 格式损坏或无法解析。", nil);
		return res;
	}

	NSDictionary *info = (NSDictionary *)parsed;
	NSString *disp = AnnPlistString(info, @"CFBundleDisplayName");
	if (disp.length == 0) disp = AnnPlistString(info, @"CFBundleName");
	NSString *execName = AnnPlistString(info, @"CFBundleExecutable");
	if (disp.length == 0) disp = execName;
	res.displayName = disp;
	res.bundleId = AnnPlistString(info, @"CFBundleIdentifier");
	NSString *shortVer = AnnPlistString(info, @"CFBundleShortVersionString");
	NSString *buildVer = AnnPlistString(info, @"CFBundleVersion");
	if (shortVer.length > 0 && buildVer.length > 0 && ![shortVer isEqualToString:buildVer]) {
		res.versionText = [NSString stringWithFormat:@"%@ (%@)", shortVer, buildVer];
	} else {
		res.versionText = shortVer.length > 0 ? shortVer : buildVer;
	}
	res.minOsVersion = AnnPlistString(info, @"MinimumOSVersion");
	res.executableName = execName;

	if (execName.length == 0) {
		close(fd);
		if (scoped) [url stopAccessingSecurityScopedResource];
		res.status = ANN_IPA_ERR_MISSING_EXEC;
		res.detail = NSLocalizedString(@"Info.plist 缺少 CFBundleExecutable 字段。", nil);
		return res;
	}

	struct ann_ipa_macho_report macho;
	st = ann_ipa_inspect_executable(fd, fileSize, &scan, execName.UTF8String, &macho);
	close(fd);
	if (scoped) [url stopAccessingSecurityScopedResource];

	res.status = st;
	res.archsText = [NSString stringWithUTF8String:macho.archs] ?: @"";
	res.encrypted = macho.encrypted ? YES : NO;
	res.cryptid = macho.cryptid;
	res.detail = AnnLIpaDetail(macho.detail);
	return res;
}

@interface AnnibaleIpaPreflightViewController () <UIDocumentPickerDelegate>
@end

@implementation AnnibaleIpaPreflightViewController {
	AnnibaleIpaResult *_result;
	BOOL _busy;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = NSLocalizedString(@"本地 IPA 预检", nil);
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
}

- (void)openPicker
{
	if (_busy) return;
	NSMutableArray<UTType *> *types = [NSMutableArray array];
	UTType *ipaType = [UTType typeWithFilenameExtension:@"ipa"];
	if (ipaType != nil) [types addObject:ipaType];
	[types addObject:UTTypeZIP];
	[types addObject:UTTypeData];

	UIDocumentPickerViewController *picker =
	    [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:NO];
	picker.delegate = self;
	picker.allowsMultipleSelection = NO;
	[self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(__unused UIDocumentPickerViewController *)controller
    didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls
{
	NSURL *url = urls.firstObject;
	if (url == nil) return;
	_busy = YES;
	[self.tableView reloadData];
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		AnnibaleIpaResult *res = AnnRunIpaPreflight(url);
		dispatch_async(dispatch_get_main_queue(), ^{
			self->_busy = NO;
			self->_result = res;
			[self.tableView reloadData];
		});
	});
}

- (void)documentPickerWasCancelled:(__unused UIDocumentPickerViewController *)controller
{
	/* Nothing to update on cancel. */
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	if (_result == nil) return 1;
	return (_result.bundleId.length > 0 || _result.archsText.length > 0 || _result.entryCount > 0) ? 3 : 2;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	if (section == 0) return NSLocalizedString(@"选择本地安装包", nil);
	if (section == 1) return NSLocalizedString(@"预检结论", nil);
	return NSLocalizedString(@"应用与归档信息", nil);
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (section == 0) {
		return NSLocalizedString(@"全程以只读方式在本地检查 ZIP 路径安全、符号链接边界、Info.plist、ARM64 架构与 FairPlay 加密标志，不解压、不安装、不联网。", nil);
	}
	return nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	if (section == 0) return 1;
	if (section == 1) return 1;
	return 7;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	if (indexPath.section == 0) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = _busy ? NSLocalizedString(@"正在预检安装包…", nil) : NSLocalizedString(@"选择本地 .ipa 文件…", nil);
		cfg.textProperties.color = _busy ? UIColor.secondaryLabelColor : UIColor.systemBlueColor;
		cfg.image = [UIImage systemImageNamed:@"doc.badge.gearshape"];
		cfg.imageProperties.tintColor = _busy ? UIColor.secondaryLabelColor : UIColor.systemBlueColor;
		if (_busy) cell.selectionStyle = UITableViewCellSelectionStyleNone;
		cell.contentConfiguration = cfg;
		return cell;
	}

	if (indexPath.section == 1) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.secondaryTextProperties.numberOfLines = 0;
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;

		if (_result.status == ANN_IPA_OK) {
			cfg.text = NSLocalizedString(@"预检通过（可正常侧载）", nil);
			cfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
			cfg.imageProperties.tintColor = UIColor.systemGreenColor;
		} else if (_result.status == ANN_IPA_ERR_ENCRYPTED) {
			cfg.text = NSLocalizedString(@"安装包已加密（FairPlay）", nil);
			cfg.image = [UIImage systemImageNamed:@"lock.shield.fill"];
			cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
		} else if (_result.status == ANN_IPA_ERR_NO_ARM64) {
			cfg.text = NSLocalizedString(@"架构不兼容（缺少 ARM64）", nil);
			cfg.image = [UIImage systemImageNamed:@"cpu"];
			cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
		} else {
			cfg.text = NSLocalizedString(@"预检未通过（存在安全或结构问题）", nil);
			cfg.image = [UIImage systemImageNamed:@"exclamationmark.triangle.fill"];
			cfg.imageProperties.tintColor = UIColor.systemRedColor;
		}
		cfg.secondaryText = _result.detail.length > 0 ? _result.detail : _result.fileName;
		cell.contentConfiguration = cfg;
		return cell;
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
	cfg.secondaryTextProperties.numberOfLines = 2;

	switch (indexPath.row) {
	case 0:
		cfg.text = NSLocalizedString(@"文件", nil);
		cfg.secondaryText = [NSString stringWithFormat:@"%@ (%@)", _result.fileName, AnnFormatBytes(_result.fileSize)];
		break;
	case 1:
		cfg.text = NSLocalizedString(@"应用名称", nil);
		cfg.secondaryText = _result.displayName.length > 0 ? _result.displayName : @"--";
		break;
	case 2:
		cfg.text = @"Bundle ID";
		cfg.secondaryText = _result.bundleId.length > 0 ? _result.bundleId : @"--";
		cfg.secondaryTextProperties.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
		break;
	case 3:
		cfg.text = NSLocalizedString(@"版本 / 最低系统", nil);
		cfg.secondaryText = [NSString stringWithFormat:@"%@ · iOS %@",
		    _result.versionText.length > 0 ? _result.versionText : @"--",
		    _result.minOsVersion.length > 0 ? _result.minOsVersion : @"--"];
		break;
	case 4:
		cfg.text = NSLocalizedString(@"架构切片", nil);
		cfg.secondaryText = _result.archsText.length > 0 ? _result.archsText : @"--";
		cfg.secondaryTextProperties.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
		break;
	case 5:
		cfg.text = NSLocalizedString(@"加密状态", nil);
		if (_result.archsText.length == 0) {
			cfg.secondaryText = @"--";
		} else if (_result.encrypted) {
			cfg.secondaryText = [NSString stringWithFormat:NSLocalizedString(@"已加密 (cryptid=%u)", nil), _result.cryptid];
			cfg.secondaryTextProperties.color = UIColor.systemOrangeColor;
		} else {
			cfg.secondaryText = NSLocalizedString(@"未加密 (cryptid=0)", nil);
			cfg.secondaryTextProperties.color = UIColor.systemGreenColor;
		}
		break;
	default:
		cfg.text = NSLocalizedString(@"归档条目 / 解压大小", nil);
		cfg.secondaryText = [NSString stringWithFormat:NSLocalizedString(@"%u 项（符号链接 %u）· %@", nil),
		    _result.entryCount, _result.symlinkCount, AnnFormatBytes(_result.uncompressedBytes)];
		break;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 0 && indexPath.row == 0) {
		[self openPicker];
	}
}

@end
