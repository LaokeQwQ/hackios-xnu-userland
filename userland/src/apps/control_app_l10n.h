/*
 * control_app_l10n.h - Localization helpers for AnnibaleControl.app.
 * Uses standard iOS NSBundle .lproj lookup (en.lproj / zh-Hans.lproj) while
 * keeping pure-C catalog/parser headers returning their canonical zh-Hans keys.
 */
#ifndef ANNIBALE_CONTROL_APP_L10N_H
#define ANNIBALE_CONTROL_APP_L10N_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

static inline NSString *
AnnLS(const char * _Nullable utf8)
{
	if (utf8 == NULL || utf8[0] == '\0') {
		return @"";
	}
	NSString *key = [NSString stringWithUTF8String:utf8];
	if (key == nil) {
		return @"";
	}
	return NSLocalizedString(key, nil);
}

static inline NSString *
AnnLIpaDetail(const char * _Nullable utf8)
{
	if (utf8 == NULL || utf8[0] == '\0') {
		return @"";
	}
	NSString *raw = [NSString stringWithUTF8String:utf8];
	if (raw == nil) {
		return @"";
	}
	NSString *exact = NSLocalizedString(raw, nil);
	if (![exact isEqualToString:raw]) {
		return exact;
	}
	/* Translate the 6 parameterized status strings emitted by annibale_ipa_preflight.h. */
	unsigned int uval = 0;
	int ival = 0;
	if (sscanf(utf8, "不支持的 ZIP 压缩方式（method=%u）", &uval) == 1) {
		return [NSString stringWithFormat:NSLocalizedString(@"不支持的 ZIP 压缩方式（method=%u）", nil), uval];
	}
	if (sscanf(utf8, "ZIP 压缩数据损坏（zlib=%d）", &ival) == 1) {
		return [NSString stringWithFormat:NSLocalizedString(@"ZIP 压缩数据损坏（zlib=%d）", nil), ival];
	}
	if ([raw hasPrefix:@"归档中缺少主程序文件："]) {
		NSString *name = [raw substringFromIndex:[@"归档中缺少主程序文件：" length]];
		return [NSString stringWithFormat:NSLocalizedString(@"归档中缺少主程序文件：%@", nil), name];
	}
	if (sscanf(utf8, "Universal Mach-O 切片数异常（%u）", &uval) == 1) {
		return [NSString stringWithFormat:NSLocalizedString(@"Universal Mach-O 切片数异常（%u）", nil), uval];
	}
	if ([raw hasPrefix:@"未包含 ARM64 可执行架构切片（当前："] && [raw hasSuffix:@"）"]) {
		NSUInteger plen = [@"未包含 ARM64 可执行架构切片（当前：" length];
		NSString *archs = [raw substringWithRange:NSMakeRange(plen, raw.length - plen - 1)];
		if ([archs isEqualToString:@"未知"]) {
			archs = NSLocalizedString(@"未知", nil);
		}
		return [NSString stringWithFormat:NSLocalizedString(@"未包含 ARM64 可执行架构切片（当前：%@）", nil), archs];
	}
	if (sscanf(utf8, "检测到 FairPlay 加密（cryptid=%u），本机缺少 FairPlay 硬件解密，请改用已砸壳安装包", &uval) == 1) {
		return [NSString stringWithFormat:NSLocalizedString(
		    @"检测到 FairPlay 加密（cryptid=%u），本机缺少 FairPlay 硬件解密，请改用已砸壳安装包", nil), uval];
	}
	return raw;
}

NS_ASSUME_NONNULL_END

#endif /* ANNIBALE_CONTROL_APP_L10N_H */
