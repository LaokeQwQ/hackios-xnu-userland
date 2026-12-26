/*
 * control_app_jb_vc.m - Opt-in rootless /var/jb environment, separate tweak
 * injection toggle (gated on jb_enabled + installed ElleKit injector), and
 * SpringBoard crash-loop Safe Mode recovery UI (Post-v0.3.6 P2).
 *
 * Zero third-party binaries are bundled in HackiOS; upstream components are
 * managed separately by the user.
 */
#import "control_app_client.h"

@implementation AnnibaleRootlessViewController {
	AnnibaleSafeModeState *_sm;
	AnnibaleJBState *_jb;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = @"无根环境与插件管理";
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
	    initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reloadState)];
	_sm = [AnnibaleSettingsClient sharedClient].safeModeState;
	_jb = [AnnibaleSettingsClient sharedClient].jbState;
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self reloadState];
}

- (void)reloadState
{
	[[AnnibaleSettingsClient sharedClient] refreshExtendedStateWithCompletion:^(__unused BOOL ok) {
		self->_sm = [AnnibaleSettingsClient sharedClient].safeModeState;
		self->_jb = [AnnibaleSettingsClient sharedClient].jbState;
		[self.tableView reloadData];
	}];
}

- (void)showAlertTitle:(NSString *)title message:(NSString *)msg
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
	    message:msg preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)jbSwitchChanged:(UISwitch *)sw
{
	BOOL target = sw.isOn;
	if (target) {
		UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"启用可选无根环境 (/var/jb)？"
		    message:@"本系统不包含第三方越狱二进制。开启后将在 /private/var/annibale-jb/procursus 维护持久化无根前缀并建立 /var/jb 符号链接，Procursus 与 Sileo 需从上游源（apt.procurs.us、github.com/Sileo）获取。关闭时自动保留已安装包数据。"
		    preferredStyle:UIAlertControllerStyleAlert];
		[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *a) {
			sw.on = NO;
		}]];
		[ac addAction:[UIAlertAction actionWithTitle:@"确认开启" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
			[[AnnibaleSettingsClient sharedClient] setJBEnabled:YES completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
				[self reloadState];
				if (!ok) [self showAlertTitle:@"开启失败" message:(msg ?: @"无法更新无根状态")];
			}];
		}]];
		[self presentViewController:ac animated:YES completion:nil];
		return;
	}
	[[AnnibaleSettingsClient sharedClient] setJBEnabled:NO completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
		[self reloadState];
		if (!ok) {
			[self showAlertTitle:@"关闭失败" message:(msg ?: @"无法停用无根环境")];
		} else {
			[self showAlertTitle:@"已停用 /var/jb" message:@"已移除 /var/jb 链接并关闭插件注入，原用户包与配置仍保存在 /private/var/annibale-jb/procursus。"];
		}
	}];
}

- (void)tweaksSwitchChanged:(UISwitch *)sw
{
	BOOL target = sw.isOn;
	if (!target) {
		[[AnnibaleSettingsClient sharedClient] setTweaksEnabled:NO completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			if (!ok) [self showAlertTitle:@"关闭失败" message:(msg ?: @"")];
		}];
		return;
	}
	if (!_jb.jbEnabled || !_jb.injectorInstalled) {
		sw.on = NO;
		[self showAlertTitle:@"不满足开启条件"
		             message:@"插件注入要求先开启无根环境 (/var/jb) 并从上游（ellekit.space）安装 ElleKit 挂钩库。"];
		return;
	}
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"确认开启插件注入？"
	    message:@"插件由用户自行承担稳定性风险。系统已内置 19 个核心守护进程硬排除列表（含「K90 控制」），若 SpringBoard 在 60 秒内连续异常退出 2 次将自动切入安全模式并记录嫌疑插件。"
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *a) {
		sw.on = NO;
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"确认开启" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] setTweaksEnabled:YES completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			if (!ok) [self showAlertTitle:@"开启失败" message:(msg ?: @"")];
		}];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)confirmClearSafeMode
{
	[[AnnibaleSettingsClient sharedClient] clearSafeModeWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
		[self reloadState];
		[self showAlertTitle:(ok ? @"已清除崩溃安全模式" : @"清除失败")
		             message:(ok ? @"安全模式标记已清除，注销桌面或重启后生效。" : (msg ?: @""))];
	}];
}

- (void)confirmWipeJB
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"彻底清除无根环境？"
	    message:@"将删除 /private/var/annibale-jb/procursus 中的全部包与配置、移除 /var/jb 链接并关闭插件注入，不影响系统数据、照片与普通已安装应用。"
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:@"彻底清除无根环境" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] wipeJBWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			[self showAlertTitle:(ok ? @"已彻底清除" : @"清除失败")
			             message:(ok ? @"已删除 /private/var/annibale-jb/procursus 与相关开关标记。" : (msg ?: @""))];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return 3;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	switch (section) {
	case 0: return @"当前状态";
	case 1: return @"可选开关（默认全部关闭）";
	default: return @"安全模式与维护";
	}
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (section == 1) {
		return @"「无根环境」与「插件注入」彼此解耦：可仅启用命令行与包管理，保持插件注入关闭。";
	}
	return nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	switch (section) {
	case 0: return 4;
	case 1: return 2;
	default: return _sm.crashSafeMode ? 2 : 1;
	}
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	if (indexPath.section == 0) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
		if (indexPath.row == 0) {
			cfg.text = @"无根目录状态";
			if (!_jb.jbPresent) cfg.secondaryText = @"未部署前缀";
			else if (_jb.jbLinked) cfg.secondaryText = @"已链接 (/var/jb)";
			else cfg.secondaryText = @"已留存（未启用）";
		} else if (indexPath.row == 1) {
			cfg.text = @"ElleKit 挂钩库";
			cfg.secondaryText = _jb.injectorInstalled ? @"已就绪" : @"未安装";
		} else if (indexPath.row == 2) {
			cfg.text = @"已安装插件数";
			cfg.secondaryText = [NSString stringWithFormat:@"%u", _jb.tweakCount];
		} else {
			cfg.text = @"安全模式状态";
			if (_sm.bootSafeMode) cfg.secondaryText = _sm.bootSafeGfx ? @"单次安全启动（保守图形）" : @"单次安全启动";
			else if (_sm.crashSafeMode) cfg.secondaryText = _sm.culprit.length > 0 ? [NSString stringWithFormat:@"崩溃熔断（%@）", _sm.culprit] : @"崩溃熔断已触发";
			else cfg.secondaryText = @"正常";
		}
		cell.contentConfiguration = cfg;
		return cell;
	}

	if (indexPath.section == 1) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		UISwitch *sw = [[UISwitch alloc] init];
		if (indexPath.row == 0) {
			cfg.text = @"无根环境 (/var/jb)";
			cfg.secondaryText = @"持久化位于 /private/var/annibale-jb/procursus";
			sw.on = _jb.jbEnabled;
			[sw addTarget:self action:@selector(jbSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		} else {
			cfg.text = @"插件注入";
			cfg.secondaryText = (_jb.jbEnabled && _jb.injectorInstalled)
			    ? @"受 19 项系统进程保护与崩溃自动安全模式约束"
			    : @"需先开启无根环境并安装 ElleKit";
			sw.on = _jb.tweaksEnabled;
			sw.enabled = (_jb.jbEnabled && _jb.injectorInstalled) || _jb.tweaksEnabled;
			[sw addTarget:self action:@selector(tweaksSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		}
		cell.contentConfiguration = cfg;
		cell.accessoryView = sw;
		return cell;
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
	if (_sm.crashSafeMode && indexPath.row == 0) {
		cfg.text = @"退出崩溃安全模式";
		cfg.textProperties.color = UIColor.systemOrangeColor;
		cfg.textProperties.alignment = UIListContentTextAlignmentCenter;
	} else {
		cfg.text = @"彻底清除无根环境";
		cfg.textProperties.color = UIColor.systemRedColor;
		cfg.textProperties.alignment = UIListContentTextAlignmentCenter;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section != 2) return;
	if (_sm.crashSafeMode && indexPath.row == 0) {
		[self confirmClearSafeMode];
	} else {
		[self confirmWipeJB];
	}
}

@end
