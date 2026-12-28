/* User-initiated installation, recovery and removal of the optional environment. */
#import "control_app_client.h"
#include "control_app_download.inc"
#include "control_app_irisin.inc"

@implementation AnnibaleRootlessViewController {
	AnnibaleSafeModeState *_sm;
	AnnibaleJBState *_jb;
	NSArray<AnnibaleJBDaemonEntry *> *_daemons;
	AnnibalePackageDownload *_download;
	NSString *_activity;
	BOOL _ready;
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
	_daemons = @[];
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self reloadState];
}

- (void)reloadState
{
	if (_activity) return;
	_ready = NO;
	self.navigationItem.rightBarButtonItem.enabled = NO;
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	[client refreshExtendedStateWithCompletion:^(BOOL ok) {
		self->_ready = ok;
		self.navigationItem.rightBarButtonItem.enabled = YES;
		self->_sm = client.safeModeState;
		self->_jb = client.jbState;
		if (ok && self->_jb.jbLinked) {
			[client fetchJBDaemonsWithCompletion:^(NSArray<AnnibaleJBDaemonEntry *> *entries, __unused NSString *err) {
				self->_daemons = entries ?: @[];
				[self.tableView reloadData];
			}];
		} else {
			self->_daemons = @[];
			[self.tableView reloadData];
		}
	}];
}

- (void)showAlertTitle:(NSString *)title message:(NSString *)msg
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
	    message:msg preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)viewDidDisappear:(BOOL)animated
{
	[super viewDidDisappear:animated];
	[_download cancel];
}

- (void)setActivity:(NSString *)activity
{
	_activity = activity;
	self.navigationItem.rightBarButtonItem.enabled = activity == nil;
	[self.tableView reloadData];
}

- (void)finishInstallation:(BOOL)success message:(NSString *)message
{
	[self.navigationItem setHidesBackButton:NO animated:YES];
	[self setActivity:nil];
	[self reloadState];
	if (message && self.view.window) {
		[self showAlertTitle:success ? @"无根环境已开启" : @"未能开启无根环境" message:message];
	}
}

- (void)openManager
{
	NSString *name = _jb.usesIrisin ? @"Irisin" : @"Sileo";
	NSURL *url = [NSURL URLWithString:_jb.usesIrisin ? @"irisin://" : @"sileo://"];
	[[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL opened) {
		if (!opened && self.view.window) {
			[self showAlertTitle:[@"无法打开 " stringByAppendingString:name] message:@"请确认应用仍然安装在本机。"];
		}
	}];
}

- (void)installOwnGoal
{
	[self.navigationItem setHidesBackButton:YES animated:YES];
	[self setActivity:@"正在安装 OwnGoal 基础包…"];
	[[AnnibaleSettingsClient sharedClient] installOwnGoalWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
		[self finishInstallation:ok message:ok ? @"已安装 OwnGoal 基础包。" : nil];
		if (!ok && self.view.window) {
			UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Irisin 已保留" message:msg preferredStyle:UIAlertControllerStyleAlert];
			[alert addAction:[UIAlertAction actionWithTitle:@"稍后处理" style:UIAlertActionStyleCancel handler:nil]];
			[alert addAction:[UIAlertAction actionWithTitle:@"重试安装基础包" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
				[self installOwnGoal];
			}]];
			[self presentViewController:alert animated:YES completion:nil];
		}
	}];
}

- (void)chooseIrisinLayout
{
	AnnibaleInstallOptions *options = [AnnibaleInstallOptions new];
	__weak typeof(self) weakSelf = self;
	options.onVerified = ^(BOOL rootless, BOOL ownGoal) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		[owner setActivity:@"正在安装 Irisin…"];
		[owner.navigationController popToViewController:owner animated:NO];
		[owner.navigationItem setHidesBackButton:YES animated:NO];
		AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
		[client installIrisinRootless:rootless completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			if (!ok) {
				[owner finishInstallation:NO message:msg ?: @"安装未完成，请检查设备状态。"];
				return;
			}
			BOOL cleared = AnnClearDownloads();
			if (ownGoal) [owner installOwnGoal];
			else [owner finishInstallation:YES message:cleared ? @"已安装 Irisin。插件注入保持关闭。" : @"已安装 Irisin，部分下载文件未能清理。"];
		}];
	};
	[self.navigationController pushViewController:options animated:YES];
}

- (void)installDownloadedPackages
{
	[self.navigationItem setHidesBackButton:YES animated:YES];
	[self setActivity:@"正在安装 Procursus 和 Sileo…"];
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	[client refreshExtendedStateWithCompletion:^(BOOL ready) {
		if (!ready || client.safeModeState.active || client.jbState.jbPresent || client.jbState.prefixInUse) {
			[self finishInstallation:NO message:@"设备状态已变化或无法读取。请刷新后再试，原有配置已保留。"];
			return;
		}
		[client installJBWithCompletion:^(BOOL ok, __unused BOOL applied, __unused BOOL reboot, NSString *message) {
			if (!ok) {
				NSString *reason = message.length ? message : @"安装未完成。";
				[self finishInstallation:NO message:[reason stringByAppendingString:@"\n已校验的文件会保留，重新开启可重试。"]];
				return;
			}
			BOOL cleared = AnnClearDownloads();
			[self finishInstallation:YES message:cleared ? @"已安装 Procursus 和 Sileo。插件注入保持关闭。" :
			    @"已安装 Procursus 和 Sileo，部分下载文件未能清理。"];
		}];
	}];
}

- (void)downloadPackages
{
	_download = [[AnnibalePackageDownload alloc] init];
	[self setActivity:@"正在检查已有下载…"];
	__weak typeof(self) weakSelf = self;
	[_download startWithProgress:^(NSString *name, NSUInteger percent) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_activity = [NSString stringWithFormat:@"%@ · 总进度 %lu%%", name, (unsigned long)percent];
		NSIndexPath *row = [NSIndexPath indexPathForRow:0 inSection:1];
		[owner.tableView reloadRowsAtIndexPaths:@[row] withRowAnimation:UITableViewRowAnimationNone];
	} completion:^(BOOL ok, NSString *failure) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_download = nil;
		if (ok && owner.view.window) {
			[owner installDownloadedPackages];
		} else {
			NSString *message = failure ? [failure stringByAppendingString:@"\n重新开启可重试，已校验的文件会保留。"] : nil;
			[owner finishInstallation:NO message:message];
		}
	}];
}

- (void)jbSwitchChanged:(UISwitch *)sw
{
	BOOL target = sw.isOn;
	sw.on = _jb.jbEnabled;
	if (!_ready || _activity || (target && _sm.active)) return;
	if (target && _jb.prefixInUse) {
		[self showAlertTitle:@"目录已占用" message:@"目标位置已有内容，来源尚未确认。原有文件会保留。"];
		return;
	}
	BOOL install = target && !_jb.jbPresent;
	if (install && !_jb.installerAvailable) {
		[self showAlertTitle:@"需要更新固件" message:@"当前固件没有提供安装服务。更新固件后再开启无根环境。"];
		return;
	}
	if (install && _jb.irisinInstaller) {
		[self chooseIrisinLayout];
		return;
	}
	NSString *title = target ? @"启用无根环境？" : @"停用无根环境？";
	NSString *message = target ? @"继续使用已安装的软件包和配置。插件注入保持关闭。" :
	    @"同时关闭插件注入，保留已安装的软件包和配置。再次开启时可继续使用。";
	if (install) {
		title = @"下载并启用无根环境？";
		message = @"从 apt.procurs.us 下载 Procursus，从 GitHub 的 Sileo 项目和发布服务下载 Sileo 2.5.1。若无法建立连接，将尝试从 apt.procurs.us 获取同一份文件。\n\n"
		    @"下载约 24 MB，安装后约占 111 MB。控制应用会核对文件大小和 SHA-256。请仅安装可信软件包，第三方软件可能影响系统稳定性。\n\n"
		    @"Procursus 构建脚本采用 0BSD 许可，各软件包遵循各自许可。Sileo 采用 BSD 四条款许可。";
	}
	UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
	[alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	NSString *action = install ? @"下载并启用" : target ? @"确认启用" : @"确认停用";
	[alert addAction:[UIAlertAction actionWithTitle:action style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
		if (install) {
			[self downloadPackages];
			return;
		}
		[self setActivity:target ? @"正在启用…" : @"正在停用…"];
		[[AnnibaleSettingsClient sharedClient] setJBEnabled:target completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self setActivity:nil];
			[self reloadState];
			if (!ok) [self showAlertTitle:target ? @"开启失败" : @"停用失败" message:msg ?: @"请刷新后确认当前状态并重试。"];
		}];
	}]];
	[self presentViewController:alert animated:YES completion:nil];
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
	if (_sm.active || !_jb.jbEnabled || !_jb.injectorInstalled) {
		sw.on = NO;
		[self showAlertTitle:@"不满足开启条件"
		             message:@"请退出安全模式、开启无根环境并确认已安装 ElleKit。"];
		return;
	}
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"确认开启插件注入？"
	    message:@"第三方插件可能导致应用或主屏幕异常退出。主屏幕在 60 秒内连续异常退出两次时，系统会自动进入安全模式。"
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
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"退出崩溃安全模式？"
	    message:@"清除异常退出保护标记后，可立即重新载入主屏幕或稍后手动重启生效。"
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:@"退出并重新载入主屏幕" style:UIAlertActionStyleDefault
	    handler:^(__unused UIAlertAction *a) {
		AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
		[client clearSafeModeWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			if (!ok) {
				[self reloadState];
				[self showAlertTitle:@"清除失败" message:(msg ?: @"")];
				return;
			}
			[client respringWithCompletion:^(BOOL rok, __unused BOOL rap, __unused BOOL rrb, NSString *rmsg) {
				[self reloadState];
				if (!rok) [self showAlertTitle:@"已清除安全模式" message:(rmsg ?: @"请手动重启使设置生效。")];
			}];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"仅清除标记（稍后重启）" style:UIAlertActionStyleDefault
	    handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] clearSafeModeWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			[self showAlertTitle:(ok ? @"已清除崩溃安全模式" : @"清除失败")
			             message:(ok ? @"重新载入主屏幕或重启后生效。" : (msg ?: @""))];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)confirmRespring
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"重新载入主屏幕？"
	    message:@"将向 SpringBoard 发送重启信号以使插件或安全模式变更立即生效，未保存的前台页面状态会重置。"
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[ac addAction:[UIAlertAction actionWithTitle:@"重新载入" style:UIAlertActionStyleDestructive
	    handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] respringWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			if (!ok) [self showAlertTitle:@"重载失败" message:(msg ?: @"")];
		}];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)daemonSwitchChanged:(UISwitch *)sw
{
	NSInteger idx = sw.tag;
	if (idx < 0 || (NSUInteger)idx >= _daemons.count) return;
	AnnibaleJBDaemonEntry *d = _daemons[(NSUInteger)idx];
	BOOL target = sw.isOn;
	if (!target) {
		[[AnnibaleSettingsClient sharedClient] setJBDaemonLabel:d.label enabled:NO
		    completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			if (!ok) [self showAlertTitle:@"停用失败" message:(msg ?: @"")];
		}];
		return;
	}
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"启用后台服务「%@」？", d.label]
	    message:[NSString stringWithFormat:@"将立即运行 %@ 并在正常启动时随无根环境拉起；进入安全模式或停用无根环境时会自动跳过并停止。", d.program]
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *a) {
		sw.on = NO;
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"确认启用" style:UIAlertActionStyleDefault
	    handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] setJBDaemonLabel:d.label enabled:YES
		    completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self reloadState];
			if (!ok) [self showAlertTitle:@"启用失败" message:(msg ?: @"")];
		}];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (BOOL)offersDirectoryMaintenance
{
	if (_jb.jbPresent || _jb.jbEnabled || _jb.jbLinked) return NO;
	return _jb.prefixInUse ? _jb.directory == AnnibaleJBDirectoryArchivable :
	    _jb.directory == AnnibaleJBDirectoryArchived;
}

- (BOOL)offersWipe
{
	return !_jb.prefixInUse && _jb.directory != AnnibaleJBDirectoryEmpty;
}

- (void)confirmDirectoryMaintenance
{
	if (!_ready || _activity || _sm.active || ![self offersDirectoryMaintenance]) return;
	AnnibaleJBDirectory directory = _jb.directory;
	BOOL archive = directory == AnnibaleJBDirectoryArchivable;
	NSString *message = archive ?
	    @"旧目录会完整移到同一数据卷的保留位置。依赖原路径的工具可能暂时无法使用。\n\n不会删除文件，也不会自动下载、安装或启用无根环境。" :
	    @"备份会完整移回原位置，不再另存副本。恢复后，旧目录会重新占用这个位置。";
	UIAlertController *alert = [UIAlertController alertControllerWithTitle:archive ? @"备份旧目录？" : @"恢复旧目录？"
	    message:message preferredStyle:UIAlertControllerStyleAlert];
	[alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[alert addAction:[UIAlertAction actionWithTitle:archive ? @"确认备份" : @"确认恢复"
	    style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
		if (!self->_ready || self->_activity || self->_sm.active || self->_jb.directory != directory ||
		    ![self offersDirectoryMaintenance]) return;
		[self setActivity:archive ? @"正在备份旧目录…" : @"正在恢复旧目录…"];
		AnnibaleActionCompletion finish = ^(BOOL ok, __unused BOOL applied, __unused BOOL reboot, NSString *error) {
			[self setActivity:nil];
			[self reloadState];
			if (!self.view.window) return;
			if (ok) {
				[self showAlertTitle:archive ? @"旧目录已备份" : @"旧目录已恢复"
				    message:archive ? @"如需安装，请手动打开无根环境开关。清除无根环境时会保留这份备份。" : @"旧目录已移回原位置。"];
			} else {
				[self showAlertTitle:archive ? @"备份失败" : @"恢复失败" message:error ?: @"请刷新后查看目录状态。"];
			}
		};
		AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
		if (archive) [client archiveJBDirectoryWithCompletion:finish];
		else [client restoreJBDirectoryWithCompletion:finish];
	}]];
	[self presentViewController:alert animated:YES completion:nil];
}

- (void)confirmWipeJB
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"彻底清除无根环境？"
	    message:@"将关闭两个开关，永久删除无根环境中的软件包、插件、配置和下载文件，并移除由本应用安装的软件包管理器。单独安装的应用和旧目录备份会保留。"
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:@"彻底清除无根环境" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
		[self setActivity:@"正在清除…"];
		[[AnnibaleSettingsClient sharedClient] wipeJBWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			BOOL cleared = ok && AnnClearDownloads();
			[self setActivity:nil];
			[self reloadState];
			[self showAlertTitle:(ok ? @"已彻底清除" : @"清除失败")
			             message:(ok ? (cleared ? @"两个开关均已关闭。" : @"两个开关均已关闭，部分下载文件未能清理。") : msg ?: @"请刷新状态后重试。")];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - UITableViewDataSource

- (BOOL)showsDaemonsSection
{
	return _jb.jbLinked && _daemons.count > 0;
}

- (NSInteger)maintenanceSectionIndex
{
	return [self showsDaemonsSection] ? 3 : 2;
}

- (BOOL)offersRespring
{
	return _jb.jbLinked || _sm.crashSafeMode;
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return [self showsDaemonsSection] ? 4 : 3;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	if (section == 0) return @"当前状态";
	if (section == 1) return @"无根环境与插件";
	if ([self showsDaemonsSection] && section == 2) return @"可选后台服务";
	return @"安全模式与维护";
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if ([self showsDaemonsSection] && section == 2) {
		return @"仅列出程序位于无根目录内的服务，默认全部关闭，安全模式下自动跳过。";
	}
	if (section == [self maintenanceSectionIndex] && _ready && _jb.directory == AnnibaleJBDirectoryArchived) {
		return @"清除无根环境不会删除旧目录备份。原位置空闲且未安装无根环境时，可在正常模式下恢复。";
	}
	if (section == 1) {
		if (!_ready) return @"请刷新以获取当前状态。";
		if (_sm.active) return @"安全模式下只能停用。";
		if (_jb.prefixInUse) {
			if ([self offersDirectoryMaintenance])
				return @"发现非空旧目录。旧版调试组件也可能留下文件，仅凭目录无法判断来源。确认不再依赖原路径后，可在下方备份旧目录。";
			return @"目标位置已有内容，来源尚未确认。为保留原有文件，暂时无法启用。";
		}
		if (_jb.directory == AnnibaleJBDirectoryEmpty)
			return @"检测到空目录。确认安装后会自动处理，无需手动清理。";
		return @"无根环境和插件注入默认关闭。可单独使用包管理功能。";
	}
	return nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	if (section == 0) return 4;
	if (section == 1) return (_download || _jb.active) ? 3 : 2;
	if ([self showsDaemonsSection] && section == 2) return (NSInteger)_daemons.count;
	return (_sm.crashSafeMode ? 1 : 0) + ([self offersRespring] ? 1 : 0) +
	    ([self offersDirectoryMaintenance] ? 1 : 0) + ([self offersWipe] ? 1 : 0);
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	if (indexPath.section == 0) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
		if (indexPath.row == 0) {
			cfg.text = @"无根环境";
			if (_jb.prefixInUse) cfg.secondaryText = @"目录已占用";
			else if (!_jb.jbPresent) cfg.secondaryText = @"未安装";
			else if (_jb.active) cfg.secondaryText = @"已启用";
			else cfg.secondaryText = @"已安装，未启用";
		} else if (indexPath.row == 1) {
			cfg.text = @"ElleKit";
			cfg.secondaryText = _jb.injectorInstalled ? @"已就绪" : @"未安装";
		} else if (indexPath.row == 2) {
			cfg.text = @"已安装插件数";
			cfg.secondaryText = [NSString stringWithFormat:@"%u", _jb.tweakCount];
		} else {
			cfg.text = @"安全模式状态";
			if (_sm.bootSafeMode) cfg.secondaryText = _sm.bootSafeGfx ? @"单次安全启动（保守图形）" : @"单次安全启动";
			else if (_sm.crashSafeMode) cfg.secondaryText = _sm.culprit.length > 0 ? [NSString stringWithFormat:@"异常退出（%@）", _sm.culprit] : @"异常退出保护";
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
		if (indexPath.row == 2) {
			cfg.text = _download ? @"取消下载" : (_jb.usesIrisin ? @"打开 Irisin" : @"打开 Sileo");
			cfg.textProperties.color = _download ? UIColor.systemRedColor : UIColor.systemBlueColor;
			cell.userInteractionEnabled = _download || (_ready && !_activity && !_sm.active);
			cell.contentConfiguration = cfg;
			return cell;
		}
		UISwitch *sw = [[UISwitch alloc] init];
		if (indexPath.row == 0) {
			cfg.text = @"无根环境";
			cfg.secondaryText = _activity ?: (_jb.prefixInUse ? @"原有目录会保留，暂时无法启用" :
			    (_jb.jbPresent ? (_jb.usesIrisin ? (_jb.layout == 3 ? @"Irisin · RootHide" : @"Irisin · Rootless") : @"Sileo · Rootless") :
			    (_jb.irisinInstaller ? @"首次开启时选择 Irisin 环境布局" : @"首次开启将下载 Procursus 和 Sileo")));
			sw.enabled = _ready && !_activity && (_jb.jbEnabled || (!_sm.active && !_jb.prefixInUse));
			sw.on = _jb.jbEnabled;
			[sw addTarget:self action:@selector(jbSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		} else {
			cfg.text = @"插件注入";
			cfg.secondaryText = (_jb.jbEnabled && _jb.injectorInstalled)
			    ? @"异常退出时可通过安全模式恢复"
			    : @"需先开启无根环境并安装 ElleKit";
			sw.on = _jb.tweaksEnabled;
			sw.enabled = _ready && !_activity && ((_jb.jbLinked && _jb.jbEnabled && _jb.injectorInstalled && !_sm.active) || _jb.tweaksEnabled);
			[sw addTarget:self action:@selector(tweaksSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		}
		cell.contentConfiguration = cfg;
		cell.accessoryView = sw;
		return cell;
	}

	if ([self showsDaemonsSection] && indexPath.section == 2) {
		AnnibaleJBDaemonEntry *d = _daemons[(NSUInteger)indexPath.row];
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = d.label;
		cfg.secondaryText = d.running
		    ? [NSString stringWithFormat:@"运行中 (PID %d) · %@", d.pid, d.program]
		    : [NSString stringWithFormat:@"未运行 · %@", d.program];
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cell.contentConfiguration = cfg;
		UISwitch *sw = [[UISwitch alloc] init];
		sw.tag = indexPath.row;
		sw.on = d.enabled;
		sw.enabled = _ready && !_activity && (!_sm.active || d.enabled);
		[sw addTarget:self action:@selector(daemonSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		cell.accessoryView = sw;
		return cell;
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
	NSInteger row = indexPath.row;
	if (_sm.crashSafeMode && row-- == 0) {
		cfg.text = @"退出崩溃安全模式";
		cfg.textProperties.color = UIColor.systemOrangeColor;
	} else if ([self offersRespring] && row-- == 0) {
		cfg.text = @"重新载入主屏幕";
		cfg.textProperties.color = UIColor.systemBlueColor;
	} else if ([self offersDirectoryMaintenance] && row-- == 0) {
		cfg.text = _jb.directory == AnnibaleJBDirectoryArchivable ? @"备份旧目录" : @"恢复旧目录";
		cell.userInteractionEnabled = _ready && !_activity && !_sm.active;
		cfg.textProperties.color = cell.userInteractionEnabled ? UIColor.systemBlueColor : UIColor.tertiaryLabelColor;
	} else {
		cfg.text = @"彻底清除无根环境";
		cfg.textProperties.color = UIColor.systemRedColor;
	}
	cfg.textProperties.alignment = UIListContentTextAlignmentCenter;
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 1 && indexPath.row == 2) {
		if (_download) [_download cancel];
		else if (_jb.active && _ready && !_activity && !_sm.active) [self openManager];
		return;
	}
	if (indexPath.section != [self maintenanceSectionIndex] || !_ready || _activity) return;
	NSInteger row = indexPath.row;
	if (_sm.crashSafeMode && row-- == 0) {
		[self confirmClearSafeMode];
	} else if ([self offersRespring] && row-- == 0) {
		[self confirmRespring];
	} else if ([self offersDirectoryMaintenance] && row-- == 0) {
		[self confirmDirectoryMaintenance];
	} else if ([self offersWipe]) {
		[self confirmWipeJB];
	}
}

@end
