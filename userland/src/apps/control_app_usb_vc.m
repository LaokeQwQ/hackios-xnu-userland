/*
 * control_app_usb_vc.m - Native USB (S8) status monitor, persistent opt-in
 * NVRAM boot-arg switch, and one-tap Safe Mode Fastboot recovery screen.
 */
#import "control_app_client.h"

NSString *
AnnibaleUsbEnableWarningMessage(void)
{
	return NSLocalizedString(@"启用后，从手机闪存重启且使用含 S8 组件的内核时，USB-C 将切换为原生 iOS 数据连接（电脑下发载荷仍保持 Fastboot）。\n\n"
	    @"原生 USB 运行期间，USB Fastboot 调试通道与五指退回 Fastboot 不可用。\n\n"
	    @"可随时通过以下 4 种方式切回 Fastboot：\n"
	    @"1. 在本页关闭本开关并重启；\n"
	    @"2. 点击本页「以安全模式重启」（单次跳过自定义启动参数）；\n"
	    @"3. 重启时在引导菜单选择 Fastboot；\n"
	    @"4. 在首页执行「恢复全部出厂默认」。", nil);
}

static NSString *
AnnUsbcPartnerText(const struct ann_usbc_state *st)
{
	if (!st->has_text) {
		return NSLocalizedString(@"无法读取", nil);
	}
	enum ann_usbc_mode mode = ann_usbc_classify_mode(st);
	if (mode == ANN_USBC_MODE_NATIVE_PERSISTENT || mode == ANN_USBC_MODE_NATIVE_BOUNDED) {
		if (st->quiesced) {
			return NSLocalizedString(@"已静默（等待复位或重启）", nil);
		}
		if (st->cable_published) {
			return NSLocalizedString(@"已连接电脑主机（数据通道就绪）", nil);
		}
		return st->ucsi_allow_dev ? NSLocalizedString(@"主机已识别（等待接口激活）", nil) : NSLocalizedString(@"未连接电脑主机", nil);
	}
	if (!st->has_ucsi_conn || !st->ucsi_valid) {
		return NSLocalizedString(@"待机（无 UCSI 连接状态）", nil);
	}
	if (!st->ucsi_connected) {
		return NSLocalizedString(@"未接入数据线", nil);
	}
	if (st->ucsi_usb_partner && st->ucsi_partner_type == 1) {
		return NSLocalizedString(@"已连接电脑主机", nil);
	}
	if (st->ucsi_partner_type == 2) {
		return NSLocalizedString(@"已连接外设", nil);
	}
	if (st->ucsi_partner_type == 6) {
		return NSLocalizedString(@"已连接音频配件", nil);
	}
	return st->ucsi_power_source ? NSLocalizedString(@"对外供电中", nil) : NSLocalizedString(@"仅供电或未识别数据伙伴", nil);
}

static NSString *
AnnUsbcComponentText(const struct ann_usbc_state *st)
{
	if (!st->has_text) {
		return NSLocalizedString(@"无法读取", nil);
	}
	if (!st->has_s8 || st->stage == 0) {
		return NSLocalizedString(@"本次未启用（默认 Fastboot）", nil);
	}
	if (st->classes_ready) {
		return NSLocalizedString(@"已就绪（S8 原生组件已注册）", nil);
	}
	if (st->stage == 4) {
		return [NSString stringWithFormat:NSLocalizedString(@"交接校验未通过（错误码 %u）", nil), st->handoff_err];
	}
	return NSLocalizedString(@"未检测到 S8 注入组件", nil);
}

@implementation AnnibaleUsbViewController {
	AnnibaleTelemetry *_telemetry;
	NSTimer *_timer;
	BOOL _refreshing;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = NSLocalizedString(@"USB 模式与连接", nil);
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
	    initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(manualRefresh)];
	_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self manualRefresh];
	_timer = [NSTimer scheduledTimerWithTimeInterval:2.0 target:self
	    selector:@selector(pollTelemetry) userInfo:nil repeats:YES];
}

- (void)viewWillDisappear:(BOOL)animated
{
	[super viewWillDisappear:animated];
	[_timer invalidate];
	_timer = nil;
}

- (void)pollTelemetry
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	_telemetry = [client readLiveTelemetry];
	if ((!client.daemonConnected || ![client supportsSettingID:ANN_SET_ANNIBALE_USB]) && !_refreshing) {
		[self manualRefresh];
		return;
	}
	[self.tableView reloadData];
}

- (void)manualRefresh
{
	if (_refreshing) return;
	_refreshing = YES;
	_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
	[[AnnibaleSettingsClient sharedClient] refreshAllWithCompletion:^(__unused BOOL connected) {
		self->_refreshing = NO;
		self->_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
		[self.tableView reloadData];
	}];
}

- (void)commitUsbValue:(int32_t)val revertBlock:(nullable dispatch_block_t)revert
{
	[[AnnibaleSettingsClient sharedClient] setSettingID:ANN_SET_ANNIBALE_USB value:val
	    completion:^(BOOL ok, BOOL applied, BOOL reboot, NSString *msg) {
		if (!ok || (!applied && !reboot)) {
			if (revert != nil) revert();
			UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"无法保存 USB 设置", nil)
			    message:(msg ?: NSLocalizedString(@"请检查系统控制服务是否运行。", nil))
			    preferredStyle:UIAlertControllerStyleAlert];
			[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:ac animated:YES completion:nil];
			return;
		}
		self->_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
		[self.tableView reloadData];
	}];
}

- (void)usbSwitchChanged:(UISwitch *)sw
{
	BOOL wantOn = sw.isOn;
	if (!wantOn) {
		[self commitUsbValue:0 revertBlock:^{ sw.on = YES; }];
		return;
	}
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"确认开启持久化原生 USB 模式？", nil)
	    message:AnnibaleUsbEnableWarningMessage()
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *a) {
		sw.on = NO;
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"确认开启", nil) style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
		[self commitUsbValue:1 revertBlock:^{ sw.on = NO; }];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)promptSafeModeFastbootRecovery
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"以安全模式重启以恢复 Fastboot？", nil)
	    message:NSLocalizedString(@"单次安全模式将在下次重启时跳过 NVRAM 自定义启动参数（含 annibale_usb=1），直接以 Fastboot 模式启动；进入系统后会自动清除该标记。", nil)
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"写入单次安全模式标记", nil) style:UIAlertActionStyleDestructive
	    handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] setSafeModeLevel:1 completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			UIAlertController *res = [UIAlertController alertControllerWithTitle:(ok ? NSLocalizedString(@"已设置单次安全模式", nil) : NSLocalizedString(@"设置失败", nil))
			    message:(ok ? NSLocalizedString(@"已写入安全模式标记。请在「设置 -> 通用 -> 关机」或使用电源键重启设备，下次启动将自动回到 Fastboot 模式。", nil)
			                : (msg ?: NSLocalizedString(@"无法写入安全模式标记。", nil)))
			    preferredStyle:UIAlertControllerStyleAlert];
			[res addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:res animated:YES completion:nil];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return 3;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	if (section == 0) return NSLocalizedString(@"当前 USB-C 状态", nil);
	if (section == 1) return NSLocalizedString(@"持久化模式切换（重启生效）", nil);
	return NSLocalizedString(@"切回 Fastboot 与恢复", nil);
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (section == 1) {
		return NSLocalizedString(@"仅在手机闪存启动且内核已注入 S8 组件时激活持久化原生 USB；经电脑 USB 下发的载荷保持 Fastboot。", nil);
	}
	if (section == 2) {
		return NSLocalizedString(@"切回 Fastboot 的 4 种方式：关闭上方开关并重启、点击上方安全模式重启、在重启后的引导菜单选择 Fastboot，或在首页恢复全部出厂默认。", nil);
	}
	return nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	if (section == 0) {
		struct ann_usbc_state st = _telemetry.usbcState;
		return st.has_s8 ? 4 : 3;
	}
	return 1;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	struct ann_usbc_state st = _telemetry.usbcState;

	if (indexPath.section == 0) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
		cfg.secondaryTextProperties.numberOfLines = 2;

		if (indexPath.row == 0) {
			enum ann_usbc_mode mode = ann_usbc_classify_mode(&st);
			cfg.text = NSLocalizedString(@"控制器模式", nil);
			cfg.secondaryText = AnnLS(ann_usbc_mode_title(mode));
			if (mode == ANN_USBC_MODE_NATIVE_PERSISTENT || mode == ANN_USBC_MODE_NATIVE_BOUNDED) {
				cfg.secondaryTextProperties.color = UIColor.systemBlueColor;
			} else if (mode == ANN_USBC_MODE_REJECTED) {
				cfg.secondaryTextProperties.color = UIColor.systemOrangeColor;
			}
		} else if (indexPath.row == 1) {
			cfg.text = NSLocalizedString(@"原生 USB 组件", nil);
			cfg.secondaryText = AnnUsbcComponentText(&st);
		} else if (indexPath.row == 2) {
			cfg.text = NSLocalizedString(@"连接状态", nil);
			cfg.secondaryText = AnnUsbcPartnerText(&st);
		} else {
			cfg.text = NSLocalizedString(@"运行计数", nil);
			cfg.secondaryText = [NSString stringWithFormat:@"stage=%u · pers=%u · irq=%u · gen=%u",
			    st.stage, st.persistent, st.irq_count, st.conn_gen];
			cfg.secondaryTextProperties.font = [UIFont monospacedDigitSystemFontOfSize:13 weight:UIFontWeightRegular];
		}
		cell.contentConfiguration = cfg;
		return cell;
	}

	if (indexPath.section == 1) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		BOOL connected = client.daemonConnected;
		BOOL available = [client supportsSettingID:ANN_SET_ANNIBALE_USB];
		int32_t staged = [client valueForID:ANN_SET_ANNIBALE_USB];
		BOOL booted = ann_usbc_bootarg_enabled(_telemetry.activeBootargs.UTF8String);

		cfg.text = NSLocalizedString(@"持久化原生 USB 模式", nil);
		if (!connected) {
			cfg.secondaryText = _refreshing
			    ? NSLocalizedString(@"正在连接控制服务…", nil)
			    : (client.lastError.length > 0 ? client.lastError : NSLocalizedString(@"未连接到控制服务，请点击右上角刷新", nil));
		} else if (!available) {
			cfg.secondaryText = NSLocalizedString(@"当前系统未提供此设置", nil);
		} else if (staged != 0 && !booted) {
			cfg.secondaryText = NSLocalizedString(@"已写入 NVRAM（annibale_usb=1），下次闪存重启后生效", nil);
		} else if (staged == 0 && booted) {
			cfg.secondaryText = NSLocalizedString(@"已清除 NVRAM 覆盖，下次重启后恢复 Fastboot", nil);
		} else if (staged != 0) {
			cfg.secondaryText = NSLocalizedString(@"已启用（NVRAM annibale_usb=1）", nil);
		} else {
			cfg.secondaryText = NSLocalizedString(@"默认关闭（Fastboot 模式）", nil);
		}
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cfg.secondaryTextProperties.numberOfLines = 2;
		cell.contentConfiguration = cfg;

		UISwitch *sw = [[UISwitch alloc] init];
		sw.enabled = available;
		sw.on = available && (staged != 0);
		[sw addTarget:self action:@selector(usbSwitchChanged:) forControlEvents:UIControlEventValueChanged];
		cell.accessoryView = sw;
		return cell;
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
	cfg.text = NSLocalizedString(@"以安全模式重启（临时恢复 Fastboot）…", nil);
	cfg.textProperties.color = UIColor.systemOrangeColor;
	cfg.image = [UIImage systemImageNamed:@"shield.lefthalf.filled"];
	cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 2 && indexPath.row == 0) {
		[self promptSafeModeFastbootRecovery];
	}
}

@end
