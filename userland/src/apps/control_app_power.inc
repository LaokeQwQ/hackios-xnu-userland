/*
 * control_app_power.inc - Power telemetry and battery-only toggle screen.
 * Included by control_app_main.m to keep every source file <= 1200 lines.
 */

@interface AnnibalePowerViewController : UITableViewController
@end

@implementation AnnibalePowerViewController {
	AnnibaleTelemetry *_telemetry;
	NSTimer *_timer;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = GroupTitle(ANN_GROUP_POWER_HUD);
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self pollTelemetry];
	_timer = [NSTimer scheduledTimerWithTimeInterval:1.5 target:self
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
	_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
	[self.tableView reloadSections:[NSIndexSet indexSetWithIndex:1]
	              withRowAnimation:UITableViewRowAnimationNone];
}

- (void)batteryOnlyChanged:(UISwitch *)sw
{
	int32_t v = sw.isOn ? 1 : 0;
	[[AnnibaleSettingsClient sharedClient] setSettingID:ANN_SET_BATTERY_ONLY value:v
	    completion:^(BOOL ok, BOOL applied, BOOL reboot, NSString *msg) {
		(void)applied;
		(void)reboot;
		if (!ok && msg.length > 0) {
			sw.on = !sw.isOn;
			UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"无法切换供电模式", nil)
			    message:msg preferredStyle:UIAlertControllerStyleAlert];
			[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:ac animated:YES completion:nil];
		} else {
			[self pollTelemetry];
			[self.tableView reloadSections:[NSIndexSet indexSetWithIndex:0] withRowAnimation:UITableViewRowAnimationNone];
		}
	}];
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return 2;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	return section == 0 ? NSLocalizedString(@"充电控制", nil) : NSLocalizedString(@"电池与供电状态", nil);
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	return section == 0 ? NSLocalizedString(@"仅电池供电会暂停 USB 充电，重启后自动恢复。", nil) : nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	if (section == 0) return 1;
	return _telemetry.chargerStateText.length > 0 ? 6 : 5;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];

	if (indexPath.section == 0) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		BOOL liveBatOnly = _telemetry.batteryOnlyValid
		    ? _telemetry.batteryOnly
		    : ([client valueForID:ANN_SET_BATTERY_ONLY] != 0);
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = NSLocalizedString(@"仅电池供电（暂停充电）", nil);
		cfg.secondaryText = liveBatOnly ? NSLocalizedString(@"已暂停 USB 充电", nil) : NSLocalizedString(@"允许 USB 充电", nil);
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cell.contentConfiguration = cfg;
		UISwitch *sw = [[UISwitch alloc] init];
		sw.on = liveBatOnly;
		[sw addTarget:self action:@selector(batteryOnlyChanged:) forControlEvents:UIControlEventValueChanged];
		cell.accessoryView = sw;
		return cell;
	}

	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
	cfg.secondaryTextProperties.font = [UIFont monospacedDigitSystemFontOfSize:15 weight:UIFontWeightRegular];

	switch (indexPath.row) {
	case 0:
		cfg.text = NSLocalizedString(@"供电状态与电量", nil);
		cfg.secondaryText = _telemetry.batteryPresent
		    ? [NSString stringWithFormat:@"%@ · %d%%", [_telemetry powerBadgeText], _telemetry.socPct]
		    : NSLocalizedString(@"暂无读数", nil);
		break;
	case 1: {
		cfg.text = NSLocalizedString(@"电池净功率 / 电流", nil);
		double watts = [_telemetry netPowerWatts];
		cfg.secondaryText = _telemetry.batteryPresent
		    ? [NSString stringWithFormat:@"%+.2f W (%+d mA)", watts, _telemetry.currentMa]
		    : @"--";
		break;
	}
	case 2:
		cfg.text = NSLocalizedString(@"电池电压 / 温度", nil);
		cfg.secondaryText = (_telemetry.voltageMv > 0)
		    ? [NSString stringWithFormat:@"%.3f V · %d°C", (double)_telemetry.voltageMv / 1000.0, _telemetry.tempC]
		    : @"--";
		break;
	case 3: {
		cfg.text = NSLocalizedString(@"循环次数与健康度", nil);
		NSInteger health = [_telemetry batteryHealthPercent];
		cfg.secondaryText = (health > 0)
		    ? [NSString stringWithFormat:NSLocalizedString(@"%d 次 · %ld%%", nil), _telemetry.cycles, (long)health]
		    : [NSString stringWithFormat:NSLocalizedString(@"%d 次", nil), _telemetry.cycles];
		break;
	}
	case 4:
		cfg.text = NSLocalizedString(@"背光温控上限", nil);
		cfg.secondaryText = _telemetry.backlightCapText.length > 0 ? _telemetry.backlightCapText : NSLocalizedString(@"未限幅", nil);
		break;
	default:
		cfg.text = NSLocalizedString(@"充电器详情", nil);
		cfg.secondaryText = _telemetry.chargerStateText;
		break;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

@end
