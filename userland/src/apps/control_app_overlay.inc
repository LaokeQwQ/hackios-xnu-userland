@interface AnnibaleOverlayViewController : UITableViewController
@end

/* The order matches bits 0 through 7 of kern.annibale.fb_overlay_items. */
static NSString *const OverlayLabels[] = {
	@"帧率", @"帧时间", @"CPU", @"GPU", @"内存", @"温度", @"功耗", @"充电信息",
};

@implementation AnnibaleOverlayViewController

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = NSLocalizedString(@"性能悬浮窗", nil);
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
}

- (void)showNotice:(NSString *)title message:(NSString *)message
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:title message:message
	    preferredStyle:UIAlertControllerStyleAlert];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)writeSetting:(enum ann_setting_id)sid value:(int32_t)value
{
	/* The next toggle must use the mask acknowledged by the daemon. */
	self.tableView.userInteractionEnabled = NO;
	[[AnnibaleSettingsClient sharedClient] setSettingID:sid value:value
	    completion:^(BOOL ok, BOOL applied, __unused BOOL reboot, NSString *msg) {
		[self.tableView reloadData];
		self.tableView.userInteractionEnabled = YES;
		if (!ok || !applied) {
			[self showNotice:NSLocalizedString(@"悬浮窗设置未生效", nil) message:msg ?: NSLocalizedString(@"请检查系统控制服务是否运行。", nil)];
		}
	}];
}

- (void)hudModeChanged:(UISegmentedControl *)seg
{
	[self writeSetting:ANN_SET_FB_OVERLAY value:(int32_t)seg.selectedSegmentIndex];
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	if ([client valueForID:ANN_SET_FB_OVERLAY] == 3) return 1;
	return [client supportsSettingID:ANN_SET_FB_OVERLAY_ITEMS] ? 3 : 1;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	return section == 1 ? (NSInteger)(sizeof(OverlayLabels) / sizeof(OverlayLabels[0])) : 1;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	return section == 1 ? NSLocalizedString(@"显示内容", nil) : nil;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	if (section == 0 && [client valueForID:ANN_SET_FB_OVERLAY] == 3) {
		return NSLocalizedString(@"用量卡片显示电池健康、循环次数、亮屏请求时长和采样期间的放电量。切回其他样式后恢复原来的显示内容。", nil);
	}
	if (section == 0 && ![client supportsSettingID:ANN_SET_FB_OVERLAY_ITEMS]) {
		return NSLocalizedString(@"当前系统未提供自定义显示内容的选项。", nil);
	}
	if (section != 1) return nil;
	if ([client valueForID:ANN_SET_FB_OVERLAY_ITEMS] != 0) {
		return NSLocalizedString(@"至少保留一项。切换样式时保留所选内容。", nil);
	}
	return NSLocalizedString(@"完整卡片默认显示全部内容。精简条默认显示帧率、温度、功耗和充电信息。", nil);
}

- (uint8_t)displayedItems
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	return ann_overlay_items([client valueForID:ANN_SET_FB_OVERLAY], (uint8_t)[client valueForID:ANN_SET_FB_OVERLAY_ITEMS]);
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	if (indexPath.section == 1) {
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = NSLocalizedString(OverlayLabels[indexPath.row], nil);
		cell.contentConfiguration = cfg;
		if (([self displayedItems] & (1u << indexPath.row)) != 0) {
			cell.accessoryType = UITableViewCellAccessoryCheckmark;
			cell.accessibilityTraits |= UIAccessibilityTraitSelected;
		}
		return cell;
	}
	if (indexPath.section == 2) {
		BOOL customized = [client valueForID:ANN_SET_FB_OVERLAY_ITEMS] != 0;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = NSLocalizedString(@"恢复默认显示内容", nil);
		cfg.textProperties.color = customized ? UIColor.systemBlueColor : UIColor.secondaryLabelColor;
		cfg.textProperties.alignment = UIListContentTextAlignmentCenter;
		cell.contentConfiguration = cfg;
		cell.userInteractionEnabled = customized;
		return cell;
	}
	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:EnumLabelsForSetting(ANN_SET_FB_OVERLAY)];
	seg.enabled = [client supportsSettingID:ANN_SET_FB_OVERLAY];
	seg.selectedSegmentIndex = seg.enabled ? [client valueForID:ANN_SET_FB_OVERLAY] : UISegmentedControlNoSegment;
	[seg addTarget:self action:@selector(hudModeChanged:) forControlEvents:UIControlEventValueChanged];
	seg.translatesAutoresizingMaskIntoConstraints = NO;
	[cell.contentView addSubview:seg];
	[NSLayoutConstraint activateConstraints:@[
		[seg.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:10],
		[seg.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-10],
		[seg.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:16],
		[seg.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-16],
	]];
	return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 2) {
		[self writeSetting:ANN_SET_FB_OVERLAY_ITEMS value:0];
	} else if (indexPath.section == 1) {
		uint8_t next = [self displayedItems] ^ (1u << indexPath.row);
		if (next == 0) {
			[self showNotice:NSLocalizedString(@"至少保留一项", nil) message:NSLocalizedString(@"要隐藏悬浮窗，请在顶部选择“关闭”。", nil)];
			return;
		}
		[self writeSetting:ANN_SET_FB_OVERLAY_ITEMS value:next];
	}
}

@end
