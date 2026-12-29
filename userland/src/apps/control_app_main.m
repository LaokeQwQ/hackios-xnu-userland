/*
 * control_app_main.m - AnnibaleControl native iOS system control app for HackiOS.
 * Provides live power/charger telemetry, HUD mode switching, Dynamic Island geometry,
 * Touch ID visual style selection, general hardware toggles, an isolated Developer &
 * Experimental section with strict confirmation/allowlist guardrails, and one-tap
 * Reset All to Defaults.
 */
#import "control_app_client.h"
#import "annibale_fod_render.h"

#pragma mark - Helpers

static NSString *const GroupTitles[ANN_GROUP_COUNT] = {
	[ANN_GROUP_POWER_HUD] = @"电源",
	[ANN_GROUP_PERFORMANCE] = @"性能",
	[ANN_GROUP_OVERLAY] = @"性能悬浮窗",
	[ANN_GROUP_DISPLAY_ISLAND] = @"灵动岛与显示",
	[ANN_GROUP_TOUCHID_UI] = @"Touch ID 屏下样式",
	[ANN_GROUP_GENERAL] = @"常规硬件与系统特性",
	[ANN_GROUP_DEVELOPER] = @"开发者与实验选项",
};

static NSString *
GroupTitle(enum ann_setting_group group)
{
	return NSLocalizedString(GroupTitles[group], nil);
}

static NSString *
HUDModeTitle(int32_t mode)
{
	switch (mode) {
	case 1: return NSLocalizedString(@"完整卡片", nil);
	case 2: return NSLocalizedString(@"精简条", nil);
	case 3: return NSLocalizedString(@"用量", nil);
	default: return NSLocalizedString(@"关闭", nil);
	}
}

static NSArray<NSString *> *
EnumLabelsForSetting(enum ann_setting_id sid)
{
	switch (sid) {
	case ANN_SET_FB_OVERLAY:
		return @[NSLocalizedString(@"关闭", nil), NSLocalizedString(@"完整卡片", nil), NSLocalizedString(@"精简条", nil), NSLocalizedString(@"用量", nil)];
	case ANN_SET_FB_STILL:
		return @[NSLocalizedString(@"关闭", nil), NSLocalizedString(@"暂停送帧", nil), NSLocalizedString(@"降 60 Hz", nil)];
	case ANN_SET_ADRENO8_GOVERNOR:
		return @[NSLocalizedString(@"0 经典", nil), NSLocalizedString(@"1 周期动态", nil)];
	case ANN_SET_DDR_SLEEP_MODE:
		return @[NSLocalizedString(@"0 安全", nil), NSLocalizedString(@"1 总线", nil), NSLocalizedString(@"2 降压", nil), NSLocalizedString(@"3 组合", nil)];
	case ANN_SET_PMIC_ADC5:
		return @[NSLocalizedString(@"0 关闭", nil), NSLocalizedString(@"1 只读", nil), NSLocalizedString(@"2 采样", nil)];
	default:
		return @[];
	}
}

static NSString *
OverlaySelectionTitle(int32_t mask)
{
	return mask == 0 ? NSLocalizedString(@"跟随样式默认值", nil) : NSLocalizedString(@"自定义", nil);
}

static BOOL
MatchesOption(const struct ann_setting_desc *d, NSString *query)
{
	if (d->id == ANN_SET_FB_OVERLAY_ITEMS) {
		return [OverlaySelectionTitle(0) localizedCaseInsensitiveContainsString:query] ||
		    [OverlaySelectionTitle(1) localizedCaseInsensitiveContainsString:query];
	}
	if (d->kind != ANN_KIND_ENUM) return NO;
	if (d->id == ANN_SET_FOD_STYLE || d->id == ANN_SET_FOD_COLOR_PRESET) {
		for (int32_t v = d->min_val; v <= d->max_val; v++) {
			const char *text = d->id == ANN_SET_FOD_STYLE ? ann_fod_style_title(v) : ann_fod_color_title(v);
			if ([AnnLS(text) localizedCaseInsensitiveContainsString:query]) return YES;
		}
	} else {
		for (NSString *label in EnumLabelsForSetting(d->id)) {
			if ([label localizedCaseInsensitiveContainsString:query]) return YES;
		}
	}
	return NO;
}

static NSString *
FormatIntSettingValue(const struct ann_setting_desc *d, int32_t val)
{
	if (val == 0 && (d->flags & ANN_FLAG_ZERO_OR_RANGE) != 0) {
		return (d->id == ANN_SET_CPUFREQ_MHZ) ? NSLocalizedString(@"不限 (全频)", nil) : NSLocalizedString(@"关闭 (0)", nil);
	}
	if (d->id == ANN_SET_TORCH_MAX_S) {
		return val == 0 ? NSLocalizedString(@"不限时", nil) : [NSString stringWithFormat:NSLocalizedString(@"%d 秒", nil), val];
	}
	if (d->id == ANN_SET_GPU_TARGET) {
		return [NSString stringWithFormat:@"%d‰ (%d%%)", val, val / 10];
	}
	if (d->id == ANN_SET_CPUFREQ_GET_MS) {
		return val == 0 ? NSLocalizedString(@"关闭", nil) : [NSString stringWithFormat:@"%d ms", val];
	}
	if (d->id == ANN_SET_UFS_NATIVE_SPIN) {
		return [NSString stringWithFormat:@"%d µs", val];
	}
	if (d->id == ANN_SET_CPUFREQ_BOOST || d->id == ANN_SET_CPUFREQ_MHZ || d->id == ANN_SET_CPUFREQ_DDR_MHZ) {
		return [NSString stringWithFormat:@"%d MHz", val];
	}
	return [NSString stringWithFormat:@"%d", val];
}

static NSString *
SearchValue(const struct ann_setting_desc *d, int32_t value)
{
	if (d->id == ANN_SET_FOD_STYLE) return AnnLS(ann_fod_style_title(value));
	if (d->id == ANN_SET_FOD_COLOR_PRESET) return AnnLS(ann_fod_color_title(value));
	if (d->id == ANN_SET_FOD_SCALE_PCT || d->id == ANN_SET_FOD_OPACITY_PCT) {
		return [NSString stringWithFormat:@"%d%%", value];
	}
	if (d->kind == ANN_KIND_BOOL) return value ? NSLocalizedString(@"已开启", nil) : NSLocalizedString(@"已关闭", nil);
	if (d->kind == ANN_KIND_ENUM) {
		NSArray<NSString *> *labels = EnumLabelsForSetting(d->id);
		if ((NSUInteger)value < labels.count) return labels[(NSUInteger)value];
	}
	return FormatIntSettingValue(d, value);
}

#pragma mark - Power

#include "control_app_power.inc"

#pragma mark - Performance Overlay

#include "control_app_overlay.inc"

#pragma mark - Catalog Section View Controller

@interface AnnibaleCatalogSectionViewController : UITableViewController
- (instancetype)initWithGroup:(enum ann_setting_group)group title:(NSString *)title;
@end

@implementation AnnibaleCatalogSectionViewController {
	enum ann_setting_group _group;
	NSArray<NSNumber *> *_runtimeIDs;
	NSArray<NSNumber *> *_bootIDs;
}

- (instancetype)initWithGroup:(enum ann_setting_group)group title:(NSString *)title
{
	self = [super initWithStyle:UITableViewStyleInsetGrouped];
	if (self != nil) {
		_group = group;
		self.title = title;
		NSMutableArray<NSNumber *> *rt = [NSMutableArray array];
		NSMutableArray<NSNumber *> *bt = [NSMutableArray array];
		for (size_t i = 0; i < ann_settings_count(); i++) {
			const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)i);
			if (d == NULL || d->group != group) {
				continue;
			}
			if ((d->flags & ANN_FLAG_REBOOT) != 0) {
				[bt addObject:@(d->id)];
			} else {
				[rt addObject:@(d->id)];
			}
		}
		_runtimeIDs = rt;
		_bootIDs = bt;
	}
	return self;
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self.tableView reloadData];
}

- (void)commitSetting:(enum ann_setting_id)sid value:(int32_t)val revertBlock:(nullable dispatch_block_t)revert
{
	[[AnnibaleSettingsClient sharedClient] setSettingID:sid value:val
	    completion:^(BOOL ok, BOOL applied, BOOL reboot, NSString *msg) {
		if (!ok || (!applied && !reboot)) {
			if (revert != nil) revert();
			UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"修改未生效", nil)
			    message:(msg ?: NSLocalizedString(@"请检查系统控制服务是否运行", nil)) preferredStyle:UIAlertControllerStyleAlert];
			[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:ac animated:YES completion:nil];
		} else {
			[self.tableView reloadData];
		}
	}];
}

- (void)requestChangeForSetting:(const struct ann_setting_desc *)d
                       newValue:(int32_t)val
                    revertBlock:(nullable dispatch_block_t)revert
{
	if ((d->flags & ANN_FLAG_CONFIRM) != 0 && val != d->default_val) {
		NSString *title = [NSString stringWithFormat:NSLocalizedString(@"确认启用「%@」？", nil), AnnLS(d->title)];
		NSString *body = (d->id == ANN_SET_ANNIBALE_USB)
		    ? AnnibaleUsbEnableWarningMessage()
		    : ((d->flags & ANN_FLAG_REBOOT) != 0
		        ? NSLocalizedString(@"此项为实验性内核选项，将写入安全白名单并在下次重启时生效。如出现异常，可随时使用「恢复全部出厂默认」清除。", nil)
		        : NSLocalizedString(@"此项为实验性底层开关，可能改变待机或功耗行为。确认继续吗？", nil));
		UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
		    message:body preferredStyle:UIAlertControllerStyleAlert];
		[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *a) {
			if (revert != nil) revert();
		}]];
		[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"确认应用", nil) style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
			[self commitSetting:d->id value:val revertBlock:revert];
		}]];
		[self presentViewController:ac animated:YES completion:nil];
		return;
	}
	[self commitSetting:d->id value:val revertBlock:revert];
}

- (void)boolSwitchChanged:(UISwitch *)sw
{
	const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)sw.tag);
	if (d == NULL) return;
	BOOL wantOn = sw.isOn;
	[self requestChangeForSetting:d newValue:(wantOn ? 1 : 0) revertBlock:^{
		sw.on = !wantOn;
	}];
}

- (void)enumSegChanged:(UISegmentedControl *)seg
{
	const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)seg.tag);
	if (d == NULL) return;
	int32_t prev = [[AnnibaleSettingsClient sharedClient] valueForID:d->id];
	int32_t next = (int32_t)seg.selectedSegmentIndex;
	[self requestChangeForSetting:d newValue:next revertBlock:^{
		seg.selectedSegmentIndex = prev;
	}];
}

- (void)promptIntSetting:(const struct ann_setting_desc *)d
{
	int32_t cur = [[AnnibaleSettingsClient sharedClient] valueForID:d->id];
	NSString *rangeText = (d->flags & ANN_FLAG_ZERO_OR_RANGE) != 0
	    ? [NSString stringWithFormat:NSLocalizedString(@"输入 0 可解除限制，也可输入 %d 至 %d", nil), d->min_val, d->max_val]
	    : [NSString stringWithFormat:NSLocalizedString(@"请输入 %d 至 %d 之间的整数", nil), d->min_val, d->max_val];
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:AnnLS(d->title)
	    message:rangeText preferredStyle:UIAlertControllerStyleAlert];
	[ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
		tf.keyboardType = UIKeyboardTypeNumberPad;
		tf.text = [NSString stringWithFormat:@"%d", cur];
		tf.clearButtonMode = UITextFieldViewModeWhileEditing;
	}];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"恢复默认", nil) style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
		[self commitSetting:d->id value:d->default_val revertBlock:nil];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"应用", nil) style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
		NSString *raw = ac.textFields.firstObject.text ?: @"";
		int32_t parsed = 0;
		if (!ann_parse_int32(raw.UTF8String, &parsed) || !ann_setting_value_valid(d, parsed)) {
			UIAlertController *err = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"数值超出安全范围", nil)
			    message:rangeText preferredStyle:UIAlertControllerStyleAlert];
			[err addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:err animated:YES completion:nil];
			return;
		}
		[self requestChangeForSetting:d newValue:parsed revertBlock:nil];
	}]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	return (_group == ANN_GROUP_DEVELOPER) ? 4 : 3;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	if (section == 0) return NSLocalizedString(@"即时生效（运行时）", nil);
	if (section == 1) return NSLocalizedString(@"重启后生效（安全 NVRAM 白名单）", nil);
	if (_group == ANN_GROUP_DEVELOPER && section == 2) return NSLocalizedString(@"已暂存的启动参数覆盖", nil);
	return nil;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (_group == ANN_GROUP_DEVELOPER && section == 1) {
		return NSLocalizedString(@"仅受白名单保护的安全内核开关可写入 NVRAM；引导根卷、存储与恢复参数永远不会被修改。", nil);
	}
	return nil;
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	if (section == 0) return (NSInteger)_runtimeIDs.count;
	if (section == 1) return (NSInteger)_bootIDs.count;
	return 1;
}

- (const struct ann_setting_desc *)descForIndexPath:(NSIndexPath *)indexPath
{
	NSArray<NSNumber *> *arr = (indexPath.section == 0) ? _runtimeIDs : _bootIDs;
	if ((NSUInteger)indexPath.row >= arr.count) return NULL;
	return ann_settings_desc((enum ann_setting_id)arr[(NSUInteger)indexPath.row].intValue);
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];

	if (indexPath.section == 0 || indexPath.section == 1) {
		const struct ann_setting_desc *d = [self descForIndexPath:indexPath];
		int32_t cur = [client valueForID:d->id];

		if (d->kind == ANN_KIND_BOOL) {
			UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
			cfg.text = AnnLS(d->title);
			BOOL available = [client supportsSettingID:d->id];
			cfg.secondaryText = available
			    ? AnnLS(d->subtitle)
			    : (client.daemonConnected ? NSLocalizedString(@"当前系统未提供此设置", nil) : NSLocalizedString(@"未连接到控制服务", nil));
			cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
			cell.contentConfiguration = cfg;
			UISwitch *sw = [[UISwitch alloc] init];
			sw.tag = (NSInteger)d->id;
			sw.enabled = available;
			sw.on = available && (cur != 0);
			[sw addTarget:self action:@selector(boolSwitchChanged:) forControlEvents:UIControlEventValueChanged];
			cell.accessoryView = sw;
			return cell;
		}
		if (d->kind == ANN_KIND_ENUM) {
			UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			UILabel *t = [[UILabel alloc] init];
			t.text = AnnLS(d->title);
			t.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
			UILabel *sub = [[UILabel alloc] init];
			sub.text = AnnLS(d->subtitle);
			sub.textColor = UIColor.secondaryLabelColor;
			sub.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
			sub.numberOfLines = 0;
			UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:EnumLabelsForSetting(d->id)];
			seg.tag = (NSInteger)d->id;
			if (cur >= 0 && cur < (int32_t)seg.numberOfSegments) {
				seg.selectedSegmentIndex = cur;
			}
			[seg addTarget:self action:@selector(enumSegChanged:) forControlEvents:UIControlEventValueChanged];
			UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[t, sub, seg]];
			stack.axis = UILayoutConstraintAxisVertical;
			stack.spacing = 6;
			stack.translatesAutoresizingMaskIntoConstraints = NO;
			[cell.contentView addSubview:stack];
			[NSLayoutConstraint activateConstraints:@[
				[stack.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:10],
				[stack.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-10],
				[stack.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:16],
				[stack.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-16],
			]];
			return cell;
		}

		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
		cfg.text = AnnLS(d->title);
		cfg.secondaryText = FormatIntSettingValue(d, cur);
		cfg.secondaryTextProperties.font = [UIFont monospacedDigitSystemFontOfSize:15 weight:UIFontWeightMedium];
		cell.contentConfiguration = cfg;
		cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
		return cell;
	}

	if (_group == ANN_GROUP_DEVELOPER && indexPath.section == 2) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		NSString *ba = client.stagedBootargs;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = ba.length > 0 ? ba : NSLocalizedString(@"（空 · 全部使用出厂默认参数）", nil);
		cfg.textProperties.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
		cfg.textProperties.numberOfLines = 0;
		cfg.secondaryText = @"NVRAM annibale-boot-args";
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cell.contentConfiguration = cfg;
		return cell;
	}

	UITableViewCell *reset = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	UIListContentConfiguration *rcfg = [reset defaultContentConfiguration];
	rcfg.text = (_group == ANN_GROUP_DEVELOPER) ? NSLocalizedString(@"重置全部开发者选项", nil) : NSLocalizedString(@"重置本页为默认", nil);
	rcfg.textProperties.color = UIColor.systemRedColor;
	rcfg.textProperties.alignment = UIListContentTextAlignmentCenter;
	reset.contentConfiguration = rcfg;
	return reset;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];
	if (indexPath.section == 0 || indexPath.section == 1) {
		const struct ann_setting_desc *d = [self descForIndexPath:indexPath];
		if (d != NULL && d->kind == ANN_KIND_INT) {
			[self promptIntSetting:d];
		}
		return;
	}
	NSInteger resetSec = (_group == ANN_GROUP_DEVELOPER) ? 3 : 2;
	if (indexPath.section == resetSec) {
		[[AnnibaleSettingsClient sharedClient] resetGroup:_group completion:^(BOOL ok, __unused BOOL a, __unused BOOL r, NSString *m) {
			[self.tableView reloadData];
			if (!ok || m.length) {
				UIAlertController *ac = [UIAlertController alertControllerWithTitle:(ok ? NSLocalizedString(@"已保存默认设置", nil) : NSLocalizedString(@"恢复默认设置失败", nil))
				    message:m preferredStyle:UIAlertControllerStyleAlert];
				[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
				[self presentViewController:ac animated:YES completion:nil];
			}
		}];
	}
}

@end

#pragma mark - Home Screen

@interface AnnibaleHomeViewController : UITableViewController <UISearchResultsUpdating, UISearchControllerDelegate>
@end

@implementation AnnibaleHomeViewController {
	AnnibaleTelemetry *_telemetry;
	NSTimer *_timer;
	UILabel *_socLabel;
	UILabel *_badgeLabel;
	UILabel *_metricsLabel;
	UILabel *_daemonLabel;
	UISearchController *_searchController;
	enum ann_setting_group _pendingSearchGroup;
	NSArray<NSNumber *> *_filteredIDs;
}

- (instancetype)init
{
	return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = NSLocalizedString(@"K90 控制", nil);
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAutomatic;
	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
	    initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(manualRefresh)];
	_filteredIDs = @[];
	_pendingSearchGroup = ANN_GROUP_COUNT;
	_searchController = [[UISearchController alloc] initWithSearchResultsController:nil];
	_searchController.delegate = self;
	_searchController.searchResultsUpdater = self;
	_searchController.obscuresBackgroundDuringPresentation = NO;
	_searchController.searchBar.placeholder = [NSString stringWithFormat:NSLocalizedString(@"搜索 %zu 项系统与硬件设置", nil), ann_settings_count()];
	self.navigationItem.searchController = _searchController;
	self.definesPresentationContext = YES;
	[self buildHeaderCard];
	_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
	[self updateHeaderCard];
}

- (BOOL)isSearching
{
	NSString *q = [_searchController.searchBar.text stringByTrimmingCharactersInSet:
	    [NSCharacterSet whitespaceAndNewlineCharacterSet]];
	return _searchController.active && q.length > 0;
}

- (void)updateSearchResultsForSearchController:(UISearchController *)searchController
{
	NSString *q = [searchController.searchBar.text stringByTrimmingCharactersInSet:
	    [NSCharacterSet whitespaceAndNewlineCharacterSet]];
	NSMutableArray<NSNumber *> *hits = [NSMutableArray array];
	if (q.length > 0) {
		for (size_t i = 0; i < ann_settings_count(); i++) {
			const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)i);
			if (d == NULL) continue;
			NSString *title = AnnLS(d->title);
			NSString *sub = AnnLS(d->subtitle);
			NSString *key = [NSString stringWithUTF8String:d->key] ?: @"";
			if ([title localizedCaseInsensitiveContainsString:q] ||
			    [sub localizedCaseInsensitiveContainsString:q] ||
			    [key localizedCaseInsensitiveContainsString:q] ||
			    [GroupTitle(d->group) localizedCaseInsensitiveContainsString:q] || MatchesOption(d, q)) {
				[hits addObject:@(d->id)];
			}
		}
	}
	_filteredIDs = hits;
	[self.tableView reloadData];
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self manualRefresh];
	_timer = [NSTimer scheduledTimerWithTimeInterval:2.0 target:self
	    selector:@selector(refreshTelemetryOnly) userInfo:nil repeats:YES];
}

- (void)viewWillDisappear:(BOOL)animated
{
	[super viewWillDisappear:animated];
	[_timer invalidate];
	_timer = nil;
}

- (void)buildHeaderCard
{
	UIView *wrapper = [[UIView alloc] initWithFrame:CGRectMake(0, 0, self.view.bounds.size.width, 134)];
	UIView *card = [[UIView alloc] init];
	card.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
	card.layer.cornerRadius = 18.0;
	card.layer.cornerCurve = kCACornerCurveContinuous;
	card.translatesAutoresizingMaskIntoConstraints = NO;
	[wrapper addSubview:card];

	_socLabel = [[UILabel alloc] init];
	_socLabel.font = [UIFont monospacedDigitSystemFontOfSize:30 weight:UIFontWeightBold];

	_badgeLabel = [[UILabel alloc] init];
	_badgeLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
	_badgeLabel.textColor = UIColor.systemBlueColor;

	_daemonLabel = [[UILabel alloc] init];
	_daemonLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
	_daemonLabel.textColor = UIColor.secondaryLabelColor;

	UIStackView *topRow = [[UIStackView alloc] initWithArrangedSubviews:@[_socLabel, _badgeLabel]];
	topRow.axis = UILayoutConstraintAxisHorizontal;
	topRow.spacing = 10;
	topRow.alignment = UIStackViewAlignmentFirstBaseline;

	UIStackView *headerRow = [[UIStackView alloc] initWithArrangedSubviews:@[topRow, _daemonLabel]];
	headerRow.axis = UILayoutConstraintAxisHorizontal;
	headerRow.distribution = UIStackViewDistributionEqualSpacing;
	headerRow.alignment = UIStackViewAlignmentCenter;

	_metricsLabel = [[UILabel alloc] init];
	_metricsLabel.font = [UIFont monospacedDigitSystemFontOfSize:13 weight:UIFontWeightRegular];
	_metricsLabel.textColor = UIColor.secondaryLabelColor;
	_metricsLabel.numberOfLines = 2;

	UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[headerRow, _metricsLabel]];
	v.axis = UILayoutConstraintAxisVertical;
	v.spacing = 8;
	v.translatesAutoresizingMaskIntoConstraints = NO;
	[card addSubview:v];

	[NSLayoutConstraint activateConstraints:@[
		[card.topAnchor constraintEqualToAnchor:wrapper.topAnchor constant:8],
		[card.bottomAnchor constraintEqualToAnchor:wrapper.bottomAnchor constant:-4],
		[card.leadingAnchor constraintEqualToAnchor:wrapper.leadingAnchor constant:20],
		[card.trailingAnchor constraintEqualToAnchor:wrapper.trailingAnchor constant:-20],
		[v.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
		[v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14],
		[v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
		[v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
	]];
	self.tableView.tableHeaderView = wrapper;
}

- (void)updateHeaderCard
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	if (_telemetry.batteryPresent && _telemetry.socPct >= 0) {
		_socLabel.text = [NSString stringWithFormat:@"%d%%", _telemetry.socPct];
		_badgeLabel.text = [_telemetry powerBadgeText];
		_badgeLabel.textColor = _telemetry.batteryOnly ? UIColor.systemTealColor
		    : (_telemetry.charging ? UIColor.systemGreenColor : UIColor.secondaryLabelColor);
		NSString *gauge = [_telemetry batteryGaugeText];
		if (_telemetry.currentValid && _telemetry.voltageMv > 0 && _telemetry.tempC > -273) {
			_metricsLabel.text = [NSString stringWithFormat:NSLocalizedString(@"%.2f V · %+d mA (%+.2f W) · 电池 %d°C\n%@", nil),
			    (double)_telemetry.voltageMv / 1000.0, _telemetry.currentMa,
			    [_telemetry netPowerWatts], _telemetry.tempC, gauge];
		} else {
			_metricsLabel.text = gauge;
		}
	} else {
		_socLabel.text = @"K90";
		_badgeLabel.text = NSLocalizedString(@"等待电量读数", nil);
		_badgeLabel.textColor = UIColor.secondaryLabelColor;
		_metricsLabel.text = NSLocalizedString(@"性能悬浮窗、灵动岛、Touch ID 样式与系统参数均可实时管理", nil);
	}
	_daemonLabel.text = client.daemonConnected ? NSLocalizedString(@"● 服务在线", nil) : NSLocalizedString(@"● 只读预览", nil);
	_daemonLabel.textColor = client.daemonConnected ? UIColor.systemGreenColor : UIColor.systemOrangeColor;
}

- (void)refreshTelemetryOnly
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	if (!client.daemonConnected) {
		[self manualRefresh];
		return;
	}
	_telemetry = [client readLiveTelemetry];
	[self updateHeaderCard];
}

- (void)manualRefresh
{
	_telemetry = [[AnnibaleSettingsClient sharedClient] readLiveTelemetry];
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	[client refreshAllWithCompletion:^(__unused BOOL connected) {
		[client refreshExtendedStateWithCompletion:^(__unused BOOL extOk) {
			[self updateHeaderCard];
			[self.tableView reloadData];
		}];
	}];
}

- (void)promptSafeModeReboot
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"以安全模式重启", nil)
	    message:NSLocalizedString(@"单次安全模式将跳过 NVRAM 自定义启动参数、无根环境与全部插件，启动进入系统后自动清除标记；下次正常重启恢复原设置。", nil)
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"标准安全模式（仅本次）", nil) style:UIAlertActionStyleDefault
	    handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] setSafeModeLevel:1 completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			UIAlertController *r = [UIAlertController alertControllerWithTitle:(ok ? NSLocalizedString(@"已设置单次安全模式", nil) : NSLocalizedString(@"设置失败", nil))
			    message:(ok ? NSLocalizedString(@"已写入安全模式标记，请重启设备生效。", nil) : (msg ?: @""))
			    preferredStyle:UIAlertControllerStyleAlert];
			[r addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:r animated:YES completion:nil];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"安全模式 + 保守图形基线（仅本次）", nil) style:UIAlertActionStyleDestructive
	    handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] setSafeModeLevel:2 completion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			UIAlertController *r = [UIAlertController alertControllerWithTitle:(ok ? NSLocalizedString(@"已设置保守图形安全模式", nil) : NSLocalizedString(@"设置失败", nil))
			    message:(ok ? NSLocalizedString(@"已写入安全模式 + 保守图形标记，请重启设备生效。", nil) : (msg ?: @""))
			    preferredStyle:UIAlertControllerStyleAlert];
			[r addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:r animated:YES completion:nil];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)presentSafeModeRecoveryActions
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];
	AnnibaleSafeModeState *sm = client.safeModeState;
	NSString *msg = sm.crashSafeMode
	    ? (sm.culprit.length > 0
	        ? [NSString stringWithFormat:NSLocalizedString(@"检测到 SpringBoard 连续异常退出（%u 次），嫌疑插件：%@。", nil), sm.crashCount, sm.culprit]
	        : [NSString stringWithFormat:NSLocalizedString(@"检测到 SpringBoard 连续异常退出（%u 次），已暂停全部用户插件。", nil), sm.crashCount])
	    : NSLocalizedString(@"当前处于安全模式。下次正常启动时会恢复原有设置。", nil);
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"安全模式恢复", nil)
	    message:msg preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"打开无根环境与插件管理", nil) style:UIAlertActionStyleDefault
	    handler:^(__unused UIAlertAction *a) {
		[self.navigationController pushViewController:[[AnnibaleRootlessViewController alloc] init] animated:YES];
	}]];
	if (client.jbState.tweaksEnabled) {
		[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"关闭插件注入", nil) style:UIAlertActionStyleDestructive
		    handler:^(__unused UIAlertAction *a) {
			[client setTweaksEnabled:NO completion:^(__unused BOOL ok, __unused BOOL ap, __unused BOOL rb, __unused NSString *m) {
				[self manualRefresh];
			}];
		}]];
	}
	if (sm.crashSafeMode) {
		[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"退出崩溃安全模式并重载主屏幕", nil) style:UIAlertActionStyleDefault
		    handler:^(__unused UIAlertAction *a) {
			[client clearSafeModeWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, __unused NSString *m) {
				if (ok) [client respringWithCompletion:nil];
				[self manualRefresh];
			}];
		}]];
	}
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

- (void)confirmResetAll
{
	UIAlertController *ac = [UIAlertController alertControllerWithTitle:NSLocalizedString(@"恢复全部出厂默认？", nil)
	    message:NSLocalizedString(@"将重置所有运行时选项、灵动岛坐标、Touch ID 样式，并清空 NVRAM 中的自定义启动参数覆盖。", nil)
	    preferredStyle:UIAlertControllerStyleActionSheet];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"恢复全部默认", nil) style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *a) {
		[[AnnibaleSettingsClient sharedClient] resetAllWithCompletion:^(BOOL ok, __unused BOOL ap, __unused BOOL rb, NSString *msg) {
			[self manualRefresh];
			UIAlertController *done = [UIAlertController alertControllerWithTitle:(ok ? NSLocalizedString(@"已恢复出厂默认", nil) : NSLocalizedString(@"重置失败", nil))
			    message:(msg ?: (ok ? NSLocalizedString(@"已恢复运行时选项，重启后使用默认启动参数。", nil) : NSLocalizedString(@"请刷新后重试。", nil)))
			    preferredStyle:UIAlertControllerStyleAlert];
			[done addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"好", nil) style:UIAlertActionStyleDefault handler:nil]];
			[self presentViewController:done animated:YES completion:nil];
		}];
	}]];
	[ac addAction:[UIAlertAction actionWithTitle:NSLocalizedString(@"取消", nil) style:UIAlertActionStyleCancel handler:nil]];
	[self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - UITableViewDataSource

- (BOOL)showsSafeModeSection
{
	return [AnnibaleSettingsClient sharedClient].safeModeState.active;
}

- (BOOL)showsPendingRebootSection
{
	return [[AnnibaleSettingsClient sharedClient] hasPendingRebootBootargs:_telemetry.activeBootargs];
}

/*
 * Logical section IDs:
 *   -2 = Active Safe Mode banner
 *   -1 = Pending Reboot boot-args banner
 *    0 = Appearance & Core Controls
 *    1 = System, Rootless & Diagnostics
 *    2 = Developer & Device Info
 *    3 = Safe Mode Reboot & Reset All
 */
- (NSArray<NSNumber *> *)activeSectionIDs
{
	NSMutableArray<NSNumber *> *ids = [NSMutableArray array];
	if ([self showsSafeModeSection]) [ids addObject:@(-2)];
	if ([self showsPendingRebootSection]) [ids addObject:@(-1)];
	[ids addObjectsFromArray:@[@0, @1, @2, @3]];
	return ids;
}

- (NSInteger)logicalSection:(NSInteger)section
{
	NSArray<NSNumber *> *ids = [self activeSectionIDs];
	if (section < 0 || (NSUInteger)section >= ids.count) return 0;
	return ids[(NSUInteger)section].integerValue;
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView
{
	if ([self isSearching]) return 1;
	return (NSInteger)[self activeSectionIDs].count;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	if ([self isSearching]) {
		return [NSString stringWithFormat:NSLocalizedString(@"搜索结果（%lu）", nil), (unsigned long)_filteredIDs.count];
	}
	NSInteger ls = [self logicalSection:section];
	switch (ls) {
	case -2: return NSLocalizedString(@"安全模式已激活", nil);
	case -1: return NSLocalizedString(@"待重启生效", nil);
	case 0: return NSLocalizedString(@"外观与核心控制", nil);
	case 1: return NSLocalizedString(@"系统、无根与诊断", nil);
	case 2: return NSLocalizedString(@"开发者与设备信息", nil);
	default: return nil;
	}
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	if ([self isSearching]) return (_filteredIDs.count > 0) ? (NSInteger)_filteredIDs.count : 1;
	NSInteger ls = [self logicalSection:section];
	if (ls == 0) return 5;
	if (ls == 1) return 6;
	if (ls == 2) return 2;
	if (ls == 3) return 2;
	return 1;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
	AnnibaleSettingsClient *client = [AnnibaleSettingsClient sharedClient];

	if ([self isSearching]) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		if (_filteredIDs.count == 0) {
			cell.selectionStyle = UITableViewCellSelectionStyleNone;
			cfg.text = NSLocalizedString(@"未找到匹配的配置项", nil);
			cfg.textProperties.color = UIColor.secondaryLabelColor;
			cell.contentConfiguration = cfg;
			return cell;
		}
		enum ann_setting_id sid = (enum ann_setting_id)_filteredIDs[(NSUInteger)indexPath.row].integerValue;
		const struct ann_setting_desc *d = ann_settings_desc(sid);
		cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
		if (d != NULL) {
			int32_t cur = [client valueForID:sid];
			cfg.text = AnnLS(d->title);
			if (![client supportsSettingID:sid]) {
				cfg.secondaryText = NSLocalizedString(@"当前系统未提供此设置", nil);
			} else if (sid == ANN_SET_FB_OVERLAY_ITEMS) {
				cfg.secondaryText = OverlaySelectionTitle(cur);
			} else {
				cfg.secondaryText = [NSString stringWithFormat:@"%@ · %@", GroupTitle(d->group), SearchValue(d, cur)];
			}
			cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		}
		cell.contentConfiguration = cfg;
		return cell;
	}

	NSInteger ls = [self logicalSection:indexPath.section];

	if (ls == -2) {
		AnnibaleSafeModeState *sm = client.safeModeState;
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = sm.crashSafeMode ? NSLocalizedString(@"已自动进入崩溃安全模式", nil) : NSLocalizedString(@"当前处于单次安全模式", nil);
		if (sm.crashSafeMode && sm.culprit.length > 0) {
			cfg.secondaryText = [NSString stringWithFormat:NSLocalizedString(@"嫌疑插件：%@ · 点击查看恢复操作", nil), sm.culprit];
		} else if (sm.bootSafeMode) {
			cfg.secondaryText = sm.bootSafeGfx
			    ? NSLocalizedString(@"已跳过自定义参数、插件与图形增强；点击管理", nil)
			    : NSLocalizedString(@"已跳过自定义启动参数、/var/jb 与插件；点击管理", nil);
		} else {
			cfg.secondaryText = NSLocalizedString(@"已暂停全部用户插件，点击查看恢复操作", nil);
		}
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cfg.image = [UIImage systemImageNamed:@"exclamationmark.shield.fill"];
		cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
		cell.contentConfiguration = cfg;
		return cell;
	}

	if (ls == -1) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
		cell.selectionStyle = UITableViewCellSelectionStyleNone;
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		cfg.text = NSLocalizedString(@"部分启动参数将在下次重启后生效", nil);
		cfg.secondaryText = client.stagedBootargs.length > 0
		    ? client.stagedBootargs
		    : NSLocalizedString(@"已恢复默认，重启后清除启动参数覆盖", nil);
		cfg.secondaryTextProperties.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
		cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
		cfg.image = [UIImage systemImageNamed:@"arrow.triangle.2.circlepath.circle.fill"];
		cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
		cell.contentConfiguration = cfg;
		return cell;
	}

	if (ls == 3) {
		UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
		UIListContentConfiguration *cfg = [cell defaultContentConfiguration];
		if (indexPath.row == 0) {
			cfg.text = NSLocalizedString(@"以安全模式重启…", nil);
			cfg.textProperties.color = UIColor.systemOrangeColor;
			cfg.textProperties.alignment = UIListContentTextAlignmentCenter;
		} else {
			cfg.text = NSLocalizedString(@"恢复全部出厂默认", nil);
			cfg.textProperties.color = UIColor.systemRedColor;
			cfg.textProperties.alignment = UIListContentTextAlignmentCenter;
		}
		cell.contentConfiguration = cfg;
		return cell;
	}

	UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"nav"];
	if (cell == nil) {
		cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:@"nav"];
	}
	UIListContentConfiguration *cfg = [UIListContentConfiguration valueCellConfiguration];
	cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;

	if (ls == 0 && indexPath.row == 0) {
		cfg.text = GroupTitle(ANN_GROUP_POWER_HUD);
		cfg.secondaryText = _telemetry.batteryPresent ? [_telemetry powerBadgeText] : nil;
		cfg.image = [UIImage systemImageNamed:@"battery.100percent"];
		cfg.imageProperties.tintColor = UIColor.systemGreenColor;
	} else if (ls == 0 && indexPath.row == 1) {
		cfg.text = GroupTitle(ANN_GROUP_PERFORMANCE);
		cfg.secondaryText = NSLocalizedString(@"应用启动、帧时序、CPU", nil);
		cfg.image = [UIImage systemImageNamed:@"cpu"];
		cfg.imageProperties.tintColor = UIColor.systemBlueColor;
	} else if (ls == 0 && indexPath.row == 2) {
		cfg.text = GroupTitle(ANN_GROUP_OVERLAY);
		cfg.secondaryText = HUDModeTitle([client valueForID:ANN_SET_FB_OVERLAY]);
		cfg.image = [UIImage systemImageNamed:@"gauge.with.dots.needle.67percent"];
		cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
	} else if (ls == 0 && indexPath.row == 3) {
		struct ann_island_rect r = [client currentIsland];
		cfg.text = GroupTitle(ANN_GROUP_DISPLAY_ISLAND);
		cfg.secondaryText = r.enabled ? [NSString stringWithFormat:@"%d×%d", r.w, r.h] : NSLocalizedString(@"已关闭", nil);
		cfg.image = [UIImage systemImageNamed:@"capsule.portrait.tophalf.filled"];
		cfg.imageProperties.tintColor = UIColor.systemIndigoColor;
	} else if (ls == 0 && indexPath.row == 4) {
		struct ann_fod_config f = [client currentFOD];
		cfg.text = GroupTitle(ANN_GROUP_TOUCHID_UI);
		cfg.secondaryText = AnnLS(ann_fod_style_title(f.style));
		cfg.image = [UIImage systemImageNamed:@"touchid"];
		cfg.imageProperties.tintColor = UIColor.systemCyanColor;
	} else if (ls == 1 && indexPath.row == 0) {
		cfg.text = GroupTitle(ANN_GROUP_GENERAL);
		cfg.secondaryText = NSLocalizedString(@"天气、Wi-Fi、外设", nil);
		cfg.image = [UIImage systemImageNamed:@"switch.2"];
		cfg.imageProperties.tintColor = UIColor.systemBlueColor;
	} else if (ls == 1 && indexPath.row == 1) {
		struct ann_usbc_state usbc = _telemetry.usbcState;
		const char *badge = ann_usbc_mode_badge(&usbc, [client valueForID:ANN_SET_ANNIBALE_USB],
		    ann_usbc_bootarg_enabled(_telemetry.activeBootargs.UTF8String));
		cfg.text = NSLocalizedString(@"USB 模式与连接", nil);
		cfg.secondaryText = AnnLS(badge);
		cfg.image = [UIImage systemImageNamed:@"cable.connector"];
		cfg.imageProperties.tintColor = UIColor.systemBlueColor;
	} else if (ls == 1 && indexPath.row == 2) {
		AnnibaleJBState *jb = client.jbState;
		cfg.text = NSLocalizedString(@"无根环境与插件管理", nil);
		cfg.secondaryText = jb.tweaksEffective ? NSLocalizedString(@"插件已启用", nil) : (jb.active ? NSLocalizedString(@"已开启", nil) : NSLocalizedString(@"已关闭", nil));
		cfg.image = [UIImage systemImageNamed:@"puzzlepiece.extension.fill"];
		cfg.imageProperties.tintColor = UIColor.systemPurpleColor;
	} else if (ls == 1 && indexPath.row == 3) {
		cfg.text = NSLocalizedString(@"应用崩溃报告", nil);
		cfg.secondaryText = NSLocalizedString(@"脱敏预览", nil);
		cfg.image = [UIImage systemImageNamed:@"exclamationmark.bubble.fill"];
		cfg.imageProperties.tintColor = UIColor.systemPinkColor;
	} else if (ls == 1 && indexPath.row == 4) {
		cfg.text = NSLocalizedString(@"导出脱敏诊断报告", nil);
		cfg.secondaryText = NSLocalizedString(@"一键脱敏与分享", nil);
		cfg.image = [UIImage systemImageNamed:@"doc.text.magnifyingglass"];
		cfg.imageProperties.tintColor = UIColor.systemTealColor;
	} else if (ls == 1 && indexPath.row == 5) {
		cfg.text = NSLocalizedString(@"本地 IPA 预检", nil);
		cfg.secondaryText = NSLocalizedString(@"加密与安全检查", nil);
		cfg.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
		cfg.imageProperties.tintColor = UIColor.systemGreenColor;
	} else if (ls == 2 && indexPath.row == 0) {
		cfg.text = GroupTitle(ANN_GROUP_DEVELOPER);
		cfg.secondaryText = client.stagedBootargs.length > 0 ? NSLocalizedString(@"已配置", nil) : NSLocalizedString(@"默认", nil);
		cfg.image = [UIImage systemImageNamed:@"wrench.and.screwdriver.fill"];
		cfg.imageProperties.tintColor = UIColor.systemOrangeColor;
	} else {
		cfg.text = NSLocalizedString(@"设备信息与关于", nil);
		cfg.secondaryText = NSLocalizedString(@"序列号、许可", nil);
		cfg.image = [UIImage systemImageNamed:@"info.circle.fill"];
		cfg.imageProperties.tintColor = UIColor.systemGrayColor;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)openGroup:(enum ann_setting_group)group
{
	UIViewController *page;
	switch (group) {
	case ANN_GROUP_POWER_HUD:
		page = [[AnnibalePowerViewController alloc] init];
		break;
	case ANN_GROUP_PERFORMANCE:
		page = [[AnnibaleCatalogSectionViewController alloc] initWithGroup:group title:GroupTitle(group)];
		break;
	case ANN_GROUP_OVERLAY:
		page = [[AnnibaleOverlayViewController alloc] initWithStyle:UITableViewStyleInsetGrouped];
		break;
	case ANN_GROUP_DISPLAY_ISLAND:
		page = [[AnnibaleIslandViewController alloc] init];
		break;
	case ANN_GROUP_TOUCHID_UI:
		page = [[AnnibaleFODViewController alloc] init];
		break;
	case ANN_GROUP_GENERAL:
		page = [[AnnibaleCatalogSectionViewController alloc] initWithGroup:group title:GroupTitle(group)];
		break;
	case ANN_GROUP_DEVELOPER:
		page = [[AnnibaleCatalogSectionViewController alloc] initWithGroup:group title:GroupTitle(group)];
		break;
	default:
		return;
	}
	[self.navigationController pushViewController:page animated:YES];
}

- (void)didDismissSearchController:(__unused UISearchController *)searchController
{
	if (_pendingSearchGroup == ANN_GROUP_COUNT) return;
	enum ann_setting_group group = _pendingSearchGroup;
	_pendingSearchGroup = ANN_GROUP_COUNT;
	[self openGroup:group];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
	[tableView deselectRowAtIndexPath:indexPath animated:YES];

	if ([self isSearching]) {
		if (_filteredIDs.count == 0) return;
		enum ann_setting_id sid = (enum ann_setting_id)_filteredIDs[(NSUInteger)indexPath.row].integerValue;
		const struct ann_setting_desc *d = ann_settings_desc(sid);
		if (d == NULL) return;
		_pendingSearchGroup = d->group;
		_searchController.active = NO;
		return;
	}

	NSInteger ls = [self logicalSection:indexPath.section];
	if (ls == -2) {
		[self presentSafeModeRecoveryActions];
	} else if (ls == 0) {
		static const enum ann_setting_group groups[] = {
			ANN_GROUP_POWER_HUD, ANN_GROUP_PERFORMANCE, ANN_GROUP_OVERLAY, ANN_GROUP_DISPLAY_ISLAND, ANN_GROUP_TOUCHID_UI,
		};
		[self openGroup:groups[indexPath.row]];
	} else if (ls == 1 && indexPath.row == 0) {
		[self openGroup:ANN_GROUP_GENERAL];
	} else if (ls == 1 && indexPath.row == 1) {
		[self.navigationController pushViewController:[[AnnibaleUsbViewController alloc] init] animated:YES];
	} else if (ls == 1 && indexPath.row == 2) {
		[self.navigationController pushViewController:[[AnnibaleRootlessViewController alloc] init] animated:YES];
	} else if (ls == 1 && indexPath.row == 3) {
		[self.navigationController pushViewController:[[AnnibaleCrashListViewController alloc] init] animated:YES];
	} else if (ls == 1 && indexPath.row == 4) {
		[self.navigationController pushViewController:[[AnnibaleDiagViewController alloc] init] animated:YES];
	} else if (ls == 1 && indexPath.row == 5) {
		[self.navigationController pushViewController:[[AnnibaleIpaPreflightViewController alloc] init] animated:YES];
	} else if (ls == 2 && indexPath.row == 0) {
		[self openGroup:ANN_GROUP_DEVELOPER];
	} else if (ls == 2 && indexPath.row == 1) {
		[self.navigationController pushViewController:[[AnnibaleDeviceInfoViewController alloc] init] animated:YES];
	} else if (ls == 3 && indexPath.row == 0) {
		[self promptSafeModeReboot];
	} else if (ls == 3 && indexPath.row == 1) {
		[self confirmResetAll];
	}
}

@end

#pragma mark - Scene & App Delegates

@interface AnnibaleControlSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation AnnibaleControlSceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(__unused UISceneSession *)session
    options:(__unused UISceneConnectionOptions *)options
{
	UINavigationController *nav = [[UINavigationController alloc]
	    initWithRootViewController:[[AnnibaleHomeViewController alloc] init]];
	nav.navigationBar.prefersLargeTitles = YES;
	self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
	self.window.rootViewController = nav;
	[self.window makeKeyAndVisible];
}

@end

@interface AnnibaleControlAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation AnnibaleControlAppDelegate
@end

int
main(int argc, char **argv)
{
	@autoreleasepool {
		return UIApplicationMain(argc, argv, nil, NSStringFromClass([AnnibaleControlAppDelegate class]));
	}
}
