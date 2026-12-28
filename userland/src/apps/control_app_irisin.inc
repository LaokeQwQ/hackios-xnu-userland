/* Compile with control_app_download.inc. Only a verified download reaches the caller. */
@interface AnnibaleInstallOptions : UITableViewController
@property (nonatomic, copy) void (^onVerified)(BOOL rootless, BOOL ownGoal);
@end

@implementation AnnibaleInstallOptions {
	BOOL _rootless, _ownGoal;
	AnnibalePackageDownload *_transfer;
	UIButton *_next;
	UILabel *_progress;
}

- (instancetype)init
{
	self = [super initWithStyle:UITableViewStyleInsetGrouped];
	if (self) _ownGoal = YES;
	return self;
}

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.title = @"安装无根环境";
	self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
	UIButtonConfiguration *config = [UIButtonConfiguration filledButtonConfiguration];
	config.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
	config.buttonSize = UIButtonConfigurationSizeLarge;
	_next = [UIButton buttonWithConfiguration:config primaryAction:nil];
	[_next addTarget:self action:@selector(continueTapped) forControlEvents:UIControlEventTouchUpInside];
	_progress = [UILabel new];
	_progress.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
	_progress.adjustsFontForContentSizeCategory = YES;
	_progress.textColor = UIColor.secondaryLabelColor;
	_progress.textAlignment = NSTextAlignmentCenter;
	_progress.numberOfLines = 0;
	UIStackView *footer = [[UIStackView alloc] initWithArrangedSubviews:@[_progress, _next]];
	footer.axis = UILayoutConstraintAxisVertical;
	footer.spacing = 12;
	footer.layoutMarginsRelativeArrangement = YES;
	footer.directionalLayoutMargins = NSDirectionalEdgeInsetsMake(8, 20, 20, 20);
	self.tableView.tableFooterView = footer;
	[self updateControls];
}

- (void)viewDidLayoutSubviews
{
	[super viewDidLayoutSubviews];
	UIView *footer = self.tableView.tableFooterView;
	CGFloat width = CGRectGetWidth(self.tableView.bounds);
	CGSize size = [footer systemLayoutSizeFittingSize:CGSizeMake(width, 0)
	    withHorizontalFittingPriority:UILayoutPriorityRequired verticalFittingPriority:UILayoutPriorityFittingSizeLevel];
	if (fabs(CGRectGetHeight(footer.frame) - ceil(size.height)) > 0.5) {
		footer.frame = CGRectMake(0, 0, width, ceil(size.height));
		self.tableView.tableFooterView = footer;
	}
}

- (void)viewDidDisappear:(BOOL)animated
{
	[super viewDidDisappear:animated];
	if (!self.view.window) [_transfer cancel];
}

- (void)updateControls
{
	BOOL busy = _transfer != nil;
	BOOL valid = AnnIrisinPackage(_rootless) != nil;
	_next.enabled = busy || (valid && self.onVerified != nil);
	[_next setTitle:busy ? @"取消下载" : @"继续" forState:UIControlStateNormal];
	_progress.text = busy ? @"正在检查已有下载…" : valid ? nil : @"安装包清单异常，请更新固件。";
	_progress.hidden = !busy && valid;
	[self.tableView reloadData];
	[self.view setNeedsLayout];
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView { return 3; }

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
	return section == 1 ? 2 : 1;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
	return @[@"软件包管理器", @"环境布局", @"基础软件包"][section];
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
	if (section == 1 && _rootless) return @"部分 Rootless 软件包在新版 iOS 上可能无法使用。";
	if (section == 2) return @"安装后，插件注入保持关闭。";
	return nil;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)index
{
	UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
	UIListContentConfiguration *cfg = index.section == 0 ? [UIListContentConfiguration valueCellConfiguration] : [cell defaultContentConfiguration];
	cfg.secondaryTextProperties.color = UIColor.secondaryLabelColor;
	cfg.secondaryTextProperties.numberOfLines = 0;
	cell.selectionStyle = UITableViewCellSelectionStyleNone;
	if (index.section == 0) {
		cfg.text = @"Irisin";
		cfg.secondaryText = AnnIrisinPackage(_rootless)[@"version"];
	} else if (index.section == 1) {
		BOOL rootless = index.row == 1;
		cfg.text = rootless ? @"Rootless" : @"RootHide（推荐）";
		cfg.secondaryText = rootless ? @"适合明确要求 Rootless 的软件包。" : @"首次安装或没有特殊要求时选择。";
		cell.accessoryType = _rootless == rootless ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
		cell.accessibilityTraits |= UIAccessibilityTraitButton;
		if (_rootless == rootless) cell.accessibilityTraits |= UIAccessibilityTraitSelected;
		cell.userInteractionEnabled = !_transfer;
	} else {
		cfg.text = @"安装 OwnGoal 基础包";
		cfg.secondaryText = @"包含 apt、dpkg、OpenSSH 和附加应用";
		UISwitch *toggle = [UISwitch new];
		toggle.on = _ownGoal;
		toggle.enabled = !_transfer;
		toggle.accessibilityLabel = cfg.text;
		[toggle addTarget:self action:@selector(ownGoalChanged:) forControlEvents:UIControlEventValueChanged];
		cell.accessoryView = toggle;
	}
	cell.contentConfiguration = cfg;
	return cell;
}

- (void)ownGoalChanged:(UISwitch *)toggle
{
	if (!_transfer) _ownGoal = toggle.on;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)index
{
	[tableView deselectRowAtIndexPath:index animated:NO];
	if (_transfer || index.section != 1 || _rootless == (index.row == 1)) return;
	_rootless = index.row == 1;
	[self updateControls];
}

- (void)continueTapped
{
	if (_transfer) {
		[_transfer cancel];
		_next.enabled = NO;
		return;
	}
	NSDictionary *pkg = AnnIrisinPackage(_rootless);
	if (!pkg || !self.onVerified) return;
	NSString *extra = _ownGoal ? @"同时安装 OwnGoal 基础包，包含 OpenSSH 和附加应用。apt.owngoal.dev 未提供可验证的发布签名。依赖的下载量和空间另计。" : @"仅下载 Irisin。";
	NSString *message = [NSString stringWithFormat:@"%@ · Irisin %@\n从 GitHub 的 Lakr233/Irisin 项目下载 %.2f MB，应用约占 20 MB。下载后校验文件长度和 SHA-256。\n\n%@\n\nIrisin 采用 MIT 许可，其他软件包遵循各自许可。请只安装可信来源的软件包。",
	    _rootless ? @"Rootless" : @"RootHide", pkg[@"version"], [pkg[@"size"] doubleValue] / 1e6, extra];
	UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"确认安装" message:message preferredStyle:UIAlertControllerStyleAlert];
	[alert addAction:[UIAlertAction actionWithTitle:@"返回修改" style:UIAlertActionStyleCancel handler:nil]];
	[alert addAction:[UIAlertAction actionWithTitle:@"下载并安装" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
		[self startTransfer];
	}]];
	[self presentViewController:alert animated:YES completion:nil];
}

- (void)startTransfer
{
	if (_transfer || !self.onVerified) return;
	BOOL rootless = _rootless, ownGoal = _ownGoal;
	_transfer = [[AnnibalePackageDownload alloc] initForIrisinRootless:rootless];
	[self updateControls];
	__weak typeof(self) weakSelf = self;
	[_transfer startWithProgress:^(NSString *name, NSUInteger pct) {
		typeof(self) owner = weakSelf;
		if (owner) owner->_progress.text = [NSString stringWithFormat:@"%@ · %lu%%", name, (unsigned long)pct];
	} completion:^(BOOL ok, NSString *failure) {
		typeof(self) owner = weakSelf;
		if (!owner) return;
		owner->_transfer = nil;
		[owner updateControls];
		if (!owner.view.window) return;
		if (ok) {
			owner->_next.enabled = NO;
			owner.onVerified(rootless, ownGoal);
		} else if (failure) {
			owner->_progress.hidden = NO;
			owner->_progress.text = failure;
			[owner.view setNeedsLayout];
		}
	}];
}
@end
