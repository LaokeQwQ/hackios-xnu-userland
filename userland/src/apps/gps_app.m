#import <UIKit/UIKit.h>
#import <CoreLocation/CoreLocation.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>

static long long
value_for(const char *text, const char *key)
{
	char pattern[64];
	const char *at = text;
	size_t n;

	snprintf(pattern, sizeof(pattern), "%s=", key);
	n = strlen(pattern);
	while ((at = strstr(at, pattern)) != NULL) {
		if (at == text || at[-1] == ' ') {
			return strtoll(at + n, NULL, 10);
		}
		at += n;
	}
	return -1;
}

@interface GPSViewController : UIViewController <CLLocationManagerDelegate>
@property (nonatomic, strong) UILabel *summary;
@property (nonatomic, strong) UILabel *details;
@property (nonatomic, strong) UILabel *fix;
@property (nonatomic, strong) UILabel *footer;
@property (nonatomic, strong) CLLocationManager *locationManager;
@property (nonatomic, strong) NSTimer *timer;
@end

@implementation GPSViewController

- (void)viewDidLoad
{
	[super viewDidLoad];
	self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.07 blue:0.12 alpha:1.0];

	UILabel *title = [[UILabel alloc] init];
	title.text = @"K90 GNSS";
	title.textColor = [UIColor whiteColor];
	title.font = [UIFont systemFontOfSize:30 weight:UIFontWeightBold];

	self.summary = [[UILabel alloc] init];
	self.summary.textColor = [UIColor colorWithRed:0.35 green:0.95 blue:0.65 alpha:1.0];
	self.summary.font = [UIFont monospacedSystemFontOfSize:21 weight:UIFontWeightSemibold];
	self.summary.numberOfLines = 0;

	self.details = [[UILabel alloc] init];
	self.details.textColor = [UIColor colorWithWhite:0.86 alpha:1.0];
	self.details.font = [UIFont monospacedSystemFontOfSize:16 weight:UIFontWeightRegular];
	self.details.numberOfLines = 0;

	self.fix = [[UILabel alloc] init];
	self.fix.textColor = [UIColor colorWithRed:1.0 green:0.82 blue:0.35 alpha:1.0];
	self.fix.font = [UIFont monospacedSystemFontOfSize:16 weight:UIFontWeightRegular];
	self.fix.numberOfLines = 0;
	self.fix.text = @"定位结果: 等待 CoreLocation";

	self.footer = [[UILabel alloc] init];
	self.footer.textColor = [UIColor colorWithWhite:0.58 alpha:1.0];
	self.footer.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
	self.footer.numberOfLines = 0;
	for (UILabel *label in @[self.summary, self.details, self.fix, self.footer]) {
		label.textAlignment = NSTextAlignmentLeft;
		label.semanticContentAttribute = UISemanticContentAttributeForceLeftToRight;
	}

	UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[title, self.summary, self.details, self.fix, self.footer]];
	stack.axis = UILayoutConstraintAxisVertical;
	stack.spacing = 18;
	stack.alignment = UIStackViewAlignmentFill;
	stack.translatesAutoresizingMaskIntoConstraints = NO;
	[self.view addSubview:stack];
	UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
	[NSLayoutConstraint activateConstraints:@[
		[stack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
		[stack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
		[stack.topAnchor constraintEqualToAnchor:safe.topAnchor constant:36],
	]];

	[UIApplication sharedApplication].idleTimerDisabled = YES;
	self.locationManager = [[CLLocationManager alloc] init];
	self.locationManager.delegate = self;
	self.locationManager.desiredAccuracy = kCLLocationAccuracyBest;
	self.locationManager.distanceFilter = kCLDistanceFilterNone;
	if (self.locationManager.authorizationStatus == kCLAuthorizationStatusNotDetermined) {
		[self.locationManager requestWhenInUseAuthorization];
	}
	[self.locationManager startUpdatingLocation];
	self.timer = [NSTimer scheduledTimerWithTimeInterval:1.0 target:self selector:@selector(refreshStatus) userInfo:nil repeats:YES];
	[self refreshStatus];
}

- (void)locationManagerDidChangeAuthorization:(CLLocationManager *)manager
{
	if (manager.authorizationStatus == kCLAuthorizationStatusAuthorizedWhenInUse ||
	    manager.authorizationStatus == kCLAuthorizationStatusAuthorizedAlways) {
		[manager startUpdatingLocation];
	}
}

- (void)locationManager:(CLLocationManager *)manager didUpdateLocations:(NSArray<CLLocation *> *)locations
{
	CLLocation *location = locations.lastObject;
	if (location == nil || location.horizontalAccuracy <= 0 ||
	    !CLLocationCoordinate2DIsValid(location.coordinate)) {
		return;
	}
	NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
	formatter.dateFormat = @"HH:mm:ss";
	NSString *text = [NSString stringWithFormat:
		@"定位结果: ±%.1f m\n%.6f, %.6f\nCoreLocation %@",
		location.horizontalAccuracy, location.coordinate.latitude, location.coordinate.longitude,
		[formatter stringFromDate:location.timestamp]];
	if (![self.fix.text isEqualToString:text]) {
		self.fix.text = text;
	}
}

- (void)locationManager:(CLLocationManager *)manager didFailWithError:(NSError *)error
{
	(void)manager;
	NSString *text = [NSString stringWithFormat:@"定位结果: 暂不可用 (%ld)", (long)error.code];
	if (![self.fix.text isEqualToString:text]) {
		self.fix.text = text;
	}
}

- (void)refreshStatus
{
	char status[512];
	size_t len = sizeof(status) - 1;
	time_t now = time(NULL);
	struct tm tm;

	memset(status, 0, sizeof(status));
	localtime_r(&now, &tm);
	if (sysctlbyname("kern.annibale.modem_loc_status", status, &len, NULL, 0) != 0) {
		NSString *summaryText = @"等待内核 GNSS 状态";
		NSString *detailsText = [NSString stringWithFormat:@"sysctl 读取失败 errno=%d", errno];
		NSString *footerText = @"当前进程可以继续读取内核状态。";
		if (![self.summary.text isEqualToString:summaryText]) self.summary.text = summaryText;
		if (![self.details.text isEqualToString:detailsText]) self.details.text = detailsText;
		if (![self.footer.text isEqualToString:footerText]) self.footer.text = footerText;
		return;
	}
	status[sizeof(status) - 1] = '\0';

	long long loc_eng = value_for(status, "loc_eng");
	long long loc_fix = value_for(status, "loc_fix");
	long long sv = value_for(status, "loc_sv");
	long long meas = value_for(status, "gnss_meas");
	long long sig = value_for(status, "gnss_sig");
	long long used = value_for(status, "gnss_used");
	long long max_cn0 = value_for(status, "gnss_cn0_max");
	long long top4 = value_for(status, "gnss_cn0_top4");
	long long seq = value_for(status, "gnss_seq");

	if (sv < 0) sv = 0;
	if (meas < 0) meas = 0;
	if (sig < 0) sig = 0;
	if (used < 0) used = 0;
	if (max_cn0 < 0) max_cn0 = 0;
	if (top4 < 0) top4 = 0;
	if (seq < 0) seq = 0;

	NSString *summaryText = [NSString stringWithFormat:
		@"引擎 %@   会话 %@\n测量 %lld   有信号 %lld   参与解算 %lld",
		loc_eng == 1 ? @"开" : (loc_eng == 2 ? @"关" : @"未知"),
		loc_fix == 1 ? @"运行" : @"空闲", meas, sig, used];
	NSString *svText = sv > 0 ? [NSString stringWithFormat:@"%lld", sv] : @"未解码";
	NSString *detailsText = [NSString stringWithFormat:
		@"最大 C/N0  %.1f dB-Hz\n前四平均   %.1f dB-Hz\nSV 信息    %@\n更新序号   %lld",
		(double)max_cn0 / 10.0, (double)top4 / 10.0, svText, seq];
	NSString *footerText = [NSString stringWithFormat:@"更新 %02d:%02d:%02d\n状态来自内核 LOC/PDS 转换", tm.tm_hour, tm.tm_min, tm.tm_sec];
	if (![self.summary.text isEqualToString:summaryText]) self.summary.text = summaryText;
	if (![self.details.text isEqualToString:detailsText]) self.details.text = detailsText;
	if (![self.footer.text isEqualToString:footerText]) self.footer.text = footerText;
}

- (void)viewWillDisappear:(BOOL)animated
{
	[super viewWillDisappear:animated];
	[self.timer invalidate];
	[self.locationManager stopUpdatingLocation];
}

@end

@interface GPSAppDelegate : NSObject <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation GPSAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options
{
	(void)application;
	(void)options;
	self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
	self.window.rootViewController = [[GPSViewController alloc] init];
	[self.window makeKeyAndVisible];
	return YES;
}

@end

int
main(int argc, char **argv)
{
	@autoreleasepool {
		return UIApplicationMain(argc, argv, nil, NSStringFromClass([GPSAppDelegate class]));
	}
}
