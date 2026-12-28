/* Standalone, foreground-only inline playback and UIKit overlay test. */
#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
#import <QuartzCore/QuartzCore.h>

static UIColor *rgb(unsigned value)
{
    return [UIColor colorWithRed:((value >> 16) & 255) / 255.0
                          green:((value >> 8) & 255) / 255.0
                           blue:(value & 255) / 255.0 alpha:1];
}

@interface InlineController : UIViewController <UITableViewDataSource>
- (void)setActive:(BOOL)active;
@end

@implementation InlineController {
    AVQueuePlayer *_player;
    AVPlayerLooper *_loop;
    AVPlayerLayer *_video;
    UITableView *_comments;
    UIButton *_scroll, *_mode;
    UIView *_marker;
    UIImageView *_bookmark;
    CADisplayLink *_displayLink;
    CFTimeInterval _began;
    CGFloat _origin;
    BOOL _full;
}

- (UIButton *)button:(NSString *)title action:(SEL)action color:(unsigned)color
{
    UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
    button.backgroundColor = rgb(color);
    button.layer.cornerRadius = 12;
    button.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    [button setTitleColor:rgb(0x091828) forState:UIControlStateNormal];
    [button setTitle:title forState:UIControlStateNormal];
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:button];
    return button;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = rgb(0x101c33);
    NSURL *url = [NSBundle.mainBundle URLForResource:@"Pattern" withExtension:@"mp4"];
    _player = [AVQueuePlayer new];
    _player.muted = YES;
    _loop = [AVPlayerLooper playerLooperWithPlayer:_player templateItem:[AVPlayerItem playerItemWithURL:url]];
    _video = [AVPlayerLayer playerLayerWithPlayer:_player];
    _video.videoGravity = AVLayerVideoGravityResizeAspectFill;
    [self.view.layer addSublayer:_video];

    _comments = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    _comments.backgroundColor = rgb(0x0b1e2c);
    _comments.rowHeight = 76;
    _comments.estimatedRowHeight = 0;
    _comments.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentNever;
    _comments.allowsSelection = NO;
    _comments.showsVerticalScrollIndicator = NO;
    _comments.separatorStyle = UITableViewCellSeparatorStyleNone;
    [_comments registerClass:UITableViewCell.class forCellReuseIdentifier:@"comment"];
    _comments.dataSource = self;
    [self.view addSubview:_comments];

    _marker = [UIView new];
    _marker.backgroundColor = rgb(0xff216c);
    _marker.layer.cornerRadius = 6;
    [self.view addSubview:_marker];
    UIImageSymbolConfiguration *symbol = [UIImageSymbolConfiguration configurationWithPointSize:39
                                                                                         weight:UIImageSymbolWeightBold];
    _bookmark = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"bookmark.fill" withConfiguration:symbol]];
    _bookmark.tintColor = rgb(0xffc400);
    _bookmark.backgroundColor = rgb(0x121e33);
    _bookmark.contentMode = UIViewContentModeCenter;
    _bookmark.layer.cornerRadius = 10;
    _bookmark.isAccessibilityElement = YES;
    _bookmark.accessibilityLabel = @"收藏";
    [self.view addSubview:_bookmark];
    _scroll = [self button:@"滚动 35 秒" action:@selector(toggleScrolling) color:0x23e4ce];
    _mode = [self button:@"全屏观看" action:@selector(toggleMode) color:0xffbf35];
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    CGSize size = self.view.bounds.size;
    CGFloat w = size.width, h = size.height;
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    _video.frame = CGRectMake(0, 0, w, _full ? h : h * 0.5);
    [CATransaction commit];
    _comments.frame = CGRectMake(0, h * 0.5, w, h * 0.5);
    _marker.frame = CGRectMake(w * 0.1 - 18, h * 0.14 - 18, 36, 36);
    _bookmark.frame = CGRectMake(w * 0.9 - 26, h * 0.14 - 26, 52, 52);
    _scroll.frame = CGRectMake(w * 0.05, h * 0.43 - 23, w * 0.4, 46);
    _mode.frame = CGRectMake(w * 0.55, h * 0.43 - 23, w * 0.4, 46);
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    (void)tableView;
    (void)section;
    return 256;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path
{
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"comment" forIndexPath:path];
    UIListContentConfiguration *label = [UIListContentConfiguration subtitleCellConfiguration];
    NSArray *lines = @[@"青绿色方块正在移动。", @"右上角是黄色收藏标记。", @"彩条里的圆圈还在转。", @"这里是本地模拟评论。"];
    label.text = [NSString stringWithFormat:@"评论 %03ld", (long)path.row + 1];
    label.textProperties.color = rgb((path.row & 1) ? 0xffc75c : 0x70eac8);
    label.textProperties.font = [UIFont monospacedDigitSystemFontOfSize:15 weight:UIFontWeightBold];
    label.secondaryText = lines[(NSUInteger)path.row % lines.count];
    label.secondaryTextProperties.color = rgb(0xaac8e2);
    label.secondaryTextProperties.font = [UIFont systemFontOfSize:16];
    cell.contentConfiguration = label;
    UIBackgroundConfiguration *background = [UIBackgroundConfiguration clearConfiguration];
    background.backgroundColor = rgb((path.row & 1) ? 0x0b2936 : 0x18203d);
    cell.backgroundConfiguration = background;
    return cell;
}

- (void)stopScrolling
{
    [_displayLink invalidate];
    _displayLink = nil;
    [_scroll setTitle:@"滚动 35 秒" forState:UIControlStateNormal];
}

- (void)advance:(CADisplayLink *)link
{
    if (!_began) _began = link.timestamp;
    CFTimeInterval elapsed = link.timestamp - _began;
    _comments.contentOffset = CGPointMake(0, _origin + 216 * MIN(elapsed, 35.0));
    if (elapsed >= 35) [self stopScrolling];
}

- (void)toggleScrolling
{
    if (_displayLink) {
        [self stopScrolling];
        return;
    }
    _origin = MAX(0, _comments.contentOffset.y);
    if (_origin + 35 * 216 > _comments.contentSize.height - _comments.bounds.size.height) _origin = 0;
    _began = 0;
    [_scroll setTitle:@"停止滚动" forState:UIControlStateNormal];
    _displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(advance:)];
    [_displayLink addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
}

- (void)toggleMode
{
    _full = !_full;
    [self stopScrolling];
    _comments.hidden = _full;
    _scroll.hidden = _full;
    [_mode setTitle:_full ? @"回到半屏" : @"全屏观看" forState:UIControlStateNormal];
    [self.view setNeedsLayout];
}

- (void)setActive:(BOOL)active
{
    if (active) {
        [self loadViewIfNeeded];
        [_player play];
    } else {
        [_player pause];
        [self stopScrolling];
    }
}
@end

@interface InlineScene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation InlineScene
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [InlineController new];
    [self.window makeKeyAndVisible];
}
- (void)sceneDidBecomeActive:(UIScene *)scene
{
    (void)scene;
    [(InlineController *)self.window.rootViewController setActive:YES];
}
- (void)sceneWillResignActive:(UIScene *)scene
{
    (void)scene;
    [(InlineController *)self.window.rootViewController setActive:NO];
}
@end

@interface InlineApp : UIResponder <UIApplicationDelegate>
@end
@implementation InlineApp
@end

int main(int argc, char **argv)
{
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(InlineApp.class)); }
}
