/* Foreground-only capture check. The movie never leaves the app's temporary directory. */
#import <AVFoundation/AVFoundation.h>
#import <UIKit/UIKit.h>

extern NSString *CameraMovieReport(NSURL *url);

@interface MovieController : UIViewController <AVCaptureFileOutputRecordingDelegate>
@end

@implementation MovieController {
    UILabel *_status;
    UIButton *_start;
    dispatch_queue_t _queue;
    AVCaptureSession *_session;
    AVCaptureMovieFileOutput *_movie;
    NSURL *_url;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    _queue = dispatch_queue_create("org.hackios.camera.recordtest.record", DISPATCH_QUEUE_SERIAL);
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    UILabel *title = [[UILabel alloc] init];
    title.text = @"K90 录像验证";
    title.font = [UIFont systemFontOfSize:30 weight:UIFontWeightBold];
    _status = [[UILabel alloc] init];
    _status.numberOfLines = 0;
    _status.font = [UIFont monospacedDigitSystemFontOfSize:16 weight:UIFontWeightMedium];
    _status.text = @"后置广角  1×\n1920 × 1080  30 fps\n\n仅录制 4 秒无声视频。\n检查完成后删除临时文件，不写入相册。";
    UIButtonConfiguration *config = [UIButtonConfiguration filledButtonConfiguration];
    config.title = @"录制 4 秒";
    config.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    _start = [UIButton buttonWithConfiguration:config primaryAction:nil];
    [_start addTarget:self action:@selector(requestVideo) forControlEvents:UIControlEventTouchUpInside];
    for (UIView *view in @[title, _status, _start]) {
        view.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:view];
        [view.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24].active = YES;
        [view.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24].active = YES;
    }
    [NSLayoutConstraint activateConstraints:@[
        [title.topAnchor constraintEqualToAnchor:safe.topAnchor constant:46],
        [_status.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:26],
        [_status.bottomAnchor constraintLessThanOrEqualToAnchor:_start.topAnchor constant:-12],
        [_start.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-36],
        [_start.heightAnchor constraintEqualToConstant:56]
    ]];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(background:)
        name:UIApplicationDidEnterBackgroundNotification object:nil];
}

- (void)show:(NSString *)message ready:(BOOL)ready
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self->_status.text = message;
        self->_start.enabled = ready;
    });
}

- (void)requestVideo
{
    if (!_start.enabled) return;
    _start.enabled = NO;
    switch ([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo]) {
    case AVAuthorizationStatusAuthorized: {
        _status.text = @"正在启动后置相机…";
        dispatch_async(_queue, ^{ [self begin]; });
        break;
    }
    case AVAuthorizationStatusNotDetermined: {
        [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
            [self show:granted ? @"相机已授权。请点按下方按钮开始录像。" : @"未获得相机许可。" ready:granted];
        }];
        break;
    }
    default:
        [self show:@"未获得相机许可。" ready:NO];
        break;
    }
}

/* Session operations, file reads, and removal run on the same queue. */
- (void)finish:(NSString *)failure
{
    [_session stopRunning];
    _session = nil;
    _movie = nil;
    NSString *result = failure;
    if (!failure && _url) {
        [self show:@"录像已停止，正在检查保存的视频…" ready:NO];
        result = CameraMovieReport(_url);
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    if (_url && [fm fileExistsAtPath:_url.path] && ![fm removeItemAtURL:_url error:nil]) {
        result = @"临时视频清理失败，请卸载本测试应用。";
    }
    _url = nil;
    [self show:result ?: @"录像检查失败。" ready:YES];
}

- (void)begin
{
    AVCaptureDevice *camera = [AVCaptureDevice defaultDeviceWithDeviceType:AVCaptureDeviceTypeBuiltInWideAngleCamera
        mediaType:AVMediaTypeVideo position:AVCaptureDevicePositionBack];
    if (!camera || camera.position != AVCaptureDevicePositionBack) {
        [self finish:@"未找到后置广角相机。"];
        return;
    }
    NSError *error = nil;
    AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:camera error:&error];
    _session = [AVCaptureSession new];
    _session.automaticallyConfiguresApplicationAudioSession = NO;
    if (!input || ![_session canAddInput:input]) {
        [self finish:[NSString stringWithFormat:@"后摄输入不可用（%ld）。", (long)error.code]];
        return;
    }
    [_session addInput:input];
    if (![_session canSetSessionPreset:AVCaptureSessionPreset1920x1080]) {
        [self finish:@"当前会话无法使用 1080p。"];
        return;
    }
    _session.sessionPreset = AVCaptureSessionPreset1920x1080;
    _movie = [AVCaptureMovieFileOutput new];
    if (![_session canAddOutput:_movie]) {
        [self finish:@"当前会话无法输出视频文件。"];
        return;
    }
    [_session addOutput:_movie];
    AVCaptureConnection *c = [_movie connectionWithMediaType:AVMediaTypeVideo];
    if (!c || ![_movie.availableVideoCodecTypes containsObject:AVVideoCodecTypeH264]) {
        [self finish:@"当前后摄会话无法使用 H.264。"];
        return;
    }
    [_movie setOutputSettings:@{AVVideoCodecKey:AVVideoCodecTypeH264} forConnection:c];
    if ([c isVideoRotationAngleSupported:0]) c.videoRotationAngle = 0;
    if (c.isVideoStabilizationSupported) c.preferredVideoStabilizationMode = AVCaptureVideoStabilizationModeOff;
    BOOL supports30 = NO;
    for (AVFrameRateRange *range in camera.activeFormat.videoSupportedFrameRateRanges) {
        if (range.minFrameRate <= 30 && range.maxFrameRate >= 30) supports30 = YES;
    }
    if (!supports30 || ![camera lockForConfiguration:&error]) {
        [self finish:@"无法设置 30 fps。"];
        return;
    }
    camera.videoZoomFactor = 1.0;
    camera.activeVideoMinFrameDuration = CMTimeMake(1, 30);
    camera.activeVideoMaxFrameDuration = CMTimeMake(1, 30);
    [camera unlockForConfiguration];
    _movie.maxRecordedDuration = CMTimeMake(4, 1);
    _movie.maxRecordedFileSize = 32 * 1024 * 1024;
    [_session startRunning];
    if (!_session.running || _session.interrupted) {
        [self finish:@"相机会话中断。"];
        return;
    }
    _url = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSUUID.UUID.UUIDString stringByAppendingString:@".mov"]]];
    [_movie startRecordingToOutputFileURL:_url recordingDelegate:self];
    [self show:@"正在录制后置广角视频…" ready:NO];
    AVCaptureMovieFileOutput *pending = _movie;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC), _queue, ^{
        if (self->_movie != pending) return;
        if (pending.recording) [pending stopRecording];
        else [self finish:@"录制超时。"];
    });
}

- (void)background:(NSNotification *)note
{
    (void)note;
    dispatch_async(_queue, ^{
        if (self->_movie.recording) [self->_movie stopRecording];
        [self->_session stopRunning];
    });
}

- (void)captureOutput:(AVCaptureFileOutput *)output didFinishRecordingToOutputFileAtURL:(NSURL *)url
      fromConnections:(NSArray<AVCaptureConnection *> *)connections error:(NSError *)error
{
    (void)connections;
    dispatch_async(_queue, ^{
        if (output != self->_movie || ![url isEqual:self->_url]) return;
        BOOL ok = !error || [error.userInfo[AVErrorRecordingSuccessfullyFinishedKey] boolValue];
        [self finish:ok ? nil : [NSString stringWithFormat:@"录制失败（%@ %ld）。", error.domain, (long)error.code]];
    });
}
@end

@interface MovieScene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation MovieScene
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [MovieController new];
    [self.window makeKeyAndVisible];
}
@end

@interface MovieApp : UIResponder <UIApplicationDelegate>
@end
@implementation MovieApp
@end

int main(int argc, char **argv)
{
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(MovieApp.class)); }
}
