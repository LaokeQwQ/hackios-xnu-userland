#import <Foundation/Foundation.h>
#import <AVFoundation/AVFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>

static NSString *Failure(NSString *reason)
{
    return [@"录像检查失败\n" stringByAppendingString:reason];
}

static BOOL MeasureFrame(CVPixelBufferRef image, uint64_t *luma, uint64_t *edges)
{
    if (!image || CVPixelBufferGetPixelFormatType(image) != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
        CVPixelBufferGetPlaneCount(image) != 2 || CVPixelBufferGetWidthOfPlane(image, 0) != 1920 ||
        CVPixelBufferGetHeightOfPlane(image, 0) != 1080 || CVPixelBufferGetBytesPerRowOfPlane(image, 0) < 1920 ||
        CVPixelBufferGetWidthOfPlane(image, 1) != 960 || CVPixelBufferGetHeightOfPlane(image, 1) != 540 ||
        CVPixelBufferGetBytesPerRowOfPlane(image, 1) < 1920 ||
        CVPixelBufferLockBaseAddress(image, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) return NO;
    const uint8_t *base = CVPixelBufferGetBaseAddressOfPlane(image, 0);
    size_t stride = CVPixelBufferGetBytesPerRowOfPlane(image, 0);
    BOOL valid = base && CVPixelBufferGetBaseAddressOfPlane(image, 1);
    if (valid) {
        uint32_t sum = 0, delta = 0;
        for (int y = 0; y < 1080; ++y) {
            const uint8_t *row = base + y * stride;
            sum += row[0];
            for (int x = 1; x < 1920; ++x) {
                sum += row[x];
                delta += abs(row[x] - row[x - 1]);
            }
            if (y) {
                const uint8_t *above = row - stride;
                for (int x = 0; x < 1920; ++x) delta += abs(row[x] - above[x]);
            }
        }
        *luma += sum;
        *edges += delta;
    }
    CVPixelBufferUnlockBaseAddress(image, kCVPixelBufferLock_ReadOnly);
    return valid;
}

NSString *CameraMovieReport(NSURL *url)
{
    if (!url.isFileURL) return Failure(@"需要本地录像文件");
    AVURLAsset *asset = [AVURLAsset URLAssetWithURL:url options:@{AVURLAssetPreferPreciseDurationAndTimingKey: @YES}];
    AVAssetTrack *track = nil;
    unsigned video = 0, audio = 0;
    for (AVAssetTrack *candidate in asset.tracks) {
        if ([candidate.mediaType isEqual:AVMediaTypeVideo]) {
            track = candidate;
            ++video;
        } else if ([candidate.mediaType isEqual:AVMediaTypeAudio]) {
            ++audio;
        }
    }
    if (video != 1 || audio != 0)
        return Failure([NSString stringWithFormat:@"需要单视频无音轨，实际视频 %u 条，音轨 %u 条", video, audio]);
    NSArray *formats = track.formatDescriptions;
    if (!formats.count) return Failure(@"缺少视频格式描述");
    for (id item in formats) {
        CMVideoFormatDescriptionRef format = (__bridge CMVideoFormatDescriptionRef)item;
        FourCharCode codec = CMFormatDescriptionGetMediaSubType(format);
        if (codec != kCMVideoCodecType_H264)
            return Failure([NSString stringWithFormat:@"需要 H.264，实际编码 0x%08x", (unsigned)codec]);
        CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(format);
        if (dims.width != 1920 || dims.height != 1080)
            return Failure([NSString stringWithFormat:@"需要 1920×1080，实际 %d×%d", dims.width, dims.height]);
    }
    double seconds = CMTimeGetSeconds(track.timeRange.duration);
    if (!isfinite(seconds) || fabs(seconds - 4.0) > 0.5)
        return Failure([NSString stringWithFormat:@"本次需 4±0.5 秒，实际 %.3f 秒", seconds]);
    long long bytes = track.totalSampleDataLength;
    if (bytes <= 0) return Failure([NSString stringWithFormat:@"视频样本长度异常，%lld 字节", bytes]);

    NSError *error = nil;
    AVAssetReader *reader = [[AVAssetReader alloc] initWithAsset:asset error:&error];
    if (!reader) return Failure([NSString stringWithFormat:@"无法读取录像，错误 %ld", (long)error.code]);
    NSDictionary *settings = @{(id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange)};
    AVAssetReaderTrackOutput *output = [[AVAssetReaderTrackOutput alloc] initWithTrack:track outputSettings:settings];
    output.alwaysCopiesSampleData = NO;
    if (![reader canAddOutput:output]) return Failure(@"无法建立 NV12 解码输出");
    [reader addOutput:output];
    if (![reader startReading]) return Failure([NSString stringWithFormat:@"无法启动解码，错误 %ld", (long)reader.error.code]);

    uint64_t luma = 0, edges = 0;
    unsigned frames = 0;
    double first = 0, last = 0, gap = 0, duration = 0;
    CMSampleBufferRef sample;
    while ((sample = [output copyNextSampleBuffer])) {
        double pts = CMTimeGetSeconds(CMSampleBufferGetPresentationTimeStamp(sample));
        duration = CMTimeGetSeconds(CMSampleBufferGetDuration(sample));
        BOOL valid = CMSampleBufferDataIsReady(sample) && MeasureFrame(CMSampleBufferGetImageBuffer(sample), &luma, &edges);
        CFRelease(sample);
        if (!valid) return Failure([NSString stringWithFormat:@"第 %u 帧的 NV12 数据无效", frames + 1]);
        if (!isfinite(pts) || (frames && pts <= last))
            return Failure([NSString stringWithFormat:@"第 %u 帧 PTS 异常，%.4f 秒", frames + 1, pts]);
        if (frames) gap = fmax(gap, pts - last);
        else first = pts;
        last = pts;
        ++frames;
    }
    if (reader.status != AVAssetReaderStatusCompleted)
        return Failure([NSString stringWithFormat:@"解码中断，已读 %u 帧，错误 %ld", frames, (long)reader.error.code]);
    if (frames < 2) return Failure([NSString stringWithFormat:@"有效视频帧不足，实际 %u 帧", frames]);
    double fps = (frames - 1) / (last - first);
    double coverage = last - first + (isfinite(duration) && duration > 0 ? duration : 1.0 / fps);
    if (fabs(coverage - 4.0) > 0.5)
        return Failure([NSString stringWithFormat:@"解码帧仅覆盖 %.3f 秒，共 %u 帧", coverage, frames]);
    double mean = luma / (1920.0 * 1080 * frames);
    double edge = edges / ((1919.0 * 1080 + 1920.0 * 1079) * frames);
    if (mean <= 16.0) return Failure([NSString stringWithFormat:@"画面接近全黑，平均亮度 %.2f 码值", mean]);
    NSString *rateNote = round(fps * 100) < 3000 ? @"\n低于 30 fps 目标" : @"";
    NSString *gapNote = round(gap * 100000) > 5000 ? @"\n帧间隔超过 50 ms" : @"";
    return [NSString stringWithFormat:@"录像统计\nH.264 1920×1080，无音轨\n"
            @"视频 %.3f 秒，解码 %u 帧\n实际帧率 %.2f fps\n平均码率 %.3f Mb/s\n"
            @"最大帧间隔 %.2f ms\n平均亮度 %.2f 码值\n相邻像素平均亮度差 %.2f 码值%@%@",
            seconds, frames, fps, bytes * 8.0 / (seconds * 1e6), gap * 1000, mean, edge, rateNote, gapNote];
}
