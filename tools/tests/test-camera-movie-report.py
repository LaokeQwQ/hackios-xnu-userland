#!/usr/bin/env python3
"""Check the iOS camera report on synthetic MOVs using macOS AVFoundation and FFmpeg."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPORT = Path(__file__).resolve().parents[2] / 'userland/src/tests/camera_movie/Report.m'
MAIN = '''
#import <Foundation/Foundation.h>
#import <AVFoundation/AVFoundation.h>
#include <assert.h>
NSString *CameraMovieReport(NSURL *url);

static void addMetadata(NSURL *source, NSURL *destination) {
    AVURLAsset *asset = [AVURLAsset URLAssetWithURL:source options:nil];
    AVAssetTrack *track = asset.tracks.firstObject;
    AVAssetReader *reader = [[AVAssetReader alloc] initWithAsset:asset error:NULL];
    AVAssetReaderTrackOutput *output = [[AVAssetReaderTrackOutput alloc] initWithTrack:track outputSettings:nil];
    [reader addOutput:output];
    AVAssetWriter *writer = [AVAssetWriter assetWriterWithURL:destination fileType:AVFileTypeQuickTimeMovie error:NULL];
    AVAssetWriterInput *video = [AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeVideo outputSettings:nil
                                 sourceFormatHint:(__bridge CMFormatDescriptionRef)track.formatDescriptions.firstObject];
    [writer addInput:video];
    AVMutableMetadataItem *item = [AVMutableMetadataItem metadataItem];
    item.identifier = @"mdta/org.example.test";
    item.dataType = (__bridge NSString *)kCMMetadataBaseDataType_UTF8;
    item.value = @"synthetic";
    AVTimedMetadataGroup *group = [[AVTimedMetadataGroup alloc] initWithItems:@[item] timeRange:track.timeRange];
    CMFormatDescriptionRef format = [group copyFormatDescription];
    assert(format && CMFormatDescriptionGetMediaSubType(format) == kCMMetadataFormatType_Boxed);
    AVAssetWriterInput *meta = [AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeMetadata outputSettings:nil
                                sourceFormatHint:format];
    CFRelease(format);
    [writer addInput:meta];
    AVAssetWriterInputMetadataAdaptor *adaptor = [[AVAssetWriterInputMetadataAdaptor alloc] initWithAssetWriterInput:meta];
    assert([reader startReading] && [writer startWriting]);
    [writer startSessionAtSourceTime:kCMTimeZero];
    assert([adaptor appendTimedMetadataGroup:group]);
    [meta markAsFinished];
    CMSampleBufferRef sample;
    while ((sample = [output copyNextSampleBuffer])) {
        while (!video.readyForMoreMediaData && writer.status == AVAssetWriterStatusWriting)
            [NSThread sleepForTimeInterval:0.001];
        assert([video appendSampleBuffer:sample]);
        CFRelease(sample);
    }
    assert(reader.status == AVAssetReaderStatusCompleted);
    [video markAsFinished];
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [writer finishWritingWithCompletionHandler:^{ dispatch_semaphore_signal(done); }];
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    assert(writer.status == AVAssetWriterStatusCompleted);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 2 && argc != 3) return 2;
        NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[1]]];
        if (argc == 3) addMetadata(url, [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[2]]]);
        else puts(CameraMovieReport(url).UTF8String);
    }
    return 0;
}
'''


def verify(work):
    def run(*args):
        return subprocess.run(args, cwd=work, text=True, stdout=subprocess.PIPE, check=True,
                              timeout=60, env=dict(os.environ, TMPDIR=str(work),
                                                  CLANG_MODULE_CACHE_PATH=str(work / 'modules'))).stdout

    def movie(name, *args):
        run('ffmpeg', '-nostdin', '-v', 'error', *args, '-movflags', '+faststart', name)

    def report(name, ok, reason=''):
        file = work / name
        stat = file.stat()
        result = run('./report', name).strip()
        print(name, ' | '.join(result.splitlines()))
        assert file.stat().st_size == stat.st_size and file.stat().st_mtime_ns == stat.st_mtime_ns
        assert name not in result and str(work) not in result
        assert len(result.splitlines()) <= 11 and max(map(len, result.splitlines())) <= 31
        assert result.splitlines()[0] == ('录像统计' if ok else '录像检查失败') and reason in result
        return result

    (work / 'main.m').write_text(MAIN)
    run('clang', '-O2', '-fobjc-arc', '-Wall', '-Wextra', '-Werror', '-framework', 'Foundation',
        '-framework', 'AVFoundation', '-framework', 'CoreMedia', '-framework', 'CoreVideo',
        REPORT, 'main.m', '-o', 'report')
    pattern = 'color=black:s=1920x1080:r=30:d=4,drawbox=x=0:y=0:w=960:h=1080:color=white:t=fill'
    avc = ['-c:v', 'libx264', '-preset', 'ultrafast', '-bf', '0', '-g', '12', '-qp', '18']
    movie('bars.mov', '-f', 'lavfi', '-i', pattern, '-vf', "select='not(eq(n,60))'", '-fps_mode', 'vfr', *avc)
    movie('portrait.mov', '-display_rotation', '90', '-i', 'bars.mov', '-c', 'copy')
    probe = json.loads(run('ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries',
                           'packet=size:stream=duration:stream_side_data=rotation', '-of', 'json', 'portrait.mov'))
    track = probe['streams'][0]
    assert any(abs(info.get('rotation', 0)) == 90 for info in track['side_data_list'])
    rate = sum(int(pkt['size']) for pkt in probe['packets']) * 8 / float(track['duration']) / 1e6
    text = report('portrait.mov', True)
    assert '119 帧' in text and '29.75 fps' in text and '66.67 ms' in text and f'{rate:.3f} Mb/s' in text
    # Video-range black and white share the frame equally. Each row has one 219-code step.
    assert '125.50 码值' in text and '0.06 码值' in text

    assert '低于 30 fps 目标' in text and '帧间隔超过 50 ms' in text
    movie('slow.mov', '-f', 'lavfi', '-i', pattern.replace('r=30', 'r=10'), *avc)
    slow = report('slow.mov', True, '低于 30 fps 目标')
    assert '40 帧' in slow and '10.00 fps' in slow and '100.00 ms' in slow
    movie('plain.mov', '-f', 'lavfi', '-i', 'color=white:s=1920x1080:r=30:d=4', *avc)
    run('./report', 'plain.mov', 'metadata.mov')
    tags = run('ffprobe', '-v', 'error', '-show_entries', 'stream=codec_tag_string', '-of', 'csv=p=0', 'metadata.mov')
    assert 'mebx' in tags
    normal = report('metadata.mov', True, '120 帧')
    assert '30.00 fps' in normal and '33.33 ms' in normal and '0.00 码值' in normal
    assert '低于' not in normal and '超过' not in normal
    movie('audio.mov', '-i', 'bars.mov', '-f', 'lavfi', '-i', 'anullsrc=r=48000:cl=mono:d=4',
          '-c:v', 'copy', '-c:a', 'aac')
    report('audio.mov', False, '音轨 1 条')
    movie('small.mov', '-f', 'lavfi', '-i', 'color=white:s=1280x720:r=30:d=4', *avc)
    report('small.mov', False, '1280×720')
    movie('black.mov', '-f', 'lavfi', '-i', 'color=black:s=1920x1080:r=30:d=4', *avc)
    report('black.mov', False, '全黑')
    movie('short.mov', '-i', 'bars.mov', '-t', '1', '-c', 'copy')
    report('short.mov', False, '4±0.5 秒')
    movie('mpeg4.mov', '-f', 'lavfi', '-i', pattern, '-c:v', 'mpeg4')
    report('mpeg4.mov', False, 'H.264')
    (work / 'empty.mov').touch()
    report('empty.mov', False)
    with (work / 'bars.mov').open('rb') as source:
        (work / 'partial.mov').write_bytes(source.read((work / 'bars.mov').stat().st_size * 2 // 3))
    report('partial.mov', False)


if __name__ == '__main__':
    if sys.platform != 'darwin' or not all(shutil.which(cmd) for cmd in ('ffmpeg', 'ffprobe')):
        print('SKIP: requires macOS, ffmpeg and ffprobe')
        sys.exit(77)
    with tempfile.TemporaryDirectory(prefix='camera-movie-') as directory:
        verify(Path(directory))
    print('PASS: camera movie report')
