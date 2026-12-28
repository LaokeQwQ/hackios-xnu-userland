/* Encode synthetic NV12. An optional Annex B output allows independent decoding on the host. */
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { MaxFrames = 300 };

struct Output {
    atomic_uint frames;
    atomic_uint errors;
    atomic_int first_error;
    FILE *stream;
    unsigned fps;
    bool chart;
    uint64_t submitted[MaxFrames], latency[MaxFrames];
};

static int write_nal(FILE *f, const uint8_t *p, size_t n)
{
    return n && fwrite("\0\0\0\1", 1, 4, f) == 4 && fwrite(p, 1, n, f) == n;
}

static int write_sample(FILE *f, CMSampleBufferRef sample, bool require_sync)
{
    CMFormatDescriptionRef desc = CMSampleBufferGetFormatDescription(sample);
    if (!desc) return 0;
    CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sample, false);
    bool sync = !attachments || !CFArrayGetCount(attachments) ||
        CFDictionaryGetValue(CFArrayGetValueAtIndex(attachments, 0), kCMSampleAttachmentKey_NotSync) != kCFBooleanTrue;
    if (require_sync && !sync) return 0;
    if (sync) {
        bool avc = CMFormatDescriptionGetMediaSubType(desc) == kCMVideoCodecType_H264;
        size_t count = 1;
        for (size_t i = 0; i < count; ++i) {
            const uint8_t *p = NULL;
            size_t n = 0;
            int header = 0;
            OSStatus err = avc ? CMVideoFormatDescriptionGetH264ParameterSetAtIndex(desc, i, &p, &n, &count, &header)
                               : CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(desc, i, &p, &n, &count, &header);
            if (err || header != 4 || !write_nal(f, p, n)) return 0;
        }
    }
    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample);
    if (!block) return 0;
    size_t length = CMBlockBufferGetDataLength(block);
    NSMutableData *bytes = [NSMutableData dataWithLength:length];
    if (CMBlockBufferCopyDataBytes(block, 0, length, bytes.mutableBytes)) return 0;
    const uint8_t *p = bytes.bytes;
    while (length >= 4) {
        uint32_t len;
        memcpy(&len, p, sizeof(len));
        len = ntohl(len);
        if (len > length - 4 || !write_nal(f, p + 4, len)) return 0;
        p += 4 + len;
        length -= 4 + len;
    }
    return !length;
}

static void encoded(void *context, void *source, OSStatus status, VTEncodeInfoFlags flags,
                    CMSampleBufferRef sample)
{
    struct Output *output = context;
    unsigned i = (unsigned)(uintptr_t)source;
    if (!status && sample && CMSampleBufferDataIsReady(sample) && output->stream) {
        output->latency[i] = clock_gettime_nsec_np(CLOCK_MONOTONIC) - output->submitted[i];
        @autoreleasepool {
            if (i != atomic_load(&output->frames) ||
                CMTimeCompare(CMSampleBufferGetPresentationTimeStamp(sample), CMTimeMake(i, output->fps)) ||
                !write_sample(output->stream, sample, !i || i == output->fps)) status = kVTParameterErr;
        }
    }
    if (status || (flags & kVTEncodeInfo_FrameDropped) || !sample ||
        !CMSampleBufferDataIsReady(sample) || !CMSampleBufferGetTotalSampleSize(sample)) {
        atomic_fetch_add(&output->errors, 1);
        if (status) {
            int initial = 0;
            atomic_compare_exchange_strong(&output->first_error, &initial, status);
        }
    } else {
        atomic_fetch_add(&output->frames, 1);
    }
}

static void report_encoder(VTCompressionSessionRef session)
{
    CFTypeRef encoder = NULL, hardware = NULL;
    OSStatus encoder_status = VTSessionCopyProperty(session, kVTCompressionPropertyKey_EncoderID, NULL, &encoder);
    OSStatus hardware_status = VTSessionCopyProperty(session, kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                                                       NULL, &hardware);
    NSString *name = encoder && CFGetTypeID(encoder) == CFStringGetTypeID() ? (__bridge NSString *)encoder : nil;
    const char *acceleration = hardware_status || !hardware ? "unknown" :
        (CFEqual(hardware, kCFBooleanTrue) ? "yes" : "no");
    printf("encoder_status=%d encoder=%s hardware_status=%d hardware=%s\n",
           (int)encoder_status, name.UTF8String ?: "unknown", (int)hardware_status, acceleration);
    if (encoder) CFRelease(encoder);
    if (hardware) CFRelease(hardware);
}

/* The upper ramp and moving edges exercise different parts of the rate control.
 * Keep the input deterministic for independent PSNR measurements on the host. */
static void fill_chart(uint8_t *pixels, size_t stride, unsigned w, unsigned h, unsigned plane, unsigned frame)
{
    for (unsigned y = 0; y < (plane ? h / 2 : h); ++y) {
        uint8_t *row = pixels + y * stride;
        if (plane) {
            for (unsigned x = 0; x < w; x += 2) {
                row[x] = 144 - 24 * x / w;
                row[x + 1] = 112 + 48 * y / h;
            }
        } else if (y < h / 2) {
            for (unsigned x = 0; x < w; ++x) row[x] = 48 + 112 * x / w + 48 * y / h;
        } else {
            for (unsigned x = 0; x < w; ++x) {
                unsigned u = x + 3 * frame;
                unsigned edge = (u + 5 * y / 8) % 137;
                unsigned base = edge < 3 ? 224 : edge < 9 ? 36 : 82 + 49 * (((u / 7) ^ (y / 9)) & 1);
                uint32_t n = (y * w + x + frame * w * h) * 2654435761u;
                n = (n ^ (n >> 16)) * 2246822519u;
                row[x] = base - 8 + (n >> 28);
            }
        }
    }
}

static OSStatus submit_frame(VTCompressionSessionRef session, unsigned index, struct Output *output)
{
    CVPixelBufferPoolRef pool = VTCompressionSessionGetPixelBufferPool(session);
    if (!pool) return kCVReturnInvalidPixelBufferAttributes;
    CVPixelBufferRef frame = NULL;
    CVReturn status = CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &frame);
    if (status) return status;
    if (CVPixelBufferGetPixelFormatType(frame) != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
        CVPixelBufferGetPlaneCount(frame) != 2) {
        CVPixelBufferRelease(frame);
        return kCVReturnInvalidPixelFormat;
    }
    status = CVPixelBufferLockBaseAddress(frame, 0);
    if (!status) {
        for (size_t plane = 0; plane < 2; plane++) {
            size_t size = CVPixelBufferGetBytesPerRowOfPlane(frame, plane) * CVPixelBufferGetHeightOfPlane(frame, plane);
            uint8_t *pixels = CVPixelBufferGetBaseAddressOfPlane(frame, plane);
            if (output->chart) {
                fill_chart(pixels, CVPixelBufferGetBytesPerRowOfPlane(frame, plane),
                    CVPixelBufferGetWidth(frame), CVPixelBufferGetHeight(frame), plane, index);
            } else if (output->stream && plane == 0) {
                size_t stride = CVPixelBufferGetBytesPerRowOfPlane(frame, 0);
                size_t width = CVPixelBufferGetWidth(frame), height = CVPixelBufferGetHeight(frame);
                for (size_t y = 0; y < height; ++y) {
                    uint8_t *row = pixels + y * stride;
                    if (y % 48) memcpy(row, row - stride, width);
                    else for (size_t x = 0; x < width; ++x)
                        row[x] = (((x + index * 5) / 48) ^ (y / 48)) & 1 ? 210 : 40;
                }
            } else memset(pixels, plane ? 128 : 16 + 12 * (index % 12), size);
        }
        status = CVPixelBufferUnlockBaseAddress(frame, 0);
    }
    if (!status) {
        output->submitted[index] = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        NSDictionary *options = output->stream && index == output->fps ? @{(id)kVTEncodeFrameOptionKey_ForceKeyFrame:@YES} : nil;
        status = VTCompressionSessionEncodeFrame(session, frame, CMTimeMake(index, output->fps),
            CMTimeMake(1, output->fps), (__bridge CFDictionaryRef)options, (void *)(uintptr_t)index, NULL);
    }
    CVPixelBufferRelease(frame);
    return status;
}

int main(int argc, char **argv)
{
    @autoreleasepool {
        if ((argc != 2 && argc != 6 && argc != 7) || (strcmp(argv[1], "avc1") && strcmp(argv[1], "hvc1"))) {
            fputs("usage: video_encode_test avc1|hvc1 [width height frames output [chart_bps]]\n"
                  "chart_bps selects the quality chart, 0 uses the encoder default\n", stderr);
            return 2;
        }
        unsigned width = argc >= 6 ? atoi(argv[2]) : 160, height = argc >= 6 ? atoi(argv[3]) : 96;
        unsigned frames = argc >= 6 ? atoi(argv[4]) : 12;
        char *end = NULL;
        long bitrate = argc == 7 ? strtol(argv[6], &end, 10) : 0;
        if (end && (end == argv[6] || *end || (bitrate && (bitrate < 64000 || bitrate > 50000000)))) return 2;
        if (width < 16 || height < 16 || width > 1920 || height > 1920 || (width | height) & 1 ||
            !frames || frames > MaxFrames) return 2;
        alarm(30);
        setvbuf(stdout, NULL, _IONBF, 0);
        CMVideoCodecType codec = strcmp(argv[1], "avc1") == 0 ? kCMVideoCodecType_H264 : kCMVideoCodecType_HEVC;
        NSDictionary *attributes = @{
            (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
            (id)kCVPixelBufferIOSurfacePropertiesKey: @{}
        };
        struct Output output = {0};
        output.chart = argc == 7;
        output.fps = argc >= 6 ? 30 : 12;
        if (argc >= 6 && !(output.stream = fopen(argv[5], "wbx"))) {
            perror("video_encode_test output");
            return 2;
        }
        VTCompressionSessionRef session = NULL;
        OSStatus status = VTCompressionSessionCreate(NULL, width, height, codec, NULL,
            (__bridge CFDictionaryRef)attributes, NULL, encoded, &output, &session);
        printf("create=%d\n", (int)status);
        if (status || !session) return 1;
        report_encoder(session);
        if (output.stream) {
            printf("rate=%d reorder=%d realtime=%d\n",
                (int)VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, (__bridge CFNumberRef)@30),
                (int)VTSessionSetProperty(session, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse),
                (int)VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue));
        }
        if (bitrate) status = VTSessionSetProperty(session, kVTCompressionPropertyKey_AverageBitRate,
            (__bridge CFNumberRef)@(bitrate));
        if (output.chart) printf("chart_bps=%ld set=%d\n", bitrate, (int)status);
        if (!status) status = VTCompressionSessionPrepareToEncodeFrames(session);
        printf("prepare=%d\n", (int)status);
        unsigned accepted = 0;
        uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        while (!status && accepted < frames) {
            if (output.stream) {
                uint64_t target = start + accepted * 1000000000ull / output.fps;
                uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                if (target > now) usleep((useconds_t)((target - now) / 1000));
            }
            status = submit_frame(session, accepted, &output);
            if (!status) accepted++;
        }
        OSStatus drained = VTCompressionSessionCompleteFrames(session, kCMTimeInvalid);
        VTCompressionSessionInvalidate(session);
        CFRelease(session);
        printf("submit=%d accepted=%u drain=%d frames=%u errors=%u first_error=%d\n", (int)status, accepted,
               (int)drained, atomic_load(&output.frames), atomic_load(&output.errors), atomic_load(&output.first_error));
        if (output.stream && fclose(output.stream)) return 1;
        if (output.stream && !status && !drained && output.frames == frames && !output.errors) {
            qsort_b(output.latency, accepted, sizeof(uint64_t), ^int(const void *a, const void *b) {
                uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
                return (x > y) - (x < y);
            });
            printf("elapsed_ms=%.1f median_ms=%.2f p95_ms=%.2f\n",
                (clock_gettime_nsec_np(CLOCK_MONOTONIC) - start) / 1e6,
                output.latency[accepted / 2] / 1e6, output.latency[accepted * 95 / 100] / 1e6);
        }
        return status || drained || accepted != frames || output.frames != frames || output.errors ? 1 : 0;
    }
}
