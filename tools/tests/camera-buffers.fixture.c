/* Simulate CoreVideo surfaces with independent pitches and lock failures. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "camera-formats.inc"

enum { kCVReturnSuccess = 0, kCVPixelBufferLock_ReadOnly = 1, W = 7, H = 5 };
typedef struct {
    unsigned format, planes, flags;
    bool busy, locked;
    uint8_t *data[2];
    size_t pitch[2], rows[2], chroma_width;
} surface;
typedef surface *CVPixelBufferRef;

static int CVPixelBufferLockBaseAddress(surface *b, unsigned flags) {
    assert(!b->locked);
    if (b->busy) return -1;
    b->locked = true;
    b->flags = flags;
    return kCVReturnSuccess;
}

static int CVPixelBufferUnlockBaseAddress(surface *b, unsigned flags) {
    assert(b->locked && flags == b->flags);
    b->locked = false;
    return kCVReturnSuccess;
}

static uint8_t *plane(surface *b, size_t i) {
    assert(b->locked && i < (b->planes ? b->planes : 1));
    return b->data[i];
}

#define CVPixelBufferGetWidth(b) W
#define CVPixelBufferGetHeight(b) H
#define CVPixelBufferGetPixelFormatType(b) ((b)->format)
#define CVPixelBufferGetPlaneCount(b) ((b)->planes)
#define CVPixelBufferGetBaseAddress(b) plane(b,0)
#define CVPixelBufferGetBaseAddressOfPlane(b,i) plane(b,i)
#define CVPixelBufferGetWidthOfPlane(b,i) ((i) ? (b)->chroma_width : W)
#define CVPixelBufferGetHeightOfPlane(b,i) ((b)->rows[i])
#define CVPixelBufferGetBytesPerRow(b) ((b)->pitch[0])
#define CVPixelBufferGetBytesPerRowOfPlane(b,i) ((b)->pitch[i])
#include "camera_device_buffers.inc"

static void copy(uint32_t format) {
    uint8_t input[2][H * 32], output[2][H * 40];
    memset(input, 23, sizeof(input));
    memset(output, 0, sizeof(output));
    const unsigned bps = (format == PF_420V || format == PF_420F) ? 1 : 2;
    surface src = {
        .format = format, .planes = format == PF_BGRA ? 0 : 2,
        .data = {input[0], input[1]}, .pitch = {32, 32},
        .rows = {H, format == PF_X422 ? H : (H + 1) / 2}, .chroma_width = (W + 1) / 2
    };
    surface dst = src;
    for (int i = 0; i < 2; i++) {
        dst.data[i] = output[i];
        dst.pitch[i] = 40;
    }
    src.busy = true;
    assert(!copy_rendered_picture(&dst, &src, format, W, H));
    src.busy = false;
    dst.busy = true;
    assert(!copy_rendered_picture(&dst, &src, format, W, H));
    dst.busy = false;
    assert(!src.locked && !dst.locked);
    dst.data[0] = NULL;
    assert(!lock_picture(&dst, format, W, H, false) && !dst.locked);
    dst.data[0] = output[0];
    if (src.planes) {
        dst.rows[1]--;
        assert(!lock_picture(&dst, format, W, H, false) && !dst.locked);
        dst.rows[1]++;
        dst.pitch[1] = bps * 2 * dst.chroma_width - 1;
        assert(!copy_rendered_picture(&dst, &src, format, W, H));
        assert(!src.locked && !dst.locked);
        dst.pitch[1] = 40;
    }
    assert(lock_picture(&dst, format, W, H, false));
    assert(CVPixelBufferUnlockBaseAddress(&dst, 0) == 0);
    assert(copy_rendered_picture(&dst, &src, format, W, H));
    assert(!src.locked && !dst.locked);
    for (unsigned i = 0; i < 2; i++) {
        unsigned row_bytes = format == PF_BGRA ? (i ? 0 : 4 * W) :
            bps * (i ? 2 * ((W + 1) / 2) : W);
        for (size_t y = 0; y < H; y++) {
            for (size_t x = 0; x < 40; x++) {
                unsigned expected = x < row_bytes && y < dst.rows[i] ? 23 : 0;
                assert(output[i][40 * y + x] == expected);
            }
        }
    }
}

int main(void) {
    const uint32_t formats[] = {PF_420F, PF_420V, PF_X420, PF_X422, PF_XF20, PF_BGRA};
    for (unsigned i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) copy(formats[i]);
    puts("PASS: six scaler formats, row padding, rejected mappings and reusable frames");
    return 0;
}
