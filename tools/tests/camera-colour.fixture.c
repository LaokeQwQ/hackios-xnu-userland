/* CoreMedia boundary fixture. No sensor, SDK or system frameworks needed. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "camera_pool_policy.h"

enum kind { DICT = 1, ARRAY, NUM, DESC };
typedef struct object {
    enum kind kind;
    size_t count;
    double value;
    const char *keys[48];
    const void *values[48];
    int32_t w, h;
    uint32_t pf;
    const struct object *extensions;
} object;
typedef const object *CFDictionaryRef, *CFNumberRef, *CFArrayRef, *CMVideoFormatDescriptionRef;
typedef object *CFMutableDictionaryRef;
typedef long CFIndex;
typedef int OSStatus;
typedef unsigned dispatch_once_t;
static const int kCFTypeArrayCallBacks, kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
static const object truth = {.kind=NUM, .value=1}, falsehood = {.kind=NUM};
#define kCFBooleanTrue (&truth)
#define kCFBooleanFalse (&falsehood)
#define CFRetain(x) (x)
#define kCVImageBufferColorPrimariesKey "ColorPrimaries"
#define kCVImageBufferYCbCrMatrixKey "YCbCrMatrix"
#define kCVImageBufferTransferFunctionKey "TransferFunction"
#define kCVImageBufferColorPrimaries_ITU_R_709_2 "ITU_R_709_2"
#define kCVImageBufferYCbCrMatrix_ITU_R_601_4 "ITU_R_601_4"
#define kCVImageBufferColorPrimaries_P3_D65 "P3_D65"
#define kCVImageBufferYCbCrMatrix_ITU_R_709_2 "ITU_R_709_2"
#define kCVImageBufferTransferFunction_ITU_R_709_2 "ITU_R_709_2"

static object arena[7000];
static size_t used, released, attempts, fail_at, pixel_lists, fail_list_at;
static bool null_description;
static void say(const char *fmt, ...) { (void)fmt; }

static object *take(enum kind kind) {
    assert(used < sizeof(arena) / sizeof(*arena));
    object *o = &arena[used++];
    *o = (object){.kind=kind};
    return o;
}

static void CFRelease(const object *o) {
    assert(o);
    if (o->kind == DICT) released++;
}

static object *new_dict(void) { return take(DICT); }
static CFNumberRef number_f(double x) {
    object *n = take(NUM);
    n->value = x;
    return n;
}
static CFNumberRef number_i(int64_t x) { return number_f((double)x); }

static size_t writes, fail_write;
static bool put(object *d, const char *k, const void *v) {
    if (++writes == fail_write) return false;
    assert(d && d->kind == DICT && d->count < 48 && v);
    d->keys[d->count] = k;
    d->values[d->count++] = v;
    return true;
}

static const void *get(const object *d, const char *k) {
    assert(d && d->kind == DICT);
    for (size_t i = 0; i < d->count; i++) {
        if (!strcmp(d->keys[i], k)) return d->values[i];
    }
    assert(!"key missing");
    return NULL;
}

static double num(const object *d, const char *k) {
    const object *n = get(d, k);
    assert(n->kind == NUM);
    return n->value;
}

static CFDictionaryRef CFDictionaryCreate(void *a, const void **k, const void **v, CFIndex n,
                                          const int *keys, const int *values) {
    assert(!a && keys && values);
    object *d = new_dict();
    for (CFIndex i = 0; i < n; i++) put(d, k[i], v[i]);
    return d;
}

static CFArrayRef CFArrayCreate(void *a, const void **v, CFIndex n, const int *callbacks) {
    assert(!a && callbacks && n >= 0 && n <= 48);
    if (n == 6 && ++pixel_lists == fail_list_at) return NULL;
    object *r = take(ARRAY);
    for (CFIndex i = 0; i < n; i++) r->values[r->count++] = v[i];
    return r;
}

static OSStatus CMVideoFormatDescriptionCreate(void *a, uint32_t pf, int32_t w, int32_t h,
                                               CFDictionaryRef ext, CMVideoFormatDescriptionRef *out) {
    assert(!a && w > 0 && h > 0);
    if (++attempts == fail_at) {
        *out = NULL;
        return null_description ? 0 : -1;
    }
    object *d = take(DESC);
    d->w = w;
    d->h = h;
    d->pf = pf;
    d->extensions = ext;
    *out = d;
    return 0;
}

struct annibale_camera_profile { uint32_t sensor, width, height, fps_milli; };
#include "sdr_colour.inc"

static void check(uint32_t sensor, size_t expected) {
    const struct annibale_camera_profile p = {sensor, sensor == 1 ? 2560 : 2592, sensor == 1 ? 1920 : 1458, 30000};
    double fov = sensor == 1 ? 69.4 : 77.3;
    size_t mark = used;
    /* Fail each table slot in turn, including native and V57 descriptors.
     * The graph must see neither an incomplete dictionary nor shifted indices. */
    for (fail_at = 1; fail_at <= expected; fail_at++) {
        used = mark;
        attempts = released = 0;
        null_description = fail_at % 2 == 0;
        assert(!build_stream_formats(&p, fov));
        assert(attempts == fail_at && released == fail_at - 1);
    }
    /* Every one of the five required outputs must have its pixel list.
     * Dropping a single output, or skipping that descriptor, is not valid. */
    fail_at = 0;
    for (fail_list_at = 1; fail_list_at <= expected * 5; fail_list_at++) {
        used = mark;
        attempts = released = pixel_lists = 0;
        assert(!build_stream_formats(&p, fov));
        assert(pixel_lists == fail_list_at && attempts == 1 + (fail_list_at - 1) / 5);
        /* Completed formats plus the failed output, its parent and its format. */
        assert(released == attempts + 2);
    }
    used = mark;
    fail_list_at = pixel_lists = attempts = released = 0;
    /* Fail each required key of the first native descriptor, then the
     * first V57 descriptor; neither may silently shift FormatIndex. */
    writes = 0;
    assert(native_format(&p, p.width, p.height, fov));
    size_t native_fields = writes;
    const struct ios26_stream_format_spec *sp = sensor == 1 ? v57_back_specs : v57_front_specs;
    writes = 0;
    assert(v57_stream_format(sp, fov));
    size_t v57_fields = writes;
    for (size_t i = 1; i <= native_fields + v57_fields; i++) {
        used = mark;
        attempts = writes = 0;
        fail_write = i <= native_fields ? i : 2 * native_fields + i;
        assert(!build_stream_formats(&p, fov));
        assert(writes == fail_write && attempts == (i <= native_fields ? 1 : 4));
    }
    used = mark;
    fail_write = attempts = released = 0;
    CFArrayRef list = build_stream_formats(&p, fov);
    assert(list && list->kind == ARRAY && list->count == expected && released == expected);
    for (size_t i = 0; i < list->count; i++) {
        const object *f = list->values[i], *d = get(f, "FormatDescription"), *o = get(f, "SupportedOutputs");
        assert(d->kind == DESC && d->pf == PF_420F);
        assert(d->w == num(f, "VideoMaxWidth") && d->h == num(f, "VideoMaxHeight"));
        assert(num(f, "VideoRawBitDepth") == 10 && num(f, "SensorHDRMode") == 0);
        if (sensor == 1 && i == 15) {
            assert(num(f, "SensorWidth") == 4224 && num(f, "SensorHeight") == 3024);
            assert(num(f, "VideoMaxFrameRate") == 30 && num(f, "SIFREnabled") == 1 && num(f, "SIFRBinningFactor") == 2);
            assert(d->w == 2464 && d->h == 1764);
        }
        const object *e = d->extensions;
        assert(e && e == colour_attachments_for(0, d->pf, d->w, d->h) && e->count == 3);
        assert(!strcmp(get(e, "ColorPrimaries"), "ITU_R_709_2"));
        assert(!strcmp(get(e, "YCbCrMatrix"), "ITU_R_601_4"));
        assert(!strcmp(get(e, "TransferFunction"), "ITU_R_709_2"));
        const char *keys[] = {"PrimaryScaler", "SecondaryScaler", "IntermediateTap", "StillImage", "StillImageRaw"};
        const int formats[] = {PF_420F, PF_420V, PF_X420, PF_X422, PF_XF20, PF_BGRA};
        assert(o->count == 5);
        for (size_t j = 0; j < 5; j++) {
            const object *v = get(o, keys[j]), *a = get(v, "SupportedPixelFormats");
            assert(a->kind == ARRAY && a->count == 6);
            for (size_t k = 0; k < 6; k++) assert(((const object *)a->values[k])->value == formats[k]);
        }
    }
    used = mark;
}

int main(void) {
    /* Force all four cached dictionaries to be created before rewinding the arena. */
    CFDictionaryRef sdr = colour_attachments_for(0, PF_420F, 1920, 1080);
    CFDictionaryRef video = colour_attachments_for(0, PF_X420, 1920, 1080);
    CFDictionaryRef wide = colour_attachments_for(1, PF_XF20, 1920, 1080);
    CFDictionaryRef wide_video = colour_attachments_for(1, PF_420V, 1080, 1920);
    assert(sdr == colour_attachments_for(0, PF_420V, 640, 480));
    assert(video != sdr && wide != sdr && wide_video != wide && wide_video != video);
    assert(!strcmp(get(video, "ColorPrimaries"), "ITU_R_709_2"));
    assert(!strcmp(get(video, "YCbCrMatrix"), "ITU_R_709_2"));
    assert(!strcmp(get(wide, "ColorPrimaries"), "P3_D65"));
    assert(!strcmp(get(wide, "YCbCrMatrix"), "ITU_R_601_4"));
    assert(!strcmp(get(wide_video, "ColorPrimaries"), "P3_D65"));
    assert(!strcmp(get(wide_video, "YCbCrMatrix"), "ITU_R_709_2"));
    assert(build_stream_formats(NULL, 0)->count == 0);
    check(1, 19);
    check(2, 30);
    puts("PASS: 49 SDR descriptors, 49 creation failures, rear format 15 and 245 output lists plus failures");
    return 0;
}
