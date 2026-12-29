/* Camera graph hand-off: compile actual capture, delivery, Start and Stop.
 * No device access. Hold the worker at a known point, then run Stop on the
 * graph thread and let pthread_join wait for normal teardown. */
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "camera_pool_policy.h"

typedef struct stream *CMBaseObjectRef;
typedef int OSStatus, kern_return_t;
typedef void *CFDictionaryRef, *CFArrayRef, *CFStringRef, *CVPixelBufferRef, *dispatch_queue_t;
typedef uint64_t CMTime;
typedef void (*pixel_buffer_handler)(CVPixelBufferRef, CMTime);
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
struct annibale_camera_profile { uint32_t sensor, mode, bytes, stride, height, fps_milli; };
struct annibale_camera_frame {
    uint32_t pd_flags, pd_bytes, exposure_lines, focus, frame_lines, gain, header_bytes, height, sensor, width;
    uint64_t sequence, time;
};
struct annibale_camera_capture { uint32_t state, flags, error; };
struct annibale_camera_command { uint32_t x; };
struct isp { float wb[3], bias, zoom; bool turned; unsigned ae_wait, asked_lines, asked_gain, asked_frame_lines, mains_hz; };
struct isp_stats { float bright, key, mean[3]; };
struct focus_cmdid_echo { int x; };
struct still_job { int x; };
struct pdaf_cal { int x; };
#include "types.inc"

enum scenario {
    STOP_OPEN, STOP_ACQUIRED, STOP_ALLOC, STOP_READ, STOP_ISP, STOP_AE, STOP_METADATA,
    OPEN_ERROR, CAPTURE_ERROR, RETRY, POOLS_DELAYED, NO_OUTPUT, LOCK_FAILED, FLASH, RESTART, NORMAL
};
static struct stream *live;
static enum scenario mode;
static _Atomic bool worker_waiting;
static uint64_t tick;
static unsigned measured, focused, exposures, torch_on, torch_off, opened, closed, captures;
static unsigned pictures, callbacks, drains, metadata_refs, publications;
static int picture, metadata_token, q1, q2;
static bool preview_trace;

static uint64_t mach_absolute_time(void) { return tick += 10000; }
static void mach_timebase_info(mach_timebase_info_data_t *t) { *t = (mach_timebase_info_data_t){1, 1}; }
static void say(const char *fmt, ...) { (void)fmt; }
static struct stream *stream_of(CMBaseObjectRef o) { return o; }

static void stop_during_call(void) {
    atomic_store(&worker_waiting, true);
    while (live->state == CAM_STREAM_ACTIVE) sched_yield();
}

static int camera_native_open(unsigned sensor, struct annibale_camera_profile *p, const _Atomic int *state) {
    assert(state == &live->state && *state == CAM_STREAM_ACTIVE);
    opened++;
    if (mode == RESTART && opened == 2) {
        assert(!live->metadata && !metadata_refs && !pictures);
        assert(!live->stills_wanted && !live->recording_in_progress && !live->still_flash_wanted);
        assert(live->frames == 0 && closed == 1);
    }
    *p = (struct annibale_camera_profile){sensor, sensor == 1 ? 24u : 4u, 1, 32, 16, 30000};
    if (mode == STOP_OPEN || mode == STOP_ACQUIRED) stop_during_call();
    if (mode == STOP_OPEN || mode == OPEN_ERROR) {
        errno = EBUSY;
        return -1;
    }
    return 41;
}

static void *frame_alloc(size_t size) {
    if (mode == STOP_ALLOC) {
        stop_during_call();
        return NULL;
    }
    return malloc(size);
}

static int camera_native_frame(int fd, const struct annibale_camera_profile *p, void *buf,
                               size_t size, struct annibale_camera_capture *c) {
    assert(fd == 41 && size > sizeof(struct annibale_camera_frame));
    *c = (struct annibale_camera_capture){0};
    captures++;
    if (mode == STOP_READ) stop_during_call();
    if (mode == RETRY && captures <= 2) {
        c->state = 2;
        return -1;
    }
    if (mode == CAPTURE_ERROR || captures % 6 == 0) return -1;
    *(struct annibale_camera_frame *)buf = (struct annibale_camera_frame){
        .sensor = p->sensor, .header_bytes = sizeof(struct annibale_camera_frame),
        .width = 2560, .height = 1920, .sequence = captures, .time = mach_absolute_time(), .focus = 400
    };
    return 0;
}

static void mark_isp(struct isp_stats *st) {
    *st = (struct isp_stats){0};
    measured++;
    if (mode == STOP_ISP) stop_during_call();
}

/* Capture a tap arriving after the frame's request snapshot. The command
 * ID belongs to the following frame, and the new lens target to neither. */
static void mock_focus(struct af *af) {
    focused++;
    if (mode == NORMAL && captures == 1) {
        pthread_mutex_lock(&live->lock);
        live->af_now = true;
        live->focus_cmdid = 17;
        pthread_mutex_unlock(&live->lock);
        af->at = 600;
    }
}

static void *mock_metadata(unsigned position, int64_t id) {
    if (mode == NORMAL) {
        assert(position == 400);
        assert(id == (captures == 2 ? 17 : 0));
    }
    metadata_refs++;
    if (mode == STOP_METADATA) stop_during_call();
    return &metadata_token;
}

static void *retain(void *p) {
    assert(p == &metadata_token);
    metadata_refs++;
    publications++;
    return p;
}

static void drop(void *p) {
    assert(p == &metadata_token && metadata_refs);
    metadata_refs--;
}

static int mock_close(int fd) {
    assert(fd == 41 && drains == ((mode == STOP_ALLOC || mode == STOP_ACQUIRED) ? 0u : 2u * (closed + 1)));
    closed++;
    return 0;
}

static ssize_t mock_write(int fd, const void *buf, size_t n) {
    if (fd == 41) {
        exposures++;
        if (mode == STOP_AE) stop_during_call();
    } else {
        assert(fd == 42 && n == sizeof(uint32_t));
        if (*(const uint32_t *)buf) torch_on++;
        else torch_off++;
    }
    return (ssize_t)n;
}

static void drain(void *q) {
    assert(q == (drains % 2 ? &q2 : &q1));
    drains++;
}

static CVPixelBufferRef picture_buffer(struct stream *s, struct output *o, bool still,
                                       uint32_t *pf, uint32_t *w, uint32_t *h) {
    assert(s == live && !still);
    bool secondary = !strcmp(o->name, "SecondaryScaler");
    if (mode == NO_OUTPUT || (mode == POOLS_DELAYED && captures <= (secondary ? 2u : 1u))) return NULL;
    *pf = 0x78343230;
    *w = secondary ? 640 : 1920;
    *h = secondary ? 480 : 1080;
    pictures++;
    return &picture;
}

static CVPixelBufferRef CVPixelBufferRetain(void *p) {
    assert(p == &picture && pictures);
    pictures++;
    return p;
}

static void CVPixelBufferRelease(void *p) {
    assert(p == &picture && pictures);
    pictures--;
}

static void callback(CVPixelBufferRef p, CMTime pts) {
    assert(p == &picture && pts > 0);
    callbacks++;
}

/* Mock only the Mach scheduling and CoreVideo boundaries. The worker and
 * deliver() still run on a real pthread for all the Stop interleavings. */
struct camera_preview_pool { bool initialized; };
static _Thread_local struct camera_preview_pool *camera_preview_active_pool;
static void camera_preview_pool_destroy(struct camera_preview_pool *p) {
    assert(!camera_preview_active_pool && p->initialized);
    p->initialized = false;
}
#define camera_preview_pool_init(p,...) ((p)->initialized = true)
#define copy_rendered_picture(...) false
#define mains_hz() 50u
#define CFRelease drop
#define CFRetain retain
#define malloc frame_alloc
#define close mock_close
#define write mock_write
#define open(...) (-1)
#define read(...) (-1)
#define access(trigger,flags) (((trigger) == 1 && preview_trace) ? 0 : -1)
#define KERN_SUCCESS 0
#define ERR_NOT_AVAILABLE -1
#define ERR_UNSUPPORTED -2
#define PREVIEW_TRACE_TRIGGER 1
#define PREVIEW_TRACE_FRAMES 8
#define M2_AE_TRACE_TRIGGER 2
#define M2_AE_TRACE_FRAMES 8
#define ANNIBALE_CAMERA_DEVICE "fixture"
#define ANNIBALE_CAM_CAPTURE_FAILED 2
#define ANNIBALE_CAM_PD_VALID 1
#define ANNIBALE_CAMERA_NO_FOCUS 999
#define PDAF_MAX_BYTES 8
#define qos_class_self() 0
#define pthread_setname_np(name) ((void)(name))
#define worker_set_realtime(tb,fps) 0
#define rigging_switch_on(...) false
#define orient_exif_mode() 0
#define dispatch_sync(q,block) drain(q)
#define clock_gettime_nsec_np(x) mach_absolute_time()
#define isp_init(i) memset((i),0,sizeof(*(i)))
#define isp_destroy(i) ((void)(i))
#define isp_measure(i,f,r,s) mark_isp(s)
#define isp_awb(i,s) ((void)0)
#define load_tuning(i,f) ((void)0)
#define lux_index(i,f) 1.0f
#define colour_temperature(i) 4000.0f
#define isp_tune(i,l,c) ((void)0)
#define isp_ae(i,f,s,c) ((c)->x=11,true)
#define pdaf_load_eeprom(...) ((void)0)
#define af_frame(device,af,f,raw,pd,win,locked) ((void)(pd),(void)(win),mock_focus(af))
#define focus_cmdid_echo_frame(e,cmd,searching) ((void)(e),(cmd))
#define frame_metadata(i,f,p,a,b,c,at,id) ((void)(a),(void)(b),(void)(c),mock_metadata(at,id))
#define flash_wait_for_exposure(m,i,f) ((void)(m),false)
#define still_prepare(...) ((struct still_job *)NULL)
#define still_dispatch(s,j,b) ((void)(j))
#define render_picture(out,pb,pf,w,h,i,f,r,b) ((void)(i),(void)(r),(void)(b),mode != LOCK_FAILED || captures != 1)
#define CVBufferSetAttachments(...) ((void)0)
#define still_exif_orientation(s) 0
#define attach_metadata(s,out,pb,m,i,e) ((void)(m),(void)(e))
#define CMClockMakeHostTimeFromSystemUnits(t) (t)
#include "functions.inc"

static void one(enum scenario sample, bool trace, unsigned sensor) {
    struct stream s = {0};
    live = &s;
    mode = sample;
    preview_trace = trace;
    worker_waiting = false;
    tick = measured = focused = exposures = torch_on = torch_off = opened = closed = captures = 0;
    pictures = callbacks = drains = metadata_refs = publications = 0;
    pthread_mutex_init(&s.lock, NULL);
    pthread_mutex_init(&s.metadata_lock, NULL);
    atomic_init(&s.state, CAM_STREAM_STOPPED);
    atomic_init(&s.zoom, 1.0f);
    s.camera = &cameras[sensor - 1];
    s.profile.bytes = 1;
    s.torch = 42;
    s.still_queue = &q1;
    s.still_deliver_queue = &q2;
    s.format_index = 15;
    for (int i = 0; i < OUTPUTS; i++) {
        s.out[i].name = output_names[i];
        if (i < 2) {
            s.out[i].handler = (void *)callback;
            s.out[i].config = &picture;
            s.out[i].enabled = true;
        }
    }
    bool blocked = mode <= STOP_METADATA;
    if (blocked || mode == FLASH) {
        s.stills_wanted = 1;
        s.still_flash_wanted = true;
    }
    if (blocked) {
        assert(stream_start(&s) == 0 && s.worker_started);
        while (!atomic_load(&worker_waiting)) sched_yield();
        assert(stream_stop(&s) == 0);
        assert(!s.worker_started && s.state == CAM_STREAM_STOPPED && !s.flash_lit && !s.stills_wanted);
        assert(!callbacks && !publications && !torch_on && !torch_off);
        assert(measured == (mode >= STOP_ISP));
        assert(exposures == (mode >= STOP_AE));
        assert(focused == (mode == STOP_METADATA));
    } else if (mode == RESTART) {
        for (unsigned session = 1; session <= 2; session++) {
            assert(stream_start(&s) == 0);
            while (s.state == CAM_STREAM_ACTIVE) sched_yield();
            assert(s.state == CAM_STREAM_FAULTED && s.worker_started && s.metadata && pictures);
            assert(callbacks == session * 10 && closed == session && captures == session * 6);
            /* Simulate a request still pending when the graph is restarted. */
            s.recording_in_progress = true;
            s.still_flash_wanted = true;
            s.stills_wanted = 1;
        }
        assert(stream_stop(&s) == 0 && !s.worker_started);
    } else {
        s.state = CAM_STREAM_ACTIVE;
        assert(worker(&s) == NULL && s.state == CAM_STREAM_FAULTED);
        assert(stream_stop(&s) == 0);
        if (mode == CAPTURE_ERROR || mode == OPEN_ERROR) {
            assert(!callbacks && !measured && !publications);
        } else {
            assert(captures == 6 && measured == (mode == RETRY ? 3u : 5u));
            assert(measured == focused && measured == exposures && publications == measured);
            if (mode == LOCK_FAILED) {
                assert(s.out[0].refused == 1 && s.out[1].refused == 1);
                assert(s.out[0].delivered == 4 && s.out[1].delivered == 4);
            }
            assert(callbacks == (mode == NO_OUTPUT ? 0u : mode == POOLS_DELAYED ? 7u : mode == LOCK_FAILED ? 8u : mode == RETRY ? 6u : 10u));
        }
        assert(torch_on == (mode == FLASH) && torch_off == torch_on);
    }
    assert(!s.metadata && !metadata_refs && !pictures && opened == (mode == RESTART ? 2u : 1u));
    assert(closed == ((mode == STOP_OPEN || mode == OPEN_ERROR) ? 0u : opened));
    assert(drains == ((mode == STOP_ALLOC || mode == STOP_ACQUIRED) ? 0u : 2u * closed));
    pthread_mutex_destroy(&s.lock);
    pthread_mutex_destroy(&s.metadata_lock);
}

int main(void) {
    unsigned n = 0;
    for (unsigned sensor = 1; sensor <= 2; sensor++) {
        for (unsigned trace = 0; trace <= 1; trace++) {
            for (unsigned i = STOP_OPEN; i <= NORMAL; i++) {
                one((enum scenario)i, trace, sensor);
                n++;
            }
        }
    }
    printf("PASS: %u camera stop, fault, retry and delivery cases (front/back, trace on/off)\n", n);
    return 0;
}
