#!/usr/bin/env python3
"""Compile production stream lifecycle with a deterministic worker/close boundary."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
STREAM = ROOT / 'userland/src/services/camera_device_stream.inc'

STUBS = r'''
#include <assert.h>
#include <errno.h>
#include <stdatomic.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "camera_pool_policy.h"
#define OUTPUTS 1
#define ERR_NOT_AVAILABLE (-1)
#define ERR_UNSUPPORTED (-2)
#include "camera_stream_state.h"
#define CFRelease(p) free(p)
#define dispatch_release(p) free(p)
#define STILL_POOL_SLOTS 1
typedef struct stream *CMBaseObjectRef;
typedef void *CFAllocatorRef, *CFDictionaryRef, *CFArrayRef;
typedef long CFIndex;
typedef int OSStatus;
struct camera { const char *name; unsigned sensor; };
struct output { uint64_t delivered; void *config, *handler, *held; };
struct stream {
    pthread_mutex_t lock, metadata_lock;
    pthread_t worker;
    bool worker_started, flash_lit, still_flash_wanted, still_redeye_wanted, recording_in_progress;
    struct annibale_cam_pool_state pool_state;
    int torch, state, format_index, stills_wanted;
    bool af_now, af_locked;
    int64_t focus_cmdid;
    struct { unsigned bytes; } profile;
    uint64_t frames;
    struct camera *camera;
    struct output out[OUTPUTS];
    void *formats, *supported, *face_config, *meta_config, *metadata;
    void *still_queue, *still_deliver_queue;
    struct {void *buf;} still_pool[STILL_POOL_SLOTS];
};
static unsigned capture_open, joined, events[8], count;
static bool pending_stats;
static struct stream *stream_of(CMBaseObjectRef o) { return o; }
static void say(const char *fmt, ...) {
    if (strncmp(fmt, "stream: stop (", 14) != 0) return;
    assert(!pending_stats && !capture_open);
    va_list ap; va_start(ap, fmt);
    unsigned long long frames = va_arg(ap, unsigned long long);
    unsigned long long delivered = va_arg(ap, unsigned long long);
    va_end(ap);
    assert(frames == 2 && delivered == 1);
}
static void let_go(struct output *o) { free(o->held); o->held = NULL; }
static void *worker(void *ctx) { return ctx; }
static struct stream *live;
static int fixture_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *o) {
    (void)t; (void)a; (void)fn;
    struct stream *s = o;
    assert(!capture_open && !live);
    assert(!s->pool_state.drain_frames && !s->pool_state.last_high_fps);
    assert(!s->recording_in_progress && !s->stills_wanted && !s->still_flash_wanted);
    assert(!s->out[0].held && !s->metadata);
    assert(!s->af_now && !s->af_locked && !s->focus_cmdid);
    s->recording_in_progress = true;
    (void)annibale_cam_pool_limit(&s->pool_state, s->recording_in_progress, 60.0);
    capture_open = s->camera->sensor;
    live = s;
    events[count++] = capture_open;
    s->out[0].held = malloc(1); assert(s->out[0].held);
    s->out[0].delivered = 1;
    s->frames = 1;
    pending_stats = true;
    return 0;
}
static int fixture_join(pthread_t t, void **value) {
    (void)t; (void)value;
    assert(live && capture_open == live->camera->sensor);
    assert(live->state == CAM_STREAM_STOPPED && live->out[0].held == NULL);
    assert(live->recording_in_progress && live->pool_state.drain_frames && live->pool_state.last_high_fps);
    /* Capture worker finished a frame before observing STOPPED, then closed the fd. */
    assert(pending_stats);
    live->frames++;
    live->metadata = malloc(1);
    assert(live->metadata);
    pending_stats = false;
    events[count++] = 10 + capture_open;
    capture_open = 0;
    live = NULL;
    joined++;
    return 0;
}
#define pthread_create fixture_create
#define pthread_join fixture_join
'''

CASES = r'''
#include "camera-enumeration.inc"

int main(void) {
    check_device_creation();
    struct camera rear = {"rear", 1}, front = {"front", 2};
    struct stream back = {.lock = PTHREAD_MUTEX_INITIALIZER, .torch = -1,
        .state = CAM_STREAM_STOPPED, .profile = {1}, .camera = &rear};
    struct stream face = {.lock = PTHREAD_MUTEX_INITIALIZER, .torch = -1,
        .state = CAM_STREAM_STOPPED, .profile = {1}, .camera = &front};
    pthread_mutex_init(&back.metadata_lock, NULL);
    pthread_mutex_init(&face.metadata_lock, NULL);
    (void)annibale_cam_pool_limit(&back.pool_state, true, 60.0);
    assert(stream_start(&back) == 0 && capture_open == 1);
    assert(stream_start(&back) == 0 && count == 1); /* A repeated Start on a live graph is inert. */
    /* A failed worker can still own output buffers, metadata and a pending shutter.
     * A direct Start (no intervening Stop) must retire the old graph before reuse. */
    back.state = CAM_STREAM_FAULTED;
    back.stills_wanted = 1;
    back.still_flash_wanted = true;
    back.af_now = true;
    back.focus_cmdid = 15;
    assert(stream_start(&back) == 0 && capture_open == 1 && joined == 1);
    /* Enumerating a second, torch-only device cannot steal the rear
     * worker's slot or prevent the graph from retiring it for the front. */
    CMBaseObjectRef torch = enumerate_torch();
    assert(capture_owner == &back && joined == 1);
    back.af_locked = true;
    assert(stream_start(&face) == 0 && capture_open == 2 && joined == 2 && !back.worker_started);
    release_device(torch);
    assert(capture_owner == &face);
    assert(!back.af_locked);
    assert(back.metadata == NULL); /* Final delivery must not leak into the next graph. */
    assert(!back.recording_in_progress && !back.pool_state.drain_frames && !back.pool_state.last_high_fps);
    stream_finalize(&face);
    assert(face.metadata == NULL);
    pthread_mutex_destroy(&back.metadata_lock);
    pthread_mutex_destroy(&face.metadata_lock);
    assert(capture_owner == NULL && !capture_open && joined == 3 && !face.worker_started);
    assert(!face.recording_in_progress && !face.pool_state.drain_frames && !face.pool_state.last_high_fps);
    const unsigned expected[] = {1, 11, 1, 11, 2, 12};
    assert(count == 6 && memcmp(events, expected, sizeof(expected)) == 0);
}
'''

src = Path(sys.argv[1]).read_text() if len(sys.argv) == 2 else STREAM.read_text()
start = src[src.index('#define MAX_STREAMS'):src.index('static void\nadd_absent')]
finalize = src[src.index('static void\nstream_finalize('):src.index('static CFStringRef\nstream_description(')]
# The worker's drain and close order is run separately in test-camera-graph.py.
with tempfile.TemporaryDirectory(prefix='camera-switch-') as n:
    camera = STREAM.with_name("camera_device.c").read_text(encoding="utf-8")
    fields = camera[camera.index("struct device {"):camera.index("static OSStatus\ndevice_copy_property(")]
    release = camera[camera.index("static void\ndevice_finalize("):camera.index("static CFStringRef\ndevice_description(")]
    create = camera[camera.index("static bool camera_available;"):]
    (Path(n) / "device.inc").write_text(release + create, encoding="utf-8")
    c = Path(n) / 'test.c'
    c.write_text(STUBS + start + finalize + fields + CASES, encoding="utf-8")
    exe = c.with_suffix(".exe" if os.name == "nt" else "")
    cc = shlex.split(os.environ.get("CC", "gcc" if os.name == "nt" else "clang"))
    sanitizers = [] if os.name == "nt" else ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    subprocess.run([*cc, "-pthread", "-Wall", "-Wextra", "-Werror", *sanitizers,
                    "-I", str(STREAM.parent), "-I", str(Path(__file__).resolve().parent),
                    "-I", str(Path(n)), str(c), "-o", str(exe)], check=True, timeout=60)
    subprocess.run([str(exe)], check=True, timeout=20)
print('PASS: five device creation cases, fault restart, torch enumeration, front hand-off and finalization')
