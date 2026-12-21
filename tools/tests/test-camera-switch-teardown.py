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
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define MAX_STREAMS 2
#define OUTPUTS 1
#define ERR_NOT_AVAILABLE (-1)
#define ERR_UNSUPPORTED (-2)
#define CAM_STREAM_ACTIVE 1
#define CAM_STREAM_STOPPED 2
#define CAM_STREAM_FAULTED 3
#define CFRelease(p) free(p)
#define dispatch_release(p) free(p)
#define STILL_POOL_SLOTS 1
typedef struct stream *CMBaseObjectRef;
typedef int OSStatus;
struct camera { const char *name; unsigned id; };
struct output { uint64_t delivered; void *config, *handler, *held; };
struct stream {
    pthread_mutex_t lock, metadata_lock;
    pthread_t worker;
    bool worker_started, flash_lit, still_flash_wanted, still_redeye_wanted;
    int torch, state, format_index, stills_wanted;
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
    capture_open = s->camera->id;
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
    assert(live && capture_open == live->camera->id);
    assert(live->state == CAM_STREAM_STOPPED && live->out[0].held == NULL);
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
int main(void) {
    struct camera rear = {"rear", 1}, front = {"front", 2};
    struct stream back = {.lock = PTHREAD_MUTEX_INITIALIZER, .torch = -1,
        .state = CAM_STREAM_STOPPED, .profile = {1}, .camera = &rear};
    struct stream face = {.lock = PTHREAD_MUTEX_INITIALIZER, .torch = -1,
        .state = CAM_STREAM_STOPPED, .profile = {1}, .camera = &front};
    pthread_mutex_init(&back.metadata_lock, NULL);
    pthread_mutex_init(&face.metadata_lock, NULL);
    all_streams[0] = &back; all_streams[1] = &face;
    assert(stream_start(&back) == 0 && capture_open == 1);
    assert(stream_start(&face) == 0 && capture_open == 2 && joined == 1 && !back.worker_started);
    assert(back.metadata == NULL); /* Final delivery must not leak into the next graph. */
    stream_finalize(&face);
    assert(face.metadata == NULL);
    pthread_mutex_destroy(&back.metadata_lock);
    pthread_mutex_destroy(&face.metadata_lock);
    assert(all_streams[1] == NULL && !capture_open && joined == 2 && !face.worker_started);
    const unsigned expected[] = {1, 11, 2, 12};
    assert(count == 4 && memcmp(events, expected, sizeof(expected)) == 0);
}
'''

src = Path(sys.argv[1]).read_text() if len(sys.argv) == 2 else STREAM.read_text()
start = src[src.index('static CMBaseObjectRef all_streams['):src.index('static void\nadd_absent')]
finalize = src[src.index('static void\nstream_finalize('):src.index('static CFStringRef\nstream_description(')]
# The worker's drain and close order is run separately in test-camera-graph.py.
with tempfile.TemporaryDirectory(prefix='camera-switch-') as n:
    c = Path(n) / 'test.c'
    c.write_text(STUBS + start + finalize + CASES)
    exe = c.with_suffix('')
    cc = shlex.split(os.environ.get('CC', 'clang'))
    subprocess.run([*cc, '-pthread', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                    str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print('PASS: production rear teardown precedes front open, then front teardown and finalization')
