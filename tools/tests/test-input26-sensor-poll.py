#!/usr/bin/env python3
"""Compile input26's polling and copyEvent code with deterministic sensor and HID fixtures."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services/input26_service.c"

PREAMBLE = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#ifndef O_NONBLOCK
#define O_NONBLOCK 0x4000
#endif
#ifndef __unused
#define __unused
#endif
#ifndef _IOR
#define _IOR(group, number, type) (number)
#endif
static void say(const char *format, ...) { (void)format; }
typedef void *IOHIDServiceClientRef, *IOHIDEventSystemClientRef;
typedef struct event {uint64_t ts; uint32_t a, b, c;} *IOHIDEventRef;
static struct event evt;
static int lock_depth;
#define pthread_mutex_t int
#define PTHREAD_MUTEX_INITIALIZER 0
#define pthread_mutex_lock(p) do { (void)(p); assert(!lock_depth++); } while (0)
#define pthread_mutex_unlock(p) do { (void)(p); assert(!--lock_depth); } while (0)
struct service { uint32_t sensor_event_type; };
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
static uint64_t now = 1000000000;
static uint64_t mach_absolute_time(void) { return now; }
static void mach_timebase_info(mach_timebase_info_data_t *p) { p->numer = p->denom = 1; }
"""

FIXTURE = r"""
static struct annibale_motion_snapshot_v2 wire[2];
static struct annibale_environment_snapshot_v1 light;
static int errors[2], reads[2], opens, closes, allocations, sends, als_sends;
static bool fail_alloc, fail_delivery;
static int fd_open(const char *name, int flags) {
    assert(!strcmp(name, ANNIBALE_SENSORS_DEVICE) && flags == (O_RDONLY | O_NONBLOCK));
    return ++opens;
}
static int fd_ioctl(int fd, unsigned long op, struct annibale_motion_snapshot_v2 *v) {
    assert(fd == opens && !lock_depth);
    assert(op == ANNIBALE_SENSORS_GET_ACCEL_V2 || op == ANNIBALE_SENSORS_GET_GYRO_V2);
    unsigned i = op == ANNIBALE_SENSORS_GET_GYRO_V2;
    reads[i]++;
    if (errors[i]) { errno = errors[i]; return -1; }
    *v = wire[i];
    return 0;
}
static int fd_close(int fd) { assert(fd == opens); closes++; return 0; }
#define open fd_open
#define ioctl fd_ioctl
#define close fd_close
static IOHIDEventRef motion_event(uint64_t ts) {
    assert(!lock_depth);
    allocations++;
    if (fail_alloc) return NULL;
    evt.ts = ts;
    return &evt;
}
#define IOHIDEventCreateAccelerometerEvent(p, t, x, y, z, o) motion_event(t)
#define IOHIDEventCreateGyroEvent(p, t, x, y, z, o) motion_event(t)
#define IOHIDEventSetIntegerValue(...) ((void)0)
#define CFRelease(ev) assert((ev) == &evt)
static IOHIDEventRef create_als_event(uint64_t ts, uint32_t lux, uint32_t clear, uint32_t ir) {
    assert(!lock_depth);
    evt = (struct event){ts, lux, clear, ir};
    return &evt;
}
static bool IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef s, IOHIDEventRef ev) {
    assert(!lock_depth && ev == &evt);
    if (fail_delivery) return false;
    if (s == &light) als_sends++;
    else sends++;
    return true;
}
#define create_prox_event(...) NULL
#define dispatch_prox_event(...) false
#define make_service_ext(...) (&light)
static bool read_environment(struct annibale_environment_snapshot_v1 *e,
    struct annibale_environment_snapshot_v2 *v, bool registered) {
    *e = v->front = light;
    return true;
}
"""

TESTS = r"""
static IOHIDEventRef copy(uint32_t type) {
    struct service svc = {type};
    return service_copy_event(NULL, &svc, NULL, type, NULL, 0);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    motion_accel_service = &wire[0];
    motion_gyro_service = &wire[1];
    wire[0].sample.sequence = wire[1].sample.sequence = 1;
    wire[0].sample.received_at = 101;
    wire[1].sample.received_at = 102;
    if (!strcmp(argv[1], "inactive")) {
        errors[0] = errors[1] = ENOTTY;
        assert(!poll_motion());
        assert(opens == 1 && closes == 1 && reads[0] == 1 && reads[1] == 1);
    } else if (!strcmp(argv[1], "partial")) {
        errors[1] = ENOTTY;
        for (unsigned i = 0; i < 20; i++) assert(poll_motion());
        assert(reads[1] == 1 && reads[0] == 20 && sends == 1 && !closes);
        assert(copy(HID_EVENT_TYPE_ACCEL)->ts == 101 && !copy(HID_EVENT_TYPE_GYRO));
    } else if (!strcmp(argv[1], "restart")) {
        poll_motion();
        assert(sends == 2);
        errors[0] = EAGAIN;
        errors[1] = EINTR;
        poll_motion();
        assert(!copy(HID_EVENT_TYPE_ACCEL) && copy(HID_EVENT_TYPE_GYRO)->ts == 102);
        errors[0] = errors[1] = 0;
        wire[0].sample.received_at = 201;
        poll_motion();
        assert(copy(HID_EVENT_TYPE_ACCEL)->ts == 201 && sends == 3);
        errors[1] = ENXIO;
        poll_motion();
        assert(closes == 1 && !copy(HID_EVENT_TYPE_ACCEL) && !copy(HID_EVENT_TYPE_GYRO));
        errors[1] = 0;
        poll_motion();
        assert(opens == 2 && sends == 5);
        errors[0] = EBADF;
        poll_motion();
        assert(closes == 2 && !copy(HID_EVENT_TYPE_ACCEL) && !copy(HID_EVENT_TYPE_GYRO));
    } else if (!strcmp(argv[1], "interval")) {
        atomic_store(&motion_report_interval_us[0], 0);
        atomic_store(&motion_report_interval_us[1], 1000000);
        for (unsigned i = 0; i < 20; i++, now += 50000000) {
            wire[0].sample.sequence = wire[1].sample.sequence = i;
            wire[0].sample.received_at = 100 + i;
            poll_motion();
        }
        assert(allocations == 1 && sends == 1);
        assert(copy(HID_EVENT_TYPE_ACCEL)->ts == 119);
    } else if (!strcmp(argv[1], "retry")) {
        now = 1000000;
        errors[1] = ENOTTY;
        atomic_store(&motion_report_interval_us[0], 1000000);
        fail_alloc = true;
        poll_motion();
        assert(allocations == 1 && !sends);
        fail_alloc = false;
        fail_delivery = true;
        wire[0].sample.sequence++;
        poll_motion();
        assert(allocations == 2 && !sends);
        fail_delivery = false;
        wire[0].sample.sequence++;
        poll_motion();
        assert(allocations == 3 && sends == 1);
    } else {
        assert(!copy(HID_EVENT_TYPE_ALS));
        light.als_received_at = 10;
        poll_environment(NULL, NULL);
        assert(als_sends == 1 && !evt.a);
        light.als_received_at++;
        poll_environment(NULL, NULL);
        assert(als_sends == 1);
        light.sample.clear_raw = 5;
        light.als_received_at++;
        poll_environment(NULL, NULL);
        assert(als_sends == 2 && evt.b == 5);
        light.sample.ir_raw = 8;
        light.als_received_at++;
        poll_environment(NULL, NULL);
        assert(als_sends == 3 && evt.c == 8 && copy(HID_EVENT_TYPE_ALS)->ts == 13);
        light.als_received_at = 0;
        poll_environment(NULL, NULL);
        assert(!copy(HID_EVENT_TYPE_ALS));
        light.als_received_at = 15;
        poll_environment(NULL, NULL);
        assert(als_sends == 4);
    }
    return 0;
}
"""

source = SOURCE.read_text(encoding="utf-8")


def block(start, end):
    offset = source.index(start)
    return source[offset:source.index(end, offset)]


code = "\n".join((
    PREAMBLE,
    block("#define HID_EVENT_TYPE_ALS", "#define MAX_FINGERS"),
    block("static _Atomic int64_t motion_report_interval_us", "static CFTypeRef\nservice_copy_property"),
    block("static _Atomic int prox_detection_mode", "static IOHIDEventRef\ncreate_als_event"),
    FIXTURE,
    block("static IOHIDEventRef\nservice_copy_event", "static Boolean\nservice_set_property"),
    block("static bool\nsequence_after", "static void\nstart_sensors_poller"),
    block("static IOHIDServiceClientRef motion_accel_service", "static void\nstart_motion_poller"),
    TESTS,
))
with tempfile.TemporaryDirectory(prefix="input26-poll-") as tmp:
    src = Path(tmp) / "poll.c"
    exe = src.with_suffix(".exe" if os.name == "nt" else "")
    src.write_text(code, encoding="utf-8")
    cc = shlex.split(os.environ.get("CC", "gcc" if os.name == "nt" else "cc"))
    subprocess.run([*cc, "-std=c11", "-Wall", "-Werror", "-Wno-unused-but-set-variable",
                    "-Wno-unused-function", str(src), "-o", str(exe)], check=True)
    for case in ("restart", "inactive", "partial", "interval", "retry", "light"):
        subprocess.run([str(exe), case], check=True, timeout=10)
print("PASS: motion recovery and inactive streams; independent light channels")
