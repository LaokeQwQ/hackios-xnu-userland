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
#include "input26_motion_fusion.h"
#include <limits.h>
#include <math.h>
#define _IOW(group, number, type) (number)
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/types.h>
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
typedef void *dispatch_queue_t;
typedef struct event {uint64_t ts; uint32_t a, b, c;} *IOHIDEventRef, *CFDataRef;
typedef long CFIndex;
typedef const void *CFTypeRef;
static struct event evt, child;
static struct input26_spu_motion_report report;
static unsigned orientation_sends, fusion_sends, posts;
static uint32_t orientation_usage;
static int orientation_token, fusion_token;
static bool post_error;
static uint8_t serial[52];
static int lock_depth;
#define pthread_mutex_t int
#define PTHREAD_MUTEX_INITIALIZER 0
#define pthread_once_t int
#define PTHREAD_ONCE_INIT 0
#define pthread_once(p, callback) do { if (!*(p)) { *(p) = 1; callback(); } } while (0)
#define pthread_mutex_lock(p) do { (void)(p); assert(!lock_depth++); } while (0)
#define pthread_mutex_unlock(p) do { (void)(p); assert(!--lock_depth); } while (0)
struct service { uint32_t sensor_event_type; };
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
static uint64_t now = 1000000000;
static uint64_t mach_absolute_time(void) { return now; }
static void mach_timebase_info(mach_timebase_info_data_t *p) { p->numer = p->denom = 1; }
"""

FIXTURE = r"""
#define ANNIBALE_SENSORS_GET_MAG_V2 _IOR('S', 8, struct annibale_motion_snapshot_v2)
static struct annibale_motion_snapshot_v2 wire[3];
static struct annibale_environment_snapshot_v1 light;
static struct annibale_environment_snapshot_v3 color;
static int env_level = 3, env_error;
static uint32_t captured_cct;
static int errors[3], reads[3], opens, closes, allocations, sends, als_sends;
static bool fail_alloc, fail_delivery;
static int fd_open(const char *name, int flags) {
    assert(!strcmp(name, ANNIBALE_SENSORS_DEVICE) && flags == (O_RDONLY | O_NONBLOCK));
    return ++opens;
}
static int fd_ioctl(int fd, unsigned long op, void *data) {
    if (op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V3 || op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V2 ||
        op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V1) {
        assert(fd == opens && !lock_depth);
        int level = op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V3 ? 3 :
            op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V2 ? 2 : 1;
        if (env_error || env_level < level) { errno = env_error ? env_error : ENOTTY; return -1; }
        color.v2.front = light;
        memcpy(data, &color, level == 3 ? sizeof(color) : level == 2 ? sizeof(color.v2) : sizeof(light));
        return 0;
    }
    if (op == ANNIBALE_SENSORS_SPU_EVENT) {
        assert(fd == opens && !lock_depth);
        struct annibale_spu_event *packet = data;
        assert(packet->registry_id == 42 && packet->length == sizeof(serial));
        assert(!memcmp(packet->data, serial, sizeof(serial)));
        for (unsigned i = packet->length; i < sizeof(packet->data); ++i)
            assert(packet->data[i] == 0);
        if (post_error) { errno = EAGAIN; return -1; }
        posts++;
        return 0;
    }
    struct annibale_motion_snapshot_v2 *v = data;
    assert(fd == opens && !lock_depth);
    assert(op == ANNIBALE_SENSORS_GET_ACCEL_V2 || op == ANNIBALE_SENSORS_GET_GYRO_V2 ||
           op == ANNIBALE_SENSORS_GET_MAG_V2);
    unsigned i = op == ANNIBALE_SENSORS_GET_MAG_V2 ? 2 : op == ANNIBALE_SENSORS_GET_GYRO_V2;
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
static void CFRelease(IOHIDEventRef ev) { assert(ev == &evt || ev == &child); }
static IOHIDEventRef IOHIDEventCreateDeviceOrientationEventWithUsage(
        void *p, uint64_t ts, uint32_t usage, uint32_t opt) {
    assert(!p && !opt && !lock_depth);
    if (fail_alloc) return NULL;
    evt = (struct event){ts, usage, 0, 0};
    return &evt;
}
static IOHIDEventRef IOHIDEventCreateVendorDefinedEvent(void *p, uint64_t ts,
        uint32_t page, uint32_t usage, unsigned version, const uint8_t *data, uint32_t length,
        uint32_t options) {
    assert(!p && !version && !options && !lock_depth);
    if (fail_alloc) return NULL;
    if (page == 0xff15) {
        assert(usage == 2 && length == sizeof(ts) && !memcmp(data, &ts, sizeof(ts)));
        child.ts = ts;
        return &child;
    }
    assert(page == HID_PAGE_SPU_MOTION && usage == 5 && length == sizeof(report.bytes));
    memcpy(report.bytes, data, length);
    evt.ts = ts;
    return &evt;
}
static void IOHIDEventAppendEvent(IOHIDEventRef parent, IOHIDEventRef extra, unsigned options) {
    assert(!options && parent == &evt && extra == &child && child.ts == evt.ts);
}
static CFDataRef IOHIDEventCreateData(void *p, IOHIDEventRef event) {
    assert(!p && !lock_depth && event == &evt);
    memcpy(serial, report.bytes, sizeof(serial));
    return &evt;
}
#define CFDataGetLength(ev) ((CFIndex)sizeof(serial))
#define CFDataGetBytePtr(ev) serial
#define IOHIDEventCreateCompassEvent(p, t, x, y, z, o) motion_event(t)
static IOHIDEventRef create_als_color_event(uint64_t ts, uint32_t lux, uint32_t clear, uint32_t ir,
        uint32_t cct) {
    captured_cct = cct;
    assert(!lock_depth);
    evt = (struct event){ts, lux, clear, ir};
    return &evt;
}
static bool IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef s, IOHIDEventRef ev) {
    assert(!lock_depth && ev == &evt);
    if (fail_delivery) return false;
    if (s == &orientation_token) {
        orientation_usage = ev->a;
        orientation_sends++;
    } else if (s == &fusion_token) fusion_sends++;
    else if (s == &light) als_sends++;
    else sends++;
    return true;
}
#define create_prox_event(...) NULL
#define dispatch_prox_event(...) false
#define make_service_ext(...) (&light)
static IOHIDEventRef thermal_copy_event(IOHIDServiceClientRef s, uint32_t t) { return NULL; }
#define sysctlbyname(...) (-1)
#define pread(...) (-1)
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
    } else if (!strcmp(argv[1], "mag")) {
        mag_service = &wire[2];
        now = 1000000;
        wire[2].sample.received_at = 199;
        input26_mag_set_report_interval(1000000);
        fail_delivery = true;
        assert(input26_mag_poll() && !sends);
        fail_delivery = false;
        wire[2].sample.received_at++;
        assert(input26_mag_poll() && sends == 1 && copy(HID_EVENT_TYPE_MAG)->ts == 200);
        assert(input26_mag_poll() && sends == 1);
        wire[2].sample.received_at++;
        assert(input26_mag_poll() && sends == 1 && copy(HID_EVENT_TYPE_MAG)->ts == 201);
        errors[2] = EINTR;
        assert(input26_mag_poll() && copy(HID_EVENT_TYPE_MAG)->ts == 201);
        errors[2] = EAGAIN;
        assert(input26_mag_poll() && !copy(HID_EVENT_TYPE_MAG));
        errors[2] = 0;
        assert(input26_mag_poll() && sends == 2);
        errors[2] = ENXIO;
        assert(input26_mag_poll() && !copy(HID_EVENT_TYPE_MAG) && closes == 1);
        errors[2] = 0;
        input26_mag_set_report_interval(0);
        assert(input26_mag_poll() && sends == 2 && copy(HID_EVENT_TYPE_MAG) && opens == 2);
        errors[2] = ENOTTY;
        assert(!input26_mag_poll() && !copy(HID_EVENT_TYPE_MAG) && closes == 2);
    } else if (!strcmp(argv[1], "stationary")) {
        orientation_service = &orientation_token;
        assert(poll_motion()); /* No direction from a zero vector on first poll. */
        assert(!copy(HID_EVENT_TYPE_ORIENTATION) && orientation_sends == 0);
        wire[0].sample.xyz_milli[1] = 9807;
        wire[0].sample.received_at = now;
        assert(poll_motion());
        assert(orientation_sends == 1 && orientation_usage == 0x65);
        /* 10 seconds at 45 degrees with just +/- .008 m/s^2 of noise.
         * Alternate the sign at each one-second dispatch boundary too. */
        for (unsigned i = 0; i < 201; ++i) {
            int noise = ((i / 20 + i) & 1) ? 8 : -8;
            wire[0].sample.xyz_milli[0] = 6935 + noise;
            wire[0].sample.xyz_milli[1] = 6935 - noise;
            now += 50000000;
            wire[0].sample.received_at = now;
            assert(poll_motion());
            assert(copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x65);
            assert(copy(HID_EVENT_TYPE_ACCEL)->ts == now);
        }
        assert(orientation_sends == 1);
        /* Free fall, clipping, and a single opposite outlier must not flip
         * the cache or the event; a repeated read isn't a second sample. */
        const int32_t bad[][3] = {
            {0, 0, 0}, {INT32_MIN, INT32_MAX, INT32_MIN}, {0, -9807, 0},
        };
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            memcpy(wire[0].sample.xyz_milli, bad[i], sizeof(bad[i]));
            now += 1100000000;
            wire[0].sample.received_at = now;
            assert(poll_motion() && poll_motion());
            assert(copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x65);
            assert(copy(HID_EVENT_TYPE_ACCEL)->ts == now);
        }
        assert(orientation_sends == 1);
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion());
        assert(orientation_sends == 2 && orientation_usage == 0x66);
        assert(copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x66);
    } else if (!strcmp(argv[1], "gap")) {
        orientation_service = &orientation_token;
        wire[0].sample.xyz_milli[1] = 9807;
        wire[0].sample.received_at = now;
        assert(poll_motion() && orientation_sends == 1 && orientation_usage == 0x65);

        /* EAGAIN invalidates copyEvent, but is not a disconnect. Neither
         * a single opposite sample nor diagonal noise should set a new
         * orientation on recovery. Re-reading a sample isn't confirmation. */
        for (int i = 0; i < 2; i++) {
            errors[0] = EAGAIN;
            assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
            assert(!copy(HID_EVENT_TYPE_ACCEL));
            errors[0] = EINTR;
            assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
            errors[0] = 0;
            wire[0].sample.xyz_milli[0] = i ? 6943 : 0;
            wire[0].sample.xyz_milli[1] = i ? 6927 : -9807;
            now += 50000000;
            wire[0].sample.received_at = now;
            unsigned before = orientation_sends;
            assert(poll_motion() && poll_motion());
            assert(orientation_sends == before && !copy(HID_EVENT_TYPE_ORIENTATION));
            assert(copy(HID_EVENT_TYPE_ACCEL)->ts == now);
            wire[0].sample.xyz_milli[0] = 0;
            wire[0].sample.xyz_milli[1] = 9807;
            now += 50000000;
            wire[0].sample.received_at = now;
            assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x65);
            assert(orientation_sends == before + 1 && orientation_usage == 0x65);
        }

        /* An opposite candidate before the gap doesn't count. Two distinct
         * readings after it confirm the turn, without a one-second wait. */
        wire[0].sample.xyz_milli[1] = -9807;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x65);
        errors[0] = EAGAIN;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        errors[0] = 0;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x66);
        assert(orientation_usage == 0x66 && orientation_sends == 4);

        /* A clear quarter turn stays immediate. A hard reconnect, unlike
         * EAGAIN, starts without history even if the first pose is opposite. */
        errors[0] = EAGAIN;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        errors[0] = 0;
        wire[0].sample.xyz_milli[0] = 9807;
        wire[0].sample.xyz_milli[1] = 0;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x67);
        errors[0] = ENODEV;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        errors[0] = 0;
        wire[0].sample.xyz_milli[0] = -9807;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x68);
        assert(orientation_usage == 0x68 && orientation_sends == 6);
    } else if (!strcmp(argv[1], "turn")) {
        orientation_service = &orientation_token;
        const int32_t poses[][4] = {
            {0, 9807, 0, 1}, {9807, 0, 0, 3}, {0, -9807, 0, 2},
            {-9807, 0, 0, 4}, {-6900, 0, 6970, 4}, {-5900, 0, 7800, 5},
            {-6970, 0, 6900, 5}, {0, 9807, 0, 1}, {0, 0, -9807, 6},
        };
        for (unsigned i = 0; i < sizeof(poses) / sizeof(poses[0]); ++i) {
            memcpy(wire[0].sample.xyz_milli, poses[i], sizeof(wire[0].sample.xyz_milli));
            now += 50000000;
            wire[0].sample.received_at = now;
            assert(poll_motion());
            assert(copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x64u + (uint32_t)poses[i][3]);
        }
        assert(orientation_sends == 1 && orientation_usage == 0x65);
        now += 1000000000;
        assert(poll_motion() && orientation_sends == 2 && orientation_usage == 0x6a);
        /* A disconnected sensor cannot pin an earlier face or candidate. */
        errors[0] = ENODEV;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        errors[0] = 0;
        wire[0].sample.xyz_milli[2] = 9807;
        wire[0].sample.received_at = now;
        assert(poll_motion() && orientation_sends == 3 && orientation_usage == 0x69);
        /* A pending 180-degree opposite candidate must not survive ENODEV. */
        wire[0].sample.xyz_milli[2] = -9807;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x69);
        errors[0] = ENODEV;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        errors[0] = 0;
        wire[0].sample.xyz_milli[2] = 9807;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x69);
        wire[0].sample.xyz_milli[2] = -9807;
        now += 50000000;
        wire[0].sample.received_at = now;
        assert(poll_motion() && copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x69);
    } else if (!strcmp(argv[1], "orientation")) {
        orientation_service = &orientation_token;
        wire[0].sample.xyz_milli[0] = 9807;
        assert(poll_motion());
        assert(orientation_sends == 1 && orientation_usage == 0x67);
        /* A rotation within the throttle window must still reach a stationary device. */
        wire[0].sample.received_at++;
        wire[0].sample.xyz_milli[0] = 0;
        wire[0].sample.xyz_milli[1] = 9807;
        now += 50000000;
        assert(poll_motion());
        assert(copy(HID_EVENT_TYPE_ORIENTATION)->a == 0x65 && orientation_sends == 1);
        now += 950000000;
        fail_delivery = true;
        assert(poll_motion() && orientation_sends == 1);
        fail_delivery = false;
        fail_alloc = true;
        assert(poll_motion() && orientation_sends == 1);
        fail_alloc = false;
        assert(poll_motion() && orientation_sends == 2 && orientation_usage == 0x65);
        now += 1000000000;
        assert(poll_motion() && orientation_sends == 2);
        errors[0] = EAGAIN;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        errors[0] = 0;
        assert(poll_motion() && orientation_sends == 3);
        errors[1] = ENXIO;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_ORIENTATION));
        const int32_t vectors[][4] = {
            {9807, 0, 0, 3}, {-9807, 0, 0, 4}, {0, 9807, 0, 1},
            {0, -9807, 0, 2}, {0, 0, 9807, 5}, {0, 0, -9807, 6},
            {INT32_MIN, 0, 0, 4}, {0, INT32_MIN, 1, 2}, {2, 1, INT32_MIN, 6},
        };
        for (unsigned i = 0; i < sizeof(vectors)/sizeof(vectors[0]); i++) {
            memcpy(wire[0].sample.xyz_milli, vectors[i], sizeof(wire[0].sample.xyz_milli));
            assert(orientation_from_accel(&wire[0]) == vectors[i][3]);
        }
    } else if (!strcmp(argv[1], "fusion")) {
        motion_aux_services[7] = &fusion_token;
        spu6_registry_id = 42;
        reset_motion_fusion();
        atomic_store(&motion_report_interval_us[0], 0);
        atomic_store(&motion_report_interval_us[1], 0);
        atomic_store(&spu6_report_interval_us, 1000000);
        wire[0].sample.xyz_milli[1] = 9807;
        fail_delivery = true;
        assert(poll_motion() && !fusion_sends && posts == 1);
        fail_delivery = false;
        assert(poll_motion() && fusion_sends == 1 && posts == 1 && !sends);
        assert(evt.ts == wire[1].sample.received_at && !allocations);
        assert(report.bytes[0] == 3 && !report.bytes[1] && report.bytes[2] == 1);
        float qx, qw;
        memcpy(&qx, report.bytes + 12, 4);
        memcpy(&qw, report.bytes + 24, 4);
        assert(fabsf(qx - 0.70710678f) < 0.001f && fabsf(qw - 0.70710678f) < 0.001f);
        wire[1].sample.received_at++;
        assert(poll_motion() && posts == 1 && fusion_sends == 1);
        errors[0] = EAGAIN;
        now += 1000000000;
        assert(poll_motion() && posts == 1 && fusion_sends == 1 && !spu6_fusion.seeded);
        errors[0] = 0;
        wire[0].sample.xyz_milli[1] = 0;
        wire[0].sample.xyz_milli[2] = 9807;
        wire[1].sample.received_at++;
        assert(poll_motion() && fusion_sends == 2 && posts == 2);
        memcpy(&qw, report.bytes + 24, 4);
        assert(fabsf(qw - 1.0f) < 0.001f);
        atomic_store(&spu6_report_interval_us, 0);
        wire[1].sample.received_at++;
        now += 1000000000;
        assert(poll_motion() && fusion_sends == 2 && !spu6_fusion.seeded);
        atomic_store(&spu6_report_interval_us, -1);
        assert(poll_motion() && fusion_sends == 2);
        post_error = true;
        wire[1].sample.received_at++;
        assert(poll_motion() && fusion_sends == 3 && posts == 2);
        assert(poll_motion() && fusion_sends == 3 && posts == 2);
        errors[1] = ENXIO;
        assert(poll_motion() && !spu6_fusion.seeded && closes == 1);
        post_error = false;
        errors[1] = 0;
        assert(poll_motion() && opens == 2 && posts == 3 && fusion_sends == 4);
    } else if (!strcmp(argv[1], "wrap")) {
        wire[0].sample.sequence = UINT32_MAX;
        wire[1].sample.sequence = 0;
        assert(poll_motion() && sends == 2);
        wire[0].sample.sequence = 0;
        assert(poll_motion() && sends == 3);
        wire[1].sample.received_at = 0;
        assert(poll_motion() && !copy(HID_EVENT_TYPE_GYRO));
        wire[1].sample.received_at = 103;
        assert(poll_motion() && sends == 4 && copy(HID_EVENT_TYPE_GYRO)->ts == 103);
    } else {
        assert(!strcmp(argv[1], "light"));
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
        color.v2.valid = ANNIBALE_ENV_VALID_FRONT_CCT;
        color.cct_received_at = 16;
        color.cct_kelvin = 4000;
        poll_environment(NULL, NULL);
        assert(als_sends == 5 && copy(HID_EVENT_TYPE_ALS)->ts == 16);
        /* Both environment versions must validate the edge count before
         * indexing, without losing the last good copyEvent sample. */
        color.v2.edge_count = 5;
        light.als_received_at = 17;
        light.sample.clear_raw = 6;
        poll_environment(NULL, NULL);
        assert(als_sends == 5 && copy(HID_EVENT_TYPE_ALS)->ts == 16);
        env_level = 2;
        poll_environment(NULL, NULL);
        assert(als_sends == 5 && copy(HID_EVENT_TYPE_ALS)->ts == 16);
        assert(captured_cct == 4000);
        color.v2.edge_count = 0;
        poll_environment(NULL, NULL);
        assert(als_sends == 6 && copy(HID_EVENT_TYPE_ALS)->ts == 17 && !captured_cct);
        env_error = ENODEV;
        poll_environment(NULL, NULL);
        assert(!copy(HID_EVENT_TYPE_ALS) && closes == 1);
        env_error = 0;
        env_level = 1;
        poll_environment(NULL, NULL);
        assert(als_sends == 7 && opens == 2 && copy(HID_EVENT_TYPE_ALS)->ts == 17);
    }
    return 0;
}
"""

source = SOURCE.read_text(encoding="utf-8").replace(
    '#include "input26_pollers.inc"', SOURCE.with_name("input26_pollers.inc").read_text(encoding="utf-8")
)


mag = SOURCE.with_name("input26_mag.c").read_text(encoding="utf-8")
light = SOURCE.with_name("input26_als_color.h").read_text(encoding="utf-8").replace("#include <sys/ioctl.h>", "")
environment = SOURCE.with_name("input26_environment.inc").read_text(encoding="utf-8")


def block(start, end, unit=source):
    offset = unit.index(start)
    return unit[offset:unit.index(end, offset)]


code = "\n".join((
    PREAMBLE,
    light,
    block("#define HID_EVENT_TYPE_ALS", "#define MAX_FINGERS"),
    block("static _Atomic int64_t motion_report_interval_us", "static CFTypeRef\nservice_copy_property"),
    block("static _Atomic int prox_detection_mode", "/* The kernel lets"),
    block("static pthread_mutex_t environment_lock", "static IOHIDEventRef\ncreate_als_color_event"),
    FIXTURE,
    block("#define MAG_FIT_MAX_SAMPLES", "extern IOHIDServiceClientRef make_service_ext", mag),
    block("static IOHIDServiceClientRef mag_service", "static void\nsay", mag),
    block("static void\nmag_hard_iron_reset", "void\ninput26_mag_start", mag),
    block("static IOHIDEventRef\nservice_copy_event", "static Boolean\nservice_set_property"),
    environment,
    block("static IOHIDServiceClientRef motion_accel_service", "static void\nspu_registry_id"),
    block("static IOHIDEventRef\ncreate_motion_event(", "static uint64_t\nstart_motion_services"),
    TESTS,
))
with tempfile.TemporaryDirectory(prefix="input26-poll-") as tmp:
    src = Path(tmp) / "poll.c"
    exe = src.with_suffix(".exe" if os.name == "nt" else "")
    src.write_text(code, encoding="utf-8")
    cc = shlex.split(os.environ.get("CC", "gcc" if os.name == "nt" else "cc"))
    subprocess.run([*cc, "-std=c11", "-Wall", "-Werror", "-Wno-unused-but-set-variable",
                    "-Wno-unused-function", "-I", str(SOURCE.parent), str(src),
                    str(SOURCE.with_name("input26_motion_fusion.c")), "-lm", "-o", str(exe)],
                   check=True)
    for case in ("restart", "inactive", "partial", "interval", "retry", "light", "wrap", "orientation", "stationary", "gap", "turn", "fusion", "mag"):
        subprocess.run([str(exe), case], check=True, timeout=10)
print("PASS: input26 recovery, intervals, orientation, SPU fusion, magnetometer and light channels")
