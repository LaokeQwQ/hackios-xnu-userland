#!/usr/bin/env python3
"""Host ASan+UBSan test for input26_mag.c: online hard-iron sphere fit, ADSP bypass, fd/EAGAIN recovery, gating."""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: requires Darwin CoreFoundation")
    sys.exit(77)

SRC = Path(__file__).resolve().parents[2] / "userland/src/services/input26_mag.c"

HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <CoreFoundation/CoreFoundation.h>

struct fake_hid_event {
    uint64_t ts;
    double x, y, z;
    CFIndex built_in;
};
typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

static int mock_open_count, mock_close_count, mock_ioctl_err;
static int mock_next_fd = 42;
static bool mock_dispatch_ok = true;
static uint32_t mock_dispatch_count;
static double mock_last_xyz[3];
static uint64_t mock_last_ts;
static uint64_t mock_abs_time = 1000000ULL;
static uint64_t mock_bound_spu_id;
static CFNumberRef mock_reg_id_num;

struct mock_snap_v1 {
    uint64_t received_at;
    uint64_t ssc_status;
    uint32_t sequence;
    int32_t xyz_milli[3];
};
struct mock_snap_v2 {
    struct mock_snap_v1 sample;
    uint64_t ssc_ticks;
    uint64_t flags;
};
static struct mock_snap_v2 mock_sample;

static int mock_open(const char *path, int flags, ...) {
    (void)path; (void)flags;
    mock_open_count++;
    return mock_next_fd++;
}
static int mock_close(int fd) {
    (void)fd;
    mock_close_count++;
    return 0;
}
static int mock_ioctl(int fd, unsigned long req, ...) {
    (void)fd; (void)req;
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (mock_ioctl_err != 0) {
        errno = mock_ioctl_err;
        return -1;
    }
    memcpy(arg, &mock_sample, sizeof(mock_sample));
    return 0;
}
static uint64_t mock_mach_abs(void) { return mock_abs_time; }

IOHIDServiceClientRef make_service_ext(IOHIDEventSystemClientRef client, const char *product,
    int page, int usage, bool display, bool require_open) {
    (void)client; (void)product; (void)page; (void)usage; (void)display; (void)require_open;
    return (IOHIDServiceClientRef)(uintptr_t)0x1234;
}
CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef service) {
    (void)service;
    if (!mock_reg_id_num) {
        long long id = 0x100000420LL;
        mock_reg_id_num = CFNumberCreate(NULL, kCFNumberLongLongType, &id);
    }
    return mock_reg_id_num;
}
void input26_bind_spu_id(uint64_t registry_id, const char *name) {
    (void)name;
    mock_bound_spu_id = registry_id;
}
IOHIDEventRef IOHIDEventCreateCompassEvent(CFAllocatorRef alloc, uint64_t ts,
    double x, double y, double z, uint32_t options) {
    (void)alloc; (void)options;
    struct fake_hid_event *ev = calloc(1, sizeof(*ev));
    assert(ev != NULL);
    ev->ts = ts; ev->x = x; ev->y = y; ev->z = z;
    return (IOHIDEventRef)ev;
}
void IOHIDEventSetIntegerValue(IOHIDEventRef event, uint32_t field, CFIndex value) {
    struct fake_hid_event *ev = (struct fake_hid_event *)event;
    assert(field == 0x4);
    ev->built_in = value;
}
Boolean IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef service, IOHIDEventRef event) {
    struct fake_hid_event *ev = (struct fake_hid_event *)event;
    assert(service == (IOHIDServiceClientRef)(uintptr_t)0x1234 && ev->built_in == 1);
    if (!mock_dispatch_ok) return false;
    mock_dispatch_count++;
    mock_last_ts = ev->ts;
    mock_last_xyz[0] = ev->x; mock_last_xyz[1] = ev->y; mock_last_xyz[2] = ev->z;
    return true;
}
static void fake_cfrelease(CFTypeRef obj) { free((void *)obj); }

#define open mock_open
#define close mock_close
#define ioctl mock_ioctl
#define mach_absolute_time mock_mach_abs
#define CFRelease fake_cfrelease
#define write(...) ((ssize_t)0)

__MAG_SRC__

#undef write
#undef CFRelease
#undef mach_absolute_time
#undef ioctl
#undef close
#undef open

static void feed_sample(uint32_t seq, uint64_t status, double x, double y, double z) {
    mock_ioctl_err = 0;
    mock_sample.sample.received_at = mock_abs_time;
    mock_sample.sample.ssc_status = status;
    mock_sample.sample.sequence = seq;
    mock_sample.sample.xyz_milli[0] = (int32_t)llround(x * 1000.0);
    mock_sample.sample.xyz_milli[1] = (int32_t)llround(y * 1000.0);
    mock_sample.sample.xyz_milli[2] = (int32_t)llround(z * 1000.0);
    input26_mag_poll();
}

int main(void) {
    input26_mag_start(NULL);
    assert(mock_bound_spu_id == 0x100000420ULL);
    assert(input26_mag_copy_event(HID_EVENT_TYPE_MAG) == NULL);

    /* 1. Stationary / planar points must NOT trigger a bad hard-iron fit. */
    for (uint32_t i = 1; i <= 20; i++) {
        mock_abs_time += 50000000ULL;
        feed_sample(i, 0, 120.0 + (double)(i % 3), -40.0, 20.0);
    }
    assert(!hard_iron.valid);

    /* 2. Full 3D rotation with hard-iron offset (85, -62, 44) uT and true Earth radius 48 uT. */
    const double true_bias[3] = { 85.0, -62.0, 44.0 };
    const double true_r = 48.0;
    uint32_t seq = 100;
    const double dirs[][3] = {
        { 1, 0, 0 }, { -1, 0, 0 }, { 0, 1, 0 }, { 0, -1, 0 }, { 0, 0, 1 }, { 0, 0, -1 },
        { 0.7071, 0.7071, 0 }, { -0.7071, 0.7071, 0 }, { 0.7071, -0.7071, 0 }, { -0.7071, -0.7071, 0 },
        { 0.7071, 0, 0.7071 }, { -0.7071, 0, 0.7071 }, { 0, 0.7071, -0.7071 }, { 0, -0.7071, -0.7071 },
        { 0.5774, 0.5774, 0.5774 }, { -0.5774, -0.5774, -0.5774 },
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        mock_abs_time += 50000000ULL;
        double noise = (i & 1) ? 0.15 : -0.15;
        feed_sample(seq++, 0,
            true_bias[0] + true_r * dirs[i][0] + noise,
            true_bias[1] + true_r * dirs[i][1] - noise,
            true_bias[2] + true_r * dirs[i][2] + 0.5 * noise);
    }
    assert(hard_iron.valid);
    assert(fabs(hard_iron.bias[0] - true_bias[0]) < 0.5);
    assert(fabs(hard_iron.bias[1] - true_bias[1]) < 0.5);
    assert(fabs(hard_iron.bias[2] - true_bias[2]) < 0.5);
    assert(fabs(hard_iron.radius - true_r) < 0.5);

    /* Calibrated event matches true Earth vector. */
    mock_abs_time += 50000000ULL;
    feed_sample(seq++, 0, true_bias[0] + true_r, true_bias[1], true_bias[2]);
    assert(fabs(mock_last_xyz[0] - true_r) < 0.5);
    assert(fabs(mock_last_xyz[1]) < 0.5 && fabs(mock_last_xyz[2]) < 0.5);
    IOHIDEventRef copied = input26_mag_copy_event(HID_EVENT_TYPE_MAG);
    assert(copied != NULL);
    assert(fabs(((struct fake_hid_event *)copied)->x - true_r) < 0.5);
    free(copied);

    /* 3. When kernel ADSP mag_cal is active (ssc_status >= 1), userland bias is bypassed (zero double-subtraction). */
    mock_abs_time += 50000000ULL;
    feed_sample(seq++, 3, 12.5, -24.0, 38.0);
    assert(fabs(mock_last_xyz[0] - 12.5) < 0.01 && fabs(mock_last_xyz[1] + 24.0) < 0.01 &&
           fabs(mock_last_xyz[2] - 38.0) < 0.01);

    /* 4. ReportInterval=0 suppresses dispatch; failed dispatch does NOT advance mag_last_dispatch_us. */
    input26_mag_set_report_interval(0);
    uint32_t d_before = mock_dispatch_count;
    mock_abs_time += 50000000ULL;
    feed_sample(seq++, 3, 10.0, 20.0, 30.0);
    assert(mock_dispatch_count == d_before);

    input26_mag_set_report_interval(100000); /* 100 ms */
    atomic_store(&mag_last_dispatch_us, 0);
    mock_dispatch_ok = false;
    mock_abs_time += 10000000ULL;
    feed_sample(seq++, 3, 11.0, 21.0, 31.0);
    assert(mock_dispatch_count == d_before && atomic_load(&mag_last_dispatch_us) == 0);
    mock_dispatch_ok = true;
    mock_abs_time += 10000000ULL;
    feed_sample(seq++, 3, 12.0, 22.0, 32.0);
    assert(mock_dispatch_count == d_before + 1);

    /* 5. EAGAIN (ADSP restart) invalidates copyEvent cache; ENXIO closes and reopens fd + resets fit. */
    mock_ioctl_err = EAGAIN;
    input26_mag_poll();
    assert(input26_mag_copy_event(HID_EVENT_TYPE_MAG) == NULL);

    int closes_before = mock_close_count, opens_before = mock_open_count;
    mock_ioctl_err = ENXIO;
    input26_mag_poll();
    assert(mock_close_count == closes_before + 1 && !hard_iron.valid);
    mock_abs_time += 200000000ULL;
    feed_sample(1, 3, 5.0, 6.0, 7.0);
    assert(mock_open_count == opens_before + 1 && mock_dispatch_count == d_before + 2);

    /* 6. Saturated INT32_MAX / INT32_MIN sample is rejected. */
    uint32_t d_sat = mock_dispatch_count;
    mock_ioctl_err = 0;
    mock_sample.sample.sequence = 2;
    mock_sample.sample.xyz_milli[0] = INT32_MAX;
    mock_abs_time += 200000000ULL;
    input26_mag_poll();
    assert(mock_dispatch_count == d_sat);

    puts("PASS: input26_mag online hard-iron fit, ADSP bypass, EAGAIN/ENXIO recovery & gating (ASan+UBSan)");
    return 0;
}
"""


def main() -> int:
    code = HARNESS.replace("__MAG_SRC__", SRC.read_text())
    with tempfile.TemporaryDirectory(prefix="input26-mag-") as td:
        src = Path(td) / "test_input26_mag.c"
        exe = Path(td) / "test_input26_mag"
        src.write_text(code)
        subprocess.run(
            ["clang", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
             "-fsanitize=address,undefined", "-framework", "CoreFoundation",
             str(src), "-o", str(exe)],
            check=True,
        )
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    sys.exit(main())
