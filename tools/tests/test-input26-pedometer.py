#!/usr/bin/env python3
"""Host ASan+UBSan Darwin tests for input26_pedometer.inc (23G90 locationd 0xff0c/1 StepCountUpdate)."""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: requires Darwin CoreFoundation and IOKit")
    sys.exit(77)

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services"

HARNESS = r"""
#include <CoreFoundation/CoreFoundation.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

#define HID_PAGE_SPU_MOTION     0xff0c
#define FIELD_IS_BUILT_IN       0x4
#define ANNIBALE_SENSORS_DEVICE "/dev/annibale-sensors"

struct annibale_spu_event {
    uint64_t registry_id;
    uint32_t length;
    uint8_t data[256];
};
#define ANNIBALE_SENSORS_SPU_EVENT _IOW('S', 11, struct annibale_spu_event)

static void say(const char *fmt, ...) { (void)fmt; }
static uint64_t mock_now_us_val = 10000000ULL;
static uint64_t motion_now_us(void) { return mock_now_us_val; }
static uint64_t motion_ticks_to_ns(uint64_t ticks) { return ticks; }

/* Captured HID vendor event + SPU FastPath post */
struct mock_hid_event {
    uint64_t ts;
    uint32_t page;
    uint32_t usage;
    uint32_t version;
    uint32_t size;
    uint8_t payload[64];
    int builtin;
};
static struct mock_hid_event last_event;
static void *active_mock_ev;
static unsigned dispatch_calls;
static unsigned spu_post_calls;
static uint64_t last_spu_reg_id;
static uint32_t last_spu_len;
static int mock_open_calls, mock_close_calls, mock_ioctl_err;
static uint8_t fake_snap_buf[48];
static unsigned pedo_ioctl_calls;

static IOHIDEventRef
mock_create_vendor_event(CFAllocatorRef alloc, uint64_t ts, uint32_t page, uint32_t usage,
                         uint32_t version, const uint8_t *data, uint32_t size, uint32_t opts)
{
    (void)alloc; (void)opts;
    struct mock_hid_event *ev = calloc(1, sizeof(*ev));
    assert(ev != NULL && size <= sizeof(ev->payload));
    ev->ts = ts;
    ev->page = page;
    ev->usage = usage;
    ev->version = version;
    ev->size = size;
    memcpy(ev->payload, data, size);
    active_mock_ev = ev;
    return (IOHIDEventRef)ev;
}

static void
mock_set_int_value(IOHIDEventRef event, uint32_t field, CFIndex value)
{
    struct mock_hid_event *ev = (struct mock_hid_event *)event;
    if (field == FIELD_IS_BUILT_IN) ev->builtin = (int)value;
}

static CFDataRef
mock_create_data(CFAllocatorRef alloc, IOHIDEventRef event)
{
    (void)alloc;
    const struct mock_hid_event *ev = (const struct mock_hid_event *)event;
    return CFDataCreate(NULL, ev->payload, (CFIndex)ev->size);
}

static Boolean
mock_dispatch_event(IOHIDServiceClientRef service, IOHIDEventRef event)
{
    (void)service;
    last_event = *(const struct mock_hid_event *)event;
    dispatch_calls++;
    return true;
}

static void
mock_cf_release(CFTypeRef ref)
{
    if (ref == NULL) return;
    if ((const void *)ref == active_mock_ev) {
        free((void *)ref);
        active_mock_ev = NULL;
        return;
    }
    CFRelease(ref);
}

static int
mock_open(const char *path, int flags, ...)
{
    (void)flags;
    assert(strcmp(path, ANNIBALE_SENSORS_DEVICE) == 0);
    mock_open_calls++;
    return 42;
}

static int
mock_close(int fd)
{
    assert(fd == 42);
    mock_close_calls++;
    return 0;
}

static int
mock_ioctl(int fd, unsigned long req, ...)
{
    assert(fd == 42);
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    if (req == ANNIBALE_SENSORS_SPU_EVENT) {
        const struct annibale_spu_event *ev = (const struct annibale_spu_event *)arg;
        last_spu_reg_id = ev->registry_id;
        last_spu_len = ev->length;
        spu_post_calls++;
        return 0;
    }
    pedo_ioctl_calls++;
    if (mock_ioctl_err != 0) {
        errno = mock_ioctl_err;
        return -1;
    }
    memcpy(arg, fake_snap_buf, sizeof(fake_snap_buf));
    return 0;
}

#define IOHIDEventCreateVendorDefinedEvent mock_create_vendor_event
#define IOHIDEventSetIntegerValue          mock_set_int_value
#define IOHIDEventCreateData               mock_create_data
#define IOHIDVirtualServiceClientDispatchEvent mock_dispatch_event
#define open                               mock_open
#define close                              mock_close
#define ioctl                              mock_ioctl

#define CFRelease(x) mock_cf_release((CFTypeRef)(x))

#include "input26_pedometer.inc"

#undef CFRelease
#undef open
#undef close
#undef ioctl

static void set_snap(uint32_t seq, uint32_t flags, uint64_t ts_ns, uint32_t steps, uint32_t raw) {
    struct annibale_pedometer_snapshot_v1 s;
    memset(&s, 0, sizeof(s));
    s.version = ANNIBALE_PEDOMETER_SNAPSHOT_VERSION;
    s.size = (uint32_t)sizeof(s);
    s.sequence = seq;
    s.flags = flags;
    s.received_at = ts_ns;
    s.ssc_ticks = ts_ns / 52ULL;
    s.generation = 1u;
    s.step_count = steps;
    s.raw_step_count = raw;
    memcpy(fake_snap_buf, &s, sizeof(s));
}

int main(void) {
    IOHIDServiceClientRef fake_svc = (IOHIDServiceClientRef)(uintptr_t)0x1234;

    /* 1. Verify 23G90 locationd visitStepCountUpdate 64-byte payload layout & sign math */
    struct input26_pedometer_report rep;
    input26_pedometer_encode_report(42u, 4u, 2000000ULL, 150000, &rep);
    assert(rep.bytes[0] == 4u);
    assert(rep.bytes[1] == 0u); /* no fabricated stride */
    uint32_t count = 0, elev_up = 99u, elev_dn = 99u;
    float pace = -1.0f, active_s = -1.0f, cadence = -1.0f;
    int32_t first_us = -1, last_us = -1;
    memcpy(&count, rep.bytes + 0x04, 4);
    memcpy(&elev_up, rep.bytes + 0x10, 4);
    memcpy(&elev_dn, rep.bytes + 0x14, 4);
    memcpy(&pace, rep.bytes + 0x1c, 4);
    memcpy(&active_s, rep.bytes + 0x20, 4);
    memcpy(&cadence, rep.bytes + 0x28, 4);
    memcpy(&first_us, rep.bytes + 0x2c, 4);
    memcpy(&last_us, rep.bytes + 0x30, 4);
    assert(count == 42u && elev_up == 0u && elev_dn == 0u);
    assert(pace == 0.0f);
    assert(fabsf(active_s - 2.0f) < 0.0001f);
    assert(fabsf(cadence - 2.0f) < 0.0001f);
    assert(first_us == 2000000 && last_us == 150000);
    /* Mirror exact 23G90 locationd 0x100097d38..0x100097dd4 timestamp reconstruction */
    double event_s = 100.0;
    double first_step_s = event_s + ((double)first_us / -1000000.0);
    double last_step_s = event_s - ((double)last_us / 1000000.0);
    assert(fabs(first_step_s - 98.0) < 1e-9);
    assert(fabs(last_step_s - 99.85) < 1e-9);
    assert(first_step_s < last_step_s);

    /* Cadence clamping (> 8.0 steps/s) and > 60 s idle window suppression */
    input26_pedometer_encode_report(50u, 20u, 100000ULL, -5, &rep);
    memcpy(&cadence, rep.bytes + 0x28, 4);
    memcpy(&last_us, rep.bytes + 0x30, 4);
    assert(fabsf(cadence - 8.0f) < 0.0001f && last_us == 0);

    input26_pedometer_encode_report(51u, 1u, 70000000ULL, 0, &rep);
    memcpy(&active_s, rep.bytes + 0x20, 4);
    memcpy(&cadence, rep.bytes + 0x28, 4);
    memcpy(&first_us, rep.bytes + 0x2c, 4);
    assert(active_s == 0.0f && cadence == 0.0f && first_us == 0);

    /* 2. CONFIG_ONLY baseline does NOT emit a fake step event */
    input26_pedometer_reset();
    pedometer_state.registry_id = 0x100000222ULL;
    mock_ioctl_err = 0;
    set_snap(1u, ANNIBALE_PEDOMETER_FLAG_CONFIG_ONLY, 1000000000ULL, 0u, 120u);
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 0u && spu_post_calls == 0u);

    /* 3. First real step burst emits 64B 0xff0c/1 event + SPU FastPath post */
    set_snap(2u, ANNIBALE_PEDOMETER_FLAG_HAS_SSC_TICKS, 2000000000ULL, 3u, 123u);
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 1u && spu_post_calls == 1u);
    assert(last_event.page == 0xff0c && last_event.usage == 1u && last_event.size == 64u && last_event.builtin == 1);
    assert(last_event.ts == 2000000000ULL);
    assert(last_spu_reg_id == 0x100000222ULL && last_spu_len == 64u);
    memcpy(&count, last_event.payload + 0x04, 4);
    memcpy(&first_us, last_event.payload + 0x2c, 4);
    assert(count == 3u && first_us == 0); /* first burst has no prior step time */

    /* 4. Duplicate sequence / zero-delta step count suppressed */
    input26_pedometer_poll(fake_svc);
    set_snap(3u, 0u, 2500000000ULL, 3u, 123u);
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 1u);

    /* 5. Subsequent burst 2.0 s later with +4 steps computes real 2.0 Hz cadence & firstStepDeltaUs */
    set_snap(4u, 0u, 4000000000ULL, 7u, 127u);
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 2u);
    memcpy(&count, last_event.payload + 0x04, 4);
    memcpy(&cadence, last_event.payload + 0x28, 4);
    memcpy(&first_us, last_event.payload + 0x2c, 4);
    assert(count == 7u && fabsf(cadence - 2.0f) < 0.001f && first_us == 2000000);

    /* 6. ReportInterval=0 pauses; positive ReportInterval throttles without losing steps */
    input26_pedometer_set_report_interval(0);
    set_snap(5u, 0u, 5000000000ULL, 10u, 130u);
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 2u);

    input26_pedometer_set_report_interval(500000);
    mock_now_us_val = 20000000ULL;
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 3u);
    set_snap(6u, 0u, 5200000000ULL, 12u, 132u);
    mock_now_us_val = 20100000ULL; /* throttled */
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 3u);
    mock_now_us_val = 20600000ULL; /* due -> emits accumulated 12 steps */
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 4u);
    memcpy(&count, last_event.payload + 0x04, 4);
    assert(count == 12u);

    /* 7. Rebased step suppresses stale dt_us across ADSP restart */
    input26_pedometer_set_report_interval(-1);
    set_snap(7u, ANNIBALE_PEDOMETER_FLAG_REBASED, 6000000000ULL, 14u, 2u);
    input26_pedometer_poll(fake_svc);
    assert(dispatch_calls == 5u);
    memcpy(&count, last_event.payload + 0x04, 4);
    memcpy(&first_us, last_event.payload + 0x2c, 4);
    assert(count == 14u && first_us == 0);

    /* 8. ENXIO closes and reopens fd; EAGAIN is quiet; ENOTTY permanently disables without retry spam */
    int opens_before = mock_open_calls, closes_before = mock_close_calls;
    mock_ioctl_err = EAGAIN;
    input26_pedometer_poll(fake_svc);
    assert(mock_close_calls == closes_before);
    mock_ioctl_err = ENXIO;
    input26_pedometer_poll(fake_svc);
    assert(mock_close_calls == closes_before + 1);
    mock_ioctl_err = ENOTTY;
    unsigned calls_before_enotty = pedo_ioctl_calls;
    input26_pedometer_poll(fake_svc);
    assert(mock_open_calls == opens_before + 1);
    assert(pedometer_state.disabled && pedo_ioctl_calls == calls_before_enotty + 1u);
    input26_pedometer_poll(fake_svc);
    assert(pedo_ioctl_calls == calls_before_enotty + 1u);

    input26_pedometer_reset();
    puts("PASS: input26_pedometer 23G90 64B StepCountUpdate layout, cadence, rebase & gating (ASan+UBSan)");
    return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="input26-pedometer-") as td:
        src = Path(td) / "test_input26_pedometer.c"
        exe = Path(td) / "test_input26_pedometer"
        src.write_text(HARNESS)
        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
             "-I", str(SOURCE), "-fsanitize=address,undefined",
             "-framework", "CoreFoundation", str(src), "-o", str(exe)],
            check=True,
        )
        return subprocess.run([str(exe)]).returncode


if __name__ == "__main__":
    sys.exit(main())
