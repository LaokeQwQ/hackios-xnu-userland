#!/usr/bin/env python3
"""Exercise input26's registration, one poll, dispatch and copyEvent on Darwin."""
from pathlib import Path
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services"
CHECK = r'''
#include <assert.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <mach/mach_time.h>

static int fixture_open(const char *, int, ...);
static int fixture_ioctl(int, unsigned long, ...);
static ssize_t fixture_pread(int, void *, size_t, off_t);
static int fixture_sysctl(const char *, void *, size_t *, void *, size_t);
#define open fixture_open
#define ioctl fixture_ioctl
#define pread fixture_pread
#define sysctlbyname fixture_sysctl
#define main input26_main
#include "input26_service.c"
#undef main
#undef open
#undef ioctl
#undef pread
#undef sysctlbyname
CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef service) {
    (void)service;
    return NULL;
}

struct wire_state {
    struct annibale_sensor_sample sample;
    uint64_t als_time, prox_time;
};
_Static_assert(sizeof(struct wire_state) == 48, "environment ioctl ABI");
static struct wire_state wire;
static struct annibale_environment_snapshot_v2 wire2;
static int ioctl_error, legacy_read, sys_lux = -1, sys_prox = -1;
static unsigned preads, sysctls, prox_modes, touch_modes;
static uint32_t told_prox_mode, told_touch_mode;

static int fixture_open(const char *path, int flags, ...) {
    assert((flags & O_ACCMODE) == O_RDONLY);
    if (strcmp(path, ANNIBALE_TOUCH_DEVICE) == 0) return 9;
    assert(strcmp(path, ANNIBALE_SENSORS_DEVICE) == 0);
    return 8;
}
static int fixture_ioctl(int fd, unsigned long op, ...) {
    assert(fd == (op == ANNIBALE_TOUCH_SET_MODE ? 9 : 8));
    if (ioctl_error) {
        errno = ioctl_error;
        return -1;
    }
    va_list args;
    va_start(args, op);
    if (op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V2) {
        memcpy(&wire2.front, &wire, sizeof(wire));
        memcpy(va_arg(args, void *), &wire2, sizeof(wire2));
    } else if (op == ANNIBALE_SENSORS_PROX_MODE) {
        told_prox_mode = *va_arg(args, uint32_t *);
        prox_modes++;
    } else if (op == ANNIBALE_TOUCH_SET_MODE) {
        told_touch_mode = *va_arg(args, uint32_t *);
        touch_modes++;
    } else {
        assert(op == ANNIBALE_SENSORS_GET_ENVIRONMENT_V1);
        memcpy(va_arg(args, void *), &wire, sizeof(wire));
    }
    va_end(args);
    return 0;
}
static ssize_t fixture_pread(int fd, void *out, size_t size, off_t offset) {
    assert(fd == 8 && size == sizeof(wire.sample) && offset == 0);
    ++preads;
    if (!legacy_read) {
        errno = EIO;
        return -1;
    }
    memcpy(out, &wire.sample, size);
    return (ssize_t)size;
}
static int fixture_sysctl(const char *name, void *out, size_t *len, void *in, size_t n) {
    assert(!in && !n && *len == sizeof(int));
    int value;
    if (strcmp(name, "kern.annibale.prox_near") == 0) {
        value = sys_prox;
    } else {
        assert(strcmp(name, "kern.annibale.als_lux") == 0);
        value = sys_lux;
    }
    ++sysctls;
    if (value < 0) {
        errno = ENOENT;
        return -1;
    }
    memcpy(out, &value, sizeof(value));
    return 0;
}

struct payload {
    uint64_t at;
    uint32_t kind, value;
};
static IOHIDEventRef event(uint64_t at, uint32_t kind, uint32_t value) {
    struct payload p = {at, kind, value};
    return (IOHIDEventRef)CFDataCreate(NULL, (const UInt8 *)&p, sizeof(p));
}
IOHIDEventRef IOHIDEventCreateAmbientLightSensorEvent(CFAllocatorRef a, uint64_t ts,
    uint32_t level, uint32_t options) {
    return event(ts, HID_EVENT_TYPE_ALS, level);
}
IOHIDEventRef IOHIDEventCreateProximtyEvent(CFAllocatorRef a, uint64_t ts,
    uint32_t mask, uint32_t options) {
    return event(ts, HID_EVENT_TYPE_PROXIMITY, mask);
}
void IOHIDEventSetIntegerValue(IOHIDEventRef ev, uint32_t field, CFIndex value) {}
void IOHIDEventSetFloatValue(IOHIDEventRef ev, uint32_t field, double value) {}
static struct payload unpack(IOHIDEventRef e) {
    assert(e && CFDataGetLength((CFDataRef)e) == sizeof(struct payload));
    struct payload p;
    CFDataGetBytes((CFDataRef)e, CFRangeMake(0, sizeof(p)), (UInt8 *)&p);
    return p;
}

struct service_capture {
    const struct virtual_service_callbacks *callbacks;
    void *target, *refcon;
    IOHIDServiceClientRef service;
    unsigned deliveries;
    uint32_t values[8];
    struct payload last;
};
static struct service_capture light, proximity, screen;
IOHIDServiceClientRef IOHIDVirtualServiceClientCreateWithCallbacks(IOHIDEventSystemClientRef c,
    CFDictionaryRef attrs, const struct virtual_service_callbacks *cb, void *target, void *ctx) {
    CFStringRef product = CFDictionaryGetValue(attrs, CFSTR("Product"));
    struct service_capture *s;
    if (CFEqual(product, CFSTR("Annibale ambient light sensor"))) {
        s = &light;
    } else if (CFEqual(product, CFSTR("Annibale proximity sensor"))) {
        s = &proximity;
    } else {
        assert(CFEqual(product, CFSTR("Annibale touch screen")));
        s = &screen;
    }
    s->callbacks = cb;
    s->target = target;
    s->refcon = ctx;
    s->service = (IOHIDServiceClientRef)s;
    cb->setProperty(target, ctx, s->service, CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue);
    return s->service;
}
Boolean IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef service, IOHIDEventRef ev) {
    struct service_capture *s = (struct service_capture *)service;
    assert(s == &proximity || s == &light);
    s->last = unpack(ev);
    assert(s->last.kind == (s == &light ? HID_EVENT_TYPE_ALS : HID_EVENT_TYPE_PROXIMITY));
    s->values[s->deliveries % 8] = s->last.value;
    ++s->deliveries;
    return true;
}
static IOHIDEventRef copy(const struct service_capture *s, uint32_t type) {
    return s->callbacks->copyEvent(s->target, s->refcon, s->service, type, NULL, 0);
}
static void check_value(const struct service_capture *s, uint32_t kind, uint64_t at, uint32_t value) {
    IOHIDEventRef ev = copy(s, kind);
    struct payload p = unpack(ev);
    assert(p.kind == kind && p.value == value && p.at == at);
    CFRelease(ev);
}
static void poll(void) {
    poll_environment((IOHIDEventSystemClientRef)CFSTR("client"), proximity.service);
}

static void test_snapshot(void) {
    assert(!copy(&proximity, HID_EVENT_TYPE_PROXIMITY));
    wire.sample.timestamp = 90;
    wire.sample.source_flags = 1;
    poll();
    assert(!light.service && !proximity.deliveries && !copy(&proximity, HID_EVENT_TYPE_PROXIMITY));
    wire.prox_time = 101;
    poll();
    assert(proximity.deliveries == 1 && proximity.last.at == 101 && !proximity.last.value);
    assert(!light.service);
    check_value(&proximity, HID_EVENT_TYPE_PROXIMITY, 101, 0);
    wire.als_time = 104;
    wire.sample.source_flags = SENSOR_SRC_ADSP_SSC;
    poll();
    assert(light.service && light.deliveries == 1 && light.last.at == 104 && !light.last.value);
    check_value(&light, HID_EVENT_TYPE_ALS, 104, 0);
    assert(!copy(&proximity, HID_EVENT_TYPE_ALS) && !copy(&light, HID_EVENT_TYPE_PROXIMITY));
    assert(!copy(&screen, HID_EVENT_TYPE_ALS) && !copy(&screen, HID_EVENT_TYPE_PROXIMITY));

    wire.prox_time = 107;
    poll();
    assert(proximity.deliveries == 1 && light.deliveries == 1);
    check_value(&proximity, HID_EVENT_TYPE_PROXIMITY, 107, 0);
    check_value(&light, HID_EVENT_TYPE_ALS, 104, 0);
    wire.prox_time = 0;
    poll();
    assert(!copy(&proximity, HID_EVENT_TYPE_PROXIMITY));
    check_value(&light, HID_EVENT_TYPE_ALS, 104, 0);
    wire.prox_time = 111;
    wire.als_time = 0;
    poll();
    assert(proximity.deliveries == 2 && proximity.last.at == 111);
    assert(!copy(&light, HID_EVENT_TYPE_ALS));
    wire.als_time = 115;
    poll();
    assert(light.deliveries == 2 && light.last.at == 115);
    assert(!preads && !sysctls);
}

static void test_legacy(void) {
    ioctl_error = EIO;
    sys_prox = 1;
    poll();
    assert(!preads && !sysctls && !proximity.deliveries);

    ioctl_error = ENOTTY;
    sys_prox = -1;
    sys_lux = 77;
    poll();
    assert(!light.service && !proximity.deliveries);
    sys_prox = 1;
    poll();
    assert(proximity.deliveries == 1 && proximity.last.value == PROXIMITY_MASK_NEAR);
    legacy_read = 1;
    wire.sample.timestamp = 200;
    wire.sample.source_flags = SENSOR_SRC_ADSP_SSC;
    wire.sample.als_lux = 19;
    wire.sample.prox_near = 1;
    poll();
    assert(light.deliveries == 1 && light.last.value == 19 && light.last.at == 200);
    check_value(&proximity, HID_EVENT_TYPE_PROXIMITY, 200, PROXIMITY_MASK_NEAR);
    legacy_read = 0;
    sys_lux = 22;
    sys_prox = -1;
    poll();
    assert(light.deliveries == 2 && light.last.value == 22 && light.last.at != 0);
    check_value(&proximity, HID_EVENT_TYPE_PROXIMITY, 200, PROXIMITY_MASK_NEAR);
    uint64_t light_time = light.last.at;
    sys_lux = -1;
    sys_prox = 0;
    poll();
    assert(proximity.deliveries == 2 && proximity.last.value == 0);
    check_value(&light, HID_EVENT_TYPE_ALS, light_time, 22);
}

static void set_prox_mode(int mode) {
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &mode);
    assert(number && proximity.callbacks);
    assert(proximity.callbacks->setProperty(proximity.target, proximity.refcon, proximity.service,
        CFSTR("DetectionMode"), number));
    CFRelease(number);
}

static void set_touch_mode(int mode) {
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &mode);
    assert(number && proximity.callbacks->setProperty(proximity.target, proximity.refcon, proximity.service,
        CFSTR("TouchDetectionMode"), number));
    CFRelease(number);
}

/* The kernel hears each change once, and the reader judges a touch by the same number. */
static void test_touch_mode(void) {
    set_touch_mode(0x1);
    assert(touch_modes == 1 && told_touch_mode == 0x1);
    set_touch_mode(0x1fe);
    set_touch_mode(0x1fe);
    assert(touch_modes == 2 && told_touch_mode == 0x1fe && (touch_mode & 0xff) == ANNIBALE_TOUCH_MODE_TAP);
    set_touch_mode(0xff);
    assert(touch_modes == 3 && told_touch_mode == 0xff);
}

static void test_mode(void) {
    wire.prox_time = 301;
    wire.sample.prox_near = 0;
    poll();
    assert(proximity.deliveries == 1 && proximity.last.value == 0);

    wire.prox_time = 302;
    wire.sample.prox_near = 1;
    poll();
    assert(proximity.deliveries == 2 && proximity.last.value == PROXIMITY_MASK_NEAR);

    set_prox_mode(0);
    assert(prox_modes == 1 && told_prox_mode == 0);     /* the kernel lets the sensor rest */
    wire.prox_time = 303;
    wire.sample.prox_near = 0;
    poll();
    assert(proximity.deliveries == 2);
    assert(!copy(&proximity, HID_EVENT_TYPE_PROXIMITY));

    set_prox_mode(0);
    set_prox_mode(2);
    assert(prox_modes == 2 && told_prox_mode == 2);
    poll();
    assert(proximity.deliveries == 3 && proximity.last.at == 303 && proximity.last.value == 0);
    check_value(&proximity, HID_EVENT_TYPE_PROXIMITY, 303, 0);

    /* A nonzero-to-nonzero mode change republishes the current state without a sensor edge. */
    set_prox_mode(12);
    poll();
    assert(proximity.deliveries == 4 && proximity.last.at == 303);
}

static void test_edges(void) {
    wire2.generation = 7;
    wire.prox_time = 401;
    wire.sample.prox_near = 0;
    poll();
    assert(proximity.deliveries == 1 && proximity.values[0] == 0);

    wire2.edge_count = 2;
    wire2.edges[0] = (struct annibale_environment_edge_v1){402, 0, 1};
    wire2.edges[1] = (struct annibale_environment_edge_v1){403, 1, 0};
    wire.prox_time = 403;
    wire.sample.prox_near = 0;
    poll();
    assert(proximity.deliveries == 3);
    assert(proximity.values[0] == 0 && proximity.values[1] == PROXIMITY_MASK_NEAR &&
        proximity.values[2] == 0);

    poll();
    assert(proximity.deliveries == 3);

    wire2.edge_count = 3;
    wire2.edges[2] = (struct annibale_environment_edge_v1){405, 2, 1};
    wire.prox_time = 405;
    wire.sample.prox_near = 1;
    poll();
    assert(proximity.deliveries == 4 && proximity.values[3] == PROXIMITY_MASK_NEAR);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    IOHIDEventSystemClientRef client = (IOHIDEventSystemClientRef)CFSTR("client");
    make_service(client, "Annibale touch screen", HID_PAGE_DIGITIZER, HID_USAGE_TOUCH_SCREEN, true);
    make_service_ext(client, "Annibale proximity sensor", HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_PROXIMITY, false, false);
    if (strcmp(argv[1], "snapshot") == 0) {
        test_snapshot();
    } else if (strcmp(argv[1], "mode") == 0) {
        test_mode();
    } else if (strcmp(argv[1], "touch") == 0) {
        test_touch_mode();
    } else if (strcmp(argv[1], "edges") == 0) {
        test_edges();
    } else {
        test_legacy();
    }
}
'''

if sys.platform != 'darwin':
    print("SKIP: the environment event callbacks use CoreFoundation")
    sys.exit(77)

with tempfile.TemporaryDirectory(prefix="input26-environment-") as tmp:
    source = Path(tmp) / "check.c"
    binary = source.with_suffix("")
    source.write_text(CHECK)
    subprocess.run(["cc", "-Os", "-fblocks", "-I", str(SOURCE), "-Wl,-dead_strip",
                    "-Wl,-undefined,dynamic_lookup", "-framework", "CoreFoundation", "-framework",
                    "IOKit", str(SOURCE / "input26_motion_fusion.c"), str(source),
                    "-o", str(binary)], check=True)
    for scenario in ("snapshot", "legacy", "mode", "touch", "edges"):
        subprocess.run([str(binary), scenario], check=True, timeout=15)
print("PASS: per-service environment dispatch, timestamps, invalidation and legacy input")
