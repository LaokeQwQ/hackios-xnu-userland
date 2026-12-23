/* Magnetometer bridge for the annibale SSC snapshot. */
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

struct annibale_motion_snapshot_v1 {
	uint64_t received_at;
	uint64_t ssc_status;
	uint32_t sequence;
	int32_t xyz_milli[3];
};
struct annibale_motion_snapshot_v2 {
	struct annibale_motion_snapshot_v1 sample;
	uint64_t ssc_ticks;
	uint64_t flags;
};
#define ANNIBALE_SENSORS_GET_MAG_V2 _IOR('S', 8, struct annibale_motion_snapshot_v2)
#define ANNIBALE_SENSORS_DEVICE "/dev/annibale-sensors"
#define HID_PAGE_APPLE_VENDOR 0xff00
#define HID_USAGE_APPLE_MAG 0x000a
#define HID_EVENT_TYPE_MAG 21
#define FIELD_IS_BUILT_IN 0x4

extern IOHIDServiceClientRef make_service_ext(IOHIDEventSystemClientRef client, const char *product,
    int page, int usage, bool display, bool require_open);
extern Boolean IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef service, IOHIDEventRef event);
extern IOHIDEventRef IOHIDEventCreateCompassEvent(CFAllocatorRef allocator, uint64_t time,
    double x, double y, double z, uint32_t options);
extern void IOHIDEventSetIntegerValue(IOHIDEventRef event, uint32_t field, CFIndex value);

static IOHIDServiceClientRef mag_service;
static uint32_t last_sequence;
static pthread_mutex_t mag_lock = PTHREAD_MUTEX_INITIALIZER;
static struct annibale_motion_snapshot_v2 cached;
static bool cached_valid;
static _Atomic int64_t mag_report_interval_us = -1;
static _Atomic uint64_t mag_last_dispatch_us;

static void
say(const char *format, ...)
{
	char line[256];
	va_list args;
	va_start(args, format);
	int n = vsnprintf(line, sizeof(line), format, args);
	va_end(args);
	if (n > 0) write(STDERR_FILENO, line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
}

static IOHIDEventRef
create_mag_event(const struct annibale_motion_snapshot_v2 *sample)
{
	IOHIDEventRef event = IOHIDEventCreateCompassEvent(NULL, sample->sample.received_at,
	    sample->sample.xyz_milli[0] / 1000.0,
	    sample->sample.xyz_milli[1] / 1000.0,
	    sample->sample.xyz_milli[2] / 1000.0, 0);
	if (event) {
		IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	}
	return event;
}

static uint64_t
mag_now_us(void)
{
	static mach_timebase_info_data_t base;
	if (base.denom == 0) {
		mach_timebase_info(&base);
	}
	return mach_absolute_time() * base.numer / base.denom / 1000;
}

static bool
mag_dispatch_due(void)
{
	int64_t interval = atomic_load(&mag_report_interval_us);
	if (interval == 0) {
		return false;
	}
	if (interval < 0) {
		return true;
	}
	uint64_t now = mag_now_us();
	uint64_t last = atomic_load(&mag_last_dispatch_us);
	if (now - last < (uint64_t)interval) {
		return false;
	}
	atomic_store(&mag_last_dispatch_us, now);
	return true;
}

void
input26_mag_set_report_interval(int64_t interval)
{
	atomic_store(&mag_report_interval_us, interval);
}

IOHIDEventRef
input26_mag_copy_event(uint32_t type)
{
	if (type != HID_EVENT_TYPE_MAG) {
		return NULL;
	}
	struct annibale_motion_snapshot_v2 sample;
	bool valid;
	pthread_mutex_lock(&mag_lock);
	sample = cached;
	valid = cached_valid;
	pthread_mutex_unlock(&mag_lock);
	return valid ? create_mag_event(&sample) : NULL;
}

void
input26_mag_poll(void)
{
	static int fd = -1;
	static bool said_missing;
	if (fd < 0) {
		fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
	}
	if (fd < 0) {
		return;
	}
	struct annibale_motion_snapshot_v2 sample = { 0 };
	int error = ioctl(fd, ANNIBALE_SENSORS_GET_MAG_V2, &sample);
	if (error != 0) {
		if (errno == ENOTTY && !said_missing) {
			say("input26: magnetometer diagnostics disabled\n");
			said_missing = true;
		}
		return;
	}
	if (!sample.sample.received_at || sample.sample.sequence == last_sequence) {
		return;
	}
	last_sequence = sample.sample.sequence;
	pthread_mutex_lock(&mag_lock);
	cached = sample;
	cached_valid = true;
	pthread_mutex_unlock(&mag_lock);
	bool sent = false;
	if (mag_service && mag_dispatch_due()) {
		IOHIDEventRef event = create_mag_event(&sample);
		if (event) {
			sent = IOHIDVirtualServiceClientDispatchEvent(mag_service, event);
			CFRelease(event);
		}
	}
	if (last_sequence <= 3u || (last_sequence % 300u) == 0u) {
		say("input26: motion mag seq=%u xyz=%d,%d,%d sent=%d\n", sample.sample.sequence,
		    sample.sample.xyz_milli[0], sample.sample.xyz_milli[1],
		    sample.sample.xyz_milli[2], sent);
	}
}

void
input26_mag_start(IOHIDEventSystemClientRef client)
{
	atomic_store(&mag_report_interval_us, -1);
	atomic_store(&mag_last_dispatch_us, 0);
	mag_service = make_service_ext(client, "Annibale magnetometer",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_MAG, false, false);
	say("input26: motion mag service=%p\n", (void *)mag_service);
}
