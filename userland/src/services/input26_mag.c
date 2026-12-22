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
static pthread_mutex_t mag_lock = PTHREAD_MUTEX_INITIALIZER;
static struct annibale_motion_snapshot_v2 cached;
static bool cached_valid;
static _Atomic int64_t mag_report_interval_us = -1;
static uint64_t mag_last_dispatch_us; /* serial sensor queue only */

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
	return !mag_last_dispatch_us || now - mag_last_dispatch_us >= (uint64_t)interval;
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

static bool
poll_mag(void)
{
	static int fd = -1;
	if (fd < 0) {
		fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
		if (fd < 0) return true;
	}
	struct annibale_motion_snapshot_v2 sample = { 0 };
	int error = ioctl(fd, ANNIBALE_SENSORS_GET_MAG_V2, &sample) == 0 ? 0 : errno;
	if (error == EINTR) return true;
	bool fresh = !error && sample.sample.received_at;
	pthread_mutex_lock(&mag_lock);
	bool changed = fresh && (!cached_valid || sample.sample.sequence != cached.sample.sequence ||
	    sample.sample.received_at != cached.sample.received_at);
	if (changed) cached = sample;
	cached_valid = fresh;
	pthread_mutex_unlock(&mag_lock);

	if (!fresh) {
		mag_last_dispatch_us = 0;
		if (error == ENOTTY || error == EBADF || error == ENXIO) {
			close(fd);
			fd = -1;
		}
		if (error == ENOTTY) say("input26: magnetometer diagnostics disabled\n");
		return error != ENOTTY;
	}
	if (!changed || !mag_service || !mag_dispatch_due()) return true;
	IOHIDEventRef event = create_mag_event(&sample);
	if (event) {
		bool sent = IOHIDVirtualServiceClientDispatchEvent(mag_service, event);
		if (sent) mag_last_dispatch_us = mag_now_us();
		CFRelease(event);
		if (sample.sample.sequence <= 3u || (sample.sample.sequence % 300u) == 0u) {
			say("input26: motion mag seq=%u xyz=%d,%d,%d sent=%d\n", sample.sample.sequence,
			    sample.sample.xyz_milli[0], sample.sample.xyz_milli[1],
			    sample.sample.xyz_milli[2], sent);
		}
	}
	return true;
}

void
input26_mag_start(IOHIDEventSystemClientRef client, dispatch_queue_t queue)
{
	mag_service = make_service_ext(client, "Annibale magnetometer",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_MAG, false, false);
	if (!mag_service) return;
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
	if (!timer) {
		return;
	}
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC),
	    50 * NSEC_PER_MSEC, 5 * NSEC_PER_MSEC);
	dispatch_source_set_event_handler(timer, ^{
		if (!poll_mag()) {
			dispatch_source_cancel(timer);
			dispatch_release(timer);
		}
	});
	dispatch_resume(timer);
	say("input26: motion mag service=%p\n", (void *)mag_service);
}
