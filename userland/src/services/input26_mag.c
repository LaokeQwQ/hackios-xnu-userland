/* Magnetometer bridge for the annibale SSC snapshot, with online hard-iron fallback. */
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach_time.h>
#include <math.h>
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

/* Online hard-iron 4-parameter linear least-squares sphere fit (active only when kernel ssc_status == 0). */
#define MAG_FIT_MAX_SAMPLES     64u
#define MAG_FIT_MIN_SAMPLES     12u
#define MAG_FIT_MIN_DIST_UT     8.0
#define MAG_FIT_MIN_SPAN_UT     25.0
#define MAG_FIT_MIN_RADIUS_UT   15.0
#define MAG_FIT_MAX_RADIUS_UT   85.0
#define MAG_FIT_MAX_BIAS_UT     500.0
#define MAG_FIT_MAX_REL_RMS     0.15

struct mag_hard_iron_state {
	double samples[MAG_FIT_MAX_SAMPLES][3];
	uint32_t count;
	uint32_t next_slot;
	double bias[3];
	double radius;
	bool valid;
};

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
static struct mag_hard_iron_state hard_iron;
static _Atomic int64_t mag_report_interval_us = -1;
static _Atomic uint64_t mag_last_dispatch_us;
static pthread_once_t mag_timebase_once = PTHREAD_ONCE_INIT;
static mach_timebase_info_data_t mag_timebase;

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

static void
mag_hard_iron_reset(struct mag_hard_iron_state *st)
{
	memset(st, 0, sizeof(*st));
}

static bool
mag_solve_4x4(double a[4][4], double b[4], double x[4])
{
	for (unsigned col = 0; col < 4u; col++) {
		unsigned pivot = col;
		double best = fabs(a[col][col]);
		for (unsigned row = col + 1u; row < 4u; row++) {
			double v = fabs(a[row][col]);
			if (v > best) {
				best = v;
				pivot = row;
			}
		}
		if (!(best > 1.0e-9) || !isfinite(best)) {
			return false;
		}
		if (pivot != col) {
			for (unsigned j = col; j < 4u; j++) {
				double tmp = a[col][j];
				a[col][j] = a[pivot][j];
				a[pivot][j] = tmp;
			}
			double tb = b[col];
			b[col] = b[pivot];
			b[pivot] = tb;
		}
		double inv = 1.0 / a[col][col];
		for (unsigned row = col + 1u; row < 4u; row++) {
			double factor = a[row][col] * inv;
			for (unsigned j = col; j < 4u; j++) {
				a[row][j] -= factor * a[col][j];
			}
			b[row] -= factor * b[col];
		}
	}
	for (int row = 3; row >= 0; row--) {
		double sum = b[row];
		for (unsigned j = (unsigned)row + 1u; j < 4u; j++) {
			sum -= a[row][j] * x[j];
		}
		x[row] = sum / a[row][row];
		if (!isfinite(x[row])) {
			return false;
		}
	}
	return true;
}

/* Attempt 4-parameter linear least-squares sphere fit: 2*x*bx + 2*y*by + 2*z*bz + c = x^2 + y^2 + z^2. */
static bool
mag_hard_iron_try_fit(struct mag_hard_iron_state *st)
{
	if (st->count < MAG_FIT_MIN_SAMPLES) {
		return false;
	}
	double lo[3] = { st->samples[0][0], st->samples[0][1], st->samples[0][2] };
	double hi[3] = { lo[0], lo[1], lo[2] };
	double ata[4][4] = { { 0 } };
	double atb[4] = { 0 };
	for (uint32_t i = 0; i < st->count; i++) {
		double sx = st->samples[i][0], sy = st->samples[i][1], sz = st->samples[i][2];
		if (sx < lo[0]) lo[0] = sx;
		if (sx > hi[0]) hi[0] = sx;
		if (sy < lo[1]) lo[1] = sy;
		if (sy > hi[1]) hi[1] = sy;
		if (sz < lo[2]) lo[2] = sz;
		if (sz > hi[2]) hi[2] = sz;
		double row[4] = { 2.0 * sx, 2.0 * sy, 2.0 * sz, 1.0 };
		double rhs = sx * sx + sy * sy + sz * sz;
		for (unsigned r = 0; r < 4u; r++) {
			atb[r] += row[r] * rhs;
			for (unsigned c = 0; c < 4u; c++) {
				ata[r][c] += row[r] * row[c];
			}
		}
	}
	for (unsigned k = 0; k < 3u; k++) {
		if (hi[k] - lo[k] < MAG_FIT_MIN_SPAN_UT) {
			return false;
		}
	}
	double sol[4] = { 0 };
	if (!mag_solve_4x4(ata, atb, sol)) {
		return false;
	}
	double r2 = sol[0] * sol[0] + sol[1] * sol[1] + sol[2] * sol[2] + sol[3];
	if (!(r2 > 0.0) || !isfinite(r2)) {
		return false;
	}
	double radius = sqrt(r2);
	if (radius < MAG_FIT_MIN_RADIUS_UT || radius > MAG_FIT_MAX_RADIUS_UT) {
		return false;
	}
	for (unsigned k = 0; k < 3u; k++) {
		if (fabs(sol[k]) > MAG_FIT_MAX_BIAS_UT) {
			return false;
		}
	}
	double sq_err = 0.0;
	for (uint32_t i = 0; i < st->count; i++) {
		double dx = st->samples[i][0] - sol[0];
		double dy = st->samples[i][1] - sol[1];
		double dz = st->samples[i][2] - sol[2];
		double diff = sqrt(dx * dx + dy * dy + dz * dz) - radius;
		sq_err += diff * diff;
	}
	double rms = sqrt(sq_err / (double)st->count);
	if (!isfinite(rms) || rms > MAG_FIT_MAX_REL_RMS * radius) {
		return false;
	}
	st->bias[0] = sol[0];
	st->bias[1] = sol[1];
	st->bias[2] = sol[2];
	st->radius = radius;
	st->valid = true;
	return true;
}

static void
mag_hard_iron_observe(struct mag_hard_iron_state *st, double x, double y, double z)
{
	if (!isfinite(x) || !isfinite(y) || !isfinite(z)) {
		return;
	}
	if (fabs(x) > 2000.0 || fabs(y) > 2000.0 || fabs(z) > 2000.0) {
		return;
	}
	const double min_d2 = MAG_FIT_MIN_DIST_UT * MAG_FIT_MIN_DIST_UT;
	for (uint32_t i = 0; i < st->count; i++) {
		double dx = x - st->samples[i][0];
		double dy = y - st->samples[i][1];
		double dz = z - st->samples[i][2];
		if (dx * dx + dy * dy + dz * dz < min_d2) {
			return;
		}
	}
	uint32_t slot = st->count < MAG_FIT_MAX_SAMPLES ? st->count++ : (st->next_slot++ % MAG_FIT_MAX_SAMPLES);
	st->samples[slot][0] = x;
	st->samples[slot][1] = y;
	st->samples[slot][2] = z;
	if (st->count >= MAG_FIT_MIN_SAMPLES) {
		(void)mag_hard_iron_try_fit(st);
	}
}

/* Calibrate a raw sample when kernel ADSP mag_cal is inactive (ssc_status == 0); bypass otherwise. */
static void
mag_calibrate_xyz(struct mag_hard_iron_state *st, const struct annibale_motion_snapshot_v2 *sample,
    double out[3], bool update_fit)
{
	double x = sample->sample.xyz_milli[0] / 1000.0;
	double y = sample->sample.xyz_milli[1] / 1000.0;
	double z = sample->sample.xyz_milli[2] / 1000.0;

	if (sample->sample.ssc_status == 0) {
		if (update_fit) {
			bool was_valid = st->valid;
			mag_hard_iron_observe(st, x, y, z);
			if (!was_valid && st->valid) {
				say("input26: mag hard-iron fallback locked r=%.1f uT (n=%u)\n",
				    st->radius, st->count);
			}
		}
		if (st->valid) {
			x -= st->bias[0];
			y -= st->bias[1];
			z -= st->bias[2];
		}
	}
	out[0] = x;
	out[1] = y;
	out[2] = z;
}

static IOHIDEventRef
create_mag_event(uint64_t ts, const double xyz[3])
{
	IOHIDEventRef event = IOHIDEventCreateCompassEvent(NULL, ts, xyz[0], xyz[1], xyz[2], 0);
	if (event) {
		IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	}
	return event;
}

static void
mag_init_timebase(void)
{
	mach_timebase_info(&mag_timebase);
	if (mag_timebase.denom == 0) {
		mag_timebase.numer = 1;
		mag_timebase.denom = 1;
	}
}

static uint64_t
mag_now_us(void)
{
	pthread_once(&mag_timebase_once, mag_init_timebase);
	__uint128_t ns = (__uint128_t)mach_absolute_time() * mag_timebase.numer / mag_timebase.denom;
	return (uint64_t)(ns / 1000u);
}

static bool
mag_dispatch_due(uint64_t now_us)
{
	int64_t interval = atomic_load(&mag_report_interval_us);
	if (interval == 0) {
		return false;
	}
	if (interval < 0) {
		return true;
	}
	uint64_t last = atomic_load(&mag_last_dispatch_us);
	if (last != 0 && now_us >= last && now_us - last < (uint64_t)interval) {
		return false;
	}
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
	uint64_t ts = 0;
	double xyz[3] = { 0, 0, 0 };
	bool valid;
	pthread_mutex_lock(&mag_lock);
	valid = cached_valid;
	if (valid) {
		ts = cached.sample.received_at;
		mag_calibrate_xyz(&hard_iron, &cached, xyz, false);
	}
	pthread_mutex_unlock(&mag_lock);
	return valid ? create_mag_event(ts, xyz) : NULL;
}

/* Called only on the sensor queue. ENOTTY disables this channel for
 * this boot. A restarted service may reuse its first sequence number. */
bool
input26_mag_poll(void)
{
	static int fd = -1;
	if (fd < 0) {
		fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
		if (fd < 0) return true;
	}
	struct annibale_motion_snapshot_v2 sample = { 0 };
	int error = ioctl(fd, ANNIBALE_SENSORS_GET_MAG_V2, &sample) == 0 ? 0 : errno;
	if (error == EINTR) return true;
	bool reset = error == ENOTTY || error == EBADF || error == ENXIO || error == ENODEV;
	bool fresh = !error && sample.sample.received_at;
	for (unsigned i = 0; fresh && i < 3u; i++) {
		if (sample.sample.xyz_milli[i] == INT32_MIN || sample.sample.xyz_milli[i] == INT32_MAX) {
			return true;
		}
	}
	double xyz[3] = { 0, 0, 0 };
	pthread_mutex_lock(&mag_lock);
	bool changed = fresh && (!cached_valid || sample.sample.sequence != cached.sample.sequence ||
	    sample.sample.received_at != cached.sample.received_at);
	if (reset) mag_hard_iron_reset(&hard_iron);
	if (changed) {
		cached = sample;
		mag_calibrate_xyz(&hard_iron, &sample, xyz, true);
	}
	cached_valid = fresh;
	pthread_mutex_unlock(&mag_lock);

	if (!fresh) {
		atomic_store(&mag_last_dispatch_us, 0);
		if (reset) {
			if (error != EBADF) close(fd);
			fd = -1;
		}
		if (error == ENOTTY) say("input26: magnetometer diagnostics disabled\n");
		return error != ENOTTY;
	}
	if (!changed) return true;
	bool sent = false;
	uint64_t now = mag_now_us();
	if (mag_service && mag_dispatch_due(now)) {
		IOHIDEventRef event = create_mag_event(sample.sample.received_at, xyz);
		if (event) {
			sent = IOHIDVirtualServiceClientDispatchEvent(mag_service, event);
			if (sent) {
				atomic_store(&mag_last_dispatch_us, now);
			}
			CFRelease(event);
		}
	}
	if (sample.sample.sequence <= 3u || (sample.sample.sequence % 300u) == 0u) {
		say("input26: motion mag seq=%u xyz=%.2f,%.2f,%.2f status=%llu sent=%d\n",
		    sample.sample.sequence, xyz[0], xyz[1], xyz[2],
		    (unsigned long long)sample.sample.ssc_status, sent);
	}
	return true;
}

extern CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef service);
extern void input26_bind_spu_id(uint64_t registry_id, const char *name);

void
input26_mag_start(IOHIDEventSystemClientRef client)
{
	atomic_store(&mag_report_interval_us, -1);
	atomic_store(&mag_last_dispatch_us, 0);
	pthread_mutex_lock(&mag_lock);
	cached_valid = false;
	mag_hard_iron_reset(&hard_iron);
	pthread_mutex_unlock(&mag_lock);
	mag_service = make_service_ext(client, "Annibale magnetometer",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_MAG, false, false);
	if (mag_service) {
		CFTypeRef value = IOHIDServiceClientGetRegistryID(mag_service);
		long long registry_id = 0;
		if (value && CFGetTypeID(value) == CFNumberGetTypeID() &&
		    CFNumberGetValue((CFNumberRef)value, kCFNumberLongLongType, &registry_id) &&
		    registry_id > 0) {
			input26_bind_spu_id((uint64_t)registry_id, "magnetometer actual");
		}
	}
	say("input26: motion mag service=%p\n", (void *)mag_service);
}
