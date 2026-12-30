/* Motion polling and HID delivery on the sensor queue. The callback
 * queue only reads snapshots via service_copy_event in input26_service.c. */
static IOHIDServiceClientRef motion_accel_service;
static IOHIDServiceClientRef motion_gyro_service;
static IOHIDServiceClientRef motion_aux_services[8];

static void
spu_registry_id(IOHIDServiceClientRef service, uint64_t *out)
{
	CFTypeRef value = service ? IOHIDServiceClientGetRegistryID(service) : NULL;
	long long registry_id = 0;
	if (value && CFGetTypeID(value) == CFNumberGetTypeID()) {
		CFNumberGetValue((CFNumberRef)value, kCFNumberLongLongType, &registry_id);
	}
	*out = (uint64_t)registry_id;
}

static void
bind_spu_id(uint64_t registry_id, const char *name)
{
	if (registry_id == 0) {
		return;
	}
	int fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		say("input26: cannot open sensors to bind SPU %s: %s\n", name, strerror(errno));
		return;
	}
	uint64_t id = (uint64_t)registry_id;
	int result = ioctl(fd, ANNIBALE_SENSORS_SET_SPU_ID, &id);
	say("input26: SPU bind %s registryID=%llu result=%d\n", name,
	    (unsigned long long)registry_id, result);
	close(fd);
}

void
input26_bind_spu_id(uint64_t registry_id, const char *name)
{
	bind_spu_id(registry_id, name);
}

static IOHIDServiceClientRef
make_spu_motion_service(IOHIDEventSystemClientRef client, const char *product, uint16_t usage,
    uint64_t predicted_id)
{
	bind_spu_id(predicted_id, product);
	IOHIDServiceClientRef service = make_service_ext(client, product, HID_PAGE_SPU_MOTION,
	    usage, false, false);
	uint64_t actual_id = 0;
	spu_registry_id(service, &actual_id);
	if (actual_id != 0 && actual_id != predicted_id) {
		bind_spu_id(actual_id, product);
	}
	return service;
}

static IOHIDEventRef
create_motion_event(uint32_t type, uint64_t ts, double x, double y, double z)
{
	IOHIDEventRef event;
	if (type == HID_EVENT_TYPE_ACCEL) {
		event = IOHIDEventCreateAccelerometerEvent(NULL, ts, x, y, z, 0);
	} else {
		event = IOHIDEventCreateGyroEvent(NULL, ts, x, y, z, 0);
	}
	if (!event) {
		return NULL;
	}
	IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	if (type == HID_EVENT_TYPE_ACCEL) {
		IOHIDEventSetIntegerValue(event, 0xd0003, 0);
	}
	return event;
}

static IOHIDEventRef
create_orientation_event(int orientation, uint64_t ts)
{
	IOHIDEventRef event = IOHIDEventCreateDeviceOrientationEventWithUsage(NULL, ts ? ts : mach_absolute_time(),
	    0x64u + (uint32_t)orientation, 0);
	if (!event) {
		return NULL;
	}
	IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	uint64_t stamp = ts ? ts : mach_absolute_time();
	IOHIDEventRef child = IOHIDEventCreateVendorDefinedEvent(NULL, stamp, 0xff15, 2, 0,
	    (const uint8_t *)&stamp, sizeof(stamp), 0);
	if (child) {
		IOHIDEventAppendEvent(event, child, 0);
		CFRelease(child);
	}
	return event;
}

static int
orientation_from_accel(const struct annibale_motion_snapshot_v2 *sample)
{
	/* The SSC conversion saturates to int32, including INT32_MIN. */
	int64_t x = sample->sample.xyz_milli[0];
	int64_t y = sample->sample.xyz_milli[1];
	int64_t z = sample->sample.xyz_milli[2];
	int64_t ax = x < 0 ? -x : x;
	int64_t ay = y < 0 ? -y : y;
	int64_t az = z < 0 ? -z : z;

	if (az > 6500 && az > ax && az > ay) {
		return z > 0 ? 5 : 6;          /* face up / face down */
	}
	if (ax > ay) {
		return x > 0 ? 3 : 4;          /* landscape left / right */
	}
	return y >= 0 ? 1 : 2;             /* portrait / portrait upside down */
}

/*
 * Stabilize the discrete orientation only. Keep the raw accelerometer, gyro
 * and fusion channels unfiltered. A one-second HID delivery throttle alone
 * aliases axis noise into rotations and doesn't protect copyEvent at all.
 * Zero means no new confirmed pose; it cannot revalidate a stale cache.
 */
static int
orientation_update(const struct annibale_motion_snapshot_v2 *sample, int previous, int *opposite)
{
	int pending = *opposite;
	*opposite = 0;
	int64_t axis[3], norm2 = 0;
	for (unsigned i = 0; i < 3; i++) {
		int64_t v = sample->sample.xyz_milli[i];
		axis[i] = v < 0 ? -v : v;
		/* Reject clipped values before squaring them. */
		if (axis[i] > 13000) {
			return 0;
		}
		norm2 += v * v;
	}
	/* Acceleration far from gravity doesn't establish a new orientation. */
	if (norm2 < 7000 * 7000 || norm2 > 13000 * 13000) {
		return 0;
	}
	int next = orientation_from_accel(sample);
	if (!previous || next == previous) {
		return next;
	}
	/* The six codes are pairs for Y, X and Z, respectively. Require the
	 * winning axis to lead by 1 m/s^2 (~4 degrees past the diagonal). */
	unsigned winner = next <= 2 ? 1 : next <= 4 ? 0 : 2;
	for (unsigned i = 0; i < 3; i++) {
		if (i != winner && axis[winner] < axis[i] + 1000) {
			return 0;
		}
	}
	/* A direct 180-degree change without passing through another axis
	 * needs a second distinct sample. Quarter turns remain immediate. */
	if ((next - 1) / 2 == (previous - 1) / 2 && pending != next) {
		*opposite = next;
		return 0;
	}
	return next;
}

static IOHIDEventRef create_motion_event_from_sample(uint32_t type, const struct annibale_motion_snapshot_v2 *sample)
{
	double x, y, z;
	if (type == HID_EVENT_TYPE_ACCEL) {
		x = -(double)sample->sample.xyz_milli[0] / 1000.0 / 9.80665;
		y = -(double)sample->sample.xyz_milli[1] / 1000.0 / 9.80665;
		z = -(double)sample->sample.xyz_milli[2] / 1000.0 / 9.80665;
	} else {
		x = (double)sample->sample.xyz_milli[0] / 1000.0;
		y = (double)sample->sample.xyz_milli[1] / 1000.0;
		z = (double)sample->sample.xyz_milli[2] / 1000.0;
	}
	return create_motion_event(type, sample->sample.received_at, x, y, z);
}

static bool
dispatch_motion_event(IOHIDServiceClientRef service, uint32_t type,
    const struct annibale_motion_snapshot_v2 *sample)
{
	if (!motion_dispatch_due(type)) {
		return false;
	}
	IOHIDEventRef event = create_motion_event_from_sample(type, sample);
	bool sent = event && IOHIDVirtualServiceClientDispatchEvent(service, event);
	if (event) CFRelease(event);
	if (!sent) motion_last_dispatch_us[motion_index(type)] = 0;
	return sent;
}

static void
dispatch_orientation(int orientation, uint64_t ts)
{
	if (!orientation_service || orientation == last_orientation_sent) {
		return;
	}
	uint64_t now = motion_now_us();
	if (last_orientation_dispatch_us != 0 && now - last_orientation_dispatch_us < 1000000) {
		return;
	}
	IOHIDEventRef event = create_orientation_event(orientation, ts);
	if (event) {
		if (IOHIDVirtualServiceClientDispatchEvent(orientation_service, event)) {
			last_orientation_dispatch_us = now;
			last_orientation_sent = orientation;
		}
		CFRelease(event);
	}
}

/* CLSensorFusionServiceSPU::populateDeviceMotion type 3 carries the
 * initialized 6-axis motion state in a 52-byte vendor-defined payload. */
static IOHIDEventRef
create_spu6_event(const uint8_t payload[52], uint64_t ts)
{
	IOHIDEventRef event = IOHIDEventCreateVendorDefinedEvent(NULL, ts,
	    HID_PAGE_SPU_MOTION, 5, 0, payload, 52, 0);
	if (event) {
		IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	}
	return event;
}

/* The sensor fd also accepts SPU events. Avoid a second fd that would
 * otherwise survive a sensor restart. A failed HID delivery is retried
 * separately from an already successful kernel store. */
static void
dispatch_spu6_motion(int fd)
{
	IOHIDServiceClientRef service = motion_aux_services[7];
	uint64_t sequence = spu6_fusion.sequence;
	int64_t interval = atomic_load(&spu6_report_interval_us);
	if (!service || interval == 0 || !spu6_fusion_report_timestamp ||
	    sequence == spu6_fusion_dispatched_sequence) {
		return;
	}
	uint64_t now = motion_now_us();
	if (interval > 0 && spu6_last_dispatch_us && now - spu6_last_dispatch_us < (uint64_t)interval) {
		return;
	}
	IOHIDEventRef event = create_spu6_event(spu6_fusion_report.bytes, spu6_fusion_report_timestamp);
	if (!event) return;
	if (spu6_registry_id && sequence != spu6_fusion_posted_sequence) {
		CFDataRef serialized = IOHIDEventCreateData(NULL, event);
		if (serialized) {
			CFIndex length = CFDataGetLength(serialized);
			struct annibale_spu_event posted = { 0 };
			if (length > 0 && length <= (CFIndex)sizeof(posted.data)) {
				posted.registry_id = spu6_registry_id;
				posted.length = (uint32_t)length;
				memcpy(posted.data, CFDataGetBytePtr(serialized), (size_t)length);
				int result = ioctl(fd, ANNIBALE_SENSORS_SPU_EVENT, &posted);
				if (result == 0) spu6_fusion_posted_sequence = sequence;
				if (spu6_dispatch_count == 0) {
					say("input26: spu6 post length=%ld result=%d\n", (long)length, result);
				}
			}
			CFRelease(serialized);
		}
	}
	bool sent = IOHIDVirtualServiceClientDispatchEvent(service, event);
	CFRelease(event);
	if (sent) {
		spu6_fusion_dispatched_sequence = sequence;
		spu6_last_dispatch_us = now;
	}
	if (spu6_dispatch_count++ == 0) {
		say("input26: spu6 dispatch seq=%llu ts=%llu sent=%d\n",
		    (unsigned long long)sequence, (unsigned long long)spu6_fusion_report_timestamp, sent);
	}
}

/* Preserve the packet counter across SSC restarts, but never integrate a new
 * stream with an old attitude or publish a pending pre-restart sample. */
static void
reset_motion_fusion(void)
{
	uint64_t sequence = spu6_fusion.sequence;
	input26_motion_fusion_reset(&spu6_fusion);
	spu6_fusion.sequence = sequence;
	spu6_fusion_report_timestamp = 0;
	spu6_last_dispatch_us = 0;
}

static void
update_motion_fusion(int fd, const struct annibale_motion_snapshot_v2 sample[2],
    const bool changed[2])
{
	if (!motion_aux_services[7]) return;
	if (!sample[0].sample.received_at || !sample[1].sample.received_at ||
	    atomic_load(&spu6_report_interval_us) == 0) {
		if (spu6_fusion.seeded) reset_motion_fusion();
		return;
	}
	if (changed[0] || (!spu6_fusion.seeded && changed[1])) {
		(void)input26_motion_fusion_feed_accel(&spu6_fusion, sample[0].sample.xyz_milli);
	}
	if (changed[1] && input26_motion_fusion_feed_gyro(&spu6_fusion,
	    sample[1].sample.xyz_milli, motion_ticks_to_ns(sample[1].sample.received_at),
	    &spu6_fusion_report)) {
		spu6_fusion_report_timestamp = sample[1].sample.received_at;
	}
	dispatch_spu6_motion(fd);
}

/* ENOTTY is a boot-time feature gate. EAGAIN is transient: invalidate the
 * corresponding copyEvent cache, then accept even a repeated first sequence.
 * EINTR does not say anything about the last good sample. */
static bool
poll_motion(void)
{
	static int fd = -1;
	static bool disabled[2], reported[2];
	static int orientation_opposite;
	bool accel_retry = false;
	if (fd < 0) {
		fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
		if (fd < 0) return true;
	}
	struct annibale_motion_snapshot_v2 sample[2] = { 0 };
	bool interrupted[2] = { false }, changed[2] = { false };
	for (int i = 0; i < 2; i++) {
		if (disabled[i]) continue;
		unsigned long cmd = i ? ANNIBALE_SENSORS_GET_GYRO_V2 : ANNIBALE_SENSORS_GET_ACCEL_V2;
		if (ioctl(fd, cmd, &sample[i]) == 0) continue;
		int error = errno;
		if (error == EBADF || error == ENXIO || error == ENODEV) {
			pthread_mutex_lock(&motion_lock);
			cached_accel_valid = cached_gyro_valid = cached_orientation_valid = false;
			cached_orientation = 0;
			pthread_mutex_unlock(&motion_lock);
			motion_last_dispatch_us[0] = motion_last_dispatch_us[1] = 0;
			last_orientation_sent = 0;
			last_orientation_dispatch_us = 0;
			orientation_opposite = 0;
			reset_motion_fusion();
			close(fd);
			fd = -1;
			return true;
		}
		sample[i].sample.received_at = 0;
		interrupted[i] = error == EINTR;
		if (i == 0 && error == EAGAIN) accel_retry = true;
		if (error == ENOTTY) {
			disabled[i] = true;
			say("input26: motion %s unavailable\n", i ? "gyro" : "accel");
		}
	}

	/* Publish one consistent snapshot. Never allocate or call HID under this lock. */
	pthread_mutex_lock(&motion_lock);
	for (int i = 0; i < 2; i++) {
		struct annibale_motion_snapshot_v2 *cache = i ? &cached_gyro : &cached_accel;
		bool *valid = i ? &cached_gyro_valid : &cached_accel_valid;
		if (interrupted[i]) {
			if (*valid) sample[i] = *cache;
			continue;
		}
		bool fresh = sample[i].sample.received_at != 0;
		changed[i] = fresh && (!*valid || sample[i].sample.sequence != cache->sample.sequence ||
		    sample[i].sample.received_at != cache->sample.received_at);
		if (changed[i]) *cache = sample[i];
		*valid = fresh;
	}
	if (changed[0]) {
		int confirmed = orientation_update(&sample[0], cached_orientation, &orientation_opposite);
		if (confirmed) {
			cached_orientation = confirmed;
			cached_orientation_valid = true;
		}
		cached_orientation_time = sample[0].sample.received_at;
	}
	if (!cached_accel_valid) {
		/* On a transient gap retain only the last confirmed direction
		 * for hysteresis. Neither copyEvent nor dispatch may use it
		 * until fresh evidence confirms a pose. */
		cached_orientation_valid = false;
		orientation_opposite = 0;
		if (!accel_retry && !interrupted[0]) cached_orientation = 0;
	}
	int orientation = cached_orientation_valid ? cached_orientation : 0;
	pthread_mutex_unlock(&motion_lock);

	/* Compare with the last *delivered* value on each tick. A change inside
	 * the one-second throttle window must not vanish if the device stays still. */
	if (orientation) {
		dispatch_orientation(orientation, sample[0].sample.received_at);
	} else {
		last_orientation_sent = 0;
		last_orientation_dispatch_us = 0;
	}
	for (int i = 0; i < 2; i++) {
		if (!sample[i].sample.received_at) motion_last_dispatch_us[i] = 0;
		IOHIDServiceClientRef service = i ? motion_gyro_service : motion_accel_service;
		if (!changed[i] || !service) continue;
		bool sent = dispatch_motion_event(service, i ? HID_EVENT_TYPE_GYRO : HID_EVENT_TYPE_ACCEL, &sample[i]);
		if (!reported[i]) {
			say("input26: motion %s seq=%u xyz=%d,%d,%d sent=%d\n", i ? "gyro" : "accel",
			    sample[i].sample.sequence, sample[i].sample.xyz_milli[0], sample[i].sample.xyz_milli[1],
			    sample[i].sample.xyz_milli[2], sent);
			reported[i] = true;
		}
	}
	update_motion_fusion(fd, sample, changed);
	if (!disabled[0] || !disabled[1]) return true;
	close(fd);
	fd = -1;
	return false;
}

static uint64_t
start_motion_services(IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service)
{
	reset_motion_fusion();
	input26_pedometer_reset();
	uint64_t prox_registry_id = 0;
	spu_registry_id(prox_service, &prox_registry_id);
	/* The event system assigns consecutive registry IDs on one connection. Each
	 * SPU motion service needs its provider bound before registration so backboardd
	 * and locationd can match AppleSPULib.plugin / IOHIDLib.plugin immediately. */
	bind_spu_id(prox_registry_id + 1, "accelerometer predicted");
	motion_accel_service = make_service_ext(client, "Annibale accelerometer",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_ACCEL, false, false);
	uint64_t accel_registry_id = 0;
	spu_registry_id(motion_accel_service, &accel_registry_id);
	if (accel_registry_id != prox_registry_id + 1) {
		bind_spu_id(accel_registry_id, "accelerometer actual");
	}
	uint64_t gyro_pred_id = (accel_registry_id != 0 ? accel_registry_id : prox_registry_id + 1) + 1;
	bind_spu_id(gyro_pred_id, "gyroscope predicted");
	motion_gyro_service = make_service_ext(client, "Annibale gyroscope",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_GYRO, false, false);
	uint64_t gyro_registry_id = 0;
	spu_registry_id(motion_gyro_service, &gyro_registry_id);
	if (gyro_registry_id != 0 && gyro_registry_id != gyro_pred_id) {
		bind_spu_id(gyro_registry_id, "gyroscope actual");
	}
	uint64_t next_registry_id = (gyro_registry_id != 0 ? gyro_registry_id : gyro_pred_id) + 1;
	/* Keep the legacy 0x20/0x8a orientation HID service off by default so CoreMotion
	 * CLOrientationNotifier derives device orientation cleanly from accel+gyro+spu6. */
	const char *enable_orient = getenv("ANNIBALE_ENABLE_ORIENTATION_HID");
	if (enable_orient != NULL && enable_orient[0] != '\0' && strcmp(enable_orient, "0") != 0) {
		bind_spu_id(next_registry_id, "orientation predicted");
		orientation_service = make_service_ext(client, "Annibale device orientation",
		    HID_PAGE_SENSOR, HID_USAGE_DEVICE_ORIENTATION, false, false);
		uint64_t orientation_registry_id = 0;
		spu_registry_id(orientation_service, &orientation_registry_id);
		if (orientation_registry_id != 0 && orientation_registry_id != next_registry_id) {
			bind_spu_id(orientation_registry_id, "orientation actual");
		}
		next_registry_id = (orientation_registry_id != 0 ? orientation_registry_id : next_registry_id) + 1;
	} else {
		orientation_service = NULL;
	}
	static const uint16_t spu_usages[] = { 4, 8, 26, 20, 1, 7, 3, 5 };
	for (uint32_t i = 0; i < sizeof(spu_usages) / sizeof(spu_usages[0]); i++) {
		char product[48];
		snprintf(product, sizeof(product), "Annibale SPU motion %u", spu_usages[i]);
		motion_aux_services[i] = make_spu_motion_service(client, product,
		    spu_usages[i], next_registry_id);
		uint64_t actual_id = 0;
		spu_registry_id(motion_aux_services[i], &actual_id);
		if (actual_id != 0) {
			next_registry_id = actual_id + 1;
		} else {
			next_registry_id++;
		}
	}
	spu_registry_id(motion_aux_services[4], &pedometer_state.registry_id);
	spu_registry_id(motion_aux_services[7], &spu6_registry_id);
	say("input26: spu6 registry=%llu pedometer registry=%llu\n",
	    (unsigned long long)spu6_registry_id, (unsigned long long)pedometer_state.registry_id);
	say("input26: motion services accel=%p gyro=%p\n",
	    (void *)motion_accel_service, (void *)motion_gyro_service);
	return next_registry_id;
}
