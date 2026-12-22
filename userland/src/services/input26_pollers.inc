/* Sensor-queue polling and HID delivery, included by input26_service.c.
 * The callback queue only reads the caches through service_copy_event. */
static bool
read_environment(struct annibale_environment_snapshot_v1 *env,
    struct annibale_environment_snapshot_v2 *env2, bool als_registered)
{
	static int fd = -1;
	static bool legacy;
	static bool said_v2, said_v1;
	memset(env2, 0, sizeof(*env2));
	if (fd < 0) {
		fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
	}
	if (fd >= 0 && !legacy) {
		if (ioctl(fd, ANNIBALE_SENSORS_GET_ENVIRONMENT_V2, env2) == 0) {
			if (env2->edge_count > sizeof(env2->edges) / sizeof(env2->edges[0])) return false;
			if (!said_v2) {
				say("input26: environment v2 generation=%llu edges=%u\n",
				    (unsigned long long)env2->generation, env2->edge_count);
				said_v2 = true;
			}
			*env = env2->front;
			return true;
		}
		if (errno == ENXIO || errno == EBADF) {
			close(fd);
			fd = -1;
			memset(env, 0, sizeof(*env));
			return true;
		}
		if (errno != ENOTTY) {
			return false;
		}
		if (ioctl(fd, ANNIBALE_SENSORS_GET_ENVIRONMENT_V1, env) == 0) {
			if (!said_v1) {
				say("input26: environment v1 fallback\n");
				said_v1 = true;
			}
			env2->front = *env;
			return true;
		}
		if (errno == ENXIO || errno == EBADF) {
			close(fd);
			fd = -1;
			memset(env, 0, sizeof(*env));
			return true;
		}
		if (errno != ENOTTY) {
			return false;
		}
		legacy = true;
	}
	/* Older kernels expose one timestamp for both channels. Only their
	 * character-device sample identifies the source of an ALS reading. */
	if (fd >= 0 && pread(fd, &env->sample, sizeof(env->sample), 0) == sizeof(env->sample)) {
		uint64_t ts = env->sample.timestamp ? env->sample.timestamp : mach_absolute_time();
		env->als_received_at = (env->sample.source_flags & SENSOR_SRC_ALS_PUBLISH) ? ts : 0;
		env->prox_received_at = ts;
		env2->front = *env;
		return true;
	}

	/* A missing sysctl supplies no update for that channel. */
	pthread_mutex_lock(&environment_lock);
	*env = cached_environment;
	pthread_mutex_unlock(&environment_lock);
	env2->front = *env;
	bool updated = false;
	int value;
	size_t size = sizeof(value);
	if (als_registered && sysctlbyname("kern.annibale.als_lux", &value, &size, NULL, 0) == 0 &&
	    size == sizeof(value) && value >= 0) {
		env->sample.als_lux = (uint32_t)value;
		env->sample.clear_raw = env->sample.als_lux * 4;
		env->sample.ir_raw = env->sample.als_lux;
		env->als_received_at = mach_absolute_time();
		updated = true;
	}
	size = sizeof(value);
	if (sysctlbyname("kern.annibale.prox_near", &value, &size, NULL, 0) == 0 &&
	    size == sizeof(value) && (value != 0 || legacy || env->prox_received_at)) {
		env->sample.prox_near = value != 0;
		env->prox_received_at = mach_absolute_time();
		updated = true;
	}
	env2->front = *env;
	return updated;
}

static bool
sequence_after(uint32_t sequence, uint32_t previous)
{
	return (int32_t)(sequence - previous) > 0;
}

static void
poll_environment(IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service)
{
	static struct annibale_environment_snapshot_v1 last_als;
	static uint32_t last_prox_near = UINT32_MAX;
	static uint32_t last_prox_generation;
	static uint64_t edge_generation;
	static uint32_t last_edge_sequence;
	static bool edge_have_sequence, edge_generation_seen;
	static IOHIDServiceClientRef als_service;
	struct annibale_environment_snapshot_v1 env = { 0 };
	struct annibale_environment_snapshot_v2 env2 = { 0 };
	if (!read_environment(&env, &env2, als_service != NULL)) {
		return;
	}

	pthread_mutex_lock(&environment_lock);
	cached_environment = env;
	pthread_mutex_unlock(&environment_lock);

	if (!env.als_received_at) {
		last_als.als_received_at = 0;
	} else {
		if (!als_service) {
			als_service = make_service_ext(client, "Annibale ambient light sensor",
			    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_ALS, true, false);
			if (als_service) {
				say("input26: ALS service registered (source_flags=%#x)\n", env.sample.source_flags);
			}
		}
		if (als_service && (!last_als.als_received_at || env.sample.als_lux != last_als.sample.als_lux ||
		    env.sample.clear_raw != last_als.sample.clear_raw || env.sample.ir_raw != last_als.sample.ir_raw)) {
			IOHIDEventRef ev = create_als_event(env.als_received_at, env.sample.als_lux,
			    env.sample.clear_raw, env.sample.ir_raw);
			if (ev) {
				if (IOHIDVirtualServiceClientDispatchEvent(als_service, ev)) {
					if (!last_als.als_received_at) {
						say("input26: dispatched initial ALS lux=%u\n", env.sample.als_lux);
					}
					last_als = env;
				}
				CFRelease(ev);
			}
		}
	}

	int mode = atomic_load(&prox_detection_mode);
	uint32_t mode_generation = atomic_load(&prox_mode_generation);
	if (!edge_generation_seen || edge_generation != env2.generation) {
		edge_generation = env2.generation;
		edge_generation_seen = true;
		edge_have_sequence = false;
		if (env2.edge_count) {
			last_edge_sequence = env2.edges[env2.edge_count - 1].sequence;
			edge_have_sequence = true;
		}
	}
	if (mode == 0) {
		/* DetectionMode 0 explicitly disables active proximity reports. Keep the service and
		 * its SSC subscription, but invalidate the last delivered state so a later nonzero
		 * mode republishes the current reading even when the sensor has not changed. */
		last_prox_near = UINT32_MAX;
		last_prox_generation = mode_generation;
		if (env2.edge_count) {
			edge_generation = env2.generation;
			edge_generation_seen = true;
			last_edge_sequence = env2.edges[env2.edge_count - 1].sequence;
			edge_have_sequence = true;
		}
		return;
	}

	if (prox_service && env2.edge_count) {
		uint32_t first = 0;
		if (edge_have_sequence) {
			while (first < env2.edge_count &&
			    !sequence_after(env2.edges[first].sequence, last_edge_sequence)) {
				first++;
			}
		}
		for (uint32_t i = first; i < env2.edge_count; i++) {
			const struct annibale_environment_edge_v1 *edge = &env2.edges[i];
			if (!dispatch_prox_event(prox_service, edge->received_at, edge->near != 0)) {
				break;
			}
			say("input26: dispatched proximity edge near=%u seq=%u (mode=%#x)\n",
			    edge->near, edge->sequence, mode);
			last_prox_near = edge->near;
			last_edge_sequence = edge->sequence;
			last_prox_generation = mode_generation;
			edge_have_sequence = true;
		}
	}
	if (!env.prox_received_at) {
		last_prox_near = UINT32_MAX;
	} else if (prox_service && (env.sample.prox_near != last_prox_near ||
	    mode_generation != last_prox_generation)) {
		if (dispatch_prox_event(prox_service, env.prox_received_at, env.sample.prox_near != 0)) {
			say("input26: dispatched proximity near=%u (mode=%#x)\n", env.sample.prox_near, mode);
			last_prox_near = env.sample.prox_near;
			last_prox_generation = mode_generation;
		}
	}
}
static void
start_sensors_poller(dispatch_queue_t queue, IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service)
{
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
	if (!timer) {
		return;
	}
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
	    250 * NSEC_PER_MSEC, 25 * NSEC_PER_MSEC);
	dispatch_source_set_event_handler(timer, ^{
		poll_environment(client, prox_service);
	});
	dispatch_resume(timer);
}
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
		if (error == EBADF || error == ENXIO) {
			pthread_mutex_lock(&motion_lock);
			cached_accel_valid = cached_gyro_valid = cached_orientation_valid = false;
			pthread_mutex_unlock(&motion_lock);
			motion_last_dispatch_us[0] = motion_last_dispatch_us[1] = 0;
			last_orientation_sent = 0;
			last_orientation_dispatch_us = 0;
			reset_motion_fusion();
			close(fd);
			fd = -1;
			return true;
		}
		sample[i].sample.received_at = 0;
		interrupted[i] = error == EINTR;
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
		cached_orientation = orientation_from_accel(&sample[0]);
		cached_orientation_time = sample[0].sample.received_at;
	}
	cached_orientation_valid = cached_accel_valid;
	int orientation = cached_orientation;
	pthread_mutex_unlock(&motion_lock);

	/* Compare with the last *delivered* value on each tick. A change inside
	 * the one-second throttle window must not vanish if the device stays still. */
	if (sample[0].sample.received_at) {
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

static void
start_motion_poller(dispatch_queue_t queue, IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service)
{
	reset_motion_fusion();
	uint64_t prox_registry_id = 0;
	spu_registry_id(prox_service, &prox_registry_id);
	/* The event system assigns consecutive registry IDs on one connection. The
	 * provider has to answer the accelerometer's ID before the service is added:
	 * backboardd asks for its plugin as soon as the service appears. */
	bind_spu_id(prox_registry_id + 1, "accelerometer predicted");
	motion_accel_service = make_service_ext(client, "Annibale accelerometer",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_ACCEL, false, false);
	motion_gyro_service = make_service_ext(client, "Annibale gyroscope",
	    HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_GYRO, false, false);
	uint64_t accel_registry_id = 0;
	spu_registry_id(motion_accel_service, &accel_registry_id);
	if (accel_registry_id != prox_registry_id + 1) {
		bind_spu_id(accel_registry_id, "accelerometer actual");
	}
	uint64_t gyro_registry_id = 0;
	spu_registry_id(motion_gyro_service, &gyro_registry_id);
	bind_spu_id(gyro_registry_id + 1, "orientation predicted");
	orientation_service = make_service_ext(client, "Annibale device orientation",
	    HID_PAGE_SENSOR, HID_USAGE_DEVICE_ORIENTATION, false, false);
	uint64_t orientation_registry_id = 0;
	spu_registry_id(orientation_service, &orientation_registry_id);
	if (orientation_registry_id != gyro_registry_id + 1) {
		bind_spu_id(orientation_registry_id, "orientation actual");
	}
	static const uint16_t spu_usages[] = { 4, 8, 26, 20, 1, 7, 3, 5 };
	uint64_t next_registry_id = orientation_registry_id + 1;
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
	spu_registry_id(motion_aux_services[7], &spu6_registry_id);
	say("input26: spu6 registry=%llu\n", (unsigned long long)spu6_registry_id);
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
	if (!timer) {
		return;
	}
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC),
	    50 * NSEC_PER_MSEC, 5 * NSEC_PER_MSEC);
	dispatch_source_set_event_handler(timer, ^{
		if (!poll_motion()) {
			dispatch_source_cancel(timer);
			dispatch_release(timer);
		}
	});
	dispatch_resume(timer);
	say("input26: motion services accel=%p gyro=%p\n",
	    (void *)motion_accel_service, (void *)motion_gyro_service);
}
