/*
 * ADSP SSC pedometer bridge to 23G90 locationd 0xff0c/1 (StepCountUpdate type 4).
 *
 * Verified against 23G90 locationd CMMotionCoprocessorReply::visit (0x100014158)
 * and visitStepCountUpdate (0x100097ba8..0x100097e1c): 64-byte vendor payload on
 * usage page 0xff0c, usage 1, subtype 4.
 *
 * Included by input26_service.c.
 */

#define ANNIBALE_PEDOMETER_SNAPSHOT_VERSION   1u
#define ANNIBALE_PEDOMETER_FLAG_HAS_SSC_TICKS (1u << 0)
#define ANNIBALE_PEDOMETER_FLAG_CONFIG_ONLY   (1u << 1)
#define ANNIBALE_PEDOMETER_FLAG_REBASED       (1u << 2)

struct annibale_pedometer_snapshot_v1 {
	uint32_t version;
	uint32_t size;
	uint32_t sequence;
	uint32_t flags;
	uint64_t received_at;
	uint64_t ssc_ticks;
	uint64_t generation;
	uint32_t step_count;
	uint32_t raw_step_count;
};
_Static_assert(sizeof(struct annibale_pedometer_snapshot_v1) == 48, "pedometer snapshot ABI");
#define ANNIBALE_SENSORS_GET_PEDOMETER_V1 _IOR('S', 17, struct annibale_pedometer_snapshot_v1)

struct input26_pedometer_report {
	uint8_t bytes[64];
};
_Static_assert(sizeof(struct input26_pedometer_report) == 64, "23G90 StepCountUpdate payload size");

static struct input26_pedometer_state {
	int fd;
	int spu_post_fd;
	_Atomic int64_t report_interval_us;
	uint64_t registry_id;
	uint64_t last_dispatch_us;
	uint64_t last_step_ns;
	uint32_t last_sequence;
	uint32_t last_step_count;
	uint32_t dispatch_count;
	bool have_baseline;
	bool disabled;
} pedometer_state = {
	.fd = -1,
	.spu_post_fd = -1,
	.report_interval_us = -1,
};

static int
input26_spu_post_event(int *fd_p, uint64_t registry_id, IOHIDEventRef event, CFIndex *out_length)
{
	int result = -1;
	CFIndex length = 0;
	CFDataRef serialized = IOHIDEventCreateData(NULL, event);
	if (serialized != NULL) {
		length = CFDataGetLength(serialized);
		if (*fd_p < 0) {
			*fd_p = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
		}
		if (*fd_p >= 0 && registry_id != 0 && length > 0 &&
		    length <= (CFIndex)sizeof(((struct annibale_spu_event *)0)->data)) {
			struct annibale_spu_event posted = { 0 };
			posted.registry_id = registry_id;
			posted.length = (uint32_t)length;
			memcpy(posted.data, CFDataGetBytePtr(serialized), (size_t)length);
			result = ioctl(*fd_p, ANNIBALE_SENSORS_SPU_EVENT, &posted);
			if (result < 0 && (errno == ENXIO || errno == ENODEV || errno == EBADF)) {
				if (errno != EBADF) close(*fd_p);
				*fd_p = -1;
			}
		}
		CFRelease(serialized);
	}
	if (out_length != NULL) {
		*out_length = length;
	}
	return result;
}

static void
input26_pedometer_set_report_interval(int64_t interval_us)
{
	atomic_store(&pedometer_state.report_interval_us, interval_us);
}

static void
input26_pedometer_reset(void)
{
	if (pedometer_state.fd >= 0) {
		close(pedometer_state.fd);
	}
	if (pedometer_state.spu_post_fd >= 0) {
		close(pedometer_state.spu_post_fd);
	}
	memset(&pedometer_state, 0, sizeof(pedometer_state));
	pedometer_state.fd = -1;
	pedometer_state.spu_post_fd = -1;
	atomic_store(&pedometer_state.report_interval_us, -1);
}

/*
 * Encode 23G90 locationd visitStepCountUpdate 64-byte type-4 vendor report:
 *   +0x00 u8  subtype = 4
 *   +0x01 u8  stride_cm = 0 (rawDistance = 0.0; no fabricated stride)
 *   +0x04 u32 count (monotonic cumulative steps)
 *   +0x10 u32 elevationAscended = 0, +0x14 u32 elevationDescended = 0
 *   +0x1c f32 currentPace = 0.0f
 *   +0x20 f32 activeTime (seconds in this measured interval)
 *   +0x28 f32 currentCadence (steps/sec from real delta_steps / dt_s, clamped <= 8.0)
 *   +0x2c i32 firstStepDeltaUs (positive us before event_ts; 23G90 divides by -1e6 and adds)
 *   +0x30 i32 lastStepDeltaUs (positive us before event_ts; 23G90 divides by +1e6 and subtracts)
 */
static void
input26_pedometer_encode_report(uint32_t step_count, uint32_t delta_steps, uint64_t dt_us,
    int32_t last_step_delta_us, struct input26_pedometer_report *out)
{
	memset(out, 0, sizeof(*out));
	out->bytes[0] = 4u;
	memcpy(out->bytes + 0x04, &step_count, sizeof(step_count));

	if (delta_steps > 0u && dt_us >= 50000ULL && dt_us <= 60000000ULL) {
		float active_s = (float)dt_us / 1000000.0f;
		float cadence = (float)delta_steps / active_s;
		if (cadence > 8.0f) {
			cadence = 8.0f;
		}
		int32_t first_delta_us = (int32_t)dt_us;
		memcpy(out->bytes + 0x20, &active_s, sizeof(active_s));
		memcpy(out->bytes + 0x28, &cadence, sizeof(cadence));
		memcpy(out->bytes + 0x2c, &first_delta_us, sizeof(first_delta_us));
	}
	if (last_step_delta_us < 0) {
		last_step_delta_us = 0;
	}
	memcpy(out->bytes + 0x30, &last_step_delta_us, sizeof(last_step_delta_us));
}

static IOHIDEventRef
create_pedometer_event(const struct input26_pedometer_report *report, uint64_t ts)
{
	IOHIDEventRef event = IOHIDEventCreateVendorDefinedEvent(NULL, ts,
	    HID_PAGE_SPU_MOTION, 1, 0, report->bytes, (uint32_t)sizeof(report->bytes), 0);
	if (event != NULL) {
		IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	}
	return event;
}

static void
input26_pedometer_poll(IOHIDServiceClientRef service)
{
	if (service == NULL || pedometer_state.disabled) {
		return;
	}
	int64_t interval = atomic_load(&pedometer_state.report_interval_us);
	if (interval == 0) {
		return;
	}
	if (pedometer_state.fd < 0) {
		pedometer_state.fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
	}
	if (pedometer_state.fd < 0) {
		return;
	}
	struct annibale_pedometer_snapshot_v1 snap;
	memset(&snap, 0, sizeof(snap));
	if (ioctl(pedometer_state.fd, ANNIBALE_SENSORS_GET_PEDOMETER_V1, &snap) < 0) {
		if (errno == ENOTTY) {
			pedometer_state.disabled = true;
			say("input26: pedometer ioctl unsupported\n");
		} else if (errno == ENXIO || errno == ENODEV || errno == EBADF) {
			if (errno != EBADF) close(pedometer_state.fd);
			pedometer_state.fd = -1;
		}
		return;
	}
	if (snap.version != ANNIBALE_PEDOMETER_SNAPSHOT_VERSION || snap.size != sizeof(snap) ||
	    snap.received_at == 0u || snap.sequence == pedometer_state.last_sequence) {
		return;
	}
	if ((snap.flags & ANNIBALE_PEDOMETER_FLAG_CONFIG_ONLY) != 0u) {
		pedometer_state.last_sequence = snap.sequence;
		if (!pedometer_state.have_baseline || snap.step_count > pedometer_state.last_step_count) {
			pedometer_state.last_step_count = snap.step_count;
		}
		pedometer_state.have_baseline = true;
		return;
	}
	if (pedometer_state.have_baseline && snap.step_count <= pedometer_state.last_step_count) {
		pedometer_state.last_sequence = snap.sequence;
		return;
	}
	if (!pedometer_state.have_baseline && snap.step_count == 0u) {
		pedometer_state.have_baseline = true;
		pedometer_state.last_sequence = snap.sequence;
		return;
	}
	uint64_t now_us = 0;
	if (interval > 0) {
		now_us = motion_now_us();
		if (pedometer_state.last_dispatch_us != 0 &&
		    now_us - pedometer_state.last_dispatch_us < (uint64_t)interval) {
			return;
		}
	}
	uint32_t delta_steps = snap.step_count - pedometer_state.last_step_count;
	uint64_t snap_ns = motion_ticks_to_ns(snap.received_at);
	uint64_t dt_us = 0;
	if (pedometer_state.last_step_ns != 0 && snap_ns > pedometer_state.last_step_ns &&
	    (snap.flags & ANNIBALE_PEDOMETER_FLAG_REBASED) == 0u) {
		dt_us = (snap_ns - pedometer_state.last_step_ns) / 1000ULL;
	}
	struct input26_pedometer_report report;
	input26_pedometer_encode_report(snap.step_count, delta_steps, dt_us, 0, &report);
	IOHIDEventRef event = create_pedometer_event(&report, snap.received_at);
	if (event == NULL) {
		return;
	}
	CFIndex serialized_len = 0;
	int post_rc = input26_spu_post_event(&pedometer_state.spu_post_fd,
	    pedometer_state.registry_id, event, &serialized_len);
	bool sent = IOHIDVirtualServiceClientDispatchEvent(service, event);
	CFRelease(event);

	pedometer_state.last_sequence = snap.sequence;
	pedometer_state.last_step_count = snap.step_count;
	pedometer_state.last_step_ns = snap_ns;
	pedometer_state.have_baseline = true;
	if (interval > 0) {
		pedometer_state.last_dispatch_us = now_us;
	}
	if (pedometer_state.dispatch_count++ == 0u) {
		say("input26: pedometer dispatch steps=%u delta=%u len=%ld post=%d sent=%d\n",
		    snap.step_count, delta_steps, (long)serialized_len, post_rc, sent);
	}
}
