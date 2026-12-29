/* Speaker and receiver share a physical device. The two independent HAL
 * volume controls follow their own transducer, not the last writer. All
 * operations below hold output_lock, including the final PCM submission. */
static unsigned int speaker_fault, speaker_unconfigured;
static uint32_t output_route = UINT32_MAX;
static unsigned gain_wait;
static bool gain_retry;
static _Atomic bool gain_dirty[2];
/* The control worker, stream activation and property setters all serialize
 * here. An odd epoch covers slow route/gain transactions, not PCM writes. */
static _Atomic unsigned output_control_epoch;
static uint32_t pending_route = UINT32_MAX;
static uint64_t receiver_until;

static void
speaker_failure(int error)
{
	switch (error) {
	case EBADF:
	case EIO:
	case ENXIO:
	case ENODEV:
	case EPIPE:
		speaker_fault = 1;
		break;
	}
}

static void
volume_to_kernel(void)
{
	if (sink < 0 || output_route == UINT32_MAX) {
		return; /* Keep both requested gains until a route is established. */
	}
	/* Clear before sampling, not after the ioctl: a concurrent update
	 * must remain pending until its requested gain is applied. */
	gain_dirty[output_route] = false;
	bool receiver = output_route == ANNIBALE_AUDIO_ROUTE_RECEIVER;
	Float32 wanted = receiver ? receiver_volume : volume;
	struct annibale_audio_volume v = {
		(uint32_t)lround(-scalar_to_db(wanted) * 8),
		((receiver ? receiver_muted : speaker_muted) || wanted <= 0) ? 1u : 0u
	};
	int rc = ioctl(sink, ANNIBALE_AUDIO_SET_VOLUME, &v);
	if (rc < 0 && errno == EINTR) {
		rc = ioctl(sink, ANNIBALE_AUDIO_SET_VOLUME, &v);
	}
	int error = rc < 0 ? errno : 0;
	speaker_unconfigured = rc < 0;
	bool retrying = gain_retry;
	gain_retry = error == EAGAIN || error == EBUSY || error == EINTR;
	gain_wait = gain_retry ? (retrying ? 7u : 1u) : 0;
	if (rc < 0) {
		speaker_failure(error);
		if (!retrying || !gain_retry) {
			say("annibale: audio: could not set output gain (%s)\n", strerror(error));
		}
	}
}

/* A route ioctl may fail after changing the hardware. Forget the old route
 * on error, and never deliver receiver samples to the previous output. */
static bool
output_route_to_kernel(uint32_t route)
{
	if (sink < 0 || (route != ANNIBALE_AUDIO_ROUTE_SPEAKER && route != ANNIBALE_AUDIO_ROUTE_RECEIVER)) {
		return false;
	}
	if (route != output_route) {
		struct annibale_audio_route r = { route };
		gain_retry = false;
		int rc = ioctl(sink, ANNIBALE_AUDIO_SET_ROUTE, &r);
		if (rc < 0 && errno == EINTR) {
			rc = ioctl(sink, ANNIBALE_AUDIO_SET_ROUTE, &r);
		}
		if (rc < 0) {
			speaker_failure(errno);
			output_route = UINT32_MAX;
			speaker_unconfigured = 1;
			return false;
		}
		output_route = route;
		volume_to_kernel();
	} else if (speaker_unconfigured && gain_retry) {
		/* A transient gain failure used to mute a live stream until StopIO.
		 * Leave a gap and back off to one attempt per eight new blocks.
		 * Retry control only, never the old samples or an unmuted default. */
		if (gain_wait) {
			--gain_wait;
		} else {
			volume_to_kernel();
		}
	}
	return !speaker_unconfigured;
}

/* Control thread only: prepare the first output or retry an absent sink.
 * Never close a live descriptor on a real-time callback. */
static void
speaker_configure_locked(uint32_t route)
{
	if (speaker_fault && sink >= 0) {
		close(sink);
		sink = -1;
	}
	speaker_fault = 0;
	if (sink < 0) {
		output_route = UINT32_MAX;
		speaker_unconfigured = 1;
		sink = open(ANNIBALE_AUDIO_DEVICE, O_RDWR);
		if (sink < 0) {
			sink = open(ANNIBALE_AUDIO_DEVICE, O_WRONLY);
		}
		if (sink < 0) {
			say("annibale: audio: cannot open %s (%s)\n", ANNIBALE_AUDIO_DEVICE, strerror(errno));
			return;
		}
	}
	if (output_route != route) {
		(void)output_route_to_kernel(route);
	} else if (speaker_unconfigured || gain_dirty[route]) {
		volume_to_kernel();
	}
}

static void
speaker_prepare(uint32_t route)
{
	++output_control_epoch;
	speaker_configure_locked(route);
	++output_control_epoch;
}

/* Protected by output_lock. Device I/O can stay open for input while
 * VirtualAudio parks just the local output stream (for example, A2DP). */
static unsigned live_outputs;

static void
speaker_set_active(uint32_t route, bool active)
{
	unsigned bit = 1u << route;
	if (!active) {
		live_outputs &= ~bit;
		if (pending_route == route) {
			pending_route = UINT32_MAX;
		}
		if (route == ANNIBALE_AUDIO_ROUTE_RECEIVER) {
			receiver_until = 0;
		}
		if (output_route == route) {
			/* The next session must confirm both the path and its gain,
			 * even when it returns to the same transducer and descriptor. */
			output_route = UINT32_MAX;
			speaker_unconfigured = 1;
			gain_retry = false;
			gain_wait = 0;
		}
		return;
	}
	/* Do not preempt an ongoing call on a stream activation. When both
	 * streams are live the actual WriteMix selects its own route. */
	if (!live_outputs || sink < 0) {
		speaker_prepare(route);
	}
	live_outputs |= bit;
}

/* A failed write may have consumed part of this block. Never replay it. */
static ssize_t
speaker_write(uint32_t route, const void *buffer, size_t wanted)
{
	if (sink < 0 || route != output_route || speaker_unconfigured || gain_dirty[route]) {
		return -1;
	}
	ssize_t bytes = write(sink, buffer, wanted);
	if (bytes < 0) {
		speaker_failure(errno);
	}
	return bytes;
}
