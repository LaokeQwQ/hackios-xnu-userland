/* A route change can power-cycle both amplifiers. Never do this from a
 * real-time callback. The process-lifetime HAL driver owns one sleeping
 * control thread and a single coalesced request, never a queue of PCM.
 * All non-atomic state here is protected by output_lock. */
static pthread_cond_t route_work = PTHREAD_COND_INITIALIZER;
static bool route_worker_ready;
static uint32_t retry_route = UINT32_MAX;
static uint64_t retry_after;

static void *
speaker_control_thread(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&output_lock);
	route_worker_ready = true;
	pthread_cond_broadcast(&route_work);
	for (;;) {
		while (pending_route == UINT32_MAX) {
			pthread_cond_wait(&route_work, &output_lock);
		}
		uint32_t route = pending_route;
		pending_route = UINT32_MAX;
		if (live_outputs & (1u << route)) {
			speaker_prepare(route);
			retry_route = speaker_unconfigured ? route : UINT32_MAX;
			retry_after = mach_absolute_time() + (uint64_t)(ticks_per_frame * (ANNIBALE_AUDIO_RATE / 20));
		}
		pthread_cond_broadcast(&route_work);
	}
}

static bool
speaker_start_control(void)
{
	if (!route_worker_ready) {
		pthread_t thread;
		if (pthread_create(&thread, NULL, speaker_control_thread, NULL) != 0) {
			return false;
		}
		pthread_detach(thread);
		while (!route_worker_ready) {
			pthread_cond_wait(&route_work, &output_lock);
		}
	}
	return true;
}

/* Metadata stays responsive while a route ioctl owns output_lock. Dirty
 * gains are consumed by the selector or by the next mix's control request.
 * Identical values must not echo back to the host, but are allowed to
 * repair an unsynchronized path. */
static void
speaker_update_gain(uint32_t route)
{
	if (pthread_mutex_trylock(&output_lock) != 0) {
		return;
	}
	if (output_route == route && (gain_dirty[route] || speaker_unconfigured)) {
		++output_control_epoch;
		volume_to_kernel();
		++output_control_epoch;
	}
	pthread_mutex_unlock(&output_lock);
}

static bool
speaker_ready_for_mix(uint32_t route, uint64_t now)
{
	if (route == output_route && !speaker_unconfigured && !speaker_fault && !gain_dirty[route]) {
		return pending_route == UINT32_MAX;
	}
	if (pending_route != route && (route != retry_route || now >= retry_after)) {
		pending_route = route;
		pthread_cond_signal(&route_work);
	}
	return false;
}
