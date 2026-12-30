/*
 * The sensors' one reader. It sleeps in the kernel until a sensor has reported; while the panel is off the motion
 * sensors do not, and nothing here runs. Default cadence is 20 Hz (50 ms) for low overhead, dynamically accelerating
 * down to 2 ms (up to 200+ Hz) whenever an active client (e.g. ARKit/Measure) sets a shorter motion ReportInterval
 * while keeping slow channels (pedometer, environment, thermal) at >= 50 ms. Part of input26_service.c.
 */
#define SENSOR_PASS_US          50000
#define SENSOR_PASS_MIN_US      2000

static struct {
	IOHIDEventSystemClientRef client;
	IOHIDServiceClientRef prox_service;
	bool mag;
} sensor_reader;

static uint32_t
sensor_reader_pass_delay_us(int64_t accel_us, int64_t gyro_us, int64_t spu6_us, int64_t mag_us)
{
	int64_t best = SENSOR_PASS_US;
	const int64_t intervals[4] = { accel_us, gyro_us, spu6_us, mag_us };
	for (unsigned i = 0; i < 4u; i++) {
		if (intervals[i] > 0 && intervals[i] < best) {
			best = intervals[i];
		}
	}
	if (best < SENSOR_PASS_MIN_US) {
		return SENSOR_PASS_MIN_US;
	}
	if (best > SENSOR_PASS_US) {
		return SENSOR_PASS_US;
	}
	return (uint32_t)best;
}

static void *
sensor_reader_run(__unused void *unused)
{
	uint32_t reports = 0;
	int device = -1;
	bool motion = true;
	uint64_t last_slow_us = 0;

	pthread_setname_np("annibale sensors");
	for (;;) {
		bool wait_ok = false;
		if (device < 0) {
			device = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
		}
		if (device >= 0 && ioctl(device, ANNIBALE_SENSORS_WAIT, &reports) == 0) {
			wait_ok = true;
		} else {
			if (errno == EINTR) continue;
			if (device >= 0 && (errno == ENXIO || errno == EBADF || errno == ENODEV)) {
				close(device);
				device = -1;
				reports = 0;
			}
			usleep(5 * SENSOR_PASS_US);     /* old kernel without WAIT or no device */
		}
		if (motion) motion = poll_motion();
		if (sensor_reader.mag) sensor_reader.mag = input26_mag_poll();
		uint64_t now_us = motion_now_us();
		if (last_slow_us == 0 || now_us - last_slow_us >= SENSOR_PASS_US) {
			/* Step count has its own kernel feature gate and can outlive motion. */
			input26_pedometer_poll(motion_aux_services[4]);
			poll_environment(sensor_reader.client, sensor_reader.prox_service);
			poll_thermal(sensor_reader.client);
			last_slow_us = now_us;
		}
		uint32_t delay_us = sensor_reader_pass_delay_us(
		    atomic_load(&motion_report_interval_us[0]),
		    atomic_load(&motion_report_interval_us[1]),
		    atomic_load(&spu6_report_interval_us),
		    atomic_load(&mag_report_interval_cache_us));
		if (delay_us < SENSOR_PASS_US) {
			/* High-rate motion requested (e.g. ARKit 100-200 Hz): pace gently without
			 * stalling behind the next SSC sample when ANNIBALE_SENSORS_WAIT woke us. */
			uint32_t pace_us = wait_ok ? (delay_us / 2u) : delay_us;
			if (pace_us >= 1000u) {
				usleep(pace_us);
			}
		} else {
			usleep(SENSOR_PASS_US);
		}
	}
	return NULL;
}

#include "input26_ext_hid.h"

__attribute__((weak)) void
input26_ext_hid_start(IOHIDEventSystemClientRef client)
{
	(void)client;
}

static void
start_sensor_reader(IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service, bool mag)
{
	pthread_t thread;
	int error;

	sensor_reader.client = client;
	sensor_reader.prox_service = prox_service;
	sensor_reader.mag = mag;
	input26_ext_hid_start(client);
	error = pthread_create(&thread, NULL, sensor_reader_run, NULL);
	if (error != 0) {
		say("input26: no sensor reader: %s\n", strerror(error));
		return;
	}
	pthread_detach(thread);
}
