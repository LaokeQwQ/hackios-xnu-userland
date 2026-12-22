#include "input26_motion_fusion.h"

#include <math.h>
#include <string.h>

_Static_assert(sizeof(struct input26_spu_motion_report) == 52,
    "CLSensorFusionServiceSPU type-3 report must be 52 bytes");

#define SPU_REPORT_TYPE_6AXIS       3
#define SPU_REPORT_STATUS_INITIALIZED 0x0100

static float
clampf(float value, float low, float high)
{
	if (value < low) {
		return low;
	}
	if (value > high) {
		return high;
	}
	return value;
}

static void
normalize_quaternion(struct input26_motion_fusion *state)
{
	float norm = sqrtf(state->qx * state->qx + state->qy * state->qy +
	    state->qz * state->qz + state->qw * state->qw);
	if (!(norm > 1.0e-6f) || !isfinite(norm)) {
		state->qx = 0.0f;
		state->qy = 0.0f;
		state->qz = 0.0f;
		state->qw = 1.0f;
		return;
	}
	float scale = 1.0f / norm;
	state->qx *= scale;
	state->qy *= scale;
	state->qz *= scale;
	state->qw *= scale;
}

static void
gravity_from_quaternion(const struct input26_motion_fusion *state,
    float gravity[3])
{
	float qx = state->qx;
	float qy = state->qy;
	float qz = state->qz;
	float qw = state->qw;

	gravity[0] = 2.0f * (qy * qw - qx * qz);
	gravity[1] = -2.0f * (qx * qw + qy * qz);
	gravity[2] = 2.0f * (qx * qx + qy * qy) - 1.0f;
}

static void
seed_attitude(struct input26_motion_fusion *state, float norm)
{
	float inverse = 1.0f / norm;
	float ux = state->gravity_x * inverse;
	float uy = state->gravity_y * inverse;
	float uz = state->gravity_z * inverse;
	float w = 1.0f - uz;

	if (w < 1.0e-4f) {
		state->qx = 1.0f;
		state->qy = 0.0f;
		state->qz = 0.0f;
		state->qw = 0.0f;
	} else {
		state->qx = -uy;
		state->qy = ux;
		state->qz = 0.0f;
		state->qw = w;
	}
	normalize_quaternion(state);
	state->seeded = true;
}

void
input26_motion_fusion_reset(struct input26_motion_fusion *state)
{
	memset(state, 0, sizeof(*state));
	state->qw = 1.0f;
}

bool
input26_motion_fusion_feed_accel(struct input26_motion_fusion *state,
    const int32_t accel_milli_mps2[3])
{
	float gravity[3];
	float norm2;

	for (unsigned i = 0; i < 3; i++) {
		gravity[i] = -(float)accel_milli_mps2[i] / 1000.0f / 9.80665f;
	}
	norm2 = gravity[0] * gravity[0] + gravity[1] * gravity[1] + gravity[2] * gravity[2];
	if (!isfinite(norm2) || norm2 < 0.25f || norm2 > 4.0f) {
		return false;
	}
	state->gravity_x = gravity[0];
	state->gravity_y = gravity[1];
	state->gravity_z = gravity[2];
	state->have_gravity = true;
	if (!state->seeded) {
		seed_attitude(state, sqrtf(norm2));
	}
	return true;
}

bool
input26_motion_fusion_feed_gyro(struct input26_motion_fusion *state,
    const int32_t gyro_milli_rad_s[3], uint64_t timestamp_ns,
    struct input26_spu_motion_report *report)
{
	float rate[3];
	float omega[3];
	float gravity_measured[3];
	float gravity_predicted[3];
	float measured_norm = 0.0f;
	float dt = 0.0f;

	if (!state->seeded) {
		return false;
	}
	for (unsigned i = 0; i < 3; i++) {
		rate[i] = (float)gyro_milli_rad_s[i] / 1000.0f;
	}
	if (state->last_gyro_time_ns != 0 && timestamp_ns > state->last_gyro_time_ns) {
		dt = (float)((double)(timestamp_ns - state->last_gyro_time_ns) * 1.0e-9);
		dt = clampf(dt, 0.001f, 0.25f);
	}
	state->last_gyro_time_ns = timestamp_ns;

	gravity_from_quaternion(state, gravity_predicted);
	omega[0] = rate[0] - state->bias_x;
	omega[1] = rate[1] - state->bias_y;
	omega[2] = rate[2] - state->bias_z;
	if (state->have_gravity && dt > 0.0f) {
		gravity_measured[0] = state->gravity_x;
		gravity_measured[1] = state->gravity_y;
		gravity_measured[2] = state->gravity_z;
		measured_norm = sqrtf(gravity_measured[0] * gravity_measured[0] +
		    gravity_measured[1] * gravity_measured[1] +
		    gravity_measured[2] * gravity_measured[2]);
	}
	if (measured_norm > 0.0f && fabsf(measured_norm - 1.0f) < 0.15f) {
		float error[3];
		float inverse = 1.0f / measured_norm;
		for (unsigned i = 0; i < 3; i++) {
			gravity_measured[i] *= inverse;
		}
		error[0] = gravity_measured[1] * gravity_predicted[2] -
		    gravity_measured[2] * gravity_predicted[1];
		error[1] = gravity_measured[2] * gravity_predicted[0] -
		    gravity_measured[0] * gravity_predicted[2];
		error[2] = gravity_measured[0] * gravity_predicted[1] -
		    gravity_measured[1] * gravity_predicted[0];
		state->bias_x = clampf(state->bias_x - 0.02f * error[0] * dt, -0.1f, 0.1f);
		state->bias_y = clampf(state->bias_y - 0.02f * error[1] * dt, -0.1f, 0.1f);
		state->bias_z = clampf(state->bias_z - 0.02f * error[2] * dt, -0.1f, 0.1f);
		omega[0] = rate[0] - state->bias_x + error[0];
		omega[1] = rate[1] - state->bias_y + error[1];
		omega[2] = rate[2] - state->bias_z + error[2];
	}
	if (dt > 0.0f) {
		float half_dt = 0.5f * dt;
		float qx = state->qx + half_dt * (state->qw * omega[0] +
		    state->qy * omega[2] - state->qz * omega[1]);
		float qy = state->qy + half_dt * (state->qw * omega[1] +
		    state->qz * omega[0] - state->qx * omega[2]);
		float qz = state->qz + half_dt * (state->qw * omega[2] +
		    state->qx * omega[1] - state->qy * omega[0]);
		float qw = state->qw - half_dt * (state->qx * omega[0] +
		    state->qy * omega[1] + state->qz * omega[2]);
		state->qx = qx;
		state->qy = qy;
		state->qz = qz;
		state->qw = qw;
		normalize_quaternion(state);
	}
	gravity_from_quaternion(state, gravity_predicted);

	struct {
		uint8_t type;
		uint16_t status;
		uint8_t reserved;
		uint64_t client_id;
		float qx;
		float qy;
		float qz;
		float qw;
		float rate_x;
		float rate_y;
		float rate_z;
		float accel_x;
		float accel_y;
		float accel_z;
	} __attribute__((packed)) packet;

	memset(&packet, 0, sizeof(packet));
	packet.type = SPU_REPORT_TYPE_6AXIS;
	packet.status = SPU_REPORT_STATUS_INITIALIZED;
	packet.client_id = ++state->sequence;
	packet.qx = state->qx;
	packet.qy = state->qy;
	packet.qz = state->qz;
	packet.qw = state->qw;
	packet.rate_x = rate[0] - state->bias_x;
	packet.rate_y = rate[1] - state->bias_y;
	packet.rate_z = rate[2] - state->bias_z;
	if (state->have_gravity) {
		packet.accel_x = state->gravity_x - gravity_predicted[0];
		packet.accel_y = state->gravity_y - gravity_predicted[1];
		packet.accel_z = state->gravity_z - gravity_predicted[2];
	}
	_Static_assert(sizeof(packet) == sizeof(report->bytes),
	    "local SPU report layout must match public report");
	memcpy(report->bytes, &packet, sizeof(packet));
	return true;
}
