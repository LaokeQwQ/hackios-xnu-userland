#!/usr/bin/env python3
"""Check input26 motion ReportInterval state and dispatch gating on Darwin."""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: requires Darwin CoreFoundation and IOKit")
    sys.exit(77)

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services"
CHECK = r'''
#include <assert.h>
#include <math.h>
#include <stdatomic.h>
#include <unistd.h>

#define main input26_main
#include "input26_service.c"
#undef main

int
main(void)
{
	struct service svc = {
		.properties = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks),
		.sensor_event_type = HID_EVENT_TYPE_ACCEL,
	};
	int interval = 20000;
	CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &interval);
	assert(svc.properties && number);
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), number));
	assert(atomic_load(&motion_report_interval_us[0]) == 20000);
	CFRelease(number);
	interval = 0;
	number = CFNumberCreate(NULL, kCFNumberIntType, &interval);
	assert(number);
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), number));
	assert(atomic_load(&motion_report_interval_us[0]) == 0);
	CFRelease(number);
	number = CFNumberCreate(NULL, kCFNumberDoubleType, &(double){ 50000.0 });
	assert(number);
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), number));
	assert(atomic_load(&motion_report_interval_us[0]) == 50000);
	CFRelease(number);
	CFStringRef wrong_type = CFSTR("not-a-number");
	assert(service_set_property(NULL, &svc, NULL, CFSTR("ReportInterval"), wrong_type));
	assert(atomic_load(&motion_report_interval_us[0]) == 50000);
	CFDictionaryRef shake = (CFDictionaryRef)CFSTR("shake-value");
	assert(service_set_property(NULL, &svc, NULL, CFSTR("Shake"), shake));
	assert(service_set_property(NULL, &svc, NULL, CFSTR("BatchInterval"),
	    (CFNumberRef)CFSTR("bad-number")));
	assert(CFDictionaryGetCount(svc.properties) == 0);
	assert(CFDictionaryGetCount(svc.dynamic_properties) == 3);
	CFTypeRef copied = service_copy_property(NULL, &svc, NULL, CFSTR("Shake"));
	assert(copied == (CFTypeRef)shake);
	CFRelease(copied);
	assert(service_copy_property(NULL, NULL, NULL, CFSTR("Shake")) == NULL);
	assert(!service_set_property(NULL, NULL, NULL, CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue));
	assert(service_copy_property(NULL, &svc, NULL, NULL) == NULL);
	assert(motion_index(HID_EVENT_TYPE_ACCEL) == 0);
	assert(motion_index(HID_EVENT_TYPE_GYRO) == 1);
	assert(motion_index(HID_EVENT_TYPE_ALS) == -1);
	CFRelease(svc.dynamic_properties);
	CFRelease(svc.properties);

	struct service motion_service = { .sensor_event_type = HID_EVENT_TYPE_ACCEL };
	assert(!service_copy_event(NULL, &motion_service, NULL, HID_EVENT_TYPE_ACCEL, NULL, 0));
	cached_accel.sample.received_at = 123;
	cached_accel.sample.xyz_milli[0] = 9807;
	cached_accel.sample.xyz_milli[1] = 0;
	cached_accel.sample.xyz_milli[2] = 0;
	cached_accel_valid = true;
	IOHIDEventRef event = service_copy_event(NULL, &motion_service, NULL,
	    HID_EVENT_TYPE_ACCEL, NULL, 0);
	assert(event != NULL);
	CFRelease(event);
	cached_accel_valid = false;
	assert(!service_copy_event(NULL, &motion_service, NULL, HID_EVENT_TYPE_ACCEL, NULL, 0));

	atomic_store(&motion_report_interval_us[0], 0);
	atomic_store(&motion_report_interval_us[1], 0);
	assert(!motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(!motion_dispatch_due(HID_EVENT_TYPE_GYRO));

	atomic_store(&motion_report_interval_us[0], -1);
	atomic_store(&motion_report_interval_us[1], -1);
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(motion_dispatch_due(HID_EVENT_TYPE_GYRO));

	atomic_store(&motion_report_interval_us[0], 50000);
	motion_last_dispatch_us[0] = 0;
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	assert(!motion_dispatch_due(HID_EVENT_TYPE_ACCEL));
	usleep(60000);
	assert(motion_dispatch_due(HID_EVENT_TYPE_ACCEL));

	struct input26_motion_fusion fusion;
	struct input26_spu_motion_report report;
	const int32_t upright[3] = { 0, 9810, 0 };
	const int32_t still[3] = { 0, 0, 0 };
	input26_motion_fusion_reset(&fusion);
	assert(input26_motion_fusion_feed_accel(&fusion, upright));
	assert(input26_motion_fusion_feed_gyro(&fusion, still, 1000000000ULL, &report));
	assert(report.bytes[0] == 3);
	assert(report.bytes[1] == 0 && report.bytes[2] == 1);
	float qx, qy, qz, qw, gx, gy, gz;
	memcpy(&qx, report.bytes + 12, sizeof(qx));
	memcpy(&qy, report.bytes + 16, sizeof(qy));
	memcpy(&qz, report.bytes + 20, sizeof(qz));
	memcpy(&qw, report.bytes + 24, sizeof(qw));
	assert(fabsf(qx - 0.70710678f) < 0.001f);
	assert(fabsf(qy) < 0.001f && fabsf(qz) < 0.001f);
	assert(fabsf(qw - 0.70710678f) < 0.001f);
	gx = 2.0f * (qy * qw - qx * qz);
	gy = -2.0f * (qx * qw + qy * qz);
	gz = 2.0f * (qx * qx + qy * qy) - 1.0f;
	assert(fabsf(gx) < 0.001f && fabsf(gy + 1.0f) < 0.001f);
	assert(fabsf(gz) < 0.001f);
	memcpy(&gx, report.bytes + 40, sizeof(gx));
	memcpy(&gy, report.bytes + 44, sizeof(gy));
	memcpy(&gz, report.bytes + 48, sizeof(gz));
	assert(fabsf(gx) < 0.001f && fabsf(gy) < 0.001f);
	assert(fabsf(gz) < 0.001f);
	const int32_t flat[3] = { 0, 0, 9810 };
	const int32_t pitch_rate[3] = { 1571, 0, 0 };
	const int32_t orientations[][4] = {
		{ 9807, 0, 0, 3 },
		{ -9807, 0, 0, 4 },
		{ 0, 9807, 0, 1 },
		{ 0, -9807, 0, 2 },
		{ 0, 0, 9807, 5 },
		{ 0, 0, -9807, 6 },
	};
	for (unsigned i = 0; i < sizeof(orientations) / sizeof(orientations[0]); i++) {
		struct annibale_motion_snapshot_v2 orientation_sample = { 0 };
		for (unsigned axis = 0; axis < 3; axis++) {
			orientation_sample.sample.xyz_milli[axis] = orientations[i][axis];
		}
		assert(orientation_from_accel(&orientation_sample) == orientations[i][3]);
	}
	input26_motion_fusion_reset(&fusion);
	assert(input26_motion_fusion_feed_accel(&fusion, flat));
	fusion.have_gravity = false;
	assert(input26_motion_fusion_feed_gyro(&fusion, pitch_rate, 1000000000ULL, &report));
	for (unsigned step = 1; step <= 100; step++) {
		assert(input26_motion_fusion_feed_gyro(&fusion, pitch_rate,
		    1000000000ULL + (uint64_t)step * 10000000ULL, &report));
	}
	memcpy(&qx, report.bytes + 12, sizeof(qx));
	memcpy(&qy, report.bytes + 16, sizeof(qy));
	memcpy(&qz, report.bytes + 20, sizeof(qz));
	memcpy(&qw, report.bytes + 24, sizeof(qw));
	gx = 2.0f * (qy * qw - qx * qz);
	gy = -2.0f * (qx * qw + qy * qz);
	gz = 2.0f * (qx * qx + qy * qy) - 1.0f;
	assert(fabsf(fabsf(gx)) < 0.002f);
	assert(fabsf(gy + 1.0f) < 0.002f);
	assert(fabsf(fabsf(gz)) < 0.002f);
	return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="input26-motion-") as tmp:
    src = Path(tmp) / "check.c"
    exe = src.with_suffix("")
    src.write_text(CHECK)
    subprocess.run(["cc", "-Os", "-fblocks", "-I", str(SOURCE), "-Wl,-dead_strip",
                    "-Wl,-undefined,dynamic_lookup", "-framework", "CoreFoundation",
                    "-framework", "IOKit", str(SOURCE / "input26_motion_fusion.c"),
                    str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=10)
print("PASS: input26 motion ReportInterval gating")
