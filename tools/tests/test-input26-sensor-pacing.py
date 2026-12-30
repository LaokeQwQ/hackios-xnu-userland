#!/usr/bin/env python3
"""Host ASan+UBSan test for input26 dynamic sensor pacing (Measure/ARKit) & mag SPU wiring."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SVC_DIR = ROOT / "userland/src/services"


def extract_pass_delay(src: str) -> str:
    m = re.search(r"#define SENSOR_PASS_US.*?\nstatic uint32_t\nsensor_reader_pass_delay_us\(.*?\n\}", src, re.S)
    assert m is not None, "sensor_reader_pass_delay_us not found in input26_sensor_reader.inc"
    return m.group(0)


def main() -> int:
    reader_src = (SVC_DIR / "input26_sensor_reader.inc").read_text(encoding="utf-8")
    svc_src = (SVC_DIR / "input26_service.c").read_text(encoding="utf-8")
    mag_src = (SVC_DIR / "input26_mag.c").read_text(encoding="utf-8")

    # Static contract checks for Compass SPU transport + plugin types + predicted/actual SPU binding.
    assert "HID_USAGE_APPLE_MAG" in svc_src
    assert re.search(r"HID_USAGE_APPLE_ACCEL\s*\|\|\s*usage\s*==\s*HID_USAGE_APPLE_GYRO\s*\|\|\s*\n?\s*usage\s*==\s*HID_USAGE_APPLE_MAG", svc_src), \
        "HID_USAGE_APPLE_MAG must receive SPU Transport + IOCFPlugInTypes in input26_service.c"
    assert 'bind_spu_id(next_spu_id, "magnetometer predicted")' in svc_src
    assert 'input26_bind_spu_id((uint64_t)registry_id, "magnetometer actual")' in mag_src

    snippet = extract_pass_delay(reader_src)
    # Remove the sensor_reader struct referencing IOHID types before compiling standalone.
    snippet = re.sub(r"static struct \{.*?\} sensor_reader;\s*", "", snippet, flags=re.S)
    harness = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
""" + snippet + r"""
int main(void) {
    /* Idle / unconfigured / stopped -> 50 ms default cadence (20 Hz). */
    assert(sensor_reader_pass_delay_us(-1, -1, -1, -1) == 50000u);
    assert(sensor_reader_pass_delay_us(0, 0, 0, 0) == 50000u);
    assert(sensor_reader_pass_delay_us(100000, 100000, 100000, 100000) == 50000u);

    /* ARKit / Measure requests 200 Hz (5000 us) gyro + accel -> 5 ms pacing. */
    assert(sensor_reader_pass_delay_us(5000, 5000, 10000, -1) == 5000u);
    /* CoreMotion 100 Hz (10000 us) -> 10 ms pacing. */
    assert(sensor_reader_pass_delay_us(10000, -1, 0, -1) == 10000u);
    /* Compass active mag at 20 ms -> 20 ms pacing. */
    assert(sensor_reader_pass_delay_us(0, 0, 0, 20000) == 20000u);
    /* Extreme sub-millisecond request clamped to 2 ms floor. */
    assert(sensor_reader_pass_delay_us(500, 5000, 10000, 20000) == 2000u);

    puts("test-input26-sensor-pacing: PASS (ASan+UBSan)");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="sensor-pacing-") as td:
        c = Path(td) / "test.c"
        exe = Path(td) / "test"
        c.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(c), "-o", str(exe)],
            check=True,
        )
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        subprocess.run([str(exe)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
