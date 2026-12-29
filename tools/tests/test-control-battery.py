#!/usr/bin/env python3
"""Exercise the control app's real gauge reader with synthetic, read-only sysctls."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


APPS = Path(__file__).resolve().parents[2] / "userland/src/apps"

FIXTURE = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>

typedef int BOOL;
enum { NO, YES };
enum { PRESENT, SOC, CYCLES, SOH, COUNT };
enum { GOOD, FAILED, SHORT, LONG };
static int samples[COUNT], faults[COUNT], reads[COUNT];

static int sysctlbyname(const char *name, void *out, size_t *len, void *in, size_t size)
{
    static const char *const names[COUNT] = {
        "kern.annibale.battery_present", "kern.annibale.battery_soc",
        "kern.annibale.battery_cycles", "kern.annibale.battery_soh_percent"
    };
    assert(out && len && *len == sizeof(int) && !in && !size);
    for (int i = 0; i < COUNT; ++i) {
        if (strcmp(name, names[i])) continue;
        assert(++reads[i] == 1);
        /* Even failed or short reads may have overwritten the value. */
        *(int *)out = samples[i];
        if (faults[i] == SHORT) --*len;
        if (faults[i] == LONG) ++*len;
        return faults[i] == FAILED ? -1 : 0;
    }
    assert(0 && "use the gauge SOH, never a rounded capacity ratio");
    return -1;
}
"""
TEST = r"""
static void check(int soc, int cycles, int soh, int fault, int field,
                  int expect_soc, int expect_cycles, int expect_soh)
{
    samples[SOC] = soc;
    samples[CYCLES] = cycles;
    samples[SOH] = soh;
    memset(faults, 0, sizeof(faults));
    memset(reads, 0, sizeof(reads));
    faults[field] = fault;
    struct ann_control_gauge g = read_control_gauge();
    int present = samples[PRESENT] == 1 && !faults[PRESENT];
    assert(g.present == present && reads[PRESENT] == 1);
    for (int i = SOC; i < COUNT; ++i) assert(reads[i] == present);
    assert(g.soc == expect_soc && g.cycles == expect_cycles && g.soh == expect_soh);
}

int main(void)
{
    for (int i = -1; i <= 2; ++i) {
        samples[PRESENT] = i;
        if (i != 1) check(100, 1, 90, GOOD, PRESENT, -1, -1, -1);
    }
    samples[PRESENT] = 1;
    check(0, 0, 0, GOOD, PRESENT, 0, 0, 0);
    check(100, 65535, 100, GOOD, PRESENT, 100, 65535, 100);
    check(101, 65536, 101, GOOD, PRESENT, -1, -1, -1);
    check(-1, -2, -1, GOOD, PRESENT, -1, -1, -1);
    for (int i = 0; i <= 100; ++i) check(i, i + 20, 100 - i, GOOD, PRESENT, i, i + 20, 100 - i);
    for (int fault = FAILED; fault <= LONG; ++fault) {
        check(30, 45, 91, fault, PRESENT, -1, -1, -1);
        check(30, 45, 91, fault, SOC, -1, 45, 91);
        check(30, 45, 91, fault, CYCLES, 30, -1, 91);
        check(30, 45, 91, fault, SOH, 30, 45, -1);
    }
    return 0;
}
"""


def main():
    src = (APPS / "control_app_client.m").read_text(encoding="utf-8")
    start = src.index("static BOOL\nread_sysctl_int(")
    end = src.index("static NSString *\nread_sysctl_string", start)
    with tempfile.TemporaryDirectory(prefix="control-battery-") as tmp:
        source = Path(tmp) / "gauge.c"
        binary = Path(tmp) / "gauge"
        source.write_text(FIXTURE + src[start:end] + TEST, encoding="utf-8")
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run([*cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", str(source),
                        "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=10)

    assert "t.gaugeSohPct = gauge.soh;" in src and "self.gaugeSohPct >= 0" in src
    assert "self.cycles >= 0" in src and "self.chargerAction == 4" in src
    for name in ("control_app_power.inc", "control_app_main.m"):
        view = (APPS / name).read_text(encoding="utf-8")
        assert "[_telemetry batteryGaugeText]" in view
        assert "_telemetry.socPct >= 0" in view and "_telemetry.currentValid" in view
    print("PASS: direct gauge SOH, real zero, missing and malformed fields, both control app views")


if __name__ == "__main__":
    main()

