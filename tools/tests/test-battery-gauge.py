#!/usr/bin/env python3
"""Compile battery_test's real gauge display with read-only host sysctl fixtures."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'userland/src/tests/battery_test.c').read_text(encoding='utf-8')


def function(signature):
    start = SOURCE.index(signature)
    return SOURCE[start:SOURCE.index('\n}', start) + 2] + '\n'


FIXTURE = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { OK, MISSING, SHORT, OVERSIZED };
static const char *names[] = {
    "kern.annibale.battery_soh_percent", "kern.annibale.battery_cycles",
    "kern.annibale.battery_full_uah", "kern.annibale.battery_design_uah"
};
static const int *values;
static int mode, affected, seen;
static const char *usage;
static const char *history_name = "kern.annibale.battery_usage";
static size_t usage_bytes;

static int sysctlbyname(const char *key, void *out, size_t *size, void *set, size_t set_size)
{
    assert(out && size && !set && set_size == 0);
    if (!strcmp(key, history_name)) {
        if (!usage) return -1;
        if (usage_bytes <= *size) memcpy(out, usage, usage_bytes);
        *size = usage_bytes;
        return 0;
    }
    assert(*size == sizeof(int));
    for (int i = 0; i < 4; i++) {
        if (strcmp(key, names[i]) != 0) continue;
        assert(!(seen & (1 << i)));
        seen |= 1 << i;
        /* Even a failed or incorrectly sized read may have changed out. */
        *(int *)out = values[i];
        if (affected & (1 << i)) {
            if (mode == MISSING) return -1;
            if (mode == SHORT) *size = sizeof(int) - 1;
            if (mode == OVERSIZED) *size = sizeof(int) + 1;
        }
        return 0;
    }
    assert(0 && "unexpected sysctl");
    return -1;
}
'''

CHECK = r'''
static void display(int soh, int cycles, int full, int design, int failure, int mask)
{
    int data[] = {soh, cycles, full, design};
    values = data;
    mode = failure;
    affected = mask;
    seen = 0;
    show_gauge();
    assert(seen == 15);
}

int main(void)
{
    display(85, 9, 6000000, 7100000, MISSING, 15);
    display(-1, -1, 0, 0, OK, 0);
    display(0, 0, 0, 0, OK, 0);
    display(92, 86, 6000000, 7100000, OK, 0);
    display(100, 65535, 32767000, 32767000, OK, 0);
    display(101, 65536, 32767001, 32767001, OK, 0);
    display(-2, -2, -1, -1, OK, 0);
    display(88, 8, 6000000, 7100000, MISSING, 1);
    display(85, 0, 6000000, 7100000, SHORT, 6);
    display(90, 2, 6000000, 7100000, OVERSIZED, 8);
    int gauge[] = {92, 0, 6000000, 7100000};
    values = gauge;
    affected = 0;
    seen = 0;
    assert(show_usage() == 1 && !seen);
    usage = "boot_hour covered_ms discharge_uAh discharge_uWh\n";
    usage_bytes = 9000;
    assert(show_usage() == 1 && !seen);
    usage_bytes = strlen(usage);
    assert(show_usage() == 1 && !seen);
    usage_bytes++;
    assert(show_usage() == 2 && seen == 15);
    seen = 0;
    usage = "boot_hour covered_ms discharge_uAh discharge_uWh\n0 6000 1100 4400\n";
    usage_bytes = strlen(usage) + 1;
    assert(show_usage() == 0 && seen == 15);
    char discharge[1024];
    const char *discharge_header = "boot_hour covered_ms discharge_uAh discharge_uWh\n";
    const char *bad_usage[] = {
        "0 1 1", "0 1 1\n", "0 0 0 0\n", "1 3600001 0 0\n",
        "0 3 1 4\n0 4 1 4\n", "1 5 0 0\n25 3 0 0\n", "1 3 1 4\n0 6 3 12\n",
        "1 5 -1 1\n", "1 500 0 0 junk\n", "12345678 4 3 12\n", "1 40 3 12\n\n",
        "0 3600000 32768001 163840000\n", "0 3600000 32768000 163840001\n",
        "0 1 10 40\n", "0 1 9 47\n", "0 1 4294967296 0\n", "0 1 0 4294967296\n"
    };
    usage = discharge;
    seen = 0;
    for (size_t i = 0; i < sizeof(bad_usage) / sizeof(*bad_usage); ++i) {
        usage_bytes = (size_t)snprintf(discharge, sizeof(discharge), "%s%s", discharge_header, bad_usage[i]) + 1;
        assert(show_usage() == 1 && !seen);
    }
    usage_bytes = (size_t)snprintf(discharge, sizeof(discharge), "%s1 50 0 0\n", discharge_header) + 1;
    discharge[strlen(discharge_header)] = '\0';
    assert(show_usage() == 1 && !seen);
    usage_bytes = (size_t)snprintf(discharge, sizeof(discharge), "%s75 15000 1300 5200\n98 2000 600 2400\n", discharge_header) + 1;
    assert(show_usage() == 0 && seen == 15);
    seen = 0;
    usage_bytes = (size_t)snprintf(discharge, sizeof(discharge), "%s0 1 0 0\n", discharge_header) + 1;
    assert(show_usage() == 0 && seen == 15);
    seen = 0;
    size_t used = (size_t)snprintf(discharge, sizeof(discharge), "%s", discharge_header);
    for (int i = 0; i < 24; ++i) {
        used += (size_t)snprintf(discharge + used, sizeof(discharge) - used, "%d 3600000 32768000 163840000\n", i);
        assert(used < sizeof(discharge));
    }
    usage_bytes = used + 1;
    assert(show_usage() == 0 && seen == 15);
    history_name = "kern.annibale.display_usage";
    seen = 0;
    assert(show_display() == 1); /* old header */
    usage = NULL;
    assert(show_display() == 1);
    const char *header = "boot_hour known_ms requested_on_ms\n";
    usage = header;
    usage_bytes = 9000;
    assert(show_display() == 1);
    usage_bytes = strlen(header);
    assert(show_display() == 1);
    const char *bad[] = {
        "0 1 1", "0 1\n", "0 1 2\n", "1 0 0\n", "1 3600001 0\n",
        "0 3 2\n0 4 2\n", "1 5 0\n25 3 0\n", "1 3 1\n0 6 3\n",
        "1 5 -1\n", "1 500 0 junk\n", "12345678 4 3\n", "1 40 3\n\n"
    };
    char buf[1024];
    usage = buf;
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        usage_bytes = (size_t)snprintf(buf, sizeof(buf), "%s%s", header, bad[i]) + 1;
        assert(show_display() == 1);
    }
    usage_bytes = (size_t)snprintf(buf, sizeof(buf), "%s1 50 0\n", header) + 1;
    buf[strlen(header)] = '\0';
    assert(show_display() == 1);
    usage = header;
    usage_bytes = strlen(header) + 1;
    assert(show_display() == 2);
    usage = buf;
    usage_bytes = (size_t)snprintf(buf, sizeof(buf), "%s0 2000 1000\n1 3000 2000\n", header) + 1;
    assert(show_display() == 0);
    usage_bytes = (size_t)snprintf(buf, sizeof(buf), "%s77 3600000 0\n100 35 25\n", header) + 1;
    assert(show_display() == 0 && !seen);
    return 0;
}
'''


def main():
    code = (FIXTURE + function('static int\nkernel(const char *name)') +
            function('static void\nshow_gauge(void)') + function('static const char *\nhistory_rows(') +
            function('static int\nhistory_field(') + function('static int\nhistory_interval(') +
            function('static int\nshow_usage(void)') +
            function('static int\nshow_display(void)') + CHECK)
    assert 'show_gauge();' in function('static void\nonce(void)')
    with tempfile.TemporaryDirectory(prefix='gauge-readout-') as tmp:
        src = Path(tmp) / 'probe.c'
        exe = Path(tmp) / ('probe.exe' if os.name == 'nt' else 'probe')
        src.write_text(code, encoding='utf-8')
        cc = shlex.split(os.environ.get('CC', 'gcc' if os.name == 'nt' else 'cc'))
        subprocess.run([*cc, '-std=c11', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(exe)], check=True)
        lines = subprocess.check_output([str(exe)], text=True).splitlines()
    absent = ('n/a', 'n/a', 'n/a', 'n/a')
    expected = [
        absent, absent, ('0%', '0', 'n/a', 'n/a'),
        ('92%', '86', '6000000 uAh', '7100000 uAh'),
        ('100%', '65535', '32767000 uAh', '32767000 uAh'),
        absent, absent,
        ('n/a', '8', '6000000 uAh', '7100000 uAh'),
        ('85%', 'n/a', 'n/a', '7100000 uAh'),
        ('90%', '2', '6000000 uAh', 'n/a'),
    ]
    summary = 'battery_test: gauge: SOH 92%, cycles 0, learned full 6000000 uAh, design 7100000 uAh'
    discharge_header = 'boot_hour covered_ms discharge_uAh discharge_uWh'
    assert lines[len(expected):] == ['battery_test: discharge history unavailable'] * 3 + [
        summary, 'battery_test: no measured discharge intervals', summary,
        discharge_header, '0 6000 1100 4400',
        'battery_test: observed discharge 1100 uAh, 4400 uWh, covered 6000 ms'] + [
        'battery_test: discharge history unavailable'] * 18 + [
        summary, discharge_header, '75 15000 1300 5200', '98 2000 600 2400',
        'battery_test: observed discharge 1900 uAh, 7600 uWh, covered 17000 ms',
        summary, discharge_header, '0 1 0 0',
        'battery_test: observed discharge 0 uAh, 0 uWh, covered 1 ms',
        summary, discharge_header] + [f'{i} 3600000 32768000 163840000' for i in range(24)] + [
        'battery_test: observed discharge 786432000 uAh, 3932160000 uWh, covered 86400000 ms'] + [
        'battery_test: display history unavailable'] * 17 + [
        'battery_test: no known display intervals',
        'boot_hour known_ms requested_on_ms', '0 2000 1000', '1 3000 2000',
        'battery_test: display requested on 3000 ms, known 5000 ms (not unlock time)',
        'boot_hour known_ms requested_on_ms', '77 3600000 0', '100 35 25',
        'battery_test: display requested on 25 ms, known 3600035 ms (not unlock time)'], lines
    assert 'return show_display();' in function('int\nmain(int argc, char **argv)')
    assert 'return show_usage();' in function('int\nmain(int argc, char **argv)')
    for actual, fields in zip(lines, expected):
        wanted = 'battery_test: gauge: SOH %s, cycles %s, learned full %s, design %s' % fields
        assert actual == wanted, (actual, wanted)
    print(f'battery_test gauge readout: {len(expected)} gauge + 26 discharge + 20 display cases passed')


if __name__ == '__main__':
    main()
