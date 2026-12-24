#!/usr/bin/env python3
"""Host test for the two HID mode callbacks with fault-injected device I/O."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services/input26_service.c"

PRE = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#ifndef O_NONBLOCK
#define O_NONBLOCK 0x100000 /* flag for the fake POSIX open on MinGW */
#endif
#define CFEqual(x,y) (!strcmp((x),(y)))
#define CFSTR(x) (x)
#define CFGetTypeID(x) 1
#define CFNumberGetTypeID() 1
#define CFNumberGetValue(v,t,out) ((v) ? (*(out) = *(v), true) : false)
#define HID_EVENT_TYPE_PROXIMITY 4
#define ANNIBALE_TOUCH_DEVICE "touch"
#define ANNIBALE_SENSORS_DEVICE "prox"
#define ANNIBALE_TOUCH_SET_MODE 0
#define ANNIBALE_SENSORS_PROX_MODE 1
#define say(...) ((void)0)
struct service { int sensor_event_type; };
static unsigned opens, closes, calls[2], last[2], failures;
static int open_error, error;
static int fake_open(const char *name, int flags) {
    assert(flags & O_NONBLOCK);
    opens++;
    if (open_error) { errno = open_error; return -1; }
    return strcmp(name, "touch") == 0 ? 10 : 11;
}
static int fake_close(int fd) {
    assert(fd == 10 || fd == 11);
    closes++;
    return 0;
}
static int fake_ioctl(int fd, unsigned long request, uint32_t *mode) {
    assert(request < 2 && fd == 10 + (int)request);
    calls[request]++;
    if (failures) { failures--; *mode = 999; errno = error; return -1; }
    last[request] = *mode;
    return 0;
}
#define open fake_open
#define close fake_close
#define ioctl fake_ioctl
"""

MAIN = r"""
int main(void) {
    struct service s = { 0 };
    const char *touch = "TouchDetectionMode", *prox = "DetectionMode";
    int zero = 0, on = 1, off = 0x1fe;
    forward(&s, touch, NULL);
    assert(opens == 0);
    open_error = ENOENT;
    forward(&s, touch, &zero);
    assert(opens == 1 && !calls[0]);
    open_error = 0;
    forward(&s, touch, &zero);
    forward(&s, touch, &zero);
    assert(opens == 2 && calls[0] == 1 && last[0] == 0);
    error = EAGAIN; failures = 1;
    forward(&s, touch, &off);
    assert(!touch_request.delivered && calls[0] == 2);
    forward(&s, touch, &off);
    assert(calls[0] == 3 && last[0] == (unsigned)off && atomic_load(&touch_mode) == off);
    error = ENODEV; failures = 1;
    forward(&s, touch, &on);
    assert(opens == 3 && closes == 1 && calls[0] == 5 && last[0] == 1);
    error = ENXIO; failures = 2;
    forward(&s, touch, &off);
    assert(opens == 4 && calls[0] == 7 && closes == 3 && touch_request.fd < 0);
    forward(&s, touch, &off);
    assert(opens == 5 && calls[0] == 8 && last[0] == (unsigned)off);
    forward(&s, prox, &on);
    assert(!calls[1]);
    s.sensor_event_type = HID_EVENT_TYPE_PROXIMITY;
    error = EINTR; failures = 1;
    forward(&s, prox, &on);
    assert(calls[1] == 2 && last[1] == 1 && opens == 6);
    error = EBADF; failures = 1;
    forward(&s, prox, &zero);
    assert(closes == 3 && opens == 7 && last[1] == 0);
    forward(&s, prox, &zero);
    assert(calls[1] == 4 && atomic_load(&prox_detection_mode) == 0);
    assert(atomic_load(&prox_mode_generation) == 3 && calls[0] == 8);
    return 0;
}
"""


def main():
    source = SOURCE.read_text(encoding="utf-8")
    a = source.index("static _Atomic int touch_mode;")
    b = source.index("static pthread_mutex_t environment_lock", a)
    c = source.index('    if (CFEqual(key, CFSTR("TouchDetectionMode"))', b)
    d = source.index("    return true;\n}", c)
    code = PRE + source[a:b] + "static void forward(struct service *srv, const char *key, const int *value) {\n"
    code += source[c:d] + "}\n" + MAIN
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "modes.c"
        path.write_text(code, encoding="utf-8")
        exe = path.with_suffix(".exe")
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run([*cc, "-Wall", "-Wextra", "-Werror", "-std=c11", "-pthread",
                        str(path), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], timeout=10, check=True)
    print("PASS: independent touch/proximity mode delivery, late open, coalescing and bounded reconnect")


if __name__ == "__main__":
    main()
