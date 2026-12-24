#!/usr/bin/env python3
"""Build the actual input HAL functions with a memory-only read and lock stub."""
import os
from pathlib import Path
import re
import subprocess
import tempfile


SERVICES = Path(__file__).resolve().parents[2] / "userland/src/services"


def source():
    hal = (SERVICES / "audio_plugin.c").read_text(encoding="utf-8")
    codec = (SERVICES / "audio_plugin_codec.inc").read_text(encoding="utf-8")
    assert '#include "audio_plugin_codec.inc"' in hal
    states = codec[codec.index("static int mic ="):codec.index("static int mic_peak;") + len("static int mic_peak;")]
    methods = codec[codec.index("static void\ncodec_open("):]
    channels = re.search(r"^#define CODEC_CHANNELS\s+(\d+)", hal, re.MULTILINE)
    assert channels and int(channels[1]) == 4
    return HOST + states + "\n" + methods + CASES


HOST = r"""
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#ifndef O_NONBLOCK
#define O_NONBLOCK 0x400
#endif
typedef uint32_t UInt32;
typedef uint64_t UInt64;
#define CODEC_CHANNELS 4
#define ANNIBALE_AUDIO_RATE 48000
#define ANNIBALE_AUDIO_DEVICE "legacy-stub"
#define say(...) ((void)0)
static int lock, denied, busy, opens, closes, calls, interrupted, empty;
static int try_acquire(int *p) {
    assert(p == &lock && !*p);
    if (busy) return EBUSY;
    *p = 1;
    return 0;
}
static void release(int *p) { assert(p == &lock && *p); *p = 0; }
static int host_open(const char *name, int flags) {
    assert(flags == (O_RDONLY | O_NONBLOCK));
    ++opens;
    if (denied && strcmp(name, ANNIBALE_AUDIO_DEVICE)) { errno = denied; return -1; }
    return 42;
}
static int host_close(int fd) { assert(fd == 42); ++closes; return 0; }
static ssize_t host_read(int fd, void *dst, size_t bytes) {
    const int16_t test[] = {INT16_MIN, 123, 456};
    assert(lock && fd == 42 && bytes == 8);
    ++calls;
    if (interrupted) { --interrupted; errno = EINTR; return -1; }
    if (empty) { errno = EAGAIN; return -1; }
    memcpy(dst, test, sizeof(test));
    return sizeof(test);
}
#define pthread_mutex_trylock try_acquire
#define pthread_mutex_unlock release
#define open host_open
#define close host_close
#define read host_read
"""

CASES = r"""
static void verify(int16_t *dst, int data) {
    const int16_t pattern[4] = {INT16_MIN, 123, 456, 0};
    for (int i=0; i<16; ++i) assert(dst[i] == (data ? pattern[i/4] : 0));
    assert(!lock);
}
int main(void) {
    int16_t dst[16];
    memset(dst, 0x55, sizeof(dst));
    denied = EACCES;
    codec_open();
    assert(mic == -1 && opens == 1);
    codec_read(dst, 4);
    verify(dst, 0);
    codec_close();
    assert(!closes && !calls);
    denied = ENOENT;
    codec_open();
    assert(opens == 3 && mic == 42);
    busy = 1;
    memset(dst, 0x55, sizeof(dst));
    codec_read(dst, 4);
    verify(dst, 0);
    assert(!calls && !mic_frames);
    busy = 0;
    interrupted = 1;
    codec_read(dst, 4);
    verify(dst, 1);
    assert(calls == 2 && mic_heard == 3 && mic_peak == 32768);
    interrupted = 3;
    codec_read(dst, 4);
    verify(dst, 0);
    assert(calls == 4 && interrupted == 1);
    interrupted = 0;
    empty = 1;
    codec_read(dst, 4);
    verify(dst, 0);
    assert(calls == 5 && mic_heard == 3 && mic_frames == 12);
    codec_close();
    assert(closes == 1 && mic == -1);
    denied = empty = 0;
    codec_open();
    assert(opens == 4 && !mic_frames && !mic_short && !mic_heard && !mic_peak);
    codec_read(dst, 4);
    verify(dst, 1);
    codec_close();
    assert(closes == 2);
    puts("input HAL: denial, lock contention, partial and interrupted reads, reopen passed");
    return 0;
}
"""


def main():
    with tempfile.TemporaryDirectory(prefix="audio-codec-input-") as folder:
        path = Path(folder) / "codec.c"
        exe = Path(folder) / ("codec.exe" if os.name == "nt" else "codec")
        path.write_text(source(), encoding="utf-8")
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                        str(path), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
