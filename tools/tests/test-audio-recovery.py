#!/usr/bin/env python3
"""Exercise the speaker descriptor and gain lifecycle without CoreAudio or a device."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

SERVICES = Path(__file__).resolve().parents[2] / "userland/src/services"
SOURCE = (SERVICES / "audio_plugin.c").read_text(encoding="utf-8")
ABI = (SERVICES / "annibale_audio.h").read_text(encoding="utf-8")


def block(start, stop, source=SOURCE):
    a = source.index(start)
    return source[a:source.index(stop, a)]


DEFS = r"""
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#define ANNIBALE_AUDIO_SET_VOLUME 42
#define ANNIBALE_AUDIO_SET_ROUTE 43
#define SPK ANNIBALE_AUDIO_ROUTE_SPEAKER
#define RCV ANNIBALE_AUDIO_ROUTE_RECEIVER
typedef float Float32;
#define say(...) ((void)0)
static float volume = 1;
static unsigned speaker_muted, receiver_muted;
static float receiver_volume = 0.25f;
static unsigned route_controls;
static uint32_t chosen_route;
static int route_error, forever_interrupted;
static int sink = -1;
static int present, opens, closes, writes, controls, gain_error, write_error;
static struct annibale_audio_volume saved;
static int fake_open(const char *name, int flags) {
    assert(!strcmp(name, ANNIBALE_AUDIO_DEVICE));
    opens++;
    if (!present || flags == O_RDWR) { errno = ENOENT; return -1; }
    assert(flags == O_WRONLY);
    return 20 + opens;
}
static int fake_close(int fd) {
    assert(fd == 20 + opens);
    closes++;
    return 0;
}
static int fake_ioctl(int fd, int op, const void *data) {
    assert(fd == 20 + opens);
    if (forever_interrupted) {
        assert(++forever_interrupted <= 3);
        errno = EINTR;
        return -1;
    }
    if (op == ANNIBALE_AUDIO_SET_ROUTE) {
        const struct annibale_audio_route *r = data;
        route_controls++;
        if (route_error) { errno = route_error; route_error = 0; return -1; }
        chosen_route = r->route;
        return 0;
    }
    assert(op == ANNIBALE_AUDIO_SET_VOLUME);
    const struct annibale_audio_volume *v = data;
    controls++;
    if (gain_error) { errno = gain_error; gain_error = 0; return -1; }
    saved = *v;
    return 0;
}
static ssize_t fake_write(int fd, const void *buf, size_t count) {
    assert(fd == 20 + opens && buf && count == 4);
    writes++;
    if (write_error) { errno = write_error; return -1; }
    return (ssize_t)count;
}
#define write fake_write
#define open fake_open
#define close fake_close
#define ioctl fake_ioctl
"""

MAIN = r"""
int main(void) {
    const char pcm[4] = {0};
    speaker_prepare(SPK);
    assert(sink == -1 && opens == 2 && speaker_write(SPK, pcm, 4) == -1);
    volume = 0.5f;
    speaker_muted = 1;
    volume_to_kernel();
    present = 1;
    gain_error = EINTR;
    speaker_prepare(SPK);
    assert(opens == 4 && controls == 2 && saved.below == 192 && saved.muted);
    assert(speaker_write(SPK, pcm, 4) == 4 && writes == 1);
    speaker_prepare(SPK);
    assert(opens == 4 && controls == 2);
    speaker_muted = 0;
    gain_error = EAGAIN;
    volume_to_kernel();
    assert(speaker_write(SPK, pcm, 4) == -1 && writes == 1);
    speaker_prepare(SPK);
    assert(controls == 4 && !saved.muted && closes == 0);
    write_error = EAGAIN;
    assert(speaker_write(SPK, pcm, 4) == -1 && writes == 2);
    speaker_prepare(SPK);
    assert(opens == 4 && closes == 0);
    write_error = EIO;
    assert(speaker_write(SPK, pcm, 4) == -1 && writes == 3 && !closes);
    write_error = 0;
    speaker_prepare(SPK);
    assert(opens == 6 && closes == 1 && saved.below == 192 && !saved.muted);
    assert(speaker_write(SPK, pcm, 4) == 4 && writes == 4);
    volume = 0.0f;
    gain_error = ENODEV;
    volume_to_kernel();
    assert(speaker_write(SPK, pcm, 4) == -1 && writes == 4);
    present = 0;
    speaker_prepare(SPK);
    assert(sink == -1 && closes == 2 && opens == 8);
    present = 1;
    speaker_prepare(SPK);
    assert(saved.muted && opens == 10 && speaker_write(SPK, pcm, 4) == 4);
    assert(chosen_route == SPK && route_controls == 3);
    int before = writes;
    route_error = EIO;
    assert(speaker_write(RCV, pcm, 4) == -1 && writes == before && output_route == UINT32_MAX);
    /* Even the old route must be explicitly restored after a route failure. */
    assert(speaker_write(SPK, pcm, 4) == 4 && saved.muted && chosen_route == SPK);
    gain_error = EAGAIN;
    assert(speaker_write(RCV, pcm, 4) == -1 && writes == before + 1 && chosen_route == RCV);
    assert(speaker_write(RCV, pcm, 4) == -1 && writes == before + 1);
    route_error = EINTR;
    speaker_prepare(RCV);
    assert(chosen_route == RCV && !saved.muted && saved.below == 288 && opens == 12);
    receiver_muted = 1;
    volume_to_kernel();
    assert(saved.muted && speaker_write(RCV, pcm, 4) == 4);
    receiver_muted = 0;
    assert(speaker_write(SPK, pcm, 4) == 4 && saved.muted && saved.below == 384);
    assert(speaker_write(RCV, pcm, 4) == 4 && !saved.muted && saved.below == 288);
    before = writes;
    assert(speaker_write(47, pcm, 4) == -1 && writes == before);
    /* A transient gain error must not leave a running stream permanently silent. */
    gain_error = EBUSY;
    receiver_muted = 1;
    volume_to_kernel();
    assert(speaker_write(RCV, pcm, 4) == -1 && writes == before);
    assert(speaker_write(RCV, pcm, 4) == 4 && writes == before + 1 && saved.muted);
    ++before;
    /* Permanent errors cannot be "repaired" by writing the unconfigured PCM. */
    gain_error = EINVAL;
    volume_to_kernel();
    int n = controls;
    for (unsigned i = 0; i < 16; i++) {
        assert(speaker_write(RCV, pcm, 4) == -1 && writes == before && controls == n);
    }
    forever_interrupted = 1;
    volume_to_kernel();
    assert(forever_interrupted == 3 && speaker_unconfigured);
    forever_interrupted = 1;
    assert(speaker_write(SPK, pcm, 4) == -1 && writes == before && forever_interrupted == 3);
    forever_interrupted = 0;
    assert(speaker_write(SPK, pcm, 4) == 4 && writes == before + 1 && saved.muted);
    return 0;
}
"""


def main():
    source = "#include <stdint.h>\n" + block("#define ANNIBALE_AUDIO_DEVICE", "#include <sys/ioccom.h>", ABI)
    source += block("struct annibale_audio_volume {", "#define ANNIBALE_AUDIO_SET_VOLUME", ABI)
    source += block("#define ANNIBALE_AUDIO_ROUTE_SPEAKER", "#define ANNIBALE_AUDIO_SET_ROUTE", ABI)
    source += DEFS
    source += re.search(r"^#define VOLUME_RANGE_DB.*$", SOURCE, re.M)[0] + "\n"
    controls = (SERVICES / "audio_plugin_controls.inc").read_text(encoding="utf-8")
    source += block("static Float32\nscalar_to_db", "static Float32\ndb_to_scalar", controls)
    assert '#include "audio_plugin_output.inc"' in SOURCE
    source += (SERVICES / "audio_plugin_output.inc").read_text(encoding="utf-8") + MAIN
    assert "if (d->running++ == 0)" in block("\nstart_io(", "\nstop_io(")
    assert "speaker_prepare(d->object == OBJECT_RECEIVER" in block("\nstart_io(", "\nstop_io(")
    assert "speaker_write(route, buffer, wanted)" in block("\ndo_io_operation(", "static AudioServerPlugInDriverInterface interface")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "speaker.c"
        p.write_text(source, encoding="utf-8")
        exe = p.with_suffix(".exe")
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run([*cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(p), "-lm", "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True, timeout=10)
    print("PASS speaker/receiver selection, failure isolation, mute replay, session recovery and no PCM retries")


if __name__ == "__main__":
    main()
