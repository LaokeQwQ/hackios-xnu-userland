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
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#define ANNIBALE_AUDIO_SET_VOLUME 42
typedef float Float32;
#define say(...) ((void)0)
static float volume = 1;
static unsigned speaker_muted;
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
static int fake_ioctl(int fd, int op, struct annibale_audio_volume *v) {
    assert(fd == 20 + opens && op == ANNIBALE_AUDIO_SET_VOLUME);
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
    speaker_prepare();
    assert(sink == -1 && opens == 2 && speaker_write(pcm, 4) == -1);
    volume = 0.5f;
    speaker_muted = 1;
    volume_to_kernel();
    present = 1;
    gain_error = EINTR;
    speaker_prepare();
    assert(opens == 4 && controls == 2 && saved.below == 192 && saved.muted);
    assert(speaker_write(pcm, 4) == 4 && writes == 1);
    speaker_prepare();
    assert(opens == 4 && controls == 2);
    speaker_muted = 0;
    gain_error = EAGAIN;
    volume_to_kernel();
    assert(speaker_write(pcm, 4) == -1 && writes == 1);
    speaker_prepare();
    assert(controls == 4 && !saved.muted && closes == 0);
    write_error = EAGAIN;
    assert(speaker_write(pcm, 4) == -1 && writes == 2);
    speaker_prepare();
    assert(opens == 4 && closes == 0);
    write_error = EIO;
    assert(speaker_write(pcm, 4) == -1 && writes == 3 && !closes);
    write_error = 0;
    speaker_prepare();
    assert(opens == 6 && closes == 1 && saved.below == 192 && !saved.muted);
    assert(speaker_write(pcm, 4) == 4 && writes == 4);
    volume = 0.0f;
    gain_error = ENODEV;
    volume_to_kernel();
    assert(speaker_write(pcm, 4) == -1 && writes == 4);
    present = 0;
    speaker_prepare();
    assert(sink == -1 && closes == 2 && opens == 8);
    present = 1;
    speaker_prepare();
    assert(saved.muted && opens == 10 && speaker_write(pcm, 4) == 4);
    return 0;
}
"""


def main():
    source = "#include <stdint.h>\n" + block("#define ANNIBALE_AUDIO_DEVICE", "#include <sys/ioccom.h>", ABI)
    source += block("struct annibale_audio_volume {", "#define ANNIBALE_AUDIO_SET_VOLUME", ABI)
    source += DEFS + block("static unsigned int speaker_fault", "static Float64 ticks_per_frame;")
    source += re.search(r"^#define VOLUME_RANGE_DB.*$", SOURCE, re.M)[0] + "\n"
    source += block("static Float32\nscalar_to_db", "static Float32\ndb_to_scalar")
    source += block("static void\nspeaker_failure", "/* The device with this object") + MAIN
    assert "if (d->running++ == 0)" in block("\nstart_io(", "\nstop_io(")
    assert "speaker_prepare();" in block("\nstart_io(", "\nstop_io(")
    assert "speaker_write(buffer, wanted)" in block("\ndo_io_operation(", "static AudioServerPlugInDriverInterface interface")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "speaker.c"
        p.write_text(source, encoding="utf-8")
        exe = p.with_suffix(".exe")
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run([*cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(p), "-lm", "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True, timeout=10)
    print("PASS speaker late open, mute replay, gain failure, no RT retries and session recovery")


if __name__ == "__main__":
    main()
