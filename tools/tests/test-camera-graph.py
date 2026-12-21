#!/usr/bin/env python3
"""Exercise camera graph transitions with real worker/format code and host stubs."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

TESTS = Path(__file__).resolve().parent
SERVICES = TESTS.parents[1] / "userland/src/services"


def section(source, start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]


def run(case, tmp):
    cc = shlex.split(os.environ.get("CC", "gcc" if os.name == "nt" else "cc"))
    exe = tmp / (case + (".exe" if os.name == "nt" else ""))
    subprocess.run([
        *cc, "-std=c11", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror",
        "-I", str(tmp), "-I", str(SERVICES), str(TESTS / (case + ".fixture.c")),
        "-o", str(exe),
    ], check=True, timeout=60)
    subprocess.run([str(exe)], check=True, timeout=20)


def main():
    camera, stream, worker = (
        (SERVICES / name).read_text(encoding="utf-8")
        for name in ("camera_device.c", "camera_device_stream.inc", "camera_device_worker.inc")
    )
    with tempfile.TemporaryDirectory(prefix="camera-graph-") as directory:
        tmp = Path(directory)
        # The colour fixture is single-threaded. Keep the actual dictionary and
        # its keys/values, substituting only the dispatch_once block syntax.
        colour = section(camera, "static CFDictionaryRef\ncolour_attachments(", "#define MAX_ZOOM")
        colour = colour.replace("dispatch_once(&once, ^{", "if (!once++) {").replace("\t});", "\t}")
        (tmp / "sdr_colour.inc").write_text(colour, encoding="utf-8")
        run("camera-colour", tmp)

        types = (
            section(camera, "#define HELD", "#define PICTURE_OUTPUTS")
            + section(camera, "static const struct camera {", "static struct stream *\nstream_of")
            + section(worker, "enum { AF_WATCH", "static void\naf_go(")
            + section(worker, "struct flash_meter {", "static bool\nflash_wait_for_exposure")
            + section(stream, "struct shot_env {", "static CVPixelBufferRef\npicture_buffer")
        )
        functions = (
            section(stream, "static void\nlet_go(", "static void\nmd_put(")
            + section(stream, "enum worker_step {", "/*\n * A photograph does not render")
            + section(worker, "static void\nworker_fault_if_active(", "static kern_return_t\nworker_set_realtime(")
            + worker[worker.index("static void *\nworker("):]
            + section(stream, "#define MAX_STREAMS", "static void\nadd_absent(")
        )
        (tmp / "types.inc").write_text(types, encoding="utf-8")
        (tmp / "functions.inc").write_text(functions, encoding="utf-8")
        run("camera-stop", tmp)


if __name__ == "__main__":
    main()
