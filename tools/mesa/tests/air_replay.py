"""Compile iOS Metal shaders and run a C test against the matching host AIR and NIR libraries."""
import pathlib
import subprocess
import tempfile

USERLAND = pathlib.Path(__file__).resolve().parents[3]
REPLAY = USERLAND / "build/mesa-host-replay"
AIR_DIR = USERLAND / "tools/mesa/air"


def find_replay_dirs():
    for src in sorted(REPLAY.glob("mesa-26.2.5-*"), reverse=True):
        build = REPLAY / ("build-" + src.name.removeprefix("mesa-26.2.5-"))
        if (build / "src/compiler/air/libair.a").is_file():
            return src, build
    raise SystemExit("missing host replay tree, run tools/air/mk-replay.sh first")


def run_shader_test(metal_src, harness):
    mesa_src, mesa_bld = find_replay_dirs()
    with tempfile.TemporaryDirectory(prefix="air-shader-") as td:
        tdir = pathlib.Path(td)
        metal_file = tdir / "shaders.metal"
        air_file = tdir / "shaders.air"
        lib_file = tdir / "shaders.metallib"
        c_file = tdir / "shader_test.c"
        exe_file = tdir / "shader_test"
        cache_dir = tdir / "cache"

        metal_file.write_text(metal_src)
        subprocess.run(["xcrun", "-sdk", "iphoneos", "metal", "-c", str(metal_file), "-o", str(air_file)], check=True)
        subprocess.run(["xcrun", "-sdk", "iphoneos", "metallib", str(air_file), "-o", str(lib_file)], check=True)

        c_file.write_text(harness)
        subprocess.run([
            "xcrun", "clang++", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-parameter",
            "-g", "-O1", "-DNDEBUG",
            "-DHAVE_FUNC_ATTRIBUTE_UNUSED", "-DHAVE_FUNC_ATTRIBUTE_PACKED", "-DMESA_DEBUG=0",
            "-DHAVE_STRUCT_TIMESPEC", "-DHAVE_PTHREAD", "-DHAVE_DLADDR",
            "-DHAVE_ZLIB", "-DHAVE_ZSTD", "-DHAVE_COMPRESSION",
            "-D__STDC_CONSTANT_MACROS", "-D__STDC_FORMAT_MACROS", "-D__STDC_LIMIT_MACROS",
            "-x", "c", str(c_file), "-x", "none",
            f"-I{AIR_DIR}",
            f"-I{mesa_src}/include",
            f"-I{mesa_src}/src",
            f"-I{mesa_src}/src/util",
            f"-I{mesa_src}/src/compiler",
            f"-I{mesa_src}/src/compiler/nir",
            f"-I{mesa_bld}/include",
            f"-I{mesa_bld}/src",
            f"-I{mesa_bld}/src/util",
            f"-I{mesa_bld}/src/compiler",
            f"-I{mesa_bld}/src/compiler/nir",
            str(mesa_bld / "src/compiler/air/libair.a"),
            str(mesa_bld / "src/compiler/nir/libnir.a"),
            str(mesa_bld / "src/compiler/libcompiler.a"),
            str(mesa_bld / "src/util/libmesa_util.a"),
            str(mesa_bld / "src/util/libmesa_util_simd.a"),
            str(mesa_bld / "src/util/blake3/libblake3.a"),
            str(mesa_bld / "src/c11/impl/libmesa_util_c11.a"),
            "-lm", "-lz", "/opt/homebrew/opt/zstd/lib/libzstd.dylib",
            "-o", str(exe_file),
        ], check=True)
        subprocess.run([str(exe_file), str(lib_file), str(cache_dir)], check=True)
