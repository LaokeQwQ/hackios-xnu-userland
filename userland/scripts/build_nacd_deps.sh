#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
#
# Reproducibly cross-compiles pure-arm64 (non-PAC, strict W^X mprotect) static
# libraries required by userland/src/services/annibale_nacd.mm:
#   - libunicorn_arm64.a  (Unicorn Engine 2.1.1, GPL-2.0-or-later, ARM64 target)
#   - libipa_nac_ios.a    (WindySha/iOSStore NAC/AEA/APFS/dyld-cache subset, MIT)
#
# Works on Linux cross-build hosts (e.g. K90-Ubuntu-24.04 + /opt/k90)
# with pinned upstream commits and zero Apple proprietary binaries.

set -euo pipefail

UNICORN_SHA="d568885d64c89db5b9a722f0c1bef05aa92f84ca"   # v2.1.1
IOSSTORE_SHA="9883225cbacb7af257477d009eaa2ef1dda2abba"

OUT_DIR="${OUT_DIR:-/opt/k90/deps/arm64}"
STAGE_DIR="${STAGE_DIR:-/opt/k90/deps/ab_stage}"
if [ "$(uname -s)" = "Darwin" ]; then
  SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
  CC="${CC:-$(xcrun --sdk iphoneos --find clang)}"
  CXX="${CXX:-$(xcrun --sdk iphoneos --find clang++)}"
  AR="${AR:-$(xcrun --sdk iphoneos --find ar)}"
  RANLIB="${RANLIB:-$(xcrun --sdk iphoneos --find ranlib)}"
  LIPO="${LIPO:-$(xcrun --sdk iphoneos --find lipo)}"
  JOBS="${K90_JOBS:-$(sysctl -n hw.ncpu)}"
else
  SDK="${IOS_SDK:-/opt/k90/sdk/iPhoneOS.sdk}"
  LLVM_BIN="${LLVM_BIN:-/opt/k90/llvm18-local/bin}"
  CCTOOLS_BIN="${CCTOOLS_BIN:-/opt/k90/k90-toolchain-04/usr/bin}"
  CC="${CC:-${LLVM_BIN}/clang}"
  CXX="${CXX:-${LLVM_BIN}/clang++}"
  AR="${AR:-${CCTOOLS_BIN}/ar}"
  RANLIB="${RANLIB:-${CCTOOLS_BIN}/ranlib}"
  LIPO="${LIPO:-${CCTOOLS_BIN}/lipo}"
  JOBS="${K90_JOBS:-$(nproc)}"
fi

mkdir -p "$OUT_DIR/lib" "$OUT_DIR/include" "$OUT_DIR/obj/ipa_nac" "$STAGE_DIR"

clone_pinned() {
  local name="$1" url="$2" sha="$3"
  local dir="$STAGE_DIR/$name"
  if [ ! -d "$dir/.git" ]; then
    git clone --filter=blob:none "$url" "$dir"
  fi
  git -C "$dir" checkout --force "$sha"
}

echo "==> [1/3] Checking pinned upstream sources..."
clone_pinned "unicorn-2.1.1" "https://github.com/unicorn-engine/unicorn.git" "$UNICORN_SHA"
clone_pinned "iOSStore" "https://github.com/WindySha/iOSStore.git" "$IOSSTORE_SHA"

echo "==> [2/3] Patching & building Unicorn 2.1.1 (pure arm64 non-PAC strict W^X)..."
UC_SRC="$STAGE_DIR/unicorn-2.1.1"
UC_BUILD="$STAGE_DIR/unicorn-build-arm64"
WX_SENTINEL="ANNIBALE_IOS_STRICT_WX_V2"
WX_STAMP="$OUT_DIR/lib/.libunicorn_arm64.wx_stamp"
python3 - "$UC_SRC" "$WX_SENTINEL" <<'PYWX'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
sentinel = sys.argv[2]

def patch_once(path: pathlib.Path, edits: list[tuple[str, str, str]]) -> None:
    txt = path.read_text(encoding="utf-8")
    if sentinel in txt:
        print(f"  [wx-patch] already patched ({sentinel}): {path.relative_to(root)}")
        return
    for label, old, new in edits:
        count = txt.count(old)
        assert count == 1, f"{path.relative_to(root)}: hunk '{label}' matched {count} times (expected 1)"
        txt = txt.replace(old, new, 1)
    assert sentinel in txt, f"{path.relative_to(root)}: sentinel missing after patch"
    path.write_text(txt, encoding="utf-8")
    print(f"  [wx-patch] patched {path.relative_to(root)} ({len(edits)} hunks)")

# 1. qemu/include/tcg/tcg-apple-jit.h: iOS strict W^X mprotect toggle without SPRR/S3_6_c15_c1_5.
patch_once(
    root / "qemu/include/tcg/tcg-apple-jit.h",
    [(
        "ios_jit_header",
        "#if defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) && defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))",
        f"""#if defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)
/* {sentinel}: strict W^X via mprotect (no Apple SPRR S3_6_c15_c1_5 on SM8750) */
struct uc_struct;
void annibale_uc_jit_write_protect(struct uc_struct *uc, int enabled);
#define jit_write_protect(enabled) annibale_uc_jit_write_protect(uc, enabled)

#define JIT_CALLBACK_GUARD(x)                           \\
{{                                                       \\
    bool executable = uc->current_executable;           \\
    x;                                                  \\
    if (uc->current_executable != executable) {{         \\
        annibale_uc_jit_write_protect(uc, executable);  \\
        uc->current_executable = executable;            \\
    }}                                                   \\
}}

#define JIT_CALLBACK_GUARD_VAR(var, x)                  \\
{{                                                       \\
    bool executable = uc->current_executable;           \\
    var = x;                                            \\
    if (uc->current_executable != executable) {{         \\
        annibale_uc_jit_write_protect(uc, executable);  \\
        uc->current_executable = executable;            \\
    }}                                                   \\
}}

#elif defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) && defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))""",
    )],
)

# 2. qemu/accel/tcg/translate-all.c: initial RW mapping (no RWX, no MAP_JIT), unlock before tb_gen_code,
#    and mprotect-backed annibale_uc_jit_write_protect + tb_exec_is_locked/tb_exec_change.
ta_path = root / "qemu/accel/tcg/translate-all.c"
ta_txt = ta_path.read_text(encoding="utf-8")
if sentinel in ta_txt:
    print(f"  [wx-patch] already patched ({sentinel}): {ta_path.relative_to(root)}")
else:
    prot_re = re.compile(
        r"int prot = (?:PROT_WRITE \| PROT_READ \| PROT_EXEC|PROT_READ \| PROT_WRITE \| PROT_EXEC);"
    )
    ta_txt, prot_n = prot_re.subn(f"int prot = PROT_WRITE | PROT_READ; /* {sentinel} */", ta_txt)
    assert prot_n == 1, f"translate-all.c: alloc_code_gen_buffer prot matched {prot_n} times (expected 1)"
    ta_path.write_text(ta_txt, encoding="utf-8")
    # Apply remaining exact hunks (without skipping on sentinel already inserted in prot line).
    txt = ta_path.read_text(encoding="utf-8")
    ta_edits = [
        (
            "disable_map_jit_on_ios",
            "#ifdef USE_MAP_JIT\n    flags |= MAP_JIT;\n#endif",
            "#if defined(USE_MAP_JIT) && !defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)\n    flags |= MAP_JIT;\n#endif",
        ),
        (
            "tb_gen_code_unlock",
            "#ifdef HAVE_PTHREAD_JIT_PROTECT\n    tb_exec_unlock(cpu->uc);\n#endif",
            "#if defined(HAVE_PTHREAD_JIT_PROTECT) || defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)\n    tb_exec_unlock(cpu->uc);\n#endif",
        ),
        (
            "tb_exec_mprotect_impl",
            "#if defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) && defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))",
            """#if defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)
void annibale_uc_jit_write_protect(struct uc_struct *uc, int enabled)
{
    TCGContext *ctx = uc ? uc->tcg_ctx : NULL;
    if (ctx && ctx->initial_buffer && ctx->initial_buffer_size) {
        if (mprotect(ctx->initial_buffer, ctx->initial_buffer_size,
                     PROT_READ | (enabled ? PROT_EXEC : PROT_WRITE)) != 0) {
            perror("annibale_uc_jit_write_protect mprotect");
            abort();
        }
    }
}

static bool tb_exec_is_locked(struct uc_struct *uc)
{
    return uc->current_executable;
}

static void tb_exec_change(struct uc_struct *uc, bool executable)
{
    if (uc->current_executable != executable) {
        jit_write_protect(executable);
        uc->current_executable = executable;
    }
}
#elif defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) && defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))""",
        ),
    ]
    for label, old, new in ta_edits:
        count = txt.count(old)
        assert count == 1, f"translate-all.c: hunk '{label}' matched {count} times (expected 1)"
        txt = txt.replace(old, new, 1)
    ta_path.write_text(txt, encoding="utf-8")
    print(f"  [wx-patch] patched {ta_path.relative_to(root)} (4 hunks)")

# 3. uc.c: save_jit_state / restore_jit_state tracking uc->current_executable without SPRR.
patch_once(
    root / "uc.c",
    [(
        "ios_save_restore_jit_state",
        "#if defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) &&                 \\\n    defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))",
        f"""#if defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)
/* {sentinel} */
static void save_jit_state(uc_engine *uc)
{{
    if (!uc->nested) {{
        uc->thread_executable_entry = uc->current_executable;
    }}
    uc->nested += 1;
}}

static void restore_jit_state(uc_engine *uc)
{{
    assert(uc->nested > 0);
    if (uc->nested == 1) {{
        if (uc->current_executable != uc->thread_executable_entry) {{
            jit_write_protect(uc->thread_executable_entry);
            uc->current_executable = uc->thread_executable_entry;
        }}
    }}
    uc->nested -= 1;
}}
#elif defined(__APPLE__) && defined(HAVE_PTHREAD_JIT_PROTECT) &&               \\
    defined(HAVE_SPRR) && (defined(__arm__) || defined(__aarch64__))""",
    )],
)

# 4. qemu/accel/tcg/cpu-exec.c: ensure JIT buffer is writable before TB jump patching
#    even in nested uc_emu_start() where cpu_tb_exec left current_executable=true.
patch_once(
    root / "qemu/accel/tcg/cpu-exec.c",
    [(
        "tb_add_jump_unlock",
        "    /* See if we can patch the calling TB. */\n    if (last_tb) {\n        tb_add_jump(last_tb, tb_exit, tb);\n    }",
        f"""    /* See if we can patch the calling TB ({sentinel}). */
    if (last_tb) {{
#if defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)
        tb_exec_unlock(uc);
#endif
        tb_add_jump(last_tb, tb_exit, tb);
    }}""",
    )],
)
PYWX

if [ ! -s "$OUT_DIR/lib/libunicorn_arm64.a" ] || [ "$(cat "$WX_STAMP" 2>/dev/null || true)" != "$WX_SENTINEL" ] || [ "${FORCE_REBUILD:-0}" = "1" ]; then
  rm -rf "$UC_BUILD"
  cmake -S "$UC_SRC" -B "$UC_BUILD" -G Ninja \
    -DCMAKE_SYSTEM_NAME=Darwin \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_SYSROOT="$SDK" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DCMAKE_AR="$AR" \
    -DCMAKE_RANLIB="$RANLIB" \
    -DCMAKE_C_FLAGS="-target arm64-apple-ios26.0 -O2" \
    -DCMAKE_CXX_FLAGS="-target arm64-apple-ios26.0 -O2" \
    -DUNICORN_ARCH="aarch64" \
    -DBUILD_SHARED_LIBS=OFF \
    -DUNICORN_BUILD_TESTS=OFF \
    -DUNICORN_INSTALL=OFF
  cmake --build "$UC_BUILD" -j "$JOBS"
  cp -f "$UC_BUILD/libunicorn.a" "$OUT_DIR/lib/libunicorn_arm64.a"
  python3 - "$OUT_DIR/lib/libunicorn_arm64.a" <<'PYCHECK'
import pathlib, sys
blob = pathlib.Path(sys.argv[1]).read_bytes()
assert b"annibale_uc_jit_write_protect" in blob, "libunicorn_arm64.a missing annibale_uc_jit_write_protect"
assert b"pthread_jit_write_protect_np" not in blob, "libunicorn_arm64.a unexpectedly references pthread_jit_write_protect_np"
PYCHECK
  printf '%s\n' "$WX_SENTINEL" > "$WX_STAMP"
fi
cp -rf "$UC_SRC/include/unicorn" "$OUT_DIR/include/"
"$LIPO" -info "$OUT_DIR/lib/libunicorn_arm64.a" | grep -q "architecture: arm64$"

echo "==> [3/3] Building WindySha/iOSStore NAC static subset (arm64)..."
IOSSTORE_CPP="$STAGE_DIR/iOSStore/app/src/main/cpp"
SRCS=(
  assets/apfs.cpp assets/decmpfs.cpp assets/dyld_cache.cpp assets/dyld_export.cpp
  assets/lzbitmap.cpp assets/lzfse.cpp assets/sap_aea.cpp assets/sap_archive.cpp
  assets/sap_remote.cpp assets/sap_system_os.cpp
  core/bytes.cpp core/compress.cpp core/crypto.cpp core/crypto_aes.cpp
  core/crypto_p256.cpp core/crypto_rsa.cpp core/der.cpp core/error.cpp
  core/fmt.cpp core/fs.cpp core/http.cpp core/io.cpp core/json.cpp
  core/log.cpp core/operation.cpp core/strings.cpp core/timeutil.cpp
  core/url.cpp core/zip.cpp
  emu/unicorn_engine.cpp
  sap/arm64_compat.cpp sap/machfixups.cpp sap/machimage.cpp
  sap/sap_images.cpp sap/sap_machine.cpp sap/sap_prelinked.cpp
  sap/sap_shims.cpp sap/sap_util.cpp
)
OBJS=()
for rel in "${SRCS[@]}"; do
  obj="$OUT_DIR/obj/ipa_nac/${rel//\//_}"
  obj="${obj%.cpp}.o"
  OBJS+=("$obj")
  "$CXX" -target arm64-apple-ios26.0 -isysroot "$SDK" \
    -std=c++20 -O2 -I"$IOSSTORE_CPP" -isystem "$OUT_DIR/include" \
    -c "$IOSSTORE_CPP/$rel" -o "$obj" &
  if [ "$(jobs -p | wc -l)" -ge "$JOBS" ]; then wait; fi
done
wait

rm -f "$OUT_DIR/lib/libipa_nac_ios.a"
"$AR" rcs "$OUT_DIR/lib/libipa_nac_ios.a" "${OBJS[@]}"
"$RANLIB" "$OUT_DIR/lib/libipa_nac_ios.a"
"$LIPO" -info "$OUT_DIR/lib/libipa_nac_ios.a" | grep -q "architecture: arm64$"
ln -sfn "$STAGE_DIR/iOSStore" "$OUT_DIR/iOSStore"

echo "DONE: $OUT_DIR/lib/libunicorn_arm64.a + $OUT_DIR/lib/libipa_nac_ios.a"
