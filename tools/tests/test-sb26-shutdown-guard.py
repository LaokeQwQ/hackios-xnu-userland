#!/usr/bin/env python3
"""Host checks for native shutdown ownership, image callback ordering and OTA policy."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SB26 = ROOT / "userland/src/inject/inject_sb26.c"


def extract_fn(src: str, sig: str) -> str:
    m = re.search(rf"static int\n{re.escape(sig)}\([^)]*\)\n\{{.*?\n\}}", src, re.S)
    assert m is not None, f"Function {sig} not found in inject_sb26.c"
    return m.group(0)


def main():
    raw = SB26.read_bytes()
    assert b"\r\n" not in raw, "inject_sb26.c must use LF line endings"
    src = raw.decode("utf-8")
    lines = src.splitlines()
    assert len(lines) <= 1200, f"inject_sb26.c has {len(lines)} lines (> 1200)"

    # Do not let a later image load restore the removed asynchronous-task
    # shortcuts. The constructor-only test cannot catch a callback forward call.
    forbidden = (
        "g_sb26_sd_active",
        "sb26_fast_shutdown_apply_hooks",
        "SBUIPowerDownView",
        "_powerDownSliderDidCompleteSlide",
        "SBRestartManager",
        "_shutdownUsingOptions:",
        "_killAllAppsForPendingExitWithReason:description:expiration:completion:",
        "FBAsynchronousShutdownTask",
        "startTaskWithName:timeout:workItem:",
        "CBController",
        "activateWithCompletion:",
    )
    for token in forbidden:
        assert token not in src, f"Native shutdown intercepted: {token}"

    required_tokens = (
        "SBTelephonyManager",
        "_provisioningUpdateWithStatus:slot:",
        "ANNIBALE_SB_PROV_GUARD",
        "RW_SB_PROV_GUARD",
    )
    for tok in required_tokens:
        assert tok in src, f"Missing expected token in inject_sb26.c: {tok}"

    start = src.index("static void\ndiscovery_image_callback(")
    callback = src[start:src.index("\n}", start) + 2]
    # Exercise the real callback in source order, not an empty stand-in.
    prelude = """
#include <stdint.h>
#include <assert.h>
struct mach_header;
typedef void *Class;
static unsigned discovery, localization;
static Class objc_getClass(const char *s) { (void)s; return &discovery; }
static void install_airdrop_hooks(Class c) { assert(c == &discovery); discovery++; }
static void sb26_install_localization_hooks(void) { localization++; }
"""
    c_src = (
        prelude + callback + "\n"
        + "#include <assert.h>\n"
        "#include <string.h>\n"
        + extract_fn(src, "sb26_env_disabled")
        + "\n"
        + extract_fn(src, "sb26_prov_should_suppress")
        + "\n"
        r"""
int main(void) {
    discovery_image_callback(0, 0);
    discovery_image_callback(0, 1);
    assert(discovery == 2 && localization == 2);
    assert(sb26_env_disabled(NULL) == 0);
    assert(sb26_env_disabled("") == 0);
    assert(sb26_env_disabled("1") == 0);
    assert(sb26_env_disabled("0") == 1);
    assert(sb26_env_disabled("off") == 1);
    assert(sb26_env_disabled("OFF") == 1);
    assert(sb26_env_disabled("false") == 1);
    assert(sb26_env_disabled("FALSE") == 1);
    assert(sb26_env_disabled("no") == 1);
    assert(sb26_env_disabled("NO") == 1);

    assert(sb26_prov_should_suppress(1, 0) == 1);
    assert(sb26_prov_should_suppress(1, 1) == 1);
    assert(sb26_prov_should_suppress(1, 2) == 1);
    assert(sb26_prov_should_suppress(1, 3) == 0);
    assert(sb26_prov_should_suppress(1, -1) == 0);
    assert(sb26_prov_should_suppress(0, 0) == 0);
    assert(sb26_prov_should_suppress(0, 1) == 0);
    assert(sb26_prov_should_suppress(0, 2) == 0);
    return 0;
}
"""
    )

    with tempfile.TemporaryDirectory(prefix="sb26-guard-") as d:
        c_path = Path(d) / "test.c"
        bin_path = Path(d) / "test"
        c_path.write_text(c_src)
        subprocess.run(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
             str(c_path), "-o", str(bin_path)],
            check=True,
        )
        subprocess.run([str(bin_path)], check=True)
    print("test-sb26-shutdown-guard: PASS")


if __name__ == "__main__":
    main()
