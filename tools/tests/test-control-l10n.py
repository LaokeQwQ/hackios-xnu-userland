#!/usr/bin/env python3
"""Host verification suite for AnnibaleControl.app English & Chinese localization.

Checks:
1. All plist / .strings files lint cleanly with plutil.
2. Zero unwrapped Chinese ObjC literals in control_app_* sources (except the 3 key tables).
3. 100% key coverage across ObjC UI + C catalog/FOD/USBC/IPA headers, zero unused keys,
   zero leftover Chinese characters in en.lproj values, and exact printf specifier parity.
4. Real NSBundle lookup on macOS for en vs zh-Hans (InfoPlist display name, all 44 settings,
   FOD/USBC helpers, and all 6 parameterized IPA preflight messages via AnnLIpaDetail).
"""
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
L10N = APPS / "control_l10n"

OBJC_FILES = [
    "control_app_client.m",
    "control_app_diag_vc.m",
    "control_app_download.inc",
    "control_app_fod_vc.m",
    "control_app_ipa_vc.m",
    "control_app_irisin.inc",
    "control_app_island_vc.m",
    "control_app_jb_vc.m",
    "control_app_main.m",
    "control_app_overlay.inc",
    "control_app_power.inc",
    "control_app_system_vc.m",
    "control_app_usb_vc.m",
]

C_FILES = [
    "annibale_settings_catalog.inc",
    "annibale_fod_render.h",
    "annibale_usbc_parse.h",
    "annibale_ipa_preflight.h",
]

ZH_RE = re.compile(r"[\u4e00-\u9fff]")
FMT_RE = re.compile(r"%(?:%|[+\-#0]*(?:\d+)?(?:\.\d+)?(?:hh|h|ll|l|z)?[diuoxXfFeEgGaAcsp@])")


def strip_comments(src: str) -> str:
    out = []
    i, n = 0, len(src)
    while i < n:
        if src[i:i + 2] == "/*":
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif src[i:i + 2] == "//":
            j = src.find("\n", i + 2)
            i = n if j < 0 else j
        elif src[i] == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(src[i:j])
            i = j
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def unescape_c(s: str) -> str:
    return s.replace("\\n", "\n").replace('\\"', '"')


def extract_literals(src: str):
    """Yield (start, end, is_objc, joined_text) for each C/ObjC string literal expression."""
    clean = strip_comments(src)
    i, n = 0, len(clean)

    def read_str(pos: int) -> int:
        j = pos + 1
        while j < n:
            if clean[j] == "\\":
                j += 2
            elif clean[j] == '"':
                return j + 1
            else:
                j += 1
        return n

    while i < n:
        if clean[i:i + 2] == '@"' or clean[i] == '"':
            is_objc = clean[i] == "@"
            start = i
            parts = []
            while True:
                if clean[i:i + 2] == '@"':
                    end = read_str(i + 1)
                    parts.append(clean[i + 2:end - 1])
                elif i < n and clean[i] == '"':
                    end = read_str(i)
                    parts.append(clean[i + 1:end - 1])
                else:
                    break
                i = end
                k = i
                while k < n and clean[k] in " \t\r\n":
                    k += 1
                if clean[k:k + 2] == '@"' or (k < n and clean[k] == '"'):
                    i = k
                else:
                    break
            yield start, i, is_objc, clean, unescape_c("".join(parts))
        else:
            i += 1


def load_strings(path: Path) -> dict[str, str]:
    xml = subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", str(path)])
    return plistlib.loads(xml)


def check_static_coverage() -> None:
    files_to_lint = [
        APPS / "control_app.plist",
        L10N / "en.lproj/InfoPlist.strings",
        L10N / "en.lproj/Localizable.strings",
        L10N / "zh-Hans.lproj/InfoPlist.strings",
        L10N / "zh-Hans.lproj/Localizable.strings",
    ]
    for f in files_to_lint:
        assert f.is_file(), f"missing l10n file: {f}"
        if sys.platform == "darwin":
            subprocess.run(["plutil", "-lint", str(f)], check=True, stdout=subprocess.DEVNULL)

    info = plistlib.loads((APPS / "control_app.plist").read_bytes())
    assert info["CFBundleDevelopmentRegion"] == "en"
    assert info["CFBundleLocalizations"] == ["en", "zh-Hans"]
    assert info["CFBundleDisplayName"] == "K90 Control"

    if sys.platform != "darwin":
        print("  [PASS] Info.plist & l10n file layout (non-Darwin)")
        return

    en_info = load_strings(L10N / "en.lproj/InfoPlist.strings")
    zh_info = load_strings(L10N / "zh-Hans.lproj/InfoPlist.strings")
    assert en_info["CFBundleDisplayName"] == "K90 Control"
    assert zh_info["CFBundleDisplayName"] == "K90 控制"

    en_map = load_strings(L10N / "en.lproj/Localizable.strings")
    expected_keys: set[str] = set()
    unwrapped: list[tuple[str, str]] = []

    key_table_markers = (
        "GroupTitles[ANN_GROUP_COUNT]",
        "OverlayLabels[]",
        "titles[ISLAND_ROW_COUNT]",
    )

    for name in OBJC_FILES:
        src = (APPS / name).read_text()
        for start, _, is_objc, clean, text in extract_literals(src):
            if not ZH_RE.search(text):
                continue
            expected_keys.add(text)
            if not is_objc:
                continue
            prefix = clean[max(0, start - 32):start].rstrip()
            if prefix.endswith("NSLocalizedString("):
                continue
            # Allow only inside the 3 static const key tables whose readers wrap with NSLocalizedString
            block = clean[max(0, start - 512):start]
            if any(m in block and ";" not in block[block.rfind(m):] for m in key_table_markers):
                continue
            unwrapped.append((name, text))

    assert not unwrapped, f"unwrapped Chinese ObjC literals: {unwrapped[:10]}"

    for name in C_FILES:
        src = (APPS / name).read_text()
        for _, _, _, _, text in extract_literals(src):
            if not ZH_RE.search(text):
                continue
            if text == "归档中缺少主程序文件：%s":
                text = "归档中缺少主程序文件：%@"
            elif text == "未包含 ARM64 可执行架构切片（当前：%s）":
                text = "未包含 ARM64 可执行架构切片（当前：%@）"
            expected_keys.add(text)

    missing = sorted(expected_keys - set(en_map.keys()))
    extra = sorted(set(en_map.keys()) - expected_keys)
    assert not missing, f"missing English translations ({len(missing)}): {missing[:10]}"
    assert not extra, f"unused English translations ({len(extra)}): {extra[:10]}"

    for k, v in en_map.items():
        assert not ZH_RE.search(v), f"Chinese character leaked into English value: {k!r} -> {v!r}"
        assert v.strip(), f"empty English translation for: {k!r}"
        fk = FMT_RE.findall(k)
        fv = FMT_RE.findall(v)
        assert fk == fv, f"format specifier mismatch: {k!r} ({fk}) vs {v!r} ({fv})"

    print(f"  [PASS] static coverage: {len(en_map)}/{len(expected_keys)} keys, 0 unwrapped, 0 format mismatches")


RUNTIME_HARNESS = r'''
#import <Foundation/Foundation.h>
#include <assert.h>
#include <stdio.h>
#include "annibale_settings_core.h"
#include "annibale_fod_render.h"
#include "annibale_usbc_parse.h"
#import "control_app_l10n.h"

int main(int argc, const char **argv) {
	@autoreleasepool {
		assert(argc >= 3);
		NSString *appPath = [NSString stringWithUTF8String:argv[argc - 2]];
		BOOL expectEn = strcmp(argv[argc - 1], "en") == 0;
		NSBundle *bundle = [NSBundle bundleWithPath:appPath];
		assert(bundle != nil);

		NSArray *avail = bundle.localizations;
		assert([avail containsObject:@"en"] && [avail containsObject:@"zh-Hans"]);
		assert([[[NSBundle preferredLocalizationsFromArray:avail forPreferences:@[@"en-US"]] firstObject] isEqual:@"en"]);
		assert([[[NSBundle preferredLocalizationsFromArray:avail forPreferences:@[@"de-DE"]] firstObject] isEqual:@"en"]);
		assert([[[NSBundle preferredLocalizationsFromArray:avail forPreferences:@[@"zh-Hans-CN"]] firstObject] isEqual:@"zh-Hans"]);

		/* Verify en.lproj bundle lookup */
		NSBundle *enBundle = [NSBundle bundleWithPath:[appPath stringByAppendingPathComponent:@"en.lproj"]];
		NSBundle *zhBundle = [NSBundle bundleWithPath:[appPath stringByAppendingPathComponent:@"zh-Hans.lproj"]];
		assert(enBundle != nil && zhBundle != nil);

		NSDictionary *enInfo = [NSDictionary dictionaryWithContentsOfFile:[enBundle pathForResource:@"InfoPlist" ofType:@"strings"]];
		NSDictionary *zhInfo = [NSDictionary dictionaryWithContentsOfFile:[zhBundle pathForResource:@"InfoPlist" ofType:@"strings"]];
		assert([enInfo[@"CFBundleDisplayName"] isEqual:@"K90 Control"]);
		assert([zhInfo[@"CFBundleDisplayName"] isEqual:@"K90 控制"]);

		/* Every setting title & subtitle translates to English */
		for (size_t i = 0; i < ann_settings_count(); i++) {
			const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)i);
			NSString *tk = [NSString stringWithUTF8String:d->title];
			NSString *sk = [NSString stringWithUTF8String:d->subtitle];
			NSString *tv = [enBundle localizedStringForKey:tk value:tk table:@"Localizable"];
			NSString *sv = [enBundle localizedStringForKey:sk value:sk table:@"Localizable"];
			assert(![tv isEqualToString:tk] && tv.length > 0);
			assert(![sv isEqualToString:sk] && sv.length > 0);
		}

		/* FOD styles/colors & USBC mode titles/badges */
		for (uint32_t s = 0; s < ANN_FOD_STYLE_COUNT; s++) {
			NSString *k = [NSString stringWithUTF8String:ann_fod_style_title(s)];
			assert(![[enBundle localizedStringForKey:k value:k table:@"Localizable"] isEqualToString:k]);
		}
		for (uint32_t c = 0; c < ANN_FOD_COLOR_COUNT; c++) {
			NSString *k = [NSString stringWithUTF8String:ann_fod_color_title(c)];
			assert(![[enBundle localizedStringForKey:k value:k table:@"Localizable"] isEqualToString:k]);
		}
		NSString *usbKey = [NSString stringWithUTF8String:ann_usbc_mode_title(ANN_USBC_MODE_NATIVE_PERSISTENT)];
		assert([[enBundle localizedStringForKey:usbKey value:usbKey table:@"Localizable"] isEqual:@"Native USB (Persistent)"]);

		/* AnnLIpaDetail parameterized translation when launched inside the bundle */
		NSString *mainRes = AnnLS("性能悬浮窗");
		if (expectEn) {
			assert([mainRes isEqual:@"Performance Overlay"]);
			assert([AnnLIpaDetail("不支持的 ZIP 压缩方式（method=99）") isEqual:@"Unsupported ZIP compression method (method=99)"]);
			assert([AnnLIpaDetail("ZIP 压缩数据损坏（zlib=-3）") isEqual:@"Corrupted ZIP compressed data (zlib=-3)"]);
			assert([AnnLIpaDetail("归档中缺少主程序文件：DemoApp") isEqual:@"Missing main executable in archive: DemoApp"]);
			assert([AnnLIpaDetail("Universal Mach-O 切片数异常（0）") isEqual:@"Invalid Universal Mach-O slice count (0)"]);
			assert([AnnLIpaDetail("未包含 ARM64 可执行架构切片（当前：x86_64）") isEqual:@"No ARM64 executable slice found (found: x86_64)"]);
			assert([AnnLIpaDetail("未包含 ARM64 可执行架构切片（当前：未知）") isEqual:@"No ARM64 executable slice found (found: unknown)"]);
			assert([AnnLIpaDetail("检测到 FairPlay 加密（cryptid=1），本机缺少 FairPlay 硬件解密，请改用已砸壳安装包")
			    isEqual:@"FairPlay encryption detected (cryptid=1). This device lacks FairPlay hardware decryption; use a decrypted IPA instead"]);
			printf("  [PASS] runtime en bundle lookup + all 6 parameterized AnnLIpaDetail paths\n");
		} else {
			assert([mainRes isEqual:@"性能悬浮窗"]);
			assert([AnnLIpaDetail("归档中缺少主程序文件：DemoApp") isEqual:@"归档中缺少主程序文件：DemoApp"]);
			printf("  [PASS] runtime zh-Hans bundle lookup\n");
		}
	}
	return 0;
}
'''


def check_runtime_bundle() -> None:
    if sys.platform != "darwin":
        print("  [SKIP] runtime NSBundle test requires macOS")
        return
    with tempfile.TemporaryDirectory(prefix="ctrl-l10n-") as td:
        tmp = Path(td)
        app = tmp / "AnnibaleControl.app"
        app.mkdir()
        shutil.copy2(APPS / "control_app.plist", app / "Info.plist")
        for lproj in ("en.lproj", "zh-Hans.lproj"):
            shutil.copytree(L10N / lproj, app / lproj)
        harness = tmp / "harness.m"
        harness.write_text(RUNTIME_HARNESS)
        exe = app / "AnnibaleControl"
        subprocess.run(
            [
                "clang", "-fobjc-arc", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                f"-I{APPS}",
                "-framework", "Foundation", "-framework", "CoreGraphics",
                str(APPS / "annibale_settings_core.c"),
                str(harness),
                "-o", str(exe),
            ],
            check=True,
        )
        # Run under explicit English and Simplified Chinese AppleLanguages overrides
        for lang, mode in (("(en)", "en"), ("(zh-Hans)", "zh")):
            subprocess.run([str(exe), "-AppleLanguages", lang, str(app), mode], check=True)


def main() -> int:
    check_static_coverage()
    check_runtime_bundle()
    print("PASS: AnnibaleControl localization tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
