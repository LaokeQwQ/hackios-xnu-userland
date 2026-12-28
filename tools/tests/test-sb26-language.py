#!/usr/bin/env python3
"""Exercise SpringBoard's language defaults with an isolated CFPreferences domain."""
from pathlib import Path
import subprocess
import tempfile
import unittest


INJECT = Path(__file__).resolve().parents[2] / 'userland/src/inject'


class LanguagePreferences(unittest.TestCase):
    def test_language_order_and_region_survive_startup(self):
        source = (INJECT / 'inject_sb26_loc.inc').read_text()
        functions = source[source.index('static CFPropertyListRef\nsb26_copy_global_pref('):
                           source.index('static CFStringRef\nsb26_loctable_display_name_for_path(')]
        harness = r'''
#include <CoreFoundation/CoreFoundation.h>
#include <assert.h>
static CFMutableDictionaryRef prefs;
static int writes, syncs;
static CFPropertyListRef read_pref(CFStringRef key) {
    CFTypeRef value = CFDictionaryGetValue(prefs, key);
    return value ? CFRetain(value) : NULL;
}
static void write_pref(CFStringRef key, CFTypeRef value) {
    writes++;
    CFDictionarySetValue(prefs, key, value);
}
#define CFPreferencesCopyValue(key, app, user, host) read_pref(key)
#define CFPreferencesSetValue(key, val, app, user, host) write_pref(key, val)
#define CFPreferencesSynchronize(app, user, host) ((void)++syncs)
''' + functions + r'''
int main(void) {
    prefs = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    sb26_seed_language_preferences();
    assert(writes == 2 && syncs == 1 && sb26_prefers_simplified_chinese());
    assert(CFEqual(CFDictionaryGetValue(prefs, CFSTR("AppleLocale")), CFSTR("zh_CN")));
    CFDictionarySetValue(prefs, CFSTR("AppleLocale"), CFSTR("en_GB"));
    const void *order[] = {CFSTR("en-US"), CFSTR("zh-Hans-CN")};
    CFArrayRef chosen = CFArrayCreate(NULL, order, 2, &kCFTypeArrayCallBacks);
    CFDictionarySetValue(prefs, CFSTR("AppleLanguages"), chosen);
    assert(!sb26_prefers_simplified_chinese());
    sb26_seed_language_preferences();
    assert(writes == 2 && syncs == 1);
    assert(CFEqual(CFDictionaryGetValue(prefs, CFSTR("AppleLanguages")), chosen));
    assert(CFEqual(CFDictionaryGetValue(prefs, CFSTR("AppleLocale")), CFSTR("en_GB")));
    CFDictionaryRemoveValue(prefs, CFSTR("AppleLocale"));
    sb26_seed_language_preferences();
    assert(writes == 2 && !sb26_prefers_simplified_chinese());
    CFRelease(chosen);
    CFRelease(prefs);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'language.c'
            path.write_text(harness)
            binary = path.with_suffix('')
            subprocess.run(['xcrun', 'clang', '-Wall', '-Werror', '-framework', 'CoreFoundation',
                            str(path), '-o', str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    unittest.main()
