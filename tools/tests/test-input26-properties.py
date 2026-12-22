#!/usr/bin/env python3
"""Exercise runtime HID property isolation off Darwin with a ref-counted dictionary."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/services/input26_service.c"

PREAMBLE = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#ifndef __unused
#define __unused
#endif

typedef void *IOHIDServiceClientRef, *dispatch_semaphore_t;
typedef const char *CFStringRef;
struct payload {
    _Atomic unsigned refs;
    int tag;
};
typedef struct payload *CFTypeRef;
struct dictionary {
    CFStringRef key;
    CFTypeRef payload;
    bool frozen;
};
typedef const struct dictionary *CFDictionaryRef;
typedef struct dictionary *CFMutableDictionaryRef;
static int kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
static bool allocation_disabled;

static CFTypeRef new_value(int tag) {
    CFTypeRef obj = calloc(1, sizeof(*obj));
    assert(obj);
    obj->tag = tag;
    atomic_init(&obj->refs, 1);
    return obj;
}

static CFTypeRef CFRetain(CFTypeRef value) {
    assert(value && atomic_fetch_add(&value->refs, 1) != 0);
    return value;
}

static void CFRelease(CFTypeRef value) {
    unsigned refs = atomic_fetch_sub(&value->refs, 1);
    assert(refs);
    if (refs == 1) free(value);
}

static CFMutableDictionaryRef CFDictionaryCreateMutable(
        void *alloc, int capacity, int *keys, int *values) {
    assert(!alloc && !capacity && keys && values);
    if (allocation_disabled) return NULL;
    return calloc(1, sizeof(struct dictionary));
}

static CFTypeRef CFDictionaryGetValue(CFDictionaryRef dictionary, CFStringRef key) {
    return dictionary->key && !strcmp(dictionary->key, key) ? dictionary->payload : NULL;
}

static void CFDictionarySetValue(CFMutableDictionaryRef dictionary,
        CFStringRef key, CFTypeRef value) {
    assert(!dictionary->frozen && (!dictionary->key || !strcmp(dictionary->key, key)));
    CFTypeRef old = dictionary->payload;
    dictionary->key = key;
    dictionary->payload = CFRetain(value);
    if (old) CFRelease(old);
}
"""

CHECK = r"""
static struct service sensor;
enum { UPDATES = 10000 };

static void *reader(void *context) {
    assert(context == &sensor);
    for (int i = 0; i < UPDATES; ++i) {
        CFTypeRef value = service_copy_property(NULL, context, NULL, "Shake");
        assert(value && value->tag >= 0 && value->tag <= UPDATES);
        assert(!service_copy_property(NULL, context, NULL, "Missing"));
        CFRelease(value);
    }
    return NULL;
}

int main(void) {
    struct dictionary original = { "Shake", new_value(-1), true };
    sensor.properties = &original;
    assert(!service_copy_property(NULL, NULL, NULL, "Shake"));
    assert(!service_copy_property(NULL, &sensor, NULL, NULL));
    CFTypeRef zero = new_value(0);
    allocation_disabled = true;
    service_store_property(&sensor, "Shake", zero);
    CFTypeRef old = service_copy_property(NULL, &sensor, NULL, "Shake");
    assert(old == original.payload && atomic_load(&old->refs) == 2);
    allocation_disabled = false;
    service_store_property(&sensor, "Shake", zero);
    CFRelease(zero);
    CFTypeRef retained = service_copy_property(NULL, &sensor, NULL, "Shake");
    assert(retained && retained->tag == 0 && retained != old);

    /* The event server can read the snapshot while a callback replaces Shake.
     * A copy handed to a client must remain live through every replacement. */
    pthread_t readers[3];
    for (unsigned i = 0; i < 3; ++i)
        assert(!pthread_create(&readers[i], NULL, reader, &sensor));
    for (int n = 1; n <= UPDATES; ++n) {
        CFTypeRef next = new_value(n);
        service_store_property(&sensor, "Shake", next);
        CFRelease(next);
    }
    for (unsigned i = 0; i < 3; ++i)
        assert(!pthread_join(readers[i], NULL));
    assert(old == original.payload && old->tag == -1);
    assert(retained->tag == 0 && atomic_load(&retained->refs) == 1);
    assert(sensor.dynamic_properties->payload->tag == UPDATES);
    assert(atomic_load(&sensor.dynamic_properties->payload->refs) == 1);
    CFRelease(retained);
    CFRelease(old);
    CFRelease(original.payload);
    CFRelease(sensor.dynamic_properties->payload);
    free(sensor.dynamic_properties);
    return 0;
}
"""

source = SOURCE.read_text(encoding="utf-8")


def block(start, end):
    offset = source.index(start)
    return source[offset:source.index(end, offset)]


code = "\n".join((
    PREAMBLE,
    block("struct service {", "static dispatch_queue_t hid_callback_queue;"),
    block("static pthread_mutex_t service_properties_lock", "static _Atomic int64_t motion_report"),
    block("static CFTypeRef\nservice_copy_property", "/*\n * What the window server"),
    CHECK,
))

with tempfile.TemporaryDirectory(prefix="input26-properties-") as tmp:
    src = Path(tmp) / "check.c"
    exe = src.with_suffix(".exe" if os.name == "nt" else "")
    src.write_text(code, encoding="utf-8")
    cc = shlex.split(os.environ.get("CC", "gcc" if os.name == "nt" else "cc"))
    subprocess.run([*cc, "-std=c11", "-pthread", "-Wall", "-Werror", str(src),
                    "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=20)
print("PASS: immutable HID snapshot; 30000 concurrent reads and 10000 replacements")
