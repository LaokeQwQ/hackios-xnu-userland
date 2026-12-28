/* Exercise the real property builder without CoreFoundation or a camera. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_FIELDS = 96, kCFStringEncodingUTF8 = 1 };
typedef struct value {
    unsigned refs;
    const char *string;
    size_t count;
    struct value *keys[MAX_FIELDS], *values[MAX_FIELDS];
} *CFTypeRef, *CFStringRef, *CFMutableDictionaryRef, *CFDictionaryRef;

static const int kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
static size_t live, calls, fail_at;

static CFTypeRef create(const char *string) {
    if (++calls == fail_at) return NULL;
    struct value *v = calloc(1, sizeof(*v));
    assert(v);
    v->refs = 1;
    v->string = string;
    live++;
    return v;
}

static CFStringRef CFStringCreateWithCString(void *allocator, const char *s, int encoding) {
    assert(!allocator && s && encoding == kCFStringEncodingUTF8);
    return create(s);
}

static CFMutableDictionaryRef CFDictionaryCreateMutable(void *allocator, int size,
        const int *keys, const int *values) {
    assert(!allocator && size == 0 && keys && values);
    return create(NULL);
}

static void CFRelease(CFTypeRef v) {
    assert(v && v->refs && live);
    if (--v->refs) return;
    for (size_t i = 0; i < v->count; i++) {
        CFRelease(v->keys[i]);
        CFRelease(v->values[i]);
    }
    live--;
    free(v);
}

static void CFDictionarySetValue(CFMutableDictionaryRef d, CFStringRef k, CFTypeRef value) {
    assert(d && !d->string && d->count < MAX_FIELDS && k && k->string && value);
    for (size_t i = 0; i < d->count; i++) {
        assert(strcmp(d->keys[i]->string, k->string) != 0);
    }
    k->refs++;
    value->refs++;
    d->keys[d->count] = k;
    d->values[d->count++] = value;
}

#include "camera_device_properties.inc"

static size_t exercise(const struct prop *props, size_t n) {
    calls = fail_at = 0;
    CFDictionaryRef result = supported(props, n);
    assert(result && result->count == n);
    for (size_t i = 0; i < n; i++) {
        CFDictionaryRef field = result->values[i];
        assert(!strcmp(result->keys[i]->string, props[i].name));
        assert(field->count == 2);
        assert(!strcmp(field->keys[0]->string, "PropertyType"));
        assert(!strcmp(field->values[0]->string, props[i].type));
        assert(!strcmp(field->keys[1]->string, "ReadWriteStatus"));
        assert(!strcmp(field->values[1]->string, props[i].access));
    }
    CFRelease(result);
    assert(!live);
    size_t allocations = calls;
    for (fail_at = 1; fail_at <= allocations; fail_at++) {
        calls = 0;
        assert(!supported(props, n));
        assert(calls == fail_at && !live);
    }
    return allocations;
}

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int main(void) {
    size_t checked = exercise(stream_props, COUNT(stream_props));
    checked += exercise(torch_props, COUNT(torch_props));
    checked += exercise(device_props, COUNT(device_props));
    calls = fail_at = 0;
    assert(!put(NULL, "Unavailable", create("not retained")) && !live);
    assert(!put(NULL, "Unavailable", NULL) && !live);
    printf("PASS: camera, torch and device property tables; %zu allocation failures\n", checked);
    return 0;
}
