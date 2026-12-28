/* Host boundaries for the production device factory and finalizer. Only
 * the front camera is available; a second caller gets the torch alone. */
enum { FRONT, ABSENT, DERIVED_ERROR, ARRAY_ERROR, PROPERTIES_ERROR, TORCH };
static int probe_case, array_token, properties_token;
static unsigned device_refs, stream_refs, array_refs, property_refs;
static struct camera cameras[] = {{"rear", 1}, {"front", 2}};
static struct stream device_token, stream_token;
static struct device storage;
static int device_props[1], kCFTypeArrayCallBacks, port_back = 1, port_front = 2;
struct annibale_camera_profile { unsigned bytes; };
static unsigned resolutions;
static bool find_functions(void) { resolutions++; return true; }

static int camera_native_open(unsigned sensor, struct annibale_camera_profile *p, const _Atomic int *state) {
    assert(!state);
    if (probe_case == TORCH) {
        errno = EBUSY;
        return -1;
    }
    if (sensor != 2 || probe_case == ABSENT) {
        errno = ENODEV;
        return -1;
    }
    p->bytes = 1;
    return 41;
}

static CMBaseObjectRef stream_create(void *allocator, struct camera *cam, int port,
                                     const struct annibale_camera_profile *profile, int torch) {
    assert(!allocator && !stream_refs && port == (int)cam->sensor);
    if (probe_case == TORCH) assert(!profile && port == 1 && torch == 42);
    else assert(profile && profile->bytes && port == 2 && torch == -1);
    stream_refs++;
    return &stream_token;
}

static int make_device(CMBaseObjectRef *out) {
    assert(!device_refs);
    if (probe_case == DERIVED_ERROR) return -1;
    device_refs++;
    *out = &device_token;
    return 0;
}

static CFArrayRef CFArrayCreate(void *allocator, const void **list, long size, int *callbacks) {
    assert(!allocator && size == 1 && list[0] == &stream_token && callbacks);
    if (probe_case == ARRAY_ERROR) return NULL;
    array_refs++;
    stream_refs++;
    return &array_token;
}

static CFDictionaryRef supported(int *props, size_t n) {
    assert(props && n);
    if (probe_case == PROPERTIES_ERROR) return NULL;
    property_refs++;
    return &properties_token;
}

static void release_device(void *p);
#undef CFRelease
#define CFRelease release_device
#define open(...) (probe_case == TORCH ? 42 : -1)
#define close(fd) ((void)(fd))
#define usleep(...) ((void)0)
#define derived_storage(o) ((void)(o), &storage)
#define derived_create(a,b,c,out) make_device(out)
#include "device.inc"

static void release_device(void *p) {
    if (p == &device_token) {
        assert(device_refs == 1);
        device_finalize(&device_token);
        device_refs--;
    } else if (p == &stream_token) {
        assert(stream_refs);
        stream_refs--;
    } else if (p == &properties_token) {
        assert(property_refs == 1);
        property_refs--;
    } else {
        assert(p == &array_token && array_refs == 1);
        array_refs--;
        release_device(&stream_token);
    }
}

static void check_device_creation(void) {
    assert(annibale_camera_device_create(NULL, NULL, NULL) == ERR_UNSUPPORTED);
    assert(!resolutions);
    for (probe_case = FRONT; probe_case <= PROPERTIES_ERROR; probe_case++) {
        CMBaseObjectRef dev = &device_token;
        int result = annibale_camera_device_create(NULL, NULL, &dev);
        if (probe_case == FRONT) {
            assert(result == 0 && dev && storage.streams && storage.supported);
            assert(stream_refs == 1);
            release_device(dev);
        } else {
            assert(result != 0 && !dev);
        }
        assert(resolutions == 1);
        assert(!device_refs && !stream_refs && !array_refs && !property_refs && !capture_owner);
    }
}

static CMBaseObjectRef enumerate_torch(void) {
    CMBaseObjectRef dev = NULL;
    probe_case = TORCH;
    assert(annibale_camera_device_create(NULL, NULL, &dev) == 0 && dev);
    assert(stream_start(&stream_token) == ERR_NOT_AVAILABLE);
    return dev;
}
