#!/usr/bin/env python3
"""Check the proximity service properties as seen by the HID registration callback."""
from pathlib import Path
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / 'userland/src/services'
CHECK = r'''
#define main input26_main
#include "input26_service.c"
#undef main
CFTypeRef IOHIDServiceClientGetRegistryID(IOHIDServiceClientRef service) {
    (void)service;
    return NULL;
}
#include <assert.h>
extern CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);

IOHIDEventSystemClientRef
IOHIDEventSystemClientCreateWithType(CFAllocatorRef alloc, int type, CFDictionaryRef attrs)
{
    return (IOHIDEventSystemClientRef)CFSTR("test client");
}

void
IOHIDEventSystemClientScheduleWithDispatchQueue(IOHIDEventSystemClientRef c, dispatch_queue_t q) {}

void
IOHIDEventSystemClientUnscheduleFromDispatchQueue(IOHIDEventSystemClientRef c, dispatch_queue_t q) {}

Boolean
IOHIDVirtualServiceClientRemove(IOHIDServiceClientRef service)
{
    (void)service;
    return true;
}

Boolean
IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef service, IOHIDEventRef event)
{
    (void)service;
    (void)event;
    return true;
}

static int int_property(CFDictionaryRef attrs, CFStringRef key)
{
    int v;
    CFNumberRef n = CFDictionaryGetValue(attrs, key);
    assert(n && CFGetTypeID(n) == CFNumberGetTypeID());
    assert(CFNumberGetValue(n, kCFNumberIntType, &v));
    return v;
}

IOHIDServiceClientRef
IOHIDVirtualServiceClientCreateWithCallbacks(IOHIDEventSystemClientRef c, CFDictionaryRef attrs,
    const struct virtual_service_callbacks *cb, void *target, void *ctx)
{
    IOHIDServiceClientRef service = (IOHIDServiceClientRef)CFSTR("test service");
    if (CFEqual(CFDictionaryGetValue(attrs, CFSTR("Product")), CFSTR("Annibale proximity sensor"))) {
        CFArrayRef pairs = CFDictionaryGetValue(attrs, CFSTR("DeviceUsagePairs"));
        CFDictionaryRef pair = CFArrayGetValueAtIndex(pairs, 0);
        assert(int_property(pair, CFSTR("DeviceUsagePage")) == 0xff00);
        assert(int_property(pair, CFSTR("DeviceUsage")) == 8);
        assert(int_property(attrs, CFSTR("PrimaryUsage")) == 8);
        assert(int_property(attrs, CFSTR("Placement")) == 1);
        IOHIDEventRef near = create_prox_event(1, true);
        IOHIDEventRef far = create_prox_event(2, false);
        assert(near && far);
        assert(IOHIDEventGetIntegerValue(near, 0xe0000) == PROXIMITY_MASK_NEAR);
        assert(IOHIDEventGetIntegerValue(far, 0xe0000) == 0);
        CFRelease(near);
        CFRelease(far);
        exit(0);
    }
    assert(!CFDictionaryContainsKey(attrs, CFSTR("Placement")));
    if (cb->setProperty) {
        cb->setProperty(target, ctx, service, CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue);
    }
    return service;
}

int main(void)
{
    input_run();
    return 1;  /* The proximity registration callback must have run. */
}
'''

if sys.platform != 'darwin':
    print('SKIP: the registration callback uses CoreFoundation')
    sys.exit(77)

with tempfile.TemporaryDirectory(prefix='input26-proximity-') as tmp:
    test = Path(tmp) / 'check.c'
    binary = Path(tmp) / 'check'
    test.write_text(CHECK)
    subprocess.run(['cc', '-Os', '-I', SOURCE, '-Wl,-dead_strip', '-Wl,-undefined,dynamic_lookup',
                    '-framework', 'CoreFoundation', '-framework', 'IOKit',
                    str(SOURCE / 'input26_motion_fusion.c'), test, '-o', binary], check=True)
    subprocess.run([binary], check=True, timeout=10, cwd=tmp)
print('PASS: input26 proximity registration matches the top sensor expected by backboardd')
