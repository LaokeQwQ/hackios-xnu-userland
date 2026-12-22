/*
 * IOHIDLib bundle entry point for the K90 virtual SPU services.
 *
 * IOHIDServiceClientFastPathInit creates the IOHIDLib plugin for the
 * FastPath interface. As with AppleSPULib, the real plugin binary lives in
 * the dyld shared cache, so this bundle loads the cached image with dlopen
 * and forwards the factory request unchanged.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stddef.h>

typedef void *(*factory_fn)(CFAllocatorRef allocator, CFUUIDRef type_uuid);

void *
IOHIDLibFactory(CFAllocatorRef allocator, CFUUIDRef type_uuid)
{
	static factory_fn real_factory;
	static void *image;

	if (real_factory == NULL) {
		image = dlopen(
		    "/System/Library/Extensions/IOHIDFamily.kext/PlugIns/IOHIDLib.plugin/IOHIDLib",
		    RTLD_NOW | RTLD_LOCAL);
		if (image != NULL) {
			real_factory = (factory_fn)dlsym(image, "IOHIDLibFactory");
		}
	}
	return real_factory != NULL ? real_factory(allocator, type_uuid) : NULL;
}
