/*
 * AppleSPULib bundle entry point for the K90 SPU provider.
 *
 * The real plugin lives in the dyld shared cache. CFPlugIn needs a loadable
 * bundle on disk, while the extracted cache image has unaligned segment file
 * offsets and cannot be mapped by dyld. This small bundle loads the cached
 * image with dlopen and hands its factory the same UUID request.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stddef.h>

typedef void *(*factory_fn)(CFAllocatorRef allocator, CFUUIDRef type_uuid);

void *
AppleSPULibFactory(CFAllocatorRef allocator, CFUUIDRef type_uuid)
{
	static factory_fn real_factory;
	static void *image;

	if (real_factory == NULL) {
		image = dlopen(
		    "/System/Library/Extensions/AppleSPU.kext/PlugIns/AppleSPULib.plugin/AppleSPULib",
		    RTLD_NOW | RTLD_LOCAL);
		if (image != NULL) {
			real_factory = (factory_fn)dlsym(image, "AppleSPULibFactory");
		}
	}
	return real_factory != NULL ? real_factory(allocator, type_uuid) : NULL;
}
