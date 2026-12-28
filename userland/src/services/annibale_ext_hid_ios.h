/*
 * Clean-room iOS 26.6.2 (23G90) IOHIDVirtualServiceClient property dictionary
 * builders and GameControllerIO output mapping helpers for external peripherals.
 *
 * All property keys and matching rules align with 23G90 IOKit disassembly:
 *   - IOHIDServiceClientConformsTo / _IOHIDServiceConformsTo match strictly
 *     against DeviceUsagePairs (never falling back to PrimaryUsagePage/Usage).
 *   - Built-In is explicitly kCFBooleanFalse for external USB/Bluetooth devices.
 *   - Keyboards and gamepads emitting Consumer keys (Globe/Home/Menu/Options/
 *     Share/Media) advertise both their primary pair and {0x0c, 0x01}.
 *   - Pointer services publish HIDPointerButtonCount plus RelativePointer and
 *     Scroll Elements dictionaries matching the reported button and wheel counts.
 *   - Gamepad services publish GameControllerSupportedHIDDevice, Authenticated,
 *     GameControllerType (Extended = 1), GameControllerFormFitting = false,
 *     SerialNumber, GameControllerPointer/Keyboard Elements dictionaries
 *     (matching 23G90 _GCMFiControllerCapabilites and _GCDefaultLogicalDevice),
 *     GameControllerCategory, ProductCategory, and optional BatteryLevel /
 *     JoyConControllerType for GameController.framework and GameControllerIO
 *     (Mach service com.apple.GameController.gamecontrollerd.driver).
 */

#ifndef ANNIBALE_EXT_HID_IOS_H
#define ANNIBALE_EXT_HID_IOS_H

#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#include <stdint.h>
#include "annibale_ext_hid.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ANNIBALE_GC_DRIVER_MACH_SERVICE "com.apple.GameController.gamecontrollerd.driver"

static inline CFNumberRef
annibale_ext_hid_cf_int(int value)
{
	return CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &value);
}

static inline bool
annibale_ext_hid_cf_set_int(CFMutableDictionaryRef dict, CFStringRef key, int value)
{
	CFNumberRef num = annibale_ext_hid_cf_int(value);
	if (num == NULL) {
		return false;
	}
	CFDictionarySetValue(dict, key, num);
	CFRelease(num);
	return true;
}

static inline bool
annibale_ext_hid_cf_set_cstr(CFMutableDictionaryRef dict, CFStringRef key, const char *str)
{
	if (str == NULL) {
		return false;
	}
	CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, str, kCFStringEncodingUTF8);
	if (s == NULL) {
		return false;
	}
	CFDictionarySetValue(dict, key, s);
	CFRelease(s);
	return true;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_usage_pair(int page, int usage)
{
	CFMutableDictionaryRef pair = CFDictionaryCreateMutable(kCFAllocatorDefault, 2,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (pair == NULL) {
		return NULL;
	}
	if (!annibale_ext_hid_cf_set_int(pair, CFSTR("DeviceUsagePage"), page) ||
	    !annibale_ext_hid_cf_set_int(pair, CFSTR("DeviceUsage"), usage)) {
		CFRelease(pair);
		return NULL;
	}
	return pair;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_element(int page, int usage)
{
	CFMutableDictionaryRef elem = CFDictionaryCreateMutable(kCFAllocatorDefault, 2,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (elem == NULL) {
		return NULL;
	}
	if (!annibale_ext_hid_cf_set_int(elem, CFSTR("UsagePage"), page) ||
	    !annibale_ext_hid_cf_set_int(elem, CFSTR("Usage"), usage)) {
		CFRelease(elem);
		return NULL;
	}
	return elem;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_element_range(int page, int usage, int min_val, int max_val)
{
	CFMutableDictionaryRef elem = CFDictionaryCreateMutable(kCFAllocatorDefault, 4,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (elem == NULL) {
		return NULL;
	}
	if (!annibale_ext_hid_cf_set_int(elem, CFSTR("UsagePage"), page) ||
	    !annibale_ext_hid_cf_set_int(elem, CFSTR("Usage"), usage) ||
	    !annibale_ext_hid_cf_set_int(elem, CFSTR("Min"), min_val) ||
	    !annibale_ext_hid_cf_set_int(elem, CFSTR("Max"), max_val)) {
		CFRelease(elem);
		return NULL;
	}
	return elem;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_gamepad_pointer_group(void)
{
	/*
	 * Matches 23G90 _GCMFiControllerCapabilites (0x1d5fa32c0..0x1d5fa3870):
	 * 4 analog sticks (0x01/{0x30,0x31,0x32,0x35}, [-32768, 32767]),
	 * 4 D-pad directions (0x01/{0x90..0x93}, [0, 1]), and 10 buttons
	 * (0x09/1..10, with L2/R2 triggers 7..8 in [0, 255]).
	 */
	static const struct {
		int page;
		int usage;
		int min_val;
		int max_val;
	} spec[18] = {
		{ 0x01, 0x30, -32768, 32767 },
		{ 0x01, 0x31, -32768, 32767 },
		{ 0x01, 0x32, -32768, 32767 },
		{ 0x01, 0x35, -32768, 32767 },
		{ 0x01, 0x90, 0, 1 },
		{ 0x01, 0x91, 0, 1 },
		{ 0x01, 0x92, 0, 1 },
		{ 0x01, 0x93, 0, 1 },
		{ 0x09, 1, 0, 1 },
		{ 0x09, 2, 0, 1 },
		{ 0x09, 3, 0, 1 },
		{ 0x09, 4, 0, 1 },
		{ 0x09, 5, 0, 1 },
		{ 0x09, 6, 0, 1 },
		{ 0x09, 7, 0, 255 },
		{ 0x09, 8, 0, 255 },
		{ 0x09, 9, 0, 1 },
		{ 0x09, 10, 0, 1 },
	};
	CFMutableArrayRef elems = CFArrayCreateMutable(kCFAllocatorDefault, 18,
	    &kCFTypeArrayCallBacks);
	CFMutableDictionaryRef group = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (elems == NULL || group == NULL) {
		if (elems != NULL) CFRelease(elems);
		if (group != NULL) CFRelease(group);
		return NULL;
	}
	for (size_t i = 0; i < sizeof(spec) / sizeof(spec[0]); i++) {
		CFDictionaryRef e = annibale_ext_hid_cf_element_range(
		    spec[i].page, spec[i].usage, spec[i].min_val, spec[i].max_val);
		if (e == NULL) {
			CFRelease(elems);
			CFRelease(group);
			return NULL;
		}
		CFArrayAppendValue(elems, e);
		CFRelease(e);
	}
	CFDictionarySetValue(group, CFSTR("Elements"), elems);
	CFRelease(elems);
	return group;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_gamepad_keyboard_group(void)
{
	/* Consumer Home (0x223), Menu (0x204), Options (0x209), Share (0x0b2). */
	static const int usages[4] = { 0x0223, 0x0204, 0x0209, 0x00b2 };
	CFMutableArrayRef elems = CFArrayCreateMutable(kCFAllocatorDefault, 4,
	    &kCFTypeArrayCallBacks);
	CFMutableDictionaryRef group = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (elems == NULL || group == NULL) {
		if (elems != NULL) CFRelease(elems);
		if (group != NULL) CFRelease(group);
		return NULL;
	}
	for (size_t i = 0; i < sizeof(usages) / sizeof(usages[0]); i++) {
		CFDictionaryRef e = annibale_ext_hid_cf_element(
		    (int)ANNIBALE_HID_PAGE_CONSUMER, usages[i]);
		if (e == NULL) {
			CFRelease(elems);
			CFRelease(group);
			return NULL;
		}
		CFArrayAppendValue(elems, e);
		CFRelease(e);
	}
	CFDictionarySetValue(group, CFSTR("Elements"), elems);
	CFRelease(elems);
	return group;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_pointer_group(uint8_t button_count)
{
	CFMutableArrayRef elems = CFArrayCreateMutable(kCFAllocatorDefault,
	    (CFIndex)button_count + 2, &kCFTypeArrayCallBacks);
	CFMutableDictionaryRef group = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (elems == NULL || group == NULL) {
		if (elems != NULL) CFRelease(elems);
		if (group != NULL) CFRelease(group);
		return NULL;
	}
	/* X (0x30) and Y (0x31) relative axes plus 1..button_count Button Page usages. */
	const int axes[2] = { 0x30, 0x31 };
	for (int i = 0; i < 2; i++) {
		CFDictionaryRef e = annibale_ext_hid_cf_element(
		    (int)ANNIBALE_HID_PAGE_GENERIC_DESKTOP, axes[i]);
		if (e == NULL) {
			CFRelease(elems);
			CFRelease(group);
			return NULL;
		}
		CFArrayAppendValue(elems, e);
		CFRelease(e);
	}
	for (uint8_t b = 1u; b <= button_count; b++) {
		CFDictionaryRef e = annibale_ext_hid_cf_element(
		    (int)ANNIBALE_HID_PAGE_BUTTON, (int)b);
		if (e == NULL) {
			CFRelease(elems);
			CFRelease(group);
			return NULL;
		}
		CFArrayAppendValue(elems, e);
		CFRelease(e);
	}
	CFDictionarySetValue(group, CFSTR("Elements"), elems);
	CFRelease(elems);
	return group;
}

static inline CFDictionaryRef
annibale_ext_hid_cf_scroll_group(uint8_t scroll_axes)
{
	CFMutableArrayRef elems = CFArrayCreateMutable(kCFAllocatorDefault,
	    (CFIndex)scroll_axes, &kCFTypeArrayCallBacks);
	CFMutableDictionaryRef group = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (elems == NULL || group == NULL) {
		if (elems != NULL) CFRelease(elems);
		if (group != NULL) CFRelease(group);
		return NULL;
	}
	if (scroll_axes >= 1u) {
		/* Vertical Wheel: Generic Desktop 0x38. */
		CFDictionaryRef v = annibale_ext_hid_cf_element(
		    (int)ANNIBALE_HID_PAGE_GENERIC_DESKTOP, 0x38);
		if (v == NULL) {
			CFRelease(elems);
			CFRelease(group);
			return NULL;
		}
		CFArrayAppendValue(elems, v);
		CFRelease(v);
	}
	if (scroll_axes >= 2u) {
		/* Horizontal AC Pan: Consumer 0x0238. */
		CFDictionaryRef h = annibale_ext_hid_cf_element(
		    (int)ANNIBALE_HID_PAGE_CONSUMER, 0x0238);
		if (h == NULL) {
			CFRelease(elems);
			CFRelease(group);
			return NULL;
		}
		CFArrayAppendValue(elems, h);
		CFRelease(h);
	}
	CFDictionarySetValue(group, CFSTR("Elements"), elems);
	CFRelease(elems);
	return group;
}

static inline const char *
annibale_ext_hid_product_category(uint8_t profile)
{
	switch (profile) {
	case ANNIBALE_EXT_HID_PAD_XBOX:   return "Xbox One";
	case ANNIBALE_EXT_HID_PAD_PS4:    return "DualShock 4";
	case ANNIBALE_EXT_HID_PAD_PS5:    return "DualSense";
	case ANNIBALE_EXT_HID_PAD_SWITCH: return "Switch Pro Controller";
	default:                          return "MFi";
	}
}

/*
 * Build the IOHIDVirtualServiceClient registration property dictionary for a
 * validated external peripheral descriptor. Caller owns the returned dictionary.
 */
static inline CFMutableDictionaryRef
annibale_ext_hid_copy_service_properties(const struct annibale_ext_hid_device_desc *d)
{
	if (!annibale_ext_hid_desc_valid(d) || !d->present) {
		return NULL;
	}
	int primary_page = 0;
	int primary_usage = 0;
	bool add_consumer_pair = false;

	switch (d->kind) {
	case ANNIBALE_EXT_HID_KIND_KEYBOARD:
		primary_page = (int)ANNIBALE_HID_PAGE_GENERIC_DESKTOP;
		primary_usage = (int)ANNIBALE_HID_USAGE_GD_KEYBOARD;
		add_consumer_pair = (d->caps & ANNIBALE_EXT_HID_CAP_CONSUMER_KEYS) != 0u;
		break;
	case ANNIBALE_EXT_HID_KIND_POINTER:
		primary_page = (int)ANNIBALE_HID_PAGE_GENERIC_DESKTOP;
		primary_usage = (int)ANNIBALE_HID_USAGE_GD_MOUSE;
		break;
	case ANNIBALE_EXT_HID_KIND_GAMEPAD:
		primary_page = (int)ANNIBALE_HID_PAGE_GENERIC_DESKTOP;
		primary_usage = (int)ANNIBALE_HID_USAGE_GD_GAMEPAD;
		add_consumer_pair = true;
		break;
	case ANNIBALE_EXT_HID_KIND_STYLUS:
		primary_page = (int)ANNIBALE_HID_PAGE_DIGITIZER;
		primary_usage = (int)ANNIBALE_HID_USAGE_DIG_PEN;
		break;
	default:
		return NULL;
	}

	CFMutableDictionaryRef props = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFMutableArrayRef pairs = CFArrayCreateMutable(kCFAllocatorDefault, 2,
	    &kCFTypeArrayCallBacks);
	if (props == NULL || pairs == NULL) {
		if (props != NULL) CFRelease(props);
		if (pairs != NULL) CFRelease(pairs);
		return NULL;
	}

	CFDictionaryRef pri_pair = annibale_ext_hid_cf_usage_pair(primary_page, primary_usage);
	if (pri_pair == NULL) {
		CFRelease(pairs);
		CFRelease(props);
		return NULL;
	}
	CFArrayAppendValue(pairs, pri_pair);
	CFRelease(pri_pair);

	if (add_consumer_pair) {
		CFDictionaryRef cons_pair = annibale_ext_hid_cf_usage_pair(
		    (int)ANNIBALE_HID_PAGE_CONSUMER, (int)ANNIBALE_HID_USAGE_CONS_CONTROL);
		if (cons_pair == NULL) {
			CFRelease(pairs);
			CFRelease(props);
			return NULL;
		}
		CFArrayAppendValue(pairs, cons_pair);
		CFRelease(cons_pair);
	}

	bool ok = annibale_ext_hid_cf_set_int(props, CFSTR("PrimaryUsagePage"), primary_page) &&
	    annibale_ext_hid_cf_set_int(props, CFSTR("PrimaryUsage"), primary_usage) &&
	    annibale_ext_hid_cf_set_int(props, CFSTR("DeviceUsagePage"), primary_page) &&
	    annibale_ext_hid_cf_set_int(props, CFSTR("DeviceUsage"), primary_usage) &&
	    annibale_ext_hid_cf_set_int(props, CFSTR("VendorID"), (int)d->vendor_id) &&
	    annibale_ext_hid_cf_set_int(props, CFSTR("ProductID"), (int)d->product_id) &&
	    annibale_ext_hid_cf_set_cstr(props, CFSTR("Transport"),
	        annibale_ext_hid_transport_name(d->transport)) &&
	    annibale_ext_hid_cf_set_cstr(props, CFSTR("Product"),
	        d->product_name[0] != '\0' ? d->product_name : "External HID Device") &&
	    annibale_ext_hid_cf_set_cstr(props, CFSTR("PhysicalDeviceUniqueID"), d->unique_id);
	CFDictionarySetValue(props, CFSTR("DeviceUsagePairs"), pairs);
	CFRelease(pairs);
	CFDictionarySetValue(props, CFSTR("Built-In"), kCFBooleanFalse);

	if (ok && d->kind == ANNIBALE_EXT_HID_KIND_KEYBOARD) {
		CFDictionarySetValue(props, CFSTR("KeyboardEnabled"), kCFBooleanTrue);
		CFDictionarySetValue(props, CFSTR("SupportsGlobeKey"),
		    (d->caps & ANNIBALE_EXT_HID_CAP_GLOBE_KEY) != 0u ? kCFBooleanTrue : kCFBooleanFalse);
		if (d->supported_modifiers != 0u) {
			ok = annibale_ext_hid_cf_set_int(props, CFSTR("HIDKeyboardSupportedModifiers"),
			    (int)d->supported_modifiers);
		}
	} else if (ok && d->kind == ANNIBALE_EXT_HID_KIND_POINTER) {
		CFDictionaryRef rel = annibale_ext_hid_cf_pointer_group(d->button_count);
		CFDictionaryRef scr = annibale_ext_hid_cf_scroll_group(d->scroll_axes);
		ok = annibale_ext_hid_cf_set_int(props, CFSTR("HIDPointerButtonCount"),
		    (int)d->button_count) && rel != NULL && scr != NULL;
		if (rel != NULL) {
			CFDictionarySetValue(props, CFSTR("RelativePointer"), rel);
			CFRelease(rel);
		}
		if (scr != NULL) {
			CFDictionarySetValue(props, CFSTR("Scroll"), scr);
			CFRelease(scr);
		}
	} else if (ok && d->kind == ANNIBALE_EXT_HID_KIND_GAMEPAD) {
		CFDictionaryRef gc_ptr = annibale_ext_hid_cf_gamepad_pointer_group();
		CFDictionaryRef gc_kbd = annibale_ext_hid_cf_gamepad_keyboard_group();
		CFDictionarySetValue(props, CFSTR("GameControllerSupportedHIDDevice"), kCFBooleanTrue);
		CFDictionarySetValue(props, CFSTR("Authenticated"), kCFBooleanTrue);
		CFDictionarySetValue(props, CFSTR("GameControllerFormFitting"), kCFBooleanFalse);
		ok = gc_ptr != NULL && gc_kbd != NULL &&
		    annibale_ext_hid_cf_set_int(props, CFSTR("GameControllerType"), 1) &&
		    annibale_ext_hid_cf_set_cstr(props, CFSTR("SerialNumber"), d->unique_id) &&
		    annibale_ext_hid_cf_set_cstr(props, CFSTR("GameControllerCategory"),
		        annibale_ext_hid_gamepad_category(d->gamepad_profile)) &&
		    annibale_ext_hid_cf_set_cstr(props, CFSTR("ProductCategory"),
		        annibale_ext_hid_product_category(d->gamepad_profile));
		if (gc_ptr != NULL) {
			CFDictionarySetValue(props, CFSTR("GameControllerPointer"), gc_ptr);
			CFRelease(gc_ptr);
		}
		if (gc_kbd != NULL) {
			CFDictionarySetValue(props, CFSTR("Keyboard"), gc_kbd);
			CFRelease(gc_kbd);
		}
		if (ok && d->battery_pct != ANNIBALE_EXT_HID_BATTERY_UNKNOWN) {
			ok = annibale_ext_hid_cf_set_int(props, CFSTR("BatteryLevel"), (int)d->battery_pct);
		}
		if (ok && d->gamepad_profile == ANNIBALE_EXT_HID_PAD_SWITCH &&
		    (d->caps & ANNIBALE_EXT_HID_CAP_PAD_SWITCH_PAIR) != 0u) {
			ok = annibale_ext_hid_cf_set_cstr(props, CFSTR("JoyConControllerType"),
			    "Pro Controller");
		}
	} else if (ok && d->kind == ANNIBALE_EXT_HID_KIND_STYLUS) {
		CFDictionarySetValue(props, CFSTR("DisplayIntegrated"), kCFBooleanFalse);
	}

	if (!ok) {
		CFRelease(props);
		return NULL;
	}
	return props;
}

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_EXT_HID_IOS_H */
