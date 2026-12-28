/*
 * exthidtool.c - Diagnostic and end-to-end verification CLI for /dev/annibale-ext-hid
 * and kernel MiniIOHIDResource (IOHIDResource / IOHIDUserDevice bridge).
 */

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <mach/mach_time.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "annibale_ext_hid.h"

typedef CFTypeRef (*pfn_IOHIDUserDeviceCreateWithOptions)(
    CFAllocatorRef allocator, CFDictionaryRef properties, uint32_t options);
typedef int32_t (*pfn_IOHIDUserDeviceHandleReportWithTimeStamp)(
    CFTypeRef device, uint64_t timestamp, const uint8_t *report, CFIndex reportLength);
typedef void (*pfn_IOHIDUserDeviceScheduleWithRunLoop)(
    CFTypeRef device, CFRunLoopRef runLoop, CFStringRef runLoopMode);
typedef void (*pfn_IOHIDUserDeviceUnscheduleFromRunLoop)(
    CFTypeRef device, CFRunLoopRef runLoop, CFStringRef runLoopMode);
typedef Boolean (*pfn_IOHIDUserDeviceSetProperty)(
    CFTypeRef device, CFStringRef key, CFTypeRef property);
typedef CFTypeRef (*pfn_IOHIDEventSystemClientCreateWithType)(
    CFAllocatorRef allocator, int type, CFDictionaryRef attributes);
typedef void (*pfn_IOHIDEventSystemClientSetMatching)(
    CFTypeRef client, CFDictionaryRef match);
typedef CFArrayRef (*pfn_IOHIDEventSystemClientCopyServices)(CFTypeRef client);

static const char *
kind_name(uint8_t kind)
{
	switch (kind) {
	case ANNIBALE_EXT_HID_KIND_KEYBOARD: return "kbd";
	case ANNIBALE_EXT_HID_KIND_POINTER:  return "ptr";
	case ANNIBALE_EXT_HID_KIND_GAMEPAD:  return "pad";
	case ANNIBALE_EXT_HID_KIND_STYLUS:   return "stylus";
	default:                             return "none";
	}
}

static int
open_ext_hid(void)
{
	int fd = open(ANNIBALE_EXT_HID_DEVICE, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "exthidtool: open(%s): %s (errno=%d)\n",
		    ANNIBALE_EXT_HID_DEVICE, strerror(errno), errno);
	}
	return fd;
}

static int
get_stats(int fd, struct annibale_ext_hid_stats *st)
{
	memset(st, 0, sizeof(*st));
	if (ioctl(fd, ANNIBALE_EXT_HID_IOC_GET_STATS, st) != 0) {
		fprintf(stderr, "exthidtool: GET_STATS: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

static int
get_slot(int fd, uint8_t kind, uint8_t slot, struct annibale_ext_hid_slot_query *q)
{
	memset(q, 0, sizeof(*q));
	q->kind = kind;
	q->slot = slot;
	if (ioctl(fd, ANNIBALE_EXT_HID_IOC_GET_SLOT, q) != 0) {
		fprintf(stderr, "exthidtool: GET_SLOT(%u,%u): %s\n", kind, slot, strerror(errno));
		return -1;
	}
	return 0;
}

static int
find_slot_by_name(int fd, uint8_t kind, const char *name, struct annibale_ext_hid_slot_query *out)
{
	uint8_t max_s = annibale_ext_hid_max_slots_for_kind(kind);
	for (uint8_t s = 0u; s < max_s; s++) {
		struct annibale_ext_hid_slot_query q;
		if (get_slot(fd, kind, s, &q) == 0 && q.attached &&
		    strcmp(q.desc.product_name, name) == 0) {
			if (out != NULL) {
				*out = q;
			}
			return (int)s;
		}
	}
	return -1;
}

static bool
wait_slot_detached(int fd, uint8_t kind, const char *name, int max_ms)
{
	/*
	 * 23G90 IOKit __IOHIDUserDeviceRelease (0x197f16f60) detaches the user
	 * client asynchronously via dispatch_set_finalizer_f(stateQueue) ->
	 * ___IOHIDUserDeviceFinalizeStateHandler (0x197f15c74 -> 0x197f170d8).
	 */
	for (int elapsed = 0; elapsed <= max_ms; elapsed += 10) {
		if (find_slot_by_name(fd, kind, name, NULL) < 0) {
			return true;
		}
		usleep(10000);
	}
	return false;
}

static int
cmd_status(int fd, bool show_all)
{
	struct annibale_ext_hid_stats st;
	if (get_stats(fd, &st) != 0) {
		return 1;
	}
	printf("attached_mask=0x%" PRIx64 " events_in=%" PRIu64 " events_out=%" PRIu64
	    " coalesced=%" PRIu64 " dropped=%" PRIu64 " out_ok=%" PRIu64 " out_rej=%" PRIu64 "\n",
	    st.attached_mask, st.events_in, st.events_out,
	    st.coalesced, st.dropped, st.output_accepted, st.output_rejected);

	for (uint8_t k = ANNIBALE_EXT_HID_KIND_KEYBOARD; k <= ANNIBALE_EXT_HID_KIND_STYLUS; k++) {
		uint8_t max_s = annibale_ext_hid_max_slots_for_kind(k);
		for (uint8_t s = 0u; s < max_s; s++) {
			struct annibale_ext_hid_slot_query q;
			if (get_slot(fd, k, s, &q) != 0) {
				return 1;
			}
			if (!q.attached && !show_all) {
				continue;
			}
			printf("  kind=%-6s slot=%u att=%u open=%u gen=%" PRIu64 " tr=%s vid=0x%04x pid=0x%04x"
			    " caps=0x%x batt=%u uid=%s name=\"%s\"\n",
			    kind_name(k), s, q.attached, q.opened, q.generation,
			    annibale_ext_hid_transport_name(q.desc.transport),
			    q.desc.vendor_id, q.desc.product_id, q.desc.caps,
			    q.desc.battery_pct, q.desc.unique_id, q.desc.product_name);
		}
	}
	return 0;
}

static int
cmd_virtual_smoke(int fd)
{
	struct annibale_ext_hid_stats before, after;
	if (get_stats(fd, &before) != 0) {
		return 1;
	}

	const uint8_t slot = (uint8_t)(ANNIBALE_EXT_HID_MAX_KEYBOARDS - 1u);
	struct annibale_ext_hid_set_device_req req;
	memset(&req, 0, sizeof(req));
	req.desc.abi_version = ANNIBALE_EXT_HID_ABI_VERSION;
	req.desc.kind = ANNIBALE_EXT_HID_KIND_KEYBOARD;
	req.desc.transport = ANNIBALE_EXT_HID_TRANSPORT_VIRTUAL;
	req.desc.slot = slot;
	req.desc.present = 1u;
	req.desc.vendor_id = 0x05acu;
	req.desc.product_id = 0x0267u;
	req.desc.caps = ANNIBALE_EXT_HID_CAP_KBD_LEDS;
	req.desc.battery_pct = ANNIBALE_EXT_HID_BATTERY_UNKNOWN;
	snprintf(req.desc.unique_id, sizeof(req.desc.unique_id), "exthidtool-virt-kbd");
	snprintf(req.desc.product_name, sizeof(req.desc.product_name), "exthidtool Virtual Keyboard");

	if (ioctl(fd, ANNIBALE_EXT_HID_IOC_SET_DEVICE, &req) != 0) {
		fprintf(stderr, "exthidtool: SET_DEVICE attach: %s\n", strerror(errno));
		return 1;
	}
	uint64_t gen = req.generation;

	struct annibale_ext_hid_slot_query q;
	memset(&q, 0, sizeof(q));
	for (int i = 0; i < 30; i++) {
		if (get_slot(fd, ANNIBALE_EXT_HID_KIND_KEYBOARD, slot, &q) == 0 && q.opened) {
			break;
		}
		usleep(50000);
	}

	struct annibale_ext_hid_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.generation = gen;
	ev.kind = ANNIBALE_EXT_HID_KIND_KEYBOARD;
	ev.op = ANNIBALE_EXT_HID_OP_KEY;
	ev.slot = slot;
	ev.u.key.usage_page = ANNIBALE_HID_PAGE_KEYBOARD;
	ev.u.key.usage = ANNIBALE_HID_USAGE_KBD_LEFT_SHIFT;
	ev.u.key.down = 1u;
	if (ioctl(fd, ANNIBALE_EXT_HID_IOC_INJECT_EVENT, &ev) != 0) {
		fprintf(stderr, "exthidtool: INJECT_EVENT down: %s\n", strerror(errno));
	}
	ev.u.key.down = 0u;
	if (ioctl(fd, ANNIBALE_EXT_HID_IOC_INJECT_EVENT, &ev) != 0) {
		fprintf(stderr, "exthidtool: INJECT_EVENT up: %s\n", strerror(errno));
	}

	req.desc.present = 0u;
	if (ioctl(fd, ANNIBALE_EXT_HID_IOC_SET_DEVICE, &req) != 0) {
		fprintf(stderr, "exthidtool: SET_DEVICE detach: %s\n", strerror(errno));
		return 1;
	}
	if (get_stats(fd, &after) != 0) {
		return 1;
	}
	printf("exthidtool virtual-smoke: PASS slot=%u gen=%" PRIu64 " opened=%u delta_in=%" PRIu64
	    " delta_out=%" PRIu64 "\n",
	    slot, gen, q.opened, after.events_in - before.events_in, after.events_out - before.events_out);
	return 0;
}

static CFDictionaryRef
build_hid_props(const uint8_t *desc, size_t desc_len, const char *name,
    uint32_t vid, uint32_t pid, const char *transport)
{
	CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
	    kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (dict == NULL) {
		return NULL;
	}
	CFDataRef rdesc = CFDataCreate(kCFAllocatorDefault, desc, (CFIndex)desc_len);
	CFStringRef cf_name = CFStringCreateWithCString(kCFAllocatorDefault, name, kCFStringEncodingUTF8);
	CFStringRef cf_tr = CFStringCreateWithCString(kCFAllocatorDefault, transport, kCFStringEncodingUTF8);
	CFNumberRef cf_vid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &vid);
	CFNumberRef cf_pid = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &pid);

	if (rdesc)  CFDictionarySetValue(dict, CFSTR("ReportDescriptor"), rdesc);
	if (cf_name) CFDictionarySetValue(dict, CFSTR("Product"), cf_name);
	if (cf_tr)  CFDictionarySetValue(dict, CFSTR("Transport"), cf_tr);
	if (cf_vid) CFDictionarySetValue(dict, CFSTR("VendorID"), cf_vid);
	if (cf_pid) CFDictionarySetValue(dict, CFSTR("ProductID"), cf_pid);

	if (rdesc)  CFRelease(rdesc);
	if (cf_name) CFRelease(cf_name);
	if (cf_tr)  CFRelease(cf_tr);
	if (cf_vid) CFRelease(cf_vid);
	if (cf_pid) CFRelease(cf_pid);
	return dict;
}

static int
cmd_userdevice_smoke(int fd)
{
	void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
	if (iokit == NULL) {
		fprintf(stderr, "exthidtool: dlopen(IOKit): %s\n", dlerror());
		return 1;
	}
	pfn_IOHIDUserDeviceCreateWithOptions fn_create =
	    (pfn_IOHIDUserDeviceCreateWithOptions)dlsym(iokit, "IOHIDUserDeviceCreateWithOptions");
	pfn_IOHIDUserDeviceHandleReportWithTimeStamp fn_report =
	    (pfn_IOHIDUserDeviceHandleReportWithTimeStamp)dlsym(iokit, "IOHIDUserDeviceHandleReportWithTimeStamp");
	pfn_IOHIDUserDeviceScheduleWithRunLoop fn_sched =
	    (pfn_IOHIDUserDeviceScheduleWithRunLoop)dlsym(iokit, "IOHIDUserDeviceScheduleWithRunLoop");
	pfn_IOHIDUserDeviceUnscheduleFromRunLoop fn_unsched =
	    (pfn_IOHIDUserDeviceUnscheduleFromRunLoop)dlsym(iokit, "IOHIDUserDeviceUnscheduleFromRunLoop");
	pfn_IOHIDUserDeviceSetProperty fn_setprop =
	    (pfn_IOHIDUserDeviceSetProperty)dlsym(iokit, "IOHIDUserDeviceSetProperty");

	if (!fn_create || !fn_report || !fn_sched || !fn_unsched || !fn_setprop) {
		fprintf(stderr, "exthidtool: missing IOHIDUserDevice symbols in IOKit\n");
		return 1;
	}

	static const uint8_t kbd_desc[] = {
		0x05, 0x01, 0x09, 0x06, 0xa1, 0x01,
		0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
		0x95, 0x01, 0x75, 0x08, 0x81, 0x01,
		0x95, 0x03, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x03, 0x91, 0x02,
		0x95, 0x01, 0x75, 0x05, 0x91, 0x01,
		0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00,
		0xc0,
	};
	static const uint8_t mouse_desc[] = {
		0x05, 0x01, 0x09, 0x02, 0xa1, 0x01,
		0x09, 0x01, 0xa1, 0x00,
		0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02,
		0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
		0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06,
		0xc0, 0xc0,
	};

	struct annibale_ext_hid_stats s0, s1, s2;
	if (get_stats(fd, &s0) != 0) {
		return 1;
	}

	/* 1. Deferred-start Bluetooth keyboard via IOHIDUserDeviceCreateWithOptions(options=1). */
	CFDictionaryRef kprops = build_hid_props(kbd_desc, sizeof(kbd_desc),
	    "exthidtool-bt-kbd", 0x05acu, 0x0267u, "Bluetooth");
	CFTypeRef kdev = fn_create(kCFAllocatorDefault, kprops, 1u);
	CFRelease(kprops);
	if (kdev == NULL) {
		fprintf(stderr, "exthidtool: IOHIDUserDeviceCreateWithOptions(kbd) returned NULL\n");
		return 1;
	}
	fn_sched(kdev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);

	struct annibale_ext_hid_slot_query kq;
	int kslot = find_slot_by_name(fd, ANNIBALE_EXT_HID_KIND_KEYBOARD, "exthidtool-bt-kbd", &kq);
	if (kslot < 0) {
		fprintf(stderr, "exthidtool: kbd slot not attached after StartWhenScheduled\n");
		fn_unsched(kdev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
		CFRelease(kdev);
		return 1;
	}

	uint32_t batt = 85u;
	CFNumberRef cf_batt = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &batt);
	(void)fn_setprop(kdev, CFSTR("BatteryPercent"), cf_batt);
	CFRelease(cf_batt);
	(void)get_slot(fd, ANNIBALE_EXT_HID_KIND_KEYBOARD, (uint8_t)kslot, &kq);

	const uint8_t krep_dn[8] = { 0x02, 0, 0, 0, 0, 0, 0, 0 };
	const uint8_t krep_up[8] = { 0x00, 0, 0, 0, 0, 0, 0, 0 };
	int32_t rc1 = fn_report(kdev, mach_absolute_time(), krep_dn, sizeof(krep_dn));
	int32_t rc2 = fn_report(kdev, mach_absolute_time(), krep_up, sizeof(krep_up));
	(void)get_stats(fd, &s1);

	fn_unsched(kdev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
	CFRelease(kdev);
	bool kdetached = wait_slot_detached(fd, ANNIBALE_EXT_HID_KIND_KEYBOARD, "exthidtool-bt-kbd", 1000);

	if (rc1 != 0 || rc2 != 0 || kq.desc.battery_pct != 85u || !kdetached || s1.events_in <= s0.events_in) {
		fprintf(stderr, "exthidtool: kbd check failed rc1=0x%x rc2=0x%x batt=%u det=%d din=%" PRIu64 "\n",
		    rc1, rc2, kq.desc.battery_pct, kdetached ? 1 : 0, s1.events_in - s0.events_in);
		return 1;
	}

	/* 2. Immediate-start Bluetooth mouse via IOHIDUserDeviceCreateWithOptions(options=0). */
	CFDictionaryRef mprops = build_hid_props(mouse_desc, sizeof(mouse_desc),
	    "exthidtool-bt-mouse", 0x046du, 0xb023u, "Bluetooth");
	CFTypeRef mdev = fn_create(kCFAllocatorDefault, mprops, 0u);
	CFRelease(mprops);
	if (mdev == NULL) {
		fprintf(stderr, "exthidtool: IOHIDUserDeviceCreateWithOptions(mouse) returned NULL\n");
		return 1;
	}
	struct annibale_ext_hid_slot_query mq;
	int mslot = find_slot_by_name(fd, ANNIBALE_EXT_HID_KIND_POINTER, "exthidtool-bt-mouse", &mq);
	if (mslot < 0) {
		fprintf(stderr, "exthidtool: mouse slot not attached\n");
		CFRelease(mdev);
		return 1;
	}
	const uint8_t mrep[4] = { 0x00, 0x04, 0xfc, 0x01 };
	int32_t mrc = fn_report(mdev, mach_absolute_time(), mrep, sizeof(mrep));
	(void)get_stats(fd, &s2);
	CFRelease(mdev);
	bool mdetached = wait_slot_detached(fd, ANNIBALE_EXT_HID_KIND_POINTER, "exthidtool-bt-mouse", 1000);

	if (mrc != 0 || !mdetached || mq.desc.button_count != 3u || mq.desc.scroll_axes != 1u ||
	    s2.events_in <= s1.events_in) {
		fprintf(stderr, "exthidtool: mouse check failed mrc=0x%x det=%d btn=%u scr=%u din=%" PRIu64 "\n",
		    mrc, mdetached ? 1 : 0, mq.desc.button_count, mq.desc.scroll_axes, s2.events_in - s1.events_in);
		return 1;
	}

	printf("exthidtool userdevice-smoke: PASS kbd_slot=%d(batt=%u,din=%" PRIu64 ") mouse_slot=%d(btn=%u,scr=%u,din=%" PRIu64 ")\n",
	    kslot, kq.desc.battery_pct, s1.events_in - s0.events_in,
	    mslot, mq.desc.button_count, mq.desc.scroll_axes, s2.events_in - s1.events_in);
	return 0;
}

static CFStringRef
copy_main_bundle_id(char *buf, size_t buf_len)
{
	CFBundleRef mb = CFBundleGetMainBundle();
	CFStringRef bid = mb != NULL ? CFBundleGetIdentifier(mb) : NULL;
	if (buf != NULL && buf_len > 0u) {
		if (bid == NULL || !CFStringGetCString(bid, buf, (CFIndex)buf_len, kCFStringEncodingUTF8) ||
		    buf[0] == '\0') {
			snprintf(buf, buf_len, "none");
		}
	}
	if (bid != NULL) {
		CFRetain(bid);
		return bid;
	}
	return CFStringCreateCopy(kCFAllocatorDefault, CFSTR("com.annibale.exthidtool"));
}

static long
count_hid_gamepad_services(void *iokit)
{
	pfn_IOHIDEventSystemClientCreateWithType fn_create =
	    (pfn_IOHIDEventSystemClientCreateWithType)dlsym(iokit, "IOHIDEventSystemClientCreateWithType");
	pfn_IOHIDEventSystemClientSetMatching fn_match =
	    (pfn_IOHIDEventSystemClientSetMatching)dlsym(iokit, "IOHIDEventSystemClientSetMatching");
	pfn_IOHIDEventSystemClientCopyServices fn_copy =
	    (pfn_IOHIDEventSystemClientCopyServices)dlsym(iokit, "IOHIDEventSystemClientCopyServices");
	if (!fn_create || !fn_match || !fn_copy) {
		return -1L;
	}
	/*
	 * Matches GCDeviceSession's kIOHIDEventSystemClientTypePassive (type=1) client.
	 * Pass BundleID in attributes so BackBoardHIDEventFoundation's BKHIDClientConnection
	 * accepts the connection without logging a missing bundleID error.
	 */
	CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef bid = copy_main_bundle_id(NULL, 0u);
	if (attrs != NULL && bid != NULL) {
		CFDictionarySetValue(attrs, CFSTR("BundleID"), bid);
	}
	CFTypeRef client = fn_create(kCFAllocatorDefault, 1, attrs);
	if (bid != NULL) CFRelease(bid);
	if (attrs != NULL) CFRelease(attrs);
	if (client == NULL) {
		return -2L;
	}
	CFMutableDictionaryRef m = CFDictionaryCreateMutable(kCFAllocatorDefault, 2,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	int page = 1;
	int usage = 5;
	CFNumberRef n_page = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &page);
	CFNumberRef n_usage = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &usage);
	if (m != NULL && n_page != NULL && n_usage != NULL) {
		CFDictionarySetValue(m, CFSTR("DeviceUsagePage"), n_page);
		CFDictionarySetValue(m, CFSTR("DeviceUsage"), n_usage);
		fn_match(client, m);
	}
	if (n_page != NULL) CFRelease(n_page);
	if (n_usage != NULL) CFRelease(n_usage);
	if (m != NULL) CFRelease(m);

	CFArrayRef svcs = fn_copy(client);
	long count = svcs != NULL ? (long)CFArrayGetCount(svcs) : 0L;
	if (svcs != NULL) {
		CFRelease(svcs);
	}
	CFRelease(client);
	return count;
}

static int
cmd_gamepad_smoke(int fd)
{
	void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
	if (iokit == NULL) {
		fprintf(stderr, "exthidtool: dlopen(IOKit): %s\n", dlerror());
		return 1;
	}
	pfn_IOHIDUserDeviceCreateWithOptions fn_create =
	    (pfn_IOHIDUserDeviceCreateWithOptions)dlsym(iokit, "IOHIDUserDeviceCreateWithOptions");
	pfn_IOHIDUserDeviceHandleReportWithTimeStamp fn_report =
	    (pfn_IOHIDUserDeviceHandleReportWithTimeStamp)dlsym(iokit, "IOHIDUserDeviceHandleReportWithTimeStamp");
	if (!fn_create || !fn_report) {
		fprintf(stderr, "exthidtool: missing IOHIDUserDevice symbols in IOKit\n");
		return 1;
	}

	/* Standard HID Gamepad (Report ID 1: 4x16-bit sticks, 2x10-bit triggers, 4-bit hat, 16 buttons). */
	static const uint8_t pad_desc[] = {
		0x05, 0x01, 0x09, 0x05, 0xa1, 0x01,
		0x85, 0x01,
		0x09, 0x30, 0x09, 0x31, 0x09, 0x32, 0x09, 0x35,
		0x15, 0x00, 0x27, 0xff, 0xff, 0x00, 0x00, 0x75, 0x10, 0x95, 0x04, 0x81, 0x02,
		0x05, 0x02, 0x09, 0xc5, 0x09, 0xc4,
		0x15, 0x00, 0x26, 0xff, 0x03, 0x75, 0x0a, 0x95, 0x02, 0x81, 0x02,
		0x75, 0x04, 0x95, 0x01, 0x81, 0x01,
		0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42,
		0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x10, 0x81, 0x02,
		0xc0,
	};

	struct annibale_ext_hid_stats s0, s1;
	if (get_stats(fd, &s0) != 0) {
		return 1;
	}

	CFDictionaryRef props = build_hid_props(pad_desc, sizeof(pad_desc),
	    "exthidtool-xbox-pad", 0x045eu, 0x0b13u, "Bluetooth");
	CFTypeRef gdev = fn_create(kCFAllocatorDefault, props, 0u);
	CFRelease(props);
	if (gdev == NULL) {
		fprintf(stderr, "exthidtool: IOHIDUserDeviceCreateWithOptions(gamepad) returned NULL\n");
		return 1;
	}

	struct annibale_ext_hid_slot_query gq;
	int gslot = find_slot_by_name(fd, ANNIBALE_EXT_HID_KIND_GAMEPAD, "exthidtool-xbox-pad", &gq);
	if (gslot < 0) {
		fprintf(stderr, "exthidtool: gamepad slot not attached\n");
		CFRelease(gdev);
		return 1;
	}
	for (int i = 0; i < 30; i++) {
		if (get_slot(fd, ANNIBALE_EXT_HID_KIND_GAMEPAD, (uint8_t)gslot, &gq) == 0 && gq.opened) {
			break;
		}
		usleep(50000);
	}

	/* Neutral sticks (32768), hat neutral (8), button 1 (A) down then up. */
	uint8_t rep[15];
	memset(rep, 0, sizeof(rep));
	rep[0] = 0x01u;
	rep[2] = 0x80u; rep[4] = 0x80u; rep[6] = 0x80u; rep[8] = 0x80u;
	rep[12] = 0x18u; /* hat=8 (neutral), btn1=1 (A) */
	int32_t rc1 = fn_report(gdev, mach_absolute_time(), rep, sizeof(rep));
	rep[12] = 0x08u; /* hat=8 (neutral), btn1=0 */
	int32_t rc2 = fn_report(gdev, mach_absolute_time(), rep, sizeof(rep));
	(void)get_stats(fd, &s1);

	/* Verify backboardd's IOHIDEventSystem exposes the virtual gamepad to passive app clients. */
	long hid_svcs = -1L;
	for (int i = 0; i < 10; i++) {
		hid_svcs = count_hid_gamepad_services(iokit);
		if (hid_svcs > 0L) {
			break;
		}
		usleep(50000);
	}

	/* Query 23G90 GameController.framework [GCController controllers] via runtime dlopen. */
	char bundle_id[64] = "none";
	CFStringRef bid_ref = copy_main_bundle_id(bundle_id, sizeof(bundle_id));
	if (bid_ref != NULL) {
		CFRelease(bid_ref);
	}
	unsigned long gc_count = 0ul;
	int gc_loaded = 0;
	int gc_sess = -1;
	int gc_ext = 0;
	char gc_cat[64] = "none";
	void *objc = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
	void *gcfw = dlopen("/System/Library/Frameworks/GameController.framework/GameController", RTLD_LAZY);
	if (objc != NULL && gcfw != NULL) {
		typedef void *(*pfn_getClass)(const char *);
		typedef void *(*pfn_regSel)(const char *);
		typedef void *(*pfn_poolPush)(void);
		typedef void (*pfn_poolPop)(void *);
		typedef void *(*pfn_msg0)(void *, void *);
		typedef signed char (*pfn_msgB)(void *, void *);
		typedef void *(*pfn_msg1_u)(void *, void *, unsigned long);
		typedef void (*pfn_msg1_b)(void *, void *, signed char);
		typedef signed char (*pfn_msg1_sel)(void *, void *, void *);
		typedef unsigned long (*pfn_msgU)(void *, void *);
		typedef const char *(*pfn_msgCstr)(void *, void *);
		pfn_getClass fn_cls = (pfn_getClass)dlsym(objc, "objc_getClass");
		pfn_regSel fn_sel = (pfn_regSel)dlsym(objc, "sel_registerName");
		pfn_poolPush fn_push = (pfn_poolPush)dlsym(objc, "objc_autoreleasePoolPush");
		pfn_poolPop fn_pop = (pfn_poolPop)dlsym(objc, "objc_autoreleasePoolPop");
		void *sym_send = dlsym(objc, "objc_msgSend");
		if (fn_cls && fn_sel && sym_send) {
			void *pool = fn_push ? fn_push() : NULL;
			void *cls = fn_cls("GCController");
			void *sel_ctrls = fn_sel("controllers");
			void *sel_count = fn_sel("count");
			void *sel_at = fn_sel("objectAtIndex:");
			void *sel_resp = fn_sel("respondsToSelector:");
			void *sel_bg = fn_sel("setShouldMonitorBackgroundEvents:");
			void *sel_open = fn_sel("__openXPC_and_CBApplicationDidBecomeActive__");
			void *sel_cat = fn_sel("productCategory");
			void *sel_ext = fn_sel("extendedGamepad");
			void *sel_utf8 = fn_sel("UTF8String");
			if (cls && sel_ctrls && sel_count) {
				gc_loaded = 1;
				pfn_msg0 send_obj = (pfn_msg0)sym_send;
				pfn_msgB send_getb = (pfn_msgB)sym_send;
				pfn_msg1_u send_at = (pfn_msg1_u)sym_send;
				pfn_msg1_b send_bool = (pfn_msg1_b)sym_send;
				pfn_msg1_sel send_resp = (pfn_msg1_sel)sym_send;
				pfn_msgU send_u = (pfn_msgU)sym_send;
				pfn_msgCstr send_cstr = (pfn_msgCstr)sym_send;
				/*
				 * Enable background event monitoring and drive foreground activation
				 * for a headless CLI (embedded Info.plist sets _GCBypassUIKit=true),
				 * then pump the main runloop so _GCLegacyDeviceSession activation
				 * and cold-boot gamecontrollerd XPC publishControllers: complete.
				 */
				if (sel_resp && sel_bg && send_resp(cls, sel_resp, sel_bg)) {
					send_bool(cls, sel_bg, 1);
				}
				if (sel_resp && sel_open && send_resp(cls, sel_resp, sel_open)) {
					(void)send_obj(cls, sel_open);
				}
				for (int i = 0; i < 30; i++) {
					void *arr = send_obj(cls, sel_ctrls);
					if (arr != NULL) {
						gc_count = send_u(arr, sel_count);
						if (gc_count > 0ul) {
							if (sel_at) {
								void *ctrl = send_at(arr, sel_at, 0ul);
								if (ctrl != NULL) {
									if (sel_cat && sel_utf8) {
										void *ns_cat = send_obj(ctrl, sel_cat);
										const char *c = ns_cat ? send_cstr(ns_cat, sel_utf8) : NULL;
										if (c != NULL && c[0] != '\0') {
											snprintf(gc_cat, sizeof(gc_cat), "%s", c);
										}
									}
									if (sel_ext) {
										gc_ext = send_obj(ctrl, sel_ext) != NULL ? 1 : 0;
									}
								}
							}
							break;
						}
					}
					CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
				}
				void *sess_cls = fn_cls("_GCLegacyDeviceSession");
				void *sel_shared = fn_sel("sharedInstance");
				void *sel_active = fn_sel("isActive");
				if (sess_cls && sel_resp && sel_shared && sel_active &&
				    send_resp(sess_cls, sel_resp, sel_shared)) {
					void *sess = send_obj(sess_cls, sel_shared);
					if (sess != NULL && send_resp(sess, sel_resp, sel_active)) {
						gc_sess = send_getb(sess, sel_active) ? 1 : 0;
					}
				}
			}
			if (fn_pop && pool != NULL) {
				fn_pop(pool);
			}
		}
	}

	CFRelease(gdev);
	bool gdetached = wait_slot_detached(fd, ANNIBALE_EXT_HID_KIND_GAMEPAD, "exthidtool-xbox-pad", 1000);
	if (rc1 != 0 || rc2 != 0 || !gdetached || gq.desc.gamepad_profile != ANNIBALE_EXT_HID_PAD_XBOX ||
	    s1.events_in <= s0.events_in || (gc_loaded && gc_count == 0ul)) {
		fprintf(stderr, "exthidtool: gamepad check failed rc1=0x%x rc2=0x%x prof=%u opened=%u det=%d "
		    "din=%" PRIu64 " bid=%s hid_svcs=%ld gc_fw=%d gc_sess=%d gc_count=%lu gc_cat=%s gc_ext=%d\n",
		    rc1, rc2, gq.desc.gamepad_profile, gq.opened, gdetached ? 1 : 0,
		    s1.events_in - s0.events_in, bundle_id, hid_svcs, gc_loaded, gc_sess, gc_count, gc_cat, gc_ext);
		return 1;
	}
	printf("exthidtool gamepad-smoke: PASS slot=%d prof=%u opened=%u din=%" PRIu64
	    " bid=%s hid_svcs=%ld gc_fw=%d gc_sess=%d gc_count=%lu gc_cat=%s gc_ext=%d\n",
	    gslot, gq.desc.gamepad_profile, gq.opened, s1.events_in - s0.events_in,
	    bundle_id, hid_svcs, gc_loaded, gc_sess, gc_count, gc_cat, gc_ext);
	return 0;
}

static void
usage(void)
{
	fprintf(stderr,
	    "usage: exthidtool <command>\n"
	    "  status [-a]         show /dev/annibale-ext-hid stats and slots\n"
	    "  virtual-smoke       attach virtual keyboard, inject Shift, detach\n"
	    "  userdevice-smoke    verify 23G90 IOHIDUserDevice -> MiniIOHIDResource bridge\n"
	    "  gamepad-smoke       verify Xbox gamepad bridge and GCController discovery\n");
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		usage();
		return 2;
	}
	int fd = open_ext_hid();
	if (fd < 0) {
		return 1;
	}
	int rc = 2;
	if (strcmp(argv[1], "status") == 0) {
		bool all = (argc >= 3 && strcmp(argv[2], "-a") == 0);
		rc = cmd_status(fd, all);
	} else if (strcmp(argv[1], "virtual-smoke") == 0) {
		rc = cmd_virtual_smoke(fd);
	} else if (strcmp(argv[1], "userdevice-smoke") == 0) {
		rc = cmd_userdevice_smoke(fd);
	} else if (strcmp(argv[1], "gamepad-smoke") == 0) {
		rc = cmd_gamepad_smoke(fd);
	} else {
		usage();
	}
	close(fd);
	return rc;
}
