/*
 * Phase 1 external HID peripheral bridge for input26-service (K90 / 23G90).
 *
 * Bridges /dev/annibale-ext-hid into backboardd's IOHIDEventSystem via dynamic
 * IOHIDVirtualServiceClient registration/removal per slot, discovery-window
 * event buffering, exact 23G90 native IOHIDEvent construction (Keyboard,
 * RelativePointer, Scroll, GameController, Accelerometer/Gyro, DigitizerStylus),
 * and reverse output channels (keyboard LEDs via setOutputEvent, gamepad motion
 * gating via SensorsActive setProperty).
 *
 * Concurrency & lifetime invariants:
 *   - Zero polling and zero timers when idle: the reader thread blocks in read()
 *     until the kernel emits an attach/update/detach or input event.
 *   - All IOHIDVirtualServiceClientCreateWithCallbacks, DispatchEvent, and Remove
 *     calls are serialized on one private serial queue (ext_hid_work_queue).
 *   - IOKit callbacks (notification, setProperty, copyProperty, setOutputEvent)
 *     never invoke IOHIDVirtualServiceClient* synchronously and reference only
 *     statically allocated per-slot records guarded by ext_hid_prop_lock.
 */

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "annibale_ext_hid_ios.h"
#include "input26_ext_hid.h"

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

/* IOHIDVirtualServiceClientCallbacksV2 (verified against 23G90 IOKit). */
struct ext_hid_virtual_callbacks {
	uint64_t version;
	void (*notification)(void *target, void *refcon, IOHIDServiceClientRef service,
	    uint32_t type, CFDictionaryRef property);
	Boolean (*setProperty)(void *target, void *refcon, IOHIDServiceClientRef service,
	    CFStringRef key, CFTypeRef value);
	CFTypeRef (*copyProperty)(void *target, void *refcon, IOHIDServiceClientRef service,
	    CFStringRef key);
	IOHIDEventRef (*copyEvent)(void *target, void *refcon, IOHIDServiceClientRef service,
	    uint32_t type, IOHIDEventRef matching, uint32_t options);
	int (*setOutputEvent)(void *target, void *refcon, IOHIDServiceClientRef service,
	    IOHIDEventRef event);
	CFTypeRef (*copyMatchingEvent)(void *target, void *refcon, IOHIDServiceClientRef service,
	    CFDictionaryRef matching);
};

_Static_assert(sizeof(struct ext_hid_virtual_callbacks) == 0x38, "23G90 callbacks v2 size");

/* 23G90 IOKit HID APIs verified by dsc.py disassembly. */
extern IOHIDServiceClientRef IOHIDVirtualServiceClientCreateWithCallbacks(
    IOHIDEventSystemClientRef client, CFDictionaryRef attributes,
    const struct ext_hid_virtual_callbacks *callbacks, void *target, void *refcon);
extern Boolean IOHIDVirtualServiceClientRemove(IOHIDServiceClientRef service);
extern Boolean IOHIDVirtualServiceClientDispatchEvent(
    IOHIDServiceClientRef service, IOHIDEventRef event);
extern IOHIDEventRef IOHIDEventCreate(
    CFAllocatorRef allocator, uint32_t type, uint64_t timestamp, uint32_t options);
extern IOHIDEventRef IOHIDEventCreateKeyboardEvent(
    CFAllocatorRef allocator, uint64_t time, uint32_t usage_page, uint32_t usage,
    Boolean down, uint32_t options);
extern IOHIDEventRef IOHIDEventCreateRelativePointerEvent(
    CFAllocatorRef allocator, uint64_t time, double x, double y, double z,
    uint32_t button_state, uint32_t prev_button_state, uint32_t options);
extern IOHIDEventRef IOHIDEventCreateScrollEvent(
    CFAllocatorRef allocator, uint64_t time, double x, double y, double z, uint32_t options);
extern IOHIDEventRef IOHIDEventCreateAccelerometerEvent(
    CFAllocatorRef allocator, uint64_t time, double x, double y, double z, uint32_t options);
extern IOHIDEventRef IOHIDEventCreateGyroEvent(
    CFAllocatorRef allocator, uint64_t time, double x, double y, double z, uint32_t options);
extern IOHIDEventRef IOHIDEventCreateDigitizerStylusEvent(
    CFAllocatorRef allocator, uint64_t time, uint32_t index, uint32_t identity,
    uint32_t event_mask, uint32_t button_mask, double x, double y, double z,
    double tip_pressure, double barrel_pressure, double twist,
    boolean_t range, boolean_t touch, double tilt_x, double tilt_y, uint32_t options);
extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);
extern void IOHIDEventSetIntegerValue(IOHIDEventRef event, uint32_t field, CFIndex value);
extern void IOHIDEventSetFloatValue(IOHIDEventRef event, uint32_t field, double value);

/* Verified 23G90 IOHIDEvent field identifiers (dsc.py 0x197eb4c54 & 0x197edfd58). */
#define EXT_HID_FIELD_IS_BUILT_IN             0x00000004u
#define EXT_HID_FIELD_DIG_DISPLAY_INTEGRATED  0x000b0019u
#define EXT_HID_EV_TYPE_LED                   26u
#define EXT_HID_FIELD_LED_MASK                0x001a0000u
#define EXT_HID_FIELD_LED_NUMBER              0x001a0001u
#define EXT_HID_FIELD_LED_STATE               0x001a0002u

#define EXT_HID_FIELD_GC_TYPE                 0x00230000u
#define EXT_HID_FIELD_GC_DPAD_UP              0x00230001u
#define EXT_HID_FIELD_GC_DPAD_DOWN            0x00230002u
#define EXT_HID_FIELD_GC_DPAD_LEFT            0x00230003u
#define EXT_HID_FIELD_GC_DPAD_RIGHT           0x00230004u
#define EXT_HID_FIELD_GC_FACE_X               0x00230005u
#define EXT_HID_FIELD_GC_FACE_Y               0x00230006u
#define EXT_HID_FIELD_GC_FACE_A               0x00230007u
#define EXT_HID_FIELD_GC_FACE_B               0x00230008u
#define EXT_HID_FIELD_GC_L1                   0x00230009u
#define EXT_HID_FIELD_GC_L2                   0x0023000au
#define EXT_HID_FIELD_GC_R1                   0x0023000bu
#define EXT_HID_FIELD_GC_R2                   0x0023000cu
#define EXT_HID_FIELD_GC_LX                   0x0023000du
#define EXT_HID_FIELD_GC_LY                   0x0023000eu
#define EXT_HID_FIELD_GC_RX                   0x0023000fu
#define EXT_HID_FIELD_GC_RY                   0x00230010u
#define EXT_HID_FIELD_GC_L3                   0x00230011u
#define EXT_HID_FIELD_GC_R3                   0x00230012u

#define EXT_HID_DIG_RANGE                     0x01u
#define EXT_HID_DIG_TOUCH                     0x02u
#define EXT_HID_DIG_POSITION                  0x04u
#define EXT_HID_DIG_IDENTITY                  0x20u

#ifdef INPUT26_EXT_HID_HOST_TEST
extern int ext_hid_host_ioctl(int fd, unsigned long req, void *arg);
extern void ext_hid_host_release_event(IOHIDEventRef ev);
#define EXT_HID_IOCTL(fd, req, arg) ext_hid_host_ioctl((fd), (req), (arg))
#define EXT_HID_RELEASE_EVENT(ev)   ext_hid_host_release_event((ev))
#else
#define EXT_HID_IOCTL(fd, req, arg) ioctl((fd), (req), (arg))
#define EXT_HID_RELEASE_EVENT(ev)   CFRelease((ev))
#endif

struct ext_hid_client_slot {
	uint8_t                              flat_idx;
	bool                                 active;
	bool                                 opened;
	uint64_t                             generation;
	struct annibale_ext_hid_device_desc  desc;
	IOHIDServiceClientRef                service;
	CFMutableDictionaryRef               properties;
	CFMutableDictionaryRef               dynamic_properties;
	uint32_t                             prev_ptr_buttons;
	uint32_t                             kbd_led_mask;
	bool                                 prev_stylus_range;
	bool                                 prev_stylus_touch;
	struct annibale_ext_hid_event        pending[ANNIBALE_EXT_HID_RING_CAPACITY];
	uint32_t                             pend_head;
	uint32_t                             pend_count;
};

static pthread_mutex_t ext_hid_prop_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ext_hid_client_slot ext_hid_slots[ANNIBALE_EXT_HID_TOTAL_SLOTS];
static IOHIDEventSystemClientRef ext_hid_client;
static dispatch_queue_t ext_hid_work_queue;
static int ext_hid_dev_fd = -1;

static void
ext_hid_say(const char *format, ...)
{
	char line[256];
	va_list args;
	va_start(args, format);
	int n = vsnprintf(line, sizeof(line), format, args);
	va_end(args);
	if (n > 0) {
		(void)write(STDERR_FILENO, line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1u);
	}
}

static double
ext_hid_q16_to_double(int32_t q16)
{
	return (double)q16 / 65536.0;
}

static void
ext_hid_send_output_unlocked(const struct annibale_ext_hid_output *cmd)
{
	int fd = ext_hid_dev_fd;
	if (fd < 0 || cmd == NULL) {
		return;
	}
	(void)EXT_HID_IOCTL(fd, ANNIBALE_EXT_HID_IOC_SEND_OUTPUT, (void *)cmd);
}

static void ext_hid_on_opened(uint8_t flat_idx, uint64_t generation);

/* ---- IOHIDVirtualServiceClientCallbacksV2 (run on hid_callback_queue) ---- */

static void
ext_hid_cb_notification(__unused void *target, __unused void *refcon,
    __unused IOHIDServiceClientRef service, uint32_t type, __unused CFDictionaryRef property)
{
	if (type == 5u) {
#ifndef INPUT26_EXT_HID_HOST_TEST
		static const char msg[] = "input26: ext-hid service reset; exiting for restart\n";
		(void)write(STDERR_FILENO, msg, sizeof(msg) - 1u);
		_exit(1);
#endif
	}
}

static CFTypeRef
ext_hid_cb_copy_property(__unused void *target, void *refcon,
    IOHIDServiceClientRef service, CFStringRef key)
{
	struct ext_hid_client_slot *s = (struct ext_hid_client_slot *)refcon;
	CFTypeRef value = NULL;
	if (s == NULL || key == NULL) {
		return NULL;
	}
	pthread_mutex_lock(&ext_hid_prop_lock);
	if (s->active && (s->service == NULL || s->service == service)) {
		if (s->dynamic_properties != NULL) {
			value = CFDictionaryGetValue(s->dynamic_properties, key);
		}
		if (value == NULL && s->properties != NULL) {
			value = CFDictionaryGetValue(s->properties, key);
		}
		if (value != NULL) {
			CFRetain(value);
		}
	}
	pthread_mutex_unlock(&ext_hid_prop_lock);
	return value;
}

static Boolean
ext_hid_cb_set_property(__unused void *target, void *refcon,
    IOHIDServiceClientRef service, CFStringRef key, CFTypeRef value)
{
	struct ext_hid_client_slot *s = (struct ext_hid_client_slot *)refcon;
	if (s == NULL || key == NULL) {
		return false;
	}

	bool notify_opened = false;
	bool send_motion_en = false;
	struct annibale_ext_hid_mark_opened open_req;
	struct annibale_ext_hid_output out_cmd;
	memset(&open_req, 0, sizeof(open_req));
	memset(&out_cmd, 0, sizeof(out_cmd));
	uint8_t flat_idx = s->flat_idx;
	uint64_t gen = 0u;

	pthread_mutex_lock(&ext_hid_prop_lock);
	if (!s->active || (s->service != NULL && s->service != service)) {
		pthread_mutex_unlock(&ext_hid_prop_lock);
		return false;
	}
	gen = s->generation;
	if (value != NULL) {
		if (s->dynamic_properties == NULL) {
			s->dynamic_properties = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
			    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		}
		if (s->dynamic_properties != NULL) {
			CFDictionarySetValue(s->dynamic_properties, key, value);
		}
	}

	if (value != NULL && CFEqual(key, CFSTR("DeviceOpenedByEventSystem")) &&
	    CFGetTypeID(value) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)value)) {
		if (!s->opened) {
			s->opened = true;
			notify_opened = true;
			open_req.generation = s->generation;
			open_req.kind = s->desc.kind;
			open_req.slot = s->desc.slot;
		}
	} else if (value != NULL && s->desc.kind == ANNIBALE_EXT_HID_KIND_GAMEPAD &&
	    (s->desc.caps & (ANNIBALE_EXT_HID_CAP_PAD_ACCEL | ANNIBALE_EXT_HID_CAP_PAD_GYRO)) != 0u &&
	    CFEqual(key, CFSTR("SensorsActive")) && CFGetTypeID(value) == CFBooleanGetTypeID()) {
		send_motion_en = true;
		out_cmd.generation = s->generation;
		out_cmd.kind = s->desc.kind;
		out_cmd.slot = s->desc.slot;
		out_cmd.op = (uint16_t)ANNIBALE_EXT_HID_OUT_PAD_MOTION_EN;
		out_cmd.value = CFBooleanGetValue((CFBooleanRef)value) ? 1u : 0u;
	}
	pthread_mutex_unlock(&ext_hid_prop_lock);

	if (notify_opened) {
		if (ext_hid_dev_fd >= 0) {
			(void)EXT_HID_IOCTL(ext_hid_dev_fd, ANNIBALE_EXT_HID_IOC_MARK_OPENED, &open_req);
		}
		if (ext_hid_work_queue != NULL) {
			dispatch_async(ext_hid_work_queue, ^{
				ext_hid_on_opened(flat_idx, gen);
			});
		}
	}
	if (send_motion_en) {
		ext_hid_send_output_unlocked(&out_cmd);
	}
	return true;
}

static int
ext_hid_cb_set_output_event(__unused void *target, void *refcon,
    IOHIDServiceClientRef service, IOHIDEventRef event)
{
	struct ext_hid_client_slot *s = (struct ext_hid_client_slot *)refcon;
	if (s == NULL || event == NULL) {
		return -1;
	}
	if (IOHIDEventGetType(event) != EXT_HID_EV_TYPE_LED) {
		return 0;
	}

	CFIndex raw_mask = IOHIDEventGetIntegerValue(event, EXT_HID_FIELD_LED_MASK);
	CFIndex raw_num = IOHIDEventGetIntegerValue(event, EXT_HID_FIELD_LED_NUMBER);
	CFIndex raw_state = IOHIDEventGetIntegerValue(event, EXT_HID_FIELD_LED_STATE);

	bool do_send = false;
	struct annibale_ext_hid_output cmd;
	memset(&cmd, 0, sizeof(cmd));

	pthread_mutex_lock(&ext_hid_prop_lock);
	if (s->active && (s->service == NULL || s->service == service) &&
	    s->desc.kind == ANNIBALE_EXT_HID_KIND_KEYBOARD &&
	    (s->desc.caps & ANNIBALE_EXT_HID_CAP_KBD_LEDS) != 0u) {
		uint32_t next_mask = s->kbd_led_mask;
		if (raw_num >= 1 && raw_num <= 3) {
			uint32_t bit = 1u << (uint32_t)(raw_num - 1);
			if (raw_state != 0) {
				next_mask |= bit;
			} else {
				next_mask &= ~bit;
			}
		} else {
			next_mask = (uint32_t)raw_mask & 0x7u;
		}
		s->kbd_led_mask = next_mask;
		cmd.generation = s->generation;
		cmd.kind = s->desc.kind;
		cmd.slot = s->desc.slot;
		cmd.op = (uint16_t)ANNIBALE_EXT_HID_OUT_KBD_LED;
		cmd.value = next_mask;
		do_send = true;
	}
	pthread_mutex_unlock(&ext_hid_prop_lock);

	if (do_send) {
		ext_hid_send_output_unlocked(&cmd);
	}
	return 0;
}

static const struct ext_hid_virtual_callbacks ext_hid_callbacks = {
	.version = 2u,
	.notification = ext_hid_cb_notification,
	.setProperty = ext_hid_cb_set_property,
	.copyProperty = ext_hid_cb_copy_property,
	.setOutputEvent = ext_hid_cb_set_output_event,
};

/* ---- Native 23G90 IOHIDEvent builders & dispatcher (work_queue only) ----- */

static IOHIDEventRef
ext_hid_build_event(struct ext_hid_client_slot *s, const struct annibale_ext_hid_event *ev)
{
	uint64_t ts = ev->timestamp_mach != 0u ? ev->timestamp_mach : mach_absolute_time();

	switch (ev->op) {
	case ANNIBALE_EXT_HID_OP_KEY: {
		IOHIDEventRef out = IOHIDEventCreateKeyboardEvent(kCFAllocatorDefault, ts,
		    ev->u.key.usage_page, ev->u.key.usage, ev->u.key.down != 0u, 0u);
		if (out != NULL) {
			IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_IS_BUILT_IN, 0);
		}
		return out;
	}
	case ANNIBALE_EXT_HID_OP_POINTER_REL: {
		uint32_t prev_btn = s->prev_ptr_buttons;
		s->prev_ptr_buttons = ev->u.pointer.button_mask;
		IOHIDEventRef out = IOHIDEventCreateRelativePointerEvent(kCFAllocatorDefault, ts,
		    ext_hid_q16_to_double(ev->u.pointer.dx_q16),
		    ext_hid_q16_to_double(ev->u.pointer.dy_q16),
		    0.0, ev->u.pointer.button_mask, prev_btn, 0u);
		if (out != NULL) {
			IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_IS_BUILT_IN, 0);
		}
		return out;
	}
	case ANNIBALE_EXT_HID_OP_POINTER_SCROLL: {
		IOHIDEventRef out = IOHIDEventCreateScrollEvent(kCFAllocatorDefault, ts,
		    ext_hid_q16_to_double(ev->u.pointer.scroll_x_q16),
		    ext_hid_q16_to_double(ev->u.pointer.scroll_y_q16),
		    0.0, 0u);
		if (out != NULL) {
			IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_IS_BUILT_IN, 0);
		}
		return out;
	}
	case ANNIBALE_EXT_HID_OP_GAMEPAD_STATE: {
		IOHIDEventRef out = IOHIDEventCreate(kCFAllocatorDefault,
		    ANNIBALE_IOHID_EV_GAME_CONTROLLER, ts, 0u);
		if (out == NULL) {
			return NULL;
		}
		uint32_t b = ev->u.gamepad.buttons_mask;
		IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_GC_TYPE, 1);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_DPAD_UP,    (b & ANNIBALE_PAD_BTN_DPAD_UP)    ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_DPAD_DOWN,  (b & ANNIBALE_PAD_BTN_DPAD_DOWN)  ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_DPAD_LEFT,  (b & ANNIBALE_PAD_BTN_DPAD_LEFT)  ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_DPAD_RIGHT, (b & ANNIBALE_PAD_BTN_DPAD_RIGHT) ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_FACE_A,     (b & ANNIBALE_PAD_BTN_A)          ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_FACE_B,     (b & ANNIBALE_PAD_BTN_B)          ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_FACE_X,     (b & ANNIBALE_PAD_BTN_X)          ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_FACE_Y,     (b & ANNIBALE_PAD_BTN_Y)          ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_L1,         (b & ANNIBALE_PAD_BTN_L1)         ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_R1,         (b & ANNIBALE_PAD_BTN_R1)         ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_L2,
		    ext_hid_q16_to_double(ev->u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_L2]));
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_R2,
		    ext_hid_q16_to_double(ev->u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_R2]));
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_LX,
		    ext_hid_q16_to_double(ev->u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_LX]));
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_LY,
		    ext_hid_q16_to_double(ev->u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_LY]));
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_RX,
		    ext_hid_q16_to_double(ev->u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_RX]));
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_RY,
		    ext_hid_q16_to_double(ev->u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_RY]));
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_L3,         (b & ANNIBALE_PAD_BTN_L3)         ? 1.0 : 0.0);
		IOHIDEventSetFloatValue(out, EXT_HID_FIELD_GC_R3,         (b & ANNIBALE_PAD_BTN_R3)         ? 1.0 : 0.0);
		IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_IS_BUILT_IN, 0);
		return out;
	}
	case ANNIBALE_EXT_HID_OP_GAMEPAD_IMU: {
		double x = ext_hid_q16_to_double(ev->u.imu.xyz_q16[0]);
		double y = ext_hid_q16_to_double(ev->u.imu.xyz_q16[1]);
		double z = ext_hid_q16_to_double(ev->u.imu.xyz_q16[2]);
		IOHIDEventRef out = (ev->flags & ANNIBALE_EXT_HID_EV_GYRO_SAMPLE) != 0u ?
		    IOHIDEventCreateGyroEvent(kCFAllocatorDefault, ts, x, y, z, 0u) :
		    IOHIDEventCreateAccelerometerEvent(kCFAllocatorDefault, ts, x, y, z, 0u);
		if (out != NULL) {
			IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_IS_BUILT_IN, 0);
		}
		return out;
	}
	case ANNIBALE_EXT_HID_OP_STYLUS_SAMPLE: {
		bool range = ev->u.stylus.in_range != 0u;
		bool touch = ev->u.stylus.touching != 0u;
		uint32_t mask = ev->u.stylus.event_mask;
		if (mask == 0u) {
			mask = EXT_HID_DIG_POSITION;
			if (range != s->prev_stylus_range) {
				mask |= EXT_HID_DIG_RANGE | EXT_HID_DIG_IDENTITY;
			}
			if (touch != s->prev_stylus_touch) {
				mask |= EXT_HID_DIG_TOUCH;
			}
		}
		s->prev_stylus_range = range;
		s->prev_stylus_touch = touch;
		IOHIDEventRef out = IOHIDEventCreateDigitizerStylusEvent(kCFAllocatorDefault, ts,
		    0u, 1u, mask, ev->u.stylus.button_mask,
		    ext_hid_q16_to_double(ev->u.stylus.x_q16),
		    ext_hid_q16_to_double(ev->u.stylus.y_q16),
		    0.0,
		    ext_hid_q16_to_double(ev->u.stylus.tip_pressure_q16),
		    ext_hid_q16_to_double(ev->u.stylus.barrel_pressure_q16),
		    0.0, range ? 1 : 0, touch ? 1 : 0,
		    ext_hid_q16_to_double(ev->u.stylus.tilt_x_q16),
		    ext_hid_q16_to_double(ev->u.stylus.tilt_y_q16), 0u);
		if (out != NULL) {
			IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_IS_BUILT_IN, 0);
			IOHIDEventSetIntegerValue(out, EXT_HID_FIELD_DIG_DISPLAY_INTEGRATED, 0);
		}
		return out;
	}
	default:
		return NULL;
	}
}

static void
ext_hid_dispatch_one(struct ext_hid_client_slot *s, const struct annibale_ext_hid_event *ev)
{
	if (s->service == NULL) {
		return;
	}
	IOHIDEventRef hid_ev = ext_hid_build_event(s, ev);
	if (hid_ev != NULL) {
		(void)IOHIDVirtualServiceClientDispatchEvent(s->service, hid_ev);
		EXT_HID_RELEASE_EVENT(hid_ev);
	}
}

static void
ext_hid_flush_pending(struct ext_hid_client_slot *s)
{
	while (s->pend_count > 0u) {
		struct annibale_ext_hid_event ev = s->pending[s->pend_head];
		s->pend_head = (s->pend_head + 1u) % ANNIBALE_EXT_HID_RING_CAPACITY;
		s->pend_count--;
		if (ev.generation == s->generation) {
			ext_hid_dispatch_one(s, &ev);
		}
	}
}

static void
ext_hid_detach_slot(struct ext_hid_client_slot *s)
{
	IOHIDServiceClientRef old_svc = NULL;
	CFMutableDictionaryRef old_props = NULL;
	CFMutableDictionaryRef old_dyn = NULL;

	pthread_mutex_lock(&ext_hid_prop_lock);
	old_svc = s->service;
	old_props = s->properties;
	old_dyn = s->dynamic_properties;
	s->active = false;
	s->opened = false;
	s->service = NULL;
	s->properties = NULL;
	s->dynamic_properties = NULL;
	s->generation = 0u;
	s->prev_ptr_buttons = 0u;
	s->kbd_led_mask = 0u;
	s->prev_stylus_range = false;
	s->prev_stylus_touch = false;
	s->pend_head = 0u;
	s->pend_count = 0u;
	pthread_mutex_unlock(&ext_hid_prop_lock);

	if (old_svc != NULL) {
		(void)IOHIDVirtualServiceClientRemove(old_svc);
		CFRelease(old_svc);
	}
	if (old_props != NULL) {
		CFRelease(old_props);
	}
	if (old_dyn != NULL) {
		CFRelease(old_dyn);
	}
}

static bool
ext_hid_query_slot(uint8_t kind, uint8_t slot, struct annibale_ext_hid_slot_query *out)
{
	if (ext_hid_dev_fd < 0 || out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->kind = kind;
	out->slot = slot;
	return EXT_HID_IOCTL(ext_hid_dev_fd, ANNIBALE_EXT_HID_IOC_GET_SLOT, out) == 0;
}

static void
ext_hid_attach_slot(struct ext_hid_client_slot *s, uint64_t generation,
    const struct annibale_ext_hid_device_desc *desc)
{
	if (s->active) {
		ext_hid_detach_slot(s);
	}
	CFMutableDictionaryRef props = annibale_ext_hid_copy_service_properties(desc);
	if (props == NULL || ext_hid_client == NULL) {
		if (props != NULL) {
			CFRelease(props);
		}
		return;
	}

	pthread_mutex_lock(&ext_hid_prop_lock);
	s->active = true;
	s->opened = false;
	s->generation = generation;
	s->desc = *desc;
	s->properties = props;
	s->dynamic_properties = NULL;
	s->prev_ptr_buttons = 0u;
	s->kbd_led_mask = 0u;
	s->prev_stylus_range = false;
	s->prev_stylus_touch = false;
	s->pend_head = 0u;
	s->pend_count = 0u;
	pthread_mutex_unlock(&ext_hid_prop_lock);

	IOHIDServiceClientRef svc = IOHIDVirtualServiceClientCreateWithCallbacks(
	    ext_hid_client, props, &ext_hid_callbacks, NULL, s);
	if (svc == NULL) {
		ext_hid_say("input26: ext-hid failed to register kind=%u slot=%u\n",
		    desc->kind, desc->slot);
		ext_hid_detach_slot(s);
		return;
	}

	pthread_mutex_lock(&ext_hid_prop_lock);
	s->service = svc;
	bool already_opened = s->opened;
	pthread_mutex_unlock(&ext_hid_prop_lock);

	if (already_opened) {
		ext_hid_flush_pending(s);
	}
}

static void
ext_hid_on_opened(uint8_t flat_idx, uint64_t generation)
{
	if (flat_idx >= ANNIBALE_EXT_HID_TOTAL_SLOTS) {
		return;
	}
	struct ext_hid_client_slot *s = &ext_hid_slots[flat_idx];
	pthread_mutex_lock(&ext_hid_prop_lock);
	bool ok = s->active && s->opened && s->generation == generation && s->service != NULL;
	pthread_mutex_unlock(&ext_hid_prop_lock);
	if (ok) {
		ext_hid_flush_pending(s);
	}
}

static void
ext_hid_handle_event(const struct annibale_ext_hid_event *ev)
{
	if (ev == NULL) {
		return;
	}
	int idx = annibale_ext_hid_flat_index((uint8_t)ev->kind, (uint8_t)ev->slot);
	if (idx < 0) {
		return;
	}
	struct ext_hid_client_slot *s = &ext_hid_slots[idx];

	if (ev->op == ANNIBALE_EXT_HID_OP_ATTACH) {
		struct annibale_ext_hid_slot_query q;
		if (ext_hid_query_slot((uint8_t)ev->kind, (uint8_t)ev->slot, &q) &&
		    q.attached != 0u && q.generation == ev->generation) {
			ext_hid_attach_slot(s, q.generation, &q.desc);
		}
		return;
	}
	if (ev->op == ANNIBALE_EXT_HID_OP_UPDATE_PROPS) {
		struct annibale_ext_hid_slot_query q;
		if (!s->active || s->generation != ev->generation) {
			return;
		}
		if (ext_hid_query_slot((uint8_t)ev->kind, (uint8_t)ev->slot, &q) &&
		    q.attached != 0u && q.generation == ev->generation) {
			CFMutableDictionaryRef props = annibale_ext_hid_copy_service_properties(&q.desc);
			if (props != NULL) {
				CFMutableDictionaryRef old_props = NULL;
				pthread_mutex_lock(&ext_hid_prop_lock);
				if (s->active && s->generation == ev->generation) {
					old_props = s->properties;
					s->properties = props;
					s->desc = q.desc;
					props = NULL;
				}
				pthread_mutex_unlock(&ext_hid_prop_lock);
				if (old_props != NULL) {
					CFRelease(old_props);
				}
				if (props != NULL) {
					CFRelease(props);
				}
			}
		}
		return;
	}
	if (ev->op == ANNIBALE_EXT_HID_OP_DETACH) {
		pthread_mutex_lock(&ext_hid_prop_lock);
		bool match_det = s->active && s->generation == ev->generation;
		bool was_open = s->opened;
		pthread_mutex_unlock(&ext_hid_prop_lock);
		if (match_det) {
			if (was_open) {
				ext_hid_flush_pending(s);
			}
			ext_hid_detach_slot(s);
		}
		return;
	}

	pthread_mutex_lock(&ext_hid_prop_lock);
	bool match = s->active && s->generation == ev->generation;
	bool opened = s->opened;
	pthread_mutex_unlock(&ext_hid_prop_lock);

	if (!match) {
		return;
	}
	if (!opened) {
		if (s->pend_count == ANNIBALE_EXT_HID_RING_CAPACITY) {
			s->pend_head = (s->pend_head + 1u) % ANNIBALE_EXT_HID_RING_CAPACITY;
			s->pend_count--;
		}
		uint32_t tail = (s->pend_head + s->pend_count) % ANNIBALE_EXT_HID_RING_CAPACITY;
		s->pending[tail] = *ev;
		s->pend_count++;
		return;
	}
	if (s->pend_count > 0u) {
		ext_hid_flush_pending(s);
	}
	ext_hid_dispatch_one(s, ev);
}

static void
ext_hid_resync_all(void)
{
	static const uint8_t kinds[4] = {
		ANNIBALE_EXT_HID_KIND_KEYBOARD,
		ANNIBALE_EXT_HID_KIND_POINTER,
		ANNIBALE_EXT_HID_KIND_GAMEPAD,
		ANNIBALE_EXT_HID_KIND_STYLUS,
	};
	for (uint32_t k = 0u; k < 4u; k++) {
		uint8_t max_slots = annibale_ext_hid_max_slots_for_kind(kinds[k]);
		for (uint8_t sl = 0u; sl < max_slots; sl++) {
			struct annibale_ext_hid_slot_query q;
			if (!ext_hid_query_slot(kinds[k], sl, &q) || q.attached == 0u) {
				continue;
			}
			int idx = annibale_ext_hid_flat_index(kinds[k], sl);
			if (idx >= 0) {
				ext_hid_attach_slot(&ext_hid_slots[idx], q.generation, &q.desc);
			}
		}
	}
}

#ifndef INPUT26_EXT_HID_HOST_TEST
static void *
ext_hid_reader_thread(__unused void *unused)
{
	pthread_setname_np("annibale ext-hid");

	int fd = open(ANNIBALE_EXT_HID_DEVICE, O_RDWR);
	if (fd < 0) {
		ext_hid_say("input26: %s unavailable (%s); external HID bridge inactive\n",
		    ANNIBALE_EXT_HID_DEVICE, strerror(errno));
		return NULL;
	}
	ext_hid_dev_fd = fd;

	dispatch_sync(ext_hid_work_queue, ^{
		ext_hid_resync_all();
	});

	struct annibale_ext_hid_event batch[16];
	for (;;) {
		ssize_t n = read(fd, batch, sizeof(batch));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			ext_hid_say("input26: ext-hid read failed: %s\n", strerror(errno));
			break;
		}
		size_t count = (size_t)n / sizeof(batch[0]);
		if (count == 0u) {
			continue;
		}
		const struct annibale_ext_hid_event *evs = batch;
		dispatch_sync(ext_hid_work_queue, ^{
			for (size_t i = 0u; i < count; i++) {
				ext_hid_handle_event(&evs[i]);
			}
		});
	}

	dispatch_sync(ext_hid_work_queue, ^{
		for (uint32_t i = 0u; i < ANNIBALE_EXT_HID_TOTAL_SLOTS; i++) {
			if (ext_hid_slots[i].active) {
				ext_hid_detach_slot(&ext_hid_slots[i]);
			}
		}
	});
	close(fd);
	ext_hid_dev_fd = -1;
	return NULL;
}

void
input26_ext_hid_start(IOHIDEventSystemClientRef client)
{
	if (client == NULL) {
		return;
	}
	for (uint32_t i = 0u; i < ANNIBALE_EXT_HID_TOTAL_SLOTS; i++) {
		ext_hid_slots[i].flat_idx = (uint8_t)i;
	}
	ext_hid_client = client;
	ext_hid_work_queue = dispatch_queue_create("annibale.input.exthid", DISPATCH_QUEUE_SERIAL);
	if (ext_hid_work_queue == NULL) {
		ext_hid_say("input26: failed to create ext-hid dispatch queue\n");
		return;
	}
	pthread_t th;
	int err = pthread_create(&th, NULL, ext_hid_reader_thread, NULL);
	if (err != 0) {
		ext_hid_say("input26: failed to start ext-hid thread: %s\n", strerror(err));
		dispatch_release(ext_hid_work_queue);
		ext_hid_work_queue = NULL;
		return;
	}
	pthread_detach(th);
}
#endif
