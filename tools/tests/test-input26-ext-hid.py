#!/usr/bin/env python3
"""Host CoreFoundation ASan+UBSan and iphoneos arm64e checks for input26_ext_hid.c."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

USERLAND_ROOT = Path(__file__).resolve().parents[2]
SERVICES_DIR = USERLAND_ROOT / "userland/src/services"
BOOT_DIR = USERLAND_ROOT / "userland/src/boot"

HARNESS = r"""
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#define INPUT26_EXT_HID_HOST_TEST 1
#include "input26_ext_hid.c"

/* ---- Mock IOKit HID Event & Virtual Service Client ----------------------- */

struct mock_event {
	uint32_t type;
	uint64_t ts;
	uint32_t usage_page;
	uint32_t usage;
	bool     down;
	double   x, y, z;
	uint32_t btn_state;
	uint32_t prev_btn_state;
	double   tip_p, barrel_p, tilt_x, tilt_y;
	uint32_t dig_mask;
	int      range, touch;
	CFIndex  is_built_in;
	CFIndex  disp_integrated;
	CFIndex  gc_type;
	double   gc_fields[32];
	CFIndex  led_mask, led_num, led_state;
};

struct mock_service {
	CFDictionaryRef attrs;
	const struct ext_hid_virtual_callbacks *cbs;
	void *refcon;
	bool removed;
	bool simulate_early_open;
};

static struct mock_service *g_services[32];
static int g_service_count = 0;
static struct mock_event g_dispatched[128];
static IOHIDServiceClientRef g_dispatched_svc[128];
static int g_dispatch_count = 0;
static int g_events_live = 0;

/* Mock kernel /dev/annibale-ext-hid ioctl state */
static struct annibale_ext_hid_slot_query g_mock_slots[ANNIBALE_EXT_HID_TOTAL_SLOTS];
static struct annibale_ext_hid_mark_opened g_last_mark_opened;
static int g_mark_opened_calls = 0;
static struct annibale_ext_hid_output g_outputs[32];
static int g_output_calls = 0;

int ext_hid_host_ioctl(int fd, unsigned long req, void *arg) {
	(void)fd;
	if (req == ANNIBALE_EXT_HID_IOC_GET_SLOT) {
		struct annibale_ext_hid_slot_query *q = (struct annibale_ext_hid_slot_query *)arg;
		int idx = annibale_ext_hid_flat_index(q->kind, q->slot);
		if (idx < 0) return -1;
		*q = g_mock_slots[idx];
		return 0;
	}
	if (req == ANNIBALE_EXT_HID_IOC_MARK_OPENED) {
		g_last_mark_opened = *(const struct annibale_ext_hid_mark_opened *)arg;
		g_mark_opened_calls++;
		return 0;
	}
	if (req == ANNIBALE_EXT_HID_IOC_SEND_OUTPUT) {
		assert(g_output_calls < 32);
		g_outputs[g_output_calls++] = *(const struct annibale_ext_hid_output *)arg;
		return 0;
	}
	return -1;
}

void ext_hid_host_release_event(IOHIDEventRef ev) {
	assert(ev != NULL && g_events_live > 0);
	g_events_live--;
	free(ev);
}

static bool g_trigger_early_open_on_next = false;

IOHIDServiceClientRef IOHIDVirtualServiceClientCreateWithCallbacks(
    IOHIDEventSystemClientRef client, CFDictionaryRef attributes,
    const struct ext_hid_virtual_callbacks *callbacks, void *target, void *refcon)
{
	(void)client; (void)target;
	struct mock_service *ms = (struct mock_service *)calloc(1, sizeof(*ms));
	assert(ms != NULL);
	ms->attrs = (CFDictionaryRef)CFRetain(attributes);
	ms->cbs = callbacks;
	ms->refcon = refcon;
	g_services[g_service_count++] = ms;

	/* Exercise callback arriving during CreateWithCallbacks before s->service is stored! */
	if (g_trigger_early_open_on_next) {
		g_trigger_early_open_on_next = false;
		CFTypeRef tr = callbacks->copyProperty(NULL, refcon, (IOHIDServiceClientRef)ms, CFSTR("Transport"));
		assert(tr != NULL);
		CFRelease(tr);
		Boolean ok = callbacks->setProperty(NULL, refcon, (IOHIDServiceClientRef)ms,
		    CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue);
		assert(ok);
	}
	/* Return CFDataRef-like? No: ext_hid_detach_slot calls CFRelease(old_svc) — wrap as CFMutableDataRef? */
	/* Wait: use real CFMutableDataRef holding pointer so CFRelease(old_svc) is real CoreFoundation! */
	CFMutableDataRef handle = CFDataCreateMutable(kCFAllocatorDefault, (CFIndex)sizeof(ms));
	CFDataAppendBytes(handle, (const UInt8 *)&ms, (CFIndex)sizeof(ms));
	return (IOHIDServiceClientRef)handle;
}

static struct mock_service *unwrap_svc(IOHIDServiceClientRef svc) {
	struct mock_service *ms = NULL;
	memcpy(&ms, CFDataGetBytePtr((CFDataRef)svc), sizeof(ms));
	return ms;
}

Boolean IOHIDVirtualServiceClientRemove(IOHIDServiceClientRef service) {
	struct mock_service *ms = unwrap_svc(service);
	assert(!ms->removed);
	ms->removed = true;
	CFRelease(ms->attrs);
	ms->attrs = NULL;
	return true;
}

Boolean IOHIDVirtualServiceClientDispatchEvent(IOHIDServiceClientRef service, IOHIDEventRef event) {
	assert(g_dispatch_count < 128);
	g_dispatched[g_dispatch_count] = *(struct mock_event *)event;
	g_dispatched_svc[g_dispatch_count] = service;
	g_dispatch_count++;
	return true;
}

static struct mock_event *alloc_ev(uint32_t type, uint64_t ts) {
	struct mock_event *e = (struct mock_event *)calloc(1, sizeof(*e));
	assert(e != NULL);
	e->type = type;
	e->ts = ts;
	e->is_built_in = -1;
	e->disp_integrated = -1;
	g_events_live++;
	return e;
}

IOHIDEventRef IOHIDEventCreate(CFAllocatorRef a, uint32_t type, uint64_t ts, uint32_t opts) {
	(void)a; (void)opts;
	return (IOHIDEventRef)alloc_ev(type, ts);
}
IOHIDEventRef IOHIDEventCreateKeyboardEvent(CFAllocatorRef a, uint64_t ts, uint32_t p, uint32_t u, Boolean down, uint32_t o) {
	(void)a; (void)o;
	struct mock_event *e = alloc_ev(ANNIBALE_IOHID_EV_KEYBOARD, ts);
	e->usage_page = p; e->usage = u; e->down = down != 0;
	return (IOHIDEventRef)e;
}
IOHIDEventRef IOHIDEventCreateRelativePointerEvent(CFAllocatorRef a, uint64_t ts, double x, double y, double z,
    uint32_t btn, uint32_t prev_btn, uint32_t o) {
	(void)a; (void)o;
	struct mock_event *e = alloc_ev(ANNIBALE_IOHID_EV_RELATIVE_POINTER, ts);
	e->x = x; e->y = y; e->z = z; e->btn_state = btn; e->prev_btn_state = prev_btn;
	return (IOHIDEventRef)e;
}
IOHIDEventRef IOHIDEventCreateScrollEvent(CFAllocatorRef a, uint64_t ts, double x, double y, double z, uint32_t o) {
	(void)a; (void)o;
	struct mock_event *e = alloc_ev(ANNIBALE_IOHID_EV_SCROLL, ts);
	e->x = x; e->y = y; e->z = z;
	return (IOHIDEventRef)e;
}
IOHIDEventRef IOHIDEventCreateAccelerometerEvent(CFAllocatorRef a, uint64_t ts, double x, double y, double z, uint32_t o) {
	(void)a; (void)o;
	struct mock_event *e = alloc_ev(ANNIBALE_IOHID_EV_ACCELEROMETER, ts);
	e->x = x; e->y = y; e->z = z;
	return (IOHIDEventRef)e;
}
IOHIDEventRef IOHIDEventCreateGyroEvent(CFAllocatorRef a, uint64_t ts, double x, double y, double z, uint32_t o) {
	(void)a; (void)o;
	struct mock_event *e = alloc_ev(ANNIBALE_IOHID_EV_GYRO, ts);
	e->x = x; e->y = y; e->z = z;
	return (IOHIDEventRef)e;
}
IOHIDEventRef IOHIDEventCreateDigitizerStylusEvent(CFAllocatorRef a, uint64_t ts, uint32_t idx, uint32_t id,
    uint32_t mask, uint32_t btn, double x, double y, double z, double tp, double bp, double tw,
    boolean_t range, boolean_t touch, double tx, double ty, uint32_t o) {
	(void)a; (void)idx; (void)id; (void)tw; (void)o;
	struct mock_event *e = alloc_ev(ANNIBALE_IOHID_EV_DIGITIZER, ts);
	e->dig_mask = mask; e->btn_state = btn; e->x = x; e->y = y; e->z = z;
	e->tip_p = tp; e->barrel_p = bp; e->range = range; e->touch = touch; e->tilt_x = tx; e->tilt_y = ty;
	return (IOHIDEventRef)e;
}
uint32_t IOHIDEventGetType(IOHIDEventRef ev) { return ((struct mock_event *)ev)->type; }
CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef ev, uint32_t f) {
	struct mock_event *e = (struct mock_event *)ev;
	if (f == EXT_HID_FIELD_LED_MASK) return e->led_mask;
	if (f == EXT_HID_FIELD_LED_NUMBER) return e->led_num;
	if (f == EXT_HID_FIELD_LED_STATE) return e->led_state;
	return 0;
}
void IOHIDEventSetIntegerValue(IOHIDEventRef ev, uint32_t f, CFIndex v) {
	struct mock_event *e = (struct mock_event *)ev;
	if (f == EXT_HID_FIELD_IS_BUILT_IN) e->is_built_in = v;
	else if (f == EXT_HID_FIELD_DIG_DISPLAY_INTEGRATED) e->disp_integrated = v;
	else if (f == EXT_HID_FIELD_GC_TYPE) e->gc_type = v;
}
void IOHIDEventSetFloatValue(IOHIDEventRef ev, uint32_t f, double v) {
	struct mock_event *e = (struct mock_event *)ev;
	if ((f >> 16) == 0x23u && (f & 0xffffu) < 32u) {
		e->gc_fields[f & 0xffffu] = v;
	}
}

static void set_mock_slot(uint8_t kind, uint8_t slot, uint64_t gen, uint32_t caps, uint8_t tr, const char *uid) {
	int idx = annibale_ext_hid_flat_index(kind, slot);
	assert(idx >= 0);
	struct annibale_ext_hid_slot_query *q = &g_mock_slots[idx];
	memset(q, 0, sizeof(*q));
	q->kind = kind;
	q->slot = slot;
	q->generation = gen;
	q->attached = 1u;
	q->desc.abi_version = ANNIBALE_EXT_HID_ABI_VERSION;
	q->desc.kind = kind;
	q->desc.slot = slot;
	q->desc.transport = tr;
	q->desc.present = 1u;
	q->desc.caps = caps;
	q->desc.vendor_id = 0x054cu;
	q->desc.product_id = 0x0ce6u;
	q->desc.battery_pct = 85u;
	if (kind == ANNIBALE_EXT_HID_KIND_POINTER) {
		q->desc.button_count = 5u;
		q->desc.scroll_axes = 2u;
	} else if (kind == ANNIBALE_EXT_HID_KIND_GAMEPAD) {
		q->desc.gamepad_profile = ANNIBALE_EXT_HID_PAD_PS5;
	}
	snprintf(q->desc.unique_id, sizeof(q->desc.unique_id), "%s", uid);
	snprintf(q->desc.product_name, sizeof(q->desc.product_name), "Mock %s", uid);
}

int main(void) {
	for (uint32_t i = 0; i < ANNIBALE_EXT_HID_TOTAL_SLOTS; i++) {
		ext_hid_slots[i].flat_idx = (uint8_t)i;
	}
	ext_hid_client = (IOHIDEventSystemClientRef)0xdead;
	ext_hid_dev_fd = 99;
	ext_hid_work_queue = dispatch_queue_create("test.exthid", DISPATCH_QUEUE_SERIAL);
	assert(ext_hid_work_queue != NULL);

	/* 1. Startup resync attaches pre-existing keyboard (with early open during create!). */
	set_mock_slot(ANNIBALE_EXT_HID_KIND_KEYBOARD, 0, 10u,
	    ANNIBALE_EXT_HID_CAP_KBD_LEDS | ANNIBALE_EXT_HID_CAP_GLOBE_KEY,
	    ANNIBALE_EXT_HID_TRANSPORT_USB, "kbd-resync-0");
	g_trigger_early_open_on_next = true;
	ext_hid_resync_all();
	dispatch_sync(ext_hid_work_queue, ^{});
	assert(g_service_count == 1 && g_mark_opened_calls == 1);
	assert(g_last_mark_opened.generation == 10u && ext_hid_slots[0].opened);

	/* 2. Keyboard LED reverse output (single LED number + full mask) */
	struct mock_event led_ev;
	memset(&led_ev, 0, sizeof(led_ev));
	led_ev.type = EXT_HID_EV_TYPE_LED;
	led_ev.led_num = 2; /* Caps Lock */
	led_ev.led_state = 1;
	assert(ext_hid_cb_set_output_event(NULL, &ext_hid_slots[0], ext_hid_slots[0].service, (IOHIDEventRef)&led_ev) == 0);
	assert(g_output_calls == 1 && g_outputs[0].op == ANNIBALE_EXT_HID_OUT_KBD_LED &&
	    g_outputs[0].generation == 10u && g_outputs[0].value == 0x2u);
	led_ev.led_num = 1; /* Num Lock on */
	led_ev.led_state = 1;
	assert(ext_hid_cb_set_output_event(NULL, &ext_hid_slots[0], ext_hid_slots[0].service, (IOHIDEventRef)&led_ev) == 0);
	assert(g_output_calls == 2 && g_outputs[1].value == 0x3u);

	/* 3. Pointer dynamic OP_ATTACH + discovery-window buffering + 8-arg prev_btn tracking */
	set_mock_slot(ANNIBALE_EXT_HID_KIND_POINTER, 0, 20u, 0u, ANNIBALE_EXT_HID_TRANSPORT_BLUETOOTH, "ptr-0");
	struct annibale_ext_hid_event ev;
	memset(&ev, 0, sizeof(ev));
	ev.generation = 20u; ev.kind = ANNIBALE_EXT_HID_KIND_POINTER; ev.slot = 0u; ev.op = ANNIBALE_EXT_HID_OP_ATTACH;
	ext_hid_handle_event(&ev);
	int pidx = annibale_ext_hid_flat_index(ANNIBALE_EXT_HID_KIND_POINTER, 0);
	assert(ext_hid_slots[pidx].active && !ext_hid_slots[pidx].opened);

	/* Queue 2 pointer events BEFORE DeviceOpenedByEventSystem: must buffer, not dispatch! */
	ev.op = ANNIBALE_EXT_HID_OP_POINTER_REL; ev.timestamp_mach = 100u;
	ev.u.pointer.button_mask = 1u; ev.u.pointer.dx_q16 = 2 * ANNIBALE_EXT_HID_Q16_ONE; ev.u.pointer.dy_q16 = -ANNIBALE_EXT_HID_Q16_ONE;
	ext_hid_handle_event(&ev);
	ev.timestamp_mach = 200u; ev.u.pointer.button_mask = 1u; ev.u.pointer.dx_q16 = 3 * ANNIBALE_EXT_HID_Q16_ONE; ev.u.pointer.dy_q16 = 0;
	ext_hid_handle_event(&ev);
	assert(g_dispatch_count == 0 && ext_hid_slots[pidx].pend_count == 2u);

	/* Open service -> flushes both buffered events with exact prev_btn transitions (0->1, 1->1)! */
	assert(ext_hid_cb_set_property(NULL, &ext_hid_slots[pidx], ext_hid_slots[pidx].service,
	    CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue));
	dispatch_sync(ext_hid_work_queue, ^{});
	assert(g_dispatch_count == 2 && ext_hid_slots[pidx].pend_count == 0u);
	assert(g_dispatched[0].type == ANNIBALE_IOHID_EV_RELATIVE_POINTER &&
	    g_dispatched[0].prev_btn_state == 0u && g_dispatched[0].btn_state == 1u &&
	    g_dispatched[0].x == 2.0 && g_dispatched[0].y == -1.0 && g_dispatched[0].is_built_in == 0);
	assert(g_dispatched[1].prev_btn_state == 1u && g_dispatched[1].btn_state == 1u && g_dispatched[1].x == 3.0);

	/* Scroll event + stale generation rejection */
	ev.op = ANNIBALE_EXT_HID_OP_POINTER_SCROLL; ev.u.pointer.scroll_x_q16 = ANNIBALE_EXT_HID_Q16_ONE; ev.u.pointer.scroll_y_q16 = -2 * ANNIBALE_EXT_HID_Q16_ONE;
	ext_hid_handle_event(&ev);
	assert(g_dispatch_count == 3 && g_dispatched[2].type == ANNIBALE_IOHID_EV_SCROLL &&
	    g_dispatched[2].x == 1.0 && g_dispatched[2].y == -2.0);
	ev.generation = 999u;
	ext_hid_handle_event(&ev);
	assert(g_dispatch_count == 3);

	/* 4. Gamepad 19-field native event + IMU + SensorsActive reverse output + OP_UPDATE_PROPS */
	set_mock_slot(ANNIBALE_EXT_HID_KIND_GAMEPAD, 0, 30u,
	    ANNIBALE_EXT_HID_CAP_PAD_HAPTICS | ANNIBALE_EXT_HID_CAP_PAD_ACCEL | ANNIBALE_EXT_HID_CAP_PAD_GYRO,
	    ANNIBALE_EXT_HID_TRANSPORT_BLUETOOTH, "pad-ps5-0");
	memset(&ev, 0, sizeof(ev));
	ev.generation = 30u; ev.kind = ANNIBALE_EXT_HID_KIND_GAMEPAD; ev.slot = 0u; ev.op = ANNIBALE_EXT_HID_OP_ATTACH;
	ext_hid_handle_event(&ev);
	int gidx = annibale_ext_hid_flat_index(ANNIBALE_EXT_HID_KIND_GAMEPAD, 0);
	assert(ext_hid_cb_set_property(NULL, &ext_hid_slots[gidx], ext_hid_slots[gidx].service,
	    CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue));
	dispatch_sync(ext_hid_work_queue, ^{});

	ev.op = ANNIBALE_EXT_HID_OP_GAMEPAD_STATE;
	ev.u.gamepad.buttons_mask = ANNIBALE_PAD_BTN_A | ANNIBALE_PAD_BTN_DPAD_UP | ANNIBALE_PAD_BTN_L3;
	ev.u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_LX] = ANNIBALE_EXT_HID_Q16_ONE / 2;
	ev.u.gamepad.axes_q16[ANNIBALE_PAD_AXIS_R2] = ANNIBALE_EXT_HID_Q16_ONE;
	ext_hid_handle_event(&ev);
	assert(g_dispatch_count == 4 && g_dispatched[3].type == ANNIBALE_IOHID_EV_GAME_CONTROLLER &&
	    g_dispatched[3].gc_type == 1 && g_dispatched[3].gc_fields[1] == 1.0 &&
	    g_dispatched[3].gc_fields[7] == 1.0 && g_dispatched[3].gc_fields[0x11] == 1.0 &&
	    g_dispatched[3].gc_fields[0x0d] == 0.5 && g_dispatched[3].gc_fields[0x0c] == 1.0);

	ev.op = ANNIBALE_EXT_HID_OP_GAMEPAD_IMU; ev.flags = ANNIBALE_EXT_HID_EV_GYRO_SAMPLE;
	ev.u.imu.xyz_q16[0] = ANNIBALE_EXT_HID_Q16_ONE; ev.u.imu.xyz_q16[1] = 0; ev.u.imu.xyz_q16[2] = -ANNIBALE_EXT_HID_Q16_ONE;
	ext_hid_handle_event(&ev);
	assert(g_dispatch_count == 5 && g_dispatched[4].type == ANNIBALE_IOHID_EV_GYRO && g_dispatched[4].x == 1.0 && g_dispatched[4].z == -1.0);

	assert(ext_hid_cb_set_property(NULL, &ext_hid_slots[gidx], ext_hid_slots[gidx].service,
	    CFSTR("SensorsActive"), kCFBooleanFalse));
	assert(g_output_calls == 3 && g_outputs[2].op == ANNIBALE_EXT_HID_OUT_PAD_MOTION_EN && g_outputs[2].value == 0u);

	/* OP_UPDATE_PROPS updates battery_pct without removing/recreating the service */
	g_mock_slots[gidx].desc.battery_pct = 42u;
	ev.op = ANNIBALE_EXT_HID_OP_UPDATE_PROPS;
	ext_hid_handle_event(&ev);
	CFTypeRef bat = ext_hid_cb_copy_property(NULL, &ext_hid_slots[gidx], ext_hid_slots[gidx].service, CFSTR("BatteryLevel"));
	int bat_v = 0;
	assert(bat != NULL && CFNumberGetValue((CFNumberRef)bat, kCFNumberIntType, &bat_v) && bat_v == 42);
	CFRelease(bat);

	/* 5. Stylus native event (DisplayIntegrated=0, auto mask) */
	set_mock_slot(ANNIBALE_EXT_HID_KIND_STYLUS, 0, 40u, ANNIBALE_EXT_HID_CAP_STYLUS_TILT,
	    ANNIBALE_EXT_HID_TRANSPORT_BLUETOOTH, "pen-0");
	memset(&ev, 0, sizeof(ev));
	ev.generation = 40u; ev.kind = ANNIBALE_EXT_HID_KIND_STYLUS; ev.slot = 0u; ev.op = ANNIBALE_EXT_HID_OP_ATTACH;
	ext_hid_handle_event(&ev);
	int sidx = annibale_ext_hid_flat_index(ANNIBALE_EXT_HID_KIND_STYLUS, 0);
	assert(ext_hid_cb_set_property(NULL, &ext_hid_slots[sidx], ext_hid_slots[sidx].service,
	    CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue));
	dispatch_sync(ext_hid_work_queue, ^{});
	ev.op = ANNIBALE_EXT_HID_OP_STYLUS_SAMPLE;
	ev.u.stylus.x_q16 = ANNIBALE_EXT_HID_Q16_ONE / 2; ev.u.stylus.y_q16 = ANNIBALE_EXT_HID_Q16_ONE / 4;
	ev.u.stylus.tip_pressure_q16 = ANNIBALE_EXT_HID_Q16_ONE; ev.u.stylus.in_range = 1u; ev.u.stylus.touching = 1u;
	ext_hid_handle_event(&ev);
	assert(g_dispatch_count == 6 && g_dispatched[5].type == ANNIBALE_IOHID_EV_DIGITIZER &&
	    g_dispatched[5].disp_integrated == 0 && g_dispatched[5].is_built_in == 0 &&
	    g_dispatched[5].range == 1 && g_dispatched[5].touch == 1 &&
	    (g_dispatched[5].dig_mask & (EXT_HID_DIG_RANGE | EXT_HID_DIG_TOUCH | EXT_HID_DIG_POSITION | EXT_HID_DIG_IDENTITY)) ==
	    (EXT_HID_DIG_RANGE | EXT_HID_DIG_TOUCH | EXT_HID_DIG_POSITION | EXT_HID_DIG_IDENTITY));

	/* 6. Ordering race: E2 (KEY_UP) arrives after opened=true BEFORE queued ext_hid_on_opened runs! */
	set_mock_slot(ANNIBALE_EXT_HID_KIND_KEYBOARD, 1, 50u, 0u, ANNIBALE_EXT_HID_TRANSPORT_USB, "kbd-race-1");
	memset(&ev, 0, sizeof(ev));
	ev.generation = 50u; ev.kind = ANNIBALE_EXT_HID_KIND_KEYBOARD; ev.slot = 1u; ev.op = ANNIBALE_EXT_HID_OP_ATTACH;
	ext_hid_handle_event(&ev);
	int k1idx = annibale_ext_hid_flat_index(ANNIBALE_EXT_HID_KIND_KEYBOARD, 1);
	assert(ext_hid_slots[k1idx].active && !ext_hid_slots[k1idx].opened);
	/* Buffer E1 (KEY_DOWN) before open. */
	ev.op = ANNIBALE_EXT_HID_OP_KEY; ev.timestamp_mach = 500u;
	ev.u.key.usage_page = ANNIBALE_HID_PAGE_KEYBOARD; ev.u.key.usage = 0x04u; ev.u.key.down = 1u;
	ext_hid_handle_event(&ev);
	assert(ext_hid_slots[k1idx].pend_count == 1u);
	/* Pause work_queue so ext_hid_on_opened stays queued while E2 runs ahead of it. */
	dispatch_suspend(ext_hid_work_queue);
	assert(ext_hid_cb_set_property(NULL, &ext_hid_slots[k1idx], ext_hid_slots[k1idx].service,
	    CFSTR("DeviceOpenedByEventSystem"), kCFBooleanTrue));
	int before_e2 = g_dispatch_count;
	ev.timestamp_mach = 600u; ev.u.key.down = 0u; /* E2 (KEY_UP) */
	ext_hid_handle_event(&ev);
	/* E1 (down=1) MUST flush strictly before E2 (down=0), leaving pend_count == 0. */
	assert(g_dispatch_count == before_e2 + 2 && ext_hid_slots[k1idx].pend_count == 0u);
	assert(g_dispatched[before_e2].type == ANNIBALE_IOHID_EV_KEYBOARD &&
	    g_dispatched[before_e2].usage == 0x04u && g_dispatched[before_e2].down == true);
	assert(g_dispatched[before_e2 + 1].type == ANNIBALE_IOHID_EV_KEYBOARD &&
	    g_dispatched[before_e2 + 1].usage == 0x04u && g_dispatched[before_e2 + 1].down == false);
	/* Resume work_queue: queued ext_hid_on_opened must be a clean no-op (no duplicate E1). */
	dispatch_resume(ext_hid_work_queue);
	dispatch_sync(ext_hid_work_queue, ^{});
	assert(g_dispatch_count == before_e2 + 2);

	/* 7. Detach all 5 slots cleanly and confirm zero leaked events or active services */
	const struct { uint8_t k; uint8_t sl; uint64_t g; } dets[5] = {
		{ ANNIBALE_EXT_HID_KIND_KEYBOARD, 0u, 10u },
		{ ANNIBALE_EXT_HID_KIND_KEYBOARD, 1u, 50u },
		{ ANNIBALE_EXT_HID_KIND_POINTER,  0u, 20u },
		{ ANNIBALE_EXT_HID_KIND_GAMEPAD,  0u, 30u },
		{ ANNIBALE_EXT_HID_KIND_STYLUS,   0u, 40u },
	};
	for (int i = 0; i < 5; i++) {
		memset(&ev, 0, sizeof(ev));
		ev.kind = dets[i].k; ev.slot = dets[i].sl; ev.generation = dets[i].g; ev.op = ANNIBALE_EXT_HID_OP_DETACH;
		ext_hid_handle_event(&ev);
	}
	for (int i = 0; i < g_service_count; i++) {
		assert(g_services[i]->removed);
		free(g_services[i]);
	}
	dispatch_release(ext_hid_work_queue);
	assert(g_events_live == 0);
	printf("test-input26-ext-hid: PASS\n");
	return 0;
}
"""


def main() -> int:
    if sys.platform != "darwin":
        print("SKIP: CoreFoundation checks require macOS")
        return 77

    with tempfile.TemporaryDirectory(prefix="input26-ext-hid-") as td_s:
        td = Path(td_s)
        src = td / "harness.c"
        exe = td / "harness"
        src.write_text(HARNESS)
        subprocess.run(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined",
             "-I", str(SERVICES_DIR), "-framework", "CoreFoundation",
             str(src), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe)], check=True, timeout=10)

        xcrun = shutil.which("xcrun")
        if xcrun:
            for cfile in ("input26_ext_hid.c", "input26_service.c"):
                subprocess.run(
                    [xcrun, "--sdk", "iphoneos", "clang", "-arch", "arm64e",
                     "-miphoneos-version-min=26.0", "-std=c11",
                     "-Wall", "-Wextra", "-Werror",
                     "-I", str(SERVICES_DIR), "-I", str(BOOT_DIR),
                     "-fsyntax-only", str(SERVICES_DIR / cfile)],
                    check=True,
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
