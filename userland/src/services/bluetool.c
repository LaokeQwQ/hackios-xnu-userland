/*
 * BlueTool replacement for the REDMI K90's WCN7850 Bluetooth controller (/annibale/bin/bluetool,
 * launchd job com.apple.BlueTool).
 *
 * bluetoothd asks BlueTool over XPC to run the "boot" and "init" scripts before opening the H4
 * transport: a dictionary with kMsgId = "RunBuiltinScript" (or "RunExternalScript", "RunCommand")
 * and kMsgArgs = { script = "boot" | "init" | "deepsleep", btaddress = ... }. Stock BlueTool only
 * knows Apple PCIe and Broadcom UART controllers. Here the kernel's annibale_bt_hci.c downloads
 * the WCN7850 TLV rampatch and NVM over SE14 and runs HCI Reset, then sets kern.annibale.bt_ready=1.
 *
 * Waiting for kern.annibale.bt_ready before answering holds bluetoothd until the controller and its
 * local-mac-address on the IOKit "bluetooth" service are ready. The reply carries result = 0,
 * manufacturer = 15 (Broadcom, whose vendor commands annibale_bt_ios.c answers locally), and a
 * firmware description string.
 */
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <xpc/xpc.h>

extern xpc_connection_t listen_on(const char *name, dispatch_queue_t queue, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");

/*
 * bluetoothd holds stackAccessMutex across BlueTool script execution and aborts via Watchdog_Timer
 * after two strikes (~31 s; docs/progress/2026-11-18-ui-freeze-bluetoothd.md §3). Cap boot/init
 * waits at 25 s (above slowest 115200-baud K90 bring-up of 22.7 s, below the 31 s watchdog) and
 * apply the 5 s failure-pacing floor only to the remaining time so timeouts reply without extra lag.
 */
#define BLUETOOL_WAIT_MAX_MS	25000
#define BLUETOOL_FAIL_PACE_MS	5000

static int
bt_flag(const char *name)
{
	int value = 0;
	size_t len = sizeof(value);
	return sysctlbyname(name, &value, &len, NULL, 0) == 0 && len == sizeof(value) && value != 0;
}

static int
wait_bt_ready(int *waited_ms)
{
	for (*waited_ms = 0; ; *waited_ms += 50) {
		if (bt_flag("kern.annibale.bt_ready")) {
			return 1;
		}
		if (bt_flag("kern.annibale.bt_ended") || *waited_ms >= BLUETOOL_WAIT_MAX_MS) {
			return 0;
		}
		usleep(50 * 1000);
	}
}

static void
answer(xpc_object_t message)
{
	const char *id = xpc_dictionary_get_string(message, "kMsgId");
	xpc_object_t args = xpc_dictionary_get_value(message, "kMsgArgs");
	const char *script = args != NULL && xpc_get_type(args) == XPC_TYPE_DICTIONARY ?
	    xpc_dictionary_get_string(args, "script") : NULL;
	int is_boot_or_init = script != NULL && (!strcmp(script, "boot") || !strcmp(script, "init"));
	xpc_object_t reply = xpc_dictionary_create_reply(message);
	xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
	int waited_ms = 0;
	int ready = is_boot_or_init ? wait_bt_ready(&waited_ms) : bt_flag("kern.annibale.bt_ready");

	fprintf(stderr, "bluetool: %s, script %s: done (bt_ready=%d, waited %d ms)\n",
	    id != NULL ? id : "(no id)", script != NULL ? script : "(none)", ready, waited_ms);
	if (reply == NULL) {
		return;
	}
	xpc_dictionary_set_int64(reply, "result", ready ? 0 : 1);
	if (ready) {
		xpc_dictionary_set_int64(reply, "manufacturer", 15);
		xpc_dictionary_set_string(reply, "firmware", "Qualcomm WCN7850, brought up by the kernel");
	}
	xpc_dictionary_set_string(reply, "output", "");
	if (peer != NULL && !ready && is_boot_or_init && waited_ms < BLUETOOL_FAIL_PACE_MS) {
		uint64_t pace_ns = (uint64_t)(BLUETOOL_FAIL_PACE_MS - waited_ms) * NSEC_PER_MSEC;
		xpc_retain(peer);
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)pace_ns), dispatch_get_main_queue(), ^{
			xpc_connection_send_message(peer, reply);
			xpc_release(peer);
			xpc_release(reply);
		});
		return;
	}
	if (peer != NULL) {
		xpc_connection_send_message(peer, reply);
	}
	xpc_release(reply);
}

int
main(void)
{
	xpc_connection_t listener;

	setvbuf(stderr, NULL, _IOLBF, 0);
	listener = listen_on("com.apple.BlueTool", NULL, XPC_CONNECTION_MACH_SERVICE_LISTENER);
	if (listener == NULL) {
		fprintf(stderr, "bluetool: no mach service com.apple.BlueTool\n");
		return 1;
	}
	xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
		if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) {
			return;
		}
		xpc_connection_set_event_handler((xpc_connection_t)peer, ^(xpc_object_t message) {
			if (xpc_get_type(message) == XPC_TYPE_DICTIONARY) {
				answer(message);
			}
		});
		xpc_connection_resume((xpc_connection_t)peer);
	});
	xpc_connection_resume(listener);
	fprintf(stderr, "bluetool: serving com.apple.BlueTool\n");
	dispatch_main();
}
