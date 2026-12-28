/*
 * Phase 1 external HID peripheral dynamic registration and event bridge for
 * input26-service (/dev/annibale-ext-hid -> IOHIDVirtualServiceClient).
 */

#ifndef INPUT26_EXT_HID_H
#define INPUT26_EXT_HID_H

struct __IOHIDEventSystemClient;

void input26_ext_hid_start(struct __IOHIDEventSystemClient *client);

#endif /* INPUT26_EXT_HID_H */
