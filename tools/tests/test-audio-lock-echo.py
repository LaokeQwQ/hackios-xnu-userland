#!/usr/bin/env python3
"""Host-runnable ASan/UBSan/TSan regression test for AnnibaleAudio HAL lock isolation & control echo.

Mirrors the macOS-only route_lock_isolation, control_echo, and a2dp_handoff scenarios in
test-audio-plugin.py on Linux/POSIX hosts by stubbing CoreFoundation types and compiling the real
audio_plugin.c + audio_plugin_{output,controls,actuator,codec}.inc sources directly.
"""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

SERVICES = Path(__file__).resolve().parents[2] / "userland/src/services"

STUB_HEADERS = {
    "CoreFoundation/CoreFoundation.h": r"""
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

typedef uint8_t Boolean;
typedef uint32_t UInt32;
typedef int32_t SInt32;
typedef uint64_t UInt64;
typedef float Float32;
typedef double Float64;
typedef int32_t OSStatus;
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const char *CFStringRef;
typedef const void *CFPropertyListRef;
typedef const void *CFDictionaryRef;
typedef const void *CFArrayRef;
typedef const void *CFNumberRef;
typedef struct { uint8_t b[16]; } CFUUIDBytes;
typedef const CFUUIDBytes *CFUUIDRef;
typedef CFUUIDBytes REFIID;
typedef int32_t HRESULT;
typedef uint32_t ULONG;
typedef void *LPVOID;

#define CFSTR(s) ((CFStringRef)(s))
#define kCFAllocatorDefault NULL
#define kCFStringEncodingUTF8 0x08000100u
#define kCFNumberIntType 9
#define S_OK 0
#define E_NOINTERFACE ((HRESULT)0x80004002u)
#ifndef __unused
#define __unused __attribute__((unused))
#endif

static inline Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
    if (a == b) return 1;
    if (!a || !b) return 0;
    return strcmp((const char *)a, (const char *)b) == 0;
}
static inline const char *CFStringGetCStringPtr(CFStringRef s, UInt32 enc) {
    (void)enc;
    return (const char *)s;
}
static inline CFTypeRef CFRetain(CFTypeRef x) { return x; }
static inline void CFRelease(CFTypeRef x) { (void)x; }
static inline CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *v) {
    (void)a; (void)t; (void)v;
    return (CFNumberRef)(uintptr_t)0x1234;
}
static const int kCFTypeDictionaryKeyCallBacks = 0;
static const int kCFTypeDictionaryValueCallBacks = 0;
static const int kCFTypeArrayCallBacks = 0;
static inline CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **v, long n, const void *cb) {
    (void)a; (void)v; (void)n; (void)cb;
    return (CFArrayRef)(uintptr_t)0x9abc;
}
static inline CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **k, const void **v,
    long n, const void *kc, const void *vc) {
    (void)a; (void)k; (void)v; (void)n; (void)kc; (void)vc;
    return (CFDictionaryRef)(uintptr_t)0x5678;
}
static inline CFUUIDRef CFUUIDGetConstantUUIDWithBytes(CFAllocatorRef a,
    uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7,
    uint8_t b8, uint8_t b9, uint8_t b10, uint8_t b11, uint8_t b12, uint8_t b13, uint8_t b14, uint8_t b15) {
    (void)a;
    static CFUUIDBytes u;
    u.b[0]=b0; u.b[1]=b1; u.b[2]=b2; u.b[3]=b3; u.b[4]=b4; u.b[5]=b5; u.b[6]=b6; u.b[7]=b7;
    u.b[8]=b8; u.b[9]=b9; u.b[10]=b10; u.b[11]=b11; u.b[12]=b12; u.b[13]=b13; u.b[14]=b14; u.b[15]=b15;
    return &u;
}
static inline CFUUIDRef CFUUIDCreateFromUUIDBytes(CFAllocatorRef a, CFUUIDBytes b) {
    (void)a;
    static CFUUIDBytes u;
    u = b;
    return &u;
}
static const CFUUIDBytes _iunk_bytes = { { 0 } };
#define IUnknownUUID (&_iunk_bytes)
""",
    "CoreFoundation/CFPlugInCOM.h": "/* stub */\n",
    "sys/ioccom.h": "#pragma once\n#include <sys/ioctl.h>\n",
    "CoreAudioTypes/CoreAudioTypes.h": r"""
#pragma once
#include <stdint.h>
typedef struct { double mMinimum, mMaximum; } AudioValueRange;
typedef struct {
    double mSampleRate;
    uint32_t mFormatID, mFormatFlags, mBytesPerPacket, mFramesPerPacket;
    uint32_t mBytesPerFrame, mChannelsPerFrame, mBitsPerChannel, mReserved;
} AudioStreamBasicDescription;
typedef struct { uint64_t mHostTime; } AudioTimeStamp;
enum {
    kAudioFormatLinearPCM = 0x6c70636du,
    kAudioFormatFlagIsSignedInteger = 4u,
    kAudioFormatFlagIsPacked = 8u,
};
""",
    "mach/mach_time.h": r"""
#pragma once
#include <stdint.h>
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
static uint64_t fake_ticks = 1000000;
static inline int mach_timebase_info(mach_timebase_info_data_t *info) {
    info->numer = 125; info->denom = 3; return 0;
}
static inline uint64_t mach_absolute_time(void) { return fake_ticks; }
""",
}

HARNESS_PREFIX = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "annibale_audio.h"

enum io_entry { MIC_OPEN, MIC_READ, MIC_CLOSE, ROUTE_IOCTL, PCM_WRITE, GAIN_IOCTL, IO_ENTRIES };
static bool watch_io, reflect_controls;
static unsigned io_calls[IO_ENTRIES], reflected;
static unsigned ioctl_vol_calls, ioctl_route_calls, device_writes, device_closes;
static uint32_t last_vol_below, last_vol_muted, last_route = UINT32_MAX;
static void inspect_io(enum io_entry entry);
static unsigned mic_closes;
static bool fail_gain, fail_pcm;
static unsigned busy_switches, busy_returns;
static int16_t observed_pcm[12];
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int paused = -1, entered;

static void arm_gate(int entry) {
    pthread_mutex_lock(&gate_lock);
    paused = entry;
    entered = 0;
    pthread_mutex_unlock(&gate_lock);
}
static void pause_io(int entry) {
    pthread_mutex_lock(&gate_lock);
    if (entry == paused) {
        entered = 1;
        pthread_cond_signal(&gate_cond);
        while (paused == entry) pthread_cond_wait(&gate_cond, &gate_lock);
    }
    pthread_mutex_unlock(&gate_lock);
}
static void await_gate(void) {
    pthread_mutex_lock(&gate_lock);
    while (!entered) pthread_cond_wait(&gate_cond, &gate_lock);
    pthread_mutex_unlock(&gate_lock);
}
static void release_gate(void) {
    pthread_mutex_lock(&gate_lock);
    paused = -1;
    pthread_cond_signal(&gate_cond);
    pthread_mutex_unlock(&gate_lock);
}

static int fake_open(const char *path, int flags, ...) {
    (void)flags;
    if (!strcmp(path, "/dev/annibale-mic")) {
        pause_io(MIC_OPEN);
        inspect_io(MIC_OPEN);
        return 11;
    }
    return 10;
}
static int fake_close(int fd) {
    if (fd == 11) {
        ++mic_closes;
        inspect_io(MIC_CLOSE);
    } else if (fd == 10) {
        device_closes++;
    }
    return 0;
}
static int fake_ioctl(int fd, unsigned long request, ...) {
    (void)fd;
    inspect_io(ROUTE_IOCTL);
    va_list ap;
    va_start(ap, request);
    if (request == ANNIBALE_AUDIO_SET_VOLUME) {
        pause_io(GAIN_IOCTL);
        if (fail_gain) {
            fail_gain = false;
            va_end(ap);
            errno = EIO;
            return -1;
        }
        const struct annibale_audio_volume *v = va_arg(ap, const struct annibale_audio_volume *);
        last_vol_below = v->below;
        last_vol_muted = v->muted;
        ioctl_vol_calls++;
    } else if (request == ANNIBALE_AUDIO_SET_ROUTE) {
        pause_io(ROUTE_IOCTL);
        const struct annibale_audio_route *r = va_arg(ap, const struct annibale_audio_route *);
        ioctl_route_calls++;
        /* Kernel leaves the hardware path alone while old DMA is in flight.
         * Reconfirming the same route does not need a hardware switch. */
        if (busy_switches && r->route != last_route) {
            --busy_switches;
            ++busy_returns;
            va_end(ap);
            errno = EBUSY;
            return -1;
        }
        last_route = r->route;
    }
    va_end(ap);
    return 0;
}
static ssize_t fake_read(int fd, void *buf, size_t count) {
    (void)fd;
    inspect_io(MIC_READ);
    memset(buf, 0, count);
    return (ssize_t)count;
}
static ssize_t fake_write(int fd, const void *buf, size_t count) {
    if (fd == STDERR_FILENO) return (ssize_t)count;
    assert(count == sizeof(observed_pcm));
    memcpy(observed_pcm, buf, count);
    inspect_io(PCM_WRITE);
    device_writes++;
    if (fail_pcm) {
        fail_pcm = false;
        errno = EIO;
        return -1;
    }
    return (ssize_t)count;
}

#define open fake_open
#define close fake_close
#define ioctl fake_ioctl
#define read fake_read
#define write fake_write
#include "audio_plugin.c"
#undef open
#undef close
#undef ioctl
#undef read
#undef write

static AudioServerPlugInDriverRef plugin;
static const int16_t pcm[12] = { 100, -100, 200, -200, 300, -300, 400, -400, 500, -500, 600, -600 };

static OSStatus fake_props_changed(AudioServerPlugInHostRef h, AudioObjectID obj, UInt32 n,
    const AudioObjectPropertyAddress *addrs) {
    (void)h;
    if (reflect_controls && (obj == OBJECT_SPEAKER_VOLUME || obj == OBJECT_SPEAKER_MUTE || obj == OBJECT_CODEC_SOURCE)) {
        assert(++reflected <= 3 && n);
        union { Float32 scalar; UInt32 words[4]; } copy;
        UInt32 bytes;
        assert((*plugin)->GetPropertyData(plugin, obj, 1, addrs, 0, NULL, sizeof(copy), &bytes, &copy) == 0);
        assert((*plugin)->SetPropertyData(plugin, obj, 1, addrs, 0, NULL, bytes, &copy) == 0);
    }
    return 0;
}
static AudioServerPlugInHostInterface host_iface = { .PropertiesChanged = fake_props_changed };

static OSStatus output_mix(void) {
    return (*plugin)->DoIOOperation(plugin, OBJECT_SPEAKER, OBJECT_SPEAKER_OUTPUT, 1,
        kAudioServerPlugInIOOperationWriteMix, 6, NULL, (void *)pcm, NULL);
}

static void inspect_io(enum io_entry entry) {
    if (!watch_io) return;
    ++io_calls[entry];
    assert(pthread_mutex_trylock(&lock) == 0);
    pthread_mutex_unlock(&lock);
    AudioObjectID peer = entry <= MIC_CLOSE ? OBJECT_SPEAKER : OBJECT_CODEC;
    Float64 sample;
    UInt64 host_time, seed;
    assert((*plugin)->GetZeroTimeStamp(plugin, peer, 1, &sample, &host_time, &seed) == 0);
    AudioObjectPropertyAddress alive = { kAudioDevicePropertyDeviceIsAlive, kAudioObjectPropertyScopeGlobal, 0 };
    UInt32 state = 0, size = 0;
    assert((*plugin)->GetPropertyData(plugin, peer, 1, &alive, 0, NULL, sizeof(state), &size, &state) == 0 && state);
    if (entry <= MIC_CLOSE) {
        Float32 gain = (Float32)(entry + 1) * 0.25f;
        AudioObjectPropertyAddress vol_key = { kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, 0 };
        assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &vol_key, 0, NULL, sizeof(gain), &gain) == 0);
        assert(output_mix() == 0);
    }
}

static void *start_codec(void *arg) {
    (void)arg;
    assert((*plugin)->StartIO(plugin, OBJECT_CODEC, 1) == 0);
    return NULL;
}
static void drain_control(void) {
    pthread_mutex_lock(&output_lock);
    while (pending_route != UINT32_MAX) pthread_cond_wait(&route_work, &output_lock);
    pthread_mutex_unlock(&output_lock);
}
static OSStatus receiver_mix(void) {
    return (*plugin)->DoIOOperation(plugin, OBJECT_RECEIVER, OBJECT_RECEIVER_OUTPUT, 1,
        kAudioServerPlugInIOOperationWriteMix, 6, NULL, (void *)pcm, NULL);
}
static void switch_speaker(UInt32 live) {
    AudioObjectPropertyAddress key = { kAudioStreamPropertyIsActive, kAudioObjectPropertyScopeGlobal, 0 };
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER_OUTPUT, 1, &key, 0, NULL, sizeof(live), &live) == 0);
}
static void set_speaker_level(Float32 gain) {
    AudioObjectPropertyAddress key = { kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, 0 };
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &key, 0, NULL, sizeof(gain), &gain) == 0);
}
static void *slow_control(void *gain) {
    if (gain) set_speaker_level(0.25f);
    else switch_speaker(1);
    return NULL;
}
/* The synchronous HAL paths also own output_lock during an ioctl. An
 * overlapping WriteMix is a transition gap, not a hardware I/O failure. */
static void exercise_direct_controls(void) {
    unsigned failures = 0;
    for (unsigned gain = 0; gain < 2; ++gain) {
        pthread_t thread;
        unsigned before = device_writes;
        if (!gain) switch_speaker(0);
        arm_gate(gain ? GAIN_IOCTL : ROUTE_IOCTL);
        assert(!pthread_create(&thread, NULL, slow_control, gain ? &thread : NULL));
        await_gate();
        for (int i = 0; i < 8; ++i) {
            if (output_mix() != 0) ++failures;
            assert(device_writes == before);
        }
        if (gain) set_speaker_level(0.625f); /* newest gain wins while ioctl is paused */
        release_gate();
        assert(!pthread_join(thread, NULL));
        if (gain) {
            assert(output_mix() == 0 && device_writes == before);
            drain_control();
            assert(last_vol_below == 144);
        }
        assert(output_mix() == 0 && device_writes == before + 1);
    }
    if (failures) fprintf(stderr, "spurious activation/gain mix errors: %u/16\n", failures);
    assert(!failures);
}

static void exercise_overlap(void) {
    pthread_t io;
    unsigned before = mic_closes;
    arm_gate(MIC_OPEN);
    assert(!pthread_create(&io, NULL, start_codec, NULL));
    await_gate();
    assert((*plugin)->StopIO(plugin, OBJECT_CODEC, 1) == 0);
    release_gate();
    assert(!pthread_join(io, NULL));
    assert(device_of(OBJECT_CODEC)->running == 0 && mic < 0 && mic_closes == before + 1);

    /* A slow power cycle must not block either the RT thread or a mute
     * setter. No samples may escape until the selected path has its gain. */
    assert((*plugin)->StartIO(plugin, OBJECT_RECEIVER, 1) == 0);
    arm_gate(ROUTE_IOCTL);
    before = device_writes;
    assert(receiver_mix() == 0);
    await_gate();
    UInt32 one = 1;
    AudioObjectPropertyAddress mute = { kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, 0 };
    assert((*plugin)->SetPropertyData(plugin, OBJECT_RECEIVER, 1, &mute, 0, NULL, sizeof(one), &one) == 0);
    assert(output_mix() == 0 && device_writes == before);
    release_gate();
    drain_control();
    assert(last_vol_muted && last_route == ANNIBALE_AUDIO_ROUTE_RECEIVER);
    unsigned routes = ioctl_route_calls;
    for (int i = 0; i < 10; i++) {
        assert(output_mix() == 0 && receiver_mix() == 0);
    }
    assert(ioctl_route_calls == routes && device_writes == before + 10);
    assert((*plugin)->StopIO(plugin, OBJECT_RECEIVER, 1) == 0);
    assert(output_mix() == 0);
    drain_control();
    assert(output_mix() == 0 && last_route == ANNIBALE_AUDIO_ROUTE_SPEAKER && !last_vol_muted);

    /* An echoed value may repair an unsynchronized gain; it must not
     * notify again. A hard write error can reopen on fresh PCM only. */
    AudioObjectPropertyAddress gain = { kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, 0 };
    Float32 half = 0.5f;
    fail_gain = true;
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &gain, 0, NULL, sizeof(half), &half) == 0);
    assert(speaker_unconfigured);
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &gain, 0, NULL, sizeof(half), &half) == 0);
    assert(!speaker_unconfigured && last_vol_below == 192);
    before = device_writes;
    assert(output_mix() != 0);
    drain_control();
    assert(device_writes == before && output_mix() == 0);
    fail_pcm = true;
    assert(output_mix() != 0 && device_writes == before + 2);
    assert(output_mix() != 0);
    drain_control();
    assert(device_writes == before + 2 && output_mix() == 0 && device_writes == before + 3);
}

/* The timebase stub is 125/3 ns per tick. Use an independent clock
 * conversion so changing the production 50 ms backoff breaks this test. */
#define TICKS_PER_MS 24000ull
static void tagged_mix(uint32_t route, int16_t tag, bool accepted) {
    bool receiver = route == ANNIBALE_AUDIO_ROUTE_RECEIVER;
    int16_t block[12];
    for (unsigned i=0; i<12; ++i) block[i] = (int16_t)(tag + i);
    unsigned before = device_writes;
    assert((*plugin)->DoIOOperation(plugin, receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER,
        receiver ? OBJECT_RECEIVER_OUTPUT : OBJECT_SPEAKER_OUTPUT, 1,
        kAudioServerPlugInIOOperationWriteMix, 6, NULL, block, NULL) == 0);
    drain_control();
    assert(device_writes == before + (unsigned)accepted);
    if (accepted) {
        assert(last_route == route && !memcmp(observed_pcm, block, sizeof(block)));
    }
}

static void exercise_inflight_busy(void) {
    const uint32_t spk = ANNIBALE_AUDIO_ROUTE_SPEAKER, rcv = ANNIBALE_AUDIO_ROUTE_RECEIVER;
    assert((*plugin)->StartIO(plugin, OBJECT_RECEIVER, 1) == 0);
    assert(last_route == spk);
    unsigned closed = device_closes, before_busy = busy_returns;
    for (unsigned n=0; n<24; ++n) {
        uint32_t old = last_route, next = old == spk ? rcv : spk;
        unsigned calls = ioctl_route_calls, gains = ioctl_vol_calls;
        int16_t tag = (int16_t)(1000 + n*100);
        if (next == spk) {
            /* Still-running receiver input must not hold the speaker forever. */
            fake_ticks += 100*TICKS_PER_MS - 1;
            tagged_mix(spk, tag, false);
            assert(ioctl_route_calls == calls);
            ++fake_ticks;
        }
        unsigned errors = 1 + n%3;
        busy_switches = errors;
        for (unsigned j=0; j<errors; ++j) {
            tagged_mix(next, tag+10+j, false);
            assert(ioctl_route_calls == ++calls && last_route == old && ioctl_vol_calls == gains);
            assert(output_route == UINT32_MAX && speaker_unconfigured && !speaker_fault);
            fake_ticks += 50*TICKS_PER_MS - 1;
            if (next == rcv) tagged_mix(spk, tag+20+j, false);
            tagged_mix(next, tag+30+j, false);
            assert(ioctl_route_calls == calls && ioctl_vol_calls == gains);
            ++fake_ticks;
        }
        tagged_mix(next, tag+40, false);
        assert(ioctl_route_calls == calls+1 && ioctl_vol_calls == gains+1 && last_route == next);
        assert(!speaker_unconfigured && !speaker_fault && retry_route == UINT32_MAX);
        assert(last_vol_muted == (unsigned)(next == rcv));
        tagged_mix(next, tag+50, true);
    }
    assert(last_route == spk && busy_returns == before_busy+48 && device_closes == closed);

    /* Abort a busy switch before retry. Same-path output may resume now;
     * a delayed receiver callback must not replay the aborted request. */
    busy_switches = 2;
    tagged_mix(rcv, 5001, false);
    assert((*plugin)->StopIO(plugin, OBJECT_RECEIVER, 1) == 0);
    unsigned calls = ioctl_route_calls;
    tagged_mix(spk, 5002, false);
    assert(ioctl_route_calls == calls+1 && last_route == spk && busy_switches == 1);
    tagged_mix(spk, 5003, true);
    fake_ticks += 100*TICKS_PER_MS;
    tagged_mix(rcv, 5004, false);
    tagged_mix(spk, 5005, true);
    assert(ioctl_route_calls == calls+1 && device_closes == closed);
}

int main(void) {
    plugin = &driver;
    assert((*plugin)->Initialize(plugin, &host_iface) == 0);
    assert((*plugin)->StartIO(plugin, OBJECT_SPEAKER, 1) == 0);

    /* 1. route_lock_isolation: mic & speaker/amp ioctls never pin global HAL lock */
    int16_t frame[4] = { 0 };
    watch_io = true;
    assert((*plugin)->StartIO(plugin, OBJECT_CODEC, 1) == 0);
    assert((*plugin)->DoIOOperation(plugin, OBJECT_CODEC, OBJECT_CODEC_INPUT, 1,
        kAudioServerPlugInIOOperationReadInput, 1, NULL, frame, NULL) == 0);
    assert((*plugin)->StopIO(plugin, OBJECT_CODEC, 1) == 0);
    assert((*plugin)->StopIO(plugin, OBJECT_SPEAKER, 1) == 0);
    assert((*plugin)->StartIO(plugin, OBJECT_SPEAKER, 1) == 0);
    assert(io_calls[MIC_OPEN] == 1 && io_calls[MIC_READ] == 1 && io_calls[MIC_CLOSE] == 1);
    assert(io_calls[ROUTE_IOCTL] == 5 && io_calls[PCM_WRITE] == 3);
    assert(last_vol_below == 96 && !last_vol_muted);
    watch_io = false;

    /* 2. control_echo: mirroring controls during route rebuild must not loop or re-ioctl */
    reflect_controls = true;
    AudioObjectPropertyAddress level = { kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, 0 };
    AudioObjectPropertyAddress mute = { kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, 0 };
    AudioObjectPropertyAddress source = { kAudioDevicePropertyDataSource, kAudioObjectPropertyScopeInput, 0 };
    Float32 gain = 0.5f;
    UInt32 on = 1, mic_source = 'smic';
    unsigned before = ioctl_vol_calls;
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &level, 0, NULL, sizeof(gain), &gain) == 0);
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &mute, 0, NULL, sizeof(on), &on) == 0);
    assert((*plugin)->SetPropertyData(plugin, OBJECT_CODEC, 1, &source, 0, NULL, sizeof(mic_source), &mic_source) == 0);
    assert(reflected == 3 && ioctl_vol_calls == before + 2);
    assert(last_vol_muted && last_vol_below == 192);
    reflect_controls = false;

    /* 3. a2dp_handoff: park on BT connect, adjust volume/mute, restore cleanly on BT disconnect */
    UInt32 zero = 0, one = 1, sz = 0;
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &mute, 0, NULL, sizeof(zero), &zero) == 0);
    AudioObjectPropertyAddress active = { kAudioStreamPropertyIsActive, kAudioObjectPropertyScopeGlobal, 0 };
    AudioObjectPropertyAddress vmvc = { PROP_VIRTUAL_MASTER_VOL, kAudioObjectPropertyScopeOutput, 0 };
    unsigned writes_before = device_writes;
    assert(output_mix() == 0 && device_writes == writes_before + 1);
    unsigned routes = ioctl_route_calls, gains = ioctl_vol_calls;
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER_OUTPUT, 1, &active, 0, NULL, sizeof(zero), &zero) == 0);
    assert(output_mix() == 0 && device_writes == writes_before + 1);
    Float32 lvl = 0.25f, readback = 0;
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &vmvc, 0, NULL, sizeof(lvl), &lvl) == 0);
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &mute, 0, NULL, sizeof(one), &one) == 0);
    assert(ioctl_route_calls == routes && ioctl_vol_calls == gains);
    assert((*plugin)->GetPropertyData(plugin, OBJECT_SPEAKER, 1, &vmvc, 0, NULL, sizeof(lvl), &sz, &readback) == 0);
    assert(sz == sizeof(lvl) && readback == lvl);
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER_OUTPUT, 1, &active, 0, NULL, sizeof(one), &one) == 0);
    assert(ioctl_route_calls == routes + 1 && ioctl_vol_calls == gains + 1);
    assert(last_route == ANNIBALE_AUDIO_ROUTE_SPEAKER && last_vol_below == 288 && last_vol_muted);
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &mute, 0, NULL, sizeof(zero), &zero) == 0);
    assert(output_mix() == 0 && device_writes == writes_before + 2 && !last_vol_muted);
    lvl = 0.75f;
    assert((*plugin)->SetPropertyData(plugin, OBJECT_SPEAKER, 1, &vmvc, 0, NULL, sizeof(lvl), &lvl) == 0);
    assert(last_vol_below == 96 && !last_vol_muted);

    exercise_direct_controls();
    exercise_overlap();
    exercise_inflight_busy();
    printf("PASS: route_lock_isolation, control_echo, a2dp_handoff, codec_epoch, reactivation_gain, route_overlap, live_recovery, inflight_busy_50ms, no_replay\n");
    return 0;
}
"""


def main():
    cc = shlex.split(os.environ.get("CC", "clang -fsanitize=address,undefined"))
    with tempfile.TemporaryDirectory(prefix="audio-lock-echo-") as tmp:
        root = Path(tmp)
        for rel, body in STUB_HEADERS.items():
            p = root / "stubs" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        src = root / "test_audio_lock_echo.c"
        exe = root / "test_audio_lock_echo"
        src.write_text(HARNESS_PREFIX, encoding="utf-8")
        cmd = [
            *cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Wno-multichar", "-Wno-unused-function",
            "-I", str(root / "stubs"), "-I", str(SERVICES),
            str(src), "-lm", "-pthread", "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True, timeout=10)


if __name__ == "__main__":
    main()
