/* Run the production profile/open and first-frame path against a deterministic
 * single-owner sensor. There is no device or file I/O in this fixture. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "annibale_camera.h"
#include "camera_stream_state.h"

enum { SOURCE = 11, SENSOR = 12, WIDTH = 16, HEIGHT = 4, STRIDE = 20 };
static _Atomic int state;
static unsigned opens, delays, installs, closes, captures, reads;
static unsigned busy, interrupts, read_interrupts;
static bool stop_in_wait, stop_at_open, unsupported, held, short_read;
static struct annibale_camera_profile profile;

static int mock_open(const char *path, int flags) {
    if (flags == O_RDONLY) {
        assert(strstr(path, profile.sensor == 1 ? "ovx8000" : "ov20b"));
        return SOURCE;
    }
    assert(!strcmp(path, ANNIBALE_CAMERA_DEVICE) && flags == O_RDWR);
    opens++;
    if (interrupts) {
        interrupts--;
        errno = EINTR;
        return -1;
    }
    if (busy) {
        busy--;
        errno = EBUSY;
        return -1;
    }
    if (stop_at_open) state = CAM_STREAM_STOPPED;
    return SENSOR;
}

static void mock_sleep(unsigned us) {
    assert(us == 25000);
    delays++;
    if (stop_in_wait) state = CAM_STREAM_STOPPED;
}

static int mock_close(int fd) {
    assert(fd == SOURCE || fd == SENSOR);
    if (fd == SENSOR) closes++;
    errno = EBADF; /* Cleanup must not replace the cause of the failed open. */
    return 0;
}

static int mock_stat(int fd, struct stat *s) {
    assert(fd == SOURCE);
    s->st_size = profile.bytes;
    return 0;
}

static ssize_t mock_write(int fd, const void *buf, size_t size) {
    assert(fd == SENSOR && size == sizeof(struct annibale_camera_command) + profile.bytes);
    const struct annibale_camera_command *c = buf;
    assert(c->command == ANNIBALE_CAMERA_PROFILE && c->bytes == profile.bytes);
    assert(!memcmp(c + 1, &profile, sizeof(profile)));
    installs++;
    return (ssize_t)size;
}

static ssize_t mock_read(int fd, void *buf, size_t size) {
    if (fd == SOURCE) {
        assert(size == profile.bytes);
        memset(buf, 0, size);
        memcpy(buf, &profile, sizeof(profile));
        return (ssize_t)size;
    }
    assert(fd == SENSOR && size == sizeof(struct annibale_camera_frame) + STRIDE * HEIGHT);
    reads++;
    if (read_interrupts) {
        read_interrupts--;
        errno = EINTR;
        return -1;
    }
    struct annibale_camera_frame f = {
        .header_bytes = sizeof(f), .format = 1,
        .width = WIDTH, .height = HEIGHT, .stride = STRIDE, .sensor = profile.sensor,
        .sequence = captures, .time = 123
    };
    memcpy(f.magic, ANNIBALE_CAMERA_MAGIC, sizeof(f.magic));
    memcpy(buf, &f, sizeof(f));
    return (ssize_t)size - short_read;
}

static int mock_ioctl(int fd, unsigned request, void *result) {
    assert(fd == SENSOR);
    if (request == CAMIOC_G_INFO) {
        struct annibale_camera_info *info = result;
        info->flags = unsupported ? 0 : ANNIBALE_CAM_INFO_FLAG_BACK_MODE24 | ANNIBALE_CAM_INFO_FLAG_FRONT_MODE4;
        if (installs) info->flags |= ANNIBALE_CAM_INFO_FLAG_NATIVE_PROFILE;
    } else {
        assert(request == CAMIOC_CAPTURE && installs == 1);
        *(struct annibale_camera_capture *)result = (struct annibale_camera_capture){
            .state = held ? ANNIBALE_CAM_CAPTURE_HELD : ANNIBALE_CAM_CAPTURE_STREAMING,
            .flags = ANNIBALE_CAM_CAPTURE_BUF_DONE | ANNIBALE_CAM_CAPTURE_ADDR_MATCH,
            .width = WIDTH, .height = HEIGHT, .stride = STRIDE, .bytes = STRIDE * HEIGHT,
            .sequence = ++captures, .time = 123
        };
    }
    return 0;
}

#define open mock_open
#define close mock_close
#define usleep mock_sleep
#define fstat mock_stat
#define ioctl mock_ioctl
#define write mock_write
#define read mock_read
#include "camera_device_native.inc"

static void reset(unsigned sensor) {
    profile = (struct annibale_camera_profile){
        .sensor = sensor, .mode = sensor == 1 ? 24u : 4u,
        .bytes = sensor == 1 ? ANNIBALE_CAMERA_BACK_PROFILE_BYTES : ANNIBALE_CAMERA_FRONT_PROFILE_BYTES,
        .width = WIDTH, .height = HEIGHT, .stride = STRIDE
    };
    memcpy(profile.magic, ANNIBALE_CAMERA_PROFILE_MAGIC, sizeof(profile.magic));
    state = CAM_STREAM_ACTIVE;
    opens = delays = installs = closes = captures = reads = 0;
    busy = interrupts = read_interrupts = 0;
    stop_in_wait = stop_at_open = unsupported = held = short_read = false;
}

static void check(unsigned sensor) {
    struct annibale_camera_profile found;
    struct annibale_camera_capture capture;
    _Alignas(struct annibale_camera_frame) uint8_t raw[sizeof(struct annibale_camera_frame) + STRIDE * HEIGHT];
    reset(sensor);
    busy = 20;
    assert(camera_native_open(sensor, &found, &state) == SENSOR);
    assert(delays == 20 && opens == 21 && installs == 1 && found.sensor == sensor);
    read_interrupts = 1;
    assert(camera_native_frame(SENSOR, &found, raw, sizeof(raw), &capture) == (ssize_t)sizeof(raw));
    assert(captures == 1 && reads == 2);
    read_interrupts = 10;
    assert(camera_native_frame(SENSOR, &found, raw, sizeof(raw), &capture) == -1 && errno == EINTR);
    assert(captures == 2 && reads == 6);
    read_interrupts = 0;
    short_read = true;
    assert(camera_native_frame(SENSOR, &found, raw, sizeof(raw), &capture) == -1 && errno == EIO);
    assert(captures == 3 && reads == 7);
    held = true;
    assert(camera_native_frame(SENSOR, &found, raw, sizeof(raw), &capture) == -1 && errno == EIO);
    assert(captures == 4 && reads == 7);
    mock_close(SENSOR);

    /* No sensor ownership for a cancelled service. The standalone
     * diagnostic has no worker and must not consult that state. */
    reset(sensor);
    state = CAM_STREAM_FAULTED;
    assert(camera_native_open(sensor, &found, &state) == -1 && errno == ECANCELED);
    assert(!opens && !installs && !closes);
    busy = 1;
    assert(camera_native_open(sensor, &found, NULL) == SENSOR);
    assert(opens == 2 && delays == 1 && installs == 1);
    mock_close(SENSOR);

    reset(sensor);
    busy = 21;
    assert(camera_native_open(sensor, &found, &state) == -1 && errno == EBUSY);
    assert(delays == 20 && opens == 21 && !installs && !closes);
    reset(sensor);
    interrupts = 1;
    assert(camera_native_open(sensor, &found, NULL) == SENSOR);
    assert(!delays && opens == 2 && installs == 1);
    mock_close(SENSOR);
    reset(sensor);
    interrupts = 24;
    assert(camera_native_open(sensor, &found, &state) == -1 && errno == EINTR);
    assert(!delays && opens == 21 && !installs);
    reset(sensor);
    busy = 1;
    stop_in_wait = true;
    assert(camera_native_open(sensor, &found, &state) == -1 && errno == ECANCELED);
    assert(delays == 1 && opens == 1 && !installs && !closes);
    reset(sensor);
    stop_at_open = true;
    assert(camera_native_open(sensor, &found, &state) == -1 && errno == ECANCELED);
    assert(!delays && opens == 1 && !installs && closes == 1);
    reset(sensor);
    unsupported = true;
    assert(camera_native_open(sensor, &found, &state) == -1 && errno == ENOTSUP);
    assert(!delays && opens == 1 && !installs && closes == 1);
}

int main(void) {
    assert(camera_native_read_eeprom(-1, NULL, 0) == 0);
    check(1);
    check(2);
    puts("PASS: rear/front open deadline, cancellation, EINTR, incomplete and held frames");
    return 0;
}
