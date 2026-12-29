/* The worker reads the frame position. Only the lens motor and scene
 * sharpness are simulated; matching and all control decisions are real. */
#include <sys/types.h>
typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
static uint64_t mach_absolute_time(void) { return 100; }
static void mach_timebase_info(mach_timebase_info_data_t *tb) { tb->numer = tb->denom = 1; }

static unsigned moves;
static uint32_t lens;
static bool fail_move;
static float contrast;

static ssize_t
motor_write(int fd, const void *buf, size_t n)
{
    const struct annibale_camera_command *command = buf;
    assert(fd == 7 && n == sizeof(*command) && command->command == ANNIBALE_CAMERA_FOCUS);
    moves++;
    if (fail_move) return -1;
    lens = command->a;
    return (ssize_t)n;
}

static float
isp_sharpness(const struct annibale_camera_frame *f, const uint8_t *raw, float x0, float y0,
    float x1, float y1, float *level)
{
    (void)f; (void)raw; (void)x0; (void)x1; (void)y0; (void)y1;
    *level = 200;
    return contrast;
}

#define write motor_write
#include "focus.inc"
#undef write

static struct af
watching(void)
{
    uint8_t ee[0x1840];
    struct af state = {
        .state = AF_WATCH, .at = 400, .sharpness = 0.025f, .level = 200,
        .search = { .count = 3, .position = {20, 120, 237} },
    };
    moves = 0;
    fail_move = false;
    contrast = state.sharpness;
    lens = state.at;
    build_valid_eeprom(ee, 320, 256, 256);
    assert(pdaf_parse_eeprom(&state.pdaf, ee, sizeof(ee)));
    return state;
}

static void
autofocus(struct af *af, const uint8_t *pd, bool locked)
{
    struct annibale_camera_frame frame = {
        .focus = lens, .gain = 1, .gain_unity = 1, .pd_width = 2560, .pd_height = 480,
        .pd_stride = 3200, .pd_bytes = PDAF_MAX_BYTES, .pd_flags = ANNIBALE_CAM_PD_VALID,
    };
    const float win[4] = {0.3f, 0.3f, 0.7f, 0.7f};
    af_frame(7, af, &frame, NULL, pd, win, locked);
}

static void
check_focus(uint8_t *pattern)
{
    uint8_t *positive = malloc(PDAF_MAX_BYTES), *negative = malloc(PDAF_MAX_BYTES);
    uint8_t *aligned = malloc(PDAF_MAX_BYTES);
    assert(positive && negative && aligned);
    fill_pd_frame(positive, -2.5, 1, 1, false);
    fill_pd_frame(negative, 2.5, 1, 1, false);
    fill_pd_frame(aligned, 0, 1, 1, false);

    /* Both phase images are identical. Repeated vertical stripes give
     * equal SAD at -16, -8, 0, +8 and +16, not a request to move to 700. */
    for (int noise = 0; noise <= 1; noise++) {
        uint16_t line[2560];
        for (int p = 0; p < 1280; p++) {
            int v = (p & 4) ? 620 : 200;
            line[2 * p] = v;
            line[2 * p + 1] = v + noise * ((p % 3) - 1);
        }
        for (int y = 0; y < 480; y++) pack_raw10_row(pattern + 3200 * y, line, 2560);
        struct af state = watching();
        for (int i = 0; i < 36; i++) autofocus(&state, pattern, false);
        assert(!moves && lens == 400 && state.state == AF_WATCH);
    }

    /* Alternating directions are not a sustained defocus. Nor is a
     * disappearing phase signal at the end of the stillness wait. */
    struct af state = watching();
    for (int i = 0; i < 36; i++) autofocus(&state, i & 1 ? positive : negative, false);
    assert(!moves && state.state == AF_WATCH);
    for (int i = 0; i < 6; i++) autofocus(&state, positive, false);
    for (int i = 0; i < 12; i++) autofocus(&state, NULL, false);
    assert(!moves && state.state == AF_WATCH);
    state = watching();
    for (int i = 0; i < 6; i++) autofocus(&state, positive, false);
    for (int i = 0; i < 12; i++) autofocus(&state, positive, true);
    assert(!moves && state.state == AF_WATCH);

    /* A real change of subject still gets a phase jump; one missing VC1
     * frame after the move should not start a full contrast sweep. */
    state = watching();
    for (int i = 0; i < 15; i++) autofocus(&state, positive, false);
    assert(moves == 1 && lens >= 498 && lens <= 502);
    uint32_t requested = lens;
    autofocus(&state, NULL, false);
    for (int i = 0; i < 4; i++) autofocus(&state, aligned, false);
    assert(moves == 1 && lens == requested && state.state == AF_WATCH);

    /* A large residual correction at a mechanical stop isn't convergence.
     * Return to the better measured position, without repeatedly driving
     * back into the same stop every 15 frames of a static scene. */
    for (unsigned far = 0; far < 2; far++) {
        state = watching();
        uint32_t start = far ? AF_FAR - 50 : AF_NEAR + 50;
        uint32_t stop = far ? AF_FAR : AF_NEAR;
        const uint8_t *phase = far ? positive : negative;
        lens = state.at = start;
        for (int i = 0; i < 15; i++) autofocus(&state, phase, false);
        assert(moves == 1 && lens == stop);
        for (int i = 0; i < 40; i++) {
            contrast = lens == stop ? 0.008f : 0.025f;
            autofocus(&state, phase, false);
        }
        assert(moves == 2 && lens == start && state.state == AF_WATCH);
        /* Explicit focus requests still take priority. */
        state.state = AF_STEADY; state.now = true;
        autofocus(&state, phase, false);
        contrast = 0.008f;
        for (int i = 0; i < 4; i++) autofocus(&state, phase, false);
        assert(moves == 3 && lens == stop && state.state == AF_WATCH);

        /* The stop really is the sharper position: no rollback. */
        state = watching();
        lens = state.at = start;
        for (int i = 0; i < 24; i++) {
            contrast = lens == stop ? 0.030f : 0.025f;
            autofocus(&state, phase, false);
        }
        assert(moves == 1 && lens == stop && state.state == AF_WATCH);
    }

    /* A later, valid correction in the same direction is still actionable
     * after the phase error clears. */
    state = watching();
    lens = state.at = AF_FAR - 50;
    for (int i = 0; i < 20; i++) {
        contrast = lens == AF_FAR ? 0.008f : 0.025f;
        autofocus(&state, positive, false);
    }
    assert(moves == 2 && lens == AF_FAR - 50);
    autofocus(&state, aligned, false);
    for (int i = 0; i < 15; i++) autofocus(&state, positive, false);
    assert(moves == 3 && lens == AF_FAR);

    /* Tap, then lock: stop the search without a second motor command. */
    state = watching();
    state.state = AF_STEADY; state.now = true;
    autofocus(&state, negative, false);
    assert(moves == 1 && lens >= 298 && lens <= 302);
    for (int i = 0; i < 8; i++) autofocus(&state, positive, true);
    assert(moves == 1 && state.state == AF_WATCH);
    /* A rejected move must never be measured at the unacknowledged DAC. */
    state = watching();
    fail_move = true;
    state.state = AF_STEADY; state.now = true;
    autofocus(&state, negative, false);
    assert(moves == 1 && state.at == lens && lens == 400);
    for (int i = 0; i < 6; i++) autofocus(&state, aligned, false);
    assert(moves == 1 && state.state == AF_WATCH);
    /* An actuator limit is not a reason to keep issuing identical moves. */
    state = watching();
    lens = state.at = AF_FAR;
    for (int i = 0; i < 36; i++) {
        autofocus(&state, positive, false);
        assert(!moves && state.state == AF_WATCH);
    }
    /* A queued move never appears in the frame stream. The four lagged
     * frames cannot be used to score the requested position. */
    state = watching();
    state.state = AF_STEADY; state.now = true;
    autofocus(&state, positive, false);
    assert(moves == 1 && state.at != 400);
    lens = 400;
    for (int i = 0; i < 5; i++) autofocus(&state, positive, false);
    assert(moves == 1 && state.state == AF_WATCH && state.at == lens);
    /* Reversals during a search that never converges end at the best
     * measured position, not at one final unmeasured prediction. */
    state = watching();
    state.state = AF_STEADY; state.now = true;
    for (int i = 0; i < 9; i++) {
        contrast = lens == 400 ? 0.025f : 0.008f;
        autofocus(&state, lens == 400 ? positive : negative, false);
    }
    assert(state.state == AF_WATCH && lens == 400);
    /* Sustained loss of phase data still invokes contrast AF. */
    state = watching();
    state.state = AF_STEADY; state.now = true;
    autofocus(&state, positive, false);
    for (int i = 0; i < 4; i++) autofocus(&state, NULL, false);
    assert(moves >= 2 && state.state == AF_SEARCH && !state.pdaf_mode);
    /* Keep the contrast path when a tap has no usable phase data. */
    state = watching();
    state.state = AF_STEADY; state.now = true;
    for (int i = 0; i < 16; i++) {
        contrast = lens > 250 && lens < 450 ? 0.025f : 0.008f;
        autofocus(&state, NULL, false);
    }
    assert(moves == 4 && state.state == AF_WATCH && lens > 330 && lens < 350);

    /* Bright uniform/noisy scene or monotonic gradient must not trigger a
     * spontaneous focus sweep on a stationary camera. */
    uint16_t grad_line[2560];
    for (int p = 0; p < 1280; p++) {
        grad_line[2 * p] = (uint16_t)(120 + (p * 400) / 1280);
        grad_line[2 * p + 1] = (uint16_t)(120 + (p * 400) / 1280 + 15);
    }
    for (int y = 0; y < 480; y++) pack_raw10_row(pattern + 3200 * y, grad_line, 2560);
    state = watching();
    for (int i = 0; i < 40; i++) autofocus(&state, pattern, false);
    assert(!moves && lens == 400 && state.state == AF_WATCH);

    /* Background PDAF loss mid-jump (not a tap) must not launch a full-range
     * contrast sweep when the scene is still sharp. */
    state = watching();
    for (int i = 0; i < 15; i++) autofocus(&state, positive, false);
    assert(moves == 1 && lens >= 498 && lens <= 502);
    for (int i = 0; i < 4; i++) autofocus(&state, NULL, false);
    assert(state.state == AF_WATCH && lens == 400);

    free(positive);
    free(negative);
    free(aligned);
}
