#!/usr/bin/env python3
"""Host ASan+UBSan test for the RT camera preview render pool (G28)."""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: requires Darwin Mach thread_policy_set")
    sys.exit(77)

SERVICES = Path(__file__).resolve().parents[2] / "userland/src/services"
WORKER_INC = (SERVICES / "camera_device_worker.inc").read_text()
START = WORKER_INC.index("static kern_return_t\nworker_set_realtime(")
END = WORKER_INC.index("\nstatic void *\nworker(", START)
RT_FUNC = WORKER_INC[START:END]

TEST_C = f'''
#include <assert.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/mach_time.h>
#include <mach/thread_act.h>
#include <mach/thread_policy.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "camera_preview_pool.h"

{RT_FUNC}

static _Atomic unsigned rt_helper_calls;
static _Atomic unsigned rt_helper_policy_ok;

static kern_return_t
checked_helper_rt(const mach_timebase_info_data_t *tb, uint32_t fps_milli)
{{
    kern_return_t kr = worker_set_realtime(tb, fps_milli);
    assert(kr == KERN_SUCCESS);
    thread_extended_info_data_t info;
    mach_msg_type_number_t cnt = THREAD_EXTENDED_INFO_COUNT;
    assert(thread_info(mach_thread_self(), THREAD_EXTENDED_INFO, (thread_info_t)&info, &cnt) == KERN_SUCCESS);
    if (info.pth_policy == POLICY_RR || info.pth_policy == 2) {{
        atomic_fetch_add_explicit(&rt_helper_policy_ok, 1u, memory_order_relaxed);
    }}
    atomic_fetch_add_explicit(&rt_helper_calls, 1u, memory_order_relaxed);
    return kr;
}}

struct frame_ctx {{
    _Atomic uint32_t seen[24];
    _Atomic unsigned helper_hits;
    pthread_t caller;
    bool stall_one_helper;
    _Atomic bool stalled_once;
}};

static void
work_piece(void *raw, size_t idx)
{{
    struct frame_ctx *c = raw;
    assert(idx < 24u);
    uint32_t prev = atomic_fetch_add_explicit(&c->seen[idx], 1u, memory_order_relaxed);
    assert(prev == 0u);
    if (!pthread_equal(pthread_self(), c->caller)) {{
        atomic_fetch_add_explicit(&c->helper_hits, 1u, memory_order_relaxed);
        if (c->stall_one_helper) {{
            bool expected = false;
            if (atomic_compare_exchange_strong(&c->stalled_once, &expected, true)) {{
                usleep(4000);
            }}
        }}
    }}
    /* Brief synthetic work so multiple threads participate across 24 slices. */
    volatile uint32_t acc = (uint32_t)idx;
    for (unsigned k = 0; k < 2000u; k++) {{
        acc = acc * 1664525u + 1013904223u;
    }}
    (void)acc;
}}

int
main(void)
{{
    /* 1. Helper count bounds across CPU counts. */
    assert(camera_preview_pool_helper_count(0) == 0u);
    assert(camera_preview_pool_helper_count(1) == 0u);
    assert(camera_preview_pool_helper_count(2) == 1u);
    assert(camera_preview_pool_helper_count(3) == 2u);
    assert(camera_preview_pool_helper_count(4) == 2u);
    assert(camera_preview_pool_helper_count(6) == 2u);
    assert(camera_preview_pool_helper_count(8) == 2u);
    assert(camera_preview_pool_online_cpus() >= 1);

    /* 2. NULL pool & ncpu=1 inline fallbacks cover all pieces exactly once. */
    struct frame_ctx inline_ctx = {{ .caller = pthread_self() }};
    camera_preview_pool_apply(NULL, 24u, &inline_ctx, work_piece);
    for (size_t i = 0; i < 24u; i++) {{
        assert(atomic_load(&inline_ctx.seen[i]) == 1u);
    }}
    assert(atomic_load(&inline_ctx.helper_hits) == 0u);

    mach_timebase_info_data_t tb = {{ 0, 0 }};
    mach_timebase_info(&tb);
    struct camera_preview_pool one_cpu;
    camera_preview_pool_init(&one_cpu, &tb, 30000u, 1, checked_helper_rt);
    assert(!one_cpu.initialized && one_cpu.n_helpers == 0u);
    struct frame_ctx one_ctx = {{ .caller = pthread_self() }};
    camera_preview_pool_apply(&one_cpu, 24u, &one_ctx, work_piece);
    for (size_t i = 0; i < 24u; i++) {{
        assert(atomic_load(&one_ctx.seen[i]) == 1u);
    }}
    camera_preview_pool_destroy(&one_cpu);

    /* 3. Multi-core pool (4 CPUs -> 2 RT helpers + RT caller = 3 RT threads). */
    assert(worker_set_realtime(&tb, 30000u) == KERN_SUCCESS);
    struct camera_preview_pool pool;
    camera_preview_pool_init(&pool, &tb, 30000u, 4, checked_helper_rt);
    assert(pool.initialized && pool.n_helpers == 2u);

    /* Edge cases: 0 and 1 pieces. */
    struct frame_ctx edge_ctx = {{ .caller = pthread_self() }};
    camera_preview_pool_apply(&pool, 0u, &edge_ctx, work_piece);
    camera_preview_pool_apply(&pool, 1u, &edge_ctx, work_piece);
    assert(atomic_load(&edge_ctx.seen[0]) == 1u);
    assert(atomic_load(&edge_ctx.seen[1]) == 0u);

    /* 100 consecutive frames x 24 pieces: exact once-coverage + parallel RT helper participation. */
    unsigned total_helper_hits = 0u;
    for (unsigned frame = 0; frame < 100u; frame++) {{
        struct frame_ctx fc = {{ .caller = pthread_self() }};
        camera_preview_pool_apply(&pool, 24u, &fc, work_piece);
        for (size_t i = 0; i < 24u; i++) {{
            assert(atomic_load(&fc.seen[i]) == 1u);
        }}
        total_helper_hits += atomic_load(&fc.helper_hits);
    }}
    assert(total_helper_hits > 0u);
    assert(atomic_load(&rt_helper_calls) == 2u);
    assert(atomic_load(&rt_helper_policy_ok) == 2u);

    /* 4. Work-stealing resilience: one helper stalled 4 ms, remaining slices stolen cleanly. */
    struct frame_ctx steal_ctx = {{ .caller = pthread_self(), .stall_one_helper = true }};
    camera_preview_pool_apply(&pool, 24u, &steal_ctx, work_piece);
    for (size_t i = 0; i < 24u; i++) {{
        assert(atomic_load(&steal_ctx.seen[i]) == 1u);
    }}

    /* 5. Clean destroy and idempotent double-destroy. */
    camera_preview_pool_destroy(&pool);
    assert(!pool.initialized && pool.n_helpers == 0u);
    camera_preview_pool_destroy(&pool);

    puts("PASS: camera preview RT pool verified");
    return 0;
}}
'''

with tempfile.TemporaryDirectory(prefix="camera-preview-pool-") as tmp:
    src = Path(tmp) / "test.c"
    exe = src.with_suffix("")
    src.write_text(TEST_C)
    subprocess.run(
        [
            "clang",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-I",
            str(SERVICES),
            str(src),
            "-o",
            str(exe),
        ],
        check=True,
    )
    subprocess.run([str(exe)], check=True, timeout=15)
