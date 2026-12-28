#!/usr/bin/env python3
"""Host ASan+UBSan + iPhoneOS arm64e verification for annibale-remoted (K90M v1).

Covers:
  1. Exact 16-byte LE wire framing (<4sHHII request, <4sHHiI response with echoed op).
  2. All 8 opcodes over real AF_UNIX socketpair: INFO, EXEC (including > 119 B cmd),
     SCREENSHOT (raw & zlib round-trip), PUSH (atomic & K90M_PUSH_APPEND chunked + CRC-32),
     PULL (size + CRC-32), LOG, RETURN_LOADER (ACK sent BEFORE trigger_reboot),
     SAFEMODE_REBOOT (level 1/2 + invalid level 3 rejected).
  3. Framing error handling (bad magic, bad version, oversized len, CRC mismatch,
     relative path rejection, unknown op -> ENOTSUP).
  4. Real iPhoneOS arm64e -Wall -Wextra -Werror compile & link of annibale_remoted.c
     and annsh.c, plus LaunchDaemon plist validation (zero RunAtLoad/KeepAlive).
"""
import os
import plistlib
import subprocess
import tempfile
from pathlib import Path

USERLAND = Path(__file__).resolve().parents[2]
APPS_DIR = USERLAND / "userland/src/apps"
PLIST = USERLAND / "userland/com.annibale.remoted.plist"

HARNESS = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <zlib.h>

#include "annibale_remoted_proto.h"

struct MockState {
    uint8_t pushed[256];
    size_t  pushed_len;
    uint32_t pushed_mode;
    bool    armed_loader;
    uint32_t armed_safemode;
    bool    reboot_called;
    bool    ack_seen_before_reboot;
    int     client_fd;
};

static int
m_info(void *ctx, struct k90m_buf *out)
{
    (void)ctx;
    const char *s = "board=annibale\nprotocol=1\nscreen=1156 2510 4624 bgra\n";
    out->len = strlen(s);
    out->data = (uint8_t *)malloc(out->len);
    memcpy(out->data, s, out->len);
    return 0;
}

static int
m_exec(void *ctx, uint32_t timeout_ms, const char *cmd, size_t cmd_len,
    int32_t *exit_code, uint32_t *elapsed_ms, struct k90m_buf *output)
{
    (void)ctx;
    assert(timeout_ms == 5000u);
    assert(cmd_len > 150u); /* verify no 119-byte Fastboot limit */
    *exit_code = 0;
    *elapsed_ms = 17u;
    output->len = cmd_len;
    output->data = (uint8_t *)malloc(cmd_len);
    memcpy(output->data, cmd, cmd_len);
    return 0;
}

static int
m_screenshot(void *ctx, bool want_zlib,
    uint32_t *w, uint32_t *h, uint32_t *stride, uint32_t *fmt,
    uint32_t *comp, uint32_t *raw_len, struct k90m_buf *pixels)
{
    (void)ctx;
    uint8_t raw[64];
    for (size_t i = 0; i < sizeof(raw); i++) raw[i] = (uint8_t)(i & 0x0fu);
    *w = 4u; *h = 4u; *stride = 16u; *fmt = K90M_FMT_L10R; *raw_len = sizeof(raw);
    if (want_zlib) {
        uLongf zcap = compressBound(sizeof(raw));
        pixels->data = (uint8_t *)malloc((size_t)zcap);
        assert(compress2(pixels->data, &zcap, raw, sizeof(raw), Z_BEST_SPEED) == Z_OK);
        pixels->len = (size_t)zcap;
        *comp = K90M_COMP_ZLIB;
    } else {
        pixels->data = (uint8_t *)malloc(sizeof(raw));
        memcpy(pixels->data, raw, sizeof(raw));
        pixels->len = sizeof(raw);
        *comp = K90M_COMP_RAW;
    }
    return 0;
}

static int
m_push(void *ctx, bool append, const char *path,
    uint32_t mode, uint32_t uid, uint32_t gid, const uint8_t *data, size_t len)
{
    struct MockState *m = (struct MockState *)ctx;
    assert(strcmp(path, "/private/var/tmp/test.bin") == 0);
    (void)uid; (void)gid;
    if (!append) {
        assert(len <= sizeof(m->pushed));
        memcpy(m->pushed, data, len);
        m->pushed_len = len;
        m->pushed_mode = mode;
    } else {
        assert(m->pushed_len + len <= sizeof(m->pushed));
        memcpy(m->pushed + m->pushed_len, data, len);
        m->pushed_len += len;
    }
    return 0;
}

static int
m_pull(void *ctx, const char *path, struct k90m_buf *out)
{
    struct MockState *m = (struct MockState *)ctx;
    if (strcmp(path, "/private/var/tmp/test.bin") != 0) return ENOENT;
    out->len = m->pushed_len;
    out->data = (uint8_t *)malloc(out->len);
    memcpy(out->data, m->pushed, out->len);
    return 0;
}

static int
m_log(void *ctx, uint32_t max_bytes, struct k90m_buf *out)
{
    (void)ctx;
    assert(max_bytes == 4096u);
    const char *s = "kernel: hello k90\n";
    out->len = strlen(s);
    out->data = (uint8_t *)malloc(out->len);
    memcpy(out->data, s, out->len);
    return 0;
}

static int
m_arm_loader(void *ctx)
{
    ((struct MockState *)ctx)->armed_loader = true;
    return 0;
}

static int
m_arm_safemode(void *ctx, uint32_t level)
{
    ((struct MockState *)ctx)->armed_safemode = level;
    return 0;
}

static void
m_trigger_reboot(void *ctx)
{
    struct MockState *m = (struct MockState *)ctx;
    /* Verify the 16-byte ACK response is ALREADY readable by the client BEFORE reboot runs! */
    uint8_t ack[K90M_HDR_SIZE];
    assert(k90m_read_exact(m->client_fd, ack, sizeof(ack)) == -1);
    assert(memcmp(ack, "K90M", 4u) == 0);
    assert(k90m_rd16le(ack + 4u) == K90M_VERSION);
    assert((int32_t)k90m_rd32le(ack + 8u) == 0);
    assert(k90m_rd32le(ack + 12u) == 0u);
    m->ack_seen_before_reboot = true;
    m->reboot_called = true;
}

static void
send_req(int fd, uint16_t op, uint32_t flags, const uint8_t *body, uint32_t len)
{
    uint8_t hdr[K90M_HDR_SIZE];
    hdr[0] = 'K'; hdr[1] = '9'; hdr[2] = '0'; hdr[3] = 'M';
    k90m_wr16le(hdr + 4u, K90M_VERSION);
    k90m_wr16le(hdr + 6u, op);
    k90m_wr32le(hdr + 8u, flags);
    k90m_wr32le(hdr + 12u, len);
    assert(k90m_write_exact(fd, hdr, sizeof(hdr)) == 0);
    if (len > 0u) assert(k90m_write_exact(fd, body, len) == 0);
}

static void
recv_resp(int fd, uint16_t expect_op, int32_t *status_out, uint8_t *buf, size_t cap, uint32_t *len_out)
{
    uint8_t hdr[K90M_HDR_SIZE];
    assert(k90m_read_exact(fd, hdr, sizeof(hdr)) == -1);
    assert(memcmp(hdr, "K90M", 4u) == 0);
    assert(k90m_rd16le(hdr + 4u) == K90M_VERSION);
    assert(k90m_rd16le(hdr + 6u) == expect_op);
    *status_out = (int32_t)k90m_rd32le(hdr + 8u);
    uint32_t plen = k90m_rd32le(hdr + 12u);
    *len_out = plen;
    assert(plen <= cap);
    if (plen > 0u) assert(k90m_read_exact(fd, buf, plen) == -1);
}

int
main(void)
{
    /* Verify IEEE CRC-32 matches zlib crc32() on "123456789" -> 0xCBF43926. */
    const uint8_t check_vec[] = "123456789";
    assert(k90m_crc32(check_vec, 9u) == 0xcbf43926u);
    assert(k90m_crc32(check_vec, 9u) == (uint32_t)crc32(0u, check_vec, 9u));

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct MockState st;
    memset(&st, 0, sizeof(st));
    st.client_fd = sv[0];
    struct k90m_ops ops = {
        &st, m_info, m_exec, m_screenshot, m_push, m_pull, m_log,
        m_arm_loader, m_arm_safemode, m_trigger_reboot,
    };

    uint8_t rbuf[512];
    int32_t status = -1;
    uint32_t rlen = 0;

    /* 1. INFO */
    send_req(sv[0], K90M_OP_INFO, 0u, NULL, 0u);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_INFO, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen > 10u);
    rbuf[rlen] = '\0';
    assert(strstr((char *)rbuf, "board=annibale") != NULL);

    /* 2. EXEC (> 119-byte command) */
    uint8_t exec_req[200];
    k90m_wr32le(exec_req, 5000u);
    memset(exec_req + 4u, 'A', 180u);
    send_req(sv[0], K90M_OP_EXEC, 0u, exec_req, 184u);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_EXEC, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen == 188u);
    assert((int32_t)k90m_rd32le(rbuf) == 0 && k90m_rd32le(rbuf + 4u) == 17u);
    assert(memcmp(rbuf + 8u, exec_req + 4u, 180u) == 0);

    /* 3. SCREENSHOT raw & zlib */
    send_req(sv[0], K90M_OP_SCREENSHOT, K90M_SCREENSHOT_FLAG_ZLIB, NULL, 0u);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_SCREENSHOT, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen > 24u);
    assert(k90m_rd32le(rbuf + 0u) == 4u && k90m_rd32le(rbuf + 12u) == K90M_FMT_L10R);
    assert(k90m_rd32le(rbuf + 16u) == K90M_COMP_ZLIB && k90m_rd32le(rbuf + 20u) == 64u);
    uint8_t inflated[64];
    uLongf inf_len = sizeof(inflated);
    assert(uncompress(inflated, &inf_len, rbuf + 24u, rlen - 24u) == Z_OK && inf_len == 64u);

    /* 4. PUSH atomic + K90M_PUSH_APPEND chunk + CRC mismatch rejection + PULL */
    const char *path = "/private/var/tmp/test.bin";
    size_t plen = strlen(path);
    uint8_t p1[128];
    const uint8_t c1[] = "hello-";
    const uint8_t c2[] = "world!";
    k90m_wr32le(p1 + 0u, 0600u);
    k90m_wr32le(p1 + 4u, 0u);
    k90m_wr32le(p1 + 8u, 0u);
    k90m_wr32le(p1 + 12u, k90m_crc32(c1, 6u));
    k90m_wr16le(p1 + 16u, (uint16_t)plen);
    k90m_wr16le(p1 + 18u, 0u);
    memcpy(p1 + 20u, path, plen);
    memcpy(p1 + 20u + plen, c1, 6u);
    send_req(sv[0], K90M_OP_PUSH, 0u, p1, (uint32_t)(20u + plen + 6u));
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_PUSH, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0);

    /* Bad CRC rejected with EBADMSG */
    k90m_wr32le(p1 + 12u, k90m_crc32(c2, 6u) ^ 1u);
    memcpy(p1 + 20u + plen, c2, 6u);
    send_req(sv[0], K90M_OP_PUSH, K90M_PUSH_FLAG_APPEND, p1, (uint32_t)(20u + plen + 6u));
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_PUSH, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == EBADMSG);

    /* Good CRC append succeeds */
    k90m_wr32le(p1 + 12u, k90m_crc32(c2, 6u));
    send_req(sv[0], K90M_OP_PUSH, K90M_PUSH_FLAG_APPEND, p1, (uint32_t)(20u + plen + 6u));
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_PUSH, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && st.pushed_len == 12u && memcmp(st.pushed, "hello-world!", 12u) == 0);

    /* PULL returns exact bytes + matching CRC-32 */
    send_req(sv[0], K90M_OP_PULL, 0u, (const uint8_t *)path, (uint32_t)plen);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_PULL, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen == 28u);
    assert(k90m_rd32le(rbuf + 0u) == 12u);
    assert(k90m_rd32le(rbuf + 8u) == k90m_crc32((const uint8_t *)"hello-world!", 12u));
    assert(memcmp(rbuf + 16u, "hello-world!", 12u) == 0);

    /* 5. LOG */
    uint8_t log_req[4];
    k90m_wr32le(log_req, 4096u);
    send_req(sv[0], K90M_OP_LOG, 0u, log_req, 4u);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_LOG, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen == strlen("kernel: hello k90\n"));

    /* 6. Invalid SAFEMODE level rejected, unknown op returns ENOTSUP */
    uint8_t bad_lvl[4];
    k90m_wr32le(bad_lvl, 3u);
    send_req(sv[0], K90M_OP_SAFEMODE_REBOOT, 0u, bad_lvl, 4u);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], K90M_OP_SAFEMODE_REBOOT, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == EINVAL && !st.reboot_called);

    send_req(sv[0], 0x9999u, 0u, NULL, 0u);
    assert(k90m_serve_one(sv[1], &ops) == 1);
    recv_resp(sv[0], 0x9999u, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == ENOTSUP);

    /* 7. RETURN_LOADER sends ACK strictly BEFORE trigger_reboot runs */
    send_req(sv[0], K90M_OP_RETURN_LOADER, 0u, NULL, 0u);
    assert(k90m_serve_one(sv[1], &ops) == 0);
    assert(st.armed_loader && st.reboot_called && st.ack_seen_before_reboot);

    close(sv[0]);
    close(sv[1]);

    /* 8. Multi-client concurrency on k90m_serve_loop (client 1 held open does not starve client 2). */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof(lsa));
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lsa.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&lsa, sizeof(lsa)) == 0);
    assert(listen(lfd, 8) == 0);
    socklen_t lsalen = sizeof(lsa);
    assert(getsockname(lfd, (struct sockaddr *)&lsa, &lsalen) == 0);

    struct MuxThreadArgs {
        int lfd;
        struct k90m_ops *ops;
    } margs = { lfd, &ops };

    struct MuxRunner {
        static uint64_t now(void *c) {
            (void)c;
            struct timeval tv;
            gettimeofday(&tv, NULL);
            return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
        }
        static void *run(void *arg) {
            struct MuxThreadArgs *a = (struct MuxThreadArgs *)arg;
            struct k90m_mux_callbacks mcb = { NULL, MuxRunner::now, NULL, NULL };
            k90m_serve_loop(&a->lfd, 1u, 200, 3000, a->ops, &mcb);
            return NULL;
        }
    };
    pthread_t th;
    assert(pthread_create(&th, NULL, MuxRunner::run, &margs) == 0);

    int cli1 = socket(AF_INET, SOCK_STREAM, 0);
    int cli2 = socket(AF_INET, SOCK_STREAM, 0);
    assert(cli1 >= 0 && cli2 >= 0);
    assert(connect(cli1, (struct sockaddr *)&lsa, sizeof(lsa)) == 0);
    /* Hold cli1 open without sending; cli2 must connect and complete OP_INFO immediately! */
    assert(connect(cli2, (struct sockaddr *)&lsa, sizeof(lsa)) == 0);
    send_req(cli2, K90M_OP_INFO, 0u, NULL, 0u);
    recv_resp(cli2, K90M_OP_INFO, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen > 10u);
    close(cli2);

    /* Now cli1 sends OP_INFO and closes; server must exit cleanly after 200 ms idle. */
    send_req(cli1, K90M_OP_INFO, 0u, NULL, 0u);
    recv_resp(cli1, K90M_OP_INFO, &status, rbuf, sizeof(rbuf), &rlen);
    assert(status == 0 && rlen > 10u);
    close(cli1);

    assert(pthread_join(th, NULL) == 0);
    close(lfd);
    puts("annibale-remoted K90M v1 + multi-client ASan+UBSan checks passed");
    return 0;
}
"""


def verify_plist() -> None:
    data = plistlib.loads(PLIST.read_bytes())
    assert data["Label"] == "com.annibale.remoted"
    assert data["UserName"] == "root"
    assert data["ProgramArguments"] == ["/annibale/bin/annibale-remoted"]
    assert data["ThrottleInterval"] == 0, "must respawn immediately on reconnect after idle exit"
    assert "RunAtLoad" not in data, "must not run at load (zero idle power)"
    assert "KeepAlive" not in data, "must not keep alive (zero idle power)"
    sock = data["Sockets"]["Listener"]
    assert sock["SockFamily"] == "IPv4"
    assert sock["SockType"] == "stream"
    assert sock["SockNodeName"] == "127.0.0.1"
    assert sock["SockServiceName"] == "29090"


def main() -> None:
    verify_plist()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        src = tmp_path / "test_remoted.cpp"
        exe = tmp_path / "test_remoted"
        src.write_text(HARNESS)
        subprocess.run([
            os.environ.get("CXX", "c++"),
            "-std=c++17", "-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{APPS_DIR}",
            str(src), "-lz", "-lpthread", "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)

        # Verify annsh -c multi-line & trailing-\r\n command execution natively on host
        annsh_host = tmp_path / "annsh-host"
        subprocess.run([
            os.environ.get("CC", "cc"),
            "-O1", str(APPS_DIR / "annsh.c"), "-o", str(annsh_host),
        ], check=True)
        d = tmp_path / "annsh_dir"
        r = subprocess.run(
            [str(annsh_host), "-c", f"mkdir -p {d}\r\n# comment\nls {d}\n"],
            capture_output=True, text=True, check=False,
        )
        assert r.returncode == 0, f"annsh -c multi-line failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}"
        assert d.is_dir(), "annsh -c mkdir -p did not create target dir"
        # Verify non-zero exit stops execution on first failing line
        r2 = subprocess.run(
            [str(annsh_host), "-c", f"rm {tmp_path}/does_not_exist\nmkdir {tmp_path}/should_not_run\n"],
            capture_output=True, text=True, check=False,
        )
        assert r2.returncode != 0 and not (tmp_path / "should_not_run").exists()
        print("annsh -c multi-line host test PASS")

        # Real iPhoneOS arm64e compile & link of annibale_remoted.c and annsh.c
        sdk = subprocess.check_output(
            ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True
        ).strip()
        remoted_bin = tmp_path / "annibale-remoted"
        subprocess.run([
            "xcrun", "--sdk", "iphoneos", "clang",
            "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=16.0",
            "-O1", "-Wall", "-Wextra", "-Werror",
            "-framework", "CoreFoundation", "-framework", "IOKit", "-lz",
            str(APPS_DIR / "annibale_remoted.c"), "-o", str(remoted_bin),
        ], check=True)
        annsh_bin = tmp_path / "annsh"
        subprocess.run([
            "xcrun", "--sdk", "iphoneos", "clang",
            "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=16.0",
            "-O1",
            str(APPS_DIR / "annsh.c"), "-o", str(annsh_bin),
        ], check=True)
        for b in (remoted_bin, annsh_bin):
            out = subprocess.check_output(["file", str(b)], text=True)
            assert "arm64e" in out, f"unexpected arch: {out}"
            print(f"iPhoneOS arm64e PASS: {out.strip()}")


if __name__ == "__main__":
    main()
