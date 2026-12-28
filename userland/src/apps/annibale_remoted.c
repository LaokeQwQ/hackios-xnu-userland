/*
 * annibale-remoted: Zero-idle-power launchd socket-activated Native USB (usbmux)
 * side-channel daemon for REDMI K90 (HackiOS).
 *
 * Security & power properties:
 *   - Activated strictly on demand by launchd Sockets (127.0.0.1:29090); exits
 *     within 2 seconds after the last client disconnects (zero idle process/timers).
 *   - Every accepted TCP connection is verified via kern.annibale.usbmux_peer_verify
 *     before reading a single byte: only in-kernel AppleUSBDeviceMux sockets
 *     (SOF1_IN_KERNEL_SOCKET, last_pid == 0, Native USB active) are accepted.
 *   - All EXEC commands run via `/annibale/bin/annsh -c <cmd>` with bounded timeout.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "annibale_remoted_proto.h"

extern char **environ;
extern int launch_activate_socket(const char *name, int **fds, size_t *cnt);
extern int reboot(int howto);
#ifndef RB_AUTOBOOT
#define RB_AUTOBOOT 0
#endif

#define REMOTED_IDLE_EXIT_MS         2000
#define REMOTED_CLIENT_IDLE_MS       5000
#define REMOTED_MAX_CLIENTS          8u
#define REMOTED_DEFAULT_EXEC_MS      30000u
#define REMOTED_MAX_EXEC_MS          300000u
#define REMOTED_MAX_EXEC_OUTPUT      (4u * 1024u * 1024u)
#define FB_SNAPSHOT_MAGIC            0x4630394bu /* 'K90F' */
#define FLIP_FOURCC_L10R             0x6c313072u /* 'l10r' */

struct remoted_peer_req {
	uint16_t local_port;
	uint16_t peer_port;
};

struct fb_snapshot_hdr {
	uint32_t magic;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t format;
	uint32_t byte_count;
};

struct remoted_ctx {
	int active_fd;
};

static uint64_t
now_ms(void)
{
	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) mach_timebase_info(&tb);
	return (mach_absolute_time() * tb.numer / tb.denom) / 1000000ULL;
}

static bool
verify_usbmux_peer(int cfd)
{
	struct sockaddr_in local_sa, peer_sa;
	socklen_t llen = sizeof(local_sa), plen = sizeof(peer_sa);
	if (getsockname(cfd, (struct sockaddr *)&local_sa, &llen) != 0 ||
	    getpeername(cfd, (struct sockaddr *)&peer_sa, &plen) != 0) {
		return false;
	}
	if (local_sa.sin_family != AF_INET || peer_sa.sin_family != AF_INET) {
		return false;
	}
	uint32_t lo = htonl(INADDR_LOOPBACK);
	if (local_sa.sin_addr.s_addr != lo || peer_sa.sin_addr.s_addr != lo) {
		return false;
	}

	struct remoted_peer_req preq = {
		.local_port = ntohs(local_sa.sin_port),
		.peer_port = ntohs(peer_sa.sin_port),
	};
	int32_t trusted = 0;
	size_t tlen = sizeof(trusted);
	if (sysctlbyname("kern.annibale.usbmux_peer_verify", &trusted, &tlen,
	    &preq, sizeof(preq)) != 0) {
		return false;
	}
	return tlen == sizeof(trusted) && trusted == 1;
}

static int
remoted_op_info(void *vctx, struct k90m_buf *out)
{
	(void)vctx;
	char osver[64] = "unknown";
	size_t osver_len = sizeof(osver) - 1u;
	if (sysctlbyname("kern.osversion", osver, &osver_len, NULL, 0) == 0) {
		osver[osver_len] = '\0';
	}

	char bootargs[512] = "";
	size_t balen = sizeof(bootargs) - 1u;
	int usb_on = 0;
	if (sysctlbyname("kern.bootargs", bootargs, &balen, NULL, 0) == 0) {
		bootargs[balen] = '\0';
		char *p = bootargs;
		while (*p != '\0') {
			while (*p == ' ' || *p == '\t') p++;
			char *s = p;
			while (*p != '\0' && *p != ' ' && *p != '\t') p++;
			size_t n = (size_t)(p - s);
			if (n == 14u && memcmp(s, "annibale_usb=1", 14u) == 0) usb_on = 1;
			else if (n == 14u && memcmp(s, "annibale_usb=0", 14u) == 0) usb_on = 0;
		}
	}

	struct fb_snapshot_hdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	size_t hlen = sizeof(hdr);
	char screen[96] = "0 0 0 bgra";
	if (sysctlbyname("kern.annibale.fb_snapshot", &hdr, &hlen, NULL, 0) == 0 &&
	    hlen == sizeof(hdr) && hdr.magic == FB_SNAPSHOT_MAGIC) {
		snprintf(screen, sizeof(screen), "%u %u %u %s",
		    hdr.width, hdr.height, hdr.stride,
		    hdr.format == FLIP_FOURCC_L10R ? "l10r" : "bgra");
	}

	struct timeval bt, now;
	size_t btlen = sizeof(bt);
	long long up = 0;
	if (sysctlbyname("kern.boottime", &bt, &btlen, NULL, 0) == 0 &&
	    gettimeofday(&now, NULL) == 0 && now.tv_sec >= bt.tv_sec) {
		up = (long long)(now.tv_sec - bt.tv_sec);
	}

	char text[512];
	int n = snprintf(text, sizeof(text),
	    "board=annibale\nosversion=%s\nprotocol=%u\nscreen=%s\nannibale_usb=%d\nuptime_s=%lld\n",
	    osver, K90M_VERSION, screen, usb_on, up);
	if (n <= 0 || (size_t)n >= sizeof(text)) return EOVERFLOW;
	out->data = (uint8_t *)malloc((size_t)n);
	if (out->data == NULL) return ENOMEM;
	memcpy(out->data, text, (size_t)n);
	out->len = (size_t)n;
	return 0;
}

static int
remoted_op_exec(void *vctx, uint32_t timeout_ms, const char *cmd, size_t cmd_len,
    int32_t *exit_code, uint32_t *elapsed_ms, struct k90m_buf *output)
{
	(void)vctx;
	if (cmd == NULL || cmd_len == 0u || cmd_len > 65536u) return EINVAL;
	if (timeout_ms == 0u) timeout_ms = REMOTED_DEFAULT_EXEC_MS;
	if (timeout_ms > REMOTED_MAX_EXEC_MS) timeout_ms = REMOTED_MAX_EXEC_MS;

	char *cmd_z = (char *)malloc(cmd_len + 1u);
	if (cmd_z == NULL) return ENOMEM;
	memcpy(cmd_z, cmd, cmd_len);
	cmd_z[cmd_len] = '\0';

	int pfd[2];
	if (pipe(pfd) != 0) {
		int e = errno;
		free(cmd_z);
		return e;
	}

	char lim_env[32];
	uint32_t lim_sec = (timeout_ms + 999u) / 1000u;
	if (lim_sec < 1u) lim_sec = 1u;
	snprintf(lim_env, sizeof(lim_env), "ANNSH_TIMEOUT_SEC=%u", lim_sec);

	size_t env_cnt = 0u;
	while (environ != NULL && environ[env_cnt] != NULL) env_cnt++;
	char **child_env = (char **)calloc(env_cnt + 2u, sizeof(char *));
	if (child_env == NULL) {
		close(pfd[0]); close(pfd[1]); free(cmd_z);
		return ENOMEM;
	}
	for (size_t i = 0u; i < env_cnt; i++) child_env[i] = environ[i];
	child_env[env_cnt] = lim_env;

	posix_spawn_file_actions_t fa;
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&fa, pfd[1], 1);
	posix_spawn_file_actions_adddup2(&fa, pfd[1], 2);
	posix_spawn_file_actions_addclose(&fa, pfd[0]);
	posix_spawn_file_actions_addclose(&fa, pfd[1]);

	posix_spawnattr_t attr;
	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
	posix_spawnattr_setpgroup(&attr, 0);

	char *argv[4] = { (char *)"/annibale/bin/annsh", (char *)"-c", cmd_z, NULL };
	pid_t pid = -1;
	uint64_t t0 = now_ms();
	int serr = posix_spawn(&pid, argv[0], &fa, &attr, argv, child_env);
	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&fa);
	free(child_env);
	free(cmd_z);
	close(pfd[1]);
	if (serr != 0) {
		close(pfd[0]);
		return serr;
	}

	size_t cap = 4096u, used = 0u;
	uint8_t *buf = (uint8_t *)malloc(cap);
	if (buf == NULL) {
		kill(-pid, SIGKILL);
		waitpid(pid, NULL, 0);
		close(pfd[0]);
		return ENOMEM;
	}

	uint64_t deadline = t0 + timeout_ms;
	bool timed_out = false;
	for (;;) {
		uint64_t cur = now_ms();
		if (cur >= deadline) {
			timed_out = true;
			kill(-pid, SIGKILL);
			kill(pid, SIGKILL);
			break;
		}
		int wait_ms = (int)(deadline - cur);
		if (wait_ms > 200) wait_ms = 200;
		struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
		int pr = poll(&pf, 1, wait_ms);
		if (pr < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (pr == 0) {
			continue;
		}
		uint8_t chunk[4096];
		ssize_t n = read(pfd[0], chunk, sizeof(chunk));
		if (n <= 0) break;
		if (used < REMOTED_MAX_EXEC_OUTPUT) {
			size_t take = (size_t)n;
			if (used + take > REMOTED_MAX_EXEC_OUTPUT) {
				take = REMOTED_MAX_EXEC_OUTPUT - used;
			}
			if (used + take > cap) {
				size_t ncap = cap * 2u;
				while (ncap < used + take) ncap *= 2u;
				if (ncap > REMOTED_MAX_EXEC_OUTPUT) ncap = REMOTED_MAX_EXEC_OUTPUT;
				uint8_t *nb = (uint8_t *)realloc(buf, ncap);
				if (nb != NULL) {
					buf = nb;
					cap = ncap;
				} else {
					take = cap - used;
				}
			}
			if (take > 0u) {
				memcpy(buf + used, chunk, take);
				used += take;
			}
		}
	}
	close(pfd[0]);

	int wstatus = 0;
	while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
	*elapsed_ms = (uint32_t)(now_ms() - t0);
	if (timed_out) {
		*exit_code = 124;
	} else if (WIFEXITED(wstatus)) {
		*exit_code = WEXITSTATUS(wstatus);
	} else if (WIFSIGNALED(wstatus)) {
		*exit_code = 128 + WTERMSIG(wstatus);
	} else {
		*exit_code = -1;
	}
	output->data = buf;
	output->len = used;
	return 0;
}

static int
remoted_op_screenshot(void *vctx, bool want_zlib,
    uint32_t *w, uint32_t *h, uint32_t *stride, uint32_t *fmt,
    uint32_t *comp, uint32_t *raw_len, struct k90m_buf *pixels)
{
	(void)vctx;
	size_t need = 0u;
	if (sysctlbyname("kern.annibale.fb_snapshot", NULL, &need, NULL, 0) != 0) {
		return errno ? errno : EAGAIN;
	}
	if (need <= sizeof(struct fb_snapshot_hdr) || need > (33u * 1024u * 1024u)) {
		return EAGAIN;
	}
	uint8_t *raw = (uint8_t *)malloc(need);
	if (raw == NULL) return ENOMEM;
	size_t got = need;
	if (sysctlbyname("kern.annibale.fb_snapshot", raw, &got, NULL, 0) != 0) {
		int e = errno ? errno : EAGAIN;
		free(raw);
		return e;
	}
	if (got < sizeof(struct fb_snapshot_hdr)) {
		free(raw);
		return EIO;
	}
	struct fb_snapshot_hdr hdr;
	memcpy(&hdr, raw, sizeof(hdr));
	if (hdr.magic != FB_SNAPSHOT_MAGIC || got < sizeof(hdr) + (size_t)hdr.byte_count) {
		free(raw);
		return EIO;
	}
	*w = hdr.width;
	*h = hdr.height;
	*stride = hdr.stride;
	*fmt = (hdr.format == FLIP_FOURCC_L10R) ? K90M_FMT_L10R : K90M_FMT_BGRA;
	*raw_len = hdr.byte_count;

	const uint8_t *src_px = raw + sizeof(hdr);
	if (want_zlib) {
		uLongf zcap = compressBound((uLong)hdr.byte_count);
		uint8_t *zbuf = (uint8_t *)malloc((size_t)zcap);
		if (zbuf != NULL &&
		    compress2(zbuf, &zcap, src_px, (uLong)hdr.byte_count, Z_BEST_SPEED) == Z_OK) {
			free(raw);
			*comp = K90M_COMP_ZLIB;
			pixels->data = zbuf;
			pixels->len = (size_t)zcap;
			return 0;
		}
		free(zbuf);
	}
	uint8_t *out_px = (uint8_t *)malloc((size_t)hdr.byte_count);
	if (out_px == NULL) {
		free(raw);
		return ENOMEM;
	}
	memcpy(out_px, src_px, (size_t)hdr.byte_count);
	free(raw);
	*comp = K90M_COMP_RAW;
	pixels->data = out_px;
	pixels->len = (size_t)hdr.byte_count;
	return 0;
}

static int
remoted_op_push(void *vctx, bool append, const char *path,
    uint32_t mode, uint32_t uid, uint32_t gid,
    const uint8_t *data, size_t len)
{
	(void)vctx;
	if (append) {
		int fd = open(path, O_WRONLY | O_APPEND);
		if (fd < 0) return errno;
		int werr = (len > 0u) ? k90m_write_exact(fd, data, len) : 0;
		if (werr == 0 && fsync(fd) != 0) werr = errno;
		close(fd);
		return werr;
	}

	char tmp_path[1100];
	int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.k90tmp.%d", path, (int)getpid());
	if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return ENAMETOOLONG;

	mode_t fmode = (mode != 0u) ? (mode_t)(mode & 07777u) : 0644;
	int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, fmode);
	if (fd < 0) return errno;
	int werr = (len > 0u) ? k90m_write_exact(fd, data, len) : 0;
	if (werr == 0 && mode != 0u && fchmod(fd, fmode) != 0) werr = errno;
	if (werr == 0 && (uid != 0xffffffffu || gid != 0xffffffffu)) {
		(void)fchown(fd, uid == 0xffffffffu ? (uid_t)-1 : (uid_t)uid,
		    gid == 0xffffffffu ? (gid_t)-1 : (gid_t)gid);
	}
	if (werr == 0 && fsync(fd) != 0) werr = errno;
	close(fd);
	if (werr != 0) {
		unlink(tmp_path);
		return werr;
	}
	if (rename(tmp_path, path) != 0) {
		int e = errno;
		unlink(tmp_path);
		return e;
	}
	return 0;
}

static int
remoted_op_pull(void *vctx, const char *path, struct k90m_buf *out)
{
	(void)vctx;
	int fd = open(path, O_RDONLY);
	if (fd < 0) return errno;
	struct stat st;
	if (fstat(fd, &st) != 0) {
		int e = errno;
		close(fd);
		return e;
	}
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		return EINVAL;
	}
	if (st.st_size < 0 || (uint64_t)st.st_size > K90M_MAX_PULL_PAYLOAD) {
		close(fd);
		return EFBIG;
	}
	size_t sz = (size_t)st.st_size;
	uint8_t *buf = (uint8_t *)malloc(sz > 0u ? sz : 1u);
	if (buf == NULL) {
		close(fd);
		return ENOMEM;
	}
	if (sz > 0u && k90m_read_exact(fd, buf, sz) != -1) {
		free(buf);
		close(fd);
		return EIO;
	}
	close(fd);
	out->data = buf;
	out->len = sz;
	return 0;
}

static int
remoted_op_log(void *vctx, uint32_t max_bytes, struct k90m_buf *out)
{
	(void)vctx;
	if (max_bytes == 0u || max_bytes > 256u * 1024u) {
		max_bytes = 256u * 1024u;
	}
	uint8_t *buf = (uint8_t *)malloc(max_bytes);
	if (buf == NULL) return ENOMEM;
	size_t got = max_bytes;
	if (sysctlbyname("kern.annibale.live_log", buf, &got, NULL, 0) != 0) {
		int e = errno ? errno : EIO;
		free(buf);
		return e;
	}
	out->data = buf;
	out->len = got;
	return 0;
}

static int
remoted_op_arm_return_loader(void *vctx)
{
	(void)vctx;
	int one = 1;
	if (sysctlbyname("kern.annibale.fastboot_next", NULL, NULL, &one, sizeof(one)) != 0) {
		return errno ? errno : EIO;
	}
	sync();
	return 0;
}

static int
remoted_op_arm_safemode_reboot(void *vctx, uint32_t level)
{
	(void)vctx;
	typedef kern_return_t (*SetCFPropFn)(io_registry_entry_t, CFStringRef, CFTypeRef);
	static SetCFPropFn set_cf_prop;
	if (set_cf_prop == NULL) {
		*(void **)&set_cf_prop = dlsym(RTLD_DEFAULT, "IORegistryEntrySetCFProperty");
		if (set_cf_prop == NULL) return ENOTSUP;
	}
	io_registry_entry_t opts = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/options");
	if (opts == IO_OBJECT_NULL) return ENODEV;
	CFStringRef val = (level == 2u) ? CFSTR("2") : CFSTR("1");
	kern_return_t kr = set_cf_prop(opts, CFSTR("annibale-safemode"), val);
	if (kr == KERN_SUCCESS) {
		kr = set_cf_prop(opts, CFSTR("IONVRAM-SYNCNOW-PROPERTY"),
		    CFSTR("annibale-safemode"));
	}
	IOObjectRelease(opts);
	if (kr != KERN_SUCCESS) return EIO;
	sync();
	return 0;
}

static void
remoted_trigger_reboot(void *vctx)
{
	struct remoted_ctx *ctx = (struct remoted_ctx *)vctx;
	if (ctx != NULL && ctx->active_fd >= 0) {
		(void)shutdown(ctx->active_fd, SHUT_WR);
		usleep(120000);
	}
	sync();
	(void)reboot(RB_AUTOBOOT);
}

static uint64_t
mux_now_ms(void *vctx)
{
	(void)vctx;
	return now_ms();
}

static bool
mux_accept_peer(void *vctx, int cfd)
{
	(void)vctx;
	if (!verify_usbmux_peer(cfd)) {
		return false;
	}
	int one = 1;
	(void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	struct timeval tv = { .tv_sec = REMOTED_CLIENT_IDLE_MS / 1000, .tv_usec = 0 };
	(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return true;
}

static void
mux_set_active_fd(void *vctx, int cfd)
{
	struct remoted_ctx *ctx = (struct remoted_ctx *)vctx;
	if (ctx != NULL) {
		ctx->active_fd = cfd;
	}
}

int
main(void)
{
	signal(SIGPIPE, SIG_IGN);

	int *fds = NULL;
	size_t nfds = 0u;
	if (launch_activate_socket("Listener", &fds, &nfds) != 0 || nfds == 0u || fds == NULL) {
		return 1;
	}

	struct remoted_ctx ctx = { .active_fd = -1 };
	struct k90m_ops ops = {
		.ctx = &ctx,
		.op_info = remoted_op_info,
		.op_exec = remoted_op_exec,
		.op_screenshot = remoted_op_screenshot,
		.op_push = remoted_op_push,
		.op_pull = remoted_op_pull,
		.op_log = remoted_op_log,
		.op_arm_return_loader = remoted_op_arm_return_loader,
		.op_arm_safemode_reboot = remoted_op_arm_safemode_reboot,
		.trigger_reboot = remoted_trigger_reboot,
	};
	struct k90m_mux_callbacks mcb = {
		.ctx = &ctx,
		.now_ms = mux_now_ms,
		.accept_peer = mux_accept_peer,
		.set_active_fd = mux_set_active_fd,
	};

	k90m_serve_loop(fds, nfds, REMOTED_IDLE_EXIT_MS, REMOTED_CLIENT_IDLE_MS, &ops, &mcb);

	for (size_t i = 0u; i < nfds; i++) close(fds[i]);
	free(fds);
	return 0;
}
