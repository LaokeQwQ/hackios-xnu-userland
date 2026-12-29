#include "annibale_mtpd.h"
#include "annibale_mtpd_fs.inc"
#include "annibale_mtpd_ops.inc"
#include "annibale_mtpd_props.inc"

/* ---- Strict 0 Hz Idle kqueue DCIM/Downloads Watcher (Darwin Production) ---- */
#if defined(__APPLE__) && !defined(ANNMTPD_HOST_TEST)
static void mtpd_watcher_kick(struct mtpd_ctx *ctx)
{
	if (!ctx || ctx->kq_fd < 0) return;
	struct kevent kev;
	EV_SET(&kev, 1u, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
	(void)kevent(ctx->kq_fd, &kev, 1, NULL, 0, NULL);
}

static void mtpd_watch_close_fds(int *fds, uint32_t *cnt)
{
	for (uint32_t i = 0u; i < *cnt; ++i) {
		if (fds[i] >= 0) close(fds[i]);
	}
	*cnt = 0u;
}

static void mtpd_watch_add_dir(int kq, int *fds, uint32_t *cnt, const char *path)
{
	if (*cnt >= MTP_WATCH_MAX_DIRS || !path || path[0] != '/') return;
	int fd = open(path, O_EVTONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return;
	struct kevent kev;
	EV_SET(&kev, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	       NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME | NOTE_ATTRIB, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0) {
		close(fd);
		return;
	}
	fds[(*cnt)++] = fd;
}

static void mtpd_watch_refresh_dirs(struct mtpd_ctx *ctx, int kq, int *fds, uint32_t *cnt)
{
	char dirs[MTP_WATCH_MAX_DIRS][PATH_MAX];
	uint32_t ndirs = 0u;

	mtpd_watch_close_fds(fds, cnt);
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return;
	}
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES && ndirs < MTP_WATCH_MAX_DIRS; ++i) {
		if (ctx->storages[i].root_ready) {
			snprintf(dirs[ndirs++], PATH_MAX, "%.*s",
			         (int)(PATH_MAX - 1u), ctx->storages[i].root_real);
		}
	}
	for (uint32_t i = 0u; i < ctx->obj_count && ndirs < MTP_WATCH_MAX_DIRS; ++i) {
		const struct mtpd_obj *o = &ctx->objs[i];
		if (!o->deleted && o->is_dir && o->full_path) {
			snprintf(dirs[ndirs++], PATH_MAX, "%.*s", (int)(PATH_MAX - 1u), o->full_path);
		}
	}
	mtpd_unlock(ctx);

	for (uint32_t i = 0u; i < ndirs; ++i) {
		mtpd_watch_add_dir(kq, fds, cnt, dirs[i]);
	}
}

static void *mtpd_watcher_main(void *arg)
{
	struct mtpd_ctx *ctx = (struct mtpd_ctx *)arg;
	int fds[MTP_WATCH_MAX_DIRS];
	uint32_t fd_cnt = 0u;
	struct kevent evs[8];

	while (!__atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) {
		/* Block with NULL timeout: strictly 0.0 Hz CPU/wakeups while idle! */
		int n = kevent(ctx->kq_fd, NULL, 0, evs, 8, NULL);
		if (n < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (__atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) break;

		bool saw_vnode = false;
		bool saw_user = false;
		for (int i = 0; i < n; ++i) {
			if (evs[i].filter == EVFILT_VNODE) saw_vnode = true;
			if (evs[i].filter == EVFILT_USER) saw_user = true;
		}
		if (saw_vnode) {
			/* Coalesce multi-write photo capture bursts (150 ms) before returning to 0 Hz sleep. */
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 150000000L };
			for (int k = 0; k < 4; ++k) {
				int m = kevent(ctx->kq_fd, NULL, 0, evs, 8, &ts);
				if (m <= 0 || __atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) break;
			}
			if (!__atomic_load_n(&ctx->watch_stop, __ATOMIC_ACQUIRE)) {
				(void)mtpd_rescan_and_notify(ctx, 0xFFFFFFFFu);
				mtpd_watch_refresh_dirs(ctx, ctx->kq_fd, fds, &fd_cnt);
			}
		} else if (saw_user) {
			mtpd_watch_refresh_dirs(ctx, ctx->kq_fd, fds, &fd_cnt);
		}
	}
	mtpd_watch_close_fds(fds, &fd_cnt);
	return NULL;
}

static void mtpd_watcher_start(struct mtpd_ctx *ctx)
{
	if (!ctx || ctx->watch_started) return;
	ctx->kq_fd = kqueue();
	if (ctx->kq_fd < 0) return;
	(void)fcntl(ctx->kq_fd, F_SETFD, FD_CLOEXEC);
	struct kevent kev;
	EV_SET(&kev, 1u, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
	if (kevent(ctx->kq_fd, &kev, 1, NULL, 0, NULL) != 0) {
		close(ctx->kq_fd);
		ctx->kq_fd = -1;
		return;
	}
	__atomic_store_n(&ctx->watch_stop, 0u, __ATOMIC_RELEASE);
	if (pthread_create(&ctx->watch_thread, NULL, mtpd_watcher_main, ctx) == 0) {
		ctx->watch_started = 1u;
	} else {
		close(ctx->kq_fd);
		ctx->kq_fd = -1;
	}
}

static void mtpd_watcher_stop(struct mtpd_ctx *ctx)
{
	if (!ctx) return;
	if (ctx->watch_started) {
		__atomic_store_n(&ctx->watch_stop, 1u, __ATOMIC_RELEASE);
		mtpd_watcher_kick(ctx);
		(void)pthread_join(ctx->watch_thread, NULL);
		ctx->watch_started = 0u;
	}
	if (ctx->kq_fd >= 0) {
		close(ctx->kq_fd);
		ctx->kq_fd = -1;
	}
}
#else
static void mtpd_watcher_kick(struct mtpd_ctx *ctx) { (void)ctx; }
#endif

/* ---- Main Single-Command Dispatcher (Event-Driven, Host-Testable) ---- */
static void mtpd_sync_startup_status(struct mtpd_ctx *ctx)
{
	/* Non-destructive startup sync: refresh current USB MPS (512/1024B) without flushing
	 * any cold-boot OpenSession(16B)/GetDeviceInfo(12B) already queued in /dev/annibale-mtp
	 * by Windows 11 WpdMtp.dll before launchd spawned annibale_mtpd. Stale partial bytes from
	 * any SIGKILL'd prior instance are already flushed by kernel annibale_mtp_close(). */
	if (!ctx) return;
	(void)mtpd_current_mps(ctx);
}

static int mtpd_init_ctx_ex(struct mtpd_ctx *ctx, const struct mtpd_transport *io,
                            const char *mobile_root, const char *dcim_root,
                            const char *dl_root, const char *files_root,
                            const char *appgroup_scan_root, const char *friendly_name)
{
	if (!ctx || !io || !io->read_fn || !io->write_fn) return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
#if defined(__APPLE__) && !defined(ANNMTPD_HOST_TEST)
	ctx->kq_fd = -1;
#endif
	if (pthread_mutex_init(&ctx->lock, NULL) != 0) return -ENOMEM;
	ctx->lock_init = 1u;
	ctx->io = *io;
	ctx->max_packet = 512u;
	snprintf(ctx->friendly_name, sizeof(ctx->friendly_name), "%s",
	         (friendly_name && friendly_name[0]) ? friendly_name : "Redmi K90 (iOS)");
	snprintf(ctx->serial_str, sizeof(ctx->serial_str), "K90IOS000001");

	if (appgroup_scan_root && appgroup_scan_root[0] == '/') {
		snprintf(ctx->appgroup_scan_root, sizeof(ctx->appgroup_scan_root), "%.*s",
		         (int)(sizeof(ctx->appgroup_scan_root) - 1u), appgroup_scan_root);
	}

	ctx->storages[0].id = MTP_STORAGE_MOBILE;
	ctx->storages[0].auto_create_root = 0u;
	if (mobile_root == NULL) {
		snprintf(ctx->storages[0].root_cfg, sizeof(ctx->storages[0].root_cfg),
		         "/private/var/mobile");
	} else if (mobile_root[0] == '/') {
		snprintf(ctx->storages[0].root_cfg, sizeof(ctx->storages[0].root_cfg), "%.*s",
		         (int)(sizeof(ctx->storages[0].root_cfg) - 1u), mobile_root);
	}
	snprintf(ctx->storages[0].desc, sizeof(ctx->storages[0].desc), "Mobile (/private/var/mobile)");
	snprintf(ctx->storages[0].label, sizeof(ctx->storages[0].label), "Mobile");

	ctx->storages[1].id = MTP_STORAGE_DCIM;
	ctx->storages[1].auto_create_root = 1u;
	snprintf(ctx->storages[1].root_cfg, sizeof(ctx->storages[1].root_cfg), "%s",
	         dcim_root ? dcim_root : "/private/var/mobile/Media/DCIM");
	snprintf(ctx->storages[1].desc, sizeof(ctx->storages[1].desc), "DCIM (Photos)");
	snprintf(ctx->storages[1].label, sizeof(ctx->storages[1].label), "DCIM");

	ctx->storages[2].id = MTP_STORAGE_DOWNLOADS;
	ctx->storages[2].auto_create_root = 1u;
	snprintf(ctx->storages[2].root_cfg, sizeof(ctx->storages[2].root_cfg), "%s",
	         dl_root ? dl_root : "/private/var/mobile/Media/Downloads");
	snprintf(ctx->storages[2].desc, sizeof(ctx->storages[2].desc), "Downloads");
	snprintf(ctx->storages[2].label, sizeof(ctx->storages[2].label), "Downloads");

	ctx->storages[3].id = MTP_STORAGE_FILES;
	if (files_root && files_root[0] == '/') {
		ctx->storages[3].auto_create_root = 1u;
		snprintf(ctx->storages[3].root_cfg, sizeof(ctx->storages[3].root_cfg), "%.*s",
		         (int)(sizeof(ctx->storages[3].root_cfg) - 1u), files_root);
	} else {
		ctx->storages[3].auto_create_root = 0u;
	}
	snprintf(ctx->storages[3].desc, sizeof(ctx->storages[3].desc), "Files (On My iPhone)");
	snprintf(ctx->storages[3].label, sizeof(ctx->storages[3].label), "Files");

	mtpd_refresh_storage_roots(ctx);
	mtpd_cleanup_stale_temps(ctx);
	mtpd_sync_startup_status(ctx);
	return 0;
}

static __attribute__((unused)) int mtpd_init_ctx(struct mtpd_ctx *ctx, const struct mtpd_transport *io,
                         const char *dcim_root, const char *dl_root,
                         const char *friendly_name)
{
	return mtpd_init_ctx_ex(ctx, io, NULL, dcim_root, dl_root, NULL, NULL, friendly_name);
}

static void mtpd_destroy_ctx(struct mtpd_ctx *ctx)
{
	if (!ctx) return;
#if defined(__APPLE__) && !defined(ANNMTPD_HOST_TEST)
	mtpd_watcher_stop(ctx);
#endif
	mtpd_reset_session(ctx);
	if (ctx->lock_init) {
		(void)pthread_mutex_destroy(&ctx->lock);
		ctx->lock_init = 0u;
	}
}

static void mtpd_handle_transport_drop(struct mtpd_ctx *ctx, int rc)
{
	if (rc == -ECONNRESET || rc == -EPIPE || rc == -ETIMEDOUT) {
		if (rc == -ETIMEDOUT && ctx->io.flush_fn) {
			(void)ctx->io.flush_fn(ctx->io.ctx);
		}
		mtpd_reset_session(ctx);
	}
}

static int mtpd_step(struct mtpd_ctx *ctx)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint8_t pbuf[20];
	uint32_t params[5] = { 0u, 0u, 0u, 0u, 0u };
	uint32_t len, txid, nparams = 0u;
	uint16_t type, code;
	int rc;

	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) {
		mtpd_handle_transport_drop(ctx, rc);
		return rc;
	}
	len = rd_le32(hdr + 0u);
	type = rd_le16(hdr + 4u);
	code = rd_le16(hdr + 6u);
	txid = rd_le32(hdr + 8u);

	if (type != MTP_CONTAINER_CMD || len < MTP_HDR_BYTES || len > MTP_MAX_CMD_BYTES ||
	    ((len - MTP_HDR_BYTES) & 3u) != 0u) {
		/* Malformed command container: flush residual bytes & report GeneralError cleanly. */
		if (ctx->io.flush_fn) (void)ctx->io.flush_fn(ctx->io.ctx);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	nparams = (len - MTP_HDR_BYTES) / 4u;
	if (nparams > 0u) {
		rc = mtpd_read_exact(ctx, pbuf, nparams * 4u);
		if (rc < 0) {
			mtpd_handle_transport_drop(ctx, rc);
			return rc;
		}
		for (uint32_t i = 0u; i < nparams; ++i) {
			params[i] = rd_le32(pbuf + i * 4u);
		}
	}

	switch (code) {
	case MTP_OP_GET_DEVICE_INFO:
		rc = handle_get_device_info(ctx, txid);
		break;
	case MTP_OP_OPEN_SESSION:
		if (nparams < 1u || params[0] == 0u) {
			rc = mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
		} else {
			uint32_t cur = 0u;
			bool already = false;
			mtpd_lock(ctx);
			if (ctx->session_open) {
				already = true;
				cur = ctx->session_id;
			} else {
				mtpd_free_objects(ctx);
				ctx->session_open = 1u;
				ctx->session_id = params[0];
			}
			mtpd_unlock(ctx);
			if (already) {
				rc = mtpd_send_response(ctx, MTP_RESP_SESSION_ALREADY_OPEN, txid, 1u, &cur);
			} else {
				mtpd_watcher_kick(ctx);
				rc = mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
			}
		}
		break;
	case MTP_OP_CLOSE_SESSION: {
		mtpd_lock(ctx);
		uint8_t was_open = ctx->session_open;
		if (was_open) mtpd_reset_session_locked(ctx);
		mtpd_unlock(ctx);
		if (!was_open) {
			rc = mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
		} else {
			mtpd_watcher_kick(ctx);
			rc = mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
		}
		break;
	}
	case MTP_OP_RESET_DEVICE:
		mtpd_reset_session(ctx);
		rc = mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
		break;
	case MTP_OP_GET_STORAGE_IDS:
		rc = handle_get_storage_ids(ctx, txid);
		break;
	case MTP_OP_GET_STORAGE_INFO:
		rc = handle_get_storage_info(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_NUM_OBJECTS:
	case MTP_OP_GET_OBJECT_HANDLES:
		rc = handle_get_num_or_handles(ctx, code, txid, nparams, params);
		break;
	case MTP_OP_GET_OBJECT_INFO:
		rc = handle_get_object_info(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_OBJECT:
		rc = handle_get_object_range(ctx, code, txid, nparams >= 1u ? params[0] : 0u,
		                             0u, 0u, false);
		break;
	case MTP_OP_GET_PARTIAL_OBJECT:
		rc = handle_get_object_range(ctx, code, txid,
		                             nparams >= 1u ? params[0] : 0u,
		                             nparams >= 2u ? (uint64_t)params[1] : 0u,
		                             nparams >= 3u ? (uint64_t)params[2] : 0u,
		                             true);
		break;
	case MTP_OP_GET_PARTIAL_OBJECT_64: {
		uint64_t off64 = (nparams >= 3u)
		                     ? ((uint64_t)params[1] | ((uint64_t)params[2] << 32))
		                     : (nparams >= 2u ? (uint64_t)params[1] : 0u);
		uint64_t req64 = nparams >= 4u ? (uint64_t)params[3] : 0u;
		rc = handle_get_object_range(ctx, code, txid,
		                             nparams >= 1u ? params[0] : 0u,
		                             off64, req64, true);
		break;
	}
	case MTP_OP_GET_THUMB:
		rc = handle_get_thumb(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_DELETE_OBJECT:
		rc = handle_delete_object(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_SEND_OBJECT_INFO:
		rc = handle_send_object_info(ctx, txid, nparams, params);
		break;
	case MTP_OP_SEND_OBJECT:
		rc = handle_send_object(ctx, txid);
		break;
	case MTP_OP_GET_DEVICE_PROP_DESC:
	case MTP_OP_GET_DEVICE_PROP_VALUE:
		rc = handle_get_device_prop(ctx, code, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_OBJ_PROPS_SUPPORTED:
		rc = handle_get_obj_props_supported(ctx, txid);
		break;
	case MTP_OP_GET_OBJ_PROP_DESC:
		rc = handle_get_obj_prop_desc(ctx, txid, nparams >= 1u ? params[0] : 0u);
		break;
	case MTP_OP_GET_OBJ_PROP_VALUE:
		rc = handle_get_obj_prop_value(ctx, txid,
		                               nparams >= 1u ? params[0] : 0u,
		                               nparams >= 2u ? params[1] : 0u);
		break;
	case MTP_OP_SET_OBJ_PROP_VALUE:
		rc = handle_set_obj_prop_value(ctx, txid,
		                               nparams >= 1u ? params[0] : 0u,
		                               nparams >= 2u ? params[1] : 0u);
		break;
	case MTP_OP_GET_OBJ_PROP_LIST:
		rc = handle_get_obj_prop_list(ctx, txid, nparams, params);
		break;
	default:
		rc = mtpd_send_response(ctx, MTP_RESP_OP_NOT_SUPPORTED, txid, 0u, NULL);
		break;
	}

	mtpd_handle_transport_drop(ctx, rc);
	return rc;
}

#ifndef ANNMTPD_HOST_TEST

/* ---- Production POSIX /dev/annibale-mtp Backend & Daemon Main ---- */
static volatile sig_atomic_t g_stop_requested = 0;

static void on_stop_signal(int sig)
{
	(void)sig;
	g_stop_requested = 1;
}

struct dev_io_ctx {
	int fd;
};

static ssize_t dev_read(void *vctx, void *buf, size_t len)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	return read(dc->fd, buf, len);
}

static ssize_t dev_write(void *vctx, const void *buf, size_t len)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	return write(dc->fd, buf, len);
}

static int dev_tx_sync(void *vctx, uint32_t send_zlp, uint32_t timeout_ms)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	struct annibale_mtp_tx_sync_req req = { .send_zlp = send_zlp, .timeout_ms = timeout_ms };
	if (ioctl(dc->fd, ANNMTP_IOC_TX_SYNC, &req) < 0) {
		return -errno;
	}
	return 0;
}

static int dev_flush(void *vctx)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	if (ioctl(dc->fd, ANNMTP_IOC_FLUSH) < 0) {
		return -errno;
	}
	return 0;
}

static int dev_get_status(void *vctx, struct annibale_mtp_status *out)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	if (!dc || dc->fd < 0) return -ENODEV;
	if (ioctl(dc->fd, ANNMTP_IOC_STATUS, out) < 0) {
		return -errno;
	}
	return 0;
}

static int dev_send_event(void *vctx, const void *buf, size_t len)
{
	struct dev_io_ctx *dc = (struct dev_io_ctx *)vctx;
	struct annibale_mtp_event_req ev;
	if (!buf || len == 0u || len > sizeof(ev.data)) return -EINVAL;
	memset(&ev, 0, sizeof(ev));
	ev.len = (uint32_t)len;
	memcpy(ev.data, buf, len);
	if (ioctl(dc->fd, ANNMTP_IOC_SEND_EVENT, &ev) < 0) {
		return -errno;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *dev_path = "/dev/annibale-mtp";
	const char *mobile_path = "/private/var/mobile";
	const char *dcim_path = "/private/var/mobile/Media/DCIM";
	const char *dl_path = "/private/var/mobile/Media/Downloads";
	const char *files_path = NULL;
	const char *appgroup_dir = MTP_DEFAULT_APPGROUP_ROOT;
	const char *friendly = "Redmi K90 (iOS)";
	const char *env_full = getenv("ANNIBALE_MTP_FULL_MOBILE");

	if (env_full && (strcmp(env_full, "0") == 0 || strcmp(env_full, "false") == 0)) {
		mobile_path = "";
	}

	for (int i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--version") == 0) {
			puts("annibale_mtpd 1.1 (SM8750 / annibale MTP 1.1 zero-power responder)");
			return 0;
		} else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
			dev_path = argv[++i];
		} else if (strcmp(argv[i], "--mobile-root") == 0 && i + 1 < argc) {
			mobile_path = argv[++i];
		} else if (strcmp(argv[i], "--no-full-mobile") == 0) {
			mobile_path = "";
		} else if (strcmp(argv[i], "--dcim") == 0 && i + 1 < argc) {
			dcim_path = argv[++i];
		} else if (strcmp(argv[i], "--downloads") == 0 && i + 1 < argc) {
			dl_path = argv[++i];
		} else if (strcmp(argv[i], "--files") == 0 && i + 1 < argc) {
			files_path = argv[++i];
		} else if (strcmp(argv[i], "--appgroup-dir") == 0 && i + 1 < argc) {
			appgroup_dir = argv[++i];
		} else if (strcmp(argv[i], "--friendly-name") == 0 && i + 1 < argc) {
			friendly = argv[++i];
		}
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_stop_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* Do NOT set SA_RESTART so SIGTERM cleanly interrupts blocking read(). */
	(void)sigaction(SIGTERM, &sa, NULL);
	(void)sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	struct dev_io_ctx dctx = { .fd = -1 };
	/* Prepare all storage roots (AppGroup Files discovery + stale temp sweep) BEFORE
	 * open("/dev/annibale-mtp") so kernel GET_DEVICE_STATUS stays 0x2019 (Device_Busy)
	 * under cold-boot I/O load instead of advertising ready too early and timing out
	 * Win11 WpdMtp.dll's initial OpenSession(1). Do NOT call dev_flush() on startup. */
	struct mtpd_transport io = {
		.ctx = &dctx,
		.read_fn = dev_read,
		.write_fn = dev_write,
		.tx_sync_fn = dev_tx_sync,
		.flush_fn = dev_flush,
		.get_status_fn = dev_get_status,
		.send_event_fn = dev_send_event,
	};

	struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
	if (!ctx) {
		return 1;
	}
	if (mtpd_init_ctx_ex(ctx, &io, mobile_path, dcim_path, dl_path, files_path,
	                     appgroup_dir, friendly) != 0) {
		free(ctx);
		return 1;
	}

	int fd = open(dev_path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "annibale_mtpd: open(%s) failed: %s\n", dev_path, strerror(errno));
		mtpd_destroy_ctx(ctx);
		free(ctx);
		return 1;
	}
	dctx.fd = fd;
	mtpd_sync_startup_status(ctx);
#if defined(__APPLE__) && !defined(ANNMTPD_HOST_TEST)
	mtpd_watcher_start(ctx);
#endif

	fprintf(stderr,
	        "annibale_mtpd: ready on %s (Mobile=%s DCIM=%s Downloads=%s Files=%s, 0 Hz idle + kqueue)\n",
	        dev_path,
	        ctx->storages[0].root_ready ? ctx->storages[0].root_real : "(disabled)",
	        dcim_path, dl_path,
	        ctx->storages[3].root_ready ? ctx->storages[3].root_real : "(pending AppGroup discovery)");

	while (!g_stop_requested) {
		int rc = mtpd_step(ctx);
		if (rc == 0) continue;
		if (rc == -EINTR) {
			if (g_stop_requested) break;
			continue;
		}
		if (rc == -ECONNRESET || rc == -EPIPE || rc == -ETIMEDOUT) {
			/* USB Reset, Still Image Cancel, or cable unplug: session already reset;
			 * immediately return to blocking read() (0 Hz idle wakeup). */
			continue;
		}
		fprintf(stderr, "annibale_mtpd: fatal transport error %d, exiting\n", rc);
		break;
	}

	mtpd_destroy_ctx(ctx);
	free(ctx);
	close(fd);
	return 0;
}

#endif /* !ANNMTPD_HOST_TEST */
