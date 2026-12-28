/*
 * annibale_remoted_proto.h - K90M v1 binary wire protocol codec and opcode
 * dispatcher for the zero-idle-power Native USB (usbmux) side-channel.
 *
 * Wire framing (little-endian, naturally aligned 16-byte headers):
 *   Request  (<4sHHII, 16 B): magic[4]="K90M", ver(u16)=1, op(u16), flags(u32), len(u32)
 *   Response (<4sHHiI, 16 B): magic[4]="K90M", ver(u16)=1, op(u16) echoed, status(i32), len(u32)
 *
 * Pure C11 header with callback-injected platform ops so ASan+UBSan host tests
 * exercise the exact production wire parser, CRC-32 checks, and dispatch logic.
 */
#ifndef _ANNIBALE_REMOTED_PROTO_H_
#define _ANNIBALE_REMOTED_PROTO_H_

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define K90M_PORT                    29090u
#define K90M_VERSION                 1u
#define K90M_HDR_SIZE                16u
#define K90M_MAX_REQ_PAYLOAD         (32u * 1024u * 1024u)
#define K90M_MAX_PULL_PAYLOAD        (64u * 1024u * 1024u)

#define K90M_OP_INFO                 0x0001u
#define K90M_OP_EXEC                 0x0002u
#define K90M_OP_SCREENSHOT           0x0003u
#define K90M_OP_PUSH                 0x0004u
#define K90M_OP_PULL                 0x0005u
#define K90M_OP_LOG                  0x0006u
#define K90M_OP_RETURN_LOADER        0x0007u
#define K90M_OP_SAFEMODE_REBOOT      0x0008u

#define K90M_SCREENSHOT_FLAG_ZLIB    (1u << 0)
#define K90M_PUSH_FLAG_APPEND        (1u << 0)

#define K90M_FMT_BGRA                0u
#define K90M_FMT_L10R                1u
#define K90M_COMP_RAW                0u
#define K90M_COMP_ZLIB               1u

struct k90m_req_hdr {
	uint16_t ver;
	uint16_t op;
	uint32_t flags;
	uint32_t len;
};

struct k90m_resp_hdr {
	uint16_t ver;
	uint16_t op;
	int32_t  status;
	uint32_t len;
};

struct k90m_buf {
	uint8_t *data;
	size_t   len;
};

struct k90m_ops {
	void *ctx;
	int (*op_info)(void *ctx, struct k90m_buf *out);
	int (*op_exec)(void *ctx, uint32_t timeout_ms, const char *cmd, size_t cmd_len,
	    int32_t *exit_code, uint32_t *elapsed_ms, struct k90m_buf *output);
	int (*op_screenshot)(void *ctx, bool want_zlib,
	    uint32_t *w, uint32_t *h, uint32_t *stride, uint32_t *fmt,
	    uint32_t *comp, uint32_t *raw_len, struct k90m_buf *pixels);
	int (*op_push)(void *ctx, bool append, const char *path,
	    uint32_t mode, uint32_t uid, uint32_t gid,
	    const uint8_t *data, size_t len);
	int (*op_pull)(void *ctx, const char *path, struct k90m_buf *out);
	int (*op_log)(void *ctx, uint32_t max_bytes, struct k90m_buf *out);
	int (*op_arm_return_loader)(void *ctx);
	int (*op_arm_safemode_reboot)(void *ctx, uint32_t level);
	void (*trigger_reboot)(void *ctx);
};

static inline uint16_t
k90m_rd16le(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8u);
}

static inline uint32_t
k90m_rd32le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
	    ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static inline void
k90m_wr16le(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8u) & 0xffu);
}

static inline void
k90m_wr32le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8u) & 0xffu);
	p[2] = (uint8_t)((v >> 16u) & 0xffu);
	p[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static inline void
k90m_wr64le(uint8_t *p, uint64_t v)
{
	k90m_wr32le(p, (uint32_t)(v & 0xffffffffu));
	k90m_wr32le(p + 4u, (uint32_t)(v >> 32u));
}

/* Standard IEEE 802.3 CRC-32 matching Python zlib.crc32 & zlib's crc32(). */
static inline uint32_t
k90m_crc32(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xffffffffu;
	for (size_t i = 0u; i < len; i++) {
		crc ^= (uint32_t)data[i];
		for (int b = 0; b < 8; b++) {
			crc = (crc >> 1u) ^ (0xedb88320u & (0u - (crc & 1u)));
		}
	}
	return ~crc;
}

static inline bool
k90m_decode_req_hdr(const uint8_t raw[K90M_HDR_SIZE], struct k90m_req_hdr *out)
{
	if (raw == NULL || out == NULL) return false;
	if (raw[0] != 'K' || raw[1] != '9' || raw[2] != '0' || raw[3] != 'M') {
		return false;
	}
	out->ver = k90m_rd16le(raw + 4u);
	out->op = k90m_rd16le(raw + 6u);
	out->flags = k90m_rd32le(raw + 8u);
	out->len = k90m_rd32le(raw + 12u);
	return out->ver == K90M_VERSION && out->len <= K90M_MAX_REQ_PAYLOAD;
}

static inline void
k90m_encode_resp_hdr(uint8_t raw[K90M_HDR_SIZE], uint16_t op, int32_t status, uint32_t len)
{
	raw[0] = 'K'; raw[1] = '9'; raw[2] = '0'; raw[3] = 'M';
	k90m_wr16le(raw + 4u, K90M_VERSION);
	k90m_wr16le(raw + 6u, op);
	k90m_wr32le(raw + 8u, (uint32_t)status);
	k90m_wr32le(raw + 12u, len);
}

static inline int
k90m_read_exact(int fd, uint8_t *buf, size_t len)
{
	size_t off = 0u;
	while (off < len) {
		ssize_t n = read(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			return errno;
		}
		if (n == 0) {
			return (off == 0u) ? 0 : ECONNRESET;
		}
		off += (size_t)n;
	}
	return -1; /* exact len read */
}

static inline int
k90m_write_exact(int fd, const uint8_t *buf, size_t len)
{
	size_t off = 0u;
	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			return errno;
		}
		if (n == 0) {
			return EPIPE;
		}
		off += (size_t)n;
	}
	return 0;
}

static inline int
k90m_send_resp(int fd, uint16_t op, int32_t status, const uint8_t *payload, size_t len)
{
	if (len > 0xffffffffu) return EOVERFLOW;
	uint8_t hdr[K90M_HDR_SIZE];
	k90m_encode_resp_hdr(hdr, op, status, (uint32_t)len);
	int err = k90m_write_exact(fd, hdr, sizeof(hdr));
	if (err == 0 && len > 0u && payload != NULL) {
		err = k90m_write_exact(fd, payload, len);
	}
	return err;
}

/*
 * Serve a single K90M request on `fd`.
 * Returns:
 *   1  if a request was handled and the connection may continue,
 *   0  on clean EOF or after a reboot-triggering command completed,
 *  -1  on framing / I/O error (caller should close `fd`).
 */
static inline int
k90m_serve_one(int fd, const struct k90m_ops *ops)
{
	uint8_t hdr_raw[K90M_HDR_SIZE];
	int r = k90m_read_exact(fd, hdr_raw, sizeof(hdr_raw));
	if (r == 0) {
		return 0; /* clean EOF */
	}
	if (r != -1) {
		return -1;
	}

	struct k90m_req_hdr req;
	if (!k90m_decode_req_hdr(hdr_raw, &req)) {
		(void)k90m_send_resp(fd, 0u, EINVAL, NULL, 0u);
		return -1;
	}

	uint8_t *payload = NULL;
	if (req.len > 0u) {
		payload = (uint8_t *)malloc(req.len + 1u);
		if (payload == NULL) {
			(void)k90m_send_resp(fd, req.op, ENOMEM, NULL, 0u);
			return -1;
		}
		if (k90m_read_exact(fd, payload, req.len) != -1) {
			free(payload);
			return -1;
		}
		payload[req.len] = '\0';
	}

	struct k90m_buf out = { NULL, 0u };
	int status = ENOTSUP;
	bool do_reboot = false;

	switch (req.op) {
	case K90M_OP_INFO:
		if (ops->op_info != NULL) {
			status = ops->op_info(ops->ctx, &out);
		}
		break;

	case K90M_OP_EXEC:
		if (req.len < 5u || ops->op_exec == NULL) {
			status = EINVAL;
		} else {
			uint32_t timeout_ms = k90m_rd32le(payload);
			const char *cmd = (const char *)(payload + 4u);
			size_t cmd_len = (size_t)(req.len - 4u);
			int32_t exit_code = -1;
			uint32_t elapsed_ms = 0u;
			struct k90m_buf cmd_out = { NULL, 0u };
			status = ops->op_exec(ops->ctx, timeout_ms, cmd, cmd_len,
			    &exit_code, &elapsed_ms, &cmd_out);
			if (status == 0) {
				out.len = 8u + cmd_out.len;
				out.data = (uint8_t *)malloc(out.len);
				if (out.data == NULL) {
					status = ENOMEM;
					out.len = 0u;
				} else {
					k90m_wr32le(out.data + 0u, (uint32_t)exit_code);
					k90m_wr32le(out.data + 4u, elapsed_ms);
					if (cmd_out.len > 0u) {
						memcpy(out.data + 8u, cmd_out.data, cmd_out.len);
					}
				}
			}
			free(cmd_out.data);
		}
		break;

	case K90M_OP_SCREENSHOT:
		if (ops->op_screenshot != NULL) {
			uint32_t w = 0, h = 0, stride = 0, fmt = 0, comp = 0, raw_len = 0;
			struct k90m_buf px = { NULL, 0u };
			bool want_zlib = (req.flags & K90M_SCREENSHOT_FLAG_ZLIB) != 0u;
			status = ops->op_screenshot(ops->ctx, want_zlib,
			    &w, &h, &stride, &fmt, &comp, &raw_len, &px);
			if (status == 0) {
				out.len = 24u + px.len;
				out.data = (uint8_t *)malloc(out.len);
				if (out.data == NULL) {
					status = ENOMEM;
					out.len = 0u;
				} else {
					k90m_wr32le(out.data + 0u, w);
					k90m_wr32le(out.data + 4u, h);
					k90m_wr32le(out.data + 8u, stride);
					k90m_wr32le(out.data + 12u, fmt);
					k90m_wr32le(out.data + 16u, comp);
					k90m_wr32le(out.data + 20u, raw_len);
					if (px.len > 0u) {
						memcpy(out.data + 24u, px.data, px.len);
					}
				}
			}
			free(px.data);
		}
		break;

	case K90M_OP_PUSH:
		if (req.len < 20u || ops->op_push == NULL) {
			status = EINVAL;
		} else {
			uint32_t mode = k90m_rd32le(payload + 0u);
			uint32_t uid = k90m_rd32le(payload + 4u);
			uint32_t gid = k90m_rd32le(payload + 8u);
			uint32_t want_crc = k90m_rd32le(payload + 12u);
			uint16_t path_len = k90m_rd16le(payload + 16u);
			if (path_len == 0u || path_len > 1024u || 20u + (size_t)path_len > req.len) {
				status = EINVAL;
			} else {
				char path[1025];
				memcpy(path, payload + 20u, path_len);
				path[path_len] = '\0';
				const uint8_t *fdata = payload + 20u + path_len;
				size_t flen = (size_t)req.len - 20u - (size_t)path_len;
				if (path[0] != '/' || strlen(path) != path_len) {
					status = EINVAL;
				} else if (k90m_crc32(fdata, flen) != want_crc) {
					status = EBADMSG;
				} else {
					bool append = (req.flags & K90M_PUSH_FLAG_APPEND) != 0u;
					status = ops->op_push(ops->ctx, append, path, mode, uid, gid, fdata, flen);
				}
			}
		}
		break;

	case K90M_OP_PULL:
		if (req.len == 0u || req.len > 1024u || ops->op_pull == NULL) {
			status = EINVAL;
		} else {
			char path[1025];
			memcpy(path, payload, req.len);
			path[req.len] = '\0';
			if (path[0] != '/' || strlen(path) != req.len) {
				status = EINVAL;
			} else {
				struct k90m_buf fbuf = { NULL, 0u };
				status = ops->op_pull(ops->ctx, path, &fbuf);
				if (status == 0) {
					uint32_t crc = k90m_crc32(fbuf.data, fbuf.len);
					out.len = 16u + fbuf.len;
					out.data = (uint8_t *)malloc(out.len);
					if (out.data == NULL) {
						status = ENOMEM;
						out.len = 0u;
					} else {
						k90m_wr64le(out.data + 0u, (uint64_t)fbuf.len);
						k90m_wr32le(out.data + 8u, crc);
						k90m_wr32le(out.data + 12u, 0u);
						if (fbuf.len > 0u) {
							memcpy(out.data + 16u, fbuf.data, fbuf.len);
						}
					}
				}
				free(fbuf.data);
			}
		}
		break;

	case K90M_OP_LOG:
		if (ops->op_log != NULL) {
			uint32_t max_b = (req.len >= 4u) ? k90m_rd32le(payload) : (256u * 1024u);
			status = ops->op_log(ops->ctx, max_b, &out);
		}
		break;

	case K90M_OP_RETURN_LOADER:
		if (ops->op_arm_return_loader != NULL) {
			status = ops->op_arm_return_loader(ops->ctx);
			if (status == 0) {
				do_reboot = true;
			}
		}
		break;

	case K90M_OP_SAFEMODE_REBOOT:
		if (ops->op_arm_safemode_reboot != NULL) {
			uint32_t level = (req.len >= 4u) ? k90m_rd32le(payload) : 1u;
			if (level != 1u && level != 2u) {
				status = EINVAL;
			} else {
				status = ops->op_arm_safemode_reboot(ops->ctx, level);
				if (status == 0) {
					do_reboot = true;
				}
			}
		}
		break;

	default:
		status = ENOTSUP;
		break;
	}

	free(payload);
	int werr = k90m_send_resp(fd, req.op, (int32_t)status,
	    status == 0 ? out.data : NULL, status == 0 ? out.len : 0u);
	free(out.data);
	if (werr != 0) {
		return -1;
	}
	if (do_reboot && ops->trigger_reboot != NULL) {
		ops->trigger_reboot(ops->ctx);
		return 0;
	}
	return 1;
}

#define K90M_MAX_CLIENTS             8u

struct k90m_mux_callbacks {
	void *ctx;
	uint64_t (*now_ms)(void *ctx);
	bool (*accept_peer)(void *ctx, int cfd);
	void (*set_active_fd)(void *ctx, int cfd);
};

/*
 * Single-threaded poll() multiplexer over `nfds` listener sockets + up to
 * K90M_MAX_CLIENTS concurrent client connections:
 *   - Prevents an open streaming client (K90Remote) from starving short-lived
 *     CLI tools (rsh.py, fetch.py, recover-loader.py).
 *   - Evicts any client idle longer than `client_idle_ms`.
 *   - Exits cleanly when 0 clients remain for `daemon_idle_ms` (zero standby power).
 */
static inline void
k90m_serve_loop(const int *listen_fds, size_t nlisten,
    int daemon_idle_ms, int client_idle_ms,
    const struct k90m_ops *ops, const struct k90m_mux_callbacks *cb)
{
	if (listen_fds == NULL || nlisten == 0u || ops == NULL || cb == NULL || cb->now_ms == NULL) {
		return;
	}
	struct {
		int      fd;
		uint64_t last_active_ms;
	} clients[K90M_MAX_CLIENTS];
	for (size_t i = 0u; i < K90M_MAX_CLIENTS; i++) {
		clients[i].fd = -1;
		clients[i].last_active_ms = 0u;
	}
	size_t nclients = 0u;
	uint64_t zero_since_ms = cb->now_ms(cb->ctx);

	size_t max_pfds = nlisten + K90M_MAX_CLIENTS;
	struct pollfd *pfds = (struct pollfd *)calloc(max_pfds, sizeof(*pfds));
	if (pfds == NULL) {
		return;
	}

	bool stop = false;
	while (!stop) {
		uint64_t now = cb->now_ms(cb->ctx);
		/* Evict clients idle past client_idle_ms. */
		for (size_t i = 0u; i < K90M_MAX_CLIENTS; i++) {
			if (clients[i].fd >= 0 && now - clients[i].last_active_ms >= (uint64_t)client_idle_ms) {
				close(clients[i].fd);
				clients[i].fd = -1;
				nclients--;
				if (nclients == 0u) zero_since_ms = now;
			}
		}
		if (nclients == 0u && now - zero_since_ms >= (uint64_t)daemon_idle_ms) {
			break;
		}

		size_t idx = 0u;
		for (size_t i = 0u; i < nlisten; i++) {
			pfds[idx].fd = listen_fds[i];
			pfds[idx].events = (nclients < K90M_MAX_CLIENTS) ? POLLIN : 0;
			pfds[idx].revents = 0;
			idx++;
		}
		size_t client_map[K90M_MAX_CLIENTS];
		size_t mapped_clients = 0u;
		for (size_t i = 0u; i < K90M_MAX_CLIENTS; i++) {
			if (clients[i].fd >= 0) {
				pfds[idx].fd = clients[i].fd;
				pfds[idx].events = POLLIN;
				pfds[idx].revents = 0;
				client_map[mapped_clients++] = i;
				idx++;
			}
		}

		int timeout_ms = 250;
		if (nclients == 0u) {
			uint64_t elapsed = now - zero_since_ms;
			int rem = (elapsed < (uint64_t)daemon_idle_ms)
			    ? (int)((uint64_t)daemon_idle_ms - elapsed) : 0;
			if (rem < timeout_ms) timeout_ms = rem;
		}
		int pr = poll(pfds, (nfds_t)idx, timeout_ms);
		if (pr < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (pr == 0) {
			continue;
		}

		/* Accept new connections without starving active clients. */
		for (size_t i = 0u; i < nlisten; i++) {
			if ((pfds[i].revents & POLLIN) == 0 || nclients >= K90M_MAX_CLIENTS) continue;
			int cfd = accept(listen_fds[i], NULL, NULL);
			if (cfd < 0) continue;
			if (cb->accept_peer != NULL && !cb->accept_peer(cb->ctx, cfd)) {
				close(cfd);
				continue;
			}
			for (size_t s = 0u; s < K90M_MAX_CLIENTS; s++) {
				if (clients[s].fd < 0) {
					clients[s].fd = cfd;
					clients[s].last_active_ms = cb->now_ms(cb->ctx);
					nclients++;
					break;
				}
			}
		}

		/* Service one ready request per readable client fd. */
		for (size_t m = 0u; m < mapped_clients; m++) {
			short rev = pfds[nlisten + m].revents;
			if (rev == 0) continue;
			size_t slot = client_map[m];
			int cfd = clients[slot].fd;
			if (cfd < 0) continue;
			if (cb->set_active_fd != NULL) cb->set_active_fd(cb->ctx, cfd);
			int res = ((rev & (POLLERR | POLLNVAL)) != 0) ? -1 : k90m_serve_one(cfd, ops);
			if (cb->set_active_fd != NULL) cb->set_active_fd(cb->ctx, -1);
			if (res == 1) {
				clients[slot].last_active_ms = cb->now_ms(cb->ctx);
			} else {
				/* res == 0 may mean clean EOF or reboot already triggered (closed active_fd). */
				if (clients[slot].fd >= 0) {
					close(cfd);
					clients[slot].fd = -1;
				}
				nclients--;
				if (nclients == 0u) zero_since_ms = cb->now_ms(cb->ctx);
			}
		}
	}

	for (size_t i = 0u; i < K90M_MAX_CLIENTS; i++) {
		if (clients[i].fd >= 0) close(clients[i].fd);
	}
	free(pfds);
}

#endif /* _ANNIBALE_REMOTED_PROTO_H_ */
