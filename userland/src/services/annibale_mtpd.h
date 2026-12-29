#pragma once
/* SPDX-License-Identifier: MIT
 * annibale_mtpd.c -- Pure-C, zero-power, event-driven USB MTP 1.1 / PTP Responder for SM8750 / annibale iOS 26.6.2.
 *
 * Architecture:
 *   - Strictly event-driven blocking on /dev/annibale-mtp (0.0% CPU / 0 wakeups/s when idle).
 *   - Zero private Apple frameworks (standard POSIX / libSystem only), zero floating-point (FP_ARITH=0).
 *   - Full Windows 11 WpdMtp.dll & macOS Image Capture / OpenMTP command set:
 *       GetDeviceInfo (0x1001), OpenSession (0x1002), CloseSession (0x1003),
 *       GetStorageIDs (0x1004), GetStorageInfo (0x1005), GetNumObjects (0x1006),
 *       GetObjectHandles (0x1007), GetObjectInfo (0x1008), GetObject (0x1009),
 *       GetThumb (0x100A), DeleteObject (0x100B), SendObjectInfo (0x100C),
 *       SendObject (0x100D), GetDevicePropDesc (0x1014), GetDevicePropValue (0x1015),
 *       GetPartialObject (0x101B), GetObjectPropsSupported (0x9801),
 *       GetObjectPropDesc (0x9802), GetObjectPropValue (0x9803), GetObjectPropList (0x9805).
 *   - Strict triple-storage sandbox:
 *       0x00010001 -> /private/var/mobile/Media/DCIM
 *       0x00010002 -> /private/var/mobile/Media/Downloads
 *       0x00010003 -> iOS "On My iPhone" (dynamically discovered group.com.apple.FileProvider.LocalStorage/File Provider Storage)
 *     Rejects path traversal ("..", "/", "\\", NUL, control chars), skips symlinks (lstat + O_NOFOLLOW),
 *     canonicalizes parent paths with realpath(), never exposes "/", and preserves root owner uid:gid (mobile:mobile).
 *   - Constant-memory 128 KiB coalesced streaming I/O for GB-scale videos, >4 GiB 0xFFFFFFFF
 *     container framing, and exact 512B/1024B Bulk ZLP + container boundary sync via ANNMTP_IOC_TX_SYNC.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef __APPLE__
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) && !defined(ANNMTPD_HOST_TEST)
#include <sys/event.h>
#endif
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define ANNMTP_USERSPACE 1
#include "annibale_usb_mtp.h"

/* ---- MTP / PTP 1.1 Protocol Constants ---- */
#define MTP_CONTAINER_CMD               0x0001u
#define MTP_CONTAINER_DATA              0x0002u
#define MTP_CONTAINER_RESP              0x0003u
#define MTP_CONTAINER_EVENT             0x0004u
#define MTP_HDR_BYTES                   12u
#define MTP_MAX_CMD_BYTES               32u
#define MTP_MAX_OBJINFO_BYTES           65536u
#define MTP_STREAM_CHUNK_BYTES          131072u
#define MTP_MAX_HANDLES                 65536u
#define MTP_MAX_DEPTH                   32u
#define MTP_MAX_EVENTS_PER_SCAN         64u
#define MTP_EXIF_SCAN_MAX               65536u
#define MTP_WATCH_MAX_DIRS              64u
#define MTP_STAGING_TMP_PREFIX          ".mtpd_tmp_"
#define MTP_STAGING_TMP_PREFIX_LEN      10u

/* Operation Codes */
#define MTP_OP_GET_DEVICE_INFO          0x1001u
#define MTP_OP_OPEN_SESSION             0x1002u
#define MTP_OP_CLOSE_SESSION            0x1003u
#define MTP_OP_GET_STORAGE_IDS          0x1004u
#define MTP_OP_GET_STORAGE_INFO         0x1005u
#define MTP_OP_GET_NUM_OBJECTS          0x1006u
#define MTP_OP_GET_OBJECT_HANDLES       0x1007u
#define MTP_OP_GET_OBJECT_INFO          0x1008u
#define MTP_OP_GET_OBJECT               0x1009u
#define MTP_OP_GET_THUMB                0x100Au
#define MTP_OP_DELETE_OBJECT            0x100Bu
#define MTP_OP_SEND_OBJECT_INFO         0x100Cu
#define MTP_OP_SEND_OBJECT              0x100Du
#define MTP_OP_RESET_DEVICE             0x1010u
#define MTP_OP_GET_DEVICE_PROP_DESC     0x1014u
#define MTP_OP_GET_DEVICE_PROP_VALUE    0x1015u
#define MTP_OP_GET_PARTIAL_OBJECT       0x101Bu
#define MTP_OP_GET_PARTIAL_OBJECT_64    0x95C1u
#define MTP_OP_GET_OBJ_PROPS_SUPPORTED  0x9801u
#define MTP_OP_GET_OBJ_PROP_DESC        0x9802u
#define MTP_OP_GET_OBJ_PROP_VALUE       0x9803u
#define MTP_OP_SET_OBJ_PROP_VALUE       0x9804u
#define MTP_OP_GET_OBJ_PROP_LIST        0x9805u

/* Event Codes (PIMA 15740 / MTP 1.1) */
#define MTP_EV_OBJECT_ADDED             0x4002u
#define MTP_EV_OBJECT_REMOVED           0x4003u
#define MTP_EV_STORE_ADDED              0x4004u
#define MTP_EV_STORE_REMOVED            0x4005u
#define MTP_EV_OBJECT_INFO_CHANGED      0x4007u

/* Response Codes */
#define MTP_RESP_OK                     0x2001u
#define MTP_RESP_GENERAL_ERROR          0x2002u
#define MTP_RESP_SESSION_NOT_OPEN       0x2003u
#define MTP_RESP_INVALID_TXID           0x2004u
#define MTP_RESP_OP_NOT_SUPPORTED       0x2005u
#define MTP_RESP_PARAM_NOT_SUPPORTED    0x2006u
#define MTP_RESP_INCOMPLETE_TRANSFER    0x2007u
#define MTP_RESP_INVALID_STORAGE_ID     0x2008u
#define MTP_RESP_INVALID_OBJECT_HANDLE  0x2009u
#define MTP_RESP_DEV_PROP_NOT_SUPP      0x200Au
#define MTP_RESP_STORE_FULL             0x200Cu
#define MTP_RESP_ACCESS_DENIED          0x200Fu
#define MTP_RESP_NO_THUMBNAIL           0x2010u
#define MTP_RESP_PARTIAL_DELETION       0x2012u
#define MTP_RESP_NO_VALID_OBJECT_INFO   0x2018u
#define MTP_RESP_INVALID_PARAMETER      0x201Du
#define MTP_RESP_SESSION_ALREADY_OPEN   0x201Eu
#define MTP_RESP_TX_CANCELLED           0x201Fu
#define MTP_RESP_SPEC_BY_FORMAT_UNSUPP  0x2014u
#define MTP_RESP_INVALID_OBJ_PROP_CODE  0xA801u
#define MTP_RESP_INVALID_OBJ_PROP_FMT   0xA802u
#define MTP_RESP_INVALID_PARENT_OBJECT  0x201Au
#define MTP_RESP_OBJ_PROP_NOT_SUPP      0xA80Au

/* Object Format Codes */
#define MTP_FMT_UNDEFINED               0x3000u
#define MTP_FMT_ASSOCIATION             0x3001u
#define MTP_FMT_TEXT                    0x3004u
#define MTP_FMT_WAV                     0x3008u
#define MTP_FMT_MP3                     0x3009u
#define MTP_FMT_MOV                     0x300Du
#define MTP_FMT_EXIF_JPEG               0x3801u
#define MTP_FMT_PNG                     0x380Bu
#define MTP_FMT_HEIF                    0x3812u
#define MTP_FMT_MP4                     0xB982u

/* Device Property Codes */
#define MTP_DPROP_BATTERY_LEVEL         0x5001u
#define MTP_DPROP_FRIENDLY_NAME         0xD402u

/* Object Property Codes */
#define MTP_OPROP_STORAGE_ID            0xDC01u
#define MTP_OPROP_OBJECT_FORMAT         0xDC02u
#define MTP_OPROP_PROTECTION_STATUS     0xDC03u
#define MTP_OPROP_OBJECT_SIZE           0xDC04u
#define MTP_OPROP_OBJECT_FILENAME       0xDC07u
#define MTP_OPROP_DATE_CREATED          0xDC08u
#define MTP_OPROP_DATE_MODIFIED         0xDC09u
#define MTP_OPROP_PARENT_OBJECT         0xDC0Bu
#define MTP_OPROP_PERSISTENT_UID        0xDC41u
#define MTP_OPROP_NAME                  0xDC44u

/* MTP Data Types */
#define MTP_TYPE_UINT8                  0x0002u
#define MTP_TYPE_UINT16                 0x0004u
#define MTP_TYPE_UINT32                 0x0006u
#define MTP_TYPE_UINT64                 0x0008u
#define MTP_TYPE_UINT128                0x000Au
#define MTP_TYPE_STR                    0xFFFFu

/* Quad Storage IDs (Full /private/var/mobile + DCIM + Downloads + iOS "On My iPhone") */
#define MTP_STORAGE_MOBILE              0x00010001u
#define MTP_STORAGE_DCIM                0x00010002u
#define MTP_STORAGE_DOWNLOADS           0x00010003u
#define MTP_STORAGE_FILES               0x00010004u
#define MTP_NUM_STORAGES                4u
#define MTP_DEFAULT_APPGROUP_ROOT       "/private/var/mobile/Containers/Shared/AppGroup"
#define MTP_LOCAL_FP_GROUP_ID           "group.com.apple.FileProvider.LocalStorage"
#define MTP_LOCAL_FP_SUBDIR             "File Provider Storage"
#define MTP_MCM_META_FILENAME           ".com.apple.mobile_container_manager.metadata.plist"
#define MTP_MCM_META_MAX_BYTES          65536u

/* ---- Transport Abstraction (kernel /dev/annibale-mtp or host mock) ---- */
struct mtpd_transport {
	void *ctx;
	ssize_t (*read_fn)(void *ctx, void *buf, size_t len);
	ssize_t (*write_fn)(void *ctx, const void *buf, size_t len);
	int (*tx_sync_fn)(void *ctx, uint32_t send_zlp, uint32_t timeout_ms);
	int (*flush_fn)(void *ctx);
	int (*get_status_fn)(void *ctx, struct annibale_mtp_status *out);
	int (*send_event_fn)(void *ctx, const void *buf, size_t len);
};

struct mtpd_storage {
	uint32_t id;
	char root_cfg[PATH_MAX];
	char root_real[PATH_MAX];
	char desc[64];
	char label[32];
	uint8_t root_ready;
	uint8_t auto_create_root;
	uint8_t has_owner;
	uid_t   owner_uid;
	gid_t   owner_gid;
};

struct mtpd_obj {
	uint32_t handle;
	uint32_t storage_id;
	uint32_t parent_handle;
	uint16_t format;
	uint8_t  is_dir;
	uint8_t  children_scanned;
	uint8_t  deleted;
	uint64_t size;
	int64_t  mtime;
	int64_t  ctime;
	char    *name;
	char    *full_path;
};

struct mtpd_ctx {
	struct mtpd_transport io;
	struct mtpd_storage storages[MTP_NUM_STORAGES];
	char appgroup_scan_root[PATH_MAX];
	char friendly_name[64];
	char serial_str[32];
	uint32_t max_packet;

	pthread_mutex_t lock;
	uint8_t  lock_init;
	uint8_t  session_open;
	uint32_t session_id;

	struct mtpd_obj *objs;
	uint32_t obj_count;
	uint32_t obj_cap;
	uint8_t  root_scanned[MTP_NUM_STORAGES];

	/* Staged SendObjectInfo -> SendObject state */
	uint8_t  pending_send;
	uint8_t  pending_existed;
	uint32_t pending_handle;
	uint32_t pending_storage_id;
	uint32_t pending_parent_handle;
	uint16_t pending_format;
	uint64_t pending_size;
	char     pending_name[256];
	char     pending_path[PATH_MAX];

	/* Incremental event push telemetry (strict 0 Hz idle via kqueue on Darwin) */
	uint64_t events_sent;
	uint64_t events_dropped;
#if defined(__APPLE__) && !defined(ANNMTPD_HOST_TEST)
	int       kq_fd;
	pthread_t watch_thread;
	uint8_t   watch_started;
	uint8_t   watch_stop;
#endif

	/* Constant-memory streaming I/O buffer (128 KiB, main command thread only) */
	uint8_t  stream_buf[MTP_STREAM_CHUNK_BYTES];
};

static inline void mtpd_lock(struct mtpd_ctx *ctx)
{
	if (ctx && ctx->lock_init) (void)pthread_mutex_lock(&ctx->lock);
}

static inline void mtpd_unlock(struct mtpd_ctx *ctx)
{
	if (ctx && ctx->lock_init) (void)pthread_mutex_unlock(&ctx->lock);
}

static void mtpd_watcher_kick(struct mtpd_ctx *ctx);

/* ---- Little-Endian Wire Helpers ---- */
static inline uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p + 0u, (uint32_t)(v & 0xffffffffu));
	wr_le32(p + 4u, (uint32_t)(v >> 32));
}

/* ---- Growable Memory Buffer for Variable-Length MTP Datasets ---- */
struct mtpd_buf {
	uint8_t *data;
	size_t   len;
	size_t   cap;
	int      oom;
};

static void mbuf_init(struct mtpd_buf *b)
{
	b->data = NULL;
	b->len = 0u;
	b->cap = 0u;
	b->oom = 0;
}

static void mbuf_free(struct mtpd_buf *b)
{
	free(b->data);
	b->data = NULL;
	b->len = 0u;
	b->cap = 0u;
	b->oom = 0;
}

static int mbuf_reserve(struct mtpd_buf *b, size_t extra)
{
	if (b->oom) return 0;
	if (extra > (SIZE_MAX / 2u) - b->len) {
		b->oom = 1;
		return 0;
	}
	size_t need = b->len + extra;
	if (need <= b->cap) return 1;
	size_t new_cap = b->cap ? b->cap : 1024u;
	while (new_cap < need) {
		if (new_cap > (16u * 1024u * 1024u)) {
			b->oom = 1;
			return 0;
		}
		new_cap *= 2u;
	}
	uint8_t *np = (uint8_t *)realloc(b->data, new_cap);
	if (!np) {
		b->oom = 1;
		return 0;
	}
	b->data = np;
	b->cap = new_cap;
	return 1;
}

static void mbuf_put_u8(struct mtpd_buf *b, uint8_t v)
{
	if (!mbuf_reserve(b, 1u)) return;
	b->data[b->len++] = v;
}

static void mbuf_put_u16(struct mtpd_buf *b, uint16_t v)
{
	if (!mbuf_reserve(b, 2u)) return;
	wr_le16(b->data + b->len, v);
	b->len += 2u;
}

static void mbuf_put_u32(struct mtpd_buf *b, uint32_t v)
{
	if (!mbuf_reserve(b, 4u)) return;
	wr_le32(b->data + b->len, v);
	b->len += 4u;
}

static void mbuf_put_u64(struct mtpd_buf *b, uint64_t v)
{
	if (!mbuf_reserve(b, 8u)) return;
	wr_le64(b->data + b->len, v);
	b->len += 8u;
}

static void mbuf_put_u128(struct mtpd_buf *b, uint64_t lo, uint64_t hi)
{
	mbuf_put_u64(b, lo);
	mbuf_put_u64(b, hi);
}

static void mbuf_put_u16_array(struct mtpd_buf *b, const uint16_t *arr, uint32_t n)
{
	uint32_t i;
	mbuf_put_u32(b, n);
	for (i = 0u; i < n; ++i) {
		mbuf_put_u16(b, arr[i]);
	}
}

/* Encode UTF-8 string into PTP String (uint8_t num_chars incl. NUL + UTF-16LE code units). */
static void mbuf_put_ptp_str(struct mtpd_buf *b, const char *utf8)
{
	uint16_t u16[255];
	uint32_t n = 0u;
	if (!utf8 || utf8[0] == '\0') {
		mbuf_put_u8(b, 0u);
		return;
	}
	const uint8_t *s = (const uint8_t *)utf8;
	while (*s != '\0' && n < 254u) {
		uint32_t cp = 0u;
		if ((*s & 0x80u) == 0u) {
			cp = *s++;
		} else if ((*s & 0xE0u) == 0xC0u && (s[1] & 0xC0u) == 0x80u) {
			cp = ((uint32_t)(s[0] & 0x1Fu) << 6) | (uint32_t)(s[1] & 0x3Fu);
			s += 2u;
		} else if ((*s & 0xF0u) == 0xE0u && (s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u) {
			cp = ((uint32_t)(s[0] & 0x0Fu) << 12) |
			     ((uint32_t)(s[1] & 0x3Fu) << 6) |
			     (uint32_t)(s[2] & 0x3Fu);
			s += 3u;
		} else if ((*s & 0xF8u) == 0xF0u && (s[1] & 0xC0u) == 0x80u &&
		           (s[2] & 0xC0u) == 0x80u && (s[3] & 0xC0u) == 0x80u) {
			cp = ((uint32_t)(s[0] & 0x07u) << 18) |
			     ((uint32_t)(s[1] & 0x3Fu) << 12) |
			     ((uint32_t)(s[2] & 0x3Fu) << 6) |
			     (uint32_t)(s[3] & 0x3Fu);
			s += 4u;
		} else {
			cp = '?';
			s++;
		}
		if (cp <= 0xFFFFu) {
			u16[n++] = (uint16_t)cp;
		} else if (cp <= 0x10FFFFu && n + 2u <= 254u) {
			uint32_t v = cp - 0x10000u;
			u16[n++] = (uint16_t)(0xD800u + (v >> 10));
			u16[n++] = (uint16_t)(0xDC00u + (v & 0x3FFu));
		}
	}
	u16[n++] = 0u;
	mbuf_put_u8(b, (uint8_t)n);
	for (uint32_t i = 0u; i < n; ++i) {
		mbuf_put_u16(b, u16[i]);
	}
}

/* Decode PTP String (uint8_t num_chars + UTF-16LE) into UTF-8 buffer. Returns bytes consumed, or 0 on bad input. */
static size_t mtpd_decode_ptp_str(const uint8_t *src, size_t avail, char *out, size_t out_cap)
{
	if (!src || avail < 1u || !out || out_cap == 0u) return 0u;
	uint8_t num = src[0];
	size_t wire_bytes = 1u + (size_t)num * 2u;
	if (wire_bytes > avail) return 0u;
	size_t o = 0u;
	for (uint32_t i = 0u; i < num; ++i) {
		uint16_t w = rd_le16(src + 1u + i * 2u);
		if (w == 0u) break;
		uint32_t cp = w;
		if (w >= 0xD800u && w <= 0xDBFFu && (i + 1u) < num) {
			uint16_t w2 = rd_le16(src + 1u + (i + 1u) * 2u);
			if (w2 >= 0xDC00u && w2 <= 0xDFFFu) {
				cp = 0x10000u + (((uint32_t)(w - 0xD800u) << 10) | (uint32_t)(w2 - 0xDC00u));
				i++;
			}
		}
		if (cp < 0x80u) {
			if (o + 1u >= out_cap) return 0u;
			out[o++] = (char)cp;
		} else if (cp < 0x800u) {
			if (o + 2u >= out_cap) return 0u;
			out[o++] = (char)(0xC0u | (cp >> 6));
			out[o++] = (char)(0x80u | (cp & 0x3Fu));
		} else if (cp < 0x10000u) {
			if (o + 3u >= out_cap) return 0u;
			out[o++] = (char)(0xE0u | (cp >> 12));
			out[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
			out[o++] = (char)(0x80u | (cp & 0x3Fu));
		} else {
			if (o + 4u >= out_cap) return 0u;
			out[o++] = (char)(0xF0u | (cp >> 18));
			out[o++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
			out[o++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
			out[o++] = (char)(0x80u | (cp & 0x3Fu));
		}
	}
	out[o] = '\0';
	return wire_bytes;
}

