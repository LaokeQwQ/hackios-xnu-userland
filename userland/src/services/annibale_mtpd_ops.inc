#pragma once
/* ---- Individual MTP Command Handlers ---- */
static int handle_get_device_info(struct mtpd_ctx *ctx, uint32_t txid)
{
	static const uint16_t ops[] = {
		MTP_OP_GET_DEVICE_INFO,
		MTP_OP_OPEN_SESSION,
		MTP_OP_CLOSE_SESSION,
		MTP_OP_GET_STORAGE_IDS,
		MTP_OP_GET_STORAGE_INFO,
		MTP_OP_GET_NUM_OBJECTS,
		MTP_OP_GET_OBJECT_HANDLES,
		MTP_OP_GET_OBJECT_INFO,
		MTP_OP_GET_OBJECT,
		MTP_OP_GET_THUMB,
		MTP_OP_DELETE_OBJECT,
		MTP_OP_SEND_OBJECT_INFO,
		MTP_OP_SEND_OBJECT,
		MTP_OP_RESET_DEVICE,
		MTP_OP_GET_DEVICE_PROP_DESC,
		MTP_OP_GET_DEVICE_PROP_VALUE,
		MTP_OP_GET_PARTIAL_OBJECT,
		MTP_OP_GET_PARTIAL_OBJECT_64,
		MTP_OP_GET_OBJ_PROPS_SUPPORTED,
		MTP_OP_GET_OBJ_PROP_DESC,
		MTP_OP_GET_OBJ_PROP_VALUE,
		MTP_OP_SET_OBJ_PROP_VALUE,
		MTP_OP_GET_OBJ_PROP_LIST,
	};
	static const uint16_t events[] = {
		0x4002u, 0x4003u, 0x4004u, 0x4005u, 0x4006u, 0x4007u, 0x400Au
	};
	static const uint16_t dprops[] = {
		MTP_DPROP_BATTERY_LEVEL,
		MTP_DPROP_FRIENDLY_NAME,
	};
	static const uint16_t fmts[] = {
		MTP_FMT_UNDEFINED,
		MTP_FMT_ASSOCIATION,
		MTP_FMT_TEXT,
		MTP_FMT_WAV,
		MTP_FMT_MP3,
		MTP_FMT_MOV,
		MTP_FMT_EXIF_JPEG,
		MTP_FMT_PNG,
		MTP_FMT_HEIF,
		MTP_FMT_MP4,
	};
	struct mtpd_buf b;
	int rc;

	mbuf_init(&b);
	mbuf_put_u16(&b, 100u);                       /* StandardVersion = 1.00 */
	mbuf_put_u32(&b, 6u);                         /* MTPVendorExtensionID = 6 (Microsoft) */
	mbuf_put_u16(&b, 100u);                       /* MTPVersion = 1.00 */
	mbuf_put_ptp_str(&b, "microsoft.com: 1.0;");  /* MTPExtensions */
	mbuf_put_u16(&b, 0u);                         /* FunctionalMode = Standard */
	mbuf_put_u16_array(&b, ops, (uint32_t)(sizeof(ops) / sizeof(ops[0])));
	mbuf_put_u16_array(&b, events, (uint32_t)(sizeof(events) / sizeof(events[0])));
	mbuf_put_u16_array(&b, dprops, (uint32_t)(sizeof(dprops) / sizeof(dprops[0])));
	mbuf_put_u16_array(&b, NULL, 0u);             /* CaptureFormats */
	mbuf_put_u16_array(&b, fmts, (uint32_t)(sizeof(fmts) / sizeof(fmts[0])));
	mbuf_put_ptp_str(&b, "UniXNU");               /* Manufacturer */
	mbuf_put_ptp_str(&b, ctx->friendly_name);     /* Model */
	mbuf_put_ptp_str(&b, "26.6.2-MTP1.1");        /* DeviceVersion */
	mbuf_put_ptp_str(&b, ctx->serial_str);        /* SerialNumber */

	if (b.oom) {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	rc = mtpd_send_data_buf(ctx, MTP_OP_GET_DEVICE_INFO, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_storage_ids(struct mtpd_ctx *ctx, uint32_t txid)
{
	struct mtpd_buf b;
	uint32_t count = 0u;
	int rc;
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_refresh_storage_roots(ctx);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].root_ready) count++;
	}
	mbuf_init(&b);
	mbuf_put_u32(&b, count);
	for (uint32_t i = 0u; i < MTP_NUM_STORAGES; ++i) {
		if (ctx->storages[i].root_ready) mbuf_put_u32(&b, ctx->storages[i].id);
	}
	mtpd_unlock(ctx);
	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_STORAGE_IDS, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_storage_info(struct mtpd_ctx *ctx, uint32_t txid, uint32_t storage_id)
{
	struct mtpd_storage *st;
	struct statvfs vfs;
	struct mtpd_buf b;
	uint64_t max_cap = 0u;
	uint64_t free_bytes = 0u;
	char root_copy[PATH_MAX];
	char desc_copy[64], label_copy[32];
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_refresh_storage_roots(ctx);
	st = mtpd_find_storage(ctx, storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	snprintf(root_copy, sizeof(root_copy), "%.*s", (int)(sizeof(root_copy) - 1u), st->root_real);
	snprintf(desc_copy, sizeof(desc_copy), "%.*s", (int)(sizeof(desc_copy) - 1u), st->desc);
	snprintf(label_copy, sizeof(label_copy), "%.*s", (int)(sizeof(label_copy) - 1u), st->label);
	mtpd_unlock(ctx);

	if (statvfs(root_copy, &vfs) == 0) {
		uint64_t frsize = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
		max_cap = (uint64_t)vfs.f_blocks * frsize;
		free_bytes = (uint64_t)vfs.f_bavail * frsize;
	}

	mbuf_init(&b);
	mbuf_put_u16(&b, 0x0003u);         /* StorageType: Fixed RAM / Internal */
	mbuf_put_u16(&b, 0x0002u);         /* FilesystemType: Generic Hierarchical */
	mbuf_put_u16(&b, 0x0000u);         /* AccessCapability: Read-Write */
	mbuf_put_u64(&b, max_cap);         /* MaxCapacity */
	mbuf_put_u64(&b, free_bytes);      /* FreeSpaceInBytes */
	mbuf_put_u32(&b, 0xFFFFFFFFu);     /* FreeSpaceInImages/Objects */
	mbuf_put_ptp_str(&b, desc_copy);   /* StorageDescription */
	mbuf_put_ptp_str(&b, label_copy);  /* VolumeLabel */

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_STORAGE_INFO, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static bool mtpd_obj_matches_query(const struct mtpd_obj *o, uint32_t storage_id,
                                   uint32_t fmt, uint32_t parent_req)
{
	if (o->deleted) return false;
	if (storage_id != 0xFFFFFFFFu && o->storage_id != storage_id) return false;
	if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) return false;
	if (parent_req == 0u) return true;
	if (parent_req == 0xFFFFFFFFu) return o->parent_handle == 0u;
	return o->parent_handle == parent_req;
}

static int handle_get_num_or_handles(struct mtpd_ctx *ctx, uint16_t op, uint32_t txid,
                                     uint32_t nparams, const uint32_t *params)
{
	uint32_t storage_id = nparams >= 1u ? params[0] : 0xFFFFFFFFu;
	uint32_t fmt = nparams >= 2u ? params[1] : 0u;
	uint32_t parent = nparams >= 3u ? params[2] : 0u;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	if (storage_id != 0xFFFFFFFFu && mtpd_storage_index(ctx, storage_id) < 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	if (parent != 0u && parent != 0xFFFFFFFFu) {
		struct mtpd_obj *po = mtpd_find_obj(ctx, parent);
		if (!po || !po->is_dir) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_PARENT_OBJECT, txid, 0u, NULL);
		}
	}

	bool recursive = (parent == 0u);
	mtpd_ensure_scanned(ctx, storage_id, parent, recursive);

	uint32_t count = 0u;
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		if (mtpd_obj_matches_query(&ctx->objs[i], storage_id, fmt, parent)) {
			count++;
		}
	}

	if (op == MTP_OP_GET_NUM_OBJECTS) {
		mtpd_unlock(ctx);
		mtpd_watcher_kick(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 1u, &count);
	}

	struct mtpd_buf b;
	mbuf_init(&b);
	mbuf_put_u32(&b, count);
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		if (mtpd_obj_matches_query(&ctx->objs[i], storage_id, fmt, parent)) {
			mbuf_put_u32(&b, ctx->objs[i].handle);
		}
	}
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);
	int rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, op, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_object_info(struct mtpd_ctx *ctx, uint32_t txid, uint32_t handle)
{
	struct mtpd_obj *o;
	struct mtpd_storage *st;
	struct stat sb;
	struct mtpd_buf b;
	char ctime_s[32], mtime_s[32], path_copy[PATH_MAX], name_copy[256];
	uint32_t size32, storage_id, parent_handle;
	uint16_t format, thumb_fmt = 0u;
	uint32_t thumb_size = 0u;
	uint8_t is_dir;
	uint64_t fsize;
	int64_t fctime, fmtime;
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	st = mtpd_find_storage(ctx, o->storage_id);
	if (!o->is_dir && st && mtpd_verify_existing_path_safe(st, o->full_path, &sb) && S_ISREG(sb.st_mode)) {
		o->size = sb.st_size > 0 ? (uint64_t)sb.st_size : 0u;
		o->mtime = (int64_t)sb.st_mtime;
		o->ctime = (int64_t)sb.st_ctime;
	}
	storage_id = o->storage_id;
	format = o->format;
	parent_handle = o->parent_handle;
	is_dir = o->is_dir;
	fsize = o->size;
	fctime = o->ctime;
	fmtime = o->mtime;
	snprintf(name_copy, sizeof(name_copy), "%.*s", (int)(sizeof(name_copy) - 1u), o->name);
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	if (!is_dir && format == MTP_FMT_EXIF_JPEG) {
		size_t scan_cap = sizeof(ctx->stream_buf) < MTP_EXIF_SCAN_MAX
		                      ? sizeof(ctx->stream_buf)
		                      : MTP_EXIF_SCAN_MAX;
		if (mtpd_probe_jpeg_thumb_file(path_copy, ctx->stream_buf, scan_cap,
		                               NULL, &thumb_size)) {
			thumb_fmt = MTP_FMT_EXIF_JPEG;
		}
	}

	size32 = fsize >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)fsize;
	mtpd_format_ptp_time(fctime, ctime_s);
	mtpd_format_ptp_time(fmtime, mtime_s);

	mbuf_init(&b);
	mbuf_put_u32(&b, storage_id);                           /* StorageID */
	mbuf_put_u16(&b, format);                               /* ObjectFormat */
	mbuf_put_u16(&b, 0x0000u);                              /* ProtectionStatus */
	mbuf_put_u32(&b, size32);                               /* ObjectCompressedSize */
	mbuf_put_u16(&b, thumb_fmt);                            /* ThumbFormat */
	mbuf_put_u32(&b, thumb_size);                           /* ThumbCompressedSize */
	mbuf_put_u32(&b, 0u);                                   /* ThumbPixWidth */
	mbuf_put_u32(&b, 0u);                                   /* ThumbPixHeight */
	mbuf_put_u32(&b, 0u);                                   /* ImagePixWidth */
	mbuf_put_u32(&b, 0u);                                   /* ImagePixHeight */
	mbuf_put_u32(&b, 0u);                                   /* ImageBitDepth */
	mbuf_put_u32(&b, parent_handle);                        /* ParentObject */
	mbuf_put_u16(&b, is_dir ? 0x0001u : 0x0000u);           /* AssociationType (GenericFolder) */
	mbuf_put_u32(&b, 0u);                                   /* AssociationDesc */
	mbuf_put_u32(&b, 0u);                                   /* SequenceNumber */
	mbuf_put_ptp_str(&b, name_copy);                        /* Filename */
	mbuf_put_ptp_str(&b, ctime_s);                          /* CaptureDate */
	mbuf_put_ptp_str(&b, mtime_s);                          /* ModificationDate */
	mbuf_put_ptp_str(&b, "");                               /* Keywords */

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJECT_INFO, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_thumb(struct mtpd_ctx *ctx, uint32_t txid, uint32_t handle)
{
	struct mtpd_obj *o;
	struct mtpd_storage st_copy;
	char path_copy[PATH_MAX];
	uint16_t format;
	struct stat sb;
	size_t thumb_off = 0u;
	uint32_t thumb_len = 0u;
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o || o->is_dir) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_NO_THUMBNAIL, txid, 0u, NULL);
	}
	st_copy = *st;
	format = o->format;
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	if (format != MTP_FMT_EXIF_JPEG || !mtpd_verify_existing_path_safe(&st_copy, path_copy, &sb) ||
	    !S_ISREG(sb.st_mode)) {
		return mtpd_send_response(ctx, MTP_RESP_NO_THUMBNAIL, txid, 0u, NULL);
	}
	size_t scan_cap = sizeof(ctx->stream_buf) < MTP_EXIF_SCAN_MAX
	                      ? sizeof(ctx->stream_buf)
	                      : MTP_EXIF_SCAN_MAX;
	if (!mtpd_probe_jpeg_thumb_file(path_copy, ctx->stream_buf, scan_cap,
	                                &thumb_off, &thumb_len)) {
		return mtpd_send_response(ctx, MTP_RESP_NO_THUMBNAIL, txid, 0u, NULL);
	}
	/* Move extracted EXIF thumbnail in-place behind 12B MTP DATA header (0 malloc, 0 overlap UB). */
	uint32_t total = MTP_HDR_BYTES + thumb_len;
	memmove(ctx->stream_buf + MTP_HDR_BYTES, ctx->stream_buf + thumb_off, thumb_len);
	wr_le32(ctx->stream_buf + 0u, total);
	wr_le16(ctx->stream_buf + 4u, MTP_CONTAINER_DATA);
	wr_le16(ctx->stream_buf + 6u, MTP_OP_GET_THUMB);
	wr_le32(ctx->stream_buf + 8u, txid);
	rc = mtpd_write_all(ctx, ctx->stream_buf, total);
	if (rc < 0) return rc;
	rc = mtpd_finish_tx_container(ctx, total);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_object_range(struct mtpd_ctx *ctx, uint16_t op, uint32_t txid,
                                   uint32_t handle, uint64_t offset, uint64_t req_len,
                                   bool partial)
{
	struct mtpd_obj *o;
	struct mtpd_storage st_copy;
	char path_copy[PATH_MAX];
	struct stat sb;
	int fd, rc;
	uint64_t file_size, to_send, sent = 0u, total_wire;
	uint8_t hdr[MTP_HDR_BYTES];

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o || o->is_dir) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	st_copy = *st;
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	if (!mtpd_verify_existing_path_safe(&st_copy, path_copy, &sb) || !S_ISREG(sb.st_mode)) {
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}

	fd = open(path_copy, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
		close(fd);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	file_size = sb.st_size > 0 ? (uint64_t)sb.st_size : 0u;
	mtpd_lock(ctx);
	o = mtpd_find_obj(ctx, handle);
	if (o) o->size = file_size;
	mtpd_unlock(ctx);

	if (partial) {
		if (offset >= file_size || offset > (uint64_t)INT64_MAX) {
			to_send = 0u;
		} else {
			uint64_t rem = file_size - offset;
			to_send = req_len < rem ? req_len : rem;
		}
		if (offset > 0u && to_send > 0u && lseek(fd, (off_t)offset, SEEK_SET) < 0) {
			close(fd);
			return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
		}
	} else {
		to_send = file_size;
	}

	total_wire = (uint64_t)MTP_HDR_BYTES + to_send;
	wr_le32(hdr + 0u, total_wire >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)total_wire);
	wr_le16(hdr + 4u, MTP_CONTAINER_DATA);
	wr_le16(hdr + 6u, op);
	wr_le32(hdr + 8u, txid);

	/* Stream 12-byte MTP DATA header coalesced with the leading file payload in
	 * constant 128 KiB memory chunks. Never emit an isolated 12-byte Bulk IN write
	 * or an unaligned mid-stream chunk (< 512/1024 MPS) that could prematurely
	 * terminate the MTP container on Windows WpdMtp.dll. */
	size_t first_cap = mtpd_first_chunk_payload_cap(sizeof(ctx->stream_buf));
	size_t first_want = to_send < (uint64_t)first_cap ? (size_t)to_send : first_cap;
	size_t first_got = 0u;
	memcpy(ctx->stream_buf, hdr, MTP_HDR_BYTES);
	rc = 0;
	while (first_got < first_want) {
		ssize_t r = read(fd, ctx->stream_buf + MTP_HDR_BYTES + first_got,
		                 first_want - first_got);
		if (r < 0) {
			if (errno == EINTR) continue;
			rc = -errno;
			break;
		}
		if (r == 0) {
			/* File shrank mid-read: zero-pad remaining promised bytes so USB framing stays intact. */
			memset(ctx->stream_buf + MTP_HDR_BYTES + first_got, 0, first_want - first_got);
			first_got = first_want;
			break;
		}
		first_got += (size_t)r;
	}
	if (rc == 0) {
		rc = mtpd_write_all(ctx, ctx->stream_buf, MTP_HDR_BYTES + first_want);
		sent = (uint64_t)first_want;
	}
	while (rc == 0 && sent < to_send) {
		size_t want = (to_send - sent) > sizeof(ctx->stream_buf)
		                  ? sizeof(ctx->stream_buf)
		                  : (size_t)(to_send - sent);
		size_t got = 0u;
		while (got < want) {
			ssize_t r = read(fd, ctx->stream_buf + got, want - got);
			if (r < 0) {
				if (errno == EINTR) continue;
				rc = -errno;
				break;
			}
			if (r == 0) {
				/* File shrank mid-read: zero-pad remaining promised bytes so USB framing stays intact. */
				memset(ctx->stream_buf + got, 0, want - got);
				got = want;
				break;
			}
			got += (size_t)r;
		}
		if (rc == 0) {
			rc = mtpd_write_all(ctx, ctx->stream_buf, want);
			sent += (uint64_t)want;
		}
	}
	close(fd);
	if (rc < 0) return rc;
	rc = mtpd_finish_tx_container(ctx, total_wire);
	if (rc < 0) return rc;

	if (partial) {
		uint32_t actual = to_send >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)to_send;
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 1u, &actual);
	}
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_delete_object(struct mtpd_ctx *ctx, uint32_t txid, uint32_t handle)
{
	struct mtpd_obj *o;
	struct mtpd_storage st_copy;
	char path_copy[PATH_MAX];
	int rc;

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	o = mtpd_find_obj(ctx, handle);
	if (!o) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	st_copy = *st;
	snprintf(path_copy, sizeof(path_copy), "%.*s", (int)(sizeof(path_copy) - 1u), o->full_path);
	mtpd_unlock(ctx);

	rc = mtpd_delete_tree_safe(&st_copy, path_copy, 0u);
	if (rc < 0) {
		return mtpd_send_response(ctx,
		    (rc == -EACCES || rc == -EPERM) ? MTP_RESP_ACCESS_DENIED : MTP_RESP_GENERAL_ERROR,
		    txid, 0u, NULL);
	}
	mtpd_lock(ctx);
	mtpd_mark_subtree_deleted(ctx, handle);
	mtpd_unlock(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int mtpd_drain_rx_bytes(struct mtpd_ctx *ctx, uint64_t rem)
{
	while (rem > 0u) {
		size_t chunk = rem > sizeof(ctx->stream_buf) ? sizeof(ctx->stream_buf) : (size_t)rem;
		int rc = mtpd_read_exact(ctx, ctx->stream_buf, chunk);
		if (rc < 0) return rc;
		rem -= chunk;
	}
	return 0;
}

static int handle_send_object_info(struct mtpd_ctx *ctx, uint32_t txid,
                                   uint32_t nparams, const uint32_t *params)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint32_t req_storage = nparams >= 1u ? params[0] : 0u;
	uint32_t req_parent = nparams >= 2u ? params[1] : 0u;
	uint32_t data_len, payload_len;
	uint16_t dtype, dcode;
	uint8_t *payload;
	int rc;

	/* Always consume the Host->Device Data container first so the Bulk OUT stream stays aligned. */
	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) return rc;
	data_len = rd_le32(hdr + 0u);
	dtype = rd_le16(hdr + 4u);
	dcode = rd_le16(hdr + 6u);
	if (dtype != MTP_CONTAINER_DATA || dcode != MTP_OP_SEND_OBJECT_INFO || data_len < MTP_HDR_BYTES) {
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	payload_len = data_len - MTP_HDR_BYTES;
	if (payload_len > MTP_MAX_OBJINFO_BYTES) {
		rc = mtpd_drain_rx_bytes(ctx, payload_len);
		if (rc < 0) return rc;
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}
	payload = (uint8_t *)malloc(payload_len ? payload_len : 1u);
	if (!payload) {
		rc = mtpd_drain_rx_bytes(ctx, payload_len);
		if (rc < 0) return rc;
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	if (payload_len > 0u) {
		rc = mtpd_read_exact(ctx, payload, payload_len);
		if (rc < 0) {
			free(payload);
			return rc;
		}
	}

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		free(payload);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_unlock(ctx);
	if (payload_len < 53u) {
		free(payload);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}

	uint16_t obj_fmt = rd_le16(payload + 4u);
	uint32_t obj_size = rd_le32(payload + 8u);
	char fname[256];
	size_t consumed = mtpd_decode_ptp_str(payload + 52u, payload_len - 52u, fname, sizeof(fname));
	free(payload);

	if (consumed == 0u || !mtpd_validate_filename(fname)) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mtpd_refresh_storage_roots(ctx);
	uint32_t target_sid = (req_storage == 0u || req_storage == 0xFFFFFFFFu)
	                          ? MTP_STORAGE_DOWNLOADS
	                          : req_storage;
	struct mtpd_storage *st = mtpd_find_storage(ctx, target_sid);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}

	const char *parent_dir = st->root_real;
	uint32_t norm_parent = 0u;
	if (req_parent != 0u && req_parent != 0xFFFFFFFFu) {
		struct mtpd_obj *po = mtpd_find_obj(ctx, req_parent);
		if (!po || !po->is_dir || po->storage_id != st->id) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_PARENT_OBJECT, txid, 0u, NULL);
		}
		parent_dir = po->full_path;
		norm_parent = po->handle;
	}

	char target_path[PATH_MAX];
	if (!mtpd_build_safe_child_path(st, parent_dir, fname, target_path)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	/* Refuse overwriting a pre-existing symlink at target_path. */
	struct stat exist_st;
	bool existed = (lstat(target_path, &exist_st) == 0);
	if (existed && S_ISLNK(exist_st.st_mode)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	if (obj_fmt == MTP_FMT_ASSOCIATION) {
		int mkrc = mkdir(target_path, 0755);
		if (mkrc != 0 && errno != EEXIST) {
			int mkerr = errno;
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx,
			    mkerr == ENOSPC ? MTP_RESP_STORE_FULL : MTP_RESP_ACCESS_DENIED,
			    txid, 0u, NULL);
		}
		if (mkrc == 0 && st->has_owner) {
			mtpd_fchown_dir_nofollow(target_path, st->owner_uid, st->owner_gid);
		}
		struct stat dsb;
		if (!mtpd_verify_existing_path_safe(st, target_path, &dsb) || !S_ISDIR(dsb.st_mode)) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
		}
		struct mtpd_obj *dir_obj = mtpd_add_or_update_obj(
		    ctx, st->id, norm_parent, fname, target_path, MTP_FMT_ASSOCIATION, true,
		    0u, (int64_t)dsb.st_mtime, (int64_t)dsb.st_ctime);
		if (!dir_obj) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
		}
		uint32_t resp[3] = { st->id, norm_parent, dir_obj->handle };
		mtpd_clear_pending_send(ctx);
		mtpd_unlock(ctx);
		mtpd_watcher_kick(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 3u, resp);
	}

	/* Pre-flight free space check so oversized uploads fail fast with STORE_FULL. */
	if (obj_size > 0u && obj_size != 0xFFFFFFFFu) {
		struct statvfs vfs;
		if (statvfs(st->root_real, &vfs) == 0) {
			uint64_t frsize = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
			uint64_t free_bytes = (uint64_t)vfs.f_bavail * frsize;
			if (free_bytes < (uint64_t)obj_size) {
				mtpd_unlock(ctx);
				return mtpd_send_response(ctx, MTP_RESP_STORE_FULL, txid, 0u, NULL);
			}
		}
	}

	/* Regular file: register handle and stage pending SendObject. */
	uint16_t eff_fmt = obj_fmt ? obj_fmt : mtpd_guess_format(fname, false);
	struct mtpd_obj *fobj = mtpd_add_or_update_obj(
	    ctx, st->id, norm_parent, fname, target_path, eff_fmt, false, obj_size,
	    (int64_t)time(NULL), (int64_t)time(NULL));
	if (!fobj) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	ctx->pending_send = 1u;
	ctx->pending_existed = existed ? 1u : 0u;
	ctx->pending_handle = fobj->handle;
	ctx->pending_storage_id = st->id;
	ctx->pending_parent_handle = norm_parent;
	ctx->pending_format = eff_fmt;
	ctx->pending_size = obj_size;
	snprintf(ctx->pending_name, sizeof(ctx->pending_name), "%.*s", (int)(sizeof(ctx->pending_name) - 1u), fname);
	snprintf(ctx->pending_path, sizeof(ctx->pending_path), "%.*s", (int)(sizeof(ctx->pending_path) - 1u), target_path);

	uint32_t resp[3] = { st->id, norm_parent, fobj->handle };
	mtpd_unlock(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 3u, resp);
}

static void mtpd_abort_pending_file(struct mtpd_ctx *ctx, const char *path,
                                    uint32_t handle, uint8_t existed)
{
	if (!existed && path && path[0] != '\0') {
		(void)unlink(path);
	}
	mtpd_lock(ctx);
	if (!existed && handle > 0u) {
		struct mtpd_obj *o = mtpd_find_obj(ctx, handle);
		if (o) o->deleted = 1u;
	}
	mtpd_clear_pending_send(ctx);
	mtpd_unlock(ctx);
}

static int handle_send_object(struct mtpd_ctx *ctx, uint32_t txid)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint32_t data_len;
	uint16_t dtype, dcode;
	uint64_t payload_len;
	uint32_t pend_handle = 0u, pend_sid = 0u;
	uint8_t pend_existed = 0u, is_open = 0u, has_pend = 0u, has_owner = 0u;
	uid_t owner_uid = 0;
	gid_t owner_gid = 0;
	char pend_path[PATH_MAX];
	char root_real[PATH_MAX];
	int rc;

	pend_path[0] = '\0';
	root_real[0] = '\0';

	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) {
		mtpd_lock(ctx);
		if (!ctx->pending_existed && ctx->pending_handle > 0u) {
			struct mtpd_obj *po = mtpd_find_obj(ctx, ctx->pending_handle);
			if (po) po->deleted = 1u;
		}
		mtpd_clear_pending_send(ctx);
		mtpd_unlock(ctx);
		return rc;
	}
	data_len = rd_le32(hdr + 0u);
	dtype = rd_le16(hdr + 4u);
	dcode = rd_le16(hdr + 6u);
	if (dtype != MTP_CONTAINER_DATA || dcode != MTP_OP_SEND_OBJECT ||
	    (data_len != 0xFFFFFFFFu && data_len < MTP_HDR_BYTES)) {
		mtpd_lock(ctx);
		mtpd_clear_pending_send(ctx);
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}

	mtpd_lock(ctx);
	is_open = ctx->session_open;
	has_pend = ctx->pending_send;
	pend_existed = ctx->pending_existed;
	pend_handle = ctx->pending_handle;
	pend_sid = ctx->pending_storage_id;
	payload_len = (data_len == 0xFFFFFFFFu) ? ctx->pending_size : (uint64_t)(data_len - MTP_HDR_BYTES);
	if (has_pend) {
		snprintf(pend_path, sizeof(pend_path), "%.*s", (int)(sizeof(pend_path) - 1u), ctx->pending_path);
		struct mtpd_storage *st = mtpd_find_storage(ctx, pend_sid);
		if (st && st->root_ready) {
			snprintf(root_real, sizeof(root_real), "%.*s", (int)(sizeof(root_real) - 1u), st->root_real);
			has_owner = st->has_owner;
			owner_uid = st->owner_uid;
			owner_gid = st->owner_gid;
		}
	}
	mtpd_unlock(ctx);

	if (!is_open) {
		mtpd_abort_pending_file(ctx, NULL, 0u, 1u);
		if (data_len != 0xFFFFFFFFu) (void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	if (!has_pend) {
		if (data_len != 0xFFFFFFFFu) (void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_NO_VALID_OBJECT_INFO, txid, 0u, NULL);
	}
	if (data_len == 0xFFFFFFFFu && payload_len == 0xFFFFFFFFu) {
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}

	if (root_real[0] == '\0' || !mtpd_path_within_root(pend_path, root_real)) {
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		(void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	/* Write to a same-directory hidden staging file and atomically rename() on completion
	 * so an abrupt SIGKILL, power loss, or USB reset never corrupts an existing file or
	 * leaves a half-written orphan visible in DCIM/Downloads. */
	char tmp_path[PATH_MAX];
	const char *slash = strrchr(pend_path, '/');
	size_t dir_len = slash ? (size_t)(slash - pend_path) : 0u;
	if (!slash || dir_len == 0u || dir_len + 48u >= sizeof(tmp_path)) {
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		(void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	int fd = -1;
	int open_err = EEXIST;
	for (uint32_t seq = 0u; seq < 8u && fd < 0; ++seq) {
		memcpy(tmp_path, pend_path, dir_len);
		int tn = snprintf(tmp_path + dir_len, sizeof(tmp_path) - dir_len,
		                  "/%s%lu_%u_%u", MTP_STAGING_TMP_PREFIX,
		                  (unsigned long)getpid(), pend_handle, seq);
		if (tn <= 0 || (size_t)tn >= sizeof(tmp_path) - dir_len) {
			open_err = ENAMETOOLONG;
			break;
		}
		if (!mtpd_path_within_root(tmp_path, root_real)) {
			open_err = EACCES;
			break;
		}
		fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (fd < 0) {
			open_err = errno;
			if (open_err != EEXIST) break;
		}
	}
	if (fd < 0) {
		uint16_t err_code = (open_err == ENOSPC) ? MTP_RESP_STORE_FULL : MTP_RESP_ACCESS_DENIED;
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		(void)mtpd_drain_rx_bytes(ctx, payload_len);
		return mtpd_send_response(ctx, err_code, txid, 0u, NULL);
	}

	uint64_t rem = payload_len;
	uint64_t written = 0u;
	uint16_t resp_code = MTP_RESP_OK;
	while (rem > 0u) {
		size_t chunk = rem > sizeof(ctx->stream_buf) ? sizeof(ctx->stream_buf) : (size_t)rem;
		rc = mtpd_read_exact(ctx, ctx->stream_buf, chunk);
		if (rc < 0) {
			close(fd);
			(void)unlink(tmp_path);
			mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
			return rc;
		}
		if (resp_code == MTP_RESP_OK) {
			size_t woff = 0u;
			while (woff < chunk) {
				ssize_t w = write(fd, ctx->stream_buf + woff, chunk - woff);
				if (w < 0) {
					if (errno == EINTR) continue;
					resp_code = (errno == ENOSPC) ? MTP_RESP_STORE_FULL : MTP_RESP_GENERAL_ERROR;
					break;
				}
				woff += (size_t)w;
				written += (uint64_t)w;
			}
		}
		rem -= chunk;
	}
	if (resp_code == MTP_RESP_OK && has_owner) {
		if (fchown(fd, owner_uid, owner_gid) != 0) {
			/* Best-effort: succeeds as root on iOS (mobile:mobile); may EPERM in non-root host tests. */
		}
	}
	if (close(fd) != 0 && resp_code == MTP_RESP_OK) {
		resp_code = (errno == ENOSPC) ? MTP_RESP_STORE_FULL : MTP_RESP_GENERAL_ERROR;
	}

	if (resp_code != MTP_RESP_OK) {
		(void)unlink(tmp_path);
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx, resp_code, txid, 0u, NULL);
	}

	/* Re-verify destination is not a symlink right before atomic publish. */
	struct stat dst_sb;
	if (lstat(pend_path, &dst_sb) == 0 && S_ISLNK(dst_sb.st_mode)) {
		(void)unlink(tmp_path);
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	if (rename(tmp_path, pend_path) != 0) {
		int rerr = errno;
		(void)unlink(tmp_path);
		mtpd_abort_pending_file(ctx, NULL, pend_handle, pend_existed);
		return mtpd_send_response(ctx,
		    rerr == ENOSPC ? MTP_RESP_STORE_FULL : MTP_RESP_ACCESS_DENIED,
		    txid, 0u, NULL);
	}

	struct stat sb;
	bool got_stat = (lstat(pend_path, &sb) == 0);
	mtpd_lock(ctx);
	struct mtpd_obj *o = mtpd_find_obj(ctx, pend_handle);
	if (o) {
		o->size = written;
		if (got_stat) {
			o->mtime = (int64_t)sb.st_mtime;
			o->ctime = (int64_t)sb.st_ctime;
		}
	}
	mtpd_clear_pending_send(ctx);
	mtpd_unlock(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

