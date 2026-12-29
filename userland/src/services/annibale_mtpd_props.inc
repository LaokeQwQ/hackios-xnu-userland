#pragma once
static int handle_get_device_prop(struct mtpd_ctx *ctx, uint16_t op, uint32_t txid, uint32_t prop_code)
{
	struct mtpd_buf b;
	int rc;

	mbuf_init(&b);
	if (prop_code == MTP_DPROP_FRIENDLY_NAME) {
		if (op == MTP_OP_GET_DEVICE_PROP_DESC) {
			mbuf_put_u16(&b, MTP_DPROP_FRIENDLY_NAME);
			mbuf_put_u16(&b, MTP_TYPE_STR);
			mbuf_put_u8(&b, 0x00u); /* GetOnly */
			mbuf_put_ptp_str(&b, ctx->friendly_name); /* Factory default */
			mbuf_put_ptp_str(&b, ctx->friendly_name); /* Current value */
			mbuf_put_u8(&b, 0x00u); /* FormFlag = None */
		} else {
			mbuf_put_ptp_str(&b, ctx->friendly_name);
		}
	} else if (prop_code == MTP_DPROP_BATTERY_LEVEL) {
		if (op == MTP_OP_GET_DEVICE_PROP_DESC) {
			mbuf_put_u16(&b, MTP_DPROP_BATTERY_LEVEL);
			mbuf_put_u16(&b, MTP_TYPE_UINT8);
			mbuf_put_u8(&b, 0x00u); /* GetOnly */
			mbuf_put_u8(&b, 100u);  /* Default */
			mbuf_put_u8(&b, 100u);  /* Current */
			mbuf_put_u8(&b, 0x01u); /* FormFlag = Range */
			mbuf_put_u8(&b, 0u);    /* Min */
			mbuf_put_u8(&b, 100u);  /* Max */
			mbuf_put_u8(&b, 1u);    /* Step */
		} else {
			mbuf_put_u8(&b, 100u);
		}
	} else {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_DEV_PROP_NOT_SUPP, txid, 0u, NULL);
	}

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, op, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_obj_props_supported(struct mtpd_ctx *ctx, uint32_t txid)
{
	struct mtpd_buf b;
	int rc;
	mtpd_lock(ctx);
	uint8_t open = ctx->session_open;
	mtpd_unlock(ctx);
	if (!open) {
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	mbuf_init(&b);
	mbuf_put_u16_array(&b, k_supported_obj_props, K_NUM_OBJ_PROPS);
	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROPS_SUPPORTED, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_obj_prop_desc(struct mtpd_ctx *ctx, uint32_t txid, uint32_t prop_code)
{
	uint16_t dt;
	struct mtpd_buf b;
	int rc;

	mtpd_lock(ctx);
	uint8_t open = ctx->session_open;
	mtpd_unlock(ctx);
	if (!open) {
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	dt = mtpd_obj_prop_datatype((uint16_t)prop_code);
	if (dt == 0u) {
		return mtpd_send_response(ctx, MTP_RESP_OBJ_PROP_NOT_SUPP, txid, 0u, NULL);
	}
	mbuf_init(&b);
	mbuf_put_u16(&b, (uint16_t)prop_code);
	mbuf_put_u16(&b, dt);
	/* Allow safe in-sandbox rename via SetObjectPropValue on ObjectFileName (0xDC07). */
	mbuf_put_u8(&b, (prop_code == MTP_OPROP_OBJECT_FILENAME) ? 0x01u : 0x00u);
	switch (dt) {
	case MTP_TYPE_UINT16: mbuf_put_u16(&b, 0u); break;
	case MTP_TYPE_UINT32: mbuf_put_u32(&b, 0u); break;
	case MTP_TYPE_UINT64: mbuf_put_u64(&b, 0u); break;
	case MTP_TYPE_UINT128: mbuf_put_u128(&b, 0u, 0u); break;
	case MTP_TYPE_STR: mbuf_put_u8(&b, 0u); break;
	default: break;
	}
	mbuf_put_u32(&b, 0u);   /* GroupCode */
	mbuf_put_u8(&b, 0x00u); /* FormFlag = None */

	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_DESC, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static int handle_get_obj_prop_value(struct mtpd_ctx *ctx, uint32_t txid,
                                     uint32_t handle, uint32_t prop_code)
{
	struct mtpd_obj *o;
	struct mtpd_storage *st;
	struct stat sb;
	struct mtpd_buf b;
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
	mbuf_init(&b);
	bool ok = mtpd_encode_obj_prop_value(&b, o, (uint16_t)prop_code);
	mtpd_unlock(ctx);
	if (!ok) {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_OBJ_PROP_NOT_SUPP, txid, 0u, NULL);
	}
	rc = b.oom ? -ENOMEM : mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_VALUE, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static void mtpd_update_renamed_prefix_locked(struct mtpd_ctx *ctx, uint32_t storage_id,
                                              const char *old_prefix, const char *new_prefix)
{
	size_t olen = strlen(old_prefix);
	for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
		struct mtpd_obj *c = &ctx->objs[i];
		if (c->deleted || c->storage_id != storage_id || !c->full_path) continue;
		if (strncmp(c->full_path, old_prefix, olen) == 0 && c->full_path[olen] == '/') {
			char updated[PATH_MAX];
			int n = snprintf(updated, sizeof(updated), "%s%s", new_prefix, c->full_path + olen);
			if (n > 0 && (size_t)n < sizeof(updated)) {
				char *dup = strdup(updated);
				if (dup) {
					free(c->full_path);
					c->full_path = dup;
				}
			}
		}
	}
}

static int handle_set_obj_prop_value(struct mtpd_ctx *ctx, uint32_t txid,
                                     uint32_t handle, uint32_t prop_code)
{
	uint8_t hdr[MTP_HDR_BYTES];
	uint8_t pbuf[520];
	uint32_t data_len, payload_len;
	uint16_t dtype, dcode;
	int rc;

	/* Always consume Host->Device Data container first to keep Bulk OUT synchronized. */
	rc = mtpd_read_exact(ctx, hdr, MTP_HDR_BYTES);
	if (rc < 0) return rc;
	data_len = rd_le32(hdr + 0u);
	dtype = rd_le16(hdr + 4u);
	dcode = rd_le16(hdr + 6u);
	if (dtype != MTP_CONTAINER_DATA || dcode != MTP_OP_SET_OBJ_PROP_VALUE || data_len < MTP_HDR_BYTES) {
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	payload_len = data_len - MTP_HDR_BYTES;
	if (payload_len > sizeof(pbuf)) {
		rc = mtpd_drain_rx_bytes(ctx, payload_len);
		if (rc < 0) return rc;
		return mtpd_send_response(ctx, MTP_RESP_INVALID_PARAMETER, txid, 0u, NULL);
	}
	if (payload_len > 0u) {
		rc = mtpd_read_exact(ctx, pbuf, payload_len);
		if (rc < 0) return rc;
	}

	if (prop_code != MTP_OPROP_OBJECT_FILENAME && prop_code != MTP_OPROP_NAME) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	char new_name[256];
	if (mtpd_decode_ptp_str(pbuf, payload_len, new_name, sizeof(new_name)) == 0u ||
	    !mtpd_validate_filename(new_name)) {
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}

	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	struct mtpd_obj *o = mtpd_find_obj(ctx, handle);
	if (!o || (ctx->pending_send && handle == ctx->pending_handle)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	struct mtpd_storage *st = mtpd_find_storage(ctx, o->storage_id);
	if (!st || !st->root_ready) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_STORAGE_ID, txid, 0u, NULL);
	}
	const char *parent_dir = st->root_real;
	if (o->parent_handle != 0u) {
		struct mtpd_obj *po = mtpd_find_obj(ctx, o->parent_handle);
		if (!po || !po->is_dir) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_PARENT_OBJECT, txid, 0u, NULL);
		}
		parent_dir = po->full_path;
	}
	char new_path[PATH_MAX];
	if (!mtpd_build_safe_child_path(st, parent_dir, new_name, new_path)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	struct stat old_sb, new_sb;
	if (!mtpd_verify_existing_path_safe(st, o->full_path, &old_sb)) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
	}
	if (strcmp(o->full_path, new_path) == 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
	}
	/* Refuse clobbering any existing file, directory, or symlink. */
	if (lstat(new_path, &new_sb) == 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	if (rename(o->full_path, new_path) != 0) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_ACCESS_DENIED, txid, 0u, NULL);
	}
	char *dup_name = strdup(new_name);
	char *dup_path = strdup(new_path);
	if (dup_name && dup_path) {
		char old_copy[PATH_MAX];
		snprintf(old_copy, sizeof(old_copy), "%.*s", (int)(sizeof(old_copy) - 1u), o->full_path);
		bool was_dir = (o->is_dir != 0u);
		uint32_t sid = o->storage_id;
		free(o->name);
		free(o->full_path);
		o->name = dup_name;
		o->full_path = dup_path;
		o->format = mtpd_guess_format(new_name, was_dir);
		if (was_dir) {
			mtpd_update_renamed_prefix_locked(ctx, sid, old_copy, new_path);
		}
	} else {
		free(dup_name);
		free(dup_path);
	}
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

static bool mtpd_is_descendant_within_depth(struct mtpd_ctx *ctx, const struct mtpd_obj *o,
                                            uint32_t ancestor_handle, uint32_t max_depth)
{
	uint32_t cur = o->parent_handle;
	uint32_t d = 1u;
	if (ancestor_handle == 0u) {
		if (o->parent_handle == 0u) return max_depth >= 1u;
		while (cur != 0u && d < MTP_MAX_DEPTH) {
			const struct mtpd_obj *p = mtpd_find_obj(ctx, cur);
			if (!p) return false;
			cur = p->parent_handle;
			d++;
		}
		return d <= max_depth;
	}
	while (cur != 0u && d <= max_depth && d < MTP_MAX_DEPTH) {
		if (cur == ancestor_handle) return true;
		const struct mtpd_obj *p = mtpd_find_obj(ctx, cur);
		if (!p) return false;
		cur = p->parent_handle;
		d++;
	}
	return false;
}

static void mtpd_append_proplist_for_obj(struct mtpd_buf *b, const struct mtpd_obj *o,
                                         uint32_t prop_code, uint32_t *elem_count)
{
	if (prop_code == 0u || prop_code == 0xFFFFFFFFu) {
		for (uint32_t pi = 0u; pi < K_NUM_OBJ_PROPS; ++pi) {
			uint16_t pc = k_supported_obj_props[pi];
			uint16_t dt = mtpd_obj_prop_datatype(pc);
			mbuf_put_u32(b, o->handle);
			mbuf_put_u16(b, pc);
			mbuf_put_u16(b, dt);
			(void)mtpd_encode_obj_prop_value(b, o, pc);
			(*elem_count)++;
		}
	} else {
		uint16_t pc = (uint16_t)prop_code;
		uint16_t dt = mtpd_obj_prop_datatype(pc);
		if (dt != 0u) {
			mbuf_put_u32(b, o->handle);
			mbuf_put_u16(b, pc);
			mbuf_put_u16(b, dt);
			(void)mtpd_encode_obj_prop_value(b, o, pc);
			(*elem_count)++;
		}
	}
}

static int handle_get_obj_prop_list(struct mtpd_ctx *ctx, uint32_t txid,
                                    uint32_t nparams, const uint32_t *params)
{
	uint32_t handle = nparams >= 1u ? params[0] : 0u;
	uint32_t fmt = nparams >= 2u ? params[1] : 0u;
	uint32_t prop_code = nparams >= 3u ? params[2] : 0u;
	uint32_t group_code = nparams >= 4u ? params[3] : 0u;
	uint32_t depth = nparams >= 5u ? params[4] : 0u;
	struct mtpd_buf b;
	uint32_t elem_count = 0u;
	int rc;

	(void)group_code;
	mtpd_lock(ctx);
	if (!ctx->session_open) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_SESSION_NOT_OPEN, txid, 0u, NULL);
	}
	if (prop_code != 0u && prop_code != 0xFFFFFFFFu &&
	    mtpd_obj_prop_datatype((uint16_t)prop_code) == 0u) {
		mtpd_unlock(ctx);
		return mtpd_send_response(ctx, MTP_RESP_OBJ_PROP_NOT_SUPP, txid, 0u, NULL);
	}

	if (handle == 0xFFFFFFFFu || handle == 0u) {
		mtpd_ensure_scanned(ctx, 0xFFFFFFFFu, 0u, depth != 1u);
	} else {
		struct mtpd_obj *target = mtpd_find_obj(ctx, handle);
		if (!target) {
			mtpd_unlock(ctx);
			return mtpd_send_response(ctx, MTP_RESP_INVALID_OBJECT_HANDLE, txid, 0u, NULL);
		}
		if (target->is_dir && depth > 0u) {
			mtpd_ensure_scanned(ctx, target->storage_id, handle, depth > 1u);
		}
	}

	mbuf_init(&b);
	mbuf_put_u32(&b, 0u); /* placeholder for num_elements */

	if (handle == 0xFFFFFFFFu) {
		for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
			const struct mtpd_obj *o = &ctx->objs[i];
			if (o->deleted) continue;
			if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) continue;
			if (depth == 1u && o->parent_handle != 0u) continue;
			mtpd_append_proplist_for_obj(&b, o, prop_code, &elem_count);
		}
	} else if (handle == 0u) {
		if (depth > 0u) {
			for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
				const struct mtpd_obj *o = &ctx->objs[i];
				if (o->deleted) continue;
				if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) continue;
				if (depth == 0xFFFFFFFFu || mtpd_is_descendant_within_depth(ctx, o, 0u, depth)) {
					mtpd_append_proplist_for_obj(&b, o, prop_code, &elem_count);
				}
			}
		}
	} else {
		const struct mtpd_obj *self = mtpd_find_obj(ctx, handle);
		if (self) {
			if (fmt == 0u || fmt == 0xFFFFFFFFu || self->format == fmt) {
				mtpd_append_proplist_for_obj(&b, self, prop_code, &elem_count);
			}
			if (self->is_dir && depth > 0u) {
				for (uint32_t i = 0u; i < ctx->obj_count; ++i) {
					const struct mtpd_obj *o = &ctx->objs[i];
					if (o->deleted || o->handle == handle) continue;
					if (fmt != 0u && fmt != 0xFFFFFFFFu && o->format != fmt) continue;
					if (mtpd_is_descendant_within_depth(ctx, o, handle, depth)) {
						mtpd_append_proplist_for_obj(&b, o, prop_code, &elem_count);
					}
				}
			}
		}
	}
	mtpd_unlock(ctx);
	mtpd_watcher_kick(ctx);

	if (b.oom || b.len < 4u) {
		mbuf_free(&b);
		return mtpd_send_response(ctx, MTP_RESP_GENERAL_ERROR, txid, 0u, NULL);
	}
	wr_le32(b.data, elem_count);
	rc = mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_LIST, txid, b.data, b.len);
	mbuf_free(&b);
	if (rc < 0) return rc;
	return mtpd_send_response(ctx, MTP_RESP_OK, txid, 0u, NULL);
}

