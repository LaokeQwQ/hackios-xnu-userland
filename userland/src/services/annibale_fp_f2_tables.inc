// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Low-4GiB SHM_BRIDGE, SMCINVOKE marshaling, DMA page pool, and QTEE Session FSM
// for annibale_fp_f2.c.

/* ========================================================================== *
 * Low-4GiB Contiguous DMA / SHM_BRIDGE & SMCINVOKE Builder                   *
 * Strictly gated OFF at boot until live probe-qtee confirms QTEE support.    *
 * ========================================================================== */

static inline bool
fp_align8_u32(uint32_t v, uint32_t *out)
{
	if (out == NULL || v > (UINT32_MAX - (ANNIBALE_GF95_SMCINVOKE_ARG_ALIGN - 1u))) {
		return false;
	}
	*out = (v + (ANNIBALE_GF95_SMCINVOKE_ARG_ALIGN - 1u)) & ~(ANNIBALE_GF95_SMCINVOKE_ARG_ALIGN - 1u);
	return true;
}

void
annibale_fp_f2_qtee_gate_init(struct annibale_fp_f2_qtee_gate *gate)
{
	if (gate == NULL) {
		return;
	}
	memset(gate, 0, sizeof(*gate));
	gate->initialized = true;
	gate->armed = false;                            /* STRICT BOOT-DEFAULT OFF */
	gate->dma_max_phys = ANNIBALE_GF95_QTEE_DMA_MAX_PHYS;
}

void
annibale_fp_f2_qtee_gate_disarm(struct annibale_fp_f2_qtee_gate *gate)
{
	if (gate == NULL) {
		return;
	}
	gate->explicit_opt_in = false;
	gate->armed = false;
}

int
annibale_fp_f2_qtee_gate_apply_caps(struct annibale_fp_f2_qtee_gate *gate,
    const struct annibale_fp_qtee_caps *caps, bool explicit_opt_in)
{
	if (gate == NULL || !gate->initialized || caps == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	gate->armed = false;
	gate->explicit_opt_in = explicit_opt_in;

	/* Absolute security redline: SEP / Apple Pay MUST ALWAYS remain 0 */
	if (caps->sep_apple_pay_supported != 0u) {
		return ANNIBALE_FP_F2_ERR_SEP_REQUIRED;
	}
	if (caps->smcinvoke_call_id != ANNIBALE_FP_QCOM_SMC_SMCINVOKE ||
	    caps->shm_bridge_create_id != ANNIBALE_FP_QCOM_SMC_SHM_CREATE ||
	    caps->qseecompat_apploader_uid != ANNIBALE_FP_QTEE_APPLOADER_UID ||
	    caps->dma_max_phys_addr == 0ULL ||
	    caps->dma_max_phys_addr > ANNIBALE_GF95_QTEE_DMA_MAX_PHYS) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}

	gate->probed = (caps->probed != 0u);
	gate->smcinvoke_avail = (caps->smcinvoke_avail != 0u);
	gate->shm_bridge_avail = (caps->shm_bridge_avail != 0u);
	gate->dma_max_phys = caps->dma_max_phys_addr;

	if (!explicit_opt_in) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!gate->probed || !gate->smcinvoke_avail || !gate->shm_bridge_avail) {
		return ANNIBALE_FP_F2_ERR_QTEE_NOT_READY;
	}

	gate->armed = true;
	return ANNIBALE_FP_F2_OK;
}

bool
annibale_fp_f2_validate_dma_region(uint64_t phys_addr, uint32_t size_bytes, uint64_t max_phys)
{
	if (phys_addr == 0ULL || size_bytes == 0u) {
		return false;
	}
	if ((phys_addr & (uint64_t)(ANNIBALE_GF95_QCOM_PAGE_SIZE - 1u)) != 0ULL) {
		return false;
	}
	if ((size_bytes & (ANNIBALE_GF95_QCOM_PAGE_SIZE - 1u)) != 0u) {
		return false;
	}
	if (size_bytes > ANNIBALE_GF95_QCOM_SHM_MAX_BYTES) {
		return false;
	}
	if (max_phys == 0ULL || max_phys > ANNIBALE_GF95_QTEE_DMA_MAX_PHYS) {
		return false;
	}
	if (phys_addr > max_phys) {
		return false;
	}
	if ((uint64_t)size_bytes > (max_phys - phys_addr + 1ULL)) {
		return false;
	}
	return true;
}

bool
annibale_fp_f2_dma_regions_overlap(const struct annibale_gf95_shm_bridge_desc *a,
    const struct annibale_gf95_shm_bridge_desc *b)
{
	uint64_t a_end, b_end;

	if (a == NULL || b == NULL) {
		return true;
	}
	if (a->size_bytes == 0u || b->size_bytes == 0u) {
		return false;
	}
	if (a->phys_addr > (UINT64_MAX - (uint64_t)a->size_bytes) ||
	    b->phys_addr > (UINT64_MAX - (uint64_t)b->size_bytes)) {
		return true;
	}
	a_end = a->phys_addr + (uint64_t)a->size_bytes;
	b_end = b->phys_addr + (uint64_t)b->size_bytes;
	return !(a_end <= b->phys_addr || b_end <= a->phys_addr);
}

int
annibale_fp_f2_build_shm_bridge_create(const struct annibale_fp_f2_qtee_gate *gate,
    uint64_t phys_addr, uint32_t size_bytes, uint32_t ns_perm, uint32_t s_perm,
    const uint16_t *vmids_opt, uint32_t num_vms, struct annibale_gf95_shm_bridge_desc *out_desc)
{
	uint16_t vms[ANNIBALE_GF95_QCOM_SHM_MAX_VMS];
	uint32_t nvms;
	uint64_t packed_vms = 0ULL;

	if (gate == NULL || !gate->initialized || out_desc == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(out_desc, 0, sizeof(*out_desc));

	if (!gate->armed) {
		return gate->explicit_opt_in ? ANNIBALE_FP_F2_ERR_QTEE_NOT_READY : ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!annibale_fp_f2_validate_dma_region(phys_addr, size_bytes, gate->dma_max_phys)) {
		return ANNIBALE_FP_F2_ERR_DMA_UNSAFE;
	}

	/* W^X enforcement: shared TZ memory MUST NEVER grant EXEC permission */
	if (ns_perm == 0u || (ns_perm & ~ANNIBALE_GF95_QCOM_SCM_PERM_RW) != 0u ||
	    s_perm == 0u || (s_perm & ~ANNIBALE_GF95_QCOM_SCM_PERM_RW) != 0u) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}

	memset(vms, 0, sizeof(vms));
	if (vmids_opt == NULL && num_vms == 0u) {
		nvms = 1u;
		vms[0] = (uint16_t)ANNIBALE_GF95_QCOM_SCM_VMID_HLOS;
	} else {
		if (vmids_opt == NULL || num_vms == 0u || num_vms > ANNIBALE_GF95_QCOM_SHM_MAX_VMS) {
			return ANNIBALE_FP_F2_ERR_INVALID_ARG;
		}
		nvms = num_vms;
		for (uint32_t i = 0u; i < nvms; i++) {
			if (vmids_opt[i] == 0u) {
				return ANNIBALE_FP_F2_ERR_INVALID_ARG;
			}
			for (uint32_t j = 0u; j < i; j++) {
				if (vms[j] == vmids_opt[i]) {
					return ANNIBALE_FP_F2_ERR_INVALID_ARG;
				}
			}
			vms[i] = vmids_opt[i];
		}
	}

	for (uint32_t i = 0u; i < nvms; i++) {
		packed_vms |= ((uint64_t)vms[i]) << (16u * i);
	}

	out_desc->phys_addr       = phys_addr;
	out_desc->size_bytes      = size_bytes;
	out_desc->ns_perm         = ns_perm;
	out_desc->s_perm          = s_perm;
	out_desc->num_ns_vms      = nvms;
	memcpy(out_desc->ns_vmids, vms, sizeof(vms));
	out_desc->create_smc_id   = ANNIBALE_GF95_QCOM_SMC64_SHM_CREATE;
	out_desc->create_arginfo  = ANNIBALE_GF95_QCOM_SCM_ARGS_SHM_NEW;
	out_desc->pfn_and_ns_perm = phys_addr | (uint64_t)ns_perm;
	out_desc->ipfn_and_s_perm = phys_addr | (uint64_t)s_perm;
	out_desc->size_and_flags  = (uint64_t)size_bytes |
	    ((uint64_t)nvms << ANNIBALE_GF95_QCOM_SHM_NUM_VM_SHIFT);
	out_desc->ns_vmids_packed = packed_vms;
	out_desc->delete_smc_id   = ANNIBALE_GF95_QCOM_SMC64_SHM_DELETE;
	out_desc->delete_arginfo  = ANNIBALE_GF95_QCOM_SCM_ARGS_SHM_DEL;
	out_desc->bridge_handle   = 0ULL;
	out_desc->active          = false;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_shm_bridge_activate(struct annibale_gf95_shm_bridge_desc *desc, uint64_t bridge_handle)
{
	if (desc == NULL || bridge_handle == 0ULL ||
	    !annibale_fp_f2_validate_dma_region(desc->phys_addr, desc->size_bytes, ANNIBALE_GF95_QTEE_DMA_MAX_PHYS)) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	desc->bridge_handle = bridge_handle;
	desc->active = true;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_build_shm_bridge_delete(const struct annibale_gf95_shm_bridge_desc *desc,
    uint32_t *out_smc_id, uint32_t *out_arginfo, uint64_t *out_handle)
{
	if (desc == NULL || !desc->active || desc->bridge_handle == 0ULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (out_smc_id != NULL)  *out_smc_id  = desc->delete_smc_id;
	if (out_arginfo != NULL) *out_arginfo = desc->delete_arginfo;
	if (out_handle != NULL)  *out_handle  = desc->bridge_handle;
	return ANNIBALE_FP_F2_OK;
}

void
annibale_fp_f2_shm_bridge_teardown(struct annibale_gf95_shm_bridge_desc *desc, void *mapped_va_opt)
{
	if (desc == NULL) {
		return;
	}
	if (mapped_va_opt != NULL && desc->size_bytes > 0u &&
	    desc->size_bytes <= ANNIBALE_GF95_QCOM_SHM_MAX_BYTES) {
		annibale_fp_f2_wipe(mapped_va_opt, desc->size_bytes);
	}
	annibale_fp_f2_wipe(desc, sizeof(*desc));
}

int
annibale_fp_f2_marshal_smcinvoke_req(const struct annibale_fp_f2_qtee_gate *gate,
    uint32_t tzhandle, uint32_t op,
    const struct annibale_gf95_smcinvoke_buf_slice *bi, uint8_t n_bi,
    const uint32_t *bo_caps, uint8_t n_bo,
    const uint32_t *oi_handles, uint8_t n_oi,
    uint8_t n_oo,
    const struct annibale_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct annibale_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct annibale_gf95_smcinvoke_invoke_desc *out_desc)
{
	uint32_t total_args, in_hdr_bytes, in_cursor, out_hdr_bytes, out_cursor;
	uint32_t counts;
	uint8_t *in_p;

	if (gate == NULL || !gate->initialized || out_desc == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(out_desc, 0, sizeof(*out_desc));

	if (!gate->armed) {
		return gate->explicit_opt_in ? ANNIBALE_FP_F2_ERR_QTEE_NOT_READY : ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (in_shm == NULL || out_shm == NULL || in_buf == NULL || out_buf == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!in_shm->active || !out_shm->active ||
	    in_shm->bridge_handle == 0ULL || out_shm->bridge_handle == 0ULL) {
		return ANNIBALE_FP_F2_ERR_QTEE_NOT_READY;
	}
	if (!annibale_fp_f2_validate_dma_region(in_shm->phys_addr, in_shm->size_bytes, gate->dma_max_phys) ||
	    !annibale_fp_f2_validate_dma_region(out_shm->phys_addr, out_shm->size_bytes, gate->dma_max_phys) ||
	    annibale_fp_f2_dma_regions_overlap(in_shm, out_shm)) {
		return ANNIBALE_FP_F2_ERR_DMA_UNSAFE;
	}

	if (n_bi > 15u || n_bo > 15u || n_oi > 15u || n_oo > 15u) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	total_args = (uint32_t)n_bi + (uint32_t)n_bo + (uint32_t)n_oi + (uint32_t)n_oo;
	if (total_args > ANNIBALE_GF95_SMCINVOKE_MAX_ARGS) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if ((n_bi > 0u && bi == NULL) || (n_bo > 0u && bo_caps == NULL) ||
	    (n_oi > 0u && oi_handles == NULL)) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}

	if (!fp_align8_u32((uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr) +
	    total_args * (uint32_t)sizeof(union annibale_gf95_smcinvoke_tz_arg), &in_hdr_bytes)) {
		return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
	}
	in_cursor = in_hdr_bytes;
	for (uint8_t i = 0u; i < n_bi; i++) {
		uint32_t aligned_len = 0u;
		if (bi[i].len > 0u && bi[i].ptr == NULL) {
			return ANNIBALE_FP_F2_ERR_INVALID_ARG;
		}
		if (!fp_align8_u32(bi[i].len, &aligned_len) ||
		    aligned_len > (UINT32_MAX - in_cursor)) {
			return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
		}
		in_cursor += aligned_len;
	}
	if (in_cursor > in_shm->size_bytes) {
		return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
	}

	if (!fp_align8_u32((uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr) +
	    ((uint32_t)n_bo + (uint32_t)n_oo) * (uint32_t)sizeof(union annibale_gf95_smcinvoke_tz_arg),
	    &out_hdr_bytes)) {
		return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
	}
	out_cursor = out_hdr_bytes;
	for (uint8_t i = 0u; i < n_bo; i++) {
		uint32_t aligned_cap = 0u;
		if (!fp_align8_u32(bo_caps[i], &aligned_cap) ||
		    aligned_cap > (UINT32_MAX - out_cursor)) {
			return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
		}
		out_cursor += aligned_cap;
	}
	if (out_cursor > out_shm->size_bytes) {
		return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
	}

	/* Zero active regions before marshaling to prevent leaking stale memory to TZ */
	memset(in_buf, 0, in_cursor);
	memset(out_buf, 0, out_cursor);

	counts = annibale_fp_f2_pack_smcinvoke_counts(n_bi, n_bo, n_oi, n_oo);
	in_p = (uint8_t *)in_buf;
	fp_wr32(in_p + 0u, tzhandle);
	fp_wr32(in_p + 4u, op);
	fp_wr32(in_p + 8u, counts);

	uint32_t arg_off = (uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr);
	uint32_t data_off = in_hdr_bytes;

	for (uint8_t i = 0u; i < n_bi; i++) {
		uint32_t aligned_len = 0u;
		(void)fp_align8_u32(bi[i].len, &aligned_len);
		fp_wr32(in_p + arg_off, (bi[i].len > 0u) ? data_off : 0u);
		fp_wr32(in_p + arg_off + 4u, bi[i].len);
		if (bi[i].len > 0u) {
			memcpy(in_p + data_off, bi[i].ptr, bi[i].len);
		}
		arg_off += 8u;
		data_off += aligned_len;
	}
	for (uint8_t i = 0u; i < n_bo; i++) {
		fp_wr32(in_p + arg_off, 0u);
		fp_wr32(in_p + arg_off + 4u, bo_caps[i]);
		arg_off += 8u;
	}
	for (uint8_t i = 0u; i < n_oi; i++) {
		fp_wr32(in_p + arg_off, oi_handles[i]);
		fp_wr32(in_p + arg_off + 4u, 0u);
		arg_off += 8u;
	}
	for (uint8_t i = 0u; i < n_oo; i++) {
		fp_wr32(in_p + arg_off, 0u);
		fp_wr32(in_p + arg_off + 4u, 0u);
		arg_off += 8u;
	}

	out_desc->smc_id            = ANNIBALE_FP_QCOM_SMC_SMCINVOKE;
	out_desc->arginfo           = ANNIBALE_GF95_QCOM_SCM_ARGS_SMCINVOKE;
	out_desc->args[0]           = in_shm->phys_addr;
	out_desc->args[1]           = (uint64_t)in_cursor;
	out_desc->args[2]           = out_shm->phys_addr;
	out_desc->args[3]           = (uint64_t)out_cursor;
	out_desc->in_bridge_handle  = in_shm->bridge_handle;
	out_desc->out_bridge_handle = out_shm->bridge_handle;
	out_desc->tzhandle          = tzhandle;
	out_desc->op                = op;
	out_desc->counts            = counts;
	out_desc->in_msg_bytes      = in_cursor;
	out_desc->out_msg_bytes     = out_cursor;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_unmarshal_smcinvoke_resp(const void *out_buf, uint32_t out_len,
    uint8_t n_bo, struct annibale_gf95_smcinvoke_out_slice *bo_out,
    uint8_t n_oo, uint32_t *oo_handles_out,
    int32_t *out_tz_result)
{
	const uint8_t *p = (const uint8_t *)out_buf;
	uint32_t counts, arg_table_end, resp_bo, resp_oo;
	int32_t tz_res;

	if (out_tz_result != NULL) {
		*out_tz_result = -1;
	}
	if (p == NULL || out_len < (uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr)) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if ((n_bo > 0u && bo_out == NULL) || (n_oo > 0u && oo_handles_out == NULL)) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}

	tz_res = (int32_t)fp_rd32(p + 0u);
	counts = fp_rd32(p + 8u);
	if (out_tz_result != NULL) {
		*out_tz_result = tz_res;
	}
	if (tz_res != ANNIBALE_GF95_SMCINVOKE_RESULT_OK) {
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}

	resp_bo = (counts >> 4) & 0x0Fu;
	resp_oo = (counts >> 12) & 0x0Fu;
	if (resp_bo != (uint32_t)n_bo || resp_oo != (uint32_t)n_oo) {
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}
	arg_table_end = (uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr) +
	    ((uint32_t)n_bo + (uint32_t)n_oo) * (uint32_t)sizeof(union annibale_gf95_smcinvoke_tz_arg);
	if (arg_table_end > out_len) {
		return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
	}

	uint32_t arg_off = (uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr);
	for (uint8_t i = 0u; i < n_bo; i++) {
		uint32_t off = fp_rd32(p + arg_off);
		uint32_t sz  = fp_rd32(p + arg_off + 4u);
		arg_off += 8u;
		bo_out[i].actual_len = 0u;
		if (sz > 0u) {
			if (bo_out[i].ptr == NULL || off < arg_table_end ||
			    off > out_len || sz > (out_len - off)) {
				return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
			}
			if (sz > bo_out[i].cap) {
				return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
			}
			memcpy(bo_out[i].ptr, p + off, sz);
			bo_out[i].actual_len = sz;
		}
	}
	for (uint8_t i = 0u; i < n_oo; i++) {
		oo_handles_out[i] = fp_rd32(p + arg_off);
		arg_off += 8u;
	}
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_build_qseecompat_open_loader(const struct annibale_fp_f2_qtee_gate *gate,
    const struct annibale_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct annibale_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct annibale_gf95_smcinvoke_invoke_desc *out_desc)
{
	uint8_t uid_le[4];
	struct annibale_gf95_smcinvoke_buf_slice bi[1];

	fp_wr32(uid_le, ANNIBALE_GF95_QSEECOMPAT_LOADER_UID);
	bi[0].ptr = uid_le;
	bi[0].len = sizeof(uid_le);
	return annibale_fp_f2_marshal_smcinvoke_req(gate,
	    ANNIBALE_GF95_SMCINVOKE_ROOT_OBJ, 0u,
	    bi, 1u, NULL, 0u, NULL, 0u, 1u,
	    in_shm, in_buf, out_shm, out_buf, out_desc);
}

int
annibale_fp_f2_build_qseecompat_mod_cmd(const struct annibale_fp_f2_qtee_gate *gate,
    uint32_t ta_tzhandle, const void *cmd_buf, uint32_t cmd_len, uint32_t resp_cap,
    const uint32_t mem_obj_handles_opt[4],
    const struct annibale_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct annibale_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct annibale_gf95_smcinvoke_invoke_desc *out_desc)
{
	uint8_t mod_wrap[ANNIBALE_GF95_QSEECOM_MOD_CMD_LEN];
	uint8_t cmd_len_le[4];
	uint8_t resp_cap_le[4];
	uint32_t oi[4];
	uint32_t bo_caps[2];
	struct annibale_gf95_smcinvoke_buf_slice bi[4];

	if (ta_tzhandle == 0u || cmd_buf == NULL ||
	    cmd_len < ANNIBALE_GF95_TA_HDR_SIZE || cmd_len > ANNIBALE_GF95_QSEECOM_SBUF_SIZE ||
	    resp_cap < ANNIBALE_GF95_TA_HDR_SIZE || resp_cap > ANNIBALE_GF95_QSEECOM_SBUF_SIZE) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}

	memset(mod_wrap, 0, sizeof(mod_wrap));
	fp_wr32(cmd_len_le, cmd_len);
	fp_wr32(resp_cap_le, resp_cap);
	for (int i = 0; i < 4; i++) {
		oi[i] = (mem_obj_handles_opt != NULL) ? mem_obj_handles_opt[i] : 0u;
	}

	bi[0].ptr = cmd_buf;     bi[0].len = cmd_len;
	bi[1].ptr = mod_wrap;    bi[1].len = sizeof(mod_wrap);
	bi[2].ptr = cmd_len_le;  bi[2].len = sizeof(cmd_len_le);
	bi[3].ptr = resp_cap_le; bi[3].len = sizeof(resp_cap_le);
	bo_caps[0] = resp_cap;
	bo_caps[1] = ANNIBALE_GF95_QSEECOM_MOD_CMD_LEN;

	return annibale_fp_f2_marshal_smcinvoke_req(gate,
	    ta_tzhandle, ANNIBALE_GF95_QSEECOMPAT_OP_MOD_CMD,
	    bi, 4u, bo_caps, 2u, oi, 4u, 0u,
	    in_shm, in_buf, out_shm, out_buf, out_desc);
}

/* ========================================================================== *
 * Low-4GiB DMA Page Pool & QTEE SHM_BRIDGE/SMCINVOKE Session FSM             *
 * Strictly boot-default OFF; fail-closed full secret wipe on error/exit.     *
 * ========================================================================== */

int
annibale_fp_f2_dma_pool_init(struct annibale_fp_f2_dma_pool *pool, const struct annibale_fp_f2_qtee_gate *gate,
    uint64_t base_phys, void *base_va, uint32_t total_bytes, uint32_t slot_bytes)
{
	uint32_t nslots;

	if (pool == NULL || gate == NULL || !gate->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(pool, 0, sizeof(*pool));

	if (!gate->armed) {
		return gate->explicit_opt_in ? ANNIBALE_FP_F2_ERR_QTEE_NOT_READY : ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (base_va == NULL || slot_bytes < ANNIBALE_GF95_QCOM_PAGE_SIZE ||
	    (slot_bytes & (ANNIBALE_GF95_QCOM_PAGE_SIZE - 1u)) != 0u ||
	    total_bytes < slot_bytes || (total_bytes % slot_bytes) != 0u) {
		return ANNIBALE_FP_F2_ERR_DMA_UNSAFE;
	}
	if (!annibale_fp_f2_validate_dma_region(base_phys, total_bytes, gate->dma_max_phys)) {
		return ANNIBALE_FP_F2_ERR_DMA_UNSAFE;
	}
	nslots = total_bytes / slot_bytes;
	if (nslots == 0u || nslots > ANNIBALE_GF95_DMA_POOL_MAX_SLOTS) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}

	annibale_fp_f2_wipe(base_va, total_bytes);
	pool->initialized = true;
	pool->base_phys = base_phys;
	pool->base_va = base_va;
	pool->total_bytes = total_bytes;
	pool->slot_bytes = slot_bytes;
	pool->num_slots = nslots;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_dma_pool_alloc(struct annibale_fp_f2_dma_pool *pool, uint32_t *out_slot_idx,
    uint64_t *out_phys, void **out_va, uint32_t *out_bytes)
{
	if (pool == NULL || !pool->initialized || out_slot_idx == NULL ||
	    out_phys == NULL || out_va == NULL || out_bytes == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	for (uint32_t i = 0u; i < pool->num_slots; i++) {
		if (!pool->slot_in_use[i]) {
			uint64_t pa = pool->base_phys + (uint64_t)i * (uint64_t)pool->slot_bytes;
			uint8_t *va = (uint8_t *)pool->base_va + (size_t)i * (size_t)pool->slot_bytes;
			annibale_fp_f2_wipe(va, pool->slot_bytes);
			pool->slot_in_use[i] = true;
			pool->in_use_count++;
			if (pool->in_use_count > pool->high_watermark) {
				pool->high_watermark = pool->in_use_count;
			}
			*out_slot_idx = i;
			*out_phys = pa;
			*out_va = va;
			*out_bytes = pool->slot_bytes;
			return ANNIBALE_FP_F2_OK;
		}
	}
	return ANNIBALE_FP_F2_ERR_POOL_EXHAUSTED;
}

int
annibale_fp_f2_dma_pool_free(struct annibale_fp_f2_dma_pool *pool, uint32_t slot_idx)
{
	if (pool == NULL || !pool->initialized || slot_idx >= pool->num_slots ||
	    !pool->slot_in_use[slot_idx]) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	uint8_t *va = (uint8_t *)pool->base_va + (size_t)slot_idx * (size_t)pool->slot_bytes;
	annibale_fp_f2_wipe(va, pool->slot_bytes);
	pool->slot_in_use[slot_idx] = false;
	if (pool->in_use_count > 0u) {
		pool->in_use_count--;
	}
	return ANNIBALE_FP_F2_OK;
}

void
annibale_fp_f2_dma_pool_teardown(struct annibale_fp_f2_dma_pool *pool)
{
	if (pool == NULL) {
		return;
	}
	if (pool->initialized && pool->base_va != NULL &&
	    pool->total_bytes > 0u && pool->total_bytes <= ANNIBALE_GF95_QCOM_SHM_MAX_BYTES) {
		annibale_fp_f2_wipe(pool->base_va, pool->total_bytes);
	}
	annibale_fp_f2_wipe(pool, sizeof(*pool));
}

static void
qtee_sess_release_resources(struct annibale_fp_f2_qtee_session *s, enum annibale_fp_f2_qtee_sess_state next_state)
{
	uint32_t del_smc = 0u, del_arg = 0u;
	uint64_t del_h = 0ULL;

	if (s == NULL) {
		return;
	}
	if (s->out_shm.active && s->scm_ops != NULL && s->scm_ops->shm_bridge_delete != NULL &&
	    annibale_fp_f2_build_shm_bridge_delete(&s->out_shm, &del_smc, &del_arg, &del_h) == ANNIBALE_FP_F2_OK) {
		(void)s->scm_ops->shm_bridge_delete(s->scm_ctx, del_smc, del_arg, del_h);
		s->shm_deleted_count++;
	}
	annibale_fp_f2_shm_bridge_teardown(&s->out_shm, s->out_va);

	if (s->in_shm.active && s->scm_ops != NULL && s->scm_ops->shm_bridge_delete != NULL &&
	    annibale_fp_f2_build_shm_bridge_delete(&s->in_shm, &del_smc, &del_arg, &del_h) == ANNIBALE_FP_F2_OK) {
		(void)s->scm_ops->shm_bridge_delete(s->scm_ctx, del_smc, del_arg, del_h);
		s->shm_deleted_count++;
	}
	annibale_fp_f2_shm_bridge_teardown(&s->in_shm, s->in_va);

	if (s->has_out_slot && s->pool != NULL && s->pool->initialized) {
		(void)annibale_fp_f2_dma_pool_free(s->pool, s->out_slot_idx);
	}
	if (s->has_in_slot && s->pool != NULL && s->pool->initialized) {
		(void)annibale_fp_f2_dma_pool_free(s->pool, s->in_slot_idx);
	}
	s->has_in_slot = false;
	s->has_out_slot = false;
	s->in_slot_idx = 0u;
	s->out_slot_idx = 0u;
	s->in_va = NULL;
	s->out_va = NULL;
	s->loader_tzhandle = 0u;
	s->ta_tzhandle = 0u;
	s->state = next_state;
}

static int
qtee_sess_exec_with_cb_loop(struct annibale_fp_f2_qtee_session *s,
    struct annibale_gf95_smcinvoke_invoke_desc *inv)
{
	if (s == NULL || inv == NULL || s->scm_ops == NULL || s->scm_ops->smcinvoke_exec == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (s->gate == NULL || !s->gate->armed) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}

	for (uint32_t hop = 0u; hop <= ANNIBALE_GF95_SMCINVOKE_MAX_CB_HOPS; hop++) {
		int32_t smc_rc = -1;
		int rc = s->scm_ops->smcinvoke_exec(s->scm_ctx, inv, s->in_va, s->out_va, &smc_rc);
		s->invoke_count++;
		if (rc != 0 || smc_rc != 0) {
			return ANNIBALE_FP_F2_ERR_TA_FAILED;
		}
		if (inv->out_msg_bytes < (uint32_t)sizeof(struct annibale_gf95_smcinvoke_msg_hdr)) {
			return ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL;
		}
		int32_t tz_res = (int32_t)fp_rd32((const uint8_t *)s->out_va);
		if (tz_res != ANNIBALE_GF95_SMCINVOKE_RESULT_INB) {
			return ANNIBALE_FP_F2_OK;
		}
		if (hop >= ANNIBALE_GF95_SMCINVOKE_MAX_CB_HOPS) {
			s->cb_loop_aborts++;
			return ANNIBALE_FP_F2_ERR_CB_LOOP_LIMIT;
		}
		if (s->scm_ops->handle_inbound_cb == NULL) {
			return ANNIBALE_FP_F2_ERR_TA_FAILED;
		}
		uint32_t cb_resp_len = s->in_shm.size_bytes;
		annibale_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
		rc = s->scm_ops->handle_inbound_cb(s->scm_ctx, s->out_va, inv->out_msg_bytes,
		    s->in_va, &cb_resp_len);
		if (rc != 0 || cb_resp_len == 0u || cb_resp_len > s->in_shm.size_bytes) {
			return ANNIBALE_FP_F2_ERR_TA_FAILED;
		}
		s->cb_hops_total++;
		inv->in_msg_bytes = cb_resp_len;
		inv->args[1] = (uint64_t)cb_resp_len;
	}
	return ANNIBALE_FP_F2_ERR_CB_LOOP_LIMIT;
}

void
annibale_fp_f2_qtee_sess_init(struct annibale_fp_f2_qtee_session *s, const struct annibale_fp_f2_qtee_gate *gate,
    struct annibale_fp_f2_dma_pool *pool, const struct annibale_fp_f2_qtee_scm_ops *scm_ops, void *scm_ctx)
{
	if (s == NULL) {
		return;
	}
	memset(s, 0, sizeof(*s));
	s->initialized = true;
	s->state = ANNIBALE_FP_F2_QSESS_CLOSED;
	s->gate = gate;
	s->pool = pool;
	s->scm_ops = scm_ops;
	s->scm_ctx = scm_ctx;
}

void
annibale_fp_f2_qtee_sess_abort(struct annibale_fp_f2_qtee_session *s)
{
	if (s == NULL || !s->initialized) {
		return;
	}
	s->abort_count++;
	qtee_sess_release_resources(s, ANNIBALE_FP_F2_QSESS_FAULTED);
}

int
annibale_fp_f2_qtee_sess_open(struct annibale_fp_f2_qtee_session *s)
{
	uint64_t in_pa = 0ULL, out_pa = 0ULL, h_in = 0ULL, h_out = 0ULL;
	uint32_t in_sz = 0u, out_sz = 0u;
	struct annibale_gf95_smcinvoke_invoke_desc inv;
	uint32_t loader_h = 0u;
	int32_t tz_res = -1;
	int rc;

	if (s == NULL || !s->initialized || s->gate == NULL || s->pool == NULL ||
	    s->scm_ops == NULL || s->scm_ops->shm_bridge_create == NULL ||
	    s->scm_ops->shm_bridge_delete == NULL || s->scm_ops->smcinvoke_exec == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!s->gate->armed) {
		return s->gate->explicit_opt_in ? ANNIBALE_FP_F2_ERR_QTEE_NOT_READY : ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (s->state != ANNIBALE_FP_F2_QSESS_CLOSED && s->state != ANNIBALE_FP_F2_QSESS_FAULTED) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!s->pool->initialized) {
		return ANNIBALE_FP_F2_ERR_QTEE_NOT_READY;
	}

	rc = annibale_fp_f2_dma_pool_alloc(s->pool, &s->in_slot_idx, &in_pa, &s->in_va, &in_sz);
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	s->has_in_slot = true;

	rc = annibale_fp_f2_dma_pool_alloc(s->pool, &s->out_slot_idx, &out_pa, &s->out_va, &out_sz);
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	s->has_out_slot = true;

	rc = annibale_fp_f2_build_shm_bridge_create(s->gate, in_pa, in_sz,
	    ANNIBALE_GF95_QCOM_SCM_PERM_RW, ANNIBALE_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &s->in_shm);
	if (rc != ANNIBALE_FP_F2_OK ||
	    s->scm_ops->shm_bridge_create(s->scm_ctx, &s->in_shm, &h_in) != 0 ||
	    annibale_fp_f2_shm_bridge_activate(&s->in_shm, h_in) != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}
	s->shm_created_count++;

	rc = annibale_fp_f2_build_shm_bridge_create(s->gate, out_pa, out_sz,
	    ANNIBALE_GF95_QCOM_SCM_PERM_RW, ANNIBALE_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &s->out_shm);
	if (rc != ANNIBALE_FP_F2_OK ||
	    s->scm_ops->shm_bridge_create(s->scm_ctx, &s->out_shm, &h_out) != 0 ||
	    annibale_fp_f2_shm_bridge_activate(&s->out_shm, h_out) != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}
	s->shm_created_count++;
	s->state = ANNIBALE_FP_F2_QSESS_SHM_READY;

	rc = annibale_fp_f2_build_qseecompat_open_loader(s->gate,
	    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv);
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = qtee_sess_exec_with_cb_loop(s, &inv);
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = annibale_fp_f2_unmarshal_smcinvoke_resp(s->out_va, inv.out_msg_bytes,
	    0u, NULL, 1u, &loader_h, &tz_res);
	annibale_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
	annibale_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
	if (rc != ANNIBALE_FP_F2_OK || tz_res != 0 || loader_h == 0u) {
		annibale_fp_f2_qtee_sess_abort(s);
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}

	s->loader_tzhandle = loader_h;
	s->state = ANNIBALE_FP_F2_QSESS_LOADER_OPEN;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_qtee_sess_load_ta(struct annibale_fp_f2_qtee_session *s, const char *ta_name,
    const char *ta_fw_dir, uint64_t ta_img_phys_opt, uint32_t ta_img_len, uint32_t mem_obj_handle_opt)
{
	uint8_t load_meta[128];
	struct annibale_gf95_smcinvoke_buf_slice bi[1];
	uint32_t oi[1];
	struct annibale_gf95_smcinvoke_invoke_desc inv;
	uint32_t ta_h = 0u;
	int32_t tz_res = -1;
	size_t nlen;
	int rc;

	if (s == NULL || !s->initialized || ta_name == NULL || ta_name[0] == '\0' ||
	    ta_fw_dir == NULL || ta_fw_dir[0] == '\0') {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (s->gate == NULL || !s->gate->armed) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (s->state != ANNIBALE_FP_F2_QSESS_LOADER_OPEN || s->loader_tzhandle == 0u) {
		return ANNIBALE_FP_F2_ERR_QTEE_NOT_READY;
	}
	if (strncmp(ta_fw_dir, "/data/", 6u) == 0 || strstr(ta_fw_dir, "..") != NULL) {
		return ANNIBALE_FP_F2_ERR_PATH_FORBIDDEN;
	}
	if (ta_img_phys_opt != 0ULL &&
	    !annibale_fp_f2_validate_dma_region(ta_img_phys_opt, ta_img_len, s->gate->dma_max_phys)) {
		return ANNIBALE_FP_F2_ERR_DMA_UNSAFE;
	}

	memset(load_meta, 0, sizeof(load_meta));
	nlen = strlen(ta_name);
	if (nlen >= 64u) {
		nlen = 63u;
	}
	memcpy(load_meta, ta_name, nlen);
	fp_wr64(load_meta + 64u, ta_img_phys_opt);
	fp_wr32(load_meta + 72u, ta_img_len);
	fp_wr32(load_meta + 76u, ANNIBALE_GF95_QSEECOM_SBUF_SIZE);

	bi[0].ptr = load_meta;
	bi[0].len = sizeof(load_meta);
	oi[0] = mem_obj_handle_opt;

	rc = annibale_fp_f2_marshal_smcinvoke_req(s->gate,
	    s->loader_tzhandle, ANNIBALE_GF95_QSEECOMPAT_OP_LOAD_APP,
	    bi, 1u, NULL, 0u, oi, 1u, 1u,
	    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv);
	annibale_fp_f2_wipe(load_meta, sizeof(load_meta));
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = qtee_sess_exec_with_cb_loop(s, &inv);
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = annibale_fp_f2_unmarshal_smcinvoke_resp(s->out_va, inv.out_msg_bytes,
	    0u, NULL, 1u, &ta_h, &tz_res);
	annibale_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
	annibale_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
	if (rc != ANNIBALE_FP_F2_OK || tz_res != 0 || ta_h == 0u) {
		annibale_fp_f2_qtee_sess_abort(s);
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}

	s->ta_tzhandle = ta_h;
	s->state = ANNIBALE_FP_F2_QSESS_TA_LOADED;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_qtee_sess_send_ta_cmd(struct annibale_fp_f2_qtee_session *s,
    const void *cmd_buf, uint32_t cmd_len, void *resp_buf, uint32_t resp_cap,
    uint32_t *out_resp_len)
{
	struct annibale_gf95_smcinvoke_invoke_desc inv;
	uint8_t mod_status[ANNIBALE_GF95_QSEECOM_MOD_CMD_LEN];
	struct annibale_gf95_smcinvoke_out_slice bo[2];
	int32_t tz_res = -1;
	int rc;

	if (out_resp_len != NULL) {
		*out_resp_len = 0u;
	}
	if (s == NULL || !s->initialized || cmd_buf == NULL || resp_buf == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (s->gate == NULL || !s->gate->armed) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (s->state != ANNIBALE_FP_F2_QSESS_TA_LOADED || s->ta_tzhandle == 0u) {
		return ANNIBALE_FP_F2_ERR_QTEE_NOT_READY;
	}

	rc = annibale_fp_f2_build_qseecompat_mod_cmd(s->gate, s->ta_tzhandle,
	    cmd_buf, cmd_len, resp_cap, NULL,
	    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv);
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
		annibale_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
		return rc;
	}

	rc = qtee_sess_exec_with_cb_loop(s, &inv);
	if (rc != ANNIBALE_FP_F2_OK) {
		annibale_fp_f2_qtee_sess_abort(s);
		return rc;
	}

	memset(mod_status, 0, sizeof(mod_status));
	bo[0].ptr = resp_buf;   bo[0].cap = resp_cap;           bo[0].actual_len = 0u;
	bo[1].ptr = mod_status; bo[1].cap = sizeof(mod_status); bo[1].actual_len = 0u;
	rc = annibale_fp_f2_unmarshal_smcinvoke_resp(s->out_va, inv.out_msg_bytes,
	    2u, bo, 0u, NULL, &tz_res);
	annibale_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
	annibale_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
	annibale_fp_f2_wipe(mod_status, sizeof(mod_status));
	if (rc != ANNIBALE_FP_F2_OK || tz_res != 0) {
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}
	if (out_resp_len != NULL) {
		*out_resp_len = bo[0].actual_len;
	}
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_qtee_sess_close(struct annibale_fp_f2_qtee_session *s)
{
	if (s == NULL || !s->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (s->state == ANNIBALE_FP_F2_QSESS_TA_LOADED && s->ta_tzhandle != 0u &&
	    s->gate != NULL && s->gate->armed && s->scm_ops != NULL &&
	    s->scm_ops->smcinvoke_exec != NULL) {
		struct annibale_gf95_smcinvoke_invoke_desc inv;
		if (annibale_fp_f2_marshal_smcinvoke_req(s->gate, s->ta_tzhandle,
		    ANNIBALE_GF95_QSEECOMPAT_OP_SHUTDOWN,
		    NULL, 0u, NULL, 0u, NULL, 0u, 0u,
		    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv) == ANNIBALE_FP_F2_OK) {
			(void)qtee_sess_exec_with_cb_loop(s, &inv);
		}
	}
	qtee_sess_release_resources(s, ANNIBALE_FP_F2_QSESS_CLOSED);
	return ANNIBALE_FP_F2_OK;
}
