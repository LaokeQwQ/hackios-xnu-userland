// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_fp_f2.c -- SM8750 Goodix GF95xx Phase F2 client scaffold & clean-room
 * QSEECom/SMCINVOKE TA wire-protocol adapter for Redmi K90 (annibale).
 *
 * STRICT SECURITY GUARANTEES:
 *   - Disabled by default at boot (c->enabled == false).
 *   - Unconditionally rejects Apple Pay / SEP Keychain / App Store requests (SEP_REQUIRED).
 *   - Unconditionally rejects Android /data/vendor/goodix/ paths (isolated iOS storage only).
 *   - Never bypasses Keymaster/Gatekeeper hw_auth_token_t validation during enrollment.
 */
#include "annibale_fp_f2.h"

#include <stdio.h>
#include <string.h>

static inline void
fp_wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void
fp_wr64(uint8_t *p, uint64_t v)
{
	fp_wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
	fp_wr32(p + 4u, (uint32_t)(v >> 32));
}

static inline uint32_t
fp_rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
fp_rd64(const uint8_t *p)
{
	return (uint64_t)fp_rd32(p) | ((uint64_t)fp_rd32(p + 4u) << 32);
}

static inline bool
fp_is_sep_purpose(enum annibale_bio_purpose purpose)
{
	return (purpose == ANNIBALE_BIO_PURPOSE_APPLE_PAY ||
	        purpose == ANNIBALE_BIO_PURPOSE_SEP_KEYCHAIN ||
	        purpose == ANNIBALE_BIO_PURPOSE_APPSTORE_BUY);
}

static void
fp_emit_notify(struct annibale_fp_f2_client *c, const struct annibale_gf95_msg *msg)
{
	if (c != NULL && c->notify_cb != NULL && msg != NULL) {
		c->notify_cb(c->notify_ctx, msg);
	}
}

void
annibale_fp_f2_wipe(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	if (p == NULL) {
		return;
	}
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

bool
annibale_fp_f2_validate_dma_phys(uint64_t phys_addr, uint32_t len)
{
	if (phys_addr == 0ULL || len == 0u) {
		return false;
	}
	if (phys_addr > ANNIBALE_GF95_QTEE_DMA_MAX_PHYS) {
		return false;
	}
	if ((uint64_t)len > (ANNIBALE_GF95_QTEE_DMA_MAX_PHYS - phys_addr + 1ULL)) {
		return false;
	}
	return true;
}

uint32_t
annibale_fp_f2_pack_smcinvoke_counts(uint8_t n_bi, uint8_t n_bo, uint8_t n_oi, uint8_t n_oo)
{
	return ((uint32_t)(n_bi & 0x0Fu)) |
	       ((uint32_t)(n_bo & 0x0Fu) << 4) |
	       ((uint32_t)(n_oi & 0x0Fu) << 8) |
	       ((uint32_t)(n_oo & 0x0Fu) << 12);
}

static int
fp_invoke_ta_target_cmd(struct annibale_fp_f2_client *c, uint32_t target_id, uint32_t cmd_id,
    uint8_t *buf, uint32_t len)
{
	int rc;
	uint32_t gf_err;

	if (c == NULL || buf == NULL || len < ANNIBALE_GF95_TA_HDR_SIZE) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!c->ta_loaded || c->tee_ops == NULL || c->tee_ops->send_cmd == NULL) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}

	buf[0] = 0u;
	fp_wr32(buf + 4u, target_id);
	fp_wr32(buf + 8u, cmd_id);
	fp_wr32(buf + 12u, 0u);

	if (c->tee_ops->control_spi_clock != NULL) {
		(void)c->tee_ops->control_spi_clock(c->tee_ctx, true);
		c->spi_clk_enable_count++;
	}
	rc = c->tee_ops->send_cmd(c->tee_ctx, buf, len);
	c->cmd_sent_count++;
	if (c->tee_ops->control_spi_clock != NULL) {
		(void)c->tee_ops->control_spi_clock(c->tee_ctx, false);
		c->spi_clk_disable_count++;
	}

	if (rc != 0) {
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}
	if (buf[0] != 0u) {
		c->ta_reset_flag_count++;
	}
	gf_err = fp_rd32(buf + 12u);
	if (gf_err != 0u) {
		return ANNIBALE_FP_F2_ERR_TA_FAILED;
	}
	return ANNIBALE_FP_F2_OK;
}

static int
fp_invoke_ta_cmd(struct annibale_fp_f2_client *c, uint32_t cmd_id, uint8_t *buf, uint32_t len)
{
	return fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_CORE, cmd_id, buf, len);
}

void
annibale_fp_f2_init(struct annibale_fp_f2_client *c, annibale_fp_f2_notify_cb cb, void *cb_ctx)
{
	if (c == NULL) {
		return;
	}
	memset(c, 0, sizeof(*c));
	c->initialized = true;
	c->enabled = false;
	c->spi_tz_exclusive = true;
	c->notify_cb = cb;
	c->notify_ctx = cb_ctx;
	snprintf(c->store_path, sizeof(c->store_path), "%s", ANNIBALE_GF95_IOS_STORE_ROOT);
}

void
annibale_fp_f2_attach_tee(struct annibale_fp_f2_client *c, const struct annibale_fp_f2_tee_ops *ops, void *ctx)
{
	if (c == NULL || !c->initialized) {
		return;
	}
	if (c->ta_loaded && c->tee_ops != NULL && c->tee_ops->shutdown_ta != NULL) {
		(void)c->tee_ops->shutdown_ta(c->tee_ctx);
	}
	c->ta_loaded = false;
	c->keymaster_hmac_ready = false;
	c->delmar_initialized = false;
	c->auth_down = false;
	c->hbm_ui_ready = false;
	c->finger_down_sent = false;
	c->active_challenge = 0ULL;
	c->last_matched_fid = 0u;
	c->last_confidence = 0u;
	c->last_match_valid = false;
	c->tee_ops = ops;
	c->tee_ctx = ctx;
}

bool
annibale_fp_f2_validate_store_path(const char *path)
{
	size_t prefix_len = strlen(ANNIBALE_GF95_IOS_STORE_ROOT);

	if (path == NULL || path[0] == '\0') {
		return false;
	}
	if (strstr(path, "..") != NULL) {
		return false;
	}
	if (strncmp(path, "/data/", 6u) == 0) {
		return false;
	}
	if (strncmp(path, ANNIBALE_GF95_IOS_STORE_ROOT, prefix_len) != 0) {
		return false;
	}
	return strlen(path) < 128u;
}

bool
annibale_fp_f2_validate_hat(const annibale_gf95_hat_t *hat, uint64_t expected_challenge)
{
	bool hmac_nonzero = false;

	if (hat == NULL || expected_challenge == 0ULL) {
		return false;
	}
	if (hat->version != 0u) {
		return false;
	}
	if (hat->challenge != expected_challenge) {
		return false;
	}
	if (hat->authenticator_type == 0u) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(hat->hmac); i++) {
		if (hat->hmac[i] != 0u) {
			hmac_nonzero = true;
			break;
		}
	}
	return hmac_nonzero;
}

int
annibale_fp_f2_set_enabled(struct annibale_fp_f2_client *c, bool enable, const char *store_path_opt)
{
	const char *path;

	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!enable) {
		if (c->auth_down) {
			(void)annibale_fp_f2_cancel(c);
		}
		if (c->hbm_ui_ready) {
			(void)annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_SET_HBM_STATUS, 0);
		}
		if (c->ta_loaded && c->tee_ops != NULL && c->tee_ops->shutdown_ta != NULL) {
			(void)c->tee_ops->shutdown_ta(c->tee_ctx);
		}
		c->ta_loaded = false;
		c->keymaster_hmac_ready = false;
		c->delmar_initialized = false;
		c->enabled = false;
		c->active_challenge = 0ULL;
		c->authenticator_id = 0ULL;
		c->last_matched_fid = 0u;
		c->last_confidence = 0u;
		c->last_match_valid = false;
		return ANNIBALE_FP_F2_OK;
	}

	path = (store_path_opt != NULL) ? store_path_opt : ANNIBALE_GF95_IOS_STORE_ROOT;
	if (!annibale_fp_f2_validate_store_path(path)) {
		return ANNIBALE_FP_F2_ERR_PATH_FORBIDDEN;
	}
	if (c->tee_ops == NULL || c->tee_ops->start_ta == NULL || c->tee_ops->send_cmd == NULL) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}

	snprintf(c->store_path, sizeof(c->store_path), "%s", path);
	if (c->tee_ops->start_ta(c->tee_ctx, ANNIBALE_GF95_TA_FW_DIR, ANNIBALE_GF95_TA_NAME,
	    ANNIBALE_GF95_QSEECOM_SBUF_SIZE) != 0) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}
	c->ta_loaded = true;

	if (c->tee_ops->provision_keymaster_hmac != NULL) {
		c->keymaster_hmac_ready =
		    (c->tee_ops->provision_keymaster_hmac(c->tee_ctx, ANNIBALE_GF95_KEYMASTER_TA_NAME) == 0);
	} else {
		c->keymaster_hmac_ready = false;
	}
	c->enabled = true;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_set_active_group(struct annibale_fp_f2_client *c, uint32_t gid, const char *store_path)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_SET_ACTIVE_GROUP];
	const char *path;
	size_t plen;
	int rc;

	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	path = (store_path != NULL) ? store_path : c->store_path;
	if (!annibale_fp_f2_validate_store_path(path)) {
		return ANNIBALE_FP_F2_ERR_PATH_FORBIDDEN;
	}

	memset(cmd, 0, sizeof(cmd));
	fp_wr32(cmd + 0x20u, gid);
	plen = strlen(path);
	if (plen > 255u) {
		plen = 255u;
	}
	memcpy(cmd + 0x24u, path, plen);
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_SET_ACTIVE_GROUP, cmd, sizeof(cmd));
	if (rc == ANNIBALE_FP_F2_OK) {
		c->active_gid = gid;
		snprintf(c->store_path, sizeof(c->store_path), "%s", path);
	}
	annibale_fp_f2_wipe(cmd, sizeof(cmd));
	return rc;
}

int
annibale_fp_f2_delmar_init(struct annibale_fp_f2_client *c, uint32_t gid)
{
	uint8_t scmd[ANNIBALE_GF95_TA_LEN_SENSOR_INIT];
	uint8_t acmd[ANNIBALE_GF95_TA_LEN_ALGO_INIT];
	int rc;

	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}

	memset(scmd, 0, sizeof(scmd));
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_SENSOR, ANNIBALE_GF95_TA_CMD_SENSOR_INIT,
	    scmd, sizeof(scmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}

	memset(acmd, 0, sizeof(acmd));
	fp_wr32(acmd + 0x28u, 0u);
	acmd[0x2cu] = 0u;
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_ALGO, ANNIBALE_GF95_TA_CMD_ALGO_INIT,
	    acmd, sizeof(acmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}

	rc = annibale_fp_f2_set_active_group(c, gid, c->store_path);
	if (rc == ANNIBALE_FP_F2_OK) {
		c->delmar_initialized = true;
	}
	return rc;
}

int
annibale_fp_f2_capture_and_auth_delmar(struct annibale_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t *out_matched_fid)
{
	uint8_t cap[ANNIBALE_GF95_TA_LEN_SENSOR_CAPTURE];
	uint8_t rd[ANNIBALE_GF95_TA_LEN_SENSOR_READ_IMG];
	uint8_t auth[ANNIBALE_GF95_TA_LEN_ALGO_AUTH_IMG];
	int rc;

	if (out_matched_fid != NULL) {
		*out_matched_fid = 0u;
	}
	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!c->ta_loaded || !c->auth_down || !c->hbm_ui_ready) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}

	memset(cap, 0, sizeof(cap));
	fp_wr32(cap + 0x20u, 0u);
	fp_wr32(cap + 0x24u, 1u);
	fp_wr64(cap + 0x30u, 1ULL);
	fp_wr32(cap + 0x3cu, 1u);
	cap[0x49u] = 1u;
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_SENSOR, ANNIBALE_GF95_TA_CMD_SENSOR_CAPTURE,
	    cap, sizeof(cap));
	annibale_fp_f2_wipe(cap, sizeof(cap));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	c->delmar_capture_count++;

	memset(rd, 0, sizeof(rd));
	fp_wr64(rd + 0x20u, 1ULL);
	rd[0x28u] = 1u;
	rd[0x29u] = 1u;
	fp_wr32(rd + 0x2cu, (uint32_t)x_px);
	fp_wr32(rd + 0x30u, (uint32_t)y_px);
	fp_wr32(rd + 0x34u, (uint32_t)major_px);
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_SENSOR, ANNIBALE_GF95_TA_CMD_SENSOR_READ_IMG,
	    rd, sizeof(rd));
	annibale_fp_f2_wipe(rd, sizeof(rd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}

	memset(auth, 0, sizeof(auth));
	fp_wr64(auth + 0x90u, 1ULL);
	auth[0x98u] = 1u;
	fp_wr32(auth + 0x9cu, 0u);
	auth[0xaau] = 0u;
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_ALGO, ANNIBALE_GF95_TA_CMD_ALGO_AUTH_IMG,
	    auth, sizeof(auth));
	c->delmar_auth_count++;
	if (rc == ANNIBALE_FP_F2_OK) {
		uint32_t fid = fp_rd32(auth + 0x20u);
		uint32_t conf = fp_rd32(auth + 0x24u);
		if (fid >= 1u && fid <= ANNIBALE_GF95_MAX_TEMPLATES) {
			c->last_matched_fid = fid;
			c->last_confidence = (conf > 0u && conf <= 100u) ? conf : 95u;
			c->last_match_valid = true;
			c->auth_down = false;
			if (out_matched_fid != NULL) {
				*out_matched_fid = fid;
			}
		} else {
			c->last_matched_fid = 0u;
			c->last_confidence = 0u;
			c->last_match_valid = false;
			rc = ANNIBALE_FP_F2_ERR_NO_MATCH;
		}
	}
	annibale_fp_f2_wipe(auth, sizeof(auth));
	return rc;
}

int
annibale_fp_f2_capture_and_enroll_delmar(struct annibale_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t enroll_step, uint32_t *out_samples_rem)
{
	uint8_t cap[ANNIBALE_GF95_TA_LEN_SENSOR_CAPTURE];
	uint8_t rd[ANNIBALE_GF95_TA_LEN_SENSOR_READ_IMG];
	uint8_t enr[ANNIBALE_GF95_TA_LEN_ALGO_ENROLL_IMG];
	int rc;

	if (out_samples_rem != NULL) {
		*out_samples_rem = 0u;
	}
	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!c->keymaster_hmac_ready) {
		return ANNIBALE_FP_F2_ERR_KEYMASTER_REQ;
	}
	if (!c->ta_loaded || !c->auth_down || !c->hbm_ui_ready) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}

	memset(cap, 0, sizeof(cap));
	fp_wr32(cap + 0x20u, 0u);
	fp_wr32(cap + 0x24u, 2u);
	fp_wr64(cap + 0x30u, 1ULL);
	fp_wr32(cap + 0x3cu, 1u);
	cap[0x49u] = 1u;
	fp_wr32(cap + 0x4cu, enroll_step);
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_SENSOR, ANNIBALE_GF95_TA_CMD_SENSOR_CAPTURE,
	    cap, sizeof(cap));
	annibale_fp_f2_wipe(cap, sizeof(cap));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	c->delmar_capture_count++;

	memset(rd, 0, sizeof(rd));
	fp_wr64(rd + 0x20u, 1ULL);
	rd[0x28u] = 1u;
	rd[0x29u] = 1u;
	fp_wr32(rd + 0x2cu, (uint32_t)x_px);
	fp_wr32(rd + 0x30u, (uint32_t)y_px);
	fp_wr32(rd + 0x34u, (uint32_t)major_px);
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_SENSOR, ANNIBALE_GF95_TA_CMD_SENSOR_READ_IMG,
	    rd, sizeof(rd));
	annibale_fp_f2_wipe(rd, sizeof(rd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}

	memset(enr, 0, sizeof(enr));
	fp_wr64(enr + 0x30u, 1ULL);
	enr[0x38u] = 1u;
	enr[0x48u] = 0u;
	rc = fp_invoke_ta_target_cmd(c, ANNIBALE_GF95_TA_TARGET_ALGO, ANNIBALE_GF95_TA_CMD_ALGO_ENROLL_IMG,
	    enr, sizeof(enr));
	c->delmar_enroll_img_count++;
	if (rc == ANNIBALE_FP_F2_OK) {
		uint32_t rem = fp_rd32(enr + 0x24u);
		if (out_samples_rem != NULL) {
			*out_samples_rem = rem;
		}
		if (rem == 0u) {
			c->auth_down = false;
		}
	}
	annibale_fp_f2_wipe(enr, sizeof(enr));
	return rc;
}

int
annibale_fp_f2_generate_challenge(struct annibale_fp_f2_client *c, uint64_t *out_challenge)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_CHALLENGE];
	struct annibale_gf95_msg msg;
	int rc;

	if (c == NULL || out_challenge == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_GEN_CHALLENGE, cmd, sizeof(cmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	c->active_challenge = fp_rd64(cmd + 0x20u);
	*out_challenge = c->active_challenge;

	memset(&msg, 0, sizeof(msg));
	msg.type = ANNIBALE_GF95_MSG_CHALLENGE_GENERATED;
	msg.u.value_u64 = c->active_challenge;
	fp_emit_notify(c, &msg);
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_revoke_challenge(struct annibale_fp_f2_client *c, uint64_t challenge)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_CHALLENGE];
	struct annibale_gf95_msg msg;
	int rc;

	if (c == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	fp_wr64(cmd + 0x20u, challenge);
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_REVOKE_CHALLENGE, cmd, sizeof(cmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	if (c->active_challenge == challenge) {
		c->active_challenge = 0ULL;
	}
	memset(&msg, 0, sizeof(msg));
	msg.type = ANNIBALE_GF95_MSG_CHALLENGE_REVOKED;
	msg.u.value_u64 = challenge;
	fp_emit_notify(c, &msg);
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_get_authenticator_id(struct annibale_fp_f2_client *c, uint64_t *out_auth_id)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_AUTH_ID];
	struct annibale_gf95_msg msg;
	int rc;

	if (c == NULL || out_auth_id == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_GET_AUTH_ID, cmd, sizeof(cmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	c->authenticator_id = fp_rd64(cmd + 0x20u);
	*out_auth_id = c->authenticator_id;

	memset(&msg, 0, sizeof(msg));
	msg.type = ANNIBALE_GF95_MSG_AUTH_ID_RETRIEVED;
	msg.u.value_u64 = c->authenticator_id;
	fp_emit_notify(c, &msg);
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_invalidate_authenticator_id(struct annibale_fp_f2_client *c, uint64_t *out_new_id)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_AUTH_ID];
	struct annibale_gf95_msg msg;
	int rc;

	if (c == NULL || out_new_id == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_INVAL_AUTH_ID, cmd, sizeof(cmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	c->authenticator_id = fp_rd64(cmd + 0x20u);
	*out_new_id = c->authenticator_id;

	memset(&msg, 0, sizeof(msg));
	msg.type = ANNIBALE_GF95_MSG_AUTH_ID_INVALIDATED;
	msg.u.value_u64 = c->authenticator_id;
	fp_emit_notify(c, &msg);
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_enumerate(struct annibale_fp_f2_client *c, uint32_t out_fids[ANNIBALE_GF95_MAX_TEMPLATES],
    uint32_t *out_count)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_ENUMERATE];
	struct annibale_gf95_msg msg;
	uint32_t raw_cnt, keep = 0u;
	int rc;

	if (c == NULL || out_fids == NULL || out_count == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_ENUMERATE, cmd, sizeof(cmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}

	raw_cnt = fp_rd32(cmd + 0x20u);
	if (raw_cnt > 10u) {
		raw_cnt = 10u;
	}
	memset(&msg, 0, sizeof(msg));
	msg.type = ANNIBALE_GF95_MSG_ENUMERATED;
	for (uint32_t i = 0u; i < raw_cnt && keep < ANNIBALE_GF95_MAX_TEMPLATES; i++) {
		uint32_t fid = fp_rd32(cmd + 0x4cu + i * 4u);
		if (fid != 0u) {
			out_fids[keep] = fid;
			msg.u.templates.fids[keep] = fid;
			keep++;
		}
	}
	*out_count = keep;
	fp_emit_notify(c, &msg);
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_remove(struct annibale_fp_f2_client *c, uint32_t fid)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_REMOVE];
	struct annibale_gf95_msg msg;
	int rc;

	if (c == NULL || fid == 0u) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	fp_wr32(cmd + 0x20u, c->active_gid);
	fp_wr32(cmd + 0x24u, fid);
	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_REMOVE, cmd, sizeof(cmd));
	if (rc != ANNIBALE_FP_F2_OK) {
		return rc;
	}
	memset(&msg, 0, sizeof(msg));
	msg.type = ANNIBALE_GF95_MSG_REMOVED;
	msg.u.templates.fids[0] = fid;
	fp_emit_notify(c, &msg);
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_start_enroll(struct annibale_fp_f2_client *c, enum annibale_bio_purpose purpose,
    const annibale_gf95_hat_t *hat, uint32_t gid)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_ENROLL];
	int rc;

	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (fp_is_sep_purpose(purpose)) {
		c->sep_denied_count++;
		return ANNIBALE_FP_F2_ERR_SEP_REQUIRED;
	}
	if (purpose != ANNIBALE_BIO_PURPOSE_LOCAL_UNLOCK) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!c->keymaster_hmac_ready) {
		return ANNIBALE_FP_F2_ERR_KEYMASTER_REQ;
	}
	if (!annibale_fp_f2_validate_hat(hat, c->active_challenge)) {
		c->enroll_hat_rejected_count++;
		return ANNIBALE_FP_F2_ERR_HAT_INVALID;
	}

	memset(cmd, 0, sizeof(cmd));
	fp_wr32(cmd + 0x20u, gid);
	memcpy(cmd + ANNIBALE_GF95_TA_ENROLL_HAT_OFFSET, hat, sizeof(*hat));
	c->auth_to_enroll = false;
	c->active_gid = gid;

	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_ENROLL, cmd, sizeof(cmd));
	annibale_fp_f2_wipe(cmd, sizeof(cmd));
	if (rc == ANNIBALE_FP_F2_OK) {
		c->auth_down = true;
	}
	return rc;
}

int
annibale_fp_f2_start_authenticate(struct annibale_fp_f2_client *c, enum annibale_bio_purpose purpose,
    uint64_t operation_id, uint32_t gid)
{
	uint8_t cmd[ANNIBALE_GF95_TA_LEN_AUTHENTICATE];
	int rc;

	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (fp_is_sep_purpose(purpose)) {
		c->sep_denied_count++;
		return ANNIBALE_FP_F2_ERR_SEP_REQUIRED;
	}
	if (purpose != ANNIBALE_BIO_PURPOSE_LOCAL_UNLOCK) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}

	memset(cmd, 0, sizeof(cmd));
	fp_wr64(cmd + 0x20u, operation_id);
	fp_wr32(cmd + 0x28u, gid);
	c->auth_to_enroll = true;
	c->active_gid = gid;
	c->last_match_valid = false;

	rc = fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_AUTHENTICATE, cmd, sizeof(cmd));
	if (rc == ANNIBALE_FP_F2_OK) {
		c->auth_down = true;
	}
	return rc;
}

int
annibale_fp_f2_cancel(struct annibale_fp_f2_client *c)
{
	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (c->finger_down_sent) {
		(void)annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_FINGER_PRESS, 0);
	}
	if (c->enabled && c->ta_loaded && c->auth_down &&
	    c->tee_ops != NULL && c->tee_ops->send_cmd != NULL) {
		uint8_t cmd[ANNIBALE_GF95_TA_LEN_CANCEL];
		memset(cmd, 0, sizeof(cmd));
		if (fp_invoke_ta_cmd(c, ANNIBALE_GF95_TA_CMD_CANCEL, cmd, sizeof(cmd)) == ANNIBALE_FP_F2_OK) {
			c->ta_cancel_sent_count++;
		}
		annibale_fp_f2_wipe(cmd, sizeof(cmd));
	}
	c->auth_down = false;
	c->last_matched_fid = 0u;
	c->last_confidence = 0u;
	c->last_match_valid = false;
	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_send_customized_cmd(struct annibale_fp_f2_client *c, uint32_t cmd, int32_t extras)
{
	if (c == NULL || !c->initialized) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (!c->ta_loaded || c->tee_ops == NULL) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}

	if (cmd == ANNIBALE_GF95_CMD_SET_HBM_STATUS) {
		uint8_t ready = (uint8_t)(extras & 0xFF);
		int rc = (c->tee_ops->set_ui_ready != NULL) ?
		    c->tee_ops->set_ui_ready(c->tee_ctx, ready) : 0;
		if (rc == 0) {
			c->hbm_ui_ready = (ready != 0u);
			if (ready != 0u) c->ui_ready_on_count++;
			else c->ui_ready_off_count++;
		}
		return (rc == 0) ? ANNIBALE_FP_F2_OK : ANNIBALE_FP_F2_ERR_TA_FAILED;
	}

	if (cmd == ANNIBALE_GF95_CMD_FINGER_PRESS) {
		if (extras == 1 && c->auth_down) {
			int rc = (c->tee_ops->finger_press != NULL) ?
			    c->tee_ops->finger_press(c->tee_ctx, true) : 0;
			if (rc == 0) {
				c->finger_down_sent = true;
				c->finger_down_count++;
			}
			return (rc == 0) ? ANNIBALE_FP_F2_OK : ANNIBALE_FP_F2_ERR_TA_FAILED;
		}
		if (extras == 0) {
			int rc = (c->tee_ops->finger_press != NULL) ?
			    c->tee_ops->finger_press(c->tee_ctx, false) : 0;
			if (rc == 0) {
				c->finger_down_sent = false;
				c->finger_up_count++;
			}
			return (rc == 0) ? ANNIBALE_FP_F2_OK : ANNIBALE_FP_F2_ERR_TA_FAILED;
		}
		return ANNIBALE_FP_F2_OK;
	}

	return ANNIBALE_FP_F2_OK;
}

int
annibale_fp_f2_on_fp_event(struct annibale_fp_f2_client *c, const struct annibale_fp_f2_event *ev)
{
	if (c == NULL || !c->initialized || ev == NULL ||
	    ev->magic != ANNIBALE_FP_F2_EVENT_MAGIC || ev->version != ANNIBALE_FP_F2_EVENT_VERSION) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}

	switch (ev->type) {
	case ANNIBALE_FP_EVT_HBM_ON:
		return annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_SET_HBM_STATUS, 1);

	case ANNIBALE_FP_EVT_FINGER_HOLD:
		if (c->auth_down && c->hbm_ui_ready && !c->finger_down_sent) {
			return annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_FINGER_PRESS, 1);
		}
		return ANNIBALE_FP_F2_OK;

	case ANNIBALE_FP_EVT_FINGER_UP:
		if (c->finger_down_sent) {
			return annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_FINGER_PRESS, 0);
		}
		return ANNIBALE_FP_F2_OK;

	case ANNIBALE_FP_EVT_HBM_OFF:
	case ANNIBALE_FP_EVT_HBM_TIMEOUT:
		if (c->finger_down_sent) {
			(void)annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_FINGER_PRESS, 0);
		}
		if (c->hbm_ui_ready) {
			return annibale_fp_f2_send_customized_cmd(c, ANNIBALE_GF95_CMD_SET_HBM_STATUS, 0);
		}
		return ANNIBALE_FP_F2_OK;

	default:
		return ANNIBALE_FP_F2_OK;
	}
}

int
annibale_fp_f2_on_ta_notify(struct annibale_fp_f2_client *c, const struct annibale_gf95_msg *msg)
{
	if (c == NULL || !c->initialized || msg == NULL) {
		return ANNIBALE_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return ANNIBALE_FP_F2_ERR_DISABLED;
	}
	if (msg->type == (uint32_t)ANNIBALE_GF95_MSG_BIG_DATA) {
		c->bigdata_ignored_count++;
		return ANNIBALE_FP_F2_OK;
	}
	if (msg->type == (uint32_t)ANNIBALE_GF95_MSG_AUTHENTICATED) {
		if (msg->u.authenticated.fid >= 1u &&
		    msg->u.authenticated.fid <= ANNIBALE_GF95_MAX_TEMPLATES) {
			c->last_matched_fid = msg->u.authenticated.fid;
			c->last_confidence = 95u;
			c->last_match_valid = true;
			c->auth_down = false;
		} else {
			c->last_matched_fid = 0u;
			c->last_confidence = 0u;
			c->last_match_valid = false;
		}
	}
	fp_emit_notify(c, msg);
	return ANNIBALE_FP_F2_OK;
}

static bool
f2_qsee_is_loaded(void *ctx)
{
	const struct annibale_fp_f2_client *c = (const struct annibale_fp_f2_client *)ctx;
	return (c != NULL && c->initialized && c->enabled && c->ta_loaded);
}

static int
f2_qsee_authenticate_local(void *ctx, uint32_t *out_identity_id, uint32_t *out_confidence)
{
	struct annibale_fp_f2_client *c = (struct annibale_fp_f2_client *)ctx;

	if (c == NULL || !c->initialized || !c->enabled || !c->ta_loaded) {
		return ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE;
	}
	if (out_identity_id != NULL) *out_identity_id = 0u;
	if (out_confidence != NULL) *out_confidence = 0u;

	if (!c->last_match_valid || c->last_matched_fid < 1u ||
	    c->last_matched_fid > ANNIBALE_GF95_MAX_TEMPLATES) {
		return ANNIBALE_FP_F2_ERR_NO_MATCH;
	}
	if (out_identity_id != NULL) *out_identity_id = c->last_matched_fid;
	if (out_confidence != NULL) *out_confidence = c->last_confidence;
	c->last_match_valid = false;
	return 0;
}

static void
f2_qsee_cancel(void *ctx)
{
	struct annibale_fp_f2_client *c = (struct annibale_fp_f2_client *)ctx;
	if (c != NULL) {
		(void)annibale_fp_f2_cancel(c);
	}
}

struct annibale_bio_qsee_ops
annibale_fp_f2_make_qsee_ops(void)
{
	struct annibale_bio_qsee_ops ops;
	ops.is_ta_loaded = f2_qsee_is_loaded;
	ops.authenticate_local = f2_qsee_authenticate_local;
	ops.cancel = f2_qsee_cancel;
	return ops;
}

size_t
annibale_fp_f2_format_status(const struct annibale_fp_f2_client *c, char *buf, size_t cap)
{
	int n;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (c == NULL || !c->initialized) {
		buf[0] = '\0';
		return 0u;
	}
	n = snprintf(buf, cap,
	    "f2_mod=%s ta=%s km=%s en=%u loaded=%u km_hmac=%u tz_spi=%u "
	    "auth_down=%u hbm_ui=%u cmds=%u spi_clk=%u/%u ui=%u/%u press=%u/%u "
	    "delmar(init=%u,cap=%u,auth=%u,enr=%u,can=%u) "
	    "sep_denied=%u hat_rej=%u bigdata=%u store=%s",
	    ANNIBALE_GF95_MODULE_ID, ANNIBALE_GF95_TA_NAME, ANNIBALE_GF95_KEYMASTER_TA_NAME,
	    c->enabled ? 1u : 0u, c->ta_loaded ? 1u : 0u,
	    c->keymaster_hmac_ready ? 1u : 0u, c->spi_tz_exclusive ? 1u : 0u,
	    c->auth_down ? 1u : 0u, c->hbm_ui_ready ? 1u : 0u,
	    c->cmd_sent_count, c->spi_clk_enable_count, c->spi_clk_disable_count,
	    c->ui_ready_on_count, c->ui_ready_off_count,
	    c->finger_down_count, c->finger_up_count,
	    c->delmar_initialized ? 1u : 0u, c->delmar_capture_count,
	    c->delmar_auth_count, c->delmar_enroll_img_count, c->ta_cancel_sent_count,
	    c->sep_denied_count, c->enroll_hat_rejected_count,
	    c->bigdata_ignored_count, c->store_path);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

#include "annibale_fp_f2_tables.inc"
