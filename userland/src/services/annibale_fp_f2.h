// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_fp_f2.h -- SM8750 Goodix GF95xx ("Delmar" optical 9x) Phase F2 client
 * scaffold & clean-room QSEECom/SMCINVOKE TA wire-protocol adapter for Redmi K90
 * (annibale, SM8750) port.
 *
 * ABSOLUTE SECURITY & SAFETY BOUNDARIES:
 *   - DISABLED BY DEFAULT AT BOOT (enabled == false until explicit opt-in).
 *   - NEVER bypasses or spoofs TouchID SEP, Apple Pay, Keychain kSecAccessControlBiometry*,
 *     App Store purchases, or TrustZone/Keymaster HMAC verification.
 *   - Enforces iOS-isolated template storage prefix ("/private/var/hakios/goodix/");
 *     UNCONDITIONALLY REJECTS stock Android "/data/vendor/goodix/" to guarantee zero Android write.
 *   - Enforces Phase F1 AC_TZ SPI boundary and 1500 ms OLED HBM anti-burn-in cutoff.
 */
#ifndef _USERLAND_ANNIBALE_FP_F2_H_
#define _USERLAND_ANNIBALE_FP_F2_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- Standalone Phase F1 / BiometricKit bridge types ---- */

#define ANNIBALE_BIO_ERR_SEP_REQUIRED        (-2)
#define ANNIBALE_BIO_ERR_TZ_TA_UNAVAILABLE   (-3)
#define ANNIBALE_BIO_ERR_NO_MATCH            (-5)

enum annibale_bio_purpose {
	ANNIBALE_BIO_PURPOSE_NONE          = 0,
	ANNIBALE_BIO_PURPOSE_FINGER_DETECT = 1,
	ANNIBALE_BIO_PURPOSE_LOCAL_UNLOCK  = 2,
	ANNIBALE_BIO_PURPOSE_APPLE_PAY     = 3,
	ANNIBALE_BIO_PURPOSE_SEP_KEYCHAIN  = 4,
	ANNIBALE_BIO_PURPOSE_APPSTORE_BUY  = 5,
};

struct annibale_bio_qsee_ops {
	bool (*is_ta_loaded)(void *ctx);
	int  (*authenticate_local)(void *ctx, uint32_t *out_identity_id, uint32_t *out_confidence);
	void (*cancel)(void *ctx);
};

#define ANNIBALE_FP_F2_EVENT_MAGIC           0x41465031u
#define ANNIBALE_FP_F2_EVENT_VERSION         1u
#define ANNIBALE_FP_QCOM_SMC_SMCINVOKE       0x32000600u
#define ANNIBALE_FP_QCOM_SMC_SHM_CREATE      0x02000C1Eu
#define ANNIBALE_FP_QTEE_APPLOADER_UID       0x7Au
#define ANNIBALE_FP_QTEE_DMA_MAX_PHYS        0xFFFFFFFFULL

enum annibale_fp_f2_evt_type {
	ANNIBALE_FP_EVT_HBM_ON      = 1,
	ANNIBALE_FP_EVT_FINGER_HOLD = 2,
	ANNIBALE_FP_EVT_FINGER_UP   = 3,
	ANNIBALE_FP_EVT_HBM_OFF     = 4,
	ANNIBALE_FP_EVT_HBM_TIMEOUT = 5,
};

struct annibale_fp_f2_event {
	uint32_t magic;
	uint32_t version;
	uint32_t type;
	uint32_t flags;
	uint64_t timestamp_ns;
	uint16_t x_px;
	uint16_t y_px;
	uint16_t major_px;
	uint16_t dbv;
};

struct annibale_fp_qtee_caps {
	uint32_t probed;
	uint32_t smcinvoke_avail;
	uint32_t shm_bridge_avail;
	uint32_t sep_apple_pay_supported;
	uint32_t smcinvoke_call_id;
	uint32_t shm_bridge_create_id;
	uint32_t qseecompat_apploader_uid;
	uint32_t reserved0;
	uint64_t dma_max_phys_addr;
};

/* ---- Verified GF95xx HAL & QSEECom/SMCINVOKE constants ---- */

#define ANNIBALE_GF95_MODULE_ID               "fingerprint.gf95xx"
#define ANNIBALE_GF95_TA_NAME                 "goodixfp"
#define ANNIBALE_GF95_KEYMASTER_TA_NAME       "keymaster64"
#define ANNIBALE_GF95_TA_FW_DIR               "/vendor/firmware_mnt/image"
#define ANNIBALE_GF95_QSEECOM_SBUF_SIZE       4096u
#define ANNIBALE_GF95_QSEECOM_MOD_CMD_LEN     64u

/* Isolated iOS storage root (stock Android "/data/vendor/goodix/" is FORBIDDEN) */
#define ANNIBALE_GF95_IOS_STORE_ROOT          "/private/var/hakios/goodix/"
#define ANNIBALE_GF95_STOCK_FORBIDDEN_ROOT    "/data/vendor/goodix/"

/* Stock /dev/goodix_fp Linux ioctl codes */
#define ANNIBALE_GF95_LIN_IOC_RESET           0x00006702u
#define ANNIBALE_GF95_LIN_IOC_ENABLE_IRQ      0x00006703u
#define ANNIBALE_GF95_LIN_IOC_DISABLE_IRQ     0x00006704u
#define ANNIBALE_GF95_LIN_IOC_ENABLE_SPI_CLK  0x40046705u
#define ANNIBALE_GF95_LIN_IOC_DISABLE_SPI_CLK 0x00006706u
#define ANNIBALE_GF95_LIN_IOC_ENABLE_POWER    0x00006707u
#define ANNIBALE_GF95_LIN_IOC_DISABLE_POWER   0x00006708u

/* Verified sendCustomizedCommand(dev, cmd, extras) IDs */
#define ANNIBALE_GF95_CMD_FINGER_PRESS        10u
#define ANNIBALE_GF95_CMD_SET_HBM_STATUS      30u

/* Verified HalContext::invokeCommand TA multi-target & cmd_id table */
#define ANNIBALE_GF95_TA_TARGET_CORE          1000u
#define ANNIBALE_GF95_TA_TARGET_ALGO          1001u
#define ANNIBALE_GF95_TA_TARGET_SENSOR        1002u
#define ANNIBALE_GF95_TA_HDR_SIZE             32u

/* TARGET_CORE (1000) commands */
#define ANNIBALE_GF95_TA_CMD_SET_ACTIVE_GROUP 0x00u
#define ANNIBALE_GF95_TA_CMD_AUTHENTICATE     0x01u
#define ANNIBALE_GF95_TA_CMD_ENROLL           0x03u
#define ANNIBALE_GF95_TA_CMD_GET_AUTH_ID      0x05u
#define ANNIBALE_GF95_TA_CMD_REMOVE           0x06u
#define ANNIBALE_GF95_TA_CMD_ENUMERATE        0x07u
#define ANNIBALE_GF95_TA_CMD_CANCEL           0x08u
#define ANNIBALE_GF95_TA_CMD_GEN_CHALLENGE    0x0eu
#define ANNIBALE_GF95_TA_CMD_REVOKE_CHALLENGE 0x0fu
#define ANNIBALE_GF95_TA_CMD_INVAL_AUTH_ID    0x10u

/* TARGET_ALGO (1001, DelmarAlgo) commands */
#define ANNIBALE_GF95_TA_CMD_ALGO_INIT        0x00u
#define ANNIBALE_GF95_TA_CMD_ALGO_ENROLL_IMG  0x01u
#define ANNIBALE_GF95_TA_CMD_ALGO_AUTH_IMG    0x02u

/* TARGET_SENSOR (1002, DelmarSensor) commands */
#define ANNIBALE_GF95_TA_CMD_SENSOR_INIT      0x02u
#define ANNIBALE_GF95_TA_CMD_SENSOR_CAPTURE   0x03u
#define ANNIBALE_GF95_TA_CMD_SENSOR_READ_IMG  0x65u

#define ANNIBALE_GF95_TA_LEN_SET_ACTIVE_GROUP 292u
#define ANNIBALE_GF95_TA_LEN_AUTHENTICATE     56u
#define ANNIBALE_GF95_TA_LEN_ENROLL           112u
#define ANNIBALE_GF95_TA_LEN_CHALLENGE        40u
#define ANNIBALE_GF95_TA_LEN_AUTH_ID          40u
#define ANNIBALE_GF95_TA_LEN_REMOVE           124u
#define ANNIBALE_GF95_TA_LEN_ENUMERATE        116u
#define ANNIBALE_GF95_TA_LEN_CANCEL           32u
#define ANNIBALE_GF95_TA_LEN_ALGO_INIT        48u
#define ANNIBALE_GF95_TA_LEN_ALGO_ENROLL_IMG  184u
#define ANNIBALE_GF95_TA_LEN_ALGO_AUTH_IMG    240u
#define ANNIBALE_GF95_TA_LEN_SENSOR_INIT      32u
#define ANNIBALE_GF95_TA_LEN_SENSOR_CAPTURE   96u
#define ANNIBALE_GF95_TA_LEN_SENSOR_READ_IMG  88u
#define ANNIBALE_GF95_TA_ENROLL_HAT_OFFSET    0x25u

/* Verified SM8750 Mink/QSEECOMPAT transport ABI */
#define ANNIBALE_GF95_SMCINVOKE_DEV           "/dev/smcinvoke"
#define ANNIBALE_GF95_SMCINVOKE_IOC_INVOKE    0xc0189801u
#define ANNIBALE_GF95_SMCINVOKE_IOC_SERVER    0xc0109803u
#define ANNIBALE_GF95_QSEECOMPAT_LOADER_UID   0x7Au
#define ANNIBALE_GF95_QSEECOMPAT_OP_LOAD_APP  0u
#define ANNIBALE_GF95_QSEECOMPAT_OP_MOD_CMD   0u
#define ANNIBALE_GF95_QSEECOMPAT_OP_QUERY_ARC 2u
#define ANNIBALE_GF95_QSEECOMPAT_OP_SHUTDOWN  2u
#define ANNIBALE_GF95_QSEECOMPAT_COUNTS_LOAD  0x1101u
#define ANNIBALE_GF95_QSEECOMPAT_COUNTS_ARCH  0x1011u
#define ANNIBALE_GF95_QSEECOMPAT_COUNTS_MCMD  0x0424u
#define ANNIBALE_GF95_QTEE_DMA_MAX_PHYS       0xFFFFFFFFULL

struct annibale_gf95_smcinvoke_arg {
	uint64_t addr_or_fd;
	uint64_t size_or_flags;
	uint64_t reserved;
};
_Static_assert(sizeof(struct annibale_gf95_smcinvoke_arg) == 24u, "smcinvoke_arg ABI must be 24 B");

#define ANNIBALE_GF95_MSG_SIZE                528u
#define ANNIBALE_GF95_HAT_SIZE                69u
#define ANNIBALE_GF95_BIGDATA_SIZE            116u
#define ANNIBALE_GF95_MAX_TEMPLATES           5u
#define ANNIBALE_GF95_ENROLL_TIMEOUT_S        60u

enum annibale_gf95_msg_type {
	ANNIBALE_GF95_MSG_ERROR               = 1,
	ANNIBALE_GF95_MSG_ACQUIRED            = 2,
	ANNIBALE_GF95_MSG_ENROLLING           = 3,
	ANNIBALE_GF95_MSG_REMOVED             = 4,
	ANNIBALE_GF95_MSG_AUTHENTICATED       = 5,
	ANNIBALE_GF95_MSG_ENUMERATED          = 6,
	ANNIBALE_GF95_MSG_CHALLENGE_GENERATED = 7,
	ANNIBALE_GF95_MSG_CHALLENGE_REVOKED   = 8,
	ANNIBALE_GF95_MSG_AUTH_ID_RETRIEVED   = 9,
	ANNIBALE_GF95_MSG_AUTH_ID_INVALIDATED = 10,
	ANNIBALE_GF95_MSG_BIG_DATA            = 1013,
};

typedef struct __attribute__((packed)) annibale_gf95_hw_auth_token {
	uint8_t  version;
	uint64_t challenge;
	uint64_t user_id;
	uint64_t authenticator_id;
	uint32_t authenticator_type;
	uint64_t timestamp;
	uint8_t  hmac[32];
} annibale_gf95_hat_t;
_Static_assert(sizeof(annibale_gf95_hat_t) == ANNIBALE_GF95_HAT_SIZE, "hw_auth_token_t must be 69 bytes");

struct annibale_gf95_ta_cmd_header {
	uint8_t  reset_flag;
	uint8_t  reserved0[3];
	uint32_t target_id;
	uint32_t cmd_id;
	uint32_t result;
	uint8_t  reserved1[16];
};
_Static_assert(sizeof(struct annibale_gf95_ta_cmd_header) == ANNIBALE_GF95_TA_HDR_SIZE, "TA cmd header must be 32 B");

struct annibale_gf95_msg {
	uint32_t type;
	uint32_t reserved0;
	union {
		struct {
			uint32_t fid;
			uint32_t samples_remaining;
		} enroll;
		struct {
			uint32_t fid;
			annibale_gf95_hat_t hat;
		} authenticated;
		struct {
			uint32_t fids[ANNIBALE_GF95_MAX_TEMPLATES];
		} templates;
		uint64_t value_u64;
		uint8_t  raw[ANNIBALE_GF95_MSG_SIZE - 8u];
	} u;
};
_Static_assert(sizeof(struct annibale_gf95_msg) == ANNIBALE_GF95_MSG_SIZE, "gf95xx msg ABI must be 528 B");

enum annibale_fp_f2_status {
	ANNIBALE_FP_F2_OK                     = 0,
	ANNIBALE_FP_F2_ERR_INVALID_ARG        = -1,
	ANNIBALE_FP_F2_ERR_SEP_REQUIRED       = ANNIBALE_BIO_ERR_SEP_REQUIRED,
	ANNIBALE_FP_F2_ERR_TA_UNAVAILABLE     = ANNIBALE_BIO_ERR_TZ_TA_UNAVAILABLE,
	ANNIBALE_FP_F2_ERR_DISABLED           = -10,
	ANNIBALE_FP_F2_ERR_PATH_FORBIDDEN     = -11,
	ANNIBALE_FP_F2_ERR_HAT_INVALID        = -12,
	ANNIBALE_FP_F2_ERR_KEYMASTER_REQ      = -13,
	ANNIBALE_FP_F2_ERR_TA_FAILED          = -14,
	ANNIBALE_FP_F2_ERR_CAPACITY           = -15,
	ANNIBALE_FP_F2_ERR_QTEE_NOT_READY     = -16,
	ANNIBALE_FP_F2_ERR_DMA_UNSAFE         = -17,
	ANNIBALE_FP_F2_ERR_BUFFER_TOO_SMALL   = -18,
	ANNIBALE_FP_F2_ERR_CB_LOOP_LIMIT      = -19,
	ANNIBALE_FP_F2_ERR_POOL_EXHAUSTED     = -20,
	ANNIBALE_FP_F2_ERR_NO_MATCH           = ANNIBALE_BIO_ERR_NO_MATCH,
};

/* Upstream Linux qcom_tzmem / qcom_scm SHM_BRIDGE + smcinvoke MINK wire ABI */
#define ANNIBALE_GF95_QCOM_PAGE_SIZE          4096u
#define ANNIBALE_GF95_QCOM_SHM_MAX_BYTES      (16u * 1024u * 1024u)
#define ANNIBALE_GF95_QCOM_SCM_PERM_EXEC      0x1u
#define ANNIBALE_GF95_QCOM_SCM_PERM_WRITE     0x2u
#define ANNIBALE_GF95_QCOM_SCM_PERM_READ      0x4u
#define ANNIBALE_GF95_QCOM_SCM_PERM_RW        (ANNIBALE_GF95_QCOM_SCM_PERM_READ | ANNIBALE_GF95_QCOM_SCM_PERM_WRITE)
#define ANNIBALE_GF95_QCOM_SCM_VMID_HLOS      0x3u
#define ANNIBALE_GF95_QCOM_SHM_NUM_VM_SHIFT   9u
#define ANNIBALE_GF95_QCOM_SHM_MAX_VMS        4u
#define ANNIBALE_GF95_QCOM_SMC64_SHM_ENABLE   0x42000C1Cu
#define ANNIBALE_GF95_QCOM_SMC64_SHM_DELETE   0x42000C1Du
#define ANNIBALE_GF95_QCOM_SMC64_SHM_CREATE   0x42000C1Eu
#define ANNIBALE_GF95_QCOM_SCM_ARGS_SHM_NEW   0x00000004u
#define ANNIBALE_GF95_QCOM_SCM_ARGS_SHM_DEL   0x00000001u
#define ANNIBALE_GF95_QCOM_SCM_ARGS_SMCINVOKE 0x00000224u
#define ANNIBALE_GF95_SMCINVOKE_ARG_ALIGN     8u
#define ANNIBALE_GF95_SMCINVOKE_MAX_ARGS      16u
#define ANNIBALE_GF95_SMCINVOKE_ROOT_OBJ      0u
#define ANNIBALE_GF95_SMCINVOKE_RESULT_OK     0
#define ANNIBALE_GF95_SMCINVOKE_RESULT_INB    3
#define ANNIBALE_GF95_QSEECOMPAT_COUNTS_OPEN  0x1001u

struct annibale_gf95_smcinvoke_msg_hdr {
	uint32_t tzhandle;
	uint32_t op;
	uint32_t counts;
};
_Static_assert(sizeof(struct annibale_gf95_smcinvoke_msg_hdr) == 12u, "smcinvoke_msg_hdr must be 12 B");

struct annibale_gf95_smcinvoke_buf_hdr {
	uint32_t offset;
	uint32_t size;
};
_Static_assert(sizeof(struct annibale_gf95_smcinvoke_buf_hdr) == 8u, "smcinvoke_buf_hdr must be 8 B");

union annibale_gf95_smcinvoke_tz_arg {
	struct annibale_gf95_smcinvoke_buf_hdr b;
	uint32_t                               tzhandle;
	uint64_t                               raw;
};
_Static_assert(sizeof(union annibale_gf95_smcinvoke_tz_arg) == 8u, "smcinvoke_tz_arg must be 8 B");

struct annibale_fp_f2_qtee_gate {
	bool     initialized;
	bool     explicit_opt_in;
	bool     probed;
	bool     smcinvoke_avail;
	bool     shm_bridge_avail;
	bool     armed;
	uint64_t dma_max_phys;
};

struct annibale_gf95_shm_bridge_desc {
	uint64_t phys_addr;
	uint32_t size_bytes;
	uint32_t ns_perm;
	uint32_t s_perm;
	uint32_t num_ns_vms;
	uint16_t ns_vmids[ANNIBALE_GF95_QCOM_SHM_MAX_VMS];
	uint32_t create_smc_id;
	uint32_t create_arginfo;
	uint64_t pfn_and_ns_perm;
	uint64_t ipfn_and_s_perm;
	uint64_t size_and_flags;
	uint64_t ns_vmids_packed;
	uint32_t delete_smc_id;
	uint32_t delete_arginfo;
	uint64_t bridge_handle;
	bool     active;
};

struct annibale_gf95_smcinvoke_buf_slice {
	const void *ptr;
	uint32_t    len;
};

struct annibale_gf95_smcinvoke_out_slice {
	void    *ptr;
	uint32_t cap;
	uint32_t actual_len;
};

struct annibale_gf95_smcinvoke_invoke_desc {
	uint32_t smc_id;
	uint32_t arginfo;
	uint64_t args[4];
	uint64_t in_bridge_handle;
	uint64_t out_bridge_handle;
	uint32_t tzhandle;
	uint32_t op;
	uint32_t counts;
	uint32_t in_msg_bytes;
	uint32_t out_msg_bytes;
};

enum annibale_fp_f2_transport_kind {
	ANNIBALE_FP_F2_TRANS_NONE           = 0,
	ANNIBALE_FP_F2_TRANS_SMCINVOKE_QSEE = 1,
	ANNIBALE_FP_F2_TRANS_MOCK           = 2,
};

struct annibale_fp_f2_tee_ops {
	enum annibale_fp_f2_transport_kind kind;
	int  (*start_ta)(void *ctx, const char *fw_dir, const char *ta_name, uint32_t sbuf_len);
	int  (*shutdown_ta)(void *ctx);
	int  (*provision_keymaster_hmac)(void *ctx, const char *km_ta_name);
	int  (*control_spi_clock)(void *ctx, bool enable);
	int  (*send_cmd)(void *ctx, void *cmd_buf, uint32_t cmd_len);
	int  (*set_ui_ready)(void *ctx, uint8_t ready);
	int  (*finger_press)(void *ctx, bool down);
};

typedef void (*annibale_fp_f2_notify_cb)(void *ctx, const struct annibale_gf95_msg *msg);

struct annibale_fp_f2_client {
	bool                        initialized;
	bool                        enabled;
	bool                        ta_loaded;
	bool                        keymaster_hmac_ready;
	bool                        spi_tz_exclusive;
	bool                        auth_down;
	bool                        auth_to_enroll;
	bool                        hbm_ui_ready;
	bool                        finger_down_sent;
	uint32_t                    active_gid;
	char                        store_path[128];
	uint64_t                    active_challenge;
	uint64_t                    authenticator_id;
	uint32_t                    last_matched_fid;
	uint32_t                    last_confidence;
	bool                        last_match_valid;

	uint32_t                    sep_denied_count;
	uint32_t                    cmd_sent_count;
	uint32_t                    spi_clk_enable_count;
	uint32_t                    spi_clk_disable_count;
	uint32_t                    ta_reset_flag_count;
	uint32_t                    ui_ready_on_count;
	uint32_t                    ui_ready_off_count;
	uint32_t                    finger_down_count;
	uint32_t                    finger_up_count;
	uint32_t                    bigdata_ignored_count;
	uint32_t                    enroll_hat_rejected_count;
	uint32_t                    delmar_capture_count;
	uint32_t                    delmar_auth_count;
	uint32_t                    delmar_enroll_img_count;
	uint32_t                    ta_cancel_sent_count;
	bool                        delmar_initialized;

	const struct annibale_fp_f2_tee_ops *tee_ops;
	void                       *tee_ctx;
	annibale_fp_f2_notify_cb    notify_cb;
	void                       *notify_ctx;
};

/* ---- Public Phase F2 client API ---- */

void annibale_fp_f2_wipe(void *ptr, size_t len);
bool annibale_fp_f2_validate_dma_phys(uint64_t phys_addr, uint32_t len);
uint32_t annibale_fp_f2_pack_smcinvoke_counts(uint8_t n_bi, uint8_t n_bo, uint8_t n_oi, uint8_t n_oo);

void annibale_fp_f2_init(struct annibale_fp_f2_client *c, annibale_fp_f2_notify_cb cb, void *cb_ctx);
void annibale_fp_f2_attach_tee(struct annibale_fp_f2_client *c, const struct annibale_fp_f2_tee_ops *ops, void *ctx);

bool annibale_fp_f2_validate_store_path(const char *path);
bool annibale_fp_f2_validate_hat(const annibale_gf95_hat_t *hat, uint64_t expected_challenge);

int  annibale_fp_f2_set_enabled(struct annibale_fp_f2_client *c, bool enable, const char *store_path_opt);
int  annibale_fp_f2_set_active_group(struct annibale_fp_f2_client *c, uint32_t gid, const char *store_path);
int  annibale_fp_f2_delmar_init(struct annibale_fp_f2_client *c, uint32_t gid);
int  annibale_fp_f2_capture_and_auth_delmar(struct annibale_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t *out_matched_fid);
int  annibale_fp_f2_capture_and_enroll_delmar(struct annibale_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t enroll_step, uint32_t *out_samples_rem);
int  annibale_fp_f2_generate_challenge(struct annibale_fp_f2_client *c, uint64_t *out_challenge);
int  annibale_fp_f2_revoke_challenge(struct annibale_fp_f2_client *c, uint64_t challenge);
int  annibale_fp_f2_get_authenticator_id(struct annibale_fp_f2_client *c, uint64_t *out_auth_id);
int  annibale_fp_f2_invalidate_authenticator_id(struct annibale_fp_f2_client *c, uint64_t *out_new_id);
int  annibale_fp_f2_enumerate(struct annibale_fp_f2_client *c, uint32_t out_fids[ANNIBALE_GF95_MAX_TEMPLATES],
    uint32_t *out_count);
int  annibale_fp_f2_remove(struct annibale_fp_f2_client *c, uint32_t fid);

int  annibale_fp_f2_start_enroll(struct annibale_fp_f2_client *c, enum annibale_bio_purpose purpose,
    const annibale_gf95_hat_t *hat, uint32_t gid);
int  annibale_fp_f2_start_authenticate(struct annibale_fp_f2_client *c, enum annibale_bio_purpose purpose,
    uint64_t operation_id, uint32_t gid);
int  annibale_fp_f2_cancel(struct annibale_fp_f2_client *c);

int  annibale_fp_f2_send_customized_cmd(struct annibale_fp_f2_client *c, uint32_t cmd, int32_t extras);
int  annibale_fp_f2_on_fp_event(struct annibale_fp_f2_client *c, const struct annibale_fp_f2_event *ev);
int  annibale_fp_f2_on_ta_notify(struct annibale_fp_f2_client *c, const struct annibale_gf95_msg *msg);
struct annibale_bio_qsee_ops annibale_fp_f2_make_qsee_ops(void);
size_t annibale_fp_f2_format_status(const struct annibale_fp_f2_client *c, char *buf, size_t cap);

/* ---- Wave 7: Low-4GiB SHM_BRIDGE & SMCINVOKE descriptor builder API ---- */

void annibale_fp_f2_qtee_gate_init(struct annibale_fp_f2_qtee_gate *gate);
int  annibale_fp_f2_qtee_gate_apply_caps(struct annibale_fp_f2_qtee_gate *gate,
    const struct annibale_fp_qtee_caps *caps, bool explicit_opt_in);
void annibale_fp_f2_qtee_gate_disarm(struct annibale_fp_f2_qtee_gate *gate);

bool annibale_fp_f2_validate_dma_region(uint64_t phys_addr, uint32_t size_bytes, uint64_t max_phys);
bool annibale_fp_f2_dma_regions_overlap(const struct annibale_gf95_shm_bridge_desc *a,
    const struct annibale_gf95_shm_bridge_desc *b);

int  annibale_fp_f2_build_shm_bridge_create(const struct annibale_fp_f2_qtee_gate *gate,
    uint64_t phys_addr, uint32_t size_bytes, uint32_t ns_perm, uint32_t s_perm,
    const uint16_t *vmids_opt, uint32_t num_vms, struct annibale_gf95_shm_bridge_desc *out_desc);
int  annibale_fp_f2_shm_bridge_activate(struct annibale_gf95_shm_bridge_desc *desc, uint64_t bridge_handle);
int  annibale_fp_f2_build_shm_bridge_delete(const struct annibale_gf95_shm_bridge_desc *desc,
    uint32_t *out_smc_id, uint32_t *out_arginfo, uint64_t *out_handle);
void annibale_fp_f2_shm_bridge_teardown(struct annibale_gf95_shm_bridge_desc *desc, void *mapped_va_opt);

int  annibale_fp_f2_marshal_smcinvoke_req(const struct annibale_fp_f2_qtee_gate *gate,
    uint32_t tzhandle, uint32_t op,
    const struct annibale_gf95_smcinvoke_buf_slice *bi, uint8_t n_bi,
    const uint32_t *bo_caps, uint8_t n_bo,
    const uint32_t *oi_handles, uint8_t n_oi,
    uint8_t n_oo,
    const struct annibale_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct annibale_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct annibale_gf95_smcinvoke_invoke_desc *out_desc);

int  annibale_fp_f2_unmarshal_smcinvoke_resp(const void *out_buf, uint32_t out_len,
    uint8_t n_bo, struct annibale_gf95_smcinvoke_out_slice *bo_out,
    uint8_t n_oo, uint32_t *oo_handles_out,
    int32_t *out_tz_result);

int  annibale_fp_f2_build_qseecompat_open_loader(const struct annibale_fp_f2_qtee_gate *gate,
    const struct annibale_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct annibale_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct annibale_gf95_smcinvoke_invoke_desc *out_desc);

int  annibale_fp_f2_build_qseecompat_mod_cmd(const struct annibale_fp_f2_qtee_gate *gate,
    uint32_t ta_tzhandle, const void *cmd_buf, uint32_t cmd_len, uint32_t resp_cap,
    const uint32_t mem_obj_handles_opt[4],
    const struct annibale_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct annibale_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct annibale_gf95_smcinvoke_invoke_desc *out_desc);

/* ---- Wave 10: Low-4GiB DMA Page Pool & QTEE SHM_BRIDGE/SMCINVOKE Session FSM ---- */

#define ANNIBALE_GF95_DMA_POOL_MAX_SLOTS      8u
#define ANNIBALE_GF95_SMCINVOKE_MAX_CB_HOPS   8u

enum annibale_fp_f2_qtee_sess_state {
	ANNIBALE_FP_F2_QSESS_CLOSED      = 0,
	ANNIBALE_FP_F2_QSESS_SHM_READY   = 1,
	ANNIBALE_FP_F2_QSESS_LOADER_OPEN = 2,
	ANNIBALE_FP_F2_QSESS_TA_LOADED   = 3,
	ANNIBALE_FP_F2_QSESS_FAULTED     = 4,
};

struct annibale_fp_f2_dma_pool {
	bool     initialized;
	uint64_t base_phys;
	void    *base_va;
	uint32_t total_bytes;
	uint32_t slot_bytes;
	uint32_t num_slots;
	uint32_t in_use_count;
	uint32_t high_watermark;
	bool     slot_in_use[ANNIBALE_GF95_DMA_POOL_MAX_SLOTS];
};

struct annibale_fp_f2_qtee_scm_ops {
	int (*shm_bridge_create)(void *ctx, const struct annibale_gf95_shm_bridge_desc *req,
	    uint64_t *out_handle);
	int (*shm_bridge_delete)(void *ctx, uint32_t smc_id, uint32_t arginfo, uint64_t handle);
	int (*smcinvoke_exec)(void *ctx, const struct annibale_gf95_smcinvoke_invoke_desc *desc,
	    void *in_va, void *out_va, int32_t *out_smc_rc);
	int (*handle_inbound_cb)(void *ctx, const void *cb_req, uint32_t cb_req_len,
	    void *cb_resp, uint32_t *io_cb_resp_len);
};

struct annibale_fp_f2_qtee_session {
	bool                                     initialized;
	enum annibale_fp_f2_qtee_sess_state      state;
	const struct annibale_fp_f2_qtee_gate   *gate;
	struct annibale_fp_f2_dma_pool          *pool;
	const struct annibale_fp_f2_qtee_scm_ops *scm_ops;
	void                                    *scm_ctx;

	bool                                     has_in_slot;
	bool                                     has_out_slot;
	uint32_t                                 in_slot_idx;
	uint32_t                                 out_slot_idx;
	void                                    *in_va;
	void                                    *out_va;
	struct annibale_gf95_shm_bridge_desc     in_shm;
	struct annibale_gf95_shm_bridge_desc     out_shm;

	uint32_t                                 loader_tzhandle;
	uint32_t                                 ta_tzhandle;

	uint32_t                                 shm_created_count;
	uint32_t                                 shm_deleted_count;
	uint32_t                                 invoke_count;
	uint32_t                                 cb_hops_total;
	uint32_t                                 cb_loop_aborts;
	uint32_t                                 abort_count;
};

int  annibale_fp_f2_dma_pool_init(struct annibale_fp_f2_dma_pool *pool, const struct annibale_fp_f2_qtee_gate *gate,
    uint64_t base_phys, void *base_va, uint32_t total_bytes, uint32_t slot_bytes);
int  annibale_fp_f2_dma_pool_alloc(struct annibale_fp_f2_dma_pool *pool, uint32_t *out_slot_idx,
    uint64_t *out_phys, void **out_va, uint32_t *out_bytes);
int  annibale_fp_f2_dma_pool_free(struct annibale_fp_f2_dma_pool *pool, uint32_t slot_idx);
void annibale_fp_f2_dma_pool_teardown(struct annibale_fp_f2_dma_pool *pool);

void annibale_fp_f2_qtee_sess_init(struct annibale_fp_f2_qtee_session *s, const struct annibale_fp_f2_qtee_gate *gate,
    struct annibale_fp_f2_dma_pool *pool, const struct annibale_fp_f2_qtee_scm_ops *scm_ops, void *scm_ctx);
int  annibale_fp_f2_qtee_sess_open(struct annibale_fp_f2_qtee_session *s);
int  annibale_fp_f2_qtee_sess_load_ta(struct annibale_fp_f2_qtee_session *s, const char *ta_name,
    const char *ta_fw_dir, uint64_t ta_img_phys_opt, uint32_t ta_img_len, uint32_t mem_obj_handle_opt);
int  annibale_fp_f2_qtee_sess_send_ta_cmd(struct annibale_fp_f2_qtee_session *s,
    const void *cmd_buf, uint32_t cmd_len, void *resp_buf, uint32_t resp_cap,
    uint32_t *out_resp_len);
int  annibale_fp_f2_qtee_sess_close(struct annibale_fp_f2_qtee_session *s);
void annibale_fp_f2_qtee_sess_abort(struct annibale_fp_f2_qtee_session *s);

#endif /* _USERLAND_ANNIBALE_FP_F2_H_ */
