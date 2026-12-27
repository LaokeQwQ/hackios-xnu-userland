/*
 * annibale_usbc_parse.h - Pure-C read-only parser for kern.annibale.usbc_state
 * and kern.bootargs annibale_usb=0|1 tokens used by AnnibaleControl.
 *
 * Mirrors the exact formatting in:
 *   - hackios-xnu-kernel/xnu/files/bsd/dev/annibale/annibale_usbc_switch_sysctl.inc
 *   - hackios-xnu-kernel/xnu/files/iokit/Kernel/AnnibaleUsbRuntime.inc
 *   - hackios-xnu-kernel/xnuloader/loader_04a_usb_handoff.inc (last-token-wins)
 */
#ifndef ANNIBALE_USBC_PARSE_H
#define ANNIBALE_USBC_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ann_usbc_mode {
	ANN_USBC_MODE_UNKNOWN = 0,
	ANN_USBC_MODE_FASTBOOT = 1,
	ANN_USBC_MODE_D0_SURVEY = 2,
	ANN_USBC_MODE_STOP_TEST = 3,
	ANN_USBC_MODE_NATIVE_BOUNDED = 4,
	ANN_USBC_MODE_NATIVE_PERSISTENT = 5,
	ANN_USBC_MODE_REJECTED = 6,
};

struct ann_usbc_state {
	bool has_text;
	bool has_ucsi_conn;
	bool has_s8;

	/* ucsi_conn line */
	uint32_t ucsi_valid;
	uint32_t ucsi_connected;
	uint32_t ucsi_power_source;
	uint32_t ucsi_usb_partner;
	uint32_t ucsi_partner_type;

	/* s8 line */
	uint32_t stage;
	uint32_t handoff_err;
	uint32_t owner_state;
	uint32_t classes_ready;
	uint32_t ucsi_err;
	uint32_t ucsi_allow_dev;
	uint32_t cable_published;
	uint32_t irq_count;
	uint32_t conn_gen;
	uint32_t persistent;
	uint32_t quiesced;
};

static inline bool
ann_usbc_is_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline bool
ann_usbc_parse_u32_token(const char *line, size_t line_len, const char *key, uint32_t *out)
{
	if (line == NULL || key == NULL || out == NULL) {
		return false;
	}
	size_t klen = strlen(key);
	if (klen == 0 || line_len <= klen) {
		return false;
	}
	size_t i = 0;
	while (i < line_len) {
		while (i < line_len && (line[i] == ' ' || line[i] == '\t')) {
			i++;
		}
		size_t start = i;
		while (i < line_len && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && line[i] != '\n') {
			i++;
		}
		size_t tok_len = i - start;
		if (tok_len > klen + 1 &&
		    memcmp(line + start, key, klen) == 0 &&
		    line[start + klen] == '=') {
			const char *p = line + start + klen + 1;
			const char *end = line + i;
			if (p >= end || *p < '0' || *p > '9') {
				return false;
			}
			uint64_t acc = 0;
			while (p < end && *p >= '0' && *p <= '9') {
				acc = acc * 10u + (uint64_t)(*p - '0');
				if (acc > UINT32_MAX) {
					return false;
				}
				p++;
			}
			if (p != end) {
				return false;
			}
			*out = (uint32_t)acc;
			return true;
		}
	}
	return false;
}

static inline bool
ann_usbc_parse_u32_pair(const char *line, size_t line_len, const char *key,
    uint32_t *out_a, uint32_t *out_b)
{
	if (line == NULL || key == NULL || out_a == NULL || out_b == NULL) {
		return false;
	}
	size_t klen = strlen(key);
	if (klen == 0 || line_len <= klen) {
		return false;
	}
	size_t i = 0;
	while (i < line_len) {
		while (i < line_len && (line[i] == ' ' || line[i] == '\t')) {
			i++;
		}
		size_t start = i;
		while (i < line_len && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && line[i] != '\n') {
			i++;
		}
		size_t tok_len = i - start;
		if (tok_len > klen + 2 &&
		    memcmp(line + start, key, klen) == 0 &&
		    line[start + klen] == '=') {
			const char *p = line + start + klen + 1;
			const char *end = line + i;
			uint64_t a = 0, b = 0;
			if (p >= end || *p < '0' || *p > '9') {
				return false;
			}
			while (p < end && *p >= '0' && *p <= '9') {
				a = a * 10u + (uint64_t)(*p - '0');
				if (a > UINT32_MAX) return false;
				p++;
			}
			if (p >= end || *p != '/') {
				return false;
			}
			p++;
			if (p >= end || *p < '0' || *p > '9') {
				return false;
			}
			while (p < end && *p >= '0' && *p <= '9') {
				b = b * 10u + (uint64_t)(*p - '0');
				if (b > UINT32_MAX) return false;
				p++;
			}
			if (p != end) {
				return false;
			}
			*out_a = (uint32_t)a;
			*out_b = (uint32_t)b;
			return true;
		}
	}
	return false;
}

static inline void
ann_usbc_parse_state(const char *text, struct ann_usbc_state *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (text == NULL || text[0] == '\0') {
		return;
	}
	out->has_text = true;

	const char *p = text;
	while (*p != '\0') {
		const char *nl = strchr(p, '\n');
		size_t len = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
		if (len >= 10 && memcmp(p, "ucsi_conn ", 10) == 0) {
			bool v_ok = ann_usbc_parse_u32_token(p, len, "valid", &out->ucsi_valid);
			bool c_ok = ann_usbc_parse_u32_token(p, len, "conn", &out->ucsi_connected);
			(void)ann_usbc_parse_u32_token(p, len, "pwr_src", &out->ucsi_power_source);
			(void)ann_usbc_parse_u32_token(p, len, "usb", &out->ucsi_usb_partner);
			(void)ann_usbc_parse_u32_token(p, len, "ptype", &out->ucsi_partner_type);
			if (v_ok && c_ok) {
				out->has_ucsi_conn = true;
			}
		} else if (len >= 3 && memcmp(p, "s8 ", 3) == 0) {
			if (ann_usbc_parse_u32_token(p, len, "stage", &out->stage)) {
				out->has_s8 = true;
				(void)ann_usbc_parse_u32_token(p, len, "ho", &out->handoff_err);
				(void)ann_usbc_parse_u32_token(p, len, "own", &out->owner_state);
				(void)ann_usbc_parse_u32_token(p, len, "cls", &out->classes_ready);
				(void)ann_usbc_parse_u32_pair(p, len, "ucsi", &out->ucsi_err, &out->ucsi_allow_dev);
				(void)ann_usbc_parse_u32_token(p, len, "cable", &out->cable_published);
				(void)ann_usbc_parse_u32_token(p, len, "irq", &out->irq_count);
				(void)ann_usbc_parse_u32_token(p, len, "gen", &out->conn_gen);
				(void)ann_usbc_parse_u32_token(p, len, "pers", &out->persistent);
				(void)ann_usbc_parse_u32_token(p, len, "q", &out->quiesced);
			}
		}
		if (nl == NULL) {
			break;
		}
		p = nl + 1;
	}
}

static inline enum ann_usbc_mode
ann_usbc_classify_mode(const struct ann_usbc_state *st)
{
	if (st == NULL || !st->has_text) {
		return ANN_USBC_MODE_UNKNOWN;
	}
	if (!st->has_s8) {
		return ANN_USBC_MODE_FASTBOOT;
	}
	switch (st->stage) {
	case 0:
		return ANN_USBC_MODE_FASTBOOT;
	case 1:
		return ANN_USBC_MODE_D0_SURVEY;
	case 2:
		return ANN_USBC_MODE_STOP_TEST;
	case 3:
		return st->persistent ? ANN_USBC_MODE_NATIVE_PERSISTENT : ANN_USBC_MODE_NATIVE_BOUNDED;
	case 4:
		return ANN_USBC_MODE_REJECTED;
	default:
		return ANN_USBC_MODE_UNKNOWN;
	}
}

/* Exact XNU last-token-wins check for annibale_usb=0|1 in kern.bootargs. */
static inline bool
ann_usbc_bootarg_enabled(const char *bootargs)
{
	if (bootargs == NULL) {
		return false;
	}
	bool enabled = false;
	const char *p = bootargs;
	while (*p != '\0') {
		while (*p != '\0' && ann_usbc_is_ws(*p)) {
			p++;
		}
		const char *start = p;
		while (*p != '\0' && !ann_usbc_is_ws(*p)) {
			p++;
		}
		size_t n = (size_t)(p - start);
		if (n == 14u && memcmp(start, "annibale_usb=1", 14u) == 0) {
			enabled = true;
		} else if (n == 14u && memcmp(start, "annibale_usb=0", 14u) == 0) {
			enabled = false;
		}
	}
	return enabled;
}

static inline const char *
ann_usbc_mode_title(enum ann_usbc_mode mode)
{
	switch (mode) {
	case ANN_USBC_MODE_FASTBOOT:
		return "Fastboot 模式";
	case ANN_USBC_MODE_D0_SURVEY:
		return "Fastboot（已探测原生 USB）";
	case ANN_USBC_MODE_STOP_TEST:
		return "USB 停机诊断";
	case ANN_USBC_MODE_NATIVE_BOUNDED:
		return "原生 USB（定时测试）";
	case ANN_USBC_MODE_NATIVE_PERSISTENT:
		return "原生 USB（持久模式）";
	case ANN_USBC_MODE_REJECTED:
		return "原生 USB 交接已拒绝";
	default:
		return "无法读取";
	}
}

static inline const char *
ann_usbc_mode_badge(const struct ann_usbc_state *st, int32_t staged_usb, bool booted_usb)
{
	enum ann_usbc_mode mode = ann_usbc_classify_mode(st);
	if (mode == ANN_USBC_MODE_NATIVE_PERSISTENT) {
		return (staged_usb == 0) ? "待重启切回" : "原生 USB";
	}
	if (mode == ANN_USBC_MODE_NATIVE_BOUNDED) {
		return "原生 USB";
	}
	if ((staged_usb != 0) != booted_usb) {
		return staged_usb != 0 ? "待重启启用" : "待重启关闭";
	}
	if (mode == ANN_USBC_MODE_UNKNOWN) {
		return "未就绪";
	}
	return "Fastboot";
}

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_USBC_PARSE_H */
