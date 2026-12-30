/*
 * annibale_nfcd_proto.h - Pure C11/C++ NCI 2.x multi-tech Poll/Activation,
 * ConnID=0 PBF Data framing, ISO-7816-4 APDU, Type 2/3/4 NDEF Read/Write,
 * and Apple Pay / EMV AID security guard for REDMI K90 (SN220U) CoreNFC daemon.
 *
 * Host-testable with zero Apple/OS dependencies (standard C/POSIX headers only).
 */
#ifndef _ANNIBALE_NFCD_PROTO_H_
#define _ANNIBALE_NFCD_PROTO_H_

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANFC_NCI_HDR_LEN        3u
#define ANFC_NCI_MAX_PAYLOAD    255u
#define ANFC_NCI_MAX_FRAME      (ANFC_NCI_HDR_LEN + ANFC_NCI_MAX_PAYLOAD)
#define ANFC_MAX_RF_BUF         4096u
#define ANFC_MAX_NDEF_BUF       2048u

/* CoreNFC / libnfshared NFTagInternal.technology bitmask (verified on iOS 26.6.2 23G90) */
#define ANFC_TECH_A             0x01u
#define ANFC_TECH_B             0x02u
#define ANFC_TECH_F             0x04u
#define ANFC_TECH_ISO15693      0x10u

/* CoreNFC / libnfshared NFTagInternal.type enum (verified on iOS 26.6.2 23G90) */
#define ANFC_TAG_TYPE_GENERIC_A     1u
#define ANFC_TAG_TYPE_GENERIC_3A    2u
#define ANFC_TAG_TYPE_GENERIC_4A    3u
#define ANFC_TAG_TYPE_GENERIC_B     4u
#define ANFC_TAG_TYPE_GENERIC_3B    5u
#define ANFC_TAG_TYPE_GENERIC_4B    6u
#define ANFC_TAG_TYPE_FELICA        7u
#define ANFC_TAG_TYPE_ISO15693      8u
#define ANFC_TAG_TYPE_MIFARE        9u
#define ANFC_TAG_TYPE_MIFARE_CL     13u
#define ANFC_TAG_TYPE_MIFARE_UL     14u
#define ANFC_TAG_TYPE_MIFARE_PLUS   15u
#define ANFC_TAG_TYPE_MIFARE_DESF   16u

/* CoreNFC NFCNDEFStatus (NFCNDEFTag.h) */
#define ANFC_NDEF_NOT_SUPPORTED     1u
#define ANFC_NDEF_READ_WRITE        2u
#define ANFC_NDEF_READ_ONLY         3u

/* CoreNFC NFCHardwareManagerInterface areFeaturesSupported: reader bits (0x01|0x06|0x08|0x10) */
#define ANFC_CORENFC_READER_MASK    0x1FULL

/* NCI RF Interface & Protocol constants */
#define ANFC_IFACE_FRAME            0x01u
#define ANFC_IFACE_ISO_DEP          0x02u
#define ANFC_PROTO_T2T              0x02u
#define ANFC_PROTO_T3T              0x03u
#define ANFC_PROTO_ISO_DEP          0x04u
#define ANFC_PROTO_MIFARE           0x80u

/* NCI Passive Poll RF Tech & Mode values */
#define ANFC_MODE_POLL_A            0x00u
#define ANFC_MODE_POLL_B            0x01u
#define ANFC_MODE_POLL_F            0x02u

/* T2T commands */
#define ANFC_T2T_CMD_READ           0x30u
#define ANFC_T2T_CMD_WRITE          0xA2u
#define ANFC_T2T_ACK                0x0Au

/* T3T (FeliCa) commands & NDEF services */
#define ANFC_T3T_CMD_CHECK          0x06u
#define ANFC_T3T_RSP_CHECK          0x07u
#define ANFC_T3T_SVC_NDEF_RO        0x000Bu

struct anfc_tag {
	bool     valid;
	uint8_t  disc_id;
	uint8_t  rf_iface;
	uint8_t  rf_proto;
	uint8_t  rf_tech_mode;
	uint8_t  max_data_payload;
	uint8_t  init_credits;

	uint32_t nf_tech;           /* ANFC_TECH_* */
	uint32_t nf_type;           /* ANFC_TAG_TYPE_* */

	uint8_t  uid[10];           /* Tech A UID / Tech B PUPI / Tech F IDm */
	uint8_t  uid_len;
	uint8_t  atqa[2];
	uint8_t  sak;
	bool     has_atqa_sak;
	uint8_t  hist[32];          /* Tech A ISO-DEP ATS historical bytes */
	uint8_t  hist_len;
	uint8_t  app_data[4];       /* Tech B Application Data */
	bool     has_app_data;
	uint8_t  pmm[8];            /* Tech F PMm */
	bool     has_pmm;
	uint8_t  sys_code[2];       /* Tech F System Code */
	bool     has_sys_code;
};

struct anfc_io_ops {
	void *cookie;
	int (*send_pkt)(void *cookie, const uint8_t *pkt, size_t len);
	int (*recv_pkt)(void *cookie, uint8_t *buf, size_t cap, size_t *out_len, uint32_t timeout_ms);
};

struct anfc_rf_ctx {
	struct anfc_io_ops ops;
	uint8_t  max_data_payload;
	uint8_t  rf_credits;
	bool     tag_removed;
	uint32_t blocked_aid_hits;
};

struct anfc_apdu_rsp {
	uint8_t  data[ANFC_MAX_RF_BUF];
	uint32_t data_len;
	uint8_t  sw1;
	uint8_t  sw2;
};

struct anfc_t4t_cc {
	uint16_t cclen;
	uint8_t  mapping_ver;
	uint16_t mle;
	uint16_t mlc;
	uint16_t ndef_fid;
	uint32_t max_ndef_size;
	uint8_t  read_access;
	uint8_t  write_access;
};

static inline uint16_t
anfc_rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void
anfc_wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)((v >> 8) & 0xFFu);
	p[1] = (uint8_t)(v & 0xFFu);
}

/* ---- Security guard: block Apple Pay / EMV / GlobalPlatform ISD / Stockholm AIDs ------------ */

static inline bool
anfc_aid_is_blocked(const uint8_t *aid, size_t aid_len)
{
	static const uint8_t pfx_visa[5]    = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x03u };
	static const uint8_t pfx_mc[5]      = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x04u };
	static const uint8_t pfx_amex[5]    = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x25u };
	static const uint8_t pfx_jcb[5]     = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x65u };
	static const uint8_t pfx_gp_isd[5]  = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u };
	static const uint8_t pfx_disc[5]    = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x52u };
	static const uint8_t pfx_cup[5]     = { 0xA0u, 0x00u, 0x00u, 0x03u, 0x33u };
	static const uint8_t pfx_homekey[5] = { 0xA0u, 0x00u, 0x00u, 0x08u, 0x58u };
	static const uint8_t pfx_ppse[8]    = { '2', 'P', 'A', 'Y', '.', 'S', 'Y', 'S' };
	static const uint8_t pfx_pse[8]     = { '1', 'P', 'A', 'Y', '.', 'S', 'Y', 'S' };
	static const uint8_t pfx_vas[7]     = { 'O', 'S', 'E', '.', 'V', 'A', 'S' };

	if (aid == NULL || aid_len < 5u) {
		return false;
	}
	if (memcmp(aid, pfx_visa, 5u) == 0 || memcmp(aid, pfx_mc, 5u) == 0 ||
	    memcmp(aid, pfx_amex, 5u) == 0 || memcmp(aid, pfx_jcb, 5u) == 0 ||
	    memcmp(aid, pfx_gp_isd, 5u) == 0 || memcmp(aid, pfx_disc, 5u) == 0 ||
	    memcmp(aid, pfx_cup, 5u) == 0 || memcmp(aid, pfx_homekey, 5u) == 0) {
		return true;
	}
	if (aid_len >= 8u &&
	    (memcmp(aid, pfx_ppse, 8u) == 0 || memcmp(aid, pfx_pse, 8u) == 0)) {
		return true;
	}
	if (aid_len >= 7u && memcmp(aid, pfx_vas, 7u) == 0) {
		return true;
	}
	return false;
}

static inline bool
anfc_apdu_selects_blocked_aid(const uint8_t *cmd, size_t cmd_len)
{
	if (cmd == NULL || cmd_len < 6u) {
		return false;
	}
	if (cmd[1] != 0xA4u || cmd[2] != 0x04u) {
		return false;
	}
	size_t off = 5u;
	size_t alen = cmd[4];
	if (cmd[4] == 0x00u && cmd_len >= 8u) {
		off = 7u;
		alen = ((size_t)cmd[5] << 8) | (size_t)cmd[6];
	}
	if (alen == 0u || alen > cmd_len - off) {
		return false;
	}
	return anfc_aid_is_blocked(cmd + off, alen);
}

/* ---- NCI 2.x multi-tech Poll Discovery builders --------------------------------------------- */

static inline size_t
anfc_build_discover_map(uint8_t *out, size_t cap)
{
	/* Map T2T->FRAME, T3T->FRAME, ISO-DEP->ISO-DEP (all Poll mode 0x01) */
	static const uint8_t cmd[13] = {
		0x21u, 0x00u, 0x0Au, 0x03u,
		ANFC_PROTO_T2T,     0x01u, ANFC_IFACE_FRAME,
		ANFC_PROTO_T3T,     0x01u, ANFC_IFACE_FRAME,
		ANFC_PROTO_ISO_DEP, 0x01u, ANFC_IFACE_ISO_DEP,
	};
	if (out == NULL || cap < sizeof(cmd)) {
		return 0u;
	}
	memcpy(out, cmd, sizeof(cmd));
	return sizeof(cmd);
}

static inline size_t
anfc_build_discover_poll(uint32_t nf_tech_mask, uint8_t *out, size_t cap)
{
	if (out == NULL || cap < 12u) {
		return 0u;
	}
	uint32_t m = nf_tech_mask & (ANFC_TECH_A | ANFC_TECH_B | ANFC_TECH_F);
	if (m == 0u) {
		m = ANFC_TECH_A | ANFC_TECH_B | ANFC_TECH_F;
	}
	uint8_t count = 0u;
	size_t off = 4u;
	if (m & ANFC_TECH_A) { out[off++] = ANFC_MODE_POLL_A; out[off++] = 0x01u; count++; }
	if (m & ANFC_TECH_B) { out[off++] = ANFC_MODE_POLL_B; out[off++] = 0x01u; count++; }
	if (m & ANFC_TECH_F) { out[off++] = ANFC_MODE_POLL_F; out[off++] = 0x01u; count++; }
	out[0] = 0x21u;
	out[1] = 0x03u;
	out[2] = (uint8_t)(off - 3u);
	out[3] = count;
	return off;
}

/* ---- RF_INTF_ACTIVATED_NTF (61 05) parser -> NFTagInternal fields --------------------------- */

static inline bool
anfc_parse_activated(const uint8_t *pkt, size_t len, struct anfc_tag *out)
{
	if (pkt == NULL || out == NULL || len < 13u || pkt[0] != 0x61u || pkt[1] != 0x05u) {
		return false;
	}
	if ((size_t)pkt[2] + ANFC_NCI_HDR_LEN != len) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	const uint8_t *p = pkt + ANFC_NCI_HDR_LEN;
	size_t plen = pkt[2];
	if (plen < 10u) {
		return false;
	}
	out->disc_id = p[0];
	out->rf_iface = p[1];
	out->rf_proto = p[2];
	out->rf_tech_mode = p[3];
	out->max_data_payload = p[4] ? p[4] : ANFC_NCI_MAX_PAYLOAD;
	out->init_credits = p[5];

	size_t tech_len = p[6];
	size_t off = 7u;
	if (off + tech_len + 3u > plen) {
		return false;
	}
	const uint8_t *tp = p + off;
	off += tech_len;

	/* Skip data exchange RF tech/mode + tx/rx bitrates (3 bytes) */
	off += 3u;
	if (off >= plen) {
		return false;
	}
	size_t act_len = p[off++];
	if (off + act_len > plen) {
		return false;
	}
	const uint8_t *ap = p + off;

	if (out->rf_tech_mode == ANFC_MODE_POLL_A) {
		out->nf_tech = ANFC_TECH_A;
		if (tech_len < 3u) {
			return false;
		}
		out->atqa[0] = tp[0];
		out->atqa[1] = tp[1];
		uint8_t ulen = tp[2];
		if (ulen == 0u || ulen > sizeof(out->uid) || 3u + (size_t)ulen > tech_len) {
			return false;
		}
		memcpy(out->uid, tp + 3u, ulen);
		out->uid_len = ulen;
		size_t sak_off = 3u + (size_t)ulen;
		if (sak_off + 2u <= tech_len && tp[sak_off] >= 1u) {
			out->sak = tp[sak_off + 1u];
			out->has_atqa_sak = true;
		}
		/* Extract ATS historical bytes if ISO-DEP activation params present */
		if (out->rf_iface == ANFC_IFACE_ISO_DEP && act_len >= 2u) {
			size_t ats_len = ap[0];
			if (ats_len >= 1u && 1u + ats_len <= act_len) {
				uint8_t t0 = ap[1];
				size_t h_off = 2u;
				if (t0 & 0x10u) h_off++; /* TA(1) */
				if (t0 & 0x20u) h_off++; /* TB(1) */
				if (t0 & 0x40u) h_off++; /* TC(1) */
				if (h_off < 1u + ats_len) {
					size_t hlen = (1u + ats_len) - h_off;
					if (hlen > sizeof(out->hist)) {
						hlen = sizeof(out->hist);
					}
					memcpy(out->hist, ap + h_off, hlen);
					out->hist_len = (uint8_t)hlen;
				}
			}
		}
		if (out->rf_proto == ANFC_PROTO_ISO_DEP) {
			out->nf_type = ANFC_TAG_TYPE_GENERIC_4A;
		} else if (out->rf_proto == ANFC_PROTO_T2T) {
			out->nf_type = ANFC_TAG_TYPE_MIFARE_UL;
		} else if (out->rf_proto == ANFC_PROTO_MIFARE || (out->has_atqa_sak && (out->sak & 0x08u))) {
			out->nf_type = ANFC_TAG_TYPE_MIFARE_CL;
		} else {
			out->nf_type = ANFC_TAG_TYPE_GENERIC_A;
		}
	} else if (out->rf_tech_mode == ANFC_MODE_POLL_B) {
		out->nf_tech = ANFC_TECH_B;
		/* Tech B SENSB_RES: len(1) + PUPI(4) + AppData(4) + ProtInfo(3..4) */
		if (tech_len >= 12u && tp[0] >= 11u) {
			memcpy(out->uid, tp + 1u, 4u);
			out->uid_len = 4u;
			memcpy(out->app_data, tp + 5u, 4u);
			out->has_app_data = true;
		} else if (tech_len >= 5u && tp[0] >= 4u) {
			memcpy(out->uid, tp + 1u, 4u);
			out->uid_len = 4u;
		} else {
			return false;
		}
		out->nf_type = (out->rf_proto == ANFC_PROTO_ISO_DEP) ? ANFC_TAG_TYPE_GENERIC_4B : ANFC_TAG_TYPE_GENERIC_B;
	} else if (out->rf_tech_mode == ANFC_MODE_POLL_F) {
		out->nf_tech = ANFC_TECH_F;
		/* Tech F SENSF_RES: bitrate(1) + len(1) + 0x01(1) + IDm(8) + PMm(8) + [RD(2)] */
		if (tech_len >= 19u && tp[1] >= 17u) {
			memcpy(out->uid, tp + 3u, 8u);
			out->uid_len = 8u;
			memcpy(out->pmm, tp + 11u, 8u);
			out->has_pmm = true;
			if (tech_len >= 21u && tp[1] >= 19u) {
				out->sys_code[0] = tp[19];
				out->sys_code[1] = tp[20];
				out->has_sys_code = true;
			}
		} else {
			return false;
		}
		out->nf_type = ANFC_TAG_TYPE_FELICA;
	} else {
		return false;
	}

	out->valid = true;
	return true;
}

/* ---- ConnID=0 NCI Data transceive with PBF segmentation, reassembly, and credits ------------ */

static inline void
anfc_rf_init(struct anfc_rf_ctx *ctx, const struct anfc_io_ops *ops, const struct anfc_tag *tag)
{
	if (ctx == NULL) {
		return;
	}
	memset(ctx, 0, sizeof(*ctx));
	if (ops != NULL) {
		ctx->ops = *ops;
	}
	ctx->max_data_payload = (tag != NULL && tag->max_data_payload >= 16u) ? tag->max_data_payload : ANFC_NCI_MAX_PAYLOAD;
	ctx->rf_credits = (tag != NULL && tag->init_credits > 0u) ? tag->init_credits : 1u;
}

static inline int
anfc_rf_transceive(struct anfc_rf_ctx *ctx,
                   const uint8_t *tx, uint32_t tx_len,
                   uint8_t *rx, uint32_t rx_cap, uint32_t *rx_len_out,
                   uint32_t timeout_ms)
{
	if (ctx == NULL || ctx->ops.send_pkt == NULL || ctx->ops.recv_pkt == NULL ||
	    tx == NULL || tx_len == 0u || rx == NULL || rx_cap == 0u || rx_len_out == NULL) {
		return -EINVAL;
	}
	*rx_len_out = 0u;
	uint8_t seg_max = ctx->max_data_payload ? ctx->max_data_payload : ANFC_NCI_MAX_PAYLOAD;
	uint8_t frame[ANFC_NCI_MAX_FRAME];
	uint32_t sent = 0u;

	while (sent < tx_len) {
		/* Wait for credit if exhausted (0xFF means unlimited) */
		for (uint32_t w = 0u; ctx->rf_credits == 0u && w < 8u; w++) {
			size_t got = 0u;
			int rc = ctx->ops.recv_pkt(ctx->ops.cookie, frame, sizeof(frame), &got, timeout_ms);
			if (rc != 0) {
				return rc;
			}
			if (got >= 6u && frame[0] == 0x60u && frame[1] == 0x06u && frame[4] == 0x00u) {
				ctx->rf_credits = (uint8_t)(ctx->rf_credits + frame[5]);
			} else if (got >= 3u && frame[0] == 0x61u && frame[1] == 0x06u) {
				ctx->tag_removed = true;
				return -ENODEV;
			}
		}
		if (ctx->rf_credits == 0u) {
			return -ETIMEDOUT;
		}

		uint32_t rem = tx_len - sent;
		bool more = rem > seg_max;
		uint8_t chunk = more ? seg_max : (uint8_t)rem;
		frame[0] = more ? 0x10u : 0x00u; /* MT=0 DATA, PBF, ConnID=0 */
		frame[1] = 0x00u;
		frame[2] = chunk;
		memcpy(frame + 3u, tx + sent, chunk);

		int rc = ctx->ops.send_pkt(ctx->ops.cookie, frame, 3u + (size_t)chunk);
		if (rc != 0) {
			return rc;
		}
		if (ctx->rf_credits != 0xFFu) {
			ctx->rf_credits--;
		}
		sent += chunk;

		if (more) {
			/* Drain credit notification before next TX segment */
			size_t got = 0u;
			rc = ctx->ops.recv_pkt(ctx->ops.cookie, frame, sizeof(frame), &got, timeout_ms);
			if (rc != 0) {
				return rc;
			}
			if (got >= 6u && frame[0] == 0x60u && frame[1] == 0x06u && frame[4] == 0x00u) {
				if (ctx->rf_credits != 0xFFu) {
					ctx->rf_credits = (uint8_t)(ctx->rf_credits + frame[5]);
				}
			} else if (got >= 3u && frame[0] == 0x61u && frame[1] == 0x06u) {
				ctx->tag_removed = true;
				return -ENODEV;
			}
		}
	}

	uint32_t rx_pos = 0u;
	for (uint32_t iter = 0u; iter < 32u; iter++) {
		size_t got = 0u;
		int rc = ctx->ops.recv_pkt(ctx->ops.cookie, frame, sizeof(frame), &got, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		if (got < 3u) {
			return -EIO;
		}
		uint8_t mt = (uint8_t)(frame[0] >> 5);
		if (mt == 3u && (frame[0] & 0x0Fu) == 0x00u && frame[1] == 0x06u) {
			if (got >= 6u && frame[4] == 0x00u && ctx->rf_credits != 0xFFu) {
				ctx->rf_credits = (uint8_t)(ctx->rf_credits + frame[5]);
			}
			continue;
		}
		if (mt == 3u && (frame[0] & 0x0Fu) == 0x01u && frame[1] == 0x06u) {
			ctx->tag_removed = true;
			return -ENODEV;
		}
		if (mt == 3u && (frame[0] & 0x0Fu) == 0x00u && frame[1] == 0x08u) {
			/* CORE_INTERFACE_ERROR_NTF */
			return -EIO;
		}
		if (mt != 0u || (frame[0] & 0x0Fu) != 0u) {
			continue;
		}
		uint8_t plen = frame[2];
		if ((size_t)plen + 3u > got || rx_pos + plen > rx_cap) {
			return -EMSGSIZE;
		}
		if (plen > 0u) {
			memcpy(rx + rx_pos, frame + 3u, plen);
			rx_pos += plen;
		}
		if ((frame[0] & 0x10u) == 0u) {
			*rx_len_out = rx_pos;
			return 0;
		}
	}
	return -EIO;
}

/* ---- ISO-7816-4 APDU helper (with EMV block, SW1=0x6C Le retry, SW1=0x61 chaining) ---------- */

static inline int
anfc_apdu_xchg(struct anfc_rf_ctx *ctx, const uint8_t *cmd, uint32_t cmd_len,
               struct anfc_apdu_rsp *rsp, uint32_t timeout_ms)
{
	if (ctx == NULL || cmd == NULL || cmd_len < 4u || rsp == NULL || cmd_len > ANFC_MAX_RF_BUF) {
		return -EINVAL;
	}
	if (anfc_apdu_selects_blocked_aid(cmd, cmd_len)) {
		ctx->blocked_aid_hits++;
		return -EPERM;
	}
	memset(rsp, 0, sizeof(*rsp));

	uint8_t cur[ANFC_MAX_RF_BUF];
	memcpy(cur, cmd, cmd_len);
	uint32_t cur_len = cmd_len;

	uint8_t raw[ANFC_MAX_RF_BUF];
	uint32_t rlen = 0u;
	int rc = anfc_rf_transceive(ctx, cur, cur_len, raw, sizeof(raw), &rlen, timeout_ms);
	if (rc != 0 || rlen < 2u) {
		return rc != 0 ? rc : -EIO;
	}
	if (rlen == 2u && raw[0] == 0x6Cu) {
		if (cur_len == 4u && cur_len + 1u <= sizeof(cur)) {
			cur[cur_len++] = raw[1];
		} else {
			cur[cur_len - 1u] = raw[1];
		}
		rlen = 0u;
		rc = anfc_rf_transceive(ctx, cur, cur_len, raw, sizeof(raw), &rlen, timeout_ms);
		if (rc != 0 || rlen < 2u) {
			return rc != 0 ? rc : -EIO;
		}
	}

	uint32_t body = rlen - 2u;
	if (body > sizeof(rsp->data)) {
		return -EMSGSIZE;
	}
	if (body > 0u) {
		memcpy(rsp->data, raw, body);
		rsp->data_len = body;
	}
	rsp->sw1 = raw[rlen - 2u];
	rsp->sw2 = raw[rlen - 1u];

	for (uint32_t c = 0u; c < 16u && rsp->sw1 == 0x61u; c++) {
		uint8_t get_rsp[5] = { 0x00u, 0xC0u, 0x00u, 0x00u, rsp->sw2 };
		rlen = 0u;
		rc = anfc_rf_transceive(ctx, get_rsp, sizeof(get_rsp), raw, sizeof(raw), &rlen, timeout_ms);
		if (rc != 0 || rlen < 2u) {
			return rc != 0 ? rc : -EIO;
		}
		body = rlen - 2u;
		if (rsp->data_len + body > sizeof(rsp->data)) {
			return -EMSGSIZE;
		}
		if (body > 0u) {
			memcpy(rsp->data + rsp->data_len, raw, body);
			rsp->data_len += body;
		}
		rsp->sw1 = raw[rlen - 2u];
		rsp->sw2 = raw[rlen - 1u];
	}
	return 0;
}

static inline bool
anfc_sw_ok(const struct anfc_apdu_rsp *r)
{
	return r != NULL && r->sw1 == 0x90u && r->sw2 == 0x00u;
}

/* ---- Type 4 Tag (ISO-DEP A/B) NDEF status, read, tear-safe write ---------------------------- */

static inline int
anfc_t4t_select_cc(struct anfc_rf_ctx *ctx, struct anfc_t4t_cc *cc, uint32_t timeout_ms)
{
	static const uint8_t sel_v2[13] = { 0x00u, 0xA4u, 0x04u, 0x00u, 0x07u, 0xD2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x01u, 0x00u };
	static const uint8_t sel_v1[12] = { 0x00u, 0xA4u, 0x04u, 0x00u, 0x07u, 0xD2u, 0x76u, 0x00u, 0x00u, 0x85u, 0x01u, 0x00u };
	static const uint8_t sel_cc[7]  = { 0x00u, 0xA4u, 0x00u, 0x0Cu, 0x02u, 0xE1u, 0x03u };
	static const uint8_t rd_cc[5]   = { 0x00u, 0xB0u, 0x00u, 0x00u, 0x0Fu };
	struct anfc_apdu_rsp rsp;

	memset(cc, 0, sizeof(*cc));
	int rc = anfc_apdu_xchg(ctx, sel_v2, sizeof(sel_v2), &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp)) {
		rc = anfc_apdu_xchg(ctx, sel_v1, sizeof(sel_v1), &rsp, timeout_ms);
		if (rc != 0 || !anfc_sw_ok(&rsp)) {
			return -ENOENT;
		}
	}
	rc = anfc_apdu_xchg(ctx, sel_cc, sizeof(sel_cc), &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	rc = anfc_apdu_xchg(ctx, rd_cc, sizeof(rd_cc), &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp) || rsp.data_len < 15u) {
		return rc != 0 ? rc : -EIO;
	}
	cc->cclen = anfc_rd_be16(rsp.data + 0u);
	cc->mapping_ver = rsp.data[2];
	cc->mle = anfc_rd_be16(rsp.data + 3u);
	cc->mlc = anfc_rd_be16(rsp.data + 5u);
	if (cc->mle < 0x0Fu) cc->mle = 0x0Fu;
	if (cc->mlc < 0x01u) cc->mlc = 0x01u;
	if (rsp.data[7] != 0x04u || rsp.data[8] < 6u) {
		return -EINVAL;
	}
	cc->ndef_fid = anfc_rd_be16(rsp.data + 9u);
	cc->max_ndef_size = anfc_rd_be16(rsp.data + 11u);
	cc->read_access = rsp.data[13];
	cc->write_access = rsp.data[14];
	return 0;
}

static inline int
anfc_t4t_read_ndef(struct anfc_rf_ctx *ctx, uint8_t *out, uint32_t cap,
                   uint32_t *len_out, struct anfc_t4t_cc *cc_out, uint32_t timeout_ms)
{
	struct anfc_t4t_cc cc;
	struct anfc_apdu_rsp rsp;
	*len_out = 0u;
	int rc = anfc_t4t_select_cc(ctx, &cc, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (cc_out != NULL) {
		*cc_out = cc;
	}
	if (cc.read_access != 0x00u) {
		return -EACCES;
	}
	uint8_t sel_fid[7] = { 0x00u, 0xA4u, 0x00u, 0x0Cu, 0x02u, (uint8_t)(cc.ndef_fid >> 8), (uint8_t)(cc.ndef_fid & 0xFFu) };
	rc = anfc_apdu_xchg(ctx, sel_fid, sizeof(sel_fid), &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	uint8_t rd_len[5] = { 0x00u, 0xB0u, 0x00u, 0x00u, 0x02u };
	rc = anfc_apdu_xchg(ctx, rd_len, sizeof(rd_len), &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp) || rsp.data_len != 2u) {
		return rc != 0 ? rc : -EIO;
	}
	uint32_t nlen = anfc_rd_be16(rsp.data);
	if (nlen == 0u) {
		return 0; /* Valid formatted empty NDEF */
	}
	if (nlen > cap || nlen + 2u > cc.max_ndef_size) {
		return -EMSGSIZE;
	}
	uint32_t done = 0u;
	uint16_t step = (cc.mle <= 240u) ? cc.mle : 240u;
	while (done < nlen) {
		uint32_t rem = nlen - done;
		uint8_t chunk = (rem > step) ? (uint8_t)step : (uint8_t)rem;
		uint16_t off = (uint16_t)(2u + done);
		uint8_t rd[5] = { 0x00u, 0xB0u, (uint8_t)(off >> 8), (uint8_t)(off & 0xFFu), chunk };
		rc = anfc_apdu_xchg(ctx, rd, sizeof(rd), &rsp, timeout_ms);
		if (rc != 0 || !anfc_sw_ok(&rsp) || rsp.data_len == 0u || rsp.data_len > chunk) {
			return rc != 0 ? rc : -EIO;
		}
		memcpy(out + done, rsp.data, rsp.data_len);
		done += rsp.data_len;
	}
	*len_out = nlen;
	return 0;
}

static inline int
anfc_t4t_write_ndef(struct anfc_rf_ctx *ctx, const uint8_t *ndef, uint32_t ndef_len, uint32_t timeout_ms)
{
	struct anfc_t4t_cc cc;
	struct anfc_apdu_rsp rsp;
	if (ndef == NULL || ndef_len == 0u || ndef_len > ANFC_MAX_NDEF_BUF) {
		return -EINVAL;
	}
	int rc = anfc_t4t_select_cc(ctx, &cc, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (cc.write_access != 0x00u) {
		return -EROFS;
	}
	if (ndef_len + 2u > cc.max_ndef_size) {
		return -ENOSPC;
	}
	uint8_t sel_fid[7] = { 0x00u, 0xA4u, 0x00u, 0x0Cu, 0x02u, (uint8_t)(cc.ndef_fid >> 8), (uint8_t)(cc.ndef_fid & 0xFFu) };
	rc = anfc_apdu_xchg(ctx, sel_fid, sizeof(sel_fid), &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	/* Tear-safe step 1: zero NLEN */
	uint8_t upd[260];
	upd[0] = 0x00u; upd[1] = 0xD6u; upd[2] = 0x00u; upd[3] = 0x00u; upd[4] = 0x02u; upd[5] = 0x00u; upd[6] = 0x00u;
	rc = anfc_apdu_xchg(ctx, upd, 7u, &rsp, timeout_ms);
	if (rc != 0 || !anfc_sw_ok(&rsp)) {
		return rc != 0 ? rc : -EIO;
	}
	/* Tear-safe step 2: write NDEF payload starting at offset 2 */
	uint32_t done = 0u;
	uint16_t step = (cc.mlc <= 240u) ? cc.mlc : 240u;
	while (done < ndef_len) {
		uint32_t rem = ndef_len - done;
		uint8_t chunk = (rem > step) ? (uint8_t)step : (uint8_t)rem;
		uint16_t off = (uint16_t)(2u + done);
		upd[0] = 0x00u; upd[1] = 0xD6u; upd[2] = (uint8_t)(off >> 8); upd[3] = (uint8_t)(off & 0xFFu); upd[4] = chunk;
		memcpy(upd + 5u, ndef + done, chunk);
		rc = anfc_apdu_xchg(ctx, upd, 5u + (uint32_t)chunk, &rsp, timeout_ms);
		if (rc != 0 || !anfc_sw_ok(&rsp)) {
			return rc != 0 ? rc : -EIO;
		}
		done += chunk;
	}
	/* Tear-safe step 3: commit big-endian NLEN */
	upd[0] = 0x00u; upd[1] = 0xD6u; upd[2] = 0x00u; upd[3] = 0x00u; upd[4] = 0x02u;
	anfc_wr_be16(upd + 5u, (uint16_t)ndef_len);
	rc = anfc_apdu_xchg(ctx, upd, 7u, &rsp, timeout_ms);
	return (rc == 0 && anfc_sw_ok(&rsp)) ? 0 : (rc != 0 ? rc : -EIO);
}

/* ---- Type 2 Tag (NTAG21x / Ultralight) NDEF status, read, tear-safe write ------------------- */

static inline int
anfc_t2t_read4(struct anfc_rf_ctx *ctx, uint8_t page, uint8_t out16[16], uint32_t timeout_ms)
{
	uint8_t cmd[2] = { ANFC_T2T_CMD_READ, page };
	uint8_t rx[32];
	uint32_t rlen = 0u;
	int rc = anfc_rf_transceive(ctx, cmd, sizeof(cmd), rx, sizeof(rx), &rlen, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	/* FRAME RF appends 1-byte RF status (0x00 = OK) */
	if (rlen == 17u && rx[16] == 0x00u) {
		memcpy(out16, rx, 16u);
		return 0;
	}
	if (rlen == 16u) {
		memcpy(out16, rx, 16u);
		return 0;
	}
	return -EIO;
}

static inline int
anfc_t2t_write_page(struct anfc_rf_ctx *ctx, uint8_t page, const uint8_t data4[4], uint32_t timeout_ms)
{
	uint8_t cmd[6] = { ANFC_T2T_CMD_WRITE, page, data4[0], data4[1], data4[2], data4[3] };
	uint8_t rx[16];
	uint32_t rlen = 0u;
	int rc = anfc_rf_transceive(ctx, cmd, sizeof(cmd), rx, sizeof(rx), &rlen, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (rlen >= 1u && (rx[0] & 0x0Fu) == ANFC_T2T_ACK) {
		return 0;
	}
	return -EIO;
}

static inline int
anfc_t2t_query_cc(struct anfc_rf_ctx *ctx, uint32_t *status_out, uint32_t *cap_out, uint32_t timeout_ms)
{
	uint8_t p3[16];
	int rc = anfc_t2t_read4(ctx, 3u, p3, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (p3[0] != 0xE1u || (p3[1] & 0xF0u) != 0x10u || p3[2] == 0u) {
		*status_out = ANFC_NDEF_NOT_SUPPORTED;
		*cap_out = 0u;
		return 0;
	}
	*cap_out = (uint32_t)p3[2] * 8u;
	uint8_t wr_nib = p3[3] & 0x0Fu;
	*status_out = (wr_nib == 0x00u) ? ANFC_NDEF_READ_WRITE : ANFC_NDEF_READ_ONLY;
	return 0;
}

static inline int
anfc_t2t_read_ndef(struct anfc_rf_ctx *ctx, uint8_t *out, uint32_t cap,
                   uint32_t *len_out, uint32_t *status_out, uint32_t *cap_out, uint32_t timeout_ms)
{
	uint32_t st = ANFC_NDEF_NOT_SUPPORTED, tcap = 0u;
	*len_out = 0u;
	int rc = anfc_t2t_query_cc(ctx, &st, &tcap, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	if (status_out) *status_out = st;
	if (cap_out) *cap_out = tcap;
	if (st == ANFC_NDEF_NOT_SUPPORTED || tcap == 0u) {
		return -ENODATA;
	}
	if (tcap > 1008u) {
		tcap = 1008u;
	}
	uint8_t mem[1024];
	uint32_t got = 0u;
	uint8_t page = 4u;
	while (got < tcap) {
		uint8_t blk[16];
		rc = anfc_t2t_read4(ctx, page, blk, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		uint32_t take = (tcap - got < 16u) ? (tcap - got) : 16u;
		memcpy(mem + got, blk, take);
		got += take;
		page = (uint8_t)(page + 4u);
	}
	/* Walk Type 2 TLVs */
	uint32_t pos = 0u;
	while (pos < got) {
		uint8_t t = mem[pos++];
		if (t == 0x00u) continue;        /* NULL TLV */
		if (t == 0xFEu) break;           /* Terminator TLV */
		if (pos >= got) return -EIO;
		uint32_t l = mem[pos++];
		if (l == 0xFFu) {
			if (pos + 2u > got) return -EIO;
			l = anfc_rd_be16(mem + pos);
			pos += 2u;
		}
		if (pos + l > got) return -EIO;
		if (t == 0x03u) {
			if (l > cap) return -EMSGSIZE;
			if (l > 0u) memcpy(out, mem + pos, l);
			*len_out = l;
			return 0;
		}
		pos += l;
	}
	return 0;
}

static inline int
anfc_t2t_write_ndef(struct anfc_rf_ctx *ctx, const uint8_t *ndef, uint32_t ndef_len, uint32_t timeout_ms)
{
	uint32_t st = 0u, tcap = 0u;
	if (ndef == NULL || ndef_len == 0u || ndef_len > 1000u) {
		return -EINVAL;
	}
	int rc = anfc_t2t_query_cc(ctx, &st, &tcap, timeout_ms);
	if (rc != 0) return rc;
	if (st == ANFC_NDEF_NOT_SUPPORTED) return -ENOTSUP;
	if (st != ANFC_NDEF_READ_WRITE) return -EROFS;

	uint32_t hdr_len = (ndef_len >= 0xFFu) ? 4u : 2u;
	uint32_t total = hdr_len + ndef_len + 1u; /* + Terminator 0xFE */
	if (total > tcap || total > 1008u) {
		return -ENOSPC;
	}
	uint8_t buf[1024];
	memset(buf, 0, sizeof(buf));
	buf[0] = 0x03u;
	if (ndef_len >= 0xFFu) {
		buf[1] = 0xFFu;
		anfc_wr_be16(buf + 2u, (uint16_t)ndef_len);
	} else {
		buf[1] = (uint8_t)ndef_len;
	}
	memcpy(buf + hdr_len, ndef, ndef_len);
	buf[hdr_len + ndef_len] = 0xFEu;

	uint32_t npages = (total + 3u) / 4u;
	/* Tear-safe: write page 4 with length 0 first, then pages 5..N, then finalize page 4 */
	uint8_t p4_zero[4] = { 0x03u, 0x00u, 0xFEu, 0x00u };
	rc = anfc_t2t_write_page(ctx, 4u, p4_zero, timeout_ms);
	if (rc != 0) return rc;
	for (uint32_t p = 1u; p < npages; p++) {
		rc = anfc_t2t_write_page(ctx, (uint8_t)(4u + p), buf + p * 4u, timeout_ms);
		if (rc != 0) return rc;
	}
	return anfc_t2t_write_page(ctx, 4u, buf, timeout_ms);
}

/* ---- Type 3 Tag (FeliCa) NDEF read via Check (0x06) ----------------------------------------- */

static inline int
anfc_t3t_read_ndef(struct anfc_rf_ctx *ctx, const uint8_t idm[8],
                   uint8_t *out, uint32_t cap, uint32_t *len_out, uint32_t *cap_out, uint32_t timeout_ms)
{
	*len_out = 0u;
	/* Read Block 0 (Attribute Information Block) on Service 0x000B */
	uint8_t cmd[16];
	cmd[0] = 16u; /* FeliCa length byte */
	cmd[1] = ANFC_T3T_CMD_CHECK;
	memcpy(cmd + 2u, idm, 8u);
	cmd[10] = 0x01u; /* 1 service */
	cmd[11] = (uint8_t)(ANFC_T3T_SVC_NDEF_RO & 0xFFu);
	cmd[12] = (uint8_t)(ANFC_T3T_SVC_NDEF_RO >> 8);
	cmd[13] = 0x01u; /* 1 block */
	cmd[14] = 0x80u; /* 2-byte block list element, service 0 */
	cmd[15] = 0x00u; /* block 0 */

	uint8_t rx[64];
	uint32_t rlen = 0u;
	int rc = anfc_rf_transceive(ctx, cmd, sizeof(cmd), rx, sizeof(rx), &rlen, timeout_ms);
	if (rc != 0 || rlen < 29u || rx[1] != ANFC_T3T_RSP_CHECK || rx[10] != 0x00u || rx[11] != 0x00u) {
		return rc != 0 ? rc : -EIO;
	}
	const uint8_t *aib = rx + 13u;
	uint16_t sum = 0u;
	for (uint32_t i = 0u; i < 14u; i++) {
		sum = (uint16_t)(sum + aib[i]);
	}
	if (sum != anfc_rd_be16(aib + 14u)) {
		return -EINVAL;
	}
	uint16_t nmaxb = anfc_rd_be16(aib + 3u);
	uint32_t ln = ((uint32_t)aib[11] << 16) | ((uint32_t)aib[12] << 8) | (uint32_t)aib[13];
	if (cap_out) *cap_out = (uint32_t)nmaxb * 16u;
	if (ln == 0u) return 0;
	if (ln > cap || ln > (uint32_t)nmaxb * 16u) return -EMSGSIZE;

	uint32_t nblocks = (ln + 15u) / 16u;
	uint32_t done = 0u;
	for (uint32_t b = 0u; b < nblocks; b++) {
		cmd[15] = (uint8_t)(1u + b);
		rlen = 0u;
		rc = anfc_rf_transceive(ctx, cmd, sizeof(cmd), rx, sizeof(rx), &rlen, timeout_ms);
		if (rc != 0 || rlen < 29u || rx[1] != ANFC_T3T_RSP_CHECK || rx[10] != 0x00u || rx[11] != 0x00u) {
			return rc != 0 ? rc : -EIO;
		}
		uint32_t take = (ln - done < 16u) ? (ln - done) : 16u;
		memcpy(out + done, rx + 13u, take);
		done += take;
	}
	*len_out = ln;
	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* _ANNIBALE_NFCD_PROTO_H_ */
