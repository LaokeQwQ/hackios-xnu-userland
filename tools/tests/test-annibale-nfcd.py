#!/usr/bin/env python3
"""Host ASan+UBSan tests for annibale_nfcd_proto.h (CoreNFC NCI 2.x multi-tech,
PBF data framing, APDU/EMV block, T2T/T3T/T4T NDEF read & tear-safe write).
"""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SVC = ROOT / "userland/src/services"

HARNESS = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "annibale_nfcd_proto.h"

struct mock_bus {
	uint8_t rx_q[32][ANFC_NCI_MAX_FRAME];
	size_t  rx_lens[32];
	size_t  rx_head, rx_tail;
	uint8_t tx_log[32][ANFC_NCI_MAX_FRAME];
	size_t  tx_lens[32];
	size_t  tx_n;
	void (*on_tx)(struct mock_bus *m, const uint8_t *pkt, size_t len);
	/* Mock T4T state */
	uint8_t t4t_cc[15];
	uint8_t t4t_ndef[128];
	uint16_t t4t_sel_fid;
	/* Mock T2T state (pages 0..63 = 256 B; covers 144 B CC + trailing 16 B reads) */
	uint8_t t2t_mem[256];
	/* Mock T3T state */
	uint8_t t3t_aib[16];
	uint8_t t3t_blk1[16];
};

static void bus_push_rx(struct mock_bus *m, const uint8_t *p, size_t l) {
	assert(m->rx_tail < 32 && l <= ANFC_NCI_MAX_FRAME);
	memcpy(m->rx_q[m->rx_tail], p, l);
	m->rx_lens[m->rx_tail++] = l;
}

static int bus_send(void *c, const uint8_t *pkt, size_t len) {
	struct mock_bus *m = (struct mock_bus *)c;
	if (m->tx_n < 32 && len <= ANFC_NCI_MAX_FRAME) {
		memcpy(m->tx_log[m->tx_n], pkt, len);
		m->tx_lens[m->tx_n++] = len;
	}
	if (m->on_tx) m->on_tx(m, pkt, len);
	return 0;
}

static int bus_recv(void *c, uint8_t *buf, size_t cap, size_t *out, uint32_t to) {
	(void)to;
	struct mock_bus *m = (struct mock_bus *)c;
	if (m->rx_head >= m->rx_tail) return -ETIMEDOUT;
	size_t l = m->rx_lens[m->rx_head];
	assert(l <= cap);
	memcpy(buf, m->rx_q[m->rx_head++], l);
	*out = l;
	return 0;
}

static void bus_push_data(struct mock_bus *m, const uint8_t *payload, size_t len, bool with_credit) {
	if (with_credit) {
		uint8_t cr[6] = { 0x60u, 0x06u, 0x03u, 0x01u, 0x00u, 0x01u };
		bus_push_rx(m, cr, sizeof(cr));
	}
	uint8_t pkt[ANFC_NCI_MAX_FRAME];
	pkt[0] = 0x00u; pkt[1] = 0x00u; pkt[2] = (uint8_t)len;
	memcpy(pkt + 3u, payload, len);
	bus_push_rx(m, pkt, 3u + len);
}

static void t4t_responder(struct mock_bus *m, const uint8_t *pkt, size_t len) {
	assert(len >= 7u && pkt[0] == 0x00u);
	const uint8_t *apdu = pkt + 3u;
	size_t alen = pkt[2];
	uint8_t rsp[260];
	if (apdu[1] == 0xA4u && apdu[2] == 0x04u) {
		/* SELECT NDEF AID */
		uint8_t ok[2] = { 0x90u, 0x00u };
		bus_push_data(m, ok, 2u, true);
		return;
	}
	if (apdu[1] == 0xA4u && apdu[2] == 0x00u && alen >= 7u) {
		m->t4t_sel_fid = anfc_rd_be16(apdu + 5u);
		uint8_t ok[2] = { 0x90u, 0x00u };
		bus_push_data(m, ok, 2u, true);
		return;
	}
	if (apdu[1] == 0xB0u && alen >= 5u) {
		uint16_t off = anfc_rd_be16(apdu + 2u);
		uint8_t want = apdu[4];
		const uint8_t *src = (m->t4t_sel_fid == 0xE103u) ? m->t4t_cc : m->t4t_ndef;
		memcpy(rsp, src + off, want);
		rsp[want] = 0x90u; rsp[want + 1u] = 0x00u;
		bus_push_data(m, rsp, (size_t)want + 2u, true);
		return;
	}
	if (apdu[1] == 0xD6u && alen >= 5u) {
		uint16_t off = anfc_rd_be16(apdu + 2u);
		uint8_t clen = apdu[4];
		memcpy(m->t4t_ndef + off, apdu + 5u, clen);
		uint8_t ok[2] = { 0x90u, 0x00u };
		bus_push_data(m, ok, 2u, true);
		return;
	}
	abort();
}

static void t2t_responder(struct mock_bus *m, const uint8_t *pkt, size_t len) {
	assert(len >= 5u && pkt[0] == 0x00u);
	const uint8_t *cmd = pkt + 3u;
	if (cmd[0] == ANFC_T2T_CMD_READ) {
		uint8_t page = cmd[1];
		uint8_t rsp[17];
		memcpy(rsp, m->t2t_mem + (size_t)page * 4u, 16u);
		rsp[16] = 0x00u; /* FRAME RF OK status */
		bus_push_data(m, rsp, 17u, true);
		return;
	}
	if (cmd[0] == ANFC_T2T_CMD_WRITE) {
		uint8_t page = cmd[1];
		memcpy(m->t2t_mem + (size_t)page * 4u, cmd + 2u, 4u);
		uint8_t ack[2] = { ANFC_T2T_ACK, 0x00u };
		bus_push_data(m, ack, 2u, true);
		return;
	}
	abort();
}

static void t3t_responder(struct mock_bus *m, const uint8_t *pkt, size_t len) {
	assert(len >= 19u && pkt[0] == 0x00u);
	const uint8_t *cmd = pkt + 3u;
	assert(cmd[1] == ANFC_T3T_CMD_CHECK);
	uint8_t blk = cmd[15];
	uint8_t rsp[30];
	memset(rsp, 0, sizeof(rsp));
	rsp[0] = 29u; rsp[1] = ANFC_T3T_RSP_CHECK;
	memcpy(rsp + 2u, cmd + 2u, 8u);
	rsp[10] = 0x00u; rsp[11] = 0x00u; rsp[12] = 0x01u;
	memcpy(rsp + 13u, blk == 0u ? m->t3t_aib : m->t3t_blk1, 16u);
	rsp[29] = 0x00u;
	bus_push_data(m, rsp, 30u, true);
}

int main(void) {
	/* 1. Apple Pay / EMV / Stockholm AID hard-block (short & extended Lc) */
	const uint8_t sel_ppse[] = { 0x00, 0xA4, 0x04, 0x00, 0x0E, '2','P','A','Y','.','S','Y','S','.','D','D','F','0','1' };
	const uint8_t sel_visa[] = { 0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10 };
	const uint8_t sel_ext_gp[] = { 0x00, 0xA4, 0x04, 0x00, 0x00, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00 };
	const uint8_t sel_ndef[] = { 0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01 };
	assert(anfc_apdu_selects_blocked_aid(sel_ppse, sizeof(sel_ppse)));
	assert(anfc_apdu_selects_blocked_aid(sel_visa, sizeof(sel_visa)));
	assert(anfc_apdu_selects_blocked_aid(sel_ext_gp, sizeof(sel_ext_gp)));
	assert(!anfc_apdu_selects_blocked_aid(sel_ndef, sizeof(sel_ndef)));

	/* 2. Multi-tech RF_DISCOVER_MAP and RF_DISCOVER builders */
	uint8_t cmd[16];
	assert(anfc_build_discover_map(cmd, sizeof(cmd)) == 13u && cmd[3] == 3u);
	assert(anfc_build_discover_poll(0u, cmd, sizeof(cmd)) == 10u && cmd[3] == 3u);
	assert(anfc_build_discover_poll(ANFC_TECH_A, cmd, sizeof(cmd)) == 6u && cmd[3] == 1u && cmd[4] == ANFC_MODE_POLL_A);

	/* 3. RF_INTF_ACTIVATED_NTF (61 05) parsing for Tech A (T2T & ISO-DEP), Tech B, Tech F */
	const uint8_t act_a_t2t[] = {
		0x61, 0x05, 0x14,
		0x01, ANFC_IFACE_FRAME, ANFC_PROTO_T2T, ANFC_MODE_POLL_A, 0xFF, 0x01,
		0x09, 0x44, 0x00, 0x04, 0x04, 0x11, 0x22, 0x33, 0x01, 0x00, /* ATQA=44 00, UID=4B, SAK=00 */
		0x00, 0x00, 0x00,
		0x00
	};
	struct anfc_tag t;
	assert(anfc_parse_activated(act_a_t2t, sizeof(act_a_t2t), &t));
	assert(t.valid && t.nf_tech == ANFC_TECH_A && t.nf_type == ANFC_TAG_TYPE_MIFARE_UL && t.uid_len == 4u && t.has_atqa_sak && t.sak == 0x00u);

	const uint8_t act_a_iso[] = {
		0x61, 0x05, 0x1A,
		0x01, ANFC_IFACE_ISO_DEP, ANFC_PROTO_ISO_DEP, ANFC_MODE_POLL_A, 0xFF, 0x01,
		0x09, 0x04, 0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x20,
		0x00, 0x00, 0x00,
		0x06, 0x05, 0x75, 0x80, 0x81, 0x02, 0x4B /* ATS: T0=0x75 (TA/TB/TC), hist=0x4B */
	};
	assert(anfc_parse_activated(act_a_iso, sizeof(act_a_iso), &t));
	assert(t.nf_type == ANFC_TAG_TYPE_GENERIC_4A && t.hist_len == 1u && t.hist[0] == 0x4Bu);

	const uint8_t act_b[] = {
		0x61, 0x05, 0x17,
		0x01, ANFC_IFACE_ISO_DEP, ANFC_PROTO_ISO_DEP, ANFC_MODE_POLL_B, 0xFF, 0x01,
		0x0C, 0x0B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x81, 0x71,
		0x01, 0x00, 0x00,
		0x00
	};
	assert(anfc_parse_activated(act_b, sizeof(act_b), &t));
	assert(t.nf_tech == ANFC_TECH_B && t.nf_type == ANFC_TAG_TYPE_GENERIC_4B && t.uid_len == 4u && t.has_app_data && t.app_data[0] == 0x55u);

	const uint8_t act_f[] = {
		0x61, 0x05, 0x20,
		0x01, ANFC_IFACE_FRAME, ANFC_PROTO_T3T, ANFC_MODE_POLL_F, 0xFF, 0x01,
		0x15, 0x01, 0x13, 0x01,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, /* IDm */
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, /* PMm */
		0x12, 0xFC, /* SystemCode */
		0x02, 0x01, 0x01,
		0x00
	};
	assert(anfc_parse_activated(act_f, sizeof(act_f), &t));
	assert(t.nf_tech == ANFC_TECH_F && t.nf_type == ANFC_TAG_TYPE_FELICA && t.uid_len == 8u && t.has_pmm && t.has_sys_code && t.sys_code[0] == 0x12u);

	/* 4. T4T NDEF tear-safe write + read round-trip + blocked EMV AID */
	struct mock_bus bus;
	memset(&bus, 0, sizeof(bus));
	const uint8_t cc15[15] = { 0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x04, 0x06, 0xE1, 0x04, 0x00, 0x60, 0x00, 0x00 };
	memcpy(bus.t4t_cc, cc15, 15u);
	bus.on_tx = t4t_responder;

	struct anfc_io_ops ops = { .cookie = &bus, .send_pkt = bus_send, .recv_pkt = bus_recv };
	struct anfc_rf_ctx rf;
	anfc_rf_init(&rf, &ops, &t);

	struct anfc_apdu_rsp arsp;
	assert(anfc_apdu_xchg(&rf, sel_ppse, sizeof(sel_ppse), &arsp, 500u) == -EPERM && rf.blocked_aid_hits == 1u);

	const uint8_t ndef_msg[] = { 0xD1, 0x01, 0x05, 'T', 0x02, 'e', 'n', 'O', 'K' };
	assert(anfc_t4t_write_ndef(&rf, ndef_msg, sizeof(ndef_msg), 500u) == 0);
	uint8_t got_ndef[64];
	uint32_t got_len = 0;
	struct anfc_t4t_cc got_cc;
	assert(anfc_t4t_read_ndef(&rf, got_ndef, sizeof(got_ndef), &got_len, &got_cc, 500u) == 0);
	assert(got_len == sizeof(ndef_msg) && memcmp(got_ndef, ndef_msg, sizeof(ndef_msg)) == 0 && got_cc.max_ndef_size == 0x60u);

	/* 5. T2T NDEF tear-safe write + read round-trip */
	memset(&bus, 0, sizeof(bus));
	bus.t2t_mem[12] = 0xE1u; bus.t2t_mem[13] = 0x10u; bus.t2t_mem[14] = 0x12u; bus.t2t_mem[15] = 0x00u; /* page 3 CC: 144 B RW */
	bus.on_tx = t2t_responder;
	anfc_rf_init(&rf, &ops, &t);
	assert(anfc_t2t_write_ndef(&rf, ndef_msg, sizeof(ndef_msg), 500u) == 0);
	uint32_t t2_st = 0, t2_cap = 0;
	got_len = 0;
	assert(anfc_t2t_read_ndef(&rf, got_ndef, sizeof(got_ndef), &got_len, &t2_st, &t2_cap, 500u) == 0);
	assert(t2_st == ANFC_NDEF_READ_WRITE && t2_cap == 144u && got_len == sizeof(ndef_msg) && memcmp(got_ndef, ndef_msg, sizeof(ndef_msg)) == 0);

	/* 6. T3T FeliCa AIB checksum + NDEF read */
	memset(&bus, 0, sizeof(bus));
	bus.t3t_aib[0] = 0x10u; bus.t3t_aib[1] = 0x04u; bus.t3t_aib[2] = 0x01u;
	bus.t3t_aib[3] = 0x00u; bus.t3t_aib[4] = 0x04u; /* nmaxb = 4 */
	bus.t3t_aib[10] = 0x00u; bus.t3t_aib[13] = (uint8_t)sizeof(ndef_msg);
	uint16_t sum = 0;
	for (int i = 0; i < 14; i++) sum = (uint16_t)(sum + bus.t3t_aib[i]);
	anfc_wr_be16(bus.t3t_aib + 14u, sum);
	memcpy(bus.t3t_blk1, ndef_msg, sizeof(ndef_msg));
	bus.on_tx = t3t_responder;
	anfc_rf_init(&rf, &ops, &t);
	uint32_t t3_cap = 0; got_len = 0;
	assert(anfc_t3t_read_ndef(&rf, t.uid, got_ndef, sizeof(got_ndef), &got_len, &t3_cap, 500u) == 0);
	assert(t3_cap == 64u && got_len == sizeof(ndef_msg) && memcmp(got_ndef, ndef_msg, sizeof(ndef_msg)) == 0);

	printf("annibale-nfcd-proto: EMV guard, Tech A/B/F activation, T2T/T3T/T4T NDEF R/W ALL PASS\n");
	return 0;
}
"""


def main():
    flags = [
        "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        f"-I{SVC}",
    ]
    with tempfile.TemporaryDirectory(prefix="annibale-nfcd-test-") as tmp:
        tmp = Path(tmp)
        src = tmp / "test_nfcd.c"
        exe = tmp / "test_nfcd"
        src.write_text(HARNESS, encoding="utf-8", newline="\n")
        subprocess.run(["cc", *flags, "-o", str(exe), str(src)], check=True)
        subprocess.run([str(exe)], check=True, timeout=30)


if __name__ == "__main__":
    main()
