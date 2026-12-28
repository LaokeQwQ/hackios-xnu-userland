#!/usr/bin/env python3
"""Host ASan+UBSan regression suite for annibale_usbc_parse.h
(kern.annibale.usbc_state and kern.bootargs annibale_usb=0|1 parsing for AnnibaleControl).
"""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"

HARNESS_C = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "annibale_usbc_parse.h"

int
main(void)
{
	struct ann_usbc_state st;

	/* 1. NULL / empty -> UNKNOWN */
	ann_usbc_parse_state(NULL, &st);
	assert(!st.has_text && !st.has_ucsi_conn && !st.has_s8);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_UNKNOWN);
	assert(strcmp(ann_usbc_mode_badge(&st, 0, false), "未就绪") == 0);
	assert(strcmp(ann_usbc_mode_badge(&st, 1, false), "待重启启用") == 0);

	ann_usbc_parse_state("", &st);
	assert(!st.has_text);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_UNKNOWN);

	/* 2. Vanilla boot (annibale_usb=0, no s8 line yet) -> FASTBOOT */
	const char *vanilla =
	    "otg src=0 notify=0 cp_cfg=0 boost=-1 gate=-1 n_cnt=0/0 short=0\n"
	    "ucsi rx=12 notify=2 read=5 wr=5 bad=0 op=0x11 len=64 ret=0 cci=0x0 n=0x0/0x0 ver=0x110\n"
	    "ucsi_conn valid=1 conn=1 pwr_src=0 usb=1 ptype=1 hs=0 chg=0x0 flg=0x28\n"
	    "altmode rx=0 op=0x0 len=0 w=0x0/0x0/0x0 other rx=0 last=0x0\n";
	ann_usbc_parse_state(vanilla, &st);
	assert(st.has_text && st.has_ucsi_conn && !st.has_s8);
	assert(st.ucsi_valid == 1 && st.ucsi_connected == 1 && st.ucsi_power_source == 0);
	assert(st.ucsi_usb_partner == 1 && st.ucsi_partner_type == 1);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_FASTBOOT);
	assert(strcmp(ann_usbc_mode_badge(&st, 0, false), "Fastboot") == 0);
	assert(strcmp(ann_usbc_mode_badge(&st, 1, false), "待重启启用") == 0);

	/* 3. Stage 0 explicit s8 line -> FASTBOOT */
	const char *stage0 =
	    "ucsi_conn valid=1 conn=0 pwr_src=0 usb=0 ptype=0 hs=0 chg=0x0 flg=0x0\n"
	    "s8 stage=0 ho=1 own=0 cls=0 gsnpsid=0x0 tcsr=0x0 smmu=0/0/0 "
	    "ucsi=0/0 cable=0 irq=0 gen=0 chg=0 pwr=0/0 pers=0 q=0\n";
	ann_usbc_parse_state(stage0, &st);
	assert(st.has_s8 && st.stage == 0 && st.handoff_err == 1 && st.classes_ready == 0);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_FASTBOOT);

	/* 4. Stage 1 D0 read-only survey (annibale_usb=1 on Fastboot payload) */
	const char *d0 =
	    "ucsi_conn valid=1 conn=1 pwr_src=0 usb=1 ptype=1 hs=0 chg=0x0 flg=0x28\n"
	    "s8 stage=1 ho=1 own=0 cls=1 gsnpsid=0x33313130 tcsr=0xf smmu=0/3/5 "
	    "ucsi=0/0 cable=0 irq=0 gen=0 chg=0 pwr=0/0 pers=0 q=0\n";
	ann_usbc_parse_state(d0, &st);
	assert(st.has_s8 && st.stage == 1 && st.classes_ready == 1 && st.persistent == 0);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_D0_SURVEY);
	assert(strcmp(ann_usbc_mode_badge(&st, 1, true), "Fastboot") == 0);
	assert(strcmp(ann_usbc_mode_badge(&st, 0, true), "待重启关闭") == 0);

	/* 5. Stage 2 R1 stop-test */
	const char *r1 =
	    "s8 stage=2 ho=0 own=4 cls=0 gsnpsid=0x33313130 tcsr=0xf smmu=0/3/81 "
	    "ucsi=0/0 cable=0 irq=0 gen=0 chg=0 pwr=0/0 pers=0 q=0\n"
	    "s8_stop_report {\"board\":\"annibale\"}\n";
	ann_usbc_parse_state(r1, &st);
	assert(st.has_s8 && st.stage == 2 && st.owner_state == 4 && st.persistent == 0);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_STOP_TEST);

	/* 6. Stage 3 D1/D2 bounded device-hs (pers=0) */
	const char *d2 =
	    "s8 stage=3 ho=0 own=6 cls=1 gsnpsid=0x33313130 tcsr=0xf smmu=0/3/5 "
	    "ucsi=0/1 cable=1 irq=8716 gen=2 chg=3 pwr=2/1 pers=0 q=0\n"
	    "s8_dwc3 dcfg=0x0 dctl=0x80000000 dsts=0x20002 ev=0x1000/0x0 spi=1/0\n";
	ann_usbc_parse_state(d2, &st);
	assert(st.has_s8 && st.stage == 3 && st.owner_state == 6 && st.classes_ready == 1);
	assert(st.ucsi_err == 0 && st.ucsi_allow_dev == 1 && st.cable_published == 1);
	assert(st.irq_count == 8716 && st.conn_gen == 2 && st.persistent == 0 && st.quiesced == 0);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_NATIVE_BOUNDED);
	assert(strcmp(ann_usbc_mode_badge(&st, 1, true), "原生 USB") == 0);

	/* 7. Stage 3 D3 persistent Native USB (pers=1), active vs pending disable vs quiesced */
	const char *d3 =
	    "s8 stage=3 ho=0 own=6 cls=1 gsnpsid=0x33313130 tcsr=0xf smmu=0/3/5 "
	    "ucsi=0/1 cable=1 irq=12345 gen=4 chg=5 pwr=4/3 pers=1 q=0\n";
	ann_usbc_parse_state(d3, &st);
	assert(st.has_s8 && st.stage == 3 && st.persistent == 1 && st.quiesced == 0);
	assert(st.irq_count == 12345 && st.conn_gen == 4 && st.cable_published == 1);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_NATIVE_PERSISTENT);
	assert(strcmp(ann_usbc_mode_badge(&st, 1, true), "原生 USB") == 0);
	assert(strcmp(ann_usbc_mode_badge(&st, 0, true), "待重启切回") == 0);

	const char *d3_q =
	    "s8 stage=3 ho=0 own=7 cls=1 gsnpsid=0x33313130 tcsr=0xf smmu=0/3/5 "
	    "ucsi=0/0 cable=0 irq=99 gen=1 chg=2 pwr=1/1 pers=1 q=1\n";
	ann_usbc_parse_state(d3_q, &st);
	assert(st.persistent == 1 && st.quiesced == 1 && st.cable_published == 0);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_NATIVE_PERSISTENT);

	/* 8. Stage 4 rejected */
	const char *rej =
	    "s8 stage=4 ho=9 own=0 cls=0 gsnpsid=0x0 tcsr=0x0 smmu=0/0/0 "
	    "ucsi=0/0 cable=0 irq=0 gen=0 chg=0 pwr=0/0 pers=0 q=0\n";
	ann_usbc_parse_state(rej, &st);
	assert(st.has_s8 && st.stage == 4 && st.handoff_err == 9);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_REJECTED);

	/* 9. Truncated / malformed lines fail safely without UB or partial bogus s8 */
	ann_usbc_parse_state("s8 stage=abc pers=1\nucsi_conn valid=foo\n", &st);
	assert(st.has_text && !st.has_s8 && !st.has_ucsi_conn);
	assert(ann_usbc_classify_mode(&st) == ANN_USBC_MODE_FASTBOOT);

	ann_usbc_parse_state("s8 stage=9999999999999999999999999\n", &st);
	assert(st.has_text && !st.has_s8);

	/* Compound ucsi=err/allow rejects malformed right-hand side */
	ann_usbc_parse_state("s8 stage=3 ucsi=0/bad pers=1\n", &st);
	assert(st.has_s8 && st.stage == 3 && st.ucsi_err == 0 && st.ucsi_allow_dev == 0 && st.persistent == 1);

	/* 10. Exact XNU last-token-wins boot-arg parsing */
	assert(!ann_usbc_bootarg_enabled(NULL));
	assert(!ann_usbc_bootarg_enabled(""));
	assert(!ann_usbc_bootarg_enabled("rd=md0 cpumask=0x3f"));
	assert(ann_usbc_bootarg_enabled("annibale_usb=1"));
	assert(ann_usbc_bootarg_enabled("rd=md0 annibale_usb=1 fb_overlay=0"));
	assert(!ann_usbc_bootarg_enabled("annibale_usb=1 annibale_usb=0"));
	assert(ann_usbc_bootarg_enabled("annibale_usb=0 annibale_usb=1"));
	assert(!ann_usbc_bootarg_enabled("foo_annibale_usb=1"));
	assert(!ann_usbc_bootarg_enabled("annibale_usb=10"));
	assert(!ann_usbc_bootarg_enabled("annibale_usb=1foo"));
	assert(ann_usbc_bootarg_enabled("  \tannibale_usb=1\n"));

	puts("PASS: annibale_usbc_parse.h (10/10 scenarios, ASan+UBSan)");
	return 0;
}
'''


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="annibale-usbc-parse-") as td:
        tmp = Path(td)
        src = tmp / "harness.c"
        exe = tmp / "harness"
        src.write_text(HARNESS_C)
        subprocess.run(
            [
                "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", f"-I{APPS}",
                str(src), "-o", str(exe),
            ],
            check=True,
        )
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
