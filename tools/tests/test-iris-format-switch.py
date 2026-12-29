#!/usr/bin/env python3
"""Host unit tests for Iris VideoToolbox format admission and session reuse:
  1. Multi-array same-type hvcC (separate VPS/SPS/PPS arrays + interleaved SEI).
  2. Pre-open SPS crop/stride/scanline geometry admission matching kernel
     iris_psc_geometry_ok() (CTU=64 scanline mismatch, non-zero left/top crop,
     active-vs-container crop mismatch, and rotated SPS refusal with 0 hw opens).
  3. AV1 can_accept_format() configOBUs / reduced_still comparison, and
     reset_format() failure preserving the live session's param_annexb.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
VT_DIR = ROOT / 'userland/src/inject'
KERNEL_INC = ROOT.parent / 'hackios-xnu-kernel/xnu/files/bsd'

HARNESS = r'''
#define IRIS_VT_HOST_TEST 1
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t OSStatus;
typedef uint8_t Boolean;
typedef unsigned long CFHashCode;
typedef unsigned long CFTypeID;
typedef intptr_t CFIndex;
typedef uint32_t FourCharCode;
typedef FourCharCode CMVideoCodecType;
typedef uint32_t VTDecodeFrameFlags;
typedef uint32_t VTDecodeInfoFlags;
typedef int32_t CVReturn;

enum {
	noErr = 0,
	kCVReturnSuccess = 0,
	kCMBlockBufferNoErr = 0,
	kVTDecodeInfo_FrameDropped = 1u << 2,
	kVTCouldNotFindVideoDecoderErr = -12906,
	kVTVideoDecoderBadDataErr = -12909,
	kVTVideoDecoderUnsupportedDataFormatErr = -12910,
	kVTVideoDecoderMalfunctionErr = -12911,
	kVTVideoDecoderNotAvailableNowErr = -12913,
	kCMVideoCodecType_H264 = 0x61766331u,
	kCMVideoCodecType_HEVC = 0x68766331u,
	kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange = 0x34323076u,
	kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange = 0x78343230u,
	kCFNumberSInt32Type = 3,
};

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const char *CFStringRef;
typedef const void *CFDictionaryRef;
typedef const void *CFNumberRef;
typedef const void *CFBooleanRef;
typedef const void *CFDataRef;
typedef const void *CFArrayRef;
typedef void *CMFormatDescriptionRef;
typedef void *CMVideoFormatDescriptionRef;
typedef void *CMSampleBufferRef;
typedef void *CMBlockBufferRef;
typedef void *CVPixelBufferRef;
typedef void *CVImageBufferRef;
typedef void *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;
typedef struct { int32_t width, height; } CMVideoDimensions;

#define kCFAllocatorDefault ((CFAllocatorRef)NULL)
#define CFSTR(s) (s)
static const int k_true_obj = 1, k_false_obj = 0;
#define kCFBooleanTrue ((CFBooleanRef)&k_true_obj)
static const int kCFTypeDictionaryKeyCallBacks = 0;
static const int kCFTypeDictionaryValueCallBacks = 0;
static const char *kVTVideoDecoder_IsHardwareAccelerated = "IsHardwareAccelerated";
static const char *kVTVideoDecoderInfo_Rating = "Rating";
static const char *kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms = "Atoms";
static const char *kCVPixelBufferPixelFormatTypeKey = "PixelFormatType";
static const char *kCVPixelBufferWidthKey = "Width";
static const char *kCVPixelBufferHeightKey = "Height";
static const char *kCVPixelBufferIOSurfacePropertiesKey = "IOSurfaceProperties";
static const char *kCMSampleAttachmentKey_NotSync = "NotSync";

struct fake_cf_obj {
	int refcnt;
	_Alignas(16) uint8_t storage[2048];
};

static int cf_live;

static CFTypeRef CFRetain(CFTypeRef p) {
	if (!p || p == kCFBooleanTrue || p == (CFTypeRef)&k_false_obj) return p;
	((struct fake_cf_obj *)p)->refcnt++;
	return p;
}
static void CFRelease(CFTypeRef p) {
	if (!p || p == kCFBooleanTrue || p == (CFTypeRef)&k_false_obj) return;
	struct fake_cf_obj *o = (struct fake_cf_obj *)p;
	assert(o->refcnt > 0);
	if (--o->refcnt == 0) { cf_live--; free(o); }
}
static Boolean CFEqual(CFTypeRef a, CFTypeRef b) { return a && b && strcmp((const char *)a, (const char *)b) == 0; }
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b == kCFBooleanTrue; }
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *v) {
	(void)a; (void)t; (void)v;
	struct fake_cf_obj *o = calloc(1, sizeof(*o));
	o->refcnt = 1; cf_live++; return o;
}
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **k, const void **v, CFIndex n, const int *kc, const int *vc) {
	(void)a; (void)k; (void)v; (void)n; (void)kc; (void)vc;
	struct fake_cf_obj *o = calloc(1, sizeof(*o));
	o->refcnt = 1; cf_live++; return o;
}
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef f, ...) {
	(void)a; (void)o; (void)f;
	struct fake_cf_obj *s = calloc(1, sizeof(*s)); s->refcnt = 1; cf_live++; return (CFStringRef)s;
}

struct fake_data { const uint8_t *bytes; size_t len; };
struct fake_fmt {
	struct fake_cf_obj base;
	CMVideoCodecType sub;
	int32_t w, h;
	struct fake_data cfg;
	bool container_full_range;
};

/* Stack formats own one reference; the decoder may hold exactly one more. */
static Boolean CMFormatDescriptionEqual(CMFormatDescriptionRef a, CMFormatDescriptionRef b) {
	const struct fake_fmt *left = a, *right = b;
	assert(left && right && left->base.refcnt == 2);
	/* Deliberately do not check the binary config: exercise the decoder's
	 * own HEVC parameter-array and AV1 configOBU comparisons. */
	return left->sub == right->sub && left->w == right->w && left->h == right->h &&
	    left->container_full_range == right->container_full_range;
}
#define kCMFormatDescriptionExtension_ColorPrimaries "ColorPrimaries"
#define kCMFormatDescriptionExtension_TransferFunction "TransferFunction"
#define kCMFormatDescriptionExtension_YCbCrMatrix "YCbCrMatrix"
#define kCVImageBufferColorPrimariesKey "CVPrimaries"
#define kCVImageBufferTransferFunctionKey "CVTransfer"
#define kCVImageBufferYCbCrMatrixKey "CVMatrix"
#define kCVAttachmentMode_ShouldPropagate 1
static CFTypeID CFStringGetTypeID(void) { return 1; }
static CFTypeID CFGetTypeID(CFTypeRef value) { assert(value); return 1; }
static void CVBufferSetAttachment(CVPixelBufferRef pb, CFStringRef key, CFTypeRef v, unsigned mode) {
	(void)pb; (void)key; (void)v; (void)mode;
	assert(0 && "unexpected colour metadata");
}
static void CVBufferRemoveAttachment(CVPixelBufferRef pb, CFStringRef key) { assert(pb && key); }

static bool non_sync, split_input, has_image, prev_image;
static unsigned fault, reorder, emitted;
static VTDecodeFrameRef last_ref, prev_ref;
static uint64_t delayed;
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) {
	if (!d || !k) return NULL;
	const struct fake_fmt *f = (const struct fake_fmt *)d;
	if (!strcmp((const char *)k, "NotSync")) return non_sync ? kCFBooleanTrue : NULL;
	return f->cfg.bytes ? (const void *)&f->cfg : NULL;
}
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return ((const struct fake_data *)d)->bytes; }
static CFIndex CFDataGetLength(CFDataRef d) { return (CFIndex)((const struct fake_data *)d)->len; }
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? 1 : 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { assert(i==0); return a; }
static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return ((const struct fake_fmt *)f)->sub; }
static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) {
	const struct fake_fmt *ff = (const struct fake_fmt *)f;
	return (CMVideoDimensions){ ff->w, ff->h };
}
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef k) {
	const struct fake_fmt *ff = (const struct fake_fmt *)f;
	if (!strcmp(k, "Atoms")) return ff->cfg.bytes ? (CFTypeRef)ff : NULL;
	if (!strcmp(k, "FullRangeVideo")) return ff->container_full_range ? kCFBooleanTrue : (CFTypeRef)&k_false_obj;
	return NULL;
}

struct fake_sample { const uint8_t *bytes; size_t len; };
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s; }
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean c) { (void)c; return non_sync ? s : NULL; }
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return ((const struct fake_sample *)b)->len; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t off, size_t *at, size_t *tot, char **ptr) {
	const struct fake_sample *s = (const struct fake_sample *)b;
	*at = split_input ? 1u : s->len - off; *tot = s->len; *ptr = (char *)(s->bytes + off); return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t o, size_t n, void *d) {
	memcpy(d, ((const struct fake_sample *)b)->bytes + o, n); return kCMBlockBufferNoErr;
}

static uint8_t fake_plane[4096];
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef p, uint64_t f) { (void)p; (void)f; return fault==2 ? -1 : kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef p, uint64_t f) { (void)p; (void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef p, size_t i) { (void)p; (void)i; return fake_plane; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef p, size_t i) { (void)p; (void)i; return 128; }

static const void *last_vtable;
static CFTypeID VTVideoDecoderGetClassID(void) { return 0x4242u; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID c, CFTypeRef *out) {
	(void)a; (void)c; last_vtable = vt;
	struct fake_cf_obj *o = calloc(1, sizeof(*o)); o->refcnt = 1; cf_live++; *out = o; return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef o) { return ((struct fake_cf_obj *)o)->storage; }
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef i, void *fn) { (void)c; (void)i; (void)fn; return noErr; }
static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef a) { (void)s; (void)a; return noErr; }
static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef f, CVPixelBufferRef *out) {
	(void)s; (void)f;
	if (fault==1) return kVTVideoDecoderNotAvailableNowErr;
	struct fake_cf_obj *p = calloc(1, sizeof(*p)); p->refcnt = 1; cf_live++; *out = p; return noErr;
}
static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef f, OSStatus st, VTDecodeInfoFlags fl, CVImageBufferRef img) {
	(void)s; (void)st; (void)fl;
	prev_ref=last_ref; prev_image=has_image;
	last_ref=f; has_image=img!=NULL; emitted++;
	return noErr;
}

#include <sys/annibale_iris.h>
static unsigned hw_opens, hw_closes;
static uint8_t last_bs[4096];
static size_t last_bs_len;

static int iris_sys_open(const char *p, int fl) { (void)p; (void)fl; return 77; }
static int iris_sys_close(int fd) { (void)fd; hw_closes++; return 0; }
static int iris_sys_ioctl(int fd, unsigned long req, void *arg) {
	(void)fd;
	if (req == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = arg;
		hw_opens++;
		sp->session_id = hw_opens;
		return 0;
	}
	if (req == IRIS_IOC_CLOSE_SESSION || req == IRIS_IOC_FLUSH_SESSION) return 0;
	if (req == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *df = arg;
		if (fault==3) { errno=EIO; return -1; }
		if (df->input_len > 0 && df->input_len <= sizeof(last_bs)) {
			memcpy(last_bs, (const void *)(uintptr_t)df->input_user_addr, df->input_len);
			last_bs_len = df->input_len;
		}
		if (reorder) {
			uint64_t prev=delayed;
			delayed=df->in_tag;
			if (reorder==1) {
				assert(df->in_tag);
				df->flags=IRIS_FRAME_NEED_MORE; reorder=2; return 0;
			}
			if (reorder==2) {
				assert(df->in_tag && df->in_tag!=prev);
				reorder=3;
			} else {
				assert(!df->in_tag && (df->flags & IRIS_FRAME_POLL));
				reorder=0;
			}
			df->out_tag=prev;
		} else df->out_tag=df->in_tag;
		df->flags = IRIS_FRAME_DECODED;
		return 0;
	}
	return 0;
}

#include "videotoolbox_iris.c"

struct bw { uint8_t buf[512]; size_t n; unsigned bit; };
static void bw_put(struct bw *w, uint32_t v, unsigned bits) {
	for (unsigned i = bits; i--; ) {
		if (w->bit == 0) w->buf[w->n++] = 0;
		w->buf[w->n - 1] |= (uint8_t)(((v >> i) & 1u) << (7u - w->bit));
		w->bit = (w->bit + 1u) & 7u;
	}
}
static void bw_ue(struct bw *w, uint32_t v) {
	uint32_t code = v + 1u; unsigned len = 0;
	for (uint32_t t = code; t > 1u; t >>= 1) len++;
	bw_put(w, 0, len); bw_put(w, code, len + 1u);
}
static void bw_end(struct bw *w) { bw_put(w, 1u, 1u); while (w->bit) bw_put(w, 0u, 1u); }

static size_t build_avc_sps_crop(uint8_t *out, uint32_t mbw, uint32_t mbh,
    bool has_crop, uint32_t cl, uint32_t cr, uint32_t ct, uint32_t cb) {
	struct bw w = {0};
	out[0] = 0x67;
	bw_put(&w, 100, 8); bw_put(&w, 0, 8); bw_put(&w, 40, 8); bw_ue(&w, 0);
	bw_ue(&w, 1); bw_ue(&w, 0); bw_ue(&w, 0); bw_put(&w, 0, 1); bw_put(&w, 0, 1);
	bw_ue(&w, 0); bw_ue(&w, 0); bw_ue(&w, 4);
	bw_ue(&w, 2); bw_put(&w, 0, 1);
	bw_ue(&w, mbw - 1); bw_ue(&w, mbh - 1);
	bw_put(&w, 1, 1); bw_put(&w, 1, 1);
	bw_put(&w, has_crop ? 1 : 0, 1);
	if (has_crop) { bw_ue(&w, cl / 2); bw_ue(&w, cr / 2); bw_ue(&w, ct / 2); bw_ue(&w, cb / 2); }
	bw_put(&w, 0, 1);
	bw_end(&w);
	memcpy(out + 1, w.buf, w.n);
	return 1 + w.n;
}

static size_t build_avcc(uint8_t *out, const uint8_t *sps, size_t slen, const uint8_t *pps, size_t plen) {
	size_t o = 0;
	out[o++] = 1; out[o++] = 100; out[o++] = 0; out[o++] = 40; out[o++] = 0xff;
	out[o++] = 0xe1;
	out[o++] = (uint8_t)(slen >> 8); out[o++] = (uint8_t)slen; memcpy(out + o, sps, slen); o += slen;
	out[o++] = 1;
	out[o++] = (uint8_t)(plen >> 8); out[o++] = (uint8_t)plen; memcpy(out + o, pps, plen); o += plen;
	return o;
}

static size_t build_hevc_sps_crop(uint8_t *out, uint32_t coded_w, uint32_t coded_h,
    bool has_crop, uint32_t cl, uint32_t cr, uint32_t ct, uint32_t cb) {
	struct bw b = {0};
	out[0] = (33u << 1); out[1] = 1u;
	bw_put(&b, 0, 4); bw_put(&b, 0, 3); bw_put(&b, 1, 1);
	bw_put(&b, 0, 2); bw_put(&b, 0, 1); bw_put(&b, 1, 5);
	bw_put(&b, 0, 32); bw_put(&b, 0, 16); bw_put(&b, 0, 32); bw_put(&b, 120, 8);
	bw_ue(&b, 0); bw_ue(&b, 1);
	bw_ue(&b, coded_w); bw_ue(&b, coded_h);
	bw_put(&b, has_crop ? 1 : 0, 1);
	if (has_crop) { bw_ue(&b, cl / 2); bw_ue(&b, cr / 2); bw_ue(&b, ct / 2); bw_ue(&b, cb / 2); }
	bw_ue(&b, 0); bw_ue(&b, 0); bw_ue(&b, 4);
	bw_put(&b, 1, 1); bw_ue(&b, 3); bw_ue(&b, 0); bw_ue(&b, 0);
	bw_ue(&b, 0); bw_ue(&b, 3); bw_ue(&b, 0); bw_ue(&b, 3); bw_ue(&b, 0); bw_ue(&b, 0);
	bw_put(&b, 0, 1); bw_put(&b, 1, 1); bw_put(&b, 1, 1); bw_put(&b, 0, 1);
	bw_ue(&b, 0); bw_put(&b, 0, 1); bw_put(&b, 1, 1); bw_put(&b, 1, 1);
	bw_put(&b, 0, 1); /* no vui */
	bw_put(&b, 0, 1);
	bw_end(&b);
	memcpy(out + 2, b.buf, b.n);
	return 2 + b.n;
}

static size_t build_hvcc_multi_pps(uint8_t *out, const uint8_t *sps, size_t slen,
    const uint8_t *pps1, size_t p1len, const uint8_t *pps2, size_t p2len) {
	static const uint8_t vps[] = { 0x40, 0x01, 0x0c, 0x01 };
	static const uint8_t sei[] = { 0x4e, 0x01, 0x05, 0x01, 0xaa };
	memset(out, 0, 23);
	out[0] = 1; out[1] = 1; out[12] = 120; out[13] = 0xf0;
	out[15] = 0xfc; out[16] = 0xfd; out[17] = 0xf8; out[18] = 0xf8;
	out[21] = 0x0f; out[22] = pps2 ? 5 : 3;
	size_t o = 23;
	/* Array 0: VPS (32) */
	out[o++] = 0xa0; out[o++] = 0; out[o++] = 1;
	out[o++] = 0; out[o++] = sizeof(vps); memcpy(out + o, vps, sizeof(vps)); o += sizeof(vps);
	/* Array 1: SPS (33) */
	out[o++] = 0xa1; out[o++] = 0; out[o++] = 1;
	out[o++] = (uint8_t)(slen >> 8); out[o++] = (uint8_t)slen; memcpy(out + o, sps, slen); o += slen;
	/* Array 2: PPS #1 (34) */
	out[o++] = 0xa2; out[o++] = 0; out[o++] = 1;
	out[o++] = (uint8_t)(p1len >> 8); out[o++] = (uint8_t)p1len; memcpy(out + o, pps1, p1len); o += p1len;
	if (pps2) {
		/* Array 3: SEI (39) interleaved between two PPS arrays */
		out[o++] = 0xa7; out[o++] = 0; out[o++] = 1;
		out[o++] = 0; out[o++] = sizeof(sei); memcpy(out + o, sei, sizeof(sei)); o += sizeof(sei);
		/* Array 4: PPS #2 (34) */
		out[o++] = 0xa2; out[o++] = 0; out[o++] = 1;
		out[o++] = (uint8_t)(p2len >> 8); out[o++] = (uint8_t)p2len; memcpy(out + o, pps2, p2len); o += p2len;
	}
	return o;
}

int main(void) {
	uintptr_t sess_mem[4] = {1, 2, 3, 4};
	VTDecoderSessionRef sess = sess_mem;
	static const uint8_t avc_pps[] = { 0x68, 0xce, 0x3c, 0x80 };
	static const uint8_t hevc_pps1[] = { 0x44, 0x01, 0xc1, 0x72 };
	static const uint8_t hevc_pps2[] = { 0x44, 0x01, 0xd4, 0x91 };

	/* 1. Multi-array same-type hvcC: both PPS arrays emitted in order; SEI skipped; mutation detected */
	CFTypeRef dec = NULL;
	assert(iris_decoder_create_instance(kCMVideoCodecType_HEVC, NULL, &dec) == noErr);
	const struct iris_cm_vtable *vt = last_vtable;
	uint8_t hsps[128], hvcc[512], hvcc_mut[512];
	size_t hslen = build_hevc_sps_crop(hsps, 1088, 1920, true, 0, 8, 0, 0);
	size_t hlen = build_hvcc_multi_pps(hvcc, hsps, hslen, hevc_pps1, sizeof(hevc_pps1), hevc_pps2, sizeof(hevc_pps2));
	struct fake_fmt hfmt = { .base.refcnt = 1, .sub = kCMVideoCodecType_HEVC, .w = 1080, .h = 1920, .cfg = { hvcc, hlen } };
	assert(vt->derived_class->start_session(dec, sess, &hfmt) == noErr);
	static const uint8_t hevc_idr[] = { 0, 0, 0, 3, 0x26, 0x01, 0x84 };
	struct fake_sample hsamp = { hevc_idr, sizeof(hevc_idr) };
	assert(vt->derived_class->decode_frame(dec, (void *)1, &hsamp, 0, NULL) == noErr);
	size_t expect_prefix = (4 + 4) + (4 + hslen) + (4 + sizeof(hevc_pps1)) + (4 + sizeof(hevc_pps2));
	assert(last_bs_len == expect_prefix + 4 + 3);
	/* Verify PPS #2 sits right before the Annex B IDR and SEI was skipped. */
	assert(memcmp(last_bs + expect_prefix - sizeof(hevc_pps2), hevc_pps2, sizeof(hevc_pps2)) == 0);

	/* A rejected first input cannot consume its parameter prefix. The first
	 * accepted non-sync frame must carry it; following frames must not. */
	for (unsigned error=1;error<=3;error++) {
		CFTypeRef tmp=NULL;
		assert(iris_decoder_create_instance(kCMVideoCodecType_HEVC,NULL,&tmp)==noErr);
		assert(vt->derived_class->start_session(tmp,sess,&hfmt)==noErr);
		int live=cf_live;
		split_input = error != 2;
		non_sync = true;
		fault = error;
		unsigned before=emitted;
		VTDecodeInfoFlags out=0;
		last_bs_len=0;
		assert(vt->derived_class->decode_frame(tmp,(void *)10,&hsamp,0,&out)!=noErr);
		assert(!last_bs_len && cf_live==live && emitted==before+1);
		assert(last_ref==(void *)10 && !has_image && (out & kVTDecodeInfo_FrameDropped));
		fault=0;
		assert(vt->derived_class->decode_frame(tmp,(void *)11,&hsamp,0,&out)==noErr);
		assert(last_bs_len==expect_prefix+sizeof(hevc_idr));
		assert(!memcmp(last_bs+expect_prefix-sizeof(hevc_pps2),hevc_pps2,sizeof(hevc_pps2)));
		assert(!out && last_ref==(void *)11 && has_image && cf_live==live);
		assert(vt->derived_class->decode_frame(tmp,(void *)12,&hsamp,0,NULL)==noErr);
		assert(last_bs_len==sizeof(hevc_idr) && !memcmp(last_bs,"\0\0\0\1\x26\1\x84",7));
		assert(cf_live==live && !iris_pending_any(CMBaseObjectGetDerivedStorage(tmp)));
		vt->base_class->invalidate(tmp); vt->base_class->finalize(tmp); CFRelease(tmp);
	}

	/* Hold tag A; submitting B releases A; polling emits B. The image hint
	 * belongs to the output reference, not to the current decode call. */
	for (unsigned omit=0;omit<2;omit++) {
		unsigned before=emitted;
		int live=cf_live;
		reorder=1;
		assert(vt->derived_class->decode_frame(dec,(void *)20,&hsamp,
		    omit ? kVTDecodeFrame_DoNotOutputFrame : 0,NULL)==noErr);
		assert(emitted==before && cf_live==live);
		assert(vt->derived_class->decode_frame(dec,(void *)21,&hsamp,
		    omit ? 0 : kVTDecodeFrame_DoNotOutputFrame,NULL)==noErr);
		assert(reorder==0 && emitted==before+2 && cf_live==live);
		assert(prev_ref==(void *)20 && prev_image==!omit);
		assert(last_ref==(void *)21 && has_image==!!omit);
		assert(!iris_pending_any(CMBaseObjectGetDerivedStorage(dec)));
	}
	non_sync=false; split_input=false;
	puts("PASS: retry after allocation/lock/submission failure; scattered input and delayed output tags");
	/* Mutate PPS #2 inside the second type-34 array -> can_accept_format must reject. */
	memcpy(hvcc_mut, hvcc, hlen);
	hvcc_mut[hlen - 1] ^= 0x01;
	struct fake_fmt hfmt_mut = { .base.refcnt = 1, .sub = kCMVideoCodecType_HEVC, .w = 1080, .h = 1920, .cfg = { hvcc_mut, hlen } };
	assert(vt->derived_class->can_accept_format(dec, &hfmt));
	assert(!vt->derived_class->can_accept_format(dec, &hfmt_mut));

	/* 2. Kernel-incompatible HEVC SPS geometries refused pre-open with ZERO hw opens */
	unsigned opens_before = hw_opens;
	struct { int32_t w, h; uint32_t cw, ch, cl, cr, ct, cb; } bad_hevc[] = {
		{ 1280, 720, 1280, 768, 0, 0, 0, 48 },   /* CTU=64 scanline mismatch: align32(768)!=736 */
		{ 960, 540, 960, 576, 0, 0, 0, 36 },     /* CTU=64 scanline mismatch: align32(576)!=544 */
		{ 1920, 1080, 1920, 1088, 0, 0, 2, 6 },  /* non-zero top crop */
		{ 1080, 1920, 1088, 1920, 2, 6, 0, 0 },  /* non-zero left crop */
		{ 1920, 1080, 1920, 1088, 0, 0, 0, 16 }, /* active_h (1072) != container height (1080) */
		{ 1080, 1920, 1920, 1080, 0, 0, 0, 0 },  /* rotated SPS vs container dims */
	};
	for (size_t i = 0; i < sizeof(bad_hevc) / sizeof(bad_hevc[0]); i++) {
		size_t sl = build_hevc_sps_crop(hsps, bad_hevc[i].cw, bad_hevc[i].ch, true,
		    bad_hevc[i].cl, bad_hevc[i].cr, bad_hevc[i].ct, bad_hevc[i].cb);
		size_t hl = build_hvcc_multi_pps(hvcc_mut, hsps, sl, hevc_pps1, sizeof(hevc_pps1), NULL, 0);
		struct fake_fmt bf = { .base.refcnt = 1, .sub = kCMVideoCodecType_HEVC, .w = bad_hevc[i].w, .h = bad_hevc[i].h,
		    .cfg = { hvcc_mut, hl } };
		assert(vt->derived_class->start_session(dec, sess, &bf) == kVTVideoDecoderUnsupportedDataFormatErr);
	}
	assert(hw_opens == opens_before);
	/* Failed reset_format above must NOT have corrupted the running decoder's param_annexb. */
	assert(vt->derived_class->can_accept_format(dec, &hfmt));
	last_bs_len = 0;
	assert(vt->derived_class->decode_frame(dec, (void *)2, &hsamp, 0, NULL) == noErr);
	assert(last_bs_len == expect_prefix + 4 + 3);
	assert(memcmp(last_bs + expect_prefix - sizeof(hevc_pps2), hevc_pps2, sizeof(hevc_pps2)) == 0);
	vt->base_class->invalidate(dec); vt->base_class->finalize(dec); CFRelease(dec);

	/* 3. AVC valid crop accepted; bad crop / scanline mismatch refused pre-open; failed reset preserves live params */
	assert(iris_decoder_create_instance(kCMVideoCodecType_H264, NULL, &dec) == noErr);
	vt = last_vtable;
	uint8_t asps[128], avcc[256], avcc_bad[256];
	size_t aslen = build_avc_sps_crop(asps, 120, 68, true, 0, 0, 0, 8); /* 1920x1088 -> 1920x1080 */
	size_t alen = build_avcc(avcc, asps, aslen, avc_pps, sizeof(avc_pps));
	struct fake_fmt afmt = { .base.refcnt = 1, .sub = kCMVideoCodecType_H264, .w = 1920, .h = 1080, .cfg = { avcc, alen } };
	assert(vt->derived_class->start_session(dec, sess, &afmt) == noErr);
	opens_before = hw_opens;
	/* Non-zero crop_l and active_h != container_h rejected with 0 opens */
	size_t bsl1 = build_avc_sps_crop(asps, 68, 120, true, 2, 6, 0, 0);
	size_t bal1 = build_avcc(avcc_bad, asps, bsl1, avc_pps, sizeof(avc_pps));
	struct fake_fmt ab1 = { .base.refcnt = 1, .sub = kCMVideoCodecType_H264, .w = 1080, .h = 1920, .cfg = { avcc_bad, bal1 } };
	assert(vt->derived_class->reset_format(dec, sess, &ab1) == kVTVideoDecoderUnsupportedDataFormatErr);
	size_t bsl2 = build_avc_sps_crop(asps, 120, 68, true, 0, 0, 0, 16);
	size_t bal2 = build_avcc(avcc_bad, asps, bsl2, avc_pps, sizeof(avc_pps));
	struct fake_fmt ab2 = { .base.refcnt = 1, .sub = kCMVideoCodecType_H264, .w = 1920, .h = 1080, .cfg = { avcc_bad, bal2 } };
	assert(vt->derived_class->reset_format(dec, sess, &ab2) == kVTVideoDecoderUnsupportedDataFormatErr);
	assert(hw_opens == opens_before);
	assert(vt->derived_class->can_accept_format(dec, &afmt));
	vt->base_class->invalidate(dec); vt->base_class->finalize(dec); CFRelease(dec);

	/* 4. AV1 can_accept_format checks configOBUs and reduced_still; failed reset preserves live configOBUs */
	assert(iris_decoder_create_instance((CMVideoCodecType)'av01', NULL, &dec) == noErr);
	vt = last_vtable;
	/* av1C: marker/ver=0x81, prof=0/lvl=8, 8-bit 4:2:0 (0x0c), init=0, OBU_SEQ_HDR (0x0a, sz=3) */
	uint8_t av1c_a[] = { 0x81, 0x08, 0x0c, 0x00, 0x0a, 0x03, 0x00, 0x00, 0x10 };
	uint8_t av1c_b[] = { 0x81, 0x08, 0x0c, 0x00, 0x0a, 0x03, 0x00, 0x00, 0x20 }; /* different configOBU */
	uint8_t av1c_rs[] = { 0x81, 0x08, 0x0c, 0x00, 0x0a, 0x03, 0x08, 0x00, 0x10 }; /* reduced_still=1 */
	uint8_t av1c_empty[] = { 0x81, 0x08, 0x0c, 0x00 }; /* no configOBUs */
	uint8_t av1c_bad[] = { 0x81, 0x28, 0x0c, 0x00 }; /* profile=1 unsupported */
	struct fake_fmt f_a = { .base.refcnt = 1, .sub = (CMVideoCodecType)'av01', .w = 1280, .h = 720, .cfg = { av1c_a, sizeof(av1c_a) } };
	struct fake_fmt f_b = { .base.refcnt = 1, .sub = (CMVideoCodecType)'av01', .w = 1280, .h = 720, .cfg = { av1c_b, sizeof(av1c_b) } };
	struct fake_fmt f_rs = { .base.refcnt = 1, .sub = (CMVideoCodecType)'av01', .w = 1280, .h = 720, .cfg = { av1c_rs, sizeof(av1c_rs) } };
	struct fake_fmt f_emp = { .base.refcnt = 1, .sub = (CMVideoCodecType)'av01', .w = 1280, .h = 720, .cfg = { av1c_empty, sizeof(av1c_empty) } };
	struct fake_fmt f_bad = { .base.refcnt = 1, .sub = (CMVideoCodecType)'av01', .w = 1280, .h = 720, .cfg = { av1c_bad, sizeof(av1c_bad) } };
	assert(vt->derived_class->start_session(dec, sess, &f_a) == noErr);
	assert(vt->derived_class->can_accept_format(dec, &f_a));
	assert(!vt->derived_class->can_accept_format(dec, &f_b));
	assert(!vt->derived_class->can_accept_format(dec, &f_rs));
	assert(!vt->derived_class->can_accept_format(dec, &f_emp));
	opens_before = hw_opens;
	assert(vt->derived_class->reset_format(dec, sess, &f_bad) == kVTVideoDecoderUnsupportedDataFormatErr);
	assert(hw_opens == opens_before);
	assert(vt->derived_class->can_accept_format(dec, &f_a));
	/* Subsequent frame without in-band seq_hdr must still prepend av1c_a's configOBU. */
	static const uint8_t av1_frame[] = { 0x32, 0x02, 0x10, 0x00 }; /* OBU_FRAME show_frame=1 */
	struct fake_sample asamp = { av1_frame, sizeof(av1_frame) };
	last_bs_len = 0;
	assert(vt->derived_class->decode_frame(dec, (void *)3, &asamp, 0, NULL) == noErr);
	assert(last_bs_len == (sizeof(av1c_a) - 4) + sizeof(av1_frame));
	assert(memcmp(last_bs, av1c_a + 4, sizeof(av1c_a) - 4) == 0);
	vt->base_class->invalidate(dec); vt->base_class->finalize(dec); CFRelease(dec);

	assert(cf_live == 0);
	puts("PASS: Iris format admission, multi-array hvcC, AV1 reuse, and reset_format preservation verified");
	return 0;
}
'''


def main():
    with tempfile.TemporaryDirectory(prefix='iris-fmt-switch-') as td:
        src = Path(td) / 'test.c'
        exe = Path(td) / 'test'
        src.write_text(HARNESS)
        # The public ioctl declarations use Darwin's <sys/ioccom.h>.
        # Linux provides the same host-side _IO* builders in <sys/ioctl.h>.
        extra = []
        if sys.platform.startswith('linux'):
            include = Path(td) / 'sys'
            include.mkdir()
            (include / 'ioccom.h').write_text('#include <sys/ioctl.h>\n')
            extra = [f'-I{td}', '-D_DEFAULT_SOURCE', '-Wno-multichar']
        subprocess.run([
            'clang', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            *extra, f'-I{VT_DIR}', f'-I{KERNEL_INC}',
            str(src), '-o', str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == '__main__':
    main()
