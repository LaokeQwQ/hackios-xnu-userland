/*
 * annibale_nfcd.mm - Native iOS 26 CoreNFC XPC Service (com.apple.nfcd.service.corenfc)
 * and boot-time silent-tap eSE Card Emulation daemon for REDMI K90 (SN220U).
 *
 * Bridges Apple's stock CoreNFC.framework directly to /dev/annibale-nfc (NXP SN220U)
 * without touching Stockholm / Apple Pay / passd / Reset All Settings:
 *   1. On boot (RunAtLoad), performs N0 read-only QTEE ownership check and starts
 *      kernel silent-tap eSE Card Emulation (ce-start) so Android-provisioned Xiaomi
 *      access/transit cards work automatically on bright, locked, and asleep screens.
 *   2. Serves com.apple.nfcd.service.corenfc via NSXPCListener using CoreNFC's own
 *      NFCHardwareManagerInterface / NFReaderSessionInterface / NFTagInternal /
 *      NFNdefMessageInternal runtime objects.
 *   3. When a CoreNFC app begins a reader session, temporarily pauses eSE CE, runs
 *      real SN220U NCI 2.x multi-tech Poll (Tech A/B/F, T2T/T3T/T4T/ISO-DEP), delivers
 *      real tags & NDEF messages, forwards transceive/NDEF read/write (blocking Apple Pay
 *      and EMV AIDs), and restores silent-tap eSE CE when the session ends.
 */

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <signal.h>
#import <stdio.h>
#import <string.h>
#import <sys/ioctl.h>
#import <unistd.h>

#include "../apps/annibale_nfc.h"
#include "annibale_nfcd_proto.h"

static NSString *const kNFCErrorDomain = @"NFCError";
static dispatch_queue_t g_hwQueue = nil;
static BOOL g_hwApOwned = NO;
static BOOL g_ceWanted = NO;

static NSError *anfc_make_err(NSInteger code, NSString *msg) {
	return [NSError errorWithDomain:kNFCErrorDomain
	                           code:code
	                       userInfo:@{ NSLocalizedDescriptionKey: msg ?: @"NFC error" }];
}

/* ---- Low-level /dev/annibale-nfc transport wrappers ----------------------------------------- */

static int anfc_dev_send(void *cookie, const uint8_t *pkt, size_t len) {
	int fd = *(int *)cookie;
	if (fd < 0) return -ENODEV;
	ssize_t n = write(fd, pkt, len);
	if (n < 0) return -errno;
	return ((size_t)n == len) ? 0 : -EIO;
}

static int anfc_dev_recv(void *cookie, uint8_t *buf, size_t cap, size_t *out_len, uint32_t timeout_ms) {
	int fd = *(int *)cookie;
	if (fd < 0) return -ENODEV;
	uint32_t to = timeout_ms;
	if (to < ANNIBALE_NFC_TIMEOUT_MIN_MS) to = ANNIBALE_NFC_TIMEOUT_MIN_MS;
	if (to > ANNIBALE_NFC_TIMEOUT_MAX_MS) to = ANNIBALE_NFC_TIMEOUT_MAX_MS;
	(void)ioctl(fd, ANNIBALE_NFC_IOC_SET_TIMEOUT, &to);

	uint8_t tmp[ANNIBALE_NFC_NCI_MAX_PACKET];
	ssize_t n = read(fd, tmp, sizeof(tmp));
	if (n < 0) return -errno;
	if ((size_t)n > cap) return -EMSGSIZE;
	memcpy(buf, tmp, (size_t)n);
	if (out_len) *out_len = (size_t)n;
	return 0;
}

static int anfc_cmd_rsp(int fd, const uint8_t *cmd, size_t cmd_len,
                        uint8_t *rsp, size_t rsp_cap, size_t *rsp_len, uint32_t timeout_ms) {
	int rc = anfc_dev_send(&fd, cmd, cmd_len);
	if (rc != 0) return rc;
	uint8_t want_gid = (uint8_t)(cmd[0] & 0x0Fu);
	uint8_t want_oid = (uint8_t)(cmd[1] & 0x3Fu);
	for (unsigned i = 0; i < 16u; i++) {
		size_t got = 0;
		rc = anfc_dev_recv(&fd, rsp, rsp_cap, &got, timeout_ms);
		if (rc != 0) return rc;
		if (got >= 3u && (rsp[0] >> 5) == 2u && (rsp[0] & 0x0Fu) == want_gid && (rsp[1] & 0x3Fu) == want_oid) {
			if (rsp_len) *rsp_len = got;
			return 0;
		}
	}
	return -EPROTO;
}

static BOOL anfc_probe_owner_on_hwq(void) {
	int fd = open(ANNIBALE_NFC_DEVICE, O_RDWR);
	if (fd < 0) {
		g_hwApOwned = NO;
		return NO;
	}
	struct annibale_nfc_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, ANNIBALE_NFC_IOC_GET_INFO, &info) == 0 && info.owner == ANNIBALE_NFC_OWNER_AP) {
		close(fd);
		g_hwApOwned = YES;
		return YES;
	}
	if (ioctl(fd, ANNIBALE_NFC_IOC_CHECK_OWNER, &info) == 0 && info.owner == ANNIBALE_NFC_OWNER_AP &&
	    info.egpio_blocked_mask == 0 && info.se0_clk_seen_on == 0) {
		close(fd);
		g_hwApOwned = YES;
		return YES;
	}
	close(fd);
	g_hwApOwned = NO;
	return NO;
}

static void anfc_start_silent_ce_on_hwq(void) {
	int fd = open(ANNIBALE_NFC_DEVICE, O_RDWR);
	if (fd < 0) {
		g_hwApOwned = NO;
		return;
	}
	struct annibale_nfc_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, ANNIBALE_NFC_IOC_CHECK_OWNER, &info) != 0 ||
	    info.owner != ANNIBALE_NFC_OWNER_AP ||
	    info.egpio_blocked_mask != 0 || info.se0_clk_seen_on != 0) {
		fprintf(stderr, "annibale_nfcd: N0 gate closed (owner=%u egpio=%#x clk=%u)\n",
		        info.owner, info.egpio_blocked_mask, info.se0_clk_seen_on);
		close(fd);
		g_hwApOwned = NO;
		return;
	}
	g_hwApOwned = YES;
	struct annibale_nfc_ce_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.power_state = ANNIBALE_NFC_DEFAULT_POWER_STATE;
	if (ioctl(fd, ANNIBALE_NFC_IOC_CE_START, &cfg) == 0) {
		g_ceWanted = YES;
		fprintf(stderr, "annibale_nfcd: silent-tap eSE CE active (ese=%#04x pwr=%#04x)\n",
		        cfg.ese_id, cfg.power_state);
	} else {
		fprintf(stderr, "annibale_nfcd: silent-tap eSE CE start failed: %s (CoreNFC reader still ready)\n",
		        strerror(errno));
	}
	close(fd);
}

static void anfc_restore_silent_ce_if_wanted(void) {
	if (!g_ceWanted || !g_hwApOwned) return;
	int fd = open(ANNIBALE_NFC_DEVICE, O_RDWR);
	if (fd < 0) return;
	struct annibale_nfc_ce_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.power_state = ANNIBALE_NFC_DEFAULT_POWER_STATE;
	(void)ioctl(fd, ANNIBALE_NFC_IOC_CE_START, &cfg);
	close(fd);
}

/* ---- Build Apple libnfshared NFTagInternal & NFNdefMessageInternal objects ------------------ */

static id anfc_build_nf_tag(const struct anfc_tag *t, uint32_t ndefAvail, uint64_t ndefMsgSize, uint64_t ndefCap) {
	Class tagCls = NSClassFromString(@"NFTagInternal");
	if (!tagCls || !t || !t->valid) return nil;

	NSMutableDictionary *d = [NSMutableDictionary dictionary];
	d[@"technology"] = @(t->nf_tech);
	d[@"type"] = @(t->nf_type);
	d[@"silentType"] = @(0);
	d[@"sfgi"] = @(0);
	d[@"supportsPACE"] = @(NO);

	NSData *ident = [NSData dataWithBytes:t->uid length:t->uid_len];
	d[@"identifier"] = ident;
	if (t->nf_tech == ANFC_TECH_A) {
		d[@"UID"] = ident;
		if (t->has_atqa_sak) {
			d[@"atqa"] = [NSData dataWithBytes:t->atqa length:2];
			d[@"sak"] = [NSData dataWithBytes:&t->sak length:1];
		}
		if (t->hist_len > 0) {
			d[@"historicalBytes"] = [NSData dataWithBytes:t->hist length:t->hist_len];
		}
	} else if (t->nf_tech == ANFC_TECH_F) {
		if (t->has_pmm) {
			d[@"PMm"] = [NSData dataWithBytes:t->pmm length:8];
		}
		if (t->has_sys_code) {
			NSData *sc = [NSData dataWithBytes:t->sys_code length:2];
			d[@"allSystemCodes"] = @[sc];
		}
	}

	id (*initWithDict)(id, SEL, NSDictionary *) = (id (*)(id, SEL, NSDictionary *))objc_msgSend;
	id tag = initWithDict([tagCls alloc], sel_registerName("initWithDictionary:"), d);
	if (!tag) return nil;

	if (t->nf_tech == ANFC_TECH_B && t->has_app_data) {
		NSData *ad = [NSData dataWithBytes:t->app_data length:4];
		SEL selApp = sel_registerName("_setAppData:");
		if ([tag respondsToSelector:selApp]) {
			((void (*)(id, SEL, NSData *))objc_msgSend)(tag, selApp, ad);
		}
	}
	SEL selAvail = sel_registerName("_setNDEFAvailability:");
	SEL selMsgSz = sel_registerName("_setNDEFMessageSize:");
	SEL selCapSz = sel_registerName("_setNDEFContainerSize:");
	if ([tag respondsToSelector:selAvail]) {
		((void (*)(id, SEL, uint32_t))objc_msgSend)(tag, selAvail, ndefAvail);
	}
	if ([tag respondsToSelector:selMsgSz]) {
		((void (*)(id, SEL, uint64_t))objc_msgSend)(tag, selMsgSz, ndefMsgSize);
	}
	if ([tag respondsToSelector:selCapSz]) {
		((void (*)(id, SEL, uint64_t))objc_msgSend)(tag, selCapSz, ndefCap);
	}
	return tag;
}

static id anfc_build_nf_ndef(const uint8_t *bytes, uint32_t len) {
	Class msgCls = NSClassFromString(@"NFNdefMessageInternal");
	if (!msgCls) return nil;
	NSData *data = (bytes && len > 0) ? [NSData dataWithBytes:bytes length:len] : [NSData data];
	id (*initWithData)(id, SEL, NSData *) = (id (*)(id, SEL, NSData *))objc_msgSend;
	return initWithData([msgCls alloc], sel_registerName("initWithData:"), data);
}

/* ---- AnnibaleNFCReaderSession (implements NFReaderSessionInterface + NFSessionInterface) ---- */

@interface AnnibaleNFCReaderSession : NSObject {
	id _callbacks;
	uint64_t _sessionType;
	int _fd;
	BOOL _ended;
	BOOL _polling;
	uint32_t _pollGen;
	struct anfc_tag _activeTag;
	struct anfc_rf_ctx _rf;
	id _activeTagObj;
	uint32_t _cachedNdefStatus;
	uint32_t _cachedNdefCap;
	uint8_t _cachedNdef[ANFC_MAX_NDEF_BUF];
	uint32_t _cachedNdefLen;
	BOOL _hasCachedNdef;
}
- (instancetype)initWithCallbacks:(id)callbacks sessionType:(uint64_t)sessionType;
- (void)forceTeardown;
@end

@implementation AnnibaleNFCReaderSession

- (instancetype)initWithCallbacks:(id)callbacks sessionType:(uint64_t)sessionType {
	self = [super init];
	if (self) {
		_callbacks = callbacks;
		_sessionType = sessionType;
		_fd = -1;
		_cachedNdefStatus = ANFC_NDEF_NOT_SUPPORTED;
	}
	return self;
}

- (void)dealloc {
	[self closeDeviceAndRestoreCE];
}

- (BOOL)openDeviceForPollingLocked:(NSError **)errOut {
	if (_fd >= 0) return YES;
	int fd = open(ANNIBALE_NFC_DEVICE, O_RDWR);
	if (fd < 0) {
		if (errOut) *errOut = anfc_make_err(2, @"NFC device unavailable");
		return NO;
	}
	struct annibale_nfc_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, ANNIBALE_NFC_IOC_GET_INFO, &info) != 0 || info.owner != ANNIBALE_NFC_OWNER_AP) {
		if (ioctl(fd, ANNIBALE_NFC_IOC_CHECK_OWNER, &info) != 0 || info.owner != ANNIBALE_NFC_OWNER_AP) {
			close(fd);
			if (errOut) *errOut = anfc_make_err(1, @"NFC not AP-owned");
			return NO;
		}
	}
	if (info.state == ANNIBALE_NFC_STATE_CE_ACTIVE) {
		(void)ioctl(fd, ANNIBALE_NFC_IOC_CE_STOP);
	}
	if (ioctl(fd, ANNIBALE_NFC_IOC_RESET) != 0) {
		close(fd);
		if (errOut) *errOut = anfc_make_err(2, @"NFC reset failed");
		return NO;
	}

	uint8_t rsp[ANNIBALE_NFC_NCI_MAX_PACKET];
	size_t rlen = 0;
	static const uint8_t cmd_reset[4] = { 0x20u, 0x00u, 0x01u, 0x00u }; /* Keep Config ONLY */
	static const uint8_t cmd_init[5]  = { 0x20u, 0x01u, 0x02u, 0x00u, 0x00u };
	if (anfc_cmd_rsp(fd, cmd_reset, sizeof(cmd_reset), rsp, sizeof(rsp), &rlen, 1000u) != 0 ||
	    rlen < 4u || rsp[3] != 0x00u) {
		close(fd);
		if (errOut) *errOut = anfc_make_err(2, @"NCI CORE_RESET failed");
		return NO;
	}
	/* Read mandatory CORE_RESET_NTF (60 00) */
	(void)anfc_dev_recv(&fd, rsp, sizeof(rsp), &rlen, 1000u);
	if (anfc_cmd_rsp(fd, cmd_init, sizeof(cmd_init), rsp, sizeof(rsp), &rlen, 1000u) != 0 ||
	    rlen < 4u || rsp[3] != 0x00u) {
		close(fd);
		if (errOut) *errOut = anfc_make_err(2, @"NCI CORE_INIT failed");
		return NO;
	}
	uint8_t map_cmd[16];
	size_t map_len = anfc_build_discover_map(map_cmd, sizeof(map_cmd));
	if (anfc_cmd_rsp(fd, map_cmd, map_len, rsp, sizeof(rsp), &rlen, 1000u) != 0 ||
	    rlen < 4u || rsp[3] != 0x00u) {
		close(fd);
		if (errOut) *errOut = anfc_make_err(2, @"NCI RF_DISCOVER_MAP failed");
		return NO;
	}
	_fd = fd;
	return YES;
}

- (void)deactivateRfLocked {
	if (_fd < 0) return;
	static const uint8_t cmd_deact[4] = { 0x21u, 0x06u, 0x01u, 0x00u };
	uint8_t rsp[ANNIBALE_NFC_NCI_MAX_PACKET];
	size_t rlen = 0;
	(void)anfc_cmd_rsp(_fd, cmd_deact, sizeof(cmd_deact), rsp, sizeof(rsp), &rlen, 400u);
	memset(&_activeTag, 0, sizeof(_activeTag));
	_activeTagObj = nil;
	_hasCachedNdef = NO;
}

- (void)closeDeviceAndRestoreCE {
	_polling = NO;
	_pollGen++;
	if (_fd >= 0) {
		[self deactivateRfLocked];
		close(_fd);
		_fd = -1;
		anfc_restore_silent_ce_if_wanted();
	}
}

- (void)forceTeardown {
	dispatch_async(g_hwQueue, ^{
		self->_ended = YES;
		[self closeDeviceAndRestoreCE];
		self->_callbacks = nil;
	});
}

- (void)readNdefIntoCacheLocked {
	_hasCachedNdef = NO;
	_cachedNdefLen = 0;
	_cachedNdefCap = 0;
	_cachedNdefStatus = ANFC_NDEF_NOT_SUPPORTED;
	if (!_activeTag.valid) return;

	if (_activeTag.rf_proto == ANFC_PROTO_ISO_DEP) {
		struct anfc_t4t_cc cc;
		uint32_t nlen = 0;
		if (anfc_t4t_read_ndef(&_rf, _cachedNdef, sizeof(_cachedNdef), &nlen, &cc, 800u) == 0) {
			_cachedNdefLen = nlen;
			_cachedNdefCap = cc.max_ndef_size;
			_cachedNdefStatus = (cc.write_access == 0x00u) ? ANFC_NDEF_READ_WRITE : ANFC_NDEF_READ_ONLY;
			_hasCachedNdef = YES;
		}
	} else if (_activeTag.rf_proto == ANFC_PROTO_T2T) {
		uint32_t nlen = 0, st = ANFC_NDEF_NOT_SUPPORTED, cap = 0;
		if (anfc_t2t_read_ndef(&_rf, _cachedNdef, sizeof(_cachedNdef), &nlen, &st, &cap, 600u) == 0) {
			_cachedNdefLen = nlen;
			_cachedNdefCap = cap;
			_cachedNdefStatus = st;
			_hasCachedNdef = YES;
		}
	} else if (_activeTag.rf_proto == ANFC_PROTO_T3T && _activeTag.uid_len == 8u) {
		uint32_t nlen = 0, cap = 0;
		if (anfc_t3t_read_ndef(&_rf, _activeTag.uid, _cachedNdef, sizeof(_cachedNdef), &nlen, &cap, 600u) == 0) {
			_cachedNdefLen = nlen;
			_cachedNdefCap = cap;
			_cachedNdefStatus = ANFC_NDEF_READ_ONLY;
			_hasCachedNdef = YES;
		}
	}
}

- (void)pollStepWithGen:(uint32_t)gen {
	if (_ended || !_polling || _pollGen != gen || _fd < 0) return;

	uint8_t pkt[ANNIBALE_NFC_NCI_MAX_PACKET];
	size_t rlen = 0;
	int rc = anfc_dev_recv(&_fd, pkt, sizeof(pkt), &rlen, 250u);
	if (_ended || !_polling || _pollGen != gen) return;

	if (rc == -ETIMEDOUT || rc == -EAGAIN) {
		dispatch_async(g_hwQueue, ^{ [self pollStepWithGen:gen]; });
		return;
	}
	if (rc != 0) {
		_polling = NO;
		if (_callbacks) {
			((void (*)(id, SEL, NSError *))objc_msgSend)(
			    _callbacks, sel_registerName("didTerminate:"), anfc_make_err(200, @"NFC I/O error"));
		}
		return;
	}

	/* Handle RF_DISCOVER_NTF (61 03): select first candidate */
	if (rlen >= 6u && pkt[0] == 0x61u && pkt[1] == 0x03u) {
		uint8_t sel_cmd[6] = {
			0x21u, 0x04u, 0x03u, pkt[3], pkt[4],
			static_cast<uint8_t>((pkt[4] == ANFC_PROTO_ISO_DEP) ? ANFC_IFACE_ISO_DEP : ANFC_IFACE_FRAME)
		};
		uint8_t rsp[ANNIBALE_NFC_NCI_MAX_PACKET];
		size_t slen = 0;
		(void)anfc_cmd_rsp(_fd, sel_cmd, sizeof(sel_cmd), rsp, sizeof(rsp), &slen, 500u);
		dispatch_async(g_hwQueue, ^{ [self pollStepWithGen:gen]; });
		return;
	}

	/* Handle RF_INTF_ACTIVATED_NTF (61 05) */
	struct anfc_tag tag;
	if (anfc_parse_activated(pkt, rlen, &tag)) {
		_polling = NO;
		_activeTag = tag;
		struct anfc_io_ops ops = { .cookie = &_fd, .send_pkt = anfc_dev_send, .recv_pkt = anfc_dev_recv };
		anfc_rf_init(&_rf, &ops, &_activeTag);

		if (_sessionType == 1) { /* NDEFReader */
			[self readNdefIntoCacheLocked];
		} else {
			_cachedNdefStatus = ANFC_NDEF_NOT_SUPPORTED;
			_cachedNdefLen = 0;
			_cachedNdefCap = 0;
		}
		id nfTag = anfc_build_nf_tag(&_activeTag, _cachedNdefStatus, _cachedNdefLen, _cachedNdefCap);
		_activeTagObj = nfTag;

		if (nfTag && _callbacks) {
			if (_sessionType == 1) {
				id msg = _hasCachedNdef ? anfc_build_nf_ndef(_cachedNdef, _cachedNdefLen) : nil;
				NSArray *msgs = msg ? @[msg] : @[];
				void (^uiCb)(NSInteger) = ^(NSInteger st) { (void)st; };
				((void (*)(id, SEL, NSArray *, NSArray *, NSUInteger, void (^)(NSInteger)))objc_msgSend)(
				    _callbacks,
				    sel_registerName("didDetectNDEFMessages:fromTags:connectedTagIndex:updateUICallback:"),
				    msgs, @[nfTag], 0, uiCb);
			} else {
				((void (*)(id, SEL, NSArray *, NSUInteger))objc_msgSend)(
				    _callbacks,
				    sel_registerName("didDetectTags:connectedTagIndex:"),
				    @[nfTag], 0);
			}
		}
		return;
	}

	dispatch_async(g_hwQueue, ^{ [self pollStepWithGen:gen]; });
}

- (void)beginPollWithConfig:(id)pollConfig completion:(void (^)(NSError *))completion {
	uint32_t tech = 0;
	if (pollConfig && [pollConfig respondsToSelector:sel_registerName("technology")]) {
		tech = ((uint32_t (*)(id, SEL))objc_msgSend)(pollConfig, sel_registerName("technology"));
	}
	dispatch_async(g_hwQueue, ^{
		if (self->_ended) {
			if (completion) completion(anfc_make_err(204, @"Session invalidated"));
			return;
		}
		NSError *err = nil;
		if (![self openDeviceForPollingLocked:&err]) {
			if (completion) completion(err);
			return;
		}
		[self deactivateRfLocked];

		uint8_t cmd[16];
		size_t clen = anfc_build_discover_poll(tech, cmd, sizeof(cmd));
		uint8_t rsp[ANNIBALE_NFC_NCI_MAX_PACKET];
		size_t rlen = 0;
		if (anfc_cmd_rsp(self->_fd, cmd, clen, rsp, sizeof(rsp), &rlen, 1000u) != 0 ||
		    rlen < 4u || rsp[3] != 0x00u) {
			if (completion) completion(anfc_make_err(2, @"NCI RF_DISCOVER failed"));
			return;
		}
		self->_polling = YES;
		uint32_t gen = ++self->_pollGen;
		if (completion) completion(nil);
		dispatch_async(g_hwQueue, ^{ [self pollStepWithGen:gen]; });
	});
}

/* ---- NFReaderSessionInterface methods ------------------------------------------------------- */

- (void)startPollingWithConfig:(id)config completion:(void (^)(NSError *))completion {
	[self beginPollWithConfig:config completion:completion];
}

- (void)restartPollingWithConfiguration:(id)config completion:(void (^)(NSError *))completion {
	[self beginPollWithConfig:config completion:completion];
}

- (void)stopPollingWithCompletion:(void (^)(NSError *))completion {
	dispatch_async(g_hwQueue, ^{
		self->_polling = NO;
		self->_pollGen++;
		[self deactivateRfLocked];
		if (completion) completion(nil);
	});
}

- (void)connect:(id)tag completion:(void (^)(id, NSError *))completion {
	(void)tag;
	dispatch_async(g_hwQueue, ^{
		if (!self->_activeTag.valid || !self->_activeTagObj) {
			if (completion) completion(nil, anfc_make_err(100, @"No tag active"));
			return;
		}
		if (completion) completion(self->_activeTagObj, nil);
	});
}

- (void)disconnectWithCardRemoval:(BOOL)cardRemoval completion:(void (^)(NSError *))completion {
	(void)cardRemoval;
	dispatch_async(g_hwQueue, ^{
		[self deactivateRfLocked];
		if (completion) completion(nil);
	});
}

- (void)transceive:(NSData *)data completion:(void (^)(id, NSData *, NSError *))completion {
	dispatch_async(g_hwQueue, ^{
		if (!self->_activeTag.valid || self->_fd < 0 || !data || data.length == 0) {
			if (completion) completion(nil, nil, anfc_make_err(100, @"Tag not connected"));
			return;
		}
		const uint8_t *tx = (const uint8_t *)data.bytes;
		uint32_t tx_len = (uint32_t)data.length;
		if (self->_activeTag.rf_proto == ANFC_PROTO_ISO_DEP &&
		    anfc_apdu_selects_blocked_aid(tx, tx_len)) {
			if (completion) completion(self->_activeTagObj, nil, anfc_make_err(2, @"Payment AID blocked"));
			return;
		}
		uint8_t rx[ANFC_MAX_RF_BUF];
		uint32_t rlen = 0;
		int rc = anfc_rf_transceive(&self->_rf, tx, tx_len, rx, sizeof(rx), &rlen, 1500u);
		if (rc != 0) {
			if (completion) completion(self->_activeTagObj, nil, anfc_make_err(100, @"Transceive failed"));
			return;
		}
		/* Strip trailing NCI FRAME RF status byte on Type 2 / Type 3 frame interface */
		if (self->_activeTag.rf_iface == ANFC_IFACE_FRAME && rlen >= 1u && rx[rlen - 1u] == 0x00u) {
			rlen--;
		}
		NSData *out = [NSData dataWithBytes:rx length:rlen];
		if (completion) completion(self->_activeTagObj, out, nil);
	});
}

- (void)checkNdefSupportWithCompletion:(void (^)(NSInteger, NSUInteger, NSError *))completion {
	dispatch_async(g_hwQueue, ^{
		if (!self->_activeTag.valid) {
			if (completion) completion(ANFC_NDEF_NOT_SUPPORTED, 0, anfc_make_err(100, @"No tag active"));
			return;
		}
		if (!self->_hasCachedNdef) {
			[self readNdefIntoCacheLocked];
		}
		if (completion) completion((NSInteger)self->_cachedNdefStatus, (NSUInteger)self->_cachedNdefCap, nil);
	});
}

- (void)ndefReadWithCompletion:(void (^)(NSError *, id))completion {
	dispatch_async(g_hwQueue, ^{
		if (!self->_activeTag.valid) {
			if (completion) completion(anfc_make_err(100, @"No tag active"), nil);
			return;
		}
		[self readNdefIntoCacheLocked];
		if (!self->_hasCachedNdef) {
			if (completion) completion(anfc_make_err(403, @"Tag does not contain NDEF"), nil);
			return;
		}
		id msg = anfc_build_nf_ndef(self->_cachedNdef, self->_cachedNdefLen);
		if (completion) completion(nil, msg);
	});
}

- (void)ndefWrite:(id)ndefMessage completion:(void (^)(NSError *))completion {
	dispatch_async(g_hwQueue, ^{
		if (!self->_activeTag.valid || !ndefMessage) {
			if (completion) completion(anfc_make_err(100, @"No tag active"));
			return;
		}
		NSData *raw = nil;
		if ([ndefMessage respondsToSelector:sel_registerName("asData")]) {
			raw = ((NSData *(*)(id, SEL))objc_msgSend)(ndefMessage, sel_registerName("asData"));
		}
		if (!raw || raw.length == 0) {
			if (completion) completion(anfc_make_err(400, @"Empty NDEF payload"));
			return;
		}
		int rc = -ENOTSUP;
		if (self->_activeTag.rf_proto == ANFC_PROTO_ISO_DEP) {
			rc = anfc_t4t_write_ndef(&self->_rf, (const uint8_t *)raw.bytes, (uint32_t)raw.length, 1500u);
		} else if (self->_activeTag.rf_proto == ANFC_PROTO_T2T) {
			rc = anfc_t2t_write_ndef(&self->_rf, (const uint8_t *)raw.bytes, (uint32_t)raw.length, 1000u);
		}
		if (rc != 0) {
			if (completion) completion(anfc_make_err(400, @"NDEF write failed"));
			return;
		}
		self->_hasCachedNdef = NO;
		if (completion) completion(nil);
	});
}

- (void)checkPresenceWithCompletion:(void (^)(NSError *, BOOL))completion {
	dispatch_async(g_hwQueue, ^{
		if (!self->_activeTag.valid || self->_rf.tag_removed) {
			if (completion) completion(nil, NO);
			return;
		}
		BOOL present = YES;
		if (self->_activeTag.rf_proto == ANFC_PROTO_T2T) {
			uint8_t blk[16];
			present = (anfc_t2t_read4(&self->_rf, 0u, blk, 300u) == 0);
		}
		if (completion) completion(nil, present);
	});
}

- (void)updateSharingUIScanText:(NSString *)text completion:(void (^)(NSError *))completion {
	(void)text;
	if (completion) completion(nil);
}

- (void)updateSharingUIStateOnInvalidation:(NSInteger)state completion:(void (^)(NSError *))completion {
	(void)state;
	if (completion) completion(nil);
}

- (void)writeProtectNDEFTagWithCompletion:(void (^)(NSError *))completion {
	if (completion) completion(anfc_make_err(1, @"Write lock not supported"));
}

- (void)performVAS:(NSArray *)requests completion:(void (^)(NSError *, NSArray *))completion {
	(void)requests;
	if (completion) completion(anfc_make_err(1, @"VAS not supported"), nil);
}

- (void)setECPPayload:(NSData *)payload completion:(void (^)(NSError *))completion {
	(void)payload;
	if (completion) completion(nil);
}

/* ---- NFSessionInterface methods ------------------------------------------------------------- */

- (void)endSession:(void (^)(void))completion {
	dispatch_async(g_hwQueue, ^{
		self->_ended = YES;
		[self closeDeviceAndRestoreCE];
		self->_callbacks = nil;
		if (completion) completion();
	});
}

- (void)activateWithToken:(NSData *)token completion:(void (^)(NSError *))completion {
	(void)token;
	if (completion) completion(nil);
}

- (void)createHandoffTokenWithCompletion:(void (^)(NSData *, NSError *))completion {
	if (completion) completion(nil, anfc_make_err(1, @"Handoff unsupported"));
}

- (void)prioritizeSessionWithCompletion:(void (^)(void))completion {
	if (completion) completion();
}

@end

/* ---- AnnibaleNFCHardwareManager (implements NFCHardwareManagerInterface) -------------------- */

@interface AnnibaleNFCHardwareManager : NSObject {
	AnnibaleNFCReaderSession *_activeSession;
}
- (void)connectionInvalidated;
@end

@implementation AnnibaleNFCHardwareManager

- (void)connectionInvalidated {
	AnnibaleNFCReaderSession *s = _activeSession;
	_activeSession = nil;
	if (s) [s forceTeardown];
}

- (void)areFeaturesSupported:(uint64_t)features completion:(void (^)(BOOL, NSError *))completion {
	dispatch_async(g_hwQueue, ^{
		BOOL hw = g_hwApOwned ? YES : anfc_probe_owner_on_hwq();
		BOOL ok = hw && (features != 0) && ((features & ~ANFC_CORENFC_READER_MASK) == 0);
		if (completion) {
			completion(ok, ok ? nil : anfc_make_err(1, @"Unsupported NFC feature"));
		}
	});
}

- (void)isCardSessionEligibleWithCompletion:(void (^)(uint64_t, NSError *))completion {
	if (completion) completion(0, anfc_make_err(1, @"CardSession unsupported"));
}

- (void)queueCardFieldDetectSession:(id)callbacks completion:(void (^)(id, NSError *))completion {
	(void)callbacks;
	if (completion) completion(nil, anfc_make_err(1, @"FieldDetect unsupported"));
}

- (void)queueCardSession:(id)callbacks sessionConfig:(id)config completion:(void (^)(id, BOOL, NSError *))completion {
	(void)callbacks; (void)config;
	if (completion) completion(nil, NO, anfc_make_err(1, @"CardSession unsupported"));
}

- (void)queueReaderSession:(id)callbacks sessionConfig:(id)config completion:(void (^)(id, BOOL, NSError *))completion {
	uint64_t stype = 1;
	if (config && [config respondsToSelector:sel_registerName("sessionType")]) {
		stype = ((uint64_t (*)(id, SEL))objc_msgSend)(config, sel_registerName("sessionType"));
	}
	if (stype == 4 || stype == 5) { /* VASReader / PaymentTagReader unsupported */
		if (completion) completion(nil, NO, anfc_make_err(1, @"Reader type unsupported"));
		return;
	}
	dispatch_async(g_hwQueue, ^{
		if (!g_hwApOwned && !anfc_probe_owner_on_hwq()) {
			if (completion) completion(nil, NO, anfc_make_err(1, @"NFC hardware unavailable"));
			return;
		}
		if (self->_activeSession) {
			[self->_activeSession forceTeardown];
		}
		AnnibaleNFCReaderSession *sess = [[AnnibaleNFCReaderSession alloc] initWithCallbacks:callbacks sessionType:stype];
		self->_activeSession = sess;
		if (completion) completion(sess, YES, nil);
		if (callbacks) {
			((void (*)(id, SEL, NSError *))objc_msgSend)(callbacks, sel_registerName("didStartSession:"), nil);
		}
	});
}

- (void)requestSuppressPresentmentWithCompletion:(void (^)(id, NSError *))completion {
	if (completion) completion(nil, anfc_make_err(1, @"Presentment suppression unsupported"));
}

- (void)releaseSuppressPresentmentAssertion:(id)assertion completion:(void (^)(NSError *))completion {
	(void)assertion;
	if (completion) completion(nil);
}

@end

/* ---- NSXPCListenerDelegate ------------------------------------------------------------------ */

@interface AnnibaleNFCDListenerDelegate : NSObject <NSXPCListenerDelegate>
@property (nonatomic, strong) NSXPCInterface *managerInterface;
@property (nonatomic, strong) NSXPCInterface *callbacksInterface;
@end

@implementation AnnibaleNFCDListenerDelegate

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)conn {
	(void)listener;
	if (!_managerInterface || !_callbacksInterface) return NO;
	AnnibaleNFCHardwareManager *mgr = [[AnnibaleNFCHardwareManager alloc] init];
	conn.exportedInterface = _managerInterface;
	conn.exportedObject = mgr;
	conn.remoteObjectInterface = _callbacksInterface;
	__weak AnnibaleNFCHardwareManager *weakMgr = mgr;
	conn.invalidationHandler = ^{ [weakMgr connectionInvalidated]; };
	conn.interruptionHandler = ^{ [weakMgr connectionInvalidated]; };
	[conn resume];
	return YES;
}

@end

static NSXPCInterface *anfc_get_corenfc_iface(const char *clsName) {
	Class cls = NSClassFromString([NSString stringWithUTF8String:clsName]);
	if (!cls || ![cls respondsToSelector:sel_registerName("interface")]) return nil;
	return ((NSXPCInterface *(*)(id, SEL))objc_msgSend)(cls, sel_registerName("interface"));
}

static void anfc_attach_protocol(Class cls, const char *protoName) {
	Protocol *p = objc_getProtocol(protoName);
	if (cls && p) {
		class_addProtocol(cls, p);
	}
}

int main(int argc, char *argv[]) {
	(void)argc; (void)argv;
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	@autoreleasepool {
		g_hwQueue = dispatch_queue_create("com.annibale.nfcd.hw", DISPATCH_QUEUE_SERIAL);
		static dispatch_source_t gTermSrc = nil;
		gTermSrc = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0,
		    dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
		dispatch_source_set_event_handler(gTermSrc, ^{ _exit(0); });
		dispatch_resume(gTermSrc);

		/* Load stock CoreNFC & libnfshared from dyld_shared_cache so XPC interfaces & models match 100% */
		(void)dlopen("/usr/lib/libnfshared.dylib", RTLD_NOW | RTLD_GLOBAL);
		(void)dlopen("/System/Library/Frameworks/CoreNFC.framework/CoreNFC", RTLD_NOW | RTLD_GLOBAL);

		anfc_attach_protocol([AnnibaleNFCHardwareManager class], "NFCHardwareManagerInterface");
		anfc_attach_protocol([AnnibaleNFCReaderSession class], "NFReaderSessionInterface");
		anfc_attach_protocol([AnnibaleNFCReaderSession class], "NFSessionInterface");

		/* Boot-time silent-tap eSE Card Emulation init on background hwQueue (passive if nfc=0 or non-AP) */
		dispatch_async(g_hwQueue, ^{
			anfc_start_silent_ce_on_hwq();
		});

		static AnnibaleNFCDListenerDelegate *gNFCDDelegate = nil;
		static NSXPCListener *gNFCDListener = nil;
		gNFCDDelegate = [[AnnibaleNFCDListenerDelegate alloc] init];
		gNFCDDelegate.managerInterface = anfc_get_corenfc_iface("NFCHardwareManagerInterface");
		gNFCDDelegate.callbacksInterface = anfc_get_corenfc_iface("NFCHardwareManagerCallbacks");

		NSXPCListener *(*initMach)(id, SEL, NSString *) =
		    (NSXPCListener *(*)(id, SEL, NSString *))objc_msgSend;
		gNFCDListener = initMach([NSXPCListener alloc],
		    sel_registerName("initWithMachServiceName:"), @"com.apple.nfcd.service.corenfc");
		gNFCDListener.delegate = gNFCDDelegate;
		[gNFCDListener resume];

		fprintf(stderr, "annibale_nfcd: serving com.apple.nfcd.service.corenfc (iface=%d/%d)\n",
		        gNFCDDelegate.managerInterface != nil, gNFCDDelegate.callbacksInterface != nil);
		dispatch_main();
	}
	return 0;
}
