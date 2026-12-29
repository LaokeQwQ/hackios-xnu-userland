/*
 * control_app_client.m - Thread-safe UNIX domain socket client for annibale-settingsd
 * plus direct read-only sysctlbyname() telemetry snapshots.
 */
#import "control_app_client.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

@implementation AnnibaleTelemetry

- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_socPct = -1;
		_cycles = -1;
		_gaugeSohPct = -1;
		_voltageMv = -1;
		_tempC = -273;
		_chargerAction = -1;
		_chargerStateText = @"";
		_backlightCapText = @"";
		_activeBootargs = @"";
		_usbcStateText = @"";
	}
	return self;
}

- (double)netPowerWatts
{
	if (self.voltageMv <= 0) {
		return 0.0;
	}
	return ((double)self.voltageMv * (double)self.currentMa) / 1000000.0;
}

- (NSString *)batteryGaugeText
{
	/* Direct SOH is not an inferred capacity ratio or Apple's health verdict. */
	NSString *cycles = self.cycles >= 0
	    ? [NSString stringWithFormat:NSLocalizedString(@"%d 次", nil), self.cycles] : @"--";
	NSString *soh = self.gaugeSohPct >= 0
	    ? [NSString stringWithFormat:@"%d%%", self.gaugeSohPct] : @"--";
	return [NSString stringWithFormat:NSLocalizedString(@"循环 %@ · SOH %@", nil), cycles, soh];
}

- (NSString *)powerBadgeText
{
	if (!self.batteryPresent) {
		return NSLocalizedString(@"无电池读数", nil);
	}
	if (self.batteryOnly) {
		return NSLocalizedString(@"仅电池供电", nil);
	}
	if (self.charging) {
		return NSLocalizedString(@"充电中", nil);
	}
	if (self.chargerPresent && self.chargerAction == 4 /* POWER_SUPPLY_STATUS_FULL */) {
		return NSLocalizedString(@"已充满", nil);
	}
	if (self.chargerPresent) {
		return NSLocalizedString(@"已接电源", nil);
	}
	return NSLocalizedString(@"电池供电", nil);
}

@end

static BOOL
read_sysctl_int(const char *name, int32_t *outVal)
{
	int v = 0;
	size_t len = sizeof(v);
	if (sysctlbyname(name, &v, &len, NULL, 0) != 0 || len != sizeof(v)) {
		return NO;
	}
	if (outVal != NULL) {
		*outVal = (int32_t)v;
	}
	return YES;
}

/* Each optional gauge field has its own validity. A failed or short
 * read is never 0 and a real 0 must never be clamped or discarded. */
struct ann_control_gauge {
	int32_t present, soc, cycles, soh;
};

static int32_t
read_gauge_field(const char *name, int32_t maxValue)
{
	int32_t value;
	return read_sysctl_int(name, &value) && value >= 0 && value <= maxValue ? value : -1;
}

static struct ann_control_gauge
read_control_gauge(void)
{
	struct ann_control_gauge gauge = { 0, -1, -1, -1 };
	if (read_gauge_field("kern.annibale.battery_present", 1) == 1) {
		gauge.present = 1;
		gauge.soc = read_gauge_field("kern.annibale.battery_soc", 100);
		gauge.cycles = read_gauge_field("kern.annibale.battery_cycles", 65535);
		gauge.soh = read_gauge_field("kern.annibale.battery_soh_percent", 100);
	}
	return gauge;
}

static NSString *
read_sysctl_string(const char *name)
{
	char buf[4096];
	size_t len = sizeof(buf) - 1;
	memset(buf, 0, sizeof(buf));
	if (sysctlbyname(name, buf, &len, NULL, 0) != 0) {
		return @"";
	}
	buf[sizeof(buf) - 1] = '\0';
	return [NSString stringWithUTF8String:buf] ?: @"";
}

static int
parse_kv_int(const char *line, const char *prefix, int *outVal)
{
	const char *at = strstr(line, prefix);
	if (at == NULL) {
		return 0;
	}
	at += strlen(prefix);
	char *end = NULL;
	long v = strtol(at, &end, 10);
	if (end == at) {
		return 0;
	}
	*outVal = (int)v;
	return 1;
}

@implementation AnnibaleSafeModeState
- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_culprit = @"";
		_candidates = @"";
	}
	return self;
}
@end

@implementation AnnibaleJBState
- (BOOL)usesIrisin { return _layout == 2 || _layout == 3; }
- (BOOL)active { return _jbPresent && _jbEnabled && !_prefixInUse && (_jbLinked || _layout == 3); }
@end

@implementation AnnibaleDeviceInfo
- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_model = @"";
		_osVersion = @"";
		_kernelVersion = @"";
		_serialMasked = @"--";
		_serialRaw = @"";
	}
	return self;
}
@end

@implementation AnnibaleCrashEntry
- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_source = @"m";
		_name = @"";
	}
	return self;
}
@end

@implementation AnnibaleJBDaemonEntry
- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_label = @"";
		_program = @"";
	}
	return self;
}
@end

@implementation AnnibaleSettingsClient {
	dispatch_queue_t _ioQueue;
	struct ann_settings_state _state;
	BOOL _available[ANN_SET_COUNT];
	BOOL _catalogSynced;
	BOOL _daemonConnected;
	BOOL _bootargsEditedInSession;
	NSString *_stagedBootargs;
	NSString *_lastError;
	AnnibaleSafeModeState *_safeModeState;
	AnnibaleJBState *_jbState;
}

+ (instancetype)sharedClient
{
	static AnnibaleSettingsClient *shared;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		shared = [[AnnibaleSettingsClient alloc] init];
	});
	return shared;
}

- (instancetype)init
{
	self = [super init];
	if (self != nil) {
		_ioQueue = dispatch_queue_create("com.annibale.control.ipc", DISPATCH_QUEUE_SERIAL);
		ann_settings_init_defaults(&_state);
		_stagedBootargs = @"";
		_daemonConnected = NO;
		_safeModeState = [[AnnibaleSafeModeState alloc] init];
		_jbState = [[AnnibaleJBState alloc] init];
		/* Best-effort immediate local read before daemon handshake finishes. */
		(void)ann_settings_load_plist(ANN_SETTINGS_PLIST_DEFAULT, &_state);
	}
	return self;
}

- (BOOL)daemonConnected
{
	__block BOOL v;
	dispatch_sync(_ioQueue, ^{ v = self->_daemonConnected; });
	return v;
}

- (NSString *)stagedBootargs
{
	__block NSString *s;
	dispatch_sync(_ioQueue, ^{ s = [self->_stagedBootargs copy]; });
	return s;
}

- (NSString *)lastError
{
	__block NSString *s;
	dispatch_sync(_ioQueue, ^{ s = [self->_lastError copy]; });
	return s;
}

- (AnnibaleSafeModeState *)safeModeState
{
	__block AnnibaleSafeModeState *copy;
	dispatch_sync(_ioQueue, ^{
		AnnibaleSafeModeState *s = [[AnnibaleSafeModeState alloc] init];
		s.active = self->_safeModeState.active;
		s.bootSafeMode = self->_safeModeState.bootSafeMode;
		s.bootSafeGfx = self->_safeModeState.bootSafeGfx;
		s.crashSafeMode = self->_safeModeState.crashSafeMode;
		s.crashCount = self->_safeModeState.crashCount;
		s.culprit = [self->_safeModeState.culprit copy];
		s.candidates = [self->_safeModeState.candidates copy];
		copy = s;
	});
	return copy;
}

- (AnnibaleJBState *)jbState
{
	__block AnnibaleJBState *copy;
	dispatch_sync(_ioQueue, ^{
		AnnibaleJBState *j = [[AnnibaleJBState alloc] init];
		j.layout = self->_jbState.layout;
		j.irisinInstaller = self->_jbState.irisinInstaller;
		j.jbEnabled = self->_jbState.jbEnabled;
		j.jbPresent = self->_jbState.jbPresent;
		j.jbLinked = self->_jbState.jbLinked;
		j.prefixInUse = self->_jbState.prefixInUse;
		j.directory = self->_jbState.directory;
		j.installerAvailable = self->_jbState.installerAvailable;
		j.injectorInstalled = self->_jbState.injectorInstalled;
		j.tweaksEnabled = self->_jbState.tweaksEnabled;
		j.tweaksEffective = self->_jbState.tweaksEffective;
		j.tweakCount = self->_jbState.tweakCount;
		copy = j;
	});
	return copy;
}

- (struct ann_settings_state)currentState
{
	__block struct ann_settings_state copy;
	dispatch_sync(_ioQueue, ^{ copy = self->_state; });
	return copy;
}

- (BOOL)supportsSettingID:(enum ann_setting_id)settingID
{
	if ((unsigned)settingID >= ANN_SET_COUNT) return NO;
	__block BOOL available;
	dispatch_sync(_ioQueue, ^{ available = self->_available[settingID] && self->_daemonConnected; });
	return available;
}

- (int32_t)valueForID:(enum ann_setting_id)settingID
{
	__block int32_t v = 0;
	dispatch_sync(_ioQueue, ^{
		if ((unsigned)settingID < ANN_SET_COUNT) {
			v = self->_state.values[settingID];
		}
	});
	return v;
}

- (struct ann_island_rect)currentIsland
{
	__block struct ann_island_rect rect;
	dispatch_sync(_ioQueue, ^{
		ann_settings_get_island(&self->_state, &rect);
	});
	return rect;
}

- (struct ann_fod_config)currentFOD
{
	__block struct ann_fod_config cfg;
	dispatch_sync(_ioQueue, ^{
		ann_settings_get_fod(&self->_state, &cfg);
	});
	return cfg;
}

- (BOOL)hasPendingRebootBootargs:(NSString *)activeBootargs
{
	__block struct ann_settings_state st;
	__block BOOL edited = NO;
	dispatch_sync(_ioQueue, ^{
		st = self->_state;
		edited = self->_bootargsEditedInSession;
	});
	NSString *paddedActive = [NSString stringWithFormat:@" %@ ", activeBootargs ?: @""];

	for (size_t i = 0; i < ann_settings_count(); i++) {
		const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)i);
		if (d == NULL || d->delivery != ANN_DELIV_BOOT_ARG || d->target_name == NULL) {
			continue;
		}
		int32_t want = st.values[i];
		/*
		 * Only keys with a non-default NVRAM override (or explicitly reset in this session)
		 * require a reboot; default keys never emit NVRAM tokens and must not trigger a
		 * false banner against host/loader command-line boot-args.
		 */
		if (want == d->default_val && !edited) {
			continue;
		}
		NSString *prefix = [NSString stringWithFormat:@" %s=", d->target_name];
		NSRange r = [paddedActive rangeOfString:prefix options:NSBackwardsSearch];
		int32_t booted = d->default_val;
		if (r.location != NSNotFound) {
			NSUInteger valStart = NSMaxRange(r);
			NSRange sp = [paddedActive rangeOfString:@" "
			                                 options:0
			                                   range:NSMakeRange(valStart, paddedActive.length - valStart)];
			NSUInteger valEnd = (sp.location != NSNotFound) ? sp.location : paddedActive.length;
			NSString *vstr = [paddedActive substringWithRange:NSMakeRange(valStart, valEnd - valStart)];
			int32_t parsed = 0;
			if (ann_parse_int32(vstr.UTF8String, &parsed)) {
				booted = parsed;
			}
		}
		if (want != booted) {
			return YES;
		}
	}
	return NO;
}

- (AnnibaleTelemetry *)readLiveTelemetry
{
	AnnibaleTelemetry *t = [[AnnibaleTelemetry alloc] init];
	int32_t v = 0;

	struct ann_control_gauge gauge = read_control_gauge();
	t.batteryPresent = gauge.present != 0;
	t.socPct = gauge.soc;
	t.cycles = gauge.cycles;
	t.gaugeSohPct = gauge.soh;
	if (t.batteryPresent) {
		if (read_sysctl_int("kern.annibale.battery_voltage_mv", &v)) t.voltageMv = v;
		if (read_sysctl_int("kern.annibale.battery_current_ma", &v)) {
			t.currentMa = v;
			t.currentValid = YES;
		}
		if (read_sysctl_int("kern.annibale.battery_temperature_c", &v)) t.tempC = v;
		if (read_sysctl_int("kern.annibale.battery_charger_present", &v)) t.chargerPresent = (v == 1);
		if (read_sysctl_int("kern.annibale.battery_charging", &v)) t.charging = (v == 1);
		if (read_sysctl_int("kern.annibale.battery_charger_action", &v)) t.chargerAction = v;
	}
	if (read_sysctl_int("kern.annibale.battery_only", &v)) {
		t.batteryOnlyValid = YES;
		t.batteryOnly = (v != 0);
	}
	if (read_sysctl_int("kern.annibale.fb_overlay", &v)) t.fbOverlay = v;
	if (read_sysctl_int("kern.annibale.fb_still", &v)) t.fbStill = v;

	t.chargerStateText = read_sysctl_string("kern.annibale.charger_state");
	t.backlightCapText = read_sysctl_string("kern.annibale.bl_nits_cap");
	t.activeBootargs = read_sysctl_string("kern.bootargs");
	t.usbcStateText = read_sysctl_string("kern.annibale.usbc_state");
	struct ann_usbc_state usbcSt;
	ann_usbc_parse_state(t.usbcStateText.UTF8String, &usbcSt);
	t.usbcState = usbcSt;
	return t;
}

/* Executes one request line against annibale-settingsd on _ioQueue. */
+ (nullable NSString *)request:(NSString *)command timeout:(int)seconds errorOut:(NSString * _Nullable * _Nullable)errOut
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		if (errOut != NULL) *errOut = [NSString stringWithFormat:NSLocalizedString(@"套接字创建失败 (%d)", nil), errno];
		return nil;
	}
	int noPipe = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, sizeof(noPipe));
	struct timeval tv_rcv = { .tv_sec = seconds, .tv_usec = 0 };
	struct timeval tv_snd = { .tv_sec = 2, .tv_usec = 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv_rcv, sizeof(tv_rcv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv_snd, sizeof(tv_snd));

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ANN_SETTINGS_SOCK_DEFAULT);
	addr.sun_len = (unsigned char)sizeof(addr);

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		int e = errno;
		close(fd);
		if (errOut != NULL) *errOut = [NSString stringWithFormat:NSLocalizedString(@"未连接到控制服务 (%d)", nil), e];
		return nil;
	}

	NSString *wire = [command stringByAppendingString:@"\n"];
	const char *bytes = wire.UTF8String;
	size_t len = bytes != NULL ? strlen(bytes) : 0;
	size_t off = 0;
	while (off < len) {
		ssize_t w = write(fd, bytes + off, len - off);
		if (w <= 0) {
			int e = errno;
			close(fd);
			if (errOut != NULL) *errOut = [NSString stringWithFormat:NSLocalizedString(@"发送失败 (%d)", nil), e];
			return nil;
		}
		off += (size_t)w;
	}

	NSMutableData *buf = [NSMutableData dataWithCapacity:1024];
	char chunk[512];
	for (;;) {
		ssize_t r = read(fd, chunk, sizeof(chunk));
		if (r < 0) {
			if (errno == EINTR) continue;
			int e = errno;
			close(fd);
			if (errOut != NULL) *errOut = [NSString stringWithFormat:NSLocalizedString(@"读取响应失败 (%d)", nil), e];
			return nil;
		}
		if (r == 0) {
			break;
		}
		[buf appendBytes:chunk length:(NSUInteger)r];
		if (buf.length >= 49152) {
			break;
		}
	}
	close(fd);
	NSString *resp = [[NSString alloc] initWithData:buf encoding:NSUTF8StringEncoding];
	return resp ?: @"";
}

- (nullable NSString *)sendCommandLocked:(NSString *)command errorOut:(NSString * _Nullable * _Nullable)errOut
{
	NSString *reply = [AnnibaleSettingsClient request:command timeout:5 errorOut:errOut];
	_daemonConnected = reply.length != 0;
	return reply;
}

- (void)syncBootargsLocked
{
	char ba[ANN_BOOTARGS_MAX_LEN + 1];
	if (ann_settings_build_bootargs(&_state, ba, sizeof(ba)) >= 0) {
		_stagedBootargs = [NSString stringWithUTF8String:ba] ?: @"";
	} else {
		_stagedBootargs = @"";
	}
}

- (BOOL)fetchAllLocked
{
	NSString *err = nil;
	NSString *resp = [self sendCommandLocked:@"GET_ALL" errorOut:&err];
	if (resp == nil) {
		/* Cold-boot grace retry while annibale-settingsd finishes binding its socket. */
		usleep(200000);
		err = nil;
		resp = [self sendCommandLocked:@"GET_ALL" errorOut:&err];
	}
	if ([resp hasPrefix:@"OK\n"] && [resp hasSuffix:@"\nEND\n"]) {
		memset(self->_available, 0, sizeof(self->_available));
		struct ann_settings_state fresh;
		ann_settings_init_defaults(&fresh);
		NSString *bootargs = @"";
		NSArray<NSString *> *lines = [resp componentsSeparatedByString:@"\n"];
		for (NSString *line in lines) {
			if ([line hasPrefix:@"SET "]) {
				NSString *body = [line substringFromIndex:4];
				NSRange eq = [body rangeOfString:@"="];
				if (eq.location != NSNotFound) {
					NSString *k = [body substringToIndex:eq.location];
					NSString *vs = [body substringFromIndex:eq.location + 1];
					const struct ann_setting_desc *d = ann_settings_find(k.UTF8String);
					int32_t val = 0;
					if (d != NULL && ann_parse_int32(vs.UTF8String, &val) &&
					    ann_setting_value_valid(d, val)) {
						fresh.values[d->id] = val;
						self->_available[d->id] = YES;
					}
				}
			} else if ([line hasPrefix:@"BOOTARGS "]) {
				bootargs = [line substringFromIndex:9];
			}
		}
		self->_state = fresh;
		self->_stagedBootargs = bootargs;
		self->_catalogSynced = YES;
		self->_daemonConnected = YES;
		self->_lastError = nil;
		return YES;
	}
	/* Fallback: read persisted plist & live sysctls in read-only mode. */
	memset(self->_available, 0, sizeof(self->_available));
	self->_catalogSynced = NO;
	self->_daemonConnected = NO;
	(void)ann_settings_load_plist(ANN_SETTINGS_PLIST_DEFAULT, &self->_state);
	for (size_t i = 0; i < ANN_SET_COUNT; i++) {
		const struct ann_setting_desc *d = ann_settings_desc((enum ann_setting_id)i);
		if (d != NULL && d->delivery == ANN_DELIV_SYSCTL_INT && d->target_name != NULL) {
			int32_t live = 0;
			if (read_sysctl_int(d->target_name, &live) && ann_setting_value_valid(d, live)) {
				self->_state.values[i] = live;
			}
		}
	}
	[self syncBootargsLocked];
	self->_lastError = err ?: NSLocalizedString(@"控制服务返回异常响应", nil);
	return NO;
}

- (void)refreshAllWithCompletion:(void (^)(BOOL connected))completion
{
	dispatch_async(_ioQueue, ^{
		BOOL conn = [self fetchAllLocked];
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(conn);
			});
		}
	});
}

- (void)setSettingID:(enum ann_setting_id)settingID
               value:(int32_t)value
          completion:(AnnibaleActionCompletion)completion
{
	const struct ann_setting_desc *desc = ann_settings_desc(settingID);
	if (desc == NULL) {
		if (completion != nil) {
			completion(NO, NO, NO, NSLocalizedString(@"无效配置项", nil));
		}
		return;
	}
	NSString *cmd = [NSString stringWithFormat:@"SET %s %d", desc->key, value];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		int applied = 0, reboot = 0, rc = 0;
		if (ok) {
			const char *cstr = resp.UTF8String;
			(void)parse_kv_int(cstr, "applied=", &applied);
			(void)parse_kv_int(cstr, "reboot=", &reboot);
			(void)parse_kv_int(cstr, "rc=", &rc);
			(void)ann_settings_set_value(&self->_state, settingID, value);
			if (desc->delivery == ANN_DELIV_BOOT_ARG) {
				self->_bootargsEditedInSession = YES;
			}
			[self syncBootargsLocked];
			self->_lastError = nil;
		} else {
			self->_lastError = err ?: resp;
		}
		NSString *msg = ok ? nil : (self->_lastError ?: NSLocalizedString(@"写入失败", nil));
		if (ok && !applied && !reboot && (rc == ENOENT || rc == ENOTSUP || rc == EOPNOTSUPP)) {
			msg = NSLocalizedString(@"已保存配置，当前内核版本暂不支持即时生效", nil);
		} else if (ok && !applied && rc != 0) {
			ok = NO;
			msg = [NSString stringWithFormat:NSLocalizedString(@"内核应用失败 (%d)", nil), rc];
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, applied != 0, reboot != 0, msg);
			});
		}
	});
}

- (void)setIsland:(struct ann_island_rect)rect
       completion:(AnnibaleActionCompletion)completion
{
	ann_island_rect_normalize(&rect);
	NSString *cmd = [NSString stringWithFormat:@"SET_ISLAND %d %d %d %d %d %d",
	    rect.enabled, rect.x, rect.y, rect.w, rect.h, rect.r];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		int applied = 0, rc = 0;
		if (ok) {
			const char *cstr = resp.UTF8String;
			(void)parse_kv_int(cstr, "applied=", &applied);
			(void)parse_kv_int(cstr, "rc=", &rc);
			(void)ann_settings_set_island(&self->_state, &rect);
			self->_lastError = nil;
		} else {
			self->_lastError = err ?: resp;
		}
		NSString *msg = ok ? nil : (self->_lastError ?: NSLocalizedString(@"更新遮罩失败", nil));
		if (ok && !applied && (rc == ENOENT || rc == ENOTSUP || rc == EOPNOTSUPP)) {
			msg = NSLocalizedString(@"已保存坐标，升级支持运行时岛遮罩的内核后立即生效", nil);
		} else if (ok && !applied && rc != 0) {
			ok = NO;
			msg = [NSString stringWithFormat:NSLocalizedString(@"遮罩应用失败 (%d)", nil), rc];
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, applied != 0, NO, msg);
			});
		}
	});
}

- (void)setFOD:(struct ann_fod_config)cfg
    completion:(AnnibaleActionCompletion)completion
{
	NSString *cmd = [NSString stringWithFormat:@"SET_FOD %u %u %u %u",
	    cfg.style, cfg.scale_pct, cfg.opacity_pct, cfg.color_preset];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		int applied = 0;
		if (ok) {
			(void)parse_kv_int(resp.UTF8String, "applied=", &applied);
			(void)ann_settings_set_fod(&self->_state, &cfg);
			self->_lastError = nil;
		} else {
			self->_lastError = err ?: resp;
		}
		NSString *msg = ok ? nil : (self->_lastError ?: NSLocalizedString(@"更新样式失败", nil));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, applied != 0, NO, msg);
			});
		}
	});
}

- (void)resetGroup:(enum ann_setting_group)group completion:(AnnibaleActionCompletion)completion
{
	if (group >= ANN_GROUP_COUNT || ann_group_name(group) == NULL) {
		if (completion) completion(NO, NO, NO, NSLocalizedString(@"无效分组", nil));
		return;
	}
	[self resetSettings:group completion:completion];
}

- (void)resetAllWithCompletion:(AnnibaleActionCompletion)completion
{
	[self resetSettings:ANN_GROUP_COUNT completion:completion];
}

- (void)resetSettings:(enum ann_setting_group)group completion:(AnnibaleActionCompletion)completion
{
	BOOL all = group == ANN_GROUP_COUNT;
	NSString *cmd = all ? @"RESET_ALL" : [NSString stringWithFormat:@"RESET_GROUP %s", ann_group_name(group)];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = [resp hasPrefix:@"OK "];
		NSString *msg = nil;
		int skipped = 0, rollbackErrors = 0;
		if (ok) {
			BOOL hadStaged = self->_stagedBootargs.length > 0;
			if (all) ann_settings_init_defaults(&self->_state);
			else ann_settings_reset_group(&self->_state, group);
			[self syncBootargsLocked];
			if (hadStaged && ann_group_has_bootargs(group)) self->_bootargsEditedInSession = YES;
			if (parse_kv_int(resp.UTF8String, "skipped=", &skipped) && skipped > 0) {
				msg = NSLocalizedString(@"默认设置已保存。当前固件不支持的选项已跳过。", nil);
			}
			self->_lastError = nil;
		} else {
			if (resp && parse_kv_int(resp.UTF8String, "rollback_errors=", &rollbackErrors) && rollbackErrors) {
				msg = NSLocalizedString(@"未保存默认设置。部分运行时选项无法恢复，请重启后核对。", nil);
			} else {
				msg = err ?: NSLocalizedString(@"未能恢复默认设置，已保留原配置。", nil);
			}
			self->_lastError = msg;
		}
		if (completion) dispatch_async(dispatch_get_main_queue(), ^{
			completion(ok, ok && !skipped, NO, msg);
		});
	});
}

- (void)exportDiagnosticWithCompletion:(AnnibaleDiagCompletion)completion
{
	dispatch_async(_ioQueue, ^{
		AnnibaleDiagExportResult *res = [[AnnibaleDiagExportResult alloc] init];
		res.path = @"";
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"EXPORT_DIAG" errorOut:&err];
		if (resp != nil && [resp hasPrefix:@"OK "]) {
			const char *cstr = resp.UTF8String;
			const char *p = strstr(cstr, "path=");
			if (p != NULL) {
				p += 5;
				const char *end = strpbrk(p, " \r\n");
				size_t plen = (end != NULL) ? (size_t)(end - p) : strlen(p);
				res.path = [[NSString alloc] initWithBytes:p length:plen encoding:NSUTF8StringEncoding] ?: @"";
			}
			int bytes = 0, red = 0, mac = 0, ip = 0, sec = 0, pred = 0, tel = 0, trunc = 0;
			(void)parse_kv_int(cstr, "bytes=", &bytes);
			(void)parse_kv_int(cstr, "redacted=", &red);
			(void)parse_kv_int(cstr, "mac=", &mac);
			(void)parse_kv_int(cstr, "ip=", &ip);
			(void)parse_kv_int(cstr, "secret=", &sec);
			(void)parse_kv_int(cstr, "path_red=", &pred);
			(void)parse_kv_int(cstr, "telecom=", &tel);
			(void)parse_kv_int(cstr, "truncated=", &trunc);
			res.bytes = (bytes > 0) ? (NSUInteger)bytes : 0;
			res.redactedTotal = (red > 0) ? (uint32_t)red : 0;
			res.redactedMac = (mac > 0) ? (uint32_t)mac : 0;
			res.redactedIp = (ip > 0) ? (uint32_t)ip : 0;
			res.redactedSecret = (sec > 0) ? (uint32_t)sec : 0;
			res.redactedPath = (pred > 0) ? (uint32_t)pred : 0;
			res.redactedTelecom = (tel > 0) ? (uint32_t)tel : 0;
			res.truncated = (trunc != 0);
			if (res.path.length > 0) {
				NSError *readErr = nil;
				res.content = [NSString stringWithContentsOfFile:res.path
				                                        encoding:NSUTF8StringEncoding
				                                           error:&readErr];
				if (res.content == nil && readErr != nil) {
					res.errorMessage = readErr.localizedDescription;
				}
			}
			res.ok = (res.content != nil);
			if (!res.ok && res.errorMessage == nil) {
				res.errorMessage = NSLocalizedString(@"无法读取脱敏诊断文件", nil);
			}
			self->_lastError = res.ok ? nil : res.errorMessage;
		} else {
			res.ok = NO;
			res.errorMessage = err ?: (resp ?: NSLocalizedString(@"导出诊断报告失败", nil));
			self->_lastError = res.errorMessage;
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(res);
			});
		}
	});
}

- (BOOL)parseExtendedStateLocked:(NSString *)resp
{
	if (resp == nil || ![resp hasPrefix:@"OK\n"]) {
		return NO;
	}
	AnnibaleSafeModeState *sm = [[AnnibaleSafeModeState alloc] init];
	AnnibaleJBState *jb = [[AnnibaleJBState alloc] init];
	for (NSString *line in [resp componentsSeparatedByString:@"\n"]) {
		NSRange eq = [line rangeOfString:@"="];
		if (eq.location == NSNotFound) {
			continue;
		}
		NSString *k = [line substringToIndex:eq.location];
		NSString *v = [line substringFromIndex:eq.location + 1];
		if ([k isEqualToString:@"safemode_active"]) sm.active = (v.intValue != 0);
		else if ([k isEqualToString:@"safemode_boot"]) sm.bootSafeMode = (v.intValue != 0);
		else if ([k isEqualToString:@"safemode_gfx"]) sm.bootSafeGfx = (v.intValue != 0);
		else if ([k isEqualToString:@"safemode_crash"]) sm.crashSafeMode = (v.intValue != 0);
		else if ([k isEqualToString:@"safemode_crashes"]) sm.crashCount = (uint32_t)MAX(0, v.intValue);
		else if ([k isEqualToString:@"safemode_culprit"]) sm.culprit = v;
		else if ([k isEqualToString:@"safemode_candidates"]) sm.candidates = v;
		else if ([k isEqualToString:@"jb_enabled"]) jb.jbEnabled = (v.intValue != 0);
		else if ([k isEqualToString:@"jb_present"]) jb.jbPresent = (v.intValue != 0);
		else if ([k isEqualToString:@"jb_linked"]) jb.jbLinked = (v.intValue != 0);
		else if ([k isEqualToString:@"jb_conflict"]) jb.prefixInUse = (v.intValue != 0);
		else if ([k isEqualToString:@"jb_directory"] && v.length == 1 && v.intValue >= 1 && v.intValue <= 3)
			jb.directory = (AnnibaleJBDirectory)v.intValue;
		else if ([k isEqualToString:@"jb_layout"]) jb.layout = v.integerValue;
		else if ([k isEqualToString:@"irisin_installer"]) jb.irisinInstaller = [v isEqualToString:@"1"];
		else if ([k isEqualToString:@"jb_installer"]) jb.installerAvailable = (v.intValue != 0);
		else if ([k isEqualToString:@"injector_installed"]) jb.injectorInstalled = (v.intValue != 0);
		else if ([k isEqualToString:@"tweaks_enabled"]) jb.tweaksEnabled = (v.intValue != 0);
		else if ([k isEqualToString:@"tweaks_effective"]) jb.tweaksEffective = (v.intValue != 0);
		else if ([k isEqualToString:@"tweak_count"]) jb.tweakCount = (uint32_t)MAX(0, v.intValue);
	}
	_safeModeState = sm;
	_jbState = jb;
	return YES;
}

- (void)refreshExtendedStateWithCompletion:(void (^)(BOOL ok))completion
{
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"GET_STATE" errorOut:&err];
		BOOL ok = [self parseExtendedStateLocked:resp];
		if (ok && !self->_catalogSynced) {
			(void)[self fetchAllLocked];
		}
		if (!ok) {
			/* Fallback: inspect kern.bootargs locally for boot safe mode. */
			NSString *ba = read_sysctl_string("kern.bootargs");
			NSString *padded = [NSString stringWithFormat:@" %@ ", ba];
			BOOL bootSm = ([padded rangeOfString:@" annibale_safemode=1 "].location != NSNotFound);
			BOOL bootGfx = ([padded rangeOfString:@" annibale_safe_gfx=1 "].location != NSNotFound);
			self->_safeModeState.bootSafeMode = bootSm;
			self->_safeModeState.bootSafeGfx = bootGfx;
			self->_safeModeState.active = bootSm || self->_safeModeState.crashSafeMode;
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok);
			});
		}
	});
}

- (void)setSafeModeLevel:(int)level completion:(AnnibaleActionCompletion)completion
{
	NSString *cmd = [NSString stringWithFormat:@"SET_SAFEMODE %d", level];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		NSString *msg = ok ? nil : (err ?: (resp ?: NSLocalizedString(@"写入安全模式标记失败", nil)));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, level > 0, msg);
			});
		}
	});
}

- (void)clearSafeModeWithCompletion:(AnnibaleActionCompletion)completion
{
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"CLEAR_SAFEMODE" errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		if (ok) {
			(void)[self parseExtendedStateLocked:[self sendCommandLocked:@"GET_STATE" errorOut:nil]];
		}
		NSString *msg = ok ? nil : (err ?: (resp ?: NSLocalizedString(@"清除安全模式状态失败", nil)));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

- (void)setJBEnabled:(BOOL)enabled completion:(AnnibaleActionCompletion)completion
{
	NSString *cmd = [NSString stringWithFormat:@"SET_JB %d", enabled ? 1 : 0];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		if (ok) {
			(void)[self parseExtendedStateLocked:[self sendCommandLocked:@"GET_STATE" errorOut:nil]];
		}
		NSString *msg = nil;
		if (!ok) {
			if ([resp containsString:@"jb_missing"]) msg = NSLocalizedString(@"尚未安装无根环境，开关保持关闭。", nil);
			else if ([resp containsString:@"safemode_active"]) msg = NSLocalizedString(@"请在正常启动后开启无根环境。", nil);
			else if ([resp containsString:@"jb_conflict"]) msg = NSLocalizedString(@"目标位置已有内容，原有文件已保留。请刷新后查看目录状态。", nil);
			else msg = err ?: NSLocalizedString(@"切换无根环境失败", nil);
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

- (void)setTweaksEnabled:(BOOL)enabled completion:(AnnibaleActionCompletion)completion
{
	NSString *cmd = [NSString stringWithFormat:@"SET_TWEAKS %d", enabled ? 1 : 0];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		if (ok) {
			(void)[self parseExtendedStateLocked:[self sendCommandLocked:@"GET_STATE" errorOut:nil]];
		}
		NSString *msg = nil;
		if (!ok) {
			if ([resp containsString:@"safemode_active"]) {
				msg = NSLocalizedString(@"请先退出安全模式。", nil);
			} else if (resp != nil && [resp rangeOfString:@"jb_not_enabled"].location != NSNotFound) {
				msg = NSLocalizedString(@"请先开启无根环境 (/var/jb)", nil);
			} else if (resp != nil && [resp rangeOfString:@"injector_missing"].location != NSNotFound) {
				msg = NSLocalizedString(@"未检测到 ElleKit 挂钩库 (/var/jb/usr/lib/libellekit.dylib)", nil);
			} else {
				msg = err ?: (resp ?: NSLocalizedString(@"切换插件注入失败", nil));
			}
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

- (void)managePackages:(NSString *)command completion:(AnnibaleActionCompletion)completion
{
	// Keep the settings queue free while the service validates and expands the selected packages.
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		NSString *err = nil;
		NSString *resp = [AnnibaleSettingsClient request:command timeout:([command isEqual:@"INSTALL_OWNGOAL"] ? 960 : 300) errorOut:&err];
		BOOL ok = [resp hasPrefix:@"OK "];
		NSString *msg = nil;
		if (!ok) {
			if ([resp containsString:@"package_busy"]) msg = NSLocalizedString(@"另一项维护操作正在进行，请稍后重试。", nil);
			else if ([resp containsString:@"directory_busy"]) msg = NSLocalizedString(@"目录正在使用或位置已变化。请刷新后确认目录状态。", nil);
			else if ([resp containsString:@"directory_failed"]) msg = NSLocalizedString(@"未能移动旧目录。请刷新后检查原目录和备份的状态。", nil);
			else if ([resp containsString:@"safemode_active"]) msg = NSLocalizedString(@"请在正常启动后重试。", nil);
			else if ([resp containsString:@"permission_denied"]) msg = NSLocalizedString(@"控制服务无法确认请求来自本应用。", nil);
			else if ([resp containsString:@"package_activation_failed"]) msg = NSLocalizedString(@"文件已安装，开启失败。请检查目录状态。", nil);
			else if ([resp containsString:@"stage=10"]) msg = NSLocalizedString(@"可用空间不足，请腾出空间后重试。", nil);
			else if ([resp containsString:@"stage=11"] || [resp containsString:@"jb_conflict"]) msg = NSLocalizedString(@"目标目录已被占用，原有内容已保留。", nil);
			else if ([resp containsString:@"stage=12"]) msg = NSLocalizedString(@"下载文件未通过校验，请重新下载。", nil);
			else if ([resp containsString:@"stage=13"]) msg = NSLocalizedString(@"软件包的用户数据库初始化失败。", nil);
			else if ([resp containsString:@"stage=14"]) msg = NSLocalizedString(@"软件包管理器注册失败，请检查应用安装服务。", nil);
			else if ([resp containsString:@"unknown_command"]) msg = NSLocalizedString(@"请更新固件后再使用此功能。", nil);
			else if ([command isEqual:@"INSTALL_OWNGOAL"]) msg = err ?: NSLocalizedString(@"基础包安装未完成，请检查软件源和可用空间。", nil);
			else if ([command hasPrefix:@"INSTALL_"]) msg = err ?: NSLocalizedString(@"安装未完成，请检查可用空间和固件版本。", nil);
			else if ([command isEqualToString:@"WIPE_JB"]) msg = err ?: NSLocalizedString(@"清除未完成，请检查应用和目录状态。", nil);
			else msg = err ?: NSLocalizedString(@"未能确认目录操作结果，请刷新后查看。", nil);
		}
		[self refreshExtendedStateWithCompletion:^(__unused BOOL refreshed) {
			if (completion != nil) completion(ok, ok, NO, msg);
		}];
	});
}

- (void)installIrisinRootless:(BOOL)rootless completion:(AnnibaleActionCompletion)completion
{
	[self managePackages:rootless ? @"INSTALL_IRISIN_ROOTLESS" : @"INSTALL_IRISIN_ROOTHIDE" completion:completion];
}

- (void)installOwnGoalWithCompletion:(AnnibaleActionCompletion)completion
{
	[self managePackages:@"INSTALL_OWNGOAL" completion:completion];
}

- (void)installJBWithCompletion:(AnnibaleActionCompletion)completion
{
	[self managePackages:@"INSTALL_JB" completion:completion];
}

- (void)wipeJBWithCompletion:(AnnibaleActionCompletion)completion
{
	[self managePackages:@"WIPE_JB" completion:completion];
}

- (void)archiveJBDirectoryWithCompletion:(AnnibaleActionCompletion)completion
{
	[self managePackages:@"ARCHIVE_JB" completion:completion];
}

- (void)restoreJBDirectoryWithCompletion:(AnnibaleActionCompletion)completion
{
	[self managePackages:@"RESTORE_JB" completion:completion];
}

- (void)fetchJBDaemonsWithCompletion:(AnnibaleJBDaemonListCompletion)completion
{
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"LIST_JB_DAEMONS" errorOut:&err];
		NSMutableArray<AnnibaleJBDaemonEntry *> *list = [NSMutableArray array];
		if (resp != nil && [resp hasPrefix:@"OK\n"]) {
			for (NSString *line in [resp componentsSeparatedByString:@"\n"]) {
				if (![line hasPrefix:@"DAEMON "]) continue;
				NSArray<NSString *> *parts = [line componentsSeparatedByString:@" "];
				if (parts.count < 6) continue;
				AnnibaleJBDaemonEntry *e = [[AnnibaleJBDaemonEntry alloc] init];
				e.label = parts[1];
				e.enabled = (parts[2].intValue != 0);
				e.running = (parts[3].intValue != 0);
				e.pid = (int32_t)parts[4].intValue;
				e.program = parts[5];
				[list addObject:e];
			}
			err = nil;
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(list, err);
			});
		}
	});
}

- (void)setJBDaemonLabel:(NSString *)label
                 enabled:(BOOL)enabled
              completion:(AnnibaleActionCompletion)completion
{
	NSString *cmd = [NSString stringWithFormat:@"SET_JB_DAEMON %@ %d", label ?: @"", enabled ? 1 : 0];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		NSString *msg = ok ? nil : (err ?: (resp ?: NSLocalizedString(@"更新后台服务状态失败", nil)));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

- (void)respringWithCompletion:(AnnibaleActionCompletion)completion
{
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"RESPRING" errorOut:&err];
		BOOL ok = (resp != nil && [resp hasPrefix:@"OK "]);
		NSString *msg = ok ? nil : (err ?: (resp ?: NSLocalizedString(@"重新载入主屏幕失败", nil)));
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, ok, NO, msg);
			});
		}
	});
}

- (void)fetchDeviceInfoWithCompletion:(AnnibaleDeviceInfoCompletion)completion
{
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"GET_DEVICE_INFO" errorOut:&err];
		AnnibaleDeviceInfo *info = [[AnnibaleDeviceInfo alloc] init];
		if (resp != nil && [resp hasPrefix:@"OK\n"]) {
			for (NSString *line in [resp componentsSeparatedByString:@"\n"]) {
				NSRange eq = [line rangeOfString:@"="];
				if (eq.location == NSNotFound) continue;
				NSString *k = [line substringToIndex:eq.location];
				NSString *v = [line substringFromIndex:eq.location + 1];
				if ([k isEqualToString:@"model"]) info.model = v;
				else if ([k isEqualToString:@"osversion"]) info.osVersion = v;
				else if ([k isEqualToString:@"kernel"]) info.kernelVersion = v;
				else if ([k isEqualToString:@"serial_masked"]) info.serialMasked = v;
				else if ([k isEqualToString:@"serial_raw"]) info.serialRaw = v;
			}
			err = nil;
		} else {
			info.model = read_sysctl_string("hw.model");
			info.osVersion = read_sysctl_string("kern.osversion");
			NSString *kv = read_sysctl_string("kern.version");
			NSRange nl = [kv rangeOfString:@"\n"];
			info.kernelVersion = (nl.location != NSNotFound) ? [kv substringToIndex:nl.location] : kv;
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(info, err);
			});
		}
	});
}

- (void)fetchCrashListWithCompletion:(AnnibaleCrashListCompletion)completion
{
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:@"LIST_CRASHES" errorOut:&err];
		NSMutableArray<AnnibaleCrashEntry *> *list = [NSMutableArray array];
		if (resp != nil && [resp hasPrefix:@"OK\n"]) {
			for (NSString *line in [resp componentsSeparatedByString:@"\n"]) {
				if (![line hasPrefix:@"CRASH "]) continue;
				NSArray<NSString *> *parts = [line componentsSeparatedByString:@" "];
				if (parts.count < 5) continue;
				AnnibaleCrashEntry *e = [[AnnibaleCrashEntry alloc] init];
				e.source = parts[1];
				e.sizeBytes = (uint64_t)strtoull(parts[2].UTF8String, NULL, 10);
				e.mtime = (int64_t)strtoll(parts[3].UTF8String, NULL, 10);
				e.name = parts[4];
				[list addObject:e];
			}
			err = nil;
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(list, err);
			});
		}
	});
}

- (void)fetchCrashPreviewForSource:(NSString *)source
                              name:(NSString *)name
                        completion:(AnnibaleCrashReadCompletion)completion
{
	NSString *cmd = [NSString stringWithFormat:@"READ_CRASH %@ %@", source ?: @"m", name ?: @""];
	dispatch_async(_ioQueue, ^{
		NSString *err = nil;
		NSString *resp = [self sendCommandLocked:cmd errorOut:&err];
		BOOL ok = NO;
		uint32_t red = 0;
		NSString *body = nil;
		if (resp != nil && [resp hasPrefix:@"OK "]) {
			NSRange nl = [resp rangeOfString:@"\n"];
			NSString *hdr = (nl.location != NSNotFound) ? [resp substringToIndex:nl.location] : resp;
			int r = 0;
			(void)parse_kv_int(hdr.UTF8String, "redacted=", &r);
			red = (r > 0) ? (uint32_t)r : 0;
			body = (nl.location != NSNotFound) ? [resp substringFromIndex:nl.location + 1] : @"";
			ok = YES;
			err = nil;
		} else {
			err = err ?: (resp ?: NSLocalizedString(@"无法读取崩溃报告", nil));
		}
		if (completion != nil) {
			dispatch_async(dispatch_get_main_queue(), ^{
				completion(ok, red, body, err);
			});
		}
	});
}

@end
