// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Core utilities, atomic file I/O, multi-IPv4 resilient DNS, and SecureTransport
// HTTPS client for annibale_anisetted.mm.

static volatile sig_atomic_t g_stop = 0;
static volatile uint64_t g_ani_tmp_seq = 0ULL;

static void
handle_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static int64_t
rw_ani_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	return (int64_t)time(NULL) * 1000LL;
}

static NSString *
rw_safe_nsstr(const char *s, NSString *fallback)
{
	if (s != NULL && s[0] != '\0') {
		NSString *ns = [NSString stringWithUTF8String:s];
		if (ns != nil) return ns;
	}
	return fallback != nil ? fallback : @"";
}

static std::string
rw_json_escape(const std::string &s)
{
	std::string out;
	out.reserve(s.size() + 8u);
	for (unsigned char c : s) {
		if (c == '"') out += "\\\"";
		else if (c == '\\') out += "\\\\";
		else if (c == '\n') out += "\\n";
		else if (c == '\r') out += "\\r";
		else if (c == '\t') out += "\\t";
		else if (c < 0x20u || c == 0x7fu) {
			char esc[8];
			snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
			out += esc;
		} else {
			out.push_back((char)c);
		}
	}
	return out;
}

static void
rw_set_socket_flags(int fd)
{
	if (fd < 0) return;
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

static std::string
iso_utc_now(void)
{
	time_t t = time(NULL);
	struct tm g;
	gmtime_r(&t, &g);
	char buf[32];
	strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &g);
	return std::string(buf);
}

static std::string
bytes_to_hex(const uint8_t *data, size_t len, bool upper)
{
	const char *hd = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	std::string out;
	out.reserve(len * 2u);
	for (size_t i = 0; i < len; i++) {
		out.push_back(hd[data[i] >> 4]);
		out.push_back(hd[data[i] & 0x0fu]);
	}
	return out;
}

static bool
hex_to_bytes(const char *hex, uint8_t *out, size_t want_len)
{
	if (!hex || strlen(hex) != want_len * 2u) {
		return false;
	}
	for (size_t i = 0; i < want_len; i++) {
		unsigned v = 0;
		char pair[3] = { hex[i * 2u], hex[i * 2u + 1u], '\0' };
		char *end = NULL;
		v = (unsigned)strtoul(pair, &end, 16);
		if (end != pair + 2) {
			return false;
		}
		out[i] = (uint8_t)v;
	}
	return true;
}

static bool
atomic_write_file(const std::string &path, const void *data, size_t len, mode_t mode)
{
	uint64_t seq = __atomic_fetch_add(&g_ani_tmp_seq, 1ULL, __ATOMIC_RELAXED) + 1ULL;
	char suffix[48];
	snprintf(suffix, sizeof(suffix), ".%ld.%llu.tmp", (long)getpid(), (unsigned long long)seq);
	std::string tmp = path + suffix;
	int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
	if (fd < 0) {
		return false;
	}
	const uint8_t *p = (const uint8_t *)data;
	size_t written = 0;
	while (written < len) {
		ssize_t n = write(fd, p + written, len - written);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			close(fd);
			unlink(tmp.c_str());
			return false;
		}
		written += (size_t)n;
	}
	bool ok = (fchmod(fd, mode) == 0 && fsync(fd) == 0);
	if (close(fd) != 0) ok = false;
	if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
		unlink(tmp.c_str());
		return false;
	}
	return true;
}

static bool
read_whole_file(const std::string &path, std::vector<uint8_t> &out, size_t max_bytes)
{
	int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		return false;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
		close(fd);
		return false;
	}
	out.resize((size_t)st.st_size);
	size_t got = 0;
	while (got < out.size()) {
		ssize_t n = read(fd, out.data() + got, out.size() - got);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) {
			close(fd);
			out.clear();
			return false;
		}
		got += (size_t)n;
	}
	close(fd);
	return true;
}

/* ============================================================================
 * Multi-IPv4 Resilient DNS + SecureTransport HTTPS Client (Apple Root CA G3)
 * ============================================================================ */

static void
push_unique_ip(std::vector<struct in_addr> &out, struct in_addr a)
{
	if (a.s_addr == 0u || a.s_addr == htonl(INADDR_LOOPBACK)) {
		return;
	}
	for (const auto &ex : out) {
		if (ex.s_addr == a.s_addr) {
			return;
		}
	}
	out.push_back(a);
}

static void
udp_dns_a_all(const char *server_ip, const char *host, std::vector<struct in_addr> &out)
{
	if (server_ip == NULL || host == NULL || host[0] == '\0' || strlen(host) > 200u) return;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return;
	rw_set_socket_flags(fd);
	struct timeval tv = { 2, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(53);
	if (inet_pton(AF_INET, server_ip, &sa.sin_addr) != 1) {
		close(fd);
		return;
	}

	uint8_t pkt[256];
	memset(pkt, 0, sizeof(pkt));
	uint16_t qid = (uint16_t)(arc4random() & 0xffffu);
	pkt[0] = (uint8_t)(qid >> 8);
	pkt[1] = (uint8_t)(qid & 0xffu);
	pkt[2] = 0x01;
	pkt[5] = 0x01;
	size_t pos = 12;
	const char *p = host;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		if (l == 0 || l > 63 || pos + 1u + l + 5u > sizeof(pkt)) {
			close(fd);
			return;
		}
		pkt[pos++] = (uint8_t)l;
		memcpy(pkt + pos, p, l);
		pos += l;
		if (!dot) break;
		p = dot + 1;
	}
	pkt[pos++] = 0;
	pkt[pos++] = 0; pkt[pos++] = 1;
	pkt[pos++] = 0; pkt[pos++] = 1;

	if (sendto(fd, pkt, pos, 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)pos) {
		close(fd);
		return;
	}
	int64_t dns_deadline = rw_ani_monotonic_ms() + 2000LL;
	ssize_t n = -1;
	uint8_t resp[512];
	while (!g_stop) {
		int64_t rem = dns_deadline - rw_ani_monotonic_ms();
		if (rem <= 0) break;
		int wait_ms = (rem < 250LL) ? (int)rem : 250;
		struct pollfd dpfd;
		dpfd.fd = fd;
		dpfd.events = POLLIN;
		dpfd.revents = 0;
		int pr = poll(&dpfd, 1, wait_ms);
		if (pr > 0 && (dpfd.revents & POLLIN) != 0) {
			n = recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL);
			break;
		}
		if (pr < 0 && errno != EINTR) break;
	}
	close(fd);
	if (n < 12 || resp[0] != pkt[0] || resp[1] != pkt[1] || (resp[2] & 0x80u) == 0u) return;

	size_t rlen_total = (size_t)n;
	uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
	uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
	size_t off = 12u;
	for (uint16_t q = 0u; q < qdcount; q++) {
		if (!rw_ani_skip_dns_name(resp, rlen_total, off, &off) || off + 4u > rlen_total) {
			return;
		}
		off += 4u;
	}
	for (uint16_t i = 0; i < ancount && off < rlen_total; i++) {
		if (!rw_ani_skip_dns_name(resp, rlen_total, off, &off)) break;
		if (off + 10u > rlen_total) break;
		uint16_t rtype = (uint16_t)((resp[off] << 8) | resp[off + 1]);
		uint16_t rlen = (uint16_t)((resp[off + 8] << 8) | resp[off + 9]);
		off += 10u;
		if (rlen > rlen_total - off) break;
		if (rtype == 1u && rlen == 4u) {
			struct in_addr a;
			memcpy(&a.s_addr, resp + off, 4);
			push_unique_ip(out, a);
		}
		off += rlen;
	}
}

typedef const void *(*rw_sc_create_t)(CFAllocatorRef, CFStringRef, void *, void *);
typedef CFPropertyListRef (*rw_sc_copy_t)(const void *, CFStringRef);

static pthread_once_t g_sc_once = PTHREAD_ONCE_INIT;
static rw_sc_create_t g_sc_create = NULL;
static rw_sc_copy_t g_sc_copy = NULL;

static void
rw_resolve_sc_once(void)
{
	void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY | RTLD_LOCAL);
	if (sc != NULL) {
		g_sc_create = (rw_sc_create_t)dlsym(sc, "SCDynamicStoreCreate");
		g_sc_copy = (rw_sc_copy_t)dlsym(sc, "SCDynamicStoreCopyValue");
	}
}

static std::vector<std::string>
discover_ipv4_dns_servers(void)
{
	std::vector<std::string> servers;
	auto add_v4 = [&](const char *s) {
		struct in_addr tmp;
		if (!s || inet_pton(AF_INET, s, &tmp) != 1) return;
		std::string ss(s);
		for (const auto &e : servers) if (e == ss) return;
		servers.push_back(ss);
	};

	(void)pthread_once(&g_sc_once, rw_resolve_sc_once);
	if (g_sc_create != NULL && g_sc_copy != NULL) {
		const void *store = g_sc_create(NULL, CFSTR("annibale_anisetted"), NULL, NULL);
		if (store) {
			CFPropertyListRef g4 = g_sc_copy(store, CFSTR("State:/Network/Global/IPv4"));
			if (g4 && CFGetTypeID(g4) == CFDictionaryGetTypeID()) {
				NSDictionary *d = (__bridge NSDictionary *)g4;
				NSString *router = d[@"Router"];
				if ([router isKindOfClass:[NSString class]]) add_v4(router.UTF8String);
			}
			if (g4) CFRelease(g4);

			CFPropertyListRef gd = g_sc_copy(store, CFSTR("State:/Network/Global/DNS"));
			if (gd && CFGetTypeID(gd) == CFDictionaryGetTypeID()) {
				NSDictionary *d = (__bridge NSDictionary *)gd;
				NSArray *addrs = d[@"ServerAddresses"];
				if ([addrs isKindOfClass:[NSArray class]]) {
					for (id item in addrs) {
						if ([item isKindOfClass:[NSString class]]) add_v4([(NSString *)item UTF8String]);
					}
				}
			}
			if (gd) CFRelease(gd);
			CFRelease(store);
		}
	}
	/* Multi-carrier / multi-edge public DNS supplements (mitigates dead ISP Apple edge IPs) */
	add_v4("223.5.5.5");
	add_v4("119.29.29.29");
	add_v4("1.1.1.1");
	return servers;
}

struct BadIpEntry {
	uint32_t addr;
	int64_t  until_ms;
};
static BadIpEntry g_bad_ips[16];
static pthread_mutex_t g_bad_ip_mu = PTHREAD_MUTEX_INITIALIZER;

static bool
is_bad_ip(struct in_addr a)
{
	int64_t now_ms = rw_ani_monotonic_ms();
	bool bad = false;
	pthread_mutex_lock(&g_bad_ip_mu);
	for (size_t i = 0; i < sizeof(g_bad_ips) / sizeof(g_bad_ips[0]); i++) {
		if (g_bad_ips[i].addr == a.s_addr && g_bad_ips[i].until_ms > now_ms) {
			bad = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_bad_ip_mu);
	return bad;
}

static void
mark_bad_ip(struct in_addr a)
{
	int64_t now_ms = rw_ani_monotonic_ms();
	pthread_mutex_lock(&g_bad_ip_mu);
	size_t slot = 0;
	int64_t oldest_until = INT64_MAX;
	bool found = false;
	for (size_t i = 0; i < sizeof(g_bad_ips) / sizeof(g_bad_ips[0]); i++) {
		if (g_bad_ips[i].addr == a.s_addr || g_bad_ips[i].until_ms <= now_ms) {
			slot = i;
			found = true;
			break;
		}
		if (g_bad_ips[i].until_ms < oldest_until) {
			oldest_until = g_bad_ips[i].until_ms;
			slot = i;
		}
	}
	(void)found;
	g_bad_ips[slot].addr = a.s_addr;
	g_bad_ips[slot].until_ms = now_ms + 600000LL;
	pthread_mutex_unlock(&g_bad_ip_mu);
}

static int
connect_nonblock_ms(struct in_addr addr, uint16_t port, int timeout_ms)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	rw_set_socket_flags(fd);
	int fl = fcntl(fd, F_GETFL, 0);
	if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
		close(fd);
		return -1;
	}
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	sin.sin_addr = addr;

	int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
	if (rc != 0 && errno != EINPROGRESS) {
		close(fd);
		return -1;
	}
	if (rc != 0) {
		int64_t deadline = rw_ani_monotonic_ms() + (int64_t)timeout_ms;
		for (;;) {
			if (g_stop) {
				close(fd);
				return -1;
			}
			int64_t rem = deadline - rw_ani_monotonic_ms();
			if (rem <= 0) {
				close(fd);
				return -1;
			}
			int slice = (rem < 250LL) ? (int)rem : 250;
			struct pollfd pfd;
			pfd.fd = fd;
			pfd.events = POLLOUT;
			pfd.revents = 0;
			int pr = poll(&pfd, 1, slice);
			if (pr < 0 && errno == EINTR) continue;
			if (pr == 0) continue;
			if (pr < 0) {
				close(fd);
				return -1;
			}
			break;
		}
		int so_err = 0;
		socklen_t elen = sizeof(so_err);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0 || so_err != 0) {
			close(fd);
			return -1;
		}
	}
	(void)fcntl(fd, F_SETFL, fl);
	struct timeval tv = { 10, 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	return fd;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static OSStatus
st_read(SSLConnectionRef conn, void *data, size_t *len)
{
	int fd = *(const int *)conn;
	size_t want = *len, got = 0;
	while (got < want) {
		ssize_t n = recv(fd, (uint8_t *)data + got, want - got, 0);
		if (n > 0) got += (size_t)n;
		else if (n == 0) { *len = got; return errSSLClosedGraceful; }
		else if (errno == EINTR) continue;
		else if (errno == EAGAIN || errno == EWOULDBLOCK) {
			*len = got;
			return got > 0 ? (OSStatus)noErr : (OSStatus)errSSLClosedAbort;
		}
		else { *len = got; return errSSLClosedAbort; }
	}
	*len = got;
	return noErr;
}

static OSStatus
st_write(SSLConnectionRef conn, const void *data, size_t *len)
{
	int fd = *(const int *)conn;
	size_t want = *len, sent = 0;
	while (sent < want) {
		ssize_t n = send(fd, (const uint8_t *)data + sent, want - sent, 0);
		if (n > 0) sent += (size_t)n;
		else if (n < 0 && errno == EINTR) continue;
		else { *len = sent; return errSSLClosedAbort; }
	}
	*len = sent;
	return noErr;
}

static NSData *
https_apple_ipv4(NSString *method, NSString *urlStr, NSDictionary *hdrs, NSData *body, long *statusOut)
{
	if (statusOut) *statusOut = 0;
	NSURL *u = [NSURL URLWithString:urlStr];
	NSString *host = u.host;
	if (!host.length) return nil;
	/* Strict Apple-only endpoint guard */
	if (![host.lowercaseString hasSuffix:@".apple.com"]) {
		fprintf(stderr, "[annibale_anisetted] REFUSE non-apple host: %s\n", host.UTF8String);
		return nil;
	}
	NSString *path = u.path.length ? u.path : @"/";
	if (u.query.length) path = [path stringByAppendingFormat:@"?%@", u.query];

	std::vector<struct in_addr> ips;
	auto servers = discover_ipv4_dns_servers();
	for (const auto &srv : servers) {
		if (g_stop) return nil;
		udp_dns_a_all(srv.c_str(), host.UTF8String, ips);
		size_t good = 0;
		for (const auto &ip : ips) {
			if (!is_bad_ip(ip)) good++;
		}
		if (good >= 2u) break;
	}
	if (g_stop) return nil;
	if (ips.empty()) {
		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host.UTF8String, "443", &hints, &res) == 0 && res) {
			for (struct addrinfo *p = res; p; p = p->ai_next) {
				push_unique_ip(ips, ((struct sockaddr_in *)p->ai_addr)->sin_addr);
			}
			freeaddrinfo(res);
		}
	}

	int fd = -1;
	SSLContextRef ssl = NULL;
	char ipbuf[64] = "";
	int tls_attempts = 0;
	for (int pass = 0; pass < 2 && ssl == NULL && !g_stop; pass++) {
		for (const auto &ip : ips) {
			if (g_stop || tls_attempts >= 4) break;
			bool bad = is_bad_ip(ip);
			if ((pass == 0 && bad) || (pass == 1 && !bad)) continue;
			inet_ntop(AF_INET, &ip, ipbuf, sizeof(ipbuf));
			int cand_fd = connect_nonblock_ms(ip, 443, 1800);
			if (cand_fd < 0) {
				if (pass == 0) mark_bad_ip(ip);
				continue;
			}
			tls_attempts++;
			SSLContextRef cand_ssl = SSLCreateContext(NULL, kSSLClientSide, kSSLStreamType);
			if (!cand_ssl) {
				close(cand_fd);
				continue;
			}
			fd = cand_fd;
			SSLSetIOFuncs(cand_ssl, st_read, st_write);
			SSLSetConnection(cand_ssl, &fd);
			SSLSetPeerDomainName(cand_ssl, host.UTF8String, strlen(host.UTF8String));
			OSStatus hs = SSLHandshake(cand_ssl);
			if (hs != noErr) {
				fprintf(stderr, "[annibale_anisetted] TLS handshake %s (%s) err=%d\n", host.UTF8String, ipbuf, (int)hs);
				CFRelease(cand_ssl);
				close(fd);
				fd = -1;
				if (pass == 0) mark_bad_ip(ip);
				continue;
			}
			ssl = cand_ssl;
			break;
		}
	}
	if (fd < 0 || ssl == NULL) {
		fprintf(stderr, "[annibale_anisetted] connect/TLS failed for %s (%zu candidates)\n", host.UTF8String, ips.size());
		return nil;
	}

	NSMutableString *req = [NSMutableString stringWithFormat:@"%@ %@ HTTP/1.1\r\nHost: %@\r\nConnection: close\r\n", method, path, host];
	for (NSString *k in hdrs) {
		[req appendFormat:@"%@: %@\r\n", k, hdrs[k]];
	}
	if (body) {
		[req appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
	}
	[req appendString:@"\r\n"];

	NSData *reqHdr = [req dataUsingEncoding:NSUTF8StringEncoding];
	size_t processed = 0;
	if (!reqHdr.length || SSLWrite(ssl, reqHdr.bytes, reqHdr.length, &processed) != noErr) {
		SSLClose(ssl); CFRelease(ssl); close(fd); return nil;
	}
	if (body.length > 0 && SSLWrite(ssl, body.bytes, body.length, &processed) != noErr) {
		SSLClose(ssl); CFRelease(ssl); close(fd); return nil;
	}

	NSMutableData *raw = [NSMutableData data];
	uint8_t buf[4096];
	int64_t read_deadline = rw_ani_monotonic_ms() + 20000LL;
	for (;;) {
		if (g_stop || rw_ani_monotonic_ms() >= read_deadline) {
			break;
		}
		size_t n = 0;
		OSStatus r = SSLRead(ssl, buf, sizeof(buf), &n);
		if (n > 0) {
			if (raw.length + n > 1048576u) break;
			[raw appendBytes:buf length:n];
		}
		if (r != noErr) {
			break;
		}
	}
	SSLClose(ssl);
	CFRelease(ssl);
	close(fd);

	const char *bytes = (const char *)raw.bytes;
	size_t len = raw.length;
	size_t hdr_end = 0u;
	if (!rw_ani_find_hdr_end(bytes, len, &hdr_end) || hdr_end < 4u) return nil;
	const char *sep = bytes + (hdr_end - 4u);
	long code = 0;
	if (!rw_ani_parse_http_status_line(bytes, (size_t)(sep - bytes), &code)) return nil;
	if (statusOut) *statusOut = code;
	NSString *hdrStr = [[NSString alloc] initWithBytes:bytes length:(size_t)(sep - bytes) encoding:NSISOLatin1StringEncoding];
	const uint8_t *bptr = (const uint8_t *)(sep + 4);
	size_t blen = len - hdr_end;
	if ([hdrStr.lowercaseString containsString:@"transfer-encoding: chunked"]) {
		std::vector<uint8_t> unchunked(blen > 0u ? blen : 1u);
		size_t out_len = 0u;
		if (!rw_ani_decode_chunked_bounds(bptr, blen, unchunked.data(), unchunked.size(), &out_len)) {
			return nil;
		}
		return [NSData dataWithBytes:unchunked.data() length:out_len];
	}
	return [NSData dataWithBytes:bptr length:blen];
}
#pragma clang diagnostic pop

/* ============================================================================
 * Pure-C11 FairPlay Auto-Decrypt & Auto-Enroll Validation Helpers
 * ============================================================================ */

#define RW_FPDEC_CRED_DIR_DEFAULT    "/private/var/hakios/fairplay"
#define RW_FPDEC_APPS_ROOT_DEFAULT   "/private/var/containers/Bundle/Application"
#define RW_FPDEC_BIN_DEFAULT         "/annibale/bin/annibale_fpdec"
#define RW_FPDEC_LDID_DEFAULT        "/var/jb/usr/bin/ldid"
#define RW_FPDEC_LOG_PATH_DEFAULT    "/var/log/annibale_fpdec.log"
#define RW_FPDEC_DEBOUNCE_MS         1500u
#define RW_FPDEC_MAX_DEBOUNCE_MS     10000u
#define RW_FPDEC_COOLDOWN_MS         3000u
#define RW_FPDEC_LOG_MAX_BYTES       65536u
#define RW_FPDEC_LOG_TAIL_KEEP_BYTES 32768u
#define RW_FPDEC_MAX_STDOUT_BYTES    32768u
#define RW_FPDEC_MODEL_V2_SIZE       4184u
#define RW_FPDEC_ARMED_MARKER_NAME   ".rw_fpdec_armed"
#define RW_FPDEC_REQ_PREFIX          ".rw_fpdec_req_"

typedef struct {
	bool pending;
	int64_t first_event_ms;
	int64_t last_event_ms;
	int64_t last_scan_done_ms;
	bool has_scanned;
} rw_fpdec_debounce_t;

static inline void
rw_fpdec_debounce_init(rw_fpdec_debounce_t *d)
{
	if (d == NULL) return;
	d->pending = false;
	d->first_event_ms = 0;
	d->last_event_ms = 0;
	d->last_scan_done_ms = 0;
	d->has_scanned = false;
}

static inline void
rw_fpdec_debounce_on_event(rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL) return;
	if (!d->pending || now_ms < d->first_event_ms) {
		d->pending = true;
		d->first_event_ms = now_ms;
	}
	d->last_event_ms = now_ms;
}

static inline void
rw_fpdec_debounce_on_scan_done(rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL) return;
	d->pending = false;
	d->first_event_ms = 0;
	d->last_event_ms = 0;
	d->last_scan_done_ms = now_ms;
	d->has_scanned = true;
}

static inline int64_t
rw_fpdec_debounce_next_timeout_ms(const rw_fpdec_debounce_t *d, int64_t now_ms)
{
	if (d == NULL || !d->pending) return -1;
	if (now_ms < 0 || d->first_event_ms < 0 || d->last_event_ms < 0) return 0;
	if (now_ms < d->last_event_ms || now_ms < d->first_event_ms) return 0;
	int64_t quiet_elapsed = now_ms - d->last_event_ms;
	int64_t quiet_rem = (quiet_elapsed >= (int64_t)RW_FPDEC_DEBOUNCE_MS)
	    ? 0 : ((int64_t)RW_FPDEC_DEBOUNCE_MS - quiet_elapsed);
	int64_t max_elapsed = now_ms - d->first_event_ms;
	int64_t max_rem = (max_elapsed >= (int64_t)RW_FPDEC_MAX_DEBOUNCE_MS)
	    ? 0 : ((int64_t)RW_FPDEC_MAX_DEBOUNCE_MS - max_elapsed);
	int64_t rem = (quiet_rem < max_rem) ? quiet_rem : max_rem;
	if (d->has_scanned && d->last_scan_done_ms >= 0 && now_ms >= d->last_scan_done_ms) {
		int64_t cool_elapsed = now_ms - d->last_scan_done_ms;
		int64_t cool_rem = (cool_elapsed >= (int64_t)RW_FPDEC_COOLDOWN_MS)
		    ? 0 : ((int64_t)RW_FPDEC_COOLDOWN_MS - cool_elapsed);
		if (cool_rem > rem) rem = cool_rem;
	}
	return rem;
}

static inline size_t
rw_fpdec_log_tail_offset(const uint8_t *buf, size_t len, size_t keep_max)
{
	if (buf == NULL || len == 0u || keep_max == 0u) return len;
	if (len <= keep_max) return 0u;
	size_t start = len - keep_max;
	for (size_t i = start; i < len; i++) {
		if (buf[i] == '\n') return i + 1u;
	}
	return start;
}

static inline bool
rw_fpdec_ends_with_ci(const char *s, const char *suf)
{
	if (s == NULL || suf == NULL) return false;
	size_t sl = strlen(s);
	size_t fl = strlen(suf);
	if (sl < fl) return false;
	for (size_t i = 0u; i < fl; i++) {
		int a = rw_ascii_tolower((unsigned char)s[sl - fl + i]);
		int b = rw_ascii_tolower((unsigned char)suf[i]);
		if (a != b) return false;
	}
	return true;
}

static inline bool
rw_fpdec_is_cred_filename(const char *name)
{
	if (name == NULL || name[0] == '\0' || name[0] == '.') return false;
	if (rw_fpdec_ends_with_ci(name, ".tmp")) return false;
	return rw_fpdec_ends_with_ci(name, ".cred") ||
	       rw_fpdec_ends_with_ci(name, ".bin") ||
	       rw_fpdec_ends_with_ci(name, ".hex") ||
	       rw_fpdec_ends_with_ci(name, ".fpsenr2") ||
	       rw_fpdec_ends_with_ci(name, ".fpsenr1") ||
	       rw_fpdec_ends_with_ci(name, ".model");
}

static inline bool
rw_fpdec_is_hex_char(int c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline bool
rw_fpdec_extract_selector_from_filename(const char *name, char out[18])
{
	if (out != NULL) out[0] = '\0';
	if (name == NULL || out == NULL || strlen(name) < 17u) return false;
	if (name[8] != '_' && name[8] != ':') return false;
	if (name[17] != '\0' && name[17] != '.') return false;
	for (size_t i = 0u; i < 17u; i++) {
		if (i == 8u) {
			out[i] = ':';
			continue;
		}
		int c = (unsigned char)name[i];
		if (!rw_fpdec_is_hex_char(c)) {
			out[0] = '\0';
			return false;
		}
		if (c >= 'A' && c <= 'F') c += ('a' - 'A');
		out[i] = (char)c;
	}
	out[17] = '\0';
	return true;
}

static inline bool
rw_fpdec_extract_fpsenr2_selector(const uint8_t *hdr56, size_t file_size, char out[18])
{
	if (out != NULL) out[0] = '\0';
	if (hdr56 == NULL || out == NULL || file_size != RW_FPDEC_MODEL_V2_SIZE) return false;
	if (memcmp(hdr56, "FPSENR2\0", 8u) != 0) return false;
	uint32_t ver = (uint32_t)hdr56[8] | ((uint32_t)hdr56[9] << 8) |
	               ((uint32_t)hdr56[10] << 16) | ((uint32_t)hdr56[11] << 24);
	uint32_t sz  = (uint32_t)hdr56[12] | ((uint32_t)hdr56[13] << 8) |
	               ((uint32_t)hdr56[14] << 16) | ((uint32_t)hdr56[15] << 24);
	if (ver != 2u || sz != RW_FPDEC_MODEL_V2_SIZE) return false;
	uint32_t uid = (uint32_t)hdr56[48] | ((uint32_t)hdr56[49] << 8) |
	               ((uint32_t)hdr56[50] << 16) | ((uint32_t)hdr56[51] << 24);
	uint32_t kid = (uint32_t)hdr56[52] | ((uint32_t)hdr56[53] << 8) |
	               ((uint32_t)hdr56[54] << 16) | ((uint32_t)hdr56[55] << 24);
	snprintf(out, 18u, "%08x:%08x", uid, kid);
	return true;
}

static inline bool
rw_fpdec_should_spawn_scan(size_t cred_count, bool bin_present)
{
	return cred_count > 0u && bin_present;
}

static inline bool
rw_fpdec_extract_json_u64_field(const char *json, const char *key, uint64_t *out)
{
	if (out != NULL) *out = 0ULL;
	if (json == NULL || key == NULL || out == NULL) return false;
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\":", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return false;
	const char *p = strstr(json, pat);
	if (p == NULL) return false;
	p += (size_t)pn;
	while (*p == ' ' || *p == '\t') p++;
	if (*p < '0' || *p > '9') return false;
	uint64_t val = 0ULL;
	while (*p >= '0' && *p <= '9') {
		uint64_t d = (uint64_t)(*p - '0');
		if (val > (UINT64_MAX - d) / 10ULL) return false;
		val = val * 10ULL + d;
		p++;
	}
	*out = val;
	return true;
}

static inline bool
rw_fpdec_sanitize_scan_summary(const char *raw, size_t raw_len, char *out, size_t cap)
{
	if (out == NULL || cap < 32u) return false;
	if (raw == NULL || raw_len < 2u) {
		snprintf(out, cap, "{\"status\":\"unavailable\"}");
		return false;
	}
	size_t s = 0u;
	size_t e = raw_len;
	while (s < e && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) s++;
	while (e > s && (raw[e - 1u] == ' ' || raw[e - 1u] == '\t' || raw[e - 1u] == '\r' || raw[e - 1u] == '\n')) e--;
	size_t n = e - s;
	if (n < 2u || n + 1u > cap || raw[s] != '{' || raw[e - 1u] != '}') {
		snprintf(out, cap, "{\"status\":\"unavailable\"}");
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		unsigned char c = (unsigned char)raw[s + i];
		if (c < 0x20u || c == 0x7fu) {
			snprintf(out, cap, "{\"status\":\"unavailable\"}");
			return false;
		}
		out[i] = (char)c;
	}
	out[n] = '\0';
	return true;
}

static inline bool
rw_fpdec_is_req_filename(const char *name)
{
	static const size_t k_pfx = sizeof(RW_FPDEC_REQ_PREFIX) - 1u;
	if (name == NULL) return false;
	size_t n = strlen(name);
	if (n <= k_pfx || n > 96u) return false;
	if (strncmp(name, RW_FPDEC_REQ_PREFIX, k_pfx) != 0) return false;
	for (size_t i = k_pfx; i < n; i++) {
		unsigned char c = (unsigned char)name[i];
		bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
		          (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.';
		if (!ok) return false;
	}
	return true;
}

static inline bool
rw_fpdec_normalize_bundle_path(const char *apps_root, const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (apps_root == NULL || apps_root[0] != '/' || raw == NULL || out == NULL || cap < 32u) {
		return false;
	}
	size_t rlen = strlen(raw);
	while (rlen > 0u && (raw[rlen - 1u] == '\n' || raw[rlen - 1u] == '\r' ||
	                     raw[rlen - 1u] == ' ' || raw[rlen - 1u] == '\t')) {
		rlen--;
	}
	while (rlen > 1u && raw[rlen - 1u] == '/') rlen--;
	if (rlen < 6u || rlen >= 1024u) return false;

	for (size_t i = 0u; i < rlen; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20u || c == 0x7fu || c == '\\') return false;
	}

	size_t root_len = strlen(apps_root);
	while (root_len > 1u && apps_root[root_len - 1u] == '/') root_len--;

	static const char k_priv_root[] = "/private/var/containers/Bundle/Application";
	static const char k_var_pfx[]   = "/var/containers/Bundle/Application/";
	const char *rel = NULL;
	size_t rel_len = 0u;
	if (rlen > root_len + 1u && memcmp(raw, apps_root, root_len) == 0 && raw[root_len] == '/') {
		rel = raw + root_len + 1u;
		rel_len = rlen - root_len - 1u;
	} else if (root_len == sizeof(k_priv_root) - 1u &&
	           memcmp(apps_root, k_priv_root, sizeof(k_priv_root) - 1u) == 0 &&
	           rlen > sizeof(k_var_pfx) - 1u &&
	           memcmp(raw, k_var_pfx, sizeof(k_var_pfx) - 1u) == 0) {
		rel = raw + (sizeof(k_var_pfx) - 1u);
		rel_len = rlen - (sizeof(k_var_pfx) - 1u);
	} else {
		return false;
	}

	if (rel_len < 5u) return false;
	size_t seg_start = 0u;
	for (size_t i = 0u; i <= rel_len; i++) {
		if (i == rel_len || rel[i] == '/') {
			size_t slen = i - seg_start;
			if (slen == 0u) return false;
			if (slen == 1u && rel[seg_start] == '.') return false;
			if (slen == 2u && rel[seg_start] == '.' && rel[seg_start + 1u] == '.') return false;
			seg_start = i + 1u;
		}
	}

	if (root_len + 1u + rel_len + 1u > cap) return false;
	memcpy(out, apps_root, root_len);
	out[root_len] = '/';
	memcpy(out + root_len + 1u, rel, rel_len);
	out[root_len + 1u + rel_len] = '\0';
	if (!rw_fpdec_ends_with_ci(out, ".app")) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static inline bool
rw_fp_enroll_contains_ci(const char *hay, const char *needle)
{
	if (hay == NULL || needle == NULL || needle[0] == '\0') return false;
	size_t nlen = strlen(needle);
	size_t hlen = strlen(hay);
	if (nlen > hlen) return false;
	for (size_t i = 0u; i + nlen <= hlen; i++) {
		size_t j = 0u;
		for (; j < nlen; j++) {
			if (rw_ascii_tolower((unsigned char)hay[i + j]) !=
			    rw_ascii_tolower((unsigned char)needle[j])) {
				break;
			}
		}
		if (j == nlen) return true;
	}
	return false;
}

static inline bool
rw_fp_enroll_is_limit_failure(const char *failure_type, const char *message)
{
	if (failure_type != NULL) {
		if (strcmp(failure_type, "2015") == 0 ||
		    strcmp(failure_type, "3005") == 0 ||
		    strcmp(failure_type, "5002") == 0) {
			return true;
		}
	}
	if (message != NULL && message[0] != '\0') {
		if (rw_fp_enroll_contains_ci(message, "5 computers") ||
		    rw_fp_enroll_contains_ci(message, "authorized 5") ||
		    rw_fp_enroll_contains_ci(message, "deauthorize") ||
		    rw_fp_enroll_contains_ci(message, "authorization limit")) {
			return true;
		}
	}
	return false;
}

static inline bool
rw_fp_enroll_is_auth_expired(long http_status, const char *failure_type)
{
	if (http_status == 401L || http_status == 403L) return true;
	if (failure_type != NULL) {
		if (strcmp(failure_type, "2002") == 0 ||
		    strcmp(failure_type, "2034") == 0 ||
		    strcmp(failure_type, "2042") == 0 ||
		    strcmp(failure_type, "5000") == 0) {
			return true;
		}
	}
	return false;
}

static inline bool
rw_fp_enroll_build_pod_url(const char *pod, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) out[0] = '\0';
	if (pod == NULL || pod[0] == '\0' || out == NULL || cap < 64u) return false;
	const char *p = pod;
	if (*p == 'p' || *p == 'P') p++;
	if (*p < '0' || *p > '9') return false;
	unsigned long v = 0UL;
	size_t digits = 0u;
	while (p[digits] != '\0') {
		if (p[digits] < '0' || p[digits] > '9' || digits >= 3u) return false;
		v = v * 10UL + (unsigned long)(p[digits] - '0');
		digits++;
	}
	if (v < 1UL || v > 999UL) return false;
	int n = snprintf(out, cap, "https://p%lu-buy.itunes.apple.com/commerce/machine/authorize", v);
	return n > 0 && (size_t)n < cap;
}

static inline bool
rw_fp_enroll_valid_apple_url(const char *url)
{
	if (url == NULL || strncmp(url, "https://", 8u) != 0) return false;
	const char *h = url + 8u;
	const char *slash = strchr(h, '/');
	if (slash == NULL || slash == h) return false;
	size_t hlen = (size_t)(slash - h);
	if (hlen < 11u || hlen > 128u) return false;
	for (size_t i = 0u; i < hlen; i++) {
		unsigned char c = (unsigned char)h[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		          (c >= '0' && c <= '9') || c == '.' || c == '-';
		if (!ok) return false;
	}
	static const char k_suf[] = ".apple.com";
	size_t slen = sizeof(k_suf) - 1u;
	if (hlen <= slen) return false;
	for (size_t i = 0u; i < slen; i++) {
		if (rw_ascii_tolower((unsigned char)h[hlen - slen + i]) != (unsigned char)k_suf[i]) {
			return false;
		}
	}
	for (const char *q = slash; *q != '\0'; q++) {
		unsigned char c = (unsigned char)*q;
		if (c <= 0x20u || c >= 0x7fu) return false;
	}
	return true;
}

static inline bool
rw_fp_enroll_format_cred_name(uint32_t user_id, uint32_t key_id, char out[32])
{
	if (out == NULL || user_id == 0u || key_id == 0u) return false;
	int n = snprintf(out, 32u, "%08x_%08x.cred", user_id, key_id);
	return n == 22;
}

typedef enum {
	RW_FP_ENROLL_RUN = 0,
	RW_FP_ENROLL_SKIP_LIMIT = 1,
	RW_FP_ENROLL_SKIP_EXISTS = 2,
	RW_FP_ENROLL_SKIP_BACKOFF = 3,
} rw_fp_enroll_gate_t;

static inline rw_fp_enroll_gate_t
rw_fp_enroll_decide_gate(size_t existing_creds, bool force, bool limit_reached, bool in_backoff)
{
	if (limit_reached && !force) return RW_FP_ENROLL_SKIP_LIMIT;
	if (existing_creds > 0u && !force) return RW_FP_ENROLL_SKIP_EXISTS;
	if (in_backoff && !force) return RW_FP_ENROLL_SKIP_BACKOFF;
	return RW_FP_ENROLL_RUN;
}
