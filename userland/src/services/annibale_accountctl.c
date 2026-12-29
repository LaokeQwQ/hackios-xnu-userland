// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * annibale_accountctl.c -- Redmi K90 (annibale) Apple ID / Anisette / FairPlay /
 * Self-2FA / APNs control CLI.
 *
 * Talks to annibale_anisetted (127.0.0.1:6969) and annibale_nacd (127.0.0.1:19836)
 * and manages /private/var/hakios/ state toggles.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "annibale_anisette_util.h"

#define ANNIBALE_MOBILE_UID          501u
#define ANNIBALE_MOBILE_GID          501u
#define ANNIBALE_ANISETTE_LOCAL_URL  "http://127.0.0.1:6969"
#define ANNIBALE_NACD_BASE_URL       "http://127.0.0.1:19836"
#define ANNIBALE_ANISETTE_DISABLED_PATH "/private/var/hakios/.anisette_disabled"
#define ANNIBALE_APNS_P12_PATH          "/private/var/hakios/apns_identity.p12"
#define ANNIBALE_APNS_P12_ALT_PATH   "/private/var/mobile/Library/ApplePushService/apns_identity.p12"

static int
write_atomic_text(const char *path, const char *data, size_t len, mode_t mode, bool chown_mobile)
{
	char tmp[512];
	int n = snprintf(tmp, sizeof(tmp), "%s.%ld.tmp", path, (long)getpid());
	if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
	(void)mkdir(ANNIBALE_HAKIOS_DIR, 0755);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
	if (fd < 0) return -1;
	size_t off = 0u;
	while (off < len) {
		ssize_t w = write(fd, data + off, len - off);
		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) {
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += (size_t)w;
	}
	(void)fchmod(fd, mode);
	if (chown_mobile) {
		if (fchown(fd, (uid_t)ANNIBALE_MOBILE_UID, (gid_t)ANNIBALE_MOBILE_GID) != 0) {
			/* best-effort on non-root hosts */
		}
	}
	(void)fsync(fd);
	close(fd);
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static bool
parse_http_resp(const char *buf, size_t total, int *code_out, size_t *hdr_end_out)
{
	size_t hdr_end = 0u;
	if (!rw_ani_find_hdr_end(buf, total, &hdr_end)) return false;
	long code = 0L;
	if (!rw_ani_parse_http_status_line(buf, hdr_end, &code)) return false;
	if (code_out != NULL) *code_out = (int)code;
	if (hdr_end_out != NULL) *hdr_end_out = hdr_end;
	return true;
}

static bool
http_request_loopback(const char *method, const char *url, int *http_code_out,
    char *body_out, size_t body_cap, size_t *body_len_out)
{
	if (http_code_out != NULL) *http_code_out = 0;
	if (body_len_out != NULL) *body_len_out = 0u;
	if (body_out != NULL && body_cap > 0u) body_out[0] = '\0';

	char host[128], path[256], port_s[16];
	uint16_t port = 0u;
	if (!rw_anisette_parse_http_endpoint(url, host, sizeof(host), &port, path, sizeof(path))) {
		return false;
	}
	snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);

	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port_s, &hints, &res) != 0 || res == NULL) {
		return false;
	}
	int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (sock < 0) {
		freeaddrinfo(res);
		return false;
	}
	bool is_loopback = (strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0);
	struct timeval tv = { .tv_sec = is_loopback ? 20 : 3, .tv_usec = 0 };
	(void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
		close(sock);
		freeaddrinfo(res);
		return false;
	}
	freeaddrinfo(res);

	char req[512];
	int rlen = snprintf(req, sizeof(req),
	    "%s %s HTTP/1.0\r\nHost: %s:%u\r\nAccept: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
	    method, path, host, (unsigned)port);
	if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
		close(sock);
		return false;
	}
	size_t sent = 0u;
	while (sent < (size_t)rlen) {
		ssize_t w = send(sock, req + sent, (size_t)rlen - sent, 0);
		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) {
			close(sock);
			return false;
		}
		sent += (size_t)w;
	}

	char resp[8192];
	size_t total = 0u;
	while (total < sizeof(resp) - 1u) {
		ssize_t r = recv(sock, resp + total, sizeof(resp) - 1u - total, 0);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) break;
		total += (size_t)r;
	}
	close(sock);
	resp[total] = '\0';

	int code = 0;
	size_t hdr_end = 0u;
	if (!parse_http_resp(resp, total, &code, &hdr_end)) {
		return false;
	}
	if (http_code_out != NULL) *http_code_out = code;
	size_t blen = total - hdr_end;
	if (body_out != NULL && body_cap > 1u && blen > 0u) {
		size_t cp = blen < body_cap - 1u ? blen : body_cap - 1u;
		memcpy(body_out, resp + hdr_end, cp);
		body_out[cp] = '\0';
		if (body_len_out != NULL) *body_len_out = cp;
	} else if (body_len_out != NULL) {
		*body_len_out = blen;
	}
	return (code == 200);
}

static bool
probe_anisette_http(const char *url, int *http_code_out, bool *has_mid_out,
    bool *has_otp_out, bool *has_lu_out, uint64_t *rinfo_out)
{
	if (has_mid_out != NULL) *has_mid_out = false;
	if (has_otp_out != NULL) *has_otp_out = false;
	if (has_lu_out != NULL) *has_lu_out = false;
	if (rinfo_out != NULL) *rinfo_out = RW_ANISETTE_DEFAULT_RINFO;
	char body[4096];
	size_t blen = 0u;
	if (!http_request_loopback("GET", url, http_code_out, body, sizeof(body), &blen)) {
		return false;
	}
	return rw_anisette_check_json_body(body, blen, has_mid_out, has_otp_out, has_lu_out, rinfo_out);
}

static int
cmd_anisette(int argc, char **argv)
{
	const char *sub = (argc >= 3) ? argv[2] : "status";
	if (strcmp(sub, "status") == 0) {
		char raw[320] = "", clean[320] = "";
		int fd = open(RW_ANISETTE_URL_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd >= 0) {
			ssize_t n = read(fd, raw, sizeof(raw) - 1u);
			close(fd);
			if (n > 0) {
				raw[n] = '\0';
				if (rw_anisette_sanitize_url(raw, clean, sizeof(clean))) {
					printf("ANISETTE_RELAY=%s\n", clean);
					if (rw_anisette_is_loopback_url(clean)) {
						int hcode = 0;
						char hbody[2048];
						size_t hlen = 0u;
						bool hok = http_request_loopback("GET", ANNIBALE_ANISETTE_LOCAL_URL "/health",
						    &hcode, hbody, sizeof(hbody), &hlen);
						printf("ANISETTE_DAEMON=%s http=%d %s\n",
						    hok ? "UP" : "DOWN", hcode, hok ? hbody : "");
					}
					return 0;
				}
			}
		}
		printf("ANISETTE_RELAY=off\n");
		return 0;
	}
	if (strcmp(sub, "off") == 0) {
		unlink(RW_ANISETTE_URL_PATH);
		(void)write_atomic_text(ANNIBALE_ANISETTE_DISABLED_PATH, "1\n", 2u, 0644, false);
		int sh_http = 0;
		(void)http_request_loopback("GET", ANNIBALE_ANISETTE_LOCAL_URL "/shutdown", &sh_http, NULL, 0u, NULL);
		printf("ANISETTE_RELAY_SET=off\n");
		return 0;
	}
	if (strcmp(sub, "reprovision") == 0) {
		int ahttp = 0;
		bool amid = false, aotp = false, alu = false;
		uint64_t arinfo = 0ULL;
		bool aok = probe_anisette_http(ANNIBALE_ANISETTE_LOCAL_URL "/reprovision",
		    &ahttp, &amid, &aotp, &alu, &arinfo);
		printf("ANISETTE_REPROVISION_%s http=%d mid=%d otp=%d lu=%d rinfo=%llu\n",
		    aok ? "PASS" : "FAIL", ahttp, amid ? 1 : 0, aotp ? 1 : 0, alu ? 1 : 0,
		    (unsigned long long)arinfo);
		return aok ? 0 : 1;
	}
	if (strcmp(sub, "reprovision-store") == 0) {
		int shttp = 0;
		bool smid = false, sotp = false;
		char body[4096];
		size_t rlen = 0u;
		bool sok = http_request_loopback("GET", ANNIBALE_ANISETTE_LOCAL_URL "/store?reprovision=1",
		    &shttp, body, sizeof(body), &rlen) &&
		    rw_anisette_check_store_json_body(body, rlen, &smid, &sotp);
		printf("ANISETTE_REPROVISION_STORE_%s http=%d amd_m=%d amd=%d\n",
		    sok ? "PASS" : "FAIL", shttp, smid ? 1 : 0, sotp ? 1 : 0);
		return sok ? 0 : 1;
	}

	const char *url_arg = strcmp(sub, "local") == 0 ? ANNIBALE_ANISETTE_LOCAL_URL : sub;
	char clean[320] = "";
	if (!rw_anisette_sanitize_url(url_arg, clean, sizeof(clean))) {
		fprintf(stderr, "Invalid Anisette URL (use local | off | status | reprovision | http://host:port)\n");
		return 2;
	}
	char line[324];
	int n = snprintf(line, sizeof(line), "%s\n", clean);
	if (n <= 0 || write_atomic_text(RW_ANISETTE_URL_PATH, line, (size_t)n, 0644, true) != 0) {
		perror("write anisette_url.txt");
		return 3;
	}
	(void)unlink(ANNIBALE_ANISETTE_DISABLED_PATH);
	printf("ANISETTE_RELAY_SET=%s\n", clean);
	return 0;
}

static int
cmd_test_anisette(int argc, char **argv)
{
	char url[320] = "";
	if (argc >= 3) {
		if (!rw_anisette_sanitize_url(argv[2], url, sizeof(url))) {
			printf("ANISETTE_TEST_FAIL invalid_url\n");
			return 2;
		}
	} else {
		char raw[320] = "";
		int fd = open(RW_ANISETTE_URL_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd >= 0) {
			ssize_t n = read(fd, raw, sizeof(raw) - 1u);
			close(fd);
			if (n > 0) {
				raw[n] = '\0';
				(void)rw_anisette_sanitize_url(raw, url, sizeof(url));
			}
		}
		if (url[0] == '\0') {
			printf("ANISETTE_TEST_OFF (enable via: annibale_accountctl anisette local)\n");
			return 2;
		}
	}
	if (strncmp(url, "https://", 8u) == 0) {
		printf("ANISETTE_TEST_SKIP_HTTPS url=%s (use NSURLSession path via AuthKit)\n", url);
		return 0;
	}

	int ahttp = 0;
	bool amid = false, aotp = false, alu = false;
	uint64_t arinfo = 0ULL;
	bool aok = probe_anisette_http(url, &ahttp, &amid, &aotp, &alu, &arinfo);
	printf("ANISETTE_TEST_%s url=%s http=%d mid=%d otp=%d lu=%d rinfo=%llu\n",
	    aok ? "PASS" : "FAIL", url, ahttp, amid ? 1 : 0, aotp ? 1 : 0, alu ? 1 : 0,
	    (unsigned long long)arinfo);
	bool all_ok = aok;

	if (rw_anisette_is_loopback_url(url)) {
		char base[320];
		size_t blen = strlen(url);
		if (blen >= sizeof(base)) blen = sizeof(base) - 1u;
		memcpy(base, url, blen);
		base[blen] = '\0';
		while (blen > 0u && base[blen - 1u] == '/') base[--blen] = '\0';

		char ep[384], body[4096];
		int code = 0;
		size_t rlen = 0u;

		snprintf(ep, sizeof(ep), "%s/store", base);
		bool smid = false, sotp = false;
		bool sok = http_request_loopback("GET", ep, &code, body, sizeof(body), &rlen) &&
		    rw_anisette_check_store_json_body(body, rlen, &smid, &sotp);
		printf("ANISETTE_STORE_TEST_%s http=%d amd_m=%d amd=%d\n",
		    sok ? "PASS" : "FAIL", code, smid ? 1 : 0, sotp ? 1 : 0);

		snprintf(ep, sizeof(ep), "%s/kbsync?dsid=1", base);
		bool has_kb = false;
		uint64_t kb_bytes = 0ULL;
		bool kok = http_request_loopback("GET", ep, &code, body, sizeof(body), &rlen) &&
		    rw_anisette_check_kbsync_json_body(body, rlen, &has_kb, &kb_bytes);
		printf("ANISETTE_KBSYNC_TEST_%s http=%d bytes=%llu\n",
		    kok ? "PASS" : "FAIL", code, (unsigned long long)kb_bytes);

		snprintf(ep, sizeof(ep), "%s/login_code", base);
		char cstr[32] = "";
		bool lcok = http_request_loopback("GET", ep, &code, body, sizeof(body), &rlen) &&
		    rw_anisette_find_json_value(body, rlen, "code", cstr, sizeof(cstr));
		printf("ANISETTE_LOGIN_CODE_TEST_%s http=%d\n", lcok ? "PASS" : "FAIL", code);

		int nac_code = 0;
		bool nac_ok = http_request_loopback("GET", ANNIBALE_NACD_BASE_URL "/health",
		    &nac_code, body, sizeof(body), &rlen);
		printf("NACD_HEALTH=%s http=%d\n", nac_ok ? "PASS" : "DOWN", nac_code);

		all_ok = all_ok && sok && kok && lcok;
	}
	return all_ok ? 0 : 1;
}

static int
cmd_adi_platform(int argc, char **argv)
{
	const char *sub = (argc >= 3) ? argv[2] : "status";
	if (strcmp(sub, "status") == 0) {
		rw_ani_platform_t plat = RW_ANI_PLAT_IPHONE;
		int fd = open(ANNIBALE_ADI_PLATFORM_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd >= 0) {
			char raw[64];
			ssize_t n = read(fd, raw, sizeof(raw) - 1u);
			close(fd);
			if (n > 0) {
				raw[n] = '\0';
				plat = rw_ani_parse_platform_flag(raw, (size_t)n);
			}
		}
		printf("ADI_PLATFORM_CONFIG=%s\n", rw_ani_platform_name(plat));
		int code = 0;
		char body[2048];
		size_t rlen = 0u;
		if (http_request_loopback("GET", ANNIBALE_ANISETTE_LOCAL_URL "/health", &code, body, sizeof(body), &rlen)) {
			char active[32] = "";
			if (rw_anisette_find_json_value(body, rlen, "adi_platform", active, sizeof(active))) {
				printf("ADI_PLATFORM_ACTIVE=%s\n", active);
			}
		}
		return 0;
	}
	if (strcmp(sub, "iphone") != 0 && strcmp(sub, "mac") != 0) {
		fprintf(stderr, "Usage: annibale_accountctl adi-platform <iphone|mac|status>\n");
		return 2;
	}
	char line[32];
	int n = snprintf(line, sizeof(line), "%s\n", sub);
	if (n <= 0 || write_atomic_text(ANNIBALE_ADI_PLATFORM_PATH, line, (size_t)n, 0644, false) != 0) {
		perror("write adi_platform.txt");
		return 3;
	}
	printf("ADI_PLATFORM_SET=%s\n", sub);
	if (argc >= 4 && strcmp(argv[3], "--reprovision") == 0) {
		char url[128];
		snprintf(url, sizeof(url), "%s/reprovision?platform=%s", ANNIBALE_ANISETTE_LOCAL_URL, sub);
		int code = 0;
		bool amid = false, aotp = false, alu = false;
		uint64_t rinfo = 0ULL;
		bool ok = probe_anisette_http(url, &code, &amid, &aotp, &alu, &rinfo);
		printf("ADI_REPROVISION_%s http=%d\n", ok ? "PASS" : "FAIL", code);
		return ok ? 0 : 1;
	}
	return 0;
}

static int
cmd_store_compat(int argc, char **argv)
{
	const char *sub = (argc >= 3) ? argv[2] : "status";
	if (strcmp(sub, "status") == 0) {
		bool on = (access(ANNIBALE_STORE_COMPAT_ALL_PATH, F_OK) == 0);
		printf("STORE_COMPAT_ALL=%s\n", on ? "on" : "off");
		return 0;
	}
	if (strcmp(sub, "on") == 0) {
		if (write_atomic_text(ANNIBALE_STORE_COMPAT_ALL_PATH, "1\n", 2u, 0644, false) != 0) {
			perror("enable store_compat_all");
			return 3;
		}
		printf("STORE_COMPAT_ALL=on\n");
		return 0;
	}
	if (strcmp(sub, "off") == 0) {
		if (unlink(ANNIBALE_STORE_COMPAT_ALL_PATH) != 0 && errno != ENOENT) {
			perror("disable store_compat_all");
			return 3;
		}
		printf("STORE_COMPAT_ALL=off\n");
		return 0;
	}
	fprintf(stderr, "Usage: annibale_accountctl store-compat <on|off|status>\n");
	return 2;
}

static int
cmd_self_2fa(int argc, char **argv)
{
	const char *sub = (argc >= 3) ? argv[2] : "status";
	if (strcmp(sub, "status") == 0) {
		bool disabled = (access(ANNIBALE_DISABLE_SELF_2FA_PATH, F_OK) == 0);
		printf("SELF_2FA=%s\n", disabled ? "off" : "on");
		int code = 0;
		char body[2048];
		size_t rlen = 0u;
		if (http_request_loopback("GET", ANNIBALE_ANISETTE_LOCAL_URL "/health", &code, body, sizeof(body), &rlen)) {
			printf("ANISETTE_HEALTH=UP http=%d\n", code);
		}
		return 0;
	}
	if (strcmp(sub, "on") == 0) {
		if (unlink(ANNIBALE_DISABLE_SELF_2FA_PATH) != 0 && errno != ENOENT) {
			perror("enable self-2fa");
			return 3;
		}
		printf("SELF_2FA=on\n");
		return 0;
	}
	if (strcmp(sub, "off") == 0) {
		if (write_atomic_text(ANNIBALE_DISABLE_SELF_2FA_PATH, "1\n", 2u, 0644, false) != 0) {
			perror("disable self-2fa");
			return 3;
		}
		printf("SELF_2FA=off\n");
		return 0;
	}
	fprintf(stderr, "Usage: annibale_accountctl self-2fa <on|off|status>\n");
	return 2;
}

static int
cmd_apns(int argc, char **argv)
{
	const char *sub = (argc >= 3) ? argv[2] : "status";
	if (strcmp(sub, "status") == 0) {
		bool p12 = (access(ANNIBALE_APNS_P12_PATH, R_OK) == 0);
		bool p12_alt = (access(ANNIBALE_APNS_P12_ALT_PATH, R_OK) == 0);
		bool tok = (access(ANNIBALE_APNS_TOKEN_PATH, R_OK) == 0);
		printf("APNS_P12=%s alt=%s legacy_token=%s\n",
		    p12 ? "present" : "absent", p12_alt ? "present" : "absent", tok ? "present" : "absent");
		int code = 0;
		char body[4096];
		size_t rlen = 0u;
		bool ok = http_request_loopback("GET", ANNIBALE_NACD_BASE_URL "/v1/apns/status",
		    &code, body, sizeof(body), &rlen);
		if (ok) {
			printf("APNS_NACD_STATUS=%s\n", body);
		} else {
			printf("APNS_NACD_STATUS=unavailable http=%d\n", code);
		}
		return 0;
	}
	if (strcmp(sub, "mint") == 0) {
		bool force = (argc >= 4 && strcmp(argv[3], "--force") == 0);
		const char *ep = force
		    ? (ANNIBALE_NACD_BASE_URL "/v1/apns/mint?force=1")
		    : (ANNIBALE_NACD_BASE_URL "/v1/apns/mint");
		int code = 0;
		char body[4096];
		size_t rlen = 0u;
		bool ok = http_request_loopback("POST", ep, &code, body, sizeof(body), &rlen);
		printf("APNS_MINT_%s http=%d %s\n", ok ? "OK" : "FAIL", code, body);
		return ok ? 0 : 1;
	}
	if (strcmp(sub, "clear") == 0) {
		(void)unlink(ANNIBALE_APNS_TOKEN_PATH);
		(void)unlink(ANNIBALE_APNS_P12_PATH);
		(void)unlink(ANNIBALE_APNS_P12_ALT_PATH);
		printf("APNS_CLEAR=ok\n");
		return 0;
	}
	fprintf(stderr, "Usage: annibale_accountctl apns <status|mint [--force]|clear>\n");
	return 2;
}

static void
print_usage(void)
{
	printf(
	    "Usage: annibale_accountctl <command> [args]\n"
	    "  anisette <local|off|status|reprovision|reprovision-store|<url>>\n"
	    "  test-anisette [<url>]\n"
	    "  adi-platform <iphone|mac|status> [--reprovision]\n"
	    "  store-compat <on|off|status>\n"
	    "  self-2fa <on|off|status>\n"
	    "  apns <status|mint [--force]|clear>\n");
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		print_usage();
		return 2;
	}
	const char *cmd = argv[1];
	if (strcmp(cmd, "anisette") == 0) return cmd_anisette(argc, argv);
	if (strcmp(cmd, "test-anisette") == 0) return cmd_test_anisette(argc, argv);
	if (strcmp(cmd, "adi-platform") == 0) return cmd_adi_platform(argc, argv);
	if (strcmp(cmd, "store-compat") == 0) return cmd_store_compat(argc, argv);
	if (strcmp(cmd, "self-2fa") == 0) return cmd_self_2fa(argc, argv);
	if (strcmp(cmd, "apns") == 0) return cmd_apns(argc, argv);
	print_usage();
	return 2;
}
