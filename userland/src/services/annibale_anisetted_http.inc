// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Loopback HTTP/1.1 request parser, router, and endpoint handlers for
// annibale_anisetted.mm.

static void
send_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t sent = 0;
	while (sent < len) {
		ssize_t n = send(fd, p + sent, len - sent, 0);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) break;
		sent += (size_t)n;
	}
}

static void
send_http_json(int cfd, int status, const char *reason, const std::string &body)
{
	char hdr[256];
	int n = snprintf(hdr, sizeof(hdr),
	    "HTTP/1.1 %d %s\r\n"
	    "Content-Type: application/json\r\n"
	    "Content-Length: %zu\r\n"
	    "Cache-Control: no-store\r\n"
	    "Connection: close\r\n\r\n",
	    status, reason, body.size());
	if (n > 0) {
		send_all(cfd, hdr, (size_t)n);
	}
	if (!body.empty()) {
		send_all(cfd, body.data(), body.size());
	}
}

static const char *
http_reason(int status)
{
	switch (status) {
	case 200: return "OK";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 409: return "Conflict";
	case 413: return "Payload Too Large";
	case 429: return "Too Many Requests";
	case 500: return "Internal Server Error";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	default: return "Error";
	}
}

static bool
recv_http_request(int cfd, std::string &method_out, std::string &path_out,
    std::vector<uint8_t> &body_out, int &err_status_out)
{
	method_out.clear();
	path_out.clear();
	body_out.clear();
	err_status_out = 400;

	std::vector<uint8_t> raw;
	raw.reserve(1024u);
	size_t hdr_end = 0u;
	char chunk[2048];

	while (!rw_ani_find_hdr_end((const char *)raw.data(), raw.size(), &hdr_end)) {
		if (raw.size() >= RW_ANI_MAX_HDR_BYTES) {
			err_status_out = 400;
			return false;
		}
		size_t want = sizeof(chunk);
		if (raw.size() + want > RW_ANI_MAX_HDR_BYTES) {
			want = RW_ANI_MAX_HDR_BYTES - raw.size();
		}
		ssize_t n = recv(cfd, chunk, want, 0);
		if (n < 0 && errno == EINTR) {
			if (g_stop) {
				err_status_out = 0;
				return false;
			}
			continue;
		}
		if (n <= 0) {
			err_status_out = (n == 0 && raw.empty()) ? 0 : 400;
			return false;
		}
		raw.insert(raw.end(), (const uint8_t *)chunk, (const uint8_t *)chunk + n);
	}

	size_t rl_end = 0u;
	while (rl_end + 1u < hdr_end && !(raw[rl_end] == '\r' && raw[rl_end + 1u] == '\n')) {
		unsigned char c = raw[rl_end];
		if (c < 0x20u || c == 0x7fu) {
			err_status_out = 400;
			return false;
		}
		rl_end++;
	}
	const char *rl = (const char *)raw.data();
	size_t sp1 = 0u;
	while (sp1 < rl_end && rl[sp1] != ' ') sp1++;
	if (sp1 == 0u || sp1 > 15u || sp1 + 1u >= rl_end) {
		err_status_out = 400;
		return false;
	}
	size_t pstart = sp1 + 1u;
	size_t sp2 = pstart;
	while (sp2 < rl_end && rl[sp2] != ' ') sp2++;
	size_t plen = sp2 - pstart;
	if (plen == 0u || plen > 255u || rl[pstart] != '/') {
		err_status_out = 400;
		return false;
	}
	if (sp2 < rl_end) {
		size_t vstart = sp2 + 1u;
		if (rl_end - vstart < 7u || memcmp(rl + vstart, "HTTP/1.", 7u) != 0) {
			err_status_out = 400;
			return false;
		}
	}
	method_out.assign(rl, sp1);
	path_out.assign(rl + pstart, plen);

	size_t content_len = 0u;
	if (!rw_ani_parse_content_length((const char *)raw.data(), hdr_end, &content_len, &err_status_out)) {
		return false;
	}

	size_t total_need = hdr_end + content_len;
	while (raw.size() < total_need) {
		size_t remain = total_need - raw.size();
		size_t want = remain < sizeof(chunk) ? remain : sizeof(chunk);
		ssize_t n = recv(cfd, chunk, want, 0);
		if (n < 0 && errno == EINTR) {
			if (g_stop) {
				err_status_out = 0;
				return false;
			}
			continue;
		}
		if (n <= 0) {
			err_status_out = (n == 0 && raw.empty()) ? 0 : 400;
			return false;
		}
		raw.insert(raw.end(), (const uint8_t *)chunk, (const uint8_t *)chunk + n);
	}
	if (content_len > 0u) {
		body_out.assign(raw.begin() + (ptrdiff_t)hdr_end, raw.begin() + (ptrdiff_t)total_need);
	}
	return true;
}

static bool
parse_query_params(const char *path, uint64_t *dsid_out, uint32_t *sid_out, std::string *hw_out)
{
	if (dsid_out != NULL) *dsid_out = 0ULL;
	if (sid_out != NULL) *sid_out = 0u;
	if (hw_out != NULL) hw_out->clear();
	const char *q = strchr(path, '?');
	if (q == NULL) return true;
	q++;
	while (*q != '\0') {
		const char *amp = strchr(q, '&');
		size_t plen = amp != NULL ? (size_t)(amp - q) : strlen(q);
		if (plen > 5u && strncmp(q, "dsid=", 5u) == 0 && dsid_out != NULL) {
			uint64_t v = 0ULL;
			if (rw_ani_parse_positive_dsid(q + 5u, plen - 5u, &v)) {
				*dsid_out = v;
			}
		} else if (plen > 11u && strncmp(q, "session_id=", 11u) == 0 && sid_out != NULL) {
			uint32_t s = 0u;
			if (rw_ani_parse_u32_nonzero(q + 11u, plen - 11u, &s)) {
				*sid_out = s;
			}
		} else if (plen > 3u && strncmp(q, "hw=", 3u) == 0 && hw_out != NULL) {
			size_t vlen = plen - 3u;
			if (vlen == 12u || vlen == 40u) {
				hw_out->assign(q + 3u, vlen);
			}
		}
		if (!amp) break;
		q = amp + 1;
	}
	return true;
}

static bool
path_is_endpoint(const char *path, const char *ep)
{
	size_t n = strlen(ep);
	return strncmp(path, ep, n) == 0 && (path[n] == '\0' || path[n] == '?');
}

static void
handle_client(int cfd)
{
	@autoreleasepool {
		struct timeval tv = { 3, 0 };
		(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

		std::string method_str, path_str;
		std::vector<uint8_t> req_body;
		int err_st = 400;
		if (!recv_http_request(cfd, method_str, path_str, req_body, err_st)) {
			if (err_st != 0) {
				send_http_json(cfd, err_st, http_reason(err_st),
				    err_st == 413 ? "{\"error\":\"payload_too_large\"}" : "{\"error\":\"bad_request\"}");
			}
			close(cfd);
			return;
		}
		const char *method = method_str.c_str();
		const char *path = path_str.c_str();

		if (strcmp(path, "/health") == 0) {
			send_http_json(cfd, 200, "OK", g_state.build_health_json());
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/login_code")) {
			if (strcmp(method, "GET") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body = g_state.build_login_code_json();
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"login_code_unavailable\"}");
			}
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/status")) {
			if (strcmp(method, "GET") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			send_http_json(cfd, 200, "OK", g_fpdec.build_status_json());
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/enroll_status")) {
			if (strcmp(method, "GET") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			send_http_json(cfd, 200, "OK", g_fpenroll.build_status_json());
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/auto_enroll")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			struct FpEnrollJob {
				int fd;
				std::vector<uint8_t> body;
			};
			FpEnrollJob *job = new (std::nothrow) FpEnrollJob{ cfd, std::move(req_body) };
			if (job != NULL) {
				pthread_t th;
				if (pthread_create(&th, NULL, [](void *arg) -> void * {
					@autoreleasepool {
						FpEnrollJob *j = (FpEnrollJob *)arg;
						struct timeval etv = { 30, 0 };
						(void)setsockopt(j->fd, SOL_SOCKET, SO_SNDTIMEO, &etv, sizeof(etv));
						std::string resp;
						int st = g_fpenroll.enroll_sync(j->body, resp);
						if (!j->body.empty()) {
							rw_fp_enroll::secure_zero(j->body.data(), j->body.size());
						}
						send_http_json(j->fd, st, http_reason(st), resp);
						close(j->fd);
						delete j;
					}
					return NULL;
				}, job) == 0) {
					pthread_detach(th);
					return;
				}
				struct timeval etv = { 30, 0 };
				(void)setsockopt(job->fd, SOL_SOCKET, SO_SNDTIMEO, &etv, sizeof(etv));
				std::string resp;
				int st = g_fpenroll.enroll_sync(job->body, resp);
				if (!job->body.empty()) {
					rw_fp_enroll::secure_zero(job->body.data(), job->body.size());
				}
				send_http_json(job->fd, st, http_reason(st), resp);
				close(job->fd);
				delete job;
				return;
			}
			send_http_json(cfd, 500, "Internal Server Error", "{\"error\":\"oom\"}");
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/scan")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			send_http_json(cfd, 200, "OK", g_fpdec.run_scan_sync("http"));
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/v1/fairplay/decrypt")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string bun_req((const char *)req_body.data(), req_body.size());
			char norm[1024];
			if (!rw_fpdec_normalize_bundle_path(g_fpdec.apps_root.c_str(), bun_req.c_str(), norm, sizeof(norm))) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_bundle_path\"}");
				close(cfd);
				return;
			}
			struct timeval stv = { 10, 0 };
			(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
			send_http_json(cfd, 200, "OK", g_fpdec.run_bundle_sync("installd_http", std::string(norm)));
			close(cfd);
			return;
		}
		if (strcmp(path, "/shutdown") == 0) {
			if (g_state.state_dir == RW_ANI_DEFAULT_STATE_DIR &&
			    access(RW_ANISETTE_URL_PATH, F_OK) != 0) {
				send_http_json(cfd, 200, "OK", "{\"status\":\"stopping\"}");
				g_stop = 1;
			} else {
				send_http_json(cfd, 403, "Forbidden", "{\"error\":\"still_enabled\"}");
			}
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/kbsync")) {
			uint64_t dsid = 0ULL;
			std::string hw_opt;
			(void)parse_query_params(path, &dsid, NULL, &hw_opt);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			std::string body = g_state.build_kbsync_json(dsid, hw_opt);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 500, "Internal Server Error", "{\"error\":\"kbsync_failed\"}");
			}
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md")) {
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			if (strcmp(method, "DELETE") == 0) {
				g_state.erase_md_profile(dsid);
				send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.build_md_headers_json(dsid, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md/start")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.start_provisioning_json(dsid, false, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md/finish")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint64_t dsid = 0ULL;
			uint32_t sid = 0u;
			(void)parse_query_params(path, &dsid, &sid, NULL);
			if (dsid == 0ULL || sid == 0u) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid_or_session\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.finish_provisioning_json(dsid, false, sid, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/md/erase")) {
			uint64_t dsid = 0ULL;
			(void)parse_query_params(path, &dsid, NULL, NULL);
			if (dsid == 0ULL) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_dsid\"}");
				close(cfd);
				return;
			}
			g_state.erase_md_profile(dsid);
			send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/start")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.start_provisioning_json(UINT64_MAX, true, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/finish")) {
			if (strcmp(method, "POST") != 0) {
				send_http_json(cfd, 405, "Method Not Allowed", "{\"error\":\"method_not_allowed\"}");
				close(cfd);
				return;
			}
			uint32_t sid = 0u;
			(void)parse_query_params(path, NULL, &sid, NULL);
			if (sid == 0u) {
				send_http_json(cfd, 400, "Bad Request", "{\"error\":\"invalid_session\"}");
				close(cfd);
				return;
			}
			std::string body;
			int st = g_state.finish_provisioning_json(UINT64_MAX, true, sid, req_body, body);
			send_http_json(cfd, st, http_reason(st), body);
			close(cfd);
			return;
		}
		if (path_is_endpoint(path, "/store/erase")) {
			g_state.erase_store_profile();
			send_http_json(cfd, 200, "OK", "{\"status\":\"erased\"}");
			close(cfd);
			return;
		}
		bool reprov = (path_is_endpoint(path, "/reprovision") || strstr(path, "reprovision=1") != NULL);
		int plat_override = 0;
		if (reprov) {
			if (strstr(path, "platform=mac") != NULL) {
				plat_override = RW_ANI_PLAT_MAC;
			} else if (strstr(path, "platform=iphone") != NULL || strstr(path, "platform=ios") != NULL) {
				plat_override = RW_ANI_PLAT_IPHONE;
			}
		}
		if (path_is_endpoint(path, "/store")) {
			std::string body = g_state.build_store_headers_json(reprov);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"store_provision_failed\"}");
			}
			close(cfd);
			return;
		}
		if (strcmp(path, "/") == 0 || strcmp(path, "/v1/headers") == 0 || reprov) {
			std::string body = g_state.build_headers_json(reprov, plat_override);
			if (!body.empty()) {
				send_http_json(cfd, 200, "OK", body);
			} else {
				send_http_json(cfd, 503, "Service Unavailable", "{\"error\":\"provision_failed\"}");
			}
			close(cfd);
			return;
		}
		send_http_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
		close(cfd);
	}
}
