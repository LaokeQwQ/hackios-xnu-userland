// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// NSURLSession HTTP client backend and dual-protocol loopback server
// (HTTP + framed JSON) for annibale_nacd (included inside anonymous namespace).

// --- iOS NSURLSession HTTP backend for ipa::http (no curl dependency) ---

class MemoryStreamResponse final : public http::StreamResponse {
 public:
  explicit MemoryStreamResponse(http::Response resp) : body_(std::move(resp.body)) {
    status = resp.status;
    url = std::move(resp.url);
    headers = std::move(resp.headers);
    content_length = resp.content_length;
  }
  size_t read(uint8_t* buffer, size_t count) override {
    if (cancelled_.load()) op::throw_cancelled();
    if (offset_ >= body_.size() || count == 0) return 0;
    size_t n = std::min(count, body_.size() - offset_);
    memcpy(buffer, body_.data() + offset_, n);
    offset_ += n;
    return n;
  }
  void cancel() override { cancelled_.store(true); }
 private:
  Bytes body_;
  size_t offset_ = 0;
  std::atomic<bool> cancelled_{false};
};

class IosUrlSessionHttpClient final : public http::Client {
 public:
  IosUrlSessionHttpClient() {
    @autoreleasepool {
      NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.URLCache = nil;
      cfg.HTTPCookieStorage = nil;
      cfg.HTTPShouldSetCookies = NO;
      cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
      cfg.timeoutIntervalForRequest = 45.0;
      cfg.timeoutIntervalForResource = 180.0;
      session_ = [NSURLSession sessionWithConfiguration:cfg];
    }
  }
  ~IosUrlSessionHttpClient() override {
    @autoreleasepool {
      if (session_) {
        [session_ invalidateAndCancel];
        session_ = nil;
      }
    }
  }

  http::Response send(const http::Request& request, size_t max_body) override {
    op::check();
    @autoreleasepool {
      NSString* urlStr = [NSString stringWithUTF8String:request.url.c_str()];
      NSURL* url = urlStr ? [NSURL URLWithString:urlStr] : nil;
      if (!url) bail("invalid HTTP URL");

      NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url];
      req.HTTPMethod = [NSString stringWithUTF8String:request.method.c_str()];
      req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
      int timeout_sec = 60;
      if (request.timeout.count() > 0) {
        timeout_sec = static_cast<int>(std::max<int64_t>(5, (request.timeout.count() + 999) / 1000));
      } else if (request.read_timeout.count() > 0) {
        timeout_sec = static_cast<int>(std::max<int64_t>(5, (request.read_timeout.count() + 999) / 1000));
      }
      req.timeoutInterval = static_cast<NSTimeInterval>(timeout_sec);

      bool has_encoding = false;
      for (const auto& [name, value] : request.headers.items()) {
        if (strcasecmp(name.c_str(), "Accept-Encoding") == 0) {
          has_encoding = true;
          if (request.decompress) continue;
        }
        if (strcasecmp(name.c_str(), "Content-Length") == 0) continue;
        NSString* k = [NSString stringWithUTF8String:name.c_str()];
        NSString* v = [NSString stringWithUTF8String:value.c_str()];
        if (k && v) [req setValue:v forHTTPHeaderField:k];
      }
      if (!request.decompress && !has_encoding) {
        [req setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
      }
      if (request.body) {
        req.HTTPBody = [NSData dataWithBytes:request.body->data() length:request.body->size()];
      }

      __block NSData* respData = nil;
      __block NSHTTPURLResponse* httpResp = nil;
      __block NSError* reqErr = nil;
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);
      NSURLSessionDataTask* task = [session_
          dataTaskWithRequest:req
            completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
              if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                httpResp = static_cast<NSHTTPURLResponse*>(response);
              }
              respData = data;
              reqErr = error;
              dispatch_semaphore_signal(sem);
            }];
      [task resume];

      int64_t wait_ns = static_cast<int64_t>(timeout_sec + 10) * NSEC_PER_SEC;
      if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, wait_ns)) != 0) {
        [task cancel];
        throw http::network_error("NSURLSession request timed out", "timeout");
      }

      if (reqErr) {
        const char* desc = reqErr.localizedDescription.UTF8String ?: "NSURLSession error";
        std::string flavor = "other";
        if ([reqErr.domain isEqualToString:NSURLErrorDomain]) {
          if (reqErr.code == NSURLErrorTimedOut) flavor = "timeout";
          else if (reqErr.code == NSURLErrorNetworkConnectionLost ||
                   reqErr.code == NSURLErrorCannotConnectToHost)
            flavor = "eof";
        }
        throw http::network_error(desc, flavor);
      }

      http::Response out;
      if (httpResp) {
        out.status = static_cast<int>(httpResp.statusCode);
        if (httpResp.URL.absoluteString.UTF8String) out.url = httpResp.URL.absoluteString.UTF8String;
        NSDictionary* hdrs = httpResp.allHeaderFields;
        for (id key in hdrs) {
          if (![key isKindOfClass:[NSString class]]) continue;
          id val = hdrs[key];
          NSString* valStr = [val isKindOfClass:[NSString class]] ? val : [val description];
          const char* ks = [(NSString*)key UTF8String];
          const char* vs = valStr.UTF8String;
          if (ks && vs) out.headers.add(ks, vs);
        }
        if (auto cl = out.headers.get("Content-Length")) {
          char* endp = nullptr;
          unsigned long long v = strtoull(cl->c_str(), &endp, 10);
          if (endp != cl->c_str() && v <= static_cast<unsigned long long>(INT64_MAX)) {
            out.content_length = static_cast<int64_t>(v);
          }
        }
      }
      if (respData && respData.length > 0) {
        if (respData.length > max_body) bail("HTTP response body exceeds limit");
        const uint8_t* p = static_cast<const uint8_t*>(respData.bytes);
        out.body.assign(p, p + respData.length);
        http::add_bytes_received(out.body.size());
      }
      return out;
    }
  }

  std::unique_ptr<http::StreamResponse> open(const http::Request& request) override {
    http::Response resp = send(request, 64ULL << 20);
    return std::make_unique<MemoryStreamResponse>(std::move(resp));
  }

 private:
  NSURLSession* session_ = nil;
};

// --- Loopback TCP server helpers (HTTP + framed nac-sign) ---

bool io_read_all(int fd, void* dst, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(dst);
  size_t off = 0;
  while (off < len) {
    ssize_t r = read(fd, p + off, len - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    off += static_cast<size_t>(r);
  }
  return true;
}

bool io_write_all(int fd, const void* src, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(src);
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, p + off, len - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    off += static_cast<size_t>(w);
  }
  return true;
}

void write_http(int fd, int code, const char* reason, const char* ctype,
                const void* body, size_t len) {
  char hdr[256];
  int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 %d %s\r\n"
                    "Content-Type: %s\r\n"
                    "Content-Length: %zu\r\n"
                    "Cache-Control: no-store\r\n"
                    "Connection: close\r\n\r\n",
                    code, reason, ctype, len);
  if (hl > 0) (void)io_write_all(fd, hdr, static_cast<size_t>(hl));
  if (body && len > 0) (void)io_write_all(fd, body, len);
}

void write_json_http(int fd, int code, const char* reason, NSDictionary* obj) {
  NSData* d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
  if (!d) {
    const char* e = "{\"ok\":false}";
    write_http(fd, 500, "Internal Server Error", "application/json", e, strlen(e));
    return;
  }
  write_http(fd, code, reason, "application/json", d.bytes, d.length);
}

void handle_framed_json(int fd, uint32_t req_len) {
  if (req_len == 0 || req_len > 1500000u) return;
  Bytes payload(req_len);
  if (!io_read_all(fd, payload.data(), req_len)) return;

  NSData* raw = [NSData dataWithBytes:payload.data() length:payload.size()];
  id parsed = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
  if (![parsed isKindOfClass:[NSDictionary class]]) return;
  NSDictionary* req = (NSDictionary*)parsed;

  NSString* op = [req[@"op"] isKindOfClass:[NSString class]] ? req[@"op"] : nil;
  NSString* nonce = [req[@"nonce"] isKindOfClass:[NSString class]] ? req[@"nonce"] : nil;
  NSNumber* reqId = [req[@"request"] isKindOfClass:[NSNumber class]] ? req[@"request"] : nil;
  NSString* bodyB64 = [req[@"body"] isKindOfClass:[NSString class]] ? req[@"body"] : nil;

  if (!op || ![op isEqualToString:@"nac-sign"] || !nonce || !reqId || !bodyB64) return;
  if (!g_shared_nonce.empty() && !ct_str_equal(nonce.UTF8String ?: "", g_shared_nonce)) {
    logf("WARN   framed nac-sign rejected bad nonce");
    return;
  }

  NSData* bodyData = [[NSData alloc] initWithBase64EncodedString:bodyB64
                                                         options:NSDataBase64DecodingIgnoreUnknownCharacters];
  if (!bodyData || bodyData.length == 0 || bodyData.length > (1024u * 1024u)) return;

  Bytes sig;
  std::string err;
  if (!g_daemon->sign(static_cast<const uint8_t*>(bodyData.bytes), bodyData.length, sig, &err) || sig.empty()) {
    return;
  }

  NSString* sigB64 = [[NSData dataWithBytes:sig.data() length:sig.size()] base64EncodedStringWithOptions:0];
  if (!sigB64) return;
  NSDictionary* rep = @{
    @"nonce": nonce,
    @"request": reqId,
    @"signature": sigB64,
  };
  NSData* wire = [NSJSONSerialization dataWithJSONObject:rep options:0 error:nil];
  if (!wire || wire.length == 0 || wire.length > 32768u) return;
  uint32_t net_len = htonl(static_cast<uint32_t>(wire.length));
  (void)io_write_all(fd, &net_len, sizeof(net_len));
  (void)io_write_all(fd, wire.bytes, wire.length);
}

void handle_http(int fd, const uint8_t prefix[4]) {
  std::vector<uint8_t> buf(prefix, prefix + 4);
  buf.reserve(4096);
  uint8_t tmp[4096];
  size_t hdr_end = std::string::npos;
  size_t content_len = 0;

  while (buf.size() < 1024 * 1024) {
    ssize_t r = read(fd, tmp, sizeof(tmp));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    buf.insert(buf.end(), tmp, tmp + r);
    if (hdr_end == std::string::npos && buf.size() >= 4) {
      std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
      size_t pos = sv.find("\r\n\r\n");
      if (pos != std::string_view::npos) {
        hdr_end = pos + 4;
        std::string hdrs(sv.substr(0, pos));
        size_t lp = 0;
        while (lp < hdrs.size()) {
          size_t eol = hdrs.find("\r\n", lp);
          std::string line = (eol == std::string::npos) ? hdrs.substr(lp) : hdrs.substr(lp, eol - lp);
          std::string lower = line;
          for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c += ('a' - 'A');
          }
          if (lower.rfind("content-length:", 0) == 0) {
            content_len = strtoull(line.c_str() + 15, nullptr, 10);
          }
          if (eol == std::string::npos) break;
          lp = eol + 2;
        }
      }
    }
    if (hdr_end != std::string::npos && buf.size() >= hdr_end + content_len) break;
  }

  if (hdr_end == std::string::npos) return;
  std::string first_line(
      reinterpret_cast<const char*>(buf.data()),
      std::string_view(reinterpret_cast<const char*>(buf.data()), hdr_end).find("\r\n"));
  size_t sp1 = first_line.find(' ');
  size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
  if (sp1 == std::string::npos || sp2 == std::string::npos) {
    write_json_http(fd, 400, "Bad Request", @{@"error": @"malformed"});
    return;
  }
  std::string method = first_line.substr(0, sp1);
  std::string target = first_line.substr(sp1 + 1, sp2 - sp1 - 1);
  std::string path = target.substr(0, target.find('?'));

  if (method == "GET" && (path == "/health" || path == "/absinthe-healthz")) {
    write_json_http(fd, 200, "OK", g_daemon->health());
  } else if (method == "GET" && path == "/v1/apns/status") {
    write_json_http(fd, 200, "OK", g_daemon->apns_status_dict());
  } else if (method == "POST" && path == "/v1/apns/mint") {
    struct timeval tv{120, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    bool force = (target.find("force=1") != std::string::npos ||
                  target.find("force=true") != std::string::npos);
    NacDaemon::ApnsMintResult res;
    if (g_daemon->ensure_apns_identity(force, res)) {
      write_json_http(fd, 200, "OK", @{
        @"ok": @YES,
        @"minted": @(res.minted),
        @"skipped": @(res.skipped),
        @"p12_bytes": @(res.p12_bytes),
        @"issuer": [NSString stringWithUTF8String:res.issuer.c_str()] ?: @"",
        @"not_after": @(static_cast<long long>(res.not_after)),
        @"days_remaining": @(static_cast<long long>(res.days_remaining)),
        @"duration_ms": @(static_cast<long long>(res.duration_ms)),
        @"apsd_restarted": @(res.apsd_restarted),
      });
    } else {
      write_json_http(fd, 503, "Service Unavailable", @{
        @"ok": @NO,
        @"duration_ms": @(static_cast<long long>(res.duration_ms)),
        @"error": [NSString stringWithUTF8String:res.error.c_str()] ?: @"mint_failed",
      });
    }
  } else if (method == "POST" && (path == "/absinthe-sign" || path == "/absinthe")) {
    const uint8_t* bptr =
        (buf.size() > hdr_end) ? (buf.data() + hdr_end) : reinterpret_cast<const uint8_t*>("");
    size_t blen = (buf.size() > hdr_end) ? (buf.size() - hdr_end) : 0;
    if (content_len > 0 && blen > content_len) blen = content_len;
    Bytes sig;
    std::string err;
    if (g_daemon->sign(bptr, blen, sig, &err) && !sig.empty()) {
      write_http(fd, 200, "OK", "application/octet-stream", sig.data(), sig.size());
    } else {
      write_json_http(fd, 503, "Service Unavailable",
                      @{@"ok": @NO, @"error": [NSString stringWithUTF8String:err.c_str()]});
    }
  } else {
    write_json_http(fd, 404, "Not Found", @{@"error": @"not_found"});
  }
}

void* handle_client(void* arg) {
  int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  @autoreleasepool {
    struct timeval tv{30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t prefix[4];
    if (io_read_all(fd, prefix, 4)) {
      if (memcmp(prefix, "GET ", 4) == 0 || memcmp(prefix, "POST", 4) == 0) {
        handle_http(fd, prefix);
      } else {
        uint32_t net_len = 0;
        memcpy(&net_len, prefix, 4);
        handle_framed_json(fd, ntohl(net_len));
      }
    }
    close(fd);
  }
  return nullptr;
}
