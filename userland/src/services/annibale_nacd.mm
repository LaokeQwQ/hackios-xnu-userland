// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Standalone on-device Absinthe / NAC signing daemon for Redmi K90 (annibale) iOS 26 (127.0.0.1:19836).
// Adapted from tiann/iauth src/idroid_nacd.mm (GPL-3.0-or-later), linking:
//   - WindySha/iOSStore (MIT; core/emu/assets/sap HTTP Range & Mach-O loader subset)
//   - Unicorn Engine 2.1.1 (GPL-2.0-or-later; pure arm64 non-PAC strict W^X mprotect)
//
// Zero Apple binaries are shipped in this repository or boot image: macOS 27.0.1 (26A434)
// AppleAccount is extracted on demand from Apple's official pinned restore archive via
// authenticated AEA/APFS/dyld-cache HTTP Range requests (~55 MB once), verified against
// its pinned SHA-256 digest, and cached under /private/var/hakios/nac/.

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include "assets/apfs.h"
#include "assets/dyld_export.h"
#include "assets/sap_aea.h"
#include "assets/sap_archive.h"
#include "assets/sap_remote.h"
#include "assets/sap_system_os.h"
#include "core/bytes.h"
#include "core/crypto.h"
#include "core/error.h"
#include "core/http.h"
#include "core/operation.h"
#include "emu/unicorn_engine.h"
#include "annibale_apns_crypto.h"
#include "sap/machimage.h"
#include "sap/sap_machine.h"
#include "sap/sap_prelinked.h"
#include "sap/sap_shims.h"

#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <functional>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <pthread.h>
#include <set>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using namespace ipa;

#ifndef ANNIBALE_NACD_VERSION
#define ANNIBALE_NACD_VERSION "1.1.0"
#endif

constexpr uint16_t kDefaultPort = 19836;
constexpr const char* kHakiosDataDir = "/private/var/hakios";
constexpr const char* kDefaultStateDir = "/private/var/hakios/nac";
constexpr const char* kAdiStatePath = "/private/var/hakios/adi/state.json";
constexpr const char* kNacConfPath = "/private/var/hakios/nac_signer.conf";
constexpr const char* kManagedMarker = "# managed-by: annibale_nacd";
constexpr const char* kLogPath = "/tmp/annibale_nacd.log";
constexpr const char* kLogBackupPath = "/tmp/annibale_nacd.log.1";
constexpr long kLogMaxBytes = 512 * 1024;
constexpr int64_t kSessionTtlMs = 540LL * 1000LL;   // 9 minutes
constexpr int64_t kIdleTeardownMs = 180LL * 1000LL; // 3 minutes idle -> free Unicorn 32 MiB buffer

constexpr const char* kAppleAccountImagePath =
    "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
constexpr const char* kAppleAccountSha256 =
    "3ce4f8abcfadbd1728983b7f55b23098ef2ac14a3ea6f821d43e47dd79bbd145";

constexpr const char* kApsdImagePath =
    "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd";
constexpr const char* kApsdSha256 =
    "31f8c66c156050454a3545136098aa1eeddd864f19c59672618198cdef98834f";
constexpr uint64_t kApsdSignFnOffset = 0x1287ccULL;
constexpr uint64_t kApsdLoadBase = 0x0000'0004'0000'0000ULL;

constexpr const char* kAlbertMacActivationUrl =
    "https://albert.apple.com/deviceservices/deviceActivation?device=MacOS";
constexpr const char* kApnsP12Primary = "/private/var/hakios/apns_identity.p12";
constexpr const char* kApnsP12FallbackDir = "/private/var/mobile/Library/ApplePushService";
constexpr const char* kApnsP12Fallback = "/private/var/mobile/Library/ApplePushService/apns_identity.p12";
constexpr const char* kApnsTokenPath = "/private/var/hakios/apns_token.txt";
constexpr int64_t kApnsRenewMarginDays = 30;
constexpr uid_t kMobileUid = 501;
constexpr gid_t kMobileGid = 501;

constexpr const char* kNacCertUrl = "https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0";
constexpr const char* kNacSessionUrl = "https://setup.icloud.com/setup/qualify/session";

pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
FILE* g_log_fp = nullptr;
bool g_log_stderr = false;
std::atomic<bool> g_stop{false};
std::string g_shared_nonce;

int64_t monotonic_ms() {
  struct timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return static_cast<int64_t>(time(nullptr)) * 1000LL;
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

void log_open() {
  pthread_mutex_lock(&g_log_mu);
  if (!g_log_fp) {
    g_log_fp = fopen(kLogPath, "a");
    if (g_log_fp) chmod(kLogPath, 0644);
  }
  pthread_mutex_unlock(&g_log_mu);
}

void logf(const char* fmt, ...) {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  struct tm tm_buf{};
  localtime_r(&tv.tv_sec, &tm_buf);

  char msg[1536];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);

  char line[1664];
  snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] %s\n",
           tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
           static_cast<int>(tv.tv_usec / 1000), msg);

  pthread_mutex_lock(&g_log_mu);
  if (g_log_fp) {
    if (ftell(g_log_fp) >= kLogMaxBytes) {
      fclose(g_log_fp);
      rename(kLogPath, kLogBackupPath);
      g_log_fp = fopen(kLogPath, "a");
      if (g_log_fp) chmod(kLogPath, 0644);
    }
    if (g_log_fp) {
      fputs(line, g_log_fp);
      fflush(g_log_fp);
    }
  }
  if (g_log_stderr || !g_log_fp) {
    fputs(line, stderr);
    fflush(stderr);
  }
  pthread_mutex_unlock(&g_log_mu);
}

bool ct_str_equal(const std::string& a, const std::string& b) {
  if (a.size() != b.size() || a.empty()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

bool read_file_bytes(const std::string& path, size_t max_bytes, Bytes& out) {
  out.clear();
  int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size <= 0 || static_cast<size_t>(st.st_size) > max_bytes) {
    close(fd);
    return false;
  }
  out.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < out.size()) {
    ssize_t r = read(fd, out.data() + off, out.size() - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) {
      close(fd);
      out.clear();
      return false;
    }
    off += static_cast<size_t>(r);
  }
  close(fd);
  return true;
}

bool write_file_atomic_owned(const std::string& path, const void* data, size_t len,
                             mode_t mode, uid_t uid, gid_t gid) {
  std::string tmp = path + ".tmp";
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0) return false;
  const uint8_t* p = static_cast<const uint8_t*>(data);
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, p + off, len - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      unlink(tmp.c_str());
      return false;
    }
    off += static_cast<size_t>(w);
  }
  if (uid != static_cast<uid_t>(-1) || gid != static_cast<gid_t>(-1)) {
    (void)fchown(fd, uid, gid);
  }
  fchmod(fd, mode);
  fsync(fd);
  close(fd);
  if (rename(tmp.c_str(), path.c_str()) != 0) {
    unlink(tmp.c_str());
    return false;
  }
  return true;
}

bool write_file_atomic(const std::string& path, const void* data, size_t len, mode_t mode = 0600) {
  return write_file_atomic_owned(path, data, len, mode,
                                 static_cast<uid_t>(-1), static_cast<gid_t>(-1));
}

bool verify_sha256(const uint8_t* data, size_t len, const char* expected_hex, char out_hex[65]) {
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(data, static_cast<CC_LONG>(len), digest);
  static const char kHex[] = "0123456789abcdef";
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
    out_hex[i * 2] = kHex[(digest[i] >> 4) & 0xf];
    out_hex[i * 2 + 1] = kHex[digest[i] & 0xf];
  }
  out_hex[64] = '\0';
  return strcasecmp(out_hex, expected_hex) == 0;
}

// Auto-manage /private/var/hakios/nac_signer.conf unless user placed a manual config.
bool ensure_nac_signer_conf(uint16_t port, std::string& out_nonce) {
  Bytes existing;
  if (read_file_bytes(kNacConfPath, 2048, existing)) {
    std::string txt(existing.begin(), existing.end());
    if (txt.find(kManagedMarker) == std::string::npos) {
      logf("CONF   preserving user-managed %s", kNacConfPath);
      size_t pos = 0;
      while (pos < txt.size()) {
        size_t eol = txt.find('\n', pos);
        std::string line = (eol == std::string::npos) ? txt.substr(pos) : txt.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("nonce=", 0) == 0 && line.size() > 6) {
          out_nonce = line.substr(6);
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
      }
      return true;
    }
  }

  uint8_t rnd[16];
  arc4random_buf(rnd, sizeof(rnd));
  static const char kHex[] = "0123456789abcdef";
  char nbuf[33];
  for (int i = 0; i < 16; ++i) {
    nbuf[i * 2] = kHex[(rnd[i] >> 4) & 0xf];
    nbuf[i * 2 + 1] = kHex[rnd[i] & 0xf];
  }
  nbuf[32] = '\0';
  out_nonce = nbuf;

  char conf[256];
  int n = snprintf(conf, sizeof(conf),
                   "%s\nenabled=1\nendpoint=127.0.0.1:%u\nnonce=%s\n",
                   kManagedMarker, static_cast<unsigned>(port), nbuf);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(conf)) return false;
  mkdir(kHakiosDataDir, 0755);
  // Must be 0644 (root:wheel) so uid=501 (mobile) daemons can read it
  if (!write_file_atomic_owned(kNacConfPath, conf, static_cast<size_t>(n), 0644, 0, 0)) {
    logf("WARN   failed to write %s (errno=%d)", kNacConfPath, errno);
    return false;
  }
  logf("CONF   auto-armed %s (0644 root:wheel) -> 127.0.0.1:%u",
       kNacConfPath, static_cast<unsigned>(port));
  return true;
}

#include "annibale_nacd_emu.inc"
#include "annibale_nacd_apns.inc"

// --- Daemon state machine with idle Unicorn memory release ---

class NacDaemon {
 public:
  explicit NacDaemon(std::string state_dir) : state_dir_(std::move(state_dir)) {
    pthread_cond_init(&idle_cv_, nullptr);
  }
  ~NacDaemon() {
    stop_idle_reaper();
    pthread_mutex_lock(&mu_);
    teardown_session_locked();
    engine_.reset();
    pthread_mutex_unlock(&mu_);
    pthread_cond_destroy(&idle_cv_);
  }

  void init_dirs() {
    mkdir(kHakiosDataDir, 0755);
    mkdir(state_dir_.c_str(), 0700);
    chmod(state_dir_.c_str(), 0700);
  }

  void start_idle_reaper() {
    if (reaper_started_) return;
    if (pthread_create(&reaper_tid_, nullptr, reaper_entry, this) == 0) {
      reaper_started_ = true;
    }
  }

  void stop_idle_reaper() {
    if (!reaper_started_) return;
    pthread_mutex_lock(&mu_);
    reaper_stop_ = true;
    pthread_cond_broadcast(&idle_cv_);
    pthread_mutex_unlock(&mu_);
    pthread_join(reaper_tid_, nullptr);
    reaper_started_ = false;
  }

  bool ensure_image_cached() {
    pthread_mutex_lock(&mu_);
    Bytes buf;
    bool ok = load_or_fetch_image_locked(buf);
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  bool sign(const uint8_t* data, size_t len, Bytes& sig_out, std::string* err_out) {
    pthread_mutex_lock(&mu_);
    bool ok = sign_locked(data, len, sig_out, err_out);
    if (!ok && engine_) {
      logf("NAC    retrying sign with fresh session...");
      teardown_session_locked();
      ok = sign_locked(data, len, sig_out, err_out);
    }
    if (engine_) {
      last_used_ms_ = monotonic_ms();
      pthread_cond_signal(&idle_cv_);
    }
    pthread_mutex_unlock(&mu_);
    return ok;
  }

  struct ApnsStatus {
    bool present = false;
    bool valid = false;
    bool needs_renewal = true;
    bool apsd_cached = false;
    time_t not_before = 0;
    time_t not_after = 0;
    int64_t days_remaining = 0;
    std::string issuer;
    uint64_t minted_count = 0;
    std::string last_error;
  };

  struct ApnsMintResult {
    bool ok = false;
    bool minted = false;
    bool skipped = false;
    size_t p12_bytes = 0;
    time_t not_after = 0;
    int64_t days_remaining = 0;
    int64_t duration_ms = 0;
    int apsd_restarted = 0;
    std::string issuer;
    std::string error;
  };

  ApnsStatus inspect_apns_status() {
    ApnsStatus st;
    st.apsd_cached = (access(apsd_cache_path().c_str(), R_OK) == 0);
    pthread_mutex_lock(&mu_);
    st.minted_count = apns_minted_count_;
    st.last_error = apns_last_error_;
    pthread_mutex_unlock(&mu_);

    Bytes raw;
    bool found = read_file_bytes(kApnsP12Primary, 65536, raw) ||
                 read_file_bytes(kApnsP12Fallback, 65536, raw);
    st.present = found;
    if (!found) return st;

    annibale_apns::X509BasicInfo info{};
    std::string verr;
    if (validate_p12_with_security(raw, "", info, &verr)) {
      time_t now = std::time(nullptr);
      st.valid = (info.not_after > now);
      st.not_before = info.not_before;
      st.not_after = info.not_after;
      st.days_remaining = (info.not_after > now) ? ((info.not_after - now) / 86400LL) : 0;
      st.needs_renewal = annibale_apns::cert_needs_renewal(info.not_after, now, kApnsRenewMarginDays);
      st.issuer = info.issuer_cn;
    } else if (st.last_error.empty()) {
      st.last_error = verr;
    }
    return st;
  }

  NSDictionary* apns_status_dict() {
    ApnsStatus st = inspect_apns_status();
    return @{
      @"ok": @YES,
      @"version": @ANNIBALE_NACD_VERSION,
      @"present": @(st.present),
      @"valid": @(st.valid),
      @"needs_renewal": @(st.needs_renewal),
      @"apsd_cached": @(st.apsd_cached),
      @"issuer": [NSString stringWithUTF8String:st.issuer.c_str()] ?: @"",
      @"not_after": @(static_cast<long long>(st.not_after)),
      @"days_remaining": @(static_cast<long long>(st.days_remaining)),
      @"minted_count": @(st.minted_count),
      @"last_error": [NSString stringWithUTF8String:st.last_error.c_str()] ?: @"",
    };
  }

  bool ensure_apns_identity(bool force, ApnsMintResult& res) {
    res = {};
    int64_t t0 = monotonic_ms();
    if (!force) {
      ApnsStatus cur = inspect_apns_status();
      if (cur.valid && !cur.needs_renewal) {
        res.ok = true;
        res.skipped = true;
        res.issuer = cur.issuer;
        res.not_after = cur.not_after;
        res.days_remaining = cur.days_remaining;
        res.duration_ms = monotonic_ms() - t0;
        return true;
      }
    }

    pthread_mutex_lock(&mu_);
    bool ok = mint_apns_locked(res);
    if (ok) {
      ++apns_minted_count_;
      apns_last_error_.clear();
    } else {
      apns_last_error_ = res.error;
    }
    pthread_mutex_unlock(&mu_);
    res.duration_ms = monotonic_ms() - t0;
    return ok;
  }

  NSDictionary* health() {
    ApnsStatus apns = inspect_apns_status();
    pthread_mutex_lock(&mu_);
    bool cached = (access(image_cache_path().c_str(), R_OK) == 0);
    bool eng = (engine_ != nullptr);
    bool sess = (nac_ctx_ != 0 && (monotonic_ms() - nac_established_ms_) < kSessionTtlMs);
    uint64_t hs = handshakes_;
    uint64_t sc = signed_count_;
    uint64_t td = idle_teardowns_;
    pthread_mutex_unlock(&mu_);
    return @{
      @"ok": @YES,
      @"version": @ANNIBALE_NACD_VERSION,
      @"signer": @"annibale_nacd (Unicorn ARM64 W^X + macOS 26A434 NAC & Zero-VM APNs)",
      @"appleaccount_cached": @(cached),
      @"apsd_cached": @(apns.apsd_cached),
      @"apns_ready": @(apns.valid),
      @"apns_days_remaining": @(static_cast<long long>(apns.days_remaining)),
      @"engine_ready": @(eng),
      @"session_ready": @(sess),
      @"handshakes": @(hs),
      @"signed_count": @(sc),
      @"idle_teardowns": @(td),
    };
  }

 private:
  std::string image_cache_path() const { return state_dir_ + "/AppleAccount_26A434"; }
  std::string apsd_cache_path() const { return state_dir_ + "/apsd_26A434"; }

  bool load_or_fetch_apsd_locked(Bytes& buf, std::string& err_out) {
    char sha_hex[65] = {0};
    if (read_file_bytes(apsd_cache_path(), 16 * 1024 * 1024, buf) &&
        verify_sha256(buf.data(), buf.size(), kApsdSha256, sha_hex)) {
      return true;
    }

    int64_t t0 = monotonic_ms();
    uint64_t b0 = assets::detail::fetched_bytes();
    uint64_t r0 = assets::detail::range_requests();
    logf("APNS   extracting macOS 27.0.1 (26A434) apsd via HTTP Range...");
    try {
      auto restore = assets::detail::PinnedRestore::open();
      auto aea = assets::detail::AeaReader::open(restore.remote, restore.file_system);
      auto vol = assets::detail::ApfsVolume::open(aea);
      Bytes exported = vol.read_file(kApsdImagePath);
      if (!verify_sha256(exported.data(), exported.size(), kApsdSha256, sha_hex)) {
        err_out = std::string("apsd SHA-256 mismatch: ") + sha_hex;
        logf("ERROR  %s", err_out.c_str());
        return false;
      }
      int64_t elapsed = monotonic_ms() - t0;
      double dl_mb = static_cast<double>(assets::detail::fetched_bytes() - b0) / 1e6;
      uint64_t reqs = assets::detail::range_requests() - r0;
      if (write_file_atomic(apsd_cache_path(), exported.data(), exported.size(), 0600)) {
        logf("APNS   cached verified apsd_26A434 (%zu B sha256=%.16s dl=%.2fMB reqs=%llu in %lldms)",
             exported.size(), sha_hex, dl_mb, static_cast<unsigned long long>(reqs),
             static_cast<long long>(elapsed));
      } else {
        logf("WARN   verified apsd_26A434 (%zu B) but cache write failed (errno=%d)",
             exported.size(), errno);
      }
      buf = std::move(exported);
      return true;
    } catch (const std::exception& e) {
      err_out = std::string("apsd extraction failed: ") + e.what();
      logf("ERROR  %s", err_out.c_str());
      return false;
    }
  }

  bool mint_apns_locked(ApnsMintResult& res) {
    if (engine_) {
      teardown_session_locked();
      engine_.reset();
    }

    Bytes apsd_buf;
    if (!load_or_fetch_apsd_locked(apsd_buf, res.error)) return false;

    @autoreleasepool {
      NSDictionary* keyAttrs = @{
        (__bridge id)kSecAttrKeyType : (__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeySizeInBits : @1024,
        (__bridge id)kSecAttrIsPermanent : @NO,
      };
      CFErrorRef cfErr = nullptr;
      SecKeyRef privKey = SecKeyCreateRandomKey((__bridge CFDictionaryRef)keyAttrs, &cfErr);
      if (!privKey) {
        res.error = "SecKeyCreateRandomKey(RSA-1024) failed";
        if (cfErr) CFRelease(cfErr);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
      CFDataRef privData = pubKey ? SecKeyCopyExternalRepresentation(privKey, &cfErr) : nullptr;
      if (cfErr) { CFRelease(cfErr); cfErr = nullptr; }
      CFDataRef pubData = (pubKey && privData) ? SecKeyCopyExternalRepresentation(pubKey, &cfErr) : nullptr;
      if (cfErr) { CFRelease(cfErr); cfErr = nullptr; }

      if (!pubKey || !privData || !pubData) {
        if (privData) CFRelease(privData);
        if (pubData) CFRelease(pubData);
        if (pubKey) CFRelease(pubKey);
        CFRelease(privKey);
        res.error = "RSA-1024 key export failed";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      annibale_apns::Bytes priv_pkcs1(CFDataGetBytePtr(privData),
                                      CFDataGetBytePtr(privData) + CFDataGetLength(privData));
      annibale_apns::Bytes pub_pkcs1(CFDataGetBytePtr(pubData),
                                     CFDataGetBytePtr(pubData) + CFDataGetLength(pubData));
      CFRelease(privData);
      CFRelease(pubData);
      CFRelease(pubKey);

      auto zero_priv = [&]() { annibale_apns::secure_zero(priv_pkcs1.data(), priv_pkcs1.size()); };

      annibale_apns::Bytes csr_info = annibale_apns::build_pkcs10_csr_info_der(pub_pkcs1, "Client Push Certificate");
      NSData* csrInfoData = [NSData dataWithBytes:csr_info.data() length:csr_info.size()];
      CFDataRef csrSigData = SecKeyCreateSignature(
          privKey, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1,
          (__bridge CFDataRef)csrInfoData, &cfErr);
      CFRelease(privKey);
      if (!csrSigData) {
        if (cfErr) CFRelease(cfErr);
        zero_priv();
        res.error = "SecKeyCreateSignature(CSR SHA-1) failed";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      annibale_apns::Bytes csr_sig(CFDataGetBytePtr(csrSigData),
                                   CFDataGetBytePtr(csrSigData) + CFDataGetLength(csrSigData));
      CFRelease(csrSigData);
      std::string csr_pem = annibale_apns::build_pkcs10_csr_pem(csr_info, csr_sig);

      SyntheticIdentity ident = SyntheticIdentity::load_or_create(state_dir_);
      NSString* actRand = [[NSUUID UUID] UUIDString];
      NSString* udidStr = [NSString stringWithUTF8String:ident.platform_uuid.c_str()] ?: [[NSUUID UUID] UUIDString];
      NSString* serialStr = [NSString stringWithUTF8String:ident.serial_number.c_str()] ?: @"C02ZJ123MD";
      NSString* prodType = [NSString stringWithUTF8String:ident.hw_model.c_str()] ?: @"Mac14,2";
      NSData* csrPemData = [NSData dataWithBytes:csr_pem.data() length:csr_pem.size()];

      NSDictionary* actDict = @{
        @"ActivationRandomness" : actRand,
        @"ActivationState" : @"Unactivated",
        @"BuildVersion" : @"26A434",
        @"DeviceCertRequest" : csrPemData,
        @"DeviceClass" : @"MacOS",
        @"ProductType" : prodType,
        @"ProductVersion" : @"27.0.1",
        @"SerialNumber" : serialStr,
        @"UniqueDeviceID" : udidStr,
      };
      NSData* actXmlData = [NSPropertyListSerialization
          dataWithPropertyList:actDict
                        format:NSPropertyListXMLFormat_v1_0
                       options:0
                         error:nil];
      if (!actXmlData || actXmlData.length == 0) {
        zero_priv();
        res.error = "ActivationInfoXML serialization failed";
        return false;
      }

      auto digest_info = annibale_apns::build_sha1_digest_info(
          static_cast<const uint8_t*>(actXmlData.bytes), actXmlData.length);
      Bytes fp_sig, fp_chain;
      if (!sign_albert_digest_with_apsd(apsd_buf, digest_info, fp_sig, fp_chain, &res.error)) {
        zero_priv();
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      NSDictionary* outerDict = @{
        @"ActivationInfoComplete" : @YES,
        @"ActivationInfoXML" : actXmlData,
        @"FairPlayCertChain" : [NSData dataWithBytes:fp_chain.data() length:fp_chain.size()],
        @"FairPlaySignature" : [NSData dataWithBytes:fp_sig.data() length:fp_sig.size()],
      };
      NSData* outerXmlData = [NSPropertyListSerialization
          dataWithPropertyList:outerDict
                        format:NSPropertyListXMLFormat_v1_0
                       options:0
                         error:nil];
      if (!outerXmlData || outerXmlData.length == 0) {
        zero_priv();
        res.error = "outer plist serialization failed";
        return false;
      }

      std::string_view outer_sv(static_cast<const char*>(outerXmlData.bytes), outerXmlData.length);
      std::string form_body = "activation-info=" + annibale_apns::url_encode_form_value(outer_sv);

      http::Response resp;
      try {
        http::Request req;
        req.method = "POST";
        req.url = kAlbertMacActivationUrl;
        req.headers.set("Content-Type", "application/x-www-form-urlencoded");
        req.body = Bytes(form_body.begin(), form_body.end());
        resp = http::send(req, 2 * 1024 * 1024);
      } catch (const std::exception& e) {
        zero_priv();
        res.error = std::string("albert POST exception: ") + e.what();
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      if (resp.status != 200 || resp.body.empty()) {
        zero_priv();
        res.error = "albert HTTP " + std::to_string(resp.status);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      std::string plist_xml;
      std::string_view resp_sv(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
      if (!annibale_apns::extract_plist_from_albert_xml(resp_sv, plist_xml)) {
        zero_priv();
        res.error = "albert response missing <plist>";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      NSData* plData = [NSData dataWithBytes:plist_xml.data() length:plist_xml.size()];
      id plObj = [NSPropertyListSerialization propertyListWithData:plData
                                                           options:NSPropertyListImmutable
                                                            format:nullptr
                                                             error:nil];
      NSDictionary* root = [plObj isKindOfClass:[NSDictionary class]] ? (NSDictionary*)plObj : nil;
      NSDictionary* da = [root[@"device-activation"] isKindOfClass:[NSDictionary class]]
                             ? root[@"device-activation"]
                             : root;
      NSDictionary* ar = [da[@"activation-record"] isKindOfClass:[NSDictionary class]]
                             ? da[@"activation-record"]
                             : da;
      NSData* devCertData = [ar[@"DeviceCertificate"] isKindOfClass:[NSData class]]
                                ? ar[@"DeviceCertificate"]
                                : nil;
      if (!devCertData || devCertData.length < 200) {
        zero_priv();
        res.error = "albert returned empty DeviceCertificate";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      annibale_apns::Bytes cert_der;
      std::string_view cert_sv(static_cast<const char*>(devCertData.bytes), devCertData.length);
      if (cert_sv.find("-----BEGIN CERTIFICATE-----") != std::string_view::npos) {
        if (!annibale_apns::pem_decode(cert_sv, "CERTIFICATE", cert_der)) {
          zero_priv();
          res.error = "DeviceCertificate PEM decode failed";
          return false;
        }
      } else {
        const uint8_t* p = static_cast<const uint8_t*>(devCertData.bytes);
        cert_der.assign(p, p + devCertData.length);
      }

      annibale_apns::Bytes p12;
      bool packed = annibale_apns::build_pkcs12_legacy_3des_sha1(
          cert_der, priv_pkcs1, "", "Apple Push Services", p12);
      zero_priv();
      if (!packed || p12.empty()) {
        res.error = "PKCS#12 encoding failed";
        return false;
      }

      annibale_apns::X509BasicInfo info{};
      if (!validate_p12_with_security(p12, "", info, &res.error)) {
        logf("ERROR  APNS self-verify failed: %s", res.error.c_str());
        return false;
      }

      mkdir(kHakiosDataDir, 0755);
      if (mkdir(kApnsP12FallbackDir, 0755) == 0) {
        (void)chown(kApnsP12FallbackDir, kMobileUid, kMobileGid);
      }
      bool ok1 = write_file_atomic_owned(kApnsP12Primary, p12.data(), p12.size(),
                                         0600, kMobileUid, kMobileGid);
      bool ok2 = write_file_atomic_owned(kApnsP12Fallback, p12.data(), p12.size(),
                                         0600, kMobileUid, kMobileGid);
      size_t p12_sz = p12.size();
      annibale_apns::secure_zero(p12.data(), p12.size());
      if (!ok1 && !ok2) {
        res.error = "failed to write apns_identity.p12 (errno=" + std::to_string(errno) + ")";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      (void)unlink("/private/var/hakios/apns_identity.pass");
      (void)unlink("/private/var/mobile/Library/ApplePushService/apns_identity.pass");
      (void)unlink(kApnsTokenPath);

      int restarted = restart_apsd_process();
      time_t now = std::time(nullptr);
      res.ok = true;
      res.minted = true;
      res.p12_bytes = p12_sz;
      res.issuer = info.issuer_cn;
      res.not_after = info.not_after;
      res.days_remaining = (info.not_after > now) ? ((info.not_after - now) / 86400LL) : 0;
      res.apsd_restarted = restarted;

      logf("APNS   zero-VM identity minted OK (p12=%zu B issuer='%s' days=%lld apsd_restarted=%d)",
           res.p12_bytes, res.issuer.c_str(), static_cast<long long>(res.days_remaining), restarted);
      return true;
    }
  }

  static void* reaper_entry(void* arg) {
    static_cast<NacDaemon*>(arg)->reaper_loop();
    return nullptr;
  }

  void reaper_loop() {
    pthread_mutex_lock(&mu_);
    while (!reaper_stop_ && !g_stop.load()) {
      if (!engine_) {
        pthread_cond_wait(&idle_cv_, &mu_);
        continue;
      }
      int64_t now = monotonic_ms();
      int64_t elapsed = now - last_used_ms_;
      if (elapsed >= kIdleTeardownMs) {
        teardown_session_locked();
        engine_.reset();
        ++idle_teardowns_;
        logf("IDLE   released Unicorn ARM64 engine after %llds idle (teardowns=%llu)",
             static_cast<long long>(elapsed / 1000LL),
             static_cast<unsigned long long>(idle_teardowns_));
        continue;
      }
      int64_t rem_ms = kIdleTeardownMs - elapsed;
      struct timeval tv{};
      gettimeofday(&tv, nullptr);
      struct timespec ts{};
      int64_t nsec = static_cast<int64_t>(tv.tv_usec) * 1000LL + (rem_ms % 1000LL) * 1000000LL;
      ts.tv_sec = tv.tv_sec + static_cast<time_t>(rem_ms / 1000LL) + static_cast<time_t>(nsec / 1000000000LL);
      ts.tv_nsec = static_cast<long>(nsec % 1000000000LL);
      pthread_cond_timedwait(&idle_cv_, &mu_, &ts);
    }
    pthread_mutex_unlock(&mu_);
  }

  bool load_or_fetch_image_locked(Bytes& buf) {
    char sha_hex[65] = {0};
    if (read_file_bytes(image_cache_path(), 16 * 1024 * 1024, buf) &&
        verify_sha256(buf.data(), buf.size(), kAppleAccountSha256, sha_hex)) {
      return true;
    }

    int64_t t0 = monotonic_ms();
    uint64_t b0 = assets::detail::fetched_bytes();
    uint64_t r0 = assets::detail::range_requests();
    logf("FETCH  extracting macOS 27.0.1 (26A434) AppleAccount via HTTP Range...");
    try {
      auto restore = assets::detail::PinnedRestore::open();
      auto system_os = assets::detail::SystemOsCache::open(restore);
      Bytes exported = assets::detail::export_image(system_os, kAppleAccountImagePath);
      if (!verify_sha256(exported.data(), exported.size(), kAppleAccountSha256, sha_hex)) {
        logf("ERROR  AppleAccount SHA-256 mismatch: got %.16s", sha_hex);
        return false;
      }
      int64_t elapsed = monotonic_ms() - t0;
      double dl_mb = static_cast<double>(assets::detail::fetched_bytes() - b0) / 1e6;
      uint64_t reqs = assets::detail::range_requests() - r0;
      if (write_file_atomic(image_cache_path(), exported.data(), exported.size(), 0600)) {
        logf("FETCH  cached verified AppleAccount_26A434 (%zu B sha256=%.16s dl=%.2fMB reqs=%llu in %lldms)",
             exported.size(), sha_hex, dl_mb, static_cast<unsigned long long>(reqs),
             static_cast<long long>(elapsed));
      } else {
        logf("WARN   verified AppleAccount_26A434 (%zu B) but failed to cache (errno=%d)",
             exported.size(), errno);
      }
      buf = std::move(exported);
      return true;
    } catch (const std::exception& e) {
      logf("ERROR  AppleAccount extraction failed: %s", e.what());
      return false;
    }
  }

  bool ensure_engine_locked(std::string* err_out) {
    if (engine_) return true;
    Bytes buf;
    if (!load_or_fetch_image_locked(buf)) {
      if (err_out) *err_out = "AppleAccount_26A434 unavailable";
      return false;
    }
    try {
      SyntheticIdentity ident = SyntheticIdentity::load_or_create(state_dir_);
      engine_ = std::make_unique<Arm64NacEngine>(buf, std::move(ident));
      last_used_ms_ = monotonic_ms();
      logf("ENGINE Unicorn ARM64 NAC ready (AppleAccount=%zu B model=%s os=%s)",
           buf.size(), engine_->identity().hw_model.c_str(),
           engine_->identity().os_version.c_str());
      return true;
    } catch (const std::exception& e) {
      engine_.reset();
      if (err_out) *err_out = std::string("Arm64NacEngine init failed: ") + e.what();
      logf("ERROR  Arm64NacEngine init failed: %s", e.what());
      return false;
    }
  }

  void teardown_session_locked() {
    if (nac_ctx_ != 0 && engine_) {
      engine_->dispose(nac_ctx_);
    }
    nac_ctx_ = 0;
    nac_established_ms_ = 0;
  }

  bool ensure_session_locked(std::string* err_out) {
    if (!ensure_engine_locked(err_out)) return false;
    int64_t now = monotonic_ms();
    if (nac_ctx_ != 0 && (now - nac_established_ms_) < kSessionTtlMs) return true;
    teardown_session_locked();

    int64_t t0 = monotonic_ms();
    try {
      if (cached_cert_.empty()) {
        auto resp = http::send(http::Request::get(kNacCertUrl), 1 << 20);
        if (resp.status != 200 || resp.body.size() < 100) {
          std::string msg = "qualify/cert failed HTTP " + std::to_string(resp.status);
          logf("ERROR  %s", msg.c_str());
          if (err_out) *err_out = msg;
          return false;
        }
        cached_cert_ = std::move(resp.body);
        logf("NAC    qualify/cert OK (%zu bytes)", cached_cert_.size());
      }

      uint64_t ctx = 0;
      Bytes req_bytes;
      int32_t rc = engine_->init(cached_cert_, ctx, req_bytes);
      if (rc != 0 || ctx == 0 || req_bytes.empty()) {
        cached_cert_.clear();
        std::string msg = "NACInit failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      NSString* b64Req = [[NSData dataWithBytes:req_bytes.data() length:req_bytes.size()]
          base64EncodedStringWithOptions:0];
      http::Request sreq = http::Request::get(kNacSessionUrl);
      sreq.headers.set("X-MMe-Nas-Session", b64Req.UTF8String ?: "");
      auto sresp = http::send(sreq, 1 << 20);
      if (sresp.status != 200 || sresp.body.empty()) {
        engine_->dispose(ctx);
        std::string msg = "qualify/session failed HTTP " + std::to_string(sresp.status);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      Bytes sess_info;
      @autoreleasepool {
        NSData* raw = [NSData dataWithBytes:sresp.body.data() length:sresp.body.size()];
        id parsed = [NSJSONSerialization JSONObjectWithData:raw options:0 error:nil];
        NSString* b64Sess =
            [parsed isKindOfClass:[NSDictionary class]] ? ((NSDictionary*)parsed)[@"session-info"] : nil;
        NSData* dec = [b64Sess isKindOfClass:[NSString class]]
                          ? [[NSData alloc]
                                initWithBase64EncodedString:b64Sess
                                                    options:NSDataBase64DecodingIgnoreUnknownCharacters]
                          : nil;
        if (dec && dec.length > 0) {
          const uint8_t* p = static_cast<const uint8_t*>(dec.bytes);
          sess_info.assign(p, p + dec.length);
        }
      }
      if (sess_info.empty()) {
        engine_->dispose(ctx);
        std::string msg = "qualify/session missing session-info";
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      rc = engine_->key_establishment(ctx, sess_info);
      if (rc != 0) {
        engine_->dispose(ctx);
        cached_cert_.clear();
        std::string msg = "NACKeyEstablishment failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }

      nac_ctx_ = ctx;
      nac_established_ms_ = monotonic_ms();
      ++handshakes_;
      logf("NAC    session established #%llu in %lldms (cert=%zu req=%zu sess=%zu)",
           static_cast<unsigned long long>(handshakes_),
           static_cast<long long>(nac_established_ms_ - t0),
           cached_cert_.size(), req_bytes.size(), sess_info.size());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("NAC handshake exception: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  bool sign_locked(const uint8_t* data, size_t len, Bytes& sig_out, std::string* err_out) {
    sig_out.clear();
    if (!ensure_session_locked(err_out)) return false;
    try {
      int32_t rc = engine_->sign(nac_ctx_, BytesView(data, len), sig_out);
      if (rc != 0 || sig_out.empty()) {
        std::string msg = "NACSign failed rc=" + std::to_string(rc);
        logf("ERROR  %s", msg.c_str());
        if (err_out) *err_out = msg;
        return false;
      }
      ++signed_count_;
      logf("NAC    sign #%llu in=%zu -> sig=%zu B",
           static_cast<unsigned long long>(signed_count_), len, sig_out.size());
      return true;
    } catch (const std::exception& e) {
      std::string msg = std::string("NACSign exception: ") + e.what();
      logf("ERROR  %s", msg.c_str());
      if (err_out) *err_out = msg;
      return false;
    }
  }

  std::string state_dir_;
  pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t idle_cv_{};
  pthread_t reaper_tid_{};
  bool reaper_started_ = false;
  bool reaper_stop_ = false;
  std::unique_ptr<Arm64NacEngine> engine_;
  uint64_t nac_ctx_ = 0;
  int64_t nac_established_ms_ = 0;
  int64_t last_used_ms_ = 0;
  Bytes cached_cert_;
  uint64_t handshakes_ = 0;
  uint64_t signed_count_ = 0;
  uint64_t idle_teardowns_ = 0;
  uint64_t apns_minted_count_ = 0;
  std::string apns_last_error_;
};

NacDaemon* g_daemon = nullptr;

#include "annibale_nacd_http.inc"

void on_sig(int) { g_stop.store(true); }

}  // namespace

int main(int argc, char** argv) {
  @autoreleasepool {
    struct sigaction sa = {};
    sa.sa_handler = on_sig;
    signal(SIGPIPE, SIG_IGN);
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGINT, &sa, nullptr);

    uint16_t port = kDefaultPort;
    std::string state_dir = kDefaultStateDir;
    bool test_once = false;
    bool fetch_only = false;
    bool mint_apns = false;
    bool force_apns = false;
    bool apns_status = false;
    bool auto_conf = true;

    for (int i = 1; i < argc; ++i) {
      if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
        port = static_cast<uint16_t>(atoi(argv[++i]));
      } else if (strcmp(argv[i], "--state-dir") == 0 && i + 1 < argc) {
        state_dir = argv[++i];
      } else if (strcmp(argv[i], "--test-once") == 0) {
        test_once = true;
      } else if (strcmp(argv[i], "--fetch-only") == 0) {
        fetch_only = true;
      } else if (strcmp(argv[i], "--mint-apns") == 0) {
        mint_apns = true;
      } else if (strcmp(argv[i], "--force") == 0) {
        force_apns = true;
      } else if (strcmp(argv[i], "--apns-status") == 0) {
        apns_status = true;
      } else if (strcmp(argv[i], "--no-auto-conf") == 0) {
        auto_conf = false;
      } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
        printf("annibale_nacd v%s - Redmi K90 (annibale) on-device Absinthe/NAC & Zero-VM APNs daemon (Unicorn ARM64 W^X)\n"
               "Usage: annibale_nacd [--port PORT] [--state-dir DIR] [--test-once] [--fetch-only]\n"
               "                     [--mint-apns [--force]] [--apns-status] [--no-auto-conf]\n",
               ANNIBALE_NACD_VERSION);
        return 0;
      }
    }

    g_log_stderr = (test_once || fetch_only || mint_apns);
    log_open();
    if (!apns_status) {
      logf("START  annibale_nacd v%s pid=%d state=%s port=%u (Unicorn ARM64 W^X)",
           ANNIBALE_NACD_VERSION, getpid(), state_dir.c_str(), static_cast<unsigned>(port));
    }

    http::set_client(std::make_shared<IosUrlSessionHttpClient>());

    NacDaemon daemon(state_dir);
    daemon.init_dirs();
    g_daemon = &daemon;

    if (apns_status) {
      NSData* j = [NSJSONSerialization dataWithJSONObject:daemon.apns_status_dict()
                                                  options:NSJSONWritingPrettyPrinted
                                                    error:nil];
      if (j && j.length > 0) {
        fwrite(j.bytes, 1, j.length, stdout);
        fputc('\n', stdout);
      }
      return 0;
    }

    if (mint_apns) {
      NacDaemon::ApnsMintResult res;
      if (!daemon.ensure_apns_identity(force_apns, res)) {
        logf("APNS   CLI mint FAILED: %s", res.error.c_str());
        return 1;
      }
      logf("APNS   CLI mint OK: minted=%d skipped=%d p12=%zu B issuer='%s' days=%lld in %lldms",
           res.minted ? 1 : 0, res.skipped ? 1 : 0, res.p12_bytes,
           res.issuer.c_str(), static_cast<long long>(res.days_remaining),
           static_cast<long long>(res.duration_ms));
      return 0;
    }

    if (fetch_only) {
      return daemon.ensure_image_cached() ? 0 : 1;
    }

    if (test_once) {
      const char* sample = "<plist><dict><key>test</key><true/></dict></plist>";
      Bytes sig;
      std::string err;
      if (!daemon.sign(reinterpret_cast<const uint8_t*>(sample), strlen(sample), sig, &err)) {
        logf("TEST   NAC sign FAILED: %s", err.c_str());
        return 1;
      }
      logf("TEST   NAC sign OK: in=%zu -> sig=%zu bytes", strlen(sample), sig.size());
      return 0;
    }

    if (auto_conf) {
      (void)ensure_nac_signer_conf(port, g_shared_nonce);
    }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
      logf("FATAL  socket failed errno=%d", errno);
      return 1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) != 0) {
      logf("FATAL  bind 127.0.0.1:%u failed errno=%d", static_cast<unsigned>(port), errno);
      close(srv);
      return 1;
    }
    if (listen(srv, 16) != 0) {
      logf("FATAL  listen failed errno=%d", errno);
      close(srv);
      return 1;
    }
    logf("READY  listening on http://127.0.0.1:%u (HTTP + framed nac-sign)", static_cast<unsigned>(port));
    daemon.start_idle_reaper();

    // Deferred startup worker: prefetch AppleAccount_26A434 + zero-touch APNs identity provisioning
    pthread_t pf_th;
    if (pthread_create(&pf_th, nullptr, [](void*) -> void* {
          @autoreleasepool {
            sleep(8);
            if (!g_stop.load() && g_daemon) (void)g_daemon->ensure_image_cached();
            if (!g_stop.load() && g_daemon) {
              auto st = g_daemon->inspect_apns_status();
              if (st.valid && !st.needs_renewal) {
                logf("APNS   existing identity valid (issuer='%s' days_remaining=%lld)",
                     st.issuer.c_str(), static_cast<long long>(st.days_remaining));
              } else {
                static const unsigned kBackoffSec[] = {5, 15, 30, 60, 120, 300};
                for (unsigned attempt = 0; attempt < 6 && !g_stop.load(); ++attempt) {
                  NacDaemon::ApnsMintResult res;
                  if (g_daemon->ensure_apns_identity(false, res)) break;
                  logf("APNS   auto-provision attempt %u failed (%s), retrying in %us",
                       attempt + 1, res.error.c_str(), kBackoffSec[attempt]);
                  for (unsigned s = 0; s < kBackoffSec[attempt] && !g_stop.load(); ++s) sleep(1);
                }
              }
            }
          }
          return nullptr;
        }, nullptr) == 0) {
      pthread_detach(pf_th);
    }

    while (!g_stop.load()) {
      int cfd = accept(srv, nullptr, nullptr);
      if (cfd < 0) { if (errno != EINTR) usleep(50000); continue; }
      pthread_t th;
      if (pthread_create(&th, nullptr, handle_client,
                         reinterpret_cast<void*>(static_cast<intptr_t>(cfd))) == 0)
        pthread_detach(th);
      else
        close(cfd);
    }
    close(srv);
    daemon.stop_idle_reaper();
    logf("STOP   annibale_nacd exiting");
    return 0;
  }
}
