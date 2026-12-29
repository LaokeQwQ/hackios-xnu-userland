// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Zero-VM APNs certificate & PKCS#12 verification/signing helpers
// for annibale_nacd (included inside anonymous namespace in annibale_nacd.mm).

int restart_apsd_process() {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
  size_t sz = 0;
  if (sysctl(mib, 3, nullptr, &sz, nullptr, 0) != 0 || sz == 0) return 0;
  sz += sz / 8 + sizeof(struct kinfo_proc) * 16;
  std::vector<uint8_t> buf(sz);
  if (sysctl(mib, 3, buf.data(), &sz, nullptr, 0) != 0) return 0;
  size_t count = sz / sizeof(struct kinfo_proc);
  const auto* kp = reinterpret_cast<const struct kinfo_proc*>(buf.data());
  int killed = 0;
  for (size_t i = 0; i < count; ++i) {
    if (strcmp(kp[i].kp_proc.p_comm, "apsd") == 0 && kp[i].kp_proc.p_pid > 1) {
      if (kill(kp[i].kp_proc.p_pid, SIGTERM) == 0) {
        ++killed;
      }
    }
  }
  return killed;
}

bool validate_p12_with_security(const Bytes& p12_bytes, std::string_view passphrase,
                                annibale_apns::X509BasicInfo& info_out,
                                std::string* err_out = nullptr) {
  info_out = {};
  if (p12_bytes.size() < 128 || p12_bytes.size() > 65536) {
    if (err_out) *err_out = "invalid p12 size";
    return false;
  }
  @autoreleasepool {
    NSData* p12Data = [NSData dataWithBytes:p12_bytes.data() length:p12_bytes.size()];
    NSString* passStr =
        [[NSString alloc] initWithBytes:passphrase.data()
                                 length:passphrase.size()
                               encoding:NSUTF8StringEncoding];
    NSDictionary* opts = @{
      (__bridge id)kSecImportExportPassphrase : (passStr ?: @""),
    };
    CFArrayRef items = nullptr;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data,
                                  (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || !items) {
      if (err_out) *err_out = "SecPKCS12Import failed status=" + std::to_string(static_cast<int>(st));
      return false;
    }
    bool ok = false;
    CFIndex cnt = CFArrayGetCount(items);
    for (CFIndex i = 0; i < cnt; ++i) {
      CFTypeRef elem = CFArrayGetValueAtIndex(items, i);
      if (!elem || CFGetTypeID(elem) != CFDictionaryGetTypeID()) continue;
      CFTypeRef val = CFDictionaryGetValue(static_cast<CFDictionaryRef>(elem), kSecImportItemIdentity);
      if (!val || CFGetTypeID(val) != SecIdentityGetTypeID()) continue;
      SecIdentityRef ident = const_cast<SecIdentityRef>(static_cast<const __SecIdentity*>(val));
      SecCertificateRef cert = nullptr;
      SecKeyRef pkey = nullptr;
      OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
      OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
      if (c_st == errSecSuccess && cert && k_st == errSecSuccess && pkey) {
        CFDataRef cdata = SecCertificateCopyData(cert);
        if (cdata) {
          const uint8_t* ptr = CFDataGetBytePtr(cdata);
          size_t clen = static_cast<size_t>(CFDataGetLength(cdata));
          ok = annibale_apns::parse_x509_basic_info(ptr, clen, info_out);
          CFRelease(cdata);
        }
      }
      if (cert) CFRelease(cert);
      if (pkey) CFRelease(pkey);
      if (ok) break;
    }
    CFRelease(items);
    if (!ok && err_out && err_out->empty()) *err_out = "p12 missing valid identity or X.509 validity";
    return ok;
  }
}

// Ephemeral Unicorn ARM64 signer executing macOS 27.0.1 apsd's statically-linked
// FairPlay activation signer (0x1001287cc). Frees its Unicorn engine immediately on return.
bool sign_albert_digest_with_apsd(const Bytes& apsd_bytes,
                                  const std::array<uint8_t, 35>& digest_info,
                                  Bytes& sig_out, Bytes& chain_out, std::string* err_out) {
  sig_out.clear();
  chain_out.clear();
  try {
    sap::Image image = sap::Image::open("apsd", apsd_bytes);
    sap::GuestMachine machine;
    sap::SapShims shims;
    shims.install(machine.engine());

    constexpr uint64_t kDataBase = 0x0000'2101'0000'0000ULL;
    machine.engine().mem_map(kDataBase, 4096);
    {
      Bytes z(4096, 0);
      store_le64(z.data(), 0x1122334455667788ULL);
      machine.engine().mem_write(kDataBase, z);
    }

    constexpr uint64_t kTrapBase = 0x0000'2100'0000'0000ULL;
    machine.engine().mem_map(kTrapBase, 4096);
    {
      Bytes z(4096, 0);
      store_le32(z.data(), 0xd65f'03c0u);  // RET
      machine.engine().mem_write(kTrapBase, z);
    }

    uint64_t malloc_addr = shims.resolve("_malloc");
    uint64_t calloc_addr = shims.resolve("_calloc");
    sap::SymbolResolver resolve = [&](const std::string& name) -> uint64_t {
      if (name == "___stack_chk_guard") return kDataBase;
      if (name == "_malloc_type_malloc") return malloc_addr;
      if (name == "_malloc_type_calloc") return calloc_addr;
      try {
        uint64_t a = shims.resolve(name);
        if (a != 0) return a;
      } catch (...) {
      }
      return kTrapBase;
    };

    image.relocate(kApsdLoadBase, resolve);
    sap::EngineMemory memory(machine.engine());
    image.load(memory);

    machine.begin_call();
    uint64_t in_addr = machine.scratch(BytesView(digest_info.data(), digest_info.size()), 64);
    uint64_t sig_addr = machine.scratch({}, 0x100);
    uint8_t sl_init[4];
    store_le32(sl_init, 0x100);
    uint64_t sig_len_addr = machine.scratch(BytesView(sl_init, 4), 16);
    uint64_t chain_addr = machine.scratch({}, 0xfa0);
    uint8_t cl_init[4];
    store_le32(cl_init, 0xfa0);
    uint64_t chain_len_addr = machine.scratch(BytesView(cl_init, 4), 16);

    uint64_t fn_addr = kApsdLoadBase + kApsdSignFnOffset;
    uint64_t rc = machine.invoke(fn_addr,
                                 {in_addr, 0x23, sig_addr, sig_len_addr, chain_addr, chain_len_addr});
    if (auto fault = shims.take_fault()) {
      if (err_out) *err_out = "apsd shim fault: " + *fault;
      return false;
    }
    uint32_t sl = sap::read_u32(machine, sig_len_addr);
    uint32_t cl = sap::read_u32(machine, chain_len_addr);
    if (rc != 0 || sl == 0 || sl > 0x100 || cl == 0 || cl > 0xfa0) {
      if (err_out) {
        *err_out = "apsd FairPlay sign failed rc=" + std::to_string(static_cast<int32_t>(rc)) +
                   " sl=" + std::to_string(sl) + " cl=" + std::to_string(cl);
      }
      return false;
    }
    sig_out = machine.engine().mem_read(sig_addr, sl);
    chain_out = machine.engine().mem_read(chain_addr, cl);
    return true;
  } catch (const std::exception& e) {
    if (err_out) *err_out = std::string("apsd Unicorn exception: ") + e.what();
    return false;
  }
}
