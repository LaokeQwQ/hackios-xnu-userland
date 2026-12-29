// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Low-level crypto, MbedTLS wrappers, kbsync mixer, keybag hardware block, and
// SC Info.sidb outer-stage rounds for annibale_fp_enroll.cpp.

static inline void set_err(std::string *err_out, const char *msg) {
	if (err_out) *err_out = msg;
}

static inline uint8_t u8(uint32_t v) { return static_cast<uint8_t>(v & 0xffu); }
static inline uint8_t u8s(int32_t v) { return static_cast<uint8_t>(static_cast<uint32_t>(v) & 0xffu); }

static inline uint8_t rotl8(uint8_t v, int k) {
	unsigned n = static_cast<unsigned>(k) & 7u;
	return n == 0u ? v : static_cast<uint8_t>((v << n) | (v >> (8u - n)));
}

static inline uint32_t rotl32(uint32_t v, int k) {
	unsigned n = static_cast<unsigned>(k) & 31u;
	return n == 0u ? v : ((v << n) | (v >> (32u - n)));
}

// cryptoutil.Rotate: counts wrap mod 8; zero count returns 0 (unlike rotl8).
static inline uint8_t zero_rotl8(uint8_t value, uint8_t count) {
	count &= 7u;
	if (count == 0u) return 0u;
	return rotl8(value, static_cast<int>(count));
}

// keybag/kdf.go xorRot8: when r&7==0, (v<<0)^(v>>0) == 0.
static inline uint8_t xor_rot8(uint8_t v, uint8_t r) {
	r &= 7u;
	return static_cast<uint8_t>((v << r) ^ (v >> ((8u - r) & 7u)));
}

static inline uint8_t select8(uint8_t mask, uint8_t yes, uint8_t no) {
	return static_cast<uint8_t>((mask & yes) | (static_cast<uint8_t>(~mask) & no));
}

static inline uint8_t maj8(uint8_t a, uint8_t b, uint8_t c) {
	return static_cast<uint8_t>((a & b) | (c & (a | b)));
}

static inline uint8_t cube8(uint8_t x) {
	return u8(static_cast<uint32_t>(x) * static_cast<uint32_t>(x) * static_cast<uint32_t>(x));
}

static inline uint16_t read_be16(const uint8_t *p) {
	return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

static inline uint32_t read_be32(const uint8_t *p) {
	return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
	       (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

static inline uint32_t read_le32(const uint8_t *p) {
	return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
	       (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

static inline void write_be32(uint8_t *p, uint32_t v) {
	p[0] = static_cast<uint8_t>(v >> 24);
	p[1] = static_cast<uint8_t>(v >> 16);
	p[2] = static_cast<uint8_t>(v >> 8);
	p[3] = static_cast<uint8_t>(v);
}

static inline void write_be64(uint8_t *p, uint64_t v) {
	write_be32(p, static_cast<uint32_t>(v >> 32));
	write_be32(p + 4, static_cast<uint32_t>(v));
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
	uint8_t diff = 0u;
	for (size_t i = 0u; i < n; i++) {
		diff |= static_cast<uint8_t>(a[i] ^ b[i]);
	}
	return diff == 0u;
}

static bool fill_random_bytes(uint8_t *dst, size_t len) {
#ifdef __APPLE__
	arc4random_buf(dst, len);
	return true;
#else
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return false;
	size_t off = 0u;
	while (off < len) {
		ssize_t r = read(fd, dst + off, len - off);
		if (r <= 0) {
			close(fd);
			return false;
		}
		off += static_cast<size_t>(r);
	}
	close(fd);
	return true;
#endif
}

static bool random_nonzero(uint8_t *dst, size_t len) {
	if (!fill_random_bytes(dst, len)) return false;
	for (size_t i = 0u; i < len; i++) {
		while (dst[i] == 0u) {
			if (!fill_random_bytes(&dst[i], 1u)) return false;
		}
	}
	return true;
}

// --- MbedTLS thin wrappers ---

static bool aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
	mbedtls_aes_context ctx;
	mbedtls_aes_init(&ctx);
	bool ok = (mbedtls_aes_setkey_enc(&ctx, key, 128u) == 0 &&
	           mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out) == 0);
	mbedtls_aes_free(&ctx);
	return ok;
}

static bool aes128_ecb_decrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
	mbedtls_aes_context ctx;
	mbedtls_aes_init(&ctx);
	bool ok = (mbedtls_aes_setkey_dec(&ctx, key, 128u) == 0 &&
	           mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, in, out) == 0);
	mbedtls_aes_free(&ctx);
	return ok;
}

static bool aes128_cbc_crypt(const uint8_t key[16],
                             const uint8_t iv_in[16],
                             bool encrypt,
                             const uint8_t *in,
                             uint8_t *out,
                             size_t len) {
	if (len == 0u || (len % 16u) != 0u) return false;
	uint8_t iv[16];
	memcpy(iv, iv_in, 16u);
	mbedtls_aes_context ctx;
	mbedtls_aes_init(&ctx);
	int rc = encrypt ? mbedtls_aes_setkey_enc(&ctx, key, 128u)
	                 : mbedtls_aes_setkey_dec(&ctx, key, 128u);
	if (rc == 0) {
		rc = mbedtls_aes_crypt_cbc(&ctx,
		                           encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
		                           len, iv, in, out);
	}
	mbedtls_aes_free(&ctx);
	secure_zero(iv, sizeof(iv));
	return rc == 0;
}

static bool md5_sum(const uint8_t *data, size_t len, uint8_t out[16]) {
	return mbedtls_md5(data, len, out) == 0;
}

static bool sha1_sum(const uint8_t *data, size_t len, uint8_t out[20]) {
	return mbedtls_sha1(data, len, out) == 0;
}

static bool hmac_sha1(const uint8_t *key,
                      size_t key_len,
                      const uint8_t *data,
                      size_t data_len,
                      uint8_t out[20]) {
	uint8_t kblock[64] = {};
	if (key_len > sizeof(kblock)) {
		if (!sha1_sum(key, key_len, kblock)) return false;
	} else if (key_len > 0u) {
		memcpy(kblock, key, key_len);
	}
	uint8_t ipad[64], opad[64];
	for (size_t i = 0u; i < 64u; i++) {
		ipad[i] = static_cast<uint8_t>(kblock[i] ^ 0x36u);
		opad[i] = static_cast<uint8_t>(kblock[i] ^ 0x5cu);
	}
	uint8_t inner[20];
	mbedtls_sha1_context ctx;
	mbedtls_sha1_init(&ctx);
	bool ok = (mbedtls_sha1_starts(&ctx) == 0 &&
	           mbedtls_sha1_update(&ctx, ipad, 64u) == 0 &&
	           (data_len == 0u || mbedtls_sha1_update(&ctx, data, data_len) == 0) &&
	           mbedtls_sha1_finish(&ctx, inner) == 0 &&
	           mbedtls_sha1_starts(&ctx) == 0 &&
	           mbedtls_sha1_update(&ctx, opad, 64u) == 0 &&
	           mbedtls_sha1_update(&ctx, inner, 20u) == 0 &&
	           mbedtls_sha1_finish(&ctx, out) == 0);
	mbedtls_sha1_free(&ctx);
	secure_zero(kblock, sizeof(kblock));
	secure_zero(ipad, sizeof(ipad));
	secure_zero(opad, sizeof(opad));
	secure_zero(inner, sizeof(inner));
	return ok;
}

// --- cryptoutil helpers ---

static void repeat_bytes(uint8_t *dst, size_t dst_len, const uint8_t *pat, size_t pat_len) {
	if (dst_len == 0u || pat_len == 0u) return;
	size_t filled = std::min(dst_len, pat_len);
	memcpy(dst, pat, filled);
	while (filled < dst_len) {
		size_t chunk = std::min(filled, dst_len - filled);
		memcpy(dst + filled, dst, chunk);
		filled += chunk;
	}
}

static void mix_state(uint8_t *state, size_t len) {
	uint32_t size = static_cast<uint32_t>(len);
	for (uint32_t pass = 0u; pass < 4u; pass++) {
		for (uint32_t i = 0u; i < size; i++) {
			uint32_t step = pass * size + i;
			uint8_t a = rotl8(state[(step - 13u) % size], 3);
			uint8_t b = rotl8(state[(step - 57u) % size], 5);
			uint8_t c = rotl8(state[(step - 155u) % size], 7);
			state[i] = u8(static_cast<uint32_t>(state[i] ^ a) + static_cast<uint32_t>(b) -
			              static_cast<uint32_t>(c));
		}
	}
}

static void mix_output(uint8_t *state, size_t len, uint32_t start) {
	uint32_t size = static_cast<uint32_t>(len);
	for (uint32_t i = start; i < start + 256u; i++) {
		auto at = [&](uint32_t lag) -> uint8_t { return state[(i - lag) % size]; };
		state[i % size] ^= rotl8(at(7u), 1) ^ rotl8(at(37u), 6) ^ rotl8(at(177u), 5);
	}
}

static void xor_fold(uint8_t *dst, size_t dst_len, const uint8_t *src, size_t src_len) {
	size_t off = 0u;
	while (off < src_len) {
		size_t n = std::min(dst_len, src_len - off);
		for (size_t i = 0u; i < n; i++) {
			dst[i] ^= src[off + i];
		}
		off += n;
	}
}

// ============================================================================
// PART 1: kbsync (Store transaction type-2 packet + 52-byte session payload)
// ============================================================================

static void substitute_body_state(uint8_t state[319], uint8_t out[16]) {
	constexpr uint8_t kMixerFirstBias = 161u;
	constexpr uint8_t kMixerSecondBias = 59u;
	constexpr uint8_t kMixerHeadBias = 217u;
	constexpr uint8_t kMixerTailBias = 104u;

	uint8_t left[64];
	uint8_t right[64];
	const uint8_t *table = kKbSyncMixer + 64;
	memcpy(left, kKbSyncMixer, 64u);
	memcpy(right, kKbSyncMixer + 128, 64u);

	auto l = [&](int i) -> uint8_t { return left[state[i] & 63u]; };
	auto r = [&](int i) -> uint8_t { return right[state[i] & 63u]; };
	auto t = [&](int i) -> uint8_t { return table[state[i] & 63u]; };
	auto rot_r = [&](uint8_t value, uint8_t count) -> uint8_t {
		return zero_rotl8(value, u8(0u - count));
	};

	uint8_t selected = r(18);
	left[7] = u8(((state[25] / 2u) & 67u) | 60u);
	uint8_t lookup = u8(u8(u8(selected * selected) - 52u) ^ 60u);
	left[55] = u8((lookup & (state[138] | 185u)) | (state[138] & 176u));
	uint8_t selector = u8(u8(2u * state[150] * state[150]) ^ 24u);
	right[15] = u8(right[15] - select8(selector, l(179), state[237]));
	uint8_t square = r(195);
	square = u8(square * square);
	right[47] = u8(right[47] + u8(square * square));
	uint8_t index_seed = kKbSyncMixer[lookup & 63u];
	index_seed = u8(3u * index_seed * index_seed + 54u);
	right[0] = 17u;
	right[23] = u8(right[23] + state[174]);
	left[61] = 236u;
	left[12] = u8(left[12] + u8(table[43] | (maj8(state[20], state[234], left[52]) & (l(167) | table[24]))));
	right[43] = u8(right[43] + u8(((r(201) / 3u) & 63u) | (l(171) & 64u)));
	uint8_t selected_right = r(196);
	right[32] = u8(right[32] + state[89]);
	uint8_t selection = u8(maj8(maj8(state[200], state[202], right[8]), left[39], u8(state[112] + t(33))) ^ 67u);
	state[70] = u8(state[70] + maj8(u8(24u * state[174]), u8(right[selection & 63u] + left[24]), table[28]));
	state[58] = u8(u8(state[154] + 24u) | 24u);
	state[230] = u8(state[230] - 42u);
	left[19] = l(38);
	left[25] = u8(left[25] - state[156]);
	right[26] = u8(right[26] - u8(u8(t(173) | 24u) + u8(t(153) & 214u)));
	left[41] = u8(state[240] * 182u);
	state[192] = u8((right[lookup & 63u] & 144u) | 3u);
	left[32] = 71u;
	right[34] = 34u;
	left[33] = 204u;
	state[104] = u8(state[104] + u8((rot_r(u8(state[249] ^ selector), t(217)) & 240u) | (l(253) & 10u)));
	right[48] = 242u;
	state[222] = u8(state[222] - u8(maj8(state[80], r(3), 136u) * select8(24u, r(163), left[u8(24u - state[128]) & 63u])));
	left[51] = 135u;
	left[7] = 226u;
	right[8] = u8(204u + (state[232] & 165u));
	uint8_t choice = u8((select8(left[58], selected_right, t(117)) ^ 24u) | 68u);
	right[26] ^= u8(maj8(l(8), state[23], 163u) + u8(state[67] & choice));
	state[189] = u8(state[189] + u8(((t(98) & 120u) | 129u) ^ (l(25) & r(61))));
	uint8_t x = u8(l(55) ^ 1u);
	right[62] = u8(right[62] + u8(x * x));
	uint8_t address_mask = u8(125u & (state[218] / 3u));
	left[48] = u8(left[48] - select8(left[44], u8(l(202) | 24u), table[u8(57u - address_mask) & 63u]));
	state[22] = u8(state[22] - state[87]);
	state[76] ^= maj8(u8(l(200) / 2u), right[62], 20u);
	right[37] = u8(right[37] - left[index_seed & 63u]);
	state[253] = u8(state[253] + u8(102u ^ (state[75] & 190u)));
	right[23] = state[148];
	right[50] ^= u8(maj8(t(168), state[161], left[12]) - select8(left[18], t(252), table[3]));
	right[57] = u8(right[57] - t(236));
	left[18] = u8(236u ^ (u8(state[41] * state[235]) & 133u));
	left[10] = u8(left[10] - state[30]);
	right[18] = u8(right[18] - l(116));
	state[78] = u8(state[78] + u8((right[u8(24u - state[128]) & 63u] & 122u) | 1u));
	state[160] ^= table[(state[36] & 30u) | 32u];
	state[103] = u8(state[103] + 81u);
	left[23] ^= u8((right[57] / 3u) | t(211));
	right[28] = 248u;

	for (int i = 0; i < 8; i++) {
		out[i] = kMixerFirstBias;
		out[i + 8] = kMixerSecondBias;
	}
	out[0] = u8(u8(state[249] ^ selector) + kMixerHeadBias);
	out[1] = u8(selection + 94u);
	out[3] = u8(kMixerFirstBias - state[128] - u8(t(29) / 15u));
	out[5] = u8(choice + 157u);
	out[9] = 246u;
	out[10] = u8(kMixerSecondBias - rot_r(189u, u8((t(185) & 5u) | (l(120) & 2u))));
	out[11] = u8(kMixerSecondBias - address_mask);
	out[13] = u8(state[130] + kMixerSecondBias);
	out[15] = u8(index_seed + lookup + kMixerTailBias);

	xor_fold(out, 16u, left, 64u);
	xor_fold(out, 16u, right, 64u);
	xor_fold(out, 16u, state, 319u);

	secure_zero(left, sizeof(left));
	secure_zero(right, sizeof(right));
}

static void kbsync_body_mixer(const uint8_t input[26], uint8_t out[16]) {
	uint8_t state[319];
	repeat_bytes(state, sizeof(state), input, 26u);
	mix_state(state, sizeof(state));
	substitute_body_state(state, out);
	mix_output(out, 16u, 0u);
	secure_zero(state, sizeof(state));
}

static uint32_t encode_scalar(uint32_t value, uint32_t noise) {
	constexpr uint32_t kScalarPayloadBits = 27u;
	constexpr uint32_t kScalarPayloadMask = 0x07ffffffu;
	uint32_t width = value == 0u ? 1u : static_cast<uint32_t>(std::bit_width(value));
	uint32_t value_mask = (1u << width) - 1u;
	return (width << kScalarPayloadBits) | (noise & kScalarPayloadMask & ~value_mask) | value;
}

static bool append_scalar(std::vector<uint8_t> &dst, uint32_t value) {
	uint8_t nb[4];
	if (!fill_random_bytes(nb, sizeof(nb))) return false;
	uint32_t encoded = encode_scalar(value, read_le32(nb));
	uint8_t be[4];
	write_be32(be, encoded);
	dst.insert(dst.end(), be, be + 4);
	return true;
}

// ============================================================================
// PART 2: keybag KDF & unwrap (Apple commerce/machine/authorize -> SC Info.sidb)
// ============================================================================

static void derive_hardware_block(const uint8_t buf14[14],
                                  const uint8_t head_in[64],
                                  const uint8_t mid_in[64],
                                  const uint8_t tail_in[64],
                                  uint8_t out[16]) {
	uint8_t head[64], mid[64], tail[64];
	memcpy(head, head_in, 64u);
	memcpy(mid, mid_in, 64u);
	memcpy(tail, tail_in, 64u);

	uint8_t buf[319];
	for (size_t i = 0u; i < 319u; i++) {
		buf[i] = buf14[i % 14u];
	}
	for (uint32_t k = 0u; k < 1276u; k++) {
		uint32_t i = k % 319u;
		uint8_t a = rotl8(buf[(k - 13u) % 319u], -5);
		uint8_t b = rotl8(buf[(k - 57u) % 319u], -3);
		uint8_t d = rotl8(buf[(k - 155u) % 319u], -1);
		buf[i] = u8(u8(u8((a ^ buf[i]) ^ 0x52u) + u8(b ^ 0x75u) - u8(d ^ 0x57u)) ^ 0x2fu);
	}
	for (size_t i = 0u; i < 319u; i++) {
		buf[i] ^= 0x2fu;
	}

	auto hd = [&](uint8_t i) -> uint8_t { return head[i & 0x3fu]; };
	auto md = [&](uint8_t i) -> uint8_t { return mid[i & 0x3fu]; };
	auto tl = [&](uint8_t i) -> uint8_t { return tail[i & 0x3fu]; };

	tail[0x34] = u8(u8(u8(rotl8(buf[0xa3], 7) ^ 0xc0u) + 0xc6u) ^ 0x67u);
	mid[0x24] = u8(md(buf[0x5c]) + 0x45u);
	buf[0x40] = 0xefu;

	uint8_t v0 = u8(maj8(tl(buf[0x5d]), head[0x0c], head[0x0b]) ^ 0xabu);
	uint8_t v1 = u8(u8(tl(buf[0x34]) & 0xf2u) * head[0x2f]);
	uint8_t v2 = u8(maj8(u8(u8(md(buf[0xcf]) + 0x47u) ^ 0xffu), maj8(md(buf[0xbd]), head[0x21], 0x2du), head[0x18]) + 0x8cu);
	uint8_t v3 = maj8(md(buf[0xaa]), head[0x09], 0x73u);
	buf[0x2e] = u8(buf[0x2e] - hd(u8(~md(buf[0x5b]))));

	uint8_t v4 = u8(maj8(xor_rot8(0x04u, buf[0xc7]), tl(buf[0xe1]), 0xbdu) + 0x8cu);
	mid[0x0a] = u8(0x17u + u8(head[0x21] / 5u) + u8((md(buf[0xc3]) | 0x20u) & 0x30u));
	uint8_t v5 = u8(rotl8(buf[0x09], 1) ^ 1u);
	uint8_t v6 = u8(0x8cu - hd(u8(u8(tl(buf[0x54]) ^ 0x40u) * u8(hd(buf[0xcc]) ^ 0x40u))));
	tail[0x2d] = u8(0xb3u - head[0x21]);

	buf[0x8c] ^= u8(u8(u8(buf[0xd4] ^ 0x80u) / 3u) * hd(u8(hd(buf[0xbb]) ^ 0x40u)));
	buf[0xe8] = u8(u8((tl(v4) | (mid[0x24] & 0x7eu)) & u8(~(mid[0x24] & 0x81u))) + 0x73u);

	uint8_t v7 = u8(((tl(buf[0xaf]) >> 1) & 0x62u) | (tl(buf[0xee]) & 0x90u) | 0x09u);
	uint8_t v8 = u8((u8(~head[0x3a]) & 0x41u) | (head[0x3a] & v4 & 0x47u) | (u8(0x73u - hd(u8(v3 + 0x21u))) & 0xb8u));
	buf[0xa4] = u8(buf[0xa4] + u8(u8(0x91u - hd(buf[0x79])) & u8(~tl(buf[0x59]))) + 1u);
	buf[0xaf] = u8(u8(buf[0x99] * buf[0x99]) + buf[0x59]);
	buf[0xb2] ^= u8((head[0x3d] & u8(buf[0x65] ^ 0xa0u)) | (buf[0x65] & 0x20u));

	uint8_t v9 = u8(
	    u8(u8(md(buf[0x58]) + 0x6fu) & 0xebu) +
	    u8(u8(0x1eu - u8((buf[0x5b] ^ 0x2fu) & 0x1fu) - u8((tl(buf[0x1d]) ^ 0xafu) & 0x1fu)) & 0x14u) +
	    u8(0xd9u ^ u8(u8(hd(u8(v0 ^ 0x02u)) ^ 0x4cu) >> 1)) - 0x73u);
	uint8_t sq = maj8(md(buf[0xd4]), u8(buf[0x14] ^ 0x80u), head[0x0b]);
	tail[0x1a] = u8(sq * sq);
	uint8_t v10 = u8(u8(head[0x33] / 5u) * 0x5fu);
	buf[0x59] = u8(buf[0x59] + u8(maj8(hd(v8), v2, head[0x02]) * 3u));

	uint8_t m = u8((md(v4) & 0x8cu) | (md(buf[0x3c]) & 0x73u));
	buf[0x42] = u8(u8(((m & 0xfdu) | v0) & u8(~(m & 0x02u))) ^ 0x82u);
	mid[0x21] = u8((tl(buf[0x85]) & 0xd9u) ^ 0x79u);
	mid[0x27] = 0xcbu;
	buf[0x26] ^= 0xfbu;
	buf[0xea] = u8(buf[0xea] - u8(u8(u8(tl(buf[0x71]) ^ 0x24u) * 0x64u) & 0xa4u));

	mid[0x1a] = u8(~v5);
	uint8_t v11 = u8(xor_rot8(tl(buf[0xcf]), md(buf[0xf0])) + v2);
	buf[0x5f] = u8(u8(((u8(tl(mid[0x1a]) ^ 0xafu) >> 1) & 0x66u) ^ 0xc7u) ^ (md(buf[0x29]) & 0x08u));
	tail[0x18] = 0xf0u;

	mid[0x2d] = u8(maj8(tl(u8(v0 ^ 0x02u)), v8, head[0x2b]) / 5u);
	uint8_t h1 = hd(buf[0x6e]);
	uint8_t h2 = hd(md(u8(v0 ^ 0x02u)));
	mid[0x3e] = u8((u8((h1 | h2 | u8(buf[0xdd] ^ 0x80u)) ^ 0x1eu) & 0xdfu) | ((h2 & (h1 | buf[0xdd])) & 0x20u));

	buf[0x7f] ^= maj8(0x5cu, u8(tl(buf[0xa9]) & md(u8(v7 + 0x33u))), head[0x00]);
	tail[0x2a] = u8(u8(v7 * 0x7cu) + 0xe4u);
	mid[0x26] = u8(u8(((buf[0x4f] & 0x11u) ^ 0x80u) | ((md(buf[0xe3]) >> 1) & 0x66u)) + 0x23u);
	mid[0x2c] = u8(0x74u - xor_rot8(u8(md(buf[0xce]) / 5u), u8(0u - head[0x33])));
	buf[0xe3] = u8(buf[0xe3] + tl(buf[0x49]));

	uint8_t v12 = u8(cube8(maj8(u8(buf[0x73] ^ 0x80u), hd(buf[0xf8]), 0x33u)) ^ u8(0x1cu - v5));
	uint8_t v13 = u8(hd(buf[0xec]) - 0x4cu);
	tail[0x14] = u8(buf[0x39] ^ 0x80u);
	tail[0x06] = u8(3u * u8(md(buf[0x5d]) / 3u));

	uint8_t v14 = cube8(u8(hd(v1) ^ buf[0x01] ^ 0x80u));
	tail[0x11] = u8(xor_rot8(u8(u8(3u * buf[0xd1]) ^ 0x80u), u8(0u - hd(buf[0xf5]))) ^ 0xe8u);
	buf[0x6a] = u8(buf[0x6a] - u8(u8((u8(hd(v6) ^ 0x4cu) & 0xe1u) ^ 0x20u) + 0x80u));

	uint8_t s = u8((md(v10) & 0xf1u) | (u8(v13 ^ 0x08u) & 0x0eu));
	tail[0x0c] = u8(u8((maj8(tl(v14), v9, mid[0x2c]) & u8(~head[0x23])) | (s & head[0x23])) + 0x9fu);

	uint8_t old3a = buf[0x3a];
	buf[0x3a] = u8(xor_rot8(maj8(tl(buf[0x5e]), u8(buf[0x85] ^ 0x80u), head[0x18]),
	                        u8(0u - u8(u8(2u * v11) & 6u))) ^ 0x80u);
	tail[0x23] = 0x43u;

	out[0] = u8(v13 + u8(buf[0xbd] << 1) - 0x10u);
	out[1] = u8(v4 + 0x18u);
	out[2] = u8(u8(head[0x00] ^ 0x2bu) + 0x35u);
	out[3] = u8(v3 - 0x07u);
	out[4] = u8(old3a - 0x4bu);
	out[5] = u8(u8(v6 ^ 0x42u) + 0x18u);
	out[6] = u8(v11 + 0x35u);
	out[7] = u8(v9 + 0x18u);
	out[8] = u8(u8(hd(buf[0x41]) * 0x48u) + v14 + 0x8au);
	out[9] = u8(v8 + 0x6bu);
	out[10] = 0xfdu;
	out[11] = u8(0xfdu - u8(cube8(buf[0xdd]) << 6));
	out[12] = u8(v12 + 0x1cu);
	out[13] = u8(v10 + u8(v0 ^ 0x02u) + 0xa9u);
	out[14] = 0xfdu;
	out[15] = u8(v1 + v7 + 0x9cu);

	for (int i = 0; i < 16; i++) out[i] ^= 0x2fu;
	for (int i = 0; i < 64; i++) out[i % 16] ^= mid[i] ^ tail[i];
	for (int i = 0; i < 319; i++) out[i % 16] ^= buf[i];
	for (int i = 0; i < 256; i++) {
		uint8_t b0 = out[i & 15];
		uint8_t b1 = rotl8(out[(i + 9) & 15], 1);
		uint8_t b2 = rotl8(out[(i + 11) & 15], 6);
		uint8_t b3 = rotl8(out[(i + 15) & 15], 5);
		out[i & 15] = static_cast<uint8_t>(b0 ^ b1 ^ b2 ^ b3 ^ 0x41u);
	}

	secure_zero(buf, sizeof(buf));
	secure_zero(head, sizeof(head));
	secure_zero(mid, sizeof(mid));
	secure_zero(tail, sizeof(tail));
}

// ============================================================================
// PART 3: SC Info.sidb outer verification, container decryption & tree parsing
// ============================================================================

static constexpr uint32_t kSidbContainerVersion = 0x0007000bu;
static constexpr size_t kSidbSourcePrefixBytes = 32u;
static constexpr uint32_t kSidbMaxSelectionModulus = 18u;
static constexpr size_t kSidbTrailerBytes = 16u;
static constexpr size_t kSidbMaxPayloadBytes = 1048576u;
static constexpr int kSidbMaxOuterIterations = 4096;
static constexpr int kSidbMaxCodecBytes = (kSidbMaxOuterIterations + 2) / 11;
static constexpr uint32_t kSidbTableWords = 167u;
static constexpr uint32_t kSidbTableInitialBase = 5u;
static constexpr uint32_t kSidbWriterSeedBase = 0x0a782f77u;
static constexpr uint32_t kSidbPreRoundTapMask = 0x224ea33bu;

static constexpr uint32_t kSidbWordScale = 0xa46fd0ffu;
static constexpr uint32_t kSidbWordBias = 0xfe063531u;

struct Cube4Spec {
	uint32_t inv[4];
	uint32_t mask[4];
	uint32_t out;
	uint32_t eval(uint32_t x0, uint32_t x1, uint32_t x2, uint32_t x3) const {
		return ((((x0 ^ inv[0]) | mask[0]) &
		         ((x1 ^ inv[1]) | mask[1]) &
		         ((x2 ^ inv[2]) | mask[2]) &
		         ((x3 ^ inv[3]) | mask[3])) ^ out);
	}
};

enum CircuitIdx : size_t {
	CIR_FrontWord0A = 0,
	CIR_FrontWord0B,
	CIR_FrontWord1A,
	CIR_FrontWord1B,
	CIR_FrontWord1C,
	CIR_FrontWord2Core,
	CIR_FrontWord2Extra,
	CIR_FrontWord3A,
	CIR_FrontWord3B,
	CIR_FrontWord3C,
	CIR_FrontWord4,
	CIR_HookOdd,
	CIR_PreStep1A,
	CIR_PreStep1B,
	CIR_PreStep3,
	CIR_PreStep5,
	CIR_PreStep16,
	CIR_PreStep18,
	CIR_PreStep21,
	CIR_PreStep22,
	CIR_PreStep32,
	CIR_PreStep35,
	CIR_PreStep36,
	CIR_PreStep38,
	CIR_Lane0,
	CIR_Lane1,
	CIR_Lane5,
	CIR_Lane6,
	CIR_Lane11,
	CIR_Lane12,
	CIR_Lane13,
	CIR_Lane14,
	CIR_PostTapMix,
	CIR_COUNT
};
static_assert(CIR_COUNT == 33u, "expected 33 cube4 specs");

static Cube4Spec load_circuit(CircuitIdx idx) {
	const uint8_t *p = kSidbOuterCircuits + static_cast<size_t>(idx) * 36u;
	Cube4Spec c{};
	for (int i = 0; i < 4; i++) c.inv[i] = read_le32(p + i * 4);
	for (int i = 0; i < 4; i++) c.mask[i] = read_le32(p + 16 + i * 4);
	c.out = read_le32(p + 32);
	return c;
}

struct OuterStateParams {
	uint32_t table[kSidbTableWords];
	uint32_t words[5];
	uint32_t optional_word;
	uint32_t x1;
	uint32_t counter_seed;
};

static OuterStateParams load_outer_state() {
	OuterStateParams s{};
	for (uint32_t i = 0u; i < kSidbTableWords; i++) {
		s.table[i] = read_le32(kSidbOuterState + i * 4u);
	}
	for (uint32_t i = 0u; i < 5u; i++) {
		s.words[i] = read_le32(kSidbOuterState + 668u + i * 4u);
	}
	s.optional_word = read_le32(kSidbOuterState + 688u);
	s.x1 = read_le32(kSidbOuterState + 692u);
	s.counter_seed = read_le32(kSidbOuterState + 696u);
	return s;
}

struct RoundState {
	uint32_t words[5] = {};
	uint8_t hardware[6] = {};
	uint8_t hardware_index = 0u;
	uint8_t codec[13] = {};
	uint8_t source[kSidbSourcePrefixBytes + 16u * kSidbMaxSelectionModulus] = {};
	uint32_t modulus = 0u;
};

struct IterationControl {
	uint32_t seed_phase = 0u;
	bool after_cycle = false;
};

struct HookSeeds {
	uint32_t even = 0u;
	uint32_t odd = 0u;
	uint32_t tail = 0u;
};

struct DigestState {
	uint32_t x0, x4, x10, x27, x28;
};

static constexpr uint32_t kFrontSourceExtras[12][3] = {
	{103, 60, 143}, {58, 15, 98}, {13, 137, 53}, {135, 92, 8},
	{90, 47, 130}, {45, 2, 85}, {0, 124, 40}, {122, 79, 162},
	{77, 34, 117}, {32, 156, 72}, {154, 111, 27}, {109, 66, 149},
};

static constexpr uint32_t kTableLaneOffsets[21] = {
	68, 25, 149, 106, 63, 20, 144,
	101, 58, 15, 139, 96, 53, 10,
	134, 91, 48, 5, 129, 43, 0,
};

static uint32_t selector_modulus(uint32_t word) {
	int64_t rem = (-static_cast<int64_t>(word & 0xddb15cc4u) +
	               static_cast<int64_t>(word & ~0xddb15cc4u)) % 300;
	if (rem < 0) rem += 300;
	if (rem < 11) return 8u;
	if (rem < 140) return static_cast<uint32_t>(16 - (rem + 2) / 16);
	return static_cast<uint32_t>(18 - (rem - 136) / 16);
}

static bool apply_digest(DigestState &st,
                         const uint8_t hardware[6],
                         const uint8_t codec[13],
                         uint32_t hardware_base,
                         uint32_t seed_phase,
                         bool after_cycle) {
	if (hardware_base >= 6u) return false;
	uint32_t h[6];
	for (uint32_t i = 0u; i < 6u; i++) {
		h[i] = static_cast<uint32_t>(hardware[(hardware_base + i) % 6u]);
	}
	uint32_t hw_x4 = (h[2] << 7) ^ (h[3] << 9) ^ rotl32(h[4], 25);
	uint32_t hw_x10 = rotl32(h[0], 28) ^ (h[4] << 6) ^ (h[5] << 8);
	uint32_t hw_x28 = (h[0] << 11) ^ (h[1] << 1) ^ (h[1] << 16) ^ (h[2] << 14) ^
	                  rotl32(h[3], 30) ^ (h[5] << 2);
	uint32_t hw_x27 = (h[0] << 18) ^ (h[1] << 18) ^ rotl32(h[2], 27) ^ rotl32(h[2], 31) ^
	                  (h[3] << 2) ^ (h[3] << 15) ^ rotl32(h[3], 29) ^ rotl32(h[4], 28) ^
	                  (h[5] << 19) ^ rotl32(h[5], 30);
	uint32_t hw_x0 = (h[0] << 3) ^ (h[1] << 12) ^ rotl32(h[2], 30);

	int rounds = 9 + static_cast<int>(seed_phase % 7u);
	if (after_cycle) rounds += 4;

	uint32_t x0 = st.x0, x4 = st.x4, x10 = st.x10, x27 = st.x27, x28 = st.x28;
	int codec_phase = 1;
	for (int r = 0; r < rounds; r++) {
		auto c = [&](int off) -> uint32_t {
			return static_cast<uint32_t>(codec[(codec_phase + off) % 13]);
		};
		uint32_t next_x4 = x4 ^ hw_x4 ^ (c(6) << 21) ^ (c(8) << 14) ^ (c(10) << 8);
		uint32_t next_x10 = x10 ^ hw_x10 ^ rotl32(c(3), 26) ^ (c(5) << 14) ^ (c(7) << 9);
		uint32_t next_x28 = x28 ^ hw_x28 ^ (c(1) << 24) ^ (c(3) << 19) ^ (c(5) << 6);
		uint32_t next_x27 = x0 ^ rotl32(x4, 20) ^ rotl32(x10, 22) ^ rotl32(x28, 17) ^
		                    0x4ff57b2bu ^ hw_x27 ^
		                    (c(0) << 21) ^ (c(1) << 9) ^ (c(2) << 11) ^ (c(3) << 4) ^ (c(3) << 16) ^
		                    (c(5) << 4) ^ (c(5) << 23) ^ (c(6) << 9) ^ rotl32(c(7), 31) ^
		                    (c(8) << 2) ^ rotl32(c(10), 28) ^ (c(11) << 23);
		x0 = x27 ^ (next_x27 & 0xc7a9ffefu) ^ (next_x4 & 0xfff7bfffu) ^ (next_x10 & 0xfffffdffu) ^
		     0xe11c7ff6u ^ hw_x0 ^ (c(0) << 10) ^ (c(9) << 23) ^ (c(11) << 18);
		x4 = next_x4;
		x10 = next_x10;
		x27 = next_x27;
		x28 = next_x28;
		codec_phase = (codec_phase == 0) ? 12 : (codec_phase - 1);
	}
	st.x0 = x0;
	st.x4 = x4;
	st.x10 = x10;
	st.x27 = x27;
	st.x28 = x28;
	return true;
}

static inline uint32_t pre_round_pivot_mix(uint32_t a, uint32_t b, uint32_t pivot, uint32_t mask) {
	return (a & ~kSidbPreRoundTapMask) ^ (b & kSidbPreRoundTapMask) ^ (pivot & (a ^ b ^ mask));
}

static inline uint32_t pre_round_pair_mix(uint32_t a, uint32_t b, uint32_t third, uint32_t mask) {
	return ((a ^ kSidbPreRoundTapMask) & ~(b ^ kSidbPreRoundTapMask)) ^ (third & mask);
}

static bool apply_front(const uint32_t table[kSidbTableWords],
                        uint32_t base,
                        RoundState &state,
                        uint32_t seed_phase,
                        bool after_cycle,
                        HookSeeds &hooks,
                        const Cube4Spec cir[CIR_COUNT]) {
	if (base >= kSidbTableWords || state.hardware_index >= 6u) return false;
	DigestState digest{state.words[0], state.words[3], state.words[2], state.words[1], state.words[4]};
	uint32_t hw_base = (static_cast<uint32_t>(state.hardware_index) + 2u) % 6u;
	if (!apply_digest(digest, state.hardware, state.codec, hw_base, seed_phase, after_cycle)) {
		return false;
	}
	uint32_t old_w1 = state.words[1];
	uint32_t old_w4 = state.words[4];

	auto tap1 = [&](uint32_t off) -> uint32_t { return table[(base + off) % kSidbTableWords]; };
	auto tap14 = [&](uint32_t off) -> uint32_t { return table[(14u * base + off) % kSidbTableWords]; };

	uint32_t t106 = tap1(106), t127 = tap1(127), t148 = tap1(148), t2 = tap1(2), t23 = tap1(23), t44 = tap1(44), t64 = tap1(64);
	uint32_t t126 = tap1(126), t84 = tap1(84), t6 = tap1(6);
	uint32_t t134 = tap14(134), t141 = tap14(141), t51 = tap14(51), t57 = tap14(57), t9 = tap14(9), t93 = tap14(93), t99 = tap14(99);

	uint32_t word0 = cir[CIR_FrontWord0A].eval(t106, t148, t23, t64) ^
	                 cir[CIR_FrontWord0B].eval(t134, t51, t9, t93) ^
	                 (t127 & kSidbPreRoundTapMask) ^ (t44 & ~kSidbPreRoundTapMask) ^
	                 (t2 & (t127 ^ t44 ^ 0x7187de73u)) ^
	                 t141 ^ t57 ^ t99 ^ digest.x0;

	uint32_t x1[34] = {
		tap1(104), tap1(125), tap1(131), tap1(132), tap1(20), tap1(41),
		tap1(49), t6, tap1(62), tap1(7), tap1(83), tap1(89),
		tap1(90), tap14(10), tap14(13), tap14(136), tap14(138), tap14(14),
		tap14(52), tap14(55), tap14(56), tap14(94), tap14(98), t134,
		t141, t51, t57, t9, t93, t99,
		digest.x10, digest.x27, digest.x4, digest.x0,
	};
	uint32_t word1 = cir[CIR_FrontWord1A].eval(x1[3], x1[6], x1[9], x1[12]) ^
	                 cir[CIR_FrontWord1B].eval(x1[13], x1[15], x1[18], x1[21]) ^
	                 cir[CIR_FrontWord1C].eval(x1[23], x1[25], x1[27], x1[28]) ^
	                 pre_round_pivot_mix(x1[0], x1[4], x1[8], 0x667f336bu) ^
	                 (x1[17] & 0x2246a33bu) ^ (x1[22] & 0xddb15c44u) ^
	                 (x1[20] & (((x1[17] ^ x1[22]) & 0xfff7ff7fu) ^ 0x15852c0fu)) ^
	                 ((x1[1] ^ ~kSidbPreRoundTapMask) & (x1[10] ^ kSidbPreRoundTapMask)) ^
	                 x1[2] ^ (x1[5] & 0xb1e73fd9u) ^ x1[7] ^ x1[11] ^ x1[14] ^ x1[16] ^ x1[19] ^
	                 ((x1[24] ^ x1[26] ^ x1[29] ^ x1[33]) & 0xffff3f7fu) ^
	                 (x1[30] & 0xfff7ff7fu) ^ x1[31] ^ (x1[32] & 0xbfffffffu);

	uint32_t t1 = tap1(1), t105 = tap1(105), t147 = tap1(147), t21 = tap1(21), t63 = tap1(63);
	uint32_t word2_core = cir[CIR_FrontWord2Core].eval(x1[3], x1[9], x1[12], x1[6]) ^
	                      pre_round_pivot_mix(x1[22], x1[17], x1[20], 0x158d2c0fu) ^
	                      t1 ^ t126 ^ t84 ^ digest.x10;
	uint32_t word2 = word2_core ^ cir[CIR_FrontWord2Extra].eval(t105, t147, t21, t63);

	uint32_t t107 = tap1(107), t128 = tap1(128), t149 = tap1(149), t24 = tap1(24),
	         t3 = tap1(3), t45 = tap1(45), t66 = tap1(66), t87 = tap1(87);
	uint32_t word3 = cir[CIR_FrontWord3A].eval(t107, t149, t24, t66) ^
	                 cir[CIR_FrontWord3B].eval(t128, t3, t45, t87) ^
	                 cir[CIR_FrontWord3C].eval(x1[13], x1[15], x1[18], x1[21]) ^
	                 digest.x4;

	uint32_t t109 = tap1(109), t130 = tap1(130), t25 = tap1(25), t46 = tap1(46), t67 = tap1(67), t88 = tap1(88);
	uint32_t word4 = cir[CIR_FrontWord4].eval(tap14(12), tap14(137), tap14(53), tap14(95)) ^
	                 ((t109 ^ ~kSidbPreRoundTapMask) & (t67 ^ kSidbPreRoundTapMask)) ^
	                 t130 ^ (t25 & 0xef7becfbu) ^ t46 ^ t88 ^ digest.x28;

	// Hook seeds
	auto tapR = [&](uint32_t off) -> uint32_t {
		return rotl32(table[(14u * base + off) % kSidbTableWords], 27);
	};
	hooks.even = digest.x28 ^ (digest.x0 >> 15);
	hooks.odd = cir[CIR_HookOdd].eval(tapR(134), tapR(9), tapR(93), tapR(51)) ^
	            table[(14u * base + 55u) % kSidbTableWords] ^
	            table[(14u * base + 13u) % kSidbTableWords] ^
	            table[(14u * base + 138u) % kSidbTableWords] ^
	            digest.x27 ^
	            ((tapR(141) ^ tapR(99) ^ tapR(57) ^ rotl32(digest.x0, 27)) & 0x07ffffffu);
	hooks.tail = word2_core ^ (word2_core >> 21) ^ 0xea794ee0u;

	// Source prefix [0..12)
	uint32_t common = word1 ^ (word4 >> 11) ^ 0x3bu;
	for (int i = 0; i < 12; i++) {
		state.source[i] = u8(common ^
		                     table[(base + kFrontSourceExtras[i][0]) % kSidbTableWords] ^
		                     (table[(base + kFrontSourceExtras[i][1]) % kSidbTableWords] >> 9) ^
		                     (table[(base + kFrontSourceExtras[i][2]) % kSidbTableWords] >> 22));
	}
	// Source tail [12..16)
	static constexpr uint32_t kPairs[4][3] = {
		{36, 160, 118}, {159, 116, 74}, {115, 72, 30}, {71, 28, 153},
	};
	for (int i = 0; i < 4; i++) {
		state.source[12 + i] = static_cast<uint8_t>(
		    u8(table[(7u * base + kPairs[i][0]) % kSidbTableWords]) ^
		    u8(old_w1) ^
		    u8(old_w4 >> 13) ^
		    u8(table[(7u * base + kPairs[i][1]) % kSidbTableWords] >> 17) ^
		    u8(table[(7u * base + kPairs[i][2]) % kSidbTableWords] >> 7) ^ 0xd3u);
	}

	state.words[0] = word0;
	state.words[1] = word1;
	state.words[2] = word2;
	state.words[3] = word3;
	state.words[4] = word4;
	return true;
}

static bool pair_transform(const uint32_t table[kSidbTableWords],
                           uint32_t even_seed,
                           uint32_t odd_seed,
                           uint32_t even_idx,
                           uint32_t odd_idx,
                           uint8_t out[100]) {
	if (even_idx >= kSidbTableWords || odd_idx >= kSidbTableWords) return false;
	for (int i = 0; i < 50; i++) {
		uint32_t a = even_idx;
		uint32_t b = (a + 42u) % kSidbTableWords;
		uint32_t c = (a + 41u) % kSidbTableWords;
		out[i * 2] = u8(even_seed ^ (table[a] >> 9) ^ table[b] ^ (table[c] >> 23) ^ 0x6du);
		even_idx = c;

		a = odd_idx;
		b = (a + 42u) % kSidbTableWords;
		c = (a + 82u) % kSidbTableWords;
		out[i * 2 + 1] = u8(odd_seed ^ (table[a] >> 19) ^ table[b] ^ (table[c] >> 13) ^ 0x87u);
		odd_idx = (2u * a + 41u) % kSidbTableWords;
	}
	return true;
}

static bool tail_transform(const uint32_t table[kSidbTableWords],
                           uint32_t seed,
                           uint32_t idx,
                           uint8_t out[140]) {
	if (idx >= kSidbTableWords) return false;
	for (int i = 0; i < 140; i++) {
		uint32_t a = idx;
		uint32_t b = (a + 42u) % kSidbTableWords;
		uint32_t c = (a + 83u) % kSidbTableWords;
		out[i] = u8(seed ^ (table[a] >> 18) ^ table[b] ^ (table[c] >> 2) ^ 0xb8u);
		idx = (idx + kSidbTableWords - 1u) % kSidbTableWords;
	}
	return true;
}

static bool apply_pre_round(const uint32_t table[kSidbTableWords],
                            uint32_t base,
                            RoundState &state,
                            const Cube4Spec cir[CIR_COUNT]) {
	if (base >= kSidbTableWords || state.hardware_index >= 6u) return false;
	auto tap = [&](uint32_t off) -> uint32_t { return table[(base + off) % kSidbTableWords]; };
	auto h = [&](int off) -> uint32_t {
		return static_cast<uint32_t>(state.hardware[(static_cast<int>(state.hardware_index) + off) % 6]);
	};
	auto cv = [&](int off) -> uint32_t { return static_cast<uint32_t>(state.codec[off - 4]); };

	uint32_t w0 = state.words[0], w1 = state.words[1], w2 = state.words[2],
	         w3 = state.words[3], w4 = state.words[4];
	uint32_t c1 = cir[CIR_PreStep1A].eval(tap(20), tap(62), tap(104), tap(146)) ^
	              cir[CIR_PreStep1B].eval(tap(22), tap(63), tap(105), tap(147)) ^
	              (w1 & 0xfdffb7bfu) ^ (w2 & 0xffffdf37u) ^ w3 ^ (w4 & 0xdfd6ffffu);
	uint32_t c2 = 0x16812fc0u ^ w2;
	uint32_t c3 = cir[CIR_PreStep3].eval(tap(19), tap(61), tap(103), tap(144)) ^ w0;
	uint32_t c5 = cir[CIR_PreStep5].eval(tap(22), tap(63), tap(105), tap(147)) ^
	              w4 ^ tap(18) ^ tap(60) ^ tap(143);
	uint32_t c6 = 0x80f13affu ^ w1 ^ tap(17) ^ tap(100) ^ tap(142);
	uint32_t c7 = c2 ^ 0x525c4637u ^ pre_round_pivot_mix(tap(141), tap(57), tap(99), 0x28001aefu);
	uint32_t c8 = 0x7d32827cu ^ c1 ^ tap(14) ^ tap(56) ^ tap(98);

	uint32_t c9 = c3 ^ (h(2) << 7) ^ (cv(14) << 8) ^ (h(3) << 14) ^ (cv(12) << 16) ^
	              rotl32(h(4), -7) ^ (cv(10) << 21);
	uint32_t c10 = c5 ^ (h(3) << 6) ^ (cv(6) << 3) ^ (h(4) << 11) ^ (cv(4) << 17) ^
	               (h(5) << 24) ^ rotl32(cv(15), -2);
	uint32_t c11 = c6 ^ (h(4) << 1) ^ (cv(11) << 9) ^ (h(5) << 9) ^ (cv(9) << 19) ^
	               rotl32(h(0), -3) ^ rotl32(cv(7), -1);
	uint32_t c12 = c7 ^ (h(5) << 4) ^ (cv(16) << 11) ^ (h(0) << 12) ^ (cv(14) << 20) ^
	               (h(1) << 20) ^ rotl32(cv(12), -6);

	uint32_t c13 = ((((rotl32(c10, -2) ^ 0x2c500048u) & (rotl32(c9, 3) ^ 0x8c600008u)) |
	                 ((rotl32(c8, 2) ^ 0xac000008u) & (rotl32(c9, -15) ^ 0x04700080u))) &
	                0xec7000c8u) ^ c8 ^ 0x138fff37u;
	uint32_t c14 = 0x8865aa8fu ^ c10;
	uint32_t c17 = c9 ^ 0xdd3114c4u ^ pre_round_pair_mix(tap(13), tap(55), tap(138), 0xfd7fb7cfu);
	uint32_t c16 = cir[CIR_PreStep16].eval(tap(12), tap(53), tap(95), tap(137)) ^
	               c11 ^ 0xca5d9698u ^ (c10 & 0x9f3df483u) ^ (c12 & 0x54ba980du) ^ (c17 & 0x41010c94u) ^
	               (c10 & c12 & 0x7cfcff77u) ^ (c10 & c17 & 0x236907a1u) ^ (c12 & c17 & 0x4517ecd6u) ^
	               (c10 & c12 & c17 & 0xaf6b07e1u);
	uint32_t c18 = cir[CIR_PreStep18].eval(tap(10), tap(52), tap(94), tap(136)) ^ c14;
	uint32_t c20 = 0x5071deafu ^ c12 ^ (c14 & 0xbfffffffu) ^ (c16 & 0xb1399a06u) ^ (c17 & 0xce64d3f6u) ^
	               (c16 & c17 & 0xf3fbbeefu) ^ ((tap(51) ^ kSidbPreRoundTapMask) & (tap(93) ^ ~kSidbPreRoundTapMask)) ^
	               (tap(9) & 0xfb667fd7u);
	uint32_t c21 = cir[CIR_PreStep21].eval(tap(8), tap(50), tap(91), tap(133)) ^ c13;
	uint32_t c22 = cir[CIR_PreStep22].eval(tap(7), tap(48), tap(90), tap(132)) ^ c17;
	uint32_t c26 = 0xfbd326d7u ^ c21 ^ tap(2) ^ tap(85) ^ tap(127);

	uint32_t t3 = tap(3), t45 = tap(45), t128 = tap(128);
	uint32_t t46 = tap(46), t88 = tap(88);
	uint32_t c28 = 0xcd579428u ^ (c18 & 0xbffdfffeu) ^ (c20 & 0xfffffffdu) ^ (c21 & 0xf3ffffffu) ^ c22 ^
	               (tap(4) & 0x2ff4ffcau) ^ tap(42) ^ tap(84) ^ tap(126) ^
	               (t46 & 0x9db15cc4u) ^ (t88 & 0x224ca33au) ^ (t46 & t88 & 0xbffdfffeu) ^
	               (t128 & 0x224ea339u) ^ (t45 & ~kSidbPreRoundTapMask) ^
	               (t3 & (((t45 ^ t128) & 0xfffffffdu) ^ 0xb4757415u));
	uint32_t c30 = c18 ^ 0xd8010444u ^
	               pre_round_pair_mix(t46, t88, tap(4), 0x2ff6ffcbu) ^
	               pre_round_pair_mix(tap(165), tap(40), tap(123), 0xf7fffb9fu);
	uint32_t c31 = c20 ^ 0xa6499ec5u ^ tap(164) ^ tap(80) ^ tap(122) ^
	               pre_round_pivot_mix(t45, t128, t3, 0xb4757417u);
	uint32_t c32 = cir[CIR_PreStep32].eval(tap(162), tap(37), tap(79), tap(121)) ^ c26;
	uint32_t c33 = c28 ^ 0x51b15c84u ^ pre_round_pair_mix(tap(36), tap(78), tap(161), 0x73b9dfaeu);
	uint32_t c34 = c16 ^ 0x21440c1cu ^
	               pre_round_pivot_mix(tap(131), tap(47), tap(89), 0x20741d9du) ^
	               pre_round_pair_mix(tap(41), tap(83), tap(166), 0xed4af7e9u) ^
	               pre_round_pivot_mix(tap(35), tap(118), tap(160), 0x6c24fc61u);
	uint32_t c35 = cir[CIR_PreStep35].eval(tap(33), tap(75), tap(117), tap(159)) ^ c30;
	uint32_t c36 = cir[CIR_PreStep36].eval(tap(32), tap(74), tap(116), tap(157)) ^ c31;
	uint32_t c37 = c32 ^ 0x7ae11e0bu ^ pre_round_pivot_mix(tap(73), tap(156), tap(31), 0x45ce9fb5u);
	uint32_t c38 = cir[CIR_PreStep38].eval(tap(30), tap(71), tap(113), tap(155)) ^ c33;

	state.words[0] = c38;
	state.words[1] = c35;
	state.words[2] = c34;
	state.words[3] = c37;
	state.words[4] = c36;
	return true;
}

static uint32_t lane2_mask(uint32_t ps1, uint32_t ps2, uint32_t ps3, uint32_t s0, uint32_t s4) {
	uint32_t combined = s0 ^ rotl32(ps2, -1) ^ rotl32(ps1, -9) ^ rotl32(ps3, -18);
	uint32_t parts = ((s4 & 0x0a213609u) ^ 0x0a211601u) |
	                 ((combined & 0x3d838485u) ^ 0x0d830085u) |
	                 ((ps2 & 0x1dc2642cu) ^ 0x09006424u) |
	                 ((s4 & 0x111d4a54u) ^ 0x00000210u);
	return (~parts) & 0x7fffffffu;
}

static uint32_t lane5_next_s2(uint32_t s2,
                              uint32_t src0, uint32_t src1, uint32_t src2,
                              uint32_t c0, uint32_t c1, uint32_t c2) {
	return s2 ^
	       ((c0 >> 3) & 0x1fu) ^
	       ((c0 & 0x07u) << 29) ^
	       ((src0 & 0xffu) << 6) ^
	       ((c2 & 0xffu) << 10) ^
	       ((src1 & 0xffu) << 14) ^
	       ((c1 & 0xffu) << 19) ^
	       ((src2 & 0xffu) << 22);
}

static uint32_t lane8_next_s1(uint32_t mix17, uint32_t s2, uint32_t mix16, uint32_t s4) {
	uint32_t left = ((s2 & 0xfd9fffffu) ^ 0xc404d3f6u) | (mix16 ^ 0x48d4e698u);
	uint32_t right = ((mix16 & 0x7ffc7654u) ^ 0x7b006204u) | (s4 ^ 0x71aae24bu);
	return mix17 ^ (~(left & right));
}

static uint32_t lane15_next_s4(uint32_t s1, uint32_t s4, uint32_t s2, uint32_t s0) {
	constexpr uint32_t kMixMask = 0x9c2cbf46u;
	uint32_t from_s2 = (rotl32(s2, -4) & kMixMask) ^ 0x9008b240u;
	uint32_t from_s0 = (rotl32(s0, 21) & kMixMask) ^ 0x98283706u;
	return s4 ^ rotl32(s1, -17) ^ 0x57417d47u ^ (from_s2 | from_s0);
}

static uint32_t lane19_mask(uint32_t mix, uint32_t s1, uint32_t s4,
                            uint32_t tap2, uint32_t tap44, uint32_t tap86) {
	uint32_t combined = mix ^ tap2 ^ tap44 ^ tap86 ^ 0x0e0ca003u;
	uint32_t parts = ((s1 & 0x0813cd04u) ^ 0x08030900u) |
	                 ((s4 & 0x2b680826u) ^ 0x2b600000u) |
	                 ((combined & 0x486a2a10u) ^ 0x402a2800u) |
	                 ((combined & 0x39628612u) ^ 0x28428610u);
	return ((~parts) & 0x7fffffffu) | ((~s1) & 0x80000000u);
}

static bool apply_table_round(uint32_t table[kSidbTableWords],
                              uint32_t base,
                              RoundState &state,
                              const Cube4Spec cir[CIR_COUNT],
                              uint32_t &next_base) {
	if (base >= kSidbTableWords || state.hardware_index >= 6u) return false;
	uint32_t idx[21];
	for (int lane = 0; lane < 21; lane++) {
		idx[lane] = (base + kTableLaneOffsets[lane]) % kSidbTableWords;
	}
	uint32_t s0 = state.words[0], s1 = state.words[1], s2 = state.words[2],
	         s3 = state.words[3], s4 = state.words[4];
	auto tap = [&](uint32_t off) -> uint32_t { return table[(base + off) % kSidbTableWords]; };

	uint32_t ps2 = s2 ^ (tap(70) & 0x224ea33bu) ^ (tap(112) & 0x0e054c0fu) ^
	               (tap(70) & tap(112)) ^ (tap(154) & 0xddb15cc4u) ^
	               (tap(112) & tap(154)) ^ 0x739060aeu;
	uint32_t t27 = tap(27), t69 = tap(69), t111 = tap(111), t152 = tap(152);
	uint32_t p1_part = 0x569c3294u ^ (ps2 & 0xf7fedfefu) ^ (s0 & 0x50e8c30cu) ^ s1 ^ (s3 & 0xffbffcd7u) ^
	                   (s0 & s3 & 0x51e9e7afu) ^ (t27 & 0x10612130u) ^ (t69 & 0x0a048000u) ^
	                   (t27 & t69 & 0x08402000u) ^ (t111 & 0x20a00002u) ^ (t27 & t111 & 0x00200000u);
	uint32_t ps1 = p1_part ^ (t152 & 0xc0081008u) ^ (t27 & t152 & 0x00001000u) ^
	               (t69 & t152 & ~t27 & ~t111 & 0x00000004u);
	uint32_t ps3 = (ps2 & 0xefffefefu) ^ (s0 & 0xf87ff72bu) ^ s3 ^ (s4 & 0x0e09cd90u) ^
	               (s0 & s4 & 0x1fbdfdf7u) ^ 0x2e6f04e6u;

	table[idx[0]] ^= cir[CIR_Lane0].eval(ps2, p1_part, ps3, s4);
	table[idx[1]] ^= cir[CIR_Lane1].eval(ps1, ps2, ps3, s4);
	s2 = ps2;
	table[idx[2]] ^= lane2_mask(ps1, ps2, ps3, s0, s4);
	s0 = s0 ^ rotl32(ps2, -1) ^ rotl32(ps1, -9) ^ rotl32(ps3, -18) ^ 0x5de927cdu;
	table[idx[3]] ^= s0 ^ ps3 ^ 0x5d0bebe6u;
	s3 = ps3;
	table[idx[4]] ^= ~(table[4] ^ table[101] ^ table[115] ^ table[119]);
	table[idx[5]] ^= cir[CIR_Lane5].eval(ps1, s3, s0, 0u);
	s1 = ps1;

	uint32_t src[3];
	for (int i = 0; i < 3; i++) {
		src[i] = static_cast<uint32_t>(state.hardware[(static_cast<int>(state.hardware_index) + i) % 6]);
	}
	s2 = lane5_next_s2(s2, src[0], src[1], src[2],
	                   static_cast<uint32_t>(state.codec[0]),
	                   static_cast<uint32_t>(state.codec[2]),
	                   static_cast<uint32_t>(state.codec[4]));
	uint32_t ps4 = s4 ^ (s0 & 0x6dedf7ddu) ^ (ps1 & 0xf3ffefffu) ^ (s3 & 0xdfdfeffbu) ^ 0xd6113160u;
	table[idx[6]] ^= cir[CIR_Lane6].eval(s1, ps4, s0, 0u);
	s4 = ps4;
	table[idx[7]] ^= s0 ^ (s1 & 0x00010000u) ^ (s3 & 0x80000c00u) ^ (s4 & 0xffff6f7fu) ^ 0xcac4ea7eu;
	s0 = s0 ^ (s1 & 0xfffeffffu) ^ (s3 & 0x7ffff3ffu) ^ (s4 & 0xffff6f7fu) ^ 0xb9b2aaa4u;
	table[idx[8]] ^= ~(table[28] ^ table[72] ^ table[76] ^ table[123]);
	s1 = lane8_next_s1(s1, s2, s3, s4);
	table[idx[9]] ^= 0x17a2bee8u ^ ((s2 ^ s0) & s4) ^ (s2 & 0x383df723u) ^
	                 (s0 & 0xc7c208dcu) ^ (s4 & 0x30cd3dc4u);
	table[idx[10]] ^= s2 ^ s3 ^ s4 ^ 0x389cbd17u;
	table[idx[11]] ^= cir[CIR_Lane11].eval(s2, s0, s3, s1);
	table[idx[12]] ^= cir[CIR_Lane12].eval(s1, s0, s3, s4);
	table[idx[13]] ^= cir[CIR_Lane13].eval(s3, s2, s4, 0u);
	table[idx[14]] ^= cir[CIR_Lane14].eval(s0, s2, s3, s4);
	table[idx[15]] ^= ~(table[27] ^ table[56] ^ table[88] ^ table[141]);
	s4 = lane15_next_s4(s1, s4, s2, s0);
	table[idx[16]] ^= s1 ^ s2 ^ s3 ^ 0xeb1c4c71u;
	table[idx[17]] ^= s0 ^ s1 ^ s3 ^ 0x5d1651a0u;
	table[idx[18]] ^= s0 ^ (s1 & 0x69fff7ffu) ^ (s3 & 0xee9cbd97u) ^ (s2 & 0xc4ff9cfau) ^
	                  (s3 & s2 & 0x3ffbf77fu) ^ 0x3182dfbfu;
	uint32_t lane19_mix = s0 ^ (s2 & 0xc4ff9cfau) ^ (s1 & 0x69fff7ffu) ^ (s3 & 0x11634268u) ^
	                      (s2 & s3 & 0x3ffbf77fu) ^ 0x3f98f797u;
	table[idx[19]] ^= lane19_mask(lane19_mix, s1, s4, tap(2), tap(44), tap(86));
	uint32_t late_mix = lane19_mix ^ tap(2) ^ tap(44) ^ tap(86) ^ 0xf0820e81u;
	table[idx[20]] ^= 0x59e1dc21u ^ (s1 & (s3 ^ late_mix ^ 0x3c2ce757u)) ^
	                  (s3 & 0xfa8eae82u) ^ (late_mix & 0x0571517du);
	s0 = late_mix ^ 0x71563c28u;

	state.words[0] = s0;
	state.words[1] = s1;
	state.words[2] = s2;
	state.words[3] = s3;
	state.words[4] = s4;
	state.hardware_index = static_cast<uint8_t>((state.hardware_index + 5u) % 6u);
	next_base = (24u * base + 58u) % kSidbTableWords;
	return true;
}

static bool apply_post_round(const uint32_t table[kSidbTableWords],
                             uint32_t base,
                             RoundState &state,
                             uint32_t writer_idx,
                             const Cube4Spec cir[CIR_COUNT]) {
	if (base >= kSidbTableWords || writer_idx >= kSidbTableWords) return false;
	uint32_t x14 = state.words[2];
	uint32_t x16 = state.words[0];
	uint32_t writer_seed = state.words[4];
	uint32_t controls[140];
	uint32_t idxs[4] = {
		(base + 77u) % kSidbTableWords,
		(base + 36u) % kSidbTableWords,
		(base + 119u) % kSidbTableWords,
		(base + 161u) % kSidbTableWords,
	};
	for (int i = 0; i < 140; i++) {
		controls[i] = x16;
		uint32_t next_x16 = x16 ^ cir[CIR_PostTapMix].eval(
		                              table[idxs[0]], table[idxs[1]], table[idxs[2]], table[idxs[3]]);
		x14 = x14 ^ next_x16 ^ 0x0f015c57u;
		x16 = next_x16;
		for (int j = 0; j < 4; j++) {
			idxs[j] = (idxs[j] + 36u) % kSidbTableWords;
		}
	}
	state.words[0] = x16;
	state.words[2] = x14;

	uint32_t ti = writer_idx;
	for (int i = 0; i < 140; i++) {
		state.source[92 + i] = static_cast<uint8_t>(
		    u8(controls[i] >> 11) ^ u8(writer_seed) ^
		    u8(table[ti] >> 19) ^
		    u8(table[(ti + 42u) % kSidbTableWords]) ^
		    u8(table[(ti + 82u) % kSidbTableWords] >> 17) ^ 0xd2u);
		ti = (ti + 36u) % kSidbTableWords;
	}
	return true;
}

static bool apply_full_iteration(uint32_t table[kSidbTableWords],
                                 uint32_t base,
                                 RoundState &state,
                                 IterationControl &ctrl,
                                 const Cube4Spec cir[CIR_COUNT],
                                 uint32_t &next_base) {
	uint32_t initial_phase = ctrl.seed_phase;
	uint32_t encoded_opt = table[(initial_phase + 70u) % kSidbTableWords] ^ kSidbPreRoundTapMask;
	state.modulus = selector_modulus(table[encoded_opt % kSidbTableWords]);

	HookSeeds hooks{};
	if (!apply_front(table, base, state, ctrl.seed_phase, ctrl.after_cycle, hooks, cir)) {
		return false;
	}
	uint32_t even_idx = (initial_phase + 7u * base + 13u) % kSidbTableWords;
	uint32_t odd_idx = (initial_phase + 7u * base + 135u) % kSidbTableWords;
	uint8_t pair[100];
	if (!pair_transform(table, hooks.even, hooks.odd, even_idx, odd_idx, pair)) return false;
	memcpy(state.source + 32, pair, 100u);

	uint32_t tail_idx = (initial_phase + 161u * base) % kSidbTableWords;
	uint8_t tail[140];
	if (!tail_transform(table, hooks.tail, tail_idx, tail)) return false;
	memcpy(state.source + 232, tail + 40, 88u);

	if (!apply_pre_round(table, base, state, cir)) return false;
	if (!apply_table_round(table, base, state, cir, next_base)) return false;

	uint32_t writer_idx = (initial_phase + 161u * base + 42u) % kSidbTableWords;
	if (!apply_post_round(table, base, state, writer_idx, cir)) return false;

	ctrl.seed_phase = (writer_idx + 30u) % kSidbTableWords;
	ctrl.after_cycle = false;
	return true;
}

static bool apply_cycle(RoundState &state, uint8_t current_byte) {
	if (state.hardware_index >= 6u) return false;
	auto hw = [&](int off) -> uint32_t {
		return static_cast<uint32_t>(state.hardware[(static_cast<int>(state.hardware_index) + off) % 6]);
	};
	uint32_t h0 = hw(0), h1 = hw(1), h2 = hw(2), h3 = hw(3), h4 = hw(4), h5 = hw(5);
	uint32_t cur = static_cast<uint32_t>(current_byte);
	uint32_t c0 = state.codec[0], c1 = state.codec[1], c3 = state.codec[3];
	uint32_t c4 = state.codec[4], c5 = state.codec[5], c6 = state.codec[6];
	uint32_t c8 = state.codec[8], c9 = state.codec[9];
	uint32_t c10 = state.codec[10], c11 = state.codec[11], c12 = state.codec[12];

	state.words[0] ^= (h0 << 5) ^ (h1 << 8) ^ rotl32(h2, 30) ^
	                  (cur << 3) ^ (cur << 9) ^ (cur << 20);
	state.words[1] ^= (h3 << 4) ^ (h4 << 14) ^ (h5 << 18) ^ (cur << 3) ^ (cur << 10) ^
	                  rotl32(cur, 30) ^ rotl32(c4, 26) ^ (c6 << 14) ^ (c8 << 10);
	state.words[2] ^= (h1 << 7) ^ (h2 << 2) ^ (h2 << 15) ^ (h3 << 12) ^ (h3 << 18) ^
	                  rotl32(h4, 28) ^ (cur << 5) ^ (cur << 6) ^ (cur << 13) ^
	                  (cur << 16) ^ rotl32(cur, 28) ^ (c1 << 16) ^ (c3 << 5) ^
	                  rotl32(c6, 25) ^ (c8 << 17) ^ (c10 << 7) ^ (c12 << 23);
	state.words[3] ^= (h0 << 12) ^ (h1 << 22) ^ (h5 << 1) ^ (cur << 2) ^ (cur << 3) ^
	                  (cur << 15) ^ (cur << 21) ^ (cur << 23) ^ rotl32(c1, 28) ^
	                  (c3 << 19) ^ (c5 << 4);
	state.words[4] ^= rotl32(h0, 26) ^ (h4 << 1) ^ (h5 << 11) ^ (cur << 7) ^
	                  (cur << 11) ^ (cur << 16) ^ (cur << 18) ^ rotl32(cur, 28) ^
	                  (c0 << 3) ^ rotl32(c9, 28) ^ (c11 << 14);
	return true;
}

static bool stop_step(const uint32_t words[5], uint32_t &stop_mask) {
	uint32_t probe = (words[3] ^ words[2] ^ 0x189c788bu) |
	                 (words[1] ^ 0xdc6e37eau) |
	                 ((words[1] ^ 0xfa8eae82u) & (words[4] ^ 0xc7c208dcu) &
	                  (rotl32(words[2], 19) ^ 0x6049ccd9u));
	stop_mask &= probe;
	return stop_mask == 0u;
}
