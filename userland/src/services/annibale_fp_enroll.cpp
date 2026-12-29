// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Pure-C++20 zero-VM FairPlay machine-authorization kbsync, keybag unwrap, and
// SC Info.sidb account key extraction (uses MbedTLS 3.6.2 only, zero Apple binaries).
// Algorithm & protocol tables adapted from hyperion-cs/appleseum (Apache-2.0, 9122070).

#include "annibale_fp_enroll.h"
#include "annibale_fp_enroll_assets.h"

#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha1.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <unordered_map>

#ifdef __APPLE__
#include <stdlib.h>  // arc4random_buf
#endif

namespace rw_fp_enroll {

void secure_zero(void *ptr, size_t len) {
	if (ptr && len > 0u) {
		mbedtls_platform_zeroize(ptr, len);
	}
}

void AccountKey::clear() {
	key_id = 0u;
	secure_zero(model_key, sizeof(model_key));
	secure_zero(credential, sizeof(credential));
}

void EnrollResult::clear() {
	user_id = 0u;
	for (auto &k : keys) {
		k.clear();
	}
	keys.clear();
}

namespace {

using namespace rw_fp_enroll_assets;

#include "annibale_fp_enroll_crypto.inc"

// --- SIDB tags & tree ---

static constexpr const char *kSidbTagNames[44] = {
	"sean", "vers", "grup", "head", "guid", "user", "sess", "key ",
	"valu", "type", "salt", "iviv", "sign", "tail", "itgr", "rand",
	"usag", "flur", "dong", "dval", "dtyp", "dsal", "dgui", "rbag",
	"time", "cfid", "poli", "leew", "dirs", "dstg", "filt", "base",
	"suff", "poli", "rtal", "rori", "rwri", "gval", "dval", "qhtz",
	"hi32", "drml", "mpos", "dmid",
};

static void tag_mix(uint8_t state[256], uint8_t i) {
	const uint8_t *subst = kSidbTags;  // [0..256)
	switch (state[i] & 3u) {
	case 0: {
		uint32_t x = state[i];
		uint32_t y = state[u8(5u * static_cast<uint32_t>(i) + 8u)];
		uint32_t x2 = x * x;
		uint32_t y2 = y * y;
		uint32_t poly = y + 231u * x * y2 + x2 * y2 * y +
		                11u * x2 * x * y2 * y2 * y + 117u * x2 * x2 * x;
		uint32_t rem = static_cast<uint32_t>(static_cast<int32_t>(poly) % 599);
		state[i] = static_cast<uint8_t>(subst[u8(129u * rem + 201u)] ^ 0x1bu);
		break;
	}
	case 1: {
		uint32_t x = (static_cast<uint32_t>(state[i]) << 8) | state[u8(i + 3u)];
		uint32_t y = (static_cast<uint32_t>(state[u8(i + 5u)]) << 8) | state[u8(i + 9u)];
		uint32_t x2 = x * x;
		uint32_t y2 = y * y;
		uint32_t poly = 0x7e0du + 0xf707u * x * y2 * y2 * y + 0xa14bu * x2 * x2 * x * y;
		state[i] = u8s(static_cast<int32_t>(poly) % 0xf6eb);
		break;
	}
	case 2:
		state[i] = u8(21u - 5u * static_cast<uint32_t>(subst[state[i]] ^ 0x1bu));
		state[i] = u8((state[i] ^ state[u8(i + 11u)]) + 1u);
		[[fallthrough]];
	case 3: {
		state[i] = rotl8(state[i], -static_cast<int>(state[u8(i + 1u)]));
		uint32_t word = (static_cast<uint32_t>(state[i]) << 24) |
		                (static_cast<uint32_t>(state[u8(i + 17u)]) << 16) |
		                (static_cast<uint32_t>(state[u8(2u * static_cast<uint32_t>(i))]) << 8) |
		                static_cast<uint32_t>(state[u8(static_cast<uint32_t>(i) * static_cast<uint32_t>(i) + 17u)]);
		uint32_t x = word + ((word << 3) ^ (word >> 5));
		uint32_t y = x >> 8;
		uint32_t z = x >> 16;
		uint32_t y2 = y * y;
		uint32_t z2 = z * z;
		state[i] = u8(x * x * x + y2 * y2 * y + z2 * z2 * z2 * z + z);
		break;
	}
	}
}

static inline uint8_t tree_mask_byte(size_t offset) {
	return kSidbTags[272u + ((offset + 12u) % 16u)];
}

static uint32_t tree_raw_word(const uint8_t *body, size_t offset) {
	uint8_t w[4];
	for (size_t i = 0u; i < 4u; i++) {
		w[i] = static_cast<uint8_t>(body[offset + i] ^ tree_mask_byte(offset + i));
	}
	return read_be32(w);
}

static uint32_t tree_decode_masked_word(const uint8_t *body, size_t offset) {
	return tree_raw_word(body, offset) * kSidbWordScale + kSidbWordBias;
}

static uint32_t tree_number(const uint8_t *body, size_t offset, size_t size, unsigned prefix_bits) {
	uint8_t encoded[4] = {};
	for (size_t i = 0u; i < size; i++) {
		encoded[4u - size + i] = static_cast<uint8_t>(body[offset + i] ^ tree_mask_byte(offset + i));
	}
	uint32_t word = read_be32(encoded);
	uint32_t width = word >> (static_cast<unsigned>(size) * 8u - prefix_bits);
	if (width == 0u) width = static_cast<uint32_t>(size * 8u);
	if (width >= 32u) return word;
	return word & ((1u << width) - 1u);
}

struct SidbNode {
	size_t offset = 0u;
	size_t length = 0u;
	int children = 0;
};

struct TaggedSidbNode : SidbNode {
	const char *tag = nullptr;
	uint32_t id = 0u;
};

static bool parse_sidb_tree_rec(const uint8_t *body,
                                size_t body_len,
                                size_t offset,
                                size_t end,
                                int depth,
                                std::vector<SidbNode> &nodes,
                                size_t &out_end,
                                std::string *err_out) {
	if (depth > 32 || nodes.size() >= 4096u || end > body_len || offset + 20u > end) {
		set_err(err_out, "sidb: invalid SIDB tree geometry");
		return false;
	}
	uint32_t length_u32 = tree_number(body, offset, 4u, 5u);
	if (length_u32 < 20u || static_cast<size_t>(length_u32) > end - offset) {
		set_err(err_out, "sidb: invalid SIDB node length");
		return false;
	}
	size_t length = static_cast<size_t>(length_u32);
	size_t limit = offset + length;
	int children = static_cast<int>(tree_number(body, offset + 14u, 2u, 4u));
	if (children < 0 || static_cast<size_t>(children) > 4096u - nodes.size() - 1u) {
		set_err(err_out, "sidb: too many SIDB children");
		return false;
	}
	nodes.push_back(SidbNode{offset, length, children});
	size_t cursor = offset + 20u;
	if (children == 0) {
		out_end = limit;
		return true;
	}
	for (int c = 0; c < children; c++) {
		size_t next_cur = 0u;
		if (!parse_sidb_tree_rec(body, body_len, cursor, limit, depth + 1, nodes, next_cur, err_out)) {
			return false;
		}
		cursor = next_cur;
	}
	if (cursor != limit) {
		set_err(err_out, "sidb: SIDB children do not fill parent");
		return false;
	}
	out_end = limit;
	return true;
}

static bool sidb_version(const uint8_t *body, const TaggedSidbNode &node, uint32_t &out_ver) {
	if (node.children != 0 || node.length != 36u) return false;
	uint32_t ver = 0u;
	for (size_t i = 0u; i < 4u; i++) {
		ver = (ver << 8) | (tree_number(body, node.offset + 20u + 4u * i, 4u, 5u) & 0xffu);
	}
	if (ver != 0x10001u && ver != 0x10002u) return false;
	out_ver = ver;
	return true;
}

static uint16_t class_power(uint32_t base, uint32_t exp) {
	constexpr uint32_t kMod = 32767u;
	uint32_t res = 1u;
	while (exp != 0u) {
		if (exp & 1u) res = (res * base) % kMod;
		base = (base * base) % kMod;
		exp >>= 1;
	}
	return static_cast<uint16_t>(res);
}

static uint32_t class_distance_weight(const uint16_t left[3], const uint16_t right[3]) {
	constexpr uint32_t kMod = 32767u;
	uint32_t norm = 0u;
	for (int i = 0; i < 3; i++) {
		uint32_t delta = (static_cast<uint32_t>(left[i]) + kMod - static_cast<uint32_t>(right[i])) % kMod;
		norm += delta * delta;
	}
	return static_cast<uint32_t>(class_power(norm % kMod, 45u));
}

static uint32_t class_workspace_word(uint16_t seed) {
	constexpr uint32_t kMod = 32767u;
	uint32_t exp = static_cast<uint32_t>(seed) % kMod + 1u;
	uint32_t base_seed = static_cast<uint32_t>(seed) % kMod;
	uint16_t product[9], current[9];
	for (uint32_t i = 0u; i < 9u; i++) {
		product[i] = class_power((exp + i) % kMod, exp);
		current[i] = static_cast<uint16_t>(base_seed);
	}
	for (int col = 0; col < 3; col++) {
		for (int row = 0; row < 3; row++) {
			int pos = row * 3 + col;
			uint32_t force = 0u;
			for (int other = 0; other < 3; other++) {
				if (other == row) continue;
				uint16_t lv[3] = {product[row * 3], product[row * 3 + 1], product[row * 3 + 2]};
				uint16_t rv[3] = {product[other * 3], product[other * 3 + 1], product[other * 3 + 2]};
				uint32_t weight = class_distance_weight(lv, rv);
				uint32_t delta = static_cast<uint32_t>(product[other * 3 + col]) -
				                 static_cast<uint32_t>(product[pos]);
				force += delta * weight;
			}
			uint32_t drift_exp = static_cast<uint32_t>(product[pos]) + base_seed +
			                     static_cast<uint32_t>(current[pos]);
			uint32_t drift = static_cast<uint32_t>(class_power(5u, drift_exp % 150u));
			uint32_t fwd = (force + drift + base_seed) % kMod;
			current[pos] = static_cast<uint16_t>((fwd + static_cast<uint32_t>(current[pos])) % kMod);
			product[pos] = static_cast<uint16_t>((static_cast<uint32_t>(product[pos]) +
			                                      static_cast<uint32_t>(current[pos])) % kMod);
		}
	}
	return static_cast<uint32_t>(product[0]) + static_cast<uint32_t>(product[8]) +
	       ((static_cast<uint32_t>(product[1]) + static_cast<uint32_t>(product[3])) << 8) +
	       ((static_cast<uint32_t>(product[2]) + static_cast<uint32_t>(product[4]) +
	         static_cast<uint32_t>(product[6])) << 16) +
	       ((static_cast<uint32_t>(product[5]) + static_cast<uint32_t>(product[7])) << 24);
}

static uint8_t class_galois_product(uint8_t a, uint8_t b) {
	uint8_t res = 0u;
	for (int i = 0; i < 8; i++) {
		if (b & 1u) res ^= a;
		bool high = (a & 0x80u) != 0u;
		a = static_cast<uint8_t>(a << 1);
		if (high) a ^= 0x1bu;
		b >>= 1;
	}
	return res;
}

}  // namespace

// ============================================================================
// detail:: exposed functions
// ============================================================================

namespace detail {

bool kbsync_derive_body_key(const uint8_t hw6[kHardwareBytes],
                            const uint8_t nonce[12],
                            uint64_t dsid,
                            uint8_t out16[16]) {
	const uint8_t *cipher_key = kKbSyncBodyCrypto + 0;
	const uint8_t *key_mask = kKbSyncBodyCrypto + 32;
	const uint8_t *salt = kKbSyncBodyCrypto + 64;

	uint8_t buf[263];
	memcpy(buf + 8, salt, 255u);
	for (size_t i = 0u; i < 6u; i++) buf[8u + i] ^= hw6[i];
	for (size_t i = 0u; i < 12u; i++) buf[14u + i] ^= nonce[i];
	static constexpr uint8_t kBiases[4] = {61u, 53u, 57u, 57u};
	for (int i = 0; i < 14; i++) {
		uint8_t bias = kBiases[i % 4];
		if (i >= 9) bias = u8(bias + 32u);
		buf[8 + i] = u8(buf[8 + i] + bias);
	}
	uint8_t mixed[16];
	kbsync_body_mixer(buf + 8, mixed);
	memcpy(buf + 8, mixed, 16u);
	write_be64(buf, dsid);

	uint8_t digest[16];
	bool ok = md5_sum(buf, sizeof(buf), digest);
	if (ok) {
		for (size_t i = 0u; i < 16u; i++) digest[i] ^= key_mask[i];
		ok = aes128_ecb_encrypt(cipher_key, digest, out16);
	}
	secure_zero(buf, sizeof(buf));
	secure_zero(mixed, sizeof(mixed));
	secure_zero(digest, sizeof(digest));
	return ok;
}

bool kbsync_verify_packet(const uint8_t *pkt,
                          size_t pkt_len,
                          const uint8_t hw6[kHardwareBytes],
                          uint64_t dsid,
                          std::vector<uint8_t> *out_cleartext) {
	if (!pkt || (pkt_len != 196u && pkt_len != 212u)) return false;
	if (read_be32(pkt) != 0x00040003u) return false;
	const uint8_t *cipher_iv = kKbSyncBodyCrypto + 16;
	const uint8_t *mac_mask = kKbSyncBodyCrypto + 48;

	uint8_t key[16];
	if (!kbsync_derive_body_key(hw6, pkt + 4, dsid, key)) return false;

	size_t mac_off = pkt_len - 20u;
	uint8_t mac_key[16];
	for (size_t i = 0u; i < 16u; i++) mac_key[i] = static_cast<uint8_t>(key[i] ^ mac_mask[i]);
	uint8_t tag[20];
	bool ok = hmac_sha1(mac_key, 16u, pkt, mac_off, tag) && ct_equal(tag, pkt + mac_off, 20u);
	secure_zero(mac_key, sizeof(mac_key));
	secure_zero(tag, sizeof(tag));

	if (ok && out_cleartext) {
		out_cleartext->resize(mac_off - 16u);
		ok = aes128_cbc_crypt(key, cipher_iv, false, pkt + 16, out_cleartext->data(), out_cleartext->size());
		if (!ok) {
			secure_zero(out_cleartext->data(), out_cleartext->size());
			out_cleartext->clear();
		}
	}
	secure_zero(key, sizeof(key));
	return ok;
}

bool derive_hardware_seed(const uint8_t payload[kSessionPayloadBytes],
                          const uint8_t hw6[kHardwareBytes],
                          uint8_t out16[16]) {
	const uint8_t *init0 = kKeybagKdf + 0;
	const uint8_t *const_tail = kKeybagKdf + 6;
	const uint8_t *work_head = kKeybagKdf + 14;
	const uint8_t *work_mid = kKeybagKdf + 78;
	const uint8_t *work_tail = kKeybagKdf + 142;

	uint8_t buf14[14];
	for (int i = 0; i < 6; i++) {
		uint8_t bias = u8s(4 * (i / 2) - 12);
		buf14[i] = u8(u8(u8(init0[i] ^ hw6[i] ^ 0xafu) + bias) ^ 0xafu ^ payload[4 + i]);
	}
	for (int i = 6; i < 14; i++) {
		buf14[i] = static_cast<uint8_t>(const_tail[i - 6] ^ payload[4 + i]);
	}
	uint8_t raw_blk[16];
	derive_hardware_block(buf14, work_head, work_mid, work_tail, raw_blk);
	for (size_t i = 0u; i < 16u; i++) {
		out16[i] = static_cast<uint8_t>(raw_blk[i] ^ 0xafu);
	}
	secure_zero(buf14, sizeof(buf14));
	secure_zero(raw_blk, sizeof(raw_blk));
	return true;
}

bool derive_keybag_seed(const uint8_t payload[kSessionPayloadBytes],
                        const uint8_t hw6[kHardwareBytes],
                        uint64_t dsid,
                        uint8_t out16[16]) {
	const uint8_t *src_mask32 = kKeybagKdf + 206;
	const uint8_t *src_tail200 = kKeybagKdf + 238;
	const uint8_t *suffix7 = kKeybagKdf + 438;
	const uint8_t *md5_mask = kKeybagKdf + 445;

	uint8_t blk0[16];
	if (!derive_hardware_seed(payload, hw6, blk0)) return false;

	uint8_t msg[263];
	write_be64(msg, dsid);
	memcpy(msg + 8, blk0, 16u);
	for (size_t i = 0u; i < 32u; i++) {
		msg[24u + i] = static_cast<uint8_t>(payload[20u + i] ^ src_mask32[i]);
	}
	memcpy(msg + 56, src_tail200, 200u);
	memcpy(msg + 256, suffix7, 7u);

	uint8_t digest[16];
	bool ok = md5_sum(msg, sizeof(msg), digest);
	if (ok) {
		for (size_t i = 0u; i < 16u; i++) {
			out16[i] = static_cast<uint8_t>(digest[i] ^ md5_mask[i]);
		}
	}
	secure_zero(blk0, sizeof(blk0));
	secure_zero(msg, sizeof(msg));
	secure_zero(digest, sizeof(digest));
	return ok;
}

bool derive_keybag_session_key(const uint8_t seed[16], uint8_t out16[16]) {
	uint8_t masked[16];
	for (size_t i = 0u; i < 16u; i++) masked[i] = static_cast<uint8_t>(seed[i] ^ 0xafu);
	bool ok = aes128_ecb_encrypt(kKeybagCrypto + 0, masked, out16);
	secure_zero(masked, sizeof(masked));
	return ok;
}

bool decrypt_keybag_body(const uint8_t session_key[16],
                         const uint8_t *ct,
                         size_t ct_len,
                         std::vector<uint8_t> &out_pt) {
	if (!ct || ct_len == 0u || (ct_len % 16u) != 0u) return false;
	out_pt.resize(ct_len);
	bool ok = aes128_cbc_crypt(session_key, kKeybagCrypto + 16, false, ct, out_pt.data(), ct_len);
	if (!ok) {
		secure_zero(out_pt.data(), out_pt.size());
		out_pt.clear();
	}
	return ok;
}

bool sidb_class_key(const uint8_t hw6[kHardwareBytes],
                    uint32_t user,
                    uint32_t key_id,
                    uint8_t out16[16]) {
	const uint8_t *prefix = kSidbClassKey + 0;   // 17 B
	const uint8_t *suffix = kSidbClassKey + 17;  // 12 B
	const uint8_t *aes_k = kSidbClassKey + 29;   // 16 B

	uint8_t message[45];
	memcpy(message, prefix, 17u);
	memcpy(message + 17, hw6, 6u);
	write_be32(message + 23, key_id);
	write_be32(message + 27, user);
	message[31] = 0xffu;
	message[32] = 0xffu;
	memcpy(message + 33, suffix, 12u);

	uint8_t digest[20];
	bool ok = sha1_sum(message, sizeof(message), digest);
	secure_zero(message, sizeof(message));
	if (!ok) return false;

	uint8_t encrypted[16];
	ok = aes128_ecb_encrypt(aes_k, digest, encrypted);
	if (!ok) {
		secure_zero(digest, sizeof(digest));
		return false;
	}

	uint8_t second[8];
	for (int pass = 0; pass < 2; pass++) {
		uint16_t w = read_be16(digest + 16 + 2 * pass);
		write_be32(second + 4 * pass, class_workspace_word(w));
	}
	secure_zero(digest, sizeof(digest));

	memset(out16, 0, 16u);
	for (int i = 0; i < 8; i++) {
		for (int j = 0; j < 8; j++) {
			out16[i] ^= class_galois_product(encrypted[(i + j) % 8], second[j]);
		}
		out16[i + 8] = out16[i];
	}
	secure_zero(encrypted, sizeof(encrypted));
	secure_zero(second, sizeof(second));
	return true;
}

bool sidb_tag_codes(const uint8_t hw6[kHardwareBytes], uint32_t out_codes[44]) {
	uint8_t state[256];
	for (int pos = 0; pos < 256; pos++) {
		int q = pos / 6;
		int r = pos % 6;
		int shift = ((q ^ ((q & 2) << 1)) + 5 * q * r) & 7;
		state[pos] = rotl8(hw6[r], shift);
	}
	int rounds = 2569 + 256 * static_cast<int>(hw6[3] % 7u);
	for (int step = 0; step < rounds; step++) {
		tag_mix(state, static_cast<uint8_t>(step & 0xff));
	}
	uint8_t iv[16];
	for (int i = 0; i < 16; i++) iv[i] = static_cast<uint8_t>(i);
	bool ok = aes128_cbc_crypt(kSidbTags + 256u, iv, true, state, state, sizeof(state));
	if (ok) {
		for (int i = 0; i < 44; i++) {
			out_codes[i] = read_be32(state + 4 * i) * 0x75f58395u + 0x84bed201u;
		}
	}
	secure_zero(state, sizeof(state));
	return ok;
}

int sidb_root_cursor(const uint8_t hw6[kHardwareBytes]) {
	static constexpr uint32_t kFactors[6] = {0u, 13u, 15u, 11u, 19u, 9u};
	uint32_t mult = 0x5f64ac89u;
	uint32_t hash = 0u;
	uint32_t poly = 0u;
	for (int i = 0; i < 6; i++) {
		uint32_t v = hw6[i];
		hash ^= v * mult + 0x1b4591cdu;
		poly = poly * kFactors[i] + v;
		mult += 0x34139u;
	}
	return 1 + static_cast<int>((hash ^ poly) % 12u);
}

bool sidb_derive_outer(const uint8_t *container,
                       size_t container_len,
                       const uint8_t hw6[kHardwareBytes],
                       std::vector<uint8_t> &out_source,
                       int *out_codec_bytes,
                       int *out_selected_slot,
                       std::string *err_out) {
	if (!container || container_len < 4u + 13u + kSidbTrailerBytes ||
	    read_be32(container) != kSidbContainerVersion) {
		set_err(err_out, "sidb: unsupported version or truncated header");
		return false;
	}
	const uint8_t *codec = container + 4u;
	size_t codec_len = container_len - 4u - kSidbTrailerBytes;

	OuterStateParams init = load_outer_state();
	Cube4Spec cir[CIR_COUNT];
	for (size_t i = 0u; i < CIR_COUNT; i++) {
		cir[i] = load_circuit(static_cast<CircuitIdx>(i));
	}

	uint32_t table[kSidbTableWords];
	memcpy(table, init.table, sizeof(table));

	RoundState state{};
	memcpy(state.words, init.words, sizeof(state.words));
	memcpy(state.hardware, hw6, 6u);
	memcpy(state.codec, codec, 13u);

	int available = std::min(kSidbMaxCodecBytes, static_cast<int>(codec_len));
	IterationControl ctrl{};
	ctrl.seed_phase = (init.counter_seed - kSidbWriterSeedBase) % kSidbTableWords;
	ctrl.after_cycle = (init.x1 == 0x60319d87u);

	uint32_t base = kSidbTableInitialBase;
	uint32_t stop_mask = 0xbffeffffu;
	int cycles = 0;
	bool found = false;

	for (int iter = 1; iter <= 11 * available - 2; iter++) {
		uint32_t next_base = 0u;
		if (!apply_full_iteration(table, base, state, ctrl, cir, next_base)) {
			set_err(err_out, "sidb: outer stage iteration failed");
			break;
		}
		base = next_base;
		if (iter >= 9 && (iter - 9) % 11 == 0) {
			cycles++;
			if (static_cast<size_t>(cycles) > codec_len || !apply_cycle(state, codec[cycles - 1])) {
				set_err(err_out, "sidb: outer cycle failed");
				break;
			}
			ctrl.after_cycle = true;
			if (cycles >= 14 && stop_step(state.words, stop_mask)) {
				if (container_len < 4u + static_cast<size_t>(cycles) + kSidbTrailerBytes) {
					set_err(err_out, "sidb: invalid body geometry");
					break;
				}
				size_t body_bytes = container_len - 4u - static_cast<size_t>(cycles) - kSidbTrailerBytes;
				if (body_bytes == 0u || (body_bytes % 16u) != 0u || body_bytes > kSidbMaxPayloadBytes) {
					set_err(err_out, "sidb: invalid body geometry");
					break;
				}
				uint32_t count = state.modulus;
				if (count == 0u || count > kSidbMaxSelectionModulus) {
					set_err(err_out, "sidb: selection modulus exceeds limit");
					break;
				}
				size_t source_bytes = kSidbSourcePrefixBytes + 16u * static_cast<size_t>(count);
				out_source.assign(state.source, state.source + source_bytes);
				if (out_codec_bytes) *out_codec_bytes = cycles;
				if (out_selected_slot) {
					*out_selected_slot = static_cast<int>(codec[cycles - 1]) % static_cast<int>(count);
				}
				found = true;
				break;
			}
		}
	}

	secure_zero(table, sizeof(table));
	secure_zero(&state, sizeof(state));
	if (!found && err_out && err_out->empty()) {
		set_err(err_out, "sidb: codec did not reach exit within bounded input");
	}
	return found;
}

bool sidb_decode_with_source(const uint8_t *container,
                             size_t container_len,
                             const uint8_t *source,
                             size_t source_len,
                             int codec_bytes,
                             int selected_slot,
                             std::vector<uint8_t> &out_body,
                             std::string *err_out) {
	if (!container || !source || codec_bytes < 14 || codec_bytes > 373 ||
	    container_len < 4u + static_cast<size_t>(codec_bytes) + 32u ||
	    read_be32(container) != kSidbContainerVersion ||
	    source_len < 48u || source_len > 32u + 16u * 18u || ((source_len - 32u) % 16u) != 0u) {
		set_err(err_out, "sidb: invalid source geometry");
		return false;
	}
	int slots = static_cast<int>((source_len - 32u) / 16u);
	if (selected_slot < 0 || selected_slot >= slots ||
	    selected_slot != static_cast<int>(container[4 + codec_bytes - 1]) % slots) {
		set_err(err_out, "sidb: invalid slot selector");
		return false;
	}
	const uint8_t *body = container + 4u + static_cast<size_t>(codec_bytes);
	size_t body_len = container_len - 4u - static_cast<size_t>(codec_bytes) - 16u;
	if (body_len == 0u || body_len > kSidbMaxPayloadBytes || (body_len % 16u) != 0u) {
		set_err(err_out, "sidb: invalid body geometry");
		return false;
	}

	// Authenticate container[0..container_len-16)
	uint8_t auth_key[16];
	for (size_t i = 0u; i < 16u; i++) auth_key[i] = static_cast<uint8_t>(source[i] ^ 0x1bu);
	uint8_t digest[16], expected_tag[16];
	bool ok = md5_sum(container, container_len - 16u, digest) &&
	          aes128_ecb_encrypt(auth_key, digest, expected_tag) &&
	          ct_equal(expected_tag, container + container_len - 16u, 16u);
	secure_zero(auth_key, sizeof(auth_key));
	secure_zero(digest, sizeof(digest));
	secure_zero(expected_tag, sizeof(expected_tag));
	if (!ok) {
		set_err(err_out, "sidb: authentication failed");
		return false;
	}

	// DeriveBodyKey
	const uint8_t *state_key = kSidbBodyCrypto + 0;
	const uint8_t *state_iv = kSidbBodyCrypto + 16;
	const uint8_t *sel_key = kSidbBodyCrypto + 32;
	const uint8_t *out_mask = kSidbBodyCrypto + 48;
	const uint8_t *in_chain_xor = kSidbBodyCrypto + 64;

	size_t buf_len = 16u * static_cast<size_t>(selected_slot + 1);
	std::vector<uint8_t> buf(buf_len);
	for (size_t i = 0u; i < buf_len; i++) buf[i] = static_cast<uint8_t>(source[32u + i] ^ 0x1bu);
	uint8_t body_key[16];
	ok = aes128_cbc_crypt(state_key, state_iv, true, buf.data(), buf.data(), buf_len) &&
	     aes128_ecb_encrypt(sel_key, buf.data() + buf_len - 16u, body_key);
	secure_zero(buf.data(), buf.size());
	if (!ok) {
		secure_zero(body_key, sizeof(body_key));
		set_err(err_out, "sidb: body key derivation failed");
		return false;
	}

	out_body.resize(body_len);
	ok = aes128_cbc_crypt(body_key, in_chain_xor, false, body, out_body.data(), body_len);
	secure_zero(body_key, sizeof(body_key));
	if (!ok) {
		secure_zero(out_body.data(), out_body.size());
		out_body.clear();
		set_err(err_out, "sidb: body decrypt failed");
		return false;
	}
	uint8_t block_mask[16];
	for (size_t i = 0u; i < 16u; i++) block_mask[i] = static_cast<uint8_t>(out_mask[i] ^ in_chain_xor[i]);
	for (size_t i = 0u; i < body_len; i++) out_body[i] ^= block_mask[i % 16u];
	return true;
}

}  // namespace detail

// ============================================================================
// Public API
// ============================================================================

bool derive_machine_authorize(const uint8_t hw6[kHardwareBytes],
                              uint64_t dsid,
                              uint8_t out_kbsync[kStoreKbsyncBytes],
                              uint8_t out_payload[kSessionPayloadBytes],
                              std::string *err_out) {
	if (!hw6 || !out_kbsync || !out_payload || dsid == 0ULL) {
		set_err(err_out, "kbsync: invalid arguments");
		return false;
	}
	uint8_t payload[52];
	uint8_t suffix[16];
	uint8_t nonce[12];
	if (!random_nonzero(payload, sizeof(payload)) ||
	    !random_nonzero(suffix, sizeof(suffix)) ||
	    !random_nonzero(nonce, sizeof(nonce))) {
		secure_zero(payload, sizeof(payload));
		secure_zero(suffix, sizeof(suffix));
		secure_zero(nonce, sizeof(nonce));
		set_err(err_out, "kbsync: random entropy failed");
		return false;
	}
	write_be32(payload, read_be32(payload) / 2u + 1u);

	uint8_t header[24];
	memcpy(header, kKbSyncBodyFraming, 24u);
	header[0] = 6u;
	header[1] = 8u;
	header[2] = 1u;
	header[23] = 0x74u;
	write_be32(header + 16, 2u);  // transaction type = 2 (machine authorization)

	uint32_t tags[6] = {
		read_le32(kKbSyncBodyFraming + 24),
		read_le32(kKbSyncBodyFraming + 28),
		read_le32(kKbSyncBodyFraming + 32),
		read_le32(kKbSyncBodyFraming + 36),
		0xb4f8409au,
		read_le32(kKbSyncBodyFraming + 40),
	};

	const uint8_t v0[1] = {2u};
	const uint8_t v2[1] = {1u};
	const uint8_t v3[1] = {1u};
	const uint8_t v4[4] = {0u, 0u, 0u, 1u};
	const uint8_t v5[4] = {0u, 0u, 0u, 2u};
	const uint8_t *vals[6] = {v0, payload, v2, v3, v4, v5};
	const size_t lens[6] = {1u, 52u, 1u, 1u, 4u, 4u};

	std::vector<uint8_t> msg;
	msg.reserve(156u);
	msg.insert(msg.end(), header, header + 24);
	msg.push_back(1u);
	bool ok = append_scalar(msg, 6u);
	for (int i = 0; ok && i < 6; i++) {
		uint8_t tb[4];
		write_be32(tb, tags[i]);
		msg.insert(msg.end(), tb, tb + 4);
		ok = append_scalar(msg, static_cast<uint32_t>(lens[i]));
		if (ok) msg.insert(msg.end(), vals[i], vals[i] + lens[i]);
	}
	if (ok) msg.insert(msg.end(), suffix, suffix + 16);
	secure_zero(suffix, sizeof(suffix));
	if (!ok || msg.size() != 156u) {
		secure_zero(payload, sizeof(payload));
		secure_zero(nonce, sizeof(nonce));
		if (!msg.empty()) secure_zero(msg.data(), msg.size());
		set_err(err_out, "kbsync: failed to assemble store message");
		return false;
	}

	uint8_t key[16];
	ok = detail::kbsync_derive_body_key(hw6, nonce, dsid, key);
	if (ok) {
		write_be32(out_kbsync, 0x00040003u);
		memcpy(out_kbsync + 4, nonce, 12u);

		uint8_t plaintext[176];
		memset(plaintext, 0, sizeof(plaintext));
		write_be32(plaintext, 156u);
		memcpy(plaintext + 4, msg.data(), 156u);

		const uint8_t *cipher_iv = kKbSyncBodyCrypto + 16;
		const uint8_t *mac_mask = kKbSyncBodyCrypto + 48;
		ok = aes128_cbc_crypt(key, cipher_iv, true, plaintext, out_kbsync + 16, sizeof(plaintext));
		secure_zero(plaintext, sizeof(plaintext));

		if (ok) {
			uint8_t mac_key[16];
			for (size_t i = 0u; i < 16u; i++) mac_key[i] = static_cast<uint8_t>(key[i] ^ mac_mask[i]);
			ok = hmac_sha1(mac_key, 16u, out_kbsync, 192u, out_kbsync + 192u);
			secure_zero(mac_key, sizeof(mac_key));
		}
	}

	secure_zero(key, sizeof(key));
	secure_zero(nonce, sizeof(nonce));
	secure_zero(msg.data(), msg.size());
	if (ok) {
		memcpy(out_payload, payload, 52u);
	} else {
		secure_zero(out_kbsync, kStoreKbsyncBytes);
		set_err(err_out, "kbsync: packet sealing failed");
	}
	secure_zero(payload, sizeof(payload));
	return ok;
}

bool import_keybag(const uint8_t *keybag,
                   size_t keybag_len,
                   const uint8_t payload[kSessionPayloadBytes],
                   const uint8_t hw6[kHardwareBytes],
                   uint64_t dsid,
                   std::vector<uint8_t> &out_sidb,
                   std::string *err_out) {
	out_sidb.clear();
	if (!keybag || !payload || !hw6 || keybag_len < 8u) {
		set_err(err_out, "keybag: framing is truncated");
		return false;
	}
	const uint8_t *hmac_key = kKeybagCrypto + 32;
	const uint8_t *inner_hdr = kKeybagCrypto + 48;
	const uint8_t *inner_ver = kKeybagCrypto + 52;
	const uint8_t *outer_hdr = kKeybagCrypto + 56;

	if (memcmp(keybag, outer_hdr, 4u) != 0) {
		set_err(err_out, "keybag: unsupported outer keybag header");
		return false;
	}
	const uint8_t *ct = keybag + 8u;
	size_t ct_len = keybag_len - 8u;
	if (ct_len == 0u || (ct_len % 16u) != 0u) {
		set_err(err_out, "keybag: ciphertext length not multiple of 16");
		return false;
	}

	uint8_t seed[16], session_key[16];
	bool ok = detail::derive_keybag_seed(payload, hw6, dsid, seed) &&
	          detail::derive_keybag_session_key(seed, session_key);
	secure_zero(seed, sizeof(seed));
	if (!ok) {
		secure_zero(session_key, sizeof(session_key));
		set_err(err_out, "keybag: session key derivation failed");
		return false;
	}

	std::vector<uint8_t> plain;
	ok = detail::decrypt_keybag_body(session_key, ct, ct_len, plain);
	secure_zero(session_key, sizeof(session_key));
	if (!ok) {
		set_err(err_out, "keybag: decrypt body failed");
		return false;
	}

	// authenticateInnerSidb
	bool auth_ok = false;
	do {
		if (plain.size() < 33u) {
			set_err(err_out, "keybag: inner container framing is truncated");
			break;
		}
		size_t pad_len = plain[0];
		if (memcmp(plain.data() + 1, inner_hdr, 4u) != 0) {
			set_err(err_out, "keybag: invalid inner container header");
			break;
		}
		if (read_be32(plain.data() + 5) != 0u) {
			set_err(err_out, "keybag: invalid inner reserved field");
			break;
		}
		size_t body_len = read_be32(plain.data() + 9);
		if (body_len < 4u || plain.size() < 33u + pad_len || plain.size() - 33u - pad_len != body_len) {
			set_err(err_out, "keybag: invalid inner body or padding length");
			break;
		}
		size_t digest_end = 13u + body_len + 20u;
		bool pad_zero = true;
		for (size_t i = digest_end; i < digest_end + pad_len; i++) {
			if (plain[i] != 0u) {
				pad_zero = false;
				break;
			}
		}
		if (!pad_zero) {
			set_err(err_out, "keybag: inner container padding is nonzero");
			break;
		}
		uint8_t expected[20];
		bool mac_ok = hmac_sha1(hmac_key, 16u, plain.data() + 1, 12u + body_len, expected) &&
		              ct_equal(expected, plain.data() + 13u + body_len, 20u);
		secure_zero(expected, sizeof(expected));
		if (!mac_ok) {
			set_err(err_out, "keybag: inner container HMAC-SHA1 verification failed");
			break;
		}
		if (memcmp(plain.data() + 13u, inner_ver, 4u) != 0) {
			set_err(err_out, "keybag: unexpected SC Info.sidb format version");
			break;
		}
		out_sidb.assign(plain.begin() + 13, plain.begin() + 13 + static_cast<ptrdiff_t>(body_len));
		auth_ok = true;
	} while (false);

	secure_zero(plain.data(), plain.size());
	return auth_ok;
}

bool extract_sidb_keys(const uint8_t *sidb,
                       size_t sidb_len,
                       const uint8_t hw6[kHardwareBytes],
                       EnrollResult &out_result,
                       std::string *err_out) {
	out_result.clear();
	if (!sidb || !hw6) {
		set_err(err_out, "sidb: null input");
		return false;
	}

	std::vector<uint8_t> source;
	int codec_bytes = 0;
	int selected_slot = 0;
	if (!detail::sidb_derive_outer(sidb, sidb_len, hw6, source, &codec_bytes, &selected_slot, err_out)) {
		return false;
	}

	std::vector<uint8_t> body;
	bool dec_ok = detail::sidb_decode_with_source(
	    sidb, sidb_len, source.data(), source.size(), codec_bytes, selected_slot, body, err_out);
	secure_zero(source.data(), source.size());
	if (!dec_ok) return false;

	bool ok = false;
	do {
		int root_cur = detail::sidb_root_cursor(hw6);
		if (root_cur < 0 || static_cast<size_t>(root_cur) + 20u > body.size()) {
			set_err(err_out, "sidb: invalid SIDB tree root");
			break;
		}
		std::vector<SidbNode> geom;
		size_t tree_end = 0u;
		if (!parse_sidb_tree_rec(body.data(), body.size(), static_cast<size_t>(root_cur),
		                         body.size(), 1, geom, tree_end, err_out)) {
			break;
		}
		if (body.size() - tree_end > 15u) {
			set_err(err_out, "sidb: excessive SIDB tree padding");
			break;
		}

		uint32_t codes_arr[44];
		if (!detail::sidb_tag_codes(hw6, codes_arr)) {
			set_err(err_out, "sidb: tag code generation failed");
			break;
		}
		std::unordered_map<uint32_t, const char *> codebook;
		codebook.reserve(64u);
		bool ambig = false;
		for (int i = 0; i < 44; i++) {
			if (!codebook.emplace(codes_arr[i], kSidbTagNames[i]).second) {
				ambig = true;
				break;
			}
		}
		if (ambig) {
			set_err(err_out, "sidb: ambiguous SIDB tag codebook");
			break;
		}

		std::vector<TaggedSidbNode> nodes;
		nodes.reserve(geom.size());
		std::vector<std::vector<size_t>> children(geom.size());
		std::vector<size_t> stack;
		stack.reserve(32u);
		bool tag_err = false;
		for (const auto &g : geom) {
			while (!stack.empty() &&
			       g.offset >= nodes[stack.back()].offset + nodes[stack.back()].length) {
				stack.pop_back();
			}
			uint32_t raw_code = tree_raw_word(body.data(), g.offset + 4u);
			auto it = codebook.find(raw_code);
			if (it == codebook.end()) {
				set_err(err_out, "sidb: unknown SIDB tag code");
				tag_err = true;
				break;
			}
			const char *tag = it->second;
			uint32_t id = (strcmp(tag, "user") == 0)
			                  ? tree_decode_masked_word(body.data(), g.offset + 8u)
			                  : tree_number(body.data(), g.offset + 8u, 4u, 5u);
			size_t idx = nodes.size();
			TaggedSidbNode tn{};
			tn.offset = g.offset;
			tn.length = g.length;
			tn.children = g.children;
			tn.tag = tag;
			tn.id = id;
			nodes.push_back(tn);
			if (!stack.empty()) children[stack.back()].push_back(idx);
			stack.push_back(idx);
		}
		if (tag_err) break;
		if (nodes.empty() || strcmp(nodes[0].tag, "sean") != 0) {
			set_err(err_out, "sidb: unsupported SIDB root");
			break;
		}

		auto unique_child = [&](size_t parent, const char *want_tag, bool filter_id, uint32_t want_id,
		                        size_t &out_idx) -> bool {
			bool found = false;
			for (size_t ci : children[parent]) {
				if (strcmp(nodes[ci].tag, want_tag) == 0 && (!filter_id || nodes[ci].id == want_id)) {
					if (found) {
						set_err(err_out, "sidb: duplicate SIDB route");
						return false;
					}
					out_idx = ci;
					found = true;
				}
			}
			if (!found) {
				set_err(err_out, "sidb: missing SIDB route");
				return false;
			}
			return true;
		};

		size_t ver_idx = 0u, grp_idx = 0u;
		uint32_t root_ver = 0u;
		if (!unique_child(0u, "vers", true, 1u, ver_idx) ||
		    !sidb_version(body.data(), nodes[ver_idx], root_ver) ||
		    !unique_child(0u, "grup", false, 0u, grp_idx)) {
			if (err_out && err_out->empty()) set_err(err_out, "sidb: unsupported SIDB version");
			break;
		}

		uint32_t acct_user = 0u;
		std::unordered_map<uint32_t, size_t> seen_keys;
		bool walk_err = false;
		for (size_t ui : children[grp_idx]) {
			const auto &unode = nodes[ui];
			if (strcmp(unode.tag, "user") != 0) continue;
			size_t acc_vi = 0u;
			if (!unique_child(ui, "vers", true, 1u, acc_vi)) {
				if (err_out) err_out->clear();
				continue;
			}
			uint32_t acc_ver = 0u;
			if (!sidb_version(body.data(), nodes[acc_vi], acc_ver) || acc_ver != 0x10002u) {
				set_err(err_out, "sidb: unsupported SIDB account version");
				walk_err = true;
				break;
			}
			for (size_t ki : children[ui]) {
				const auto &knode = nodes[ki];
				if (strcmp(knode.tag, "key ") != 0) continue;
				uint32_t key_type = 0u;
				bool has_type = false;
				size_t val_off = 0u;
				bool has_val = false;
				for (size_t li : children[ki]) {
					const auto &leaf = nodes[li];
					if (strcmp(leaf.tag, "type") == 0 && leaf.children == 0 && leaf.length == 24u) {
						key_type = tree_number(body.data(), leaf.offset + 20u, 4u, 5u);
						has_type = true;
					} else if (strcmp(leaf.tag, "valu") == 0 && leaf.children == 0 && leaf.length == 36u) {
						val_off = leaf.offset + 20u;
						has_val = true;
					}
				}
				if (!has_type || key_type != 110u || !has_val) continue;
				if (acct_user == 0u) {
					acct_user = unode.id;
				} else if (acct_user != unode.id) {
					set_err(err_out, "sidb: multiple users inside SIDB");
					walk_err = true;
					break;
				}

				uint8_t enc[16];
				for (size_t w = 0u; w < 4u; w++) {
					write_be32(enc + 4u * w, tree_decode_masked_word(body.data(), val_off + 4u * w));
				}
				uint8_t ckey[16], mkey[16];
				bool dec_k = detail::sidb_class_key(hw6, unode.id, knode.id, ckey) &&
				             aes128_ecb_decrypt(ckey, enc, mkey);
				secure_zero(enc, sizeof(enc));
				secure_zero(ckey, sizeof(ckey));
				if (!dec_k) {
					secure_zero(mkey, sizeof(mkey));
					set_err(err_out, "sidb: model key decrypt failed");
					walk_err = true;
					break;
				}
				AccountKey ak{};
				ak.key_id = knode.id;
				memcpy(ak.model_key, mkey, 16u);
				for (size_t b = 0u; b < 16u; b++) {
					ak.credential[b] = static_cast<uint8_t>(mkey[b] ^ 0x30u);
				}
				secure_zero(mkey, sizeof(mkey));

				auto sit = seen_keys.find(knode.id);
				if (sit != seen_keys.end()) {
					out_result.keys[sit->second] = ak;
				} else {
					seen_keys[knode.id] = out_result.keys.size();
					out_result.keys.push_back(ak);
				}
				ak.clear();
			}
			if (walk_err) break;
		}
		if (walk_err) break;
		if (acct_user == 0u || out_result.keys.empty()) {
			set_err(err_out, "sidb: no type-110 account key found");
			break;
		}
		std::sort(out_result.keys.begin(), out_result.keys.end(),
		          [](const AccountKey &a, const AccountKey &b) { return a.key_id < b.key_id; });
		out_result.user_id = acct_user;
		ok = true;
	} while (false);

	secure_zero(body.data(), body.size());
	if (!ok) out_result.clear();
	return ok;
}

bool unwrap_keybag_to_keys(const uint8_t *keybag,
                           size_t keybag_len,
                           const uint8_t payload[kSessionPayloadBytes],
                           const uint8_t hw6[kHardwareBytes],
                           uint64_t dsid,
                           EnrollResult &out_result,
                           std::string *err_out) {
	out_result.clear();
	std::vector<uint8_t> sidb;
	if (!import_keybag(keybag, keybag_len, payload, hw6, dsid, sidb, err_out)) {
		return false;
	}
	bool ok = extract_sidb_keys(sidb.data(), sidb.size(), hw6, out_result, err_out);
	if (!sidb.empty()) secure_zero(sidb.data(), sidb.size());
	return ok;
}

}  // namespace rw_fp_enroll
