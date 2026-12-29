// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.
//
// Crypto primitives, credential ingestion, SINF parser & dual-path work16
// derivation, and SUPF v3/v5 parser for annibale_fpdec.c.

/* ============================================================================
 * Crypto Primitives: CommonCrypto on Apple, Clean-Room Portable C Elsewhere
 * ============================================================================ */

#if ANNIBALE_FPDEC_USE_COMMONCRYPTO

typedef struct {
	CCCryptorRef ref;
} annibale_fpdec_ecb_ctx_t;

static int
annibale_fpdec_ecb_init(annibale_fpdec_ecb_ctx_t *ctx, const uint8_t key[16])
{
	ctx->ref = NULL;
	CCCryptorStatus st = CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES128,
	    kCCOptionECBMode, key, 16u, NULL, &ctx->ref);
	return (st == kCCSuccess && ctx->ref != NULL) ? 0 : -1;
}

static int
annibale_fpdec_ecb_encrypt_ctx(const annibale_fpdec_ecb_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
	size_t moved = 0u;
	CCCryptorStatus st = CCCryptorUpdate(ctx->ref, in, 16u, out, 16u, &moved);
	return (st == kCCSuccess && moved == 16u) ? 0 : -1;
}

static void
annibale_fpdec_ecb_free(annibale_fpdec_ecb_ctx_t *ctx)
{
	if (ctx != NULL && ctx->ref != NULL) {
		CCCryptorRelease(ctx->ref);
		ctx->ref = NULL;
	}
}

int
annibale_fpdec_aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	if (key == NULL || in == NULL || out == NULL) return -1;
	size_t moved = 0u;
	CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionECBMode,
	    key, 16u, NULL, in, 16u, out, 16u, &moved);
	return (st == kCCSuccess && moved == 16u) ? 0 : -1;
}

int
annibale_fpdec_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
    const uint8_t *in, uint8_t *out, size_t len)
{
	if (key == NULL || iv == NULL || in == NULL || out == NULL ||
	    len == 0u || (len % 16u) != 0u) return -1;
	size_t moved = 0u;
	CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES128, 0u,
	    key, 16u, iv, in, len, out, len, &moved);
	return (st == kCCSuccess && moved == len) ? 0 : -1;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
void
annibale_fpdec_md5(const uint8_t *in, size_t len, uint8_t out[16])
{
	if (out == NULL || (in == NULL && len > 0u)) return;
	CC_MD5_CTX ctx;
	CC_MD5_Init(&ctx);
	size_t off = 0u;
	while (off < len) {
		size_t chunk = len - off;
		if (chunk > (size_t)0x40000000u) chunk = (size_t)0x40000000u;
		CC_MD5_Update(&ctx, in + off, (CC_LONG)chunk);
		off += chunk;
	}
	CC_MD5_Final(out, &ctx);
	annibale_fpdec_secure_zero(&ctx, sizeof(ctx));
}

void
annibale_fpdec_sha1(const uint8_t *in, size_t len, uint8_t out[20])
{
	if (out == NULL || (in == NULL && len > 0u)) return;
	CC_SHA1_CTX ctx;
	CC_SHA1_Init(&ctx);
	size_t off = 0u;
	while (off < len) {
		size_t chunk = len - off;
		if (chunk > (size_t)0x40000000u) chunk = (size_t)0x40000000u;
		CC_SHA1_Update(&ctx, in + off, (CC_LONG)chunk);
		off += chunk;
	}
	CC_SHA1_Final(out, &ctx);
	annibale_fpdec_secure_zero(&ctx, sizeof(ctx));
}

void
annibale_fpdec_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
	if (out == NULL || (in == NULL && len > 0u)) return;
	CC_SHA256_CTX ctx;
	CC_SHA256_Init(&ctx);
	size_t off = 0u;
	while (off < len) {
		size_t chunk = len - off;
		if (chunk > (size_t)0x40000000u) chunk = (size_t)0x40000000u;
		CC_SHA256_Update(&ctx, in + off, (CC_LONG)chunk);
		off += chunk;
	}
	CC_SHA256_Final(out, &ctx);
	annibale_fpdec_secure_zero(&ctx, sizeof(ctx));
}
#pragma clang diagnostic pop

#else /* Portable clean-room FIPS-197 AES-128 + RFC 1321 MD5 + RFC 3174 SHA-1 */

static const uint8_t k_aes_sbox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t k_aes_rsbox[256] = {
	0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
	0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
	0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
	0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
	0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
	0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
	0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
	0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
	0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
	0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
	0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
	0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
	0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
	0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
	0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
	0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const uint8_t k_aes_rcon[11] = {
	0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

typedef struct {
	uint8_t rk[176];
} annibale_fpdec_ecb_ctx_t;

static inline uint8_t
aes_xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ (((x >> 7) & 1u) * 0x1bu));
}

static inline uint8_t
aes_mul(uint8_t x, uint8_t y)
{
	uint8_t r = 0u;
	uint8_t a = x;
	uint8_t b = y;
	for (unsigned i = 0u; i < 8u; i++) {
		if (b & 1u) r ^= a;
		a = aes_xtime(a);
		b >>= 1;
	}
	return r;
}

static void
aes128_expand_key(const uint8_t key[16], uint8_t rk[176])
{
	memcpy(rk, key, 16u);
	for (unsigned i = 4u; i < 44u; i++) {
		uint8_t t[4];
		memcpy(t, rk + (i - 1u) * 4u, 4u);
		if ((i & 3u) == 0u) {
			uint8_t tmp = t[0];
			t[0] = k_aes_sbox[t[1]] ^ k_aes_rcon[i >> 2];
			t[1] = k_aes_sbox[t[2]];
			t[2] = k_aes_sbox[t[3]];
			t[3] = k_aes_sbox[tmp];
		}
		for (unsigned j = 0u; j < 4u; j++) {
			rk[i * 4u + j] = rk[(i - 4u) * 4u + j] ^ t[j];
		}
	}
}

static void
aes128_encrypt_block_rk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	for (unsigned i = 0u; i < 16u; i++) s[i] = in[i] ^ rk[i];
	for (unsigned r = 1u; r <= 10u; r++) {
		uint8_t t[16];
		t[0]  = k_aes_sbox[s[0]];  t[4]  = k_aes_sbox[s[4]];  t[8]  = k_aes_sbox[s[8]];  t[12] = k_aes_sbox[s[12]];
		t[1]  = k_aes_sbox[s[5]];  t[5]  = k_aes_sbox[s[9]];  t[9]  = k_aes_sbox[s[13]]; t[13] = k_aes_sbox[s[1]];
		t[2]  = k_aes_sbox[s[10]]; t[6]  = k_aes_sbox[s[14]]; t[10] = k_aes_sbox[s[2]];  t[14] = k_aes_sbox[s[6]];
		t[3]  = k_aes_sbox[s[15]]; t[7]  = k_aes_sbox[s[3]];  t[11] = k_aes_sbox[s[7]];  t[15] = k_aes_sbox[s[11]];
		if (r < 10u) {
			for (unsigned c = 0u; c < 4u; c++) {
				uint8_t *col = t + c * 4u;
				uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
				uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
				col[0] = a0 ^ xr ^ aes_xtime(a0 ^ a1);
				col[1] = a1 ^ xr ^ aes_xtime(a1 ^ a2);
				col[2] = a2 ^ xr ^ aes_xtime(a2 ^ a3);
				col[3] = a3 ^ xr ^ aes_xtime(a3 ^ a0);
			}
		}
		const uint8_t *rrk = rk + r * 16u;
		for (unsigned i = 0u; i < 16u; i++) s[i] = t[i] ^ rrk[i];
	}
	memcpy(out, s, 16u);
	annibale_fpdec_secure_zero(s, sizeof(s));
}

static void
aes128_decrypt_block_rk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	for (unsigned i = 0u; i < 16u; i++) s[i] = in[i] ^ rk[160u + i];
	for (unsigned r = 9u; ; r--) {
		uint8_t t[16];
		t[0]  = k_aes_rsbox[s[0]];  t[4]  = k_aes_rsbox[s[4]];  t[8]  = k_aes_rsbox[s[8]];  t[12] = k_aes_rsbox[s[12]];
		t[1]  = k_aes_rsbox[s[13]]; t[5]  = k_aes_rsbox[s[1]];  t[9]  = k_aes_rsbox[s[5]];  t[13] = k_aes_rsbox[s[9]];
		t[2]  = k_aes_rsbox[s[10]]; t[6]  = k_aes_rsbox[s[14]]; t[10] = k_aes_rsbox[s[2]];  t[14] = k_aes_rsbox[s[6]];
		t[3]  = k_aes_rsbox[s[7]];  t[7]  = k_aes_rsbox[s[11]]; t[11] = k_aes_rsbox[s[15]]; t[15] = k_aes_rsbox[s[3]];
		const uint8_t *rrk = rk + r * 16u;
		for (unsigned i = 0u; i < 16u; i++) t[i] ^= rrk[i];
		if (r == 0u) {
			memcpy(out, t, 16u);
			annibale_fpdec_secure_zero(s, sizeof(s));
			annibale_fpdec_secure_zero(t, sizeof(t));
			return;
		}
		for (unsigned c = 0u; c < 4u; c++) {
			uint8_t *col = t + c * 4u;
			uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
			s[c * 4u + 0u] = aes_mul(a0, 0x0eu) ^ aes_mul(a1, 0x0bu) ^ aes_mul(a2, 0x0du) ^ aes_mul(a3, 0x09u);
			s[c * 4u + 1u] = aes_mul(a0, 0x09u) ^ aes_mul(a1, 0x0eu) ^ aes_mul(a2, 0x0bu) ^ aes_mul(a3, 0x0du);
			s[c * 4u + 2u] = aes_mul(a0, 0x0du) ^ aes_mul(a1, 0x09u) ^ aes_mul(a2, 0x0eu) ^ aes_mul(a3, 0x0bu);
			s[c * 4u + 3u] = aes_mul(a0, 0x0bu) ^ aes_mul(a1, 0x0du) ^ aes_mul(a2, 0x09u) ^ aes_mul(a3, 0x0eu);
		}
	}
}

static int
annibale_fpdec_ecb_init(annibale_fpdec_ecb_ctx_t *ctx, const uint8_t key[16])
{
	aes128_expand_key(key, ctx->rk);
	return 0;
}

static int
annibale_fpdec_ecb_encrypt_ctx(const annibale_fpdec_ecb_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
	aes128_encrypt_block_rk(ctx->rk, in, out);
	return 0;
}

static void
annibale_fpdec_ecb_free(annibale_fpdec_ecb_ctx_t *ctx)
{
	if (ctx != NULL) {
		annibale_fpdec_secure_zero(ctx->rk, sizeof(ctx->rk));
	}
}

int
annibale_fpdec_aes128_ecb_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	if (key == NULL || in == NULL || out == NULL) return -1;
	uint8_t rk[176];
	aes128_expand_key(key, rk);
	aes128_encrypt_block_rk(rk, in, out);
	annibale_fpdec_secure_zero(rk, sizeof(rk));
	return 0;
}

int
annibale_fpdec_aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
    const uint8_t *in, uint8_t *out, size_t len)
{
	if (key == NULL || iv == NULL || in == NULL || out == NULL ||
	    len == 0u || (len % 16u) != 0u) return -1;
	uint8_t rk[176];
	uint8_t chain[16];
	uint8_t next_chain[16];
	uint8_t dec[16];
	aes128_expand_key(key, rk);
	memcpy(chain, iv, 16u);
	for (size_t off = 0u; off < len; off += 16u) {
		memcpy(next_chain, in + off, 16u);
		aes128_decrypt_block_rk(rk, next_chain, dec);
		for (unsigned i = 0u; i < 16u; i++) {
			out[off + i] = dec[i] ^ chain[i];
		}
		memcpy(chain, next_chain, 16u);
	}
	annibale_fpdec_secure_zero(rk, sizeof(rk));
	annibale_fpdec_secure_zero(chain, sizeof(chain));
	annibale_fpdec_secure_zero(next_chain, sizeof(next_chain));
	annibale_fpdec_secure_zero(dec, sizeof(dec));
	return 0;
}

static inline uint32_t
rotl32(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static void
md5_transform(uint32_t st[4], const uint8_t blk[64])
{
	static const uint32_t k_t[64] = {
		0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
		0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
		0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
		0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
		0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
		0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
		0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
		0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
	};
	static const uint8_t k_s[64] = {
		7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
		5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
		4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
		6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
	};
	uint32_t m[16];
	for (unsigned i = 0u; i < 16u; i++) m[i] = rd_le32(blk + i * 4u);
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	for (unsigned i = 0u; i < 64u; i++) {
		uint32_t f, g;
		if (i < 16u) {
			f = (b & c) | ((~b) & d);
			g = i;
		} else if (i < 32u) {
			f = (d & b) | ((~d) & c);
			g = (5u * i + 1u) & 15u;
		} else if (i < 48u) {
			f = b ^ c ^ d;
			g = (3u * i + 5u) & 15u;
		} else {
			f = c ^ (b | (~d));
			g = (7u * i) & 15u;
		}
		uint32_t tmp = d;
		d = c;
		c = b;
		b = b + rotl32(a + f + k_t[i] + m[g], k_s[i]);
		a = tmp;
	}
	st[0] += a; st[1] += b; st[2] += c; st[3] += d;
}

void
annibale_fpdec_md5(const uint8_t *in, size_t len, uint8_t out[16])
{
	if (out == NULL || (in == NULL && len > 0u)) return;
	uint32_t st[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
	size_t off = 0u;
	while (off + 64u <= len) {
		md5_transform(st, in + off);
		off += 64u;
	}
	uint8_t blk[64];
	memset(blk, 0, sizeof(blk));
	size_t rem = len - off;
	if (rem > 0u && in != NULL) memcpy(blk, in + off, rem);
	blk[rem] = 0x80u;
	if (rem >= 56u) {
		md5_transform(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	uint64_t bits = (uint64_t)len * 8ULL;
	wr_le32(blk + 56u, (uint32_t)(bits & 0xffffffffULL));
	wr_le32(blk + 60u, (uint32_t)(bits >> 32));
	md5_transform(st, blk);
	for (unsigned i = 0u; i < 4u; i++) wr_le32(out + i * 4u, st[i]);
	annibale_fpdec_secure_zero(blk, sizeof(blk));
	annibale_fpdec_secure_zero(st, sizeof(st));
}

static void
sha1_transform(uint32_t st[5], const uint8_t blk[64])
{
	uint32_t w[80];
	for (unsigned i = 0u; i < 16u; i++) w[i] = rd_be32(blk + i * 4u);
	for (unsigned i = 16u; i < 80u; i++) w[i] = rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
	for (unsigned i = 0u; i < 80u; i++) {
		uint32_t f, k;
		if (i < 20u)      { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
		else if (i < 40u) { f = b ^ c ^ d;            k = 0x6ed9eba1u; }
		else if (i < 60u) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
		else              { f = b ^ c ^ d;            k = 0xca62c1d6u; }
		uint32_t tmp = rotl32(a, 5u) + f + e + k + w[i];
		e = d; d = c; c = rotl32(b, 30u); b = a; a = tmp;
	}
	st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;
}

void
annibale_fpdec_sha1(const uint8_t *in, size_t len, uint8_t out[20])
{
	if (out == NULL || (in == NULL && len > 0u)) return;
	uint32_t st[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u };
	size_t off = 0u;
	while (off + 64u <= len) {
		sha1_transform(st, in + off);
		off += 64u;
	}
	uint8_t blk[64];
	memset(blk, 0, sizeof(blk));
	size_t rem = len - off;
	if (rem > 0u && in != NULL) memcpy(blk, in + off, rem);
	blk[rem] = 0x80u;
	if (rem >= 56u) {
		sha1_transform(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	wr_be64(blk + 56u, (uint64_t)len * 8ULL);
	sha1_transform(st, blk);
	for (unsigned i = 0u; i < 5u; i++) {
		out[i * 4u + 0u] = (uint8_t)(st[i] >> 24);
		out[i * 4u + 1u] = (uint8_t)(st[i] >> 16);
		out[i * 4u + 2u] = (uint8_t)(st[i] >> 8);
		out[i * 4u + 3u] = (uint8_t)(st[i] & 0xffu);
	}
	annibale_fpdec_secure_zero(blk, sizeof(blk));
	annibale_fpdec_secure_zero(st, sizeof(st));
}

static inline uint32_t
rotr32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void
sha256_transform(uint32_t st[8], const uint8_t blk[64])
{
	static const uint32_t k[64] = {
		0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
		0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
		0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
		0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
		0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
		0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
		0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
		0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
		0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
		0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
		0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
		0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
		0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
		0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
		0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
		0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
	};
	uint32_t w[64];
	for (unsigned i = 0u; i < 16u; i++) {
		w[i] = rd_be32(blk + i * 4u);
	}
	for (unsigned i = 16u; i < 64u; i++) {
		uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
		uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}
	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
	for (unsigned i = 0u; i < 64u; i++) {
		uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + k[i] + w[i];
		uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	st[0] += a; st[1] += b; st[2] += c; st[3] += d;
	st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void
annibale_fpdec_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
	if (out == NULL || (in == NULL && len > 0u)) return;
	uint32_t st[8] = {
		0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
	};
	size_t off = 0u;
	while (off + 64u <= len) {
		sha256_transform(st, in + off);
		off += 64u;
	}
	uint8_t blk[64];
	memset(blk, 0, sizeof(blk));
	size_t rem = len - off;
	if (rem > 0u && in != NULL) memcpy(blk, in + off, rem);
	blk[rem] = 0x80u;
	if (rem >= 56u) {
		sha256_transform(st, blk);
		memset(blk, 0, sizeof(blk));
	}
	wr_be64(blk + 56u, (uint64_t)len * 8ULL);
	sha256_transform(st, blk);
	for (unsigned i = 0u; i < 8u; i++) {
		wr_be32(out + i * 4u, st[i]);
	}
	annibale_fpdec_secure_zero(blk, sizeof(blk));
	annibale_fpdec_secure_zero(st, sizeof(st));
}

#endif /* ANNIBALE_FPDEC_USE_COMMONCRYPTO */

/* ============================================================================
 * Credential / FPSENR2 / FPSENR1 / FPS26A4 Parser
 * ============================================================================ */

static void
init_identity_decode(uint8_t tbl[16u * 256u])
{
	for (unsigned p = 0u; p < 16u; p++) {
		for (unsigned v = 0u; v < 256u; v++) {
			tbl[p * 256u + v] = (uint8_t)v;
		}
	}
}

static bool
validate_byte_permutations(const uint8_t tbl[16u * 256u], bool *is_identity_out)
{
	bool is_id = true;
	for (unsigned p = 0u; p < 16u; p++) {
		uint8_t seen[256];
		memset(seen, 0, sizeof(seen));
		const uint8_t *row = tbl + p * 256u;
		for (unsigned v = 0u; v < 256u; v++) {
			uint8_t mapped = row[v];
			if (seen[mapped] != 0u) return false;
			seen[mapped] = 1u;
			if (mapped != (uint8_t)v) is_id = false;
		}
	}
	if (is_identity_out != NULL) *is_identity_out = is_id;
	return true;
}

annibale_fpdec_err_t
annibale_fpdec_parse_cred(const uint8_t *buf, size_t len, annibale_fpdec_cred_t *out)
{
	if (buf == NULL || out == NULL || len == 0u || len > ANNIBALE_FPDEC_MAX_CRED_BYTES) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	annibale_fpdec_secure_zero(out, sizeof(*out));

	if (len == ANNIBALE_FPDEC_MODEL_V2_BYTES && memcmp(buf, "FPSENR2\0", 8u) == 0) {
		if (rd_le32(buf + 8u) != 2u || rd_le32(buf + 12u) != ANNIBALE_FPDEC_MODEL_V2_BYTES) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		bool is_id = true;
		if (!validate_byte_permutations(buf + 88u, &is_id)) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		out->kind = ANNIBALE_FPDEC_CRED_FPSENR2;
		out->has_selector = true;
		out->user_id = rd_le32(buf + 48u);
		out->key_id = rd_le32(buf + 52u);
		memcpy(out->aes_key, buf + 56u, 16u);
		memcpy(out->whitening, buf + 72u, 16u);
		memcpy(out->input_decode, buf + 88u, 16u * 256u);
		bool white_zero = true;
		for (unsigned i = 0u; i < 16u; i++) {
			if (out->whitening[i] != 0u) { white_zero = false; break; }
		}
		out->has_custom_decode = (!white_zero) || (!is_id);
		return ANNIBALE_FPDEC_OK;
	}

	if (len == ANNIBALE_FPDEC_MODEL_V1_BYTES &&
	    (memcmp(buf, "FPSENR1\0", 8u) == 0 || memcmp(buf, "FPS26A4\0", 8u) == 0)) {
		if (rd_le32(buf + 8u) != 1u || rd_le32(buf + 12u) != ANNIBALE_FPDEC_MODEL_V1_BYTES) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		bool is_id = true;
		if (!validate_byte_permutations(buf + 80u, &is_id)) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
		out->kind = ANNIBALE_FPDEC_CRED_FPSENR1;
		out->has_selector = false;
		memcpy(out->aes_key, buf + 48u, 16u);
		memcpy(out->whitening, buf + 64u, 16u);
		memcpy(out->input_decode, buf + 80u, 16u * 256u);
		bool white_zero = true;
		for (unsigned i = 0u; i < 16u; i++) {
			if (out->whitening[i] != 0u) { white_zero = false; break; }
		}
		out->has_custom_decode = (!white_zero) || (!is_id);
		return ANNIBALE_FPDEC_OK;
	}

	if (len == 16u) {
		out->kind = ANNIBALE_FPDEC_CRED_RAW16;
		for (unsigned i = 0u; i < 16u; i++) {
			out->aes_key[i] = (uint8_t)(buf[i] ^ 0x30u);
		}
		init_identity_decode(out->input_decode);
		out->has_custom_decode = false;
		return ANNIBALE_FPDEC_OK;
	}

	if (len <= 128u) {
		size_t s = 0u;
		size_t e = len;
		while (s < e && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r' || buf[s] == '\n')) s++;
		while (e > s && (buf[e - 1u] == ' ' || buf[e - 1u] == '\t' || buf[e - 1u] == '\r' || buf[e - 1u] == '\n')) e--;
		if (e - s == 32u) {
			uint8_t raw[16];
			bool ok = true;
			for (unsigned i = 0u; i < 16u; i++) {
				int hi = hex_nibble(buf[s + i * 2u]);
				int lo = hex_nibble(buf[s + i * 2u + 1u]);
				if (hi < 0 || lo < 0) { ok = false; break; }
				raw[i] = (uint8_t)((hi << 4) | lo);
			}
			if (ok) {
				out->kind = ANNIBALE_FPDEC_CRED_HEX32;
				for (unsigned i = 0u; i < 16u; i++) {
					out->aes_key[i] = (uint8_t)(raw[i] ^ 0x30u);
				}
				annibale_fpdec_secure_zero(raw, sizeof(raw));
				init_identity_decode(out->input_decode);
				out->has_custom_decode = false;
				return ANNIBALE_FPDEC_OK;
			}
			annibale_fpdec_secure_zero(raw, sizeof(raw));
		}
	}

	return ANNIBALE_FPDEC_ERR_FORMAT;
}

/* ============================================================================
 * SINF Atom Parser & Dual-Path work16 Derivation
 * ============================================================================ */

typedef struct {
	char typ[4];
	size_t start;
	size_t end;
} sinf_atom_t;

static annibale_fpdec_err_t
parse_atom_list(const uint8_t *buf, size_t start, size_t end,
    sinf_atom_t *out, size_t cap, size_t *count_out)
{
	size_t cur = start;
	size_t cnt = 0u;
	while (cur < end) {
		if (end - cur < 8u) return ANNIBALE_FPDEC_ERR_FORMAT;
		uint32_t sz = rd_be32(buf + cur);
		if (sz < 8u || (size_t)sz > end - cur) return ANNIBALE_FPDEC_ERR_BOUNDS;
		if (cnt >= cap) return ANNIBALE_FPDEC_ERR_FORMAT;
		memcpy(out[cnt].typ, buf + cur + 4u, 4u);
		out[cnt].start = cur + 8u;
		out[cnt].end = cur + (size_t)sz;
		cnt++;
		cur += (size_t)sz;
	}
	*count_out = cnt;
	return ANNIBALE_FPDEC_OK;
}

static int
find_unique_atom(const sinf_atom_t *atoms, size_t count, const char typ[4])
{
	int found = -1;
	for (size_t i = 0u; i < count; i++) {
		if (memcmp(atoms[i].typ, typ, 4u) == 0) {
			if (found >= 0) return -2;
			found = (int)i;
		}
	}
	return found;
}

annibale_fpdec_err_t
annibale_fpdec_parse_sinf(const uint8_t *buf, size_t len, annibale_fpdec_sinf_t *out)
{
	if (buf == NULL || out == NULL || len < 16u || len > ANNIBALE_FPDEC_MAX_SINF_BYTES) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	memset(out, 0, sizeof(*out));

	sinf_atom_t roots[4];
	size_t root_cnt = 0u;
	annibale_fpdec_err_t err = parse_atom_list(buf, 0u, len, roots, 4u, &root_cnt);
	if (err != ANNIBALE_FPDEC_OK) return err;
	if (root_cnt != 1u || memcmp(roots[0].typ, "sinf", 4u) != 0 ||
	    roots[0].start != 8u || roots[0].end != len) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	sinf_atom_t outer[16];
	size_t outer_cnt = 0u;
	err = parse_atom_list(buf, roots[0].start, roots[0].end, outer, 16u, &outer_cnt);
	if (err != ANNIBALE_FPDEC_OK) return err;

	int idx_frma = find_unique_atom(outer, outer_cnt, "frma");
	if (idx_frma >= 0 && (outer[idx_frma].end - outer[idx_frma].start) == 4u) {
		memcpy(out->frma, buf + outer[idx_frma].start, 4u);
		out->frma[4] = '\0';
	}
	int idx_schm = find_unique_atom(outer, outer_cnt, "schm");
	if (idx_schm >= 0 && (outer[idx_schm].end - outer[idx_schm].start) >= 8u) {
		memcpy(out->schm, buf + outer[idx_schm].start + 4u, 4u);
		out->schm[4] = '\0';
	}

	int idx_schi = find_unique_atom(outer, outer_cnt, "schi");
	if (idx_schi < 0) return ANNIBALE_FPDEC_ERR_FORMAT;

	sinf_atom_t fields[24];
	size_t fcnt = 0u;
	err = parse_atom_list(buf, outer[idx_schi].start, outer[idx_schi].end, fields, 24u, &fcnt);
	if (err != ANNIBALE_FPDEC_OK) return err;

	int i_user = find_unique_atom(fields, fcnt, "user");
	int i_key  = find_unique_atom(fields, fcnt, "key ");
	int i_iviv = find_unique_atom(fields, fcnt, "iviv");
	int i_righ = find_unique_atom(fields, fcnt, "righ");
	int i_name = find_unique_atom(fields, fcnt, "name");
	int i_priv = find_unique_atom(fields, fcnt, "priv");
	if (i_user < 0 || i_key < 0 || i_iviv < 0 || i_righ < 0 || i_name < 0 || i_priv < 0) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	if ((fields[i_user].end - fields[i_user].start) != 4u ||
	    (fields[i_key].end - fields[i_key].start) != 4u ||
	    (fields[i_iviv].end - fields[i_iviv].start) != 16u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	size_t righ_len = fields[i_righ].end - fields[i_righ].start;
	size_t name_len = fields[i_name].end - fields[i_name].start;
	size_t priv_len = fields[i_priv].end - fields[i_priv].start;
	if (righ_len < 80u || righ_len > 256u || (righ_len % 8u) != 0u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (name_len == 0u || name_len > sizeof(out->name)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	if (priv_len != 360u + righ_len || priv_len > sizeof(out->priv)) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	size_t trailer = priv_len % 16u;
	if (trailer != 0u && trailer != 8u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	for (size_t t = priv_len - trailer; t < priv_len; t++) {
		if (buf[fields[i_priv].start + t] != 0u) {
			return ANNIBALE_FPDEC_ERR_FORMAT;
		}
	}

	out->user_id = rd_be32(buf + fields[i_user].start);
	out->key_id = rd_be32(buf + fields[i_key].start);
	memcpy(out->iviv, buf + fields[i_iviv].start, 16u);
	memcpy(out->righ, buf + fields[i_righ].start, righ_len);
	out->righ_len = righ_len;
	memcpy(out->name, buf + fields[i_name].start, name_len);
	out->name_len = name_len;
	size_t ntrim = 0u;
	while (ntrim < name_len && out->name[ntrim] != 0u) ntrim++;
	out->name_trim_len = ntrim;
	memcpy(out->priv, buf + fields[i_priv].start, priv_len);
	out->priv_len = priv_len;
	return ANNIBALE_FPDEC_OK;
}

static bool
validate_priv_clear_atoms(const uint8_t *atoms, size_t atoms_len,
    const uint8_t *vis_righ, size_t vis_righ_len, uint8_t work16_out[16])
{
	if (atoms_len != 24u + 24u + 24u + 8u + vis_righ_len + 264u) {
		return false;
	}
	size_t pos = 0u;
	if (rd_be32(atoms + pos) != 24u || memcmp(atoms + pos + 4u, "key ", 4u) != 0) return false;
	const uint8_t *cand_work = atoms + pos + 8u;
	pos += 24u;

	if (rd_be32(atoms + pos) != 24u || memcmp(atoms + pos + 4u, "iviv", 4u) != 0) return false;
	pos += 24u;

	if (rd_be32(atoms + pos) != 24u || memcmp(atoms + pos + 4u, "tmpr", 4u) != 0) return false;
	pos += 24u;

	uint32_t righ_atom_sz = rd_be32(atoms + pos);
	if (righ_atom_sz != (uint32_t)(8u + vis_righ_len) || memcmp(atoms + pos + 4u, "righ", 4u) != 0) {
		return false;
	}
	if (memcmp(atoms + pos + 8u, vis_righ, vis_righ_len) != 0) {
		return false;
	}
	pos += (size_t)righ_atom_sz;

	if (rd_be32(atoms + pos) != 264u || memcmp(atoms + pos + 4u, "name", 4u) != 0) return false;
	pos += 264u;
	if (pos != atoms_len) return false;

	memcpy(work16_out, cand_work, 16u);
	return true;
}

annibale_fpdec_err_t
annibale_fpdec_derive_work16(const annibale_fpdec_cred_t *cred,
    const annibale_fpdec_sinf_t *sinf, uint8_t work16_out[16])
{
	if (cred == NULL || sinf == NULL || work16_out == NULL ||
	    cred->kind == ANNIBALE_FPDEC_CRED_NONE || sinf->priv_len < 48u ||
	    sinf->priv_len > sizeof(sinf->priv) ||
	    sinf->name_trim_len > sizeof(sinf->name) ||
	    sinf->righ_len > sizeof(sinf->righ)) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	size_t trailer = sinf->priv_len % 16u;
	if (trailer != 0u && trailer != 8u) return ANNIBALE_FPDEC_ERR_FORMAT;
	size_t enc_len = sinf->priv_len - trailer;
	if (enc_len < 48u) return ANNIBALE_FPDEC_ERR_FORMAT;

	uint8_t logical[624];
	uint8_t dec1[624];
	uint8_t work_a[16];
	memset(logical, 0, sizeof(logical));
	memset(dec1, 0, sizeof(dec1));
	memset(work_a, 0, sizeof(work_a));

	for (size_t i = 0u; i < enc_len; i++) {
		unsigned pos = (unsigned)(i & 15u);
		uint8_t ext = (uint8_t)(sinf->priv[i] ^ cred->whitening[pos]);
		logical[i] = cred->input_decode[pos * 256u + (unsigned)ext];
	}
	bool path1_ok = false;
	if (annibale_fpdec_aes128_cbc_decrypt(cred->aes_key, logical, logical + 16u, dec1, enc_len - 16u) == 0) {
		path1_ok = validate_priv_clear_atoms(dec1, sinf->priv_len - 16u,
		    sinf->righ, sinf->righ_len, work_a);
	}

	uint8_t iv_src[256u + 16u];
	uint8_t iv[16];
	uint8_t clear2[624];
	uint8_t work_b[16];
	memset(iv_src, 0, sizeof(iv_src));
	memset(iv, 0, sizeof(iv));
	memset(clear2, 0, sizeof(clear2));
	memset(work_b, 0, sizeof(work_b));

	if (sinf->name_trim_len > 0u) {
		memcpy(iv_src, sinf->name, sinf->name_trim_len);
	}
	memcpy(iv_src + sinf->name_trim_len, sinf->iviv, 16u);
	annibale_fpdec_md5(iv_src, sinf->name_trim_len + 16u, iv);

	bool path2_ok = false;
	if (annibale_fpdec_aes128_cbc_decrypt(cred->aes_key, iv, sinf->priv, clear2, enc_len) == 0) {
		if (memcmp(clear2, "itun", 4u) == 0 &&
		    validate_priv_clear_atoms(clear2 + 16u, sinf->priv_len - 16u,
		        sinf->righ, sinf->righ_len, work_b)) {
			path2_ok = true;
		}
	}

	annibale_fpdec_err_t res = ANNIBALE_FPDEC_ERR_KEY_MISMATCH;
	if (!cred->has_custom_decode) {
		if (path1_ok && path2_ok && memcmp(work_a, work_b, 16u) == 0) {
			memcpy(work16_out, work_a, 16u);
			res = ANNIBALE_FPDEC_OK;
		}
	} else {
		if (path1_ok) {
			memcpy(work16_out, work_a, 16u);
			res = ANNIBALE_FPDEC_OK;
		} else if (path2_ok) {
			memcpy(work16_out, work_b, 16u);
			res = ANNIBALE_FPDEC_OK;
		}
	}

	annibale_fpdec_secure_zero(logical, sizeof(logical));
	annibale_fpdec_secure_zero(dec1, sizeof(dec1));
	annibale_fpdec_secure_zero(clear2, sizeof(clear2));
	annibale_fpdec_secure_zero(iv_src, sizeof(iv_src));
	annibale_fpdec_secure_zero(iv, sizeof(iv));
	annibale_fpdec_secure_zero(work_a, sizeof(work_a));
	annibale_fpdec_secure_zero(work_b, sizeof(work_b));
	return res;
}

/* ============================================================================
 * SUPF v3 / v5 Parser & Dual-Variant Consistency Validator
 * ============================================================================ */

annibale_fpdec_err_t
annibale_fpdec_parse_supf(const uint8_t *buf, size_t len, annibale_fpdec_supf_t *out)
{
	if (buf == NULL || out == NULL || len < 12u || len > ANNIBALE_FPDEC_MAX_SUPF_BYTES) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	memset(out, 0, sizeof(*out));
	uint8_t variant = buf[0];
	if (variant != 3u && variant != 5u) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}
	uint32_t outer_payload = rd_be32(buf + 4u);
	if (outer_payload < 4u || (uint64_t)outer_payload > (uint64_t)len - 8ULL) {
		return ANNIBALE_FPDEC_ERR_BOUNDS;
	}
	size_t outer_end = 8u + (size_t)outer_payload;
	uint32_t arch_count = rd_be32(buf + 8u);
	if (arch_count == 0u || arch_count > ANNIBALE_FPDEC_MAX_SUPF_ARCHS) {
		return ANNIBALE_FPDEC_ERR_FORMAT;
	}

	out->variant = variant;
	size_t cur = 12u;
	for (uint32_t i = 0u; i < arch_count; i++) {
		if (outer_end - cur < 4u) return ANNIBALE_FPDEC_ERR_BOUNDS;
		uint32_t arch_len = rd_be32(buf + cur);
		size_t start = cur + 4u;
		if ((size_t)arch_len > outer_end - start || arch_len < 12u) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		size_t end = start + (size_t)arch_len;
		uint32_t cpu = rd_be32(buf + start);
		uint32_t sub = rd_be32(buf + start + 4u);
		for (size_t j = 0u; j < out->arch_count; j++) {
			if (out->archs[j].cpu_type == cpu && out->archs[j].cpu_subtype == sub) {
				return ANNIBALE_FPDEC_ERR_FORMAT;
			}
		}
		size_t payload = start + 8u;
		annibale_fpdec_supf_arch_t *a = &out->archs[out->arch_count];
		a->cpu_type = cpu;
		a->cpu_subtype = sub;
		if (variant == 3u) {
			if (end - payload < 24u) return ANNIBALE_FPDEC_ERR_BOUNDS;
			memcpy(a->sig_sha1, buf + payload, 20u);
			a->has_sig_sha1 = true;
			payload += 20u;
		}
		if (end - payload < 4u) return ANNIBALE_FPDEC_ERR_BOUNDS;
		uint32_t pages = rd_be32(buf + payload);
		size_t keys_off = payload + 4u;
		if (pages > (ANNIBALE_FPDEC_MAX_SUPF_BYTES / 32u) ||
		    (uint64_t)pages * 32ULL != (uint64_t)(end - keys_off)) {
			return ANNIBALE_FPDEC_ERR_BOUNDS;
		}
		a->page_count = pages;
		a->records_offset = keys_off;
		out->arch_count++;
		cur = end;
	}
	if (cur != outer_end) return ANNIBALE_FPDEC_ERR_FORMAT;
	return ANNIBALE_FPDEC_OK;
}

const annibale_fpdec_supf_arch_t *
annibale_fpdec_supf_find_arch(const annibale_fpdec_supf_t *supf, uint32_t cpu_type, uint32_t cpu_subtype)
{
	if (supf == NULL) return NULL;
	for (size_t i = 0u; i < supf->arch_count; i++) {
		if (supf->archs[i].cpu_type == cpu_type && supf->archs[i].cpu_subtype == cpu_subtype) {
			return &supf->archs[i];
		}
	}
	return NULL;
}

annibale_fpdec_err_t
annibale_fpdec_validate_supf_pair(const uint8_t *v3_buf, const annibale_fpdec_supf_t *v3,
    const uint8_t *v5_buf, const annibale_fpdec_supf_t *v5, annibale_fpdec_supf_t *merged_v5_out)
{
	if (v3_buf == NULL || v3 == NULL || v5_buf == NULL || v5 == NULL || merged_v5_out == NULL) {
		return ANNIBALE_FPDEC_ERR_INVALID_ARG;
	}
	if (v3->variant != 3u || v5->variant != 5u ||
	    v3->arch_count == 0u || v3->arch_count > ANNIBALE_FPDEC_MAX_SUPF_ARCHS ||
	    v3->arch_count != v5->arch_count) {
		return ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
	}
	*merged_v5_out = *v5;
	for (size_t i = 0u; i < merged_v5_out->arch_count; i++) {
		annibale_fpdec_supf_arch_t *a5 = &merged_v5_out->archs[i];
		const annibale_fpdec_supf_arch_t *a3 = annibale_fpdec_supf_find_arch(v3, a5->cpu_type, a5->cpu_subtype);
		if (a3 == NULL || a3->page_count != a5->page_count ||
		    a5->page_count > (ANNIBALE_FPDEC_MAX_SUPF_BYTES / 32u)) {
			return ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
		}
		size_t rec_bytes = (size_t)a5->page_count * 32u;
		if (rec_bytes > 0u &&
		    memcmp(v3_buf + a3->records_offset, v5_buf + a5->records_offset, rec_bytes) != 0) {
			return ANNIBALE_FPDEC_ERR_SUPF_MISMATCH;
		}
		if (a3->has_sig_sha1) {
			memcpy(a5->sig_sha1, a3->sig_sha1, 20u);
			a5->has_sig_sha1 = true;
		}
	}
	return ANNIBALE_FPDEC_OK;
}
