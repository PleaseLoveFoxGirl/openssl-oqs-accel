#include <gmssl/sm3.h>
#include "gm7_internal.h"

static uint32_t p0(uint32_t x) { return x ^ gm7_rotl32(x, 9) ^ gm7_rotl32(x, 17); }
static uint32_t p1(uint32_t x) { return x ^ gm7_rotl32(x, 15) ^ gm7_rotl32(x, 23); }

void sm3_compress_blocks(uint32_t digest[8], const uint8_t *data, size_t blocks)
{
	uint32_t w[68];
	if (!digest || (!data && blocks)) return;
	while (blocks--) {
		uint32_t a = digest[0], b = digest[1], c = digest[2], d = digest[3];
		uint32_t e = digest[4], f = digest[5], g = digest[6], h = digest[7];
		int j;
		for (j = 0; j < 16; j++) w[j] = gm7_load_be32(data + 4 * j);
		for (; j < 68; j++) {
			w[j] = p1(w[j-16] ^ w[j-9] ^ gm7_rotl32(w[j-3], 15))
				^ gm7_rotl32(w[j-13], 7) ^ w[j-6];
		}
		for (j = 0; j < 64; j++) {
			uint32_t a12 = gm7_rotl32(a, 12);
			uint32_t tj = j < 16 ? UINT32_C(0x79cc4519) : UINT32_C(0x7a879d8a);
			uint32_t ss1 = gm7_rotl32(a12 + e + gm7_rotl32(tj, (unsigned int)j), 7);
			uint32_t ss2 = ss1 ^ a12;
			uint32_t ff = j < 16 ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
			uint32_t gg = j < 16 ? (e ^ f ^ g) : ((e & f) ^ (~e & g));
			uint32_t tt1 = ff + d + ss2 + (w[j] ^ w[j+4]);
			uint32_t tt2 = gg + h + ss1 + w[j];
			d = c; c = gm7_rotl32(b, 9); b = a; a = tt1;
			h = g; g = gm7_rotl32(f, 19); f = e; e = p0(tt2);
		}
		digest[0] ^= a; digest[1] ^= b; digest[2] ^= c; digest[3] ^= d;
		digest[4] ^= e; digest[5] ^= f; digest[6] ^= g; digest[7] ^= h;
		data += 64;
	}
}

void sm3_init(SM3_CTX *ctx)
{
	static const uint32_t iv[8] = {
		UINT32_C(0x7380166f), UINT32_C(0x4914b2b9), UINT32_C(0x172442d7), UINT32_C(0xda8a0600),
		UINT32_C(0xa96f30bc), UINT32_C(0x163138aa), UINT32_C(0xe38dee4d), UINT32_C(0xb0fb0e4e)
	};
	if (!ctx) return;
	memcpy(ctx->digest, iv, sizeof(iv));
	ctx->nblocks = 0; ctx->num = 0;
	memset(ctx->block, 0, sizeof(ctx->block));
}

void sm3_update(SM3_CTX *ctx, const uint8_t *data, size_t datalen)
{
	if (!ctx || (!data && datalen)) return;
	if (!datalen) return;
	ctx->num &= 63;
	if (ctx->num) {
		size_t take = 64 - ctx->num;
		if (take > datalen) take = datalen;
		memcpy(ctx->block + ctx->num, data, take);
		ctx->num += take; data += take; datalen -= take;
		if (ctx->num == 64) {
			sm3_compress_blocks(ctx->digest, ctx->block, 1);
			ctx->nblocks++; ctx->num = 0;
		}
		if (!datalen) return;
	}
	if (datalen >= 64) {
		size_t n = datalen / 64;
		sm3_compress_blocks(ctx->digest, data, n);
		ctx->nblocks += n; data += n * 64; datalen -= n * 64;
	}
	if (datalen) memcpy(ctx->block, data, datalen);
	ctx->num = datalen;
}

void sm3_finish(SM3_CTX *ctx, uint8_t dgst[SM3_DIGEST_SIZE])
{
	uint64_t bits;
	size_t n;
	int i;
	if (!ctx || !dgst) return;
	n = ctx->num & 63;
	bits = ctx->nblocks * UINT64_C(512) + (uint64_t)n * 8;
	ctx->block[n++] = 0x80;
	if (n > 56) {
		memset(ctx->block + n, 0, 64 - n);
		sm3_compress_blocks(ctx->digest, ctx->block, 1);
		n = 0;
	}
	memset(ctx->block + n, 0, 56 - n);
	gm7_store_be64(ctx->block + 56, bits);
	sm3_compress_blocks(ctx->digest, ctx->block, 1);
	for (i = 0; i < 8; i++) gm7_store_be32(dgst + 4*i, ctx->digest[i]);
}
