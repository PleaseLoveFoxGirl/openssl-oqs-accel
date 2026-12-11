#include <gmssl/sm4.h>
#include "gm7_internal.h"

int sm4_cbc_padding_encrypt(const SM4_KEY *key, const uint8_t piv[16], const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	uint8_t iv[16], tail[16];
	size_t rem, full;
	int i;
	if (!outlen) return -1;
	*outlen = 0;
	if (!key || !piv || (!in && inlen) || !out || inlen > SIZE_MAX - 16) return -1;
	rem = inlen & 15; full = inlen - rem;
	if (rem && in) memcpy(tail, in + full, rem);
	for (i = (int)rem; i < 16; i++) tail[i] = (uint8_t)(16 - rem);
	memcpy(iv, piv, 16);
	if (full) sm4_cbc_encrypt_blocks(key, iv, in, full/16, out);
	sm4_cbc_encrypt_blocks(key, iv, tail, 1, out + full);
	*outlen = full + 16;
	gm7_cleanse(iv, sizeof(iv)); gm7_cleanse(tail, sizeof(tail));
	return 1;
}

int sm4_cbc_padding_decrypt(const SM4_KEY *key, const uint8_t piv[16], const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	uint8_t iv[16];
	uint32_t p, bad = 0;
	size_t i;
	if (!outlen) return -1;
	*outlen = 0;
	if (!key || !piv || !in || !out || !inlen || (inlen & 15)) return -1;
	memcpy(iv, piv, 16);
	sm4_cbc_decrypt_blocks(key, iv, in, inlen/16, out);
	p = out[inlen-1];
	bad = ((p - 1) & ~UINT32_C(0xff)) | ((UINT32_C(16) - p) & UINT32_C(0x100));
	for (i = 0; i < 16; i++) {
		uint32_t below = (uint32_t)((uint32_t)i - (16-p)) >> 31;
		uint32_t mask = below - 1;
		bad |= ((uint32_t)out[inlen-16+i] ^ p) & mask;
	}
	if (bad) {
		gm7_cleanse(out, inlen); gm7_cleanse(iv, sizeof(iv));
		return -1;
	}
	*outlen = inlen - p;
	gm7_cleanse(iv, sizeof(iv));
	return 1;
}

int sm4_cbc_encrypt_init(SM4_CBC_CTX *ctx, const uint8_t key[16], const uint8_t iv[16])
{
	if (!ctx || !key || !iv) return -1;
	sm4_set_encrypt_key(&ctx->sm4_key, key); memcpy(ctx->iv, iv, 16);
	memset(ctx->block, 0, 16); ctx->block_nbytes = 0; return 1;
}

int sm4_cbc_encrypt_update(SM4_CBC_CTX *ctx, const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	size_t take, n;
	if (!outlen) return -1;
	*outlen = 0;
	if (!ctx || (!in && inlen) || !out || ctx->block_nbytes >= 16) return -1;
	if (!inlen) return 1;
	if (ctx->block_nbytes) {
		take = 16 - ctx->block_nbytes; if (take > inlen) take = inlen;
		memcpy(ctx->block + ctx->block_nbytes, in, take);
		ctx->block_nbytes += take; in += take; inlen -= take;
		if (ctx->block_nbytes < 16) return 1;
		sm4_cbc_encrypt_blocks(&ctx->sm4_key, ctx->iv, ctx->block, 1, out);
		out += 16; *outlen += 16; ctx->block_nbytes = 0;
	}
	if (inlen >= 16) {
		n = inlen/16; sm4_cbc_encrypt_blocks(&ctx->sm4_key, ctx->iv, in, n, out);
		in += n*16; out += n*16; inlen -= n*16; *outlen += n*16;
	}
	if (inlen) memcpy(ctx->block, in, inlen);
	ctx->block_nbytes = inlen; return 1;
}

int sm4_cbc_encrypt_finish(SM4_CBC_CTX *ctx, uint8_t *out, size_t *outlen)
{
	int ret;
	if (!outlen) return -1;
	*outlen = 0;
	if (!ctx || !out || ctx->block_nbytes >= 16) return -1;
	ret = sm4_cbc_padding_encrypt(&ctx->sm4_key, ctx->iv, ctx->block, ctx->block_nbytes, out, outlen);
	gm7_cleanse(ctx->block, sizeof(ctx->block)); ctx->block_nbytes = 0;
	return ret;
}

int sm4_cbc_decrypt_init(SM4_CBC_CTX *ctx, const uint8_t key[16], const uint8_t iv[16])
{
	if (!ctx || !key || !iv) return -1;
	sm4_set_decrypt_key(&ctx->sm4_key, key); memcpy(ctx->iv, iv, 16);
	memset(ctx->block, 0, 16); ctx->block_nbytes = 0; return 1;
}

int sm4_cbc_decrypt_update(SM4_CBC_CTX *ctx, const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	size_t take, n;
	if (!outlen) return -1;
	*outlen = 0;
	if (!ctx || (!in && inlen) || !out || ctx->block_nbytes > 16) return -1;
	if (!inlen) return 1;
	if (ctx->block_nbytes) {
		take = 16 - ctx->block_nbytes; if (take > inlen) take = inlen;
		memcpy(ctx->block + ctx->block_nbytes, in, take);
		ctx->block_nbytes += take; in += take; inlen -= take;
		if (ctx->block_nbytes < 16 || !inlen) return 1;
		sm4_cbc_decrypt_blocks(&ctx->sm4_key, ctx->iv, ctx->block, 1, out);
		out += 16; *outlen += 16; ctx->block_nbytes = 0;
	}
	if (inlen > 16) {
		n = (inlen-1)/16; sm4_cbc_decrypt_blocks(&ctx->sm4_key, ctx->iv, in, n, out);
		in += n*16; out += n*16; inlen -= n*16; *outlen += n*16;
	}
	memcpy(ctx->block, in, inlen); ctx->block_nbytes = inlen; return 1;
}

int sm4_cbc_decrypt_finish(SM4_CBC_CTX *ctx, uint8_t *out, size_t *outlen)
{
	int ret;
	if (!outlen) return -1;
	*outlen = 0;
	if (!ctx || !out || ctx->block_nbytes != 16) return -1;
	ret = sm4_cbc_padding_decrypt(&ctx->sm4_key, ctx->iv, ctx->block, 16, out, outlen);
	gm7_cleanse(ctx->block, sizeof(ctx->block)); ctx->block_nbytes = 0;
	return ret;
}

static void ctr_crypt(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t inlen, uint8_t *out, int low32)
{
	uint8_t tail[16] = {0};
	size_t n;
	if (!key || !ctr || (!in && inlen) || (!out && inlen)) return;
	n = inlen/16;
	if (n) {
		if (low32) sm4_ctr32_encrypt_blocks(key, ctr, in, n, out);
		else sm4_ctr_encrypt_blocks(key, ctr, in, n, out);
		in += n*16; out += n*16; inlen -= n*16;
	}
	if (inlen) {
		memcpy(tail, in, inlen);
		if (low32) sm4_ctr32_encrypt_blocks(key, ctr, tail, 1, tail);
		else sm4_ctr_encrypt_blocks(key, ctr, tail, 1, tail);
		memcpy(out, tail, inlen); gm7_cleanse(tail, sizeof(tail));
	}
}

void sm4_ctr_encrypt(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t inlen, uint8_t *out)
{ ctr_crypt(key, ctr, in, inlen, out, 0); }
void sm4_ctr32_encrypt(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t inlen, uint8_t *out)
{ ctr_crypt(key, ctr, in, inlen, out, 1); }

static int ctr_init(SM4_CTR_CTX *ctx, const uint8_t key[16], const uint8_t ctr[16])
{
	if (!ctx || !key || !ctr) return -1;
	sm4_set_encrypt_key(&ctx->sm4_key, key); memcpy(ctx->ctr, ctr, 16);
	memset(ctx->block, 0, 16); ctx->block_nbytes = 0; return 1;
}

static int ctr_update(SM4_CTR_CTX *ctx, const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, int low32)
{
	size_t take, n;
	if (!outlen) return -1;
	*outlen = 0;
	if (!ctx || (!in && inlen) || !out || ctx->block_nbytes >= 16) return -1;
	if (!inlen) return 1;
	if (ctx->block_nbytes) {
		take = 16 - ctx->block_nbytes; if (take > inlen) take = inlen;
		memcpy(ctx->block + ctx->block_nbytes, in, take);
		ctx->block_nbytes += take; in += take; inlen -= take;
		if (ctx->block_nbytes < 16) return 1;
		ctr_crypt(&ctx->sm4_key, ctx->ctr, ctx->block, 16, out, low32);
		out += 16; *outlen += 16; ctx->block_nbytes = 0;
	}
	if (inlen >= 16) {
		n = inlen/16; ctr_crypt(&ctx->sm4_key, ctx->ctr, in, n*16, out, low32);
		in += n*16; out += n*16; inlen -= n*16; *outlen += n*16;
	}
	if (inlen) memcpy(ctx->block, in, inlen);
	ctx->block_nbytes = inlen; return 1;
}

static int ctr_finish(SM4_CTR_CTX *ctx, uint8_t *out, size_t *outlen, int low32)
{
	if (!outlen) return -1;
	*outlen = 0;
	if (!ctx || !out || ctx->block_nbytes >= 16) return -1;
	if (ctx->block_nbytes) ctr_crypt(&ctx->sm4_key, ctx->ctr, ctx->block, ctx->block_nbytes, out, low32);
	*outlen = ctx->block_nbytes; gm7_cleanse(ctx->block, sizeof(ctx->block)); ctx->block_nbytes = 0;
	return 1;
}

int sm4_ctr_encrypt_init(SM4_CTR_CTX *ctx, const uint8_t key[16], const uint8_t ctr[16]) { return ctr_init(ctx,key,ctr); }
int sm4_ctr32_encrypt_init(SM4_CTR_CTX *ctx, const uint8_t key[16], const uint8_t ctr[16]) { return ctr_init(ctx,key,ctr); }
int sm4_ctr_encrypt_update(SM4_CTR_CTX *ctx, const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) { return ctr_update(ctx,in,inlen,out,outlen,0); }
int sm4_ctr32_encrypt_update(SM4_CTR_CTX *ctx, const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) { return ctr_update(ctx,in,inlen,out,outlen,1); }
int sm4_ctr_encrypt_finish(SM4_CTR_CTX *ctx, uint8_t *out, size_t *outlen) { return ctr_finish(ctx,out,outlen,0); }
int sm4_ctr32_encrypt_finish(SM4_CTR_CTX *ctx, uint8_t *out, size_t *outlen) { return ctr_finish(ctx,out,outlen,1); }
