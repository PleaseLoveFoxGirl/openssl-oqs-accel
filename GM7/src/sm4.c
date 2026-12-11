#include <gmssl/sm4.h>
#include "gm7_internal.h"

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
	uint16_t x = a, r = 0;
	int i;
	for (i = 0; i < 8; i++) {
		r ^= x & (uint16_t)-(uint16_t)(b & 1);
		b >>= 1; x <<= 1;
		x ^= UINT16_C(0x1f5) & (uint16_t)-(uint16_t)(x >> 8);
	}
	return (uint8_t)r;
}

static uint8_t gf_inv(uint8_t x)
{
	uint8_t p[8];
	uint8_t r;
	int i;
	p[0] = x;
	for (i = 1; i < 8; i++) p[i] = gf_mul(p[i-1], p[i-1]);
	r = p[1];
	for (i = 2; i < 8; i++) r = gf_mul(r, p[i]);
	return r;
}

static uint8_t sm4_affine(uint8_t x)
{
	static const uint8_t masks[8] = { 0xa7, 0x4f, 0x9e, 0x3d, 0x7a, 0xf4, 0xe9, 0xd3 };
	uint8_t y = 0;
	int i;
	for (i = 0; i < 8; i++) {
		uint8_t z = x & masks[i];
		z ^= (uint8_t)(z >> 4); z ^= (uint8_t)(z >> 2); z ^= (uint8_t)(z >> 1);
		y |= (uint8_t)((z & 1) << i);
	}
	return (uint8_t)(y ^ 0xd3);
}

static uint8_t sm4_sbox(uint8_t x)
{
	return sm4_affine(gf_inv(sm4_affine(x)));
}

static uint32_t sm4_tau(uint32_t x)
{
	return ((uint32_t)sm4_sbox((uint8_t)(x >> 24)) << 24)
		| ((uint32_t)sm4_sbox((uint8_t)(x >> 16)) << 16)
		| ((uint32_t)sm4_sbox((uint8_t)(x >> 8)) << 8)
		| (uint32_t)sm4_sbox((uint8_t)x);
}

static uint32_t sm4_round_linear(uint32_t x)
{
	return x ^ gm7_rotl32(x, 2) ^ gm7_rotl32(x, 10) ^ gm7_rotl32(x, 18) ^ gm7_rotl32(x, 24);
}

static uint32_t sm4_key_linear(uint32_t x)
{
	return x ^ gm7_rotl32(x, 13) ^ gm7_rotl32(x, 23);
}

static uint32_t sm4_ck(unsigned int i)
{
	uint32_t x = 0;
	int j;
	for (j = 0; j < 4; j++) x |= (uint32_t)(uint8_t)(28*i + 7*j) << (24 - 8*j);
	return x;
}

static void sm4_schedule(SM4_KEY *key, const uint8_t raw_key[16], int decrypt)
{
	static const uint32_t fk[4] = {
		UINT32_C(0xa3b1bac6), UINT32_C(0x56aa3350), UINT32_C(0x677d9197), UINT32_C(0xb27022dc)
	};
	uint32_t x[4];
	unsigned int i;
	for (i = 0; i < 4; i++) x[i] = gm7_load_be32(raw_key + 4*i) ^ fk[i];
	for (i = 0; i < 32; i++) {
		uint32_t next = x[0] ^ sm4_key_linear(sm4_tau(x[1] ^ x[2] ^ x[3] ^ sm4_ck(i)));
		key->rk[decrypt ? 31-i : i] = next;
		x[0] = x[1]; x[1] = x[2]; x[2] = x[3]; x[3] = next;
	}
	gm7_cleanse(x, sizeof(x));
}

void sm4_set_encrypt_key(SM4_KEY *key, const uint8_t raw_key[SM4_KEY_SIZE])
{
	if (key && raw_key) sm4_schedule(key, raw_key, 0);
}

void sm4_set_decrypt_key(SM4_KEY *key, const uint8_t raw_key[SM4_KEY_SIZE])
{
	if (key && raw_key) sm4_schedule(key, raw_key, 1);
}

void sm4_encrypt(const SM4_KEY *key, const uint8_t in[SM4_BLOCK_SIZE], uint8_t out[SM4_BLOCK_SIZE])
{
	uint32_t x[4];
	int i;
	if (!key || !in || !out) return;
	for (i = 0; i < 4; i++) x[i] = gm7_load_be32(in + 4*i);
	for (i = 0; i < 32; i++) {
		uint32_t next = x[0] ^ sm4_round_linear(sm4_tau(x[1] ^ x[2] ^ x[3] ^ key->rk[i]));
		x[0] = x[1]; x[1] = x[2]; x[2] = x[3]; x[3] = next;
	}
	for (i = 0; i < 4; i++) gm7_store_be32(out + 4*i, x[3-i]);
	gm7_cleanse(x, sizeof(x));
}

void sm4_encrypt_blocks(const SM4_KEY *key, const uint8_t *in, size_t nblocks, uint8_t *out)
{
	if (!key || (!in && nblocks) || (!out && nblocks)) return;
	while (nblocks--) {
		sm4_encrypt(key, in, out); in += 16; out += 16;
	}
}

void sm4_cbc_encrypt_blocks(const SM4_KEY *key, uint8_t iv[16], const uint8_t *in, size_t nblocks, uint8_t *out)
{
	uint8_t block[16];
	if (!key || !iv || (!in && nblocks) || (!out && nblocks)) return;
	while (nblocks--) {
		size_t i;
		for (i = 0; i < 16; i++) block[i] = (uint8_t)(in[i] ^ iv[i]);
		sm4_encrypt(key, block, out); memcpy(iv, out, 16);
		in += 16; out += 16;
	}
	gm7_cleanse(block, sizeof(block));
}

void sm4_cbc_decrypt_blocks(const SM4_KEY *key, uint8_t iv[16], const uint8_t *in, size_t nblocks, uint8_t *out)
{
	uint8_t block[16], next[16];
	if (!key || !iv || (!in && nblocks) || (!out && nblocks)) return;
	while (nblocks--) {
		size_t i;
		memcpy(next, in, 16); sm4_encrypt(key, in, block);
		for (i = 0; i < 16; i++) out[i] = (uint8_t)(block[i] ^ iv[i]);
		memcpy(iv, next, 16); in += 16; out += 16;
	}
	gm7_cleanse(block, sizeof(block)); gm7_cleanse(next, sizeof(next));
}

static void ctr_increment(uint8_t ctr[16], int low32)
{
	int i = 15, stop = low32 ? 12 : 0;
	for (; i >= stop; i--) {
		ctr[i] = (uint8_t)(ctr[i] + 1);
		if (ctr[i]) break;
	}
}

static void sm4_ctr_blocks(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t nblocks, uint8_t *out, int low32)
{
	uint8_t stream[16];
	if (!key || !ctr || (!in && nblocks) || (!out && nblocks)) return;
	while (nblocks--) {
		size_t i;
		sm4_encrypt(key, ctr, stream); ctr_increment(ctr, low32);
		for (i = 0; i < 16; i++) out[i] = (uint8_t)(in[i] ^ stream[i]);
		in += 16; out += 16;
	}
	gm7_cleanse(stream, sizeof(stream));
}

void sm4_ctr_encrypt_blocks(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t nblocks, uint8_t *out)
{ sm4_ctr_blocks(key, ctr, in, nblocks, out, 0); }

void sm4_ctr32_encrypt_blocks(const SM4_KEY *key, uint8_t ctr[16], const uint8_t *in, size_t nblocks, uint8_t *out)
{ sm4_ctr_blocks(key, ctr, in, nblocks, out, 1); }
