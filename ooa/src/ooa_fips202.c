/* SPDX-License-Identifier: Apache-2.0 */
#include "ooa_fips202.h"
#include "ooa_keccak.h"

static void ooa_keccak_cleanse(mlk_shake128ctx *ctx)
{
    volatile uint8_t *p = (volatile uint8_t *)ctx;
    size_t i;

    if (ctx == NULL)
        return;
    for (i = 0; i < sizeof(*ctx); i++)
        p[i] = 0;
}

static void ooa_keccak_absorb(mlk_shake128ctx *ctx, size_t rate,
                              const uint8_t *in, size_t len)
{
    OOA_K1600_Initialize(ctx->state);
    while (len >= rate) {
        OOA_K1600_AddBytes(ctx->state, in, 0, (unsigned int)rate);
        OOA_K1600_Permute_24rounds(ctx->state);
        in += rate;
        len -= rate;
    }
    if (len != 0)
        OOA_K1600_AddBytes(ctx->state, in, 0, (unsigned int)len);
    ctx->position = len;
}

static void ooa_keccak_finalize(mlk_shake128ctx *ctx, size_t rate,
                                uint8_t domain)
{
    OOA_K1600_AddByte(ctx->state, domain, (unsigned int)ctx->position);
    OOA_K1600_AddByte(ctx->state, 0x80, (unsigned int)(rate - 1));
    ctx->position = rate;
}

static void ooa_keccak_squeeze(mlk_shake128ctx *ctx, size_t rate,
                               uint8_t *out, size_t len)
{
    while (len != 0) {
        size_t available, take;

        if (ctx->position == rate) {
            OOA_K1600_Permute_24rounds(ctx->state);
            ctx->position = 0;
        }
        available = rate - ctx->position;
        take = len < available ? len : available;
        OOA_K1600_ExtractBytes(ctx->state, out, (unsigned int)ctx->position,
                               (unsigned int)take);
        ctx->position += take;
        out += take;
        len -= take;
    }
}

void mlk_shake128_init(mlk_shake128ctx *ctx)
{
    if (ctx == NULL)
        return;
    OOA_K1600_Initialize(ctx->state);
    ctx->position = 0;
}

void mlk_shake128_absorb_once(mlk_shake128ctx *ctx, const uint8_t *in,
                              size_t len)
{
    if (ctx == NULL || (in == NULL && len != 0))
        return;
    ooa_keccak_absorb(ctx, SHAKE128_RATE, in, len);
    ooa_keccak_finalize(ctx, SHAKE128_RATE, 0x1f);
}

void mlk_shake128_squeezeblocks(uint8_t *out, size_t blocks,
                                mlk_shake128ctx *ctx)
{
    if (ctx == NULL || (out == NULL && blocks != 0))
        return;
    while (blocks-- != 0) {
        ooa_keccak_squeeze(ctx, SHAKE128_RATE, out, SHAKE128_RATE);
        out += SHAKE128_RATE;
    }
}

void mlk_shake128_release(mlk_shake128ctx *ctx)
{
    ooa_keccak_cleanse(ctx);
}

void mlk_sha3_256(uint8_t *out, const uint8_t *in, size_t len)
{
    mlk_shake128ctx ctx;

    if (out == NULL || (in == NULL && len != 0))
        return;
    ooa_keccak_absorb(&ctx, 136, in, len);
    ooa_keccak_finalize(&ctx, 136, 0x06);
    ooa_keccak_squeeze(&ctx, 136, out, 32);
    ooa_keccak_cleanse(&ctx);
}

void mlk_sha3_512(uint8_t *out, const uint8_t *in, size_t len)
{
    mlk_shake128ctx ctx;

    if (out == NULL || (in == NULL && len != 0))
        return;
    ooa_keccak_absorb(&ctx, 72, in, len);
    ooa_keccak_finalize(&ctx, 72, 0x06);
    ooa_keccak_squeeze(&ctx, 72, out, 64);
    ooa_keccak_cleanse(&ctx);
}

void mlk_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    mlk_shake128ctx ctx;

    if ((out == NULL && outlen != 0) || (in == NULL && inlen != 0))
        return;
    ooa_keccak_absorb(&ctx, SHAKE256_RATE, in, inlen);
    ooa_keccak_finalize(&ctx, SHAKE256_RATE, 0x1f);
    ooa_keccak_squeeze(&ctx, SHAKE256_RATE, out, outlen);
    ooa_keccak_cleanse(&ctx);
}
