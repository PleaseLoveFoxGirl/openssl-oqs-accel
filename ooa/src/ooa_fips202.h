/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OOA_FIPS202_H
#define OOA_FIPS202_H

#include <ooa/ooa.h>

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

typedef struct ooa_keccak_ctx {
    uint64_t state[25];
    size_t position;
} mlk_shake128ctx;

OOA_HIDDEN void mlk_shake128_init(mlk_shake128ctx *ctx);
OOA_HIDDEN void mlk_shake128_absorb_once(mlk_shake128ctx *ctx,
                                         const uint8_t *in, size_t len);
OOA_HIDDEN void mlk_shake128_squeezeblocks(uint8_t *out, size_t blocks,
                                           mlk_shake128ctx *ctx);
OOA_HIDDEN void mlk_shake128_release(mlk_shake128ctx *ctx);
OOA_HIDDEN void mlk_sha3_256(uint8_t *out, const uint8_t *in, size_t len);
OOA_HIDDEN void mlk_sha3_512(uint8_t *out, const uint8_t *in, size_t len);
OOA_HIDDEN void mlk_shake256(uint8_t *out, size_t outlen,
                             const uint8_t *in, size_t inlen);

#endif
