// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <crypto/internal/hash.h>
#include <crypto/skcipher.h>
#include <crypto/internal/skcipher.h>
#include <crypto/scatterwalk.h>
#include <linux/string.h>
#include <gmssl/selftest.h>
#include <gmssl/sm3.h>
#include <gmssl/sm4.h>

/* Standard crypto algorithm names plus the explicit public ABI in
 * gm7_exports.c are available. gm7_* and Lifox internals stay private. */
static int gm7_sm3_init(struct shash_desc *desc)
{
    sm3_init(shash_desc_ctx(desc));
    return 0;
}

static int gm7_sm3_update(struct shash_desc *desc, const u8 *data, unsigned int len)
{
    sm3_update(shash_desc_ctx(desc), data, len);
    return 0;
}

static int gm7_sm3_final(struct shash_desc *desc, u8 *out)
{
    sm3_finish(shash_desc_ctx(desc), out);
    return 0;
}

static int gm7_sm3_digest(struct shash_desc *desc, const u8 *data, unsigned int len, u8 *out)
{
    SM3_CTX *ctx = shash_desc_ctx(desc);
    sm3_init(ctx);
    sm3_update(ctx, data, len);
    sm3_finish(ctx, out);
    return 0;
}

static struct shash_alg gm7_sm3_alg = {
    .digestsize = SM3_DIGEST_SIZE,
    .init = gm7_sm3_init,
    .update = gm7_sm3_update,
    .final = gm7_sm3_final,
    .digest = gm7_sm3_digest,
    .descsize = sizeof(SM3_CTX),
    .statesize = sizeof(SM3_CTX),
    .base = {
        .cra_name = "sm3",
        .cra_driver_name = "sm3-gm7",
        .cra_priority = 100,
        .cra_blocksize = SM3_BLOCK_SIZE,
        .cra_module = THIS_MODULE,
    },
};

typedef struct {
    SM4_KEY enc;
    SM4_KEY dec;
} gm7_sm4_ctx;

static int gm7_sm4_setkey(struct crypto_skcipher *tfm, const u8 *key, unsigned int len)
{
    gm7_sm4_ctx *ctx = crypto_skcipher_ctx(tfm);
    if (len != SM4_KEY_SIZE)
        return -EINVAL;
    sm4_set_encrypt_key(&ctx->enc, key);
    sm4_set_decrypt_key(&ctx->dec, key);
    return 0;
}

static int gm7_sm4_crypt(struct skcipher_request *req, int decrypt)
{
    struct crypto_skcipher *tfm = crypto_skcipher_reqtfm(req);
    const gm7_sm4_ctx *ctx = crypto_skcipher_ctx(tfm);
    const SM4_KEY *key = decrypt ? &ctx->dec : &ctx->enc;
    u8 in[SM4_BLOCK_SIZE] = { 0 };
    u8 out[SM4_BLOCK_SIZE] = { 0 };
    unsigned int offset;

    if (req->cryptlen & (SM4_BLOCK_SIZE - 1))
        return -EINVAL;
    for (offset = 0; offset < req->cryptlen; offset += SM4_BLOCK_SIZE) {
        scatterwalk_map_and_copy(in, req->src, offset, SM4_BLOCK_SIZE, 0);
        sm4_encrypt(key, in, out);
        scatterwalk_map_and_copy(out, req->dst, offset, SM4_BLOCK_SIZE, 1);
    }
    memzero_explicit(in, sizeof(in));
    memzero_explicit(out, sizeof(out));
    return 0;
}

static int gm7_sm4_encrypt(struct skcipher_request *req)
{
    return gm7_sm4_crypt(req, 0);
}

static int gm7_sm4_decrypt(struct skcipher_request *req)
{
    return gm7_sm4_crypt(req, 1);
}

static struct skcipher_alg gm7_sm4_alg = {
    .base = {
        .cra_name = "ecb(sm4)",
        .cra_driver_name = "ecb(sm4)-gm7",
        .cra_priority = 100,
        .cra_blocksize = SM4_BLOCK_SIZE,
        .cra_ctxsize = sizeof(gm7_sm4_ctx),
        .cra_module = THIS_MODULE,
    },
    .setkey = gm7_sm4_setkey,
    .encrypt = gm7_sm4_encrypt,
    .decrypt = gm7_sm4_decrypt,
    .min_keysize = SM4_KEY_SIZE,
    .max_keysize = SM4_KEY_SIZE,
    .chunksize = SM4_BLOCK_SIZE,
    .walksize = SM4_BLOCK_SIZE,
};

static int __init gm7_init(void)
{
    int err;
    if (gm7_selftest() != 1)
        return -EINVAL;
    err = crypto_register_shash(&gm7_sm3_alg);
    if (err)
        return err;
    err = crypto_register_skcipher(&gm7_sm4_alg);
    if (err) {
        crypto_unregister_shash(&gm7_sm3_alg);
        return err;
    }
    return 0;
}

static void __exit gm7_exit(void)
{
    crypto_unregister_skcipher(&gm7_sm4_alg);
    crypto_unregister_shash(&gm7_sm3_alg);
}

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("GM7 kernel SM3/SM4 provider with sealed internal symbols");
module_init(gm7_init);
module_exit(gm7_exit);
