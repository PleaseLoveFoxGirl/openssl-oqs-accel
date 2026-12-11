// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/crypto.h>
#include <linux/scatterlist.h>
#include <crypto/hash.h>
#include <crypto/skcipher.h>
#include <gmssl/sm2.h>
#include <gmssl/ghash.h>
#include <gmssl/sm3.h>
#include <gmssl/sm4.h>

static const u8 abc[3] = { 'a', 'b', 'c' };
static const u8 sm3_abc[32] = {
	0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,
	0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,
	0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,
	0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
};
static const u8 sm4_key[16] = {
	0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
	0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
};
static const u8 sm4_cipher[16] = {
	0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,
	0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46
};

static int test_crypto_api(void)
{
	struct crypto_shash *hash = NULL;
	struct crypto_skcipher *cipher = NULL;
	struct skcipher_request *req = NULL;
	u8 out[32], decrypted[16];
	struct scatterlist src, dst;
	int rc = -EINVAL;

	hash = crypto_alloc_shash("sm3-gm7", 0, 0);
	if (IS_ERR(hash))
		return PTR_ERR(hash);
	{
		SHASH_DESC_ON_STACK(desc, hash);
		desc->tfm = hash;
		rc = crypto_shash_digest(desc, abc, sizeof(abc), out);
	}
	if (rc || memcmp(out, sm3_abc, 32))
		goto out;
	cipher = crypto_alloc_skcipher("ecb(sm4)-gm7", 0, 0);
	if (IS_ERR(cipher)) {
		rc = PTR_ERR(cipher);
		cipher = NULL;
		goto out;
	}
	rc = crypto_skcipher_setkey(cipher, sm4_key, sizeof(sm4_key));
	if (rc)
		goto out;
	req = skcipher_request_alloc(cipher, GFP_KERNEL);
	if (!req) {
		rc = -ENOMEM;
		goto out;
	}
	memset(out, 0, 16);
	sg_init_one(&src, sm4_key, 16);
	sg_init_one(&dst, out, 16);
	skcipher_request_set_crypt(req, &src, &dst, 16, NULL);
	{
		DECLARE_CRYPTO_WAIT(wait);
		skcipher_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP,
			crypto_req_done, &wait);
		rc = crypto_wait_req(crypto_skcipher_encrypt(req), &wait);
	}
	if (rc || memcmp(out, sm4_cipher, 16))
		goto out;
	memset(decrypted, 0, sizeof(decrypted));
	sg_init_one(&src, out, 16);
	sg_init_one(&dst, decrypted, sizeof(decrypted));
	skcipher_request_set_crypt(req, &src, &dst, 16, NULL);
	{
		DECLARE_CRYPTO_WAIT(wait);
		skcipher_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP,
			crypto_req_done, &wait);
		rc = crypto_wait_req(crypto_skcipher_decrypt(req), &wait);
	}
	if (rc || memcmp(decrypted, sm4_key, 16))
		rc = -EINVAL;
out:
	skcipher_request_free(req);
	crypto_free_skcipher(cipher);
	crypto_free_shash(hash);
	memzero_explicit(out, sizeof(out));
	memzero_explicit(decrypted, sizeof(decrypted));
	return rc;
}

static int __init gm7_api_test_init(void)
{
	SM3_CTX hash;
	SM4_KEY cipher;
	SM2_KEY key;
	SM2_SIGNATURE sig;
	GHASH_CTX gh;
	sm2_z256_t one = { 1, 0, 0, 0 };
	u8 out[32], dgst[32] = {0};
	u8 zero[16] = {0}, gh1[16], gh2[16];
	int rc = -EINVAL;

	sm3_init(&hash);
	sm3_update(&hash, abc, sizeof(abc));
	sm3_finish(&hash, out);
	if (memcmp(out, sm3_abc, 32))
		goto out;
	sm4_set_encrypt_key(&cipher, sm4_key);
	sm4_encrypt(&cipher, sm4_key, out);
	if (memcmp(out, sm4_cipher, 16))
		goto out;
	if (sm2_key_set_private_key(&key, one) != 1 ||
	    sm2_do_sign(&key, dgst, &sig) != 1 ||
	    sm2_do_verify(&key, dgst, &sig) != 1)
		goto out;
	ghash(zero, NULL, 0, zero, sizeof(zero), gh1);
	ghash_init(&gh, zero, NULL, 0);
	ghash_update(&gh, zero, sizeof(zero));
	ghash_finish(&gh, gh2);
	if (memcmp(gh1, gh2, sizeof(gh1)))
		goto out;
	rc = test_crypto_api();
out:
	memzero_explicit(&key, sizeof(key));
	memzero_explicit(&sig, sizeof(sig));
	memzero_explicit(&gh, sizeof(gh));
	memzero_explicit(gh1, sizeof(gh1));
	memzero_explicit(gh2, sizeof(gh2));
	memzero_explicit(&cipher, sizeof(cipher));
	memzero_explicit(out, sizeof(out));
	if (!rc)
		pr_info("gm7_api_test: public ABI and crypto API passed\n");
	return rc;
}

static void __exit gm7_api_test_exit(void) { }
module_init(gm7_api_test_init);
module_exit(gm7_api_test_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("GM7 public kernel ABI integration test");
