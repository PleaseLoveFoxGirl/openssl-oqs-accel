#include <gmssl/sm2.h>
#include <gmssl/selftest.h>
#include <lifox_security.h>
#include "../src/sm2_core.h"
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 0; } } while (0)

static int os_rng(void *out, size_t len)
{
    return gm7_random(out, len) == 1 ? 0 : -1;
}

static int run(void)
{
    SM2_KEY key, pub, bad;
    SM2_SIGNATURE sig;
    SM2_SIGN_PRE_COMP sign_pc[32];
    SM2_ENC_PRE_COMP enc_pc[8];
    SM2_CIPHERTEXT ct;
    SM2_ENC_PRE_COMP saved;
    sm2_z256_t one = {1}, other = {2}, fast_key;
    uint8_t digest[32] = {0}, msg[255], der[SM2_MAX_CIPHERTEXT_SIZE], plain[255];
    uint8_t compressed[33], shared[32];
    size_t i, derlen, plainlen;
    lifox_signer signer;

    memset(&key, 0, sizeof(key));
    CHECK(gm7_selftest() == 1);
    CHECK(sm2_key_set_private_key(&key, one) == 1);
    CHECK(sm2_key_set_public_key(&pub, &key.public_key) == 1);
    CHECK(sm2_public_key_to_compressed_octets(&key, compressed) == 1);
    CHECK(sm2_public_key_from_octets(&pub, compressed, sizeof(compressed)) == 1);
    CHECK(sm2_public_key_equ(&key, &pub) == 1);

    CHECK(sm2_fast_sign_compute_key(&key, fast_key) == 1);
    CHECK(sm2_fast_sign_pre_compute(sign_pc) == 1);
    CHECK(sm2_fast_sign(fast_key, &sign_pc[0], digest, &sig) == 1);
    CHECK(sm2_do_verify(&pub, digest, &sig) == 1);
    CHECK(sm2_fast_sign(fast_key, &sign_pc[0], digest, &sig) == -1);
    { uint8_t zeros[32] = {0}; CHECK(memcmp(sign_pc[0].k, zeros, 32) == 0); }
    memset(fast_key, 0, sizeof(fast_key));
    CHECK(sm2_fast_sign(fast_key, &sign_pc[1], digest, &sig) == -1);
    CHECK(sm2_key_set_private_key(&key, other) == 1);
    CHECK(sm2_key_set_public_key(&pub, &key.public_key) == 1);
    CHECK(sm2_fast_sign_compute_key(&key, fast_key) == 1);
    CHECK(sm2_fast_sign(fast_key, &sign_pc[1], digest, &sig) == 1);
    CHECK(sm2_do_verify(&pub, digest, &sig) == 1);
    CHECK(sm2_ecdsa_sign(&bad, digest, &sig) == -1);

    for (i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 29 + 3);
    CHECK(sm2_encrypt_pre_compute(enc_pc) == 1);
    saved = enc_pc[0];
    CHECK(sm2_do_encrypt_ex(&pub, &enc_pc[0], msg, sizeof(msg), &ct) == 1);
    CHECK(sm2_do_decrypt(&key, &ct, plain, &plainlen) == 1 && plainlen == sizeof(msg));
    CHECK(memcmp(plain, msg, sizeof(msg)) == 0);
    CHECK(sm2_do_encrypt_ex(&pub, &enc_pc[0], msg, sizeof(msg), &ct) == -1);
    enc_pc[0] = saved;
    CHECK(sm2_do_encrypt_ex(&pub, &enc_pc[0], msg, sizeof(msg), &ct) == 1);
    memset(&saved, 0, sizeof(saved));

    CHECK(sm2_do_encrypt(&pub, msg, sizeof(msg), &ct) == 1);
    { uint8_t *p = der; CHECK(sm2_ciphertext_to_der(&ct, &p, &derlen) == 1 && derlen <= sizeof(der)); }
    { const uint8_t *p = der; size_t left = derlen; SM2_CIPHERTEXT parsed;
      CHECK(sm2_ciphertext_from_der(&parsed, &p, &left) == 1 && left == 0);
      CHECK(sm2_do_decrypt(&key, &parsed, plain, &plainlen) == 1 && plainlen == sizeof(msg));
      CHECK(memcmp(plain, msg, sizeof(msg)) == 0); }

    memset(&bad, 0, sizeof(bad));
    memset(shared, 0xa5, sizeof(shared));
    CHECK(sm2_do_ecdh(&bad, &pub, shared) == -1);
    for (i = 0; i < sizeof(shared); i++) CHECK(shared[i] == 0);
    memcpy(bad.private_key, sm2_z256_order(), 32);
    CHECK(sm2_key_set_private_key(&bad, sm2_z256_order()) == -1);
    CHECK(sm2_key_set_private_key(&bad, sm2_z256_order_minus_one()) == -1);

    lifox_math_set_rng(os_rng);
    CHECK(lifox_signer_init(&signer) == LIFOX_OK);
    signer.used_mask = 0x80;
    CHECK(lifox_signer_sign(&signer, msg, sizeof(msg), der, sizeof(der), &derlen, 0) == LIFOX_ERR_STATE);
    lifox_signer_clear(&signer);
    return 1;
}

int main(void)
{
    CHECK(run());
    puts("GM7 hardening tests passed");
    return 0;
}
