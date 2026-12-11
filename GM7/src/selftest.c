#include <gmssl/selftest.h>
#include <gmssl/sm2.h>
#include <gmssl/sm4.h>
#include <lifox_security.h>
#include "gm7_internal.h"

int gm7_selftest(void)
{
    static const uint8_t abc[3] = { 'a', 'b', 'c' };
    static const uint8_t sm3_abc[32] = {
        0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,
        0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
    };
    static const uint8_t raw_key[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    static const uint8_t cipher[16] = {
        0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46
    };
    SM2_KEY key, public_key;
    SM2_SIGNATURE sig;
    SM4_KEY sm4;
    uint8_t out[32] = {0};
    sm2_z256_t one = {1,0,0,0};
    int ok = 0;

    if (lifox_math_selftest() != 0 || lifox_selftest() != 0) goto done;
    { SM3_CTX hash; sm3_init(&hash); sm3_update(&hash, abc, sizeof(abc)); sm3_finish(&hash, out); }
    if (!gm7_secure_equal(out, sm3_abc, 32)) goto done;
    sm4_set_encrypt_key(&sm4, raw_key);
    sm4_encrypt(&sm4, raw_key, out);
    if (!gm7_secure_equal(out, cipher, 16)) goto done;
    if (sm2_key_set_private_key(&key, one) != 1 || sm2_key_set_public_key(&public_key, &key.public_key) != 1) goto done;
    memset(out, 0, sizeof(out));
    if (sm2_do_sign(&key, out, &sig) != 1 || sm2_do_verify(&public_key, out, &sig) != 1) goto done;
    sig.s[0] ^= 1;
    if (sm2_do_verify(&public_key, out, &sig) != -1) goto done;
    ok = 1;
done:
    gm7_cleanse(&key, sizeof(key));
    gm7_cleanse(&public_key, sizeof(public_key));
    gm7_cleanse(&sig, sizeof(sig));
    gm7_cleanse(&sm4, sizeof(sm4));
    gm7_cleanse(out, sizeof(out));
    gm7_cleanse(one, sizeof(one));
    return ok;
}
