#ifndef GM7_SM2_CORE_H
#define GM7_SM2_CORE_H
#include <gmssl/portability.h>
#include <gmssl/sm2.h>

typedef struct { uint32_t n[8],n0inv,r2[8],one[8]; } GM7_MOD;
typedef uint32_t GM7_F[8];
typedef struct { GM7_F x,y,z; } GM7_POINT;
void gm7_mod_init(GM7_MOD *m,const char *hex);
void gm7_f_from_bytes(GM7_F r,const uint8_t in[32]);
void gm7_f_to_bytes(uint8_t out[32],const GM7_F a);
int gm7_f_cmp(const GM7_F a,const GM7_F b);
int gm7_f_is_zero(const GM7_F a);
void gm7_mod_add(const GM7_MOD *m,GM7_F r,const GM7_F a,const GM7_F b);
void gm7_mod_sub(const GM7_MOD *m,GM7_F r,const GM7_F a,const GM7_F b);
void gm7_mod_mul(const GM7_MOD *m,GM7_F r,const GM7_F a,const GM7_F b);
void gm7_mod_to(const GM7_MOD *m,GM7_F r,const GM7_F a);
void gm7_mod_from(const GM7_MOD *m,GM7_F r,const GM7_F a);
void gm7_mod_inv(const GM7_MOD *m,GM7_F r,const GM7_F a);
void gm7_sm2_mods(GM7_MOD *p,GM7_MOD *n);
void gm7_point_infinity(GM7_POINT *p);
void gm7_point_generator(const GM7_MOD *m,GM7_POINT *p);
int gm7_point_from_octets(const GM7_MOD *m,GM7_POINT *p,const uint8_t *in,size_t inlen);
int gm7_point_to_octets(const GM7_MOD *m,const GM7_POINT *p,uint8_t *out,int compressed);
int gm7_point_valid(const GM7_MOD *m,const GM7_POINT *p);
void gm7_point_mul(const GM7_MOD *m,GM7_POINT *r,const GM7_F k,const GM7_POINT *p);
void gm7_point_add(const GM7_MOD *m,GM7_POINT *r,const GM7_POINT *p,const GM7_POINT *q);
int gm7_point_get_xy(const GM7_MOD *m,const GM7_POINT *p,GM7_F x,GM7_F y);
int gm7_random(uint8_t *out,size_t outlen);
int gm7_random_scalar(const GM7_MOD *n,GM7_F k);
#endif
