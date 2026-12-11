#include <gmssl/sm2_z256.h>
#include <gmssl/sm3.h>
#include "sm2_core.h"
#include "gm7_internal.h"

static const sm2_z256_t P={UINT64_C(0xffffffffffffffff),UINT64_C(0xffffffff00000000),UINT64_C(0xffffffffffffffff),UINT64_C(0xfffffffeffffffff)};
static const sm2_z256_t N={UINT64_C(0x53bbf40939d54123),UINT64_C(0x7203df6b21c6052b),UINT64_C(0xffffffffffffffff),UINT64_C(0xfffffffeffffffff)};
static const sm2_z256_t NM1={UINT64_C(0x53bbf40939d54122),UINT64_C(0x7203df6b21c6052b),UINT64_C(0xffffffffffffffff),UINT64_C(0xfffffffeffffffff)};
static const sm2_z256_t ONE={1,0,0,0};

/* Public uint64_t words have a fixed little-endian in-memory representation.
 * Never alias them to GM7_F: memcpy is well-defined on every architecture. */
static void to_f(GM7_F r,const uint64_t a[4]){memcpy(r,a,32);}
static void from_f(uint64_t r[4],const GM7_F a){memcpy(r,a,32);}
static void to_point(GM7_POINT *r,const SM2_Z256_POINT *p){memcpy(r,p,sizeof(*r));}
static void from_point(SM2_Z256_POINT *r,const GM7_POINT *p){memcpy(r,p,sizeof(*r));}
static void fmod_to(const GM7_MOD *m,sm2_z256_t r,const sm2_z256_t a){GM7_F x,y;to_f(x,a);gm7_mod_to(m,y,x);from_f(r,y);}
static void fmod_from(const GM7_MOD *m,sm2_z256_t r,const sm2_z256_t a){GM7_F x,y;to_f(x,a);gm7_mod_from(m,y,x);from_f(r,y);}
static void fmod_mul(const GM7_MOD *m,sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_F x,y,z;to_f(x,a);to_f(y,b);gm7_mod_mul(m,z,x,y);from_f(r,z);}
static void fmod_inv(const GM7_MOD *m,sm2_z256_t r,const sm2_z256_t a){GM7_F x,y;to_f(x,a);gm7_mod_inv(m,y,x);from_f(r,y);}
static void fmod_add(const GM7_MOD *m,sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b,int sub){GM7_F x,y,z;to_f(x,a);to_f(y,b);if(sub)gm7_mod_sub(m,z,x,y);else gm7_mod_add(m,z,x,y);from_f(r,z);}
static int point_mul_z(SM2_Z256_POINT *r,const sm2_z256_t k,const SM2_Z256_POINT *p){GM7_MOD m,n;GM7_POINT q;GM7_F s;if(!r||!k||!p)return -1;gm7_sm2_mods(&m,&n);to_point(&q,p);to_f(s,k);gm7_point_mul(&m,&q,s,&q);from_point(r,&q);return 1;}

const uint64_t *sm2_z256_prime(void){return P;}
const uint64_t *sm2_z256_order(void){return N;}
const uint64_t *sm2_z256_order_minus_one(void){return NM1;}
const uint64_t *sm2_z256_one(void){return ONE;}
void sm2_z256_set_one(sm2_z256_t r){if(r)memcpy(r,ONE,32);}
void sm2_z256_set_zero(sm2_z256_t r){if(r)memset(r,0,32);}
void sm2_z256_copy(sm2_z256_t r,const sm2_z256_t a){if(r&&a)memcpy(r,a,32);}
void sm2_z256_copy_conditional(sm2_z256_t r,const sm2_z256_t a,uint64_t move){uint64_t mask=0-(move&1);int i;if(!r||!a)return;for(i=0;i<4;i++)r[i]=(r[i]&~mask)|(a[i]&mask);}
void sm2_z256_from_bytes(sm2_z256_t r,const uint8_t in[32]){GM7_F x;if(!r||!in)return;gm7_f_from_bytes(x,in);from_f(r,x);}
void sm2_z256_to_bytes(const sm2_z256_t a,uint8_t out[32]){GM7_F x;if(!a||!out)return;to_f(x,a);gm7_f_to_bytes(out,x);}
int sm2_z256_cmp(const sm2_z256_t a,const sm2_z256_t b){int i;if(!a||!b)return a?1:(b?-1:0);for(i=3;i>=0;i--){if(a[i]>b[i])return 1;if(a[i]<b[i])return -1;}return 0;}
uint64_t sm2_z256_is_zero(const sm2_z256_t a){uint64_t x=0;int i;if(!a)return 0;for(i=0;i<4;i++)x|=a[i];return x==0;}
uint64_t sm2_z256_equ(const sm2_z256_t a,const sm2_z256_t b){return a&&b&&sm2_z256_cmp(a,b)==0;}
uint64_t sm2_z256_add(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){uint64_t c=0,c1,c2,s,t;int i;if(!r||!a||!b)return 0;for(i=0;i<4;i++){s=a[i]+b[i];c1=s<a[i];t=s+c;c2=t<s;r[i]=t;c=c1|c2;}return c;}
uint64_t sm2_z256_sub(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){uint64_t c=0,c1,c2,s,t;int i;if(!r||!a||!b)return 0;for(i=0;i<4;i++){s=a[i]-b[i];c1=a[i]<b[i];t=s-c;c2=s<c;r[i]=t;c=c1|c2;}return c;}
void sm2_z256_rshift(sm2_z256_t r,const sm2_z256_t a,unsigned int n){sm2_z256_t t={0};unsigned i,j;if(!r||!a)return;for(i=0;i<256;i++){j=i+n;if(j<256)t[i>>6]|=((a[j>>6]>>(j&63))&1)<<(i&63);}memcpy(r,t,32);}
void sm2_z256_mul(sm2_z512_t r,const sm2_z256_t a,const sm2_z256_t b){uint32_t t[16]={0},aw[8],bw[8];int i,j;if(!r||!a||!b)return;memcpy(aw,a,32);memcpy(bw,b,32);for(i=0;i<8;i++){uint64_t c=0,v;for(j=0;j<8;j++){v=(uint64_t)aw[i]*bw[j]+t[i+j]+c;t[i+j]=(uint32_t)v;c=v>>32;}t[i+8]=(uint32_t)c;}memcpy(r,t,64);}
int sm2_z256_get_booth(const sm2_z256_t a,unsigned int w,int i){uint64_t mask,bits;int j,n;if(!a||w==0||w>15||i<0)return 0;mask=(UINT64_C(1)<<w)-1;if(i==0)return (int)((a[0]<<1)&mask)-(int)(a[0]&mask);j=i*(int)w-1;n=j/64;j%=64;if(n>3)return 0;bits=a[n]>>j;if(64-j<(int)w+1&&n<3)bits|=a[n+1]<<(64-j);return (int)(bits&mask)-(int)((bits>>1)&mask);}
void sm2_z256_from_hex(sm2_z256_t r,const char *s){uint8_t b[32]={0};int i,ok=1;if(!r)return;if(s&&strlen(s)==64)for(i=0;i<32;i++){int hi=gm7_hexval(s[i*2]),lo=gm7_hexval(s[i*2+1]);if(hi<0||lo<0){ok=0;break;}b[i]=(uint8_t)((hi<<4)|lo);}else ok=0;if(!ok)memset(b,0,sizeof(b));sm2_z256_from_bytes(r,b);gm7_cleanse(b,sizeof(b));}
int sm2_z256_equ_hex(const sm2_z256_t a,const char *s){sm2_z256_t b;if(!a||!s)return 0;sm2_z256_from_hex(b,s);return sm2_z256_cmp(a,b)==0;}
#if !defined(__KERNEL__) && !defined(_KERNEL_MODE)
int sm2_z256_print(FILE *fp,int ind,int fmt,const char *label,const sm2_z256_t a){(void)fmt;return fp&&label&&a&&fprintf(fp,"%*s%s: %016llx%016llx%016llx%016llx\n",ind,"",label,(unsigned long long)a[3],(unsigned long long)a[2],(unsigned long long)a[1],(unsigned long long)a[0])>=0?1:-1;}
#endif
int sm2_z256_rand_range(sm2_z256_t r,const sm2_z256_t range){int t;if(!r||!range||sm2_z256_is_zero(range))return -1;for(t=0;t<128;t++){if(gm7_random((uint8_t*)r,32)!=1){memset(r,0,32);return -1;}if(sm2_z256_cmp(r,range)<0)return 1;}memset(r,0,32);return -1;}

void sm2_z256_modp_add(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_add(&m,r,a,b,0);}
void sm2_z256_modp_sub(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_add(&m,r,a,b,1);}
void sm2_z256_modp_dbl(sm2_z256_t r,const sm2_z256_t a){sm2_z256_modp_add(r,a,a);}
void sm2_z256_modp_tri(sm2_z256_t r,const sm2_z256_t a){sm2_z256_t t;sm2_z256_modp_dbl(t,a);sm2_z256_modp_add(r,t,a);}
void sm2_z256_modp_neg(sm2_z256_t r,const sm2_z256_t a){sm2_z256_t z={0};sm2_z256_modp_sub(r,z,a);}
void sm2_z256_modp_haf(sm2_z256_t r,const sm2_z256_t a){sm2_z256_t t;uint64_t c=0;int i;if(!r||!a)return;memcpy(t,a,32);if(a[0]&1)c=sm2_z256_add(t,a,P);for(i=0;i<3;i++)t[i]=(t[i]>>1)|(t[i+1]<<63);t[3]=(t[3]>>1)|(c<<63);memcpy(r,t,32);}
void sm2_z256_modp_to_mont(const sm2_z256_t a,sm2_z256_t r){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_to(&m,r,a);}
void sm2_z256_modp_from_mont(sm2_z256_t r,const sm2_z256_t a){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_from(&m,r,a);}
void sm2_z256_modp_mont_mul(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_mul(&m,r,a,b);}
void sm2_z256_modp_mont_sqr(sm2_z256_t r,const sm2_z256_t a){sm2_z256_modp_mont_mul(r,a,a);}
static void mont_exp(const GM7_MOD *m,sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t e){GM7_F res,b,x;int i,j;memcpy(res,m->one,32);to_f(b,a);to_f(x,e);for(i=7;i>=0;i--)for(j=31;j>=0;j--){gm7_mod_mul(m,res,res,res);if((x[i]>>j)&1)gm7_mod_mul(m,res,res,b);}from_f(r,res);}
void sm2_z256_modp_mont_exp(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t e){GM7_MOD m,n;gm7_sm2_mods(&m,&n);mont_exp(&m,r,a,e);}
void sm2_z256_modp_mont_inv(sm2_z256_t r,const sm2_z256_t a){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_inv(&m,r,a);}
int sm2_z256_modp_mont_sqrt(sm2_z256_t r,const sm2_z256_t a){static const sm2_z256_t e={UINT64_C(0x4000000000000000),UINT64_C(0xffffffffc0000000),UINT64_C(0xffffffffffffffff),UINT64_C(0x3fffffffbfffffff)};sm2_z256_t t;if(!r||!a)return -1;sm2_z256_modp_mont_exp(r,a,e);sm2_z256_modp_mont_sqr(t,r);if(!sm2_z256_equ(t,a)){memset(r,0,32);return -1;}return 1;}
void sm2_z256_modn_add(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_add(&n,r,a,b,0);}
void sm2_z256_modn_sub(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_add(&n,r,a,b,1);}
void sm2_z256_modn_neg(sm2_z256_t r,const sm2_z256_t a){sm2_z256_t z={0};sm2_z256_modn_sub(r,z,a);}
void sm2_z256_modn_to_mont(const sm2_z256_t a,sm2_z256_t r){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_to(&n,r,a);}
void sm2_z256_modn_from_mont(sm2_z256_t r,const sm2_z256_t a){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_from(&n,r,a);}
void sm2_z256_modn_mont_mul(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_mul(&n,r,a,b);}
void sm2_z256_modn_mont_sqr(sm2_z256_t r,const sm2_z256_t a){sm2_z256_modn_mont_mul(r,a,a);}
void sm2_z256_modn_mul(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t b){sm2_z256_t x,y;sm2_z256_modn_to_mont(a,x);sm2_z256_modn_to_mont(b,y);sm2_z256_modn_mont_mul(r,x,y);sm2_z256_modn_from_mont(r,r);}
void sm2_z256_modn_sqr(sm2_z256_t r,const sm2_z256_t a){sm2_z256_modn_mul(r,a,a);}
void sm2_z256_modn_mont_exp(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t e){GM7_MOD m,n;gm7_sm2_mods(&m,&n);mont_exp(&n,r,a,e);}
void sm2_z256_modn_mont_inv(sm2_z256_t r,const sm2_z256_t a){GM7_MOD m,n;gm7_sm2_mods(&m,&n);fmod_inv(&n,r,a);}
void sm2_z256_modn_inv(sm2_z256_t r,const sm2_z256_t a){sm2_z256_modn_to_mont(a,r);sm2_z256_modn_mont_inv(r,r);sm2_z256_modn_from_mont(r,r);}
void sm2_z256_modn_exp(sm2_z256_t r,const sm2_z256_t a,const sm2_z256_t e){sm2_z256_modn_to_mont(a,r);sm2_z256_modn_mont_exp(r,r,e);sm2_z256_modn_from_mont(r,r);}

void sm2_z256_point_set_infinity(SM2_Z256_POINT *p){if(p)memset(p,0,sizeof(*p));}
int sm2_z256_point_is_at_infinity(const SM2_Z256_POINT *p){return p&&sm2_z256_is_zero(p->Z);}
int sm2_z256_point_to_bytes(const SM2_Z256_POINT *p,uint8_t out[64]){GM7_MOD m,n;GM7_POINT q;GM7_F x,y;if(!p||!out)return -1;gm7_sm2_mods(&m,&n);to_point(&q,p);if(gm7_point_get_xy(&m,&q,x,y)!=1)return -1;gm7_f_to_bytes(out,x);gm7_f_to_bytes(out+32,y);return 1;}
int sm2_z256_point_from_bytes(SM2_Z256_POINT *p,const uint8_t in[64]){uint8_t b[65];if(!p||!in)return -1;b[0]=4;memcpy(b+1,in,64);return sm2_z256_point_from_octets(p,b,65);}
int sm2_z256_point_is_on_curve(const SM2_Z256_POINT *p){GM7_MOD m,n;GM7_POINT q;if(!p)return 0;gm7_sm2_mods(&m,&n);to_point(&q,p);return gm7_point_valid(&m,&q);}
int sm2_z256_point_get_xy(const SM2_Z256_POINT *p,uint64_t x[4],uint64_t y[4]){GM7_MOD m,n;GM7_POINT q;GM7_F a,b;if(!p||!x||!y)return -1;gm7_sm2_mods(&m,&n);to_point(&q,p);if(gm7_point_get_xy(&m,&q,a,b)!=1)return -1;from_f(x,a);from_f(y,b);return 1;}
void sm2_z256_point_get_affine(const SM2_Z256_POINT *p,uint64_t x[4],uint64_t y[4]){(void)sm2_z256_point_get_xy(p,x,y);}
void sm2_z256_point_dbl(SM2_Z256_POINT *r,const SM2_Z256_POINT *a){GM7_MOD m,n;GM7_POINT p,q;if(!r||!a)return;gm7_sm2_mods(&m,&n);to_point(&p,a);gm7_point_add(&m,&q,&p,&p);from_point(r,&q);}
void sm2_z256_point_add(SM2_Z256_POINT *r,const SM2_Z256_POINT *a,const SM2_Z256_POINT *b){GM7_MOD m,n;GM7_POINT p,q,s;if(!r||!a||!b)return;gm7_sm2_mods(&m,&n);to_point(&p,a);to_point(&q,b);gm7_point_add(&m,&s,&p,&q);from_point(r,&s);}
void sm2_z256_point_neg(SM2_Z256_POINT *r,const SM2_Z256_POINT *p){sm2_z256_t z={0};if(!r||!p)return;*r=*p;sm2_z256_modp_sub(r->Y,z,p->Y);}
void sm2_z256_point_sub(SM2_Z256_POINT *r,const SM2_Z256_POINT *a,const SM2_Z256_POINT *b){SM2_Z256_POINT t;sm2_z256_point_neg(&t,b);sm2_z256_point_add(r,a,&t);}
int sm2_z256_point_equ(const SM2_Z256_POINT *p,const SM2_Z256_POINT *q){GM7_MOD m,n;GM7_POINT a,b;GM7_F z1,z2,u1,u2,s1,s2,t;int ai,bi;if(!p||!q)return 0;ai=sm2_z256_point_is_at_infinity(p);bi=sm2_z256_point_is_at_infinity(q);if(ai||bi)return ai&&bi;gm7_sm2_mods(&m,&n);to_point(&a,p);to_point(&b,q);gm7_mod_mul(&m,z1,a.z,a.z);gm7_mod_mul(&m,z2,b.z,b.z);gm7_mod_mul(&m,u1,a.x,z2);gm7_mod_mul(&m,u2,b.x,z1);gm7_mod_mul(&m,t,b.z,z2);gm7_mod_mul(&m,s1,a.y,t);gm7_mod_mul(&m,t,a.z,z1);gm7_mod_mul(&m,s2,b.y,t);return gm7_f_cmp(u1,u2)==0&&gm7_f_cmp(s1,s2)==0;}
void sm2_z256_point_copy_affine(SM2_Z256_POINT *r,const SM2_Z256_AFFINE_POINT *p){GM7_MOD m,n;if(!r||!p)return;gm7_sm2_mods(&m,&n);memcpy(r->X,p->x,32);memcpy(r->Y,p->y,32);from_f(r->Z,m.one);}
void sm2_z256_point_add_affine(SM2_Z256_POINT *r,const SM2_Z256_POINT *a,const SM2_Z256_AFFINE_POINT *b){SM2_Z256_POINT p;sm2_z256_point_copy_affine(&p,b);sm2_z256_point_add(r,a,&p);}
void sm2_z256_point_sub_affine(SM2_Z256_POINT *r,const SM2_Z256_POINT *a,const SM2_Z256_AFFINE_POINT *b){SM2_Z256_POINT p;sm2_z256_point_copy_affine(&p,b);sm2_z256_point_sub(r,a,&p);}
void sm2_z256_point_mul(SM2_Z256_POINT *r,const sm2_z256_t k,const SM2_Z256_POINT *p){(void)point_mul_z(r,k,p);}
void sm2_z256_point_mul_generator(SM2_Z256_POINT *r,const sm2_z256_t k){GM7_MOD m,n;GM7_POINT g,q;GM7_F s;if(!r||!k)return;gm7_sm2_mods(&m,&n);gm7_point_generator(&m,&g);to_f(s,k);gm7_point_mul(&m,&q,s,&g);from_point(r,&q);}
void sm2_z256_point_mul_pre_compute(const SM2_Z256_POINT *p,SM2_Z256_POINT t[16]){int i;if(!p||!t)return;t[0]=*p;for(i=1;i<16;i++)sm2_z256_point_add(&t[i],&t[i-1],p);}
void sm2_z256_point_mul_ex(SM2_Z256_POINT *r,const sm2_z256_t k,const SM2_Z256_POINT t[16]){if(t)sm2_z256_point_mul(r,k,&t[0]);}
void sm2_z256_point_mul_sum(SM2_Z256_POINT *r,const sm2_z256_t t,const SM2_Z256_POINT *p,const sm2_z256_t s){SM2_Z256_POINT a,b;if(!r||!t||!p||!s)return;sm2_z256_point_mul(&a,t,p);sm2_z256_point_mul_generator(&b,s);sm2_z256_point_add(r,&a,&b);}

int sm2_z256_point_from_x_bytes(SM2_Z256_POINT *p,const uint8_t xb[32],int odd){GM7_MOD m,n;GM7_POINT q;GM7_F x,y2,rhs,b,three,y;sm2_z256_t ym;if(!p||!xb)return -1;memset(p,0,sizeof(*p));gm7_sm2_mods(&m,&n);gm7_f_from_bytes(x,xb);if(gm7_f_cmp(x,m.n)>=0)return -1;gm7_mod_to(&m,q.x,x);gm7_mod_mul(&m,y2,q.x,q.x);gm7_mod_mul(&m,rhs,y2,q.x);{GM7_F v={3};gm7_mod_to(&m,three,v);}gm7_mod_mul(&m,y2,three,q.x);gm7_mod_sub(&m,rhs,rhs,y2);{uint8_t bb[32]={0x28,0xE9,0xFA,0x9E,0x9D,0x9F,0x5E,0x34,0x4D,0x5A,0x9E,0x4B,0xCF,0x65,0x09,0xA7,0xF3,0x97,0x89,0xF5,0x15,0xAB,0x8F,0x92,0xDD,0xBC,0xBD,0x41,0x4D,0x94,0x0E,0x93};gm7_f_from_bytes(y2,bb);gm7_mod_to(&m,b,y2);}gm7_mod_add(&m,rhs,rhs,b);from_f(ym,rhs);if(sm2_z256_modp_mont_sqrt(ym,ym)!=1)return -1;to_f(y,ym);gm7_mod_from(&m,y,y);if((int)(y[0]&1)!=(odd!=0)){sm2_z256_modp_neg(ym,ym);to_f(y,ym);gm7_mod_from(&m,y,y);}memcpy(q.y,y,32);memcpy(q.z,m.one,32);if(!gm7_point_valid(&m,&q))return -1;from_point(p,&q);return 1;}
int sm2_z256_point_from_octets(SM2_Z256_POINT *p,const uint8_t *in,size_t n){GM7_MOD m,q;GM7_POINT a;if(!p||!in)return -1;if(n==33){if(in[0]!=2&&in[0]!=3)return -1;return sm2_z256_point_from_x_bytes(p,in+1,in[0]==3);}if(n!=65||in[0]!=4)return -1;gm7_sm2_mods(&m,&q);if(gm7_point_from_octets(&m,&a,in,n)!=1)return -1;from_point(p,&a);return 1;}
int sm2_z256_point_to_uncompressed_octets(const SM2_Z256_POINT *p,uint8_t out[65]){GM7_MOD m,n;GM7_POINT q;if(!p||!out)return -1;gm7_sm2_mods(&m,&n);to_point(&q,p);return gm7_point_to_octets(&m,&q,out,0)==65?1:-1;}
int sm2_z256_point_to_compressed_octets(const SM2_Z256_POINT *p,uint8_t out[33]){GM7_MOD m,n;GM7_POINT q;if(!p||!out)return -1;gm7_sm2_mods(&m,&n);to_point(&q,p);return gm7_point_to_octets(&m,&q,out,1)==33?1:-1;}
int sm2_z256_point_to_der(const SM2_Z256_POINT *p,uint8_t **out,size_t *outlen){uint8_t b[65];if(!outlen||sm2_z256_point_to_uncompressed_octets(p,b)!=1)return -1;*outlen=67;if(out&&*out){(*out)[0]=4;(*out)[1]=65;memcpy(*out+2,b,65);*out+=67;}return 1;}
int sm2_z256_point_from_der(SM2_Z256_POINT *p,const uint8_t **in,size_t *inlen){size_t n;if(!p||!in||!*in||!inlen||*inlen<2||(*in)[0]!=4)return -1;n=(*in)[1];if((n!=33&&n!=65)||*inlen<n+2||sm2_z256_point_from_octets(p,*in+2,n)!=1)return -1;*in+=n+2;*inlen-=n+2;return 1;}
int sm2_z256_point_from_hash(SM2_Z256_POINT *r,const uint8_t *data,size_t n,int odd){uint8_t x[32];SM3_CTX c;if(!r||(!data&&n))return -1;sm3_init(&c);sm3_update(&c,data,n);sm3_finish(&c,x);return sm2_z256_point_from_x_bytes(r,x,odd);}
int sm2_z256_point_from_hex(SM2_Z256_POINT *p,const char *s){uint8_t b[64];int i;if(!p||!s||strlen(s)!=128)return -1;for(i=0;i<64;i++){int hi=gm7_hexval(s[2*i]),lo=gm7_hexval(s[2*i+1]);if(hi<0||lo<0)return -1;b[i]=(uint8_t)((hi<<4)|lo);}return sm2_z256_point_from_bytes(p,b);}
int sm2_z256_point_equ_hex(const SM2_Z256_POINT *p,const char *s){SM2_Z256_POINT q;if(sm2_z256_point_from_hex(&q,s)!=1)return -1;return sm2_z256_point_equ(p,&q);}
#if !defined(__KERNEL__) && !defined(_KERNEL_MODE)
int sm2_z256_point_print(FILE *fp,int fmt,int ind,const char *label,const SM2_Z256_POINT *p){uint8_t b[64];(void)fmt;if(!fp||!label||sm2_z256_point_to_bytes(p,b)!=1)return -1;fprintf(fp,"%*s%s:\n",ind,"",label);return fprintf(fp,"%*sx=%016llx%016llx%016llx%016llx\n%*sy=%016llx%016llx%016llx%016llx\n",ind+4,"",(unsigned long long)p->X[3],(unsigned long long)p->X[2],(unsigned long long)p->X[1],(unsigned long long)p->X[0],ind+4,"",(unsigned long long)p->Y[3],(unsigned long long)p->Y[2],(unsigned long long)p->Y[1],(unsigned long long)p->Y[0])>=0?1:-1;}
int sm2_z256_point_affine_print(FILE *fp,int fmt,int ind,const char *label,const SM2_Z256_AFFINE_POINT *p){SM2_Z256_POINT q;if(!p)return -1;sm2_z256_point_copy_affine(&q,p);return sm2_z256_point_print(fp,fmt,ind,label,&q);}
#endif
