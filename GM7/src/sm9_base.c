#include <gmssl/sm9.h>
#include "sm2_core.h"
#include "gm7_internal.h"

static const sm9_z256_t P={UINT64_C(0xe56f9b27e351457d),UINT64_C(0x21f2934b1a7aeedb),UINT64_C(0xd603ab4ff58ec745),UINT64_C(0xb640000002a3a6f1)};
static const sm9_z256_t N={UINT64_C(0xe56ee19cd69ecf25),UINT64_C(0x49f2934b18ea8bee),UINT64_C(0xd603ab4ff58ec744),UINT64_C(0xb640000002a3a6f1)};
const uint64_t *sm9_z256_prime(void){return P;}const uint64_t *sm9_z256_order(void){return N;}
static void mods(GM7_MOD *p,GM7_MOD *n){gm7_mod_init(p,"B640000002A3A6F1D603AB4FF58EC74521F2934B1A7AEEDBE56F9B27E351457D");gm7_mod_init(n,"B640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25");}
static void to_f(GM7_F r,const sm9_z256_t a){memcpy(r,a,32);}
static void from_f(sm9_z256_t r,const GM7_F a){memcpy(r,a,32);}
static void mod_add(const GM7_MOD *m,sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b,int sub){GM7_F x,y,z;to_f(x,a);to_f(y,b);if(sub)gm7_mod_sub(m,z,x,y);else gm7_mod_add(m,z,x,y);from_f(r,z);}
static void mod_to(const GM7_MOD *m,sm9_z256_t r,const sm9_z256_t a){GM7_F x,y;to_f(x,a);gm7_mod_to(m,y,x);from_f(r,y);}
static void mod_from(const GM7_MOD *m,sm9_z256_t r,const void *a){GM7_F x,y;memcpy(x,a,32);gm7_mod_from(m,y,x);from_f(r,y);}
static void mod_mul(const GM7_MOD *m,sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_F x,y,z;to_f(x,a);to_f(y,b);gm7_mod_mul(m,z,x,y);from_f(r,z);}
static void mod_inv(const GM7_MOD *m,sm9_z256_t r,const sm9_z256_t a){GM7_F x,y;to_f(x,a);gm7_mod_inv(m,y,x);from_f(r,y);}
void sm9_z256_set_one(sm9_z256_t r){memset(r,0,32);r[0]=1;}void sm9_z256_set_zero(sm9_z256_t r){memset(r,0,32);}void sm9_z256_copy(sm9_z256_t r,const sm9_z256_t a){memcpy(r,a,32);}void sm9_z256_copy_conditional(sm9_z256_t r,const sm9_z256_t a,uint64_t move){uint64_t m=0-move;int i;for(i=0;i<4;i++)r[i]=(r[i]&~m)|(a[i]&m);}
int sm9_z256_cmp(const sm9_z256_t a,const sm9_z256_t b){int i;if(!a||!b)return a?1:(b?-1:0);for(i=3;i>=0;i--){if(a[i]>b[i])return 1;if(a[i]<b[i])return -1;}return 0;}uint64_t sm9_z256_is_zero(const sm9_z256_t a){uint64_t x=0;int i;if(!a)return 0;for(i=0;i<4;i++)x|=a[i];return x==0;}uint64_t sm9_z256_equ(const sm9_z256_t a,const sm9_z256_t b){return a&&b&&sm9_z256_cmp(a,b)==0;}
uint64_t sm9_z256_add(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){uint64_t c=0,x,y,c1,c2;int i;for(i=0;i<4;i++){x=a[i]+b[i];c1=x<a[i];y=x+c;c2=y<x;r[i]=y;c=c1|c2;}return c;}uint64_t sm9_z256_sub(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){uint64_t c=0,x,y,c1,c2;int i;for(i=0;i<4;i++){x=a[i]-b[i];c1=a[i]<b[i];y=x-c;c2=x<c;r[i]=y;c=c1|c2;}return c;}
void sm9_z256_mul(uint64_t r[8],const sm9_z256_t a,const sm9_z256_t b){uint32_t t[16]={0},x[8],y[8];int i,j;if(!r||!a||!b)return;memcpy(x,a,32);memcpy(y,b,32);for(i=0;i<8;i++){uint64_t c=0,v;for(j=0;j<8;j++){v=(uint64_t)x[i]*y[j]+t[i+j]+c;t[i+j]=(uint32_t)v;c=v>>32;}t[i+8]=(uint32_t)c;}memcpy(r,t,64);}
void sm9_z256_from_bytes(sm9_z256_t r,const uint8_t in[32]){GM7_F x;if(!r||!in)return;gm7_f_from_bytes(x,in);from_f(r,x);}void sm9_z256_to_bytes(const sm9_z256_t a,uint8_t out[32]){GM7_F x;if(!a||!out)return;to_f(x,a);gm7_f_to_bytes(out,x);}void sm9_z256_to_bits(const sm9_z256_t a,char bits[256]){int i;if(!a||!bits)return;for(i=0;i<256;i++)bits[i]=(char)((a[i/64]>>(i%64))&1);}
int sm9_z256_rand_range(sm9_z256_t r,const sm9_z256_t range){int i;if(!range||sm9_z256_is_zero(range))return -1;for(i=0;i<128;i++){if(gm7_random((uint8_t*)r,32)!=1)return -1;if(sm9_z256_cmp(r,range)<0)return 1;}return -1;}
#if !defined(__KERNEL__) && !defined(_KERNEL_MODE)
int sm9_z256_print(FILE *fp,int ind,int fmt,const char *label,const sm9_z256_t a){(void)fmt;return fp&&label&&a&&fprintf(fp,"%*s%s: %016llx%016llx%016llx%016llx\n",ind,"",label,(unsigned long long)a[3],(unsigned long long)a[2],(unsigned long long)a[1],(unsigned long long)a[0])>=0?1:-1;}
#endif
void sm9_z256_modp_add(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_MOD p,n;mods(&p,&n);mod_add(&p,r,a,b,0);}void sm9_z256_modp_sub(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_MOD p,n;mods(&p,&n);mod_add(&p,r,a,b,1);}void sm9_z256_modp_dbl(sm9_z256_t r,const sm9_z256_t a){sm9_z256_modp_add(r,a,a);}void sm9_z256_modp_tri(sm9_z256_t r,const sm9_z256_t a){sm9_z256_t t;sm9_z256_modp_dbl(t,a);sm9_z256_modp_add(r,t,a);}void sm9_z256_modp_neg(sm9_z256_t r,const sm9_z256_t a){sm9_z256_t z={0};sm9_z256_modp_sub(r,z,a);}
void sm9_z256_modp_haf(sm9_z256_t r,const sm9_z256_t a){sm9_z256_t t;uint64_t c=0;int i;memcpy(t,a,32);if(a[0]&1)c=sm9_z256_add(t,a,P);for(i=0;i<3;i++)t[i]=(t[i]>>1)|(t[i+1]<<63);t[3]=(t[3]>>1)|(c<<63);memcpy(r,t,32);}
void sm9_z256_modp_to_mont(sm9_z256_t r,const sm9_z256_t a){GM7_MOD p,n;mods(&p,&n);mod_to(&p,r,a);}void sm9_z256_modp_from_mont(sm9_z256_t r,const sm9_z256_t a){GM7_MOD p,n;mods(&p,&n);mod_from(&p,r,a);}void sm9_z256_modp_mont_mul(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_MOD p,n;mods(&p,&n);mod_mul(&p,r,a,b);}void sm9_z256_modp_mont_sqr(sm9_z256_t r,const sm9_z256_t a){sm9_z256_modp_mont_mul(r,a,a);}void sm9_z256_modp_mont_inv(sm9_z256_t r,const sm9_z256_t a){GM7_MOD p,n;mods(&p,&n);mod_inv(&p,r,a);}
void sm9_z256_modp_mont_pow(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t e){GM7_MOD p,n;GM7_F x,b,v;int i,j;mods(&p,&n);memcpy(x,p.one,32);to_f(b,a);to_f(v,e);for(i=7;i>=0;i--)for(j=31;j>=0;j--){gm7_mod_mul(&p,x,x,x);if((v[i]>>j)&1)gm7_mod_mul(&p,x,x,b);}from_f(r,x);}
void sm9_z256_modn_add(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_MOD p,n;mods(&p,&n);mod_add(&n,r,a,b,0);}void sm9_z256_modn_sub(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_MOD p,n;mods(&p,&n);mod_add(&n,r,a,b,1);}
void sm9_z256_modn_mul(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t b){GM7_MOD p,n;sm9_z256_t x,y;mods(&p,&n);mod_to(&n,x,a);mod_to(&n,y,b);mod_mul(&n,r,x,y);mod_from(&n,r,r);}void sm9_z256_modn_inv(sm9_z256_t r,const sm9_z256_t a){GM7_MOD p,n;sm9_z256_t x;mods(&p,&n);mod_to(&n,x,a);mod_inv(&n,x,x);mod_from(&n,r,x);}
void sm9_z256_modn_pow(sm9_z256_t r,const sm9_z256_t a,const sm9_z256_t e){GM7_MOD p,n;GM7_F x,b,one={1},v;int i,j;mods(&p,&n);gm7_mod_to(&n,x,one);to_f(b,a);gm7_mod_to(&n,b,b);to_f(v,e);for(i=7;i>=0;i--)for(j=31;j>=0;j--){gm7_mod_mul(&n,x,x,x);if((v[i]>>j)&1)gm7_mod_mul(&n,x,x,b);}mod_from(&n,r,x);}
void sm9_z256_modn_from_hash(sm9_z256_t h,const uint8_t ha[40]){GM7_MOD p,n;GM7_F r={0},one={1};int i,j;mods(&p,&n);for(i=0;i<40;i++)for(j=7;j>=0;j--){gm7_mod_add(&n,r,r,r);if((ha[i]>>j)&1)gm7_mod_add(&n,r,r,one);}memcpy(h,r,32);}

void sm9_z256_fp2_set_zero(sm9_z256_fp2_t r)
{
	memset(r, 0, 64);
}
void sm9_z256_fp2_set_one(sm9_z256_fp2_t r)
{
	sm9_z256_t one = {1};
	sm9_z256_fp2_set_zero(r);
	sm9_z256_modp_to_mont(r[0], one);
}
int sm9_z256_fp2_is_zero(GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	return sm9_z256_is_zero(a[0]) && sm9_z256_is_zero(a[1]);
}
int sm9_z256_fp2_is_one(GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_fp2_t one;
	sm9_z256_fp2_set_one(one);
	return sm9_z256_fp2_equ(a, one);
}
int sm9_z256_fp2_equ(GM9_Z256_FP2_CONST sm9_z256_fp2_t a, GM9_Z256_FP2_CONST sm9_z256_fp2_t b)
{
	return sm9_z256_equ(a[0], b[0]) && sm9_z256_equ(a[1], b[1]);
}
void sm9_z256_fp2_copy(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	memcpy(r, a, 64);
}
int sm9_z256_fp2_rand(sm9_z256_fp2_t r)
{
	sm9_z256_t x;
	if (sm9_z256_rand_range(x, P) != 1)
		return -1;
	sm9_z256_modp_to_mont(r[0], x);
	if (sm9_z256_rand_range(x, P) != 1) {
		gm7_cleanse(x, sizeof(x));
		return -1;
	}
	sm9_z256_modp_to_mont(r[1], x);
	gm7_cleanse(x, sizeof(x));
	return 1;
}
void sm9_z256_fp2_to_bytes(GM9_Z256_FP2_CONST sm9_z256_fp2_t a, uint8_t b[64])
{
	sm9_z256_t x;
	sm9_z256_modp_from_mont(x, a[1]);
	sm9_z256_to_bytes(x, b);
	sm9_z256_modp_from_mont(x, a[0]);
	sm9_z256_to_bytes(x, b + 32);
}
int sm9_z256_fp2_from_bytes(sm9_z256_fp2_t r, const uint8_t b[64])
{
	sm9_z256_from_bytes(r[1], b);
	if (sm9_z256_cmp(r[1], P) >= 0)
		return -1;
	sm9_z256_modp_to_mont(r[1], r[1]);
	sm9_z256_from_bytes(r[0], b + 32);
	if (sm9_z256_cmp(r[0], P) >= 0)
		return -1;
	sm9_z256_modp_to_mont(r[0], r[0]);
	return 1;
}
void sm9_z256_fp2_add(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a, GM9_Z256_FP2_CONST sm9_z256_fp2_t b)
{
	sm9_z256_modp_add(r[0], a[0], b[0]);
	sm9_z256_modp_add(r[1], a[1], b[1]);
}
void sm9_z256_fp2_sub(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a, GM9_Z256_FP2_CONST sm9_z256_fp2_t b)
{
	sm9_z256_modp_sub(r[0], a[0], b[0]);
	sm9_z256_modp_sub(r[1], a[1], b[1]);
}
void sm9_z256_fp2_dbl(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_fp2_add(r, a, a);
}
void sm9_z256_fp2_tri(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_fp2_t t;
	sm9_z256_fp2_dbl(t, a);
	sm9_z256_fp2_add(r, t, a);
}
void sm9_z256_fp2_neg(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_modp_neg(r[0], a[0]);
	sm9_z256_modp_neg(r[1], a[1]);
}
void sm9_z256_fp2_a_mul_u(sm9_z256_fp2_t r, sm9_z256_fp2_t a)
{
	sm9_z256_t x, y;
	sm9_z256_modp_dbl(x, a[1]);
	sm9_z256_modp_neg(x, x);
	sm9_z256_copy(y, a[0]);
	sm9_z256_copy(r[0], x);
	sm9_z256_copy(r[1], y);
}
void sm9_z256_fp2_mul(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a, GM9_Z256_FP2_CONST sm9_z256_fp2_t b)
{
	sm9_z256_t x, y, u, v;
	sm9_z256_modp_mont_mul(x, a[0], b[0]);
	sm9_z256_modp_mont_mul(y, a[1], b[1]);
	sm9_z256_modp_mont_mul(u, a[0], b[1]);
	sm9_z256_modp_mont_mul(v, a[1], b[0]);
	sm9_z256_modp_add(u, u, v);
	sm9_z256_modp_dbl(y, y);
	sm9_z256_modp_sub(x, x, y);
	sm9_z256_copy(r[0], x);
	sm9_z256_copy(r[1], u);
}
void sm9_z256_fp2_mul_u(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a, GM9_Z256_FP2_CONST sm9_z256_fp2_t b)
{
	sm9_z256_fp2_t t;
	sm9_z256_fp2_mul(t, a, b);
	sm9_z256_fp2_a_mul_u(r, t);
}
void sm9_z256_fp2_mul_fp(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a, const sm9_z256_t k)
{
	sm9_z256_modp_mont_mul(r[0], a[0], k);
	sm9_z256_modp_mont_mul(r[1], a[1], k);
}
void sm9_z256_fp2_sqr(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_fp2_mul(r, a, a);
}
void sm9_z256_fp2_sqr_u(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_fp2_t t;
	sm9_z256_fp2_sqr(t, a);
	sm9_z256_fp2_a_mul_u(r, t);
}
void sm9_z256_fp2_inv(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_t k, t, x, y;
	sm9_z256_modp_mont_sqr(k, a[0]);
	sm9_z256_modp_mont_sqr(t, a[1]);
	sm9_z256_modp_dbl(t, t);
	sm9_z256_modp_add(k, k, t);
	sm9_z256_modp_mont_inv(k, k);
	sm9_z256_modp_mont_mul(x, a[0], k);
	sm9_z256_modp_mont_mul(y, a[1], k);
	sm9_z256_modp_neg(y, y);
	sm9_z256_copy(r[0], x);
	sm9_z256_copy(r[1], y);
}
void sm9_z256_fp2_div(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a, GM9_Z256_FP2_CONST sm9_z256_fp2_t b)
{
	sm9_z256_fp2_t t;
	sm9_z256_fp2_inv(t, b);
	sm9_z256_fp2_mul(r, a, t);
}
void sm9_z256_fp2_haf(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_modp_haf(r[0], a[0]);
	sm9_z256_modp_haf(r[1], a[1]);
}
void sm9_z256_fp2_conjugate(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	if ((const sm9_z256_t *)r != (const sm9_z256_t *)a)
		sm9_z256_copy(r[0], a[0]);
	sm9_z256_modp_neg(r[1], a[1]);
}
void sm9_z256_fp2_frobenius(sm9_z256_fp2_t r, GM9_Z256_FP2_CONST sm9_z256_fp2_t a)
{
	sm9_z256_fp2_conjugate(r, a);
}

int sm9_z256_hash1(sm9_z256_t h1,const char *id,size_t idlen,uint8_t hid)
{
	SM3_CTX c;GM7_MOD nm;GM7_F r={0},one={1};uint8_t ha[40],d[32],prefix=1;uint32_t ct=1;size_t off=0;int i,j;
	if(!h1||!id||!idlen||idlen>SM9_MAX_ID_SIZE)return -1;
	while(off<40){uint8_t b[4];size_t n;gm7_store_be32(b,ct++);sm3_init(&c);sm3_update(&c,&prefix,1);sm3_update(&c,(const uint8_t*)id,idlen);sm3_update(&c,&hid,1);sm3_update(&c,b,4);sm3_finish(&c,d);n=40-off<32?40-off:32;memcpy(ha+off,d,n);off+=n;}
	gm7_mod_init(&nm,"B640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF24");
	for(i=0;i<40;i++)for(j=7;j>=0;j--){gm7_mod_add(&nm,r,r,r);if((ha[i]>>j)&1)gm7_mod_add(&nm,r,r,one);}
	gm7_mod_add(&nm,r,r,one);memcpy(h1,r,32);gm7_cleanse(ha,40);gm7_cleanse(d,32);return 1;
}
int sm9_sign_init(SM9_SIGN_CTX *ctx){if(!ctx)return -1;sm3_init(&ctx->sm3_ctx);return 1;}int sm9_sign_update(SM9_SIGN_CTX *ctx,const uint8_t *data,size_t n){if(!ctx||(!data&&n))return -1;if(n)sm3_update(&ctx->sm3_ctx,data,n);return 1;}int sm9_verify_init(SM9_SIGN_CTX *ctx){return sm9_sign_init(ctx);}int sm9_verify_update(SM9_SIGN_CTX *ctx,const uint8_t *data,size_t n){return sm9_sign_update(ctx,data,n);}
