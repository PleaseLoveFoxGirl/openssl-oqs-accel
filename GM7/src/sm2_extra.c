#include <gmssl/sm2.h>
#include "sm2_core.h"
#include "gm7_internal.h"

static int all_zero(const uint8_t *p,size_t n){uint8_t x=0;size_t i;for(i=0;i<n;i++)x|=p[i];return x==0;}

int sm2_public_key_from_octets(SM2_KEY *key,const uint8_t *in,size_t inlen);
int sm2_encrypt_to_der(const SM2_KEY *key,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen);
int sm2_decrypt_from_der(const SM2_KEY *key,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen);

int sm2_ecdsa_sign(const SM2_KEY *key,const uint8_t dgst[32],SM2_SIGNATURE *sig)
{
	GM7_MOD p,n;GM7_F d,e,k,r,s,km,t,x;GM7_POINT g,q;int tries,ret=-1;if(!key||!dgst||!sig)return -1;gm7_sm2_mods(&p,&n);memcpy(d,key->private_key,32);if(!gm7_f_is_zero(d)&&gm7_f_cmp(d,n.n)<0){gm7_point_generator(&p,&g);}else{goto end;}gm7_f_from_bytes(e,dgst);if(gm7_f_cmp(e,n.n)>=0)gm7_mod_sub(&n,e,e,n.n);
	for(tries=0;tries<128;tries++){if(gm7_random_scalar(&n,k)!=1)goto end;gm7_point_mul(&p,&q,k,&g);if(gm7_point_get_xy(&p,&q,x,NULL)!=1)goto end;if(gm7_f_cmp(x,n.n)>=0)gm7_mod_sub(&n,x,x,n.n);memcpy(r,x,32);if(gm7_f_is_zero(r))continue;gm7_mod_to(&n,t,r);gm7_mod_to(&n,km,d);gm7_mod_mul(&n,t,t,km);gm7_mod_from(&n,t,t);gm7_mod_add(&n,t,t,e);gm7_mod_to(&n,km,k);gm7_mod_inv(&n,km,km);gm7_mod_to(&n,t,t);gm7_mod_mul(&n,s,km,t);gm7_mod_from(&n,s,s);if(gm7_f_is_zero(s))continue;gm7_f_to_bytes(sig->r,r);gm7_f_to_bytes(sig->s,s);ret=1;break;}
end:gm7_cleanse(d,32);gm7_cleanse(k,32);return ret;
}
int sm2_ecdsa_verify(const SM2_KEY *key,const uint8_t dgst[32],const SM2_SIGNATURE *sig)
{
	GM7_MOD p,n;GM7_F r,s,e,w,u1,u2,x;GM7_POINT pub,g,a,b,sum;if(!key||!dgst||!sig)return -1;gm7_sm2_mods(&p,&n);gm7_f_from_bytes(r,sig->r);gm7_f_from_bytes(s,sig->s);if(gm7_f_is_zero(r)||gm7_f_is_zero(s)||gm7_f_cmp(r,n.n)>=0||gm7_f_cmp(s,n.n)>=0)return -1;gm7_mod_to(&n,w,s);gm7_mod_inv(&n,w,w);gm7_f_from_bytes(e,dgst);if(gm7_f_cmp(e,n.n)>=0)gm7_mod_sub(&n,e,e,n.n);gm7_mod_to(&n,e,e);gm7_mod_mul(&n,u1,e,w);gm7_mod_from(&n,u1,u1);gm7_mod_to(&n,r,r);gm7_mod_mul(&n,u2,r,w);gm7_mod_from(&n,u2,u2);gm7_mod_from(&n,r,r);memcpy(&pub,&key->public_key,96);if(!gm7_point_valid(&p,&pub))return -1;gm7_point_generator(&p,&g);gm7_point_mul(&p,&a,u1,&g);gm7_point_mul(&p,&b,u2,&pub);gm7_point_add(&p,&sum,&a,&b);if(gm7_point_get_xy(&p,&sum,x,NULL)!=1)return -1;if(gm7_f_cmp(x,n.n)>=0)gm7_mod_sub(&n,x,x,n.n);return gm7_f_cmp(x,r)==0?1:-1;
}
int sm2_fast_sign_pre_compute(SM2_SIGN_PRE_COMP pc[32])
{
	GM7_MOD p,n;GM7_POINT g,q;GM7_F k,x;int i,ret=-1;
	if(!pc)return -1;
	memset(pc,0,sizeof(SM2_SIGN_PRE_COMP)*32);gm7_sm2_mods(&p,&n);gm7_point_generator(&p,&g);
	for(i=0;i<32;i++){
		if(gm7_random_scalar(&n,k)!=1)goto end;
		gm7_point_mul(&p,&q,k,&g);if(gm7_point_get_xy(&p,&q,x,NULL)!=1)goto end;
		if(gm7_f_cmp(x,n.n)>=0)gm7_mod_sub(&n,x,x,n.n);
		memcpy(pc[i].k,k,32);memcpy(pc[i].x1_modn,x,32);
	}
	ret=1;
end:
	if(ret!=1)memset(pc,0,sizeof(SM2_SIGN_PRE_COMP)*32);
	gm7_cleanse(k,sizeof(k));gm7_cleanse(x,sizeof(x));gm7_cleanse(&q,sizeof(q));return ret;
}
int sm2_fast_sign(const sm2_z256_t di,SM2_SIGN_PRE_COMP *pc,const uint8_t dgst[32],SM2_SIGNATURE *sig)
{
	GM7_MOD p,n;GM7_F d,di_m,e,k,x,r,s,t,k_m,r_m,s_m;SM2_SIGN_PRE_COMP saved;int ret=-1;
	if(!di||!pc||!dgst||!sig)return -1;
	memcpy(&saved,pc,sizeof(saved));gm7_cleanse(pc,sizeof(*pc));memset(sig,0,sizeof(*sig));
	gm7_sm2_mods(&p,&n);memcpy(d,di,32);memcpy(k,saved.k,32);memcpy(x,saved.x1_modn,32);
	/* di=(1+d)^-1 is an ordinary integer; d=di^-1-1. */
	if(gm7_f_is_zero(d)||gm7_f_cmp(d,n.n)>=0||gm7_f_is_zero(k)||gm7_f_cmp(k,n.n)>=0||gm7_f_cmp(x,n.n)>=0)goto end;
	memcpy(di_m,di,32);gm7_mod_to(&n,di_m,di_m);gm7_mod_inv(&n,d,di_m);
	gm7_mod_sub(&n,d,d,n.one);gm7_mod_from(&n,d,d);
	if(gm7_f_is_zero(d))goto end;
	gm7_f_from_bytes(e,dgst);if(gm7_f_cmp(e,n.n)>=0)gm7_mod_sub(&n,e,e,n.n);
	gm7_mod_add(&n,r,e,x);gm7_mod_add(&n,t,r,k);
	if(gm7_f_is_zero(r)||gm7_f_is_zero(t))goto end;
	/* s=di*(k-r*d), with multiplication in the Montgomery domain. */
	gm7_mod_to(&n,d,d);gm7_mod_to(&n,k_m,k);gm7_mod_to(&n,r_m,r);
	gm7_mod_mul(&n,t,r_m,d);gm7_mod_sub(&n,t,k_m,t);gm7_mod_mul(&n,s_m,di_m,t);gm7_mod_from(&n,s,s_m);
	if(gm7_f_is_zero(s))goto end;
	gm7_f_to_bytes(sig->r,r);gm7_f_to_bytes(sig->s,s);ret=1;
end:
	gm7_cleanse(&saved,sizeof(saved));gm7_cleanse(d,sizeof(d));gm7_cleanse(di_m,sizeof(di_m));gm7_cleanse(k,sizeof(k));gm7_cleanse(k_m,sizeof(k_m));gm7_cleanse(r_m,sizeof(r_m));gm7_cleanse(s_m,sizeof(s_m));gm7_cleanse(t,sizeof(t));
	if(ret!=1)memset(sig,0,sizeof(*sig));
	return ret;
}
int sm2_fast_verify(const SM2_Z256_POINT table[16],const uint8_t dgst[32],const SM2_SIGNATURE *sig){SM2_KEY k;if(!table)return -1;memset(&k,0,sizeof(k));memcpy(&k.public_key,&table[0],96);return sm2_do_verify(&k,dgst,sig);}
int sm2_sign_finish_fixlen(SM2_SIGN_CTX *ctx,size_t siglen,uint8_t *sig){uint8_t d[32];if(!ctx)return -1;sm3_finish(&ctx->sm3_ctx,d);return sm2_sign_fixlen(&ctx->key,d,siglen,sig);}
int sm2_do_ecdh(const SM2_KEY *key,const SM2_KEY *peer,uint8_t out[32])
{
	GM7_MOD p,n;GM7_F d,x;GM7_POINT q;int ret=-1;
	if(!key||!peer||!out)return -1;
	memset(out,0,32);gm7_sm2_mods(&p,&n);
	memcpy(d,key->private_key,32);memcpy(&q,&peer->public_key,96);
	if(gm7_f_is_zero(d)||gm7_f_cmp(d,n.n)>=0||!gm7_point_valid(&p,&q))goto end;
	gm7_point_mul(&p,&q,d,&q);if(gm7_point_get_xy(&p,&q,x,NULL)!=1)goto end;
	gm7_f_to_bytes(out,x);ret=1;
end:
	gm7_cleanse(d,sizeof(d));gm7_cleanse(x,sizeof(x));gm7_cleanse(&q,sizeof(q));if(ret!=1)memset(out,0,32);return ret;
}
int sm2_ecdh(const SM2_KEY *key,const uint8_t point[65],uint8_t out[32])
{SM2_KEY p;int ret;if(!point||!out)return -1;memset(&p,0,sizeof(p));if(sm2_public_key_from_octets(&p,point,65)!=1){memset(out,0,32);return -1;}ret=sm2_do_ecdh(key,&p,out);gm7_cleanse(&p,sizeof(p));return ret;}
int sm2_encrypt_pre_compute(SM2_ENC_PRE_COMP pc[8])
{
	GM7_MOD p,n;GM7_POINT g,q;GM7_F k,x,y;int i,ret=-1;
	if(!pc)return -1;
	memset(pc,0,sizeof(SM2_ENC_PRE_COMP)*8);gm7_sm2_mods(&p,&n);gm7_point_generator(&p,&g);
	for(i=0;i<8;i++){
		if(gm7_random_scalar(&n,k)!=1)goto end;
		gm7_point_mul(&p,&q,k,&g);if(gm7_point_get_xy(&p,&q,x,y)!=1)goto end;
		memcpy(pc[i].k,k,32);gm7_f_to_bytes(pc[i].C1.x,x);gm7_f_to_bytes(pc[i].C1.y,y);
	}
	ret=1;
end:
	if(ret!=1)memset(pc,0,sizeof(SM2_ENC_PRE_COMP)*8);
	gm7_cleanse(k,sizeof(k));gm7_cleanse(&q,sizeof(q));return ret;
}
int sm2_do_encrypt_ex(const SM2_KEY *key,SM2_ENC_PRE_COMP *pc,const uint8_t *in,size_t inlen,SM2_CIPHERTEXT *out)
{
	GM7_MOD p,n;GM7_POINT pub,q,c1;GM7_F k,x,y;uint8_t xy[64],t[255],raw[65];SM3_CTX h;SM2_ENC_PRE_COMP saved;size_t i;int ret=-1;
	if(!pc)return -1;
	memcpy(&saved,pc,sizeof(saved));gm7_cleanse(pc,sizeof(*pc));
	if(!key||!in||!out||inlen<1||inlen>255){gm7_cleanse(&saved,sizeof(saved));return -1;}
	pc=&saved;memset(out,0,sizeof(*out));gm7_sm2_mods(&p,&n);
	memcpy(&pub,&key->public_key,96);if(!gm7_point_valid(&p,&pub))goto end;
	memcpy(k,pc->k,32);raw[0]=4;memcpy(raw+1,&pc->C1,64);
	if(gm7_f_is_zero(k)||gm7_f_cmp(k,n.n)>=0||gm7_point_from_octets(&p,&c1,raw,sizeof(raw))!=1)goto end;
	/* Verify that C1 really is k*G, otherwise a reused/forged entry is fatal. */
	gm7_point_generator(&p,&q);gm7_point_mul(&p,&q,k,&q);if(!gm7_secure_equal(&q,&c1,sizeof(q)))goto end;
	gm7_point_mul(&p,&q,k,&pub);if(gm7_point_get_xy(&p,&q,x,y)!=1)goto end;
	gm7_f_to_bytes(xy,x);gm7_f_to_bytes(xy+32,y);if(sm2_kdf(xy,64,inlen,t)!=1||all_zero(t,inlen))goto end;
	for(i=0;i<inlen;i++)out->ciphertext[i]=(uint8_t)(in[i]^t[i]);
	out->point=pc->C1;out->ciphertext_size=(uint8_t)inlen;
	sm3_init(&h);sm3_update(&h,xy,32);sm3_update(&h,in,inlen);sm3_update(&h,xy+32,32);sm3_finish(&h,out->hash);ret=1;
end:
	gm7_cleanse(&saved,sizeof(saved));gm7_cleanse(k,sizeof(k));gm7_cleanse(xy,sizeof(xy));gm7_cleanse(t,sizeof(t));gm7_cleanse(&q,sizeof(q));gm7_cleanse(&h,sizeof(h));if(ret!=1)memset(out,0,sizeof(*out));return ret;
}
int sm2_do_encrypt_fixlen(const SM2_KEY *key,const uint8_t *in,size_t inlen,int point_size,SM2_CIPHERTEXT *out){int i;size_t n;uint8_t *p;uint8_t der[SM2_MAX_CIPHERTEXT_SIZE];if(point_size<68||point_size>70)return -1;for(i=0;i<256;i++){if(sm2_do_encrypt(key,in,inlen,out)!=1)return -1;n=0;p=der;if(sm2_ciphertext_to_der(out,&p,&n)!=1)return -1;/* point integer TLVs occupy 68--70 bytes at body start */{const uint8_t *q=der;size_t left=n,vlen;if(left<2||q[0]!=0x30)return -1;q+=2;left-=2;if(der[1]&128){q+=der[1]&127;left-=der[1]&127;}if(left<2||q[0]!=2)return -1;vlen=2+q[1];q+=vlen;left-=vlen;if(left<2||q[0]!=2)return -1;vlen+=2+q[1];if((int)vlen==point_size)return 1;}}return -1;}
int sm2_encrypt_fixlen(const SM2_KEY *key,const uint8_t *in,size_t inlen,int point_size,uint8_t *out,size_t *outlen){SM2_CIPHERTEXT c;if(sm2_do_encrypt_fixlen(key,in,inlen,point_size,&c)!=1)return -1;memcpy(out,&c.point,64);memcpy(out+64,c.hash,32);memcpy(out+96,c.ciphertext,inlen);*outlen=inlen+96;return 1;}
int sm2_encrypt_init(SM2_ENC_CTX *ctx){if(!ctx)return -1;memset(ctx,0,sizeof(*ctx));return 1;}int sm2_encrypt_update(SM2_ENC_CTX *ctx,const uint8_t *in,size_t n){if(!ctx||(!in&&n)||n>255-ctx->buf_size)return -1;if(n)memcpy(ctx->buf+ctx->buf_size,in,n);ctx->buf_size+=n;return 1;}int sm2_encrypt_finish(SM2_ENC_CTX *ctx,const SM2_KEY *key,uint8_t *out,size_t *outlen){int r;if(!ctx)return -1;r=sm2_encrypt_to_der(key,ctx->buf,ctx->buf_size,out,outlen);if(r==1)ctx->buf_size=0;return r;}int sm2_encrypt_reset(SM2_ENC_CTX *ctx){if(!ctx)return -1;gm7_cleanse(ctx,sizeof(*ctx));return 1;}
int sm2_decrypt_init(SM2_DEC_CTX *ctx){if(!ctx)return -1;memset(ctx,0,sizeof(*ctx));return 1;}int sm2_decrypt_update(SM2_DEC_CTX *ctx,const uint8_t *in,size_t n){if(!ctx||(!in&&n)||n>sizeof(ctx->buf)-ctx->buf_size)return -1;if(n)memcpy(ctx->buf+ctx->buf_size,in,n);ctx->buf_size+=n;return 1;}int sm2_decrypt_finish(SM2_DEC_CTX *ctx,const SM2_KEY *key,uint8_t *out,size_t *outlen){int r;if(!ctx)return -1;r=sm2_decrypt_from_der(key,ctx->buf,ctx->buf_size,out,outlen);if(r==1)ctx->buf_size=0;return r;}int sm2_decrypt_reset(SM2_DEC_CTX *ctx){if(!ctx)return -1;gm7_cleanse(ctx,sizeof(*ctx));return 1;}
