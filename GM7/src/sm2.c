#include <gmssl/sm2.h>
#include <gmssl/sm3.h>
#include "sm2_core.h"
#include "gm7_internal.h"

static void get_pub(const SM2_KEY *k,GM7_POINT *p){memcpy(p,&k->public_key,sizeof(*p));}
static void set_pub(SM2_KEY *k,const GM7_POINT *p){memcpy(&k->public_key,p,sizeof(*p));}
static void get_d(const SM2_KEY *k,GM7_F d){memcpy(d,k->private_key,32);}
static int valid_private(const GM7_MOD *n,const GM7_F d){return !gm7_f_is_zero(d)&&gm7_f_cmp(d,n->n)<0;}
int sm2_key_generate(SM2_KEY *key)
{
	GM7_MOD p,n;GM7_F d;GM7_POINT g,q;int ret=-1;if(!key)return -1;gm7_sm2_mods(&p,&n);gm7_point_generator(&p,&g);
	for(;;){if(gm7_random_scalar(&n,d)!=1)goto end;gm7_point_mul(&p,&q,d,&g);if(!gm7_point_valid(&p,&q))goto end;
		{GM7_F dp1;gm7_mod_add(&n,dp1,d,(GM7_F){1});if(gm7_f_is_zero(dp1))continue;}break;}
	memset(key,0,sizeof(*key));memcpy(key->private_key,d,32);set_pub(key,&q);ret=1;end:gm7_cleanse(d,32);gm7_cleanse(&q,sizeof(q));return ret;
}
int sm2_key_set_private_key(SM2_KEY *key,const sm2_z256_t private_key)
{
	GM7_MOD p,n;GM7_F d,dp1;GM7_POINT g,q;int ret=-1;
	if(!key||!private_key)return -1;
	gm7_sm2_mods(&p,&n);memcpy(d,private_key,32);
	if(!valid_private(&n,d))goto end;
	gm7_mod_add(&n,dp1,d,(GM7_F){1});if(gm7_f_is_zero(dp1))goto end;
	gm7_point_generator(&p,&g);gm7_point_mul(&p,&q,d,&g);
	if(!gm7_point_valid(&p,&q))goto end;
	memset(key,0,sizeof(*key));memcpy(key->private_key,d,32);set_pub(key,&q);ret=1;
end:
	gm7_cleanse(d,sizeof(d));gm7_cleanse(dp1,sizeof(dp1));gm7_cleanse(&q,sizeof(q));return ret;
}
int sm2_key_set_public_key(SM2_KEY *key,const SM2_Z256_POINT *public_key)
{
	GM7_MOD p,n;GM7_POINT q;if(!key||!public_key)return -1;gm7_sm2_mods(&p,&n);memcpy(&q,public_key,96);if(!gm7_point_valid(&p,&q))return -1;memset(key,0,sizeof(*key));set_pub(key,&q);return 1;
}
int sm2_public_key_equ(const SM2_KEY *a,const SM2_KEY *b)
{GM7_MOD p,n;uint8_t x[65],y[65];GM7_POINT pa,pb;if(!a||!b)return 0;gm7_sm2_mods(&p,&n);get_pub(a,&pa);get_pub(b,&pb);if(gm7_point_to_octets(&p,&pa,x,0)!=65||gm7_point_to_octets(&p,&pb,y,0)!=65)return 0;return gm7_secure_equal(x,y,65);}
int sm2_public_key_to_octets(const SM2_KEY *key,uint8_t out[65])
{GM7_MOD p,n;GM7_POINT q;if(!key||!out)return -1;gm7_sm2_mods(&p,&n);get_pub(key,&q);return gm7_point_to_octets(&p,&q,out,0)==65?1:-1;}
int sm2_public_key_to_compressed_octets(const SM2_KEY *key,uint8_t out[33])
{GM7_MOD p,n;GM7_POINT q;if(!key||!out)return -1;gm7_sm2_mods(&p,&n);get_pub(key,&q);return gm7_point_to_octets(&p,&q,out,1)==33?1:-1;}
int sm2_public_key_from_octets(SM2_KEY *key,const uint8_t *in,size_t inlen)
{
	SM2_Z256_POINT q;
	if(!key||!in)return -1;
	if(sm2_z256_point_from_octets(&q,in,inlen)!=1)return -1;
	memset(key,0,sizeof(*key));memcpy(&key->public_key,&q,sizeof(q));return 1;
}

int sm2_compute_z(uint8_t z[32],const SM2_Z256_POINT *pub,const char *id,size_t idlen)
{
	static const uint8_t curve[192]={
	0xFF,0xFF,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC,
	0x28,0xE9,0xFA,0x9E,0x9D,0x9F,0x5E,0x34,0x4D,0x5A,0x9E,0x4B,0xCF,0x65,0x09,0xA7,0xF3,0x97,0x89,0xF5,0x15,0xAB,0x8F,0x92,0xDD,0xBC,0xBD,0x41,0x4D,0x94,0x0E,0x93,
	0x32,0xC4,0xAE,0x2C,0x1F,0x19,0x81,0x19,0x5F,0x99,0x04,0x46,0x6A,0x39,0xC9,0x94,0x8F,0xE3,0x0B,0xBF,0xF2,0x66,0x0B,0xE1,0x71,0x5A,0x45,0x89,0x33,0x4C,0x74,0xC7,
	0xBC,0x37,0x36,0xA2,0xF4,0xF6,0x77,0x9C,0x59,0xBD,0xCE,0xE3,0x6B,0x69,0x21,0x53,0xD0,0xA9,0x87,0x7C,0xC6,0x2A,0x47,0x40,0x02,0xDF,0x32,0xE5,0x21,0x39,0xF0,0xA0};
	SM3_CTX c;uint8_t bits[2],oct[65];GM7_MOD p,n;GM7_POINT q;if(!z||!pub||!id||idlen>SM2_MAX_ID_LENGTH)return -1;
	gm7_sm2_mods(&p,&n);memcpy(&q,pub,96);if(gm7_point_to_octets(&p,&q,oct,0)!=65)return -1;bits[0]=(uint8_t)(idlen>>5);bits[1]=(uint8_t)(idlen<<3);sm3_init(&c);sm3_update(&c,bits,2);sm3_update(&c,(const uint8_t*)id,idlen);sm3_update(&c,curve,192);sm3_update(&c,oct+1,64);sm3_finish(&c,z);return 1;
}
static void reduce_n(const GM7_MOD *n,GM7_F x){if(gm7_f_cmp(x,n->n)>=0)gm7_mod_sub(n,x,x,n->n);}
int sm2_do_sign(const SM2_KEY *key,const uint8_t dgst[32],SM2_SIGNATURE *sig)
{
	GM7_MOD p,n;GM7_F d,e,k,r,s,t,di,dm,km,rm,sm,x;GM7_POINT g,q;int tries,ret=-1;if(!key||!dgst||!sig)return -1;gm7_sm2_mods(&p,&n);get_d(key,d);if(!valid_private(&n,d))goto end;gm7_point_generator(&p,&g);
	gm7_mod_add(&n,t,d,(GM7_F){1});if(gm7_f_is_zero(t))goto end;gm7_mod_to(&n,dm,t);gm7_mod_inv(&n,di,dm);gm7_f_from_bytes(e,dgst);reduce_n(&n,e);
	for(tries=0;tries<128;tries++){
		if(gm7_random_scalar(&n,k)!=1)goto end;
		gm7_point_mul(&p,&q,k,&g);if(gm7_point_get_xy(&p,&q,x,NULL)!=1)goto end;reduce_n(&n,x);gm7_mod_add(&n,r,e,x);gm7_mod_add(&n,t,r,k);
		if(gm7_f_is_zero(r)||gm7_f_is_zero(t))continue;
		gm7_mod_to(&n,rm,r);gm7_mod_to(&n,dm,d);gm7_mod_mul(&n,rm,rm,dm);gm7_mod_from(&n,t,rm);gm7_mod_sub(&n,t,k,t);gm7_mod_to(&n,km,t);gm7_mod_mul(&n,sm,di,km);gm7_mod_from(&n,s,sm);if(gm7_f_is_zero(s))continue;
		gm7_f_to_bytes(sig->r,r);gm7_f_to_bytes(sig->s,s);ret=1;break;
	}
end:gm7_cleanse(d,32);gm7_cleanse(k,32);gm7_cleanse(di,32);gm7_cleanse(&q,sizeof(q));return ret;
}
int sm2_do_verify(const SM2_KEY *key,const uint8_t dgst[32],const SM2_SIGNATURE *sig)
{
	GM7_MOD p,n;GM7_F r,s,e,t,x;GM7_POINT g,pub,a,b,sum;if(!key||!dgst||!sig)return -1;gm7_sm2_mods(&p,&n);gm7_f_from_bytes(r,sig->r);gm7_f_from_bytes(s,sig->s);if(gm7_f_is_zero(r)||gm7_f_is_zero(s)||gm7_f_cmp(r,n.n)>=0||gm7_f_cmp(s,n.n)>=0)return -1;
	gm7_mod_add(&n,t,r,s);if(gm7_f_is_zero(t))return -1;get_pub(key,&pub);if(!gm7_point_valid(&p,&pub))return -1;gm7_point_generator(&p,&g);gm7_point_mul(&p,&a,s,&g);gm7_point_mul(&p,&b,t,&pub);gm7_point_add(&p,&sum,&a,&b);if(gm7_point_get_xy(&p,&sum,x,NULL)!=1)return -1;
	reduce_n(&n,x);gm7_f_from_bytes(e,dgst);reduce_n(&n,e);gm7_mod_add(&n,e,e,x);return gm7_f_cmp(e,r)==0?1:-1;
}

/* Strict DER helpers: canonical lengths, positive minimally encoded integers. */
typedef struct{uint8_t *p;size_t len;int write;} W;
static void wb(W *w,uint8_t b){if(w->write)*w->p++=b;w->len++;}
static void ws(W *w,const uint8_t *p,size_t n){if(w->write&&n)memcpy(w->p,p,n);if(w->write)w->p+=n;w->len+=n;}
static void wh(W *w,uint8_t tag,size_t n){wb(w,tag);if(n<128)wb(w,(uint8_t)n);else if(n<=255){wb(w,0x81);wb(w,(uint8_t)n);}else{wb(w,0x82);wb(w,(uint8_t)(n>>8));wb(w,(uint8_t)n);}}
static void wint(W *w,const uint8_t x[32]){size_t off=0,n;while(off<31&&!x[off])off++;n=32-off;wh(w,2,n+((x[off]&0x80)?1:0));if(x[off]&0x80)wb(w,0);ws(w,x+off,n);}
static int init_w(W *w,uint8_t **out){w->len=0;w->write=out&&*out;w->p=w->write?*out:NULL;return 1;}
static int done_w(W *w,uint8_t **out,size_t *outlen){if(out&&w->write)*out+=w->len;*outlen=w->len;return 1;}
int sm2_signature_to_der(const SM2_SIGNATURE *sig,uint8_t **out,size_t *outlen)
{W s,w;if(!sig||!outlen)return -1;init_w(&s,NULL);wint(&s,sig->r);wint(&s,sig->s);init_w(&w,out);wh(&w,0x30,s.len);wint(&w,sig->r);wint(&w,sig->s);return done_w(&w,out,outlen);}
static int tlv(const uint8_t **p,size_t *left,uint8_t tag,const uint8_t **v,size_t *n)
{size_t l,i;if(*left<2||(*p)[0]!=tag)return -1;*p+=1;*left-=1;l=(*p)[0];*p+=1;*left-=1;if(l&128){i=l&127;if(i==0||i>2||*left<i)return -1;if((*p)[0]==0)return -1;l=0;while(i--){l=(l<<8)|**p;*p+=1;*left-=1;}if(l<128)return -1;}if(*left<l)return -1;*v=*p;*n=l;*p+=l;*left-=l;return 1;}
static int der_int_bytes(const uint8_t **p,size_t *left,uint8_t out[32])
{const uint8_t *v;size_t n;if(tlv(p,left,2,&v,&n)!=1||!n||n>33||(v[0]&0x80)||(n>1&&v[0]==0&&!(v[1]&0x80)))return -1;if(n==33){if(v[0]!=0)return -1;v++;n--;}memset(out,0,32);memcpy(out+32-n,v,n);return 1;}
int sm2_signature_from_der(SM2_SIGNATURE *sig,const uint8_t **in,size_t *inlen)
{const uint8_t *p,*v,*d;size_t left,n,dl;if(!sig||!in||!*in||!inlen)return -1;p=*in;left=*inlen;if(tlv(&p,&left,0x30,&v,&n)!=1)return -1;d=v;dl=n;if(der_int_bytes(&d,&dl,sig->r)!=1||der_int_bytes(&d,&dl,sig->s)!=1||dl)return -1;*in=p;*inlen=left;return 1;}
int sm2_sign(const SM2_KEY *key,const uint8_t dgst[32],uint8_t *sigbuf,size_t *siglen)
{SM2_SIGNATURE s;if(!key||!dgst||!sigbuf||!siglen)return -1;if(sm2_do_sign(key,dgst,&s)!=1)return -1;return sm2_signature_to_der(&s,&sigbuf,siglen);}
int sm2_verify(const SM2_KEY *key,const uint8_t dgst[32],const uint8_t *sigbuf,size_t siglen)
{SM2_SIGNATURE s;if(!key||!dgst||!sigbuf||!siglen)return -1;if(sm2_signature_from_der(&s,&sigbuf,&siglen)!=1||siglen)return -1;return sm2_do_verify(key,dgst,&s);}
int sm2_sign_fixlen(const SM2_KEY *key,const uint8_t dgst[32],size_t siglen,uint8_t *sig)
{int i,ret=-1;uint8_t b[72];size_t n;if(!key||!dgst||!sig||(siglen!=70&&siglen!=71&&siglen!=72))return -1;for(i=0;i<256;i++){if(sm2_sign(key,dgst,b,&n)!=1)goto end;if(n==siglen){memcpy(sig,b,n);ret=1;goto end;}}end:gm7_cleanse(b,sizeof(b));return ret;}

int sm2_kdf(const uint8_t *in,size_t inlen,size_t outlen,uint8_t *out)
{uint32_t ct=1;uint8_t b[4],d[32];size_t n;if((!in&&inlen)||(!out&&outlen))return -1;if(outlen&&(outlen-1)/32>=UINT32_MAX)return -1;while(outlen){SM3_CTX c;gm7_store_be32(b,ct++);sm3_init(&c);sm3_update(&c,in,inlen);sm3_update(&c,b,4);sm3_finish(&c,d);n=outlen<32?outlen:32;memcpy(out,d,n);out+=n;outlen-=n;}gm7_cleanse(d,32);return 1;}
static int all_zero(const uint8_t *p,size_t n){uint8_t x=0;size_t i;for(i=0;i<n;i++)x|=p[i];return x==0;}
int sm2_do_encrypt(const SM2_KEY *key,const uint8_t *in,size_t inlen,SM2_CIPHERTEXT *out)
{
	GM7_MOD p,n;GM7_F k;GM7_POINT g,pub,c1,c2;uint8_t oct[65],xy[64],t[255];SM3_CTX h;int tries,ret=-1;if(!key||!in||!out||inlen<1||inlen>255)return -1;gm7_sm2_mods(&p,&n);get_pub(key,&pub);if(!gm7_point_valid(&p,&pub))return -1;gm7_point_generator(&p,&g);
	for(tries=0;tries<128;tries++){
		if(gm7_random_scalar(&n,k)!=1)goto end;
		gm7_point_mul(&p,&c1,k,&g);gm7_point_mul(&p,&c2,k,&pub);if(gm7_point_to_octets(&p,&c1,oct,0)!=65)goto end;
		{GM7_F x,y;gm7_point_get_xy(&p,&c2,x,y);gm7_f_to_bytes(xy,x);gm7_f_to_bytes(xy+32,y);}if(sm2_kdf(xy,64,inlen,t)!=1)goto end;if(all_zero(t,inlen))continue;
		memcpy(&out->point,oct+1,64);{size_t i;for(i=0;i<inlen;i++)out->ciphertext[i]=(uint8_t)(in[i]^t[i]);}out->ciphertext_size=(uint8_t)inlen;
		sm3_init(&h);sm3_update(&h,xy,32);sm3_update(&h,in,inlen);sm3_update(&h,xy+32,32);sm3_finish(&h,out->hash);ret=1;break;
	}
end:gm7_cleanse(k,32);gm7_cleanse(xy,64);gm7_cleanse(t,sizeof(t));gm7_cleanse(&c2,sizeof(c2));return ret;
}
int sm2_do_decrypt(const SM2_KEY *key,const SM2_CIPHERTEXT *in,uint8_t *out,size_t *outlen)
{
	GM7_MOD p,n;GM7_F d,x,y;GM7_POINT c1;uint8_t raw[65],xy[64],plain[255],t[255],hash[32];SM3_CTX h;size_t len;int ret=-1;if(!outlen)return -1;*outlen=0;if(!key||!in||!out)return -1;len=in->ciphertext_size;if(len<1||len>255)return -1;gm7_sm2_mods(&p,&n);raw[0]=4;memcpy(raw+1,&in->point,64);if(gm7_point_from_octets(&p,&c1,raw,65)!=1)return -1;get_d(key,d);if(!valid_private(&n,d))goto end;gm7_point_mul(&p,&c1,d,&c1);if(gm7_point_get_xy(&p,&c1,x,y)!=1)goto end;gm7_f_to_bytes(xy,x);gm7_f_to_bytes(xy+32,y);if(sm2_kdf(xy,64,len,t)!=1)goto end;if(all_zero(t,len))goto end;{size_t i;for(i=0;i<len;i++)plain[i]=(uint8_t)(in->ciphertext[i]^t[i]);}sm3_init(&h);sm3_update(&h,xy,32);sm3_update(&h,plain,len);sm3_update(&h,xy+32,32);sm3_finish(&h,hash);if(!gm7_secure_equal(hash,in->hash,32))goto end;memcpy(out,plain,len);*outlen=len;ret=1;
end:gm7_cleanse(d,32);gm7_cleanse(xy,64);gm7_cleanse(plain,sizeof(plain));gm7_cleanse(t,sizeof(t));return ret;
}
int sm2_encrypt(const SM2_KEY *key,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{SM2_CIPHERTEXT c;if(!outlen)return -1;*outlen=0;if(!out)return -1;if(sm2_do_encrypt(key,in,inlen,&c)!=1)return -1;memcpy(out,&c.point,64);memcpy(out+64,c.hash,32);memcpy(out+96,c.ciphertext,inlen);*outlen=96+inlen;return 1;}
int sm2_decrypt(const SM2_KEY *key,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{SM2_CIPHERTEXT c;if(!in||inlen<97||inlen>351)return -1;memcpy(&c.point,in,64);memcpy(c.hash,in+64,32);c.ciphertext_size=(uint8_t)(inlen-96);memcpy(c.ciphertext,in+96,inlen-96);return sm2_do_decrypt(key,&c,out,outlen);}

static void cipher_body(W *w,const SM2_CIPHERTEXT *c){wint(w,c->point.x);wint(w,c->point.y);wh(w,4,32);ws(w,c->hash,32);wh(w,4,c->ciphertext_size);ws(w,c->ciphertext,c->ciphertext_size);}
int sm2_ciphertext_to_der(const SM2_CIPHERTEXT *c,uint8_t **out,size_t *outlen)
{W s,w;if(!c||!outlen||c->ciphertext_size<1)return -1;init_w(&s,NULL);cipher_body(&s,c);init_w(&w,out);wh(&w,0x30,s.len);cipher_body(&w,c);return done_w(&w,out,outlen);}
int sm2_ciphertext_from_der(SM2_CIPHERTEXT *c,const uint8_t **in,size_t *inlen)
{const uint8_t *p,*v,*d,*h,*ct;size_t left,n,dl,hn,cn;if(!c||!in||!*in||!inlen)return -1;p=*in;left=*inlen;if(tlv(&p,&left,0x30,&v,&n)!=1)return -1;d=v;dl=n;if(der_int_bytes(&d,&dl,c->point.x)!=1||der_int_bytes(&d,&dl,c->point.y)!=1||tlv(&d,&dl,4,&h,&hn)!=1||hn!=32||tlv(&d,&dl,4,&ct,&cn)!=1||cn<1||cn>255||dl)return -1;memcpy(c->hash,h,32);memcpy(c->ciphertext,ct,cn);c->ciphertext_size=(uint8_t)cn;*in=p;*inlen=left;return 1;}
int sm2_encrypt_to_der(const SM2_KEY *key,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{SM2_CIPHERTEXT c;if(sm2_do_encrypt(key,in,inlen,&c)!=1)return -1;return sm2_ciphertext_to_der(&c,&out,outlen);}
int sm2_decrypt_from_der(const SM2_KEY *key,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{SM2_CIPHERTEXT c;if(sm2_ciphertext_from_der(&c,&in,&inlen)!=1||inlen)return -1;return sm2_do_decrypt(key,&c,out,outlen);}
int sm2_ciphertext_to_c1c2c3_der(const SM2_CIPHERTEXT *c,uint8_t *out,size_t *outlen)
{
	SM2_CIPHERTEXT t;uint8_t body[380];size_t n;W b,w;if(!c||!out||!outlen||c->ciphertext_size<1)return -1;
	{uint8_t buf[384];size_t len=0;const uint8_t *p;uint8_t *bp=buf;if(sm2_ciphertext_to_der(c,&bp,&len)!=1)return -1;p=buf;n=len;if(sm2_ciphertext_from_der(&t,&p,&n)!=1)return -1;}
	n=t.ciphertext_size;b.p=body;b.len=0;b.write=1;wint(&b,t.point.x);wint(&b,t.point.y);wh(&b,4,n);ws(&b,t.ciphertext,n);wh(&b,4,32);ws(&b,t.hash,32);
	w.p=out;w.len=0;w.write=1;wh(&w,0x30,b.len);ws(&w,body,b.len);*outlen=w.len;return 1;
}

int sm2_sign_init(SM2_SIGN_CTX *ctx,const SM2_KEY *key,const char *id,size_t idlen)
{uint8_t z[32];if(!ctx||!key)return -1;memset(ctx,0,sizeof(*ctx));ctx->key=*key;sm3_init(&ctx->sm3_ctx);if(id){if(!idlen||idlen>SM2_MAX_ID_LENGTH||sm2_compute_z(z,&key->public_key,id,idlen)!=1)return -1;sm3_update(&ctx->sm3_ctx,z,32);}ctx->saved_sm3_ctx=ctx->sm3_ctx;return sm2_fast_sign_compute_key(key,ctx->fast_sign_private);}
int sm2_sign_reset(SM2_SIGN_CTX *ctx){if(!ctx)return -1;ctx->sm3_ctx=ctx->saved_sm3_ctx;return 1;}
int sm2_sign_update(SM2_SIGN_CTX *ctx,const uint8_t *data,size_t datalen){if(!ctx||(!data&&datalen))return -1;if(datalen)sm3_update(&ctx->sm3_ctx,data,datalen);return 1;}
int sm2_sign_finish(SM2_SIGN_CTX *ctx,uint8_t *sig,size_t *siglen){uint8_t d[32];if(!ctx)return -1;sm3_finish(&ctx->sm3_ctx,d);return sm2_sign(&ctx->key,d,sig,siglen);}
int sm2_verify_init(SM2_VERIFY_CTX *ctx,const SM2_KEY *key,const char *id,size_t idlen){uint8_t z[32];if(!ctx||!key)return -1;memset(ctx,0,sizeof(*ctx));ctx->key=*key;sm3_init(&ctx->sm3_ctx);if(id){if(!idlen||idlen>SM2_MAX_ID_LENGTH||sm2_compute_z(z,&key->public_key,id,idlen)!=1)return -1;sm3_update(&ctx->sm3_ctx,z,32);}ctx->saved_sm3_ctx=ctx->sm3_ctx;return 1;}
int sm2_verify_update(SM2_VERIFY_CTX *ctx,const uint8_t *data,size_t datalen){if(!ctx||(!data&&datalen))return -1;if(datalen)sm3_update(&ctx->sm3_ctx,data,datalen);return 1;}
int sm2_verify_finish(SM2_VERIFY_CTX *ctx,const uint8_t *sig,size_t siglen){uint8_t d[32];if(!ctx)return -1;sm3_finish(&ctx->sm3_ctx,d);return sm2_verify(&ctx->key,d,sig,siglen);}
int sm2_verify_reset(SM2_VERIFY_CTX *ctx){if(!ctx)return -1;ctx->sm3_ctx=ctx->saved_sm3_ctx;return 1;}
int sm2_fast_sign_compute_key(const SM2_KEY *key,sm2_z256_t out)
{GM7_MOD p,n;GM7_F d,t;int ret=-1;if(!key||!out)return -1;memset(out,0,32);gm7_sm2_mods(&p,&n);get_d(key,d);if(!valid_private(&n,d))goto end;gm7_mod_add(&n,t,d,(GM7_F){1});if(gm7_f_is_zero(t))goto end;gm7_mod_to(&n,t,t);gm7_mod_inv(&n,t,t);gm7_mod_from(&n,t,t);memcpy(out,t,32);ret=1;end:gm7_cleanse(d,sizeof(d));gm7_cleanse(t,sizeof(t));return ret;}
