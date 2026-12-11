#include <gmssl/sm4.h>
#include "gm7_internal.h"
#include <lifox_security.h>

static void inc32(uint8_t x[16])
{
	int i;for(i=15;i>=12;i--){x[i]=(uint8_t)(x[i]+1);if(x[i])break;}
}
static int gcm_params(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *in,size_t inlen,const uint8_t *tag,size_t taglen,uint8_t *out)
{
	if(!key||!iv||(!aad&&aadlen)||(!in&&inlen)||!tag||!out)return 0;
	if(ivlen<SM4_GCM_MIN_IV_SIZE||ivlen>SM4_GCM_MAX_IV_SIZE)return 0;
	if(aadlen>SM4_GCM_MAX_AAD_SIZE||aadlen>UINT64_MAX/8)return 0;
	if(inlen>SM4_GCM_MAX_PLAINTEXT_SIZE||inlen>UINT64_MAX/8)return 0;
	return taglen>=SM4_GCM_MIN_TAG_SIZE&&taglen<=SM4_GCM_MAX_TAG_SIZE;
}
static void gcm_j0(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,uint8_t h[16],uint8_t j0[16])
{
	memset(h,0,16);sm4_encrypt(key,h,h);
	if(ivlen==12){memcpy(j0,iv,12);memset(j0+12,0,3);j0[15]=1;}
	else ghash(h,NULL,0,iv,ivlen,j0);
}

int sm4_gcm_encrypt(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *in,size_t inlen,uint8_t *out,size_t taglen,uint8_t *tag)
{
	uint8_t h[16],j0[16],s[16],t[16];int i;
	if(!gcm_params(key,iv,ivlen,aad,aadlen,in,inlen,tag,taglen,out))return -1;
	gcm_j0(key,iv,ivlen,h,j0);sm4_encrypt(key,j0,t);inc32(j0);sm4_ctr32_encrypt(key,j0,in,inlen,out);
	ghash(h,aad,aadlen,out,inlen,s);for(i=0;i<(int)taglen;i++)tag[i]=(uint8_t)(t[i]^s[i]);
	gm7_cleanse(h,16);gm7_cleanse(j0,16);gm7_cleanse(s,16);gm7_cleanse(t,16);return 1;
}
int sm4_gcm_decrypt(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *in,size_t inlen,const uint8_t *tag,size_t taglen,uint8_t *out)
{
	uint8_t h[16],j0[16],s[16],t[16];int ok;
	if(!gcm_params(key,iv,ivlen,aad,aadlen,in,inlen,tag,taglen,out))return -1;
	gcm_j0(key,iv,ivlen,h,j0);ghash(h,aad,aadlen,in,inlen,s);sm4_encrypt(key,j0,t);
	{int i;for(i=0;i<(int)taglen;i++)s[i]^=t[i];}
	ok=gm7_secure_equal(s,tag,taglen);
	if(ok){inc32(j0);sm4_ctr32_encrypt(key,j0,in,inlen,out);}else gm7_cleanse(out,inlen);
	gm7_cleanse(h,16);gm7_cleanse(j0,16);gm7_cleanse(s,16);gm7_cleanse(t,16);return ok?1:-1;
}

int sm4_gcm_encrypt_init(SM4_GCM_CTX *ctx,const uint8_t *key,size_t keylen,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,size_t taglen)
{
	uint8_t h[16]={0},j0[16];
	if(!ctx||!key||keylen!=16||!iv||(!aad&&aadlen))return -1;
	if(ivlen<SM4_GCM_MIN_IV_SIZE||ivlen>SM4_GCM_MAX_IV_SIZE||aadlen>SM4_GCM_MAX_AAD_SIZE||aadlen>UINT64_MAX/8)return -1;
	if(taglen<SM4_GCM_MIN_TAG_SIZE||taglen>SM4_GCM_MAX_TAG_SIZE)return -1;
	memset(ctx,0,sizeof(*ctx));if(sm4_ctr32_encrypt_init(&ctx->enc_ctx,key,h)!=1)return -1;
	sm4_encrypt(&ctx->enc_ctx.sm4_key,h,h);ghash_init(&ctx->mac_ctx,h,aad,aadlen);
	if(ivlen==12){memcpy(j0,iv,12);memset(j0+12,0,3);j0[15]=1;}else ghash(h,NULL,0,iv,ivlen,j0);
	sm4_encrypt(&ctx->enc_ctx.sm4_key,j0,ctx->Y);inc32(j0);memcpy(ctx->enc_ctx.ctr,j0,16);ctx->taglen=taglen;
	gm7_cleanse(h,16);gm7_cleanse(j0,16);return 1;
}
int sm4_gcm_decrypt_init(SM4_GCM_CTX *ctx,const uint8_t *key,size_t keylen,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,size_t taglen)
{return sm4_gcm_encrypt_init(ctx,key,keylen,iv,ivlen,aad,aadlen,taglen);}

int sm4_gcm_encrypt_update(SM4_GCM_CTX *ctx,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{
	if(!outlen)return -1;
	*outlen=0;
	if(!ctx||(!in&&inlen)||!out||ctx->taglen<SM4_GCM_MIN_TAG_SIZE||ctx->taglen>SM4_GCM_MAX_TAG_SIZE)return -1;
	if(!inlen)return 1;
	if(ctx->encedlen>SM4_GCM_MAX_PLAINTEXT_SIZE||inlen>SM4_GCM_MAX_PLAINTEXT_SIZE-ctx->encedlen)return -1;
	if(sm4_ctr32_encrypt_update(&ctx->enc_ctx,in,inlen,out,outlen)!=1)return -1;
	ghash_update(&ctx->mac_ctx,out,*outlen);ctx->encedlen+=inlen;return 1;
}
int sm4_gcm_encrypt_finish(SM4_GCM_CTX *ctx,uint8_t *out,size_t *outlen)
{
	uint8_t mac[16];size_t n=0,i,taglen;
	if(!outlen)return -1;
	*outlen=0;
	if(!ctx||!out||ctx->taglen<SM4_GCM_MIN_TAG_SIZE||ctx->taglen>SM4_GCM_MAX_TAG_SIZE)return -1;
	taglen=ctx->taglen;if(sm4_ctr32_encrypt_finish(&ctx->enc_ctx,out,&n)!=1)return -1;
	ghash_update(&ctx->mac_ctx,out,n);ghash_finish(&ctx->mac_ctx,mac);for(i=0;i<taglen;i++)out[n+i]=(uint8_t)(mac[i]^ctx->Y[i]);
	*outlen=n+taglen;gm7_cleanse(mac,16);gm7_cleanse(ctx,sizeof(*ctx));return 1;
}
static int gcm_absorb_cipher(SM4_GCM_CTX *ctx,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{
	ghash_update(&ctx->mac_ctx,in,inlen);return sm4_ctr32_encrypt_update(&ctx->enc_ctx,in,inlen,out,outlen);
}
int sm4_gcm_decrypt_update(SM4_GCM_CTX *ctx,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{
	size_t take_total,old_take,new_take,n,remain_old;
	if(!outlen)return -1;
	*outlen=0;
	if(!ctx||(!in&&inlen)||!out||ctx->taglen<SM4_GCM_MIN_TAG_SIZE||ctx->taglen>SM4_GCM_MAX_TAG_SIZE||ctx->maclen>ctx->taglen)return -1;
	if(!inlen)return 1;
	if(inlen<=ctx->taglen-ctx->maclen){memcpy(ctx->mac+ctx->maclen,in,inlen);ctx->maclen+=inlen;return 1;}
	take_total=inlen-(ctx->taglen-ctx->maclen);
	if(ctx->encedlen>SM4_GCM_MAX_PLAINTEXT_SIZE||take_total>SM4_GCM_MAX_PLAINTEXT_SIZE-ctx->encedlen)return -1;
	old_take=take_total<ctx->maclen?take_total:ctx->maclen;
	if(old_take){if(gcm_absorb_cipher(ctx,ctx->mac,old_take,out,&n)!=1)return -1;*outlen+=n;out+=n;}
	remain_old=ctx->maclen-old_take;memmove(ctx->mac,ctx->mac+old_take,remain_old);
	new_take=take_total-old_take;
	if(new_take){if(gcm_absorb_cipher(ctx,in,new_take,out,&n)!=1)return -1;*outlen+=n;in+=new_take;inlen-=new_take;}
	memcpy(ctx->mac+remain_old,in,inlen);ctx->maclen=remain_old+inlen;ctx->encedlen+=take_total;return 1;
}
int sm4_gcm_decrypt_finish(SM4_GCM_CTX *ctx,uint8_t *out,size_t *outlen)
{
	uint8_t mac[16];size_t n=0,i,taglen;int ok;
	if(!outlen)return -1;
	*outlen=0;
	if(!ctx||!out||ctx->taglen<SM4_GCM_MIN_TAG_SIZE||ctx->taglen>SM4_GCM_MAX_TAG_SIZE||ctx->maclen!=ctx->taglen)return -1;
	taglen=ctx->taglen;if(sm4_ctr32_encrypt_finish(&ctx->enc_ctx,out,&n)!=1)return -1;
	ghash_finish(&ctx->mac_ctx,mac);for(i=0;i<taglen;i++)mac[i]^=ctx->Y[i];ok=gm7_secure_equal(mac,ctx->mac,taglen);
	if(!ok){gm7_cleanse(out,n);gm7_cleanse(mac,16);gm7_cleanse(ctx,sizeof(*ctx));return -1;}
	*outlen=n;gm7_cleanse(mac,16);gm7_cleanse(ctx,sizeof(*ctx));return 1;
}

static void store_len(uint8_t *out,size_t n,uint64_t v)
{while(n--){out[n]=(uint8_t)v;v>>=8;}}
static void mac_block(const SM4_KEY *key,uint8_t x[16],const uint8_t b[16])
{int i;for(i=0;i<16;i++)x[i]^=b[i];sm4_encrypt(key,x,x);}
static void ccm_mac(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *msg,size_t msglen,size_t taglen,uint8_t mac[16],uint8_t s0[16])
{
	uint8_t x[16]={0},b[16]={0},ctr[16]={0};size_t q=15-ivlen,off;
	b[0]=(uint8_t)((aadlen?0x40:0)|(((taglen-2)/2)<<3)|(q-1));memcpy(b+1,iv,ivlen);store_len(b+1+ivlen,q,msglen);mac_block(key,x,b);
	if(aadlen){
		size_t prefix;memset(b,0,16);
		if(aadlen<0xff00){store_len(b,2,aadlen);prefix=2;}else if(aadlen<=UINT32_MAX){b[0]=0xff;b[1]=0xfe;store_len(b+2,4,aadlen);prefix=6;}else{b[0]=0xff;b[1]=0xff;store_len(b+2,8,aadlen);prefix=10;}
		off=prefix;while(aadlen){size_t take=16-off;if(take>aadlen)take=aadlen;memcpy(b+off,aad,take);aad+=take;aadlen-=take;off+=take;if(off==16){mac_block(key,x,b);off=0;memset(b,0,16);}}
		if(off)mac_block(key,x,b);
	}
	while(msglen>=16){mac_block(key,x,msg);msg+=16;msglen-=16;}
	if(msglen){memset(b,0,16);memcpy(b,msg,msglen);mac_block(key,x,b);}
	ctr[0]=(uint8_t)(q-1);memcpy(ctr+1,iv,ivlen);sm4_encrypt(key,ctr,s0);memcpy(mac,x,16);gm7_cleanse(x,16);gm7_cleanse(b,16);
}
static void ccm_ctr(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *in,size_t inlen,uint8_t *out)
{
	uint8_t ctr[16]={0},stream[16];size_t q=15-ivlen;ctr[0]=(uint8_t)(q-1);memcpy(ctr+1,iv,ivlen);ctr[15]=1;
	while(inlen){size_t i,n=inlen<16?inlen:16;sm4_encrypt(key,ctr,stream);for(i=0;i<n;i++)out[i]=(uint8_t)(in[i]^stream[i]);for(i=15;i>=16-q;i--){ctr[i]=(uint8_t)(ctr[i]+1);if(ctr[i])break;}in+=n;out+=n;inlen-=n;}
	gm7_cleanse(ctr,16);gm7_cleanse(stream,16);
}
static int ccm_args(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *in,size_t inlen,const uint8_t *tag,size_t taglen,uint8_t *out)
{
	size_t q;if(!key||!iv||(!aad&&aadlen)||(!in&&inlen)||!tag||!out)return 0;
	if(ivlen<7||ivlen>13||taglen<4||taglen>16||(taglen&1))return 0;
	q=15-ivlen;
	return q>=8||inlen<((uint64_t)1<<(q*8));
}
int sm4_ccm_encrypt(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *in,size_t inlen,uint8_t *out,size_t taglen,uint8_t *tag)
{
	uint8_t mac[16],s0[16];size_t i;if(!ccm_args(key,iv,ivlen,aad,aadlen,in,inlen,tag,taglen,out))return -1;
	ccm_mac(key,iv,ivlen,aad,aadlen,in,inlen,taglen,mac,s0);ccm_ctr(key,iv,ivlen,in,inlen,out);for(i=0;i<taglen;i++)tag[i]=(uint8_t)(mac[i]^s0[i]);gm7_cleanse(mac,16);gm7_cleanse(s0,16);return 1;
}
int sm4_ccm_decrypt(const SM4_KEY *key,const uint8_t *iv,size_t ivlen,const uint8_t *aad,size_t aadlen,const uint8_t *in,size_t inlen,const uint8_t *tag,size_t taglen,uint8_t *out)
{
	uint8_t mac[16],s0[16],*tmp;size_t i;int ok;if(!ccm_args(key,iv,ivlen,aad,aadlen,in,inlen,tag,taglen,out))return -1;
	tmp=(uint8_t *)lifox_alloc(inlen?inlen:1);if(!tmp)return -1;ccm_ctr(key,iv,ivlen,in,inlen,tmp);ccm_mac(key,iv,ivlen,aad,aadlen,tmp,inlen,taglen,mac,s0);
	for(i=0;i<taglen;i++)mac[i]^=s0[i];
	ok=gm7_secure_equal(mac,tag,taglen);if(ok&&inlen)memcpy(out,tmp,inlen);else if(!ok)gm7_cleanse(out,inlen);
	gm7_cleanse(tmp,inlen);lifox_free(tmp);gm7_cleanse(mac,16);gm7_cleanse(s0,16);return ok?1:-1;
}
