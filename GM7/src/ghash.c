#include <gmssl/ghash.h>
#include "gm7_internal.h"

static void ghash_block(GHASH_CTX *ctx,const uint8_t block[16])
{
	gf128_t v;gf128_from_bytes(v,block);gf128_add(ctx->X,ctx->X,v);gf128_mul(ctx->X,ctx->X,ctx->H);
}

void ghash_init(GHASH_CTX *ctx,const uint8_t h[16],const uint8_t *aad,size_t aadlen)
{
	if(!ctx||!h||(!aad&&aadlen))return;
	memset(ctx,0,sizeof(*ctx));gf128_from_bytes(ctx->H,h);ctx->aadlen=aadlen;
	while(aadlen>=16){ghash_block(ctx,aad);aad+=16;aadlen-=16;}
	if(aadlen){memset(ctx->block,0,16);memcpy(ctx->block,aad,aadlen);ghash_block(ctx,ctx->block);memset(ctx->block,0,16);}
}

void ghash_update(GHASH_CTX *ctx,const uint8_t *c,size_t clen)
{
	if(!ctx||(!c&&clen)||!clen)return;
	ctx->clen+=clen;
	if(ctx->num){
		size_t take=16-ctx->num;if(take>clen)take=clen;
		memcpy(ctx->block+ctx->num,c,take);ctx->num+=take;c+=take;clen-=take;
		if(ctx->num==16){ghash_block(ctx,ctx->block);ctx->num=0;}
		if(!clen)return;
	}
	while(clen>=16){ghash_block(ctx,c);c+=16;clen-=16;}
	if(clen)memcpy(ctx->block,c,clen);
	ctx->num=clen;
}

void ghash_finish(GHASH_CTX *ctx,uint8_t out[16])
{
	if(!ctx||!out)return;
	if(ctx->num){memset(ctx->block+ctx->num,0,16-ctx->num);ghash_block(ctx,ctx->block);ctx->num=0;}
	gm7_store_be64(ctx->block,(uint64_t)ctx->aadlen<<3);gm7_store_be64(ctx->block+8,(uint64_t)ctx->clen<<3);
	ghash_block(ctx,ctx->block);gf128_to_bytes(ctx->X,out);gm7_cleanse(ctx,sizeof(*ctx));
}

void ghash(const uint8_t h[16],const uint8_t *aad,size_t aadlen,const uint8_t *c,size_t clen,uint8_t out[16])
{
	GHASH_CTX ctx;if(!h||!out||(!aad&&aadlen)||(!c&&clen))return;
	ghash_init(&ctx,h,aad,aadlen);ghash_update(&ctx,c,clen);ghash_finish(&ctx,out);
}
