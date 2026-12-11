#include <gmssl/zuc.h>
#include "gm7_internal.h"

static const uint16_t zuc_d[16] = {
	0x44d7,0x26bc,0x626b,0x135e,0x5789,0x35e2,0x7135,0x09af,
	0x4d78,0x2f13,0x6bc4,0x1af1,0x5e26,0x3c4d,0x789a,0x47ac
};
static const uint8_t zuc_s0[256] = {
	0x3e,0x72,0x5b,0x47,0xca,0xe0,0x00,0x33,0x04,0xd1,0x54,0x98,0x09,0xb9,0x6d,0xcb,
	0x7b,0x1b,0xf9,0x32,0xaf,0x9d,0x6a,0xa5,0xb8,0x2d,0xfc,0x1d,0x08,0x53,0x03,0x90,
	0x4d,0x4e,0x84,0x99,0xe4,0xce,0xd9,0x91,0xdd,0xb6,0x85,0x48,0x8b,0x29,0x6e,0xac,
	0xcd,0xc1,0xf8,0x1e,0x73,0x43,0x69,0xc6,0xb5,0xbd,0xfd,0x39,0x63,0x20,0xd4,0x38,
	0x76,0x7d,0xb2,0xa7,0xcf,0xed,0x57,0xc5,0xf3,0x2c,0xbb,0x14,0x21,0x06,0x55,0x9b,
	0xe3,0xef,0x5e,0x31,0x4f,0x7f,0x5a,0xa4,0x0d,0x82,0x51,0x49,0x5f,0xba,0x58,0x1c,
	0x4a,0x16,0xd5,0x17,0xa8,0x92,0x24,0x1f,0x8c,0xff,0xd8,0xae,0x2e,0x01,0xd3,0xad,
	0x3b,0x4b,0xda,0x46,0xeb,0xc9,0xde,0x9a,0x8f,0x87,0xd7,0x3a,0x80,0x6f,0x2f,0xc8,
	0xb1,0xb4,0x37,0xf7,0x0a,0x22,0x13,0x28,0x7c,0xcc,0x3c,0x89,0xc7,0xc3,0x96,0x56,
	0x07,0xbf,0x7e,0xf0,0x0b,0x2b,0x97,0x52,0x35,0x41,0x79,0x61,0xa6,0x4c,0x10,0xfe,
	0xbc,0x26,0x95,0x88,0x8a,0xb0,0xa3,0xfb,0xc0,0x18,0x94,0xf2,0xe1,0xe5,0xe9,0x5d,
	0xd0,0xdc,0x11,0x66,0x64,0x5c,0xec,0x59,0x42,0x75,0x12,0xf5,0x74,0x9c,0xaa,0x23,
	0x0e,0x86,0xab,0xbe,0x2a,0x02,0xe7,0x67,0xe6,0x44,0xa2,0x6c,0xc2,0x93,0x9f,0xf1,
	0xf6,0xfa,0x36,0xd2,0x50,0x68,0x9e,0x62,0x71,0x15,0x3d,0xd6,0x40,0xc4,0xe2,0x0f,
	0x8e,0x83,0x77,0x6b,0x25,0x05,0x3f,0x0c,0x30,0xea,0x70,0xb7,0xa1,0xe8,0xa9,0x65,
	0x8d,0x27,0x1a,0xdb,0x81,0xb3,0xa0,0xf4,0x45,0x7a,0x19,0xdf,0xee,0x78,0x34,0x60
};
static const uint8_t zuc_s1[256] = {
	0x55,0xc2,0x63,0x71,0x3b,0xc8,0x47,0x86,0x9f,0x3c,0xda,0x5b,0x29,0xaa,0xfd,0x77,
	0x8c,0xc5,0x94,0x0c,0xa6,0x1a,0x13,0x00,0xe3,0xa8,0x16,0x72,0x40,0xf9,0xf8,0x42,
	0x44,0x26,0x68,0x96,0x81,0xd9,0x45,0x3e,0x10,0x76,0xc6,0xa7,0x8b,0x39,0x43,0xe1,
	0x3a,0xb5,0x56,0x2a,0xc0,0x6d,0xb3,0x05,0x22,0x66,0xbf,0xdc,0x0b,0xfa,0x62,0x48,
	0xdd,0x20,0x11,0x06,0x36,0xc9,0xc1,0xcf,0xf6,0x27,0x52,0xbb,0x69,0xf5,0xd4,0x87,
	0x7f,0x84,0x4c,0xd2,0x9c,0x57,0xa4,0xbc,0x4f,0x9a,0xdf,0xfe,0xd6,0x8d,0x7a,0xeb,
	0x2b,0x53,0xd8,0x5c,0xa1,0x14,0x17,0xfb,0x23,0xd5,0x7d,0x30,0x67,0x73,0x08,0x09,
	0xee,0xb7,0x70,0x3f,0x61,0xb2,0x19,0x8e,0x4e,0xe5,0x4b,0x93,0x8f,0x5d,0xdb,0xa9,
	0xad,0xf1,0xae,0x2e,0xcb,0x0d,0xfc,0xf4,0x2d,0x46,0x6e,0x1d,0x97,0xe8,0xd1,0xe9,
	0x4d,0x37,0xa5,0x75,0x5e,0x83,0x9e,0xab,0x82,0x9d,0xb9,0x1c,0xe0,0xcd,0x49,0x89,
	0x01,0xb6,0xbd,0x58,0x24,0xa2,0x5f,0x38,0x78,0x99,0x15,0x90,0x50,0xb8,0x95,0xe4,
	0xd0,0x91,0xc7,0xce,0xed,0x0f,0xb4,0x6f,0xa0,0xcc,0xf0,0x02,0x4a,0x79,0xc3,0xde,
	0xa3,0xef,0xea,0x51,0xe6,0x6b,0x18,0xec,0x1b,0x2c,0x80,0xf7,0x74,0xe7,0xff,0x21,
	0x5a,0x6a,0x54,0x1e,0x41,0x31,0x92,0x35,0xc4,0x33,0x07,0x0a,0xba,0x7e,0x0e,0x34,
	0x88,0xb1,0x98,0x7c,0xf3,0x3d,0x60,0x6c,0x7b,0xca,0xd3,0x1f,0x32,0x65,0x04,0x28,
	0x64,0xbe,0x85,0x9b,0x2f,0x59,0x8a,0xd7,0xb0,0x25,0xac,0xaf,0x12,0x03,0xe2,0xf2
};

static uint8_t ct_select(const uint8_t *table, uint8_t x)
{
	uint8_t y = 0;
	unsigned int i;
	for (i = 0; i < 256; i++) {
		uint32_t v = (uint32_t)(i ^ (unsigned int)x);
		uint32_t nonzero = (v | (UINT32_C(0) - v)) >> 31;
		y |= table[i] & (uint8_t)(nonzero - 1);
	}
	return y;
}

static uint32_t rot31(uint32_t x, unsigned int n)
{
	return ((x << n) | (x >> (31-n))) & UINT32_C(0x7fffffff);
}
static uint32_t l1(uint32_t x)
{ return x ^ gm7_rotl32(x,2) ^ gm7_rotl32(x,10) ^ gm7_rotl32(x,18) ^ gm7_rotl32(x,24); }
static uint32_t l2(uint32_t x)
{ return x ^ gm7_rotl32(x,8) ^ gm7_rotl32(x,14) ^ gm7_rotl32(x,22) ^ gm7_rotl32(x,30); }
static uint32_t join32(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{ return ((uint32_t)a<<24)|((uint32_t)b<<16)|((uint32_t)c<<8)|d; }

static uint32_t f_transform(ZUC_STATE *s, uint32_t x1, uint32_t x2)
{
	uint32_t w1 = s->R1 + x1, w2 = s->R2 ^ x2;
	uint32_t u = l1((w1<<16)|(w2>>16)), v = l2((w2<<16)|(w1>>16));
	s->R1 = join32(ct_select(zuc_s0,(uint8_t)(u>>24)),ct_select(zuc_s1,(uint8_t)(u>>16)),ct_select(zuc_s0,(uint8_t)(u>>8)),ct_select(zuc_s1,(uint8_t)u));
	s->R2 = join32(ct_select(zuc_s0,(uint8_t)(v>>24)),ct_select(zuc_s1,(uint8_t)(v>>16)),ct_select(zuc_s0,(uint8_t)(v>>8)),ct_select(zuc_s1,(uint8_t)v));
	return (s->R1 ^ s->R2);
}

static void br3(const ZUC_STATE *s, uint32_t *x0, uint32_t *x1, uint32_t *x2)
{
	*x0 = ((s->LFSR[15] & UINT32_C(0x7fff8000))<<1) | (s->LFSR[14]&0xffff);
	*x1 = ((s->LFSR[11]&0xffff)<<16) | (s->LFSR[9]>>15);
	*x2 = ((s->LFSR[7]&0xffff)<<16) | (s->LFSR[5]>>15);
}

static uint32_t f_output(ZUC_STATE *s, uint32_t x0, uint32_t x1, uint32_t x2)
{
	uint32_t w = (x0 ^ s->R1) + s->R2;
	f_transform(s,x1,x2); return w;
}

static uint32_t reduce31(uint64_t x)
{
	x = (x&UINT64_C(0x7fffffff)) + (x>>31);
	return (uint32_t)((x&UINT64_C(0x7fffffff)) + (x>>31));
}

static void lfsr_shift(ZUC_STATE *s, uint32_t v)
{
	memmove(&s->LFSR[0],&s->LFSR[1],15*sizeof(s->LFSR[0])); s->LFSR[15]=v;
}
static void lfsr_work(ZUC_STATE *s)
{
	uint64_t v = s->LFSR[0] + ((uint64_t)s->LFSR[0]<<8) + ((uint64_t)s->LFSR[4]<<20)
		+ ((uint64_t)s->LFSR[10]<<21) + ((uint64_t)s->LFSR[13]<<17) + ((uint64_t)s->LFSR[15]<<15);
	lfsr_shift(s,reduce31(v));
}
static void lfsr_init(ZUC_STATE *s, uint32_t u)
{
	uint32_t v = s->LFSR[0];
	v = reduce31((uint64_t)v + rot31(s->LFSR[0],8));
	v = reduce31((uint64_t)v + rot31(s->LFSR[4],20));
	v = reduce31((uint64_t)v + rot31(s->LFSR[10],21));
	v = reduce31((uint64_t)v + rot31(s->LFSR[13],17));
	v = reduce31((uint64_t)v + rot31(s->LFSR[15],15));
	v = reduce31((uint64_t)v + u); lfsr_shift(s,v);
}
static void zuc_warmup(ZUC_STATE *s)
{
	uint32_t x0,x1,x2,w;
	int i;
	s->R1=s->R2=0;
	for (i=0;i<32;i++) { br3(s,&x0,&x1,&x2); w=f_output(s,x0,x1,x2); lfsr_init(s,w>>1); }
	br3(s,&x0,&x1,&x2); f_transform(s,x1,x2); lfsr_work(s);
}

void zuc_init(ZUC_STATE *state, const uint8_t key[16], const uint8_t iv[16])
{
	int i;
	if (!state || !key || !iv) return;
	for (i=0;i<16;i++) state->LFSR[i]=((uint32_t)key[i]<<23)|((uint32_t)zuc_d[i]<<8)|iv[i];
	zuc_warmup(state);
}

ZUC_UINT32 zuc_generate_keyword(ZUC_STATE *state)
{
	uint32_t x0,x1,x2,x3,z;
	if (!state) return 0;
	br3(state,&x0,&x1,&x2); x3=((state->LFSR[2]&0xffff)<<16)|(state->LFSR[0]>>15);
	z=x3^f_output(state,x0,x1,x2); lfsr_work(state); return z;
}
void zuc_generate_keystream(ZUC_STATE *state, size_t nwords, ZUC_UINT32 *words)
{
	size_t i;
	if (!state || (!words && nwords)) return;
	for (i=0;i<nwords;i++) words[i]=zuc_generate_keyword(state);
}
void zuc_encrypt(ZUC_STATE *state, const uint8_t *in, size_t inlen, uint8_t *out)
{
	if (!state || (!in && inlen) || (!out && inlen)) return;
	while (inlen) {
		uint8_t stream[4]; size_t n=inlen>=4?4:inlen,i;
		gm7_store_be32(stream,zuc_generate_keyword(state));
		for (i=0;i<n;i++) out[i]=(uint8_t)(in[i]^stream[i]);
		in+=n;out+=n;inlen-=n;
	}
}

static void mac32_word(ZUC_STATE *s, uint32_t *t, uint32_t *k0, uint32_t m, size_t nbits)
{
	uint32_t k1=zuc_generate_keyword(s); size_t i;
	for (i=0;i<nbits;i++) {
		if (m&UINT32_C(0x80000000)) *t^=*k0;
		m<<=1; *k0=(*k0<<1)|(k1>>31); k1<<=1;
	}
}
void zuc_mac_init(ZUC_MAC_CTX *ctx, const uint8_t key[16], const uint8_t iv[16])
{
	if (!ctx || !key || !iv) return;
	memset(ctx,0,sizeof(*ctx)); zuc_init((ZUC_STATE *)ctx,key,iv); ctx->K0=zuc_generate_keyword((ZUC_STATE *)ctx);
}
void zuc_mac_update(ZUC_MAC_CTX *ctx, const uint8_t *data, size_t len)
{
	if (!ctx || (!data && len)) return;
	if (ctx->buflen) {
		size_t n=4-ctx->buflen; if (n>len)n=len;
		memcpy(ctx->buf+ctx->buflen,data,n);ctx->buflen+=n;data+=n;len-=n;
		if (ctx->buflen<4)return;
		mac32_word((ZUC_STATE *)ctx,&ctx->T,&ctx->K0,gm7_load_be32(ctx->buf),32);ctx->buflen=0;
	}
	while (len>=4) {
		mac32_word((ZUC_STATE *)ctx,&ctx->T,&ctx->K0,gm7_load_be32(data),32);data+=4;len-=4;
	}
	if (len) memcpy(ctx->buf,data,len);
	ctx->buflen=len;
}
void zuc_mac_finish(ZUC_MAC_CTX *ctx, const uint8_t *data, size_t nbits, uint8_t mac[4])
{
	uint32_t k1;
	if (!ctx || !mac) return;
	if (!data)nbits=0;
	if (nbits>=8) { size_t n=nbits/8;zuc_mac_update(ctx,data,n);data+=n;nbits-=n*8; }
	if (nbits)ctx->buf[ctx->buflen]=*data;
	if (ctx->buflen||nbits)mac32_word((ZUC_STATE *)ctx,&ctx->T,&ctx->K0,gm7_load_be32(ctx->buf),ctx->buflen*8+nbits);
	ctx->T^=ctx->K0;k1=zuc_generate_keyword((ZUC_STATE *)ctx);ctx->T^=k1;
	gm7_store_be32(mac,ctx->T);gm7_cleanse(ctx,sizeof(*ctx));
}

static const uint8_t zuc256_d[4][16] = {
	{0x22,0x2f,0x24,0x2a,0x6d,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x52,0x10,0x30},
	{0x22,0x2f,0x25,0x2a,0x6d,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x52,0x10,0x30},
	{0x23,0x2f,0x24,0x2a,0x6d,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x52,0x10,0x30},
	{0x23,0x2f,0x25,0x2a,0x6d,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x52,0x10,0x30}
};
static uint32_t make31(uint8_t a,uint8_t b,uint8_t c,uint8_t d)
{ return ((uint32_t)a<<23)|((uint32_t)b<<16)|((uint32_t)c<<8)|d; }
static void zuc256_setup(ZUC_STATE *s,const uint8_t k[32],const uint8_t iv[23],int macbits)
{
	const uint8_t *d=zuc256_d[macbits/32<3?macbits/32:3];
	uint8_t v17=iv[17]>>2,v18=((iv[17]&3)<<4)|(iv[18]>>4),v19=((iv[18]&15)<<2)|(iv[19]>>6),v20=iv[19]&63;
	uint8_t v21=iv[20]>>2,v22=((iv[20]&3)<<4)|(iv[21]>>4),v23=((iv[21]&15)<<2)|(iv[22]>>6),v24=iv[22]&63;
	s->LFSR[0]=make31(k[0],d[0],k[21],k[16]);s->LFSR[1]=make31(k[1],d[1],k[22],k[17]);
	s->LFSR[2]=make31(k[2],d[2],k[23],k[18]);s->LFSR[3]=make31(k[3],d[3],k[24],k[19]);
	s->LFSR[4]=make31(k[4],d[4],k[25],k[20]);s->LFSR[5]=make31(iv[0],d[5]|v17,k[5],k[26]);
	s->LFSR[6]=make31(iv[1],d[6]|v18,k[6],k[27]);s->LFSR[7]=make31(iv[10],d[7]|v19,k[7],iv[2]);
	s->LFSR[8]=make31(k[8],d[8]|v20,iv[3],iv[11]);s->LFSR[9]=make31(k[9],d[9]|v21,iv[12],iv[4]);
	s->LFSR[10]=make31(iv[5],d[10]|v22,k[10],k[28]);s->LFSR[11]=make31(k[11],d[11]|v23,iv[6],iv[13]);
	s->LFSR[12]=make31(k[12],d[12]|v24,iv[7],iv[14]);s->LFSR[13]=make31(k[13],d[13],iv[15],iv[8]);
	s->LFSR[14]=make31(k[14],d[14]|(k[31]>>4),iv[16],iv[9]);s->LFSR[15]=make31(k[15],d[15]|(k[31]&15),k[30],k[29]);
	zuc_warmup(s);
}
void zuc256_init(ZUC256_STATE *state,const uint8_t key[32],const uint8_t iv[23])
{ if(state&&key&&iv)zuc256_setup(state,key,iv,0); }
void zuc256_generate_keystream(ZUC_STATE *state,size_t nwords,ZUC_UINT32 *words){zuc_generate_keystream(state,nwords,words);}
ZUC_UINT32 zuc256_generate_keyword(ZUC_STATE *state){return zuc_generate_keyword(state);}

static void mac256_word(ZUC256_MAC_CTX *ctx,uint32_t m,size_t nbits)
{
	size_t n=ctx->macbits/32,i,j;uint32_t k1=zuc_generate_keyword((ZUC_STATE *)ctx);
	for(i=0;i<nbits;i++){
		if(m&UINT32_C(0x80000000))for(j=0;j<n;j++)ctx->T[j]^=ctx->K0[j];
		m<<=1;for(j=0;j+1<n;j++)ctx->K0[j]=(ctx->K0[j]<<1)|(ctx->K0[j+1]>>31);
		ctx->K0[n-1]=(ctx->K0[n-1]<<1)|(k1>>31);k1<<=1;
	}
}
void zuc256_mac_init(ZUC256_MAC_CTX *ctx,const uint8_t key[32],const uint8_t iv[23],int macbits)
{
	if(!ctx||!key||!iv)return;
	if(macbits<32)macbits=32;else if(macbits>64)macbits=128;
	memset(ctx,0,sizeof(*ctx));zuc256_setup((ZUC_STATE *)ctx,key,iv,macbits);
	zuc256_generate_keystream((ZUC_STATE *)ctx,macbits/32,ctx->T);zuc256_generate_keystream((ZUC_STATE *)ctx,macbits/32,ctx->K0);
	ctx->macbits=(macbits/32)*32;
}
void zuc256_mac_update(ZUC256_MAC_CTX *ctx,const uint8_t *data,size_t len)
{
	if(!ctx||(!data&&len))return;
	if(ctx->buflen){size_t n=4-ctx->buflen;if(n>len)n=len;memcpy(ctx->buf+ctx->buflen,data,n);ctx->buflen+=n;data+=n;len-=n;if(ctx->buflen<4)return;mac256_word(ctx,gm7_load_be32(ctx->buf),32);ctx->buflen=0;}
	while(len>=4){mac256_word(ctx,gm7_load_be32(data),32);data+=4;len-=4;}
	if(len)memcpy(ctx->buf,data,len);
	ctx->buflen=len;
}
void zuc256_mac_finish(ZUC256_MAC_CTX *ctx,const uint8_t *data,size_t nbits,uint8_t *mac)
{
	size_t n,i;
	if(!ctx||!mac)return;
	if(!data)nbits=0;
	if(nbits>=8){size_t bytes=nbits/8;zuc256_mac_update(ctx,data,bytes);data+=bytes;nbits-=bytes*8;}
	if(nbits)ctx->buf[ctx->buflen]=*data;
	if(ctx->buflen||nbits)mac256_word(ctx,gm7_load_be32(ctx->buf),ctx->buflen*8+nbits);
	n=ctx->macbits/32;for(i=0;i<n;i++){ctx->T[i]^=ctx->K0[i];gm7_store_be32(mac+4*i,ctx->T[i]);}
	gm7_cleanse(ctx,sizeof(*ctx));
}

static void eea_iv(uint8_t iv[16],uint32_t count,uint32_t bearer,uint32_t direction)
{
	memset(iv,0,16);iv[0]=iv[8]=(uint8_t)(count>>24);iv[1]=iv[9]=(uint8_t)(count>>16);
	iv[2]=iv[10]=(uint8_t)(count>>8);iv[3]=iv[11]=(uint8_t)count;iv[4]=iv[12]=(uint8_t)(((bearer<<1)|(direction&1))<<2);
}
void zuc_eea_encrypt(const ZUC_UINT32 *in,ZUC_UINT32 *out,size_t nbits,const uint8_t key[16],ZUC_UINT32 count,ZUC_UINT5 bearer,ZUC_BIT direction)
{
	ZUC_STATE s;uint8_t iv[16];size_t n=(nbits+31)/32,i;
	if((!in&&nbits)||(!out&&nbits)||!key)return;
	eea_iv(iv,count,bearer,direction);zuc_init(&s,key,iv);
	zuc_generate_keystream(&s,n,out);for(i=0;i<n;i++)out[i]^=in[i];
	if(nbits&31)out[n-1]&=UINT32_MAX<<(32-(nbits&31));
	gm7_cleanse(&s,sizeof(s));
}
ZUC_UINT32 zuc_eia_generate_mac(const ZUC_UINT32 *data,size_t nbits,const uint8_t key[16],ZUC_UINT32 count,ZUC_UINT5 bearer,ZUC_BIT direction)
{
	ZUC_MAC_CTX ctx;uint8_t iv[16]={0},mac[4];uint32_t ret=0;
	if((!data&&nbits)||!key)return 0;
	iv[0]=(uint8_t)(count>>24);iv[1]=iv[9]=(uint8_t)(count>>16);iv[2]=iv[10]=(uint8_t)(count>>8);iv[3]=iv[11]=(uint8_t)count;
	iv[4]=iv[12]=(uint8_t)(bearer<<3);iv[8]=iv[0]^((uint8_t)direction<<7);iv[14]=(uint8_t)(direction<<7);
	zuc_mac_init(&ctx,key,iv);zuc_mac_finish(&ctx,(const uint8_t *)data,nbits,mac);ret=gm7_load_be32(mac);return ret;
}

int zuc_encrypt_init(ZUC_CTX *ctx,const uint8_t key[16],const uint8_t iv[16])
{if(!ctx||!key||!iv)return -1;zuc_init(&ctx->zuc_state,key,iv);memset(ctx->block,0,4);ctx->block_nbytes=0;return 1;}
int zuc_encrypt_update(ZUC_CTX *ctx,const uint8_t *in,size_t inlen,uint8_t *out,size_t *outlen)
{
	size_t n;if(!outlen)return -1;*outlen=0;if(!ctx||(!in&&inlen)||!out||ctx->block_nbytes>=4)return -1;
	if(ctx->block_nbytes){n=4-ctx->block_nbytes;if(n>inlen)n=inlen;memcpy(ctx->block+ctx->block_nbytes,in,n);ctx->block_nbytes+=n;in+=n;inlen-=n;if(ctx->block_nbytes<4)return 1;zuc_encrypt(&ctx->zuc_state,ctx->block,4,out);out+=4;*outlen+=4;ctx->block_nbytes=0;}
	n=inlen/4;if(n){zuc_encrypt(&ctx->zuc_state,in,n*4,out);in+=n*4;out+=n*4;inlen-=n*4;*outlen+=n*4;}
	if(inlen)memcpy(ctx->block,in,inlen);
	ctx->block_nbytes=inlen;return 1;
}
int zuc_encrypt_finish(ZUC_CTX *ctx,uint8_t *out,size_t *outlen)
{if(!outlen)return -1;*outlen=0;if(!ctx||!out||ctx->block_nbytes>=4)return -1;if(ctx->block_nbytes)zuc_encrypt(&ctx->zuc_state,ctx->block,ctx->block_nbytes,out);*outlen=ctx->block_nbytes;ctx->block_nbytes=0;return 1;}
