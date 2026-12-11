#include <gmssl/gf128.h>
#include "gm7_internal.h"

static uint64_t bit_reverse(uint64_t x)
{
	x = ((x & UINT64_C(0x5555555555555555)) << 1) | ((x >> 1) & UINT64_C(0x5555555555555555));
	x = ((x & UINT64_C(0x3333333333333333)) << 2) | ((x >> 2) & UINT64_C(0x3333333333333333));
	x = ((x & UINT64_C(0x0f0f0f0f0f0f0f0f)) << 4) | ((x >> 4) & UINT64_C(0x0f0f0f0f0f0f0f0f));
	x = ((x & UINT64_C(0x00ff00ff00ff00ff)) << 8) | ((x >> 8) & UINT64_C(0x00ff00ff00ff00ff));
	x = ((x & UINT64_C(0x0000ffff0000ffff)) << 16) | ((x >> 16) & UINT64_C(0x0000ffff0000ffff));
	return (x << 32) | (x >> 32);
}

void gf128_set_zero(gf128_t r) { if (r) { r[0]=0; r[1]=0; } }
void gf128_set_one(gf128_t r) { if (r) { r[0]=1; r[1]=0; } }
void gf128_add(gf128_t r,const gf128_t a,const gf128_t b)
{ uint64_t x=a[0]^b[0],y=a[1]^b[1];r[0]=x;r[1]=y; }
void gf128_from_bytes(gf128_t r,const uint8_t p[16])
{
	uint64_t hi=((uint64_t)gm7_load_be32(p)<<32)|gm7_load_be32(p+4);
	uint64_t lo=((uint64_t)gm7_load_be32(p+8)<<32)|gm7_load_be32(p+12);
	r[0]=bit_reverse(hi);r[1]=bit_reverse(lo);
}
void gf128_to_bytes(const gf128_t a,uint8_t p[16])
{
	uint64_t hi=bit_reverse(a[0]),lo=bit_reverse(a[1]);
	gm7_store_be32(p,(uint32_t)(hi>>32));gm7_store_be32(p+4,(uint32_t)hi);
	gm7_store_be32(p+8,(uint32_t)(lo>>32));gm7_store_be32(p+12,(uint32_t)lo);
}
void gf128_mul(gf128_t r,const gf128_t a,const gf128_t b)
{
	uint64_t a0=a[0],a1=a[1],b0=b[0],b1=b[1],r0=0,r1=0,carry,mask;
	int i;
	for(i=0;i<128;i++){
		uint64_t bit;
		if(i==64){b1=b0;}
		bit=b1>>63;carry=r1>>63;
		r1=(r1<<1)|(r0>>63);r0=(r0<<1)^(UINT64_C(0x87)&(UINT64_C(0)-carry));
		mask=UINT64_C(0)-bit;r1^=a1&mask;r0^=a0&mask;b1<<=1;
	}
	r[0]=r0;r[1]=r1;
}
void gf128_mul_by_2(gf128_t r,const gf128_t a)
{
	uint64_t a0=a[0],a1=a[1],carry=a1>>63;
	r[1]=(a1<<1)|(a0>>63);r[0]=(a0<<1)^(UINT64_C(0x87)&(UINT64_C(0)-carry));
}
int gf128_from_hex(gf128_t r,const char *s)
{
	uint8_t b[16];int i;
	if(!r||!s||strlen(s)!=32)return -1;
	for(i=0;i<16;i++){
		int hi=gm7_hexval(s[2*i]),lo=gm7_hexval(s[2*i+1]);
		if(hi<0||lo<0)return -1;
		b[i]=(uint8_t)((hi<<4)|lo);
	}
	gf128_from_bytes(r,b);return 1;
}
int gf128_equ_hex(const gf128_t a,const char *s)
{gf128_t b;if(gf128_from_hex(b,s)!=1)return -1;return gm7_secure_equal(a,b,sizeof(b));}
#if !defined(__KERNEL__) && !defined(_KERNEL_MODE)
int gf128_print(FILE *fp,int fmt,int ind,const char *label,const gf128_t a)
{
	uint8_t b[16];int i;(void)fmt;if(!fp)return -1;
	gf128_to_bytes(a,b);if(label)fprintf(fp,"%*s%s: ",ind,"",label);
	for(i=0;i<16;i++)fprintf(fp,"%02X",b[i]);
	fprintf(fp,"\n");
	return 1;
}
#endif
