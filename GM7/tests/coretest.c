#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <gmssl/sm3.h>
#include <gmssl/sm4.h>
#include <gmssl/zuc.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#x); return 0; } } while (0)

static uint32_t rng_state = UINT32_C(0x12345678);
static uint32_t rng32(void)
{
	uint32_t x=rng_state;x^=x<<13;x^=x>>17;x^=x<<5;return rng_state=x;
}
static int eq(const uint8_t *a,const uint8_t *b,size_t n){return memcmp(a,b,n)==0;}

static int test_sm3(void)
{
	static const char abc[3]={'a','b','c'};
	static const uint8_t abc_d[32]={0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0};
	static const uint8_t long_d[32]={0xde,0xbe,0x9f,0xf9,0x22,0x75,0xb8,0xa1,0x38,0x60,0x48,0x89,0xc1,0x8e,0x5a,0x4d,0x6f,0xdb,0x70,0xe5,0x38,0x7e,0x57,0x65,0x29,0x3d,0xcb,0xa3,0x9c,0x0c,0x57,0x32};
	uint8_t msg[128],d[32],d2[32];SM3_CTX c;int i,j;
	memset(msg,0,sizeof(msg));for(i=0;i<16;i++)memcpy(msg+4*i,"abcd",4);
	sm3_init(&c);sm3_update(&c,(const uint8_t *)abc,3);sm3_finish(&c,d);CHECK(eq(d,abc_d,32));
	sm3_init(&c);for(i=0;i<64;i++)sm3_update(&c,msg+i,1);sm3_finish(&c,d);CHECK(eq(d,long_d,32));
	for(i=0;i<256;i++)msg[i%64]=(uint8_t)rng32();
	for(i=0;i<=128;i++){
		sm3_init(&c);sm3_update(&c,msg,(size_t)i);sm3_finish(&c,d);
		sm3_init(&c);for(j=0;j<i;j++)sm3_update(&c,msg+j,1);sm3_finish(&c,d2);CHECK(eq(d,d2,32));
	}
	return 1;
}

static const uint8_t sm4_raw[16]={0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
static const uint8_t sm4_pt[16]={0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
static const uint8_t sm4_ct[16]={0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46};

static int test_sm4_core(void)
{
	static const uint32_t rk[32]={0xf12186f9,0x41662b61,0x5a6ab19a,0x7ba92077,0x367360f4,0x776a0c61,0xb6bb89b3,0x24763151,0xa520307c,0xb7584dbd,0xc30753ed,0x7ee55b57,0x6988608c,0x30d895b7,0x44ba14af,0x104495a1,0xd120b428,0x73b55fa3,0xcc874966,0x92244439,0xe89e641f,0x98ca015a,0xc7159060,0x99e1fd2e,0xb79bd80c,0x1d2115b0,0x0e228aeb,0xf1780c81,0x428d3654,0x62293496,0x01cf72e5,0x9124a012};
	SM4_KEY e,d;uint8_t b[16],p[16];int i;
	sm4_set_encrypt_key(&e,sm4_raw);CHECK(memcmp(e.rk,rk,sizeof(rk))==0);
	sm4_encrypt(&e,sm4_pt,b);CHECK(eq(b,sm4_ct,16));
	memcpy(b,sm4_pt,16);sm4_encrypt(&e,b,b);CHECK(eq(b,sm4_ct,16));
	sm4_set_decrypt_key(&d,sm4_raw);for(i=0;i<32;i++)CHECK(d.rk[i]==rk[31-i]);
	sm4_encrypt(&d,sm4_ct,p);CHECK(eq(p,sm4_pt,16));
#ifdef GM7_TEST_SLOW
	{static const uint8_t million[16]={0x59,0x52,0x98,0xc7,0xc6,0xfd,0x27,0x1f,0x04,0x02,0xf8,0x04,0xc3,0x3d,0x3f,0x66};
	memcpy(b,sm4_pt,16);for(i=0;i<1000000;i++)sm4_encrypt(&e,b,b);CHECK(eq(b,million,16));}
#endif
	return 1;
}

static int test_sm4_modes(void)
{
	uint8_t msg[80],ct[112],pt[112],stream[112],iv[16]={0};size_t len,n,total,pos,outn;int i;
	SM4_KEY e,d;SM4_CBC_CTX cbc;SM4_CTR_CTX ctr;
	sm4_set_encrypt_key(&e,sm4_raw);sm4_set_decrypt_key(&d,sm4_raw);
	for(i=0;i<80;i++)msg[i]=(uint8_t)rng32();
	for(len=0;len<=80;len++){
		CHECK(sm4_cbc_padding_encrypt(&e,iv,msg,len,ct,&n)==1);CHECK(n==len+16-(len&15));
		CHECK(sm4_cbc_padding_decrypt(&d,iv,ct,n,pt,&outn)==1);CHECK(outn==len&&eq(pt,msg,len));
		CHECK(sm4_cbc_encrypt_init(&cbc,sm4_raw,iv)==1);total=pos=0;
		while(pos<len){size_t take=(pos*7+1)%19+1;if(take>len-pos)take=len-pos;CHECK(sm4_cbc_encrypt_update(&cbc,msg+pos,take,stream+total,&outn)==1);total+=outn;pos+=take;}
		CHECK(sm4_cbc_encrypt_finish(&cbc,stream+total,&outn)==1);total+=outn;CHECK(total==n&&eq(stream,ct,n));
		CHECK(sm4_cbc_decrypt_init(&cbc,sm4_raw,iv)==1);total=pos=0;
		while(pos<n){size_t take=(pos*5+3)%23+1;if(take>n-pos)take=n-pos;CHECK(sm4_cbc_decrypt_update(&cbc,ct+pos,take,stream+total,&outn)==1);total+=outn;pos+=take;}
		CHECK(sm4_cbc_decrypt_finish(&cbc,stream+total,&outn)==1);total+=outn;CHECK(total==len&&eq(stream,msg,len));
		{uint8_t c0[16],c1[16];memcpy(c0,iv,16);memcpy(c1,iv,16);
		sm4_ctr_encrypt(&e,c0,msg,len,ct);CHECK(sm4_ctr_encrypt_init(&ctr,sm4_raw,iv)==1);total=pos=0;
		while(pos<len){size_t take=(pos%17)+1;if(take>len-pos)take=len-pos;CHECK(sm4_ctr_encrypt_update(&ctr,msg+pos,take,stream+total,&outn)==1);total+=outn;pos+=take;}
		CHECK(sm4_ctr_encrypt_finish(&ctr,stream+total,&outn)==1);total+=outn;CHECK(total==len&&eq(stream,ct,len));
		sm4_ctr32_encrypt(&e,c1,msg,len,stream);CHECK(eq(stream,ct,len));memcpy(ct,msg,len);memcpy(c1,iv,16);sm4_ctr32_encrypt(&e,c1,ct,len,ct);CHECK(eq(ct,stream,len));}
	}
	{uint8_t plain[16],badct[16],out[16];SM4_KEY enc;
	memset(plain,0x41,16);plain[15]=0;sm4_set_encrypt_key(&enc,sm4_raw);sm4_encrypt(&enc,plain,badct);
	CHECK(sm4_cbc_padding_decrypt(&d,iv,badct,16,out,&outn)==-1);CHECK(outn==0);for(i=0;i<16;i++)CHECK(out[i]==0);}
	return 1;
}

static int test_zuc_core(void)
{
	static const uint8_t keys[3][16]={{0},{0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},{0x3d,0x4c,0x4b,0xe9,0x6a,0x82,0xfd,0xae,0xb5,0x8f,0x64,0x1d,0xb1,0x7b,0x45,0x5b}};
	static const uint8_t ivs[3][16]={{0},{0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},{0x84,0x31,0x9a,0xa8,0xde,0x69,0x15,0xca,0x1f,0x6b,0xda,0x6b,0xfb,0xd8,0xc7,0x66}};
	static const uint32_t expected[3][2]={{0x27bede74,0x018082da},{0x0657cfa0,0x7096398b},{0x14f1c272,0x3279c419}};
	ZUC_STATE s;uint32_t z[2];int i;
	for(i=0;i<3;i++){zuc_init(&s,keys[i],ivs[i]);zuc_generate_keystream(&s,2,z);CHECK(z[0]==expected[i][0]&&z[1]==expected[i][1]);}
	{static const uint8_t k[32]={0},iv[23]={0};static const uint32_t ez[2]={0x58d03ad6,0x2e032ce2};zuc256_init(&s,k,iv);zuc256_generate_keystream(&s,2,z);CHECK(z[0]==ez[0]&&z[1]==ez[1]);}
	{uint8_t key[16]={0},iv[16]={0},msg[100],a[100],b[100];size_t pos=0,total=0,n;ZUC_CTX ctx;
	for(i=0;i<100;i++)msg[i]=(uint8_t)rng32();
	zuc_init(&s,key,iv);zuc_encrypt(&s,msg,100,a);
	CHECK(zuc_encrypt_init(&ctx,key,iv)==1);while(pos<100){size_t outn;n=pos%11+1;if(n>100-pos)n=100-pos;CHECK(zuc_encrypt_update(&ctx,msg+pos,n,b+total,&outn)==1);total+=outn;pos+=n;}
	CHECK(zuc_encrypt_finish(&ctx,b+total,&n)==1);total+=n;CHECK(total==100&&eq(a,b,100));}
	return 1;
}

static int test_zuc_modes(void)
{
	static const uint8_t eea_key[16]={0x17,0x3d,0x14,0xba,0x50,0x03,0x73,0x1d,0x7a,0x60,0x04,0x94,0x70,0xf0,0x0a,0x29};
	static const uint32_t in[7]={0x6cf65340,0x735552ab,0x0c9752fa,0x6f9025fe,0x0bd675d9,0x005875b2,0};
	static const uint32_t out[7]={0xa6c85fc6,0x6afb8533,0xaafc2518,0xdfe78494,0x0ee1e4b0,0x30238cc8,0};
	uint32_t buf[7],zero=0;uint8_t key[16]={0},iv[23]={0},key32[32]={0},mac[16],msg[500];
	static const uint8_t tags[3][16]={{0x9b,0x97,0x2a,0x74},{0x67,0x3e,0x54,0x99,0x00,0x34,0xd3,0x8c},{0xd8,0x5e,0x54,0xbb,0xcb,0x96,0x00,0x96,0x70,0x84,0xc9,0x52,0xa1,0x65,0x4b,0x26}};
	int bits[3]={32,64,128};int i;ZUC256_MAC_CTX m;
	zuc_eea_encrypt(in,buf,193,eea_key,0x66035492,0x0f,0);CHECK(memcmp(buf,out,sizeof(out))==0);
	CHECK(zuc_eia_generate_mac(&zero,1,key,0,0,0)==UINT32_C(0xc8a9595e));
	memset(msg,0,50);
	for(i=0;i<3;i++){zuc256_mac_init(&m,key32,iv,bits[i]);zuc256_mac_update(&m,msg,50);zuc256_mac_finish(&m,NULL,0,mac);CHECK(eq(mac,tags[i],bits[i]/8));}
	return 1;
}

int main(void)
{
	CHECK(test_sm3());CHECK(test_sm4_core());CHECK(test_sm4_modes());CHECK(test_zuc_core());CHECK(test_zuc_modes());
	puts("GM7 core tests passed");return 0;
}
