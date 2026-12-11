#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <gmssl/sm4.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return 0;}}while(0)

static size_t unhex(const char *s,uint8_t *out)
{
	size_t n=strlen(s)/2,i;for(i=0;i<n;i++){unsigned int v;char b[3]={s[i*2],s[i*2+1],0};if(sscanf(b,"%2x",&v)!=1)return 0;out[i]=(uint8_t)v;}return n;
}
static int allzero(const uint8_t *p,size_t n){uint8_t x=0;size_t i;for(i=0;i<n;i++)x|=p[i];return x==0;}

static int known_vectors(void)
{
	SM4_KEY k;uint8_t key[16],iv[16],aad[32],msg[64],want[64],tag[16],out[80],pt[64];size_t n,m;
	unhex("0123456789ABCDEFFEDCBA9876543210",key);unhex("00001234567800000000ABCD",iv);unhex("FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2",aad);unhex("AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDDEEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA",msg);unhex("17F399F08C67D5EE19D0DC9969C4BB7D5FD46FD3756489069157B282BB200735D82710CA5C22F0CCFA7CBF93D496AC15A56834CBCF98C397B4024A2691233B8D",want);unhex("83DE3541E4C2B58177E065A9BF7B62EC",tag);sm4_set_encrypt_key(&k,key);
	CHECK(sm4_gcm_encrypt(&k,iv,12,aad,20,msg,64,out,16,out+64)==1);CHECK(memcmp(out,want,64)==0&&memcmp(out+64,tag,16)==0);CHECK(sm4_gcm_decrypt(&k,iv,12,aad,20,out,64,tag,16,pt)==1&&memcmp(pt,msg,64)==0);
	unhex("16842D4FA186F56AB33256971FA110F4",tag);unhex("48AF93501FA62ADBCD414CCE6034D895DDA1BF8F132F042098661572E7483094FD12E518CE062C98ACEE28D95DF4416BED31A2F04476C18BB40C84A74B97DC5B",want);
	CHECK(sm4_ccm_encrypt(&k,iv,12,aad,20,msg,64,out,16,out+64)==1);CHECK(memcmp(out,want,64)==0&&memcmp(out+64,tag,16)==0);CHECK(sm4_ccm_decrypt(&k,iv,12,aad,20,out,64,tag,16,pt)==1&&memcmp(pt,msg,64)==0);
	n=unhex("000102030405060708090A0B",iv);m=unhex("101112131415161718191A1B1C1D",aad);unhex("202122232425262728292A2B2C2D2E",msg);unhex("374BFAE945B38C4082D62A0B4304A0",want);unhex("7290E28B5FA29391036F06A0",tag);
	CHECK(sm4_ccm_encrypt(&k,iv,n,aad,m,msg,14,out,12,out+14)==1);CHECK(memcmp(out,want,14)==0&&memcmp(out+14,tag,12)==0);return 1;
}

static int roundtrips(void)
{
	SM4_KEY k;SM4_GCM_CTX g;uint8_t key[16]={0},iv[64],aad[40],msg[80],ct[96],stream[112],pt[96],tag[16];size_t il[]={1,12,16,64},al[]={0,1,15,16,20,33},ml[]={0,1,15,16,17,64},tl[]={12,16};size_t i,j,q,t,pos,total,n;
	for(i=0;i<64;i++)iv[i]=(uint8_t)(i*3+1);
	for(i=0;i<40;i++)aad[i]=(uint8_t)(i*5+2);
	for(i=0;i<80;i++)msg[i]=(uint8_t)(i*7+3);
	sm4_set_encrypt_key(&k,key);
	for(i=0;i<4;i++)for(j=0;j<6;j++)for(q=0;q<6;q++)for(t=0;t<2;t++){
		CHECK(sm4_gcm_encrypt(&k,iv,il[i],aad,al[j],msg,ml[q],ct,tl[t],tag)==1);
		CHECK(sm4_gcm_decrypt(&k,iv,il[i],aad,al[j],ct,ml[q],tag,tl[t],pt)==1&&memcmp(pt,msg,ml[q])==0);
		CHECK(sm4_gcm_encrypt_init(&g,key,16,iv,il[i],aad,al[j],tl[t])==1);total=0;pos=0;
		while(pos<ml[q]){size_t take=pos%13+1;if(take>ml[q]-pos)take=ml[q]-pos;CHECK(sm4_gcm_encrypt_update(&g,msg+pos,take,stream+total,&n)==1);pos+=take;total+=n;}
		CHECK(sm4_gcm_encrypt_finish(&g,stream+total,&n)==1);total+=n;CHECK(total==ml[q]+tl[t]&&memcmp(stream,ct,ml[q])==0&&memcmp(stream+ml[q],tag,tl[t])==0);
		CHECK(sm4_gcm_decrypt_init(&g,key,16,iv,il[i],aad,al[j],tl[t])==1);total=pos=0;
		while(pos<ml[q]+tl[t]){size_t take=pos%11+1;if(take>ml[q]+tl[t]-pos)take=ml[q]+tl[t]-pos;CHECK(sm4_gcm_decrypt_update(&g,stream+pos,take,pt+total,&n)==1);pos+=take;total+=n;}
		CHECK(sm4_gcm_decrypt_finish(&g,pt+total,&n)==1);total+=n;CHECK(total==ml[q]&&memcmp(pt,msg,ml[q])==0);
		tag[0]^=1;memset(pt,0xa5,sizeof(pt));CHECK(sm4_gcm_decrypt(&k,iv,il[i],aad,al[j],ct,ml[q],tag,tl[t],pt)==-1&&allzero(pt,ml[q]));tag[0]^=1;
	}
	return 1;
}
static int ccm_roundtrips(void)
{
	SM4_KEY k;uint8_t key[16]={0},iv[13]={0},aad[32],msg[64],ct[64],pt[64],tag[16];size_t il[]={7,8,13},al[]={0,14,20,32},ml[]={0,1,15,16,17,64},tl[]={4,8,16};size_t i,j,q,t;
	for(i=0;i<32;i++)aad[i]=(uint8_t)i;
	for(i=0;i<64;i++)msg[i]=(uint8_t)(i*9);
	sm4_set_encrypt_key(&k,key);
	for(i=0;i<3;i++)for(j=0;j<4;j++)for(q=0;q<6;q++)for(t=0;t<3;t++){
		CHECK(sm4_ccm_encrypt(&k,iv,il[i],aad,al[j],msg,ml[q],ct,tl[t],tag)==1);CHECK(sm4_ccm_decrypt(&k,iv,il[i],aad,al[j],ct,ml[q],tag,tl[t],pt)==1&&memcmp(pt,msg,ml[q])==0);
		tag[tl[t]-1]^=0x80;memset(pt,0xa5,sizeof(pt));CHECK(sm4_ccm_decrypt(&k,iv,il[i],aad,al[j],ct,ml[q],tag,tl[t],pt)==-1&&allzero(pt,ml[q]));
	}
	return 1;
}
int main(void){CHECK(known_vectors());CHECK(roundtrips());CHECK(ccm_roundtrips());puts("GM7 AEAD tests passed");return 0;}
