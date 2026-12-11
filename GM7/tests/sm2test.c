#include <gmssl/sm2.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return 0;}}while(0)
static const uint8_t gx[32]={0x32,0xC4,0xAE,0x2C,0x1F,0x19,0x81,0x19,0x5F,0x99,0x04,0x46,0x6A,0x39,0xC9,0x94,0x8F,0xE3,0x0B,0xBF,0xF2,0x66,0x0B,0xE1,0x71,0x5A,0x45,0x89,0x33,0x4C,0x74,0xC7};
static const uint8_t gy[32]={0xBC,0x37,0x36,0xA2,0xF4,0xF6,0x77,0x9C,0x59,0xBD,0xCE,0xE3,0x6B,0x69,0x21,0x53,0xD0,0xA9,0x87,0x7C,0xC6,0x2A,0x47,0x40,0x02,0xDF,0x32,0xE5,0x21,0x39,0xF0,0xA0};
static int run(void)
{
	SM2_KEY key,pub,ka,kb;SM2_SIGNATURE raw;SM2_CIPHERTEXT dc;SM2_Z256_POINT point;SM2_SIGN_CTX sc;SM2_VERIFY_CTX vc;sm2_z256_t one={1},two={2};uint8_t oct[65],comp[33],sec1[32],sec2[32],dgst[32]={0},sig[80],msg[255],ct[360],pt[300],der[400];size_t slen,clen,plen,dlen,i;
	CHECK(sm2_key_set_private_key(&key,one)==1);CHECK(sm2_z256_point_to_uncompressed_octets(&key.public_key,oct)==1);CHECK(oct[0]==4&&memcmp(oct+1,gx,32)==0&&memcmp(oct+33,gy,32)==0);CHECK(sm2_z256_point_to_compressed_octets(&key.public_key,comp)==1);CHECK(sm2_z256_point_from_octets(&point,comp,33)==1&&sm2_key_set_public_key(&pub,&point)==1&&sm2_public_key_equ(&key,&pub)==1);CHECK(sm2_z256_point_from_octets(&point,oct,65)==1&&sm2_key_set_public_key(&pub,&point)==1&&sm2_public_key_equ(&key,&pub)==1);
	CHECK(sm2_do_sign(&key,dgst,&raw)==1);CHECK(sm2_do_verify(&pub,dgst,&raw)==1);raw.s[0]^=1;CHECK(sm2_do_verify(&pub,dgst,&raw)==-1);
	CHECK(sm2_sign(&key,dgst,sig,&slen)==1&&slen<=72);CHECK(sm2_verify(&pub,dgst,sig,slen)==1);sig[slen-1]^=1;CHECK(sm2_verify(&pub,dgst,sig,slen)==-1);
	CHECK(sm2_sign_init(&sc,&key,SM2_DEFAULT_ID,SM2_DEFAULT_ID_LENGTH)==1);CHECK(sm2_sign_update(&sc,(const uint8_t*)"a",1)==1);CHECK(sm2_sign_update(&sc,(const uint8_t*)"bc",2)==1);CHECK(sm2_sign_finish(&sc,sig,&slen)==1);CHECK(sm2_verify_init(&vc,&pub,SM2_DEFAULT_ID,SM2_DEFAULT_ID_LENGTH)==1);CHECK(sm2_verify_update(&vc,(const uint8_t*)"abc",3)==1);CHECK(sm2_verify_finish(&vc,sig,slen)==1);
	for(i=0;i<255;i++)msg[i]=(uint8_t)(i*13+7);
	for(i=1;i<=255;i=(i==1?16:(i==16?32:(i==32?255:256)))){CHECK(sm2_encrypt(&pub,msg,i,ct,&clen)==1&&clen==i+96);CHECK(sm2_decrypt(&key,ct,clen,pt,&plen)==1&&plen==i&&memcmp(pt,msg,i)==0);ct[70]^=1;plen=99;CHECK(sm2_decrypt(&key,ct,clen,pt,&plen)==-1&&plen==0);}
	CHECK(sm2_do_encrypt(&pub,msg,32,&dc)==1);{uint8_t *dp=der;dlen=0;CHECK(sm2_ciphertext_to_der(&dc,&dp,&dlen)==1);}{const uint8_t *dp=der;size_t left=dlen;CHECK(sm2_ciphertext_from_der(&dc,&dp,&left)==1&&!left);}CHECK(sm2_do_decrypt(&key,&dc,pt,&plen)==1&&plen==32&&memcmp(pt,msg,32)==0);
	CHECK(sm2_key_generate(&key)==1);CHECK(sm2_z256_point_to_uncompressed_octets(&key.public_key,oct)==1);CHECK(sm2_z256_point_from_octets(&point,oct,65)==1&&sm2_key_set_public_key(&pub,&point)==1);CHECK(sm2_sign(&key,dgst,sig,&slen)==1&&sm2_verify(&pub,dgst,sig,slen)==1);
	CHECK(sm2_key_set_private_key(&ka,one)==1&&sm2_key_set_private_key(&kb,two)==1);CHECK(sm2_do_ecdh(&ka,&kb,sec1)==1&&sm2_do_ecdh(&kb,&ka,sec2)==1&&memcmp(sec1,sec2,32)==0);
	return 1;
}
int main(void){CHECK(run());puts("GM7 SM2 tests passed");return 0;}
