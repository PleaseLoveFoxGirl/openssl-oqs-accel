#include <gmssl/sm9.h>
#include <gmssl/tls.h>
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return 0;}}while(0)
static int run(void)
{
	sm9_z256_t h1,h2;sm9_z256_fp2_t a,b,ai,t;uint8_t bytes[64],msg[32]={0},rec[TLS_MAX_RECORD_SIZE],out[128],*p;const uint8_t *q,*d;size_t n,l;int type,x,y;uint16_t v16;uint64_t v64;
	CHECK(sm9_z256_hash1(h1,"Alice",5,SM9_HID_SIGN)==1);CHECK(sm9_z256_hash1(h2,"Alice",5,SM9_HID_SIGN)==1&&sm9_z256_equ(h1,h2));CHECK(!sm9_z256_is_zero(h1)&&sm9_z256_cmp(h1,sm9_z256_order())<0);CHECK(sm9_z256_hash1(h2,"Bob",3,SM9_HID_SIGN)==1&&!sm9_z256_equ(h1,h2));
	CHECK(sm9_z256_fp2_rand(a)==1);sm9_z256_fp2_inv(ai,a);sm9_z256_fp2_mul(t,a,ai);CHECK(sm9_z256_fp2_is_one(t));sm9_z256_fp2_to_bytes(a,bytes);CHECK(sm9_z256_fp2_from_bytes(b,bytes)==1&&sm9_z256_fp2_equ(a,b));sm9_z256_fp2_sqr(t,a);sm9_z256_fp2_mul(b,a,a);CHECK(sm9_z256_fp2_equ(t,b));
	p=out;n=0;tls_uint16_to_bytes(0x1234,&p,&n);tls_uint24_to_bytes(0xabcdef,&p,&n);tls_uint64_to_bytes(UINT64_C(0x0123456789abcdef),&p,&n);q=out;l=n;CHECK(tls_uint16_from_bytes(&v16,&q,&l)==1&&v16==0x1234);{uint24_t v;CHECK(tls_uint24_from_bytes(&v,&q,&l)==1&&v==0xabcdef);}CHECK(tls_uint64_from_bytes(&v64,&q,&l)==1&&v64==UINT64_C(0x0123456789abcdef)&&l==0);
	CHECK(tls_record_set_handshake(rec,&n,TLS_handshake_client_hello,msg,32)==1&&n==41);CHECK(tls_record_get_handshake(rec,&type,&d,&l)==1&&type==TLS_handshake_client_hello&&l==32&&memcmp(d,msg,32)==0);rec[8]++;CHECK(tls_record_get_handshake(rec,&type,&d,&l)==-1);
	CHECK(tls_record_set_alert(rec,&n,2,40)==1&&n==7);CHECK(tls_record_get_alert(rec,&x,&y)==1&&x==2&&y==40);CHECK(tls_record_set_application_data(rec,&n,msg,32)==1);CHECK(tls_record_get_application_data(rec,&d,&l)==1&&l==32);CHECK(tls_seq_num_incr((uint8_t[]){255,255,255,255,255,255,255,255})==0);return 1;
}
int main(void){CHECK(run());puts("GM7 SM9 base and TLS codec tests passed");return 0;}
