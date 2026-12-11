#include <gmssl/x509_cer.h>
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void)
{
	SM2_KEY key;SM2_SIGN_CTX sc;X509_KEY xk;uint8_t tbs[2]={0x30,0},sig[72],cert[512],save;size_t siglen=72,certlen,left;uint8_t *p;const uint8_t *in,*t,*s,*c;size_t tn,sn,clen;int alg;time_t nb,na;size_t count;
	CHECK(sm2_key_generate(&key)==1&&sm2_sign_init(&sc,&key,SM2_DEFAULT_ID,SM2_DEFAULT_ID_LENGTH)==1);CHECK(sm2_sign_update(&sc,tbs,2)==1&&sm2_sign_finish(&sc,sig,&siglen)==1);p=cert;certlen=0;CHECK(x509_certificate_to_der(tbs,2,OID_sm2sign_with_sm3,sig,siglen,&p,&certlen)==1);in=cert;left=certlen;CHECK(x509_certificate_from_der(&t,&tn,&alg,&s,&sn,&in,&left)==1&&!left&&tn==2&&sn==siglen&&alg==OID_sm2sign_with_sm3);CHECK(x509_key_set_sm2_key(&xk,&key)==1);CHECK(x509_signed_verify(cert,certlen,&xk,SM2_DEFAULT_ID,SM2_DEFAULT_ID_LENGTH)==1);save=cert[certlen-1];cert[certlen-1]^=1;CHECK(x509_signed_verify(cert,certlen,&xk,SM2_DEFAULT_ID,SM2_DEFAULT_ID_LENGTH)!=1);cert[certlen-1]=save;CHECK(x509_certs_get_count(cert,certlen,&count)==1&&count==1);CHECK(x509_certs_get_cert_by_index(cert,certlen,0,&c,&clen)==1&&clen==certlen&&c==cert);nb=1000000;CHECK(x509_validity_add_days(&na,nb,30)==1&&x509_validity_check(nb,na,nb+100,40*86400)==1);CHECK(x509_validity_check(nb,na,na+1,40*86400)==-1);puts("GM7 certificate core tests passed");return 0;
}
