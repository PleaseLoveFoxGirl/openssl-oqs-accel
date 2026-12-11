#include <gmssl/x509_cer.h>
#include <gmssl/sm2_z256.h>
#include <gmssl/sm3.h>
#include "gm7_internal.h"
#include <limits.h>

static const uint8_t sm2sigalg[12]={0x30,0x0a,0x06,0x08,0x2a,0x81,0x1c,0xcf,0x55,0x01,0x83,0x75};
typedef struct{const uint8_t *v;size_t n,total;} TLV;
static int tlv(const uint8_t **p,size_t *left,TLV *t)
{size_t n,i,h;const uint8_t *s=*p;if(*left<2)return -1;n=s[1];h=2;if(n&128){i=n&127;if(!i||i>4||*left<2+i)return -1;if(s[2]==0)return -1;n=0;for(h=2;h<2+i;h++){if(n>(SIZE_MAX>>8))return -1;n=(n<<8)|s[h];}if(n<128)return -1;}if(n>*left-h)return -1;t->v=s+h;t->n=n;t->total=h+n;*p+=t->total;*left-=t->total;return 1;}
static size_t hsize(size_t n){return n<128?2:(n<=255?3:(n<=65535?4:6));}
static void header(uint8_t **out,uint8_t tag,size_t n){if(out&&*out){uint8_t *p=*out;*p++=tag;if(n<128)*p++=(uint8_t)n;else if(n<=255){*p++=0x81;*p++=(uint8_t)n;}else if(n<=65535){*p++=0x82;*p++=(uint8_t)(n>>8);*p++=(uint8_t)n;}else{*p++=0x84;*p++=(uint8_t)(n>>24);*p++=(uint8_t)(n>>16);*p++=(uint8_t)(n>>8);*p++=(uint8_t)n;}*out=p;}}
static void put(uint8_t **out,const uint8_t *p,size_t n){if(out&&*out){memcpy(*out,p,n);*out+=n;}}
int x509_certificate_to_der(const uint8_t *tbs,size_t tbslen,int algor,const uint8_t *sig,size_t siglen,uint8_t **out,size_t *outlen)
{TLV v;const uint8_t *p=tbs;size_t left=tbslen,body,h,total,bitlen;if(!tbs||!sig||!siglen||algor!=OID_sm2sign_with_sm3||siglen==SIZE_MAX||tlv(&p,&left,&v)!=1||left||v.v[v.n-v.total]!=0x30)return -1;bitlen=siglen+1;body=tbslen+sizeof(sm2sigalg)+hsize(bitlen)+bitlen;if(body<tbslen)return -1;h=hsize(body);total=h+body;if(total<body)return -1;if(out&&*out){header(out,0x30,body);put(out,tbs,tbslen);put(out,sm2sigalg,sizeof(sm2sigalg));header(out,3,bitlen);{uint8_t z=0;put(out,&z,1);}put(out,sig,siglen);}*outlen=total;return 1;}
static int alg(const uint8_t *p,size_t n,int *a){if(n==sizeof(sm2sigalg)&&memcmp(p,sm2sigalg,n)==0){*a=OID_sm2sign_with_sm3;return 1;}return -1;}
int x509_signed_from_der(const uint8_t **tbs,size_t *tbslen,int *algor,const uint8_t **sig,size_t *siglen,const uint8_t **in,size_t *inlen)
{const uint8_t *p,*d;size_t left,dl;TLV outer,t,a,b;if(!in||!*in||!inlen)return -1;p=*in;left=*inlen;if(tlv(&p,&left,&outer)!=1||outer.v[outer.n-outer.total]!=0x30)return -1;d=outer.v;dl=outer.n;
	{const uint8_t *save=d;size_t sl=dl;if(tlv(&d,&dl,&t)!=1||t.v[t.n-t.total]!=0x30)return -1;*tbs=save;*tbslen=t.total;(void)sl;}
	{const uint8_t *save=d;if(tlv(&d,&dl,&a)!=1||a.v[a.n-a.total]!=0x30||alg(save,a.total,algor)!=1)return -1;}
	if(tlv(&d,&dl,&b)!=1||b.v[b.n-b.total]!=3||b.n<2||b.v[0]!=0||dl)return -1;
	*sig=b.v+1;*siglen=b.n-1;*in=p;*inlen=left;return 1;}
int x509_certificate_from_der(const uint8_t **tbs,size_t *tbslen,int *algor,const uint8_t **sig,size_t *siglen,const uint8_t **in,size_t *inlen){return x509_signed_from_der(tbs,tbslen,algor,sig,siglen,in,inlen);}
int x509_key_set_sm2_key(X509_KEY *x,const SM2_KEY *k){if(!x||!k)return -1;memset(x,0,sizeof(*x));x->algor=OID_ec_public_key;x->algor_param=OID_sm2;x->u.sm2_key=*k;return 1;}
int x509_public_key_equ(const X509_KEY *a,const X509_KEY *b){if(!a||!b||a->algor!=b->algor||a->algor_param!=b->algor_param)return 0;if(a->algor==OID_ec_public_key&&a->algor_param==OID_sm2)return sm2_public_key_equ(&a->u.sm2_key,&b->u.sm2_key);return 0;}
int x509_public_key_digest(const X509_KEY *k,uint8_t d[32]){SM3_CTX c;uint8_t p[65];if(!k||!d||k->algor!=OID_ec_public_key||k->algor_param!=OID_sm2)return -1;if(sm2_z256_point_to_uncompressed_octets(&k->u.sm2_key.public_key,p)!=1)return -1;sm3_init(&c);sm3_update(&c,p,65);sm3_finish(&c,d);return 1;}
int x509_signed_verify(const uint8_t *a,size_t alen,const X509_KEY *key,const char *id,size_t idlen)
{const uint8_t *tbs,*sig;size_t tn,sn,left;int algoid;SM2_VERIFY_CTX c;if(!a||!key||key->algor!=OID_ec_public_key||key->algor_param!=OID_sm2)return -1;left=alen;if(x509_signed_from_der(&tbs,&tn,&algoid,&sig,&sn,&a,&left)!=1||left||algoid!=OID_sm2sign_with_sm3)return -1;if(!id){id=SM2_DEFAULT_ID;idlen=SM2_DEFAULT_ID_LENGTH;}if(sm2_verify_init(&c,&key->u.sm2_key,id,idlen)!=1||sm2_verify_update(&c,tbs,tn)!=1)return -1;return sm2_verify_finish(&c,sig,sn);}
int x509_validity_add_days(time_t *na,time_t nb,int days){if(!na||days<X509_VALIDITY_MIN_DAYS||days>X509_VALIDITY_MAX_DAYS)return -1;if(nb>INT64_MAX-(time_t)days*86400)return -1;*na=nb+(time_t)days*86400;return 1;}
int x509_validity_check(time_t nb,time_t na,time_t now,int max){if(nb>na||now<nb||now>na||(max<X509_VALIDITY_MAX_SECONDS&&na-nb>max))return -1;return 1;}
int x509_certs_get_count(const uint8_t *d,size_t n,size_t *cnt){size_t c=0;if(!cnt)return -1;while(n){TLV t;if(tlv(&d,&n,&t)!=1||t.v[t.n-t.total]!=0x30)return -1;c++;}*cnt=c;return 1;}
int x509_certs_get_cert_by_index(const uint8_t *d,size_t n,int index,const uint8_t **cert,size_t *clen){int i=0;if(index<0||!cert||!clen)return -1;while(n){TLV t;const uint8_t *s=d;if(tlv(&d,&n,&t)!=1||t.v[t.n-t.total]!=0x30)return -1;if(i++==index){*cert=s;*clen=t.total;return 1;}}return -1;}
int x509_certs_get_last(const uint8_t *d,size_t n,const uint8_t **c,size_t *clen){size_t cnt;if(x509_certs_get_count(d,n,&cnt)!=1||!cnt)return -1;return x509_certs_get_cert_by_index(d,n,(int)cnt-1,c,clen);}
