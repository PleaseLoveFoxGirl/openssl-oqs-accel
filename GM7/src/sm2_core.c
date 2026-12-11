#include "sm2_core.h"
#include "gm7_internal.h"
#ifdef __KERNEL__
#include <linux/random.h>
#elif defined(_WIN32)
#ifndef _KERNEL_MODE
#include <stdio.h>
#include <windows.h>
#endif
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
#elif !defined(GM7_FREESTANDING)
#include <stdio.h>
#endif

static uint32_t hexval(char c){if(c>='0'&&c<='9')return (uint32_t)(c-'0');if(c>='a'&&c<='f')return (uint32_t)(c-'a'+10);return (uint32_t)(c-'A'+10);}
void gm7_f_from_bytes(GM7_F r,const uint8_t in[32]){int i;for(i=0;i<8;i++)r[i]=gm7_load_be32(in+28-4*i);}
void gm7_f_to_bytes(uint8_t out[32],const GM7_F a){int i;for(i=0;i<8;i++)gm7_store_be32(out+28-4*i,a[i]);}
int gm7_f_cmp(const GM7_F a,const GM7_F b){int i;for(i=7;i>=0;i--){if(a[i]>b[i])return 1;if(a[i]<b[i])return -1;}return 0;}
int gm7_f_is_zero(const GM7_F a){uint32_t x=0;int i;for(i=0;i<8;i++)x|=a[i];return x==0;}
static void raw_sub(GM7_F r,const GM7_F a,const GM7_F b,uint32_t *borrow)
{
	uint64_t bb=0,v;int i;for(i=0;i<8;i++){v=(uint64_t)a[i]-b[i]-bb;r[i]=(uint32_t)v;bb=(v>>63)&1;}*borrow=(uint32_t)bb;
}
void gm7_mod_add(const GM7_MOD *m,GM7_F r,const GM7_F a,const GM7_F b)
{
	GM7_F s,t;uint64_t c=0,v;uint32_t borrow,use,mask;int i;
	for(i=0;i<8;i++){v=(uint64_t)a[i]+b[i]+c;s[i]=(uint32_t)v;c=v>>32;}
	raw_sub(t,s,m->n,&borrow);use=(uint32_t)c|(borrow^1);mask=0-use;for(i=0;i<8;i++)r[i]=(t[i]&mask)|(s[i]&~mask);
}
void gm7_mod_sub(const GM7_MOD *m,GM7_F r,const GM7_F a,const GM7_F b)
{
	GM7_F d,s;uint32_t borrow,mask;uint64_t c=0,v;int i;raw_sub(d,a,b,&borrow);
	for(i=0;i<8;i++){v=(uint64_t)d[i]+m->n[i]+c;s[i]=(uint32_t)v;c=v>>32;}
	mask=0-borrow;for(i=0;i<8;i++)r[i]=(s[i]&mask)|(d[i]&~mask);
}
void gm7_mod_mul(const GM7_MOD *m,GM7_F r,const GM7_F a,const GM7_F b)
{
	uint32_t t[17]={0},res[8],sub[8];int i,j,k;uint64_t cur,carry;uint32_t mi,borrow,use,mask;
	for(i=0;i<8;i++){carry=0;for(j=0;j<8;j++){cur=(uint64_t)a[i]*b[j]+t[i+j]+carry;t[i+j]=(uint32_t)cur;carry=cur>>32;}t[i+8]=(uint32_t)carry;}
	for(i=0;i<8;i++){
		mi=t[i]*m->n0inv;carry=0;
		for(j=0;j<8;j++){cur=(uint64_t)mi*m->n[j]+t[i+j]+carry;t[i+j]=(uint32_t)cur;carry=cur>>32;}
		k=i+8;while(carry){cur=(uint64_t)t[k]+carry;t[k]=(uint32_t)cur;carry=cur>>32;k++;}
	}
	for(i=0;i<8;i++)res[i]=t[i+8];
	raw_sub(sub,res,m->n,&borrow);use=t[16]|(borrow^1);mask=0-use;for(i=0;i<8;i++)r[i]=(sub[i]&mask)|(res[i]&~mask);
}
void gm7_mod_to(const GM7_MOD *m,GM7_F r,const GM7_F a){gm7_mod_mul(m,r,a,m->r2);}
void gm7_mod_from(const GM7_MOD *m,GM7_F r,const GM7_F a){GM7_F one={1,0,0,0,0,0,0,0};gm7_mod_mul(m,r,a,one);}
void gm7_mod_inv(const GM7_MOD *m,GM7_F r,const GM7_F a)
{
	GM7_F e,res,b,two={2};int i,j;uint32_t borrow;raw_sub(e,m->n,two,&borrow);memcpy(res,m->one,sizeof(res));memcpy(b,a,sizeof(b));
	for(i=7;i>=0;i--)for(j=31;j>=0;j--){GM7_F s;gm7_mod_mul(m,s,res,res);if((e[i]>>j)&1)gm7_mod_mul(m,res,s,b);else memcpy(res,s,sizeof(res));}
	memcpy(r,res,sizeof(res));
}
void gm7_mod_init(GM7_MOD *m,const char *hex)
{
	uint8_t b[32];GM7_F zero={0},r;uint32_t borrow;int i,j;for(i=0;i<32;i++)b[i]=(uint8_t)((hexval(hex[2*i])<<4)|hexval(hex[2*i+1]));gm7_f_from_bytes(m->n,b);
	m->n0inv=1;for(i=0;i<6;i++)m->n0inv*=2-m->n[0]*m->n0inv;m->n0inv=0-m->n0inv;
	raw_sub(r,zero,m->n,&borrow);memcpy(m->r2,r,sizeof(r));for(i=0;i<256;i++)gm7_mod_add(m,m->r2,m->r2,m->r2);
	{GM7_F one={1};gm7_mod_to(m,m->one,one);}for(j=0;j<8;j++)zero[j]=0;
}
void gm7_sm2_mods(GM7_MOD *p,GM7_MOD *n)
{
	gm7_mod_init(p,"FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF");
	gm7_mod_init(n,"FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123");
}
void gm7_point_infinity(GM7_POINT *p){memset(p,0,sizeof(*p));}
static void from_hex(const GM7_MOD *m,GM7_F r,const char *s){uint8_t b[32];int i;GM7_F x;for(i=0;i<32;i++)b[i]=(uint8_t)((hexval(s[2*i])<<4)|hexval(s[2*i+1]));gm7_f_from_bytes(x,b);gm7_mod_to(m,r,x);}
void gm7_point_generator(const GM7_MOD *m,GM7_POINT *p)
{
	from_hex(m,p->x,"32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7");
	from_hex(m,p->y,"BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0");memcpy(p->z,m->one,sizeof(p->z));
}
static void select_f(GM7_F r,const GM7_F a,const GM7_F b,uint32_t c){uint32_t mask=0-c;int i;for(i=0;i<8;i++)r[i]=(b[i]&mask)|(a[i]&~mask);}
static void point_copy_masked(GM7_POINT *r,const GM7_POINT *a,const GM7_POINT *b,uint32_t c){select_f(r->x,a->x,b->x,c);select_f(r->y,a->y,b->y,c);select_f(r->z,a->z,b->z,c);}
static void point_double(const GM7_MOD *m,GM7_POINT *r,const GM7_POINT *p)
{
	GM7_F y2,x2,z2,s,mm,t,eight,x3,y3,z3;GM7_POINT q,inf;uint32_t zero;int i;
	gm7_mod_mul(m,y2,p->y,p->y);gm7_mod_mul(m,x2,p->x,p->x);gm7_mod_mul(m,z2,p->z,p->z);
	gm7_mod_mul(m,s,p->x,y2);gm7_mod_add(m,s,s,s);gm7_mod_add(m,s,s,s);
	gm7_mod_sub(m,t,p->x,z2);gm7_mod_add(m,mm,p->x,z2);gm7_mod_mul(m,mm,mm,t);
	gm7_mod_add(m,t,mm,mm);gm7_mod_add(m,mm,mm,t);
	gm7_mod_mul(m,x3,mm,mm);gm7_mod_sub(m,x3,x3,s);gm7_mod_sub(m,x3,x3,s);
	gm7_mod_sub(m,y3,s,x3);gm7_mod_mul(m,y3,y3,mm);gm7_mod_mul(m,t,y2,y2);
	eight[0]=0;for(i=0;i<8;i++)eight[i]=t[i];gm7_mod_add(m,t,eight,eight);gm7_mod_add(m,t,t,t);gm7_mod_add(m,t,t,t);gm7_mod_sub(m,y3,y3,t);
	gm7_mod_mul(m,z3,p->y,p->z);gm7_mod_add(m,z3,z3,z3);memcpy(q.x,x3,32);memcpy(q.y,y3,32);memcpy(q.z,z3,32);
	gm7_point_infinity(&inf);zero=(uint32_t)(gm7_f_is_zero(p->z)|gm7_f_is_zero(p->y));point_copy_masked(&q,&q,&inf,zero);*r=q;
}
void gm7_point_add(const GM7_MOD *m,GM7_POINT *r,const GM7_POINT *p,const GM7_POINT *q)
{
	GM7_F z1z1,z2z2,u1,u2,s1,s2,h,rr,hh,h3,u1h,x3,y3,z3,t;GM7_POINT d,g,out,inf;uint32_t z1z,z2z,hz,rz;
	if(gm7_f_is_zero(p->z)){*r=*q;return;}if(gm7_f_is_zero(q->z)){*r=*p;return;}
	gm7_mod_mul(m,z1z1,p->z,p->z);gm7_mod_mul(m,z2z2,q->z,q->z);
	gm7_mod_mul(m,u1,p->x,z2z2);gm7_mod_mul(m,u2,q->x,z1z1);
	gm7_mod_mul(m,t,q->z,z2z2);gm7_mod_mul(m,s1,p->y,t);gm7_mod_mul(m,t,p->z,z1z1);gm7_mod_mul(m,s2,q->y,t);
	gm7_mod_sub(m,h,u2,u1);gm7_mod_sub(m,rr,s2,s1);
	if(gm7_f_is_zero(h)){if(gm7_f_is_zero(rr)){point_double(m,r,p);return;}gm7_point_infinity(r);return;}
	gm7_mod_mul(m,hh,h,h);gm7_mod_mul(m,h3,hh,h);gm7_mod_mul(m,u1h,u1,hh);
	gm7_mod_mul(m,x3,rr,rr);gm7_mod_sub(m,x3,x3,h3);gm7_mod_sub(m,x3,x3,u1h);gm7_mod_sub(m,x3,x3,u1h);
	gm7_mod_sub(m,y3,u1h,x3);gm7_mod_mul(m,y3,y3,rr);gm7_mod_mul(m,t,s1,h3);gm7_mod_sub(m,y3,y3,t);
	gm7_mod_mul(m,z3,p->z,q->z);gm7_mod_mul(m,z3,z3,h);memcpy(g.x,x3,32);memcpy(g.y,y3,32);memcpy(g.z,z3,32);
	point_double(m,&d,p);gm7_point_infinity(&inf);z1z=gm7_f_is_zero(p->z);z2z=gm7_f_is_zero(q->z);hz=gm7_f_is_zero(h);rz=gm7_f_is_zero(rr);
	out=g;point_copy_masked(&out,&out,&d,hz&rz);point_copy_masked(&out,&out,&inf,hz&(rz^1));point_copy_masked(&out,&out,q,z1z);point_copy_masked(&out,&out,p,(z1z^1)&z2z);*r=out;
}
void gm7_point_mul(const GM7_MOD *m,GM7_POINT *r,const GM7_F k,const GM7_POINT *p)
{
	GM7_POINT a,d;int i,j;uint32_t bit;gm7_point_infinity(&a);
	for(i=7;i>=0;i--)for(j=31;j>=0;j--){point_double(m,&d,&a);gm7_point_add(m,&a,&d,p);bit=(k[i]>>j)&1;point_copy_masked(&a,&d,&a,bit);}
	*r=a;gm7_cleanse(&a,sizeof(a));gm7_cleanse(&d,sizeof(d));
}
static int point_aff(const GM7_MOD *m,GM7_POINT *p)
{
	GM7_F zi,z2;if(gm7_f_is_zero(p->z))return 0;gm7_mod_inv(m,zi,p->z);gm7_mod_mul(m,z2,zi,zi);gm7_mod_mul(m,p->x,p->x,z2);gm7_mod_mul(m,z2,z2,zi);gm7_mod_mul(m,p->y,p->y,z2);memcpy(p->z,m->one,32);return 1;
}
int gm7_point_get_xy(const GM7_MOD *m,const GM7_POINT *p,GM7_F x,GM7_F y)
{
	GM7_POINT a=*p;if(!point_aff(m,&a))return -1;if(x)gm7_mod_from(m,x,a.x);if(y)gm7_mod_from(m,y,a.y);return 1;
}
int gm7_point_to_octets(const GM7_MOD *m,const GM7_POINT *p,uint8_t *out,int compressed)
{
	GM7_POINT a=*p;GM7_F x,y;size_t n=compressed?33:65;if(!point_aff(m,&a))return -1;gm7_mod_from(m,x,a.x);gm7_mod_from(m,y,a.y);out[0]=compressed?(uint8_t)(2|(y[0]&1)):4;gm7_f_to_bytes(out+1,x);if(!compressed)gm7_f_to_bytes(out+33,y);return (int)n;
}
int gm7_point_from_octets(const GM7_MOD *m,GM7_POINT *p,const uint8_t *in,size_t inlen)
{
	GM7_F x,y;if(!in||(inlen!=65&&inlen!=33)||(inlen==65&&in[0]!=4)||(inlen==33&&(in[0]!=2&&in[0]!=3)))return -1;
	gm7_f_from_bytes(x,in+1);if(gm7_f_cmp(x,m->n)>=0)return -1;if(inlen==65){gm7_f_from_bytes(y,in+33);if(gm7_f_cmp(y,m->n)>=0)return -1;gm7_mod_to(m,p->y,y);}else return -1;
	gm7_mod_to(m,p->x,x);memcpy(p->z,m->one,32);return gm7_point_valid(m,p)?1:-1;
}
int gm7_point_valid(const GM7_MOD *m,const GM7_POINT *p)
{
	GM7_POINT a=*p;GM7_F y2,x2,t,b,three;if(!point_aff(m,&a))return 0;gm7_mod_mul(m,y2,a.y,a.y);gm7_mod_mul(m,x2,a.x,a.x);gm7_mod_mul(m,t,x2,a.x);
	{GM7_F v={3};gm7_mod_to(m,three,v);}gm7_mod_mul(m,x2,three,a.x);gm7_mod_sub(m,t,t,x2);from_hex(m,b,"28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93");gm7_mod_add(m,t,t,b);return gm7_f_cmp(t,y2)==0;
}
int gm7_random(uint8_t *out,size_t outlen)
{
	if(!out&&outlen)return -1;
#ifdef __KERNEL__
	get_random_bytes(out,outlen);return 1;
#elif defined(_WIN32)
	if(outlen>ULONG_MAX)return -1;return BCryptGenRandom(NULL,out,(ULONG)outlen,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0?1:-1;
#elif defined(GM7_FREESTANDING)
	(void)outlen;return -1;
#else
	{FILE *f=fopen("/dev/urandom","rb");size_t n;if(!f)return -1;n=outlen?fread(out,1,outlen,f):0;if(fclose(f)!=0||n!=outlen)return -1;return 1;}
#endif
}
int gm7_random_scalar(const GM7_MOD *n,GM7_F k)
{
	int tries;for(tries=0;tries<128;tries++){uint8_t b[32];if(gm7_random(b,32)!=1)return -1;gm7_f_from_bytes(k,b);gm7_cleanse(b,32);if(!gm7_f_is_zero(k)&&gm7_f_cmp(k,n->n)<0)return 1;}return -1;
}
